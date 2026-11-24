//! Bucket ops PR2b unit half (SEAM-03 0.32 §3.6.1): CreateBucket and DeleteBucket over a TEST-ONLY in-memory
//! `MetadataAuthority` (never integration evidence, INV-MD-46). The double keeps CP-019's commit rules: a write commit
//! needs a marker, the marker is insert-if-absent, `check_bucket_context_coupling` runs over the whole write set, and
//! every expectation is checked against the stored revision before anything is applied (all or nothing). Values go
//! through CP-019's own reader (`decode_record`, owner stamp included).
//!
//! - create PRESERVE: rows readable, owner set, name resolves, 16 stripes at generation 1, owner-only document;
//! - create DENY: the same name again (same owner `MD_BUCKET_OWNED`, another owner `MD_BUCKET_EXISTS`), a bad name
//!   (`DM_INVALID_NAME`), a concurrent second create of the name (`MD_CONFLICT`); PRESERVE pair: the same name in
//!   another namespace succeeds (SEAM-02 INV-DM-04, names are per namespace);
//! - delete PRESERVE: an empty bucket becomes `Deleting`, its name entry goes and the name is creatable again; a head
//!   of another bucket does not block it;
//! - delete probe (PR2c bed finding): an emptied head (what the pilot DELETE leaves) does not block, a live one does,
//!   also behind a full page of emptied heads; past the 10,000-head bound and on an undecodable head it fails closed;
//!   a resume point outside the bucket's range is `MD_KEY_MALFORMED`;
//! - delete DENY: one live object head or one multipart upload (`MD_BUCKET_NOT_EMPTY`, nothing changed), another
//!   namespace's bucket of the same ID (`ERR_CONCEALED_NOT_FOUND`, the owner's bucket untouched), a bucket already
//!   `Deleting`;
//! - scope DENY: an `ObjectIo` scope, a `BucketAdmin` scope of PutObject, and each operation's scope on the other
//!   entry point are `MD_SCOPE_VIOLATION` before any transaction begins.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::authority::{CoupledWrite, Expect, check_bucket_context_coupling, next_revision};
use crate::lb_adapter::{PolicySnapshot, ScanPairs};
use crate::read_snapshot::ScopedSnapshot;
use core::task::{Context, Poll, Waker};
use nv_stx_errors::{Deadline, ErrorCode};
use nv_stx_metadata::authority::{
    MultipartUploadKey, ObjectHeadKey, ObjectSelector, PublicationMarkerKey, Record, RecordKey,
    TestScopeParts, VersionRecordView, Versioned, bucket_content_ranges,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::destination_grant::GrantDenied;
use nv_stx_metadata::records::publication::{EntryKind, HeadSummary, ManifestRootRef};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
use nv_stx_types::generation::{CredentialGeneration, NamespaceEpoch, PolicyGeneration};
use nv_stx_types::id::{ClusterId, CredentialId, NamespaceId, TenantId, UploadId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

pub(crate) fn code<T: core::fmt::Debug>(r: Result<T, MdError>) -> ErrorCode {
    r.unwrap_err().code()
}

/// A raw snapshot the bucket-admin paths never open (the double refuses `read_snapshot`).
pub(crate) struct NoSnap;

impl PolicySnapshot for NoSnap {
    async fn get(&mut self, _key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
    async fn scan(
        &mut self,
        _start: Vec<u8>,
        _end: Vec<u8>,
        _limit: u32,
    ) -> Result<ScanPairs, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
}

/// The in-memory store: encoded values (header and body) by key.
#[derive(Default)]
pub(crate) struct Mem {
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    begins: AtomicUsize,
    pages: AtomicUsize,
    /// Point reads (`get`, `get_for_update`) through a transaction.
    reads: AtomicUsize,
    /// (KMS 2e (ii-a2)) Each point read's key and whether it was locking (`get_for_update`), in order.
    read_log: Mutex<Vec<(Vec<u8>, bool)>>,
    /// (S6.29-P4b) For each fresh NodeWindow scan, how many point reads `read_log` held when it ran.
    scan_at: Mutex<Vec<usize>>,
    /// (OD-TEL-24 follow-up) For each newest infrastructure AuditBatch read, how many point reads `read_log` held when
    /// it ran.
    infra_batch_at: Mutex<Vec<usize>>,
    /// (KMS 2e (ii-a2)) Guards a transaction asked to bind (every one is refused here).
    guards: AtomicUsize,
    /// (S4.7 slice 5) When set, what an unlocked read (`get`, `scan`) sees: a start-timestamp snapshot taken before
    /// another transaction committed, as TiKV's; a locking read (`get_for_update`) still sees the latest rows.
    frozen: Mutex<Option<BTreeMap<Vec<u8>, Vec<u8>>>>,
    /// (S4.21 task 5) When set ([`Mem::gated`]), each transaction asks the real `ScopeGate` before every point read,
    /// put and delete and shows it every point read's answer, in `TikvTxn`'s order. Off by default (the family rule
    /// only), so every other test sees the double unchanged.
    gated: bool,
    /// (S4.19 T3) When set, the next `commit` fails with this code and applies nothing (then clears).
    fail_commit: Mutex<Option<ErrorCode>>,
    /// (S4.19 T3 orchestration) When set, runs once as the `n`th transaction (counting every `begin` so far) begins:
    /// another writer's change landing between two of a caller's transactions.
    on_begin: Mutex<Option<BeginHook>>,
    /// (S2.7 binding read) Each transaction's options as `begin` was asked for them, in order.
    opened: Mutex<Vec<TxnOptions>>,
    /// (S85) When set, the next write commit fails with this code, after applying its writes when the flag is true (an
    /// undetermined commit that landed) or without them (one that did not); taken once.
    fail_write_commit: Mutex<Option<(ErrorCode, bool)>>,
}

/// A [`Mem::on_begin`] hook: the `begin` count it fires at, and the change.
type BeginHook = (usize, Box<dyn FnOnce(&Mem) + Send>);

impl Mem {
    /// (S4.21 task 5) A store whose transactions run the real `ScopeGate`, as `TikvTxn` does.
    pub(crate) fn gated() -> Self {
        Self {
            gated: true,
            ..Self::default()
        }
    }
    /// (S85) The next write commit fails with `code`, its writes applied when `applied` (module field doc).
    pub(crate) fn fail_next_write_commit(&self, code: ErrorCode, applied: bool) {
        *self.fail_write_commit.lock().unwrap() = Some((code, applied));
    }
    /// (S4.19 T3 orchestration) Runs `f` once, just before the `n`th transaction (1-based, counting every `begin` so
    /// far) begins.
    pub(crate) fn on_begin(&self, n: usize, f: impl FnOnce(&Mem) + Send + 'static) {
        *self.on_begin.lock().unwrap() = Some((n, Box::new(f)));
    }
    /// (S4.19 T3) The next transaction's `commit` fails with `code` and applies nothing (a store failure at commit);
    /// later commits succeed again.
    pub(crate) fn fail_next_commit(&self, code: ErrorCode) {
        *self.fail_commit.lock().unwrap() = Some(code);
    }
    /// (S4.19 T3) Whether a [`Mem::fail_next_commit`] is still armed (`false` once a commit has consumed it).
    pub(crate) fn fail_commit_armed(&self) -> bool {
        self.fail_commit.lock().unwrap().is_some()
    }
    /// (S4.19 T3) How many stored rows are of `domain` and (record) `family`.
    pub(crate) fn count_rows(
        &self,
        domain: nv_stx_metadata::key::DomainClass,
        family: u8,
    ) -> usize {
        self.rows
            .lock()
            .unwrap()
            .keys()
            .filter(|k| {
                nv_stx_metadata::key::read_header(k)
                    .is_ok_and(|(h, _)| h.domain == domain && h.record_family == family)
            })
            .count()
    }
    /// (S4.7 slice 5) Freezes what unlocked reads see at the rows as they are now, until [`Mem::thaw`].
    pub(crate) fn freeze(&self) {
        *self.frozen.lock().unwrap() = Some(self.snapshot());
    }
    /// (S4.19 T3) Freezes what unlocked reads see at `view`, an earlier [`Mem::snapshot`] (a transaction that started
    /// before a later commit), until [`Mem::thaw`].
    pub(crate) fn freeze_with(&self, view: BTreeMap<Vec<u8>, Vec<u8>>) {
        *self.frozen.lock().unwrap() = Some(view);
    }
    /// Unlocked reads see the latest rows again.
    pub(crate) fn thaw(&self) {
        *self.frozen.lock().unwrap() = None;
    }
    /// The rows an unlocked read sees.
    fn visible(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.frozen
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| self.snapshot())
    }
    pub(crate) fn snapshot(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.rows.lock().unwrap().clone()
    }
    /// Stores `bytes` at `key` as is (a test may plant a value no CP-019 writer would store).
    pub(crate) fn insert_value(&self, key: Vec<u8>, bytes: Vec<u8>) {
        self.rows.lock().unwrap().insert(key, bytes);
    }
    /// (S4.2-C) Drops the row at `key` (a fixture losing a row no CP-019 writer deletes).
    pub(crate) fn remove_value(&self, key: &[u8]) {
        self.rows.lock().unwrap().remove(key);
    }
    pub(crate) fn begins(&self) -> usize {
        self.begins.load(Ordering::SeqCst)
    }
    /// Every transaction's options so far, in order.
    pub(crate) fn opened(&self) -> Vec<TxnOptions> {
        self.opened.lock().unwrap().clone()
    }
    /// Every point read so far: its key and whether it was locking.
    pub(crate) fn read_log(&self) -> Vec<(Vec<u8>, bool)> {
        self.read_log.lock().unwrap().clone()
    }
    /// (OD-TEL-24 follow-up) Each newest infrastructure AuditBatch read so far: how many point reads preceded it.
    pub(crate) fn infra_batch_reads(&self) -> Vec<usize> {
        self.infra_batch_at.lock().unwrap().clone()
    }
    /// How many guards transactions asked to bind.
    pub(crate) fn guards(&self) -> usize {
        self.guards.load(Ordering::SeqCst)
    }
    pub(crate) fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
    pub(crate) fn get<R: Record>(&self, scope: &MetadataScope, k: &R::Key) -> Option<Versioned<R>> {
        let key = k.encode(scope).unwrap();
        let bytes = self.rows.lock().unwrap().get(&key).cloned()?;
        Some(crate::authority::decode_record::<R>(&key, &bytes).unwrap())
    }
    /// A raw row the probe sees (an upload row's value is never decoded by the bucket-admin paths).
    fn insert_raw(&self, key: Vec<u8>) {
        self.rows.lock().unwrap().insert(key, vec![1]);
    }
    /// An ObjectHead of `name` in `bucket`, stored as CP-019 writes it: live (a current version) or emptied (no
    /// current and no null version, what the pilot DELETE leaves behind).
    fn insert_head(&self, scope: &MetadataScope, bucket: BucketId, name: &[u8], live: bool) {
        let key = ObjectHeadKey {
            bucket,
            key: ObjectKey::from_wire_bytes(name).unwrap(),
        }
        .encode(scope)
        .unwrap();
        let head = ObjectHead {
            current: if live { vec![0x71; 16] } else { Vec::new() },
            current_kind: if live { EntryKind::Object as i32 } else { 0 },
            last_version_seq: 1,
            manifest_root: live.then(|| ManifestRootRef {
                manifest_id: vec![0x34; 16],
                page_count: 1,
                root_digest: vec![0x35; 32],
                page_format_version: 1,
            }),
            summary: live.then(|| HeadSummary {
                logical_length: 5,
                etag: vec![],
                last_modified_ns: 1,
                storage_class: 0,
                tso_ordered: false,
            }),
            head_revision: 1,
            last_commit_id: vec![0x72; 16],
            ..Default::default()
        };
        let mut body = Vec::new();
        head.encode_body(&mut body).unwrap();
        let header = ValueHeader {
            domain: <ObjectHead as Record>::DOMAIN,
            family: <ObjectHead as Record>::FAMILY,
            protection: ValueProtection::None,
            schema_id: <ObjectHead as Record>::SCHEMA_ID,
            schema_version: <ObjectHead as Record>::SCHEMA_VERSION,
            flags: 0,
            owner_tenant: *scope.tenant_id().unwrap().as_bytes(),
            owner_namespace: *scope.namespace_id().unwrap().as_bytes(),
            record_revision: 1,
            required_caps: Vec::new(),
            ext: Vec::new(),
        };
        let (kh, _) = validate_key(&key).unwrap();
        let bytes = encode_value(&kh, &header, &body).unwrap();
        // the stored row reads back through CP-019's own decoder
        crate::authority::decode_record::<ObjectHead>(&key, &bytes).unwrap();
        self.rows.lock().unwrap().insert(key, bytes);
    }
}

struct Write {
    key: Vec<u8>,
    put: Option<(ValueHeader, Vec<u8>)>,
    expect: Expect,
}

pub(crate) struct MemTxn<'a> {
    mem: &'a Mem,
    scope: MetadataScope,
    writes: Vec<Write>,
    /// The transaction's start ts: a test TSO drawn at begin, as TiKV's is from PD (S4.18 T2-1c-2: the A-commit
    /// stores it as `accepted_commit_ts`, above the ticket's barrier).
    start: u64,
    /// The real gate of this transaction's scope, on a [`Mem::gated`] store, and (S4.2-B) always for a tenant target's
    /// LimitsAdmin scope; (S4.19 T3) and always for a `BudgetGrantAdmin` scope.
    gate: Option<nv_stx_metadata::scope_gate::ScopeGate>,
    /// (S5.8 slice 2) As `TikvTxn`'s: the joined audit scope and its own real gate, answering for the T2 audit families.
    audit: Option<(MetadataScope, nv_stx_metadata::scope_gate::ScopeGate)>,
    /// (S4.18 T4-3a) As `TikvTxn`'s `Op::Staged`: verbatim `0x31` puts (`Some`) and deletes (`None`), applied at commit
    /// after the typed writes, never re-encoded or re-revisioned.
    staged: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

impl MemTxn<'_> {
    /// (S4.18 T4-3a) The real gate for the raw staged path (every `RestoreStage` transaction has one, as `TikvTxn`'s;
    /// any other ungated scope is refused, as the gate itself refuses it).
    fn stage_gate(&mut self) -> Result<&mut nv_stx_metadata::scope_gate::ScopeGate, MdError> {
        self.gate
            .as_mut()
            .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())
    }

    /// (S5.8 slice 2) `TikvTxn::audit_lane`: a T2 audit family once a scope was joined.
    fn audit_lane<R: Record>(&self) -> bool {
        self.audit.is_some()
            && nv_stx_metadata::admin_audit::is_admin_audit_family(R::DOMAIN, R::FAMILY)
    }
    fn scope_of<R: Record>(&self) -> &MetadataScope {
        match &self.audit {
            Some((s, _)) if self.audit_lane::<R>() => s,
            _ => &self.scope,
        }
    }
    fn gate_of<R: Record>(&mut self) -> Option<&mut nv_stx_metadata::scope_gate::ScopeGate> {
        let lane = self.audit_lane::<R>();
        match &mut self.audit {
            Some((_, g)) if lane => Some(g),
            _ => self.gate.as_mut(),
        }
    }

    fn read<R: Record>(
        &mut self,
        k: &R::Key,
        locked: bool,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.mem.reads.fetch_add(1, Ordering::SeqCst);
        let key = k.encode(self.scope_of::<R>())?;
        // TikvTxn's order: the purpose's gate before the store is asked
        if let Some(g) = self.gate_of::<R>() {
            g.get::<R>(&key)?;
        }
        self.mem
            .read_log
            .lock()
            .unwrap()
            .push((key.clone(), locked));
        let bytes = if locked {
            self.mem.rows.lock().unwrap().get(&key).cloned()
        } else {
            self.mem.visible().get(&key).cloned()
        };
        let got = bytes
            .map(|b| crate::authority::decode_record::<R>(&key, &b))
            .transpose()?;
        // (S4.19 T3) the gate remembers what was read, as `TikvTxn`'s does: a compare-and-set's base
        if let Some(g) = self.gate_of::<R>() {
            g.read::<R>(&key, got.as_ref());
        }
        Ok(got)
    }

    fn queue<R: Record>(
        &mut self,
        k: &R::Key,
        v: Option<&R>,
        expect: Expect,
    ) -> Result<(), MdError> {
        // CP-019's rule: a scope writes only the families its purpose's gate admits (P9 9b-1: the bootstrap scope, its
        // latch only)
        let op = if v.is_some() {
            nv_stx_metadata::scope_gate::FamilyOp::Put
        } else {
            nv_stx_metadata::scope_gate::FamilyOp::Delete
        };
        if !nv_stx_metadata::scope_gate::family_admitted(
            self.scope_of::<R>().purpose(),
            R::DOMAIN,
            R::FAMILY,
            op,
        ) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let key = k.encode(self.scope_of::<R>())?;
        // TikvTxn's rule for a ticket scope (S4.18 T2-1b): every put passes the real ScopeGate, which admits a `0xB0`
        // row only by insert-if-absent or compare-and-set (s48 concurrent-accept: a plain put of 0x0C was refused there);
        // a gated store's own gate below already checks it, so only an ungated one checks it here
        if matches!(
            self.scope_of::<R>().purpose(),
            ScopePurpose::BackupTicket | ScopePurpose::ImportAdmit
        ) && self.gate.is_none()
            && let Some(v) = v
        {
            nv_stx_metadata::scope_gate::ScopeGate::new(self.scope_of::<R>())?.put(
                &key,
                v,
                match expect {
                    Expect::Any => None,
                    Expect::Absent => Some(None),
                    Expect::Revision(r) => Some(Some(r)),
                },
            )?;
        }
        // (S4.21 task 5) TikvTxn's `queue`: every put and delete passes the real gate on a gated store
        if let Some(g) = self.gate_of::<R>() {
            match v {
                Some(v) => g.put(
                    &key,
                    v,
                    match expect {
                        Expect::Any => None,
                        Expect::Absent => Some(None),
                        Expect::Revision(r) => Some(Some(r)),
                    },
                )?,
                None => g.delete::<R>(&key)?,
            }
        }
        // CP-019's header_of: a system-scope administrative value's owner is all-zero, (P9 9b-3) the bootstrap scope's
        // system rows too, whatever tenant the scope carries; a tenant one's names no namespace (WP-D3-19 task 2, a
        // limits scope's 0x09 document)
        // (S3.6 slice 1b) and an infrastructure value (the namespace create's NamespaceOwnership 0x02) is owned by no
        // tenant, whatever pair the scope carries
        // (S4.19 T3) and an infrastructure value's owner is all-zero (a BudgetGrantAdmin scope's 0x0A, 0x12, 0x13 rows)
        // (S4.10 P2 (c)) as `header_of(self.scope_of::<R>())`: a joined audit family's owner is the audit scope's (the
        // System stream's all-zero), never a tenant primary's
        let stamp = self.scope_of::<R>();
        let system = nv_stx_metadata::scope_gate::system_owned(stamp.purpose(), R::FAMILY)
            || R::DOMAIN == nv_stx_metadata::key::DomainClass::Infrastructure;
        let owner = |id: Option<[u8; 16]>| id.filter(|_| !system).unwrap_or([0; 16]);
        let admin = R::DOMAIN == nv_stx_metadata::key::DomainClass::Administrative;
        let put = match v {
            Some(v) => {
                let mut body = Vec::new();
                v.encode_body(&mut body)?;
                let header = ValueHeader {
                    domain: R::DOMAIN,
                    family: R::FAMILY,
                    protection: ValueProtection::None,
                    schema_id: R::SCHEMA_ID,
                    // as CP-019's writer: the body's own version (S4.19 PR-A)
                    schema_version: v.schema_version(),
                    flags: 0,
                    owner_tenant: owner(stamp.tenant_id().map(|t| *t.as_bytes())),
                    owner_namespace: owner(
                        stamp
                            .namespace_id()
                            .filter(|_| !admin)
                            .map(|n| *n.as_bytes()),
                    ),
                    record_revision: 0,
                    // as CP-019's writer (record_value.rs): the body's own capabilities (a binding with settings
                    // names md.binding-settings)
                    required_caps: v.required_caps(),
                    ext: Vec::new(),
                };
                Some((header, body))
            }
            None => None,
        };
        self.writes.push(Write { key, put, expect });
        Ok(())
    }
}

impl GuardedTxn for MemTxn<'_> {
    fn start_ts(&self) -> u64 {
        self.start
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.read(k, false)
    }
    // (S4.7) the identity-mapping listing's range read: the range's bounds under this scope, in key order
    async fn scan<R: Record>(
        &mut self,
        r: &nv_stx_metadata::authority::ScopedRange<R>,
        limit: u32,
    ) -> Result<nv_stx_metadata::authority::ScanRows<R>, MdError>
    where
        R::Key: nv_stx_metadata::authority::ScanKey,
    {
        use nv_stx_metadata::authority::ScanKey as _;
        // (merge of S4.19 T1 with S4.2-B) TikvTxn's `scan` asks only `scan_range` (which carries `scan_of`'s 0x06 rule),
        // so the double does the same
        let b = r.bounds(&self.scope)?;
        // (S4.19 task 1 slice 2) TikvTxn's order: the purpose's gate sees the bounds before the store is asked
        if let Some(g) = &self.gate {
            // (merge of S4.19 T3 with S4.19 T1) every purpose asks `scan_range` with its bounds, as `TikvTxn::scan` does
            // (it carries `scan_of`'s refusals for the purposes with no bounded arm of their own)
            g.scan_range::<R>(&b)?;
            // (S4.19 T3) the built range and the limit through the gate's pins, as `TikvTxn::scan`
            g.scan_bounded::<R>(&b, limit)?;
        }
        let rows = self.mem.visible();
        rows.range(b.start..b.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, v)| {
                Ok((
                    R::Key::decode_under(&self.scope, k)?,
                    crate::authority::decode_record::<R>(k, v)?,
                ))
            })
            .collect()
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.read(k, true)
    }
    // (S4.10 P2 (a)) as `TikvTxn`'s: the reset target's 0x25 prefix through the gate, read at the latest lock timestamp,
    // so it sees the latest rows even while unlocked reads see a frozen snapshot
    async fn reset_target_credentials_locked(
        &mut self,
        limit: u32,
    ) -> Result<
        nv_stx_metadata::authority::ScanRows<
            nv_stx_metadata::records::local_account::LocalCredentialBody,
        >,
        MdError,
    > {
        use nv_stx_metadata::authority::{ScanKey as _, ScopedRange};
        use nv_stx_metadata::records::local_account::LocalCredentialBody;
        let b =
            ScopedRange::<LocalCredentialBody>::reset_target_credentials().bounds(&self.scope)?;
        if let Some(g) = &self.gate {
            g.scan_range::<LocalCredentialBody>(&b)?;
        }
        let rows = self.mem.snapshot();
        rows.range(b.start..b.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, v)| {
                Ok((
                    nv_stx_metadata::authority::LocalCredentialKey::decode_under(&self.scope, k)?,
                    crate::authority::decode_record::<LocalCredentialBody>(k, v)?,
                ))
            })
            .collect()
    }
    // (S4.10 P2 (c)) as `TikvTxn`'s: the issue scope's tenant 0x27 prefix through the gate, read at the latest lock
    // timestamp (the latest rows even while unlocked reads see a frozen snapshot)
    async fn issue_tenant_resets_locked(
        &mut self,
        after: Option<nv_stx_metadata::authority::CredentialResetKey>,
        limit: u32,
    ) -> Result<
        nv_stx_metadata::authority::ScanRows<
            nv_stx_metadata::records::credential_reset::CredentialReset,
        >,
        MdError,
    > {
        use nv_stx_metadata::authority::{ScanKey as _, ScopedRange};
        use nv_stx_metadata::records::credential_reset::CredentialReset;
        let range = match after {
            None => ScopedRange::<CredentialReset>::issue_tenant_resets(),
            Some(k) => ScopedRange::<CredentialReset>::issue_tenant_resets().after(k),
        };
        let b = range.bounds(&self.scope)?;
        if let Some(g) = &self.gate {
            g.scan_range::<CredentialReset>(&b)?;
            g.scan_bounded::<CredentialReset>(&b, limit)?;
        }
        let rows = self.mem.snapshot();
        rows.range(b.start..b.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, v)| {
                Ok((
                    nv_stx_metadata::authority::CredentialResetKey::decode_under(&self.scope, k)?,
                    crate::authority::decode_record::<CredentialReset>(k, v)?,
                ))
            })
            .collect()
    }
    // (S4.2-B) the T2 append's newest-batch read, as `TikvTxn`'s: one partition of the scope's own 0x22 range, newest
    // first, through the gate's bounded-range check, read unlocked (the snapshot)
    async fn last_admin_audit_batch(
        &mut self,
        partition: u16,
    ) -> Result<
        Option<(
            nv_stx_metadata::admin_audit::AdminAuditBatchKey,
            nv_stx_metadata::records::admin_audit::AdminAuditBatch,
        )>,
        MdError,
    > {
        use nv_stx_metadata::records::admin_audit::AdminAuditBatch;
        let scope = self.scope_of::<AdminAuditBatch>().clone();
        let r = nv_stx_metadata::admin_audit::admin_audit_batch_range(&scope, partition)?;
        if let Some(g) = self.gate_of::<AdminAuditBatch>() {
            g.scan_range::<AdminAuditBatch>(&r)?;
        }
        let rows = self.mem.visible();
        let Some((k, v)) = rows.range(r.start..r.end).next_back() else {
            return Ok(None);
        };
        let key = nv_stx_metadata::admin_audit::AdminAuditBatchKey::decode_under(&scope, k)?;
        let body = crate::authority::decode_record::<
            nv_stx_metadata::records::admin_audit::AdminAuditBatch,
        >(k, v)?
        .record;
        Ok(Some((key, body)))
    }
    // (OD-TEL-24 follow-up) `TikvTxn`'s newest infrastructure AuditBatch read: the same shared range-and-gate helper, then
    // the newest stored 0x14 row of that range as an unlocked (start-timestamp) read sees it, answered raw for the one
    // `sealed_through` parser
    async fn last_infra_audit_batch(
        &mut self,
        partition: u16,
    ) -> Result<nv_stx_metadata::authority::InfraBatchRaw, MdError> {
        let Some(g) = self.gate.as_ref() else {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        };
        let r = crate::authority::infra_seal::gated_batch_range(&self.scope, g, partition)?;
        let at = self.mem.read_log.lock().unwrap().len();
        self.mem.infra_batch_at.lock().unwrap().push(at);
        Ok(self
            .mem
            .visible()
            .range(r.start..r.end)
            .next_back()
            .map(|(k, v)| (k.clone(), v.clone())))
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
        self.queue(
            k,
            Some(v),
            expected.map_or(Expect::Absent, Expect::Revision),
        )
    }
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        self.queue::<R>(k, None, Expect::Any)
    }
    // (S5.8 slice 2) `TikvTxn::join_admin_audit`: the one rule, once, with the audit scope's own real gate
    fn join_admin_audit(&mut self, audit: &MetadataScope) -> Result<(), MdError> {
        if self.audit.is_some() {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        MetadataScope::check_admin_audit_join(&self.scope, audit)?;
        let gate = nv_stx_metadata::scope_gate::ScopeGate::new(audit)?;
        self.audit = Some((audit.clone(), gate));
        Ok(())
    }
    async fn guard(&mut self, _g: nv_stx_metadata::authority::Guard) -> Result<(), MdError> {
        self.mem.guards.fetch_add(1, Ordering::SeqCst);
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
    async fn get_fenced<R: Record>(
        &mut self,
        _k: &R::Key,
        _expected: NamespaceEpoch,
    ) -> Result<Option<Versioned<R>>, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
    // (S6.29-P4b) TikvTxn's shape: the 0x22 key read locked (logged as a locking point read), the latest rows, decoded
    // through the record's codec
    async fn cluster_membership_for_update(
        &mut self,
    ) -> Result<Option<nv_stx_metadata::records::cluster_membership::ClusterMembership>, MdError>
    {
        use nv_stx_metadata::records::cluster_membership::{
            cluster_membership_key, decode_cluster_membership,
        };
        let key = cluster_membership_key()?;
        self.mem.read_log.lock().unwrap().push((key.clone(), true));
        let got = self.mem.rows.lock().unwrap().get(&key).cloned();
        Ok(got
            .map(|v| decode_cluster_membership(&key, &v))
            .transpose()?
            .map(|(r, _)| r))
    }
    async fn commit(mut self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        // CP-019's rule: a write commit needs a marker (SEAM-20 INV-ERR-13), unless the scope is self-marked (P9 9b-1)
        if marker.is_none() && self.scope.self_marked_commit().is_none() && !self.writes.is_empty()
        {
            return Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build());
        }
        if let Some(m) = &marker {
            self.queue(m.key(), Some(m.body()), Expect::Absent)?;
        }
        // (S4.19 T3) an injected store failure at commit: nothing is applied
        if let Some(code) = self.mem.fail_commit.lock().unwrap().take() {
            return Err(NvStxError::builder(code).build());
        }
        check_bucket_context_coupling(self.writes.iter().map(|w| {
            CoupledWrite {
                key: w.key.as_slice(),
                put: w
                    .put
                    .as_ref()
                    .map(|(h, b)| (h.schema_version, b.as_slice())),
            }
        }))?;
        let wrote = !self.writes.is_empty() || !self.staged.is_empty();
        let mut rows = self.mem.rows.lock().unwrap();
        let mut staged = rows.clone();
        for w in self.writes {
            let (kh, _) = validate_key(&w.key)?;
            // as CP-019's revision_of: the stored row read with the capabilities the broker knows (a binding with
            // settings names md.binding-settings, which slice 4's config change deletes and supersedes)
            let current = staged
                .get(&w.key)
                .map(|b| {
                    decode_value(&kh, b, crate::authority::KNOWN_CAPS)
                        .map(|v| v.header.record_revision)
                })
                .transpose()?;
            let next = next_revision(current, w.expect)?;
            match w.put {
                Some((mut h, body)) => {
                    h.record_revision = next;
                    staged.insert(w.key, encode_value(&kh, &h, &body)?);
                }
                None => {
                    staged.remove(&w.key);
                }
            }
        }
        // (S4.18 T4-3a) the staged 0x31 writes, verbatim; an insert holds against the rows as they are at commit
        for (key, value) in self.staged {
            match value {
                Some(bytes) => {
                    if staged.contains_key(&key) {
                        return Err(NvStxError::builder(md::MD_CONFLICT).build());
                    }
                    staged.insert(key, bytes);
                }
                None => {
                    staged.remove(&key);
                }
            }
        }
        // (S85) an injected failure of this commit, its writes applied or not
        let fail = if wrote {
            self.mem.fail_write_commit.lock().unwrap().take()
        } else {
            None
        };
        match fail {
            Some((code, applied)) => {
                if applied {
                    *rows = staged;
                }
                // as CP-019's commit: an undetermined commit names the scope's CommitId (INV-ERR-13)
                match self.scope.self_marked_commit() {
                    Some(c) if code == md::MD_AMBIGUOUS_COMMIT => {
                        Err(nv_stx_metadata::authority::ambiguous_commit(c))
                    }
                    _ => Err(NvStxError::builder(code).build()),
                }
            }
            None => {
                *rows = staged;
                Ok(CommitOutcome::Committed { commit_ts: 2 })
            }
        }
    }
    async fn rollback(self) -> Result<(), MdError> {
        Ok(())
    }
}

impl sealed::Sealed for MemTxn<'_> {}

impl crate::restore_stage::sealed::Sealed for MemTxn<'_> {}

// (S4.18 T4-3a) TikvTxn's StagingTxn, in its order: the real gate and the value decode first, then the locked rows
impl crate::restore_stage::StagingTxn for MemTxn<'_> {
    async fn stage_insert(&mut self, rows: Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), MdError> {
        for (key, value) in &rows {
            self.stage_gate()?.staged_write(key, true)?;
            crate::restore_stage::check_staged_value(key, value)?;
        }
        for (key, value) in rows {
            if self.mem.rows.lock().unwrap().contains_key(&key)
                || self.staged.iter().any(|(k, _)| *k == key)
            {
                return Err(
                    NvStxError::builder(nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY).build(),
                );
            }
            if self.staged.len() + self.writes.len() >= 256 {
                return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
            }
            self.staged.push((key, Some(value)));
        }
        Ok(())
    }

    async fn staged_keys(&mut self, limit: u32) -> Result<Vec<Vec<u8>>, MdError> {
        nv_stx_metadata::authority::check_scan_limit(limit)?;
        let r = self.stage_gate()?.staged_range()?;
        Ok(self
            .mem
            .visible()
            .range(r.start..r.end)
            .take(limit as usize)
            .map(|(k, _)| k.clone())
            .collect())
    }

    async fn staged_scan(
        &mut self,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> Result<crate::restore_stage::StagedRows, MdError> {
        nv_stx_metadata::authority::check_scan_limit(limit)?;
        let gate = self.stage_gate()?;
        let r = match after {
            Some(a) => gate.staged_range_from(&a)?,
            None => gate.staged_range()?,
        };
        self.mem.pages.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .mem
            .visible()
            .range(r.start..r.end)
            .take(limit as usize)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    async fn stage_delete(&mut self, keys: Vec<Vec<u8>>) -> Result<(), MdError> {
        for key in keys {
            self.stage_gate()?.staged_write(&key, false)?;
            if self.staged.len() + self.writes.len() >= 256 {
                return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
            }
            self.staged.push((key, None));
        }
        Ok(())
    }
}

impl BucketAdminTxn for MemTxn<'_> {
    async fn content_page(
        &mut self,
        bucket: &BucketId,
        which: ContentRange,
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<ScanPairs, MdError> {
        let r = content_bounds(&self.scope, bucket, which, after)?;
        self.mem.pages.fetch_add(1, Ordering::SeqCst);
        let rows = self.mem.rows.lock().unwrap();
        Ok(rows
            .range(r.start..r.end)
            .take(limit as usize)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    async fn current_namespace_profile(
        &mut self,
    ) -> Result<Option<NamespaceSecurityProfile>, MdError> {
        use nv_stx_metadata::authority::ScanKey as _;
        // the TikvTxn read's shape: the highest key of this scope's own 0xC0 range, decoded (owner stamp, R4, rules)
        // and its body's version held to its key's
        let r = nv_stx_metadata::authority::namespace_security_profile_range(&self.scope)?;
        let rows = self.mem.rows.lock().unwrap();
        let Some((k, v)) = rows.range(r.start..r.end).next_back() else {
            return Ok(None);
        };
        let body = crate::authority::decode_record::<NamespaceSecurityProfile>(k, v)?.record;
        let key = NamespaceSecurityProfileKey::decode_under(&self.scope, k)?;
        if key.profile_version != body.profile_version {
            return Err(MdCodecError::ValueMalformed(
                "profile body names another version than its key",
            )
            .into());
        }
        Ok(Some(body))
    }

    // the TikvTxn read's shape: this scope's own 0x1B range, paged and bounded by the shared page rule, read from the
    // committed rows as they stand now (a fresh snapshot)
    async fn node_windows_fresh(&mut self) -> Result<ScanPairs, MdError> {
        self.mem.pages.fetch_add(1, Ordering::SeqCst);
        // (S6.29-P4b) where the scan sits among the transaction's point reads
        let at = self.mem.read_log.lock().unwrap().len();
        self.mem.scan_at.lock().unwrap().push(at);
        let mut out = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let r = crate::bucket_admin::node_window_bounds(&self.scope, after.as_deref())?;
            let page: ScanPairs = self
                .mem
                .snapshot()
                .range(r.start..r.end)
                .take(usize::try_from(crate::authority::NODE_WINDOW_PAGE).unwrap())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            match crate::bucket_admin::window_page_into(page, &mut out)? {
                Some(next) => after = Some(next),
                None => return Ok(out),
            }
        }
    }
}

impl MetadataAuthority for Mem {
    type Txn<'a> = MemTxn<'a>;
    type Snapshot<'a> = ScopedSnapshot<NoSnap>;

    async fn read_snapshot(
        &self,
        _scope: &MetadataScope,
        _at: Option<nv_stx_metadata::authority::ReadTs>,
    ) -> Result<ScopedSnapshot<NoSnap>, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }

    async fn begin(&self, scope: &MetadataScope, opts: TxnOptions) -> Result<MemTxn<'_>, MdError> {
        opts.check()?;
        let n = self.begins.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        self.opened.lock().unwrap().push(opts);
        // (S4.19 T3 orchestration) the hook is taken out before it runs, so it may use the double freely
        let hook = {
            let mut h = self.on_begin.lock().unwrap();
            if h.as_ref().is_some_and(|(at, _)| *at == n) {
                h.take()
            } else {
                None
            }
        };
        if let Some((_, f)) = hook {
            f(self);
        }
        // (S4.2-B) a tenant target's LimitsAdmin transaction asks the real gate before every read and write, as
        // `TikvTxn` does, even on an ungated store; (S4.19 T3) so does every BudgetGrantAdmin transaction and (S4.2-C)
        // the System grant's; other scopes are gated only on a `Mem::gated` store
        // (S5.8 slice 2) and so does an IngressGroupsWrite transaction
        let gate = if self.gated
            || nv_stx_metadata::admin_audit::is_tenant_limits_admin(scope)
            || scope.purpose() == nv_stx_metadata::authority::ScopePurpose::BudgetGrantAdmin
            || nv_stx_metadata::admin_audit::is_system_role_binding_admin(scope)
            || scope.purpose() == nv_stx_metadata::authority::ScopePurpose::IngressGroupsWrite
            // (S3.6 slice 1a) and so does a TenantCreate transaction
            || scope.purpose() == nv_stx_metadata::authority::ScopePurpose::TenantCreate
            // (S85) and so does a BindingState transaction
            || scope.purpose() == nv_stx_metadata::authority::ScopePurpose::BindingState
            // (S3.6 slice 1b) and so does a NamespaceCreate transaction
            || scope.purpose() == nv_stx_metadata::authority::ScopePurpose::NamespaceCreate
            // (S4.18 T4-3a) and so does a RestoreStage transaction (its raw staged path is gated only there)
            || scope.purpose() == nv_stx_metadata::authority::ScopePurpose::RestoreStage
        {
            Some(nv_stx_metadata::scope_gate::ScopeGate::new(scope)?)
        } else {
            None
        };
        Ok(MemTxn {
            mem: self,
            scope: scope.clone(),
            writes: Vec::new(),
            start: crate::test_doubles::mem_tso(),
            gate,
            audit: None,
            staged: Vec::new(),
        })
    }

    async fn resolve(
        &self,
        _scope: &MetadataScope,
        _sel: &ObjectSelector,
    ) -> Result<VersionRecordView, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
}

/// A scope of namespace `ns` (tenant 1) for principal `who`: `BucketAdmin` of `op`, or `ObjectIo` for `None`.
pub(crate) fn scope(ns: u8, who: u8, op: Option<OperationCode>) -> MetadataScope {
    let tenant = TenantId::from_bytes([1; 16]).unwrap();
    MetadataScope::for_test(TestScopeParts {
        tenant,
        namespace: NamespaceId::from_bytes([ns; 16]).unwrap(),
        principal: PrincipalContext {
            principal: PrincipalId::from_bytes([who; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(tenant),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        namespace_epoch: NamespaceEpoch::new(2).unwrap(),
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        bucket_admin: op,
    })
}

pub(crate) fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

pub(crate) fn commit(c: u8) -> CommitId {
    CommitId::from_bytes([c; 16]).unwrap()
}

pub(crate) fn create<'a>(
    s: &'a MetadataScope,
    b: u8,
    name: &'a [u8],
    c: u8,
) -> CreateBucketRequest<'a> {
    CreateBucketRequest {
        scope: s,
        bucket: bucket(b),
        name,
        encryption_profile: BucketEncryptionProfileId::from_bytes([0x40; 16]).unwrap(),
        security_domain: SecurityDomainId::from_bytes([0x41; 16]).unwrap(),
        created_at_ns: 1_700_000_000_000_000_000,
        commit_id: commit(c),
        object_lock: None,
        metered: false,
    }
}

fn delete(s: &MetadataScope, b: u8, c: u8) -> DeleteBucketRequest<'_> {
    DeleteBucketRequest {
        scope: s,
        bucket: bucket(b),
        commit_id: commit(c),
    }
}

pub(crate) const A: u8 = 0x2A;
pub(crate) const B: u8 = 0x2B;
pub(crate) const OWNER: u8 = 6;
const OTHER: u8 = 9;

#[test]
fn create_bucket_writes_the_bucket_rows() {
    let mem = Mem::default();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s, 0x30, b"photos", 0x50))).unwrap();
    // PRESERVE: the name resolves to the bucket, owned by the creating principal
    let entry = mem
        .get::<BucketNameEntry>(
            &s,
            &BucketNameKey {
                name: b"photos".to_vec(),
            },
        )
        .unwrap();
    assert_eq!(catalog_bucket(&entry.record).unwrap(), bucket(0x30));
    assert_eq!(entry.record.owner_principal, vec![OWNER; 16]);
    assert_eq!(entry.record.generation, 1);
    let rec = mem
        .get::<BucketRecord>(
            &s,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.state, BucketState::Active as i32);
    assert_eq!(rec.record.name, b"photos".to_vec());
    assert_eq!(rec.record.owner_principal, vec![OWNER; 16]);
    assert_eq!(rec.record.bucket_policy_generation, 1);
    assert_eq!(rec.revision, 1);
    for stripe in 0..STRIPES {
        let st = mem
            .get::<PolicyStripe>(
                &s,
                &PolicyStripeKey {
                    scope: StripeScope::Bucket(bucket(0x30)),
                    stripe,
                },
            )
            .unwrap();
        assert_eq!(st.record.policy_generation, 1, "stripe {stripe}");
    }
    let doc = mem
        .get::<PolicyDocument>(
            &s,
            &BucketPolicyDocumentKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(doc.record.document, OWNER_ONLY_POLICY.to_vec());
    // the commit's marker carries the caller's CommitId
    let m = mem
        .get::<PublicationMarker>(
            &s,
            &PublicationMarkerKey::Standalone {
                commit: commit(0x50),
            },
        )
        .unwrap();
    assert_eq!(m.record.outcome, MarkerOutcome::Committed as i32);
    // 0x02 + 0x03 + (S4.10a) 0xC1 + 16 stripes + 0x06 + the marker, nothing else
    assert_eq!(mem.snapshot().len(), 21);
}

#[test]
fn create_bucket_refuses_a_taken_name_by_owner() {
    let mem = Mem::default();
    let mine = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&mine, 0x30, b"photos", 0x50))).unwrap();
    let before = mem.snapshot();
    // DENY: the caller's own bucket again, under a new bucket ID
    assert_eq!(
        code(block_on(create_bucket(
            &mem,
            &create(&mine, 0x31, b"photos", 0x51)
        ))),
        md::MD_BUCKET_OWNED
    );
    // DENY: another principal of the same namespace
    let theirs = scope(A, OTHER, Some(OP_CREATE_BUCKET));
    assert_eq!(
        code(block_on(create_bucket(
            &mem,
            &create(&theirs, 0x32, b"photos", 0x52)
        ))),
        md::MD_BUCKET_EXISTS
    );
    assert_eq!(mem.snapshot(), before, "a refused create wrote something");
    // PRESERVE pair: another name in the same namespace is free
    block_on(create_bucket(&mem, &create(&theirs, 0x33, b"videos", 0x53))).unwrap();
}

#[test]
fn create_bucket_names_are_per_namespace() {
    let mem = Mem::default();
    let a = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let b = scope(B, OTHER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&a, 0x30, b"photos", 0x50))).unwrap();
    // PRESERVE (SEAM-02 INV-DM-04): the same name in another namespace is another key and succeeds
    block_on(create_bucket(&mem, &create(&b, 0x31, b"photos", 0x51))).unwrap();
    let name = BucketNameKey {
        name: b"photos".to_vec(),
    };
    let in_a = mem.get::<BucketNameEntry>(&a, &name).unwrap().record;
    let in_b = mem.get::<BucketNameEntry>(&b, &name).unwrap().record;
    assert_eq!(catalog_bucket(&in_a).unwrap(), bucket(0x30));
    assert_eq!(catalog_bucket(&in_b).unwrap(), bucket(0x31));
}

#[test]
fn create_bucket_refuses_an_invalid_name_before_any_transaction() {
    let mem = Mem::default();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    for bad in [
        &b"ab"[..],
        b"Photos",
        b"-photos",
        b"pho..tos",
        b"192.168.0.1",
        &[b'a'; 64],
    ] {
        assert_eq!(
            code(block_on(create_bucket(&mem, &create(&s, 0x30, bad, 0x50)))),
            dm::DM_INVALID_NAME
        );
    }
    assert_eq!(mem.begins.load(Ordering::SeqCst), 0);
    assert!(mem.snapshot().is_empty());
    // PRESERVE pair: a valid name with dots and dashes
    block_on(create_bucket(&mem, &create(&s, 0x30, b"my.photo-s3", 0x50))).unwrap();
}

#[test]
fn concurrent_creates_of_one_name_commit_once() {
    let mem = Mem::default();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let (r1, r2) = (
        create(&s, 0x30, b"photos", 0x50),
        create(&s, 0x31, b"photos", 0x51),
    );
    // both stage against the same (absent) name before either commits
    let mut t1 = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    let mut t2 = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    let m1 = block_on(stage_create(&mut t1, &r1)).unwrap();
    let m2 = block_on(stage_create(&mut t2, &r2)).unwrap();
    block_on(t1.commit(Some(MarkerPut::standalone(m1).unwrap()))).unwrap();
    // DENY: the second commit's insert-if-absent name entry conflicts; it never overwrites the first
    assert_eq!(
        code(block_on(
            t2.commit(Some(MarkerPut::standalone(m2).unwrap()))
        )),
        md::MD_CONFLICT
    );
    let entry = mem
        .get::<BucketNameEntry>(
            &s,
            &BucketNameKey {
                name: b"photos".to_vec(),
            },
        )
        .unwrap();
    assert_eq!(catalog_bucket(&entry.record).unwrap(), bucket(0x30));
    assert!(
        mem.get::<BucketRecord>(
            &s,
            &BucketRecordKey {
                bucket: bucket(0x31)
            }
        )
        .is_none()
    );
}

/// (S4.19 metering-on follow-up) Stores bucket `b`'s UsageDelta `0x64` row of commit `[c; 16]` in namespace `ns`
/// (tenant 1), holding `delta`, as a metered growth writes it; read back through CP-019's own decoder.
pub(crate) fn plant_delta(mem: &Mem, ns: u8, b: u8, c: u8, delta: i64) {
    plant_delta_at(mem, ns, b, commit(c), delta);
}

/// [`plant_delta`] keyed by any CommitId (M32: a backlog past one read needs more than 256 distinct keys).
pub(crate) fn plant_delta_at(mem: &Mem, ns: u8, b: u8, c: CommitId, delta: i64) {
    use nv_stx_metadata::authority::UsageDeltaKey;
    use nv_stx_metadata::records::usage_delta::UsageDelta;
    let s = scope(ns, OWNER, None);
    let key = UsageDeltaKey {
        bucket: bucket(b),
        dimension: nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0,
        commit: c,
    }
    .encode(&s)
    .unwrap();
    let body = UsageDelta {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket(b).as_bytes().to_vec(),
        dimension: u32::from(nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0),
        commit_id: c.as_bytes().to_vec(),
        delta,
    };
    let mut bytes = Vec::new();
    body.encode_body(&mut bytes).unwrap();
    let header = ValueHeader {
        domain: UsageDelta::DOMAIN,
        family: UsageDelta::FAMILY,
        protection: ValueProtection::None,
        schema_id: <UsageDelta as Record>::SCHEMA_ID,
        schema_version: UsageDelta::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [ns; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let value = encode_value(&kh, &header, &bytes).unwrap();
    crate::authority::decode_record::<UsageDelta>(&key, &value).unwrap();
    mem.insert_value(key, value);
}

/// (S4.19 metering-on follow-up) The `delta` of every UsageDelta `0x64` row of bucket `b` in namespace `ns`, in key
/// order.
pub(crate) fn deltas_in(mem: &Mem, ns: u8, b: u8) -> Vec<i64> {
    use nv_stx_metadata::authority::ScopedRange;
    use nv_stx_metadata::records::usage_delta::UsageDelta;
    let r = ScopedRange::<UsageDelta>::bucket_deltas(&bucket(b))
        .bounds(&scope(ns, OWNER, None))
        .unwrap();
    mem.snapshot()
        .range(r.start..r.end)
        .map(|(k, v)| {
            crate::authority::decode_record::<UsageDelta>(k, v)
                .unwrap()
                .record
                .delta
        })
        .collect()
}

/// S4.19 metering-on follow-up (T5): DeleteBucket of an emptied, counted bucket folds its unfolded UsageDelta rows into
/// shard 0 and deletes them in the delete's own commit: no delta row is left behind and the bucket's usage (shards +
/// deltas) is unchanged, exactly 0 (60 + 40 counted, then freed on shard 3). DENY (isolation): another namespace's
/// delta rows of the same bucket ID are untouched.
#[test]
fn s419_t5_delete_bucket_folds_and_removes_its_delta_rows() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    let mut r = create(&c, 0x30, b"metered", 0x50);
    r.metered = true;
    block_on(create_bucket(&mem, &r)).unwrap();
    plant_delta(&mem, A, 0x30, 0x61, 60);
    plant_delta(&mem, A, 0x30, 0x62, 40);
    plant_delta(&mem, B, 0x30, 0x63, 7);
    // the two objects were deleted (metered): their frees landed on shard 3
    let shard = |s: u16| {
        UsageCounterShardKey::bucket(
            bucket(0x30),
            nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0,
            s,
        )
    };
    {
        let body = UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: bucket(0x30).as_bytes().to_vec(),
            dimension: u32::from(nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0),
            shard: 3,
            committed: -100,
            ..UsageCounterShard::default()
        };
        let key = shard(3).encode(&d).unwrap();
        let mut bytes = Vec::new();
        body.encode_body(&mut bytes).unwrap();
        let header = ValueHeader {
            domain: UsageCounterShard::DOMAIN,
            family: UsageCounterShard::FAMILY,
            protection: ValueProtection::None,
            schema_id: <UsageCounterShard as Record>::SCHEMA_ID,
            schema_version: 2,
            flags: 0,
            owner_tenant: [1; 16],
            owner_namespace: [A; 16],
            record_revision: 1,
            required_caps: Vec::new(),
            ext: Vec::new(),
        };
        let (kh, _) = validate_key(&key).unwrap();
        mem.insert_value(key, encode_value(&kh, &header, &bytes).unwrap());
    }
    block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60))).unwrap();
    assert_eq!(
        deltas_in(&mem, A, 0x30),
        Vec::<i64>::new(),
        "no delta row left"
    );
    let zero = mem.get::<UsageCounterShard>(&d, &shard(0)).unwrap().record;
    assert_eq!(
        (zero.committed, zero.coverage),
        (100, COVERAGE_SINCE_CREATE),
        "shard 0 carries the folded rows"
    );
    let three = mem.get::<UsageCounterShard>(&d, &shard(3)).unwrap().record;
    assert_eq!(
        zero.committed + three.committed,
        0,
        "the usage is unchanged"
    );
    assert_eq!(
        deltas_in(&mem, B, 0x30),
        vec![7],
        "another namespace's row untouched"
    );
}

#[test]
fn delete_bucket_frees_an_empty_bucket() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    // a head of ANOTHER bucket and of the same bucket ID in another namespace never block the delete
    mem.insert_raw(
        ObjectHeadKey {
            bucket: bucket(0x31),
            key: ObjectKey::from_wire_bytes(b"a").unwrap(),
        }
        .encode(&d)
        .unwrap(),
    );
    mem.insert_raw(
        ObjectHeadKey {
            bucket: bucket(0x30),
            key: ObjectKey::from_wire_bytes(b"a").unwrap(),
        }
        .encode(&scope(B, OWNER, None))
        .unwrap(),
    );
    block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60))).unwrap();
    // PRESERVE: the record is Deleting, its name entry is gone
    let rec = mem
        .get::<BucketRecord>(
            &d,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.state, BucketState::Deleting as i32);
    assert_eq!(rec.revision, 2);
    let name = BucketNameKey {
        name: b"photos".to_vec(),
    };
    assert!(mem.get::<BucketNameEntry>(&d, &name).is_none());
    assert!(
        mem.get::<PublicationMarker>(
            &d,
            &PublicationMarkerKey::Standalone {
                commit: commit(0x60)
            }
        )
        .is_some()
    );
    // DENY: a bucket already Deleting is not found again
    assert_eq!(
        code(block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x61)))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // PRESERVE: the freed name is creatable again, as a new bucket
    block_on(create_bucket(&mem, &create(&c, 0x32, b"photos", 0x62))).unwrap();
    let again = mem.get::<BucketNameEntry>(&c, &name).unwrap().record;
    assert_eq!(catalog_bucket(&again).unwrap(), bucket(0x32));
}

#[test]
fn delete_bucket_refuses_a_bucket_with_an_object_head() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    mem.insert_head(&d, bucket(0x30), b"cat.jpg", true);
    let before = mem.snapshot();
    // DENY: one live head is enough; nothing changes
    assert_eq!(
        code(block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60)))),
        md::MD_BUCKET_NOT_EMPTY
    );
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn delete_bucket_frees_a_bucket_whose_objects_were_all_deleted() {
    // the bed finding of PR2c: the pilot DELETE leaves an emptied head (no current, no null version); such a key holds
    // no object, so it never blocks DeleteBucket
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    mem.insert_head(&d, bucket(0x30), b"k1", false);
    // PRESERVE: deletable
    block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60))).unwrap();
    let rec = mem
        .get::<BucketRecord>(
            &d,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.state, BucketState::Deleting as i32);
    // DENY pair on the same shape: the same key live blocks it
    let mem = Mem::default();
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    mem.insert_head(&d, bucket(0x30), b"k1", true);
    assert_eq!(
        code(block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60)))),
        md::MD_BUCKET_NOT_EMPTY
    );
}

#[test]
fn delete_bucket_finds_a_live_head_behind_a_page_of_emptied_ones() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    // 300 emptied heads (more than one 256-row page) sort before the live "z"
    for i in 0..300u32 {
        mem.insert_head(&d, bucket(0x30), format!("a{i:04}").as_bytes(), false);
    }
    mem.insert_head(&d, bucket(0x30), b"z", true);
    let before = mem.snapshot();
    // DENY: the live head on the second page is found
    assert_eq!(
        code(block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60)))),
        md::MD_BUCKET_NOT_EMPTY
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: without it, the 300 emptied heads (two pages) do not block
    let mem = Mem::default();
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    for i in 0..300u32 {
        mem.insert_head(&d, bucket(0x30), format!("a{i:04}").as_bytes(), false);
    }
    mem.pages.store(0, Ordering::SeqCst);
    block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60))).unwrap();
    // one upload page, then two head pages
    assert_eq!(mem.pages.load(Ordering::SeqCst), 3);
}

#[test]
fn delete_bucket_probe_fails_closed_past_its_bound_and_on_a_malformed_head() {
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    // DENY (fail closed): more emptied heads than the 10,000-row bound reports content, never "empty"
    let mem = Mem::default();
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    for i in 0..10_001u32 {
        mem.insert_head(&d, bucket(0x30), format!("e{i:05}").as_bytes(), false);
    }
    assert_eq!(
        code(block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60)))),
        md::MD_BUCKET_NOT_EMPTY
    );
    // PRESERVE: exactly at the bound (10,000 emptied heads) the bucket is still deletable
    let mem = Mem::default();
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    for i in 0..10_000u32 {
        mem.insert_head(&d, bucket(0x30), format!("e{i:05}").as_bytes(), false);
    }
    block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60))).unwrap();
    // DENY: a head row CP-019's decoder refuses is an error, never "empty"
    let mem = Mem::default();
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    mem.insert_raw(
        ObjectHeadKey {
            bucket: bucket(0x30),
            key: ObjectKey::from_wire_bytes(b"bad").unwrap(),
        }
        .encode(&d)
        .unwrap(),
    );
    let got = code(block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60))));
    assert_ne!(got, md::MD_BUCKET_NOT_EMPTY);
    assert!(
        mem.get::<BucketRecord>(
            &d,
            &BucketRecordKey {
                bucket: bucket(0x30)
            }
        )
        .unwrap()
        .record
        .state
            == BucketState::Active as i32
    );
}

#[test]
fn content_bounds_refuses_a_resume_point_outside_the_bucket_range() {
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    let [heads, _] = bucket_content_ranges(&d, &bucket(0x30)).unwrap();
    // PRESERVE: a point inside resumes just after it
    let inside =
        content_bounds(&d, &bucket(0x30), ContentRange::Heads, Some(&heads.start)).unwrap();
    assert!(inside.start > heads.start && inside.end == heads.end);
    // DENY: another bucket's range and the range end itself
    let [other, _] = bucket_content_ranges(&d, &bucket(0x31)).unwrap();
    for bad in [other.start.as_slice(), heads.end.as_slice()] {
        assert_eq!(
            content_bounds(&d, &bucket(0x30), ContentRange::Heads, Some(bad))
                .unwrap_err()
                .code(),
            md::MD_KEY_MALFORMED
        );
    }
}

#[test]
fn delete_bucket_refuses_a_bucket_with_a_multipart_upload() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    mem.insert_raw(
        MultipartUploadKey {
            bucket: bucket(0x30),
            upload: UploadId::from_bytes([0x55; 16]).unwrap(),
        }
        .encode(&d)
        .unwrap(),
    );
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x60)))),
        md::MD_BUCKET_NOT_EMPTY
    );
    assert_eq!(mem.snapshot(), before);
}

/// q90 Q3 (XO ruling on review M2), two nodes: node X answered a one-sync PUT into the bucket after node B's barrier
/// passed, so X's committed window row lists the bucket while no object head exists yet. DENY: B's fenced
/// DeleteBucket refuses `MD_BUCKET_NOT_EMPTY` and writes nothing (the unfenced delete, today's path, frees the
/// bucket here and X's acknowledged PUT is lost). ALLOW: a row of X listing only another bucket, an absent row and
/// X's row in another namespace never block it.
#[test]
fn q90_delete_bucket_refuses_while_another_nodes_window_lists_the_bucket() {
    use nv_stx_metadata::authority::NodeWindowKey;
    use nv_stx_metadata::records::node_window::NodeWindow;
    use nv_stx_types::id::NodeId;
    let x = NodeId::from_bytes([0x58; 16]).unwrap();
    let absent = NodeId::from_bytes([0x59; 16]).unwrap();
    let put_row = |s: &MetadataScope, b: u8| {
        let key = NodeWindowKey { node: x }.encode(s).unwrap();
        let row = NodeWindow {
            node: x.as_bytes().to_vec(),
            s: 200,
            mark: 150,
            buckets: vec![vec![b; 16]],
            epoch: 1,
            seen: 0,
            features: 0,
        };
        let owner = nv_stx_types::NamespaceScope {
            tenant: s.tenant_id().unwrap(),
            namespace: s.namespace_id().unwrap(),
        };
        let bytes = crate::record_value::encode_owned(&owner, &key, &row).unwrap();
        (key, bytes)
    };
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let (k, v) = put_row(&d, 0x30);
    mem.rows.lock().unwrap().insert(k.clone(), v);
    let before = mem.snapshot();
    // DENY: X lists the bucket; nothing changes
    assert_eq!(
        code(block_on(delete_bucket_fenced(
            &mem,
            &delete(&d, 0x30, 0x60),
            &[absent, x],
            None
        ))),
        md::MD_BUCKET_NOT_EMPTY
    );
    assert_eq!(mem.snapshot(), before);
    // ALLOW: X's row in another namespace lists the same bucket ID, and X's row here lists only another bucket
    let (kb, vb) = put_row(&scope(B, OWNER, None), 0x30);
    mem.rows.lock().unwrap().insert(kb, vb);
    let (k2, v2) = put_row(&d, 0x31);
    mem.rows.lock().unwrap().insert(k2, v2);
    block_on(delete_bucket_fenced(
        &mem,
        &delete(&d, 0x30, 0x61),
        &[absent, x],
        None,
    ))
    .unwrap();
    let rec = mem
        .get::<BucketRecord>(
            &d,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.state, BucketState::Deleting as i32);
}

/// A NodeWindow row of `node` in `s`'s namespace listing `buckets`, as CP-019 stores it.
fn window_row(
    s: &MetadataScope,
    node: nv_stx_types::id::NodeId,
    buckets: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    use nv_stx_metadata::authority::NodeWindowKey;
    use nv_stx_metadata::records::node_window::NodeWindow;
    let key = NodeWindowKey { node }.encode(s).unwrap();
    let row = NodeWindow {
        node: node.as_bytes().to_vec(),
        s: 200,
        mark: 150,
        buckets: buckets.iter().map(|b| vec![*b; 16]).collect(),
        epoch: 1,
        seen: 0,
        features: 0,
    };
    let owner = nv_stx_types::NamespaceScope {
        tenant: s.tenant_id().unwrap(),
        namespace: s.namespace_id().unwrap(),
    };
    let bytes = crate::record_value::encode_owned(&owner, &key, &row).unwrap();
    (key, bytes)
}

/// S6.23 J1b (membership-independent), nodes `me` (deleting) and J, a joiner the bed's holders do not name, so it is
/// never in `others`. DENY: J's row lists the bucket: the fenced DeleteBucket with `own = me` refuses
/// `MD_BUCKET_NOT_EMPTY` and writes nothing (with no `own`, today's `others`-only fence, it would delete the bucket under
/// J's answered PUT). ALLOW: after J's row drains (lists another bucket only), the same DeleteBucket commits `Deleting`;
/// this node's own row listing the bucket never blocks it (its own pending PUTs are its local gate's). The scan reads the
/// rows as committed now, not at the transaction's start: a row frozen out of the start view still refuses.
#[test]
fn s623_j1b_delete_bucket_scans_every_window_row_but_its_own() {
    use nv_stx_types::id::NodeId;
    let me = NodeId::from_bytes([0x4D; 16]).unwrap();
    let j = NodeId::from_bytes([0x4A; 16]).unwrap();
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    // this node's own row lists the bucket: never a refusal by itself
    let (km, vm) = window_row(&d, me, &[0x30]);
    mem.rows.lock().unwrap().insert(km, vm);
    // the start view is frozen BEFORE J's listing commits; the J1b scan must still see it (a fresh read)
    mem.freeze();
    let (kj, vj) = window_row(&d, j, &[0x30]);
    mem.rows.lock().unwrap().insert(kj.clone(), vj);
    let before = mem.snapshot();
    // DENY: J lists the bucket
    assert_eq!(
        code(block_on(delete_bucket_fenced(
            &mem,
            &delete(&d, 0x30, 0x60),
            &[],
            Some(me)
        ))),
        md::MD_BUCKET_NOT_EMPTY
    );
    assert_eq!(mem.snapshot(), before, "a refused delete wrote something");
    mem.thaw();
    // the oracle of the refusal: without the scan (no `own`) the same request would have deleted the bucket
    let probe = Mem::default();
    *probe.rows.lock().unwrap() = mem.snapshot();
    block_on(delete_bucket_fenced(
        &probe,
        &delete(&d, 0x30, 0x62),
        &[],
        None,
    ))
    .unwrap();
    // ALLOW: J's row drains (another bucket only); this node's own row still lists the bucket
    let (kj, vj) = window_row(&d, j, &[0x31]);
    mem.rows.lock().unwrap().insert(kj, vj);
    block_on(delete_bucket_fenced(
        &mem,
        &delete(&d, 0x30, 0x61),
        &[],
        Some(me),
    ))
    .unwrap();
    let rec = mem
        .get::<BucketRecord>(
            &d,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.state, BucketState::Deleting as i32);
}

/// S6.29-P4b: `members` as the stored ClusterMembership `0x22` record of `mem` (the codec's own bytes).
fn put_membership(mem: &Mem, members: Vec<nv_stx_metadata::records::cluster_membership::Member>) {
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, cluster_membership_key, encode_cluster_membership,
    };
    let key = cluster_membership_key().unwrap();
    let rec = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members,
    };
    let bytes = encode_cluster_membership(&key, &rec, 1).unwrap();
    mem.insert_value(key, bytes);
}

/// S6.29-P4b: a valid member entry of `node` in state `s` (declared entries carry no generation, running ones do).
fn member(
    node: nv_stx_types::id::NodeId,
    s: nv_stx_metadata::records::cluster_membership::MemberState,
) -> nv_stx_metadata::records::cluster_membership::Member {
    let running = !s.declared();
    nv_stx_metadata::records::cluster_membership::Member {
        node: node.as_bytes().to_vec(),
        state: s as i32,
        instance_generation: u64::from(running),
        protocol: u32::from(running),
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    }
}

/// S6.29-P4b DENY/ALLOW (rulings 1 and 2, membership off): on a multi-holder product node `me`, another node X's row
/// lists the bucket and there is no ClusterMembership record, so X counts as live: the member-fenced DeleteBucket is
/// refused `MD_AUTHORITY_UNAVAILABLE` (retryable 503, never 404 and never the non-retryable BucketNotEmpty) and writes
/// nothing. ALLOW: once X's row settles (lists another bucket only), the same DeleteBucket commits `Deleting`; this
/// node's own listing never blocks it. Oracle: the unfenced `delete_bucket` over the same rows deletes the bucket.
#[test]
fn p4b_product_delete_bucket_refuses_retryably_while_a_live_nodes_row_lists_the_bucket() {
    use nv_stx_types::id::NodeId;
    let me = NodeId::from_bytes([0x4D; 16]).unwrap();
    let x = NodeId::from_bytes([0x58; 16]).unwrap();
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let (km, vm) = window_row(&d, me, &[0x30]);
    mem.insert_value(km, vm);
    let (kx, vx) = window_row(&d, x, &[0x30]);
    mem.insert_value(kx, vx);
    let before = mem.snapshot();
    let e = block_on(delete_bucket_member_fenced(
        &mem,
        &delete(&d, 0x30, 0x60),
        me,
    ))
    .unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(mem.snapshot(), before, "a refused delete wrote something");
    let probe = Mem::default();
    *probe.rows.lock().unwrap() = mem.snapshot();
    block_on(delete_bucket(&probe, &delete(&d, 0x30, 0x62))).unwrap();
    // ALLOW: X's row settled; this node's own row still lists the bucket
    let (kx, vx) = window_row(&d, x, &[0x31]);
    mem.insert_value(kx, vx);
    block_on(delete_bucket_member_fenced(
        &mem,
        &delete(&d, 0x30, 0x61),
        me,
    ))
    .unwrap();
    let rec = mem
        .get::<BucketRecord>(
            &d,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.state, BucketState::Deleting as i32);
}

/// S6.29-P4b ruling 2: with a ClusterMembership record, X's row listing the bucket is ignored (ALLOW: Deleting) only
/// when X's entry is Fenced, Removed, Drained or Declared-api, the set `membership::activate` lets pass; it refuses
/// (DENY: `MD_AUTHORITY_UNAVAILABLE`, nothing written) when X is Joining, Active, Draining or Declared-seeded (a
/// may-hold-ack member, live or with a stale lease: the record alone decides, fail closed), and when the record does
/// not name X at all.
#[test]
fn p4b_only_rows_of_members_that_hold_no_ack_are_ignored() {
    use nv_stx_metadata::records::cluster_membership::MemberState;
    use nv_stx_types::id::NodeId;
    let me = NodeId::from_bytes([0x4D; 16]).unwrap();
    let x = NodeId::from_bytes([0x58; 16]).unwrap();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    let cases: Vec<(Option<MemberState>, bool)> = vec![
        (Some(MemberState::Fenced), true),
        (Some(MemberState::Removed), true),
        (Some(MemberState::Drained), true),
        (Some(MemberState::DeclaredApi), true),
        (Some(MemberState::Joining), false),
        (Some(MemberState::Active), false),
        (Some(MemberState::Draining), false),
        (Some(MemberState::DeclaredSeeded), false),
        (None, false),
    ];
    for (state, allowed) in cases {
        let mem = Mem::default();
        block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
        let mut members = vec![member(me, MemberState::Active)];
        if let Some(s) = state {
            members.push(member(x, s));
        }
        put_membership(&mem, members);
        let (kx, vx) = window_row(&d, x, &[0x30]);
        mem.insert_value(kx, vx);
        let before = mem.snapshot();
        let out = block_on(delete_bucket_member_fenced(
            &mem,
            &delete(&d, 0x30, 0x60),
            me,
        ));
        if allowed {
            out.unwrap_or_else(|e| panic!("{state:?}: {}", e.code()));
            let rec = mem
                .get::<BucketRecord>(
                    &d,
                    &BucketRecordKey {
                        bucket: bucket(0x30),
                    },
                )
                .unwrap();
            assert_eq!(rec.record.state, BucketState::Deleting as i32, "{state:?}");
        } else {
            assert_eq!(code(out), md::MD_AUTHORITY_UNAVAILABLE, "{state:?}");
            assert_eq!(mem.snapshot(), before, "{state:?}: wrote something");
        }
    }
}

/// S6.29-P4b ruling 2 (the 0x22 read is in the fence's transaction): one transaction begins; its point reads are the
/// bucket record LOCKED, then the ClusterMembership `0x22` record LOCKED (never a cached view: a release or rejoin
/// serialises on it), and the fresh NodeWindow scan runs after both; then the delete's own reads. A membership record
/// that does not decode refuses (never "no record"), and nothing is written.
#[test]
fn p4b_the_membership_point_read_sits_inside_the_fence_transaction() {
    use nv_stx_metadata::records::cluster_membership::cluster_membership_key;
    use nv_stx_types::id::NodeId;
    let me = NodeId::from_bytes([0x4D; 16]).unwrap();
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let begins = mem.begins();
    let log_from = mem.read_log().len();
    block_on(delete_bucket_member_fenced(
        &mem,
        &delete(&d, 0x30, 0x60),
        me,
    ))
    .unwrap();
    assert_eq!(mem.begins(), begins + 1, "one transaction");
    let log = mem.read_log();
    let ours = log.get(log_from..).unwrap();
    let record_key = BucketRecordKey {
        bucket: bucket(0x30),
    }
    .encode(&d)
    .unwrap();
    assert_eq!(
        ours.first(),
        Some(&(record_key, true)),
        "the bucket record locked first"
    );
    assert_eq!(
        ours.get(1),
        Some(&(cluster_membership_key().unwrap(), true)),
        "then the 0x22 record, locked, in the same transaction"
    );
    assert_eq!(
        mem.scan_at.lock().unwrap().last(),
        Some(&(log_from + 2)),
        "the fresh scan after both locks"
    );
    // a record that does not decode is a refusal, never read as "membership off"
    let mem = Mem::default();
    block_on(create_bucket(&mem, &create(&c, 0x31, b"photos", 0x50))).unwrap();
    mem.insert_value(cluster_membership_key().unwrap(), vec![1, 2, 3]);
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(delete_bucket_member_fenced(
            &mem,
            &delete(&d, 0x31, 0x61),
            me,
        ))),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(mem.snapshot(), before);
}

/// S6.23 J1b: the scan is bounded. DENY: more than `NODE_WINDOW_MAX` rows in the namespace is `MD_BOUND_EXCEEDED`
/// (never a short scan taken as the whole namespace) and nothing is written. ALLOW: exactly `NODE_WINDOW_MAX` rows, none
/// listing the bucket, pass (a full page continues to the next).
#[test]
fn s623_j1b_the_window_scan_is_bounded_and_never_short() {
    use crate::authority::NODE_WINDOW_MAX;
    use nv_stx_types::id::NodeId;
    let me = NodeId::from_bytes([0x4D; 16]).unwrap();
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let node = |i: usize| {
        let mut id = [0x01u8; 16];
        id[0] = u8::try_from(i >> 8).unwrap().wrapping_add(1);
        id[1] = u8::try_from(i & 0xFF).unwrap();
        NodeId::from_bytes(id).unwrap()
    };
    for i in 0..NODE_WINDOW_MAX {
        let (k, v) = window_row(&d, node(i), &[0x31]);
        mem.rows.lock().unwrap().insert(k, v);
    }
    // the last row lists the bucket: a scan that stopped short would miss it
    let (k, v) = window_row(&d, node(NODE_WINDOW_MAX - 1), &[0x30]);
    mem.rows.lock().unwrap().insert(k, v);
    assert_eq!(
        code(block_on(delete_bucket_fenced(
            &mem,
            &delete(&d, 0x30, 0x60),
            &[],
            Some(me)
        ))),
        md::MD_BUCKET_NOT_EMPTY
    );
    let (k, v) = window_row(&d, node(NODE_WINDOW_MAX - 1), &[0x31]);
    mem.rows.lock().unwrap().insert(k, v);
    let (k, v) = window_row(&d, node(NODE_WINDOW_MAX), &[0x31]);
    mem.rows.lock().unwrap().insert(k.clone(), v);
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(delete_bucket_fenced(
            &mem,
            &delete(&d, 0x30, 0x61),
            &[],
            Some(me)
        ))),
        md::MD_BOUND_EXCEEDED
    );
    assert_eq!(mem.snapshot(), before);
    mem.rows.lock().unwrap().remove(&k);
    block_on(delete_bucket_fenced(
        &mem,
        &delete(&d, 0x30, 0x62),
        &[],
        Some(me),
    ))
    .unwrap();
}

#[test]
fn delete_bucket_never_reaches_another_namespace() {
    let mem = Mem::default();
    let owner_create = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(
        &mem,
        &create(&owner_create, 0x30, b"photos", 0x50),
    ))
    .unwrap();
    let before = mem.snapshot();
    // DENY: namespace B names A's bucket ID; its keys derive from B, so the bucket is concealed as absent
    let foreign = scope(B, OWNER, Some(OP_DELETE_BUCKET));
    assert_eq!(
        code(block_on(delete_bucket(&mem, &delete(&foreign, 0x30, 0x60)))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // the same answer as a bucket ID that exists nowhere
    assert_eq!(
        code(block_on(delete_bucket(&mem, &delete(&foreign, 0x3F, 0x61)))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before, "A's bucket was touched");
    // PRESERVE pair: A's own scope deletes it
    let owner_delete = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(delete_bucket(&mem, &delete(&owner_delete, 0x30, 0x62))).unwrap();
}

#[test]
fn bucket_admin_refuses_a_scope_of_another_purpose_or_operation() {
    let mem = Mem::default();
    let object_io = scope(A, OWNER, None);
    let put_object = scope(A, OWNER, Some(OperationCode(20)));
    let create_scope = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let delete_scope = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    // DENY: create under ObjectIo, a BucketAdmin scope of PutObject, and the delete operation's scope
    for s in [&object_io, &put_object, &delete_scope] {
        assert_eq!(
            code(block_on(create_bucket(
                &mem,
                &create(s, 0x30, b"photos", 0x50)
            ))),
            md::MD_SCOPE_VIOLATION
        );
    }
    // DENY: delete under ObjectIo, PutObject, and the create operation's scope
    for s in [&object_io, &put_object, &create_scope] {
        assert_eq!(
            code(block_on(delete_bucket(&mem, &delete(s, 0x30, 0x60)))),
            md::MD_SCOPE_VIOLATION
        );
    }
    // nothing began, nothing was written
    assert_eq!(mem.begins.load(Ordering::SeqCst), 0);
    assert!(mem.snapshot().is_empty());
    // PRESERVE pair: each operation's own scope runs
    block_on(create_bucket(
        &mem,
        &create(&create_scope, 0x30, b"photos", 0x50),
    ))
    .unwrap();
    block_on(delete_bucket(&mem, &delete(&delete_scope, 0x30, 0x60))).unwrap();
    assert_eq!(mem.begins.load(Ordering::SeqCst), 2);
}

fn policy<'a>(s: &'a MetadataScope, b: u8, doc: &'a [u8], c: u8) -> PutBucketPolicyRequest<'a> {
    PutBucketPolicyRequest {
        scope: s,
        bucket: bucket(b),
        document: doc,
        commit_id: commit(c),
    }
}

/// WP-D0-17 PR-2: a policy write replaces the document and advances the record's generation and every stripe together
/// (the BucketPolicy guard moves, so decisions bound to the old document are refused); DeleteBucketPolicy writes the
/// owner-only document.
#[test]
fn put_bucket_policy_replaces_the_document_and_advances_the_generation() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let put = scope(A, OWNER, Some(OP_PUT_BUCKET_POLICY));
    let doc = br#"{"version":"nv-stx-bucket-policy/1","statements":[]} "#;
    block_on(put_bucket_policy(&mem, &policy(&put, 0x30, doc, 0x60))).unwrap();
    let rec = mem
        .get::<BucketRecord>(
            &put,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.bucket_policy_generation, 2);
    assert_eq!(rec.record.state, BucketState::Active as i32);
    for stripe in 0..STRIPES {
        let s = mem
            .get::<PolicyStripe>(
                &put,
                &PolicyStripeKey {
                    scope: StripeScope::Bucket(bucket(0x30)),
                    stripe,
                },
            )
            .unwrap();
        assert_eq!(s.record.policy_generation, 2, "stripe {stripe}");
    }
    let stored = mem
        .get::<PolicyDocument>(
            &put,
            &BucketPolicyDocumentKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(stored.record.document, doc.to_vec());
    // DeleteBucketPolicy: the owner-only document, generation 3
    let del = scope(A, OWNER, Some(OP_DELETE_BUCKET_POLICY));
    block_on(put_bucket_policy(
        &mem,
        &policy(&del, 0x30, OWNER_ONLY_POLICY, 0x61),
    ))
    .unwrap();
    let stored = mem
        .get::<PolicyDocument>(
            &del,
            &BucketPolicyDocumentKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(stored.record.document, OWNER_ONLY_POLICY.to_vec());
    let rec = mem
        .get::<BucketRecord>(
            &del,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.bucket_policy_generation, 3);
}

/// DENY: another namespace's scope never reaches the bucket (concealed as absent, nothing written); a scope of another
/// operation, an empty or oversized document, and a bucket no longer Active are refused. PRESERVE: the owner's scope.
#[test]
fn put_bucket_policy_never_reaches_another_namespace_or_scope() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let before = mem.snapshot();
    let doc = OWNER_ONLY_POLICY;
    let foreign = scope(B, OWNER, Some(OP_PUT_BUCKET_POLICY));
    assert_eq!(
        code(block_on(put_bucket_policy(
            &mem,
            &policy(&foreign, 0x30, doc, 0x60)
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    for s in [
        scope(A, OWNER, None),
        scope(A, OWNER, Some(OP_DELETE_BUCKET)),
        scope(A, OWNER, Some(OP_CREATE_BUCKET)),
    ] {
        assert_eq!(
            code(block_on(put_bucket_policy(
                &mem,
                &policy(&s, 0x30, doc, 0x61)
            ))),
            md::MD_SCOPE_VIOLATION
        );
    }
    let put = scope(A, OWNER, Some(OP_PUT_BUCKET_POLICY));
    let big = vec![b' '; MAX_POLICY_DOCUMENT + 1];
    for d in [&b""[..], big.as_slice()] {
        assert_eq!(
            code(block_on(put_bucket_policy(
                &mem,
                &policy(&put, 0x30, d, 0x62)
            ))),
            md::MD_BOUND_EXCEEDED
        );
    }
    assert_eq!(mem.snapshot(), before, "a refused write touched the store");
    block_on(put_bucket_policy(&mem, &policy(&put, 0x30, doc, 0x63))).unwrap();
    // a Deleting bucket's policy is not found
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x64))).unwrap();
    assert_eq!(
        code(block_on(put_bucket_policy(
            &mem,
            &policy(&put, 0x30, doc, 0x65)
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
}

fn versioning<'a>(
    s: &'a MetadataScope,
    b: u8,
    to: Versioning,
    c: u8,
) -> PutBucketVersioningRequest<'a> {
    PutBucketVersioningRequest {
        scope: s,
        bucket: bucket(b),
        to,
        commit_id: commit(c),
    }
}

fn versioning_of(mem: &Mem, s: &MetadataScope, b: u8) -> i32 {
    mem.get::<BucketRecord>(s, &BucketRecordKey { bucket: bucket(b) })
        .unwrap()
        .record
        .versioning
}

/// S4.6 slice 1 PRESERVE: the admitted state is stored in the record, and the provider sees the record's state read for
/// update as `from` (Unversioned on a new bucket, then the state the last write stored).
#[test]
fn put_bucket_versioning_stores_the_state_the_provider_admitted() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let put = scope(A, OWNER, Some(OP_PUT_BUCKET_VERSIONING));
    let seen = std::sync::Mutex::new(Vec::new());
    let admit = |from, to, locked: bool| {
        assert!(!locked, "a plain bucket is not lock-enabled");
        seen.lock().unwrap().push((from, to));
        Ok(())
    };
    block_on(put_bucket_versioning(
        &mem,
        &versioning(&put, 0x30, Versioning::Enabled, 0x60),
        &admit,
    ))
    .unwrap();
    assert_eq!(versioning_of(&mem, &put, 0x30), Versioning::Enabled as i32);
    block_on(put_bucket_versioning(
        &mem,
        &versioning(&put, 0x30, Versioning::Suspended, 0x61),
        &admit,
    ))
    .unwrap();
    assert_eq!(
        versioning_of(&mem, &put, 0x30),
        Versioning::Suspended as i32
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (Versioning::Unversioned, Versioning::Enabled),
            (Versioning::Enabled, Versioning::Suspended)
        ]
    );
    // S4.6 slice 2 (the F5 race): each change advanced the policy generation and all S stripes with it (1 → 3), so a
    // DELETE decided at an older snapshot finds its key's stripe newer and conflicts
    let rec = mem
        .get::<BucketRecord>(
            &put,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap();
    assert_eq!(rec.record.bucket_policy_generation, 3);
    for stripe in 0..STRIPES {
        let s = mem
            .get::<PolicyStripe>(
                &put,
                &PolicyStripeKey {
                    scope: StripeScope::Bucket(bucket(0x30)),
                    stripe,
                },
            )
            .unwrap();
        assert_eq!(s.record.policy_generation, 3, "stripe {stripe}");
    }
}

/// S4.6 slice 1 DENY: the provider's refusal is the answer and nothing is written; another namespace's scope is concealed
/// as absent; a scope of another operation and a state other than Enabled or Suspended are refused before anything is
/// read (the provider is never asked); a bucket no longer Active is not found. PRESERVE: the owner's scope, after.
#[test]
fn put_bucket_versioning_writes_nothing_the_provider_or_the_scope_refuses() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let before = mem.snapshot();
    let put = scope(A, OWNER, Some(OP_PUT_BUCKET_VERSIONING));
    let refuse_all = |_, _, _| Err(refuse(err::ERR_UNSUPPORTED));
    assert_eq!(
        code(block_on(put_bucket_versioning(
            &mem,
            &versioning(&put, 0x30, Versioning::Enabled, 0x60),
            &refuse_all,
        ))),
        err::ERR_UNSUPPORTED
    );
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let counting = |_, _, _| {
        asked.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let foreign = scope(B, OWNER, Some(OP_PUT_BUCKET_VERSIONING));
    assert_eq!(
        code(block_on(put_bucket_versioning(
            &mem,
            &versioning(&foreign, 0x30, Versioning::Enabled, 0x61),
            &counting,
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    for s in [
        scope(A, OWNER, None),
        scope(A, OWNER, Some(OP_PUT_BUCKET_POLICY)),
        scope(A, OWNER, Some(OP_DELETE_BUCKET)),
    ] {
        assert_eq!(
            code(block_on(put_bucket_versioning(
                &mem,
                &versioning(&s, 0x30, Versioning::Enabled, 0x62),
                &counting,
            ))),
            md::MD_SCOPE_VIOLATION
        );
    }
    for to in [Versioning::Unversioned, Versioning::Unspecified] {
        assert_eq!(
            code(block_on(put_bucket_versioning(
                &mem,
                &versioning(&put, 0x30, to, 0x63),
                &counting,
            ))),
            md::MD_BOUND_EXCEEDED
        );
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0, "the provider was asked");
    assert_eq!(mem.snapshot(), before, "a refused write touched the store");
    block_on(put_bucket_versioning(
        &mem,
        &versioning(&put, 0x30, Versioning::Enabled, 0x64),
        &counting,
    ))
    .unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(delete_bucket(&mem, &delete(&d, 0x30, 0x65))).unwrap();
    assert_eq!(
        code(block_on(put_bucket_versioning(
            &mem,
            &versioning(&put, 0x30, Versioning::Suspended, 0x66),
            &counting,
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
}

const RELEASE: [u8; 32] = [0xD1; 32];

fn grant_id(g: u8) -> DestinationGrantId {
    DestinationGrantId::from_bytes([g; 16]).unwrap()
}

fn new_grant(s: &MetadataScope, b: u8, g: u8, c: u8) -> CreateDestinationGrantRequest<'_> {
    CreateDestinationGrantRequest {
        scope: s,
        bucket: bucket(b),
        grant: grant_id(g),
        release_digest: RELEASE,
        allow_delete: false,
        created_ms: 1_000,
        commit_id: commit(c),
        source_bucket: None,
        grantee: None,
    }
}

/// (S3.9 1b) Stores `p`'s principal mirror in namespace `ns` (tenant 1), membership `active`, as CP-019 stores one.
fn plant_mirror(mem: &Mem, ns: u8, p: u8, active: bool) {
    let principal = PrincipalId::from_bytes([p; 16]).unwrap();
    let key = PrincipalMirrorKey { principal }
        .encode(&scope(ns, OWNER, None))
        .unwrap();
    let row = PrincipalMirror::new(
        &principal,
        1,
        PrincipalKind::LocalUser,
        PrincipalHome::Tenant(TenantId::from_bytes([1; 16]).unwrap()),
        active,
    );
    let mut body = Vec::new();
    row.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: PrincipalMirror::DOMAIN,
        family: PrincipalMirror::FAMILY,
        protection: ValueProtection::None,
        schema_id: <PrincipalMirror as Record>::SCHEMA_ID,
        schema_version: PrincipalMirror::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [ns; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &body).unwrap());
}

/// S3.9 1b (nv-stx5 conditions 1-3, nv-stx7's pairing and live grantee), on a store running the real `ScopeGate`.
/// ALLOW: the owner of bucket `photos` issues a grant naming source bucket `src` of the same namespace and grantee P,
/// an Active member: the row stores the 16-byte IDs (never names) in fields 14 and 15, and covers an output read from
/// `src` only; a same-bucket source needs no grantee; a grant naming neither is main's (fields empty). DENY, each with
/// nothing written: a source bucket of another namespace (`ERR_CONCEALED_NOT_FOUND`, never stored), an unknown source
/// bucket (the same answer), another source bucket with no grantee (`MD_VALUE_MALFORMED`), an inactive grantee, a
/// grantee who is a member of another namespace only, and an unknown grantee (all `ERR_CONCEALED_NOT_FOUND`).
#[test]
fn a_destination_grant_names_its_source_bucket_and_grantee_by_id() {
    const P: u8 = 0x50;
    const INACTIVE: u8 = 0x51;
    const FOREIGN: u8 = 0x52;
    let mem = Mem::gated();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    block_on(create_bucket(&mem, &create(&c, 0x31, b"src", 0x51))).unwrap();
    let cb = scope(B, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&cb, 0x32, b"theirs", 0x52))).unwrap();
    plant_mirror(&mem, A, P, true);
    plant_mirror(&mem, A, INACTIVE, false);
    plant_mirror(&mem, B, FOREIGN, true);
    let cg = scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    let principal = |p: u8| PrincipalId::from_bytes([p; 16]).unwrap();
    let with = |g: u8, c: u8, source: Option<u8>, grantee: Option<u8>| {
        let mut r = new_grant(&cg, 0x30, g, c);
        r.source_bucket = source.map(bucket);
        r.grantee = grantee.map(principal);
        r
    };
    // DENY: each refusal writes nothing
    let before = mem.snapshot();
    for (what, req, want) in [
        (
            "a source bucket of another namespace",
            with(0xE1, 0x71, Some(0x32), Some(P)),
            err::ERR_CONCEALED_NOT_FOUND,
        ),
        (
            "an unknown source bucket",
            with(0xE2, 0x72, Some(0x39), Some(P)),
            err::ERR_CONCEALED_NOT_FOUND,
        ),
        (
            "another source bucket with no grantee",
            with(0xE3, 0x73, Some(0x31), None),
            md::MD_VALUE_MALFORMED,
        ),
        (
            "an inactive grantee",
            with(0xE4, 0x74, Some(0x31), Some(INACTIVE)),
            err::ERR_CONCEALED_NOT_FOUND,
        ),
        (
            "a grantee of another namespace only",
            with(0xE5, 0x75, Some(0x31), Some(FOREIGN)),
            err::ERR_CONCEALED_NOT_FOUND,
        ),
        (
            "an unknown grantee",
            with(0xE6, 0x76, Some(0x31), Some(0x5F)),
            err::ERR_CONCEALED_NOT_FOUND,
        ),
    ] {
        assert_eq!(
            code(block_on(create_destination_grant(&mem, &req))),
            want,
            "{what}"
        );
        assert_eq!(mem.snapshot(), before, "{what}: nothing written");
    }
    // ALLOW: the cross-bucket grant stores both IDs
    block_on(create_destination_grant(
        &mem,
        &with(0xD8, 0x60, Some(0x31), Some(P)),
    ))
    .unwrap();
    let g = grant_of(&mem, &cg, 0xD8).expect("the grant row");
    assert_eq!(
        g.source_bucket,
        vec![0x31; 16],
        "the source's ID, not its name"
    );
    assert_eq!(g.grantee, vec![P; 16]);
    assert_eq!(
        g.covers_from(&[0x30; 16], &[0x31; 16], &RELEASE, 2_000),
        Ok(())
    );
    assert_eq!(
        g.covers_from(&[0x30; 16], &[0x30; 16], &RELEASE, 2_000),
        Err(GrantDenied::SourceBucket)
    );
    // ALLOW: a same-bucket source needs no grantee; a grant naming neither is main's
    block_on(create_destination_grant(
        &mem,
        &with(0xD9, 0x61, Some(0x30), None),
    ))
    .unwrap();
    let same = grant_of(&mem, &cg, 0xD9).expect("the same-bucket row");
    assert_eq!(
        (same.source_bucket, same.grantee),
        (vec![0x30; 16], Vec::new())
    );
    block_on(create_destination_grant(
        &mem,
        &with(0xDA, 0x62, None, None),
    ))
    .unwrap();
    let plain = grant_of(&mem, &cg, 0xDA).expect("the plain row");
    assert!(plain.source_bucket.is_empty() && plain.grantee.is_empty());
    // write-once: a revoke keeps both fields as created
    let rv = scope(A, OWNER, Some(OP_REVOKE_DESTINATION_GRANT));
    block_on(revoke_destination_grant(
        &mem,
        &revoke(&rv, 0x30, 0xD8, 0x63),
    ))
    .unwrap();
    let r = grant_of(&mem, &rv, 0xD8).expect("the revoked row");
    assert_eq!((r.source_bucket, r.grantee), (vec![0x31; 16], vec![P; 16]));
}

fn revoke(s: &MetadataScope, b: u8, g: u8, c: u8) -> RevokeDestinationGrantRequest<'_> {
    RevokeDestinationGrantRequest {
        scope: s,
        bucket: bucket(b),
        grant: grant_id(g),
        now_ms: 5_000,
        commit_id: commit(c),
    }
}

fn grant_of(mem: &Mem, s: &MetadataScope, g: u8) -> Option<DestinationGrant> {
    mem.get::<DestinationGrant>(s, &DestinationGrantKey { grant: grant_id(g) })
        .map(|v| v.record)
}

/// WP-D2-05 task 2 PR-2 ALLOW: the owner's create writes one `Active` grant of the context's bucket, granted by the
/// scope's principal at generation 1, which decodes through CP-019's reader and covers the release's output into that
/// bucket; its revoke stores `Revoked` at generation 2 with `revoked_ms` set, and the grant then covers nothing
/// (`GrantDenied::Revoked`). A second revoke is `Ok(None)` and writes nothing (idempotent).
#[test]
fn a_destination_grant_is_created_covering_and_revoked_once() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let cg = scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    block_on(create_destination_grant(
        &mem,
        &new_grant(&cg, 0x30, 0xD8, 0x60),
    ))
    .unwrap();
    let g = grant_of(&mem, &cg, 0xD8).expect("the grant row");
    assert_eq!(g.grant_state(), Some(GrantState::Active));
    assert_eq!(g.generation, 1);
    assert_eq!(g.bucket, bucket(0x30).as_bytes().to_vec());
    assert_eq!(g.granted_by, vec![OWNER; 16]);
    assert_eq!((g.created_ms, g.expires_at_ms, g.revoked_ms), (1_000, 0, 0));
    assert_eq!(g.covers(&[0x30; 16], &RELEASE, 2_000), Ok(()));
    // the grant covers only its own bucket and release
    assert_eq!(
        g.covers(&[0x31; 16], &RELEASE, 2_000),
        Err(GrantDenied::OtherBucket)
    );
    let rv = scope(A, OWNER, Some(OP_REVOKE_DESTINATION_GRANT));
    assert!(
        block_on(revoke_destination_grant(
            &mem,
            &revoke(&rv, 0x30, 0xD8, 0x61)
        ))
        .unwrap()
        .is_some(),
        "the first revoke commits"
    );
    let r = grant_of(&mem, &rv, 0xD8).expect("the grant row");
    assert_eq!(r.grant_state(), Some(GrantState::Revoked));
    assert_eq!(r.generation, 2);
    assert_eq!(r.revoked_ms, 5_000);
    assert_eq!(
        r.covers(&[0x30; 16], &RELEASE, 6_000),
        Err(GrantDenied::Revoked)
    );
    let before = mem.snapshot();
    assert_eq!(
        block_on(revoke_destination_grant(
            &mem,
            &revoke(&rv, 0x30, 0xD8, 0x62)
        ))
        .unwrap(),
        None,
        "the second revoke is idempotent"
    );
    assert_eq!(mem.snapshot(), before, "the second revoke wrote nothing");
}

/// S4.25 DENY: a grant created without `allow_delete` names `nvstx:derived.create` alone, so it covers the release's
/// output but never its delete (`GrantDenied::NoAction` for `nvstx:mutation.delete`). ALLOW: one created with it names
/// both actions and covers the delete too, on its own bucket and release only. Oracle: the action ID literals, never
/// the constants under test.
#[test]
fn a_destination_grant_lets_a_release_delete_only_when_created_so() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let cg = scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    // DENY: the write-only grant (no flag), today's grant
    block_on(create_destination_grant(
        &mem,
        &new_grant(&cg, 0x30, 0xD8, 0x60),
    ))
    .unwrap();
    let w = grant_of(&mem, &cg, 0xD8).expect("the write-only grant");
    assert_eq!(w.actions, vec!["nvstx:derived.create".to_owned()]);
    assert_eq!(w.covers(&[0x30; 16], &RELEASE, 2_000), Ok(()));
    assert_eq!(
        w.covers_action(&[0x30; 16], &RELEASE, 2_000, "nvstx:mutation.delete"),
        Err(GrantDenied::NoAction)
    );
    // ALLOW: the owner's grant created with the delete action
    let with_delete = CreateDestinationGrantRequest {
        allow_delete: true,
        ..new_grant(&cg, 0x30, 0xD9, 0x61)
    };
    block_on(create_destination_grant(&mem, &with_delete)).unwrap();
    let d = grant_of(&mem, &cg, 0xD9).expect("the delete grant");
    assert_eq!(
        d.actions,
        vec![
            "nvstx:derived.create".to_owned(),
            "nvstx:mutation.delete".to_owned()
        ]
    );
    assert_eq!(d.covers(&[0x30; 16], &RELEASE, 2_000), Ok(()));
    assert_eq!(
        d.covers_action(&[0x30; 16], &RELEASE, 2_000, "nvstx:mutation.delete"),
        Ok(())
    );
    // the delete action still covers only its own bucket and release
    assert_eq!(
        d.covers_action(&[0x31; 16], &RELEASE, 2_000, "nvstx:mutation.delete"),
        Err(GrantDenied::OtherBucket)
    );
    assert_eq!(
        d.covers_action(&[0x30; 16], &[0xD2; 32], 2_000, "nvstx:mutation.delete"),
        Err(GrantDenied::OtherRelease)
    );
}

/// WP-D2-05 task 2 PR-2 DENY: a revoke naming a grant of another bucket of the namespace is concealed exactly like an
/// absent grant (`ERR_CONCEALED_NOT_FOUND`) and leaves the row unchanged; an absent grant, and the grant under another
/// namespace's scope, are not found; a scope of another operation is `MD_SCOPE_VIOLATION` before anything is read; a
/// create on a bucket no longer `Active`, or another namespace's, is not found. PRESERVE: the owner's revoke on the
/// grant's own bucket, after.
#[test]
fn a_destination_grant_is_never_revoked_through_another_bucket_or_scope() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    block_on(create_bucket(&mem, &create(&c, 0x31, b"other", 0x51))).unwrap();
    let cg = scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    block_on(create_destination_grant(
        &mem,
        &new_grant(&cg, 0x30, 0xD8, 0x60),
    ))
    .unwrap();
    let before = mem.snapshot();
    let rv = scope(A, OWNER, Some(OP_REVOKE_DESTINATION_GRANT));
    // another bucket's grant: concealed, the row unchanged
    assert_eq!(
        code(block_on(revoke_destination_grant(
            &mem,
            &revoke(&rv, 0x31, 0xD8, 0x61)
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // an absent grant
    assert_eq!(
        code(block_on(revoke_destination_grant(
            &mem,
            &revoke(&rv, 0x30, 0xD9, 0x62)
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // the grant ID under another namespace's scope is another key, where no row is
    let foreign = scope(B, OWNER, Some(OP_REVOKE_DESTINATION_GRANT));
    assert_eq!(
        code(block_on(revoke_destination_grant(
            &mem,
            &revoke(&foreign, 0x30, 0xD8, 0x63)
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // a scope of another operation, on either entry point
    for s in [
        scope(A, OWNER, None),
        scope(A, OWNER, Some(OP_DELETE_BUCKET)),
        scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT)),
    ] {
        assert_eq!(
            code(block_on(revoke_destination_grant(
                &mem,
                &revoke(&s, 0x30, 0xD8, 0x64)
            ))),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(
        code(block_on(create_destination_grant(
            &mem,
            &new_grant(&rv, 0x30, 0xDA, 0x65)
        ))),
        md::MD_SCOPE_VIOLATION
    );
    // a create in another namespace's scope does not find the bucket
    let foreign_create = scope(B, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    assert_eq!(
        code(block_on(create_destination_grant(
            &mem,
            &new_grant(&foreign_create, 0x30, 0xDB, 0x66)
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before, "a refused write touched the store");
    assert_eq!(
        grant_of(&mem, &rv, 0xD8).map(|g| g.grant_state()),
        Some(Some(GrantState::Active))
    );
    // a bucket no longer Active takes no new grant
    let d = scope(A, OWNER, Some(OP_DELETE_BUCKET));
    block_on(delete_bucket(&mem, &delete(&d, 0x31, 0x67))).unwrap();
    assert_eq!(
        code(block_on(create_destination_grant(
            &mem,
            &new_grant(&cg, 0x31, 0xDC, 0x68)
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // PRESERVE: the owner's revoke on the grant's own bucket
    assert!(
        block_on(revoke_destination_grant(
            &mem,
            &revoke(&rv, 0x30, 0xD8, 0x69)
        ))
        .unwrap()
        .is_some()
    );
}

/// S6.25 (F) ruling 2 (`principal()` is `Option`), DENY: a grant scope (OutboxScan or FeedDelivery, which names no
/// principal) never creates a bucket or a destination grant: `create_bucket` refuses it at the purpose check, and the
/// two stages themselves, reached past that check, refuse a principal-less scope fail-closed (`MD_SCOPE_VIOLATION`),
/// nothing written. ALLOW on the same store: the principal's scope creates both, owned and granted by that principal.
#[test]
fn s625f_a_grant_scope_never_creates_a_bucket_or_grant_and_a_principal_scope_still_does() {
    let mem = Mem::default();
    let grant_scope = |purpose| {
        MetadataScope::for_grant_test(
            TenantId::from_bytes([1; 16]).unwrap(),
            NamespaceId::from_bytes([A; 16]).unwrap(),
            purpose,
            Some("dev-gate/object.committed"),
            Deadline::after(Instant::now(), Duration::from_secs(5)),
        )
    };
    let staged = |s: &MetadataScope, grant: bool| {
        block_on(async {
            let mut t = mem
                .begin(s, TxnOptions::publication(s.deadline()))
                .await
                .unwrap();
            let r = if grant {
                stage_create_grant(&mut t, &new_grant(s, 0x30, 0xD8, 0x61)).await
            } else {
                stage_create(&mut t, &create(s, 0x31, b"other", 0x51)).await
            };
            let _ = t.rollback().await;
            r.map(|_| ())
        })
    };
    for purpose in [ScopePurpose::OutboxScan, ScopePurpose::FeedDelivery] {
        let g = grant_scope(purpose);
        assert_eq!(
            code(block_on(create_bucket(
                &mem,
                &create(&g, 0x30, b"photos", 0x50)
            ))),
            md::MD_SCOPE_VIOLATION,
            "{purpose:?} create_bucket"
        );
        assert_eq!(
            code(staged(&g, false)),
            md::MD_SCOPE_VIOLATION,
            "{purpose:?} stage_create"
        );
    }
    assert!(mem.snapshot().is_empty(), "nothing written");
    // ALLOW: the principal's scope creates the bucket
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let before = mem.snapshot();
    // DENY: with the bucket present, a grant scope's destination-grant stage still refuses (no grantor)
    for purpose in [ScopePurpose::OutboxScan, ScopePurpose::FeedDelivery] {
        assert_eq!(
            code(staged(&grant_scope(purpose), true)),
            md::MD_SCOPE_VIOLATION,
            "{purpose:?} stage_create_grant"
        );
    }
    assert_eq!(mem.snapshot(), before, "nothing written");
    // ALLOW: the principal's scope creates the grant, granted by that principal
    let cg = scope(A, OWNER, Some(OP_CREATE_DESTINATION_GRANT));
    block_on(create_destination_grant(
        &mem,
        &new_grant(&cg, 0x30, 0xD8, 0x60),
    ))
    .unwrap();
    assert_eq!(
        grant_of(&mem, &cg, 0xD8).unwrap().granted_by,
        vec![OWNER; 16]
    );
}

// CreatePrincipal's unit half reuses this in-memory authority (S1.14 task 3). `#[cfg(test)]` on the declaration
// itself, so SEAM-01's check-layers (INV-WS-40) sees the file as dev-only code
#[cfg(test)]
#[path = "principal_admin_tests.rs"]
mod principal_admin;

// (S3.6 slice 2) The management tenant-user create, over the same authority with the real gate
#[cfg(test)]
#[path = "principal_admin_tenant_user_tests.rs"]
mod principal_admin_tenant_user;

// The first-tenant latch's unit half reuses it too (P9 9b-1)
#[cfg(test)]
#[path = "first_tenant_tests.rs"]
mod first_tenant;

// The shared tenant-create write's unit half reuses it too (P9 9b-3)
#[cfg(test)]
#[path = "tenant_create_tests.rs"]
mod tenant_create;

/// S4.6 Object Lock slice 2 (owner ruling D3 (ii)): the store's backstop on a BucketRecord rewrite. DENY: a lock-enabled
/// record (field 64 present) rewritten without it is MD_VALUE_MALFORMED. ALLOW: the same attachment rewritten, a new
/// one in its place (a new default rule), and an unlocked record made lock-enabled.
#[test]
fn a_bucket_record_rewrite_never_drops_its_lock_attachment() {
    let unlocked = BucketRecord::default();
    let locked = BucketRecord {
        provider_attachment: vec![0x01],
        ..BucketRecord::default()
    };
    let relocked = BucketRecord {
        provider_attachment: vec![0x02],
        ..BucketRecord::default()
    };
    let e = keeps_lock(&locked, &unlocked).expect_err("dropping field 64");
    assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
    keeps_lock(&locked, &locked).expect("the same attachment");
    keeps_lock(&locked, &relocked).expect("a new configuration");
    keeps_lock(&unlocked, &locked).expect("enabling the lock");
    keeps_lock(&unlocked, &unlocked).expect("an unlocked bucket stays unlocked");
}

// ---- S4.6 Object Lock slice 2 step 2c: the bucket Object Lock configuration (field 64) served ----

/// A field 64 as a version-lifecycle provider's bytes `tag` in its SEAM-02 `ProviderAttachment` (CP-019 never reads
/// them; any valid attachment does).
fn lock_attachment(tag: u8) -> Vec<u8> {
    nv_stx_types::ProviderAttachment::new(
        nv_stx_types::ProviderRef {
            package: nv_stx_types::id::PackageId::from_bytes([0x4C; 16]).unwrap(),
            release: nv_stx_types::id::ReleaseId::from_bytes([0x4D; 16]).unwrap(),
            release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x4E; 32]),
        },
        1,
        vec![0xB1, tag, 0, 0],
    )
    .unwrap()
    .to_cbe_vec()
}

fn event_id(e: u8) -> OutboxEventId {
    OutboxEventId::from_bytes([e; 16]).unwrap()
}

/// The `bucket.config-changed` event at partition 0, order `order`, if any.
fn config_event(
    mem: &Mem,
    s: &MetadataScope,
    order: u64,
    e: u8,
) -> Option<nv_stx_metadata::records::outbox::OutboxEvent> {
    mem.get::<nv_stx_metadata::records::outbox::OutboxEvent>(
        s,
        &nv_stx_metadata::authority::OutboxEventKey {
            partition: 0,
            commit_order: order,
            event: event_id(e),
        },
    )
    .map(|v| v.record)
}

fn record_of(mem: &Mem, s: &MetadataScope, b: u8) -> BucketRecord {
    mem.get::<BucketRecord>(s, &BucketRecordKey { bucket: bucket(b) })
        .unwrap()
        .record
}

fn lock_write<'a>(attachment: &'a [u8], payload: &'a [u8], e: u8) -> LockConfigWrite<'a> {
    LockConfigWrite {
        attachment,
        payload,
        event_id: event_id(e),
        time_ns: 1_700_000_000_000_000_001,
        trace_id: Some([0x7E; 16]),
    }
}

fn lock_put(s: &MetadataScope, b: u8, c: u8, e: u8) -> PutLockConfigRequest<'_> {
    PutLockConfigRequest {
        scope: s,
        bucket: bucket(b),
        commit_id: commit(c),
        event_id: event_id(e),
        time_ns: 1_700_000_000_000_000_002,
        trace_id: None,
    }
}

/// nv-stx-8c conditions 2 and 6. ALLOW: a lock-enabled CreateBucket writes the record versioning Enabled with its field
/// 64 on the create's own 0x03 put, and its `bucket.config-changed` event (partition 0, the payload as given, the
/// create's `CommitId`) in the same commit: the plain create's 20 rows plus the event and its partition head. DENY on
/// the same name: an empty attachment and bytes that are not one attachment write nothing (`MD_VALUE_MALFORMED`); the
/// plain create (the existing `create_bucket_writes_the_bucket_rows`) stays Unversioned with no field 64 and no event.
#[test]
fn a_lock_enabled_create_writes_enabled_and_field_64_with_its_event_in_the_create_commit() {
    let mem = Mem::default();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let att = lock_attachment(0);
    for bad in [Vec::new(), vec![0xB1, 0, 0, 0]] {
        let mut req = create(&s, 0x30, b"vault", 0x50);
        req.object_lock = Some(lock_write(&bad, b"payload", 0xE1));
        assert_eq!(
            code(block_on(create_bucket(&mem, &req))),
            md::MD_VALUE_MALFORMED,
            "{bad:?}"
        );
        assert!(mem.snapshot().is_empty(), "a refused create wrote rows");
    }
    let mut req = create(&s, 0x30, b"vault", 0x50);
    req.object_lock = Some(lock_write(&att, b"payload", 0xE1));
    block_on(create_bucket(&mem, &req)).unwrap();
    let rec = record_of(&mem, &s, 0x30);
    assert_eq!(rec.versioning, Versioning::Enabled as i32);
    assert_eq!(rec.provider_attachment, att);
    assert!(rec.lock_enabled());
    assert_eq!(rec.bucket_context().unwrap().bucket_generation.get(), 1);
    let ev = config_event(&mem, &s, 1, 0xE1).expect("the config event");
    assert_eq!(ev.r#type, "nvstx.bucket.config-changed.v1");
    assert_eq!(ev.data, b"payload".to_vec());
    assert_eq!(ev.commit_id, commit(0x50).as_bytes().to_vec());
    assert_eq!(ev.trace_id, vec![0x7E; 16]);
    assert_eq!(ev.policy_generation, 4);
    // the plain create's 21 rows, the event and its partition head
    assert_eq!(mem.snapshot().len(), 23);
}

/// S4.6 Object Lock slice 2, PutObjectLockConfiguration. ALLOW: on an Enabled bucket the decision sees the record's
/// field 64 (absent) and versioning as read for update; field 64 is rewritten with the decided bytes and the event
/// commits with it; a second write (a new default rule) sees the first's bytes and replaces them, its event next in
/// the partition; the bucket's versioning, policy generation, BucketContext (bucket generation) and stripes never
/// move (owner ruling D1); GetObjectLockConfiguration reads the latest bytes.
#[test]
fn put_bucket_lock_config_rewrites_field_64_with_its_event_and_nothing_else() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let v = scope(A, OWNER, Some(OP_PUT_BUCKET_VERSIONING));
    block_on(put_bucket_versioning(
        &mem,
        &versioning(&v, 0x30, Versioning::Enabled, 0x51),
        &|_, _, _| Ok(()),
    ))
    .unwrap();
    let put = scope(A, OWNER, Some(OP_PUT_OBJECT_LOCK_CONFIGURATION));
    let get = scope(A, OWNER, Some(OP_GET_OBJECT_LOCK_CONFIGURATION));
    assert_eq!(
        block_on(get_bucket_lock_config(&mem, &get, bucket(0x30))).unwrap(),
        Vec::<u8>::new(),
        "no configuration yet"
    );
    let before = record_of(&mem, &put, 0x30);
    let stripes = |m: &Mem| {
        (0..STRIPES)
            .map(|stripe| {
                m.get::<PolicyStripe>(
                    &put,
                    &PolicyStripeKey {
                        scope: StripeScope::Bucket(bucket(0x30)),
                        stripe,
                    },
                )
                .unwrap()
                .record
                .policy_generation
            })
            .collect::<Vec<_>>()
    };
    let stripes_before = stripes(&mem);
    let seen = Mutex::new(Vec::new());
    let (first, second) = (lock_attachment(0), lock_attachment(7));
    let decide = |field64: &[u8], v: Versioning| {
        seen.lock().unwrap().push((field64.to_vec(), v));
        if field64.is_empty() {
            Ok((first.clone(), vec![1]))
        } else {
            Ok((second.clone(), vec![2]))
        }
    };
    block_on(put_bucket_lock_config(
        &mem,
        &lock_put(&put, 0x30, 0x60, 0xE1),
        &decide,
    ))
    .unwrap();
    let after = record_of(&mem, &put, 0x30);
    assert_eq!(after.provider_attachment, first);
    assert_eq!(
        config_event(&mem, &put, 1, 0xE1).unwrap().commit_id,
        commit(0x60).as_bytes().to_vec()
    );
    block_on(put_bucket_lock_config(
        &mem,
        &lock_put(&put, 0x30, 0x61, 0xE2),
        &decide,
    ))
    .unwrap();
    let after = record_of(&mem, &put, 0x30);
    assert_eq!(after.provider_attachment, second, "the attachment replaced");
    let ev = config_event(&mem, &put, 2, 0xE2).expect("the second event");
    assert_eq!(ev.data, vec![2]);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (Vec::new(), Versioning::Enabled),
            (first.clone(), Versioning::Enabled)
        ]
    );
    // owner ruling D1: only field 64 changed
    let mut unchanged = after.clone();
    unchanged.provider_attachment.clear();
    assert_eq!(unchanged, before);
    assert_eq!(stripes(&mem), stripes_before);
    assert_eq!(
        block_on(get_bucket_lock_config(&mem, &get, bucket(0x30))).unwrap(),
        second
    );
}

/// S4.6 Object Lock slice 2, DENY with nothing written and no event: the decision's refusal (as the provider refuses
/// an Unversioned bucket, `LK_OBJECT_LOCK_NOT_ENABLED`); a decision with no attachment; a Suspended bucket given an
/// attachment by a faulty decision (R14, the store's backstop: `MD_VALUE_MALFORMED`); another namespace's bucket
/// (concealed, the decision never asked); a scope of another operation (`MD_SCOPE_VIOLATION` before anything is read).
/// The read: another namespace and another operation's scope are refused alike. PRESERVE pair: the owner's write after.
#[test]
fn put_bucket_lock_config_writes_nothing_a_refusal_or_the_store_rules_refuse() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&c, 0x30, b"photos", 0x50))).unwrap();
    let put = scope(A, OWNER, Some(OP_PUT_OBJECT_LOCK_CONFIGURATION));
    let att = lock_attachment(0);
    let before = mem.snapshot();
    let not_enabled = |_: &[u8], _| {
        Err(NvStxError::builder(nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED).build())
    };
    assert_eq!(
        code(block_on(put_bucket_lock_config(
            &mem,
            &lock_put(&put, 0x30, 0x60, 0xE1),
            &not_enabled
        ))),
        nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED
    );
    let empty = |_: &[u8], _| Ok((Vec::new(), b"p".to_vec()));
    assert_eq!(
        code(block_on(put_bucket_lock_config(
            &mem,
            &lock_put(&put, 0x30, 0x61, 0xE1),
            &empty
        ))),
        md::MD_VALUE_MALFORMED
    );
    // an Unversioned record given field 64 breaks R14 (field 64 present => Enabled)
    let faulty = |_: &[u8], _| Ok((att.clone(), b"p".to_vec()));
    assert_eq!(
        code(block_on(put_bucket_lock_config(
            &mem,
            &lock_put(&put, 0x30, 0x62, 0xE1),
            &faulty
        ))),
        md::MD_VALUE_MALFORMED
    );
    let asked = AtomicUsize::new(0);
    let counting = |_: &[u8], _| {
        asked.fetch_add(1, Ordering::SeqCst);
        Ok((att.clone(), b"p".to_vec()))
    };
    let foreign = scope(B, OWNER, Some(OP_PUT_OBJECT_LOCK_CONFIGURATION));
    assert_eq!(
        code(block_on(put_bucket_lock_config(
            &mem,
            &lock_put(&foreign, 0x30, 0x63, 0xE1),
            &counting
        ))),
        err::ERR_CONCEALED_NOT_FOUND
    );
    for s in [
        scope(A, OWNER, None),
        scope(A, OWNER, Some(OP_PUT_BUCKET_VERSIONING)),
        scope(A, OWNER, Some(OP_GET_OBJECT_LOCK_CONFIGURATION)),
    ] {
        assert_eq!(
            code(block_on(put_bucket_lock_config(
                &mem,
                &lock_put(&s, 0x30, 0x64, 0xE1),
                &counting
            ))),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0, "the decision was asked");
    assert_eq!(mem.snapshot(), before, "a refused write touched the store");
    for (s, want) in [
        (
            scope(B, OWNER, Some(OP_GET_OBJECT_LOCK_CONFIGURATION)),
            err::ERR_CONCEALED_NOT_FOUND,
        ),
        (
            scope(A, OWNER, Some(OP_PUT_OBJECT_LOCK_CONFIGURATION)),
            md::MD_SCOPE_VIOLATION,
        ),
    ] {
        assert_eq!(
            code(block_on(get_bucket_lock_config(&mem, &s, bucket(0x30)))),
            want
        );
    }
    // PRESERVE: once Enabled, the owner's write commits
    let v = scope(A, OWNER, Some(OP_PUT_BUCKET_VERSIONING));
    block_on(put_bucket_versioning(
        &mem,
        &versioning(&v, 0x30, Versioning::Enabled, 0x65),
        &|_, _, _| Ok(()),
    ))
    .unwrap();
    block_on(put_bucket_lock_config(
        &mem,
        &lock_put(&put, 0x30, 0x66, 0xE1),
        &counting,
    ))
    .unwrap();
    assert!(record_of(&mem, &put, 0x30).lock_enabled());
}

/// S4.6 Object Lock slice 2 (owner ruling D3): PutBucketVersioning of a lock-enabled bucket. The admission sees
/// `lock_enabled`, so storage refuses a Suspend first (`LK_OBJECT_LOCK_IRREVERSIBLE`, nothing written); Enabled →
/// Enabled stays allowed. Backstop: an admission that lets the Suspend through is still refused by the record's R14
/// rule on the raw 0x03 rewrite (`MD_VALUE_MALFORMED`), and the record keeps Enabled and its field 64.
#[test]
fn a_lock_enabled_bucket_is_never_suspended() {
    let mem = Mem::default();
    let c = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let att = lock_attachment(0);
    let mut req = create(&c, 0x30, b"vault", 0x50);
    req.object_lock = Some(lock_write(&att, b"p", 0xE1));
    block_on(create_bucket(&mem, &req)).unwrap();
    let v = scope(A, OWNER, Some(OP_PUT_BUCKET_VERSIONING));
    let before = mem.snapshot();
    let storage_rule = |_: Versioning, to: Versioning, locked: bool| {
        if locked && to != Versioning::Enabled {
            return Err(
                NvStxError::builder(nv_stx_errors::lk::LK_OBJECT_LOCK_IRREVERSIBLE).build(),
            );
        }
        Ok(())
    };
    assert_eq!(
        code(block_on(put_bucket_versioning(
            &mem,
            &versioning(&v, 0x30, Versioning::Suspended, 0x60),
            &storage_rule,
        ))),
        nv_stx_errors::lk::LK_OBJECT_LOCK_IRREVERSIBLE
    );
    assert_eq!(
        mem.snapshot(),
        before,
        "a refused suspend touched the store"
    );
    let admit_all = |_, _, _| Ok(());
    assert_eq!(
        code(block_on(put_bucket_versioning(
            &mem,
            &versioning(&v, 0x30, Versioning::Suspended, 0x61),
            &admit_all,
        ))),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(mem.snapshot(), before, "the backstop let a write through");
    // ALLOW: Enabled -> Enabled on the lock bucket
    block_on(put_bucket_versioning(
        &mem,
        &versioning(&v, 0x30, Versioning::Enabled, 0x62),
        &storage_rule,
    ))
    .unwrap();
    let rec = record_of(&mem, &v, 0x30);
    assert_eq!(
        (rec.versioning, rec.provider_attachment),
        (Versioning::Enabled as i32, att)
    );
}

// The identity-mapping unit half reuses it too (S4.7, WP-D3-07 task 2)
#[cfg(test)]
#[path = "identity_admin_tests.rs"]
mod identity_admin;

// KMS slice 2e: CreateBucket resolving the namespace's default encryption (0xC0)
#[cfg(test)]
#[path = "bucket_admin_encryption_tests.rs"]
mod encryption;

// KMS slice 2e (ii-a1): the forwarded NamespaceSecurityProfile update (0xC0 append under the grant scope)
#[cfg(test)]
#[path = "namespace_profile_tests.rs"]
pub(crate) mod namespace_profile;

// S2.7 task 3 slice 1: the forwarded plugin-binding create (BindingAdmin grant scope)
#[cfg(test)]
#[path = "plugin_binding_tests.rs"]
mod plugin_binding;

// S85: one binding's private state, BindingState 0x85 (BindingState scope, the real gate)
#[cfg(test)]
#[path = "binding_state_tests.rs"]
mod binding_state;

// S2.7 task 3 slice 1: the forwarded tenant installation create (InstallationAdmin grant scope, T2 audit)
#[cfg(test)]
#[path = "tenant_installation_tests.rs"]
mod tenant_installation;

// S4.18 B4: the backup-policy create (0xB0 kind 0x01 + 0x0E under the grant scope); reuses the profile tests' owner rows
#[cfg(test)]
#[path = "backup_policy_tests.rs"]
mod backup_policy;

// S4.18 T2-1b: the checkpoint ticket's open and abandon, its snapshot page and recount (the double gains a snapshot
// source and reader leases there); reuses the profile tests' actor and idempotency facts
#[cfg(test)]
#[path = "backup_ticket_tests.rs"]
mod backup_ticket;

// S4.18 T4-1b: the restore create and abort under the RestoreAdmin scope, through the real gate (`Mem::gated`); reuses
// the profile tests' actor and idempotency facts
#[cfg(test)]
#[path = "restore_tests.rs"]
mod restore;

// S4.18 T5-2: the import admission (ImportRecord 0xB0 kind 0x08 under the ImportAdmit scope)
#[cfg(test)]
#[path = "import_admit_tests.rs"]
mod import_admit;

// The folder-security unit half reuses it too (S4.7, WP-D3-07)
#[cfg(test)]
#[path = "folder_admin_tests.rs"]
mod folder_admin;

// S4.19 T3: the double under a BudgetGrantAdmin scope, through the real gate (the issuance orchestration reuses it)
#[cfg(test)]
#[path = "budget_grant_mem_tests.rs"]
mod budget_grant_mem;
