//! The node activation claim and the node realm's accounts over the host journal (WP-D0-05 slice S4b): the agent's
//! [`BootstrapStore`] and [`LocalCredentialStore`] (SEAM-14 §3.19, §3.4) on records `0x8023` and `0x8060` (SEAM-19
//! §3.20; payloads SEAM-17 §3.13.1 and SEAM-14 §3.19, codec [`nv_stx_auth::node::journal`]).
//!
//! - **One journal, borrowed.** [`JournalBootstrapStore`] is a cloneable handle over the agent's one host journal,
//!   which the other record owners share; it never opens a second `Store` (the journal lock forbids it). `Bootstrap`
//!   and `LocalAccountAuthenticator` each own a clone of the same handle. Lock order is the handle's state, then the
//!   journal, everywhere; a poisoned lock is `Unavailable`.
//! - **The fold.** Opening folds the journal's committed frames in seq order: the kind-4 `0x8023` claim and the
//!   `0x8060` accounts, kept by `credential_id`. Other `0x8023` kinds are not this store's and are skipped. A payload
//!   that does not decode, a `payload_version` other than 1, a step the contract never writes (see [`claim_step_ok`],
//!   [`account_step_ok`]), a read-only journal or a claim of another realm than the node realm is corruption: it
//!   latches the handle *damaged*, never "latest wins", so lost or rewritten state can never reset the node to
//!   unclaimed [ARCH] (ADMIN §1.1 L36).
//! - **The latch.** Every method checks the latch and the journal's read-only state first and answers
//!   `StoreError::Unavailable` while either holds; restart reopens and refolds.
//! - **Writes.** Each mutation is one compare-and-set against the fold and one journal batch (one `fdatasync`), and the
//!   fold moves only after the batch was acknowledged. A failed write or sync is `StoreError::OutcomeUnknown` and
//!   latches the handle (SEAM-20 INV-ERR-13).
//! - **Node realm only.** The store holds the node realm's accounts and nothing else (SEAM-14 INV-AUZ-04): a lookup in
//!   another realm finds nothing, and the first administrator must be in the node realm (S4 gate S4-7).
//!
//! - **Audit (WP-D0-11).** The consume batch also carries the J1 `mgt.session.bootstrap_consumed` record
//!   ([`crate::mgmt::claim_audit`]): the consumed claim, the administrator and the audit record are one batch. A record
//!   that cannot be built writes nothing and the consume is `Unavailable`.
//!
//! Left to S4c: the operation and idempotency records in the same batch (S4 gate S4-2).
// The fold reads untrusted on-disk bytes (through the codec): no panic, truncation or overflow (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::sync::{Arc, Mutex};
use std::time::Instant;

use nv_stx_auth::local::{
    CredentialState, LocalCredentialRecord, LocalCredentialStore, LoginName, PhcString, Recorded,
    StoreError,
};
use nv_stx_auth::node::bootstrap::{
    ActivationClaim, BootstrapStore, ClaimState, CommitOutcome, FirstAdmin,
};
use nv_stx_auth::node::journal::{
    self as codec, ACCOUNT_RECORD_TYPE, AccountRecord, CLAIM_RECORD_TYPE, ClaimRecord,
    NODE_ADMIN_ROLE, NodeActivationRecord, PAYLOAD_VERSION,
};
use nv_stx_journal::frame::Frame;
use nv_stx_journal::tombstone::Tombstone;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NodeId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;

use crate::journal::fold::{FoldError, FoldKey, FoldOwner};
use nv_stx_telemetry::audit::{DecodedAuditEvent, SCHEMA_VERSION, decode};

use crate::journal::store::{
    AUDIT_RECORD, AuditWindow, LocalOnlyMutation, PersistError, RebuildError, RebuildPlan,
    RebuildRefusal, Rebuilt, RecoveryAction, Store, Teardown,
};

/// What this store needs of the host journal: the agent's [`Store`], or a fault-injecting fake in tests.
pub(crate) trait Journal: Send {
    /// Appends one batch, acknowledged after its `fdatasync`.
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError>;
    /// The committed frames, in seq order.
    fn frames(&self) -> &[Frame];
    /// The newest snapshot's tombstone runs (SEAM-19 §3.20): what compaction dropped, which [`Journal::frames`] does
    /// not show. A test double without compaction has none.
    fn tombstones(&self) -> &[Tombstone] {
        &[]
    }
    /// Whether the journal refuses appends (damaged at open, or after an I/O failure).
    fn read_only(&self) -> bool;
    /// The state (journal) share as `(used, budget)` bytes, or `None` when the journal cannot say (a test double).
    fn state_share(&self) -> Option<(u64, u64)> {
        None
    }
    /// The node this journal belongs to, whose scope its J1 audit events carry; `None` for a test double.
    fn node_id(&self) -> Option<[u8; 16]> {
        None
    }
    /// The SEAM-18 §3.9 tier of the audit share (`GET /v1/recovery`); `None` when the journal cannot say (a double).
    fn audit_tier(&self) -> Option<nv_stx_telemetry::audit::proto::ReserveTier> {
        None
    }
    /// Appends one SEAM-18 audit event not tied to a state mutation as its own batch: the agent's [`Store`] admits it
    /// up to `mutation-floor` ([`Store::append_audit_event`]), where an ordinary batch is already refused. A test
    /// double without tiers appends it as an ordinary one-record batch.
    fn append_audit_event(&mut self, ev: &DecodedAuditEvent) -> Result<u64, PersistError> {
        let version = u16::try_from(SCHEMA_VERSION).map_err(|_| PersistError::Invalid)?;
        self.append_batch(&[(AUDIT_RECORD, version, ev.bytes().to_vec())])
    }
    /// Appends one `LocalOnly` route's mutation (SEAM-17 §3.13.1; the development-mode transitions of
    /// `agent.admin.local`) as one batch, acknowledged after its `fdatasync`: the agent's [`Store`] gives it
    /// `BatchClass::LocalOnly` (the shares and the capped reserve); a test double appends it as an ordinary batch.
    fn append_local_only(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        self.append_batch(records)
    }
    /// Appends one teardown (SEAM-17 §3.13.1 budget row: disable, revoke, remove) as one batch, acknowledged after its
    /// `fdatasync`: the agent's [`Store`] gives it `BatchClass::Recovery` (both audit floors pass, the whole reserve);
    /// a test double appends it as an ordinary batch. SEAM-13 §3.3 item 8 maps the console unregister here.
    fn append_teardown(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        self.append_batch(records)
    }
    /// Appends one recovery action (SEAM-13 §3.3 item 8, a named non-route writer: the `MK` recovery rotation's
    /// `0x8010`, `0x8013` and audit record) as one batch, acknowledged after its `fdatasync`: the agent's [`Store`]
    /// gives it `BatchClass::Recovery` through `RecoveryAction`; a test double appends it as an ordinary batch.
    fn append_recovery_action(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
        self.append_batch(records)
    }
    /// The `0x0100` frames compaction moved to `audit-` files, in seq order (SEAM-19 §3.20 layout): the agent's
    /// [`Store`] reads them from disk; a test double without compaction has none.
    ///
    /// # Errors
    /// An `audit-` file that cannot be read or does not scan.
    fn audit_archive(&self) -> Result<Vec<Frame>, PersistError> {
        Ok(Vec::new())
    }
    /// The `audit-` files that can hold a record above `after`, listed for a read outside the journal's lock: the
    /// agent's [`Store`] lists its files ([`Store::audit_window`]); a test double without compaction has none.
    fn audit_window(&self, after: Option<u64>) -> AuditWindow {
        let _ = after;
        AuditWindow::default()
    }
    /// The generation of the `audit-` file list ([`Store::audit_generation`]); a double without compaction has one.
    fn audit_generation(&self) -> u64 {
        0
    }
    /// Phase A of an in-place rebuild (SEAM-17 §3.19 Journal rebuild row; [`Store::rebuild_plan`]): nothing written. A
    /// test double has no files to rebuild: `None`.
    fn rebuild_plan(&self) -> Option<RebuildPlan> {
        None
    }
    /// An in-place rebuild of a journal read-only after an I/O error, `ev` its first append ([`Store::rebuild`]). A test
    /// double refuses it as unreadable, with nothing done.
    ///
    /// # Errors
    /// [`RebuildError`]; the journal stays read-only after every one.
    fn rebuild(&mut self, ev: &DecodedAuditEvent) -> Result<Rebuilt, RebuildError> {
        let _ = ev;
        Err(RebuildError::Refused(RebuildRefusal::Unreadable))
    }
}

impl Journal for Store {
    fn append_local_only(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        Store::append::<LocalOnlyMutation>(self, records)
    }
    fn append_teardown(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        Store::append::<Teardown>(self, records)
    }
    fn append_recovery_action(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
        Store::append::<RecoveryAction>(self, records)
    }
    fn node_id(&self) -> Option<[u8; 16]> {
        Some(Store::node_id(self))
    }
    fn tombstones(&self) -> &[Tombstone] {
        Store::tombstones(self)
    }
    fn audit_tier(&self) -> Option<nv_stx_telemetry::audit::proto::ReserveTier> {
        Some(Store::audit_tier(self))
    }
    fn append_audit_event(&mut self, ev: &DecodedAuditEvent) -> Result<u64, PersistError> {
        Store::append_audit_event(self, ev)
    }
    fn state_share(&self) -> Option<(u64, u64)> {
        let u = self.usage();
        Some((u.journal_used, u.budgets.journal))
    }
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        Store::append_batch(self, records)
    }
    fn frames(&self) -> &[Frame] {
        Store::frames(self)
    }
    fn read_only(&self) -> bool {
        Store::read_only(self).is_some()
    }
    fn audit_archive(&self) -> Result<Vec<Frame>, PersistError> {
        self.audit_frames().collect()
    }
    fn audit_window(&self, after: Option<u64>) -> AuditWindow {
        Store::audit_window(self, after)
    }
    fn audit_generation(&self) -> u64 {
        Store::audit_generation(self)
    }
    fn rebuild_plan(&self) -> Option<RebuildPlan> {
        Some(Store::rebuild_plan(self))
    }
    fn rebuild(&mut self, ev: &DecodedAuditEvent) -> Result<Rebuilt, RebuildError> {
        Store::rebuild(self, ev)
    }
}

/// A window of the host journal's `0x0100` records ([`JournalBootstrapStore::audit_records`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditRecords {
    /// `(seq, payload)` in ascending seq, no seq twice.
    pub(crate) records: Vec<(u64, Vec<u8>)>,
    /// How many `audit-` files the read that produced them opened.
    pub(crate) files_opened: usize,
}

/// A test-only hook of [`JournalBootstrapStore::audit_records`], run with the attempt number (0, then 1 on the retry)
/// at each [`AuditReadPoint`] of an attempt.
#[cfg(test)]
pub(crate) type AuditReadHook = Box<dyn FnMut(u8, AuditReadPoint) + Send>;

/// Where an attempt of [`JournalBootstrapStore::audit_records`] runs its test hook.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuditReadPoint {
    /// After the first lock window is released, before any `audit-` file is opened.
    BeforeRead,
    /// Inside the archive read, right after its first archived frame: a parked hook here holds the read mid-file, so
    /// a writer that completes meanwhile proves the read holds no store lock while it reads the history.
    MidRead,
}

/// A journal refusal as this store answers it.
fn persist_error(e: &PersistError) -> StoreError {
    match e {
        // SEAM-20 INV-ERR-13: a failed write or sync may have left the batch durable, so the outcome is unknown and is
        // never answered as "nothing written"; the restart refold decides. A failed segment roll happens before the
        // batch's write but is also `Io`: conservatively unknown, never a false "not applied"
        PersistError::Io(_) => StoreError::OutcomeUnknown,
        // refused before any byte of the batch was written: nothing happened (MGT_LOCAL_PERSIST_FAILED at the host)
        PersistError::ReadOnly
        | PersistError::Budget
        | PersistError::Locked
        | PersistError::Invalid => StoreError::Unavailable,
        // a full audit share (SEAM-18 §3.9 floors) is also refused before any write, effect none; the S4c-2 route
        // checks the store's `audit_tier()` first under the same lock and renders TEL_AUDIT_RESERVE_FULL there
        PersistError::AuditReserveFull => StoreError::Unavailable,
    }
}

/// What [`JournalBootstrapStore::create_account`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountWrite {
    /// The account and its audit record are durable.
    Written,
    /// An account of the realm has that login; nothing was written.
    LoginTaken,
}

/// What [`JournalBootstrapStore::disable_account`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Disable {
    /// The disabled record and its audit record are durable; the record written.
    Disabled(AccountRecord),
    /// The account is already disabled or revoked; nothing was written.
    Unchanged(AccountRecord),
    /// The account holds `node.admin`; nothing was written.
    Admin,
    /// No account of that principal; nothing was written.
    NotFound,
}

/// Whether an account carries the first administrator's role.
fn is_admin(a: &AccountRecord) -> bool {
    a.roles.iter().any(|r| r == NODE_ADMIN_ROLE)
}

/// Whether `next` may follow `prev` as the kind-4 claim: the same claim and realm, a higher revision, and never a step
/// after the consume (a consumed claim is never reopened or rewritten [ARCH], ADMIN §1.1 L36). The fold treats any
/// other step as corruption, and the writes never make one.
fn claim_step_ok(prev: Option<&NodeActivationRecord>, next: &NodeActivationRecord) -> bool {
    let Some(prev) = prev else {
        return true;
    };
    next.claim.claim_id == prev.claim.claim_id
        && next.realm == prev.realm
        && next.claim.rev > prev.claim.rev
        && prev.claim.state == ClaimState::Open
}

/// Whether `next` may join `accounts`: an update keeps its principal, realm and login, never lowers its generation and
/// never leaves `Revoked`; a new credential takes a (realm, login) no other credential holds.
fn account_step_ok(accounts: &[AccountRecord], next: &AccountRecord) -> bool {
    let id = next.record.credential_id;
    match accounts.iter().find(|a| a.record.credential_id == id) {
        Some(prev) => {
            prev.record.principal_id == next.record.principal_id
                && prev.record.realm == next.record.realm
                && prev.login == next.login
                && next.record.generation.get() >= prev.record.generation.get()
                && (prev.record.state != CredentialState::Revoked
                    || next.record.state == CredentialState::Revoked)
        }
        None => !accounts
            .iter()
            .any(|a| a.record.realm == next.record.realm && a.login == next.login),
    }
}

/// The claim and the accounts, as folded from the journal.
#[derive(Default)]
struct Fold {
    claim: Option<NodeActivationRecord>,
    accounts: Vec<AccountRecord>,
}

impl Fold {
    /// Folds `frames` in order, or `None` when they hold corruption.
    fn from_frames(frames: &[Frame]) -> Option<Self> {
        let mut fold = Self::default();
        for f in frames {
            match f.record_type {
                CLAIM_RECORD_TYPE => {
                    if f.payload_version != PAYLOAD_VERSION {
                        return None;
                    }
                    match codec::decode_claim_record(&f.payload, f.payload_version).ok()? {
                        ClaimRecord::NodeActivation(rec) => {
                            if !claim_step_ok(fold.claim.as_ref(), &rec) {
                                return None;
                            }
                            fold.claim = Some(rec);
                        }
                        // console pairing, transfer, reauthorization, cluster join: not this store's records
                        ClaimRecord::Other(_) => {}
                    }
                }
                ACCOUNT_RECORD_TYPE => {
                    if f.payload_version != PAYLOAD_VERSION {
                        return None;
                    }
                    let rec = codec::decode_account(&f.payload, f.payload_version).ok()?;
                    if !account_step_ok(&fold.accounts, &rec) {
                        return None;
                    }
                    fold.put_account(rec);
                }
                _ => {}
            }
        }
        Some(fold)
    }

    /// Stores `rec` by its credential ID (the caller checked the step).
    fn put_account(&mut self, rec: AccountRecord) {
        let id = rec.record.credential_id;
        match self
            .accounts
            .iter_mut()
            .find(|a| a.record.credential_id == id)
        {
            Some(slot) => *slot = rec,
            None => self.accounts.push(rec),
        }
    }
}

struct Inner {
    /// The agent's one host journal, shared with its other record owners.
    journal: Arc<Mutex<dyn Journal>>,
    fold: Fold,
    /// Corruption at open, or a write whose outcome is unknown: every method is `Unavailable` until restart.
    damaged: bool,
    /// The node realm this store holds; equal to the folded claim's when one exists (else the handle is damaged).
    node_realm: RealmId,
}

/// Appends `records` as one batch. An unknown outcome latches the handle: the fold may lack a batch that is durable.
fn append(
    inner: &mut Inner,
    journal: &mut dyn Journal,
    records: &[(u16, u16, Vec<u8>)],
) -> Result<(), StoreError> {
    // SEAM-19 INV-DEP-09: one mutation is one batch, acknowledged only after its fdatasync
    journal.append_batch(records).map(|_| ()).map_err(|e| {
        let mapped = persist_error(&e);
        if mapped == StoreError::OutcomeUnknown {
            inner.damaged = true;
        }
        mapped
    })
}

/// The fold of `j` for `node_realm` and whether it is damaged, as [`JournalBootstrapStore::open`] decides it.
fn open_fold(j: &dyn Journal, node_realm: RealmId) -> (Fold, bool) {
    match Fold::from_frames(j.frames()) {
        Some(fold) => {
            // SEAM-14 INV-AUZ-04: the node realm is the one written with the claim; another one is refused, and this
            // store holds the node realm's accounts only, so an account of any other realm is corruption (no write here
            // makes one; S4 gate S4-7)
            let realm_ok = fold.claim.as_ref().is_none_or(|c| c.realm == node_realm)
                && fold.accounts.iter().all(|a| a.record.realm == node_realm);
            let damaged = j.read_only() || !realm_ok;
            (fold, damaged)
        }
        None => (Fold::default(), true),
    }
}

/// The agent's [`BootstrapStore`] and [`LocalCredentialStore`] over the host journal (module doc). Clones share one
/// state and one journal.
#[derive(Clone)]
pub(crate) struct JournalBootstrapStore {
    inner: Arc<Mutex<Inner>>,
    node: NodeId,
    /// The audit records' clock: the start-up wall clock in Unix ms plus the monotonic time since `origin`.
    wall_origin_ms: u64,
    origin: Instant,
    /// [`AuditReadHook`], when a test installs one.
    #[cfg(test)]
    audit_read_hook: Arc<Mutex<Option<AuditReadHook>>>,
}

impl JournalBootstrapStore {
    /// Folds `journal` for node `node`, whose node realm the caller names as `node_realm`.
    ///
    /// A journal whose claim or accounts are corrupt, which is read-only, or whose claim names another realm than
    /// `node_realm`, gives a handle on which every method is `Unavailable` (never a fresh, unclaimed node).
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] when the journal's lock is poisoned.
    pub(crate) fn open(
        journal: Arc<Mutex<dyn Journal>>,
        node: NodeId,
        node_realm: RealmId,
        wall_origin_ms: u64,
    ) -> Result<Self, StoreError> {
        let (fold, damaged) = {
            let j = journal.lock().map_err(|_| StoreError::Unavailable)?;
            open_fold(&*j, node_realm)
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                journal,
                fold,
                damaged,
                node_realm,
            })),
            node,
            wall_origin_ms,
            origin: Instant::now(),
            #[cfg(test)]
            audit_read_hook: Arc::new(Mutex::new(None)),
        })
    }

    /// Installs (or with `None` removes) the hook [`Self::audit_records`] runs at each [`AuditReadPoint`] of an attempt.
    #[cfg(test)]
    pub(crate) fn set_audit_read_hook(&self, hook: Option<AuditReadHook>) {
        if let Ok(mut h) = self.audit_read_hook.lock() {
            *h = hook;
        }
    }

    /// Runs the installed hook, if any, for `attempt` at `point`. Only the hook's own mutex is held, never a store lock.
    #[cfg(test)]
    fn run_audit_read_hook(&self, attempt: u8, point: AuditReadPoint) {
        if let Ok(mut h) = self.audit_read_hook.lock()
            && let Some(f) = h.as_mut()
        {
            f(attempt, point);
        }
    }

    /// Now, in Unix nanoseconds on the audit clock; `None` past `i64`.
    pub(crate) fn now_unix_ns(&self) -> Option<i64> {
        let mono = u64::try_from(self.origin.elapsed().as_millis()).ok()?;
        crate::mgmt::claim_audit::unix_ns(self.wall_origin_ms.checked_add(mono)?)
    }

    /// Appends the J1 record of `e` as an audit-only event (a refusal, which changes no state), through
    /// [`Journal::append_audit_event`]: admitted at `mutation-floor`, so a refusal is still recorded when the audit
    /// share is nearly full (SEAM-18 §3.7, §3.9).
    ///
    /// # Errors
    /// `Unavailable` when the record cannot be built or the handle is damaged; the journal's persistence error.
    pub(crate) fn append_audit(
        &self,
        e: crate::mgmt::claim_audit::ClaimEvent,
    ) -> Result<(), StoreError> {
        let at = self.now_unix_ns().ok_or(StoreError::Unavailable)?;
        let (_, _, bytes) = crate::mgmt::claim_audit::record(*self.node.as_bytes(), at, e)
            .map_err(|_| StoreError::Unavailable)?;
        self.append_audit_bytes(&bytes)
    }

    /// The highest sequence number the host journal has given (its last committed frame; `None` for an empty journal).
    /// Every record appended later has a higher one, and every audit record already held, live or compacted, a lower
    /// or equal one (compaction leaves its header frame above them), so it is "now" for `GET /v1/events`.
    ///
    /// # Errors
    /// `Unavailable` for a damaged or read-only handle.
    pub(crate) fn journal_head(&self) -> Result<Option<u64>, StoreError> {
        self.with(|_, j| Ok(j.frames().iter().map(|f| f.seq).max()))
    }

    /// The host journal's `0x0100` records above `after` (every one for `None`), at most `limit` of them, as
    /// `(seq, payload)` in ascending seq with no seq twice: from the compacted `audit-` files and the live log, a record
    /// in both taken once, from the `audit-` file (`GET /v1/system/audit`, SEAM-18 §3.10).
    ///
    /// The store's locks are held only briefly: to check that the journal is settled, to list the `audit-` files that
    /// can hold a record above `after` with the list's generation, and to copy at most `limit` live records above
    /// `after` (filtered before they are copied). The files are read outside the locks, in seq order, and the read
    /// stops once `limit` archived records are collected, so a writer never waits for the history. The locks are then
    /// taken again: the journal must still be settled and the list's generation unchanged. A read that failed (a listed
    /// file gone, renamed or unreadable) or a list that changed is retried once from the start; a second miss is
    /// `Unavailable`, never a short or empty page.
    ///
    /// # Errors
    /// `Unavailable` for a damaged or read-only handle (before or after the read), or a second failed attempt.
    pub(crate) fn audit_records(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<AuditRecords, StoreError> {
        let above = |s: u64| after.is_none_or(|a| s > a);
        for attempt in 0..2u8 {
            // SEAM-20 INV-ERR-13: `with` refuses a damaged or read-only journal, so nothing is read before it settles
            let (live, window) = self.with(|_, j| {
                let mut live: Vec<&Frame> = j
                    .frames()
                    .iter()
                    .filter(|f| f.record_type == AUDIT_RECORD && above(f.seq))
                    .collect();
                if !live.is_sorted_by_key(|f| f.seq) {
                    live.sort_by_key(|f| f.seq);
                }
                let live: Vec<(u64, Vec<u8>)> = live
                    .into_iter()
                    .take(limit)
                    .map(|f| (f.seq, f.payload.clone()))
                    .collect();
                Ok((live, j.audit_window(after)))
            })?;
            #[cfg(test)]
            self.run_audit_read_hook(attempt, AuditReadPoint::BeforeRead);
            // outside the locks: only the listed files, in seq order, until `limit` archived records are collected
            let mut frames = window.frames();
            let mut archived = Vec::new();
            #[cfg(test)]
            let mut mid_read_hooked = false;
            let read = loop {
                if archived.len() >= limit {
                    break Ok(());
                }
                match frames.next() {
                    None => break Ok(()),
                    Some(Ok(f)) => {
                        #[cfg(test)]
                        if !mid_read_hooked {
                            mid_read_hooked = true;
                            self.run_audit_read_hook(attempt, AuditReadPoint::MidRead);
                        }
                        if f.record_type == AUDIT_RECORD && above(f.seq) {
                            archived.push((f.seq, f.payload));
                        }
                    }
                    Some(Err(e)) => break Err(e),
                }
            };
            let files_opened = frames.opened();
            let held = self.with(|_, j| Ok(j.audit_generation() == window.generation()))?;
            match read {
                Ok(()) if held => {
                    let mut by_seq = std::collections::BTreeMap::new();
                    for (s, p) in archived.into_iter().chain(live) {
                        by_seq.entry(s).or_insert(p);
                    }
                    return Ok(AuditRecords {
                        records: by_seq.into_iter().take(limit).collect(),
                        files_opened,
                    });
                }
                read => tracing::warn!(
                    attempt,
                    list_held = held,
                    error = ?read.err(),
                    "audit read: a listed audit- file failed or the list changed during the read"
                ),
            }
        }
        Err(StoreError::Unavailable)
    }

    /// Refolds the handle from the journal as [`Self::open`] does, after an in-place rebuild of the journal (SEAM-17
    /// §3.19 Journal rebuild row): the rebuild proved every frame on disk is one this handle saw acknowledged and cut
    /// the rest, so an unknown outcome's latch has no batch left to miss. The verdict is the open's on the same frames,
    /// exactly what a restart refolds; damage stays damage.
    ///
    /// # Errors
    /// `Unavailable` when a lock is poisoned.
    pub(crate) fn refold_after_rebuild(&self) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().map_err(|_| StoreError::Unavailable)?;
        let journal = Arc::clone(&inner.journal);
        let j = journal.lock().map_err(|_| StoreError::Unavailable)?;
        let (fold, damaged) = open_fold(&*j, inner.node_realm);
        inner.fold = fold;
        inner.damaged = damaged;
        Ok(())
    }

    /// Whether the audit share still admits a mutation's record: below `mutation-floor` (SEAM-18 §3.9). A route whose
    /// side effect lands outside the journal (the KMS's unseal share) asks first, so it is refused rather than performed
    /// unaudited; a journal that cannot say (a test double) admits.
    ///
    /// # Errors
    /// `Unavailable` for a damaged or read-only handle.
    pub(crate) fn audit_admits_mutation(&self) -> Result<bool, StoreError> {
        use nv_stx_telemetry::audit::proto::ReserveTier;
        self.with(|_, j| {
            Ok(!matches!(
                j.audit_tier(),
                Some(ReserveTier::MutationFloor | ReserveTier::RecoveryFloor)
            ))
        })
    }

    /// Appends one audit-only J1 event, its exact SEAM-18 bytes, through [`Journal::append_audit_event`].
    ///
    /// # Errors
    /// `Unavailable` when the bytes do not decode or the handle is damaged; the journal's persistence error (an
    /// unknown outcome latches the handle).
    pub(crate) fn append_audit_bytes(&self, bytes: &[u8]) -> Result<(), StoreError> {
        let ev = decode(bytes).map_err(|_| StoreError::Unavailable)?;
        self.with(|inner, j| {
            j.append_audit_event(&ev).map(|_| ()).map_err(|e| {
                let mapped = persist_error(&e);
                if mapped == StoreError::OutcomeUnknown {
                    inner.damaged = true;
                }
                mapped
            })
        })
    }

    /// The node realm persisted in `journal`, read before any handle exists so the agent reuses it at every start and
    /// never mints a second one (S4c; SEAM-17 0.15 §3.13.1 key 7): the claim's realm, or, with the claim record lost,
    /// the realm of the node's accounts. `Ok(None)` only for a journal with neither and no damage (a fresh node, which
    /// mints its realm once and passes it to [`Self::open`]).
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] for a damaged or read-only journal, or accounts of more than one realm: never `None`,
    /// so lost or corrupt state never reads as a fresh node.
    pub(crate) fn persisted_node_realm(
        journal: &Arc<Mutex<dyn Journal>>,
    ) -> Result<Option<RealmId>, StoreError> {
        let j = journal.lock().map_err(|_| StoreError::Unavailable)?;
        if j.read_only() {
            return Err(StoreError::Unavailable);
        }
        let fold = Fold::from_frames(j.frames()).ok_or(StoreError::Unavailable)?;
        if let Some(c) = fold.claim.as_ref() {
            return Ok(Some(c.realm));
        }
        let mut realms = fold.accounts.iter().map(|a| a.record.realm);
        match realms.next() {
            None => Ok(None),
            Some(first) if realms.all(|r| r == first) => Ok(Some(first)),
            Some(_) => Err(StoreError::Unavailable),
        }
    }

    /// The node realm in force: the folded claim's when one exists, else the one named at open.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] while the handle is damaged or the journal read-only.
    pub(crate) fn node_realm(&self) -> Result<RealmId, StoreError> {
        self.with(|inner, _| {
            Ok(inner
                .fold
                .claim
                .as_ref()
                .map_or(inner.node_realm, |c| c.realm))
        })
    }

    /// The active account of `principal` in the node realm: its login, credential generation and node roles
    /// (S1.5 PR-3: the session's current standing at every use, SEAM-14 §3.7, and the `/v1/me` body). A disabled or
    /// revoked account, or one of another principal, is `None`.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] while the handle is damaged or the journal read-only.
    pub(crate) fn active_account_of(
        &self,
        principal: PrincipalId,
    ) -> Result<Option<(LoginName, CredentialGeneration, Vec<String>)>, StoreError> {
        self.with(|inner, _| {
            Ok(inner
                .fold
                .accounts
                .iter()
                .rev()
                .find(|a| a.record.principal_id == principal)
                .filter(|a| a.record.state == CredentialState::Active)
                .map(|a| (a.login.clone(), a.record.generation, a.roles.clone())))
        })
    }

    /// Every account of the node realm, as last journalled (S0.7 WP-M0-07 task 7, `GET /v1/system/accounts`), by login.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] while the handle is damaged or the journal read-only.
    pub(crate) fn accounts(&self) -> Result<Vec<AccountRecord>, StoreError> {
        self.with(|inner, _| {
            let mut all = inner.fold.accounts.clone();
            all.sort_by(|a, b| a.login.cmp(&b.login));
            Ok(all)
        })
    }

    /// Writes `account`, a node administrator's new account, with its `audit` record in one batch (S0.7 WP-M0-07 task
    /// 7). A taken login (any account of the realm, disabled or revoked included) writes nothing.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] for an account of another realm, at a later generation, not active, holding
    /// `node.admin`, or a step the refold would refuse (nothing written); the journal's persistence error.
    pub(crate) fn create_account(
        &self,
        account: AccountRecord,
        audit: (u16, u16, Vec<u8>),
    ) -> Result<AccountWrite, StoreError> {
        self.with(|inner, j| {
            // the first administrator is the claim consume's alone (SEAM-14 §3.19); this path grants no node.admin
            if account.record.realm != inner.node_realm
                || account.record.generation != CredentialGeneration::FIRST
                || account.record.state != CredentialState::Active
                || is_admin(&account)
            {
                return Err(StoreError::Unavailable);
            }
            if inner
                .fold
                .accounts
                .iter()
                .any(|a| a.record.realm == account.record.realm && a.login == account.login)
            {
                return Ok(AccountWrite::LoginTaken);
            }
            if inner
                .fold
                .accounts
                .iter()
                .any(|a| a.record.credential_id == account.record.credential_id)
                || !account_step_ok(&inner.fold.accounts, &account)
            {
                return Err(StoreError::Unavailable);
            }
            let bytes = codec::encode_account(&account).map_err(|_| StoreError::Unavailable)?;
            append(
                inner,
                j,
                &[(ACCOUNT_RECORD_TYPE, PAYLOAD_VERSION, bytes), audit],
            )?;
            inner.fold.put_account(account);
            Ok(AccountWrite::Written)
        })
    }

    /// Disables the active account of `principal` (S0.7 WP-M0-07 task 7): its next credential generation in state
    /// disabled, written with the record `audit` builds from it, in one batch. Its sessions stop at their next use (the
    /// standing check reads [`JournalBootstrapStore::active_account_of`]). An account already disabled writes nothing.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] at the last generation or when `audit` fails (nothing written); the journal's
    /// persistence error.
    pub(crate) fn disable_account(
        &self,
        principal: PrincipalId,
        audit: impl FnOnce(&AccountRecord) -> Result<(u16, u16, Vec<u8>), StoreError>,
    ) -> Result<Disable, StoreError> {
        self.with(|inner, j| {
            let Some(current) = inner
                .fold
                .accounts
                .iter()
                .find(|a| a.record.principal_id == principal)
                .cloned()
            else {
                return Ok(Disable::NotFound);
            };
            // never the node's administrator: disabling the last one would leave the node with none (fail closed)
            if is_admin(&current) {
                return Ok(Disable::Admin);
            }
            if current.record.state != CredentialState::Active {
                return Ok(Disable::Unchanged(current));
            }
            let next = AccountRecord {
                record: LocalCredentialRecord {
                    generation: current
                        .record
                        .generation
                        .next()
                        .map_err(|_| StoreError::Unavailable)?,
                    state: CredentialState::Disabled,
                    ..current.record.clone()
                },
                ..current
            };
            if !account_step_ok(&inner.fold.accounts, &next) {
                return Err(StoreError::Unavailable);
            }
            let bytes = codec::encode_account(&next).map_err(|_| StoreError::Unavailable)?;
            let record = audit(&next)?;
            append(
                inner,
                j,
                &[(ACCOUNT_RECORD_TYPE, PAYLOAD_VERSION, bytes), record],
            )?;
            inner.fold.put_account(next.clone());
            Ok(Disable::Disabled(next))
        })
    }

    /// Runs `f` under the state lock, then the journal lock, after the latch check.
    fn with<T>(
        &self,
        f: impl FnOnce(&mut Inner, &mut dyn Journal) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut inner = self.inner.lock().map_err(|_| StoreError::Unavailable)?;
        let journal = Arc::clone(&inner.journal);
        let mut j = journal.lock().map_err(|_| StoreError::Unavailable)?;
        // checked on every call, not only at open: another writer's failed I/O makes the shared journal read-only, and
        // the fold may then lack a batch that is durable on disk
        if inner.damaged || j.read_only() {
            return Err(StoreError::Unavailable);
        }
        f(&mut inner, &mut *j)
    }
}

impl BootstrapStore for JournalBootstrapStore {
    fn claim(&self) -> Result<Option<ActivationClaim>, StoreError> {
        self.with(|inner, _| Ok(inner.fold.claim.as_ref().map(|r| r.claim.clone())))
    }

    fn has_node_admin(&self) -> Result<bool, StoreError> {
        self.with(|inner, _| {
            Ok(inner
                .fold
                .accounts
                .iter()
                .any(|a| a.record.state == CredentialState::Active && is_admin(a)))
        })
    }

    fn put_claim(
        &mut self,
        claim: ActivationClaim,
        expected_rev: Option<u64>,
    ) -> Result<bool, StoreError> {
        let at = self.now_unix_ns();
        let node = *self.node.as_bytes();
        self.with(|inner, j| {
            let cas = match (inner.fold.claim.as_ref(), expected_rev) {
                // a first claim only on a node that never had one and never had an administrator in any state: a
                // revoked first administrator with a lost claim record never re-opens activation (plan L4)
                (None, None) => !inner.fold.accounts.iter().any(is_admin),
                (Some(stored), Some(rev)) => stored.claim.rev == rev,
                _ => false,
            };
            if !cas {
                return Ok(false);
            }
            let rec = NodeActivationRecord {
                claim,
                realm: inner.node_realm,
            };
            if !claim_step_ok(inner.fold.claim.as_ref(), &rec) {
                return Ok(false);
            }
            // a renewal (an open claim's secret replaced, `Bootstrap::renew`) carries its J1 mgt.claim.renewed record
            // in the same batch (SEAM-18 OD-TEL-23), built before anything is written
            let renewed = inner.fold.claim.as_ref().is_some_and(|s| {
                s.claim.state == ClaimState::Open
                    && rec.claim.state == ClaimState::Open
                    && rec.claim.claim_id == s.claim.claim_id
                    && rec.claim.secret_generation > s.claim.secret_generation
            });
            let audit = if renewed {
                Some(
                    crate::mgmt::claim_audit::record(
                        node,
                        at.ok_or(StoreError::Unavailable)?,
                        crate::mgmt::claim_audit::ClaimEvent::Renewed {
                            claim_id: *rec.claim.claim_id.as_bytes(),
                            secret_generation: rec.claim.secret_generation,
                        },
                    )
                    .map_err(|e| {
                        tracing::warn!(error = %e, "node claim: the renewal's audit record could not be built");
                        StoreError::Unavailable
                    })?,
                )
            } else {
                None
            };
            let bytes = codec::encode_node_activation(&rec).map_err(|_| StoreError::Unavailable)?;
            let mut batch = vec![(CLAIM_RECORD_TYPE, PAYLOAD_VERSION, bytes)];
            batch.extend(audit);
            // the renewed claim and its audit record in one batch: both durable or neither
            append(inner, j, &batch)?;
            inner.fold.claim = Some(rec);
            Ok(true)
        })
    }

    fn commit_consume(
        &mut self,
        consumed: ActivationClaim,
        expected_rev: u64,
        admin: FirstAdmin,
    ) -> Result<CommitOutcome, StoreError> {
        let at = self.now_unix_ns();
        self.with(|inner, j| {
            // SEAM-14 INV-AUZ-04: the first administrator is the node realm's; another realm is a caller error, never
            // a closed bootstrap, and nothing is written (S4 gate S4-7)
            if admin.record.realm != inner.node_realm {
                return Err(StoreError::Unavailable);
            }
            let open_at_rev = inner.fold.claim.as_ref().is_some_and(|c| {
                c.claim.rev == expected_rev
                    && c.claim.state == ClaimState::Open
                    && c.claim.claim_id == consumed.claim_id
            });
            if !open_at_rev {
                return Ok(CommitOutcome::ClaimMoved);
            }
            if inner.fold.accounts.iter().any(is_admin) {
                return Ok(CommitOutcome::AdminExists);
            }
            if inner.fold.accounts.iter().any(|a| a.login == admin.login) {
                return Ok(CommitOutcome::LoginTaken);
            }
            let claim = NodeActivationRecord {
                claim: consumed,
                realm: inner.node_realm,
            };
            let account = AccountRecord {
                login: admin.login,
                record: admin.record,
                roles: vec![NODE_ADMIN_ROLE.to_owned()],
            };
            // the consumed claim names this administrator, and both records are steps the refold accepts
            let names_admin = claim.claim.state
                == (ClaimState::Consumed {
                    by: account.record.principal_id,
                });
            if !names_admin
                || !claim_step_ok(inner.fold.claim.as_ref(), &claim)
                || !account_step_ok(&inner.fold.accounts, &account)
            {
                return Err(StoreError::Unavailable);
            }
            let claim_bytes =
                codec::encode_node_activation(&claim).map_err(|_| StoreError::Unavailable)?;
            let account_bytes =
                codec::encode_account(&account).map_err(|_| StoreError::Unavailable)?;
            // SEAM-18 OD-TEL-23: the consume's J1 audit record, built before anything is written
            let audit = crate::mgmt::claim_audit::record(
                *self.node.as_bytes(),
                at.ok_or(StoreError::Unavailable)?,
                crate::mgmt::claim_audit::ClaimEvent::Consumed {
                    claim_id: *claim.claim.claim_id.as_bytes(),
                },
            )
            .map_err(|e| {
                tracing::warn!(error = %e, "node claim: the consume's audit record could not be built");
                StoreError::Unavailable
            })?;
            // the consumed claim, the administrator and the audit record in one batch: all durable or none
            append(
                inner,
                j,
                &[
                    (CLAIM_RECORD_TYPE, PAYLOAD_VERSION, claim_bytes),
                    (ACCOUNT_RECORD_TYPE, PAYLOAD_VERSION, account_bytes),
                    audit,
                ],
            )?;
            inner.fold.claim = Some(claim);
            inner.fold.put_account(account);
            Ok(CommitOutcome::Committed)
        })
    }
}

impl LocalCredentialStore for JournalBootstrapStore {
    fn store_scope(&self) -> AuthorityScope {
        AuthorityScope::Node(self.node)
    }

    fn lookup(
        &self,
        realm: RealmId,
        login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError> {
        self.with(|inner, _| {
            // SEAM-14 INV-AUZ-04: this store holds the node realm only; no other realm has an account here
            if realm != inner.node_realm {
                return Ok(None);
            }
            Ok(inner
                .fold
                .accounts
                .iter()
                .find(|a| a.record.realm == realm && &a.login == login)
                .map(|a| a.record.clone()))
        })
    }

    fn record_verified(
        &self,
        credential: CredentialId,
        generation: CredentialGeneration,
        rehash: Option<PhcString>,
    ) -> Result<Recorded, StoreError> {
        self.with(|inner, j| {
            // per SEAM-14 §3.4 (0.15), the verification is checked against the current record, rehash or not. A
            // credential gone, no longer Active or at another generation (a reset, disable or revoke landed during the
            // hash) is Stale: nothing is written and the login is refused, and a stale rehash never overwrites a newer
            // verifier
            let Some(current) = inner
                .fold
                .accounts
                .iter()
                .find(|a| a.record.credential_id == credential)
            else {
                return Ok(Recorded::Stale);
            };
            if current.record.state != CredentialState::Active
                || current.record.generation != generation
            {
                return Ok(Recorded::Stale);
            }
            let Some(verifier) = rehash else {
                return Ok(Recorded::Current);
            };
            let next = AccountRecord {
                record: LocalCredentialRecord {
                    verifier,
                    ..current.record.clone()
                },
                ..current.clone()
            };
            let bytes = codec::encode_account(&next).map_err(|_| StoreError::Unavailable)?;
            append(inner, j, &[(ACCOUNT_RECORD_TYPE, PAYLOAD_VERSION, bytes)])?;
            inner.fold.put_account(next);
            Ok(Recorded::Current)
        })
    }
}

/// The fold owner of `0x8023` kind 4 and `0x8060` (SEAM-19 0.44 compaction folding; SEAM-14 §3.19, SEAM-17 §3.13.1;
/// plan §8.10.2, §8.18): a pure value (MED-2), holding nothing but the codec.
pub(crate) struct BootstrapFold;

impl FoldOwner for BootstrapFold {
    fn record_types(&self) -> &'static [u16] {
        &[CLAIM_RECORD_TYPE, ACCOUNT_RECORD_TYPE]
    }

    /// `0x8023` kind 4: `(4, claim_id)` (nv-stx7's §8.18 consent); every other kind is SEAM-23's and kept verbatim
    /// (`None`). `0x8060`: the `credential_id`. A frame that does not decode is damage, never a drop.
    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        if f.payload_version != PAYLOAD_VERSION {
            return Err(FoldError::Undecodable("an unknown payload version"));
        }
        match f.record_type {
            CLAIM_RECORD_TYPE => match codec::decode_claim_record(&f.payload, f.payload_version) {
                Ok(ClaimRecord::NodeActivation(rec)) => {
                    let mut k = vec![4u8];
                    k.extend_from_slice(rec.claim.claim_id.as_bytes());
                    Ok(Some(FoldKey(k)))
                }
                // SEAM-23 INV-CON-07: console pairing, transfer, reauthorization and join claims never fold here
                Ok(ClaimRecord::Other(_)) => Ok(None),
                Err(_) => Err(FoldError::Undecodable("a 0x8023 frame does not decode")),
            },
            ACCOUNT_RECORD_TYPE => codec::decode_account(&f.payload, f.payload_version)
                .map(|a| Some(FoldKey(a.record.credential_id.as_bytes().to_vec())))
                .map_err(|_| FoldError::Undecodable("a 0x8060 frame does not decode")),
            _ => Err(FoldError::Undecodable("not a bootstrap record type")),
        }
    }

    /// A kind-4 claim's older revisions may go beside its latest. An account's older record may go only at a strictly
    /// lower generation than the kept one: equal generations (rehash records) are all kept.
    fn may_drop(&self, superseded: &Frame, kept: &Frame) -> Result<bool, FoldError> {
        match superseded.record_type {
            CLAIM_RECORD_TYPE => Ok(true),
            ACCOUNT_RECORD_TYPE => {
                let generation = |f: &Frame| {
                    codec::decode_account(&f.payload, f.payload_version)
                        .map(|a| a.record.generation.get())
                        .map_err(|_| FoldError::Undecodable("a 0x8060 frame does not decode"))
                };
                // SEAM-14 INV-AUZ-04: a generation floor is never lost: only a strictly older one folds
                Ok(generation(superseded)? < generation(kept)?)
            }
            _ => Err(FoldError::Undecodable("not a bootstrap record type")),
        }
    }

    /// The open-time fold over `full` and over `folded` both succeed (every step legal, so a reopened claim or a
    /// lowered generation refuses the compaction) and give the same claim and the same accounts; every `0x8023` frame
    /// that decodes as another kind is in `folded` (decoded here, independent of [`Self::key`]).
    fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError> {
        let own = |v: &[&Frame]| v.iter().map(|f| (*f).clone()).collect::<Vec<Frame>>();
        let whole = Fold::from_frames(&own(full))
            .ok_or(FoldError::Refused("the bootstrap history does not fold"))?;
        let kept = Fold::from_frames(&own(folded)).ok_or(FoldError::Refused(
            "the folded bootstrap records do not fold",
        ))?;
        if whole.claim != kept.claim {
            return Err(FoldError::Refused("the folded claim differs"));
        }
        let sorted = |mut a: Vec<AccountRecord>| {
            a.sort_by_key(|r| *r.record.credential_id.as_bytes());
            a
        };
        if sorted(whole.accounts) != sorted(kept.accounts) {
            return Err(FoldError::Refused("the folded accounts differ"));
        }
        // SEAM-23 INV-CON-07: another kind's claim (a consumed console pairing included) is never dropped
        for f in full.iter().filter(|f| f.record_type == CLAIM_RECORD_TYPE) {
            let other = matches!(
                codec::decode_claim_record(&f.payload, f.payload_version),
                Ok(ClaimRecord::Other(_))
            );
            if other && !folded.iter().any(|g| g.seq == f.seq && *g == *f) {
                return Err(FoldError::Refused("a claim of another kind is dropped"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    /// The audit clock's start-up wall time in the tests (2026-10-26).
    const WALL_MS: u64 = 1_793_000_000_000;
    use std::fs::{self, OpenOptions};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    use nv_stx_auth::AuthError;
    use nv_stx_auth::local::{LocalAccountAuthenticator, PasswordPolicy, SecretBytes};
    use nv_stx_auth::node::bootstrap::{Bootstrap, ClaimProof};
    use nv_stx_auth::token::TokenHash;
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    use nv_stx_types::id::{EnrollmentClaimId, PrincipalId};

    // ---- fixtures ----

    struct TmpDir(PathBuf);
    impl Drop for TmpDir {
        fn drop(&mut self) {
            clear(&self.0);
        }
    }
    /// Removes a test journal directory and its `<dir>.audit` sibling, the store's audit directory
    /// (`journal::store::audit_dir_of`), which lies OUTSIDE the directory. Removing only the directory leaked the sibling
    /// into the shared temp dir (14 041 of them on the train builder, 23 Nov 2026), and a later test process given the
    /// same pid, counter and tag opened a fresh journal beside its orphan `audit-` files: read-only, the store's right
    /// answer to an unproven orphan, and two train evictions (`ReadOnly` at the first append).
    fn clear(p: &Path) {
        let _ = fs::remove_dir_all(p);
        let _ = fs::remove_dir_all(crate::journal::store::audit_dir_of(p));
    }
    fn tmp(tag: &str) -> TmpDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "nvstx-bootstrap-store-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        clear(&p);
        TmpDir(p)
    }

    /// The fixture's isolation (two train evictions, 23 Nov 2026). The stale sibling as found on the train builder (an
    /// empty `audit-0000000000000003.nvj` in `<dir>.audit`) opens a fresh journal read-only: the store's answer, which is
    /// right. `clear` removes it, so the same journal then opens writable and appends; and a dropped `TmpDir` leaves no
    /// sibling behind.
    #[test]
    fn a_test_journal_never_meets_a_stale_audit_sibling() {
        let d = tmp("stale-sibling");
        let audit = crate::journal::store::audit_dir_of(&d.0);
        fs::create_dir_all(&audit).unwrap();
        fs::write(audit.join("audit-0000000000000003.nvj"), b"").unwrap();
        let s = Store::open_settled(&d.0, NODE_BYTES).unwrap();
        assert!(
            s.read_only().is_some(),
            "a stale audit- sibling opens read-only"
        );
        drop(s);
        clear(&d.0);
        let j = open_store(&d.0);
        let ev = decode(&audit_event_bytes()).unwrap();
        assert!(j.lock().unwrap().append_audit_event(&ev).is_ok());
        drop(j);
        let path = d.0.clone();
        drop(d);
        assert!(!path.exists() && !audit.exists(), "TmpDir removes both");
    }

    const NODE_BYTES: [u8; 16] = [7; 16];
    /// A well-formed Argon2id verifier at the floor (the codec's golden vector); never verified against.
    const PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$lJEYvFCBMfcoXmiagrm8RQ$KY5FQjw/005FmC2GYtXCuNhLC80+VtKpIJKT3WDjuVM";
    const PW: &[u8] = b"correct horse battery staple";

    fn id16(n: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = 0x40;
        b[15] = n;
        b
    }
    fn node() -> NodeId {
        NodeId::from_bytes(id16(9)).unwrap()
    }
    fn realm() -> RealmId {
        RealmId::from_bytes(id16(1)).unwrap()
    }
    /// A tenant or namespace realm: never the node realm.
    fn other_realm() -> RealmId {
        RealmId::from_bytes(id16(2)).unwrap()
    }
    fn claim_id(n: u8) -> EnrollmentClaimId {
        EnrollmentClaimId::from_bytes(id16(50 + n)).unwrap()
    }
    fn principal(n: u8) -> PrincipalId {
        PrincipalId::from_bytes(id16(100 + n)).unwrap()
    }
    fn credential(n: u8) -> CredentialId {
        CredentialId::from_bytes(id16(150 + n)).unwrap()
    }
    fn name(s: &str) -> LoginName {
        LoginName::new(s).unwrap()
    }
    fn generation(n: u64) -> CredentialGeneration {
        CredentialGeneration::new(n).unwrap()
    }
    /// The floor policy: the cheapest the contract allows, never below it.
    fn policy() -> PasswordPolicy {
        PasswordPolicy::new(19_456, 2, 1).unwrap()
    }
    fn pw() -> SecretBytes {
        SecretBytes::new_password(PW).unwrap()
    }

    fn open_claim(n: u8) -> ActivationClaim {
        ActivationClaim {
            claim_id: claim_id(n),
            secret_hash: TokenHash::of("the claim secret"),
            secret_generation: 1,
            state: ClaimState::Open,
            rev: 1,
        }
    }
    fn consumed(c: &ActivationClaim, by: PrincipalId) -> ActivationClaim {
        ActivationClaim {
            state: ClaimState::Consumed { by },
            rev: c.rev + 1,
            ..c.clone()
        }
    }
    fn record(
        cred: u8,
        who: u8,
        in_realm: RealmId,
        gen_: u64,
        state: CredentialState,
    ) -> LocalCredentialRecord {
        LocalCredentialRecord {
            credential_id: credential(cred),
            principal_id: principal(who),
            realm: in_realm,
            verifier: PhcString::from_stored(PHC.to_owned()),
            generation: generation(gen_),
            must_change: false,
            state,
        }
    }
    fn admin(in_realm: RealmId) -> FirstAdmin {
        FirstAdmin {
            login: name("admin1"),
            record: record(1, 1, in_realm, 1, CredentialState::Active),
        }
    }
    fn account(login: &str, rec: LocalCredentialRecord, roles: &[&str]) -> AccountRecord {
        AccountRecord {
            login: name(login),
            record: rec,
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        }
    }

    /// An encoded J1 session event of this test node.
    fn audit_event_bytes() -> Vec<u8> {
        let ev = crate::mgmt::session_audit::event(
            [0x44; 16],
            NODE_BYTES,
            1_793_000_000_000_000_000,
            [0x22; 16],
            [0x33; 16],
            crate::mgmt::session_audit::SessionEvent::Created,
        );
        nv_stx_telemetry::audit::encode(&ev).unwrap()
    }

    /// A journal of `files` compactions of `per` audit events each, then `live` more in the live log; returns the
    /// events' seqs in order.
    fn audit_journal(
        tag: &str,
        files: usize,
        per: usize,
        live: usize,
    ) -> (TmpDir, SharedStore, Vec<u64>) {
        let d = tmp(tag);
        let j = open_store(&d.0);
        let ev = decode(&audit_event_bytes()).unwrap();
        let mut seqs = Vec::new();
        for f in 0..=files {
            for _ in 0..if f < files { per } else { live } {
                seqs.push(j.lock().unwrap().append_audit_event(&ev).unwrap());
            }
            if f < files {
                let r = j.lock().unwrap().compact(&[&BootstrapFold]);
                assert!(matches!(r, Ok(Some(_))), "{r:?}");
            }
        }
        (d, j, seqs)
    }

    fn seqs_of(r: &AuditRecords) -> Vec<u64> {
        r.records.iter().map(|(s, _)| *s).collect()
    }

    /// The `audit-` files on disk, in name order.
    fn audit_files_on_disk(d: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(crate::journal::store::audit_dir_of(d))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("audit-"))
            })
            .collect();
        v.sort();
        v
    }

    /// #1310 MED-1 (b): the audit read opens only the `audit-` files that can hold a record above its position, stops
    /// once it has its window, and every page built from the window equals the page built from the whole history (the
    /// oracle: a full read through the same store, every position and page size).
    #[test]
    fn the_audit_read_opens_only_the_files_above_its_position() {
        use crate::mgmt::audit_read::{Query, list_view};
        let (_d, j, seqs) = audit_journal("audit-window", 6, 3, 2);
        let h = handle(&j);
        let all = h.audit_records(None, usize::MAX).unwrap();
        assert_eq!(seqs_of(&all), seqs, "every record, each once, in order");
        assert_eq!(all.files_opened, 6);
        let files = j.lock().unwrap().audit_window(None).files().to_vec();
        assert_eq!(files.len(), 6);
        let above = |a: u64, n: usize| -> Vec<u64> {
            seqs.iter().copied().filter(|s| *s > a).take(n).collect()
        };
        // after the fifth file's last position: the sixth file only
        let w = h.audit_records(Some(files[4]), 3).unwrap();
        assert_eq!((w.files_opened, seqs_of(&w)), (1, above(files[4], 3)));
        // after the last file: no file at all, the live records only
        let w = h.audit_records(Some(files[5]), 3).unwrap();
        assert_eq!((w.files_opened, seqs_of(&w)), (0, above(files[5], 3)));
        assert_eq!(seqs_of(&w).len(), 2);
        // from the start with a small window: the read stops inside the first file
        let w = h.audit_records(None, 2).unwrap();
        assert_eq!((w.files_opened, seqs_of(&w)), (1, seqs[..2].to_vec()));
        // the same page as from the whole history, for every position and page size
        let p = [0x11; 16];
        for after in std::iter::once(None).chain(seqs.iter().map(|s| Some(*s))) {
            for n in 1..=4 {
                let q = Query {
                    page_size: n,
                    after,
                };
                let w = h.audit_records(after, n + 1).unwrap();
                assert_eq!(
                    serde_json::to_string(&list_view(&w.records, q, &p, &node())).unwrap(),
                    serde_json::to_string(&list_view(&all.records, q, &p, &node())).unwrap(),
                    "{after:?} {n}"
                );
            }
        }
    }

    /// #1310 MED-1 (a): a list parked IN THE MIDDLE of its archive read (after its first archived frame, an `audit-`
    /// file open) blocks no writer: an audit append through the same store completes while it is parked, and a
    /// compaction meanwhile changes the `audit-` list, so the list reads again once and its page equals a fresh read's.
    /// A read that held the state or journal lock across the archive read would hold it here, and the append would
    /// time out (the review's mutant of #1310's follow-up: the read loop moved into `with()`).
    #[test]
    fn a_writer_is_not_blocked_by_a_parked_audit_list() {
        use std::sync::mpsc;
        use std::time::Duration;
        let (_d, j, seqs) = audit_journal("audit-park", 2, 2, 1);
        let h = Arc::new(handle(&j));
        let (parked_tx, parked_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&attempts);
        h.set_audit_read_hook(Some(Box::new(move |a, point| match point {
            AuditReadPoint::BeforeRead => seen.lock().unwrap().push(a),
            AuditReadPoint::MidRead => {
                if a == 0 {
                    parked_tx.send(()).unwrap();
                    // a dropped sender (the test failed) releases the park
                    let _ = go_rx.recv();
                }
            }
        })));
        let lister = {
            let h = Arc::clone(&h);
            std::thread::spawn(move || h.audit_records(None, 100))
        };
        parked_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let writer = {
            let h = Arc::clone(&h);
            std::thread::spawn(move || {
                let r = h.append_audit_bytes(&audit_event_bytes());
                done_tx.send(()).unwrap();
                r
            })
        };
        done_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the append completes while the list is parked");
        writer.join().unwrap().unwrap();
        let r = j.lock().unwrap().compact(&[&BootstrapFold]);
        assert!(matches!(r, Ok(Some(_))), "{r:?}");
        go_tx.send(()).unwrap();
        let page = lister.join().unwrap().unwrap();
        assert_eq!(*attempts.lock().unwrap(), vec![0, 1], "read again, once");
        h.set_audit_read_hook(None);
        let fresh = h.audit_records(None, 100).unwrap();
        assert_eq!(page.records, fresh.records);
        assert_eq!(page.records.len(), seqs.len() + 1, "the append is listed");
    }

    /// #1310 MED-1 (c): a listed `audit-` file that is gone when the read reaches it makes the read start again, once.
    /// PRESERVE: back for the retry, the page is the full one. DENY: gone for both attempts, the read is refused,
    /// never a shorter page; once it is back, the read serves again.
    #[test]
    fn a_vanished_audit_file_is_read_again_once_then_refused() {
        let (d, j, _) = audit_journal("audit-vanish", 2, 2, 1);
        let h = handle(&j);
        let all = h.audit_records(None, 100).unwrap();
        assert_eq!(all.records.len(), 5);
        let last = audit_files_on_disk(&d.0).pop().unwrap();
        let moved = last.with_extension("moved");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (s, a, b) = (Arc::clone(&seen), last.clone(), moved.clone());
        h.set_audit_read_hook(Some(Box::new(move |n, point| {
            if point != AuditReadPoint::BeforeRead {
                return;
            }
            s.lock().unwrap().push(n);
            if n == 0 {
                fs::rename(&a, &b).unwrap();
            } else {
                fs::rename(&b, &a).unwrap();
            }
        })));
        assert_eq!(h.audit_records(None, 100), Ok(all.clone()));
        assert_eq!(*seen.lock().unwrap(), vec![0, 1]);
        let (a, b) = (last.clone(), moved.clone());
        h.set_audit_read_hook(Some(Box::new(move |n, point| {
            if n == 0 && point == AuditReadPoint::BeforeRead {
                fs::rename(&a, &b).unwrap();
            }
        })));
        assert_eq!(h.audit_records(None, 100), Err(StoreError::Unavailable));
        fs::rename(&moved, &last).unwrap();
        h.set_audit_read_hook(None);
        assert_eq!(h.audit_records(None, 100), Ok(all));
    }

    type Rec = (u16, u16, Vec<u8>);
    fn claim_rec(claim: ActivationClaim, in_realm: RealmId) -> Rec {
        let rec = NodeActivationRecord {
            claim,
            realm: in_realm,
        };
        (
            CLAIM_RECORD_TYPE,
            PAYLOAD_VERSION,
            codec::encode_node_activation(&rec).unwrap(),
        )
    }
    fn account_rec(a: &AccountRecord) -> Rec {
        (
            ACCOUNT_RECORD_TYPE,
            PAYLOAD_VERSION,
            codec::encode_account(a).unwrap(),
        )
    }

    type SharedStore = Arc<Mutex<Store>>;
    fn open_store(d: &Path) -> SharedStore {
        // reopens settle: a child another test spawns holds journal.lock's copy until its exec (Store::open_settled)
        Arc::new(Mutex::new(Store::open_settled(d, NODE_BYTES).unwrap()))
    }
    fn handle(j: &SharedStore) -> JournalBootstrapStore {
        JournalBootstrapStore::open(j.clone(), node(), realm(), WALL_MS).unwrap()
    }
    fn frame_count(j: &SharedStore) -> usize {
        j.lock().unwrap().frames().len()
    }
    /// A journal holding `batches`, appended raw with codec bytes (or hand-made bytes).
    fn journal_of(tag: &str, batches: &[Vec<Rec>]) -> (TmpDir, SharedStore) {
        let d = tmp(tag);
        let j = open_store(&d.0);
        for b in batches {
            j.lock().unwrap().append_batch(b).unwrap();
        }
        (d, j)
    }
    fn last_log(d: &Path) -> PathBuf {
        let mut v: Vec<PathBuf> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("log-"))
            .collect();
        v.sort();
        v.pop().unwrap()
    }

    /// Every method of a latched handle answers `Unavailable`.
    fn assert_latched(h: &JournalBootstrapStore, case: &str) {
        let mut h = h.clone();
        let un: Result<(), StoreError> = Err(StoreError::Unavailable);
        assert_eq!(h.claim(), un.map(|()| None), "{case}: claim");
        assert_eq!(
            h.has_node_admin(),
            un.map(|()| false),
            "{case}: has_node_admin"
        );
        assert_eq!(
            h.put_claim(open_claim(1), None),
            un.map(|()| false),
            "{case}: put_claim"
        );
        let c = open_claim(1);
        assert_eq!(
            h.commit_consume(consumed(&c, principal(1)), 1, admin(realm())),
            un.map(|()| CommitOutcome::Committed),
            "{case}: commit_consume"
        );
        assert_eq!(
            h.lookup(realm(), &name("admin1")),
            un.map(|()| None),
            "{case}: lookup"
        );
        assert_eq!(
            h.record_verified(credential(1), CredentialGeneration::FIRST, None),
            un.map(|()| Recorded::Current),
            "{case}: record_verified"
        );
        assert_eq!(h.node_realm(), un.map(|()| realm()), "{case}: node_realm");
    }

    /// The node claim created and consumed through the real `Bootstrap` over `h`.
    fn create_and_consume(h: &JournalBootstrapStore) {
        let b = Bootstrap::new(h.clone(), realm());
        b.create(claim_id(1)).unwrap();
        b.consume(
            claim_id(1),
            ClaimProof::LocalRoot,
            &name("admin1"),
            &pw(),
            principal(1),
            credential(1),
            &policy(),
        )
        .unwrap();
    }

    // ---- the fault-injecting journal (test builds only: S4 gate S4-5) ----

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Fault {
        Off,
        /// The batch reaches the journal, then the sync fails: `Io`, and the journal is read-only.
        IoLanded,
        /// The write fails before any byte lands: `Io`, and the journal is read-only.
        IoLost,
        Budget,
        ReadOnly,
    }

    struct FakeJournal {
        frames: Vec<Frame>,
        fault: Fault,
        read_only: bool,
    }

    impl FakeJournal {
        fn shared(frames: Vec<Frame>) -> Arc<Mutex<FakeJournal>> {
            Arc::new(Mutex::new(FakeJournal {
                frames,
                fault: Fault::Off,
                read_only: false,
            }))
        }
        fn push(&mut self, records: &[Rec]) -> u64 {
            let first = self.frames.last().map_or(1, |f| f.seq + 1);
            let last = records.len() - 1;
            for (k, (record_type, payload_version, payload)) in records.iter().enumerate() {
                let mut flags = 0;
                if k == 0 {
                    flags |= FLAG_BATCH_START;
                }
                if k == last {
                    flags |= FLAG_BATCH_END;
                }
                self.frames.push(Frame {
                    flags,
                    seq: first + k as u64,
                    record_type: *record_type,
                    payload_version: *payload_version,
                    payload: payload.clone(),
                });
            }
            first + last as u64
        }
    }

    impl Journal for FakeJournal {
        fn append_batch(&mut self, records: &[Rec]) -> Result<u64, PersistError> {
            if self.read_only {
                return Err(PersistError::ReadOnly);
            }
            match self.fault {
                Fault::Off => Ok(self.push(records)),
                Fault::IoLanded => {
                    self.push(records);
                    self.read_only = true;
                    Err(PersistError::Io(io::Error::other("injected: sync failed")))
                }
                Fault::IoLost => {
                    self.read_only = true;
                    Err(PersistError::Io(io::Error::other("injected: write failed")))
                }
                Fault::Budget => Err(PersistError::Budget),
                Fault::ReadOnly => {
                    self.read_only = true;
                    Err(PersistError::ReadOnly)
                }
            }
        }
        fn frames(&self) -> &[Frame] {
            &self.frames
        }
        fn read_only(&self) -> bool {
            self.read_only
        }
    }

    fn fake_handle(fake: &Arc<Mutex<FakeJournal>>) -> JournalBootstrapStore {
        JournalBootstrapStore::open(fake.clone(), node(), realm(), WALL_MS).unwrap()
    }
    /// A fake journal holding an open claim written through a handle.
    fn fake_with_open_claim() -> (Arc<Mutex<FakeJournal>>, JournalBootstrapStore) {
        let fake = FakeJournal::shared(Vec::new());
        let mut h = fake_handle(&fake);
        assert_eq!(h.put_claim(open_claim(1), None), Ok(true));
        (fake, h)
    }

    // ---- PRESERVE ----

    #[test]
    fn create_then_reopen_folds_the_same_claim_and_node_realm() {
        let d = tmp("create");
        let j = open_store(&d.0);
        let h = handle(&j);
        assert_eq!(h.claim(), Ok(None), "a fresh journal holds no claim");
        Bootstrap::new(h.clone(), realm())
            .create(claim_id(1))
            .unwrap();
        let before = h.claim().unwrap().unwrap();
        assert_eq!(before.state, ClaimState::Open);
        assert_eq!(h.node_realm(), Ok(realm()));
        drop((h, j));
        let j = open_store(&d.0);
        let h = handle(&j);
        assert_eq!(h.claim(), Ok(Some(before)));
        assert_eq!(h.node_realm(), Ok(realm()), "reopen keeps the node realm");
        assert_eq!(h.has_node_admin(), Ok(false));
    }

    #[test]
    fn consume_then_reopen_folds_the_consumed_claim_and_the_admin() {
        let d = tmp("consume");
        let j = open_store(&d.0);
        create_and_consume(&handle(&j));
        drop(j);
        let j = open_store(&d.0);
        let h = handle(&j);
        let c = h.claim().unwrap().unwrap();
        assert_eq!(c.state, ClaimState::Consumed { by: principal(1) });
        assert_eq!(c.rev, 2);
        let rec = h.lookup(realm(), &name("admin1")).unwrap().unwrap();
        assert_eq!(rec.principal_id, principal(1));
        assert_eq!(rec.credential_id, credential(1));
        assert_eq!(rec.realm, realm());
        assert_eq!(rec.state, CredentialState::Active);
        assert_eq!(h.has_node_admin(), Ok(true));
    }

    #[test]
    fn bootstrap_and_authenticator_share_one_journal_and_the_admin_logs_in_after_reopen() {
        let d = tmp("flow");
        let j = open_store(&d.0);
        let h = handle(&j);
        let b = Bootstrap::new(h.clone(), realm());
        let auth = LocalAccountAuthenticator::new(h, policy()).unwrap();
        b.create(claim_id(1)).unwrap();
        let consume = || {
            b.consume(
                claim_id(1),
                ClaimProof::LocalRoot,
                &name("admin1"),
                &pw(),
                principal(1),
                credential(1),
                &policy(),
            )
        };
        assert!(consume().is_ok());
        // DENY: the claim is consumed once
        assert_eq!(consume().err(), Some(AuthError::BootstrapClosed));
        // PRESERVE: the administrator the consume wrote logs in through the authenticator's clone of the handle
        let ok = auth
            .verify(realm(), &name("admin1"), &SecretBytes::submitted(PW))
            .unwrap();
        assert_eq!(ok.principal_id, principal(1));
        assert_eq!(
            auth.verify(
                realm(),
                &name("admin1"),
                &SecretBytes::submitted(b"wrong horse battery staple")
            ),
            Err(AuthError::LoginFailed)
        );
        drop((b, auth, j));
        let j = open_store(&d.0);
        let h = handle(&j);
        let auth = LocalAccountAuthenticator::new(h.clone(), policy()).unwrap();
        let ok = auth
            .verify(realm(), &name("admin1"), &SecretBytes::submitted(PW))
            .unwrap();
        assert_eq!(ok.principal_id, principal(1));
        assert_eq!(
            Bootstrap::new(h, realm())
                .consume(
                    claim_id(1),
                    ClaimProof::LocalRoot,
                    &name("admin2"),
                    &pw(),
                    principal(2),
                    credential(2),
                    &policy(),
                )
                .err(),
            Some(AuthError::BootstrapClosed),
            "still closed after reopen"
        );
    }

    #[test]
    fn open_renew_consume_folds_clean_after_reopen() {
        let d = tmp("renew");
        let j = open_store(&d.0);
        let b = Bootstrap::new(handle(&j), realm());
        b.create(claim_id(1)).unwrap();
        let (renewed, _) = b.renew(ClaimProof::LocalRoot).unwrap();
        b.consume(
            claim_id(1),
            ClaimProof::Secret(renewed.text()),
            &name("admin1"),
            &pw(),
            principal(1),
            credential(1),
            &policy(),
        )
        .unwrap();
        drop((b, j));
        let j = open_store(&d.0);
        let h = handle(&j);
        let c = h.claim().unwrap().unwrap();
        assert_eq!((c.rev, c.secret_generation), (3, 2));
        assert_eq!(c.state, ClaimState::Consumed { by: principal(1) });
        assert_eq!(c.secret_hash, renewed.hash());
        assert_eq!(h.has_node_admin(), Ok(true));
    }

    #[test]
    fn a_kind_1_claim_record_leaves_the_fold_clean() {
        // {1: 1 (console_pairing), 2: null}: a registered kind whose body this store never interprets
        let (_d, j) = journal_of(
            "kind1",
            &[vec![(
                CLAIM_RECORD_TYPE,
                PAYLOAD_VERSION,
                vec![0xA2, 0x01, 0x01, 0x02, 0xF6],
            )]],
        );
        let h = handle(&j);
        assert_eq!(h.claim(), Ok(None));
        assert!(
            Bootstrap::new(h.clone(), realm())
                .create(claim_id(1))
                .is_ok()
        );
        assert_eq!(h.claim().unwrap().unwrap().claim_id, claim_id(1));
    }

    // ---- DENY ----

    #[test]
    fn a_stale_rev_compare_and_set_writes_nothing() {
        let d = tmp("cas");
        let j = open_store(&d.0);
        let mut h = handle(&j);
        let c = open_claim(1);
        assert_eq!(h.put_claim(c.clone(), None), Ok(true));
        let n = frame_count(&j);
        let renewed = ActivationClaim {
            secret_generation: 2,
            rev: 2,
            ..c.clone()
        };
        // DENY: a stale revision, and a second first claim
        assert_eq!(h.put_claim(renewed.clone(), Some(5)), Ok(false));
        assert_eq!(h.put_claim(renewed.clone(), None), Ok(false));
        assert_eq!(
            h.commit_consume(consumed(&c, principal(1)), 5, admin(realm())),
            Ok(CommitOutcome::ClaimMoved)
        );
        assert_eq!(frame_count(&j), n, "nothing written");
        assert_eq!(h.claim(), Ok(Some(c)));
        // PRESERVE: the current revision writes
        assert_eq!(h.put_claim(renewed.clone(), Some(1)), Ok(true));
        assert_eq!(
            frame_count(&j),
            n + 2,
            "the renewed claim and its mgt.claim.renewed record"
        );
        assert_eq!(h.claim(), Ok(Some(renewed)));
    }

    #[test]
    fn corrupt_claim_or_account_bytes_latch_every_method() {
        for (case, rec) in [
            (
                "corrupt 0x8023",
                (CLAIM_RECORD_TYPE, PAYLOAD_VERSION, vec![0xFF, 0x00]),
            ),
            (
                "corrupt 0x8060",
                (ACCOUNT_RECORD_TYPE, PAYLOAD_VERSION, vec![0xA1, 0x01]),
            ),
        ] {
            let (_d, j) = journal_of(
                "corrupt",
                &[vec![claim_rec(open_claim(1), realm())], vec![rec]],
            );
            assert_latched(&handle(&j), case);
        }
        // PRESERVE: the same journal without the corrupt record folds
        let (_d, j) = journal_of("corrupt-ok", &[vec![claim_rec(open_claim(1), realm())]]);
        assert_eq!(handle(&j).claim(), Ok(Some(open_claim(1))));
    }

    // ---- the persisted node realm, read before a handle exists (/check-gaps item 36) ----

    #[test]
    fn the_persisted_node_realm_is_read_back_and_lost_or_corrupt_state_is_never_fresh() {
        fn dynj(j: &SharedStore) -> Arc<Mutex<dyn Journal>> {
            j.clone()
        }
        // a fresh journal has none: the agent mints the realm once
        let d = tmp("realm-read");
        let j = open_store(&d.0);
        assert_eq!(
            JournalBootstrapStore::persisted_node_realm(&dynj(&j)),
            Ok(None)
        );
        // PRESERVE: after create, a restart reads key 7 back, and a handle opened with it serves the claim
        let mut h = handle(&j);
        assert_eq!(h.put_claim(open_claim(1), None), Ok(true));
        drop(h);
        drop(j);
        let j = open_store(&d.0);
        let persisted = JournalBootstrapStore::persisted_node_realm(&dynj(&j));
        assert_eq!(persisted, Ok(Some(realm())));
        let h = JournalBootstrapStore::open(dynj(&j), node(), realm(), WALL_MS).unwrap();
        assert_eq!(h.claim(), Ok(Some(open_claim(1))));
        // PRESERVE: a lost claim record beside the node's accounts still names their realm
        let acct = account(
            "admin1",
            record(1, 1, realm(), 1, CredentialState::Active),
            &["node.admin"],
        );
        let (_d2, j2) = journal_of("realm-read-acct", &[vec![account_rec(&acct)]]);
        assert_eq!(
            JournalBootstrapStore::persisted_node_realm(&dynj(&j2)),
            Ok(Some(realm()))
        );
        // DENY: corrupt bytes, or accounts of two realms, are Unavailable, never "no realm"
        let (_d3, j3) = journal_of(
            "realm-read-corrupt",
            &[
                vec![claim_rec(open_claim(1), realm())],
                vec![(CLAIM_RECORD_TYPE, PAYLOAD_VERSION, vec![0xFF, 0x00])],
            ],
        );
        assert_eq!(
            JournalBootstrapStore::persisted_node_realm(&dynj(&j3)),
            Err(StoreError::Unavailable)
        );
        let other = account(
            "user2",
            record(2, 2, other_realm(), 1, CredentialState::Active),
            &[],
        );
        let (_d4, j4) = journal_of(
            "realm-read-two",
            &[vec![account_rec(&acct)], vec![account_rec(&other)]],
        );
        assert_eq!(
            JournalBootstrapStore::persisted_node_realm(&dynj(&j4)),
            Err(StoreError::Unavailable)
        );
    }

    #[test]
    fn an_admin_or_a_revoked_admin_without_a_claim_refuses_create() {
        let active = account(
            "admin1",
            record(1, 1, realm(), 1, CredentialState::Active),
            &[NODE_ADMIN_ROLE],
        );
        let revoked = account(
            "admin1",
            record(1, 1, realm(), 1, CredentialState::Revoked),
            &[NODE_ADMIN_ROLE],
        );
        for (case, a, has_admin) in [
            ("active admin", active, true),
            ("revoked admin", revoked, false),
        ] {
            let (_d, j) = journal_of("noclaim", &[vec![account_rec(&a)]]);
            let h = handle(&j);
            assert_eq!(h.has_node_admin(), Ok(has_admin), "{case}");
            let n = frame_count(&j);
            assert_eq!(
                Bootstrap::new(h.clone(), realm()).create(claim_id(1)).err(),
                Some(AuthError::InvalidInput),
                "{case}: never a claim on a node that had an administrator"
            );
            assert_eq!(frame_count(&j), n, "{case}: nothing written");
            assert_eq!(h.claim(), Ok(None), "{case}");
        }
        // PRESERVE: an empty journal creates
        let (_d, j) = journal_of("noclaim-ok", &[]);
        assert!(
            Bootstrap::new(handle(&j), realm())
                .create(claim_id(1))
                .is_ok()
        );
    }

    #[test]
    fn each_fold_rule_latches_damaged_and_the_legal_sequence_folds_clean() {
        let c1 = open_claim(1);
        let c1_rev2 = ActivationClaim {
            secret_generation: 2,
            rev: 2,
            ..c1.clone()
        };
        let c1_used = consumed(&c1, principal(1));
        let a = |login: &str, cred: u8, who: u8, r: RealmId, g: u64, s: CredentialState| {
            account_rec(&account(
                login,
                record(cred, who, r, g, s),
                &[NODE_ADMIN_ROLE],
            ))
        };
        let act = CredentialState::Active;
        let mut v2 = claim_rec(c1.clone(), realm());
        v2.1 = 2;
        let mut a_v2 = a("admin1", 1, 1, realm(), 1, act);
        a_v2.1 = 2;
        let cases: Vec<(&str, Vec<Vec<Rec>>)> = vec![
            ("0x8023 payload_version 2", vec![vec![v2]]),
            ("0x8060 payload_version 2", vec![vec![a_v2]]),
            (
                "a second claim_id",
                vec![
                    vec![claim_rec(c1.clone(), realm())],
                    vec![claim_rec(
                        ActivationClaim {
                            rev: 2,
                            ..open_claim(2)
                        },
                        realm(),
                    )],
                ],
            ),
            (
                "a changed realm",
                vec![
                    vec![claim_rec(c1.clone(), realm())],
                    vec![claim_rec(c1_rev2.clone(), other_realm())],
                ],
            ),
            (
                "a rev that does not increase",
                vec![
                    vec![claim_rec(c1.clone(), realm())],
                    vec![claim_rec(c1.clone(), realm())],
                ],
            ),
            (
                "consumed then open",
                vec![
                    vec![claim_rec(c1.clone(), realm())],
                    vec![claim_rec(c1_used.clone(), realm())],
                    vec![claim_rec(
                        ActivationClaim {
                            rev: 3,
                            ..c1.clone()
                        },
                        realm(),
                    )],
                ],
            ),
            (
                "a changed principal",
                vec![
                    vec![a("admin1", 1, 1, realm(), 1, act)],
                    vec![a("admin1", 1, 2, realm(), 2, act)],
                ],
            ),
            (
                "a changed account realm",
                vec![
                    vec![a("admin1", 1, 1, realm(), 1, act)],
                    vec![a("admin1", 1, 1, other_realm(), 2, act)],
                ],
            ),
            (
                "a changed login",
                vec![
                    vec![a("admin1", 1, 1, realm(), 1, act)],
                    vec![a("admin2", 1, 1, realm(), 2, act)],
                ],
            ),
            (
                "a generation that decreases",
                vec![
                    vec![a("admin1", 1, 1, realm(), 2, act)],
                    vec![a("admin1", 1, 1, realm(), 1, act)],
                ],
            ),
            (
                "revoked then active",
                vec![
                    vec![a("admin1", 1, 1, realm(), 1, CredentialState::Revoked)],
                    vec![a("admin1", 1, 1, realm(), 2, act)],
                ],
            ),
            (
                "two credentials with one (realm, login)",
                vec![
                    vec![a("admin1", 1, 1, realm(), 1, act)],
                    vec![a("admin1", 2, 2, realm(), 1, act)],
                ],
            ),
        ];
        for (case, batches) in &cases {
            let (_d, j) = journal_of("rule", batches);
            assert_latched(&handle(&j), case);
        }
        // PRESERVE: open, renew, consume with the admin, then the account's legal updates
        let (_d, j) = journal_of(
            "rule-ok",
            &[
                vec![claim_rec(c1.clone(), realm())],
                vec![claim_rec(c1_rev2.clone(), realm())],
                vec![
                    claim_rec(consumed(&c1_rev2, principal(1)), realm()),
                    a("admin1", 1, 1, realm(), 1, act),
                ],
                vec![a("admin1", 1, 1, realm(), 2, act)],
                vec![a("admin1", 1, 1, realm(), 2, CredentialState::Disabled)],
                vec![a("admin1", 1, 1, realm(), 2, CredentialState::Revoked)],
                vec![a("ops", 2, 2, realm(), 1, act)],
            ],
        );
        let h = handle(&j);
        assert_eq!(h.claim().unwrap().unwrap().rev, 3);
        assert_eq!(
            h.lookup(realm(), &name("admin1")).unwrap().unwrap().state,
            CredentialState::Revoked
        );
        assert_eq!(
            h.lookup(realm(), &name("ops"))
                .unwrap()
                .unwrap()
                .credential_id,
            credential(2)
        );
        assert_eq!(
            h.has_node_admin(),
            Ok(true),
            "ops carries node.admin and is Active"
        );
    }

    #[test]
    fn a_read_only_journal_latches_every_method_at_open_and_at_runtime() {
        // at open
        let fake = FakeJournal::shared(Vec::new());
        fake.lock().unwrap().read_only = true;
        assert_latched(&fake_handle(&fake), "read-only at open");
        // at runtime: another record owner's failed write left the shared journal read-only
        let (fake, h) = fake_with_open_claim();
        assert_eq!(
            h.claim(),
            Ok(Some(open_claim(1))),
            "PRESERVE: served before"
        );
        fake.lock().unwrap().read_only = true;
        assert_latched(&h, "read-only at runtime");
    }

    // ---- the SEAM-20 INV-ERR-13 split ----

    #[test]
    fn an_io_failure_on_commit_consume_is_outcome_unknown_and_restart_decides() {
        for (mode, landed) in [(Fault::IoLanded, true), (Fault::IoLost, false)] {
            let (fake, mut h) = fake_with_open_claim();
            fake.lock().unwrap().fault = mode;
            let c = open_claim(1);
            assert_eq!(
                h.commit_consume(consumed(&c, principal(1)), 1, admin(realm())),
                Err(StoreError::OutcomeUnknown),
                "{mode:?}"
            );
            // DENY: latched until restart
            let un: Result<(), StoreError> = Err(StoreError::Unavailable);
            assert_eq!(h.claim(), un.map(|()| None), "{mode:?}");
            assert_eq!(h.has_node_admin(), un.map(|()| false), "{mode:?}");
            assert_eq!(
                h.lookup(realm(), &name("admin1")),
                un.map(|()| None),
                "{mode:?}"
            );
            assert_eq!(
                h.put_claim(c.clone(), Some(1)),
                un.map(|()| false),
                "{mode:?}"
            );
            // PRESERVE: a restart refolds what the journal made durable
            let frames = fake.lock().unwrap().frames.clone();
            let h = fake_handle(&FakeJournal::shared(frames));
            let claim = h.claim().unwrap().unwrap();
            let admin_rec = h.lookup(realm(), &name("admin1")).unwrap();
            if landed {
                assert_eq!(claim.state, ClaimState::Consumed { by: principal(1) });
                assert_eq!(admin_rec.unwrap().principal_id, principal(1));
                assert_eq!(h.has_node_admin(), Ok(true));
            } else {
                assert_eq!(claim, c);
                assert_eq!(admin_rec, None);
                assert_eq!(h.has_node_admin(), Ok(false));
            }
        }
    }

    #[test]
    fn budget_and_read_only_refusals_are_unavailable_and_write_nothing() {
        for mode in [Fault::Budget, Fault::ReadOnly] {
            let (fake, mut h) = fake_with_open_claim();
            let n = fake.lock().unwrap().frames.len();
            fake.lock().unwrap().fault = mode;
            let c = open_claim(1);
            assert_eq!(
                h.commit_consume(consumed(&c, principal(1)), 1, admin(realm())),
                Err(StoreError::Unavailable),
                "{mode:?}"
            );
            assert_eq!(
                fake.lock().unwrap().frames.len(),
                n,
                "{mode:?}: nothing written"
            );
            if mode == Fault::Budget {
                // the fold did not move, and the handle is not latched by a refusal before the write
                assert_eq!(h.claim(), Ok(Some(c.clone())));
                assert_eq!(h.has_node_admin(), Ok(false));
                assert_eq!(h.lookup(realm(), &name("admin1")), Ok(None));
                // PRESERVE: with room again, the same consume commits
                fake.lock().unwrap().fault = Fault::Off;
                assert_eq!(
                    h.commit_consume(consumed(&c, principal(1)), 1, admin(realm())),
                    Ok(CommitOutcome::Committed)
                );
                assert_eq!(h.has_node_admin(), Ok(true));
            }
        }
    }

    /// A `put_claim` the journal refuses before any byte lands (Budget) moves neither the journal nor the fold, and does
    /// not latch the handle: the fold is updated only after the batch is acknowledged.
    #[test]
    fn a_budget_refused_put_claim_moves_neither_journal_nor_fold() {
        // DENY: a first claim under Budget
        let fake = FakeJournal::shared(Vec::new());
        let mut h = fake_handle(&fake);
        let n = fake.lock().unwrap().frames.len();
        fake.lock().unwrap().fault = Fault::Budget;
        assert_eq!(
            h.put_claim(open_claim(1), None),
            Err(StoreError::Unavailable)
        );
        assert_eq!(h.claim(), Ok(None), "the fold holds no claim");
        assert_eq!(fake.lock().unwrap().frames.len(), n, "nothing written");
        // PRESERVE: with room again, the same first claim writes and is visible
        fake.lock().unwrap().fault = Fault::Off;
        assert_eq!(h.put_claim(open_claim(1), None), Ok(true));
        assert_eq!(h.claim(), Ok(Some(open_claim(1))));
        assert_eq!(fake.lock().unwrap().frames.len(), n + 1);

        // DENY: a renew at the current revision under Budget
        let (fake, mut h) = fake_with_open_claim();
        let c = open_claim(1);
        let renewed = ActivationClaim {
            secret_hash: TokenHash::of("the renewed claim secret"),
            secret_generation: 2,
            rev: 2,
            ..c.clone()
        };
        let n = fake.lock().unwrap().frames.len();
        fake.lock().unwrap().fault = Fault::Budget;
        assert_eq!(
            h.put_claim(renewed.clone(), Some(1)),
            Err(StoreError::Unavailable)
        );
        assert_eq!(h.claim(), Ok(Some(c)), "the fold still holds rev 1");
        assert_eq!(fake.lock().unwrap().frames.len(), n, "nothing written");
        // PRESERVE: with room again, the same renew writes and is visible
        fake.lock().unwrap().fault = Fault::Off;
        assert_eq!(h.put_claim(renewed.clone(), Some(1)), Ok(true));
        assert_eq!(h.claim(), Ok(Some(renewed)));
        assert_eq!(
            fake.lock().unwrap().frames.len(),
            n + 2,
            "the renewed claim and its mgt.claim.renewed record"
        );
    }

    // ---- atomicity ----

    #[test]
    fn a_torn_consume_batch_folds_neither_record() {
        for cut_at_boundary in [false, true] {
            let d = tmp("torn");
            let j = open_store(&d.0);
            create_and_consume(&handle(&j));
            let (claim_frame, account_frame, audit_frame) = {
                let s = j.lock().unwrap();
                let f = s.frames();
                (
                    f[f.len() - 3].clone(),
                    f[f.len() - 2].clone(),
                    f[f.len() - 1].clone(),
                )
            };
            // the consume is one batch of three frames: the claim, the account and its J1 audit record (WP-D0-11)
            assert_eq!(
                (claim_frame.record_type, claim_frame.flags),
                (CLAIM_RECORD_TYPE, FLAG_BATCH_START)
            );
            assert_eq!(
                (account_frame.record_type, account_frame.flags),
                (ACCOUNT_RECORD_TYPE, 0)
            );
            assert_eq!(
                (audit_frame.record_type, audit_frame.flags),
                (
                    crate::journal::store::AUDIT_RECORD,
                    nv_stx_journal::frame::FLAG_AUDIT | FLAG_BATCH_END
                )
            );
            drop(j);
            let log = last_log(&d.0);
            let len = fs::metadata(&log).unwrap().len();
            let cut = if cut_at_boundary {
                // the 0x8023 and 0x8060 frames complete, no batch_end (the audit frame gone)
                32 + audit_frame.payload.len() as u64
            } else {
                4 // mid-third-frame
            };
            OpenOptions::new()
                .write(true)
                .open(&log)
                .unwrap()
                .set_len(len - cut)
                .unwrap();
            let j = open_store(&d.0);
            let h = handle(&j);
            let c = h.claim().unwrap().unwrap();
            assert_eq!(
                (c.state, c.rev),
                (ClaimState::Open, 1),
                "boundary={cut_at_boundary}"
            );
            assert_eq!(
                h.lookup(realm(), &name("admin1")),
                Ok(None),
                "boundary={cut_at_boundary}"
            );
            assert_eq!(h.has_node_admin(), Ok(false), "boundary={cut_at_boundary}");
        }
    }

    // ---- the realm pin (S4 gate S4-7) ----

    /// CT-AUZ-02 (SEAM-14 0.15, S4 gate S4-7, the store half): the realm pin at the commit.
    #[test]
    fn commit_consume_refuses_an_admin_of_another_realm_and_the_node_realm_commits() {
        let d = tmp("realm");
        let j = open_store(&d.0);
        let mut h = handle(&j);
        assert_eq!(h.store_scope(), AuthorityScope::Node(node()));
        let c = open_claim(1);
        assert_eq!(h.put_claim(c.clone(), None), Ok(true));
        let n = frame_count(&j);
        // DENY: a tenant or namespace realm
        assert_eq!(
            h.commit_consume(consumed(&c, principal(1)), 1, admin(other_realm())),
            Err(StoreError::Unavailable)
        );
        assert_eq!(frame_count(&j), n, "nothing written");
        assert_eq!(h.claim(), Ok(Some(c.clone())));
        // PRESERVE: the node realm
        assert_eq!(
            h.commit_consume(consumed(&c, principal(1)), 1, admin(realm())),
            Ok(CommitOutcome::Committed)
        );
        assert_eq!(
            frame_count(&j),
            n + 3,
            "the claim, the account and the audit record"
        );
        assert_eq!(h.lookup(other_realm(), &name("admin1")), Ok(None));
        assert_eq!(
            h.lookup(realm(), &name("admin1"))
                .unwrap()
                .unwrap()
                .principal_id,
            principal(1)
        );
    }

    /// CT-AUZ-02 (SEAM-14 0.15, S4-7): the realm pin at open.
    #[test]
    fn opening_with_another_node_realm_than_the_claims_latches_every_method() {
        let (_d, j) = journal_of("realm-open", &[vec![claim_rec(open_claim(1), realm())]]);
        let other = JournalBootstrapStore::open(j.clone(), node(), other_realm(), WALL_MS).unwrap();
        assert_latched(&other, "another node realm");
        drop(other);
        // PRESERVE: the claim's own realm
        let h = handle(&j);
        assert_eq!(h.node_realm(), Ok(realm()));
        assert_eq!(h.claim(), Ok(Some(open_claim(1))));
    }

    /// CT-AUZ-02 (SEAM-14 0.15, S4-7): the realm pin on the folded accounts.
    #[test]
    fn an_account_of_another_realm_latches_every_method_and_a_node_realm_account_folds() {
        let c = open_claim(1);
        let foreign = account(
            "user1",
            record(2, 2, other_realm(), 1, CredentialState::Active),
            &[],
        );
        // DENY: this store holds the node realm's accounts only
        let (_d, j) = journal_of(
            "realm-acct",
            &[
                vec![claim_rec(c.clone(), realm())],
                vec![account_rec(&foreign)],
            ],
        );
        assert_latched(&handle(&j), "an account of another realm");
        // PRESERVE: the same account in the node realm folds clean
        let local = account(
            "user1",
            record(2, 2, realm(), 1, CredentialState::Active),
            &[],
        );
        let (_d2, j2) = journal_of(
            "realm-acct-ok",
            &[
                vec![claim_rec(c.clone(), realm())],
                vec![account_rec(&local)],
            ],
        );
        let h = handle(&j2);
        assert_eq!(h.claim(), Ok(Some(c)));
        assert_eq!(
            h.lookup(realm(), &name("user1"))
                .unwrap()
                .unwrap()
                .credential_id,
            credential(2)
        );
    }

    // ---- commit_consume refusals over the real journal (/check-security MED) ----

    #[test]
    fn commit_consume_answers_admin_exists_and_login_taken_and_writes_nothing() {
        let c = open_claim(1);
        // DENY: an open claim beside a revoked node.admin (has_node_admin is Active-only, so this guard alone holds)
        let revoked_admin = account(
            "old",
            record(2, 2, realm(), 1, CredentialState::Revoked),
            &["node.admin"],
        );
        let (_d, j) = journal_of(
            "admin-exists",
            &[
                vec![claim_rec(c.clone(), realm())],
                vec![account_rec(&revoked_admin)],
            ],
        );
        let mut h = handle(&j);
        assert_eq!(h.has_node_admin(), Ok(false));
        let n = frame_count(&j);
        assert_eq!(
            h.commit_consume(consumed(&c, principal(1)), 1, admin(realm())),
            Ok(CommitOutcome::AdminExists)
        );
        assert_eq!(frame_count(&j), n, "AdminExists writes nothing");
        assert_eq!(h.claim(), Ok(Some(c.clone())));
        // DENY: an open claim beside a non-admin account holding the chosen login
        let taken = account(
            "admin1",
            record(3, 3, realm(), 1, CredentialState::Active),
            &[],
        );
        let (_d2, j2) = journal_of(
            "login-taken",
            &[
                vec![claim_rec(c.clone(), realm())],
                vec![account_rec(&taken)],
            ],
        );
        let mut h2 = handle(&j2);
        let n2 = frame_count(&j2);
        assert_eq!(
            h2.commit_consume(consumed(&c, principal(1)), 1, admin(realm())),
            Ok(CommitOutcome::LoginTaken)
        );
        assert_eq!(frame_count(&j2), n2, "LoginTaken writes nothing");
        assert_eq!(h2.claim(), Ok(Some(c.clone())));
        // PRESERVE: the same open claim with no other account commits the administrator
        let (_d3, j3) = journal_of("consume-ok", &[vec![claim_rec(c.clone(), realm())]]);
        let mut h3 = handle(&j3);
        assert_eq!(
            h3.commit_consume(consumed(&c, principal(1)), 1, admin(realm())),
            Ok(CommitOutcome::Committed)
        );
        assert_eq!(h3.has_node_admin(), Ok(true));
    }

    // ---- record_verified ----

    #[test]
    fn a_rehash_at_the_current_generation_is_written_and_survives_reopen() {
        let d = tmp("rehash");
        let j = open_store(&d.0);
        let h = handle(&j);
        create_and_consume(&h);
        let n = frame_count(&j);
        // without a rehash nothing is written, and the current credential answers Current
        assert_eq!(
            h.record_verified(credential(1), CredentialGeneration::FIRST, None),
            Ok(Recorded::Current)
        );
        assert_eq!(frame_count(&j), n);
        let fresh = policy().hash(&pw()).unwrap();
        assert_eq!(
            h.record_verified(
                credential(1),
                CredentialGeneration::FIRST,
                Some(fresh.clone())
            ),
            Ok(Recorded::Current)
        );
        assert_eq!(frame_count(&j), n + 1);
        drop((h, j));
        let j = open_store(&d.0);
        let rec = handle(&j)
            .lookup(realm(), &name("admin1"))
            .unwrap()
            .unwrap();
        assert_eq!(rec.verifier, fresh);
        assert_eq!(
            (rec.generation, rec.state),
            (CredentialGeneration::FIRST, CredentialState::Active)
        );
    }

    #[test]
    fn a_stale_or_disabled_rehash_writes_nothing() {
        let c = open_claim(1);
        let (_d, j) = journal_of(
            "rehash-deny",
            &[
                vec![claim_rec(c.clone(), realm())],
                vec![
                    claim_rec(consumed(&c, principal(1)), realm()),
                    account_rec(&account(
                        "admin1",
                        record(1, 1, realm(), 1, CredentialState::Active),
                        &[NODE_ADMIN_ROLE],
                    )),
                ],
                vec![account_rec(&account(
                    "ops",
                    record(2, 2, realm(), 1, CredentialState::Disabled),
                    &[],
                ))],
            ],
        );
        let h = handle(&j);
        let n = frame_count(&j);
        let new = || {
            Some(PhcString::from_stored(
                PHC.replace("lJEYvFCBMfcoXmiagrm8RQ", "aRTfBalBDNGfU42kDYrdzA"),
            ))
        };
        // DENY: a stale generation, a disabled credential and an unknown one are Stale, with or without a rehash (the
        // login is then refused), and nothing is written
        for rehash in [new(), None] {
            assert_eq!(
                h.record_verified(credential(1), generation(2), rehash.clone()),
                Ok(Recorded::Stale)
            );
            assert_eq!(
                h.record_verified(credential(2), CredentialGeneration::FIRST, rehash.clone()),
                Ok(Recorded::Stale)
            );
            assert_eq!(
                h.record_verified(credential(9), CredentialGeneration::FIRST, rehash),
                Ok(Recorded::Stale)
            );
        }
        assert_eq!(frame_count(&j), n, "nothing written");
        assert_eq!(
            h.lookup(realm(), &name("admin1"))
                .unwrap()
                .unwrap()
                .verifier
                .as_str(),
            PHC
        );
        // PRESERVE: the Active credential at its generation is rewritten
        assert_eq!(
            h.record_verified(credential(1), CredentialGeneration::FIRST, new()),
            Ok(Recorded::Current)
        );
        assert_eq!(frame_count(&j), n + 1);
        assert_ne!(
            h.lookup(realm(), &name("admin1"))
                .unwrap()
                .unwrap()
                .verifier
                .as_str(),
            PHC
        );
    }

    // ---- CT-DEP-86: the 0x8023 kind-4 and 0x8060 fold owner (SEAM-19 0.44; plan §8.10.2, §8.12 M2, §8.18) ----

    /// Every file of the journal directory and its `audit/` directory, the lock aside.
    fn dir_files(d: &Path) -> Vec<(String, Vec<u8>)> {
        let mut v = Vec::new();
        for dir in [d.to_path_buf(), crate::journal::store::audit_dir_of(d)] {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd {
                let p = e.unwrap().path();
                let n = p.file_name().unwrap().to_string_lossy().into_owned();
                if n != "journal.lock" {
                    v.push((p.to_string_lossy().into_owned(), fs::read(&p).unwrap()));
                }
            }
        }
        v.sort();
        v
    }
    /// The state frames (type, seq, payload) of the journal, headers and audit aside.
    fn state(j: &SharedStore) -> Vec<(u16, u64, Vec<u8>)> {
        j.lock()
            .unwrap()
            .frames()
            .iter()
            .filter(|f| f.record_type == CLAIM_RECORD_TYPE || f.record_type == ACCOUNT_RECORD_TYPE)
            .map(|f| (f.record_type, f.seq, f.payload.clone()))
            .collect()
    }
    /// Compacts under [`BootstrapFold`]; on a refusal asserts `Invalid`, both directories unchanged and the journal
    /// writable.
    fn compact_or_refused(d: &Path, j: &SharedStore, refused: bool, what: &str) {
        let before = dir_files(d);
        let r = j.lock().unwrap().compact(&[&BootstrapFold]);
        if refused {
            assert!(matches!(r, Err(PersistError::Invalid)), "{what}: {r:?}");
            assert_eq!(dir_files(d), before, "{what}: nothing written");
            assert!(j.lock().unwrap().read_only().is_none(), "{what}: writable");
        } else {
            assert!(matches!(r, Ok(Some(_))), "{what}: {r:?}");
        }
    }
    /// A `0x8023` envelope of `kind` whose body is `{1: claim_id}` (kinds other than 4: any item, not interpreted).
    fn other_kind(kind: u8, claim: EnrollmentClaimId) -> Rec {
        let mut p = vec![0xA2, 0x01, kind, 0x02, 0xA1, 0x01, 0x50];
        p.extend_from_slice(claim.as_bytes());
        assert!(
            matches!(
                codec::decode_claim_record(&p, PAYLOAD_VERSION),
                Ok(ClaimRecord::Other(_))
            ),
            "harness: kind {kind} decodes as another kind"
        );
        (CLAIM_RECORD_TYPE, PAYLOAD_VERSION, p)
    }
    fn renewed(c: &ActivationClaim) -> ActivationClaim {
        ActivationClaim {
            rev: c.rev + 1,
            ..c.clone()
        }
    }

    /// V1 (CT-DEP-86): a history whose last frame lowers a monotone field is refused by `check`, both directories
    /// unchanged: kind-4 Consumed → Open; a kind-4 `rev` not increasing; an `0x8060` generation decrease; `0x8060`
    /// Revoked → Active (L3).
    #[test]
    fn ct_dep_86_a_fold_never_lowers_a_monotone_field() {
        let c = open_claim(1);
        let done = consumed(&renewed(&c), principal(1));
        let admin_at = |g: u64, s: CredentialState| {
            account("admin1", record(1, 1, realm(), g, s), &[NODE_ADMIN_ROLE])
        };
        let cases: Vec<(&str, Vec<Vec<Rec>>)> = vec![
            (
                "consumed then open",
                vec![
                    vec![claim_rec(c.clone(), realm())],
                    vec![claim_rec(done.clone(), realm())],
                    vec![claim_rec(
                        ActivationClaim {
                            rev: done.rev + 1,
                            ..c.clone()
                        },
                        realm(),
                    )],
                ],
            ),
            (
                "rev not increasing",
                vec![
                    vec![claim_rec(renewed(&renewed(&c)), realm())],
                    vec![claim_rec(renewed(&c), realm())],
                ],
            ),
            (
                "generation decreased",
                vec![
                    vec![account_rec(&admin_at(2, CredentialState::Active))],
                    vec![account_rec(&admin_at(1, CredentialState::Active))],
                ],
            ),
            (
                "revoked then active",
                vec![
                    vec![account_rec(&admin_at(1, CredentialState::Revoked))],
                    vec![account_rec(&admin_at(2, CredentialState::Active))],
                ],
            ),
        ];
        for (what, batches) in cases {
            let (d, j) = journal_of(what, &batches);
            compact_or_refused(&d.0, &j, true, what);
        }
    }

    /// V3 (CT-DEP-86). DENY: after the fold, the consumed claim is still there: a new claim is refused after a reopen.
    /// PRESERVE: open → renew → consumed folds to the consumed frame, the administrator's account kept.
    #[test]
    fn ct_dep_86_a_consumed_claim_never_folds_to_absence() {
        let c = open_claim(1);
        let r = renewed(&c);
        let done = consumed(&r, principal(1));
        let adm = account(
            "admin1",
            record(1, 1, realm(), 1, CredentialState::Active),
            &[NODE_ADMIN_ROLE],
        );
        let (d, j) = journal_of(
            "v3",
            &[
                vec![claim_rec(c, realm())],
                vec![claim_rec(r, realm())],
                vec![claim_rec(done.clone(), realm()), account_rec(&adm)],
            ],
        );
        let pre = state(&j);
        compact_or_refused(&d.0, &j, false, "v3");
        assert_eq!(
            state(&j),
            pre[2..].to_vec(),
            "the consumed frame and the account"
        );
        drop(j);
        let j = open_store(&d.0);
        let mut h = handle(&j);
        assert_eq!(h.claim().unwrap().map(|x| x.state), Some(done.state));
        assert_eq!(h.put_claim(open_claim(2), None), Ok(false));
        assert_eq!(h.put_claim(open_claim(2), Some(done.rev)), Ok(false));
    }

    /// V5 (CT-DEP-86, HIGH-1, M2, LOW-5, G6). PRESERVE: generation 1 → 2 folds to generation 2 alone, and after a reopen a
    /// generation-1 verification is stale; an equal-generation pair (today's non-monotone rehash shape) is kept whole
    /// and the compaction succeeds. DENY: a history whose fold would hide a decrease (2, 1, 3) is refused.
    #[test]
    fn ct_dep_86_0x8060_folds_only_below_the_kept_generation() {
        let at = |g: u64| {
            account(
                "admin1",
                record(1, 1, realm(), g, CredentialState::Active),
                &[NODE_ADMIN_ROLE],
            )
        };
        let (d, j) = journal_of(
            "v5",
            &[vec![account_rec(&at(1))], vec![account_rec(&at(2))]],
        );
        let pre = state(&j);
        compact_or_refused(&d.0, &j, false, "1 -> 2");
        assert_eq!(state(&j), pre[1..].to_vec());
        drop(j);
        let j = open_store(&d.0);
        let h = handle(&j);
        assert_eq!(
            h.record_verified(credential(1), generation(1), None),
            Ok(Recorded::Stale)
        );
        assert_eq!(
            h.record_verified(credential(1), generation(2), None),
            Ok(Recorded::Current)
        );
        let (d, j) = journal_of(
            "v5-eq",
            &[vec![account_rec(&at(1))], vec![account_rec(&at(1))]],
        );
        let pre = state(&j);
        compact_or_refused(&d.0, &j, false, "equal generations");
        assert_eq!(state(&j), pre, "both equal-generation frames kept");
        let (d, j) = journal_of(
            "v5-hide",
            &[
                vec![account_rec(&at(2))],
                vec![account_rec(&at(1))],
                vec![account_rec(&at(3))],
            ],
        );
        compact_or_refused(&d.0, &j, true, "a hidden decrease");
    }

    /// V7 and V7b (CT-DEP-86; SEAM-23 consent conditions 1 and 2, mutants K1-K4). PRESERVE: kind 4 ×3 beside two
    /// console-pairing frames, one with the kind-4 claim's own `claim_id`: kind 4 folds to its last frame and both
    /// console frames stay verbatim. DENY: a frame whose kind or kind-4 `claim_id` does not decode refuses the
    /// compaction, both directories unchanged.
    #[test]
    fn ct_dep_86_a_mixed_kind_claim_type_keeps_other_kinds() {
        let c = open_claim(1);
        let r = renewed(&c);
        let done = consumed(&r, principal(1));
        let (d, j) = journal_of(
            "v7",
            &[
                vec![claim_rec(c, realm())],
                vec![other_kind(1, claim_id(1))],
                vec![claim_rec(r, realm())],
                vec![other_kind(1, claim_id(7))],
                vec![claim_rec(done, realm())],
            ],
        );
        let pre = state(&j);
        compact_or_refused(&d.0, &j, false, "v7");
        assert_eq!(
            state(&j),
            vec![pre[1].clone(), pre[3].clone(), pre[4].clone()]
        );
        // V7b
        let bad_kind: Rec = (
            CLAIM_RECORD_TYPE,
            PAYLOAD_VERSION,
            vec![0xA2, 0x01, 0x09, 0x02, 0xA0],
        );
        let mut short_id = claim_rec(open_claim(2), realm());
        let at = short_id
            .2
            .windows(2)
            .position(|w| w == [0x01, 0x50])
            .unwrap();
        short_id.2[at + 1] = 0x4F; // claim_id as a 15-byte bstr: the payload no longer decodes
        short_id.2.remove(at + 2);
        for (what, rec) in [
            ("an undecodable kind", bad_kind),
            ("an undecodable claim_id", short_id),
        ] {
            let (d, j) = journal_of(what, &[vec![claim_rec(open_claim(1), realm())], vec![rec]]);
            compact_or_refused(&d.0, &j, true, what);
        }
    }

    /// V11 (M3): an owner keying every `0x8060` frame alike over two credentials (and dropping freely) is refused by
    /// the bootstrap fold's `check`, nothing written; the real owner keeps one frame per credential.
    #[test]
    fn ct_dep_86_one_key_over_two_credentials_is_refused() {
        struct OneKey;
        impl FoldOwner for OneKey {
            fn record_types(&self) -> &'static [u16] {
                &[ACCOUNT_RECORD_TYPE]
            }
            fn key(&self, _: &Frame) -> Result<Option<FoldKey>, FoldError> {
                Ok(Some(FoldKey(vec![0])))
            }
            fn may_drop(&self, _: &Frame, _: &Frame) -> Result<bool, FoldError> {
                Ok(true)
            }
            fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError> {
                BootstrapFold.check(full, folded)
            }
        }
        let a1 = account(
            "admin1",
            record(1, 1, realm(), 1, CredentialState::Active),
            &[NODE_ADMIN_ROLE],
        );
        let a2 = account(
            "op2",
            record(2, 2, realm(), 1, CredentialState::Active),
            &[],
        );
        let (d, j) = journal_of("v11", &[vec![account_rec(&a1)], vec![account_rec(&a2)]]);
        let pre = state(&j);
        let before = dir_files(&d.0);
        let r = j.lock().unwrap().compact(&[&OneKey]);
        assert!(matches!(r, Err(PersistError::Invalid)), "{r:?}");
        assert_eq!(dir_files(&d.0), before);
        compact_or_refused(&d.0, &j, false, "the real owner");
        assert_eq!(state(&j), pre);
    }

    /// The bootstrap store wrapped so that a rehash's record waits at a barrier: two logins racing on the old verifier
    /// both reach their record before either writes (deterministic, never timing-based; §8.14 N4).
    struct Gate {
        inner: JournalBootstrapStore,
        barrier: Arc<std::sync::Barrier>,
    }
    impl LocalCredentialStore for Gate {
        fn store_scope(&self) -> AuthorityScope {
            self.inner.store_scope()
        }
        fn lookup(
            &self,
            realm: RealmId,
            login: &LoginName,
        ) -> Result<Option<LocalCredentialRecord>, StoreError> {
            self.inner.lookup(realm, login)
        }
        fn record_verified(
            &self,
            credential: CredentialId,
            generation: CredentialGeneration,
            rehash: Option<PhcString>,
        ) -> Result<Recorded, StoreError> {
            if rehash.is_some() {
                self.barrier.wait();
            }
            self.inner.record_verified(credential, generation, rehash)
        }
    }

    /// U9 (§8.12 M2, §8.14 N4; SEAM-14 §3.4 rehash rule). After a policy raise, two successive logins write exactly one
    /// `0x8060` frame; two logins racing on the old verifier write at most HASH_PERMITS (2) and a third login writes
    /// none: the equal-generation frames the fold keeps are bounded per (generation, policy change).
    #[test]
    fn ct_dep_86_equal_generation_frames_are_bounded_per_policy_change() {
        let raised = PasswordPolicy::new(19_456, 3, 1).unwrap();
        let accounts = |j: &SharedStore| {
            j.lock()
                .unwrap()
                .frames()
                .iter()
                .filter(|f| f.record_type == ACCOUNT_RECORD_TYPE)
                .count()
        };
        // sequential
        let d = tmp("u9-seq");
        let j = open_store(&d.0);
        let h = handle(&j);
        create_and_consume(&h);
        let n = accounts(&j);
        let auth = LocalAccountAuthenticator::new(h, raised).unwrap();
        for _ in 0..2 {
            auth.verify(realm(), &name("admin1"), &SecretBytes::submitted(PW))
                .unwrap();
        }
        assert_eq!(
            accounts(&j),
            n + 1,
            "two successive logins after a raise write one frame"
        );
        // racing
        let d = tmp("u9-race");
        let j = open_store(&d.0);
        let h = handle(&j);
        create_and_consume(&h);
        let n = accounts(&j);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let auth = Arc::new(
            LocalAccountAuthenticator::new(
                Gate {
                    inner: h.clone(),
                    barrier,
                },
                raised,
            )
            .unwrap(),
        );
        std::thread::scope(|sc| {
            for _ in 0..2 {
                let auth = auth.clone();
                sc.spawn(move || {
                    auth.verify(realm(), &name("admin1"), &SecretBytes::submitted(PW))
                        .unwrap();
                });
            }
        });
        let raced = accounts(&j) - n;
        assert!(
            (1..=nv_stx_auth::local::HASH_PERMITS).contains(&raced),
            "raced {raced}"
        );
        assert_eq!(raced, 2, "harness: the barrier made both logins rehash");
        let plain = LocalAccountAuthenticator::new(h, raised).unwrap();
        plain
            .verify(realm(), &name("admin1"), &SecretBytes::submitted(PW))
            .unwrap();
        assert_eq!(accounts(&j) - n, raced, "a third login writes none");
        // the fold keeps the equal-generation frames, and the compaction succeeds
        compact_or_refused(&d.0, &j, false, "u9");
        assert_eq!(accounts(&j), n + raced);
    }
}
