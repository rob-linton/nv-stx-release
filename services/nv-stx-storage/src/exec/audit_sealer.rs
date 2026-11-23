//! WP-D0-11 (e) slice 2c-2: the bed's T1 audit sealer (SEAM-18 §3.8). After a PUT publication commits, the PUT arm
//! hands its namespace and outbox partition here ([`AuditSealer::committed`]); nothing is read or written for it in
//! the commit. Every [`SEAL_TICK`] a background thread ([`AuditSealer::run_once`]) seals each queued partition in one
//! pessimistic metadata transaction:
//! 1. the consumer row `audit-sealer` (OutboxConsumer `0x72`) is locked: one sealer per partition at a time;
//! 2. the partition's `audit.required` events after its `acked_order` are read (at most 256 read, SEAM-03
//!    `outbox_class_after`: the broker passes the other classes and says how far it read) and the
//!    newest AuditBatch `0x90` (`last_audit_batch`) gives the chain's previous digest, `batch_seq` and `audit_seq`;
//! 3. the batch is sealed over the `audit.required` events' bytes ([`plan`], `nv_stx_telemetry::audit::batch::seal`)
//!    and signed with storage's own `svc` leaf (SEAM-13 §3.19.2 `audit-seal`, ECDSA P-256 over `seal_input`; the leaf
//!    rides in `sealer_cert_chain`). The clock stamp is `Unqualified`: the bed's clock is the host's;
//! 4. the batch is written insert-if-absent and `acked_order` advances to the batch's last outbox position, in the
//!    same commit, so a batch and its cursor exist together or not at all.
//!
//! The same thread and tick also seal the infrastructure T2 stream (OD-TEL-24, borrowed: [`AuditSealer::seal_infra`],
//! CP-019's `seal_infra_audit`), with the same signer and clock.
//!
//! A batch closes at 256 events or before its encoding passes [`BATCH_BUDGET`] (SEAM-03 MD values are at most 64 KiB
//! until §3.5 paging exists; SEAM-18's 256 KiB close is the later bound). Non-audit events in the range are consumed
//! with it; a range holding no `audit.required` event is left for a later batch.
//!
//! Concurrency (the drain fix of 14 November 2026: one partition at a time held the sealer at about 3k events/s, 25.5
//! commits/s of ~34 ms each, below a one-sync arrival of 2.7-3.1k/s, and the T1 reserve refused PUTs at its floor). A
//! pass seals up to [`SEAL_INFLIGHT`] partitions at once, inside its own task: each queued partition's seal loop is a
//! future, and the pass polls at most [`SEAL_INFLIGHT`] of them, starting the next as one ends (no spawn, no thread
//! per partition: the pass borrows the metadata authority and the sealer, the sealer keeps its one thread, and its CPU
//! stays off the request runtime's workers; the seals overlap their metadata-store waits). Per seal nothing changes:
//! - one partition's batch insert and its `audit-sealer` cursor advance are ONE transaction and ONE commit;
//! - the locked consumer row stays the exclusion between processes, and inside the process a partition is claimed
//!   ([`AuditSealer`]'s `sealing` set) before its seal loop starts and released when the loop ends (or its future is
//!   dropped): a partition another pass is sealing is queued again, never sealed twice at once;
//! - the 256-event / [`BATCH_BUDGET`] close and the [`MAX_OUTBOX_READ`] read are per seal;
//! - every commit writes its own marker with a fresh commit ID and generation.
//!
//! The reserve's acks stay per seal: a committed seal of a partition acks that partition's cursor, after its commit
//! returned, from that partition's own loop (`AuditReserve::sealed`, a maximum).
//!
//! S6.28 C′ (sealer coalescing; SEAM-18 owner nv-stx3's nod of 23 November 2026, conditions 1-5 and (b)). The seal rate
//! was 0.205 seal transactions per PUT at c32 on the card (6,019 seals for 29,385 PUTs), each one TSO, one cursor
//! look, one lock, one reverse scan and one prewrite. A pass now seals up to [`GROUP_MAX`] of a namespace's queued
//! partitions in ONE transaction ([`AuditSealer::seal_group`]): one begin, one unlocked look at all their cursors
//! (`get_many`), one outbox scan each, one locking read of every cursor that has work before any write (`get_many`
//! with `lock`, SEAM-03 INV-MD-16), one batch and one cursor advance per partition, and one commit with ONE marker
//! (SEAM-20 INV-ERR-13). The group is only a commit vehicle:
//! - (1) every batch is built alone ([`build`]): its own events, digests, signature, `sealed_unix_ns` and clock stamp;
//!   nothing in one partition's batch depends on another's;
//! - (2) the "certificate chain carried since this process started" flag is kept per partition, outside the tail
//!   cache, and a partition's first batch since the start is refused without the chain (today every signed batch
//!   carries it, so the guard never fires; it holds the rule if that ever changes);
//! - (3) the encoded write set of a full group is bounded at compile time below SEAM-03's 1 MiB transaction
//!   ([`GROUP_WRITE_MAX`], INV-MD-08), and the bounds it adds are pinned against encoded bytes by the run tests;
//! - (4) each partition's chain tail (`batch_seq`, digest, `last_audit_seq`, last order) is cached after this process
//!   committed it, and used only while the LOCKED cursor is at the revision that commit wrote (no other seal landed
//!   since); a failed or unknown commit outcome drops the cache of every partition of its group, and a partition that
//!   fails alone drops its own, so the next seal reads the tail (the reverse scan) as before;
//! - (5) after one failed group transaction its partitions seal alone, today's path, in the same pass (no lost tick);
//!   a partition whose own reads or plan fail (a corrupt tail) fails alone and is queued for the next pass while the
//!   others commit; no cursor moves in a commit that does not carry its partition's batch.
//! - (b) only partitions already queued at this pass are grouped; a queued partition is never held back to fill a
//!   group. [`SEAL_INFLIGHT`] now bounds the seal transactions a pass holds open (as before), each carrying up to
//!   [`GROUP_MAX`] partitions, so the seal rate under backlog is at least the per-partition one.
//!
//! Crash and resume: a process that dies before the commit leaves the cursor and the chain as they were, and the next
//! seal of the partition re-reads from the same `acked_order`. At the start, the replay hands the sealer every namespace
//! it holds a carrier of, under the context the kernel minted for that carrier from the live view
//! (`mint_recovery_context`; `bench_replay`'s `ReplayPort::seen`, the S6.25 (P) hand-off the feeds take too), and
//! [`AuditSealer::resume`] queues all its partitions: the events committed before the crash are sealed on the first
//! tick, with no later PUT (B5-18). The first PUT a restarted process sees in a namespace also queues all its
//! partitions once. Bed failpoints
//! (`NVSTX_BED_FAILPOINTS`, read once at start) abort the process at the two crash windows of a seal:
//! `audit.t1.before_commit=abort` (between the batch write and the cursor advance, before the commit) and
//! `audit.t1.after_commit=abort` (after the commit); only a `bed-config-source` build reads them (a product host arms
//! none). The module compiles in every `data-path` build since P3b-2 S4.
//!
//! B5-18 M1 (design S1; SEAM-03 and SEAM-14 owners' yes of 17 November 2026): a namespace with no replay carrier at the
//! start (versioned-only, its carriers all below the E5 replay floor, its PUTs two-sync, or its carrier contexts
//! refused) is queued too: the start hands the sealer every namespace this node serves
//! ([`AuditSealer::resume_namespace`]), with no context. For such a namespace each pass mints ONE context through the
//! sealer's [`SealMint`] port (the kernel's `mint_audit_seal_context`, from the live view read then; never held past
//! the pass, so an admission or epoch change is a fresh mint, never a refresh in place) and seals under the restricted
//! `NamespaceAuditSeal` scope, self-marked with a fresh CommitId per transaction, so no PublicationMarker and no bucket
//! is named. A refused mint is a `warn` naming the namespace and the reason. A namespace this node does not serve
//! ([`Minted::NotServed`], the port's own served list) leaves the queue; any other refusal ([`Minted::Refused`]: not
//! `Active` yet, a stale admission generation) keeps it queued and is retried with a per-namespace bounded backoff
//! ([`RETRY_CAP`]), with no later PUT (pilot review M1 of #2873). A
//! namespace a PUT, a replayed carrier or a kick handed a context to keeps the PUT-context path: its commit's
//! PublicationMarker (the reconcile identity CP-019 requires of every writing commit, SEAM-20 INV-ERR-13) names that
//! context's bucket, the key `audit-seal` and a fresh generation; no reader resolves it. A PUT's later `committed`
//! replaces a minted namespace's source with its context.
use core::future::Future;
use core::pin::Pin;
use core::task::Poll;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    AuditBatchKey, GuardedTxn, MAX_OUTBOX_READ, MarkerPut, MetadataAuthority, MetadataScope,
    OutboxClassPage, OutboxConsumerKey, OutboxEventKey, TxnOptions, commit_placed,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::audit_batch::{AuditBatchBody, MAX_AUDIT_BATCH_BODY};
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxEvent};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_telemetry::audit::batch::{
    AuditBatch, MAX_BATCH_EVENTS, OutboxRange, ROLE_STORAGE, SealHeader, SealedBy, SourceRange,
    decode_batch, encode_batch, seal, seal_input, source_range,
};
use nv_stx_telemetry::audit::proto::{
    AuditStreamRef, ClockQualityStamp, ClockState, ScopeKind, StreamKind, TelemetryScope,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    BucketId, CommitId, CommitKind, InternalGenerationKind, NamespaceId, TenantId,
};
use nv_stx_types::scope::NamespaceScope;

use super::audit_reserve::AuditReserve;
use super::entropy::OsEntropy;

/// How often the sealer thread looks for queued partitions (SEAM-18 §3.8's 200 ms timer is the product's; the bed
/// seals once a second).
pub(crate) const SEAL_TICK: Duration = Duration::from_secs(1);
/// (B5-18 M1, pilot review M1 of #2873) The longest wait before a namespace whose seal context was refused
/// ([`Minted::Refused`]) is minted for again; the wait starts at [`SEAL_TICK`] and doubles on each refusal up to this.
pub(crate) const RETRY_CAP: Duration = Duration::from_secs(60);
/// The consumer ID of the sealer's cursor rows (SEAM-03 §3.12 mandatory consumer `audit-sealer`).
pub(crate) const CONSUMER: &str = "audit-sealer";
/// `stream_kind` T1 as the AuditBatch key's `u8`.
pub(crate) const STREAM_T1: u8 = 1;
/// The bytes of events one batch may carry: one MD value less 8 KiB for the header, the leaf and the signature (a leaf
/// is at most `MAX_CHAIN_BYTES`, 4 KiB).
pub(crate) const BATCH_BUDGET: usize = MAX_AUDIT_BATCH_BODY - 8 * 1024;
/// Each seal's metadata deadline.
const STEP_DEADLINE: Duration = Duration::from_secs(10);
/// Namespaces remembered.
const NAMESPACES_CAP: usize = 1_024;
/// The outbox partitions of a namespace (SEAM-03 `OUTBOX_PARTITIONS`).
const PARTITIONS: u16 = nv_stx_metadata::authority::OUTBOX_PARTITIONS;
/// The seal transactions a pass runs at once (module doc, Concurrency and S6.28 C′), over all namespaces, each sealing
/// up to [`GROUP_MAX`] partitions. Never above [`PARTITIONS`]. At the measured ~34 ms a seal, 32 at once seal ~940
/// batches a second before grouping; the bound keeps the pessimistic transactions the sealer holds open on the
/// metadata store to a small fixed number, whatever the number of queued partitions.
pub(crate) const SEAL_INFLIGHT: usize = 32;
const _: () = assert!(SEAL_INFLIGHT >= 1 && SEAL_INFLIGHT <= PARTITIONS as usize);
/// S6.28 C′: the most queued partitions of one namespace one seal transaction seals (module doc).
pub(crate) const GROUP_MAX: usize = 8;
const _: () = assert!(GROUP_MAX >= 1 && GROUP_MAX <= PARTITIONS as usize);
/// S6.28 C′ condition 3: the encoded bytes of one key a seal writes (AuditBatch `0x90`, OutboxConsumer `0x72`) at most;
/// pinned against the encoded keys by `run_tests`' size test.
const ROW_KEY_MAX: usize = 256;
/// The encoded header fields, signature and `sealer_cert_chain` (at most `MAX_CHAIN_BYTES`, 4 KiB) a batch adds to its
/// [`BATCH_BUDGET`] of events (each counted with its length prefix): the value codec refuses a body past
/// [`MAX_AUDIT_BATCH_BODY`], so a written body is at most `BATCH_BUDGET + BATCH_OVERHEAD_MAX` encoded bytes (pinned
/// with a worst-case signed batch carrying a 4 KiB chain by `run_tests`' size test).
const BATCH_OVERHEAD_MAX: usize = MAX_AUDIT_BATCH_BODY - BATCH_BUDGET;
const _: () = assert!(BATCH_OVERHEAD_MAX >= nv_stx_telemetry::audit::batch::MAX_CHAIN_BYTES + 2048);
/// The encoded body of an advanced `audit-sealer` cursor at most (pinned by `run_tests`' size test).
const CURSOR_BODY_MAX: usize = 512;
/// The encoded key and body of a seal commit's marker at most (pinned by `run_tests`' size test).
const MARKER_ROW_MAX: usize = 1024;
/// S6.28 C′ condition 3 (SEAM-03 INV-MD-08): the encoded write bytes of a full group, [`GROUP_MAX`] batch rows and
/// cursor rows and one marker, counted as CP-019's write buffer counts them (key plus body).
pub(crate) const GROUP_WRITE_MAX: usize = GROUP_MAX
    * (ROW_KEY_MAX + BATCH_BUDGET + BATCH_OVERHEAD_MAX + ROW_KEY_MAX + CURSOR_BODY_MAX)
    + MARKER_ROW_MAX;
const _: () = assert!(GROUP_WRITE_MAX < nv_stx_metadata::authority::MAX_WRITE_BYTES as usize);
// a full group's mutations: GROUP_MAX batch rows, GROUP_MAX cursors and one marker
const _: () = assert!(2 * GROUP_MAX < nv_stx_metadata::authority::MAX_MUTATIONS as usize);
/// The chain tails and chain flags remembered (S6.28 C′); past it a partition reads its tail as before.
const TAILS_CAP: usize = 16_384;
/// OD-TEL-24 (borrowed): the infrastructure batches one tick seals at most ([`AuditSealer::seal_infra`]); 8 × 256
/// events a second is far above the stream's membership, time-policy and grant rate, and bounds a catch-up tick.
pub(crate) const INFRA_SEALS_PER_TICK: usize = 8;
/// The marker key of a seal's commit.
const MARKER_KEY: &[u8] = b"audit-seal";
/// WP-D0-13 task 6 PR-2 (review MED of #1026): full pages without an audit event read past in one seal transaction.
/// At the cap the seal pauses, keeping where it got to as the partition's skip hint, and the next pass reads on from
/// there, so a long run of `gc.handoff` events (a DELETE-only burst) costs bounded work per transaction and never
/// times a pass out at the same cursor.
pub(crate) const MAX_SKIP_PAGES: usize = 16;

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn internal(why: &'static str) -> NvStxError {
    tracing::warn!(why, "audit sealer: a seal was refused");
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// Storage's `svc` leaf as the T1 sealer's signer (SEAM-13 §3.19.2 `audit-seal`; SEAM-18 §3.8 Signers: T1 is sealed
/// by `storage`). The key never leaves its store; `Debug` shows nothing of it.
pub(crate) struct SealSigner {
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
    name: &'static str,
    leaf: Vec<u8>,
    cert_sha256: [u8; 32],
    key_id: [u8; 32],
}

impl core::fmt::Debug for SealSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealSigner")
            .field("leaf_len", &self.leaf.len())
            .finish_non_exhaustive()
    }
}

impl SealSigner {
    /// The signer over key `name` of `store`, whose leaf certificate is `leaf` (DER) with SPKI SHA-256 `spki_sha256`
    /// (the batch's identity key ID). `None` for a leaf above SEAM-18's 4 KiB chain bound.
    pub(crate) fn new(
        store: Arc<dyn ServiceKeyStore + Send + Sync>,
        name: &'static str,
        leaf: Vec<u8>,
        spki_sha256: [u8; 32],
    ) -> Option<Self> {
        if leaf.is_empty() || leaf.len() > nv_stx_telemetry::audit::batch::MAX_CHAIN_BYTES {
            return None;
        }
        Some(Self {
            cert_sha256: sha(&leaf),
            store,
            name,
            leaf,
            key_id: spki_sha256,
        })
    }

    /// Signs `b` in place: `sealed_by` names the leaf, `signature` is ECDSA P-256 over `seal_input`, and the leaf is
    /// archived in `sealer_cert_chain` (SEAM-18 §3.8 "Batch signature and certificate archive").
    fn sign(&self, b: &mut AuditBatch) -> Result<(), NvStxError> {
        let by = b
            .sealed_by
            .as_mut()
            .ok_or_else(|| internal("no sealed_by"))?;
        by.sealer_cert_sha256 = self.cert_sha256.to_vec();
        by.identity_key_id = self.key_id.to_vec();
        // SEAM-13 INV-ID-14: the signature is made inside the key store; only the input and the output cross
        b.signature = self
            .store
            .sign(self.name, &seal_input(b))
            .map_err(|_| internal("the svc leaf key did not sign"))?;
        b.sealer_cert_chain = vec![self.leaf.clone()];
        Ok(())
    }
}

/// A bed failpoint of the seal (module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealFailpoint {
    /// `audit.t1.before_commit`: abort after the batch write is queued, before the cursor advance and the commit.
    BeforeCommit,
    /// `audit.t1.after_commit`: abort right after the commit.
    AfterCommit,
}

impl SealFailpoint {
    /// From [`super::failpoint::ENV`]'s `audit.t1.*=abort` items; the W6 items are the failpoint module's. A bed build
    /// only: a product host arms none.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn from_env() -> Option<Self> {
        let spec = std::env::var(super::failpoint::ENV).ok()?;
        let fp = Self::parse(&spec);
        if let Some(p) = fp {
            tracing::warn!(failpoint = ?p, "bed failpoint armed: the process aborts at this seal window");
        }
        fp
    }

    pub(crate) fn parse(spec: &str) -> Option<Self> {
        spec.split(',').map(str::trim).find_map(|item| match item {
            "audit.t1.before_commit=abort" => Some(Self::BeforeCommit),
            "audit.t1.after_commit=abort" => Some(Self::AfterCommit),
            _ => None,
        })
    }

    fn hit(self, at: Self) {
        if self == at {
            tracing::error!(failpoint = ?at, "bed failpoint hit: the process aborts now");
            std::process::abort();
        }
    }
}

/// The next batch of a partition, before sealing: what [`plan`] chose.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    pub(crate) batch_seq: u64,
    pub(crate) first_audit_seq: u64,
    pub(crate) prev_batch_digest: [u8; 32],
    pub(crate) first_order: u64,
    pub(crate) last_order: u64,
    pub(crate) events: Vec<Vec<u8>>,
}

/// The partition's next batch from its newest batch `prev`, its cursor `acked` and the `audit.required` events after
/// it (`page`, the broker's class-filtered read: orders gap-free from `acked + 1`, CP-019's `check_outbox_run`, with
/// every other class up to `page.through` passed). `None` when the page holds no event. The cursor and the chain must
/// agree (the newest batch ends at `acked`; no batch only with `acked` 0), else the seal is refused.
///
/// # Errors
/// `ERR_INTERNAL` when the cursor and the newest batch disagree, or a counter would overflow.
#[cfg(test)]
pub(crate) fn plan(
    prev: Option<&AuditBatch>,
    acked: u64,
    page: &OutboxClassPage,
) -> Result<Option<Plan>, NvStxError> {
    plan_from(prev.map(ChainTail::of).transpose()?, acked, page)
}

/// What the next batch of a partition chains from: its newest batch's `batch_seq`, `last_audit_seq`, `batch_digest`
/// and outbox `last_order` (S6.28 C′: read from the newest AuditBatch row, or this process's cached copy of the batch
/// it committed last).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainTail {
    pub(crate) batch_seq: u64,
    pub(crate) last_audit_seq: u64,
    pub(crate) digest: [u8; 32],
    pub(crate) last_order: u64,
}

impl ChainTail {
    /// The tail `b` leaves.
    ///
    /// # Errors
    /// `ERR_INTERNAL` for a batch with no outbox range or a digest that is not 32 bytes.
    pub(crate) fn of(b: &AuditBatch) -> Result<Self, NvStxError> {
        let Some(source_range::Range::Outbox(o)) =
            b.source_range.as_ref().and_then(|r| r.range.as_ref())
        else {
            return Err(internal("the newest batch has no outbox range"));
        };
        let digest: [u8; 32] = b
            .batch_digest
            .as_slice()
            .try_into()
            .map_err(|_| internal("the newest batch's digest is not 32 bytes"))?;
        Ok(Self {
            batch_seq: b.batch_seq,
            last_audit_seq: b.last_audit_seq,
            digest,
            last_order: o.last_order,
        })
    }
}

/// [`plan`] from the partition's chain tail (`None`: no batch yet).
///
/// # Errors
/// As [`plan`].
pub(crate) fn plan_from(
    prev: Option<ChainTail>,
    acked: u64,
    page: &OutboxClassPage,
) -> Result<Option<Plan>, NvStxError> {
    let (batch_seq, first_audit_seq, prev_batch_digest) = match prev {
        None if acked == 0 => (1, 1, [0u8; 32]),
        None => return Err(internal("the cursor moved but no batch exists")),
        Some(tail) => {
            if tail.last_order != acked {
                return Err(internal("the cursor and the newest batch disagree"));
            }
            (
                tail.batch_seq
                    .checked_add(1)
                    .ok_or_else(|| internal("batch_seq exhausted"))?,
                tail.last_audit_seq
                    .checked_add(1)
                    .ok_or_else(|| internal("audit_seq exhausted"))?,
                tail.digest,
            )
        }
    };
    // the batch's range runs to the read's end, or to just before the audit event that did not fit (the orders are
    // gap-free, so the other classes before it are in the range and those after it are not)
    let (mut out, mut bytes, mut last_order) = (Vec::new(), 0usize, page.through);
    for (k, e) in &page.events {
        let cost = e.data.len().saturating_add(4);
        if out.len() >= MAX_BATCH_EVENTS || bytes.saturating_add(cost) > BATCH_BUDGET {
            last_order = k.commit_order.saturating_sub(1);
            break;
        }
        bytes = bytes.saturating_add(cost);
        out.push(e.data.clone());
    }
    if out.is_empty() {
        return Ok(None);
    }
    Ok(Some(Plan {
        batch_seq,
        first_audit_seq,
        prev_batch_digest,
        first_order: acked
            .checked_add(1)
            .ok_or_else(|| internal("outbox order exhausted"))?,
        last_order,
        events: out,
    }))
}

/// One step of a seal's read past non-audit pages: plan over the page, read on after `order`, or pause at `order` (the
/// [`MAX_SKIP_PAGES`] cap reached).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scan {
    Plan,
    Next(u64),
    Pause(u64),
}

/// The step after `skipped` pages were already read past in this transaction and `page` was read.
pub(crate) fn scan_step(skipped: usize, page: &OutboxClassPage) -> Scan {
    match skip_past(page) {
        None => Scan::Plan,
        Some(order) if skipped + 1 >= MAX_SKIP_PAGES => Scan::Pause(order),
        Some(order) => Scan::Next(order),
    }
}

/// Where a seal reads from: the skip hint `(acked, to)` of an earlier paused seal while the cursor is still `acked`
/// (the events up to `to` are immutable and hold no audit event), else the cursor itself.
pub(crate) fn scan_from(acked: u64, hint: Option<(u64, u64)>) -> u64 {
    match hint {
        Some((at, to)) if at == acked && to > acked => to,
        _ => acked,
    }
}

/// What one seal transaction of one partition did ([`AuditSealer::seal_partition`], the tests' single seal).
#[cfg(test)]
enum Sealed {
    /// A batch of this many events committed, its cursor now at this outbox position.
    Batch(usize, u64),
    /// Nothing to seal.
    Nothing,
    /// Paused at the skip cap: the hint `(acked, to)` to read on from.
    Paused(u64, u64),
}

/// WP-D0-13 task 6: the order to read on from when `page` (one class-filtered read) read its full limit and holds no
/// audit event: nothing in it is sealed, so the sealer reads past it rather than stalling there. `None`: plan over
/// this page.
pub(crate) fn skip_past(page: &OutboxClassPage) -> Option<u64> {
    (page.more && page.events.is_empty()).then_some(page.through)
}

/// Seals `p` for `scope`'s namespace and `partition`, at `sealed_unix_ns`, by `node`; signed when `signer` is present.
///
/// # Errors
/// `ERR_INTERNAL` when the codec refuses the batch or the key does not sign.
pub(crate) fn build(
    p: Plan,
    tenant: [u8; 16],
    namespace: [u8; 16],
    partition: u16,
    node: [u8; 16],
    sealed_unix_ns: i64,
    signer: Option<&SealSigner>,
) -> Result<AuditBatch, NvStxError> {
    let header = SealHeader {
        stream: AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: ScopeKind::Namespace as i32,
                tenant_id: tenant.to_vec(),
                namespace_id: namespace.to_vec(),
                ..Default::default()
            }),
            stream_kind: StreamKind::T1 as i32,
            partition: partition.to_be_bytes().to_vec(),
        },
        batch_seq: p.batch_seq,
        first_audit_seq: p.first_audit_seq,
        source_range: SourceRange {
            range: Some(source_range::Range::Outbox(OutboxRange {
                partition: u32::from(partition),
                first_order: p.first_order,
                last_order: p.last_order,
            })),
        },
        prev_batch_digest: p.prev_batch_digest,
        sealed_by: SealedBy {
            node_id: node.to_vec(),
            role: ROLE_STORAGE,
            identity_key_id: Vec::new(),
            sealer_cert_sha256: vec![0; 32],
        },
        sealed_unix_ns,
        // the Sealer row of the AuditBatch layout: an unqualified clock still seals, and its stamp says so
        clock: ClockQualityStamp {
            state: ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        },
    };
    let mut b = seal(header, p.events, sha).map_err(|e| {
        tracing::warn!(reason = e.reason(), "audit sealer: the batch codec refused");
        NvStxError::builder(err::ERR_INTERNAL).build()
    })?;
    if let Some(s) = signer {
        s.sign(&mut b)?;
    }
    Ok(b)
}

/// A namespace's (tenant, namespace) bytes.
type NsKey = ([u8; 16], [u8; 16]);

/// (S6.28 C′) Up to [`GROUP_MAX`] claimed partitions of one namespace, queued at this pass, sealed together: the
/// namespace, what it is sealed under and the members (a struct, not an alias: check-layers refuses any alias naming
/// `RequestContext`).
struct Group<'a> {
    ns: NsKey,
    auth: Auth,
    members: Vec<Member<'a>>,
}

/// One claimed partition of a [`Group`]: its skip hint, whether this loop sealed a batch of it, and its claim (released
/// when the member leaves its loop).
struct Member<'a> {
    partition: u16,
    hint: Option<(u64, u64)>,
    sealed: bool,
    /// Held while the member is in its loop; dropped (the partition released) when it leaves.
    _claim: Claim<'a>,
}

/// (S6.28 C′) What one seal transaction did for one of its partitions.
enum Outcome {
    /// A batch of this many events committed, its cursor now at this outbox position.
    Batch(usize, u64),
    /// Nothing to seal.
    Nothing,
    /// Paused at the skip cap: the hint `(acked, to)` to read on from.
    Paused(u64, u64),
    /// This partition alone failed (its reads, its tail or its plan; a corrupt tail): nothing of it was written.
    Failed(NvStxError),
}

/// (S6.28 C′) One partition's batch, built and encoded, ready to be written in its group's transaction.
struct Ready {
    /// Its index in the group.
    at: usize,
    partition: u16,
    batch_seq: u64,
    events: usize,
    last_order: u64,
    body: AuditBatchBody,
    cursor: OutboxConsumer,
    /// The cursor's locked revision (`None`: absent), the write's expectation.
    revision: Option<u64>,
    tail: ChainTail,
    chain: bool,
}

/// (S6.28 C′ condition 4) A partition's chain tail as this process's last committed seal of it left it, valid only
/// while its cursor is at `cursor_revision`, the revision that commit wrote.
#[derive(Clone, Copy, Debug)]
struct CachedTail {
    cursor_revision: u64,
    tail: ChainTail,
}

/// What one group's loop did, with its partitions counted for the pass profile.
#[derive(Default)]
struct GroupRun {
    run: SealRun,
    parts: usize,
    sealed: usize,
}

/// What one pass seals a partition under.
#[derive(Clone)]
enum Auth {
    /// The namespace's latest PUT, carrier or kick context, and its bucket (the commit's marker names it).
    Put {
        ctx: Arc<RequestContext>,
        bucket: BucketId,
    },
    /// (B5-18 M1) This pass's kernel-minted audit-seal context: each seal opens the self-marked `NamespaceAuditSeal`
    /// scope under it, with a fresh CommitId; no marker and no bucket.
    Minted(Arc<RequestContext>),
}

/// (B5-18 M1) What a [`SealMint`] answered for one namespace and one pass.
pub(crate) enum Minted {
    /// The kernel's audit-seal context for this pass only (never held past it).
    Context(Arc<RequestContext>),
    /// Final: this node does not serve the namespace (decided by the port from its own served list, not from the
    /// kernel's concealed `ScopeMismatch`; logged with the namespace): the namespace leaves the queue, and only a later
    /// resume, PUT or kick queues it again.
    NotServed,
    /// Retryable: the kernel refused the mint for any other reason (logged by the port with the namespace and the
    /// reason): the namespace is not `Active` in the live view yet, this instance's admission generation is stale, and
    /// so on. The namespace stays queued and is minted for again after its bounded backoff ([`RETRY_CAP`]).
    Refused,
    /// The live view was not read (logged by the port): the namespace stays queued for the next pass.
    Unavailable,
}

/// (B5-18 M1) The wait after `wait` for a namespace whose seal context was refused again: doubled, at most
/// [`RETRY_CAP`].
pub(crate) fn next_backoff(wait: Duration) -> Duration {
    wait.saturating_mul(2).min(RETRY_CAP)
}

/// What [`SealMint::mint`] answers.
pub(crate) type SealMinted<'a> = Pin<Box<dyn Future<Output = Minted> + Send + 'a>>;

/// (B5-18 M1, design S1; SEAM-14 owner nv-stx7's condition 5) The sealer's mint port for a namespace queued with no
/// context ([`AuditSealer::resume_namespace`]): the kernel's audit-seal context for `scope`, minted from a live view read
/// now, with a fresh request ID and a bounded deadline (`nv_stx_kernel::authority::mint_audit_seal_context`). The sealer
/// asks it once per pass for each such namespace with queued partitions, and never keeps what it answers past that pass.
pub(crate) trait SealMint: Send + Sync {
    /// This pass's audit-seal context for `scope` ([`Minted`]).
    fn mint(&self, scope: NamespaceScope) -> SealMinted<'_>;
}

/// A partition held by one seal loop ([`AuditSealer::claim`]); released on drop, so a loop that ends, fails or whose
/// future is dropped never leaves its partition claimed.
struct Claim<'a> {
    sealer: &'a AuditSealer,
    key: (NsKey, u16),
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.sealer.sealing.lock() {
            s.remove(&self.key);
        }
    }
}

/// Runs the futures of `jobs` in the calling task, at most `cap` (at least 1) at once, starting the next as one ends;
/// answers their outputs in the order they finished. Every running future is polled on each wake of the task (a
/// spurious poll is harmless to a future), so no future of its own waits on a waker that is never woken.
async fn bounded<F: Future>(cap: usize, mut jobs: impl Iterator<Item = F>) -> Vec<F::Output> {
    let cap = cap.max(1);
    let mut running: Vec<Pin<Box<F>>> = Vec::with_capacity(cap);
    let mut out = Vec::new();
    core::future::poll_fn(|cx| {
        loop {
            while running.len() < cap {
                let Some(f) = jobs.next() else { break };
                running.push(Box::pin(f));
            }
            if running.is_empty() {
                return Poll::Ready(std::mem::take(&mut out));
            }
            let before = running.len();
            running.retain_mut(|f| match f.as_mut().poll(cx) {
                Poll::Ready(v) => {
                    out.push(v);
                    false
                }
                Poll::Pending => true,
            });
            if running.len() == before {
                return Poll::Pending;
            }
        }
    })
    .await
}

/// What a queued namespace is sealed under.
enum Source {
    /// The latest kernel-minted context a PUT, a replayed carrier or a kick handed over, with its bucket.
    Put {
        ctx: Arc<RequestContext>,
        bucket: BucketId,
    },
    /// (B5-18 M1) No context is held: each pass mints one through the sealer's [`SealMint`] port.
    Minted,
}

/// A namespace the sealer has seen, with what it is sealed under.
struct Space {
    source: Source,
    dirty: BTreeSet<u16>,
    /// Each paused partition's skip hint `(acked, to)` ([`scan_from`]); in memory, so a restart reads from the cursor.
    skip: HashMap<u16, (u64, u64)>,
    /// (B5-18 M1) A [`Source::Minted`] namespace whose last mint was [`Minted::Refused`]: no mint before this instant.
    retry_at: Option<Instant>,
    /// (B5-18 M1) The wait the next refusal sets: the sealer's retry base ([`SEAL_TICK`]), doubled on each refusal up
    /// to [`RETRY_CAP`], back to the base on a minted context.
    backoff: Duration,
}

/// What one [`AuditSealer::run_once`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SealRun {
    pub(crate) batches: usize,
    pub(crate) events: usize,
    pub(crate) failed: usize,
}

/// The T1 sealer: the namespaces and partitions queued for sealing, the signer and the bed failpoint, and (S6.20
/// E3b-3) the namespace T1 audit reserve its hooks and thread keep ([`super::audit_reserve`]).
pub(crate) struct AuditSealer {
    node: [u8; 16],
    signer: Option<SealSigner>,
    failpoint: Option<SealFailpoint>,
    spaces: Mutex<HashMap<NsKey, Space>>,
    /// The partitions a seal loop holds now (the in-process half of the per-partition exclusion; module doc).
    sealing: Mutex<HashSet<(NsKey, u16)>>,
    /// The seal transactions a pass runs at once ([`SEAL_INFLIGHT`]; 1 seals one at a time).
    inflight: usize,
    /// (S6.28 C′) The partitions one seal transaction seals at most ([`GROUP_MAX`]; tests set 1, the shape before C′).
    group: usize,
    /// (S6.28 C′ condition 4) Each partition's chain tail as this process's last committed seal left it.
    tails: Mutex<HashMap<(NsKey, u16), CachedTail>>,
    /// (S6.28 C′ condition 2) The partitions this process has committed a batch carrying `sealer_cert_chain` of since
    /// it started; never dropped with the tail cache.
    carried: Mutex<HashSet<(NsKey, u16)>>,
    reserve: AuditReserve,
    /// (P3b-2 S2) The batch's and cursor's `sealed_at`/`updated_ns` clock: a tick with no reading skips, sealing nothing.
    stamp: crate::stamp::TickStamp,
    /// (B5-18 M1) The mint port of the namespaces queued with no context ([`Self::resume_namespace`]); set once at start.
    mint: std::sync::OnceLock<Box<dyn SealMint>>,
    /// (B5-18 M1) The first wait after a refused mint ([`SEAL_TICK`]; tests set another, [`Self::with_retry_base`]).
    retry_base: Duration,
}

impl core::fmt::Debug for AuditSealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuditSealer")
            .field("signed", &self.signer.is_some())
            .finish_non_exhaustive()
    }
}

impl AuditSealer {
    pub(crate) fn new(
        node: [u8; 16],
        signer: Option<SealSigner>,
        failpoint: Option<SealFailpoint>,
        stamp: crate::stamp::StampClock,
    ) -> Self {
        if signer.is_none() {
            // SEAM-18 OD-TEL-22: a sealer without its leaf seals unsigned, and readers report it unsigned
            tracing::warn!("audit sealer: no svc leaf to sign with; batches are sealed unsigned");
        }
        Self {
            node,
            signer,
            failpoint,
            spaces: Mutex::new(HashMap::new()),
            sealing: Mutex::new(HashSet::new()),
            inflight: SEAL_INFLIGHT,
            group: GROUP_MAX,
            tails: Mutex::new(HashMap::new()),
            carried: Mutex::new(HashSet::new()),
            reserve: AuditReserve::default(),
            stamp: crate::stamp::TickStamp::new(stamp, "audit sealer"),
            mint: std::sync::OnceLock::new(),
            retry_base: SEAL_TICK,
        }
    }

    /// The same sealer waiting `base` (at most [`RETRY_CAP`]) before its first retry of a refused mint (tests use 0, a
    /// retry on the next pass, and a long base, no retry within the test).
    #[cfg(test)]
    pub(crate) fn with_retry_base(mut self, base: Duration) -> Self {
        self.retry_base = base.min(RETRY_CAP);
        self
    }

    /// TEST ONLY: the wait the next refused mint of `ns` sets, and whether a retry of `ns` is pending.
    #[cfg(test)]
    pub(crate) fn retry_state(&self, ns: NsKey) -> Option<(Duration, bool)> {
        let spaces = self.spaces.lock().ok()?;
        spaces.get(&ns).map(|s| (s.backoff, s.retry_at.is_some()))
    }

    /// (B5-18 M1) The mint port the namespaces queued by [`Self::resume_namespace`] are sealed through. Set once;
    /// whether this call set it.
    pub(crate) fn set_mint(&self, mint: Box<dyn SealMint>) -> bool {
        self.mint.set(mint).is_ok()
    }

    /// The same sealer sealing at most `n` partitions at once (clamped to `1..=PARTITIONS`; tests compare 1, the
    /// sealer before the drain fix, with the default).
    #[cfg(test)]
    pub(crate) fn with_inflight(mut self, n: usize) -> Self {
        self.inflight = n.clamp(1, usize::from(PARTITIONS));
        self
    }

    /// The same sealer sealing at most `n` partitions in one transaction (clamped to `1..=GROUP_MAX`; tests compare 1,
    /// one partition per transaction as before S6.28 C′, with the default).
    #[cfg(test)]
    pub(crate) fn with_group(mut self, n: usize) -> Self {
        self.group = n.clamp(1, GROUP_MAX);
        self
    }

    /// TEST ONLY: whether a chain tail of `partition` of `ns` is cached.
    #[cfg(test)]
    pub(crate) fn tail_cached(&self, ns: NsKey, partition: u16) -> bool {
        self.tails
            .lock()
            .is_ok_and(|t| t.contains_key(&(ns, partition)))
    }

    /// TEST ONLY: the partitions of `ns` queued for the next pass.
    #[cfg(test)]
    pub(crate) fn queued(&self, ns: NsKey) -> Vec<u16> {
        self.spaces
            .lock()
            .ok()
            .and_then(|s| s.get(&ns).map(|s| s.dirty.iter().copied().collect()))
            .unwrap_or_default()
    }

    /// Claims `partition` of `ns` for one seal loop; `None` while another loop holds it.
    fn claim(&self, ns: NsKey, partition: u16) -> Option<Claim<'_>> {
        let claimed = self.sealing.lock().ok()?.insert((ns, partition));
        // built only when claimed, after the set's lock is released: a `Claim` dropped releases its key
        claimed.then(|| Claim {
            sealer: self,
            key: (ns, partition),
        })
    }

    /// S6.20 E3b-3: the namespace T1 audit reserve this sealer keeps.
    pub(crate) fn reserve(&self) -> &AuditReserve {
        &self.reserve
    }

    /// After a PUT publication committed its T1 event in `partition`: queue the partition, and count the event in the
    /// namespace's T1 reserve (E3b-3: one `audit.required` event per publication). A namespace seen for the first time
    /// queues all its partitions (the resume after a restart).
    pub(crate) fn committed(&self, ctx: &RequestContext, bucket: BucketId, partition: u16) {
        // SEAM-18 INV-TEL-02: the reserve's increments come only from this hook
        #[cfg(feature = "bed-config-source")]
        self.reserve.committed(ctx, bucket, partition);
        self.queue(ctx, bucket, partition);
    }

    /// S6.20 E3b-3: the sealer kick after a refusal at a reserve floor. The partitions of `ctx`'s namespace the reserve
    /// reads unsealed events in are queued for the next tick, so the reserve drains; the reading is unchanged. A
    /// partition with nothing unsealed is not queued (each was an empty seal, ~11% of the sealer's time in the bench of
    /// 14 November 2026). With no reading (Unknown, or the namespace unseen) every partition is queued.
    pub(crate) fn kick(&self, ctx: &RequestContext, bucket: BucketId) {
        super::reserve_prof::kicked();
        match self.reserve.backlog(super::audit_reserve::ns_key(ctx)) {
            Some(backlog) => {
                for p in backlog {
                    self.queue(ctx, bucket, p);
                }
            }
            None => self.queue_all(ctx, bucket),
        }
    }

    /// Every partition of `ctx`'s namespace queued (nothing else queues a partition no `committed` call named).
    fn queue_all(&self, ctx: &RequestContext, bucket: BucketId) {
        for p in 0..PARTITIONS {
            self.queue(ctx, bucket, p);
        }
    }

    /// Queues `partition` of `ctx`'s namespace (a namespace seen for the first time: all its partitions).
    fn queue(&self, ctx: &RequestContext, bucket: BucketId, partition: u16) {
        let Ok(mut spaces) = self.spaces.lock() else {
            return;
        };
        let s = ctx.scope();
        let ns = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
        if let Some(space) = spaces.get_mut(&ns) {
            // (B5-18 M1) a minted namespace's source becomes this context: the PUT-context path, as before
            space.source = Source::Put {
                ctx: Arc::new(ctx.clone()),
                bucket,
            };
            space.dirty.insert(partition);
        } else if spaces.len() < NAMESPACES_CAP {
            spaces.insert(
                ns,
                Space {
                    source: Source::Put {
                        ctx: Arc::new(ctx.clone()),
                        bucket,
                    },
                    dirty: (0..PARTITIONS).collect(),
                    skip: HashMap::new(),
                    retry_at: None,
                    backoff: self.retry_base,
                },
            );
        } else {
            tracing::warn!("audit sealer: namespace table full; this namespace is not sealed");
        }
    }

    /// B5-18 (the resume after a restart): the start replay minted `ctx` for a carrier of `bucket` in its namespace
    /// (the kernel's `mint_recovery_context`, every value from the live view; `bench_replay`'s `ReplayPort::seen`, the
    /// S6.25 (P) hand-off the feeds take too). Every partition of the namespace is queued, so the `audit.required`
    /// events the crashed process committed and never sealed are sealed on the next tick, with no later PUT. Nothing
    /// was committed by this call, so the reserve counts nothing.
    pub(crate) fn resume(&self, ctx: &RequestContext, bucket: BucketId) {
        // SEAM-18 INV-TEL-03: a committed audit event is sealed after a restart without waiting for a write
        tracing::debug!("audit sealer: a replayed namespace's partitions are queued for sealing");
        self.queue_all(ctx, bucket);
    }

    /// B5-18 M1 (design S1; the resume of a namespace no carrier names): the start hands over `scope`, a namespace this
    /// node serves, with NO context. Every partition is queued; a namespace already holding a PUT or carrier context
    /// keeps it (that path is unchanged), and a new one is sealed through the [`SealMint`] port, which mints one context
    /// per pass ([`Self::run_once`]) and is never asked for one held past it (SEAM-14 owner nv-stx7's condition 5). So a
    /// versioned-only namespace, one whose carriers are below the replay floor, and one whose carrier contexts were
    /// refused are sealed on the first tick with no later write. Nothing was committed by this call, so the reserve
    /// counts nothing. Without a mint port nothing new is queued (logged).
    pub(crate) fn resume_namespace(&self, scope: NamespaceScope) {
        // SEAM-18 INV-TEL-03: a committed audit event is sealed after a restart without waiting for a write
        let ns = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
        let Ok(mut spaces) = self.spaces.lock() else {
            return;
        };
        if let Some(space) = spaces.get_mut(&ns) {
            space.dirty.extend(0..PARTITIONS);
        } else if self.mint.get().is_none() {
            tracing::warn!(
                namespace = %scope.namespace,
                "audit sealer: no seal mint; this namespace is resumed only when a PUT or a carrier names it"
            );
        } else if spaces.len() < NAMESPACES_CAP {
            spaces.insert(
                ns,
                Space {
                    source: Source::Minted,
                    dirty: (0..PARTITIONS).collect(),
                    skip: HashMap::new(),
                    retry_at: None,
                    backoff: self.retry_base,
                },
            );
        } else {
            tracing::warn!(
                namespace = %scope.namespace,
                "audit sealer: namespace table full; this namespace is not sealed"
            );
        }
    }

    /// B5-18 M1: one mint per namespace this pass seals with no context ([`Source::Minted`], partitions queued, and no
    /// retry wait pending). A context resets the namespace's backoff. [`Minted::NotServed`] takes its partitions off
    /// the queue. [`Minted::Refused`] (pilot review M1 of #2873) keeps them queued and skips the namespace's mints until
    /// its `retry_at`: the wait starts at the retry base ([`SEAL_TICK`]), doubles on each refusal and is capped at
    /// [`RETRY_CAP`]. An unread live view leaves them queued for the next pass.
    async fn mint_pass(&self) -> HashMap<NsKey, Arc<RequestContext>> {
        let mut out = HashMap::new();
        let Some(port) = self.mint.get() else {
            return out;
        };
        let now = Instant::now();
        let wanted: Vec<NsKey> = match self.spaces.lock() {
            Ok(spaces) => spaces
                .iter()
                .filter(|(_, s)| {
                    matches!(s.source, Source::Minted)
                        && !s.dirty.is_empty()
                        && s.retry_at.is_none_or(|t| t <= now)
                })
                .map(|(ns, _)| *ns)
                .collect(),
            Err(_) => return out,
        };
        for ns in wanted {
            let (Ok(tenant), Ok(namespace)) =
                (TenantId::from_bytes(ns.0), NamespaceId::from_bytes(ns.1))
            else {
                continue;
            };
            // SEAM-14 INV-AUZ-13: (nv-stx7's condition 5) a fresh context for this pass only, from the live view now
            match port.mint(NamespaceScope { tenant, namespace }).await {
                Minted::Context(ctx) => {
                    if let Ok(mut spaces) = self.spaces.lock()
                        && let Some(s) = spaces.get_mut(&ns)
                    {
                        s.retry_at = None;
                        s.backoff = self.retry_base;
                    }
                    out.insert(ns, ctx);
                }
                Minted::NotServed => {
                    if let Ok(mut spaces) = self.spaces.lock()
                        && let Some(s) = spaces.get_mut(&ns)
                        && matches!(s.source, Source::Minted)
                    {
                        s.dirty.clear();
                        s.retry_at = None;
                        s.backoff = self.retry_base;
                    }
                }
                Minted::Refused => {
                    if let Ok(mut spaces) = self.spaces.lock()
                        && let Some(s) = spaces.get_mut(&ns)
                        && matches!(s.source, Source::Minted)
                    {
                        // SEAM-18 INV-TEL-03: a refused seal context keeps the namespace queued, retried with backoff
                        // (its committed audit events are never dropped for a refusal that may clear)
                        let wait = s.backoff;
                        s.retry_at = Instant::now().checked_add(wait);
                        s.backoff = next_backoff(wait);
                        tracing::debug!(
                            namespace = %namespace,
                            retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                            "audit sealer: seal context refused; the namespace stays queued and is retried"
                        );
                    }
                }
                Minted::Unavailable => {}
            }
        }
        out
    }

    /// After a publication settled as committed by the reconcile, whose outbox position is not known: queue every
    /// partition of its namespace. E3b-3: the namespace's T1 reserve is Unknown until its reload lands (never a guessed
    /// +1 or 0).
    pub(crate) fn committed_somewhere(&self, ctx: &RequestContext, bucket: BucketId) {
        // SEAM-20 INV-ERR-13: an outcome nobody knows is reloaded, never counted by guess
        #[cfg(feature = "bed-config-source")]
        self.reserve.ambiguous(ctx, bucket);
        // the event's partition is not known: all of them, whatever the reading says
        super::reserve_prof::kicked();
        self.queue_all(ctx, bucket);
    }

    /// After a publication failed with `e`. An error that names a reconcile (SEAM-20 `ReconcileRef`: the commit may have
    /// landed) queues every partition of the namespace now, so an audit event that did commit is sealed on the next
    /// tick even when the reconcile never settles it. Nothing else queues a partition no `committed` call named (there
    /// is no periodic sweep). Any other error committed nothing.
    pub(crate) fn publish_failed(&self, ctx: &RequestContext, bucket: BucketId, e: &NvStxError) {
        if e.reconcile().is_some() {
            self.committed_somewhere(ctx, bucket);
        }
    }

    /// OD-TEL-24 (borrowed; SEAM-18 §3.8 for the infrastructure stream): the second job of this sealer's thread and
    /// tick. Seals the infrastructure T2 stream's partition 0 through CP-019 (`seal_infra_audit`, one pessimistic
    /// transaction per batch, insert-if-absent, so a sealer on another node that wins a batch leaves this one `Lost`)
    /// while it has a backlog, at most [`INFRA_SEALS_PER_TICK`] batches a tick. Signed with this sealer's signer
    /// (storage's `svc` leaf, `audit_seal_key`, SEAM-13 §3.19.2 `audit-seal`); without one it seals unsigned, as T1
    /// does (OD-TEL-22). A tick with no clock reading seals nothing. Answers the batches sealed.
    pub(crate) async fn seal_infra(
        &self,
        md: &nv_stx_cp_019_tikv_metadata::authority::TikvAuthority,
    ) -> usize {
        use nv_stx_cp_019_tikv_metadata::authority::infra_seal::{
            InfraSealOutcome, InfraSealer, SealSign,
        };
        if !self.stamp.ready() {
            return 0;
        }
        let signer = self
            .signer
            .as_ref()
            .map(|s| move |b: &mut AuditBatch| s.sign(b));
        let sign: Option<SealSign<'_>> = match &signer {
            Some(f) => Some(f),
            None => None,
        };
        let mut sealed = 0;
        for _ in 0..INFRA_SEALS_PER_TICK {
            let Ok(now) = self.stamp.unix_ns() else {
                break;
            };
            let sealer = InfraSealer {
                node: self.node,
                sealed_unix_ns: now,
                sign,
            };
            match md
                .seal_infra_audit(
                    nv_stx_metadata::records::infra_audit::INFRA_AUDIT_PARTITION,
                    &sealer,
                )
                .await
            {
                Ok(InfraSealOutcome::Sealed {
                    batch_seq,
                    first_seq,
                    last_seq,
                }) => {
                    tracing::info!(
                        batch_seq,
                        first_seq,
                        last_seq,
                        signed = self.signer.is_some(),
                        "audit sealer: infrastructure batch sealed"
                    );
                    sealed += 1;
                }
                Ok(InfraSealOutcome::Nothing) => break,
                Ok(InfraSealOutcome::Lost) => {
                    tracing::debug!("audit sealer: another sealer wrote this infrastructure batch");
                    break;
                }
                Err(e) => {
                    tracing::warn!(
                        code = %e.code(),
                        "audit sealer: the infrastructure seal failed; retried on the next tick"
                    );
                    break;
                }
            }
        }
        sealed
    }

    /// Seals every queued partition once (batch after batch while a partition has more), and re-queues one that failed.
    pub(crate) async fn run_once<M: MetadataAuthority>(&self, md: &M) -> SealRun {
        // measurement-only: the pass's time and partitions (`reserve_prof`; off: nothing recorded)
        let t = super::reserve_prof::stamp();
        let mut pass = super::reserve_prof::Pass::default();
        let run = self.run_pass(md, &mut pass).await;
        super::reserve_prof::pass(t, run.batches, &pass);
        run
    }

    /// [`Self::run_once`]'s pass, counting its partitions into `pass` (measurement-only).
    async fn run_pass<M: MetadataAuthority>(
        &self,
        md: &M,
        pass: &mut super::reserve_prof::Pass,
    ) -> SealRun {
        // P3b-2 S2: no reading, no tick (the queued partitions stay queued for the next)
        if !self.stamp.ready() {
            return SealRun::default();
        }
        #[cfg(feature = "bed-config-source")]
        {
            // S6.20 E3b-3: the reserve readings due (Unknown, or known for RELOAD_AFTER) load first, one transaction each,
            // so this pass's seals move a known reading
            let now = Instant::now();
            // (B5-18 M1) a minted namespace holds no context, and no PUT counted it in the reserve: nothing to load
            let loads: Vec<(NsKey, RequestContext)> = match self.spaces.lock() {
                Ok(spaces) => spaces
                    .iter()
                    .filter(|(ns, _)| self.reserve.due(**ns, now))
                    .filter_map(|(ns, s)| match &s.source {
                        Source::Put { ctx, .. } => Some((*ns, RequestContext::clone(ctx))),
                        Source::Minted => None,
                    })
                    .collect(),
                Err(_) => Vec::new(),
            };
            for (ns, ctx) in loads {
                let Some(epoch) = self.reserve.begin_load(ns) else {
                    continue;
                };
                let t = super::reserve_prof::stamp();
                let scope = MetadataScope::for_maintenance(
                    &ctx,
                    Deadline::after(Instant::now(), STEP_DEADLINE),
                );
                let read = super::audit_reserve::read_parts(md, &scope).await;
                let known = self.reserve.end_load(ns, epoch, read, Instant::now());
                super::reserve_prof::loaded(t, known);
            }
        }
        // B5-18 M1: this pass's one mint per namespace queued with no context (none is held past the pass)
        let minted = self.mint_pass().await;
        // each queued partition is claimed before its loop starts; one another pass holds stays queued for the next.
        // S6.28 C′ (b): a namespace's partitions queued NOW are grouped, at most `group` a transaction; none is held
        // back to fill a group, and none not queued is added
        let mut groups: Vec<Group<'_>> = Vec::new();
        match self.spaces.lock() {
            Ok(mut spaces) => {
                for (ns, s) in spaces.iter_mut().filter(|(_, s)| !s.dirty.is_empty()) {
                    let auth = match &s.source {
                        Source::Put { ctx, bucket } => Auth::Put {
                            ctx: Arc::clone(ctx),
                            bucket: *bucket,
                        },
                        Source::Minted => match minted.get(ns) {
                            Some(ctx) => Auth::Minted(Arc::clone(ctx)),
                            // no context this pass (the live view was not read): stays queued for the next
                            None => continue,
                        },
                    };
                    let mut members = Vec::new();
                    for p in std::mem::take(&mut s.dirty) {
                        match self.claim(*ns, p) {
                            Some(claim) => members.push(Member {
                                partition: p,
                                hint: s.skip.get(&p).copied(),
                                sealed: false,
                                _claim: claim,
                            }),
                            None => {
                                s.dirty.insert(p);
                            }
                        }
                    }
                    while !members.is_empty() {
                        let rest = members.split_off(self.group.min(members.len()));
                        groups.push(Group {
                            ns: *ns,
                            auth: auth.clone(),
                            members,
                        });
                        members = rest;
                    }
                }
            }
            Err(_) => return SealRun::default(),
        }
        // at most `inflight` seal transactions at once, in this task (module doc, Concurrency)
        let done = bounded(
            self.inflight,
            groups.into_iter().map(|g| self.group_loop(md, g)),
        )
        .await;
        let mut run = SealRun::default();
        for g in done {
            pass.parts = pass
                .parts
                .saturating_add(u64::try_from(g.parts).unwrap_or(u64::MAX));
            pass.sealed = pass
                .sealed
                .saturating_add(u64::try_from(g.sealed).unwrap_or(u64::MAX));
            run.batches = run.batches.saturating_add(g.run.batches);
            run.events = run.events.saturating_add(g.run.events);
            run.failed = run.failed.saturating_add(g.run.failed);
        }
        run
    }

    /// The scope and marker bucket of one seal transaction under `auth`.
    fn seal_scope(auth: &Auth) -> Result<(MetadataScope, Option<BucketId>), NvStxError> {
        let step = Deadline::after(Instant::now(), STEP_DEADLINE);
        match auth {
            Auth::Put { ctx, bucket } => {
                Ok((MetadataScope::for_maintenance(ctx, step), Some(*bucket)))
            }
            // SEAM-03 INV-MD-02: (B5-18 M1) the restricted, self-marked NamespaceAuditSeal scope of this pass's minted
            // context, with a fresh CommitId per transaction (its reconcile identity; no marker, no bucket)
            Auth::Minted(ctx) => mint_commit()
                .and_then(|c| MetadataScope::for_audit_seal(ctx, c, step))
                .map(|s| (s, None)),
        }
    }

    /// One seal transaction over `parts` (`(partition, hint)`), its profile recorded (measurement-only).
    async fn timed_group<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        ns: NsKey,
        bucket: Option<BucketId>,
        parts: &[(u16, Option<(u64, u64)>)],
    ) -> Result<Vec<Outcome>, NvStxError> {
        let t = super::reserve_prof::stamp();
        // measurement-only: the seal's per-phase wall times, recording only with the stamp `t` (no further load)
        let mut phases = super::reserve_prof::Phases::new(t);
        let (sealed, cpu) = super::reserve_prof::cpu_timed(self.seal_group(
            md,
            scope,
            ns,
            bucket,
            parts,
            &mut phases,
        ))
        .await;
        let events: Option<usize> = sealed.as_ref().ok().map(|o| {
            o.iter()
                .map(|x| match x {
                    Outcome::Batch(n, _) => *n,
                    _ => 0,
                })
                .sum()
        });
        let batch = sealed
            .as_ref()
            .is_ok_and(|o| o.iter().any(|x| matches!(x, Outcome::Batch(..))));
        super::reserve_prof::seal(
            t,
            cpu,
            match (events, batch) {
                (Some(n), true) => super::reserve_prof::Seal::Batch(n),
                (Some(_), false) => super::reserve_prof::Seal::Empty,
                (None, _) => super::reserve_prof::Seal::Failed,
            },
        );
        super::reserve_prof::phases(t, &phases, batch);
        sealed
    }

    /// S6.28 C′: one group's loop. While more than one member has work, each round is ONE seal transaction over all
    /// of them ([`Self::seal_group`]: one batch each, batch after batch while a partition has more). After a failed
    /// group transaction (condition 5) its members seal alone, today's loop, in this same pass. A claim is released
    /// when its member leaves the loop (or the loop's future is dropped).
    async fn group_loop<M: MetadataAuthority>(&self, md: &M, g: Group<'_>) -> GroupRun {
        let Group {
            ns,
            auth,
            mut members,
        } = g;
        // measurement-only: each partition counts in `sealer_inflight` while its group's loop runs
        let _busy: Vec<_> = members
            .iter()
            .map(|_| super::reserve_prof::busy())
            .collect();
        let mut out = GroupRun {
            parts: members.len(),
            ..GroupRun::default()
        };
        while members.len() > 1 {
            let parts: Vec<(u16, Option<(u64, u64)>)> =
                members.iter().map(|m| (m.partition, m.hint)).collect();
            let (scope, bucket) = match Self::seal_scope(&auth) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(code = %e.code(), "audit sealer: no seal scope; retried next tick");
                    for m in members.drain(..) {
                        out.run.failed = out.run.failed.saturating_add(1);
                        self.requeue(ns, m.partition);
                    }
                    break;
                }
            };
            match self.timed_group(md, &scope, ns, bucket, &parts).await {
                Ok(outcomes) => {
                    members = members
                        .into_iter()
                        .zip(outcomes)
                        .filter_map(|(m, o)| self.settle(ns, m, o, &mut out))
                        .collect();
                }
                Err(e) => {
                    // SEAM-18 INV-TEL-02: (C′ condition 5) one failed group costs no tick: its partitions seal alone now
                    tracing::warn!(
                        partitions = parts.len(),
                        code = %e.code(),
                        "audit sealer: a group seal failed; its partitions seal alone in this pass"
                    );
                    break;
                }
            }
        }
        // alone (one member left, a group of one, or after a failed group): today's loop, one partition at a time
        for m in members {
            self.single_loop(md, ns, &auth, m, &mut out).await;
        }
        out
    }

    /// One partition sealed alone: batch after batch while it has more, each in its own transaction and commit.
    async fn single_loop<M: MetadataAuthority>(
        &self,
        md: &M,
        ns: NsKey,
        auth: &Auth,
        mut m: Member<'_>,
        out: &mut GroupRun,
    ) {
        loop {
            let p = m.partition;
            let (scope, bucket) = match Self::seal_scope(auth) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(partition = p, code = %e.code(), "audit sealer: no seal scope; retried next tick");
                    out.run.failed = out.run.failed.saturating_add(1);
                    self.requeue(ns, p);
                    break;
                }
            };
            let outcome = match self
                .timed_group(md, &scope, ns, bucket, &[(p, m.hint)])
                .await
            {
                Ok(mut o) => o.pop().unwrap_or(Outcome::Nothing),
                Err(e) => Outcome::Failed(e),
            };
            match self.settle(ns, m, outcome, out) {
                Some(next) => m = next,
                None => break,
            }
        }
    }

    /// Records one partition's `outcome` (the reserve ack after a committed batch, the skip hint, a re-queue after a
    /// pause or a failure) and answers the member while it has more to seal; a member not answered leaves its loop.
    fn settle<'a>(
        &self,
        ns: NsKey,
        mut m: Member<'a>,
        outcome: Outcome,
        out: &mut GroupRun,
    ) -> Option<Member<'a>> {
        let p = m.partition;
        match outcome {
            Outcome::Batch(n, last_order) => {
                out.run.batches = out.run.batches.saturating_add(1);
                out.run.events = out.run.events.saturating_add(n);
                if !m.sealed {
                    m.sealed = true;
                    out.sealed = out.sealed.saturating_add(1);
                }
                // SEAM-18 INV-TEL-02: E3b-3, the reserve's acks are this partition's committed cursor, acked after its
                // commit returned, nothing else (C′: each partition of a group its own ack)
                #[cfg(feature = "bed-config-source")]
                self.reserve.sealed(ns, p, last_order);
                #[cfg(not(feature = "bed-config-source"))]
                let _ = last_order;
                m.hint = None;
                self.set_skip(ns, p, None);
                Some(m)
            }
            Outcome::Nothing => None,
            Outcome::Paused(acked, to) => {
                // read on next pass, from where this one got to
                self.set_skip(ns, p, Some((acked, to)));
                self.requeue(ns, p);
                None
            }
            Outcome::Failed(e) => {
                tracing::warn!(partition = p, code = %e.code(), "audit sealer: a seal failed; retried next tick");
                out.run.failed = out.run.failed.saturating_add(1);
                self.requeue(ns, p);
                None
            }
        }
    }

    /// Queues `partition` of the known namespace `ns` for the next pass.
    fn requeue(&self, ns: NsKey, partition: u16) {
        if let Ok(mut spaces) = self.spaces.lock()
            && let Some(s) = spaces.get_mut(&ns)
        {
            s.dirty.insert(partition);
        }
    }

    fn set_skip(&self, ns: NsKey, partition: u16, hint: Option<(u64, u64)>) {
        if let Ok(mut spaces) = self.spaces.lock()
            && let Some(s) = spaces.get_mut(&ns)
        {
            match hint {
                Some(h) => s.skip.insert(partition, h),
                None => s.skip.remove(&partition),
            };
        }
    }

    /// TEST ONLY: one seal of `partition` alone ([`Self::seal_group`] over one partition), reading from the skip `hint`
    /// when it still holds, its metadata calls stamped into `ph`.
    #[cfg(test)]
    #[allow(
        clippy::too_many_arguments,
        reason = "the seal's inputs, one each, and its measurement-only phases"
    )]
    async fn seal_partition<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        ns: NsKey,
        bucket: Option<BucketId>,
        partition: u16,
        hint: Option<(u64, u64)>,
        ph: &mut super::reserve_prof::Phases,
    ) -> Result<Sealed, NvStxError> {
        let mut out = self
            .seal_group(md, scope, ns, bucket, &[(partition, hint)], ph)
            .await?;
        match out.pop() {
            Some(Outcome::Batch(n, last_order)) => Ok(Sealed::Batch(n, last_order)),
            Some(Outcome::Nothing) | None => Ok(Sealed::Nothing),
            Some(Outcome::Paused(acked, to)) => Ok(Sealed::Paused(acked, to)),
            Some(Outcome::Failed(e)) => Err(e),
        }
    }

    /// S6.28 C′: ONE seal transaction over `parts` (`(partition, skip hint)`, at most [`GROUP_MAX`], all queued
    /// partitions of `ns`), module doc steps 1-4 for each: one begin, one unlocked look at every cursor, one outbox
    /// scan each, one locking read of every cursor with work before any write (INV-MD-16), each partition's batch
    /// built alone, every batch and cursor written, and one commit with one marker (INV-ERR-13). Answers one
    /// [`Outcome`] per partition, in `parts` order; a partition whose own reads or plan fail is [`Outcome::Failed`]
    /// and nothing of it is written, while the others commit. `Err`: the transaction failed as a whole (begin, the
    /// cursor reads, a write, the commit): nothing of it is known to have landed, and the cached chain tail of every
    /// partition in `parts` is dropped (condition 4). The awaited metadata calls are stamped into `ph`
    /// (measurement-only: `reserve_prof`'s seal-phase line; off, no clock read).
    ///
    /// # Errors
    /// The transaction's failure, as above; `ERR_INTERNAL` for more than [`GROUP_MAX`] partitions.
    async fn seal_group<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        ns: NsKey,
        bucket: Option<BucketId>,
        parts: &[(u16, Option<(u64, u64)>)],
        ph: &mut super::reserve_prof::Phases,
    ) -> Result<Vec<Outcome>, NvStxError> {
        use super::reserve_prof::Phase;
        // SEAM-03 INV-MD-08: (C′ condition 3) a group never passes the size GROUP_WRITE_MAX was proved for
        if parts.is_empty() || parts.len() > GROUP_MAX {
            return Err(internal("a seal group outside 1..=GROUP_MAX partitions"));
        }
        let s = ph.start();
        let begun = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await;
        ph.end(Phase::Begin, s);
        let mut t = match begun {
            Ok(t) => t,
            Err(e) => {
                self.forget(ns, parts.iter().map(|(p, _)| *p));
                return Err(e);
            }
        };
        let queued = self.queue_group(&mut t, ns, parts, ph).await;
        let (mut out, ready) = match queued {
            Ok((out, ready)) if !ready.is_empty() => (out, ready),
            Ok((out, _)) => {
                let s = ph.start();
                let _ = t.rollback().await;
                ph.end(Phase::Rollback, s);
                return Ok(out);
            }
            Err(e) => {
                let s = ph.start();
                let _ = t.rollback().await;
                ph.end(Phase::Rollback, s);
                self.forget(ns, parts.iter().map(|(p, _)| *p));
                return Err(e);
            }
        };
        let s = ph.start();
        let committed = match bucket {
            Some(bucket) => match seal_marker(bucket) {
                // D37 K1: a seal publishes no object; its marker stays at `0x16 commit_id`
                Ok(marker) => commit_placed(t, MarkerPut::standalone, marker).await,
                Err(e) => {
                    let _ = t.rollback().await;
                    Err(e)
                }
            },
            // SEAM-20 INV-ERR-13: (B5-18 M1) the NamespaceAuditSeal scope is self-marked: its CommitId is the
            // commit's reconcile identity, and no 0x16 row (no bucket) is written
            None => t.commit(None).await,
        };
        ph.end(Phase::Commit, s);
        if let Err(e) = committed {
            // SEAM-18 INV-TEL-05: (C′ condition 4) a commit that failed, or whose outcome is unknown, may or may not
            // have landed: no cached tail of any partition of the group is trusted again; the next seal reads it
            self.forget(ns, parts.iter().map(|(p, _)| *p));
            return Err(e);
        }
        if let Some(fp) = self.failpoint {
            fp.hit(SealFailpoint::AfterCommit);
        }
        let group = ready.len();
        for r in ready {
            self.remember(ns, &r);
            tracing::info!(
                partition = r.partition,
                batch_seq = r.batch_seq,
                events = r.events,
                group,
                signed = self.signer.is_some(),
                "audit sealer: batch sealed"
            );
            if let Some(o) = out.get_mut(r.at) {
                *o = Outcome::Batch(r.events, r.last_order);
            }
        }
        Ok(out)
    }

    /// After a commit landed `r`: its partition's chain tail, valid while the cursor stays at the revision the commit
    /// wrote (CP-019's `next_revision`: the locked revision plus one, 1 for a cursor that was absent), and its chain
    /// flag when the batch carried `sealer_cert_chain`.
    fn remember(&self, ns: NsKey, r: &Ready) {
        let written = match r.revision {
            None => Some(1),
            Some(rev) => rev.checked_add(1),
        };
        if let Ok(mut tails) = self.tails.lock() {
            match written {
                Some(cursor_revision)
                    if tails.len() < TAILS_CAP || tails.contains_key(&(ns, r.partition)) =>
                {
                    tails.insert(
                        (ns, r.partition),
                        CachedTail {
                            cursor_revision,
                            tail: r.tail,
                        },
                    );
                }
                _ => {
                    tails.remove(&(ns, r.partition));
                }
            }
        }
        if r.chain
            && let Ok(mut carried) = self.carried.lock()
            && carried.len() < TAILS_CAP
        {
            carried.insert((ns, r.partition));
        }
    }

    /// Drops the cached chain tail of each of `partitions` of `ns` (C′ condition 4).
    fn forget(&self, ns: NsKey, partitions: impl Iterator<Item = u16>) {
        if let Ok(mut tails) = self.tails.lock() {
            for p in partitions {
                tails.remove(&(ns, p));
            }
        }
    }

    /// The cached chain tail of `partition` of `ns`, only when its LOCKED cursor is at `revision`, the one this
    /// process's last committed seal of it wrote, and at `acked`, where that seal left it (C′ condition 4); a stale
    /// entry is dropped.
    fn cached_tail(
        &self,
        ns: NsKey,
        partition: u16,
        revision: Option<u64>,
        acked: u64,
    ) -> Option<ChainTail> {
        let mut tails = self.tails.lock().ok()?;
        let c = *tails.get(&(ns, partition))?;
        if revision == Some(c.cursor_revision) && c.tail.last_order == acked {
            Some(c.tail)
        } else {
            // SEAM-03 INV-MD-16: another seal (another process, or an outcome this one never learnt) moved the cursor
            tails.remove(&(ns, partition));
            None
        }
    }

    /// The page of `partition` a seal from `acked` plans from, or `Err(to)`: paused at the skip cap with the hint `to`.
    /// WP-D0-13 task 6: the outbox also carries `gc.handoff` events, which a batch's range spans but never holds, and a
    /// batch is never empty. A full page with no audit event is skipped and the next one read, so a run of them (a
    /// burst of DELETEs, say) never stalls the sealer at one page; the run ends at the audit event that made the
    /// partition dirty, and the batch's range still starts at `acked + 1`. At most MAX_SKIP_PAGES pages are read past
    /// per transaction; then the seal pauses with its skip hint (PR-2, the #1026 review MED).
    async fn scan<T: GuardedTxn + Send>(
        t: &mut T,
        partition: u16,
        acked: u64,
        hint: Option<(u64, u64)>,
        ph: &mut super::reserve_prof::Phases,
    ) -> Result<Result<OutboxClassPage, u64>, NvStxError> {
        let mut after = scan_from(acked, hint);
        let mut skipped = 0usize;
        loop {
            // SEAM-03 INV-MD-31: the broker answers only audit.required and how far it read
            let s = ph.start();
            let page = t
                .outbox_class_after(partition, after, MAX_OUTBOX_READ, EventClass::AuditRequired)
                .await;
            ph.end(super::reserve_prof::Phase::Scan, s);
            let page = page?;
            match scan_step(skipped, &page) {
                Scan::Plan => return Ok(Ok(page)),
                Scan::Next(next) => {
                    after = next;
                    skipped += 1;
                }
                Scan::Pause(to) => return Ok(Err(to)),
            }
        }
    }

    /// Module doc steps 1-4 for every partition of `parts` inside `t`, writes queued, not committed: the outcome of
    /// each partition so far (a batch ready is still [`Outcome::Nothing`] here) and the batches ready to commit.
    /// `Err`: a step of the whole transaction failed (the cursor reads, a write); the caller rolls back.
    async fn queue_group<T: GuardedTxn + Send>(
        &self,
        t: &mut T,
        ns: NsKey,
        parts: &[(u16, Option<(u64, u64)>)],
        ph: &mut super::reserve_prof::Phases,
    ) -> Result<(Vec<Outcome>, Vec<Ready>), NvStxError> {
        use super::reserve_prof::Phase;
        let keys: Vec<OutboxConsumerKey> = parts.iter().map(|(p, _)| consumer_key(*p)).collect();
        let mut out: Vec<Outcome> = parts.iter().map(|_| Outcome::Nothing).collect();
        // D36 (XO finding 1, 9 November 2026): look before locking. A seal with nothing to seal used to lock the cursor
        // and then roll the lock back: one TiKV PessimisticRollback (a raft write and its sync) per idle seal, 0.73 per
        // PUT at 64 KiB c1 (bed, 2141 of 2141 rollbacks). The cursors and the outbox are read unlocked first; a
        // partition with no audit event after its cursor (or a pause) is not locked, written or committed. A cursor
        // that moves on only ever leaves fewer events after it, so a seal that finds none here would find none under
        // the lock. (C′) One read for every cursor of the group.
        let s = ph.start();
        let seen = t.get_many::<OutboxConsumer>(&keys, false).await;
        ph.end(Phase::Get, s);
        let seen = seen?;
        if seen.len() != parts.len() {
            return Err(internal(
                "the cursor read answered another number of cursors",
            ));
        }
        let mut work: Vec<(usize, OutboxClassPage, Option<u64>)> = Vec::new();
        for (at, ((p, hint), seen)) in parts.iter().zip(&seen).enumerate() {
            let seen_acked = seen.as_ref().map_or(0, |c| c.record.acked_order);
            let o = match Self::scan(t, *p, seen_acked, *hint, ph).await {
                Ok(Ok(page)) if !page.events.is_empty() => {
                    work.push((at, page, seen.as_ref().map(|c| c.revision)));
                    continue;
                }
                Ok(Ok(_)) => Outcome::Nothing,
                Ok(Err(to)) => Outcome::Paused(seen_acked, to),
                // (C′ condition 5) this partition alone fails; the others seal
                Err(e) => Outcome::Failed(e),
            };
            if let Some(slot) = out.get_mut(at) {
                *slot = o;
            }
        }
        if work.is_empty() {
            return Ok((out, Vec::new()));
        }
        // SEAM-03 INV-MD-16: every cursor row with work is locked before any is written, in ONE locking read (C′), so
        // two sealers of a partition serialise on it; each plan is made from its locked cursor (the page read above
        // is reused only if the cursor did not move)
        let lock: Vec<OutboxConsumerKey> = work
            .iter()
            .filter_map(|(at, ..)| parts.get(*at).map(|(p, _)| consumer_key(*p)))
            .collect();
        let s = ph.start();
        let locked = t.get_many::<OutboxConsumer>(&lock, true).await;
        ph.end(Phase::Lock, s);
        let locked = locked?;
        if locked.len() != work.len() {
            return Err(internal(
                "the locking read answered another number of cursors",
            ));
        }
        let mut ready = Vec::new();
        for ((at, seen_page, seen_revision), cursor) in work.into_iter().zip(locked) {
            let Some(&(p, hint)) = parts.get(at) else {
                continue;
            };
            let o = match self
                .prepare(t, ns, p, hint, seen_page, seen_revision, cursor, ph)
                .await
            {
                Ok(Ok(mut r)) => {
                    r.at = at;
                    ready.push(r);
                    continue;
                }
                Ok(Err(o)) => o,
                Err(e) => {
                    // (C′ condition 5) a corrupt tail (a gap, a foreign row) fails this partition alone
                    self.forget(ns, core::iter::once(p));
                    Outcome::Failed(e)
                }
            };
            if let Some(slot) = out.get_mut(at) {
                *slot = o;
            }
        }
        if ready.is_empty() {
            return Ok((out, ready));
        }
        // a batch is written once: a concurrent or replayed seal of the same batch_seq conflicts. Every batch first,
        // then every cursor: a write refused here fails the whole transaction, never one partition, so no cursor moves
        // in a commit without its batch and no batch lands without its cursor (C′ condition 5). (measurement-only: the
        // writes are one `insert` sample, ended on any write's failure)
        let s = ph.start();
        let written = ready.iter().try_for_each(|r| {
            t.put_if_revision(
                &AuditBatchKey {
                    stream_kind: STREAM_T1,
                    partition: r.partition,
                    batch_seq: r.batch_seq,
                },
                &r.body,
                None,
            )
        });
        if written.is_err() {
            ph.end(Phase::Insert, s);
        }
        written?;
        if let Some(fp) = self.failpoint {
            fp.hit(SealFailpoint::BeforeCommit);
        }
        let written = ready
            .iter()
            .try_for_each(|r| t.put_if_revision(&consumer_key(r.partition), &r.cursor, r.revision));
        ph.end(Phase::Insert, s);
        written?;
        Ok((out, ready))
    }

    /// One partition's batch after its cursor was locked (`cursor`): its page (the unlocked one when the cursor did
    /// not move), its chain tail (cached, condition 4, or the newest AuditBatch row), its plan, and its batch built
    /// alone (condition 1) and encoded. `Ok(Err(_))`: nothing to seal, or paused. `Err`: this partition fails alone.
    #[allow(
        clippy::too_many_arguments,
        reason = "the partition's inputs, one each, and its measurement-only phases"
    )]
    async fn prepare<T: GuardedTxn + Send>(
        &self,
        t: &mut T,
        (tenant, namespace): NsKey,
        partition: u16,
        hint: Option<(u64, u64)>,
        seen_page: OutboxClassPage,
        seen_revision: Option<u64>,
        cursor: Option<nv_stx_metadata::authority::Versioned<OutboxConsumer>>,
        ph: &mut super::reserve_prof::Phases,
    ) -> Result<Result<Ready, Outcome>, NvStxError> {
        use super::reserve_prof::Phase;
        let ns = (tenant, namespace);
        let (acked, revision, fence) = cursor.as_ref().map_or((0, None, 1), |c| {
            (
                c.record.acked_order,
                Some(c.revision),
                c.record.consumer_fence,
            )
        });
        let events = if revision == seen_revision {
            seen_page
        } else {
            match Self::scan(t, partition, acked, hint, ph).await? {
                Ok(page) => page,
                Err(to) => return Ok(Err(Outcome::Paused(acked, to))),
            }
        };
        if events.events.is_empty() {
            return Ok(Err(Outcome::Nothing));
        }
        let tail = match self.cached_tail(ns, partition, revision, acked) {
            Some(tail) => Some(tail),
            None => {
                let s = ph.start();
                let last = t.last_audit_batch(STREAM_T1, partition).await;
                ph.end(Phase::Prev, s);
                match last? {
                    Some((k, body)) => {
                        let b = decode_batch(body.as_bytes())
                            .map_err(|_| internal("the newest batch does not decode"))?;
                        if b.batch_seq != k.batch_seq {
                            return Err(internal("the newest batch's key and body disagree"));
                        }
                        Some(ChainTail::of(&b)?)
                    }
                    None => None,
                }
            }
        };
        let Some(p) = plan_from(tail, acked, &events)? else {
            return Ok(Err(Outcome::Nothing));
        };
        let last_order = p.last_order;
        // SEAM-18 INV-TEL-53: (C′ condition 1) each batch its own sealing time, clock stamp, digests and signature
        let now_ns = self.stamp.unix_ns()?;
        let b = build(
            p,
            tenant,
            namespace,
            partition,
            self.node,
            now_ns,
            self.signer.as_ref(),
        )?;
        let chain = !b.sealer_cert_chain.is_empty();
        // SEAM-18 INV-TEL-53: (C′ condition 2) a signed partition's first batch since this process started carries the
        // chain, whatever the tail cache holds
        if self.signer.is_some() && !chain && !self.chain_carried_since_start(ns, partition) {
            return Err(internal(
                "the first batch since the start carries no certificate chain",
            ));
        }
        let tail = ChainTail::of(&b)?;
        let (batch_seq, n) = (b.batch_seq, b.events.len());
        let body = encode_batch(&b)
            .ok()
            .and_then(|bytes| AuditBatchBody::new(bytes).ok())
            .ok_or_else(|| internal("the sealed batch does not fit one MD value"))?;
        Ok(Ok(Ready {
            at: 0,
            partition,
            batch_seq,
            events: n,
            last_order,
            body,
            cursor: OutboxConsumer {
                consumer_id: CONSUMER.into(),
                mandatory: true,
                class_filter: vec![EventClass::AuditRequired.as_str().into()],
                max_evidence_version: 0,
                acked_order: last_order,
                consumer_fence: fence,
                updated_ns: now_ns,
                // outbox byte budget: the partition's running byte count through the last event passed (any class)
                bytes_acked: through(&events.events, last_order),
            },
            revision,
            tail,
            chain,
        }))
    }

    /// Whether this process committed a chain-carrying batch of `partition` of `ns` since it started (C′ condition 2).
    fn chain_carried_since_start(&self, ns: NsKey, partition: u16) -> bool {
        self.carried
            .lock()
            .is_ok_and(|c| c.contains(&(ns, partition)))
    }
}

/// The `audit-sealer` cursor key of `partition`.
fn consumer_key(partition: u16) -> OutboxConsumerKey {
    OutboxConsumerKey {
        consumer_id: CONSUMER.into(),
        partition,
    }
}

/// The marker of one seal commit under a PUT context of `bucket` (SEAM-20 INV-ERR-13: a writing commit carries its
/// reconcile identity; C′: ONE per commit, whatever the partitions it seals), with a fresh commit ID and generation.
fn seal_marker(bucket: BucketId) -> Result<PublicationMarker, NvStxError> {
    Ok(PublicationMarker {
        commit_id: mint_bytes::<CommitKind>()?.to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: MARKER_KEY.to_vec(),
        generation: mint_bytes::<InternalGenerationKind>()?.to_vec(),
        expires_after_ns: 0,
    })
}

/// Outbox byte budget: the `bytes_through` of the event at `order` in `events`; `None` when that event carries none
/// (emitted before the head counted bytes), so the cursor says unknown rather than a count it cannot know.
pub(crate) fn through(events: &[(OutboxEventKey, OutboxEvent)], order: u64) -> Option<u64> {
    events
        .iter()
        .find(|(k, _)| k.commit_order == order)
        .and_then(|(_, e)| e.bytes_through)
}

/// A fresh storage-kernel ID of kind `K` (SEAM-02 INV-DM-24: random, never derived; an entropy failure is an error).
fn mint_bytes<K: ids::IssuedBy<Storage>>() -> Result<[u8; 16], NvStxError> {
    ids::mint::<Storage, K>(&mut OsEntropy::new())
        .map(|id| *id.as_bytes())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

/// (B5-18 M1) A fresh storage-kernel CommitId: one minted-scope seal transaction's reconcile identity.
fn mint_commit() -> Result<CommitId, NvStxError> {
    ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

// the unit tests live in `audit_sealer/tests.rs`, a child module (the Q5 scan admits no path attribute)
#[cfg(test)]
mod tests;
// the run loop over an in-memory metadata double (a publish that may have committed is sealed with no reconcile)
#[cfg(test)]
pub(crate) mod run_tests;
