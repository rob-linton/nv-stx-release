//! SEAM-06 §3.15 infrastructure time state through the broker: [`TikvAuthority::read_time_state`] (TimePolicy `0x0F`
//! and TimeFrontier `0x16` at one read timestamp) and [`TikvAuthority::cas_time_frontier`] (the frontier's
//! compare-and-swap). TrustedTime T2b-2.
//!
//! nv-stx's SEAM-03 ruling (b), 10 November 2026, and its conditions:
//! 1. CP-019-internal: two inherent methods of the TiKV authority, never on the `MetadataAuthority` trait and never
//!    reachable through a tenant or namespace scope (the bodies have no `Record` impl). Only nv-stx-storage calls
//!    them, through its `SharedAuthority`; `time_state_guard` refuses any other caller in the tree.
//! 2. A true CAS: the stored value's exact bytes must equal `expected` (`None`: the key is absent), so a write
//!    racing another, or an ABA back to equal fields at another revision, is a conflict. In the same transaction
//!    `check_frontier_advance` refuses a lower `hwm_lower_ms` and any generation but the stored one + 1.
//! 3. `certified_by` is the authority's writer node, set once at construction from the hosting service's verified
//!    node identity ([`TikvAuthority::with_time_writer`]), never per call; a frontier naming another node is refused,
//!    and an authority without a writer refuses every write.
//! 4. Test-clock state is accepted only in the bed build (`bed-config-source`); every other read applies the bodies'
//!    `check_production`, and every other write refuses a test-clock frontier.
//! 5. One snapshot: both records come from the same read timestamp, which the answer carries.
//!
//! [`TikvAuthority::put_node_time_status`] publishes this node's NodeTimeStatus `0x18` under the same rules: the key
//! and the body's `node_id` are the authority's writer node (a status naming another node is refused, and an
//! authority without a writer refuses), a test-clock status only in the bed build, and the record revision advances
//! from the stored one in one optimistic transaction. nv-stx's conditions for 0x18 (11 November 2026): a stored value
//! is never overwritten unless it decodes at this build's version (an undecodable or newer record, own node included,
//! is an operator alarm, never self-repaired), and readers fail closed through
//! `records::time_state::peer_node_status` plus the peer check's observer-local age (a record that stops changing
//! ages out), so a stuck record never holds its node Qualified.
//!
//! **Test-clock re-entry discard** (test-clock slice (a); nv-stx5's SEAM-03 rulings (1)-(8) and nv-stx3's SCC-op
//! conditions (1)-(6), 19 November 2026; SEAM-06 §3.15.6): a production re-entry removes a TimeFrontier `0x16` that a
//! development test clock certified, so a production node never takes it as its rollback floor. No new family or key.
//! - [`TikvAuthority::inspect_test_clock_frontier`] reads the frontier at one fresh snapshot, without locks or writes
//!   (condition 8), and answers [`TestClockFrontier`]: `Absent`, `Production` or `TestClock { generation }`.
//! - [`TikvAuthority::discard_test_clock_frontier`] is ONE pessimistic transaction: the frontier is read locked
//!   (`get_for_update`, condition 1), then [`decide_frontier_discard`] decides. Only a test-clock frontier at exactly
//!   `expected_generation` is deleted (`Discarded`); a production frontier or another generation is `Kept`, and an
//!   absent one `Absent` (the answer of a retry after a commit whose outcome was unknown, condition 5), both with no
//!   write (conditions 1-2 of nv-stx3, 2 of nv-stx5). A lost lock race is the store's `MD_CONFLICT`: retry, never
//!   `Kept` or `Absent`.
//! - Both decode through the shared `decode_time_record` (header and body, as the CAS does), without this build's
//!   [`ALLOW_TEST_CLOCK`] refusal (condition 7): an undecodable value is an error, never a delete.
//! - A `Discarded` commit carries ONE `mgt.devmode.test_clock_frontier_discarded` (0x0007001F) record on the
//!   infrastructure T2 stream, appended in the same transaction ([`crate::membership_audit::infra_append`], the
//!   `release_member` form; nv-stx5's condition 4), its details the generation and the node only (nv-stx3's
//!   condition 4). `Kept` and `Absent` write none.
//! - Reachable only from nv-stx-storage's `system.time.test_clock_frontier` handler (condition 3; pinned by
//!   `time_state_guard`).

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::records::infra_audit::{
    INFRA_AUDIT_PARTITION, infra_audit_event_key, infra_audit_head_key,
};
use nv_stx_metadata::records::publication::Body;
use nv_stx_metadata::records::time_state::{
    FrontierRefusal, NodeTimeStatus, TimeFrontier, TimePolicy, check_frontier_advance,
    decode_time_record, encode_time_record, node_time_status_key, time_frontier_key,
    time_policy_key,
};
use nv_stx_telemetry::audit::kinds::MGT_DEVMODE_TEST_CLOCK_FRONTIER_DISCARDED;
use nv_stx_telemetry::audit::proto::{
    self, AuditDetails, AuditEvent, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::AuditEventId;
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use crate::authority::{TikvAuthority, map_client_error};
use crate::lb_adapter::PolicySnapshot;
use crate::membership_audit::{Writes, infra_append, infra_head};

/// Whether this build may hold test-clock time state (condition 4).
const ALLOW_TEST_CLOCK: bool = cfg!(feature = "bed-config-source");

/// The time state at one read timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeStateRead {
    /// The read timestamp both records come from.
    pub read_ts: u64,
    /// TimePolicy and its `record_revision`, when present.
    pub policy: Option<(TimePolicy, u64)>,
    /// TimeFrontier and its `record_revision`, when present.
    pub frontier: Option<(TimeFrontier, u64)>,
    /// The stored TimeFrontier value bytes: the `expected` of the next [`TikvAuthority::cas_time_frontier`].
    pub frontier_raw: Option<Vec<u8>>,
}

/// The outcome of a frontier CAS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrontierCas {
    /// Written.
    Applied,
    /// The stored value is not `expected`: re-read and decide again. `current` is the stored frontier, when there is
    /// one that decodes.
    Conflict {
        /// The stored frontier.
        current: Option<TimeFrontier>,
    },
    /// Refused by the advance rule; nothing written.
    Refused(FrontierRefusal),
}

/// The stored TimeFrontier as the test-clock inspect sees it ([`TikvAuthority::inspect_test_clock_frontier`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestClockFrontier {
    /// No TimeFrontier is stored.
    Absent,
    /// A production frontier (`test_clock: false`).
    Production,
    /// A test-clock frontier at this generation.
    TestClock {
        /// Its `generation`.
        generation: u64,
    },
}

/// The outcome of [`TikvAuthority::discard_test_clock_frontier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontierDiscard {
    /// The test-clock frontier at the expected generation was deleted, with its audit record.
    Discarded,
    /// A production frontier, or a test-clock one at another generation: nothing written.
    Kept,
    /// No frontier is stored: nothing written (a repeat, or a retry after an unknown commit outcome).
    Absent,
}

/// What the discard's caller mints for its record: the event's ID (`ids::mint::<Storage, AuditEventKind>`), its
/// wall-clock time (advisory; the order is the stream's seq) and the hosting process's boot epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscardAuditIds {
    /// The SEAM-18 `event_id`.
    pub event_id: AuditEventId,
    /// `occurred_unix_ns`, at least 1.
    pub occurred_ns: i64,
    /// The live source's boot epoch.
    pub boot_epoch: u32,
}

/// SEAM-17 MGT action code 105 `local.development.requalify`: the re-entry the discard is part of.
pub const ACTION_DEVELOPMENT_REQUALIFY: u32 = 105;

/// What the discard transaction does with the frontier it read locked (pure; [`decide_frontier_discard`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiscardStep {
    /// Write nothing; answer this.
    Answer(FrontierDiscard),
    /// Delete the frontier, a test-clock one at this generation, with its audit record.
    Delete {
        /// The deleted frontier's generation.
        generation: u64,
    },
}

/// What the CAS transaction does with the value it read (pure; the decision of [`TikvAuthority::cas_time_frontier`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CasStep {
    /// Write these value bytes.
    Write(Vec<u8>),
    /// Do not write; answer this.
    Answer(FrontierCas),
}

/// The CAS decision for the `stored` value bytes (condition 2-4).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a malformed `new` or a stored value that does not decode (never overwritten blindly).
pub(crate) fn decide_frontier_cas(
    key: &[u8],
    stored: Option<&[u8]>,
    expected: Option<&[u8]>,
    new: &TimeFrontier,
    writer: &[u8; 16],
    allow_test_clock: bool,
) -> Result<CasStep, MdError> {
    new.check()?;
    let current = stored
        .map(|v| decode_time_record::<TimeFrontier>(key, v))
        .transpose()?;
    // ruling (b) condition 2: exact bytes, never a field-wise comparison (no ABA)
    if stored != expected {
        return Ok(CasStep::Answer(FrontierCas::Conflict {
            current: current.map(|(f, _)| f),
        }));
    }
    if let Err(r) = check_frontier_advance(
        current.as_ref().map(|(f, _)| f),
        new,
        writer,
        allow_test_clock,
    ) {
        return Ok(CasStep::Answer(FrontierCas::Refused(r)));
    }
    let revision = current.map_or(Some(1), |(_, rev)| rev.checked_add(1));
    let revision = revision.ok_or(MdCodecError::ValueMalformed("frontier revision overflow"))?;
    Ok(CasStep::Write(encode_time_record(key, new, revision)?))
}

/// The value bytes and revision a NodeTimeStatus put writes over the `stored` value (pure; the decision of
/// [`TikvAuthority::put_node_time_status`]). `key` is `writer`'s NodeTimeStatus key.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a status naming another node; `MD_VALUE_MALFORMED` for a malformed `new`, a test-clock
/// status outside the bed, or a stored value that does not decode (never overwritten blindly).
pub(crate) fn decide_node_status_put(
    key: &[u8],
    stored: Option<&[u8]>,
    new: &NodeTimeStatus,
    writer: &[u8; 16],
    allow_test_clock: bool,
) -> Result<(Vec<u8>, u64), MdError> {
    if new.node_id.as_slice() != writer {
        return Err(MdCodecError::ScopeViolation("a time status naming another node").into());
    }
    if allow_test_clock {
        new.check()?;
    } else {
        new.check_production()?;
    }
    let current = stored
        .map(|v| decode_time_record::<NodeTimeStatus>(key, v))
        .transpose()?;
    let revision = current
        .map_or(Some(1), |(_, rev)| rev.checked_add(1))
        .ok_or(MdCodecError::ValueMalformed(
            "node time status revision overflow",
        ))?;
    Ok((encode_time_record(key, new, revision)?, revision))
}

/// The inspect answer for the `stored` TimeFrontier value bytes at `key` (pure). The value decodes through the shared
/// time-record decode (header and body), with no production refusal of a test-clock frontier (nv-stx5's condition 7).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored value that does not decode.
pub(crate) fn inspect_frontier(
    key: &[u8],
    stored: Option<&[u8]>,
) -> Result<TestClockFrontier, MdError> {
    let Some(v) = stored else {
        return Ok(TestClockFrontier::Absent);
    };
    let (f, _) = decode_time_record::<TimeFrontier>(key, v)?;
    Ok(if f.test_clock {
        TestClockFrontier::TestClock {
            generation: f.generation,
        }
    } else {
        TestClockFrontier::Production
    })
}

/// The discard decision for the `stored` TimeFrontier value bytes, read locked in the discard's transaction (pure;
/// nv-stx3's condition 1, nv-stx5's condition 2): only a test-clock frontier at exactly `expected_generation` is
/// deleted; a production frontier or another generation is `Kept`, an absent one `Absent`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored value that does not decode: never a delete.
pub(crate) fn decide_frontier_discard(
    key: &[u8],
    stored: Option<&[u8]>,
    expected_generation: u64,
) -> Result<DiscardStep, MdError> {
    Ok(match inspect_frontier(key, stored)? {
        TestClockFrontier::Absent => DiscardStep::Answer(FrontierDiscard::Absent),
        // SEAM-06 OD-LK-08: a production frontier is never touched by the development test clock's discard
        TestClockFrontier::Production => DiscardStep::Answer(FrontierDiscard::Kept),
        TestClockFrontier::TestClock { generation } if generation == expected_generation => {
            DiscardStep::Delete { generation }
        }
        // a frontier the caller did not inspect (another generation) is decided again by a fresh inspect
        TestClockFrontier::TestClock { .. } => DiscardStep::Answer(FrontierDiscard::Kept),
    })
}

/// The encoded `mgt.devmode.test_clock_frontier_discarded` record of the discard of the test-clock frontier at
/// `generation` on `node`: infrastructure T2 at system scope, partition 0; source live `storage` on `node`; actor the
/// system `nv-stx-agent` (the local agent's re-entry asked over its SCC); target the node; action 105; details the
/// generation and the node only (nv-stx3's condition 4).
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault), so nothing is deleted without its record.
pub(crate) fn discard_event(
    node: &[u8; 16],
    generation: u64,
    ids: &DiscardAuditIds,
) -> Result<Vec<u8>, MdError> {
    let system = || proto::TelemetryScope {
        kind: proto::ScopeKind::System as i32,
        ..Default::default()
    };
    let ev = AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: ids.event_id.as_bytes().to_vec(),
        kind_code: MGT_DEVMODE_TEST_CLOCK_FRONTIER_DISCARDED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(system()),
            stream_kind: proto::StreamKind::T2 as i32,
            partition: INFRA_AUDIT_PARTITION.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: ids.occurred_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "storage".into(),
                boot_epoch: u64::from(ids.boot_epoch),
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: "nv-stx-agent".into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(system()),
            resource_kind: "node".into(),
            resource_id: node.to_vec(),
        }),
        action: ACTION_DEVELOPMENT_REQUALIFY,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(AuditDetails {
            details: Some(Details::MgtDevmodeTestClockFrontierDiscarded(
                proto::MgtDevmodeTestClockFrontierDiscarded {
                    generation,
                    node: node.to_vec(),
                },
            )),
        }),
        ..Default::default()
    };
    nv_stx_telemetry::audit::encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "test clock (a): the discard's audit record was refused by its codec; nothing is deleted"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

/// The audit writes of a `Delete` step (pure): the record of [`discard_event`] appended to the infrastructure stream
/// over the locked head `head` at `head_key` ([`infra_append`]; `row_at_next`: the AuditEvent row at its `next_seq`
/// exists). The frontier's delete is the caller's.
///
/// # Errors
/// As [`discard_event`] and [`infra_append`] (`TEL_AUDIT_RESERVE_FULL` at the reserve floors: nothing is deleted).
pub(crate) fn discard_audit_writes(
    head_key: &[u8],
    head: Option<&[u8]>,
    row_at_next: bool,
    node: &[u8; 16],
    generation: u64,
    ids: &DiscardAuditIds,
) -> Result<Writes, MdError> {
    let event = discard_event(node, generation, ids)?;
    // SEAM-17 INV-MGT-12: the discard and its record commit together or not at all
    infra_append(head_key, head, row_at_next, event).map(|(_, w)| w)
}

fn production_read(
    policy: Option<&TimePolicy>,
    frontier: Option<&TimeFrontier>,
    allow_test_clock: bool,
) -> Result<(), MdError> {
    if !allow_test_clock {
        // ruling (b) condition 4: a production read never serves bed-only time state
        if let Some(p) = policy {
            p.check_production()?;
        }
        if let Some(f) = frontier {
            f.check_production()?;
        }
    }
    Ok(())
}

impl TikvAuthority {
    /// TimePolicy and TimeFrontier at one fresh read timestamp (condition 5), decoded and checked (condition 4).
    ///
    /// # Errors
    /// The store's failure class, or `MD_VALUE_MALFORMED` for a record that does not decode or breaks a rule.
    pub async fn read_time_state(&self) -> Result<TimeStateRead, MdError> {
        let (pk, fk) = (time_policy_key()?, time_frontier_key()?);
        let (read_ts, mut snap) = self.snapshot_at(None).await?;
        let pv = snap.get(pk.clone()).await?;
        let fv = snap.get(fk.clone()).await?;
        drop(snap);
        let policy = pv
            .as_deref()
            .map(|v| decode_time_record::<TimePolicy>(&pk, v))
            .transpose()?;
        let frontier = fv
            .as_deref()
            .map(|v| decode_time_record::<TimeFrontier>(&fk, v))
            .transpose()?;
        production_read(
            policy.as_ref().map(|(p, _)| p),
            frontier.as_ref().map(|(f, _)| f),
            ALLOW_TEST_CLOCK,
        )?;
        Ok(TimeStateRead {
            read_ts,
            policy,
            frontier,
            frontier_raw: fv,
        })
    }

    /// Compare-and-swap TimeFrontier: `expected` is the stored value bytes last read ([`TimeStateRead::frontier_raw`],
    /// `None` when absent); `new` must name this authority's writer node, advance `generation` by 1 and never lower
    /// `hwm_lower_ms` (conditions 2-4).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when no writer node is configured; `MD_VALUE_MALFORMED` for a malformed `new` or stored
    /// value; the store's failure class (an undetermined commit is ambiguous: re-read before deciding again).
    pub async fn cas_time_frontier(
        &self,
        expected: Option<&[u8]>,
        new: &TimeFrontier,
    ) -> Result<FrontierCas, MdError> {
        let writer = self.time_writer().ok_or(MdCodecError::ScopeViolation(
            "no time writer node on this authority",
        ))?;
        let key = time_frontier_key()?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client()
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
        let step = match decide_frontier_cas(
            &key,
            stored.as_deref(),
            expected,
            new,
            &writer,
            ALLOW_TEST_CLOCK,
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        match step {
            CasStep::Answer(a) => {
                let _ = txn.rollback().await;
                Ok(a)
            }
            CasStep::Write(v) => {
                if let Err(e) = txn.put(key, v).await {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
                // an optimistic conflict with a concurrent writer surfaces here as the store's error class; the
                // caller re-reads (the next decision then sees the other write's bytes)
                txn.commit().await.map_err(|e| map_client_error(&e, None))?;
                Ok(FrontierCas::Applied)
            }
        }
    }

    /// Publishes this node's NodeTimeStatus `0x18`: `status.node_id` must be this authority's writer node. One
    /// optimistic transaction reads the stored record and writes `status` at its revision + 1 (1 when absent); the
    /// answer is the revision written.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when no writer node is configured or `status` names another node; `MD_VALUE_MALFORMED`
    /// for a malformed `status`, a test-clock status outside the bed, or a stored value that does not decode; the
    /// store's failure class (a concurrent publisher of the same node surfaces as a conflict).
    pub async fn put_node_time_status(&self, status: &NodeTimeStatus) -> Result<u64, MdError> {
        let writer = self.time_writer().ok_or(MdCodecError::ScopeViolation(
            "no time writer node on this authority",
        ))?;
        let key = node_time_status_key(&writer)?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client()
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
        let (value, revision) = match decide_node_status_put(
            &key,
            stored.as_deref(),
            status,
            &writer,
            ALLOW_TEST_CLOCK,
        ) {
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
        txn.commit().await.map_err(|e| map_client_error(&e, None))?;
        Ok(revision)
    }

    /// The test-clock inspect (module docs, "Test-clock re-entry discard"): the stored TimeFrontier at one fresh read
    /// timestamp, read only (no lock, no write; nv-stx5's condition 8).
    ///
    /// # Errors
    /// The store's failure class, or `MD_VALUE_MALFORMED` for a frontier that does not decode.
    pub async fn inspect_test_clock_frontier(&self) -> Result<TestClockFrontier, MdError> {
        let key = time_frontier_key()?;
        let (_, mut snap) = self.snapshot_at(None).await?;
        let v = snap.get(key.clone()).await?;
        drop(snap);
        inspect_frontier(&key, v.as_deref())
    }

    /// The test-clock discard (module docs): ONE pessimistic transaction reads the frontier locked, deletes it only
    /// when it is a test-clock frontier at `expected_generation`, and appends its one audit record (minted by the
    /// caller as `ids`) in the same commit. Every other outcome writes nothing.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when no writer node is configured (the record names the node); `MD_VALUE_MALFORMED` for a
    /// frontier that does not decode (never deleted); `TEL_AUDIT_RESERVE_FULL` at the infrastructure reserve floors;
    /// `MD_CONFLICT` for a racing writer (retry); the store's failure class. An undetermined commit has no marker
    /// (this write has no CommitId record): its outcome is reconciled by the read, a repeat answering `Absent`
    /// (nv-stx5's condition 5).
    pub async fn discard_test_clock_frontier(
        &self,
        expected_generation: u64,
        ids: &DiscardAuditIds,
    ) -> Result<FrontierDiscard, MdError> {
        let node = self.time_writer().ok_or(MdCodecError::ScopeViolation(
            "no time writer node on this authority",
        ))?;
        let key = time_frontier_key()?;
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION)?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client()
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        // nv-stx5's condition 1: the frontier is read locked in the delete's own transaction
        let stored = match txn.get_for_update(key.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        let generation = match decide_frontier_discard(&key, stored.as_deref(), expected_generation)
        {
            Ok(DiscardStep::Delete { generation }) => generation,
            Ok(DiscardStep::Answer(a)) => {
                let _ = txn.rollback().await;
                return Ok(a);
            }
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        // the infrastructure head and the row at its next_seq, locked: a concurrent appender serialises with this one
        let head = match txn.get_for_update(hkey.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        let row_at_next = match infra_head(&hkey, head.as_deref()).and_then(|(next, _)| {
            infra_audit_event_key(INFRA_AUDIT_PARTITION, next).map_err(MdError::from)
        }) {
            Ok(k) => match txn.get_for_update(k).await {
                Ok(v) => v.is_some(),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            },
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let writes =
            match discard_audit_writes(&hkey, head.as_deref(), row_at_next, &node, generation, ids)
            {
                Ok(w) => w,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
        if let Err(e) = txn.delete(key).await {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        for (k, v) in writes {
            if let Err(e) = txn.put(k, v).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        txn.commit().await.map_err(|e| map_client_error(&e, None))?;
        tracing::info!(
            generation,
            "test clock (a): the test-clock TimeFrontier was discarded with its infrastructure audit record"
        );
        Ok(FrontierDiscard::Discarded)
    }
}

/// What the bed's TimePolicy seed did (`bed-seed-time-policy`, TrustedTime T2; design note §4 "the launcher seeds the
/// policy").
#[cfg(feature = "bed-config-source")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicySeed {
    /// The policy was written at this generation (1 when none was stored).
    Written {
        /// The stored generation.
        generation: u64,
    },
    /// The stored policy already says this; nothing written.
    Unchanged {
        /// The stored generation.
        generation: u64,
    },
}

/// The seed's decision over the stored value bytes (pure). An absent policy is written at generation 1 and revision 1.
/// A stored one equal to `new` in everything but the generation is unchanged. Any other is replaced at generation + 1
/// and revision + 1. Every written body passes the policy rules; a production policy (no test clock, at least two
/// agreeing) is the caller's choice.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored value that does not decode, a `new` that breaks a body rule, or an exhausted
/// generation or revision.
#[cfg(feature = "bed-config-source")]
pub(crate) fn decide_policy_seed(
    key: &[u8],
    stored: Option<&[u8]>,
    mut new: TimePolicy,
) -> Result<(PolicySeed, Option<Vec<u8>>), MdError> {
    let current = stored
        .map(|v| decode_time_record::<TimePolicy>(key, v))
        .transpose()?;
    let (generation, revision) = match &current {
        None => (1, 1),
        Some((p, rev)) => {
            new.generation = p.generation;
            if *p == new {
                return Ok((
                    PolicySeed::Unchanged {
                        generation: p.generation,
                    },
                    None,
                ));
            }
            let exhausted =
                || MdCodecError::ValueMalformed("time policy generation or revision exhausted");
            (
                p.generation.checked_add(1).ok_or_else(exhausted)?,
                rev.checked_add(1).ok_or_else(exhausted)?,
            )
        }
    };
    new.generation = generation;
    new.check()?;
    let bytes = encode_time_record(key, &new, revision)?;
    Ok((PolicySeed::Written { generation }, Some(bytes)))
}

/// The bed's TimePolicy seed: one optimistic transaction over `client` (the bed seed tools' raw client), deciding
/// with [`decide_policy_seed`]. Bed only: production writes the policy through its operator route (later, SEAM-17).
///
/// # Errors
/// As [`decide_policy_seed`], or the store's failure class (a lost race is `MD_CONFLICT`; a re-run decides again).
#[cfg(feature = "bed-config-source")]
pub async fn seed_time_policy(
    client: &tikv_client::TransactionClient,
    policy: TimePolicy,
) -> Result<PolicySeed, MdError> {
    let key = time_policy_key()?;
    let mut txn = client
        .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
        .await
        .map_err(|e| map_client_error(&e, None))?;
    let decided = match txn.get(key.clone()).await {
        Ok(stored) => decide_policy_seed(&key, stored.as_deref(), policy),
        Err(e) => Err(map_client_error(&e, None)),
    };
    let (out, bytes) = match decided {
        Ok(d) => d,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let Some(v) = bytes else {
        let _ = txn.rollback().await;
        return Ok(out);
    };
    if let Err(e) = txn.put(key, v).await {
        let _ = txn.rollback().await;
        return Err(map_client_error(&e, None));
    }
    txn.commit().await.map_err(|e| map_client_error(&e, None))?;
    Ok(out)
}

#[cfg(all(test, feature = "bed-config-source"))]
mod seed_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use nv_stx_metadata::records::time_state::{TimePolicySource, TimeSourceKind};

    fn policy(ids: &[&str]) -> TimePolicy {
        TimePolicy::with_defaults(
            ids.iter()
                .map(|id| TimePolicySource {
                    id: (*id).to_owned(),
                    kind: TimeSourceKind::Nts as i32,
                    endpoint_ref: format!("{id}.example:4460"),
                    trust_anchor_ref: "file:/etc/ssl/certs/ca-certificates.crt".to_owned(),
                })
                .collect(),
        )
    }

    /// First write at generation 1 and revision 1; the same policy again is unchanged; a different one replaces it at
    /// generation 2 and revision 2; a policy breaking a body rule and a stored value that does not decode are refused,
    /// never written.
    #[test]
    fn the_policy_seed_writes_once_then_advances_only_on_change() {
        let key = time_policy_key().unwrap();
        let (out, v1) = decide_policy_seed(&key, None, policy(&["a", "b"])).unwrap();
        assert_eq!(out, PolicySeed::Written { generation: 1 });
        let v1 = v1.unwrap();
        assert_eq!(
            decode_time_record::<TimePolicy>(&key, &v1).unwrap(),
            (policy(&["a", "b"]), 1)
        );
        assert_eq!(
            decide_policy_seed(&key, Some(&v1), policy(&["a", "b"])).unwrap(),
            (PolicySeed::Unchanged { generation: 1 }, None)
        );
        let (out, v2) = decide_policy_seed(&key, Some(&v1), policy(&["a", "c"])).unwrap();
        assert_eq!(out, PolicySeed::Written { generation: 2 });
        let (p2, rev) = decode_time_record::<TimePolicy>(&key, &v2.unwrap()).unwrap();
        assert_eq!((p2.generation, rev, p2.sources[1].id.as_str()), (2, 2, "c"));
        // DENY: a body rule (min_agreeing above the sources) and an undecodable stored value
        let bad = TimePolicy {
            min_agreeing_sources: 3,
            ..policy(&["a", "b"])
        };
        assert!(decide_policy_seed(&key, None, bad).is_err());
        assert!(decide_policy_seed(&key, Some(b"junk"), policy(&["a", "b"])).is_err());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const ME: [u8; 16] = [7; 16];

    fn f(hwm: i64, generation: u64) -> TimeFrontier {
        TimeFrontier {
            hwm_lower_ms: hwm,
            certified_by: ME.to_vec(),
            generation,
            test_clock: false,
        }
    }

    fn stored(fr: &TimeFrontier, rev: u64) -> Vec<u8> {
        encode_time_record(&time_frontier_key().unwrap(), fr, rev).unwrap()
    }

    fn decide(s: Option<&[u8]>, e: Option<&[u8]>, n: &TimeFrontier) -> CasStep {
        decide_frontier_cas(&time_frontier_key().unwrap(), s, e, n, &ME, false).unwrap()
    }

    /// ALLOW: the first write (absent, expected None) at revision 1, then a monotone advance at revision + 1.
    #[test]
    fn allow_the_first_write_and_a_monotone_advance() {
        let key = time_frontier_key().unwrap();
        let CasStep::Write(v1) = decide(None, None, &f(100, 1)) else {
            panic!("first write")
        };
        assert_eq!(
            decode_time_record::<TimeFrontier>(&key, &v1).unwrap(),
            (f(100, 1), 1)
        );
        let CasStep::Write(v2) = decide(Some(&v1), Some(&v1), &f(150, 2)) else {
            panic!("advance")
        };
        assert_eq!(
            decode_time_record::<TimeFrontier>(&key, &v2).unwrap(),
            (f(150, 2), 2)
        );
    }

    /// DENY (condition 2): a stale `expected` is a conflict, including the ABA case of equal fields at another
    /// revision, and `expected None` against a present key.
    #[test]
    fn deny_a_stale_or_aba_expected() {
        let now = stored(&f(150, 2), 2);
        let aba = stored(&f(150, 2), 7); // same fields, another revision: other bytes
        assert_eq!(
            decide(Some(&now), Some(&aba), &f(160, 3)),
            CasStep::Answer(FrontierCas::Conflict {
                current: Some(f(150, 2))
            })
        );
        assert_eq!(
            decide(Some(&now), None, &f(160, 3)),
            CasStep::Answer(FrontierCas::Conflict {
                current: Some(f(150, 2))
            })
        );
        assert_eq!(
            decide(None, Some(&now), &f(1, 1)),
            CasStep::Answer(FrontierCas::Conflict { current: None })
        );
    }

    /// DENY (conditions 2-4): regression, a generation other than + 1, a foreign certifier, a production test clock.
    #[test]
    fn deny_regression_generation_foreign_certifier_and_test_clock() {
        let now = stored(&f(150, 2), 2);
        let refused = |n: &TimeFrontier| decide(Some(&now), Some(&now), n);
        assert_eq!(
            refused(&f(149, 3)),
            CasStep::Answer(FrontierCas::Refused(FrontierRefusal::Regression))
        );
        assert_eq!(
            refused(&f(160, 4)),
            CasStep::Answer(FrontierCas::Refused(FrontierRefusal::Generation))
        );
        let foreign = TimeFrontier {
            certified_by: vec![9; 16],
            ..f(160, 3)
        };
        assert_eq!(
            refused(&foreign),
            CasStep::Answer(FrontierCas::Refused(FrontierRefusal::ForeignCertifier))
        );
        let tc = TimeFrontier {
            test_clock: true,
            ..f(160, 3)
        };
        assert_eq!(
            refused(&tc),
            CasStep::Answer(FrontierCas::Refused(FrontierRefusal::TestClock))
        );
        // a malformed `new` or stored value is an error, never a blind overwrite
        let key = time_frontier_key().unwrap();
        assert!(decide_frontier_cas(&key, None, None, &f(0, 1), &ME, false).is_err());
        assert!(
            decide_frontier_cas(&key, Some(b"junk"), Some(b"junk"), &f(1, 1), &ME, false).is_err()
        );
    }

    /// DENY (condition 4): a production read refuses a stored test-clock frontier or a bed-only policy; the bed
    /// build serves them.
    #[test]
    fn deny_a_test_clock_frontier_on_a_production_read() {
        let tc = TimeFrontier {
            test_clock: true,
            ..f(5, 1)
        };
        assert!(production_read(None, Some(&tc), false).is_err());
        assert!(production_read(None, Some(&tc), true).is_ok());
        assert!(production_read(None, Some(&f(5, 1)), false).is_ok());
        let bed_policy = TimePolicy {
            min_agreeing_sources: 1,
            ..TimePolicy::with_defaults(vec![])
        };
        assert!(production_read(Some(&bed_policy), None, false).is_err());
    }

    fn st(node: [u8; 16]) -> NodeTimeStatus {
        NodeTimeStatus {
            node_id: node.to_vec(),
            state: nv_stx_metadata::records::time_state::NodeTimeState::Qualified as i32,
            block_reason: 0,
            lower_ms: 1_000,
            upper_ms: 1_030,
            uncertainty_ms: 30,
            sources_agreeing: 2,
            last_sample_age_ms: 5,
            test_clock: false,
            policy_generation: 1,
        }
    }

    /// ALLOW: this node publishes its own status at revision 1, then the stored revision + 1.
    #[test]
    fn allow_a_node_to_publish_its_own_status() {
        let key = node_time_status_key(&ME).unwrap();
        let (v1, r1) = decide_node_status_put(&key, None, &st(ME), &ME, false).unwrap();
        assert_eq!(r1, 1);
        assert_eq!(
            decode_time_record::<NodeTimeStatus>(&key, &v1).unwrap(),
            (st(ME), 1)
        );
        let next = NodeTimeStatus {
            last_sample_age_ms: 9,
            ..st(ME)
        };
        let (v2, r2) = decide_node_status_put(&key, Some(&v1), &next, &ME, false).unwrap();
        assert_eq!(r2, 2);
        assert_eq!(
            decode_time_record::<NodeTimeStatus>(&key, &v2).unwrap(),
            (next, 2)
        );
    }

    /// DENY: a status naming another node (the writer is the authority's verified node, never the caller's claim), a
    /// test-clock status outside the bed (the bed build takes it), a malformed status, and a stored value that does
    /// not decode.
    #[test]
    fn deny_a_status_for_another_node_or_a_production_test_clock() {
        let key = node_time_status_key(&ME).unwrap();
        let foreign = decide_node_status_put(&key, None, &st([9; 16]), &ME, false).unwrap_err();
        assert_eq!(
            foreign.code(),
            MdError::from(MdCodecError::ScopeViolation("x")).code()
        );
        let tc = NodeTimeStatus {
            test_clock: true,
            ..st(ME)
        };
        assert!(decide_node_status_put(&key, None, &tc, &ME, false).is_err());
        assert!(decide_node_status_put(&key, None, &tc, &ME, true).is_ok());
        let broken = NodeTimeStatus {
            uncertainty_ms: 1,
            ..st(ME)
        };
        assert!(decide_node_status_put(&key, None, &broken, &ME, false).is_err());
        assert!(decide_node_status_put(&key, Some(b"junk"), &st(ME), &ME, false).is_err());
    }

    fn tc(generation: u64) -> TimeFrontier {
        TimeFrontier {
            test_clock: true,
            ..f(500, generation)
        }
    }

    /// Test clock (a), nv-stx3's condition 6: inspect answers Absent with no frontier, Production for a production one
    /// and TestClock{g} for a test-clock one at generation g, decoding a test-clock frontier on this production build
    /// (nv-stx5's condition 7: no ALLOW_TEST_CLOCK refusal on this path).
    #[test]
    fn tclk_a_inspect_answers_absent_production_or_test_clock() {
        let key = time_frontier_key().unwrap();
        assert_eq!(
            inspect_frontier(&key, None).unwrap(),
            TestClockFrontier::Absent
        );
        assert_eq!(
            inspect_frontier(&key, Some(&stored(&f(150, 2), 2))).unwrap(),
            TestClockFrontier::Production
        );
        assert_eq!(
            inspect_frontier(&key, Some(&stored(&tc(9), 4))).unwrap(),
            TestClockFrontier::TestClock { generation: 9 }
        );
    }

    /// Test clock (a): Discarded only for a test-clock frontier at exactly the expected generation; DENY (nv-stx3's
    /// condition 1) Kept on a generation mismatch; DENY (nv-stx5's condition 2) Kept, no write, for a production frontier;
    /// Absent on a repeat, the answer of a retry after an unknown commit outcome (nv-stx5's condition 5).
    #[test]
    fn tclk_a_discard_decides_discarded_kept_or_absent() {
        let key = time_frontier_key().unwrap();
        let t = stored(&tc(9), 4);
        assert_eq!(
            decide_frontier_discard(&key, Some(&t), 9).unwrap(),
            DiscardStep::Delete { generation: 9 }
        );
        for other in [8, 10, 0] {
            assert_eq!(
                decide_frontier_discard(&key, Some(&t), other).unwrap(),
                DiscardStep::Answer(FrontierDiscard::Kept),
                "{other}"
            );
        }
        let p = stored(&f(150, 9), 2);
        assert_eq!(
            decide_frontier_discard(&key, Some(&p), 9).unwrap(),
            DiscardStep::Answer(FrontierDiscard::Kept)
        );
        // after the delete committed the key is absent: a repeat (or a retry after an unknown outcome) is Absent
        assert_eq!(
            decide_frontier_discard(&key, None, 9).unwrap(),
            DiscardStep::Answer(FrontierDiscard::Absent)
        );
    }

    /// DENY (nv-stx5's conditions 2 and 7): an undecodable stored value is an error for both inspect and discard, never
    /// a delete or a default.
    #[test]
    fn tclk_a_an_undecodable_frontier_is_an_error_never_a_delete() {
        let key = time_frontier_key().unwrap();
        let code = MdError::from(MdCodecError::ValueMalformed("x")).code();
        assert_eq!(
            inspect_frontier(&key, Some(b"junk")).unwrap_err().code(),
            code
        );
        assert_eq!(
            decide_frontier_discard(&key, Some(b"junk"), 1)
                .unwrap_err()
                .code(),
            code
        );
    }

    fn ids() -> DiscardAuditIds {
        DiscardAuditIds {
            event_id: AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            occurred_ns: 1_793_000_000_000_000_000,
            boot_epoch: 2,
        }
    }

    /// Test clock (a), nv-stx3's condition 4: a Delete's writes are exactly one AuditEvent `0x12` row and the head
    /// `0x13`; the row decodes as `mgt.devmode.test_clock_frontier_discarded` on the infrastructure T2 stream, its
    /// details the generation and the node only. At the reserve floor the discard writes nothing.
    #[test]
    fn tclk_a_a_discard_writes_one_audit_row_with_the_generation_and_the_node() {
        use nv_stx_metadata::records::infra_audit::decode_infra_audit_event;
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION).unwrap();
        let writes = discard_audit_writes(&hkey, None, false, &ME, 9, &ids()).unwrap();
        assert_eq!(writes.len(), 2);
        let ekey = infra_audit_event_key(INFRA_AUDIT_PARTITION, 1).unwrap();
        let rows: Vec<_> = writes.iter().filter(|(k, _)| *k == ekey).collect();
        assert_eq!(rows.len(), 1, "exactly one audit row");
        assert!(writes.iter().any(|(k, _)| *k == hkey));
        let (row, _) = decode_infra_audit_event(&ekey, &rows[0].1).unwrap();
        let ev = nv_stx_telemetry::audit::decode(row.as_bytes()).unwrap();
        let e = ev.event();
        assert_eq!(e.kind_code, MGT_DEVMODE_TEST_CLOCK_FRONTIER_DISCARDED);
        assert_eq!(
            e.stream.as_ref().map(|s| s.stream_kind),
            Some(proto::StreamKind::T2 as i32)
        );
        assert_eq!(e.action, ACTION_DEVELOPMENT_REQUALIFY);
        assert_eq!(
            e.details.as_ref().and_then(|d| d.details.clone()),
            Some(Details::MgtDevmodeTestClockFrontierDiscarded(
                proto::MgtDevmodeTestClockFrontierDiscarded {
                    generation: 9,
                    node: ME.to_vec(),
                }
            ))
        );
        // SEAM-18 INV-TEL-02: at mutation-floor nothing is written, the delete included (the caller writes only Ok)
        let full = nv_stx_metadata::records::infra_audit::encode_infra_audit_head(
            &hkey,
            &nv_stx_metadata::records::admin_audit::AdminAuditHead { next_seq: 923 },
            1,
        )
        .unwrap();
        assert!(discard_audit_writes(&hkey, Some(&full), false, &ME, 9, &ids()).is_err());
    }

    /// DENY (nv-stx's condition, 11 November 2026: never overwrite a stored value, own node included): a stored
    /// status from a newer build (schema_version 2) is refused, not downgraded, as is an undecodable one. The v1 value
    /// it was made from is still overwritten (PRESERVE).
    #[test]
    fn deny_overwriting_a_newer_version_status_even_on_the_own_node() {
        use nv_stx_metadata::key::read_header;
        use nv_stx_metadata::value::{decode_value, encode_value};
        let key = node_time_status_key(&ME).unwrap();
        let v1 = encode_time_record(&key, &st(ME), 4).unwrap();
        let (kh, _) = read_header(&key).unwrap();
        let mut d = decode_value(&kh, &v1, &[]).unwrap();
        d.header.schema_version = 2;
        let v2 = encode_value(&kh, &d.header, &d.body).unwrap();
        let refused = decide_node_status_put(&key, Some(&v2), &st(ME), &ME, false).unwrap_err();
        assert_eq!(
            refused.code(),
            MdError::from(MdCodecError::ValueMalformed("x")).code()
        );
        assert_eq!(
            decide_node_status_put(&key, Some(&v1), &st(ME), &ME, false)
                .unwrap()
                .1,
            5
        );
    }
}
