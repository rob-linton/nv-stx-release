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
//!
//! **The operator's TimePolicy change** (SEAM-06 §3.15.5 `PATCH S/time-policy`; nv-stx5's SEAM-03 ruling of 20 November
//! 2026, conditions 1-6): [`TikvAuthority::update_time_policy`] replaces TimePolicy `0x0F` by compare-and-swap on its
//! generation. No new family or key, and no bed-only cfg.
//! - **Scope** (condition 4): a `TimePolicyWrite` `MetadataScope`, built only from the kernel's grant on the storage
//!   path that has already decided `mgmt:system.time_policy.update`; any other scope is `MD_SCOPE_VIOLATION`, and a
//!   spent deadline `ERR_DEADLINE_EXCEEDED`, both before any transaction.
//! - **The caller's authority, in the read set** (XO ruling M1, 20 November 2026: TimePolicy is the trust root for
//!   qualified time; the ingress-group write's 0x04 guard and binding lock): the same transaction first reads, locked,
//!   the grant principal's system-home Principal `0x04` and the granting System RoleBinding `0x06` (the scope's keys
//!   name exactly those two rows). Unless the principal is the grant's, `Active`, system-homed and at the grant's
//!   `principal_state_generation`, and the binding is the grant's, `Active`, the principal's own, System-scoped and at
//!   the grant's record revision (a revoke bumps it), the change is `AUZ_POLICY_CHANGED` with nothing written and no
//!   audit record ([`decide_policy_change`]). Both rows stay locked to the commit, so a disable or revoke racing the
//!   change either waits for it or makes it fail; a lost lock on either row is the store's `MD_CONFLICT`, a refusal,
//!   never a write.
//! - **CAS** (condition 1): ONE pessimistic transaction reads `0x0F` locked (`get_for_update`), compares its generation
//!   with `expected_generation` (0: no policy is stored, the first write), and writes generation + 1. A mismatch is
//!   [`PolicyUpdate::Precondition`] carrying the current generation; a lost lock race (`MD_CONFLICT` from the locking
//!   read or the commit) is answered the same way from a fresh read, never retried into a blind overwrite. Nothing is
//!   written and no audit record either way.
//! - **Arithmetic** (condition 2): the seed's ([`decide_policy_seed`] and [`decide_policy_update`] share
//!   `policy_write`): generation and record revision by `checked_add` (exhaustion is `MD_VALUE_MALFORMED`, nothing
//!   written), the new body's production rules (`check_production`) before any write, and a body equal to the stored one
//!   in all but the generation is [`PolicyUpdate::Unchanged`]: no generation bump and no audit record.
//! - **Audit** (condition 3): the caller's `lk.time_policy.updated` (0x00030007) record is appended to the
//!   infrastructure T2 stream in the same transaction (`infra_append`, as the discard's); a refusal of the reserve
//!   (`TEL_AUDIT_RESERVE_FULL`) or of the record's codec refuses the change too.
//! - Reachable only from nv-stx-storage's `metadata.time_policy.put` handler (pinned by `time_state_guard`).

use nv_stx_errors::{NvStxError, auz, err};
use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::authority::{
    MdError, MetadataScope, PrincipalKey, RecordKey as _, RoleBindingKey,
};
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::infra_audit::{
    INFRA_AUDIT_PARTITION, infra_audit_event_key, infra_audit_head_key,
};
use nv_stx_metadata::records::publication::Body;
use nv_stx_metadata::records::role_binding::RoleBinding;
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

use crate::authority::infra_seal::read_sealed_through;
use crate::authority::{TikvAuthority, decode_record, map_client_error};
use crate::ingress_groups::{binding_stands, principal_stands};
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
/// exists; `sealed_through`: the newest batch's `last_audit_seq`, OD-TEL-24). The frontier's delete is the caller's.
///
/// # Errors
/// As [`discard_event`] and [`infra_append`] (`TEL_AUDIT_RESERVE_FULL` at the reserve floors: nothing is deleted).
pub(crate) fn discard_audit_writes(
    head_key: &[u8],
    head: Option<&[u8]>,
    row_at_next: bool,
    sealed_through: u64,
    node: &[u8; 16],
    generation: u64,
    ids: &DiscardAuditIds,
) -> Result<Writes, MdError> {
    let event = discard_event(node, generation, ids)?;
    // SEAM-17 INV-MGT-12: the discard and its record commit together or not at all
    infra_append(head_key, head, row_at_next, sealed_through, event).map(|(_, w)| w)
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
        // OD-TEL-24: the newest infrastructure batch, a snapshot read (never locked)
        let sealed_through = match read_sealed_through(&mut txn, INFRA_AUDIT_PARTITION).await {
            Ok(s) => s,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let writes = match discard_audit_writes(
            &hkey,
            head.as_deref(),
            row_at_next,
            sealed_through,
            &node,
            generation,
            ids,
        ) {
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
    new: TimePolicy,
) -> Result<(PolicySeed, Option<Vec<u8>>), MdError> {
    let current = stored
        .map(|v| decode_time_record::<TimePolicy>(key, v))
        .transpose()?;
    Ok(
        match policy_write(key, current.as_ref().map(|(p, r)| (p, *r)), new, false)? {
            PolicyWrite::Unchanged { generation } => (PolicySeed::Unchanged { generation }, None),
            PolicyWrite::Write {
                new_generation,
                value,
                ..
            } => (
                PolicySeed::Written {
                    generation: new_generation,
                },
                Some(value),
            ),
        },
    )
}

/// What the shared policy arithmetic decided (`policy_write`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PolicyWrite {
    /// The stored policy says this already: nothing to write.
    Unchanged {
        /// The stored generation.
        generation: u64,
    },
    /// Write `value`: the policy at `new_generation`, replacing `old_generation` (0: none was stored).
    Write {
        /// The stored generation, 0 when absent.
        old_generation: u64,
        /// The generation written.
        new_generation: u64,
        /// The encoded record.
        value: Vec<u8>,
    },
}

/// The seed's and the operator change's arithmetic (nv-stx5's condition 2), pure. An absent policy (`current` `None`)
/// is written at generation 1 and record revision 1. A stored one equal to `new` in everything but the generation is
/// unchanged. Any other is replaced at generation + 1 and revision + 1, both by `checked_add`. The written body passes
/// the body rules, and with `production` the production rules (no test clock, at least two agreeing), before it is
/// encoded.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a `new` that breaks a rule, or an exhausted generation or revision.
pub(crate) fn policy_write(
    key: &[u8],
    current: Option<(&TimePolicy, u64)>,
    mut new: TimePolicy,
    production: bool,
) -> Result<PolicyWrite, MdError> {
    let (old_generation, generation, revision) = match current {
        None => (0, 1, 1),
        Some((p, rev)) => {
            new.generation = p.generation;
            if *p == new {
                return Ok(PolicyWrite::Unchanged {
                    generation: p.generation,
                });
            }
            let exhausted =
                || MdCodecError::ValueMalformed("time policy generation or revision exhausted");
            (
                p.generation,
                p.generation.checked_add(1).ok_or_else(exhausted)?,
                rev.checked_add(1).ok_or_else(exhausted)?,
            )
        }
    };
    new.generation = generation;
    if production {
        new.check_production()?;
    } else {
        new.check()?;
    }
    let value = encode_time_record(key, &new, revision)?;
    Ok(PolicyWrite::Write {
        old_generation,
        new_generation: generation,
        value,
    })
}

/// The outcome of [`TikvAuthority::update_time_policy`] (module docs, "The operator's TimePolicy change").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyUpdate {
    /// Written at `new_generation` (`old_generation` + 1) with its one audit record at `audit_seq` of the
    /// infrastructure stream.
    Updated {
        /// The generation replaced; 0 when no policy was stored.
        old_generation: u64,
        /// The generation written.
        new_generation: u64,
        /// The audit record's seq on the infrastructure stream (partition 0).
        audit_seq: u64,
    },
    /// The stored policy already says this: nothing written and no audit record.
    Unchanged {
        /// The stored generation.
        generation: u64,
    },
    /// The stored generation is not the expected one (or a racing change won): nothing written and no audit record.
    Precondition {
        /// The stored generation now; 0 when no policy is stored.
        current: u64,
    },
}

/// What the update transaction does with the policy it read locked (pure; [`decide_policy_update`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PolicyStep {
    /// Write nothing; answer this.
    Answer(PolicyUpdate),
    /// Write `value` (generation `old_generation` → `new_generation`) with its audit record.
    Write {
        /// The generation replaced; 0 when none was stored.
        old_generation: u64,
        /// The generation written.
        new_generation: u64,
        /// The encoded record.
        value: Vec<u8>,
    },
}

/// The update's decision over the `stored` value bytes (condition 1-2): a stored generation (0 when absent) other than
/// `expected_generation` is [`PolicyUpdate::Precondition`] carrying it; otherwise `policy_write`, with the production
/// rules, decides `Unchanged` or the write.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored value that does not decode (never overwritten), a `new` that breaks a body or
/// production rule, or an exhausted generation or revision.
pub(crate) fn decide_policy_update(
    key: &[u8],
    stored: Option<&[u8]>,
    expected_generation: u64,
    new: TimePolicy,
) -> Result<PolicyStep, MdError> {
    let current = stored
        .map(|v| decode_time_record::<TimePolicy>(key, v))
        .transpose()?;
    let generation = current.as_ref().map_or(0, |(p, _)| p.generation);
    // SEAM-03 INV-MD-16: (nv-stx5's condition 1) a compare-and-swap on the generation read locked: a stale expectation
    // writes nothing and names the current generation
    if generation != expected_generation {
        return Ok(PolicyStep::Answer(PolicyUpdate::Precondition {
            current: generation,
        }));
    }
    Ok(
        match policy_write(key, current.as_ref().map(|(p, r)| (p, *r)), new, true)? {
            PolicyWrite::Unchanged { generation } => {
                PolicyStep::Answer(PolicyUpdate::Unchanged { generation })
            }
            PolicyWrite::Write {
                old_generation,
                new_generation,
                value,
            } => PolicyStep::Write {
                old_generation,
                new_generation,
                value,
            },
        },
    )
}

/// The change's scope check, before any transaction (nv-stx5's condition 4): a `TimePolicyWrite` scope (which only the
/// kernel's grant builds) whose deadline has not passed at `now`.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other scope; `ERR_DEADLINE_EXCEEDED` for a spent one.
pub(crate) fn check_policy_scope(
    scope: &MetadataScope,
    now: std::time::Instant,
) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's condition 4) only the kernel-granted TimePolicyWrite scope, before any transaction
    if scope.time_policy_writer().is_none() {
        tracing::warn!(
            purpose = ?scope.purpose(),
            "time policy change refused: not a TimePolicyWrite scope (before any transaction)"
        );
        return Err(MdCodecError::ScopeViolation("not a TimePolicyWrite scope").into());
    }
    if scope.deadline().expired(now) {
        return Err(NvStxError::builder(err::ERR_DEADLINE_EXCEEDED).build());
    }
    Ok(())
}

/// The two administrative rows the change's transaction locks (XO ruling M1): the grant principal's system-home
/// Principal `0x04` and the granting System RoleBinding `0x06`, each built by its scope-checked encoder under `scope`
/// (which names exactly those two rows).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a scope with no time-policy facts; the key codec's errors.
pub(crate) fn policy_authority_keys(scope: &MetadataScope) -> Result<(Vec<u8>, Vec<u8>), MdError> {
    let f = scope.time_policy_write().ok_or_else(|| {
        MdError::from(MdCodecError::ScopeViolation("not a TimePolicyWrite scope"))
    })?;
    let principal = PrincipalKey {
        home: None,
        principal: f.principal,
    }
    .encode(scope)?;
    let binding = RoleBindingKey { binding: f.binding }.encode(scope)?;
    Ok((principal, binding))
}

/// The authority half of the change's decision (XO ruling M1), over the locked reads of the grant principal's `0x04`
/// (`principal`, at key `principal_key`) and the granting `0x06` (`binding`, at `binding_key`): `Ok` only if both still
/// stand as the grant's evaluation decided.
///
/// # Errors
/// `AUZ_POLICY_CHANGED` if the principal is absent, another's, tenant-homed, not `Active` or at another state
/// generation, or the binding is absent, not `Active`, another subject's, not System-scoped or at another record
/// revision; `MD_SCOPE_VIOLATION` for a scope with no time-policy facts; a stored row that fails its §3.5 checks.
pub(crate) fn check_policy_authority(
    scope: &MetadataScope,
    principal_key: &[u8],
    principal: Option<&[u8]>,
    binding_key: &[u8],
    binding: Option<&[u8]>,
) -> Result<(), MdError> {
    let f = scope.time_policy_write().ok_or_else(|| {
        MdError::from(MdCodecError::ScopeViolation("not a TimePolicyWrite scope"))
    })?;
    // SEAM-03 INV-MD-05: each row through CP-019's own decoder (owner stamp, family, schema, R9) before a field is used
    let p = principal
        .map(|v| decode_record::<PrincipalRecord>(principal_key, v))
        .transpose()?;
    // SEAM-14 INV-AUZ-30: (XO ruling M1; the 0x04 guard) the principal as decided, locked: a disable since the
    // evaluation writes nothing, and one after this read waits for or fails this commit
    if !principal_stands(p.as_ref().map(|v| &v.record), f) {
        tracing::warn!(
            "time policy change refused: the principal moved since its evaluation (nothing written, no audit)"
        );
        return Err(NvStxError::builder(auz::AUZ_POLICY_CHANGED).build());
    }
    let b = binding
        .map(|v| decode_record::<RoleBinding>(binding_key, v))
        .transpose()?;
    // SEAM-14 INV-AUZ-30: (XO ruling M1; the binding lock: a revoke bumps the row, never the principal's generation) the
    // granting binding as decided, locked
    if !binding_stands(b.as_ref().map(|v| (&v.record, v.revision)), f) {
        tracing::warn!(
            "time policy change refused: the granting binding changed since its evaluation (nothing written, no audit)"
        );
        return Err(NvStxError::builder(auz::AUZ_POLICY_CHANGED).build());
    }
    Ok(())
}

/// The change's two locked authority reads (XO ruling M1): each row's key and its stored bytes (`None`: absent).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PolicyAuthorityRows<'a> {
    /// The grant principal's system-home Principal `0x04` key.
    pub(crate) principal_key: &'a [u8],
    /// That row as read locked.
    pub(crate) principal: Option<&'a [u8]>,
    /// The granting System RoleBinding `0x06` key.
    pub(crate) binding_key: &'a [u8],
    /// That row as read locked.
    pub(crate) binding: Option<&'a [u8]>,
}

/// The change's whole decision over its three locked reads (pure): [`check_policy_authority`] first, so a principal or
/// binding that no longer stands refuses before the CAS is even asked, then [`decide_policy_update`]. The transaction
/// writes (the policy and its audit record) only on [`PolicyStep::Write`].
///
/// # Errors
/// As [`check_policy_authority`], then as [`decide_policy_update`].
pub(crate) fn decide_policy_change(
    scope: &MetadataScope,
    authority: PolicyAuthorityRows<'_>,
    key: &[u8],
    stored: Option<&[u8]>,
    expected_generation: u64,
    new: TimePolicy,
) -> Result<PolicyStep, MdError> {
    check_policy_authority(
        scope,
        authority.principal_key,
        authority.principal,
        authority.binding_key,
        authority.binding,
    )?;
    decide_policy_update(key, stored, expected_generation, new)
}

/// A lost lock race's answer (condition 1): the stored generation read afresh, as a precondition failure, never a
/// success or a retry into the write.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored value that does not decode.
pub(crate) fn policy_conflict_answer(
    key: &[u8],
    stored: Option<&[u8]>,
) -> Result<PolicyUpdate, MdError> {
    let current = stored
        .map(|v| decode_time_record::<TimePolicy>(key, v))
        .transpose()?
        .map_or(0, |(p, _)| p.generation);
    Ok(PolicyUpdate::Precondition { current })
}

impl TikvAuthority {
    /// The operator's TimePolicy change (module docs, "The operator's TimePolicy change"; nv-stx5's conditions 1-6):
    /// under `scope` (a `TimePolicyWrite` scope, checked before any transaction), ONE pessimistic transaction reads,
    /// locked, the grant principal's `0x04`, the granting System `0x06` (XO ruling M1) and TimePolicy `0x0F`, and decides
    /// with [`decide_policy_change`]. On a write, `audit(old_generation, new_generation)` encodes the change's
    /// `lk.time_policy.updated` record, which is appended to the infrastructure stream in the same commit. `Unchanged`
    /// and `Precondition` write nothing and record nothing; so does every error.
    ///
    /// # Errors
    /// `AUZ_POLICY_CHANGED` when the principal or the granting binding no longer stands as the grant's evaluation decided
    /// (XO ruling M1); `MD_SCOPE_VIOLATION` for any other scope; `ERR_DEADLINE_EXCEEDED` for a spent one;
    /// `MD_VALUE_MALFORMED` (a stored value that does not decode, a `policy` that breaks a rule, an exhausted generation);
    /// `TEL_AUDIT_RESERVE_FULL` at the reserve floors; `audit`'s own error; the store's failure class (an undetermined
    /// commit has no marker: a re-read of the generation reconciles it).
    pub async fn update_time_policy<F>(
        &self,
        scope: &MetadataScope,
        expected_generation: u64,
        policy: TimePolicy,
        audit: F,
    ) -> Result<PolicyUpdate, MdError>
    where
        F: FnOnce(u64, u64) -> Result<Vec<u8>, MdError>,
    {
        check_policy_scope(scope, std::time::Instant::now())?;
        let key = time_policy_key()?;
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION)?;
        let (pkey, bkey) = policy_authority_keys(scope)?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client()
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        // SEAM-14 INV-AUZ-30: (XO ruling M1) the caller's principal and granting binding are in this transaction's
        // read set, locked to the commit; a lost lock is the store's MD_CONFLICT, a refusal, never a write
        let mut authority = Vec::with_capacity(2);
        for k in [&pkey, &bkey] {
            match txn.get_for_update(k.clone()).await {
                Ok(v) => authority.push(v),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            }
        }
        let binding = authority.pop().flatten();
        let principal = authority.pop().flatten();
        // nv-stx5's condition 1: the policy is read locked in the change's own transaction
        let stored = match txn.get_for_update(key.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return self.policy_race(&key, map_client_error(&e, None)).await;
            }
        };
        let (old_generation, new_generation, value) = match decide_policy_change(
            scope,
            PolicyAuthorityRows {
                principal_key: &pkey,
                principal: principal.as_deref(),
                binding_key: &bkey,
                binding: binding.as_deref(),
            },
            &key,
            stored.as_deref(),
            expected_generation,
            policy,
        ) {
            Ok(PolicyStep::Write {
                old_generation,
                new_generation,
                value,
            }) => (old_generation, new_generation, value),
            Ok(PolicyStep::Answer(a)) => {
                let _ = txn.rollback().await;
                return Ok(a);
            }
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let event = match audit(old_generation, new_generation) {
            Ok(ev) => ev,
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
        // OD-TEL-24: the newest infrastructure batch, a snapshot read (never locked)
        let sealed_through = match read_sealed_through(&mut txn, INFRA_AUDIT_PARTITION).await {
            Ok(s) => s,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        // SEAM-17 INV-MGT-12: (nv-stx5's condition 3) the change and its record commit together or not at all
        let (appended, writes) =
            match infra_append(&hkey, head.as_deref(), row_at_next, sealed_through, event) {
                Ok(a) => a,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
        if let Err(e) = txn.put(key.clone(), value).await {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        for (k, v) in writes {
            if let Err(e) = txn.put(k, v).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        if let Err(e) = txn.commit().await {
            return self.policy_race(&key, map_client_error(&e, None)).await;
        }
        tracing::info!(
            old_generation,
            new_generation,
            audit.seq = appended.seq,
            "time policy: replaced with its infrastructure audit record"
        );
        Ok(PolicyUpdate::Updated {
            old_generation,
            new_generation,
            audit_seq: appended.seq,
        })
    }

    /// A failed lock or commit of the policy change: a lost race (`MD_CONFLICT`) is the precondition answer from a
    /// fresh read ([`policy_conflict_answer`]); any other failure is itself.
    async fn policy_race(&self, key: &[u8], e: MdError) -> Result<PolicyUpdate, MdError> {
        if e.code() != nv_stx_errors::md::MD_CONFLICT {
            return Err(e);
        }
        let (_, mut snap) = self.snapshot_at(None).await?;
        let v = snap.get(key.to_vec()).await?;
        drop(snap);
        let answer = policy_conflict_answer(key, v.as_deref())?;
        tracing::warn!(
            ?answer,
            "time policy: the change lost a race to another; nothing written, answered as a precondition failure"
        );
        Ok(answer)
    }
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
        let writes = discard_audit_writes(&hkey, None, false, 0, &ME, 9, &ids()).unwrap();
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
        assert!(discard_audit_writes(&hkey, Some(&full), false, 0, &ME, 9, &ids()).is_err());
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

/// SEAM-06 §3.15.5, the operator's TimePolicy change (nv-stx5's SEAM-03 ruling of 20 November 2026, conditions 1-6).
/// Security-relevant (who moves the trusted-time policy): every DENY writes nothing and records nothing, each beside its
/// ALLOW on the same fixture.
#[cfg(test)]
mod ttp_tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use nv_stx_metadata::records::infra_audit::decode_infra_audit_event;
    use nv_stx_metadata::records::role_binding::{BindingScopeKind, RoleBindingState};
    use nv_stx_metadata::records::time_state::{TimePolicySource, TimeSourceKind};
    use nv_stx_telemetry::audit::kinds::LK_TIME_POLICY_UPDATED;
    use std::time::{Duration, Instant};

    const ACTOR: [u8; 16] = [0x5A; 16];

    fn policy(hosts: &[&str]) -> TimePolicy {
        TimePolicy::with_defaults(
            hosts
                .iter()
                .enumerate()
                .map(|(i, h)| TimePolicySource {
                    id: format!("s{i}"),
                    kind: TimeSourceKind::Nts as i32,
                    endpoint_ref: format!("{h}:4460"),
                    trust_anchor_ref: "file:/etc/ssl/certs/ca-certificates.crt".to_owned(),
                })
                .collect(),
        )
    }
    fn two() -> TimePolicy {
        policy(&["time.cloudflare.com", "nts.netnod.se"])
    }
    fn three() -> TimePolicy {
        TimePolicy {
            min_agreeing_sources: 3,
            ..policy(&["time.cloudflare.com", "nts.netnod.se", "ptbtime1.ptb.de"])
        }
    }
    fn malformed() -> nv_stx_errors::ErrorCode {
        MdError::from(MdCodecError::ValueMalformed("x")).code()
    }
    fn written(step: PolicyStep) -> (u64, u64, Vec<u8>) {
        match step {
            PolicyStep::Write {
                old_generation,
                new_generation,
                value,
            } => (old_generation, new_generation, value),
            PolicyStep::Answer(a) => panic!("expected a write, got {a:?}"),
        }
    }

    /// The granting System binding the evaluation decided on.
    const BINDING: [u8; 16] = [0xB1; 16];
    /// The principal's state generation the evaluation read.
    const GEN: u64 = 3;
    /// The binding row's record revision the evaluation read.
    const BREV: u64 = 2;

    /// The grant's facts, as `MetadataScope::for_time_policy_write` takes them from the kernel's grant.
    fn facts() -> nv_stx_metadata::authority::TimePolicyWriteFacts {
        nv_stx_metadata::authority::TimePolicyWriteFacts {
            principal: nv_stx_types::id::PrincipalId::from_bytes(ACTOR).unwrap(),
            principal_state_generation: GEN,
            binding: nv_stx_types::id::RoleBindingId::from_bytes(BINDING).unwrap(),
            binding_revision: BREV,
        }
    }
    fn write_scope() -> MetadataScope {
        MetadataScope::for_test_time_policy_write(
            facts(),
            nv_stx_errors::Deadline::after(Instant::now(), Duration::from_secs(5)),
        )
    }
    /// `record` as stored at `key`, system-owned (all-zero owner) at record revision `rev`, proven readable by CP-019's
    /// own decoder.
    fn row<R: nv_stx_metadata::authority::Record>(key: &[u8], record: &R, rev: u64) -> Vec<u8> {
        use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
        let mut body = Vec::new();
        record.encode_body(&mut body).unwrap();
        let header = ValueHeader {
            domain: R::DOMAIN,
            family: R::FAMILY,
            protection: ValueProtection::None,
            schema_id: R::SCHEMA_ID,
            schema_version: R::SCHEMA_VERSION,
            flags: 0,
            owner_tenant: [0; 16],
            owner_namespace: [0; 16],
            record_revision: rev,
            required_caps: Vec::new(),
            ext: Vec::new(),
        };
        let (kh, _) = nv_stx_metadata::families::validate_key(key).unwrap();
        let bytes = encode_value(&kh, &header, &body).unwrap();
        decode_record::<R>(key, &bytes).unwrap();
        bytes
    }
    /// The actor's system-home Principal `0x04` in `state` at `generation`, stored at its key.
    fn principal_row(key: &[u8], state: u32, generation: u64) -> Vec<u8> {
        let p = PrincipalRecord {
            principal_id: ACTOR.to_vec(),
            kind: 1,
            home_tenant_id: Vec::new(),
            state,
            state_generation: generation,
        };
        row(key, &p, 1)
    }
    /// The granting binding of `subject` at `scope_kind`, in `state`, stored at record revision `rev`.
    fn binding_row(
        key: &[u8],
        subject: [u8; 16],
        scope_kind: BindingScopeKind,
        state: RoleBindingState,
        rev: u64,
    ) -> Vec<u8> {
        use nv_stx_metadata::records::role_binding::{BindingScope, binding_subject::Subject};
        let b = RoleBinding {
            binding_id: BINDING.to_vec(),
            subject: Some(Subject::PrincipalId(subject.to_vec())),
            // `system.super-admin` (SEAM-14 §3.9)
            role_id: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01].to_vec(),
            scope: Some(BindingScope {
                kind: scope_kind as i32,
                // a Tenant-scoped binding names its tenant (the body rules)
                tenant_id: if scope_kind == BindingScopeKind::Tenant {
                    vec![0x71; 16]
                } else {
                    Vec::new()
                },
                namespace_id: Vec::new(),
                bucket_id: Vec::new(),
                prefix: Vec::new(),
            }),
            conditions: Vec::new(),
            delegable: false,
            granted_by: [0x6B; 16].to_vec(),
            generation: rev,
            state: state as i32,
            not_after_ns: None,
        };
        row(key, &b, rev)
    }

    /// ALLOW (the CAS): no policy and expected 0 is the first write, generation 1 at record revision 1; the stored one
    /// at expected 1 is replaced at generation 2, revision 2. An unchanged body is `Unchanged` (no bump, no write).
    /// DENY (condition 1): every other expectation is `Precondition` carrying the stored generation (0 when absent),
    /// with nothing to write.
    #[test]
    fn ttp_the_change_is_a_cas_on_the_generation_and_a_mismatch_writes_nothing() {
        let key = time_policy_key().unwrap();
        let (old, new, v1) = written(decide_policy_update(&key, None, 0, two()).unwrap());
        assert_eq!((old, new), (0, 1));
        assert_eq!(
            decode_time_record::<TimePolicy>(&key, &v1).unwrap(),
            (two(), 1)
        );
        let (old, new, v2) = written(decide_policy_update(&key, Some(&v1), 1, three()).unwrap());
        assert_eq!((old, new), (1, 2));
        let (p2, rev) = decode_time_record::<TimePolicy>(&key, &v2).unwrap();
        assert_eq!((p2.generation, rev, p2.min_agreeing_sources), (2, 2, 3));
        assert_eq!(
            decide_policy_update(&key, Some(&v2), 2, three()).unwrap(),
            PolicyStep::Answer(PolicyUpdate::Unchanged { generation: 2 })
        );
        // DENY: stale, ahead, and an expectation of a policy that does not exist
        for (stored, expected, current) in [
            (Some(v2.as_slice()), 1, 2),
            (Some(v2.as_slice()), 0, 2),
            (Some(v2.as_slice()), 3, 2),
            (None, 1, 0),
        ] {
            assert_eq!(
                decide_policy_update(&key, stored, expected, two()).unwrap(),
                PolicyStep::Answer(PolicyUpdate::Precondition { current }),
                "{expected}"
            );
        }
    }

    /// DENY (condition 1): a lost race answers the precondition, never success. Two changes both expecting generation
    /// 1: the first commits generation 2; the second, deciding again on what its locking read now returns, is
    /// `Precondition { current: 2 }`, and so is a lost lock or commit (`policy_conflict_answer` over a fresh read).
    #[test]
    fn ttp_a_lost_race_answers_the_precondition_not_success() {
        let key = time_policy_key().unwrap();
        let (_, _, v1) = written(decide_policy_update(&key, None, 0, two()).unwrap());
        let (_, _, winner) = written(decide_policy_update(&key, Some(&v1), 1, three()).unwrap());
        let loser = TimePolicy {
            max_uncertainty_ms: 1_000,
            ..two()
        };
        assert_eq!(
            decide_policy_update(&key, Some(&winner), 1, loser).unwrap(),
            PolicyStep::Answer(PolicyUpdate::Precondition { current: 2 })
        );
        assert_eq!(
            policy_conflict_answer(&key, Some(&winner)).unwrap(),
            PolicyUpdate::Precondition { current: 2 }
        );
        assert_eq!(
            policy_conflict_answer(&key, None).unwrap(),
            PolicyUpdate::Precondition { current: 0 }
        );
    }

    /// DENY (condition 2): the production rules run before any write (a test-clock source, min_agreeing 1, a body rule),
    /// an exhausted generation and an undecodable stored value are `MD_VALUE_MALFORMED`, never written over. ALLOW
    /// beside them: the same stored value takes a valid change.
    #[test]
    fn ttp_rules_and_exhaustion_refuse_before_any_write() {
        let key = time_policy_key().unwrap();
        let (_, _, v1) = written(decide_policy_update(&key, None, 0, two()).unwrap());
        let mut tc = two();
        tc.sources.push(TimePolicySource {
            id: "tc".into(),
            kind: TimeSourceKind::DevelopmentTestClock as i32,
            endpoint_ref: String::new(),
            trust_anchor_ref: String::new(),
        });
        let one = TimePolicy {
            min_agreeing_sources: 1,
            ..two()
        };
        let body = TimePolicy {
            min_agreeing_sources: 5,
            ..two()
        };
        for bad in [tc, one, body] {
            assert_eq!(
                decide_policy_update(&key, Some(&v1), 1, bad)
                    .unwrap_err()
                    .code(),
                malformed()
            );
        }
        let max = TimePolicy {
            generation: u64::MAX,
            ..two()
        };
        let vmax = encode_time_record(&key, &max, 4).unwrap();
        assert_eq!(
            decide_policy_update(&key, Some(&vmax), u64::MAX, three())
                .unwrap_err()
                .code(),
            malformed()
        );
        assert_eq!(
            decide_policy_update(&key, Some(b"junk"), 0, two())
                .unwrap_err()
                .code(),
            malformed()
        );
        // PRESERVE
        assert!(matches!(
            decide_policy_update(&key, Some(&v1), 1, three()).unwrap(),
            PolicyStep::Write { .. }
        ));
    }

    /// DENY (condition 4): another purpose's scope (the ingress-group read, the System binding read) and a spent
    /// TimePolicyWrite scope are refused by the check that runs before any transaction. ALLOW: the TimePolicyWrite
    /// scope its constructor builds.
    #[test]
    fn ttp_only_a_live_time_policy_write_scope_reaches_the_transaction() {
        let now = Instant::now();
        let later = nv_stx_errors::Deadline::after(now, Duration::from_secs(5));
        let actor = nv_stx_types::id::PrincipalId::from_bytes(ACTOR).unwrap();
        assert!(
            check_policy_scope(
                &MetadataScope::for_test_time_policy_write(facts(), later),
                now
            )
            .is_ok()
        );
        let violation = MdError::from(MdCodecError::ScopeViolation("x")).code();
        for other in [
            MetadataScope::for_test_ingress_groups(later),
            MetadataScope::for_test_role_binding_read(actor, later),
        ] {
            assert_eq!(
                check_policy_scope(&other, now).unwrap_err().code(),
                violation,
                "{:?}",
                other.purpose()
            );
        }
        let spent = nv_stx_errors::Deadline::after(now, Duration::ZERO);
        assert_eq!(
            check_policy_scope(
                &MetadataScope::for_test_time_policy_write(facts(), spent),
                now + Duration::from_millis(1)
            )
            .unwrap_err()
            .code(),
            err::ERR_DEADLINE_EXCEEDED
        );
    }

    /// The change's whole decision over the transaction's three locked reads (the principal's `0x04`, the binding's
    /// `0x06`, the policy's `0x0F`) for a CAS that would write: `Ok(true)` it writes (policy and audit record),
    /// `Ok(false)` it answers without a write, `Err` its refusal's code. The transaction puts the policy and appends the
    /// audit record only on `PolicyStep::Write`.
    fn change(
        principal: Option<&[u8]>,
        binding: Option<&[u8]>,
    ) -> Result<bool, nv_stx_errors::ErrorCode> {
        let (pkey, bkey) = policy_authority_keys(&write_scope()).unwrap();
        let key = time_policy_key().unwrap();
        let (_, _, v1) = written(decide_policy_update(&key, None, 0, two()).unwrap());
        decide_policy_change(
            &write_scope(),
            PolicyAuthorityRows {
                principal_key: &pkey,
                principal,
                binding_key: &bkey,
                binding,
            },
            &key,
            Some(&v1),
            1,
            three(),
        )
        .map(|s| matches!(s, PolicyStep::Write { .. }))
        .map_err(|e| e.code())
    }

    /// XO ruling M1 (TimePolicy is the trust root for qualified time). DENY: the granting super-admin binding revoked
    /// between the grant's evaluation and the commit (its row `Revoked` at the next record revision, as a revoke writes
    /// it), the binding at another record revision while still `Active`, the binding gone, another principal's binding
    /// and a binding no longer System-scoped are each `AUZ_POLICY_CHANGED`: no `PolicyStep::Write`, so the transaction
    /// puts no `0x0F` and appends no `lk.time_policy.updated` (0x00030007) record. ALLOW on the same fixture: the
    /// principal and binding exactly as evaluated, and the same CAS writes.
    #[test]
    fn ttp_m1_a_binding_revoked_after_the_grant_refuses_the_change_and_writes_nothing() {
        let (pkey, bkey) = policy_authority_keys(&write_scope()).unwrap();
        let p = principal_row(
            &pkey,
            nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE,
            GEN,
        );
        let b = |subject, kind, state, rev| binding_row(&bkey, subject, kind, state, rev);
        let standing = b(
            ACTOR,
            BindingScopeKind::System,
            RoleBindingState::Active,
            BREV,
        );
        // ALLOW
        assert_eq!(change(Some(&p), Some(&standing)), Ok(true));
        // DENY
        for (why, binding) in [
            (
                "revoked",
                Some(b(
                    ACTOR,
                    BindingScopeKind::System,
                    RoleBindingState::Revoked,
                    BREV + 1,
                )),
            ),
            (
                "another revision",
                Some(b(
                    ACTOR,
                    BindingScopeKind::System,
                    RoleBindingState::Active,
                    BREV + 1,
                )),
            ),
            (
                "another subject",
                Some(b(
                    [0x5B; 16],
                    BindingScopeKind::System,
                    RoleBindingState::Active,
                    BREV,
                )),
            ),
            (
                "a tenant's",
                Some(b(
                    ACTOR,
                    BindingScopeKind::Tenant,
                    RoleBindingState::Active,
                    BREV,
                )),
            ),
            ("absent", None),
        ] {
            assert_eq!(
                change(Some(&p), binding.as_deref()),
                Err(auz::AUZ_POLICY_CHANGED),
                "{why}"
            );
        }
        // PRESERVE: the same reads still allow after the refusals (nothing decided above moved anything)
        assert_eq!(change(Some(&p), Some(&standing)), Ok(true));
    }

    /// XO ruling M1. DENY: the principal disabled between the grant's evaluation and the commit (not `Active`, its
    /// state generation bumped), its state generation bumped while still `Active`, and the principal gone are each
    /// `AUZ_POLICY_CHANGED`, refused before the binding or the CAS is asked: nothing written, no audit record. ALLOW on
    /// the same fixture: the principal at the grant's generation. A scope with no time-policy facts (another purpose's)
    /// names neither row.
    #[test]
    fn ttp_m1_a_principal_disabled_after_the_grant_refuses_the_change_and_writes_nothing() {
        use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
        let (pkey, bkey) = policy_authority_keys(&write_scope()).unwrap();
        let standing = binding_row(
            &bkey,
            ACTOR,
            BindingScopeKind::System,
            RoleBindingState::Active,
            BREV,
        );
        // ALLOW
        let p = principal_row(&pkey, PRINCIPAL_ACTIVE, GEN);
        assert_eq!(change(Some(&p), Some(&standing)), Ok(true));
        // DENY
        for (why, principal) in [
            (
                "disabled",
                Some(principal_row(&pkey, PRINCIPAL_ACTIVE + 1, GEN + 1)),
            ),
            (
                "generation moved",
                Some(principal_row(&pkey, PRINCIPAL_ACTIVE, GEN + 1)),
            ),
            ("absent", None),
        ] {
            assert_eq!(
                change(principal.as_deref(), Some(&standing)),
                Err(auz::AUZ_POLICY_CHANGED),
                "{why}"
            );
        }
        // DENY: no other purpose's scope names the two rows
        let violation = MdError::from(MdCodecError::ScopeViolation("x")).code();
        let other = MetadataScope::for_test_ingress_groups(nv_stx_errors::Deadline::after(
            Instant::now(),
            Duration::from_secs(5),
        ));
        assert_eq!(policy_authority_keys(&other).unwrap_err().code(), violation);
        assert_eq!(
            check_policy_authority(&other, &pkey, Some(&p), &bkey, Some(&standing))
                .unwrap_err()
                .code(),
            violation
        );
    }

    /// The change's record as storage encodes it (the SEAM-18 codec accepts it): `lk.time_policy.updated` on the
    /// infrastructure T2 stream, the principal as the actor, the generations and counts only.
    fn event(old: u64, new: u64) -> Vec<u8> {
        let system = || proto::TelemetryScope {
            kind: proto::ScopeKind::System as i32,
            ..Default::default()
        };
        nv_stx_telemetry::audit::encode(&AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: vec![0xA3; 16],
            kind_code: LK_TIME_POLICY_UPDATED,
            stream: Some(proto::AuditStreamRef {
                scope: Some(system()),
                stream_kind: proto::StreamKind::T2 as i32,
                partition: INFRA_AUDIT_PARTITION.to_be_bytes().to_vec(),
            }),
            occurred_unix_ns: 1_793_000_000_000_000_000,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: vec![7; 16],
                    service: "storage".into(),
                    boot_epoch: 2,
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: ACTOR.to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(system()),
                resource_kind: "time_policy".into(),
                resource_id: Vec::new(),
            }),
            action: 144,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: vec![0x52; 16],
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(AuditDetails {
                details: Some(Details::LkTimePolicyUpdated(proto::LkTimePolicyUpdated {
                    old_generation: old,
                    new_generation: new,
                    source_count: 2,
                    operator_count: 2,
                })),
            }),
            ..Default::default()
        })
        .unwrap()
    }

    /// ALLOW (condition 3): a write's audit writes are exactly one AuditEvent row and the head, the row decoding as
    /// `lk.time_policy.updated` with the generations the decision wrote. DENY: at the reserve floor the append is
    /// refused, so the transaction (which puts the policy only after the append succeeded) writes nothing.
    #[test]
    fn ttp_a_change_commits_exactly_one_audit_row_and_a_full_reserve_refuses_it() {
        let key = time_policy_key().unwrap();
        let (old, new, _) = written(decide_policy_update(&key, None, 0, two()).unwrap());
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION).unwrap();
        let (a, writes) = infra_append(&hkey, None, false, 0, event(old, new)).unwrap();
        assert_eq!((a.seq, writes.len()), (1, 2));
        let ekey = infra_audit_event_key(INFRA_AUDIT_PARTITION, 1).unwrap();
        let rows: Vec<_> = writes.iter().filter(|(k, _)| *k == ekey).collect();
        assert_eq!(rows.len(), 1, "exactly one audit row");
        let (row, _) = decode_infra_audit_event(&ekey, &rows[0].1).unwrap();
        let ev = nv_stx_telemetry::audit::decode(row.as_bytes()).unwrap();
        let e = ev.event();
        assert_eq!(e.kind_code, LK_TIME_POLICY_UPDATED);
        assert_eq!(
            e.details.as_ref().and_then(|d| d.details.clone()),
            Some(Details::LkTimePolicyUpdated(proto::LkTimePolicyUpdated {
                old_generation: 0,
                new_generation: 1,
                source_count: 2,
                operator_count: 2,
            }))
        );
        let full = nv_stx_metadata::records::infra_audit::encode_infra_audit_head(
            &hkey,
            &nv_stx_metadata::records::admin_audit::AdminAuditHead { next_seq: 923 },
            1,
        )
        .unwrap();
        assert!(infra_append(&hkey, Some(&full), false, 0, event(old, new)).is_err());
    }
}
