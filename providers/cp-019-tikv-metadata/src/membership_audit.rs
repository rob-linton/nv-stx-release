//! (S6.23 M6b-1; the XO's ruling q135: "reported" is a durable SEAM-18 record; nv-stx3's SEAM-18 rulings of
//! 16 November 2026): the PROVISIONAL `top.membership.changed` record of a membership release, appended to the
//! infrastructure T2 stream (AuditEvent `0x12`, AuditHead `0x13`, partition 0;
//! `nv_stx_metadata::records::infra_audit`) inside the release's own pessimistic transaction
//! (`TikvAuthority::release_member`), so a release and its record commit together or not at all: a `Changed`,
//! `NotAllowed`, conflicting or failed release writes neither.
//!
//! - **The record** ([`release_event`]): kind `top.membership.changed` (0x00060001), infrastructure stream T2 at system
//!   scope, partition 0; source live `storage` on the releasing node; actor the system `nv-stx-storage`; target the
//!   released node; MGT action 111 `membership.release`; details the member, the releasing member, the record's new
//!   cluster epoch, the release TSO and N (the buckets its settled window rows listed, a saturating `u32` count), with
//!   status PROVISIONAL and the FINAL counts 0.
//! - **The append** ([`infra_append`]): the head `0x13` is read locked (absent: `next_seq` 1); the event goes to `0x12`
//!   at `next_seq` (a row already there is corruption: the head is locked and nothing else writes the family) and the
//!   head to `next_seq + 1`, both in the release's writes.
//! - **The reserve** (SEAM-18 §3.9, INV-TEL-02, nv-stx3's condition): there is no infrastructure sealer yet (OD-TEL-24),
//!   so every appended event is unsealed: lag = `next_seq - 1`, classified by `tier_of` against [`INFRA_HEAD_BUDGET`]
//!   (the T2 budget, 1024). At `mutation-floor` (lag 922, so after about 921 releases on one bed) or `recovery-floor`
//!   the release answers `TEL_AUDIT_RESERVE_FULL` and its transaction writes nothing: no membership change without
//!   its record.
//! - **The FINAL** (S6.23 M6b-2, nv-stx3's rulings; [`last_release`], [`final_event`]): the released member's return
//!   (`TikvAuthority::rejoin_member_with_final`) appends, with its rejoin's lease write, the FINAL record of its
//!   last release: the PROVISIONAL's epoch, TSO, N and releaser repeated, written by the member itself, action 112
//!   `membership.reconcile`, `late_published` 0 (option R-a) and `dropped`. Once per (member, epoch); a return with no
//!   PROVISIONAL is refused whole (its lost release record must be seen).

use nv_stx_errors::{NvStxError, err, tel};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::infra_audit::{
    INFRA_AUDIT_PARTITION, decode_infra_audit_head, encode_infra_audit_event,
    encode_infra_audit_head, infra_audit_event_key,
};
use nv_stx_telemetry::audit::encode;
use nv_stx_telemetry::audit::kinds::TOP_MEMBERSHIP_CHANGED;
use nv_stx_telemetry::audit::proto::{
    self, AuditDetails, AuditEvent, ReserveTier, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::reserve::tier_of;
use nv_stx_types::id::AuditEventId;

use crate::audit_t2::T2_HEAD_BUDGET;

/// SEAM-17 MGT action code 111 `membership.release` (the XO's register, 16 November 2026).
pub const ACTION_MEMBERSHIP_RELEASE: u32 = 111;
/// S6.23 M6b-2: SEAM-17 MGT action code 112 `membership.reconcile` (the XO's register, 16 November 2026): a returning
/// released member's FINAL record, and the `io.object.withdrawn` records of its start's reconcile.
pub const ACTION_MEMBERSHIP_RECONCILE: u32 = 112;
/// S6.23 M6b-2: the system actor of the reconcile's records (the node's own system principal).
pub const RECONCILE_ACTOR: &str = ACTOR_SERVICE;
/// The infrastructure head's reserve budget: the T2 head's (SEAM-18 §3.9 fixes the tiers, a stream only its budget).
pub const INFRA_HEAD_BUDGET: u64 = T2_HEAD_BUDGET;
/// The source's `service`, storage's `svc`.
const SOURCE_SERVICE: &str = "storage";
/// The actor: the storage service, whose lease thread decided the release.
const ACTOR_SERVICE: &str = "nv-stx-storage";

/// What the release's caller mints for its record: the event's ID (`ids::mint::<Storage, AuditEventKind>`) and its
/// wall-clock time (advisory; the order is the stream's seq).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseAuditIds {
    /// The SEAM-18 `event_id`.
    pub event_id: AuditEventId,
    /// `occurred_unix_ns`, at least 1.
    pub occurred_ns: i64,
}

/// One committed release, as its record names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseFacts<'a> {
    /// The releasing member.
    pub writer: &'a [u8; 16],
    /// The released member.
    pub victim: &'a [u8; 16],
    /// The record's cluster epoch the release committed.
    pub cluster_epoch: u64,
    /// N: the buckets the victim's settled window rows listed.
    pub pending_buckets: usize,
    /// The release transaction's start TSO.
    pub release_tso: u64,
}

fn system_scope() -> TelemetryScope {
    TelemetryScope {
        kind: proto::ScopeKind::System as i32,
        ..Default::default()
    }
}

/// The PROVISIONAL `top.membership.changed` event of `f`, unencoded.
///
/// S6.23 M9-1 (nv-stx3's SEAM-18 ruling R20): in a product build `pending_buckets` is 0, because the cross-node window
/// is shut (no NodeWindow rows) and multi-node writes are two-sync, so 0 is accurate only while the window stays shut;
/// revisit when the window opens (S6.23 M9 part 3).
#[must_use]
pub fn release_event_unencoded(f: &ReleaseFacts<'_>, ids: &ReleaseAuditIds) -> AuditEvent {
    AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: ids.event_id.as_bytes().to_vec(),
        kind_code: TOP_MEMBERSHIP_CHANGED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(system_scope()),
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
                node_id: f.writer.to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: ACTOR_SERVICE.into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(system_scope()),
            resource_kind: "node".into(),
            resource_id: f.victim.to_vec(),
        }),
        action: ACTION_MEMBERSHIP_RELEASE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(AuditDetails {
            details: Some(Details::TopMembershipChanged(proto::TopMembershipChanged {
                member: f.victim.to_vec(),
                cluster_epoch: f.cluster_epoch,
                status: proto::TopMembershipStatus::Provisional as i32,
                // nv-stx3's ruling: a saturating count, never a list
                pending_buckets: u32::try_from(f.pending_buckets).unwrap_or(u32::MAX),
                release_tso: f.release_tso,
                late_published: 0,
                dropped: 0,
                released_by: f.writer.to_vec(),
            })),
        }),
        ..Default::default()
    }
}

/// The encoded PROVISIONAL record of `f` (module doc).
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault, such as a zero epoch or TSO, or a writer
/// equal to the victim), so nothing is released without its record.
pub fn release_event(f: &ReleaseFacts<'_>, ids: &ReleaseAuditIds) -> Result<Vec<u8>, MdError> {
    encode(&release_event_unencoded(f, ids)).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "S6.23 M6b: the top.membership.changed record was refused by its codec; nothing is released"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

fn corruption(why: &'static str) -> MdError {
    MdCodecError::ValueMalformed(why).into()
}

/// The infrastructure head's `next_seq` and record revision from its stored value (absent: seq 1, revision 0).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a head that does not decode.
pub fn infra_head(head_key: &[u8], head: Option<&[u8]>) -> Result<(u64, u64), MdError> {
    match head {
        None => Ok((1, 0)),
        Some(v) => {
            let (h, rev) = decode_infra_audit_head(head_key, v)?;
            Ok((h.next_seq, rev))
        }
    }
}

/// Where an appended event sits (once the release commits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InfraAppend {
    /// The event's seq (the head's `next_seq` before the append).
    pub seq: u64,
    /// The unsealed events before it.
    pub lag: u64,
    /// `tier_of(lag, INFRA_HEAD_BUDGET)`: `Normal` or `Warn` (the floors are refused).
    pub tier: ReserveTier,
}

/// `(key, value)` writes for the caller's transaction.
pub type Writes = Vec<(Vec<u8>, Vec<u8>)>;

/// The writes that append `event` to the infrastructure stream over the locked head `head` at `head_key`; `row_at_next`
/// is whether the AuditEvent row at the head's `next_seq` exists (module doc).
///
/// # Errors
/// - `TEL_AUDIT_RESERVE_FULL` at SEAM-18 §3.9's `mutation-floor` or `recovery-floor`: nothing to write.
/// - `MD_VALUE_MALFORMED`: a head that does not decode, a row already at `next_seq`, an event outside the body bound.
/// - `MD_BOUND_EXCEEDED`: the seq or the head's revision is exhausted.
pub fn infra_append(
    head_key: &[u8],
    head: Option<&[u8]>,
    row_at_next: bool,
    event: Vec<u8>,
) -> Result<(InfraAppend, Writes), MdError> {
    let (next_seq, revision) = infra_head(head_key, head)?;
    // no sealer yet (OD-TEL-24): every event since seq 1 is unsealed
    let lag = next_seq
        .checked_sub(1)
        .ok_or_else(|| corruption("infrastructure audit head next_seq is 0"))?;
    // SEAM-18 INV-TEL-02: §3.9's one classifier and floors; at either floor the release writes nothing
    let tier = tier_of(lag, INFRA_HEAD_BUDGET);
    if matches!(
        tier,
        ReserveTier::MutationFloor | ReserveTier::RecoveryFloor
    ) {
        return Err(NvStxError::builder(tel::TEL_AUDIT_RESERVE_FULL).build());
    }
    // the head is locked and only this path writes 0x12: a row at next_seq is corruption, never overwritten
    if row_at_next {
        return Err(corruption(
            "infrastructure audit row present at the head's next_seq",
        ));
    }
    let following = next_seq.checked_add(1).ok_or(MdCodecError::BoundExceeded(
        "infrastructure audit seq exhausted",
    ))?;
    let head_revision = revision.checked_add(1).ok_or(MdCodecError::BoundExceeded(
        "infrastructure audit head revision exhausted",
    ))?;
    let event_key = infra_audit_event_key(INFRA_AUDIT_PARTITION, next_seq)?;
    let event_value = encode_infra_audit_event(&event_key, &AdminAuditEvent::new(event)?, 1)?;
    let head_value = encode_infra_audit_head(
        head_key,
        &AdminAuditHead {
            next_seq: following,
        },
        head_revision,
    )?;
    Ok((
        InfraAppend {
            seq: next_seq,
            lag,
            tier,
        },
        vec![(event_key, event_value), (head_key.to_vec(), head_value)],
    ))
}

/// S6.23 M6b-2: a release as its PROVISIONAL record names it, which the member's FINAL repeats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseOf {
    /// The record's cluster epoch the release committed.
    pub cluster_epoch: u64,
    /// N, as the PROVISIONAL counted it.
    pub pending_buckets: u32,
    /// The release transaction's start TSO.
    pub release_tso: u64,
    /// The releasing member.
    pub released_by: [u8; 16],
}

/// S6.23 M6b-2: over the infrastructure stream's rows (seq order, the stored SEAM-18 bytes), `member`'s last
/// PROVISIONAL `top.membership.changed` record (`None`: none, such as a release by a binary from before M6b-1), and
/// whether a FINAL for that (member, cluster epoch) is already written. Other kinds and members are skipped.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a row that does not decode (fail closed: no FINAL over an unread stream).
pub fn last_release(
    member: &[u8; 16],
    rows: &[(u64, Vec<u8>)],
) -> Result<(Option<ReleaseOf>, bool), MdError> {
    let mut last = None;
    let mut finals = std::collections::BTreeSet::new();
    for (_, bytes) in rows {
        let d = nv_stx_telemetry::audit::decode(bytes)
            .map_err(|_| corruption("infrastructure audit row does not decode"))?;
        let Some(Details::TopMembershipChanged(m)) =
            d.event().details.as_ref().and_then(|x| x.details.as_ref())
        else {
            continue;
        };
        if m.member.as_slice() != member {
            continue;
        }
        if m.status == proto::TopMembershipStatus::Final as i32 {
            finals.insert(m.cluster_epoch);
        } else if m.status == proto::TopMembershipStatus::Provisional as i32 {
            last = Some(ReleaseOf {
                cluster_epoch: m.cluster_epoch,
                pending_buckets: m.pending_buckets,
                release_tso: m.release_tso,
                released_by: m
                    .released_by
                    .as_slice()
                    .try_into()
                    .map_err(|_| corruption("released_by is not 16 bytes"))?,
            });
        }
    }
    let done = last.is_some_and(|l: ReleaseOf| finals.contains(&l.cluster_epoch));
    Ok((last, done))
}

/// S6.23 M6b-2: the encoded FINAL `top.membership.changed` record of `member`'s return over its release `r`: written by
/// the member itself (its source node), the release's fields repeated, `late_published` 0 (option R-a: never a late
/// publish), `dropped` its reconciled acks (saturating `u32`), action 112 `membership.reconcile`.
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): no rejoin without its record.
pub fn final_event(
    member: &[u8; 16],
    r: &ReleaseOf,
    dropped: u64,
    ids: &ReleaseAuditIds,
) -> Result<Vec<u8>, MdError> {
    let mut ev = release_event_unencoded(
        &ReleaseFacts {
            writer: &r.released_by,
            victim: member,
            cluster_epoch: r.cluster_epoch,
            pending_buckets: usize::try_from(r.pending_buckets).unwrap_or(usize::MAX),
            release_tso: r.release_tso,
        },
        ids,
    );
    ev.action = ACTION_MEMBERSHIP_RECONCILE;
    if let Some(proto::AuditSource {
        source: Some(Source::Live(l)),
    }) = ev.source.as_mut()
    {
        l.node_id = member.to_vec();
    }
    if let Some(AuditDetails {
        details: Some(Details::TopMembershipChanged(m)),
    }) = ev.details.as_mut()
    {
        m.status = proto::TopMembershipStatus::Final as i32;
        m.dropped = u32::try_from(dropped).unwrap_or(u32::MAX);
    }
    encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "S6.23 M6b-2: the FINAL top.membership.changed record was refused by its codec; no rejoin"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

#[cfg(test)]
#[path = "membership_audit_tests.rs"]
mod tests;
