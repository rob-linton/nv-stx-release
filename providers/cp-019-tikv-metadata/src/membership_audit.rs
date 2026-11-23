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
//!   status PROVISIONAL and the FINAL counts 0. S6.23 S2b (q135): and those buckets themselves, sorted, at most
//!   [`MAX_RELEASE_LISTED_BUCKETS`], with a truncation flag past that ([`release_event_listing`]); the FINAL repeats
//!   them.
//! - **The append** ([`infra_append`]): the head `0x13` is read locked (absent: `next_seq` 1); the event goes to `0x12`
//!   at `next_seq` (a row already there is corruption: the head is locked and nothing else writes the family) and the
//!   head to `next_seq + 1`, both in the release's writes.
//! - **The reserve** (SEAM-18 §3.9, INV-TEL-02, nv-stx3's condition): lag = `next_seq - 1 - sealed_through`, where
//!   `sealed_through` is the newest AuditBatch `0x14`'s `last_audit_seq` (0 with none), snapshot-read in the appender's
//!   own transaction (OD-TEL-24, the infrastructure sealer: `crate::authority::infra_seal`; a stale snapshot
//!   over-reports the lag, so the bound fails closed, and a batch sealing past the head is corruption). The lag is
//!   classified by `tier_of` against [`INFRA_HEAD_BUDGET`] (the T2 budget, 1024). At `mutation-floor` (lag 922: about
//!   921 unsealed events) or `recovery-floor` the release answers `TEL_AUDIT_RESERVE_FULL` and its transaction writes
//!   nothing: no membership change without its record.
//! - **The FINAL** (S6.23 M6b-2, nv-stx3's rulings; [`last_release`], [`final_event`]): the released member's return
//!   (`TikvAuthority::rejoin_member_with_final`) appends, with its rejoin's lease write, the FINAL record of its
//!   last release: the PROVISIONAL's epoch, TSO, N and releaser repeated, written by the member itself, action 112
//!   `membership.reconcile`, and the four counts of its start replay ([`FinalCounts`], XO design B: `late_published`,
//!   `superseded`, `dropped`, `held_unresolved`). Once per (member, epoch); a return with no PROVISIONAL is refused
//!   whole (its lost release record must be seen).
//! - **The DECLARED** (S6.23 M9-2, nv-stx3's R20; [`declare_event`]): a cluster administrator's declare
//!   (`TikvAuthority::declare_cluster_member`) appends, in the declare's own transaction, one DECLARED record: the
//!   system principal as the actor, action 113 `membership.declare`, no release field. A refused append refuses the
//!   declare (`TEL_AUDIT_RESERVE_FULL`, nothing written). S6.23 M9-2b (nv-stx3's R28; [`admin_event`]): a drain writes
//!   the same form with status DRAINING and action 114 `membership.drain`, a remove REMOVED and 115
//!   `membership.remove`. The node's own Draining -> Drained CAS writes no record (as its Joining and Active CASes).
//! - **The LIST_EXPIRED** (q163 = B; [`list_expired_event`]): when a Fenced member that still lists pending buckets
//!   stays absent past storage's `membership.unblock_after_ms`, an Active member's list expiry
//!   (`TikvAuthority::expire_fenced_list`) appends, in its own transaction, the ONE record of that loss: every listed
//!   bucket (or every bucket, for `pending_all`) and the key range, the whole bucket; action 111. The expiry's CAS on
//!   the record (the Fenced entry still listing at the revision read) makes it once per listing: a retry or a second
//!   member finds nothing to expire and writes no record.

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
/// S6.23 M9-2: SEAM-17 MGT action code 113 `membership.declare` (granted by the XO, 16 November 2026): a cluster
/// administrator's declare of a member, the action of its DECLARED `top.membership.changed` record.
pub const ACTION_MEMBERSHIP_DECLARE: u32 = 113;
/// S6.23 M9-2b: SEAM-17 MGT action code 114 `membership.drain` (granted by the XO, 16 November 2026): the action of a
/// drain's DRAINING `top.membership.changed` record.
pub const ACTION_MEMBERSHIP_DRAIN: u32 = 114;
/// S6.23 M9-2b: SEAM-17 MGT action code 115 `membership.remove` (granted by the XO, 16 November 2026): the action of a
/// remove's REMOVED `top.membership.changed` record.
pub const ACTION_MEMBERSHIP_REMOVE: u32 = 115;
/// SKEW-STALE-READ (nv-stx3's R38, 18 November 2026): SEAM-17 MGT action code 133 `membership.seed`: a product storage
/// node that found no ClusterMembership record created it from its signed catalog's `holders[]` (SEEDED record).
pub const ACTION_MEMBERSHIP_SEED: u32 = 133;
/// SKEW-STALE-READ (R38): SEAM-17 MGT action code 134 `membership.self_add`: a product storage node added its own entry
/// to a record that did not name it (SELF_ADDED record).
pub const ACTION_MEMBERSHIP_SELF_ADD: u32 = 134;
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

/// S6.23 S2b (q135; nv-stx5's size rules): the most buckets a release's record names
/// (`TopMembershipChanged.released_buckets`), the SEAM-18 codec's own bound
/// (`nv_stx_telemetry::audit::MAX_RELEASED_BUCKETS`, 256 x 16 B = 4 KiB). With every other field at its maximum the
/// encoded event stays inside the codec's 12 KiB and far below half of `MAX_ADMIN_AUDIT_EVENT_BODY`, so the list can
/// never refuse a release; past it the record is truncated (flagged) and `pending_buckets` keeps the full count.
pub const MAX_RELEASE_LISTED_BUCKETS: usize = nv_stx_telemetry::audit::MAX_RELEASED_BUCKETS;

/// The PROVISIONAL `top.membership.changed` event of `f`, unencoded.
///
/// S6.23 M9-1 (nv-stx3's SEAM-18 ruling R20) said a product build's `pending_buckets` is 0 while the cross-node window
/// stays shut. S6.23 S2 opened it (`protection.ack_mode = one-sync-windowed`): `pending_buckets` is the count the
/// victim's settled window rows listed, in a product build too, and (S2b) the release names those buckets
/// ([`release_event_listing`]).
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
                superseded: 0,
                held_unresolved: 0,
                ..Default::default()
            })),
        }),
        ..Default::default()
    }
}

/// q163 = B: one expired pending bucket list, as its LIST_EXPIRED record names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListExpiryFacts<'a> {
    /// The expiring member (an Active survivor).
    pub writer: &'a [u8; 16],
    /// The Fenced member whose list expired.
    pub victim: &'a [u8; 16],
    /// The record's cluster epoch (unchanged by the expiry).
    pub cluster_epoch: u64,
    /// The listed 16-byte BucketIds (empty with `all`).
    pub buckets: &'a [[u8; 16]],
    /// The list was `pending_all`: every bucket.
    pub all: bool,
    /// The expiry transaction's start TSO.
    pub expiry_tso: u64,
}

/// q163 = B (the operator's ruling of 20 November 2026): the encoded LIST_EXPIRED `top.membership.changed` record of
/// `f`: the release's envelope (infrastructure T2, system scope, partition 0, source live `storage` on the expiring
/// member, the system actor, the Fenced member as the target, action 111 `membership.release`: the expiry finishes its
/// release), details the member, the record's cluster epoch, the expiring member as `released_by`, the expiry TSO as
/// `release_tso`, no count, every listed bucket (`expired_buckets`, 16 bytes each in the list's ascending order) or
/// `expired_all`, and `key_range` WHOLE_BUCKET (q162 C tracks buckets only).
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault, such as an empty list without `all`, or a
/// zero epoch or TSO): nothing expires without its record.
pub fn list_expired_event(
    f: &ListExpiryFacts<'_>,
    ids: &ReleaseAuditIds,
) -> Result<Vec<u8>, MdError> {
    let mut ev = release_event_unencoded(
        &ReleaseFacts {
            writer: f.writer,
            victim: f.victim,
            cluster_epoch: f.cluster_epoch,
            pending_buckets: 0,
            release_tso: f.expiry_tso,
        },
        ids,
    );
    ev.details = Some(AuditDetails {
        details: Some(Details::TopMembershipChanged(proto::TopMembershipChanged {
            member: f.victim.to_vec(),
            cluster_epoch: f.cluster_epoch,
            status: proto::TopMembershipStatus::ListExpired as i32,
            release_tso: f.expiry_tso,
            released_by: f.writer.to_vec(),
            expired_buckets: f.buckets.concat(),
            expired_all: f.all,
            key_range: proto::TopMembershipKeyRange::WholeBucket as i32,
            ..Default::default()
        })),
    });
    encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "q163: the LIST_EXPIRED top.membership.changed record was refused by its codec; the list does not expire"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

/// The encoded PROVISIONAL record of `f` (module doc), naming no bucket.
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault, such as a zero epoch or TSO, or a writer
/// equal to the victim), so nothing is released without its record.
pub fn release_event(f: &ReleaseFacts<'_>, ids: &ReleaseAuditIds) -> Result<Vec<u8>, MdError> {
    release_event_listing(f, &[], ids)
}

/// S6.23 S2b (q135; nv-stx5's size rules): `buckets` (any order, repeats allowed) as a release record names them:
/// sorted by `BucketId` and deduplicated (so a replay or the FINAL repeats the same bytes), the first
/// [`MAX_RELEASE_LISTED_BUCKETS`] concatenated, and whether more were left out. Never silent: the flag says so and the
/// count (`pending_buckets`) stays whole. S6.23 S2c (seam owners' LOW): an all-zero id (never a valid `BucketId`) is
/// left out, since the SEAM-18 codec refuses a zero id and a refused encode would block the release.
#[must_use]
pub fn released_listing(buckets: &[[u8; 16]]) -> (Vec<u8>, bool) {
    let set: std::collections::BTreeSet<[u8; 16]> = buckets
        .iter()
        .copied()
        .filter(|b| *b != [0u8; 16])
        .collect();
    let truncated = set.len() > MAX_RELEASE_LISTED_BUCKETS;
    (
        set.iter()
            .take(MAX_RELEASE_LISTED_BUCKETS)
            .flat_map(|b| b.iter().copied())
            .collect(),
        truncated,
    )
}

/// S6.23 S2b (q135): the encoded PROVISIONAL record of `f` naming the buckets the victim's settled window rows listed
/// (`buckets`, [`released_listing`]: sorted, at most [`MAX_RELEASE_LISTED_BUCKETS`], truncation flagged), so the loss
/// report is durable, not only the releasing node's WARN. `f.pending_buckets` stays the full count.
///
/// # Errors
/// As [`release_event`].
pub fn release_event_listing(
    f: &ReleaseFacts<'_>,
    buckets: &[[u8; 16]],
    ids: &ReleaseAuditIds,
) -> Result<Vec<u8>, MdError> {
    let mut ev = release_event_unencoded(f, ids);
    let (listed, truncated) = released_listing(buckets);
    if let Some(AuditDetails {
        details: Some(Details::TopMembershipChanged(m)),
    }) = ev.details.as_mut()
    {
        m.released_buckets = listed;
        m.released_buckets_truncated = truncated;
    }
    encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "S6.23 M6b: the top.membership.changed record was refused by its codec; nothing is released"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

/// SKEW-STALE-READ (nv-stx3's R38): a product storage node's own write of the record that the record names
/// [`SelfChange`]: SEEDED (it created the record) or SELF_ADDED (it added its own entry).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfChange {
    /// The record was absent; the node created it (action 133, status SEEDED).
    Seeded,
    /// The record did not name the node; the node added its own entry (action 134, status SELF_ADDED).
    SelfAdded,
}

/// SKEW-STALE-READ (R38): the encoded `top.membership.changed` record of a product node's own seed or self-add:
/// infrastructure T2 at system scope, partition 0; source live `storage` on `node`; actor the system `nv-stx-storage`;
/// target and member `node` itself; action 133 or 134; details the member and the record's cluster epoch as written,
/// status SEEDED or SELF_ADDED, no release field and no count (DECLARED's field rules).
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing is written without its record.
pub fn self_event(
    change: SelfChange,
    node: &[u8; 16],
    cluster_epoch: u64,
    ids: &ReleaseAuditIds,
) -> Result<Vec<u8>, MdError> {
    let (status, action) = match change {
        SelfChange::Seeded => (proto::TopMembershipStatus::Seeded, ACTION_MEMBERSHIP_SEED),
        SelfChange::SelfAdded => (
            proto::TopMembershipStatus::SelfAdded,
            ACTION_MEMBERSHIP_SELF_ADD,
        ),
    };
    let mut ev = release_event_unencoded(
        &ReleaseFacts {
            writer: node,
            victim: node,
            cluster_epoch,
            pending_buckets: 0,
            release_tso: 0,
        },
        ids,
    );
    ev.action = action;
    ev.details = Some(AuditDetails {
        details: Some(Details::TopMembershipChanged(proto::TopMembershipChanged {
            member: node.to_vec(),
            cluster_epoch,
            status: status as i32,
            ..Default::default()
        })),
    });
    encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            action,
            "SKEW-STALE-READ: the seed or self-add top.membership.changed record was refused by its codec; nothing is \
             written"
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
/// is whether the AuditEvent row at the head's `next_seq` exists, and `sealed_through` the newest batch's
/// `last_audit_seq` (`crate::authority::infra_seal::read_sealed_through`, 0 with none; module doc).
///
/// # Errors
/// - `TEL_AUDIT_RESERVE_FULL` at SEAM-18 §3.9's `mutation-floor` or `recovery-floor`: nothing to write.
/// - `MD_VALUE_MALFORMED`: a head that does not decode, a batch sealing past the head, a row already at `next_seq`, an
///   event outside the body bound.
/// - `MD_BOUND_EXCEEDED`: the seq or the head's revision is exhausted.
pub fn infra_append(
    head_key: &[u8],
    head: Option<&[u8]>,
    row_at_next: bool,
    sealed_through: u64,
    event: Vec<u8>,
) -> Result<(InfraAppend, Writes), MdError> {
    let (next_seq, revision) = infra_head(head_key, head)?;
    // OD-TEL-24: the events after the newest batch are unsealed; a batch that seals past the head is corruption, never a
    // negative lag
    let lag = next_seq
        .checked_sub(1)
        .ok_or_else(|| corruption("infrastructure audit head next_seq is 0"))?
        .checked_sub(sealed_through)
        .ok_or_else(|| corruption("infrastructure audit batch seals past the head"))?;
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseOf {
    /// The record's cluster epoch the release committed.
    pub cluster_epoch: u64,
    /// N, as the PROVISIONAL counted it.
    pub pending_buckets: u32,
    /// The release transaction's start TSO.
    pub release_tso: u64,
    /// The releasing member.
    pub released_by: [u8; 16],
    /// S6.23 S2b: the PROVISIONAL's `released_buckets` bytes, repeated by the FINAL (empty for a release from before
    /// S2b).
    pub released_buckets: Vec<u8>,
    /// S6.23 S2b: the PROVISIONAL's `released_buckets_truncated`, repeated by the FINAL.
    pub released_buckets_truncated: bool,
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
                released_buckets: m.released_buckets.clone(),
                released_buckets_truncated: m.released_buckets_truncated,
            });
        }
    }
    let done = last
        .as_ref()
        .is_some_and(|l: &ReleaseOf| finals.contains(&l.cluster_epoch));
    Ok((last, done))
}

/// S6.23 (XO design B, reconcile on return): what a returning released member's start replay found for the acks it
/// still held, the FINAL record's four counts. Each covered ack is counted exactly once, as its fenced first pass
/// classified it before the rejoin:
/// - `late_published`: held (the fence refused its publication; record kept, its floor not advanced) and published by
///   the second pass after the rejoin. It may OVER-count: a write superseded between the rejoin and its second-pass
///   publication (a newer write or a stamped DELETE in that window) is withdrawn then and logged at WARN, never
///   recounted; it never under-counts.
/// - `superseded`: a newer version or a later DELETE's order stamp won; withdrawn (`Abandoned` marker,
///   `io.object.withdrawn` with action 112).
/// - `dropped`: true loss only, an answered PUT whose marker was already `Abandoned`.
/// - `held_unresolved`: held because its key's head was emptied by a DELETE with no order stamp (an older binary's), so
///   it could not be ordered: never published over it, its record kept, one WARN by record ID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FinalCounts {
    /// Held, published late by the second pass (at most this many; see the type).
    pub late_published: u64,
    /// Superseded and withdrawn.
    pub superseded: u64,
    /// Lost (found `Abandoned`).
    pub dropped: u64,
    /// Held, not orderable (an emptied head with no DELETE stamp).
    pub held_unresolved: u64,
}

/// S6.23 M6b-2: the encoded FINAL `top.membership.changed` record of `member`'s return over its release `r`: written by
/// the member itself (its source node), the release's fields repeated, the four counts of `counts` ([`FinalCounts`],
/// each a saturating `u32`), action 112 `membership.reconcile`.
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): no rejoin without its record.
pub fn final_event(
    member: &[u8; 16],
    r: &ReleaseOf,
    counts: &FinalCounts,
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
        // nv-stx3's rulings: saturating counts, never lists
        let sat = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        m.status = proto::TopMembershipStatus::Final as i32;
        // S6.23 S2b: the PROVISIONAL's named buckets repeated, byte for byte
        m.released_buckets.clone_from(&r.released_buckets);
        m.released_buckets_truncated = r.released_buckets_truncated;
        m.late_published = sat(counts.late_published);
        m.superseded = sat(counts.superseded);
        m.dropped = sat(counts.dropped);
        m.held_unresolved = sat(counts.held_unresolved);
    }
    encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            "S6.23 M6b-2: the FINAL top.membership.changed record was refused by its codec; no rejoin"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

/// S6.23 M9-2: what the declare's caller (storage's SCC handler) mints and knows for its DECLARED record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareAuditIds {
    /// The SEAM-18 `event_id` (`ids::mint::<Storage, AuditEventKind>`).
    pub event_id: AuditEventId,
    /// `occurred_unix_ns`, at least 1 (advisory; the order is the stream's seq).
    pub occurred_ns: i64,
    /// The source: this storage node.
    pub node: [u8; 16],
    /// This storage process's audit boot epoch (the S1 spool's boot, at least 1).
    pub boot_epoch: u32,
    /// The dispatch's SEAM-02 `RequestId`.
    pub request_id: [u8; 16],
    /// The dispatch's `actor_key_digest` (SEAM-18 `idempotency_digest`), copied verbatim; `None` leaves it unset.
    pub idempotency_digest: Option<[u8; 32]>,
}

/// S6.23 M9-2 (M9-2b: drain and remove too): the encoded `top.membership.changed` record of `actor`'s management
/// operation on `member` (nv-stx3's R20 and R28; the XO's codes 113, 114, 115): infrastructure T2 at system scope,
/// partition 0; source live `storage` on this node; actor the system principal; target the node; `action` (113
/// `membership.declare`, 114 `membership.drain`, 115 `membership.remove`); details the member and the record's cluster
/// epoch after the operation, `status` (DECLARED, DRAINING, REMOVED), no release field and no count. Written once per
/// committed operation under a new key, a no-op included (the INV-MGT-12 `audit_ref` of the answer).
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): no change without its record.
pub fn admin_event(
    status: proto::TopMembershipStatus,
    action: u32,
    member: &[u8; 16],
    actor: &[u8; 16],
    cluster_epoch: u64,
    ids: &DeclareAuditIds,
) -> Result<Vec<u8>, MdError> {
    let ev = AuditEvent {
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
                node_id: ids.node.to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: u64::from(ids.boot_epoch),
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: actor.to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(system_scope()),
            resource_kind: "node".into(),
            resource_id: member.to_vec(),
        }),
        action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        request_id: ids.request_id.to_vec(),
        idempotency_digest: ids.idempotency_digest.map_or_else(Vec::new, |d| d.to_vec()),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(AuditDetails {
            details: Some(Details::TopMembershipChanged(proto::TopMembershipChanged {
                member: member.to_vec(),
                cluster_epoch,
                status: status as i32,
                ..Default::default()
            })),
        }),
        ..Default::default()
    };
    encode(&ev).map_err(|e| {
        tracing::error!(
            err.reason = e.reason(),
            action,
            "S6.23 M9-2: the management top.membership.changed record was refused by its codec; nothing is changed"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })
}

#[cfg(test)]
#[path = "membership_audit_tests.rs"]
mod tests;
