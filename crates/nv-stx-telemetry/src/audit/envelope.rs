//! The `nvstx.audit.v1` envelope codec (SEAM-18 §3.5, 0.10; INV-TEL-54; CT-TEL-60).
//!
//! [`encode`] refuses an event the contract does not allow and writes the deterministic prost encoding. [`decode`]
//! refuses bytes that are not a valid event and keeps the exact input bytes beside the decoded fields
//! ([`DecodedAuditEvent::bytes`]): those bytes are the event wherever it is stored, sealed, exported or forwarded,
//! and no path re-encodes a decoded event (prost drops unknown fields, so a re-encoding could silently lose them).
//!
//! Checks run in a fixed order, so one defect always gives one reason: the 12 KiB event bound, the 6 KiB `details`
//! bound, the protobuf wire form, then the fields in number order, then the `details` member.

use core::fmt;
use core::ops::Range;

use prost::Message as _;

use super::kinds::{self, KindName, KindRow};
use super::proto::{
    self, AuditDetails, AuditEvent, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};

/// The only `schema_version` (field 1).
pub const SCHEMA_VERSION: u32 = 1;
/// Largest encoded event (§3.5).
pub const MAX_EVENT_BYTES: usize = 12 * 1024;
/// Largest encoded `details` value (field 23's content, §3.5).
pub const MAX_DETAILS_BYTES: usize = 6 * 1024;
/// Largest encoded `diff` (field 17).
pub const MAX_DIFF_BYTES: usize = 4 * 1024;
/// Largest encoded `effective_permissions` (field 18).
pub const MAX_PERMISSIONS_BYTES: usize = 1024;
/// Largest `reason` (field 22).
pub const MAX_REASON_BYTES: usize = 512;

/// Why an event was refused. [`AuditCodecError::reason`] is the stable name the golden vectors use.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditCodecError {
    /// The encoded event exceeds [`MAX_EVENT_BYTES`].
    EventTooLarge {
        /// Its length.
        len: usize,
    },
    /// The `details` value exceeds [`MAX_DETAILS_BYTES`].
    DetailsTooLarge {
        /// Its length.
        len: usize,
    },
    /// Not a protobuf message of this schema.
    Malformed,
    /// `schema_version` is not [`SCHEMA_VERSION`].
    SchemaVersion(u32),
    /// A required field is absent, or 0 where 0 is invalid.
    Missing(&'static str),
    /// A field holds a value outside its contract.
    Invalid(&'static str),
    /// The `details` member is not numbered by the event's kind code, or `details` holds no single member.
    DetailsMismatch {
        /// Field 3.
        kind_code: u32,
        /// The member's field number, if there is exactly one.
        member: Option<u32>,
    },
    /// `outcome` is none of the five §3.5 values.
    Outcome,
    /// `mode` is neither `production` nor `development{epoch, signature_policy}`.
    Mode,
}

impl AuditCodecError {
    /// The stable reason name: `EventTooLarge`, `DetailsTooLarge`, `Malformed`, `SchemaVersion`, `Missing(<field>)`,
    /// `Invalid(<field>)`, `DetailsMismatch`, `Outcome` or `Mode`.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::EventTooLarge { .. } => "EventTooLarge".into(),
            Self::DetailsTooLarge { .. } => "DetailsTooLarge".into(),
            Self::Malformed => "Malformed".into(),
            Self::SchemaVersion(_) => "SchemaVersion".into(),
            Self::Missing(f) => format!("Missing({f})"),
            Self::Invalid(f) => format!("Invalid({f})"),
            Self::DetailsMismatch { .. } => "DetailsMismatch".into(),
            Self::Outcome => "Outcome".into(),
            Self::Mode => "Mode".into(),
        }
    }
}

impl fmt::Display for AuditCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EventTooLarge { len } => {
                write!(f, "audit event of {len} bytes exceeds {MAX_EVENT_BYTES}")
            }
            Self::DetailsTooLarge { len } => {
                write!(f, "audit details of {len} bytes exceed {MAX_DETAILS_BYTES}")
            }
            Self::SchemaVersion(v) => write!(f, "audit schema_version {v} is not supported"),
            Self::DetailsMismatch { kind_code, member } => write!(
                f,
                "audit details member {member:?} does not match kind {}",
                KindName(*kind_code)
            ),
            other => write!(f, "audit event refused: {}", other.reason()),
        }
    }
}

impl std::error::Error for AuditCodecError {}

/// A decoded event: the exact bytes and the fields read from them.
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedAuditEvent {
    bytes: Vec<u8>,
    event: AuditEvent,
}

impl DecodedAuditEvent {
    /// The exact input bytes: what is stored, sealed, exported and forwarded (never a re-encoding).
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The fields this build understands.
    #[must_use]
    pub fn event(&self) -> &AuditEvent {
        &self.event
    }

    /// The kind as rendered: the registry name, or `unknown(<code>)`.
    #[must_use]
    pub fn kind(&self) -> KindName {
        KindName(self.event.kind_code)
    }

    /// The registry row, when this build knows the kind.
    #[must_use]
    pub fn kind_row(&self) -> Option<&'static KindRow> {
        kinds::lookup(self.event.kind_code)
    }

    /// The exact bytes, consuming the value.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Encodes a new event, refusing one the contract does not allow.
///
/// # Errors
/// The first [`AuditCodecError`] in the module's check order.
pub fn encode(ev: &AuditEvent) -> Result<Vec<u8>, AuditCodecError> {
    // SEAM-18 INV-TEL-54: an encoded event is at most 12 KiB and its details at most 6 KiB (§3.5).
    let len = ev.encoded_len();
    if len > MAX_EVENT_BYTES {
        return Err(AuditCodecError::EventTooLarge { len });
    }
    let details_len = ev.details.as_ref().map_or(0, AuditDetails::encoded_len);
    if details_len > MAX_DETAILS_BYTES {
        return Err(AuditCodecError::DetailsTooLarge { len: details_len });
    }
    validate(ev)?;
    let member = ev
        .details
        .as_ref()
        .map(|d| d.details.as_ref().map(member_number));
    check_details(ev, member)?;
    Ok(ev.encode_to_vec())
}

/// Decodes and checks one event, keeping its exact bytes.
///
/// # Errors
/// The first [`AuditCodecError`] in the module's check order.
pub fn decode(bytes: &[u8]) -> Result<DecodedAuditEvent, AuditCodecError> {
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(AuditCodecError::EventTooLarge { len: bytes.len() });
    }
    let top = fields(bytes).ok_or(AuditCodecError::Malformed)?;
    let mut details_raw: Option<&[u8]> = None;
    for (number, wire, range) in top {
        if number == 23 {
            if details_raw.is_some() || wire != 2 {
                return Err(AuditCodecError::Malformed);
            }
            details_raw = Some(bytes.get(range).ok_or(AuditCodecError::Malformed)?);
        }
    }
    if let Some(d) = details_raw
        && d.len() > MAX_DETAILS_BYTES
    {
        return Err(AuditCodecError::DetailsTooLarge { len: d.len() });
    }
    let event = AuditEvent::decode(bytes).map_err(|_| AuditCodecError::Malformed)?;
    validate(&event)?;
    // The member number is read from the bytes, so a member this build does not define is still checked (§3.5).
    let member = match details_raw {
        None => None,
        Some(d) => {
            let inner = fields(d).ok_or(AuditCodecError::Malformed)?;
            Some(match inner.as_slice() {
                [(n, 2, _)] => Some(*n),
                _ => None,
            })
        }
    };
    check_details(&event, member)?;
    Ok(DecodedAuditEvent {
        bytes: bytes.to_vec(),
        event,
    })
}

/// The field number of a `details` member this build defines.
fn member_number(d: &Details) -> u32 {
    match d {
        Details::MgtClaimRenewed(_) => kinds::MGT_CLAIM_RENEWED,
        Details::MgtLocalOnlyRefused(_) => kinds::MGT_LOCAL_ONLY_REFUSED,
        Details::TelAuditReserveTierChanged(_) => kinds::TEL_AUDIT_RESERVE_TIER_CHANGED,
    }
}

/// `member`: `None` = no `details`; `Some(None)` = `details` without exactly one member; `Some(Some(n))` = member `n`.
fn check_details(ev: &AuditEvent, member: Option<Option<u32>>) -> Result<(), AuditCodecError> {
    let kind_code = ev.kind_code;
    match member {
        None => {
            if kinds::lookup(kind_code).is_some_and(KindRow::details_in_envelope) {
                return Err(AuditCodecError::Missing("details"));
            }
            Ok(())
        }
        Some(m) => {
            // SEAM-18 INV-TEL-54: the details member is numbered by the kind code, so a renderer can never pair
            // one kind's payload with another kind.
            if m != Some(kind_code) {
                return Err(AuditCodecError::DetailsMismatch {
                    kind_code,
                    member: m,
                });
            }
            match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(d) => validate_details(d),
                // a member this build does not define: kept as bytes, unless the registry says it is ours
                None if kinds::lookup(kind_code).is_some_and(KindRow::details_in_envelope) => {
                    Err(AuditCodecError::Malformed)
                }
                None => Ok(()),
            }
        }
    }
}

/// `(field number, wire type, value range)` of every field of one message level, or `None` if the bytes are not
/// a well-formed protobuf level (groups are not used by this schema and are refused).
fn fields(b: &[u8]) -> Option<Vec<(u32, u8, Range<usize>)>> {
    let mut out = vec![];
    let mut i = 0usize;
    while i < b.len() {
        let key = varint(b, &mut i)?;
        let number = u32::try_from(key >> 3).ok()?;
        let wire = u8::try_from(key & 7).ok()?;
        if number == 0 {
            return None;
        }
        let start;
        match wire {
            0 => {
                start = i;
                varint(b, &mut i)?;
            }
            1 | 5 => {
                start = i;
                i = i.checked_add(if wire == 1 { 8 } else { 4 })?;
            }
            2 => {
                let len = usize::try_from(varint(b, &mut i)?).ok()?;
                start = i;
                i = i.checked_add(len)?;
            }
            _ => return None,
        }
        if i > b.len() {
            return None;
        }
        out.push((number, wire, start..i));
    }
    Some(out)
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0u32..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i = i.checked_add(1)?;
        v |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn id16(b: &[u8]) -> bool {
    b.len() == 16 && b.iter().any(|x| *x != 0)
}

fn opt_len(b: &[u8], n: usize) -> bool {
    b.is_empty() || b.len() == n
}

fn scope_ok(s: Option<&TelemetryScope>, path: &'static str) -> Result<(), AuditCodecError> {
    let s = s.ok_or(AuditCodecError::Missing(path))?;
    let (node, tenant, ns) = (
        !s.node_id.is_empty(),
        !s.tenant_id.is_empty(),
        !s.namespace_id.is_empty(),
    );
    let shape = match proto::ScopeKind::try_from(s.kind) {
        Ok(proto::ScopeKind::System) => !node && !tenant && !ns,
        Ok(proto::ScopeKind::Node) => id16(&s.node_id) && !tenant && !ns,
        Ok(proto::ScopeKind::Tenant) => !node && id16(&s.tenant_id) && !ns,
        Ok(proto::ScopeKind::Namespace) => !node && id16(&s.tenant_id) && id16(&s.namespace_id),
        _ => false,
    };
    if shape {
        Ok(())
    } else {
        Err(AuditCodecError::Invalid(path))
    }
}

fn live_ok(l: &proto::LiveSource, path: &'static str) -> Result<(), AuditCodecError> {
    if !id16(&l.node_id) || l.service.is_empty() || l.service.len() > 32 {
        return Err(AuditCodecError::Invalid(path));
    }
    Ok(())
}

fn ensure(ok: bool, field: &'static str) -> Result<(), AuditCodecError> {
    if ok {
        Ok(())
    } else {
        Err(AuditCodecError::Invalid(field))
    }
}

/// Every field rule except the `details` member, in field-number order.
fn validate(ev: &AuditEvent) -> Result<(), AuditCodecError> {
    use AuditCodecError::{Missing, Mode as ModeErr, Outcome as OutcomeErr, SchemaVersion};
    // SEAM-18 INV-TEL-54: proto3 elides zero, so every required scalar and enum is invalid at 0 (§3.5).
    match ev.schema_version {
        0 => return Err(Missing("schema_version")),
        SCHEMA_VERSION => {}
        v => return Err(SchemaVersion(v)),
    }
    if ev.event_id.is_empty() {
        return Err(Missing("event_id"));
    }
    ensure(id16(&ev.event_id), "event_id")?;
    if ev.kind_code == 0 {
        return Err(Missing("kind_code"));
    }
    let stream = ev.stream.as_ref().ok_or(Missing("stream"))?;
    scope_ok(stream.scope.as_ref(), "stream.scope")?;
    if stream.stream_kind == 0 {
        return Err(Missing("stream.stream_kind"));
    }
    ensure(
        proto::StreamKind::try_from(stream.stream_kind).is_ok(),
        "stream.stream_kind",
    )?;
    ensure(stream.partition.len() <= 16, "stream.partition")?;
    if ev.occurred_unix_ns == 0 {
        return Err(Missing("occurred_unix_ns"));
    }
    let clock = ev.clock.as_ref().ok_or(Missing("clock"))?;
    if clock.state == 0 {
        return Err(Missing("clock.state"));
    }
    ensure(
        proto::ClockState::try_from(clock.state).is_ok(),
        "clock.state",
    )?;
    let source = ev.source.as_ref().ok_or(Missing("source"))?;
    match source.source.as_ref() {
        Some(Source::Live(l)) => live_ok(l, "source")?,
        Some(Source::Reconciled(r)) => {
            ensure(
                matches!(
                    proto::OriginalSource::try_from(r.original_source),
                    Ok(proto::OriginalSource::Os
                        | proto::OriginalSource::Ssh
                        | proto::OriginalSource::Console)
                ),
                "source.original_source",
            )?;
            live_ok(
                r.importer.as_ref().ok_or(Missing("source.importer"))?,
                "source.importer",
            )?;
        }
        None => return Err(AuditCodecError::Invalid("source")),
    }
    let actor = ev.actor.as_ref().ok_or(Missing("actor"))?;
    match actor.actor.as_ref() {
        Some(ActorForm::Principal(p)) => {
            ensure(id16(&p.principal_id), "actor.principal_id")?;
            ensure(opt_len(&p.session_id, 16), "actor.session_id")?;
            ensure(
                p.realm.len() <= 64
                    && p.issuer.len() <= 128
                    && p.authn_method.len() <= 32
                    && p.assurance.len() <= 32,
                "actor.principal",
            )?;
        }
        Some(ActorForm::NodeRoot(n)) => {
            // node-root is uid 0 on agent.mgmt.local (SEAM-17 OD-MGT-13)
            ensure(n.uid == 0, "actor.uid")?;
            ensure(
                n.sudo_user.as_ref().is_none_or(|s| s.len() <= 32),
                "actor.sudo_user",
            )?;
        }
        Some(ActorForm::LocalPeer(p)) => ensure(p.uid != 0, "actor.uid")?,
        Some(ActorForm::System(s)) => {
            ensure(
                !s.service.is_empty() && s.service.len() <= 32,
                "actor.service",
            )?;
        }
        Some(ActorForm::Anonymous(_)) => {}
        None => return Err(AuditCodecError::Invalid("actor")),
    }
    let target = ev.target.as_ref().ok_or(Missing("target"))?;
    scope_ok(target.scope.as_ref(), "target.scope")?;
    ensure(
        target.resource_kind.len() <= 32 && target.resource_id.len() <= 16,
        "target.resource",
    )?;
    // SEAM-18 INV-TEL-54: action 0 only on a kind whose registry row allows a pre-parse denial, and only denied
    if ev.action == 0 {
        let pre_parse_denial = kinds::lookup(ev.kind_code)
            .is_some_and(|k| k.action_zero_pre_parse_denial)
            && matches!(
                ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()),
                Some(Outcome::Denied(_))
            );
        if !pre_parse_denial {
            return Err(Missing("action"));
        }
    }
    let outcome = ev.outcome.as_ref().ok_or(Missing("outcome"))?;
    match outcome.outcome.as_ref() {
        Some(Outcome::Succeeded(_) | Outcome::Ambiguous(_) | Outcome::Interrupted(_)) => {}
        // a registered code name (AUZ_*, S3_*, NET_*, MGT_*, ...), never free text
        Some(Outcome::Denied(d)) => ensure(error_code_ok(&d.reason), "outcome.reason")?,
        Some(Outcome::Failed(f)) => ensure(error_code_ok(&f.error_code), "outcome.error_code")?,
        // SEAM-18 INV-TEL-54: exactly the five §3.5 outcomes; `accepted_async` is not one (SEAM-17 §3.23)
        None => return Err(OutcomeErr),
    }
    ensure(opt_len(&ev.request_id, 16), "request_id")?;
    ensure(opt_len(&ev.trace_id, 16), "trace_id")?;
    ensure(opt_len(&ev.operation_id, 16), "operation_id")?;
    ensure(opt_len(&ev.idempotency_digest, 32), "idempotency_digest")?;
    ensure(
        ev.diff
            .as_ref()
            .is_none_or(|d| d.encoded_len() <= MAX_DIFF_BYTES),
        "diff",
    )?;
    ensure(
        ev.effective_permissions
            .as_ref()
            .is_none_or(|p| p.encoded_len() <= MAX_PERMISSIONS_BYTES),
        "effective_permissions",
    )?;
    ensure(
        proto::ClaimClass::try_from(ev.claim_class).is_ok(),
        "claim_class",
    )?;
    if let Some(x) = ev.extension.as_ref() {
        ensure(
            opt_len(&x.package_digest, 32)
                && opt_len(&x.provider_digest, 32)
                && opt_len(&x.lease_or_job_id, 16),
            "extension",
        )?;
    }
    let mode = ev.mode.as_ref().ok_or(Missing("mode"))?;
    match mode.mode.as_ref() {
        Some(Mode::Production(_)) => {}
        Some(Mode::Development(d)) => {
            // SEAM-18 INV-TEL-54: development{epoch, signature_policy: enforced|bypassed} only (§3.5 field 21)
            if !matches!(
                proto::SignaturePolicy::try_from(d.signature_policy),
                Ok(proto::SignaturePolicy::Enforced | proto::SignaturePolicy::Bypassed)
            ) {
                return Err(ModeErr);
            }
            ensure(d.epoch >= 1, "mode.epoch")?;
        }
        None => return Err(ModeErr),
    }
    ensure(ev.reason.len() <= MAX_REASON_BYTES, "reason")?;
    Ok(())
}

/// A SEAM-20 code name: 1-64 bytes of `[A-Z][A-Z0-9_]*`.
fn error_code_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

fn common_ok(c: Option<&proto::MgtCommon>) -> Result<(), AuditCodecError> {
    let c = c.ok_or(AuditCodecError::Missing("details.common"))?;
    ensure(
        !matches!(
            proto::MgtOrigin::try_from(c.origin),
            Err(_) | Ok(proto::MgtOrigin::Unspecified)
        ),
        "details.common.origin",
    )?;
    ensure(
        !c.operation_name.is_empty() && c.operation_name.len() <= 64,
        "details.common.operation_name",
    )
}

fn validate_details(d: &Details) -> Result<(), AuditCodecError> {
    match d {
        Details::MgtClaimRenewed(m) => {
            common_ok(m.common.as_ref())?;
            ensure(id16(&m.claim_id), "details.claim_id")?;
            ensure(m.secret_generation >= 1, "details.secret_generation")
        }
        Details::MgtLocalOnlyRefused(m) => {
            common_ok(m.common.as_ref())?;
            ensure(!m.route.is_empty() && m.route.len() <= 128, "details.route")?;
            ensure(
                !matches!(
                    proto::LocalOnlyTransport::try_from(m.transport),
                    Err(_) | Ok(proto::LocalOnlyTransport::Unspecified)
                ),
                "details.transport",
            )
        }
        Details::TelAuditReserveTierChanged(t) => {
            let tier = |v: i32| {
                !matches!(
                    proto::ReserveTier::try_from(v),
                    Err(_) | Ok(proto::ReserveTier::Unspecified)
                )
            };
            ensure(
                tier(t.from_tier) && tier(t.to_tier) && t.from_tier != t.to_tier,
                "details.tier",
            )?;
            ensure(
                !matches!(
                    proto::AuditReserve::try_from(t.reserve),
                    Err(_) | Ok(proto::AuditReserve::Unspecified)
                ),
                "details.reserve",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]
    use super::*;

    fn base() -> AuditEvent {
        let scope = TelemetryScope {
            kind: proto::ScopeKind::Node as i32,
            node_id: vec![7; 16],
            ..Default::default()
        };
        AuditEvent {
            schema_version: 1,
            event_id: vec![1; 16],
            kind_code: kinds::MGT_CLAIM_RENEWED,
            stream: Some(proto::AuditStreamRef {
                scope: Some(scope.clone()),
                stream_kind: proto::StreamKind::J1 as i32,
                partition: vec![],
            }),
            occurred_unix_ns: 1,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: vec![7; 16],
                    service: "agent".into(),
                    boot_epoch: 1,
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::NodeRoot(proto::NodeRootActor::default())),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(scope),
                ..Default::default()
            }),
            action: 1,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(AuditDetails {
                details: Some(Details::MgtClaimRenewed(proto::MgtClaimRenewed {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::LocalSocket as i32,
                        operation_name: "node.claim_info".into(),
                        route_registry_version: 1,
                        accepted_async: false,
                    }),
                    claim_id: vec![9; 16],
                    secret_generation: 2,
                })),
            }),
            ..Default::default()
        }
    }

    /// CT-TEL-60 PRESERVE: a valid event round-trips, keeping its exact bytes.
    #[test]
    fn ct_tel_60_round_trip_keeps_bytes() {
        let bytes = encode(&base()).unwrap();
        let d = decode(&bytes).unwrap();
        assert_eq!(d.bytes(), bytes.as_slice());
        assert_eq!(d.event(), &base());
        assert_eq!(d.kind().to_string(), "mgt.claim.renewed");
    }

    /// CT-TEL-60 DENY/PRESERVE: the encoder refuses an event over 12 KiB, and details over 6 KiB, before any other
    /// rule; the same fields at their bound are written.
    #[test]
    fn ct_tel_60_encoder_size_bounds() {
        let mut ev = base();
        ev.reason = "r".repeat(13 * 1024);
        assert!(matches!(
            encode(&ev),
            Err(AuditCodecError::EventTooLarge { .. })
        ));
        ev.reason = "r".repeat(MAX_REASON_BYTES);
        assert!(encode(&ev).is_ok());
        let mut ev = base();
        ev.kind_code = kinds::MGT_LOCAL_ONLY_REFUSED;
        let refused = |route: String| proto::MgtLocalOnlyRefused {
            common: Some(proto::MgtCommon {
                origin: proto::MgtOrigin::LocalSocket as i32,
                operation_name: "node.claim".into(),
                route_registry_version: 1,
                accepted_async: false,
            }),
            route,
            transport: proto::LocalOnlyTransport::LocalSocket as i32,
            suppressed: 0,
        };
        ev.details = Some(AuditDetails {
            details: Some(Details::MgtLocalOnlyRefused(refused("/".repeat(6200)))),
        });
        assert!(matches!(
            encode(&ev),
            Err(AuditCodecError::DetailsTooLarge { .. })
        ));
        ev.details = Some(AuditDetails {
            details: Some(Details::MgtLocalOnlyRefused(refused(
                "/local/v1/node/claim".into(),
            ))),
        });
        assert!(encode(&ev).is_ok());
    }

    /// CT-TEL-60 DENY: the encoder refuses a details member that is not the kind's, and a missing one.
    #[test]
    fn ct_tel_60_encoder_details_member() {
        let mut ev = base();
        ev.kind_code = kinds::TEL_AUDIT_RESERVE_TIER_CHANGED;
        assert!(matches!(
            encode(&ev),
            Err(AuditCodecError::DetailsMismatch { .. })
        ));
        let mut ev = base();
        ev.details = None;
        assert_eq!(encode(&ev), Err(AuditCodecError::Missing("details")));
        // the owed SEAM-14 kind carries no details here, and that is accepted
        ev.kind_code = kinds::MGT_SESSION_BOOTSTRAP_CONSUMED;
        assert!(encode(&ev).is_ok());
    }

    /// CT-TEL-60 DENY/PRESERVE: action 0 is accepted only for a pre-parse `s3.access.denied`, and a denial reason is
    /// a registered code name, never free text.
    #[test]
    fn ct_tel_60_encoder_action_zero_and_denied_reason() {
        let denied = |reason: &str| proto::AuditOutcome {
            outcome: Some(Outcome::Denied(proto::Denied {
                reason: reason.into(),
            })),
        };
        let mut ev = base();
        ev.kind_code = kinds::S3_ACCESS_DENIED;
        ev.details = None;
        ev.actor = Some(proto::Actor {
            actor: Some(ActorForm::Anonymous(proto::AnonymousActor {})),
        });
        ev.action = 0;
        ev.outcome = Some(denied("AUZ_CREDENTIAL_UNKNOWN"));
        assert!(encode(&ev).is_ok(), "pre-parse denial");
        ev.outcome = Some(denied("access denied"));
        assert_eq!(encode(&ev), Err(AuditCodecError::Invalid("outcome.reason")));
        ev.outcome = Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        });
        assert_eq!(encode(&ev), Err(AuditCodecError::Missing("action")));
        ev.kind_code = kinds::S3_ACCESS_ALLOWED;
        assert_eq!(encode(&ev), Err(AuditCodecError::Missing("action")));
        ev.action = 21;
        assert!(
            encode(&ev).is_ok(),
            "the same allowed event with its operation code"
        );
    }

    /// The raw field walker refuses a truncated level and a group.
    #[test]
    fn walker_refuses_truncation() {
        assert!(fields(&[0x0a, 0x05, 1, 2]).is_none());
        assert!(fields(&[0x0b]).is_none());
        assert_eq!(fields(&[0x08, 0x01]).unwrap().len(), 1);
    }
}
