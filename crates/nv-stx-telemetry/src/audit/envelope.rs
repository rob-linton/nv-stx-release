//! The `nvstx.audit.v1` envelope codec (SEAM-18 §3.5, 0.10; INV-TEL-54; CT-TEL-60).
//!
//! [`encode`] refuses an event the contract does not allow and writes the deterministic prost encoding. [`decode`]
//! refuses bytes that are not a valid event and keeps the exact input bytes beside the decoded fields
//! ([`DecodedAuditEvent::bytes`]): those bytes are the event wherever it is stored, sealed, exported or forwarded,
//! and no path re-encodes a decoded event (prost drops unknown fields, so a re-encoding could silently lose them).
//!
//! Checks run in a fixed order, so one defect always gives one reason: the 12 KiB event bound, the 6 KiB `details`
//! bound, the protobuf wire form (including the singular-field walk below), then the fields in number order, then the
//! `details` member.
//!
//! Singular fields (§3.5 "Singular"): `nvstx.audit.v1` has no `repeated` field, and a compatible addition is never
//! `repeated`, so a field number that occurs twice in one message level is refused, defined or not, at every level
//! this build defines; so is a second member of one oneof. Protobuf would merge a repeated embedded message or keep
//! the last scalar, a reader that kept the first would read another event, and the reference decoder (which replaces
//! rather than merges) would disagree with prost: refusing the bytes is the only reading every decoder shares. The
//! bytes inside a field this build does not define are opaque and not walked.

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
/// Largest SSH/OS evidence body a `dev.os_action.reconciled` event names (`evidence_len`), the bound of the `0x0043`
/// `ExternalEvidence` record that holds it (S2.12, per SEAM-17 §3.18.7: "stored bounded"): a quarter of the host
/// journal's 64 KiB frame, so one item's batch stays far inside it and a 16-item import adds at most 256 KiB.
pub const MAX_EVIDENCE_BYTES: usize = 16 * 1024;
/// Largest `command` of a `dev.os_action.reconciled` event, as the development-mode text fields (SEAM-17 §3.18.2).
pub const MAX_EVIDENCE_COMMAND_BYTES: usize = 256;
/// Largest encoded `AuditRef` (0.15), the bound of SEAM-08 `AuditEvidence.persisted`.
pub const MAX_AUDIT_REF_BYTES: usize = 128;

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
    /// An encoded `AuditRef` exceeds [`MAX_AUDIT_REF_BYTES`] (0.15).
    RefTooLarge {
        /// Its length.
        len: usize,
    },
}

impl AuditCodecError {
    /// The stable reason name: `EventTooLarge`, `DetailsTooLarge`, `Malformed`, `SchemaVersion`, `Missing(<field>)`,
    /// `Invalid(<field>)`, `DetailsMismatch`, `Outcome`, `Mode` or `RefTooLarge`.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::RefTooLarge { .. } => "RefTooLarge".into(),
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
            Self::RefTooLarge { len } => {
                write!(
                    f,
                    "audit reference of {len} bytes exceeds {MAX_AUDIT_REF_BYTES}"
                )
            }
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
///
/// Its `Debug` is redacting (SEAM-18 §3.5): it shows the kind code and registry name and the lengths of the event and
/// its `details`, never the bytes or any field value, since `details` and the free-text fields carry routes, reasons,
/// realms and other operator or tenant text. ([`AuditEvent`]'s derived `Debug` prints every field: do not log it.)
#[derive(Clone, PartialEq)]
pub struct DecodedAuditEvent {
    bytes: Vec<u8>,
    event: AuditEvent,
    /// Length of field 23's content in [`Self::bytes`], when present.
    details_len: Option<usize>,
}

// SEAM-18 INV-TEL-09: an audit event's content (namespace-private where it concerns a namespace) never reaches a
// diagnostic log through Debug: no bytes and no field value, only the kind and lengths.
impl fmt::Debug for DecodedAuditEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedAuditEvent")
            .field("kind", &format_args!("{}", self.kind()))
            .field("kind_code", &format_args!("{:#010x}", self.event.kind_code))
            .field("len", &self.bytes.len())
            .field("details_len", &self.details_len)
            .finish_non_exhaustive()
    }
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
    singular(bytes, &EVENT)?;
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
        details_len: details_raw.map(<[u8]>::len),
    })
}

/// One message level of `audit-event.v1.proto`, for the singular-field walk: its message-typed fields (walked in turn)
/// and whether those fields are the members of one oneof (at most one may occur).
struct Shape {
    oneof: bool,
    subs: &'static [(u32, &'static Shape)],
}

/// A message whose fields are all scalars, enums or empty messages.
const LEAF: Shape = Shape {
    oneof: false,
    subs: &[],
};
const SCOPE: Shape = LEAF;
const LIVE: Shape = LEAF;
/// `AuditStreamRef` and `AuditTarget`: field 1 is a `TelemetryScope`.
const WITH_SCOPE: Shape = Shape {
    oneof: false,
    subs: &[(1, &SCOPE)],
};
const SOURCE: Shape = Shape {
    oneof: true,
    subs: &[(1, &LIVE), (2, &RECONCILED)],
};
const RECONCILED: Shape = Shape {
    oneof: false,
    subs: &[(3, &LIVE)],
};
/// `Actor` (5 members), `AuditOutcome` (5) and `ModeStamp` (2): oneofs of messages without message fields.
const ONEOF_OF_LEAVES_5: Shape = Shape {
    oneof: true,
    subs: &[(1, &LEAF), (2, &LEAF), (3, &LEAF), (4, &LEAF), (5, &LEAF)],
};
const ONEOF_OF_LEAVES_2: Shape = Shape {
    oneof: true,
    subs: &[(1, &LEAF), (2, &LEAF)],
};
/// `MgtClaimRenewed`, `MgtLocalOnlyRefused` and `MgtLoginRefused`: field 1 is `MgtCommon`.
const MGT_MEMBER: Shape = Shape {
    oneof: false,
    subs: &[(1, &LEAF)],
};
const DETAILS: Shape = Shape {
    oneof: true,
    subs: &[
        (kinds::AUZ_SYSTEM_READ_ALLOWED, &MGT_MEMBER),
        (kinds::AUZ_SYSTEM_READ_DENIED, &MGT_MEMBER),
        (kinds::AUZ_PRINCIPAL_CREATED, &MGT_MEMBER),
        (kinds::AUZ_S3_CREDENTIAL_CREATED, &MGT_MEMBER),
        (kinds::AUZ_S3_CREDENTIAL_REVOKED, &MGT_MEMBER),
        (kinds::AUZ_DESTINATION_GRANT_CLAIMED, &LEAF),
        (kinds::IO_OBJECT_PUBLISHED, &LEAF),
        (kinds::IO_REPLAY_RECORD_QUARANTINED, &LEAF),
        (kinds::IO_PUBLICATION_SUPERSEDED, &LEAF),
        (kinds::IO_OBJECT_WITHDRAWN, &LEAF),
        (kinds::LK_WRITER_LOCK_BROKEN, &LEAF),
        (kinds::LK_TIME_POLICY_UPDATED, &LEAF),
        (kinds::TOP_MEMBERSHIP_CHANGED, &LEAF),
        (kinds::EXT_INSTALLATION_ACTIVATING, &LEAF),
        (kinds::EXT_INSTALLATION_ACTIVATED, &LEAF),
        (kinds::EXT_INSTALLATION_FAILED, &LEAF),
        (kinds::EXT_INSTALLATION_DISABLED, &LEAF),
        (kinds::EXT_INSTALLATION_ENABLED, &LEAF),
        (kinds::EXT_PACKAGE_STAGED_REMOVED, &LEAF),
        (kinds::EXT_INSTALLATION_REMOVED, &LEAF),
        (kinds::EXT_INSTALLATION_REVOKED, &LEAF),
        (kinds::EXT_BINDING_CREATED, &LEAF),
        (kinds::EXT_TENANT_INSTALLATION_CREATED, &LEAF),
        (kinds::EXT_BINDING_ENABLED, &LEAF),
        (kinds::EXT_BINDING_DISABLED, &LEAF),
        (kinds::EXT_BINDING_CONFIG_UPDATED, &LEAF),
        (kinds::EXT_INSTALLATION_INSTALLED, &LEAF),
        (kinds::EXT_JOB_REQUESTED_MINTED, &LEAF),
        (kinds::EXT_JOB_FINISHED, &LEAF),
        (kinds::EXT_HOOK_DENIED, &LEAF),
        (kinds::EXT_JOB_REPLAYED, &LEAF),
        (kinds::EXT_TENANT_INSTALLATION_ENABLED, &LEAF),
        (kinds::EXT_TENANT_INSTALLATION_DISABLED, &LEAF),
        (kinds::EXT_INSTALLATION_CONFIGURED, &LEAF),
        (kinds::DEP_UPGRADE_PLANNED, &MGT_MEMBER),
        (kinds::DEP_UPGRADE_STARTED, &MGT_MEMBER),
        (kinds::DEP_UPGRADE_SETTLED, &MGT_MEMBER),
        (kinds::DEP_STORAGE_WEBHOOK_FILE_INSTALLED, &MGT_MEMBER),
        (kinds::DEP_STORAGE_RELAUNCHED, &MGT_MEMBER),
        (kinds::DEV_OS_ACTION_RECONCILED, &MGT_MEMBER),
        (kinds::MGT_CLAIM_RENEWED, &MGT_MEMBER),
        (kinds::MGT_LOCAL_ONLY_REFUSED, &MGT_MEMBER),
        (kinds::MGT_SESSION_LOGIN_FAILED, &MGT_MEMBER),
        (kinds::MGT_SESSION_LOGIN_THROTTLED, &MGT_MEMBER),
        (kinds::MGT_TRUST_UPDATED, &MGT_MEMBER),
        (kinds::MGT_TRUST_REPROVISIONED, &MGT_MEMBER),
        (kinds::MGT_RECOVERY_POLICY_SET, &MGT_MEMBER),
        (kinds::MGT_ACCOUNT_CREATED, &MGT_MEMBER),
        (kinds::MGT_ACCOUNT_DISABLED, &MGT_MEMBER),
        (kinds::MGT_RECOVERY_RESUMED, &MGT_MEMBER),
        (kinds::MGT_RECOVERY_JOURNAL_REBUILT, &MGT_MEMBER),
        (kinds::MGT_NAMESPACE_SECURITY_PROFILE_UPDATED, &MGT_MEMBER),
        (kinds::BAK_POLICY_CREATED, &MGT_MEMBER),
        (kinds::BAK_DESTINATION_GRANTED, &MGT_MEMBER),
        (kinds::BAK_CHECKPOINT_ACCEPTED, &LEAF),
        (kinds::BAK_CHECKPOINT_REJECTED, &LEAF),
        (kinds::BAK_CHECKPOINT_ABANDONED, &LEAF),
        (kinds::BAK_CHECKPOINT_OPENED, &MGT_MEMBER),
        (kinds::BAK_RESTORE_CREATED, &MGT_MEMBER),
        (kinds::BAK_RESTORE_ABORTED, &MGT_MEMBER),
        (kinds::BAK_RESTORE_FAILED, &MGT_MEMBER),
        (kinds::BAK_EXPORT_STARTED, &MGT_MEMBER),
        (kinds::BAK_IMPORT_ADMITTED, &MGT_MEMBER),
        (kinds::BAK_IMPORT_REFUSED, &MGT_MEMBER),
        (kinds::BAK_RESTORE_VALIDATED, &MGT_MEMBER),
        (kinds::BAK_RESTORE_STARTED, &MGT_MEMBER),
        (kinds::BAK_RESTORE_STAGED, &LEAF),
        (kinds::BAK_RESTORE_VERIFIED, &LEAF),
        (kinds::BAK_RESTORE_STAGE_FAILED, &MGT_MEMBER),
        (kinds::MGT_NAMESPACE_LIMITS_UPDATED, &MGT_MEMBER),
        (kinds::MGT_DEV_FAULT, &MGT_MEMBER),
        (kinds::MGT_BUCKET_INTEGRITY_UPDATED, &MGT_MEMBER),
        (kinds::MGT_SYSTEM_ROLE_BINDING_CREATED, &MGT_MEMBER),
        (kinds::MGT_NAMESPACE_JOB_REQUESTED, &MGT_MEMBER),
        (kinds::MGT_BUCKET_OWNERSHIP_TRANSFERRED, &MGT_MEMBER),
        (kinds::ADM_BUDGET_GRANT_ISSUED, &LEAF),
        (kinds::MGT_SYSTEM_INGRESS_GROUP_UPDATED, &MGT_MEMBER),
        (kinds::MGT_NAMESPACE_KEY_REWRAP_STEP, &LEAF),
        (kinds::MGT_DEVMODE_TEST_CLOCK_FRONTIER_DISCARDED, &LEAF),
        (kinds::MGT_TENANT_CREATED, &MGT_MEMBER),
        (kinds::MGT_TENANT_NAMESPACE_CREATED, &MGT_MEMBER),
        (kinds::MGT_DEVMODE_TEST_CLOCK_SCRIPT_SET, &LEAF),
        (kinds::MGT_NAMESPACE_SECURITY_DOMAIN_REGISTERED, &LEAF),
        (kinds::MGT_RECOVERY_RECONCILED, &LEAF),
        (kinds::BIL_INVOICE_DRAFTED, &MGT_MEMBER),
        (kinds::BIL_INVOICE_FINALIZED, &MGT_MEMBER),
        (kinds::BIL_CREDIT_NOTE_ISSUED, &MGT_MEMBER),
        (kinds::BIL_PAYMENT_RECORDED, &MGT_MEMBER),
        (kinds::BIL_INVOICE_DISCARDED, &MGT_MEMBER),
        (kinds::BIL_ADJUSTMENT_CREATED, &MGT_MEMBER),
        (kinds::BIL_RECONCILIATION_CREATED, &MGT_MEMBER),
        (kinds::BIL_RECONCILIATION_ACCEPTED, &MGT_MEMBER),
        (kinds::CON_BINDING_REQUESTED, &LEAF),
        (kinds::CON_BINDING_ACTIVATED, &LEAF),
        (kinds::CON_BINDING_REMOVED, &LEAF),
        (kinds::CON_DELEGATION_UPDATED, &LEAF),
        (kinds::CON_DESIRED_STATE_UPDATED, &LEAF),
        (kinds::CON_DEV_SESSION_INVALIDATED, &LEAF),
        (kinds::CON_ADMIN_ROLE_CHANGED, &LEAF),
        (kinds::CON_DEVICE_GROUP_CHANGED, &LEAF),
        (kinds::CON_SOURCE_CHANGED, &LEAF),
        (kinds::CON_ENROLLMENT_REQUESTED, &LEAF),
        (kinds::CON_ENROLLMENT_APPROVED, &LEAF),
        (kinds::CON_ENROLLMENT_DENIED, &LEAF),
        (kinds::CON_ENROLLMENT_REDEEMED, &LEAF),
        (kinds::CON_DEVICE_UPDATED, &LEAF),
        (kinds::CON_JOB_CREATED, &LEAF),
        (kinds::CON_DEV_SESSION_CREATED, &LEAF),
        (kinds::CON_DEV_SESSION_OPERATION, &LEAF),
        (kinds::CON_STORE_RECOVERED, &LEAF),
        (kinds::CON_ENROLLMENT_MISMATCH, &LEAF),
        (kinds::CON_ENROLLMENT_EXPIRED, &LEAF),
        (kinds::CON_DEV_SESSION_FAULT, &LEAF),
        (kinds::CON_ENROLLMENT_KEY_CONFLICT, &LEAF),
        (kinds::TEL_AUDIT_RESERVE_TIER_CHANGED, &LEAF),
        (kinds::TEL_AUDIT_REFUSAL_CEILING_REACHED, &LEAF),
        (kinds::TEL_OBSERVABILITY_CONFIG_CHANGED, &MGT_MEMBER),
        (kinds::TEL_CAPTURE_CREATED, &MGT_MEMBER),
        (kinds::TEL_PROFILE_CREATED, &MGT_MEMBER),
        (kinds::RPC_REQUEST_REJECTED, &LEAF),
        (kinds::KMS_UNSEAL_SHARE_SUBMITTED, &MGT_MEMBER),
    ],
};
/// `AuditEvent`: 4 stream, 6 clock, 7 source, 8 actor, 9 target, 11 outcome, 16-18 and 20 stubs, 21 mode, 23 details.
const EVENT: Shape = Shape {
    oneof: false,
    subs: &[
        (4, &WITH_SCOPE),
        (6, &LEAF),
        (7, &SOURCE),
        (8, &ONEOF_OF_LEAVES_5),
        (9, &WITH_SCOPE),
        (11, &ONEOF_OF_LEAVES_5),
        (16, &LEAF),
        (17, &LEAF),
        (18, &LEAF),
        (20, &LEAF),
        (21, &ONEOF_OF_LEAVES_2),
        (23, &DETAILS),
    ],
};

/// Refuses a field number that occurs twice in one level, or a second member of a oneof, at `b` and below.
fn singular(b: &[u8], shape: &Shape) -> Result<(), AuditCodecError> {
    let level = fields(b).ok_or(AuditCodecError::Malformed)?;
    let mut numbers: Vec<u32> = level.iter().map(|(n, _, _)| *n).collect();
    numbers.sort_unstable();
    // SEAM-18 INV-TEL-54: one occurrence of every field per level, defined or not (§3.5 "Singular")
    if numbers.windows(2).any(|w| w.first() == w.get(1)) {
        return Err(AuditCodecError::Malformed);
    }
    let mut members = 0usize;
    for (number, wire, range) in level {
        let Some((_, sub)) = shape.subs.iter().find(|(n, _)| *n == number) else {
            continue;
        };
        if shape.oneof {
            members = members.saturating_add(1);
            if members > 1 {
                return Err(AuditCodecError::Malformed);
            }
        }
        // a message field on another wire type is refused by the decoder that follows
        if wire == 2 {
            singular(b.get(range).ok_or(AuditCodecError::Malformed)?, sub)?;
        }
    }
    Ok(())
}

/// The field number of a `details` member this build defines.
fn member_number(d: &Details) -> u32 {
    match d {
        Details::AuzPrincipalCreated(_) => kinds::AUZ_PRINCIPAL_CREATED,
        Details::AuzS3CredentialCreated(_) => kinds::AUZ_S3_CREDENTIAL_CREATED,
        Details::AuzS3CredentialRevoked(_) => kinds::AUZ_S3_CREDENTIAL_REVOKED,
        Details::AuzDestinationGrantClaimed(_) => kinds::AUZ_DESTINATION_GRANT_CLAIMED,
        Details::IoObjectPublished(_) => kinds::IO_OBJECT_PUBLISHED,
        Details::IoReplayRecordQuarantined(_) => kinds::IO_REPLAY_RECORD_QUARANTINED,
        Details::IoPublicationSuperseded(_) => kinds::IO_PUBLICATION_SUPERSEDED,
        Details::IoObjectWithdrawn(_) => kinds::IO_OBJECT_WITHDRAWN,
        Details::LkWriterLockBroken(_) => kinds::LK_WRITER_LOCK_BROKEN,
        Details::LkTimePolicyUpdated(_) => kinds::LK_TIME_POLICY_UPDATED,
        Details::TopMembershipChanged(_) => kinds::TOP_MEMBERSHIP_CHANGED,
        Details::ExtInstallationActivating(_) => kinds::EXT_INSTALLATION_ACTIVATING,
        Details::ExtInstallationActivated(_) => kinds::EXT_INSTALLATION_ACTIVATED,
        Details::ExtInstallationFailed(_) => kinds::EXT_INSTALLATION_FAILED,
        Details::ExtInstallationDisabled(_) => kinds::EXT_INSTALLATION_DISABLED,
        Details::ExtInstallationEnabled(_) => kinds::EXT_INSTALLATION_ENABLED,
        Details::ExtPackageStagedRemoved(_) => kinds::EXT_PACKAGE_STAGED_REMOVED,
        Details::ExtInstallationRemoved(_) => kinds::EXT_INSTALLATION_REMOVED,
        Details::ExtInstallationRevoked(_) => kinds::EXT_INSTALLATION_REVOKED,
        Details::ExtBindingCreated(_) => kinds::EXT_BINDING_CREATED,
        Details::ExtTenantInstallationCreated(_) => kinds::EXT_TENANT_INSTALLATION_CREATED,
        Details::ExtBindingEnabled(_) => kinds::EXT_BINDING_ENABLED,
        Details::ExtBindingDisabled(_) => kinds::EXT_BINDING_DISABLED,
        Details::ExtBindingConfigUpdated(_) => kinds::EXT_BINDING_CONFIG_UPDATED,
        Details::ExtInstallationInstalled(_) => kinds::EXT_INSTALLATION_INSTALLED,
        Details::ExtJobRequestedMinted(_) => kinds::EXT_JOB_REQUESTED_MINTED,
        Details::ExtJobFinished(_) => kinds::EXT_JOB_FINISHED,
        Details::ExtHookDenied(_) => kinds::EXT_HOOK_DENIED,
        Details::ExtJobReplayed(_) => kinds::EXT_JOB_REPLAYED,
        Details::ExtTenantInstallationEnabled(_) => kinds::EXT_TENANT_INSTALLATION_ENABLED,
        Details::ExtTenantInstallationDisabled(_) => kinds::EXT_TENANT_INSTALLATION_DISABLED,
        Details::ExtInstallationConfigured(_) => kinds::EXT_INSTALLATION_CONFIGURED,
        Details::DepUpgradePlanned(_) => kinds::DEP_UPGRADE_PLANNED,
        Details::DepUpgradeStarted(_) => kinds::DEP_UPGRADE_STARTED,
        Details::DepUpgradeSettled(_) => kinds::DEP_UPGRADE_SETTLED,
        Details::DepStorageWebhookFileInstalled(_) => kinds::DEP_STORAGE_WEBHOOK_FILE_INSTALLED,
        Details::DepStorageRelaunched(_) => kinds::DEP_STORAGE_RELAUNCHED,
        Details::DevOsActionReconciled(_) => kinds::DEV_OS_ACTION_RECONCILED,
        Details::MgtClaimRenewed(_) => kinds::MGT_CLAIM_RENEWED,
        Details::MgtLocalOnlyRefused(_) => kinds::MGT_LOCAL_ONLY_REFUSED,
        Details::MgtSessionLoginFailed(_) => kinds::MGT_SESSION_LOGIN_FAILED,
        Details::MgtSessionLoginThrottled(_) => kinds::MGT_SESSION_LOGIN_THROTTLED,
        Details::MgtTrustUpdated(_) => kinds::MGT_TRUST_UPDATED,
        Details::MgtTrustReprovisioned(_) => kinds::MGT_TRUST_REPROVISIONED,
        Details::MgtRecoveryPolicySet(_) => kinds::MGT_RECOVERY_POLICY_SET,
        Details::MgtAccountCreated(_) => kinds::MGT_ACCOUNT_CREATED,
        Details::MgtAccountDisabled(_) => kinds::MGT_ACCOUNT_DISABLED,
        Details::MgtRecoveryResumed(_) => kinds::MGT_RECOVERY_RESUMED,
        Details::MgtRecoveryJournalRebuilt(_) => kinds::MGT_RECOVERY_JOURNAL_REBUILT,
        Details::MgtNamespaceSecurityProfileUpdated(_) => {
            kinds::MGT_NAMESPACE_SECURITY_PROFILE_UPDATED
        }
        Details::BakPolicyCreated(_) => kinds::BAK_POLICY_CREATED,
        Details::BakDestinationGranted(_) => kinds::BAK_DESTINATION_GRANTED,
        Details::BakCheckpointAccepted(_) => kinds::BAK_CHECKPOINT_ACCEPTED,
        Details::BakCheckpointRejected(_) => kinds::BAK_CHECKPOINT_REJECTED,
        Details::BakCheckpointAbandoned(_) => kinds::BAK_CHECKPOINT_ABANDONED,
        Details::BakCheckpointOpened(_) => kinds::BAK_CHECKPOINT_OPENED,
        Details::BakRestoreCreated(_) => kinds::BAK_RESTORE_CREATED,
        Details::BakRestoreAborted(_) => kinds::BAK_RESTORE_ABORTED,
        Details::BakRestoreFailed(_) => kinds::BAK_RESTORE_FAILED,
        Details::BakExportStarted(_) => kinds::BAK_EXPORT_STARTED,
        Details::BakImportAdmitted(_) => kinds::BAK_IMPORT_ADMITTED,
        Details::BakImportRefused(_) => kinds::BAK_IMPORT_REFUSED,
        Details::BakRestoreValidated(_) => kinds::BAK_RESTORE_VALIDATED,
        Details::BakRestoreStarted(_) => kinds::BAK_RESTORE_STARTED,
        Details::BakRestoreStaged(_) => kinds::BAK_RESTORE_STAGED,
        Details::BakRestoreVerified(_) => kinds::BAK_RESTORE_VERIFIED,
        Details::BakRestoreStageFailed(_) => kinds::BAK_RESTORE_STAGE_FAILED,
        Details::MgtNamespaceLimitsUpdated(_) => kinds::MGT_NAMESPACE_LIMITS_UPDATED,
        Details::MgtDevFault(_) => kinds::MGT_DEV_FAULT,
        Details::MgtBucketIntegrityUpdated(_) => kinds::MGT_BUCKET_INTEGRITY_UPDATED,
        Details::MgtSystemRoleBindingCreated(_) => kinds::MGT_SYSTEM_ROLE_BINDING_CREATED,
        Details::MgtNamespaceJobRequested(_) => kinds::MGT_NAMESPACE_JOB_REQUESTED,
        Details::MgtBucketOwnershipTransferred(_) => kinds::MGT_BUCKET_OWNERSHIP_TRANSFERRED,
        Details::AdmBudgetGrantIssued(_) => kinds::ADM_BUDGET_GRANT_ISSUED,
        Details::AuzSystemReadAllowed(_) => kinds::AUZ_SYSTEM_READ_ALLOWED,
        Details::AuzSystemReadDenied(_) => kinds::AUZ_SYSTEM_READ_DENIED,
        Details::MgtSystemIngressGroupUpdated(_) => kinds::MGT_SYSTEM_INGRESS_GROUP_UPDATED,
        Details::MgtNamespaceKeyRewrapStep(_) => kinds::MGT_NAMESPACE_KEY_REWRAP_STEP,
        Details::MgtDevmodeTestClockFrontierDiscarded(_) => {
            kinds::MGT_DEVMODE_TEST_CLOCK_FRONTIER_DISCARDED
        }
        Details::MgtTenantCreated(_) => kinds::MGT_TENANT_CREATED,
        Details::MgtTenantNamespaceCreated(_) => kinds::MGT_TENANT_NAMESPACE_CREATED,
        Details::MgtDevmodeTestClockScriptSet(_) => kinds::MGT_DEVMODE_TEST_CLOCK_SCRIPT_SET,
        Details::MgtNamespaceSecurityDomainRegistered(_) => {
            kinds::MGT_NAMESPACE_SECURITY_DOMAIN_REGISTERED
        }
        Details::MgtRecoveryReconciled(_) => kinds::MGT_RECOVERY_RECONCILED,
        Details::BilInvoiceDrafted(_) => kinds::BIL_INVOICE_DRAFTED,
        Details::BilInvoiceFinalized(_) => kinds::BIL_INVOICE_FINALIZED,
        Details::BilCreditNoteIssued(_) => kinds::BIL_CREDIT_NOTE_ISSUED,
        Details::BilPaymentRecorded(_) => kinds::BIL_PAYMENT_RECORDED,
        Details::BilInvoiceDiscarded(_) => kinds::BIL_INVOICE_DISCARDED,
        Details::BilAdjustmentCreated(_) => kinds::BIL_ADJUSTMENT_CREATED,
        Details::BilReconciliationCreated(_) => kinds::BIL_RECONCILIATION_CREATED,
        Details::BilReconciliationAccepted(_) => kinds::BIL_RECONCILIATION_ACCEPTED,
        Details::ConBindingRequested(_) => kinds::CON_BINDING_REQUESTED,
        Details::ConBindingActivated(_) => kinds::CON_BINDING_ACTIVATED,
        Details::ConBindingRemoved(_) => kinds::CON_BINDING_REMOVED,
        Details::ConDelegationUpdated(_) => kinds::CON_DELEGATION_UPDATED,
        Details::ConDesiredStateUpdated(_) => kinds::CON_DESIRED_STATE_UPDATED,
        Details::ConDevSessionInvalidated(_) => kinds::CON_DEV_SESSION_INVALIDATED,
        Details::ConAdminRoleChanged(_) => kinds::CON_ADMIN_ROLE_CHANGED,
        Details::ConDeviceGroupChanged(_) => kinds::CON_DEVICE_GROUP_CHANGED,
        Details::ConSourceChanged(_) => kinds::CON_SOURCE_CHANGED,
        Details::ConEnrollmentRequested(_) => kinds::CON_ENROLLMENT_REQUESTED,
        Details::ConEnrollmentApproved(_) => kinds::CON_ENROLLMENT_APPROVED,
        Details::ConEnrollmentDenied(_) => kinds::CON_ENROLLMENT_DENIED,
        Details::ConEnrollmentRedeemed(_) => kinds::CON_ENROLLMENT_REDEEMED,
        Details::ConDeviceUpdated(_) => kinds::CON_DEVICE_UPDATED,
        Details::ConJobCreated(_) => kinds::CON_JOB_CREATED,
        Details::ConDevSessionCreated(_) => kinds::CON_DEV_SESSION_CREATED,
        Details::ConDevSessionOperation(_) => kinds::CON_DEV_SESSION_OPERATION,
        Details::ConStoreRecovered(_) => kinds::CON_STORE_RECOVERED,
        Details::ConEnrollmentMismatch(_) => kinds::CON_ENROLLMENT_MISMATCH,
        Details::ConEnrollmentExpired(_) => kinds::CON_ENROLLMENT_EXPIRED,
        Details::ConDevSessionFault(_) => kinds::CON_DEV_SESSION_FAULT,
        Details::ConEnrollmentKeyConflict(_) => kinds::CON_ENROLLMENT_KEY_CONFLICT,
        Details::TelAuditReserveTierChanged(_) => kinds::TEL_AUDIT_RESERVE_TIER_CHANGED,
        Details::TelAuditRefusalCeilingReached(_) => kinds::TEL_AUDIT_REFUSAL_CEILING_REACHED,
        Details::TelObservabilityConfigChanged(_) => kinds::TEL_OBSERVABILITY_CONFIG_CHANGED,
        Details::TelCaptureCreated(_) => kinds::TEL_CAPTURE_CREATED,
        Details::TelProfileCreated(_) => kinds::TEL_PROFILE_CREATED,
        Details::RpcRequestRejected(_) => kinds::RPC_REQUEST_REJECTED,
        Details::KmsUnsealShareSubmitted(_) => kinds::KMS_UNSEAL_SHARE_SUBMITTED,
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
        // SEAM-18 INV-TEL-54: a key above u32::MAX is refused here as prost refuses it, so this walk and the decoder
        // never disagree on where a level's fields are (§3.5)
        let key = u32::try_from(varint(b, &mut i)?).ok()?;
        let number = key >> 3;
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
        // SEAM-18 INV-TEL-54: the tenth byte carries bit 63 only; more would overflow u64 (prost refuses it too)
        if shift == 63 && byte > 1 {
            return None;
        }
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

/// An access key ID's text (SEAM-14 §3.8): `NX` and 18 characters of the RFC 4648 base32 alphabet (`A-Z`, `2-7`).
fn access_key_id_text(k: &str) -> bool {
    k.len() == 20
        && k.starts_with("NX")
        && k.bytes()
            .skip(2)
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
}

/// A recovery key's `key_id` text: `sha256:` and 64 lowercase hex.
fn key_id_text(k: &str) -> bool {
    k.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn opt_len(b: &[u8], n: usize) -> bool {
    b.is_empty() || b.len() == n
}

/// A SEAM-17 §3.18.6 failpoint name: 1-128 bytes, `<domain>.<step>.<point>`, each part 1-64 bytes of `[a-z0-9_]`
/// starting with a letter.
fn failpoint_name(s: &str) -> bool {
    let part = |p: &str| {
        (1..=64).contains(&p.len())
            && p.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let parts: Vec<&str> = s.split('.').collect();
    (1..=128).contains(&s.len()) && parts.len() == 3 && parts.into_iter().all(part)
}

/// The largest webhook file `dep.storage.webhook_file_installed` names (storage's trust-anchor bound, 64 KiB).
const MAX_WEBHOOK_FILE_BYTES: u64 = 64 * 1024;

/// A webhook destination name (CP-001 / S4.23 T2 (b) P1): `[a-z0-9][a-z0-9._-]{0,63}`.
fn webhook_name_ok(s: &str) -> bool {
    let first = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=64).contains(&s.len())
        && s.bytes().next().is_some_and(first)
        && s.bytes()
            .all(|b| first(b) || matches!(b, b'.' | b'_' | b'-'))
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

/// A live source: its service, and exactly one producer identity, by the event's stream (owner ruling of 8 November
/// 2026): a C1 event's producer is the console (`console_id`, no `node_id`), every other stream's a node (`node_id`,
/// no `console_id`).
fn live_ok(l: &proto::LiveSource, c1: bool, path: &'static str) -> Result<(), AuditCodecError> {
    let producer = if c1 {
        id16(&l.console_id) && l.node_id.is_empty()
    } else {
        id16(&l.node_id) && l.console_id.is_empty()
    };
    if !producer || l.service.is_empty() || l.service.len() > 32 {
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
    let c1 = stream.stream_kind == proto::StreamKind::C1 as i32;
    let source = ev.source.as_ref().ok_or(Missing("source"))?;
    match source.source.as_ref() {
        Some(Source::Live(l)) => live_ok(l, c1, "source")?,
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
                c1,
                "source.importer",
            )?;
        }
        None => return Err(AuditCodecError::Invalid("source")),
    }
    // S2.12, per SEAM-17 §3.18.7: an imported SSH/OS action is reconciled from os or ssh at its original time, never live
    if ev.kind_code == kinds::DEV_OS_ACTION_RECONCILED {
        ensure(
            matches!(
                source.source.as_ref(),
                Some(Source::Reconciled(r))
                    if r.original_unix_ns > 0
                        && matches!(
                            proto::OriginalSource::try_from(r.original_source),
                            Ok(proto::OriginalSource::Os | proto::OriginalSource::Ssh)
                        )
            ),
            "source.reconciled",
        )?;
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
    // §3.6: a registered kind is admitted only on a path of its stream classes (a kind this build does not know is
    // kept, §5)
    if let Some(row) = kinds::lookup(ev.kind_code) {
        let kind = ev
            .stream
            .as_ref()
            .and_then(|st| proto::StreamKind::try_from(st.stream_kind).ok());
        ensure(kind.is_some_and(|k| row.admits(k)), "stream.stream_kind")?;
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
        // a code name of SEAM-20 registry shape (AUZ_*, S3_*, NET_*, MGT_*, ...), never free text; whether the code is
        // registered is the producer's and the renderer's check, not the codec's
        // (SEAM-18 §3.5 "Denial reason")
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
    kind_rules(ev)
}

/// A code name of SEAM-20 registry shape: `[A-Z][A-Z0-9_]{0,63}`. Registration is not checked here.
fn error_code_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// The fields every `ext.installation.*` member shares: the hosted instance (1-64 bytes, `[a-z][a-z0-9-]*`), the
/// 32-byte `ArtifactDigest` and a generation of at least 1. `code` is checked per kind by the caller.
fn installation_change_ok(c: &proto::ExtInstallationChange) -> Result<(), AuditCodecError> {
    installation_ok(&c.instance, &c.artifact, c.generation)
}

/// The installation fields of every `ext.installation.*` member: the hosted instance, the artifact and the generation.
fn installation_ok(
    instance: &str,
    artifact: &[u8],
    generation: u64,
) -> Result<(), AuditCodecError> {
    let i = instance.as_bytes();
    ensure(
        i.len() <= 64
            && i.first().is_some_and(u8::is_ascii_lowercase)
            && i.iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-'),
        "details.instance",
    )?;
    ensure(artifact.len() == 32, "details.artifact")?;
    ensure(generation >= 1, "details.generation")
}

/// `ExtInstallationDesired` (S2.2 task 5b): the installation fields, an old revision of at least 1 and a new one
/// exactly one above it, and the desired state the kind names (`want`).
fn installation_desired_ok(
    d: &proto::ExtInstallationDesired,
    want: proto::ExtDesiredState,
) -> Result<(), AuditCodecError> {
    installation_ok(&d.instance, &d.artifact, d.generation)?;
    ensure(d.old_revision >= 1, "details.old_revision")?;
    ensure(
        d.old_revision.checked_add(1) == Some(d.new_revision),
        "details.new_revision",
    )?;
    ensure(
        proto::ExtDesiredState::try_from(d.desired_state) == Ok(want),
        "details.desired_state",
    )
}

/// `ExtPackageStagedRemoved` (S2.2 task 5c): a 32-byte digest, an origin that is not unspecified, a 16-byte initiator
/// ID that is not all-zero, the manifest name (`^[a-z0-9-]{1,64}$`) and version (5..=128 characters), and a publisher
/// key ID that is empty or `^[a-z0-9][a-z0-9._-]{0,63}$`. Any `size_bytes` is valid.
fn staged_removed_ok(r: &proto::ExtPackageStagedRemoved) -> Result<(), AuditCodecError> {
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    ensure(r.artifact_digest.len() == 32, "details.artifact_digest")?;
    ensure(
        matches!(
            proto::ExtRemovalOrigin::try_from(r.origin),
            Ok(proto::ExtRemovalOrigin::Local | proto::ExtRemovalOrigin::ConsoleChannel)
        ),
        "details.origin",
    )?;
    ensure(
        r.initiator_id.len() == 16 && r.initiator_id.iter().any(|b| *b != 0),
        "details.initiator_id",
    )?;
    let name = r.package_name.as_bytes();
    ensure(
        (1..=64).contains(&name.len()) && name.iter().all(|b| alnum(b) || *b == b'-'),
        "details.package_name",
    )?;
    ensure(
        (5..=128).contains(&r.package_version.chars().count()),
        "details.package_version",
    )?;
    let key = r.publisher_key_id.as_bytes();
    ensure(
        key.is_empty()
            || (key.len() <= 64
                && key.first().is_some_and(alnum)
                && key
                    .iter()
                    .all(|b| alnum(b) || matches!(b, b'.' | b'_' | b'-'))),
        "details.publisher_key_id",
    )
}

/// `ExtInstallationRemoved` (S2.2 task 5d-a, nv-stx6's details): a 16-byte installation ID that is not all-zero, a
/// 32-byte digest, a prior state of the `0x8032` state table (not unspecified; 6 `installed` since S2.7 3e B1, an
/// unknown code still refused) and a teardown mode (drain or cancel). Nothing else is in the member.
fn installation_removed_ok(r: &proto::ExtInstallationRemoved) -> Result<(), AuditCodecError> {
    ensure(id16(&r.installation_id), "details.installation_id")?;
    ensure(r.artifact_digest.len() == 32, "details.artifact_digest")?;
    ensure(
        matches!(
            proto::InstallStateCode::try_from(r.prior_state),
            Ok(proto::InstallStateCode::Activating
                | proto::InstallStateCode::Active
                | proto::InstallStateCode::Failed
                | proto::InstallStateCode::Removed
                | proto::InstallStateCode::Revoked
                | proto::InstallStateCode::Installed)
        ),
        "details.prior_state",
    )?;
    ensure(
        matches!(
            proto::ExtTeardownMode::try_from(r.teardown),
            Ok(proto::ExtTeardownMode::Drain | proto::ExtTeardownMode::Cancel)
        ),
        "details.teardown",
    )
}

/// `ExtJobFinished` (S3.7 task 4a): a 16-byte job ID that is not all-zero, a catalogue hook name (1-64 bytes,
/// `[a-z][a-z0-9.-]*`), an outcome that is not `Unspecified`, an outcome code that is a SEAM-20 code name for a
/// dead-letter and empty otherwise, a binding ID of 16 bytes with a generation of at least 1 or neither, and an input
/// commit and output generation each empty or 16 bytes. Nothing else (CT-TEL-12: no key, metadata or payload).
fn job_finished_ok(j: &proto::ExtJobFinished) -> Result<(), AuditCodecError> {
    ensure(id16(&j.job_id), "details.job_id")?;
    ensure(job_hook_ok(&j.hook), "details.hook")?;
    let dead = match proto::ExtJobOutcome::try_from(j.outcome) {
        Ok(proto::ExtJobOutcome::DeadLetter) => true,
        Ok(proto::ExtJobOutcome::Succeeded | proto::ExtJobOutcome::Cancelled) => false,
        _ => return Err(AuditCodecError::Invalid("details.outcome")),
    };
    ensure(
        if dead {
            error_code_ok(&j.outcome_code)
        } else {
            j.outcome_code.is_empty()
        },
        "details.outcome_code",
    )?;
    ensure(
        binding_pair_ok(&j.binding_id, j.binding_generation),
        "details.binding_id",
    )?;
    ensure(
        j.input_commit_id.is_empty() || id16(&j.input_commit_id),
        "details.input_commit_id",
    )?;
    ensure(
        j.output_generation.is_empty() || id16(&j.output_generation),
        "details.output_generation",
    )
}

/// A job's catalogue hook name: 1-64 bytes of `[a-z][a-z0-9.-]*`.
fn job_hook_ok(hook: &str) -> bool {
    let h = hook.as_bytes();
    (1..=64).contains(&h.len())
        && h.first().is_some_and(u8::is_ascii_lowercase)
        && h.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
}

/// A job's binding pair: a 16-byte binding ID with a generation of at least 1, or neither.
fn binding_pair_ok(binding_id: &[u8], generation: u64) -> bool {
    if binding_id.is_empty() {
        generation == 0
    } else {
        id16(binding_id) && generation >= 1
    }
}

/// `ExtJobReplayed` (S3.7, nv-stx3's SEAM-18 ruling R45): a 16-byte job ID that is not all-zero, a catalogue hook name,
/// a replays count of at least 1 (the count after the replay), a kept fence of at least 1 (a job whose attempts were
/// spent was claimed), a last outcome code that is a SEAM-20 code name, and a binding ID of 16 bytes with a generation
/// of at least 1 or neither. Nothing else (CT-TEL-12: no key, metadata or payload).
fn job_replayed_ok(j: &proto::ExtJobReplayed) -> Result<(), AuditCodecError> {
    ensure(id16(&j.job_id), "details.job_id")?;
    ensure(job_hook_ok(&j.hook), "details.hook")?;
    ensure(j.replays >= 1, "details.replays")?;
    ensure(j.lease_fence >= 1, "details.lease_fence")?;
    ensure(
        error_code_ok(&j.last_outcome_code),
        "details.last_outcome_code",
    )?;
    ensure(
        binding_pair_ok(&j.binding_id, j.binding_generation),
        "details.binding_id",
    )
}

/// The hooks whose refusals `ext.hook.denied` records (S3.7 task 4b): the PUT's metadata gates.
const HOOK_DENIED_HOOKS: [&str; 2] = ["put.admit", "object.pre-publish"];

/// `ExtHookDenied` (S3.7 task 4b): a hook of [`HOOK_DENIED_HOOKS`], a refusal code that is a SEAM-20 code name, and a
/// bucket ID of 16 bytes that is not all-zero, or empty exactly on an overflow record. Nothing else (CT-TEL-12: no key,
/// metadata or payload).
fn hook_denied_ok(h: &proto::ExtHookDenied) -> Result<(), AuditCodecError> {
    ensure(HOOK_DENIED_HOOKS.contains(&h.hook.as_str()), "details.hook")?;
    ensure(error_code_ok(&h.refusal_code), "details.refusal_code")?;
    ensure(
        if h.overflow {
            h.bucket_id.is_empty()
        } else {
            id16(&h.bucket_id)
        },
        "details.bucket_id",
    )
}

/// `ExtInstallationRevoked` (the revoke writer): a 16-byte installation ID that is not all-zero, a 32-byte digest, a
/// prior state of `Active` (the only revocable state), a revocation floor of at least 1 and a mode of `Drain` or
/// `Cancel`. Nothing else.
fn installation_revoked_ok(r: &proto::ExtInstallationRevoked) -> Result<(), AuditCodecError> {
    ensure(id16(&r.installation_id), "details.installation_id")?;
    ensure(r.artifact_digest.len() == 32, "details.artifact_digest")?;
    ensure(
        matches!(
            proto::InstallStateCode::try_from(r.prior_state),
            Ok(proto::InstallStateCode::Active)
        ),
        "details.prior_state",
    )?;
    ensure(r.revocation_floor >= 1, "details.revocation_floor")?;
    ensure(
        matches!(
            proto::ExtTeardownMode::try_from(r.mode),
            Ok(proto::ExtTeardownMode::Drain | proto::ExtTeardownMode::Cancel)
        ),
        "details.mode",
    )
}

/// A 32-byte digest that is not all-zero.
fn digest32(b: &[u8]) -> bool {
    b.len() == 32 && b.iter().any(|x| *x != 0)
}

/// `ExtBindingCreated` (S2.7 task 3): the binding and installation IDs (16 bytes, not all-zero), the release digest (32
/// bytes, not all-zero) and an effective state of 1 `Pending` or 2 `Active` (R22's codes). Nothing else.
fn binding_created_ok(b: &proto::ExtBindingCreated) -> Result<(), AuditCodecError> {
    ensure(id16(&b.binding_id), "details.binding_id")?;
    ensure(id16(&b.installation_id), "details.installation_id")?;
    ensure(digest32(&b.release_digest), "details.release_digest")?;
    ensure(
        matches!(b.effective_state, 1 | 2),
        "details.effective_state",
    )
}

/// `ExtBindingEnabled` and `ExtBindingDisabled` (S2.7 task 3 slice 3): the binding and installation IDs (16 bytes, not
/// all-zero), the release digest (32 bytes, not all-zero), a state before of 1..=6 (R22's codes), a state after in
/// `to` (enabled: 1 `Pending` or 2 `Active`; disabled: 3 `Draining`, 4 `Cancelling`, 5 `Suspended` (a suspended
/// binding the owner disabled keeps its host suspension, #2685 L1) or 6 `Disabled`), and both generations at least 1.
/// Nothing else.
fn binding_changed_ok(
    (binding, installation, release): (&[u8], &[u8], &[u8]),
    (from, to): (u32, u32),
    (generation, set_generation): (u64, u64),
    to_states: &[u32],
) -> Result<(), AuditCodecError> {
    ensure(id16(binding), "details.binding_id")?;
    ensure(id16(installation), "details.installation_id")?;
    ensure(digest32(release), "details.release_digest")?;
    ensure((1..=6).contains(&from), "details.from_state")?;
    ensure(to_states.contains(&to), "details.to_state")?;
    ensure(generation >= 1, "details.binding_generation")?;
    ensure(set_generation >= 1, "details.binding_set_generation")
}

/// The most paths one configuration PATCH names (SEAM-17 §3.16.6; `nv_stx_mgmt_api::pcfg::settings::MAX_CHANGES`).
const MAX_CONFIG_CHANGED_COUNT: u32 = 256;

/// `ExtBindingConfigUpdated` (S2.7 task 3 slice 4; ruling R27): the binding and installation IDs (16 bytes, not
/// all-zero), the release digest (32 bytes, not all-zero), both generations at least 1, and a changed count of at most
/// 256 (0: nothing changed). Nothing else: no value, JSON Pointer or schema text has a field.
fn binding_config_updated_ok(b: &proto::ExtBindingConfigUpdated) -> Result<(), AuditCodecError> {
    ensure(id16(&b.binding_id), "details.binding_id")?;
    ensure(id16(&b.installation_id), "details.installation_id")?;
    ensure(digest32(&b.release_digest), "details.release_digest")?;
    ensure(b.binding_generation >= 1, "details.binding_generation")?;
    ensure(
        b.binding_set_generation >= 1,
        "details.binding_set_generation",
    )?;
    ensure(
        b.changed_count <= MAX_CONFIG_CHANGED_COUNT,
        "details.changed_count",
    )
}

/// The most changed paths one `ext.installation.configured` names (nv-stx3's SEAM-18 bound).
pub const MAX_CONFIGURED_PATHS: usize = 32;
/// The longest changed path one `ext.installation.configured` names, in bytes (nv-stx3's SEAM-18 bound).
pub const MAX_CONFIGURED_PATH_BYTES: usize = 256;

/// One changed path of `ext.installation.configured`: 1..=[`MAX_CONFIGURED_PATH_BYTES`] bytes of an RFC 6901 JSON
/// Pointer naming a member (it starts with `/`; every `~` is followed by `0` or `1`) with no control character (so the
/// LF separator never occurs inside one).
fn configured_path_ok(p: &str) -> bool {
    let b = p.as_bytes();
    p.len() <= MAX_CONFIGURED_PATH_BYTES
        && b.first() == Some(&b'/')
        && !p.chars().any(char::is_control)
        && b.iter()
            .enumerate()
            .filter(|(_, c)| **c == b'~')
            .all(|(i, _)| matches!(b.get(i..).and_then(|t| t.get(1)), Some(b'0' | b'1')))
}

/// `ExtInstallationConfigured` (EX-D0-04 configure; nv-stx3's SEAM-18 bounds of 24 November 2026): the installation ID
/// (16 bytes, not all-zero), the artifact (32 bytes), a generation of at least 1, `new_revision` = `old_revision` + 1,
/// the old settings digest empty or 32 bytes (empty when `old_revision` is 0: a create has no settings before), the new
/// settings digest and the schema digest 32 bytes each, and 1..=[`MAX_CONFIGURED_PATHS`] changed paths packed with one
/// LF between them, each [`configured_path_ok`], in strictly increasing byte order (sorted, no duplicate);
/// `paths_truncated` only with exactly [`MAX_CONFIGURED_PATHS`] paths. No value has a field.
fn installation_configured_ok(c: &proto::ExtInstallationConfigured) -> Result<(), AuditCodecError> {
    ensure(id16(&c.installation_id), "details.installation_id")?;
    ensure(c.artifact.len() == 32, "details.artifact")?;
    ensure(c.generation >= 1, "details.generation")?;
    ensure(
        c.old_revision.checked_add(1) == Some(c.new_revision),
        "details.new_revision",
    )?;
    ensure(
        (c.old_settings_digest.is_empty() || c.old_settings_digest.len() == 32)
            && (c.old_revision >= 1 || c.old_settings_digest.is_empty()),
        "details.old_settings_digest",
    )?;
    ensure(
        c.new_settings_digest.len() == 32,
        "details.new_settings_digest",
    )?;
    ensure(c.schema_digest.len() == 32, "details.schema_digest")?;
    let paths: Vec<&str> = c.changed_paths.split('\n').collect();
    ensure(
        paths.len() <= MAX_CONFIGURED_PATHS
            && paths.iter().all(|p| configured_path_ok(p))
            && paths.windows(2).all(|w| w.first() < w.get(1)),
        "details.changed_paths",
    )?;
    ensure(
        !c.paths_truncated || paths.len() == MAX_CONFIGURED_PATHS,
        "details.paths_truncated",
    )
}

/// `ExtTenantInstallationCreated` (S2.7 task 3): the installation ID (16 bytes, not all-zero), the release digest (32
/// bytes, not all-zero), the schema digest (32 bytes, all-zero only for a configless release), 1..=26 allowed hook codes
/// packed one per byte, in 1..=27, strictly increasing, and a generation of at least 1.
fn tenant_installation_created_ok(
    t: &proto::ExtTenantInstallationCreated,
) -> Result<(), AuditCodecError> {
    ensure(id16(&t.installation_id), "details.installation_id")?;
    ensure(digest32(&t.release_digest), "details.release_digest")?;
    ensure(t.schema_digest.len() == 32, "details.schema_digest")?;
    ensure(
        !t.allowed_hooks.is_empty()
            && t.allowed_hooks.len() <= 26
            && t.allowed_hooks.iter().all(|h| (1..=27).contains(h))
            && t.allowed_hooks.windows(2).all(|w| w.first() < w.get(1)),
        "details.allowed_hooks",
    )?;
    ensure(t.generation >= 1, "details.generation")
}

/// `ExtTenantInstallationEnabled` and `ExtTenantInstallationDisabled` (S2.7 task 3 lend; nv-stx3's SEAM-18 answer of 19
/// November 2026): the installation and tenant IDs (16 bytes, not all-zero), the desired state before (1 `Enabled` or 2
/// `Disabled`) and after (`new`: the kind's own), the record's generation after (at least 1) and the pinned release (32
/// bytes, not all-zero). Nothing else.
fn tenant_installation_changed_ok(
    (installation, tenant, release): (&[u8], &[u8], &[u8]),
    (old, new): (u32, u32),
    generation: u64,
    want: u32,
) -> Result<(), AuditCodecError> {
    ensure(id16(installation), "details.installation_id")?;
    ensure(id16(tenant), "details.tenant_id")?;
    ensure(matches!(old, 1 | 2), "details.old_desired_state")?;
    ensure(new == want, "details.new_desired_state")?;
    ensure(generation >= 1, "details.generation")?;
    ensure(digest32(release), "details.release_digest")
}

/// `top.membership.changed` (S6.23 M6b; nv-stx3's rulings of 16 November 2026): the status is PROVISIONAL, FINAL or
/// (S6.23 M9-2) DECLARED (0 and any other value refused). PROVISIONAL and FINAL name the release in full: its cluster
/// epoch, its TSO and the releasing member, never the member itself (M6b-2: a FINAL is written only over its release's
/// PROVISIONAL, whose fields it repeats). A PROVISIONAL record carries no FINAL count. A DECLARED record (a cluster
/// administrator's declare) names the member and the record's cluster epoch only: no releasing member, TSO or count;
/// so do (S6.23 M9-2b, R28) DRAINING and REMOVED, an administrator's drain and remove. LIST_EXPIRED (q163 = B) names the
/// expiring member as `released_by` and its transaction's TSO, no count, and the only buckets any status names: the
/// expired list (or `expired_all`) with `key_range` WHOLE_BUCKET; every other status leaves those three unset.
fn membership_changed_ok(m: &proto::TopMembershipChanged) -> Result<(), AuditCodecError> {
    ensure(id16(&m.member), "details.member")?;
    let status = proto::TopMembershipStatus::try_from(m.status);
    ensure(
        matches!(
            status,
            Ok(proto::TopMembershipStatus::Provisional
                | proto::TopMembershipStatus::Final
                | proto::TopMembershipStatus::Declared
                | proto::TopMembershipStatus::Draining
                | proto::TopMembershipStatus::Removed
                | proto::TopMembershipStatus::Seeded
                | proto::TopMembershipStatus::SelfAdded
                | proto::TopMembershipStatus::ListExpired)
        ),
        "details.status",
    )?;
    let expired = status == Ok(proto::TopMembershipStatus::ListExpired);
    // SEAM-18 INV-TEL-54: (q163 = B) a bucket is named only by a LIST_EXPIRED record
    if !expired {
        ensure(m.expired_buckets.is_empty(), "details.expired_buckets")?;
        ensure(!m.expired_all, "details.expired_all")?;
        ensure(m.key_range == 0, "details.key_range")?;
    }
    // (SKEW-STALE-READ, nv-stx3's R38) SEEDED and SELF_ADDED, a product node's own seed or self-add, take DECLARED's rules
    if matches!(
        status,
        Ok(proto::TopMembershipStatus::Declared
            | proto::TopMembershipStatus::Draining
            | proto::TopMembershipStatus::Removed
            | proto::TopMembershipStatus::Seeded
            | proto::TopMembershipStatus::SelfAdded)
    ) {
        // SEAM-18 INV-TEL-54: (S6.23 M9-2; M9-2b, R28: drain and remove too) an administrator's change is no release: it
        // names the member and the record's epoch only
        ensure(m.cluster_epoch >= 1, "details.cluster_epoch")?;
        ensure(m.released_by.is_empty(), "details.released_by")?;
        ensure(m.release_tso == 0, "details.release_tso")?;
        return ensure(
            m.pending_buckets == 0
                && m.late_published == 0
                && m.dropped == 0
                && m.superseded == 0
                && m.held_unresolved == 0,
            "details.final_counts",
        );
    }
    ensure(
        id16(&m.released_by) && m.released_by != m.member,
        "details.released_by",
    )?;
    ensure(m.cluster_epoch >= 1, "details.cluster_epoch")?;
    ensure(m.release_tso >= 1, "details.release_tso")?;
    if status == Ok(proto::TopMembershipStatus::Provisional) {
        // SEAM-18 INV-TEL-54: a PROVISIONAL record carries no FINAL count
        ensure(
            m.late_published == 0 && m.dropped == 0 && m.superseded == 0 && m.held_unresolved == 0,
            "details.final_counts",
        )?;
    }
    if expired {
        // SEAM-18 INV-TEL-54: (q163 = B) no count; the buckets, or every bucket, and the whole-bucket range
        ensure(
            m.pending_buckets == 0
                && m.late_published == 0
                && m.dropped == 0
                && m.superseded == 0
                && m.held_unresolved == 0,
            "details.final_counts",
        )?;
        ensure(expired_buckets_ok(m), "details.expired_buckets")?;
        ensure(
            m.key_range == proto::TopMembershipKeyRange::WholeBucket as i32,
            "details.key_range",
        )?;
    }
    Ok(())
}

/// (q163 = B) A LIST_EXPIRED record's buckets: 16-byte non-zero `BucketId`s, strictly ascending, at most 256; empty
/// exactly when `expired_all` (every bucket).
fn expired_buckets_ok(m: &proto::TopMembershipChanged) -> bool {
    let b = &m.expired_buckets;
    if m.expired_all {
        return b.is_empty();
    }
    !b.is_empty()
        && b.len().is_multiple_of(16)
        && b.len() <= 256 * 16
        && b.chunks(16).all(id16)
        && b.chunks(16).zip(b.chunks(16).skip(1)).all(|(x, y)| x < y)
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

/// `mgt.dev.fault`'s fields after the common block: an arm or disarm names one storage fault (an arm also its lifetime
/// and hit bound, a disarm neither), a disarm-all only the count storage removed.
fn mgt_dev_fault_ok(m: &proto::MgtDevFault) -> Result<(), AuditCodecError> {
    match m.action {
        1 | 2 => {
            ensure(id16(&m.session_id), "details.session_id")?;
            ensure(m.seq >= 1, "details.seq")?;
            ensure(failpoint_name(&m.failpoint), "details.failpoint")?;
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.bucket_id), "details.bucket_id")?;
            ensure(
                (1..=1024).contains(&m.key_prefix_len),
                "details.key_prefix_len",
            )?;
            ensure(id16(&m.request_id), "details.request_id")?;
            ensure(m.removed == 0, "details.removed")?;
            if m.action == 1 {
                ensure(
                    (1..=3_600_000).contains(&m.expires_ms),
                    "details.expires_ms",
                )?;
                ensure((1..=1_000_000).contains(&m.max_hits), "details.max_hits")
            } else {
                ensure(m.expires_ms == 0, "details.expires_ms")?;
                ensure(m.max_hits == 0, "details.max_hits")
            }
        }
        3 => {
            ensure(m.session_id.is_empty(), "details.session_id")?;
            ensure(m.seq == 0, "details.seq")?;
            ensure(m.failpoint.is_empty(), "details.failpoint")?;
            ensure(m.namespace_id.is_empty(), "details.namespace_id")?;
            ensure(m.bucket_id.is_empty(), "details.bucket_id")?;
            ensure(m.key_prefix_len == 0, "details.key_prefix_len")?;
            ensure(m.expires_ms == 0, "details.expires_ms")?;
            ensure(m.max_hits == 0, "details.max_hits")?;
            ensure(m.request_id.is_empty(), "details.request_id")?;
            ensure(m.removed >= 1, "details.removed")
        }
        _ => Err(AuditCodecError::Invalid("details.action")),
    }
}

/// The fields `dep.upgrade.planned`, `dep.upgrade.started` and `dep.upgrade.settled` share: the common block, the 16-byte `OperationId` and
/// the two 32-byte digests (`from_digest` all zero is the bootstrap's unknown loaded core).
fn upgrade_ok(
    common: Option<&proto::MgtCommon>,
    upgrade_id: &[u8],
    from: &[u8],
    to: &[u8],
) -> Result<(), AuditCodecError> {
    common_ok(common)?;
    ensure(id16(upgrade_id), "details.upgrade_id")?;
    ensure(from.len() == 32, "details.from_digest")?;
    ensure(to.len() == 32, "details.to_digest")
}

/// The fields `bak.checkpoint.rejected` and `bak.checkpoint.abandoned` share (R35): the 16-byte checkpoint and policy,
/// a seq and an attempt of at least 1, and a code name of SEAM-20 registry shape.
fn checkpoint_closed_ok(
    checkpoint_id: &[u8],
    policy_id: &[u8],
    seq: u64,
    attempt: u32,
    code: &str,
) -> Result<(), AuditCodecError> {
    // SEAM-24 INV-BAK-10: identifiers and numbers only; never a path, name, key or address
    ensure(id16(checkpoint_id), "details.checkpoint_id")?;
    ensure(id16(policy_id), "details.policy_id")?;
    ensure(seq >= 1, "details.seq")?;
    ensure(attempt >= 1, "details.attempt")?;
    ensure(error_code_ok(code), "details.code")
}

fn validate_details(d: &Details) -> Result<(), AuditCodecError> {
    match d {
        Details::DepUpgradePlanned(m) => upgrade_ok(
            m.common.as_ref(),
            &m.upgrade_id,
            &m.from_digest,
            &m.to_digest,
        ),
        Details::DepUpgradeStarted(m) => upgrade_ok(
            m.common.as_ref(),
            &m.upgrade_id,
            &m.from_digest,
            &m.to_digest,
        ),
        // q134: settled into 7 completed, 12 reverted_uncommitted or 13 superseded_by_loaded, with the loaded core
        Details::DepUpgradeSettled(m) => {
            upgrade_ok(
                m.common.as_ref(),
                &m.upgrade_id,
                &m.from_digest,
                &m.to_digest,
            )?;
            ensure(matches!(m.state, 7 | 12 | 13), "details.state")?;
            // 32 bytes; empty only for reverted_uncommitted (12) from the all-zero bootstrap from_digest, settled by
            // its 0x0044 from fingerprint with no loaded digest (SEAM-19, XO ruling on #3905's MAJOR)
            ensure(
                m.loaded_digest.len() == 32
                    || (m.loaded_digest.is_empty()
                        && m.state == 12
                        && m.from_digest.iter().all(|b| *b == 0)),
                "details.loaded_digest",
            )
        }
        // CP-001 / S4.23 T2 (b) P1: the destination name, the kind, the content's digest and length, never the content
        Details::DepStorageWebhookFileInstalled(m) => {
            common_ok(m.common.as_ref())?;
            ensure(webhook_name_ok(&m.name), "details.name")?;
            ensure((1..=2).contains(&m.kind), "details.kind")?;
            ensure(m.sha256.len() == 32, "details.sha256")?;
            ensure(
                (1..=MAX_WEBHOOK_FILE_BYTES).contains(&m.content_len),
                "details.content_len",
            )
        }
        // CP-001 / S4.23 T2 (b) P2: the reason, the effective generations and the new values' digest, never a value; a
        // failing launch (reason 2) installed nothing new, so it names one generation and no digest
        Details::DepStorageRelaunched(m) => {
            common_ok(m.common.as_ref())?;
            ensure(matches!(m.reason, 1 | 2), "details.reason")?;
            let failing = m.reason == 2;
            ensure(
                if failing {
                    m.to_generation == m.from_generation
                } else {
                    m.to_generation >= m.from_generation
                },
                "details.to_generation",
            )?;
            ensure(
                m.values_sha256.is_empty() || (!failing && m.values_sha256.len() == 32),
                "details.values_sha256",
            )
        }
        // S2.12, per SEAM-17 §3.18.7: the session, the action, the command and the body's digest, never the body
        Details::DevOsActionReconciled(m) => {
            common_ok(m.common.as_ref())?;
            ensure(id16(&m.dev_session), "details.dev_session")?;
            ensure((1..=2).contains(&m.action), "details.action")?;
            ensure(
                (1..=MAX_EVIDENCE_COMMAND_BYTES).contains(&m.command.len())
                    && m.command.bytes().all(|c| (0x20..=0x7E).contains(&c)),
                "details.command",
            )?;
            ensure(
                m.exit_code.is_none_or(|x| i32::try_from(x).is_ok()),
                "details.exit_code",
            )?;
            ensure(m.evidence_sha256.len() == 32, "details.evidence_sha256")?;
            ensure(
                usize::try_from(m.evidence_len)
                    .is_ok_and(|n| (1..=MAX_EVIDENCE_BYTES).contains(&n)),
                "details.evidence_len",
            )
        }
        Details::MgtClaimRenewed(m) => {
            common_ok(m.common.as_ref())?;
            ensure(id16(&m.claim_id), "details.claim_id")?;
            ensure(m.secret_generation >= 1, "details.secret_generation")
        }
        Details::AuzSystemReadAllowed(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: (S4.19 T1 slice 5) the granting binding by its 16-byte ID, never a name
            ensure(id16(&m.binding_id), "details.binding_id")?;
            // a get names its tenant and no count; a list names no tenant and its count (0-256); (S4.19 T1 slice 6) the
            // namespace list names its tenant and its count, the namespace get its tenant and its namespace: each route's
            // shape, by the operation the record names (any other operation is refused)
            let shape = match m.common.as_ref().map(|c| c.operation_name.as_str()) {
                Some("tenants.get") => Some((true, false, false)),
                Some("tenants.list") => Some((false, true, false)),
                Some("tenants.namespaces.list") => Some((true, true, false)),
                Some("namespaces.get") => Some((true, false, true)),
                _ => None,
            };
            let Some((tenant, counted, namespace)) = shape else {
                return ensure(false, "details.common.operation_name");
            };
            ensure(
                (if tenant {
                    id16(&m.tenant_id)
                } else {
                    m.tenant_id.is_empty()
                }) && match m.returned {
                    Some(n) => counted && n <= 256,
                    None => !counted,
                },
                "details.tenant_id",
            )?;
            ensure(
                if namespace {
                    id16(&m.namespace_id)
                } else {
                    m.namespace_id.is_empty()
                },
                "details.namespace_id",
            )
        }
        Details::AuzSystemReadDenied(m) => {
            common_ok(m.common.as_ref())?;
            ensure(
                !matches!(
                    proto::AuzSystemReadDenial::try_from(m.reason),
                    Err(_) | Ok(proto::AuzSystemReadDenial::Unspecified)
                ),
                "details.reason",
            )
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
        Details::MgtTrustUpdated(m) => {
            common_ok(m.common.as_ref())?;
            ensure(m.from_generation >= 1, "details.from_generation")?;
            ensure(m.to_generation > m.from_generation, "details.to_generation")?;
            ensure(
                m.policy_sha256.len() == 64
                    && m.policy_sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "details.policy_sha256",
            )?;
            ensure(
                ["production", "pre-release", "fixture"].contains(&m.policy_class.as_str()),
                "details.policy_class",
            )?;
            ensure(
                m.freshness_sequence.is_none_or(|s| s >= 1),
                "details.freshness_sequence",
            )?;
            ensure(
                m.timestamp_sha256.as_ref().is_none_or(|h| {
                    h.len() == 64
                        && h.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }),
                "details.timestamp_sha256",
            )
        }
        Details::MgtTrustReprovisioned(m) => {
            common_ok(m.common.as_ref())?;
            ensure(
                m.from_generation.is_none_or(|f| f >= 1),
                "details.from_generation",
            )?;
            ensure(
                m.to_generation >= 1 && m.from_generation.is_none_or(|f| m.to_generation > f),
                "details.to_generation",
            )?;
            ensure(
                m.policy_sha256.len() == 64
                    && m.policy_sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "details.policy_sha256",
            )?;
            ensure(
                ["production", "pre-release", "fixture"].contains(&m.policy_class.as_str()),
                "details.policy_class",
            )
        }
        Details::MgtRecoveryPolicySet(m) => {
            common_ok(m.common.as_ref())?;
            ensure(
                m.from_generation.checked_add(1) == Some(m.to_generation),
                "details.to_generation",
            )?;
            // SEAM-18 INV-TEL-07: digests only, 32 bytes each, at most the policy's 8 keys
            ensure(
                !m.key_ids.is_empty()
                    && m.key_ids.len().is_multiple_of(32)
                    && m.key_ids.len() <= 256,
                "details.key_ids",
            )
        }
        Details::MgtRecoveryResumed(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-07: the key's digest in its key_id text form only, never key bytes
            ensure(key_id_text(&m.key_id), "details.key_id")
        }
        Details::MgtRecoveryJournalRebuilt(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-07: the key's digest in its key_id text form only, never key bytes; the counts are any
            // value (an I/O error may have left nothing to cut)
            ensure(key_id_text(&m.key_id), "details.key_id")
        }
        Details::MgtNamespaceSecurityProfileUpdated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: the old and new revisions; a profile version is appended, never skipped
            ensure(
                m.from_version.checked_add(1) == Some(m.to_version),
                "details.to_version",
            )?;
            // the mode only (1 none, 2 selected); the default's settings and references are never recorded
            ensure(
                matches!(m.encryption_kind, 1 | 2),
                "details.encryption_kind",
            )?;
            // the key's 8-byte fingerprint (SEAM-20 §3.16), never the key
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakPolicyCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers only (§3.19); never a path, secret or credential
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(m.generation >= 1, "details.generation")?;
            ensure(id16(&m.repository_id), "details.repository_id")?;
            ensure(id16(&m.dest_id), "details.dest_id")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakDestinationGranted(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: the egress grant by its 16-byte id (§3.19), never grant material
            ensure(id16(&m.dest_id), "details.dest_id")?;
            ensure(id16(&m.egress_grant), "details.egress_grant")?;
            ensure(
                proto::BakDestinationKind::try_from(m.destination_kind)
                    .is_ok_and(|k| k != proto::BakDestinationKind::Unspecified),
                "details.destination_kind",
            )?;
            ensure(id16(&m.policy_id), "details.policy_id")
        }
        Details::BakCheckpointAccepted(m) => {
            // SEAM-24 INV-BAK-10: identifiers and numbers only (R35); never a path, name, key or address
            ensure(id16(&m.checkpoint_id), "details.checkpoint_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(m.seq >= 1, "details.seq")?;
            // the SEAM-24 checkpoint kind code (nv_stx_backup::wire::kind_code): 1 Full, 2 Incremental
            ensure(matches!(m.kind, 1 | 2), "details.kind")?;
            ensure(m.barrier_ts >= 1, "details.barrier_ts")?;
            ensure(m.vector_digest.len() == 32, "details.vector_digest")?;
            ensure(m.manifest_digest.len() == 32, "details.manifest_digest")
        }
        Details::BakCheckpointRejected(m) => {
            checkpoint_closed_ok(&m.checkpoint_id, &m.policy_id, m.seq, m.attempt, &m.code)
        }
        Details::BakCheckpointAbandoned(m) => {
            checkpoint_closed_ok(&m.checkpoint_id, &m.policy_id, m.seq, m.attempt, &m.code)
        }
        Details::BakCheckpointOpened(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only; the key's 8-byte fingerprint, never the key
            ensure(id16(&m.checkpoint_id), "details.checkpoint_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(m.seq >= 1, "details.seq")?;
            ensure(matches!(m.kind, 1 | 2), "details.kind")?;
            ensure(m.barrier_ts >= 1, "details.barrier_ts")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakRestoreCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only; the trust anchor's SHA-256 fingerprint, never its bytes
            ensure(id16(&m.restore_id), "details.restore_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(m.seq >= 1, "details.seq")?;
            ensure(id16(&m.checkpoint_id), "details.checkpoint_id")?;
            ensure(matches!(m.target_mode, 1 | 2), "details.target_mode")?;
            ensure(m.plan_digest.len() == 32, "details.plan_digest")?;
            ensure(
                m.anchor_fingerprint.len() == 32,
                "details.anchor_fingerprint",
            )?;
            // SEAM-24 INV-BAK-10: the backup-read mint audited for the restore reads seal, manifest and descriptor
            ensure(m.objects_read == 3, "details.objects_read")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakRestoreAborted(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only; a terminal restore (8-10) is never aborted
            ensure(id16(&m.restore_id), "details.restore_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure((1..=7).contains(&m.from_state), "details.from_state")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakRestoreFailed(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only; the registered generic code, never which scope differed
            ensure(id16(&m.restore_id), "details.restore_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(m.seq >= 1, "details.seq")?;
            ensure(error_code_ok(&m.code), "details.code")?;
            ensure((1..=3).contains(&m.objects_read), "details.objects_read")?;
            ensure(
                m.anchor_fingerprint.len() == 32,
                "details.anchor_fingerprint",
            )?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakExportStarted(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only (§3.19 `bak.export.*`: IDs, scope digest, counts, trust
            // class); the key's 8-byte fingerprint, never the key
            ensure(id16(&m.export_id), "details.export_id")?;
            ensure(id16(&m.checkpoint_id), "details.checkpoint_id")?;
            ensure(m.scope_digest.len() == 32, "details.scope_digest")?;
            ensure(matches!(m.trust_class, 1 | 2), "details.trust_class")?;
            ensure(m.snapshot_ts >= 1, "details.snapshot_ts")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakImportAdmitted(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only; objects_total may be 0 (an empty verified manifest)
            ensure(id16(&m.import_id), "details.import_id")?;
            ensure(id16(&m.export_id), "details.export_id")?;
            // the key's 8-byte fingerprint (SEAM-20 §3.16), never the key
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakImportRefused(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only
            ensure(id16(&m.import_id), "details.import_id")?;
            ensure(id16(&m.export_id), "details.export_id")?;
            // The first failed ImportAdmission check (SEAM-24 §3.16), 1..=5 = I1..I5
            ensure((1..=5).contains(&m.check), "details.check")?;
            ensure(error_code_ok(&m.code), "details.code")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakRestoreValidated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only; the plan digest, never a trust anchor or object byte
            ensure(id16(&m.restore_id), "details.restore_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(m.seq >= 1, "details.seq")?;
            ensure(id16(&m.checkpoint_id), "details.checkpoint_id")?;
            ensure(m.plan_digest.len() == 32, "details.plan_digest")?;
            ensure(m.profile_version >= 1, "details.profile_version")?;
            // SEAM-24 INV-BAK-10: validation re-reads exactly the plan's seal, manifest and descriptor
            ensure(m.objects_read == 3, "details.objects_read")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakRestoreStarted(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-12: a start leaves Validated (3) or Staging (4) only, at a generation >= 1
            ensure(id16(&m.restore_id), "details.restore_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(matches!(m.from_state, 3 | 4), "details.from_state")?;
            ensure(m.stage_generation >= 1, "details.stage_generation")?;
            ensure(m.plan_digest.len() == 32, "details.plan_digest")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BakRestoreStaged(m) => {
            // SEAM-24 INV-BAK-12: Staged at a generation >= 1 with at least one batch; identifiers and numbers only
            ensure(id16(&m.restore_id), "details.restore_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(m.stage_generation >= 1, "details.stage_generation")?;
            ensure(m.staged_batches >= 1, "details.staged_batches")?;
            ensure(m.stage_chain.len() == 32, "details.stage_chain")?;
            ensure(m.plan_digest.len() == 32, "details.plan_digest")
        }
        Details::BakRestoreVerified(m) => {
            // SEAM-24 INV-BAK-12: Verified at a generation >= 1 over at least one staged row, the levels bounded;
            // identifiers and numbers only
            ensure(id16(&m.restore_id), "details.restore_id")?;
            ensure(id16(&m.policy_id), "details.policy_id")?;
            ensure(m.stage_generation >= 1, "details.stage_generation")?;
            ensure(m.plan_digest.len() == 32, "details.plan_digest")?;
            ensure(m.rows >= 1, "details.rows")?;
            ensure(m.buckets <= 1_024, "details.buckets")
        }
        Details::BakRestoreStageFailed(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-24 INV-BAK-10: identifiers and numbers only; the registered code and a step of the closed set
            ensure(id16(&m.restore_id), "details.restore_id")?;
            ensure(m.stage_generation >= 1, "details.stage_generation")?;
            ensure(error_code_ok(&m.code), "details.code")?;
            ensure((1..=3).contains(&m.step), "details.step")
        }
        Details::MgtNamespaceLimitsUpdated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: the old and new generations; a limits generation is appended, never skipped
            ensure(
                m.from_generation.checked_add(1) == Some(m.to_generation),
                "details.to_generation",
            )?;
            // the key's 8-byte fingerprint (SEAM-20 §3.16), never the key
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::MgtDevFault(m) => {
            common_ok(m.common.as_ref())?;
            mgt_dev_fault_ok(m)
        }
        Details::MgtBucketIntegrityUpdated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: the old and new generations; a bucket policy generation starts at 1, and a write
            // either advances it by one or (already in the asked state) leaves it
            ensure(m.from_generation >= 1, "details.from_generation")?;
            ensure(
                m.to_generation == m.from_generation
                    || m.from_generation.checked_add(1) == Some(m.to_generation),
                "details.to_generation",
            )?;
            // the key's 8-byte fingerprint (SEAM-20 §3.16), never the key
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::MgtDevmodeTestClockFrontierDiscarded(m) => {
            // SEAM-18 INV-TEL-54: (test-clock slice (a), nv-stx3's condition 4) the generation and the node only
            ensure(m.generation >= 1, "details.generation")?;
            ensure(id16(&m.node), "details.node")
        }
        Details::MgtDevmodeTestClockScriptSet(m) => {
            // SEAM-18 INV-TEL-54: (test-clock slice (c), owner ruling "(C)") only what storage confirmed: the node, the
            // development epoch, the held script's step count (the script's bound, 16) and offset
            ensure(id16(&m.node), "details.node")?;
            ensure(m.epoch >= 1, "details.epoch")?;
            ensure(m.step_count <= 16, "details.step_count")
        }
        Details::MgtSystemIngressGroupUpdated(m) => {
            common_ok(m.common.as_ref())?;
            ensure(id16(&m.ingress_group_id), "details.ingress_group_id")?;
            // SEAM-18 INV-TEL-43: the old and new record revisions; a group's revision is appended, never skipped, and
            // a create is exactly the write from no record
            ensure(
                m.prior_revision.checked_add(1) == Some(m.new_revision),
                "details.new_revision",
            )?;
            ensure(m.created == (m.prior_revision == 0), "details.created")
        }
        Details::MgtTenantCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: (S3.6 slice 1a) the tenant and its root by their 16-byte IDs, never a name
            ensure(id16(&m.tenant_id), "details.tenant_id")?;
            ensure(id16(&m.root_principal_id), "details.root_principal_id")
        }
        Details::MgtTenantNamespaceCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: (S3.6 slice 1b) the tenant and the new namespace by their 16-byte IDs, never a name
            ensure(id16(&m.tenant_id), "details.tenant_id")?;
            ensure(id16(&m.namespace_id), "details.namespace_id")
        }
        Details::AuzPrincipalCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: (S3.6 slice 2) the new principal and its credential by their 16-byte IDs
            ensure(id16(&m.principal_id), "details.principal_id")?;
            ensure(id16(&m.credential_id), "details.credential_id")?;
            // SEAM-14 INV-AUZ-42: the access key ID only, in its one shape (`NX` + 18 base32); never the secret
            ensure(
                access_key_id_text(&m.access_key_id),
                "details.access_key_id",
            )
        }
        Details::AuzS3CredentialCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: (S3.6 slice 3) the user and its added credential by their 16-byte IDs
            ensure(id16(&m.principal_id), "details.principal_id")?;
            ensure(id16(&m.credential_id), "details.credential_id")?;
            // SEAM-14 INV-AUZ-42: the access key ID only, in its one shape (`NX` + 18 base32); never the secret
            ensure(
                access_key_id_text(&m.access_key_id),
                "details.access_key_id",
            )
        }
        Details::AuzS3CredentialRevoked(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: (S3.6 slice 4) the user and its revoked credential by their 16-byte IDs
            ensure(id16(&m.principal_id), "details.principal_id")?;
            ensure(id16(&m.credential_id), "details.credential_id")?;
            // SEAM-14 INV-AUZ-42: the access key ID only, in its one shape (`NX` + 18 base32); never the secret.
            // `already_revoked` is a plain flag (nv-stx7's amended Q1), either value valid
            ensure(
                access_key_id_text(&m.access_key_id),
                "details.access_key_id",
            )
        }
        Details::AuzDestinationGrantClaimed(m) => {
            // SEAM-18 INV-TEL-43: (S3.9 CT-AUZ-34 1a) the claimed grant, the claiming binding, its bucket and the actor
            // by their 16-byte IDs, and the binding's generation (>= 1); IDs only
            ensure(id16(&m.grant_id), "details.grant_id")?;
            ensure(id16(&m.binding_id), "details.binding_id")?;
            ensure(id16(&m.bucket_id), "details.bucket_id")?;
            ensure(m.binding_generation >= 1, "details.binding_generation")?;
            ensure(id16(&m.actor_principal_id), "details.actor_principal_id")
        }
        Details::MgtSystemRoleBindingCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-18 INV-TEL-43: (S4.2-C) the granted principal and the role by their 16-byte IDs, never a name
            ensure(id16(&m.principal_id), "details.principal_id")?;
            ensure(id16(&m.role_id), "details.role_id")?;
            // the root's first grant is unconditional (nv-stx7's ruling item 3): it never carries an expiry
            ensure(
                !(m.first_grant && m.not_after_ns != 0),
                "details.not_after_ns",
            )
        }
        Details::MgtNamespaceJobRequested(m) => {
            common_ok(m.common.as_ref())?;
            ensure(id16(&m.job_id), "details.job_id")?;
            ensure(id16(&m.bucket_id), "details.bucket_id")?;
            // the public versionId only: `null` or `1` plus 26 digits, never an object key
            ensure(
                m.source_version_id == "null" || m.source_version_id.len() == 27,
                "details.source_version_id",
            )?;
            // the key's 8-byte fingerprint (SEAM-20 §3.16), never the key
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::MgtBucketOwnershipTransferred(m) => {
            common_ok(m.common.as_ref())?;
            // S4.19 T3: IDs only, the bucket and the owners before and after; never a name, key or policy
            ensure(id16(&m.bucket_id), "details.bucket_id")?;
            ensure(id16(&m.from_principal_id), "details.from_principal_id")?;
            ensure(id16(&m.to_principal_id), "details.to_principal_id")
        }
        Details::MgtNamespaceKeyRewrapStep(m) => {
            // SEAM-18 INV-TEL-07: (S4.3) the namespace and its key by their 16-byte IDs only, never key or DEK bytes
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.key_id), "details.key_id")?;
            ensure(m.to_version >= 1, "details.to_version")
        }
        Details::MgtNamespaceSecurityDomainRegistered(m) => {
            // SEAM-18 INV-TEL-07: (S4.10b2-1) the namespace and the security domain by their 16-byte IDs, the KMS
            // audit index and the record's revision only, never key material
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.security_domain_id), "details.security_domain_id")?;
            ensure(m.revision >= 1, "details.revision")
        }
        Details::MgtRecoveryReconciled(m) => {
            // S2.12 N1: the previous run named by its boot ID, start count and timestamps only; an unclean exit has no
            // stop time
            ensure(matches!(m.previous_exit, 1 | 2), "details.previous_exit")?;
            ensure(id16(&m.previous_boot_id), "details.previous_boot_id")?;
            ensure(m.previous_run_count >= 1, "details.previous_run_count")?;
            ensure(
                m.previous_started_at_ms >= 1,
                "details.previous_started_at_ms",
            )?;
            ensure(
                m.previous_exit == 1 || m.previous_stopped_at_ms == 0,
                "details.previous_stopped_at_ms",
            )?;
            ensure(m.session_context.len() <= 256, "details.session_context")
        }
        Details::BilInvoiceDrafted(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-25 INV-BIL-35: (S4.20 P3) the namespace and the invoice by their 16-byte IDs, the revision, the
            // period and the request key's 8-byte fingerprint only; never an amount, a line or the key
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.invoice_id), "details.invoice_id")?;
            ensure(m.revision >= 1, "details.revision")?;
            ensure(m.period_start_ms >= 0, "details.period_start_ms")?;
            ensure(m.period_end_ms > m.period_start_ms, "details.period_end_ms")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BilInvoiceFinalized(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-25 INV-BIL-35: (S4.20 P3) the namespace and the invoice by their 16-byte IDs, the finalized
            // revision, the gap-free number and its sequence, the inputs' 32-byte digest and the request key's 8-byte
            // fingerprint only; never an amount, a line or the key
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.invoice_id), "details.invoice_id")?;
            ensure(m.revision >= 2, "details.revision")?;
            ensure(
                !m.number.is_empty() && m.number.len() <= 64,
                "details.number",
            )?;
            ensure(m.seq >= 1, "details.seq")?;
            ensure(m.inputs_digest.len() == 32, "details.inputs_digest")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BilCreditNoteIssued(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-25 INV-BIL-35: (S4.20 P4a) the namespace, the credit note and the credited invoice by their 16-byte
            // IDs, the gap-free number and its sequence and the request key's 8-byte fingerprint only; never an
            // amount, a line, a reason text or the key
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.credit_note_id), "details.credit_note_id")?;
            ensure(id16(&m.invoice_id), "details.invoice_id")?;
            ensure(
                !m.number.is_empty() && m.number.len() <= 64,
                "details.number",
            )?;
            ensure(m.seq >= 1, "details.seq")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BilPaymentRecorded(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-25 INV-BIL-35: (S4.20 P4a) the namespace, the payment record and the invoice by their 16-byte IDs,
            // the payment kind (1..=4), the reversed record's 16-byte ID exactly when the kind is a reversal (4), and
            // the request key's 8-byte fingerprint only; never an amount, the external reference or the key
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.payment_record_id), "details.payment_record_id")?;
            ensure(id16(&m.invoice_id), "details.invoice_id")?;
            ensure((1..=4).contains(&m.payment_kind), "details.payment_kind")?;
            if m.payment_kind == 4 {
                ensure(id16(&m.reverses), "details.reverses")?;
            } else {
                ensure(m.reverses.is_empty(), "details.reverses")?;
            }
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BilInvoiceDiscarded(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-25 INV-BIL-35: (S4.20 P4b1) the namespace and the invoice by their 16-byte IDs, the discarded
            // revision (from 2) and the request key's 8-byte fingerprint only; never an amount or the key
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.invoice_id), "details.invoice_id")?;
            ensure(m.revision >= 2, "details.revision")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BilAdjustmentCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-25 INV-BIL-35: (S4.20 P4b2) the namespace, the adjustment and its invoice by their 16-byte IDs, the
            // kind (1..=5), the covered gaps' count exactly for an estimate or accept-gap (1..=16), the reversed
            // adjustment's ID exactly for a reversal (5), and the key's fingerprint; never an amount or a text
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.adjustment_id), "details.adjustment_id")?;
            ensure(id16(&m.invoice_id), "details.invoice_id")?;
            ensure(
                (1..=5).contains(&m.adjustment_kind),
                "details.adjustment_kind",
            )?;
            if matches!(m.adjustment_kind, 3 | 4) {
                ensure((1..=16).contains(&m.gap_count), "details.gap_count")?;
            } else {
                ensure(m.gap_count == 0, "details.gap_count")?;
            }
            if m.adjustment_kind == 5 {
                ensure(id16(&m.reverses), "details.reverses")?;
            } else {
                ensure(m.reverses.is_empty(), "details.reverses")?;
            }
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BilReconciliationCreated(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-25 INV-BIL-35: (S4.20 P4b2) the namespace and the reconciliation by their 16-byte IDs, the range
            // (start before end), the proposals' count (at most 64) and the key's fingerprint; never a level
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.reconciliation_id), "details.reconciliation_id")?;
            ensure(
                m.interval_end_ms > m.interval_start_ms,
                "details.interval_end_ms",
            )?;
            ensure(m.proposals <= 64, "details.proposals")?;
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::BilReconciliationAccepted(m) => {
            common_ok(m.common.as_ref())?;
            // SEAM-25 INV-BIL-35: (S4.20 P4b2) the namespace, the reconciliation and at most 16 distinct correction
            // IDs, 16 bytes each, and the key's fingerprint; never a level or a delta
            ensure(id16(&m.namespace_id), "details.namespace_id")?;
            ensure(id16(&m.reconciliation_id), "details.reconciliation_id")?;
            ensure(
                m.correction_ids.len() % 16 == 0 && m.correction_ids.len() <= 16 * 16,
                "details.correction_ids",
            )?;
            let mut seen = std::collections::BTreeSet::new();
            for c in m.correction_ids.chunks(16) {
                ensure(id16(c) && seen.insert(c), "details.correction_ids")?;
            }
            ensure(m.key_fingerprint.len() == 8, "details.key_fingerprint")
        }
        Details::MgtAccountCreated(m) | Details::MgtAccountDisabled(m) => {
            common_ok(m.common.as_ref())?;
            ensure(id16(&m.principal_id), "details.principal_id")?;
            ensure((1..=3).contains(&m.role_set), "details.role_set")
        }
        Details::MgtSessionLoginFailed(m) | Details::MgtSessionLoginThrottled(m) => {
            common_ok(m.common.as_ref())?;
            ensure(
                !m.source_key.is_empty() && m.source_key.len() <= 16,
                "details.source_key",
            )?;
            // (S1.18) the listener's authority, when present, is one of the two the login routes are served at
            ensure(
                m.authority
                    .as_deref()
                    .is_none_or(|a| matches!(a, "node" | "cluster")),
                "details.authority",
            )
        }
        Details::ConBindingRequested(c) => {
            ensure(id16(&c.binding_id), "details.binding_id")?;
            ensure(id16(&c.claim_id), "details.claim_id")?;
            ensure(
                c.binding_generation >= 1
                    && c.binding_floor.checked_add(1) == Some(c.binding_generation),
                "details.binding_generation",
            )?;
            ensure(
                !c.console_identity.is_empty() && c.console_identity.len() <= 253,
                "details.console_identity",
            )?;
            let g = &c.requested_groups;
            ensure(
                g.len() <= 8
                    && g.iter().all(|b| (1..=8).contains(b))
                    && g.windows(2).all(|w| w.first() < w.get(1)),
                "details.requested_groups",
            )
        }
        Details::ConBindingActivated(c) => {
            ensure(id16(&c.binding_id), "details.binding_id")?;
            ensure(id16(&c.claim_id), "details.claim_id")?;
            ensure(c.binding_generation >= 1, "details.binding_generation")?;
            ensure(id16(&c.console_id), "details.console_id")?;
            ensure(
                c.credential_generation >= 1,
                "details.credential_generation",
            )?;
            ensure(c.delegation_revision >= 1, "details.delegation_revision")?;
            let g = &c.delegated_groups;
            ensure(
                g.len() <= 8
                    && g.iter().all(|b| (1..=8).contains(b))
                    && g.windows(2).all(|w| w.first() < w.get(1)),
                "details.delegated_groups",
            )?;
            ensure(c.console_role <= 1, "details.console_role")?;
            ensure(c.credential_not_after >= 1, "details.credential_not_after")?;
            ensure(c.leaf_sha256.len() == 32, "details.leaf_sha256")?;
            ensure(c.key_epoch >= 1, "details.key_epoch")?;
            let alg =
                |s: &str| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
            ensure(alg(&c.alg_credential), "details.alg_credential")?;
            ensure(alg(&c.alg_desired_state), "details.alg_desired_state")
        }
        Details::ConBindingRemoved(c) => {
            ensure(id16(&c.binding_id), "details.binding_id")?;
            ensure(c.binding_generation >= 1, "details.binding_generation")?;
            // (SEAM-23 §3.7.3) a local unregister names no claim; a claim failure names its claim and cause. The two
            // forms never mix, so a failed claim cannot pass for an unregister or the reverse
            if c.initiator == 0 {
                ensure(id16(&c.claim_id), "details.claim_id")?;
                ensure((1..=8).contains(&c.cause), "details.cause")?;
                ensure(c.from_state == 0, "details.from_state")?;
                ensure(
                    c.credential_generation == 0,
                    "details.credential_generation",
                )?;
                ensure(!c.unchanged, "details.unchanged")
            } else {
                ensure(c.initiator == 1, "details.initiator")?;
                ensure(c.claim_id.is_empty(), "details.claim_id")?;
                ensure(c.cause == 0, "details.cause")?;
                ensure(matches!(c.from_state, 1 | 3 | 4), "details.from_state")?;
                ensure(c.unchanged == (c.from_state == 4), "details.unchanged")
            }
        }
        Details::ConDevSessionInvalidated(c) => {
            ensure(id16(&c.node_id), "details.node_id")?;
            ensure(c.pinned_epoch >= 1, "details.pinned_epoch")?;
            ensure(c.observed_epoch >= 1, "details.observed_epoch")?;
            ensure(c.observed_mode <= 4, "details.observed_mode")
        }
        Details::ConDesiredStateUpdated(c) => ensure(
            c.to_revision >= 1 && c.to_revision > c.from_revision,
            "details.to_revision",
        ),
        Details::ConDelegationUpdated(c) => {
            let groups = |g: &[u8]| {
                g.len() <= 8
                    && g.iter().all(|b| (1..=8).contains(b))
                    && g.windows(2).all(|w| w.first() < w.get(1))
            };
            ensure(id16(&c.binding_id), "details.binding_id")?;
            ensure(c.binding_generation >= 1, "details.binding_generation")?;
            ensure(c.from_revision >= 1, "details.from_revision")?;
            ensure(
                c.from_revision.checked_add(1) == Some(c.to_revision),
                "details.to_revision",
            )?;
            ensure(
                !c.approval_groups.is_empty() && groups(&c.approval_groups),
                "details.approval_groups",
            )?;
            ensure(groups(&c.effective_groups), "details.effective_groups")
        }
        Details::ConDeviceGroupChanged(c) => ensure((1..=3).contains(&c.change), "details.change"),
        Details::TopMembershipChanged(m) => membership_changed_ok(m),
        Details::AdmBudgetGrantIssued(g) => {
            // SEAM-18 INV-TEL-54: (S4.19 T3, nv-stx3's ruling of 18 November 2026) ids only, each a 16-byte SEAM-02 id
            // that is never all zero, and a generation of at least 1; never a limit value or an amount
            ensure(id16(&g.tenant_id), "details.tenant_id")?;
            ensure(id16(&g.namespace_id), "details.namespace_id")?;
            ensure(id16(&g.grant_id), "details.grant_id")?;
            ensure(g.grant_generation >= 1, "details.grant_generation")?;
            ensure(id16(&g.actor), "details.actor")
        }
        Details::LkWriterLockBroken(b) => {
            ensure(
                (1..=1024).contains(&b.reason.len())
                    && b.reason.bytes().all(|c| (0x20..=0x7E).contains(&c)),
                "details.reason",
            )?;
            ensure(
                b.expected_fencing_counter >= 1,
                "details.expected_fencing_counter",
            )
        }
        Details::LkTimePolicyUpdated(t) => {
            // SEAM-18 INV-TEL-54: (SEAM-06 §3.15.5, nv-stx3's ruling) the generations and the counts only; one step,
            // at most 16 sources, and the bar's two independent operators
            ensure(
                t.old_generation.checked_add(1) == Some(t.new_generation),
                "details.new_generation",
            )?;
            ensure((1..=16).contains(&t.source_count), "details.source_count")?;
            ensure(
                (2..=t.source_count).contains(&t.operator_count),
                "details.operator_count",
            )
        }
        Details::ConSourceChanged(c) => {
            ensure(id16(&c.source_id), "details.source_id")?;
            ensure((1..=3).contains(&c.change), "details.change")
        }
        Details::ConEnrollmentRequested(c) => {
            ensure(id16(&c.authorization_id), "details.authorization_id")?;
            ensure(id16(&c.node_id), "details.node_id")?;
            ensure(c.key_fingerprint.len() == 32, "details.key_fingerprint")
        }
        Details::ConEnrollmentApproved(c) => {
            ensure(id16(&c.authorization_id), "details.authorization_id")?;
            ensure(id16(&c.node_id), "details.node_id")?;
            ensure(
                c.action_groups.len() <= 8
                    && c.action_groups.iter().all(|b| (1..=8).contains(b))
                    && c.action_groups.windows(2).all(|w| w.first() < w.get(1)),
                "details.action_groups",
            )?;
            ensure(c.unrecognized_count <= 16, "details.unrecognized_count")
        }
        Details::ConEnrollmentDenied(c) => {
            ensure(id16(&c.authorization_id), "details.authorization_id")?;
            ensure(id16(&c.node_id), "details.node_id")
        }
        Details::ConEnrollmentRedeemed(c) => {
            ensure(id16(&c.authorization_id), "details.authorization_id")?;
            ensure(id16(&c.node_id), "details.node_id")?;
            ensure(
                c.binding_id.is_empty() || id16(&c.binding_id),
                "details.binding_id",
            )?;
            ensure((1..=2).contains(&c.delivery), "details.delivery")
        }
        Details::ConDeviceUpdated(c) => {
            ensure(id16(&c.node_id), "details.node_id")?;
            ensure(
                !c.changed_fields.is_empty()
                    && c.changed_fields.iter().all(|b| (1..=3).contains(b))
                    && c.changed_fields.windows(2).all(|w| w.first() < w.get(1)),
                "details.changed_fields",
            )
        }
        Details::ConJobCreated(c) => {
            ensure(id16(&c.job_id), "details.job_id")?;
            // 1 stage .. 5 set_state, 6 service_upgrade (S1.10 slice 2); later actions append codes
            ensure((1..=6).contains(&c.job_kind), "details.job_kind")?;
            ensure(c.device_count >= 1, "details.device_count")
        }
        Details::ConDevSessionCreated(c) => {
            ensure(id16(&c.session_id), "details.session_id")?;
            ensure(
                !c.node_ids.is_empty()
                    && c.node_ids.len() <= 16 * 16
                    && c.node_ids.len() % 16 == 0
                    && c.node_ids.chunks(16).all(id16),
                "details.node_ids",
            )
        }
        Details::ConDevSessionOperation(c) => {
            ensure(id16(&c.session_id), "details.session_id")?;
            ensure((1..=11).contains(&c.op), "details.op")?;
            ensure(c.seq.is_none_or(|s| s >= 1), "details.seq")?;
            ensure(opt_len(&c.digest, 32), "details.digest")
        }
        Details::ConStoreRecovered(c) => {
            ensure(id16(&c.poisoned_boot_id), "details.poisoned_boot_id")?;
            ensure(
                id16(&c.current_boot_id) && c.current_boot_id != c.poisoned_boot_id,
                "details.current_boot_id",
            )
        }
        Details::ConEnrollmentMismatch(c) => {
            ensure(id16(&c.authorization_id), "details.authorization_id")?;
            ensure(id16(&c.node_id), "details.node_id")?;
            ensure(
                opt_len(&c.expected_fingerprint, 32),
                "details.expected_fingerprint",
            )?;
            ensure(
                c.presented_fingerprint.len() == 32,
                "details.presented_fingerprint",
            )
        }
        Details::ConEnrollmentExpired(c) => {
            ensure(id16(&c.authorization_id), "details.authorization_id")?;
            ensure(id16(&c.node_id), "details.node_id")?;
            ensure((1..=3).contains(&c.observed_by), "details.observed_by")
        }
        Details::ConDevSessionFault(c) => {
            ensure(id16(&c.session_id), "details.session_id")?;
            ensure((1..=2).contains(&c.op), "details.op")?;
            ensure(c.seq >= 1, "details.seq")?;
            ensure(failpoint_name(&c.failpoint), "details.failpoint")?;
            ensure(id16(&c.node_id), "details.node_id")
        }
        Details::ConEnrollmentKeyConflict(c) => {
            ensure(id16(&c.node_id), "details.node_id")?;
            ensure(c.key_spki_sha256.len() == 32, "details.key_spki_sha256")?;
            ensure(
                matches!(
                    (c.source_key.len(), c.source_key.first()),
                    (5, Some(4)) | (9, Some(6))
                ),
                "details.source_key",
            )
        }
        Details::ConAdminRoleChanged(c) => {
            ensure(id16(&c.actor), "details.actor")?;
            ensure(id16(&c.target), "details.target")?;
            ensure(
                c.from_role.is_none_or(|f| (1..=255).contains(&f)),
                "details.from_role",
            )?;
            ensure(
                c.to_role.is_none_or(|t| (1..=2).contains(&t))
                    && (c.from_role.is_some() || c.to_role.is_some())
                    && (c.to_role.is_none() || c.to_role != c.from_role),
                "details.to_role",
            )
        }
        Details::TelAuditRefusalCeilingReached(c) => ensure(c.ceiling >= 1, "details.ceiling"),
        Details::TelObservabilityConfigChanged(m) => {
            common_ok(m.common.as_ref())?;
            ensure(m.to_generation > m.from_generation, "details.to_generation")?;
            ensure(
                m.document_sha256.len() == 64
                    && m.document_sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "details.document_sha256",
            )?;
            // at most 16 sinks per document (SEAM-18 §3.29, `export::sink::MAX_SINKS`)
            ensure(m.sink_count <= 16, "details.sink_count")?;
            ensure(
                m.audit_sink_count <= m.sink_count,
                "details.audit_sink_count",
            )
        }
        Details::TelCaptureCreated(m) => {
            let hex64 = |s: &str| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            };
            common_ok(m.common.as_ref())?;
            ensure(id16(&m.capture_id), "details.capture_id")?;
            ensure(id16(&m.installation_id), "details.installation_id")?;
            ensure(
                !m.instance.is_empty()
                    && m.instance.len() <= 32
                    && m.instance
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "details.instance",
            )?;
            ensure(id16(&m.dev_session_id), "details.dev_session_id")?;
            ensure(m.development_epoch >= 1, "details.development_epoch")?;
            ensure(m.journal_seq >= 1, "details.journal_seq")?;
            ensure(hex64(&m.release_sha256), "details.release_sha256")?;
            // one ELF64 header at least
            ensure(m.core_size >= 64, "details.core_size")?;
            ensure(hex64(&m.core_sha256), "details.core_sha256")?;
            // a process image may hold any secret the process held (SEAM-18 §3 capture label)
            ensure(m.may_contain_secrets, "details.may_contain_secrets")?;
            ensure(m.class == "dev-capture", "details.class")
        }
        Details::TelProfileCreated(m) => {
            let hex64 = |s: &str| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            };
            common_ok(m.common.as_ref())?;
            ensure(id16(&m.capture_id), "details.capture_id")?;
            ensure(id16(&m.installation_id), "details.installation_id")?;
            ensure(
                !m.instance.is_empty()
                    && m.instance.len() <= 32
                    && m.instance
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "details.instance",
            )?;
            ensure(id16(&m.dev_session_id), "details.dev_session_id")?;
            ensure(m.development_epoch >= 1, "details.development_epoch")?;
            ensure(m.journal_seq >= 1, "details.journal_seq")?;
            ensure(hex64(&m.release_sha256), "details.release_sha256")?;
            // a perf.data file is never empty
            ensure(m.profile_size >= 1, "details.profile_size")?;
            ensure(hex64(&m.profile_sha256), "details.profile_sha256")?;
            ensure((1..=5).contains(&m.seconds), "details.seconds")?;
            ensure((1..=999).contains(&m.frequency_hz), "details.frequency_hz")?;
            // samples_lost: any value when present; absent means not read
            // stacks of a process may name any secret the process held (SEAM-18 §3 capture label)
            ensure(m.may_contain_secrets, "details.may_contain_secrets")?;
            ensure(m.class == "dev-profile", "details.class")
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
        Details::IoObjectPublished(p) => {
            ensure(id16(&p.commit_id), "details.commit_id")?;
            ensure(id16(&p.internal_generation), "details.internal_generation")?;
            ensure(
                !p.public_version_id.is_empty() && p.public_version_id.len() <= 27,
                "details.public_version_id",
            )?;
            ensure(p.version_seq >= 1, "details.version_seq")
        }
        Details::IoObjectWithdrawn(w) => {
            ensure(id16(&w.commit_id), "details.commit_id")?;
            ensure(id16(&w.internal_generation), "details.internal_generation")?;
            // SEAM-18 INV-TEL-54: `withdrawn_by` is absent iff a blind withdraw-only DELETE (S6.23 D2-3) withdrew it (the
            // request ID ties the record to that DELETE); present, it is the DELETE's own commit, never the withdrawn
            // PUT's (the SEAM-18 owner's rule, 10 November 2026)
            ensure(
                w.withdrawn_by.is_empty()
                    || (id16(&w.withdrawn_by) && w.withdrawn_by != w.commit_id),
                "details.withdrawn_by",
            )
        }
        Details::IoReplayRecordQuarantined(q) => {
            ensure(id16(&q.segment_id), "details.segment_id")?;
            ensure(q.reason_code != 0, "details.reason_code")?;
            // both identities name the record's decoded OBJECT_META, or neither does (a scan-level quarantine)
            ensure(
                q.commit_id.is_empty() == q.internal_generation.is_empty()
                    && opt_len(&q.commit_id, 16)
                    && opt_len(&q.internal_generation, 16)
                    && (q.commit_id.is_empty()
                        || (id16(&q.commit_id) && id16(&q.internal_generation))),
                "details.commit_id",
            )
        }
        Details::IoPublicationSuperseded(s) => {
            ensure(id16(&s.commit_id), "details.commit_id")?;
            ensure(error_code_ok(&s.refusal_code), "details.refusal_code")
        }
        Details::ExtInstallationActivating(c)
        | Details::ExtInstallationActivated(c)
        | Details::ExtInstallationInstalled(c) => {
            installation_change_ok(c)?;
            ensure(c.code.is_empty(), "details.code")
        }
        Details::ExtInstallationDisabled(d) => {
            installation_desired_ok(d, proto::ExtDesiredState::Disabled)
        }
        Details::ExtInstallationEnabled(d) => {
            installation_desired_ok(d, proto::ExtDesiredState::Enabled)
        }
        Details::ExtPackageStagedRemoved(r) => staged_removed_ok(r),
        Details::ExtInstallationRemoved(r) => installation_removed_ok(r),
        Details::ExtInstallationRevoked(r) => installation_revoked_ok(r),
        Details::ExtBindingCreated(b) => binding_created_ok(b),
        Details::ExtTenantInstallationCreated(t) => tenant_installation_created_ok(t),
        Details::ExtJobRequestedMinted(m) => {
            ensure(id16(&m.job_id), "details.job_id")?;
            ensure(
                id16(&m.request_audit_event_id),
                "details.request_audit_event_id",
            )?;
            // closed sets: a mint names no refusal, a refusal names one the enum defines
            match proto::ExtJobMintOutcome::try_from(m.outcome) {
                Ok(proto::ExtJobMintOutcome::Minted) => ensure(m.refusal == 0, "details.refusal"),
                Ok(proto::ExtJobMintOutcome::Refused) => ensure(
                    m.refusal != 0 && proto::ExtJobMintRefusal::try_from(m.refusal).is_ok(),
                    "details.refusal",
                ),
                _ => Err(AuditCodecError::Invalid("details.outcome")),
            }
        }
        Details::ExtJobFinished(j) => job_finished_ok(j),
        Details::ExtHookDenied(h) => hook_denied_ok(h),
        Details::ExtJobReplayed(j) => job_replayed_ok(j),
        Details::ExtBindingEnabled(b) => binding_changed_ok(
            (&b.binding_id, &b.installation_id, &b.release_digest),
            (b.from_state, b.to_state),
            (b.binding_generation, b.binding_set_generation),
            &[1, 2],
        ),
        Details::ExtBindingDisabled(b) => binding_changed_ok(
            (&b.binding_id, &b.installation_id, &b.release_digest),
            (b.from_state, b.to_state),
            (b.binding_generation, b.binding_set_generation),
            &[3, 4, 5, 6],
        ),
        Details::ExtTenantInstallationEnabled(t) => tenant_installation_changed_ok(
            (&t.installation_id, &t.tenant_id, &t.release_digest),
            (t.old_desired_state, t.new_desired_state),
            t.generation,
            1,
        ),
        Details::ExtTenantInstallationDisabled(t) => tenant_installation_changed_ok(
            (&t.installation_id, &t.tenant_id, &t.release_digest),
            (t.old_desired_state, t.new_desired_state),
            t.generation,
            2,
        ),
        Details::ExtBindingConfigUpdated(b) => binding_config_updated_ok(b),
        Details::ExtInstallationConfigured(c) => installation_configured_ok(c),
        Details::ExtInstallationFailed(c) => {
            installation_change_ok(c)?;
            ensure(error_code_ok(&c.code), "details.code")
        }
        Details::RpcRequestRejected(r) => {
            ensure(
                !matches!(
                    proto::RpcRejectReason::try_from(r.reason),
                    Err(_) | Ok(proto::RpcRejectReason::Unspecified)
                ),
                "details.reason",
            )?;
            // a verified peer is named; a forged peer's claim may be absent
            ensure(
                if r.peer_verified {
                    id16(&r.peer_node_id)
                } else {
                    opt_len(&r.peer_node_id, 16)
                },
                "details.peer_node_id",
            )?;
            ensure(
                id16(&r.first_request_id) && id16(&r.last_request_id),
                "details.request_id",
            )?;
            ensure(r.folded >= 1, "details.folded")
        }
        Details::KmsUnsealShareSubmitted(m) => {
            common_ok(m.common.as_ref())?;
            unseal_share_ok(m)
        }
    }
}

/// `kms.unseal.share_submitted`'s fields after the common block: a KMS answer (outcome 1-7) carries its counts and seal
/// state, as `UnsealProgress` bounds them (an unsealed KMS holds no share); no answer (8, 9) carries none.
fn unseal_share_ok(m: &proto::KmsUnsealShareSubmitted) -> Result<(), AuditCodecError> {
    match m.outcome {
        1..=7 => {
            ensure((1..=16).contains(&m.threshold), "details.threshold")?;
            ensure(m.held <= m.threshold, "details.held")?;
            ensure(matches!(m.seal_state, 1 | 2), "details.seal_state")?;
            ensure(m.seal_state == 1 || m.held == 0, "details.held")?;
        }
        8 | 9 => {
            ensure(m.held == 0, "details.held")?;
            ensure(m.threshold == 0, "details.threshold")?;
            ensure(m.seal_state == 0, "details.seal_state")?;
        }
        _ => return Err(AuditCodecError::Invalid("details.outcome")),
    }
    ensure(opt_len(&m.member_id, 16), "details.member_id")
}

/// `AuditRef`: field 1 is an `AuditStreamRef`; fields 3-8 are the members of one oneof of leaf positions.
const REF_STREAM: Shape = WITH_SCOPE;
const REF_POSITIONS: [u32; 6] = [3, 4, 5, 6, 7, 8];

/// Encodes an `AuditRef` (§3.5, 0.15), refusing one the contract does not allow.
///
/// # Errors
/// `RefTooLarge`, then the first value outside the contract.
pub fn encode_audit_ref(r: &proto::AuditRef) -> Result<Vec<u8>, AuditCodecError> {
    let len = r.encoded_len();
    if len > MAX_AUDIT_REF_BYTES {
        return Err(AuditCodecError::RefTooLarge { len });
    }
    validate_ref(r)?;
    Ok(r.encode_to_vec())
}

/// Decodes and checks an `AuditRef` (§3.5, 0.15).
///
/// # Errors
/// `RefTooLarge`; `Malformed` for bytes that are not this message, a repeated field, a second position, or bytes that
/// are not the canonical encoding of what they decode to (an unknown field, a default written out, fields out of
/// order); then the first value outside the contract.
pub fn decode_audit_ref(bytes: &[u8]) -> Result<proto::AuditRef, AuditCodecError> {
    if bytes.len() > MAX_AUDIT_REF_BYTES {
        return Err(AuditCodecError::RefTooLarge { len: bytes.len() });
    }
    let top = fields(bytes).ok_or(AuditCodecError::Malformed)?;
    let mut numbers: Vec<u32> = top.iter().map(|(n, _, _)| *n).collect();
    numbers.sort_unstable();
    // one occurrence of every field, and at most one position (§3.5 "Singular")
    if numbers.windows(2).any(|w| w.first() == w.get(1))
        || numbers.iter().filter(|n| REF_POSITIONS.contains(n)).count() > 1
    {
        return Err(AuditCodecError::Malformed);
    }
    for (number, wire, range) in top {
        let level = bytes.get(range).ok_or(AuditCodecError::Malformed)?;
        if number == 1 && wire == 2 {
            singular(level, &REF_STREAM)?;
        } else if REF_POSITIONS.contains(&number) && wire == 2 {
            singular(level, &LEAF)?;
        }
    }
    let r = proto::AuditRef::decode(bytes).map_err(|_| AuditCodecError::Malformed)?;
    // the bytes are canonical: SEAM-05 and SEAM-08 store and compare them, so one reference has one encoding
    if r.encode_to_vec() != bytes {
        return Err(AuditCodecError::Malformed);
    }
    validate_ref(&r)?;
    Ok(r)
}

fn validate_ref(r: &proto::AuditRef) -> Result<(), AuditCodecError> {
    use proto::audit_ref::Position;
    let stream = r
        .stream
        .as_ref()
        .ok_or(AuditCodecError::Missing("stream"))?;
    scope_ok(stream.scope.as_ref(), "stream.scope")?;
    ensure(
        !matches!(
            proto::StreamKind::try_from(stream.stream_kind),
            Err(_) | Ok(proto::StreamKind::Unspecified)
        ),
        "stream.stream_kind",
    )?;
    let kind =
        proto::StreamKind::try_from(stream.stream_kind).map_err(|_| AuditCodecError::Malformed)?;
    // each stream kind fixes its partition (§3.5 `AuditRef`): T1 and T2 a 2-byte big-endian u16, the others none
    let partitioned = matches!(kind, proto::StreamKind::T1 | proto::StreamKind::T2);
    ensure(
        stream.partition.len() == if partitioned { 2 } else { 0 },
        "stream.partition",
    )?;
    ensure(id16(&r.event_id), "event_id")?;
    position_ok(r.position.as_ref())?;
    // and its position: T1 outbox or carried, T2 head, S1 spool, J1 journal, K1/V1/C1 external with the matching store
    let store = |s: proto::ExternalStore| matches!(r.position.as_ref(), Some(Position::External(e)) if e.store == s as i32);
    let matched = match kind {
        // a carried position names its carrier commit, not yet an outbox commit order (S6.20 E3b-1)
        proto::StreamKind::T1 => {
            matches!(r.position, Some(Position::Outbox(_) | Position::Carried(_)))
        }
        proto::StreamKind::T2 => matches!(r.position, Some(Position::Head(_))),
        proto::StreamKind::S1 => matches!(r.position, Some(Position::Spool(_))),
        proto::StreamKind::J1 => matches!(r.position, Some(Position::Journal(_))),
        proto::StreamKind::K1 => store(proto::ExternalStore::Kms),
        proto::StreamKind::V1 => store(proto::ExternalStore::Verifier),
        proto::StreamKind::C1 => store(proto::ExternalStore::Console),
        proto::StreamKind::Unspecified => false,
    };
    ensure(matched, "position")?;
    // a T1 outbox partition is written twice: the two copies agree (a carried position has no partition of its own)
    match r.position.as_ref() {
        Some(Position::Outbox(o)) => ensure(
            stream.partition == u16::try_from(o.partition).unwrap_or(0).to_be_bytes(),
            "stream.partition",
        ),
        _ => Ok(()),
    }
}

/// The member rules of the one `AuditRef` position.
fn position_ok(p: Option<&proto::audit_ref::Position>) -> Result<(), AuditCodecError> {
    use proto::audit_ref::Position;
    match p {
        Some(Position::Outbox(o)) => ensure(o.partition <= 0xFFFF, "position.partition"),
        Some(Position::Head(h)) => ensure(h.seq >= 1, "position.seq"),
        Some(Position::Spool(s)) => ensure(
            id16(&s.node_id) && s.boot >= 1 && s.seq >= 1,
            "position.spool",
        ),
        Some(Position::Journal(j)) => ensure(id16(&j.node_id) && j.seq >= 1, "position.journal"),
        Some(Position::External(e)) => ensure(
            !matches!(
                proto::ExternalStore::try_from(e.store),
                Err(_) | Ok(proto::ExternalStore::Unspecified)
            ),
            "position.store",
        ),
        // a SEAM-02 CommitId: 16 bytes, never all zero
        Some(Position::Carried(c)) => ensure(id16(&c.commit_id), "position.carried"),
        None => Err(AuditCodecError::Missing("position")),
    }
}

/// `io.publication.superseded` (nv-stx3's rulings D2/D4 of 10 November 2026; SEAM-05 details): a system-only
/// integrity alarm on S1. Node-scope stream and target, no partition and no resource, outcome denied with the details'
/// `refusal_code`, storage's own system actor, and nothing of the PUT but its `CommitId` and, when the settler holds
/// it, its `RequestId` (the general rule: absent or 16 bytes).
// SEAM-18 INV-TEL-55: no foreign identifier anywhere in the envelope; never a namespace or tenant stream
fn superseded_rules(ev: &AuditEvent) -> Result<(), AuditCodecError> {
    let node_scope = |s: Option<&TelemetryScope>| {
        s.is_some_and(|s| {
            matches!(
                proto::ScopeKind::try_from(s.kind),
                Ok(proto::ScopeKind::Node)
            )
        })
    };
    let stream = ev.stream.as_ref();
    ensure(
        node_scope(stream.and_then(|s| s.scope.as_ref())),
        "stream.scope",
    )?;
    ensure(
        stream.is_some_and(|s| s.stream_kind == proto::StreamKind::S1 as i32),
        "stream.stream_kind",
    )?;
    ensure(
        stream.is_some_and(|s| s.partition.is_empty()),
        "stream.partition",
    )?;
    let target = ev.target.as_ref();
    ensure(
        node_scope(target.and_then(|t| t.scope.as_ref())),
        "target.scope",
    )?;
    ensure(
        target.is_some_and(|t| t.resource_kind.is_empty() && t.resource_id.is_empty()),
        "target.resource",
    )?;
    let denied = match ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
        Some(Outcome::Denied(d)) => d,
        _ => return Err(AuditCodecError::Invalid("outcome")),
    };
    ensure(
        ev.trace_id.is_empty() && ev.operation_id.is_empty() && ev.idempotency_digest.is_empty(),
        "correlation",
    )?;
    ensure(
        ev.reason.is_empty()
            && ev.diff.is_none()
            && ev.revisions.is_none()
            && ev.effective_permissions.is_none()
            && ev.extension.is_none(),
        "io.publication.superseded fields",
    )?;
    let superseded = match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::IoPublicationSuperseded(s)) => s,
        _ => return Err(AuditCodecError::Missing("details")),
    };
    ensure(denied.reason == superseded.refusal_code, "outcome.reason")?;
    ensure(
        matches!(
            ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(ActorForm::System(s)) if s.service == "nv-stx-storage"
        ),
        "actor",
    )
}

/// `adm.budget_grant.issued` (S4.19 T3; nv-stx3's ruling of 18 November 2026): the infrastructure T2 stream at system
/// scope, partition 0, and a system-scope target, so no tenant or namespace appears outside `details` (SEAM-18 0.16);
/// the actor is the PUT's principal, the one `details.actor` names.
fn budget_grant_rules(ev: &AuditEvent) -> Result<(), AuditCodecError> {
    let system = |s: Option<&TelemetryScope>| {
        s.is_some_and(|s| {
            matches!(
                proto::ScopeKind::try_from(s.kind),
                Ok(proto::ScopeKind::System)
            )
        })
    };
    let stream = ev.stream.as_ref();
    ensure(
        system(stream.and_then(|s| s.scope.as_ref())),
        "stream.scope",
    )?;
    ensure(
        stream.is_some_and(|s| s.stream_kind == proto::StreamKind::T2 as i32),
        "stream.stream_kind",
    )?;
    ensure(
        stream.is_some_and(|s| s.partition == [0, 0]),
        "stream.partition",
    )?;
    ensure(
        system(ev.target.as_ref().and_then(|t| t.scope.as_ref())),
        "target.scope",
    )?;
    let actor = match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::AdmBudgetGrantIssued(g)) => &g.actor,
        _ => return Err(AuditCodecError::Missing("details")),
    };
    ensure(
        matches!(
            ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(ActorForm::Principal(p)) if p.principal_id == *actor
        ),
        "details.actor",
    )
}

/// `ext.hook.denied` (S3.7 task 4b; nv-stx3's SEAM-18 ruling of 18 November 2026): an S1 record with no partition, the
/// outcome denied with the details' `refusal_code`, storage's own system actor and the refused request's `RequestId`.
/// A key's record has the namespace's scope on its stream and target (the forwarder's T1 stream); an overflow record
/// counts refusals of many namespaces, so its stream and target are the node's and it names no bucket. The bucket is in
/// the details only: no resource on the target.
fn hook_denied_rules(ev: &AuditEvent) -> Result<(), AuditCodecError> {
    let denied = match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::ExtHookDenied(h)) => h,
        _ => return Err(AuditCodecError::Missing("details")),
    };
    let want = if denied.overflow {
        proto::ScopeKind::Node
    } else {
        proto::ScopeKind::Namespace
    };
    let scoped = |s: Option<&TelemetryScope>| {
        s.is_some_and(|s| proto::ScopeKind::try_from(s.kind) == Ok(want))
    };
    let stream = ev.stream.as_ref();
    ensure(
        scoped(stream.and_then(|s| s.scope.as_ref())),
        "stream.scope",
    )?;
    ensure(
        stream.is_some_and(|s| s.stream_kind == proto::StreamKind::S1 as i32),
        "stream.stream_kind",
    )?;
    ensure(
        stream.is_some_and(|s| s.partition.is_empty()),
        "stream.partition",
    )?;
    let target = ev.target.as_ref();
    ensure(
        scoped(target.and_then(|t| t.scope.as_ref())),
        "target.scope",
    )?;
    ensure(
        target.is_some_and(|t| t.resource_kind.is_empty() && t.resource_id.is_empty()),
        "target.resource",
    )?;
    match ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
        Some(Outcome::Denied(d)) => ensure(d.reason == denied.refusal_code, "outcome.reason")?,
        _ => return Err(AuditCodecError::Invalid("outcome")),
    }
    ensure(id16(&ev.request_id), "request_id")?;
    ensure(
        ev.trace_id.is_empty() && ev.operation_id.is_empty() && ev.idempotency_digest.is_empty(),
        "correlation",
    )?;
    ensure(
        matches!(
            ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(ActorForm::System(s)) if s.service == "nv-stx-storage"
        ),
        "actor",
    )
}

/// Rules of one kind on the whole envelope (§3.5 "`rpc.request.rejected` envelope").
fn kind_rules(ev: &AuditEvent) -> Result<(), AuditCodecError> {
    if ev.kind_code == kinds::IO_PUBLICATION_SUPERSEDED {
        return superseded_rules(ev);
    }
    if ev.kind_code == kinds::ADM_BUDGET_GRANT_ISSUED {
        return budget_grant_rules(ev);
    }
    if ev.kind_code == kinds::EXT_HOOK_DENIED {
        return hook_denied_rules(ev);
    }
    if ev.kind_code != kinds::RPC_REQUEST_REJECTED {
        return Ok(());
    }
    // SEAM-18 INV-TEL-55: node scope only, no resource, nothing of the request but its RequestId
    let node_scope = |s: Option<&TelemetryScope>| {
        s.is_some_and(|s| {
            matches!(
                proto::ScopeKind::try_from(s.kind),
                Ok(proto::ScopeKind::Node)
            )
        })
    };
    ensure(
        node_scope(ev.stream.as_ref().and_then(|s| s.scope.as_ref())),
        "stream.scope",
    )?;
    // the node spool S1, sequenced per (node, boot), with no partition: a 16-byte value could carry a namespace
    ensure(
        ev.stream
            .as_ref()
            .is_some_and(|s| s.stream_kind == proto::StreamKind::S1 as i32),
        "stream.stream_kind",
    )?;
    ensure(
        ev.stream.as_ref().is_some_and(|s| s.partition.is_empty()),
        "stream.partition",
    )?;
    let target = ev.target.as_ref();
    ensure(
        node_scope(target.and_then(|t| t.scope.as_ref())),
        "target.scope",
    )?;
    ensure(
        target.is_some_and(|t| t.resource_kind.is_empty() && t.resource_id.is_empty()),
        "target.resource",
    )?;
    ensure(
        matches!(
            ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()),
            Some(Outcome::Denied(_))
        ),
        "outcome",
    )?;
    ensure(id16(&ev.request_id), "request_id")?;
    // a peer-chosen trace_id would name something of the request beyond its RequestId
    ensure(
        ev.trace_id.is_empty() && ev.operation_id.is_empty() && ev.idempotency_digest.is_empty(),
        "correlation",
    )?;
    ensure(
        ev.reason.is_empty()
            && ev.diff.is_none()
            && ev.revisions.is_none()
            && ev.effective_permissions.is_none()
            && ev.extension.is_none(),
        "rpc.request.rejected fields",
    )?;
    // a system actor only for an admitted peer; a forged peer is a local_peer, never named by its claim
    let rejected = match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::RpcRequestRejected(r)) => r,
        _ => return Err(AuditCodecError::Missing("details")),
    };
    // the record's RequestId is the first one it counts (a summary record's too, §3.7 "Rejection folding")
    ensure(ev.request_id == rejected.first_request_id, "request_id")?;
    let forged = rejected.reason == proto::RpcRejectReason::ForgedPeer as i32;
    let actor_ok = match ev.actor.as_ref().and_then(|a| a.actor.as_ref()) {
        // the peer's role as HELLO admission verified it: nvrpc/1 has the roles Lb and Storage only
        Some(ActorForm::System(s)) => {
            !forged
                && rejected.peer_verified
                && matches!(s.service.as_str(), "nv-stx-lb" | "nv-stx-storage")
        }
        Some(ActorForm::LocalPeer(_)) => forged && !rejected.peer_verified,
        _ => false,
    };
    ensure(actor_ok, "actor")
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
                    console_id: Vec::new(),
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

    /// A valid `ext.installation.configured` event (EX-D0-04 configure) whose details are `c`.
    fn configured(c: proto::ExtInstallationConfigured) -> AuditEvent {
        let mut ev = base();
        ev.kind_code = kinds::EXT_INSTALLATION_CONFIGURED;
        ev.details = Some(AuditDetails {
            details: Some(Details::ExtInstallationConfigured(c)),
        });
        ev
    }

    fn configured_ok() -> proto::ExtInstallationConfigured {
        proto::ExtInstallationConfigured {
            installation_id: vec![0x17; 16],
            artifact: vec![0x40; 32],
            generation: 1,
            old_revision: 1,
            new_revision: 2,
            old_settings_digest: vec![0x51; 32],
            new_settings_digest: vec![0x52; 32],
            schema_digest: vec![0x53; 32],
            changed_paths: "/a~1b\n/level\n/note".into(),
            paths_truncated: false,
        }
    }

    /// CT-TEL-60 ALLOW/DENY (EX-D0-04 configure; nv-stx3's SEAM-18 bounds): `ext.installation.configured` round-trips at
    /// its bounds (32 paths truncated, one path of 256 bytes, a create's empty old digest at revision 0) and the codec refuses,
    /// at encode and at decode, an unsorted or duplicated path list, more than 32 paths, a path over 256 bytes or not a
    /// pointer, truncated with fewer than 32 paths, a digest of the wrong length and a revision that does not advance
    /// by one.
    #[test]
    fn ct_tel_60_installation_configured_bounds() {
        let ok = configured_ok();
        let path = |i: usize| format!("/p{i:02}");
        let full: Vec<String> = (0..MAX_CONFIGURED_PATHS).map(path).collect();
        let create = proto::ExtInstallationConfigured {
            old_revision: 0,
            new_revision: 1,
            old_settings_digest: Vec::new(),
            ..ok.clone()
        };
        let longest = format!("/{}", "p".repeat(MAX_CONFIGURED_PATH_BYTES - 1));
        for c in [
            ok.clone(),
            create,
            proto::ExtInstallationConfigured {
                changed_paths: full.join("\n"),
                paths_truncated: true,
                ..ok.clone()
            },
            proto::ExtInstallationConfigured {
                changed_paths: longest,
                ..ok.clone()
            },
        ] {
            let ev = configured(c);
            let bytes = encode(&ev).unwrap();
            let d = decode(&bytes).unwrap();
            assert_eq!(d.event(), &ev);
            assert_eq!(d.kind().to_string(), "ext.installation.configured");
        }
        let with = |f: &dyn Fn(&mut proto::ExtInstallationConfigured)| {
            let mut c = ok.clone();
            f(&mut c);
            configured(c)
        };
        let over = format!("{}\n{}", full.join("\n"), path(99));
        let long = format!("/{}", "p".repeat(MAX_CONFIGURED_PATH_BYTES));
        for (ev, field) in [
            (
                with(&|c| c.changed_paths = "/level\n/a".into()),
                "details.changed_paths",
            ),
            (
                with(&|c| c.changed_paths = "/a\n/a".into()),
                "details.changed_paths",
            ),
            (
                with(&|c| c.changed_paths.clone_from(&over)),
                "details.changed_paths",
            ),
            (
                with(&|c| c.changed_paths.clone_from(&long)),
                "details.changed_paths",
            ),
            (
                with(&|c| c.changed_paths = String::new()),
                "details.changed_paths",
            ),
            (
                with(&|c| c.changed_paths = "level".into()),
                "details.changed_paths",
            ),
            (
                with(&|c| c.changed_paths = "/a~2".into()),
                "details.changed_paths",
            ),
            (
                with(&|c| c.changed_paths = "/a\t".into()),
                "details.changed_paths",
            ),
            (
                with(&|c| c.paths_truncated = true),
                "details.paths_truncated",
            ),
            (
                with(&|c| c.new_settings_digest = vec![0x52; 31]),
                "details.new_settings_digest",
            ),
            (
                with(&|c| c.old_settings_digest = vec![0x51; 33]),
                "details.old_settings_digest",
            ),
            (
                with(&|c| c.schema_digest = Vec::new()),
                "details.schema_digest",
            ),
            (with(&|c| c.artifact = vec![0x40; 31]), "details.artifact"),
            (
                with(&|c| {
                    c.old_revision = 0;
                    c.new_revision = 1;
                }),
                "details.old_settings_digest",
            ),
            (with(&|c| c.new_revision = 3), "details.new_revision"),
            (with(&|c| c.generation = 0), "details.generation"),
            (
                with(&|c| c.installation_id = vec![0; 16]),
                "details.installation_id",
            ),
        ] {
            assert_eq!(encode(&ev), Err(AuditCodecError::Invalid(field)), "{field}");
            assert_eq!(
                decode(&ev.encode_to_vec()).map(|_| ()),
                Err(AuditCodecError::Invalid(field)),
                "{field}"
            );
        }
    }

    /// CT-TEL-60 PRESERVE/DENY (S2.7 3e B1): `InstallStateCode` 6 `installed` round-trips as a removal's prior state,
    /// keeping its bytes; the next code, 7, is still unknown and refused by the decoder (the enum stays closed).
    #[test]
    fn ct_tel_60_install_state_installed_decodes_and_7_is_refused() {
        let removed = |prior_state: i32| {
            let mut ev = base();
            ev.kind_code = kinds::EXT_INSTALLATION_REMOVED;
            ev.details = Some(AuditDetails {
                details: Some(Details::ExtInstallationRemoved(
                    proto::ExtInstallationRemoved {
                        installation_id: vec![0x17; 16],
                        artifact_digest: vec![0x40; 32],
                        prior_state,
                        teardown: proto::ExtTeardownMode::Drain as i32,
                    },
                )),
            });
            ev
        };
        assert_eq!(proto::InstallStateCode::Installed as i32, 6);
        let ev = removed(proto::InstallStateCode::Installed as i32);
        let bytes = encode(&ev).unwrap();
        let d = decode(&bytes).unwrap();
        assert_eq!(d.bytes(), bytes.as_slice());
        assert_eq!(d.event(), &ev);
        assert_eq!(d.kind().to_string(), "ext.installation.removed");
        // 7 is no InstallStateCode: the encoder and, on bytes written past it, the decoder refuse it
        assert!(proto::InstallStateCode::try_from(7).is_err());
        let ev = removed(7);
        assert_eq!(
            encode(&ev),
            Err(AuditCodecError::Invalid("details.prior_state"))
        );
        assert_eq!(
            decode(&ev.encode_to_vec()).map(|_| ()),
            Err(AuditCodecError::Invalid("details.prior_state"))
        );
    }

    /// CT-TEL-60 ALLOW/DENY (S4.3): a `mgt.namespace.key_rewrap_step` admit (T1, namespace stream, target the key)
    /// round-trips keeping its bytes; a zero `key_id`, a zero `to_version` and the details under another kind's code
    /// are refused by the encoder and the decoder.
    #[test]
    fn ct_tel_60_key_rewrap_step_allow_and_deny() {
        let (tenant, namespace, key) = (vec![0x74; 16], vec![0x6e; 16], vec![0x6b; 16]);
        let rewrap = |key_id: Vec<u8>, to_version: u64| {
            let scope = TelemetryScope {
                kind: proto::ScopeKind::Namespace as i32,
                tenant_id: tenant.clone(),
                namespace_id: namespace.clone(),
                ..Default::default()
            };
            let mut ev = base();
            ev.kind_code = kinds::MGT_NAMESPACE_KEY_REWRAP_STEP;
            ev.stream = Some(proto::AuditStreamRef {
                scope: Some(scope.clone()),
                stream_kind: proto::StreamKind::T1 as i32,
                partition: vec![0, 0],
            });
            ev.source = Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: vec![7; 16],
                    service: "storage".into(),
                    boot_epoch: 2,
                    console_id: Vec::new(),
                })),
            });
            ev.actor = Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: vec![0x70; 16],
                    ..Default::default()
                })),
            });
            ev.target = Some(proto::AuditTarget {
                scope: Some(scope),
                resource_kind: "key".into(),
                resource_id: key.clone(),
            });
            ev.action = 139;
            ev.request_id = vec![0x72; 16];
            ev.idempotency_digest = vec![0x1d; 32];
            ev.details = Some(AuditDetails {
                details: Some(Details::MgtNamespaceKeyRewrapStep(
                    proto::MgtNamespaceKeyRewrapStep {
                        namespace_id: namespace.clone(),
                        key_id,
                        to_version,
                    },
                )),
            });
            ev
        };
        // ALLOW: the admit encodes, decodes to the same event, keeps its bytes and renders its kind
        let ev = rewrap(key.clone(), 2);
        let bytes = encode(&ev).unwrap();
        let d = decode(&bytes).unwrap();
        assert_eq!(d.bytes(), bytes.as_slice());
        assert_eq!(d.event(), &ev);
        assert_eq!(d.kind().to_string(), "mgt.namespace.key_rewrap_step");
        // DENY: a zero key_id and a zero to_version, at the encoder and on bytes written past it
        for (bad, field) in [
            (rewrap(vec![0; 16], 2), "details.key_id"),
            (rewrap(key.clone(), 0), "details.to_version"),
        ] {
            assert_eq!(encode(&bad), Err(AuditCodecError::Invalid(field)));
            assert_eq!(
                decode(&bad.encode_to_vec()).map(|_| ()),
                Err(AuditCodecError::Invalid(field))
            );
        }
        // DENY: the same details under another kind's code never pair with that kind
        let mut other = rewrap(key.clone(), 2);
        other.kind_code = kinds::MGT_NAMESPACE_LIMITS_UPDATED;
        let mismatch = AuditCodecError::DetailsMismatch {
            kind_code: kinds::MGT_NAMESPACE_LIMITS_UPDATED,
            member: Some(kinds::MGT_NAMESPACE_KEY_REWRAP_STEP),
        };
        assert_eq!(encode(&other), Err(mismatch.clone()));
        assert_eq!(decode(&other.encode_to_vec()).map(|_| ()), Err(mismatch));
    }

    /// CT-TEL-60 ALLOW/DENY (S4.10b2-1): a `mgt.namespace.security_domain_registered` record (T1, namespace stream,
    /// target the security domain) round-trips keeping its bytes; a zero `security_domain_id`, a zero `revision` and
    /// the details under another kind's code are refused by the encoder and the decoder.
    #[test]
    fn ct_tel_60_security_domain_registered_allow_and_deny() {
        let (tenant, namespace, domain) = (vec![0x74; 16], vec![0x6e; 16], vec![0x73; 16]);
        let register = |security_domain_id: Vec<u8>, revision: u64| {
            let scope = TelemetryScope {
                kind: proto::ScopeKind::Namespace as i32,
                tenant_id: tenant.clone(),
                namespace_id: namespace.clone(),
                ..Default::default()
            };
            let mut ev = base();
            ev.kind_code = kinds::MGT_NAMESPACE_SECURITY_DOMAIN_REGISTERED;
            ev.stream = Some(proto::AuditStreamRef {
                scope: Some(scope.clone()),
                stream_kind: proto::StreamKind::T1 as i32,
                partition: vec![0, 0],
            });
            ev.source = Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: vec![7; 16],
                    service: "storage".into(),
                    boot_epoch: 2,
                    console_id: Vec::new(),
                })),
            });
            ev.actor = Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: vec![0x70; 16],
                    ..Default::default()
                })),
            });
            ev.target = Some(proto::AuditTarget {
                scope: Some(scope),
                resource_kind: "security_domain".into(),
                resource_id: domain.clone(),
            });
            ev.action = 157;
            ev.request_id = vec![0x72; 16];
            ev.idempotency_digest = vec![0x1d; 32];
            ev.details = Some(AuditDetails {
                details: Some(Details::MgtNamespaceSecurityDomainRegistered(
                    proto::MgtNamespaceSecurityDomainRegistered {
                        namespace_id: namespace.clone(),
                        security_domain_id,
                        kms_audit_index: 41,
                        revision,
                    },
                )),
            });
            ev
        };
        // ALLOW: the record encodes, decodes to the same event, keeps its bytes and renders its kind
        let ev = register(domain.clone(), 1);
        let bytes = encode(&ev).unwrap();
        let d = decode(&bytes).unwrap();
        assert_eq!(d.bytes(), bytes.as_slice());
        assert_eq!(d.event(), &ev);
        assert_eq!(
            d.kind().to_string(),
            "mgt.namespace.security_domain_registered"
        );
        // DENY: a zero security_domain_id and a zero revision, at the encoder and on bytes written past it
        for (bad, field) in [
            (register(vec![0; 16], 1), "details.security_domain_id"),
            (register(domain.clone(), 0), "details.revision"),
        ] {
            assert_eq!(encode(&bad), Err(AuditCodecError::Invalid(field)));
            assert_eq!(
                decode(&bad.encode_to_vec()).map(|_| ()),
                Err(AuditCodecError::Invalid(field))
            );
        }
        // DENY: the same details under another kind's code never pair with that kind
        let mut other = register(domain.clone(), 1);
        other.kind_code = kinds::MGT_NAMESPACE_LIMITS_UPDATED;
        let mismatch = AuditCodecError::DetailsMismatch {
            kind_code: kinds::MGT_NAMESPACE_LIMITS_UPDATED,
            member: Some(kinds::MGT_NAMESPACE_SECURITY_DOMAIN_REGISTERED),
        };
        assert_eq!(encode(&other), Err(mismatch.clone()));
        assert_eq!(decode(&other.encode_to_vec()).map(|_| ()), Err(mismatch));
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

    fn set_stream(ev: &mut AuditEvent, kind: proto::StreamKind) {
        if let Some(st) = ev.stream.as_mut() {
            st.stream_kind = kind as i32;
        }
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
        // a namespace kind: admitted on S1 (the node spool), never J1 (§3.6 stream classes, C1a)
        set_stream(&mut ev, proto::StreamKind::S1);
        ev.details = None;
        ev.actor = Some(proto::Actor {
            actor: Some(ActorForm::Anonymous(proto::AnonymousActor {})),
        });
        ev.action = 0;
        // a request-head refusal (SEAM-07 §3.2 step 3): the operation is not classified yet
        ev.outcome = Some(denied("S3_HEADER_SECTION_TOO_LARGE"));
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

    /// CT-TEL-60 DENY/PRESERVE (M8): action 0 with a `denied` outcome is refused on a registered kind whose row has no
    /// `action_zero` (`s3.access.allowed`, `mgt.local_only.refused`); the same event on `s3.access.denied`, whose row
    /// has it, is accepted. Only the row's flag tells them apart.
    #[test]
    fn ct_tel_60_encoder_action_zero_needs_the_row_flag() {
        let mut ev = base();
        ev.kind_code = kinds::S3_ACCESS_DENIED;
        // a namespace kind: admitted on S1 (the node spool), never J1 (§3.6 stream classes, C1a)
        set_stream(&mut ev, proto::StreamKind::S1);
        ev.details = None;
        ev.actor = Some(proto::Actor {
            actor: Some(ActorForm::Anonymous(proto::AnonymousActor {})),
        });
        ev.action = 0;
        ev.outcome = Some(proto::AuditOutcome {
            outcome: Some(Outcome::Denied(proto::Denied {
                reason: "S3_HEADER_SECTION_TOO_LARGE".into(),
            })),
        });
        assert!(encode(&ev).is_ok(), "pre-parse s3.access.denied");
        assert!(kinds::lookup(kinds::S3_ACCESS_ALLOWED).is_some());
        ev.kind_code = kinds::S3_ACCESS_ALLOWED;
        assert_eq!(encode(&ev), Err(AuditCodecError::Missing("action")));
        ev.kind_code = kinds::MGT_LOCAL_ONLY_REFUSED;
        set_stream(&mut ev, proto::StreamKind::J1);
        ev.details = Some(AuditDetails {
            details: Some(Details::MgtLocalOnlyRefused(proto::MgtLocalOnlyRefused {
                common: Some(proto::MgtCommon {
                    origin: proto::MgtOrigin::LocalSocket as i32,
                    operation_name: "node.claim".into(),
                    route_registry_version: 1,
                    accepted_async: false,
                }),
                route: "/local/v1/node/claim".into(),
                transport: proto::LocalOnlyTransport::LocalSocket as i32,
                suppressed: 0,
            })),
        });
        assert_eq!(encode(&ev), Err(AuditCodecError::Missing("action")));
        ev.action = 1;
        assert!(encode(&ev).is_ok(), "the same refusal with its action");
    }

    /// DENY/PRESERVE: the singular walk refuses a field number twice in one level (top level, a sub-message, a field
    /// this build does not define) and two members of one oneof; the same bytes without the repeat are accepted.
    #[test]
    fn ct_tel_60_singular_fields() {
        let good = encode(&base()).unwrap();
        assert!(singular(&good, &EVENT).is_ok());
        let with = |extra: &[u8]| [good.as_slice(), extra].concat();
        // field 3 again, and field 8 (actor = anonymous) again
        let kind = with(&[0x18, 0x01]);
        assert_eq!(decode(&kind), Err(AuditCodecError::Malformed));
        let actor = with(&[0x42, 0x02, 0x2a, 0x00]);
        assert_eq!(decode(&actor), Err(AuditCodecError::Malformed));
        // an undefined field 30 twice; once is kept
        assert_eq!(
            decode(&with(&[0xf0, 0x01, 0x01, 0xf0, 0x01, 0x01])),
            Err(AuditCodecError::Malformed)
        );
        assert!(decode(&with(&[0xf0, 0x01, 0x01])).is_ok());
        // a sub-message level: actor carrying node_root then anonymous (two oneof members), or node_root twice
        let mut ev = base();
        let actor_bytes = ev.actor.take().unwrap().encode_to_vec();
        let no_actor = ev.encode_to_vec();
        let wrap = |inner: &[u8]| {
            let mut v = no_actor.clone();
            v.push(0x42);
            v.push(u8::try_from(inner.len()).unwrap());
            v.extend_from_slice(inner);
            v
        };
        assert!(decode(&wrap(&actor_bytes)).is_ok());
        assert_eq!(
            decode(&wrap(&[actor_bytes.as_slice(), &[0x2a, 0x00]].concat())),
            Err(AuditCodecError::Malformed)
        );
        assert_eq!(
            decode(&wrap(
                &[actor_bytes.as_slice(), actor_bytes.as_slice()].concat()
            )),
            Err(AuditCodecError::Malformed)
        );
    }

    /// DENY/PRESERVE: `DecodedAuditEvent`'s Debug shows the kind and lengths, never the bytes or a field value.
    #[test]
    fn decoded_debug_redacts() {
        let mut ev = base();
        ev.kind_code = kinds::MGT_LOCAL_ONLY_REFUSED;
        ev.reason = "operator-typed reason text".into();
        ev.details = Some(AuditDetails {
            details: Some(Details::MgtLocalOnlyRefused(proto::MgtLocalOnlyRefused {
                common: Some(proto::MgtCommon {
                    origin: proto::MgtOrigin::LocalSocket as i32,
                    operation_name: "node.claim".into(),
                    route_registry_version: 1,
                    accepted_async: false,
                }),
                route: "/local/v1/secret-route".into(),
                transport: proto::LocalOnlyTransport::LocalSocket as i32,
                suppressed: 0,
            })),
        });
        let bytes = encode(&ev).unwrap();
        let d = decode(&bytes).unwrap();
        let text = format!("{d:?}");
        assert!(text.contains("mgt.local_only.refused"), "{text}");
        assert!(text.contains(&format!("len: {}", bytes.len())), "{text}");
        for leak in ["operator-typed", "secret-route", "node.claim", "agent", "["] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
    }

    /// The raw field walker refuses a truncated level and a group.
    #[test]
    fn walker_refuses_truncation() {
        assert!(fields(&[0x0a, 0x05, 1, 2]).is_none());
        assert!(fields(&[0x0b]).is_none());
        assert_eq!(fields(&[0x08, 0x01]).unwrap().len(), 1);
    }

    /// The walker refuses a key above u32::MAX and a varint that overflows 64 bits, as prost does; the largest key
    /// (field 2^29-1, wire 0) and u64::MAX are accepted.
    #[test]
    fn walker_refuses_oversized_key_and_varint_overflow() {
        // key 2^32 + 8: field 2^29 + 1, wire 0 (masked to 32 bits it would read as field 1, so a truncating walk
        // accepts it; field 2^29 alone would mask to the refused field 0)
        assert!(fields(&[0x88, 0x80, 0x80, 0x80, 0x10, 0x00]).is_none());
        // key 0xFFFF_FFF8: field 2^29-1, wire 0
        assert_eq!(
            fields(&[0xf8, 0xff, 0xff, 0xff, 0x0f, 0x00]).unwrap(),
            vec![((1 << 29) - 1, 0, 5..6)]
        );
        let mut over = vec![0x08];
        over.extend([0xff; 9]);
        over.push(0x02);
        assert!(fields(&over).is_none());
        let mut max = vec![0x08];
        max.extend([0xff; 9]);
        max.push(0x01);
        assert_eq!(fields(&max).unwrap().len(), 1);
        let mut i = 0;
        assert_eq!(varint(&max[1..], &mut i), Some(u64::MAX));
    }

    /// The singular-field `Shape` table is the proto's message structure: at every level reached from `AuditEvent`,
    /// its `subs` are exactly the message-typed fields, and `oneof` is set exactly when the fields form one oneof.
    /// A message field added to `audit-event.v1.proto` without a row here fails this test (a missed row would leave
    /// that sub-message's duplicates unchecked).
    #[test]
    fn shape_table_matches_the_proto() {
        use std::collections::BTreeMap;
        /// message name -> (all fields in one oneof, [(number, type)])
        type Msgs = BTreeMap<String, (bool, Vec<(u32, String)>)>;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/telemetry/audit-event.v1.proto"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let mut msgs: Msgs = BTreeMap::new();
        let mut cur: Option<String> = None;
        let (mut in_oneof, mut oneof_fields, mut plain_fields) = (false, 0usize, 0usize);
        for raw in text.lines() {
            let line = raw.split("//").next().unwrap().trim();
            if let Some(rest) = line.strip_prefix("message ") {
                let name = rest.split_whitespace().next().unwrap().to_owned();
                msgs.insert(name.clone(), (false, vec![]));
                (in_oneof, oneof_fields, plain_fields) = (false, 0, 0);
                cur = (!line.ends_with("{}")).then_some(name);
                continue;
            }
            let Some(name) = cur.clone() else { continue };
            if line.starts_with("oneof ") {
                in_oneof = true;
                continue;
            }
            if line == "}" {
                if in_oneof {
                    in_oneof = false;
                } else {
                    msgs.get_mut(&name).unwrap().0 = oneof_fields > 0 && plain_fields == 0;
                    cur = None;
                }
                continue;
            }
            let toks: Vec<&str> = line
                .trim_end_matches(';')
                .split_whitespace()
                .filter(|t| *t != "optional")
                .collect();
            if let [ty, _field, "=", n] = toks.as_slice() {
                if in_oneof {
                    oneof_fields += 1;
                } else {
                    plain_fields += 1;
                }
                msgs.get_mut(&name)
                    .unwrap()
                    .1
                    .push((n.parse().unwrap(), (*ty).to_owned()));
            }
        }
        fn walk(msgs: &Msgs, name: &str, shape: &Shape, seen: &mut usize) {
            *seen += 1;
            let (oneof, fields) = &msgs[name];
            let mut want: Vec<(u32, &str)> = fields
                .iter()
                .filter(|(_, ty)| msgs.contains_key(ty))
                .map(|(n, ty)| (*n, ty.as_str()))
                .collect();
            want.sort_unstable();
            let mut have: Vec<u32> = shape.subs.iter().map(|(n, _)| *n).collect();
            have.sort_unstable();
            let want_numbers: Vec<u32> = want.iter().map(|(n, _)| *n).collect();
            assert_eq!(have, want_numbers, "message-typed fields of {name}");
            assert_eq!(shape.oneof, *oneof, "oneof flag of {name}");
            for (n, ty) in want {
                let (_, sub) = shape.subs.iter().find(|(m, _)| *m == n).unwrap();
                walk(msgs, ty, sub, seen);
            }
        }
        let mut seen = 0;
        walk(&msgs, "AuditEvent", &EVENT, &mut seen);
        // every level reached: the event, its 12 message fields and their descendants
        assert!(seen > 20, "walked only {seen} levels");
    }

    /// The largest `AuditRef` form of §3.5 (0.15): a namespace S1 stream (which has no partition) and a spool position.
    fn largest_ref() -> proto::AuditRef {
        proto::AuditRef {
            stream: Some(proto::AuditStreamRef {
                scope: Some(TelemetryScope {
                    kind: proto::ScopeKind::Namespace as i32,
                    node_id: vec![],
                    tenant_id: vec![0x74; 16],
                    namespace_id: vec![0x6e; 16],
                }),
                stream_kind: proto::StreamKind::S1 as i32,
                partition: vec![],
            }),
            event_id: vec![0xA0; 16],
            position: Some(proto::audit_ref::Position::Spool(proto::SpoolPosition {
                node_id: vec![0x6e; 16],
                boot: u32::MAX,
                seq: u64::MAX,
            })),
        }
    }

    /// The `AuditRef` bound (SEAM-18 0.15 §3.5): the largest real form fits the 128-byte bound and round-trips; a
    /// reference one byte over the bound is refused before it is parsed (SEAM-08 0.13 `AuditEvidence.persisted`), and
    /// one padded to exactly the bound with an unknown field is not canonical, so it is `Malformed`.
    #[test]
    fn audit_ref_bound_both_halves() {
        // the contract's number, written out (SEAM-18 §3.5; SEAM-08 §3.28), never read from the constant under test
        const BOUND: usize = 128;
        assert_eq!(MAX_AUDIT_REF_BYTES, BOUND);
        let r = largest_ref();
        let bytes = encode_audit_ref(&r).unwrap();
        assert!(bytes.len() <= BOUND, "{}", bytes.len());
        // hand-counted (SEAM-18 §3.5): stream 2 + (2 + 38 scope + 2 kind, no partition) = 44, event_id 18,
        // spool 2 + (18 node + 6 boot u32::MAX + 11 seq u64::MAX) = 37
        assert_eq!(bytes.len(), 99, "the largest form is 99 bytes");
        assert_eq!(decode_audit_ref(&bytes).unwrap(), r);
        let mut over = bytes.clone();
        over.resize(BOUND + 1, 0);
        assert_eq!(
            decode_audit_ref(&over).map_err(|e| e.reason()),
            Err("RefTooLarge".to_owned())
        );
        let mut at = bytes;
        // pad with an undefined length-delimited field (99) up to exactly the bound: within it, but not canonical
        let pad = BOUND - at.len() - 3;
        at.extend_from_slice(&[0x9A, 0x06, u8::try_from(pad).unwrap()]);
        at.resize(BOUND, 0x41);
        assert_eq!(at.len(), BOUND);
        assert_eq!(
            decode_audit_ref(&at).map_err(|e| e.reason()),
            Err("Malformed".to_owned())
        );
    }

    /// Q3 (SEAM-18 0.15 §3.5): only canonical bytes decode. DENY: an unknown field, a default written out, fields out
    /// of number order; PRESERVE: the same reference in its canonical encoding.
    #[test]
    fn audit_ref_canonical_both_halves() {
        let canonical = encode_audit_ref(&largest_ref()).unwrap();
        assert!(decode_audit_ref(&canonical).is_ok());
        let malformed = |b: &[u8]| decode_audit_ref(b).map_err(|e| e.reason());
        let mut unknown = canonical.clone();
        // field 8 as varint 1: since S6.20 E3b-1 field 8 is `carried`, so a second, wrongly typed position
        unknown.extend_from_slice(&[0x40, 0x01]);
        assert_eq!(malformed(&unknown), Err("Malformed".into()));
        // an external position with index 0 written out (`index` is implicit-presence)
        let ext = proto::AuditRef {
            stream: Some(proto::AuditStreamRef {
                scope: Some(TelemetryScope {
                    kind: proto::ScopeKind::System as i32,
                    ..TelemetryScope::default()
                }),
                stream_kind: proto::StreamKind::K1 as i32,
                partition: vec![],
            }),
            event_id: vec![0xA6; 16],
            position: Some(proto::audit_ref::Position::External(
                proto::ExternalPosition { store: 1, index: 0 },
            )),
        };
        let ext_bytes = encode_audit_ref(&ext).unwrap();
        assert!(decode_audit_ref(&ext_bytes).is_ok());
        let mut explicit = ext_bytes.clone();
        // the last field is `external {store: 1}` (3a 02 08 01): make it `external {store: 1, index: 0}`
        let n = explicit.len();
        explicit.truncate(n - 4);
        explicit.extend_from_slice(&[0x3A, 0x04, 0x08, 0x01, 0x10, 0x00]);
        assert_eq!(malformed(&explicit), Err("Malformed".into()));
        // event_id (18 bytes after the stream field) moved before the stream
        let st = 2 + usize::from(canonical[1]);
        let mut swapped = canonical[st..st + 18].to_vec();
        swapped.extend_from_slice(&canonical[..st]);
        swapped.extend_from_slice(&canonical[st + 18..]);
        assert_eq!(swapped.len(), canonical.len());
        assert_eq!(malformed(&swapped), Err("Malformed".into()));
    }

    /// MED-2 (SEAM-18 0.15 §3.5): each stream kind fixes its partition and its position. PRESERVE: one valid reference
    /// per kind; DENY: each with the partition or the position of another kind.
    #[test]
    fn audit_ref_kind_fixes_partition_and_position() {
        use proto::StreamKind as K;
        use proto::audit_ref::Position as P;
        let node = vec![0x6e; 16];
        let ext = |store: proto::ExternalStore| {
            P::External(proto::ExternalPosition {
                store: store as i32,
                index: 3,
            })
        };
        let cases: [(K, Vec<u8>, P); 7] = [
            (
                K::T1,
                vec![0x00, 0x07],
                P::Outbox(proto::OutboxPosition {
                    partition: 7,
                    commit_order: 1,
                }),
            ),
            (
                K::T2,
                vec![0x00, 0x03],
                P::Head(proto::HeadPosition { seq: 1 }),
            ),
            (
                K::S1,
                vec![],
                P::Spool(proto::SpoolPosition {
                    node_id: node.clone(),
                    boot: 1,
                    seq: 1,
                }),
            ),
            (
                K::J1,
                vec![],
                P::Journal(proto::JournalPosition {
                    node_id: node.clone(),
                    seq: 1,
                }),
            ),
            (K::K1, vec![], ext(proto::ExternalStore::Kms)),
            (K::V1, vec![], ext(proto::ExternalStore::Verifier)),
            (K::C1, vec![], ext(proto::ExternalStore::Console)),
        ];
        let make = |k: K, partition: Vec<u8>, p: P| proto::AuditRef {
            stream: Some(proto::AuditStreamRef {
                scope: Some(TelemetryScope {
                    kind: proto::ScopeKind::Node as i32,
                    node_id: node.clone(),
                    ..TelemetryScope::default()
                }),
                stream_kind: k as i32,
                partition,
            }),
            event_id: vec![0xA0; 16],
            position: Some(p),
        };
        let reason = |r: &proto::AuditRef| encode_audit_ref(r).map_err(|e| e.reason());
        for (i, (k, part, pos)) in cases.iter().enumerate() {
            let ok = make(*k, part.clone(), pos.clone());
            assert!(reason(&ok).is_ok(), "{k:?}: {:?}", reason(&ok));
            let bytes = encode_audit_ref(&ok).unwrap();
            assert_eq!(decode_audit_ref(&bytes).unwrap(), ok, "{k:?}");
            // another kind's position (the next one round the table) is refused
            let (_, _, other) = &cases[(i + 1) % cases.len()];
            assert_eq!(
                reason(&make(*k, part.clone(), other.clone())),
                Err("Invalid(position)".into()),
                "{k:?} with {other:?}"
            );
            // a partition of the wrong shape: T1/T2 need two bytes, the others none
            let wrong = if part.is_empty() {
                vec![0x00, 0x07]
            } else {
                vec![]
            };
            assert_eq!(
                reason(&make(*k, wrong, pos.clone())),
                Err("Invalid(stream.partition)".into()),
                "{k:?}"
            );
        }
        // a T1 partition that is not the outbox partition
        let (k, _, pos) = &cases[0];
        assert_eq!(
            reason(&make(*k, vec![0x00, 0x08], pos.clone())),
            Err("Invalid(stream.partition)".into())
        );
    }

    /// S6.20 E3b-1: a T1 event carried by its commit's carrier record. PRESERVE: a T1 `carried` reference (any 2-byte
    /// partition, since it has no outbox partition to agree with) round-trips byte for byte and its largest form stays
    /// under the 99-byte maximum, its carried member pinned byte for byte; DENY: a non-canonical carried encoding
    /// (commit_id twice, the member out of order), a commit_id that is not 16 non-zero bytes, a carried position under
    /// every other kind, a T1 partition of the wrong shape, and carried beside a second position.
    #[test]
    fn audit_ref_carried_is_t1_only_both_halves() {
        use proto::StreamKind as K;
        use proto::audit_ref::Position as P;
        let commit = vec![0x63; 16];
        let carried = |commit_id: Vec<u8>| P::Carried(proto::CarriedPosition { commit_id });
        let make = |k: K, partition: Vec<u8>, p: P| proto::AuditRef {
            stream: Some(proto::AuditStreamRef {
                scope: Some(TelemetryScope {
                    kind: proto::ScopeKind::Namespace as i32,
                    node_id: vec![],
                    tenant_id: vec![0x74; 16],
                    namespace_id: vec![0x6e; 16],
                }),
                stream_kind: k as i32,
                partition,
            }),
            event_id: vec![0xA0; 16],
            position: Some(p),
        };
        let reason = |r: &proto::AuditRef| encode_audit_ref(r).map_err(|e| e.reason());
        for partition in [vec![0x01, 0x2c], vec![0x00, 0x00], vec![0xff, 0xff]] {
            let ok = make(K::T1, partition, carried(commit.clone()));
            let bytes = encode_audit_ref(&ok).unwrap();
            assert_eq!(decode_audit_ref(&bytes).unwrap(), ok);
            // hand-counted: stream 2 + (2 + 38 scope + 2 kind + 4 partition) = 48, event_id 18, carried 2 + 18 = 20;
            // a commit_id is always 16 bytes, so this is also its largest form (the S1 spool form stays the 99 maximum)
            assert_eq!(bytes.len(), 86);
            assert!(bytes.len() <= encode_audit_ref(&largest_ref()).unwrap().len());
            // the canonical carried member, written out: field 8 (42), 18 bytes, then commit_id as CarriedPosition
            // field 1 (0a), 16 bytes; nothing else, last in the reference
            let mut tail = vec![0x42, 0x12, 0x0A, 0x10];
            tail.extend_from_slice(&commit);
            assert!(bytes.ends_with(&tail), "{bytes:02x?}");
        }
        // Q3 for the carried member (SEAM-08 co-owner): commit_id written twice inside it is not canonical
        let canonical =
            encode_audit_ref(&make(K::T1, vec![0x01, 0x2c], carried(commit.clone()))).unwrap();
        let mut twice = canonical[..canonical.len() - 20].to_vec();
        twice.extend_from_slice(&[0x42, 0x24, 0x0A, 0x10]);
        twice.extend_from_slice(&commit);
        twice.extend_from_slice(&[0x0A, 0x10]);
        twice.extend_from_slice(&commit);
        assert_eq!(
            decode_audit_ref(&twice).map_err(|e| e.reason()),
            Err("Malformed".to_owned())
        );
        // and the carried member moved before event_id (fields out of number order)
        let st = 2 + usize::from(canonical[1]);
        let mut swapped = canonical[..st].to_vec();
        swapped.extend_from_slice(&canonical[canonical.len() - 20..]);
        swapped.extend_from_slice(&canonical[st..canonical.len() - 20]);
        assert_eq!(swapped.len(), canonical.len());
        assert_eq!(
            decode_audit_ref(&swapped).map_err(|e| e.reason()),
            Err("Malformed".to_owned())
        );
        // the commit_id is a SEAM-02 CommitId: 16 bytes, never all zero
        for bad in [vec![], vec![0; 16], vec![0x63; 15], vec![0x63; 17]] {
            assert_eq!(
                reason(&make(K::T1, vec![0x01, 0x2c], carried(bad.clone()))),
                Err("Invalid(position.carried)".into()),
                "{bad:?}"
            );
        }
        // T1 only: under every other kind (with that kind's partition shape) the position is refused
        for (k, partition) in [
            (K::T2, vec![0x01, 0x2c]),
            (K::S1, vec![]),
            (K::J1, vec![]),
            (K::K1, vec![]),
            (K::V1, vec![]),
            (K::C1, vec![]),
        ] {
            assert_eq!(
                reason(&make(k, partition, carried(commit.clone()))),
                Err("Invalid(position)".into()),
                "{k:?}"
            );
        }
        // T1's partition is still two bytes
        for partition in [vec![], vec![0x01], vec![0x00, 0x01, 0x2c]] {
            assert_eq!(
                reason(&make(K::T1, partition.clone(), carried(commit.clone()))),
                Err("Invalid(stream.partition)".into()),
                "{partition:?}"
            );
        }
        // exactly one position: carried beside an outbox position, in either order, is refused on the wire
        let one =
            encode_audit_ref(&make(K::T1, vec![0x01, 0x2c], carried(commit.clone()))).unwrap();
        let outbox = [0x1A, 0x05, 0x08, 0xAC, 0x02, 0x10, 0x01]; // outbox {partition: 300, commit_order: 1}
        let (head, tail) = one.split_at(one.len() - 20);
        let mut before = head.to_vec();
        before.extend_from_slice(&outbox);
        before.extend_from_slice(tail);
        let mut after = one.clone();
        after.extend_from_slice(&outbox);
        for two in [before, after] {
            assert_eq!(
                decode_audit_ref(&two).map_err(|e| e.reason()),
                Err("Malformed".to_owned())
            );
        }
        // a field 9 is a true unknown field: not canonical
        let mut unknown = one;
        unknown.extend_from_slice(&[0x48, 0x01]);
        assert_eq!(
            decode_audit_ref(&unknown).map_err(|e| e.reason()),
            Err("Malformed".to_owned())
        );
    }

    /// The `AuditRef` refusals (SEAM-18 0.15 §3.5): each one paired with the valid reference it differs from.
    #[test]
    fn audit_ref_refusals_with_pairs() {
        let ok = largest_ref();
        assert!(encode_audit_ref(&ok).is_ok());
        let refuse = |f: &dyn Fn(&mut proto::AuditRef)| {
            let mut r = largest_ref();
            f(&mut r);
            encode_audit_ref(&r).map_err(|e| e.reason())
        };
        let spool = |r: &mut proto::AuditRef| match r.position.as_mut() {
            Some(proto::audit_ref::Position::Spool(s)) => s.clone(),
            _ => unreachable!(),
        };
        assert_eq!(
            refuse(&|r| r.position = None),
            Err("Missing(position)".into())
        );
        assert_eq!(refuse(&|r| r.stream = None), Err("Missing(stream)".into()));
        assert_eq!(
            refuse(&|r| r.event_id = vec![0; 16]),
            Err("Invalid(event_id)".into())
        );
        assert_eq!(
            refuse(&|r| {
                let mut s = spool(r);
                s.boot = 0;
                r.position = Some(proto::audit_ref::Position::Spool(s));
            }),
            Err("Invalid(position.spool)".into())
        );
        assert_eq!(
            refuse(&|r| r.position =
                Some(proto::audit_ref::Position::Outbox(proto::OutboxPosition {
                    partition: 0x1_0000,
                    commit_order: 1,
                }))),
            Err("Invalid(position.partition)".into())
        );
        assert_eq!(
            refuse(&|r| r.position = Some(proto::audit_ref::Position::External(
                proto::ExternalPosition { store: 0, index: 1 }
            ))),
            Err("Invalid(position.store)".into())
        );
        // two positions, and a repeated event_id: refused on the wire (§3.5 "Singular")
        let bytes = encode_audit_ref(&ok).unwrap();
        let mut two = bytes;
        two.extend_from_slice(&[0x22, 0x02, 0x08, 0x01]); // a second position, `head {seq: 1}`
        assert_eq!(
            decode_audit_ref(&two).map_err(|e| e.reason()),
            Err("Malformed".into())
        );
        // the repeated field stays inside the size bound (99 + 18), so the walk is what refuses it
        let mut repeated = encode_audit_ref(&ok).unwrap();
        assert!(decode_audit_ref(&repeated).is_ok());
        repeated.push(0x12);
        repeated.push(16);
        repeated.extend_from_slice(&[0xA1; 16]);
        assert_eq!(
            decode_audit_ref(&repeated).map_err(|e| e.reason()),
            Err("Malformed".into())
        );
    }
}
