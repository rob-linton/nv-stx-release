//! The card's console-binding journal payloads (SEAM-23 §3.5.1, `schemas/records/con/host-journal-con.v1.cddl`),
//! `payload_version` 1: the one encoder and decoder of record `0x8021` `ConsoleBinding` and of the console claims'
//! `0x8023` body `console-claim-v1` (kinds 1 `console_pairing`, 2 `transfer`, 3 `reauthorization`; nv-stx3's ruling R1
//! of 7 November 2026), and of record `0x8020` `ConsumedClaim`. The agent calls these and never decodes CBOR itself.
//! Slice 2a (rulings R-S1 and R-S2) adds claim state 2 `authorized` with body keys 6 `sealed` and 7 `seal_key_epoch`,
//! still at payload version 1. Slice 3b (owner rulings OQ-3 and OQ-4 of 7 November 2026), still at payload version 1:
//! state 2 also carries keys 8 `expires_at_unix_ms`, 9 `console_id` and 10 `console_role`; state 3 `failed` carries
//! key 11 `cause` and nothing sealed; and the `0x8020` codec.
//!
//! `0x8023` presence rules (the decoder refuses each with [`CodecError::Rule`]): keys 6-10 exactly in state 2, key 11
//! exactly in state 3. `0x8020` rules: both IDs non-zero, key 2 a console claim kind, key 3 exactly 32 bytes.
//!
//! Each payload is one `nvstx-dcbor-v1` item (SEAM-02 §3.16b, through `nv-stx-dcbor`) with integer keys, decoded
//! strictly: a non-canonical encoding, an unknown key and an unknown `payload_version` are refused, never skipped.
//! Every ID is checked through its SEAM-02 constructor, so an all-zero one is refused (INV-DM-24). Each encoder refuses a
//! value its decoder would refuse, and `decode(encode(x)) == x`. The golden vectors come from the independent reference
//! `tools/fixture-ref/con_host_journal_ref.py`, written from the CDDL, never from this codec.
//!
//! `0x8021` rules beyond the CDDL (§3.5.1; the decoder refuses each with [`CodecError::Rule`]):
//! - key 6 `binding_generation` (≥ 1) is in every frame;
//! - keys 22 `binding_floor` and 23 `revocation-clamps` are present exactly on a `pending` frame, and there key 6 is
//!   key 22 + 1 (the reservation, OD-CON-29);
//! - the clamp map holds at most [`MAX_CLAMPS`] entries, each with a clamp of 1 up to its signed bound;
//! - keys 5, 7-11, 13 and 16-18 ([`Established`]) are absent from a `pending` frame, present on an `active`,
//!   `transferring` or `revoked` one, and all present or all absent on a `removed` one (a pending record moved straight
//!   to `removed` keeps only the pending keys);
//! - key 2 is an `https://` URL of at most [`MAX_CONSOLE_URL`] bytes, key 3 at most [`MAX_CONSOLE_IDENTITY`] bytes;
//!   keys 11 and 12 hold §3.5.3 codes in strictly ascending order;
//! - key 20 `transfer-pending` has no CDDL until the transfer slice (§3.7.2): the decoder refuses it and nothing writes
//!   it;
//! - key 19 (WP-D1-01 T5 receipts) is `[revision uint >= 1, digest bstr .size 32]` ([`DesiredSeen`]), the last accepted
//!   desired-state receipt (§3.15.3); the seam CDDL's `? 19: uint` is owed this shape.
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use core::fmt;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::{ConsoleBindingId, ConsoleId, EnrollmentClaimId, RequestId};

use crate::action_groups::ActionGroup;

/// Record type `0x8020` `ConsumedClaim` (SEAM-19 §3.20; payload SEAM-23 §3.5.1; critical).
pub const CONSUMED_RECORD_TYPE: u16 = 0x8020;
/// Record type `0x8021` `ConsoleBinding` (SEAM-19 §3.20; payload SEAM-23 §3.5.1; critical).
pub const BINDING_RECORD_TYPE: u16 = 0x8021;
/// Record type `0x8023` `EnrollmentClaim` (SEAM-19 §3.20; envelope SEAM-17 §3.13.1, console bodies SEAM-23; critical).
pub const CLAIM_RECORD_TYPE: u16 = 0x8023;
/// The one payload version these codecs read and write.
pub const PAYLOAD_VERSION: u16 = 1;
/// The longest key 2 `console_url`, in bytes (§3.5.1).
pub const MAX_CONSOLE_URL: usize = 2048;
/// The longest key 3 `console_identity`, in bytes (§3.4.2 `expected_console_identity`).
pub const MAX_CONSOLE_IDENTITY: usize = 253;
/// The clamp map's cap (§3.5.1 "Cap").
pub const MAX_CLAMPS: usize = 64;

/// Key 14 (§3.5.1, §3.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingState {
    /// 0
    Pending,
    /// 1
    Active,
    /// 2
    Transferring,
    /// 3
    Revoked,
    /// 4
    Removed,
}

impl BindingState {
    /// The state's code.
    pub const fn code(self) -> u64 {
        match self {
            BindingState::Pending => 0,
            BindingState::Active => 1,
            BindingState::Transferring => 2,
            BindingState::Revoked => 3,
            BindingState::Removed => 4,
        }
    }

    fn from_code(c: u64) -> Option<Self> {
        Some(match c {
            0 => BindingState::Pending,
            1 => BindingState::Active,
            2 => BindingState::Transferring,
            3 => BindingState::Revoked,
            4 => BindingState::Removed,
            _ => return None,
        })
    }

    /// The SEAM-17 §3.17.2 `BindingState` name.
    pub const fn name(self) -> &'static str {
        match self {
            BindingState::Pending => "pending",
            BindingState::Active => "active",
            BindingState::Transferring => "transferring",
            BindingState::Revoked => "revoked",
            BindingState::Removed => "removed",
        }
    }
}

/// Key 16 (§3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleRole {
    /// 0
    Production,
    /// 1
    Pdk,
}

impl ConsoleRole {
    /// The role's code (0x8021 key 16, console-claim-v1 key 10).
    pub const fn code(self) -> u64 {
        match self {
            ConsoleRole::Production => 0,
            ConsoleRole::Pdk => 1,
        }
    }

    /// The role of `code`, or `None`.
    pub fn from_code(c: u64) -> Option<Self> {
        match c {
            0 => Some(ConsoleRole::Production),
            1 => Some(ConsoleRole::Pdk),
            _ => None,
        }
    }

    /// The §3.4.2 wire name (`production`, `pdk`).
    pub const fn name(self) -> &'static str {
        match self {
            ConsoleRole::Production => "production",
            ConsoleRole::Pdk => "pdk",
        }
    }

    /// The role named `name`, or `None`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "production" => Some(ConsoleRole::Production),
            "pdk" => Some(ConsoleRole::Pdk),
            _ => None,
        }
    }
}

/// `console-pin` key 1: the trust reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustRef {
    /// `0`: the provisioned console trust.
    Provisioned,
    /// `{1: SHA-256 of the CA file}`.
    CaSha256([u8; 32]),
}

/// Key 4 `console-pin` (§3.5.1): the expected trust, plus an optional SPKI SHA-256 pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsolePin {
    /// Key 1.
    pub trust: TrustRef,
    /// Key 2.
    pub spki_sha256: Option<[u8; 32]>,
}

/// One key 23 entry: (`id`, `subject`) → (`signed_bound`, `clamp`) (§3.5.1; SEAM-13 §3.16 rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationClamp {
    /// The feed entry's `RevocationId` raw bytes.
    pub id: [u8; 16],
    /// The `ConsoleBinding` subject: this card's own `node_id` raw bytes.
    pub subject: [u8; 16],
    /// `below_binding_generation` as signed, at the apply that set the clamp (≥ 1).
    pub signed_bound: u64,
    /// The bound the card enforces (1 ≤ clamp ≤ signed_bound).
    pub clamp: u64,
}

/// The reservation keys of a `pending` frame (§3.4.1, §3.5.1; OD-CON-29).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    /// Key 22: the console-binding floor read before this reservation.
    pub binding_floor: u64,
    /// Key 23: the cumulative clamp map, strictly ascending by (`id`, `subject`), at most [`MAX_CLAMPS`] entries.
    pub clamps: Vec<RevocationClamp>,
}

/// Keys 5, 7-11, 13 and 16-18: present exactly when the binding has been established by a redeem (§3.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Established {
    /// Key 5.
    pub console_id: ConsoleId,
    /// Key 7 (≥ 1).
    pub credential_generation: u64,
    /// Key 8.
    pub key_epoch: u64,
    /// Key 9: DER, leaf first, at least one.
    pub credential_chain: Vec<Vec<u8>>,
    /// Key 10, Unix seconds (console clock).
    pub credential_not_after: u64,
    /// Key 11: strictly ascending.
    pub delegated_actions: Vec<ActionGroup>,
    /// Key 13.
    pub delegation_revision: u64,
    /// Key 16.
    pub console_role: ConsoleRole,
    /// Key 17: SPKI DER.
    pub desired_state_key: Vec<u8>,
    /// Key 18: journal seq.
    pub established_at: u64,
}

/// Key 19 (WP-D1-01 T5 receipts, code first): `[revision uint >= 1, digest bstr .size 32]`, the revision and the
/// SHA-256 of the `DeviceDesiredState` CBOR of the last desired-state receipt the card accepted (§3.15.3 "journals the
/// revision number and digest in the binding record (key 19)"). The seam CDDL's `? 19: uint` is owed this shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesiredSeen {
    /// The receipt's `revision` (≥ 1).
    pub revision: u64,
    /// The receipt's digest of the `DeviceDesiredState` CBOR.
    pub digest: [u8; 32],
}

/// A `0x8021` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleBinding {
    /// Key 1.
    pub binding_id: ConsoleBindingId,
    /// Key 2.
    pub console_url: String,
    /// Key 3: the expected console identity (the URL's host).
    pub console_identity: String,
    /// Key 4.
    pub console_pin: ConsolePin,
    /// Key 6 (≥ 1): in a pending record, the card's reservation g.
    pub binding_generation: u64,
    /// Keys 5, 7-11, 13, 16-18.
    pub established: Option<Established>,
    /// Key 12: the card-side ceiling, strictly ascending.
    pub card_ceiling: Vec<ActionGroup>,
    /// Key 14.
    pub state: BindingState,
    /// Key 15.
    pub channel_enabled: bool,
    /// Key 19: the last accepted desired-state receipt's revision and digest (§3.15.3).
    pub last_desired_revision: Option<DesiredSeen>,
    /// Key 21.
    pub revoked_credential_floor: Option<u64>,
    /// Keys 22 and 23.
    pub reservation: Option<Reservation>,
}

/// What the node administrator's registration fixes in a pending record (SEAM-17 §3.17.2 body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTarget {
    /// Key 2.
    pub console_url: String,
    /// Key 3.
    pub console_identity: String,
    /// Key 4.
    pub console_pin: ConsolePin,
    /// Key 12, strictly ascending.
    pub card_ceiling: Vec<ActionGroup>,
    /// Key 15.
    pub channel_enabled: bool,
}

/// The `console_pairing` reservation's pending record (§3.4.1, §3.5.1): keys 1-4, 6, 12, 14 = 0, 15, 22 and 23, with
/// key 6 = `binding_floor` + 1 and the clamp map `clamps`.
///
/// # Errors
/// [`CodecError::Rule`] when `binding_floor` is `u64::MAX` (there is no g: the route answers `DM_GENERATION_OVERFLOW`
/// before it builds a record), or when the record breaks any other rule [`encode_binding`] checks.
pub fn pending_binding(
    binding_id: ConsoleBindingId,
    target: PendingTarget,
    binding_floor: u64,
    clamps: Vec<RevocationClamp>,
) -> Res<ConsoleBinding> {
    let g = binding_floor.checked_add(1).ok_or(CodecError::Rule(
        "binding_floor is u64::MAX: there is no reservation",
    ))?;
    let b = ConsoleBinding {
        binding_id,
        console_url: target.console_url,
        console_identity: target.console_identity,
        console_pin: target.console_pin,
        binding_generation: g,
        established: None,
        card_ceiling: target.card_ceiling,
        state: BindingState::Pending,
        channel_enabled: target.channel_enabled,
        last_desired_revision: None,
        revoked_credential_floor: None,
        reservation: Some(Reservation {
            binding_floor,
            clamps,
        }),
    };
    check_binding(&b)?;
    Ok(b)
}

/// The card's console-binding floor: the maximum key 6 over every `0x8021` record, pending, expired and removed ones
/// included, or 0 when there is none (SEAM-23 §3.5.1; SEAM-13 §3.16 "The `ConsoleBinding` subject").
pub fn binding_floor<'a>(records: impl IntoIterator<Item = &'a ConsoleBinding>) -> u64 {
    records
        .into_iter()
        .map(|r| r.binding_generation)
        .max()
        .unwrap_or(0)
}

/// The console claim kinds of a `0x8023` record (SEAM-17 §3.17.1 codes 1-3, SEAM-23's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleClaimKind {
    /// 1 `console_pairing`
    ConsolePairing,
    /// 2 `transfer`
    Transfer,
    /// 3 `reauthorization`
    Reauthorization,
}

impl ConsoleClaimKind {
    /// The kind's code.
    pub const fn code(self) -> u64 {
        match self {
            ConsoleClaimKind::ConsolePairing => 1,
            ConsoleClaimKind::Transfer => 2,
            ConsoleClaimKind::Reauthorization => 3,
        }
    }

    fn from_code(c: u64) -> Option<Self> {
        Some(match c {
            1 => ConsoleClaimKind::ConsolePairing,
            2 => ConsoleClaimKind::Transfer,
            3 => ConsoleClaimKind::Reauthorization,
            _ => return None,
        })
    }
}

/// `console-claim-v1` key 4 (rulings R1, R-S2 and OQ-4 of 7 November 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimState {
    /// 1: journalled with the pending binding; the console has not answered yet.
    Pending,
    /// 2: the console's `201` was checked and its secrets are sealed in keys 6 and 7.
    Authorized,
    /// 3: the claim ended without a consumption; key 11 says why, and nothing is sealed any more.
    Failed,
}

impl ClaimState {
    /// The state's code.
    pub const fn code(self) -> u64 {
        match self {
            ClaimState::Pending => 1,
            ClaimState::Authorized => 2,
            ClaimState::Failed => 3,
        }
    }

    fn from_code(c: u64) -> Option<Self> {
        Some(match c {
            1 => ClaimState::Pending,
            2 => ClaimState::Authorized,
            3 => ClaimState::Failed,
            _ => return None,
        })
    }

    /// The management view's name (`pending`, `authorized`, `failed`).
    pub const fn name(self) -> &'static str {
        match self {
            ClaimState::Pending => "pending",
            ClaimState::Authorized => "authorized",
            ClaimState::Failed => "failed",
        }
    }
}

/// `console-claim-v1` key 11 `cause` of a `failed` claim (owner ruling OQ-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimCause {
    /// 1: the console's administrator denied the authorization.
    Denied,
    /// 2: the console reported the authorization expired, or the card found it past its give-up point at start.
    Expired,
    /// 3: the console reported it consumed and did not re-deliver.
    Consumed,
    /// 4: the console answered `CON_OWNER_CONFLICT`.
    OwnerConflict,
    /// 5: the console does not know the authorization or the device code (the concealed 404).
    Unknown,
    /// 6: the console refused the card's proof of possession.
    PopRefused,
    /// 7: the claim's seal did not open at start, so its secrets were never sent.
    Unsealable,
    /// 8: the card gave up polling at `expires_at` + the grace period.
    ExpiredLocal,
}

impl ClaimCause {
    /// Every cause, in code order.
    pub const ALL: [ClaimCause; 8] = [
        ClaimCause::Denied,
        ClaimCause::Expired,
        ClaimCause::Consumed,
        ClaimCause::OwnerConflict,
        ClaimCause::Unknown,
        ClaimCause::PopRefused,
        ClaimCause::Unsealable,
        ClaimCause::ExpiredLocal,
    ];

    /// The cause's code.
    pub const fn code(self) -> u64 {
        match self {
            ClaimCause::Denied => 1,
            ClaimCause::Expired => 2,
            ClaimCause::Consumed => 3,
            ClaimCause::OwnerConflict => 4,
            ClaimCause::Unknown => 5,
            ClaimCause::PopRefused => 6,
            ClaimCause::Unsealable => 7,
            ClaimCause::ExpiredLocal => 8,
        }
    }

    /// The cause of `code`, or `None`.
    pub fn from_code(c: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.code() == c)
    }

    /// The management view's name.
    pub const fn name(self) -> &'static str {
        match self {
            ClaimCause::Denied => "denied",
            ClaimCause::Expired => "expired",
            ClaimCause::Consumed => "consumed",
            ClaimCause::OwnerConflict => "owner_conflict",
            ClaimCause::Unknown => "unknown",
            ClaimCause::PopRefused => "pop_refused",
            ClaimCause::Unsealable => "unsealable",
            ClaimCause::ExpiredLocal => "expired_local",
        }
    }
}

/// The length of key 6 `sealed`: a 12-byte nonce, the 89-byte `nvstx-dcbor-v1` plaintext `{1: dz bstr16, 2:
/// request_nonce bstr32, 3: device_code bstr32}` encrypted with AES-256-GCM, and its 16-byte tag (ruling R-S1).
pub const SEALED_LEN: usize = 117;

/// Keys 6 and 7 of an `authorized` claim (ruling R-S1): the sealed secrets of the console's `201` and the `MK` key
/// epoch they were sealed under. This crate only carries the bytes; the agent seals and opens them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedSecrets {
    /// Key 6: nonce(12) ‖ ciphertext ‖ tag(16), exactly [`SEALED_LEN`] bytes.
    pub sealed: Vec<u8>,
    /// Key 7 (≥ 1).
    pub seal_key_epoch: u64,
}

/// Keys 8-10 of an `authorized` claim (owner ruling OQ-3): what the console's `201` said, kept so a restart can resume
/// the redeem with its deadline and check the `200` against the same console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuedFacts {
    /// Key 8 (≥ 1): the card's wall clock at the `201` plus its `expires_in`, Unix milliseconds.
    pub expires_at_unix_ms: u64,
    /// Key 9: the `201`'s `console_id`.
    pub console_id: ConsoleId,
    /// Key 10: the `201`'s `console_role`.
    pub console_role: ConsoleRole,
}

/// A `0x8023` console claim, payload version 1 (rulings R1, R-S2, OQ-3 and OQ-4): `{1: kind, 2: console-claim-v1}`.
/// State 1 `pending` carries no secret; state 2 `authorized` carries keys 6 and 7 ([`SealedSecrets`]) and 8-10
/// ([`IssuedFacts`]); state 3 `failed` carries key 11 ([`ClaimCause`]) only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleClaim {
    /// Envelope key 1.
    pub kind: ConsoleClaimKind,
    /// Body key 1.
    pub claim_id: EnrollmentClaimId,
    /// Body key 2: the `0x8021` written in the same batch.
    pub binding_id: ConsoleBindingId,
    /// Body key 3: the device-authorization create's idempotency handle (§3.4.2), drawn once with the claim.
    pub request_id: RequestId,
    /// Body key 4.
    pub state: ClaimState,
    /// Body key 5 (≥ 1).
    pub rev: u64,
    /// Body keys 6 and 7: `Some` exactly when `state` is [`ClaimState::Authorized`].
    pub sealed: Option<SealedSecrets>,
    /// Body keys 8-10: `Some` exactly when `state` is [`ClaimState::Authorized`].
    pub issued: Option<IssuedFacts>,
    /// Body key 11: `Some` exactly when `state` is [`ClaimState::Failed`].
    pub cause: Option<ClaimCause>,
}

/// A `0x8020` `ConsumedClaim` (§3.5.1): written in the activation batch, it moves the claim out of the claim set (a
/// claim whose `claim_id` appears in an `0x8020` is consumed; no terminal `0x8023` follows).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumedClaim {
    /// Key 1.
    pub claim_id: EnrollmentClaimId,
    /// Key 2.
    pub kind: ConsoleClaimKind,
    /// Key 3: SHA-256(dz(16) ‖ request_nonce(32)), computed by the writer.
    pub request_key: [u8; 32],
    /// Key 4.
    pub console_id: ConsoleId,
    /// Key 5: this frame's own journal seq.
    pub consumed_at: u64,
    /// Key 6: Unix seconds, the authorization's `expires_at` + 24 h.
    pub prune_not_before: u64,
}

/// Why a payload is refused. No variant carries payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A map key outside the payload's table.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A `0x8023` kind other than 1, 2 or 3.
    UnknownKind,
    /// A payload rule is broken; the text names it.
    Rule(&'static str),
}

impl CodecError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            CodecError::Malformed(_) => "Malformed",
            CodecError::UnknownKey => "UnknownKey",
            CodecError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            CodecError::UnknownKind => "UnknownKind",
            CodecError::Rule(_) => "Rule",
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::Malformed(e) => write!(f, "console journal payload: {e}"),
            CodecError::UnknownKey => write!(f, "console journal payload: unknown key"),
            CodecError::UnknownPayloadVersion(v) => {
                write!(f, "console journal payload: unknown payload_version {v}")
            }
            CodecError::UnknownKind => write!(f, "0x8023 payload: not a console claim kind"),
            CodecError::Rule(r) => write!(f, "console journal payload: {r}"),
        }
    }
}

impl std::error::Error for CodecError {}

type Res<T> = Result<T, CodecError>;

// ---- 0x8021 keys
const B_ID: u64 = 1;
const B_URL: u64 = 2;
const B_IDENTITY: u64 = 3;
const B_PIN: u64 = 4;
const B_CONSOLE_ID: u64 = 5;
const B_GENERATION: u64 = 6;
const B_CRED_GEN: u64 = 7;
const B_KEY_EPOCH: u64 = 8;
const B_CHAIN: u64 = 9;
const B_NOT_AFTER: u64 = 10;
const B_DELEGATED: u64 = 11;
const B_CEILING: u64 = 12;
const B_DELEGATION_REV: u64 = 13;
const B_STATE: u64 = 14;
const B_CHANNEL: u64 = 15;
const B_ROLE: u64 = 16;
const B_DESIRED_KEY: u64 = 17;
const B_ESTABLISHED_AT: u64 = 18;
const B_DESIRED_REV: u64 = 19;
const B_TRANSFER: u64 = 20;
const B_REVOKED_FLOOR: u64 = 21;
const B_FLOOR: u64 = 22;
const B_CLAMPS: u64 = 23;
/// The [`Established`] keys.
const ESTABLISHED_KEYS: [u64; 10] = [
    B_CONSOLE_ID,
    B_CRED_GEN,
    B_KEY_EPOCH,
    B_CHAIN,
    B_NOT_AFTER,
    B_DELEGATED,
    B_DELEGATION_REV,
    B_ROLE,
    B_DESIRED_KEY,
    B_ESTABLISHED_AT,
];

// ---- 0x8023 envelope and console-claim-v1 keys
const E_KIND: u64 = 1;
const E_BODY: u64 = 2;
const C_CLAIM_ID: u64 = 1;
const C_BINDING_ID: u64 = 2;
const C_REQUEST_ID: u64 = 3;
const C_STATE: u64 = 4;
const C_REV: u64 = 5;
const C_SEALED: u64 = 6;
const C_SEAL_EPOCH: u64 = 7;
const C_EXPIRES_AT: u64 = 8;
const C_CONSOLE_ID: u64 = 9;
const C_CONSOLE_ROLE: u64 = 10;
const C_CAUSE: u64 = 11;

// ---- 0x8020 keys
const K_CLAIM_ID: u64 = 1;
const K_KIND: u64 = 2;
const K_REQUEST_KEY: u64 = 3;
const K_CONSOLE_ID: u64 = 4;
const K_CONSUMED_AT: u64 = 5;
const K_PRUNE: u64 = 6;

/// The payload version is checked before any byte is read; then one strict dcbor decode.
fn decode_item(bytes: &[u8], payload_version: u16) -> Res<DValue> {
    if payload_version != PAYLOAD_VERSION {
        return Err(CodecError::UnknownPayloadVersion(payload_version));
    }
    nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(CodecError::Malformed)
}

/// The entries of a map whose keys are all uints in `1..=last`; any other key is refused, never skipped.
fn map_entries<'a>(
    v: &'a DValue,
    last: u64,
    not_a_map: &'static str,
) -> Res<&'a [(DValue, DValue)]> {
    let DValue::Map(entries) = v else {
        return Err(CodecError::Rule(not_a_map));
    };
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=last).contains(n)))
    {
        return Err(CodecError::UnknownKey);
    }
    Ok(entries)
}

fn field(entries: &[(DValue, DValue)], key: u64) -> Option<&DValue> {
    entries
        .iter()
        .find(|(k, _)| *k == DValue::Uint(key))
        .map(|(_, v)| v)
}

fn need<'a>(entries: &'a [(DValue, DValue)], key: u64, what: &'static str) -> Res<&'a DValue> {
    field(entries, key).ok_or(CodecError::Rule(what))
}

fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Res<[u8; N]> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| CodecError::Rule(what)),
        _ => Err(CodecError::Rule(what)),
    }
}

/// A 16-byte SEAM-02 ID field that is never all-zero (INV-DM-24).
fn id16(v: &DValue, what: &'static str) -> Res<[u8; 16]> {
    let b = fixed::<16>(v, what)?;
    if b == [0u8; 16] {
        return Err(CodecError::Rule(what));
    }
    Ok(b)
}

fn bytes<'a>(v: &'a DValue, what: &'static str) -> Res<&'a [u8]> {
    match v {
        DValue::Bytes(b) => Ok(b),
        _ => Err(CodecError::Rule(what)),
    }
}

fn uint(v: &DValue, what: &'static str) -> Res<u64> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(CodecError::Rule(what)),
    }
}

fn positive(v: &DValue, what: &'static str) -> Res<u64> {
    match uint(v, what)? {
        0 => Err(CodecError::Rule(what)),
        n => Ok(n),
    }
}

fn text<'a>(v: &'a DValue, what: &'static str) -> Res<&'a str> {
    match v {
        DValue::Text(t) => Ok(t),
        _ => Err(CodecError::Rule(what)),
    }
}

fn groups(v: &DValue, what: &'static str) -> Res<Vec<ActionGroup>> {
    let DValue::Array(items) = v else {
        return Err(CodecError::Rule(what));
    };
    let out = items
        .iter()
        .map(|i| {
            uint(i, what).and_then(|c| ActionGroup::from_code(c).ok_or(CodecError::Rule(what)))
        })
        .collect::<Res<Vec<_>>>()?;
    check_groups(&out, what)?;
    Ok(out)
}

/// Strictly ascending codes (so each at most once).
fn check_groups(g: &[ActionGroup], what: &'static str) -> Res<()> {
    if g.windows(2)
        .any(|w| matches!(w, [a, b] if a.code() >= b.code()))
    {
        return Err(CodecError::Rule(what));
    }
    Ok(())
}

fn finish(map: Vec<(DValue, DValue)>) -> Res<Vec<u8>> {
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(CodecError::Malformed)?;
    // the decoder caps at MAX_CAP (the journal's payload bound), so the encoder never writes more
    if bytes.len() > MAX_CAP {
        return Err(CodecError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

fn pin_value(p: &ConsolePin) -> DValue {
    let trust = match p.trust {
        TrustRef::Provisioned => DValue::Uint(0),
        TrustRef::CaSha256(h) => DValue::Map(vec![(DValue::Uint(1), DValue::Bytes(h.to_vec()))]),
    };
    let mut m = vec![(DValue::Uint(1), trust)];
    if let Some(s) = p.spki_sha256 {
        m.push((DValue::Uint(2), DValue::Bytes(s.to_vec())));
    }
    DValue::Map(m)
}

fn decode_pin(v: &DValue) -> Res<ConsolePin> {
    let e = map_entries(v, 2, "key 4 console-pin is not a map")?;
    let trust = match need(e, 1, "console-pin key 1 trust-ref is missing")? {
        DValue::Uint(0) => TrustRef::Provisioned,
        m @ DValue::Map(_) => {
            let t = map_entries(m, 1, "trust-ref is not 0 or a map")?;
            TrustRef::CaSha256(fixed::<32>(
                need(t, 1, "trust-ref key 1 is missing")?,
                "trust-ref key 1 is not 32 bytes",
            )?)
        }
        _ => return Err(CodecError::Rule("trust-ref is not 0 or a map")),
    };
    let spki_sha256 = field(e, 2)
        .map(|s| fixed::<32>(s, "console-pin key 2 is not 32 bytes"))
        .transpose()?;
    Ok(ConsolePin { trust, spki_sha256 })
}

fn decode_clamps(v: &DValue) -> Res<Vec<RevocationClamp>> {
    let DValue::Map(entries) = v else {
        return Err(CodecError::Rule("key 23 revocation-clamps is not a map"));
    };
    // SEAM-23 INV-CON-07 OD-CON-29: the map's cap; a reservation that would write more is refused before any write
    if entries.len() > MAX_CLAMPS {
        return Err(CodecError::Rule("the clamp map holds more than 64 entries"));
    }
    entries
        .iter()
        .map(|(k, val)| {
            let (DValue::Array(k), DValue::Array(val)) = (k, val) else {
                return Err(CodecError::Rule(
                    "a clamp entry is not [id, subject] => [bound, clamp]",
                ));
            };
            let ([id, subject], [bound, clamp]) = (k.as_slice(), val.as_slice()) else {
                return Err(CodecError::Rule(
                    "a clamp entry is not [id, subject] => [bound, clamp]",
                ));
            };
            let c = RevocationClamp {
                id: id16(id, "a clamp id is not a 16-byte ID")?,
                subject: id16(subject, "a clamp subject is not a 16-byte ID")?,
                signed_bound: uint(bound, "a clamp's signed bound is not a uint")?,
                clamp: uint(clamp, "a clamp is not a uint")?,
            };
            check_clamp(&c)?;
            Ok(c)
        })
        .collect()
}

fn check_clamp(c: &RevocationClamp) -> Res<()> {
    if c.id == [0u8; 16] || c.subject == [0u8; 16] {
        return Err(CodecError::Rule("a clamp id or subject is all-zero"));
    }
    if c.signed_bound == 0 {
        return Err(CodecError::Rule("a clamp's signed bound is 0"));
    }
    // 1 <= clamp <= signed_bound (SEAM-13 §3.16 rule 3)
    if c.clamp == 0 || c.clamp > c.signed_bound {
        return Err(CodecError::Rule("a clamp is 0 or above its signed bound"));
    }
    Ok(())
}

/// Every rule of the module doc, on a record in hand (the encoder's check and the decoder's last step).
fn check_binding(b: &ConsoleBinding) -> Res<()> {
    if b.console_url.is_empty()
        || b.console_url.len() > MAX_CONSOLE_URL
        || !b.console_url.starts_with("https://")
    {
        return Err(CodecError::Rule(
            "key 2 console_url is not an https URL of at most 2048 bytes",
        ));
    }
    if b.console_identity.is_empty() || b.console_identity.len() > MAX_CONSOLE_IDENTITY {
        return Err(CodecError::Rule(
            "key 3 console_identity is not 1-253 bytes",
        ));
    }
    if b.binding_generation == 0 {
        return Err(CodecError::Rule("key 6 binding_generation is 0"));
    }
    check_groups(
        &b.card_ceiling,
        "key 12 is not strictly ascending action-group codes",
    )?;
    let pending = b.state == BindingState::Pending;
    // SEAM-23 INV-CON-07 OD-CON-29: keys 22 and 23 exactly on a pending frame, and key 6 = key 22 + 1 there
    match (&b.reservation, pending) {
        (Some(r), true) => {
            if r.binding_floor.checked_add(1) != Some(b.binding_generation) {
                return Err(CodecError::Rule(
                    "a pending frame's key 6 is not key 22 + 1",
                ));
            }
            if r.clamps.len() > MAX_CLAMPS {
                return Err(CodecError::Rule("the clamp map holds more than 64 entries"));
            }
            for c in &r.clamps {
                check_clamp(c)?;
            }
            if r.clamps
                .windows(2)
                .any(|w| matches!(w, [a, z] if (a.id, a.subject) >= (z.id, z.subject)))
            {
                return Err(CodecError::Rule(
                    "the clamp map is not strictly ascending by key",
                ));
            }
        }
        (None, true) => {
            return Err(CodecError::Rule("a pending frame lacks key 22 or 23"));
        }
        (Some(_), false) => {
            return Err(CodecError::Rule(
                "a frame not in state pending carries key 22 or 23",
            ));
        }
        (None, false) => {}
    }
    match (&b.established, b.state) {
        (Some(_), BindingState::Pending) => {
            return Err(CodecError::Rule("a pending frame carries a redeemed key"));
        }
        (None, BindingState::Active | BindingState::Transferring | BindingState::Revoked) => {
            return Err(CodecError::Rule(
                "an established frame lacks a redeemed key",
            ));
        }
        (Some(e), _) => {
            if e.credential_generation == 0 {
                return Err(CodecError::Rule("key 7 credential_generation is 0"));
            }
            if e.credential_chain.is_empty() {
                return Err(CodecError::Rule("key 9 credential chain is empty"));
            }
            check_groups(
                &e.delegated_actions,
                "key 11 is not strictly ascending action-group codes",
            )?;
        }
        (None, _) => {}
    }
    if b.last_desired_revision.is_some_and(|d| d.revision == 0) {
        return Err(CodecError::Rule("key 19 revision is 0"));
    }
    Ok(())
}

/// Key 19: `[revision uint >= 1, digest bstr .size 32]` ([`DesiredSeen`]); the revision rule is [`check_binding`]'s.
fn decode_desired_seen(v: &DValue) -> Res<DesiredSeen> {
    let DValue::Array(items) = v else {
        return Err(CodecError::Rule(
            "key 19 is not [revision, digest of 32 bytes]",
        ));
    };
    let [revision, digest] = items.as_slice() else {
        return Err(CodecError::Rule(
            "key 19 is not [revision, digest of 32 bytes]",
        ));
    };
    Ok(DesiredSeen {
        revision: uint(revision, "key 19 revision is not a uint")?,
        digest: fixed::<32>(digest, "key 19 digest is not 32 bytes")?,
    })
}

fn group_array(g: &[ActionGroup]) -> DValue {
    DValue::Array(
        g.iter()
            .map(|a| DValue::Uint(u64::from(a.code())))
            .collect(),
    )
}

/// Encodes a `0x8021` record.
///
/// # Errors
/// [`CodecError::Rule`] for a record its decoder would refuse; [`CodecError::Malformed`] past the payload bound.
pub fn encode_binding(b: &ConsoleBinding) -> Res<Vec<u8>> {
    check_binding(b)?;
    let u = |n: u64| DValue::Uint(n);
    let mut m = vec![
        (u(B_ID), DValue::Bytes(b.binding_id.as_bytes().to_vec())),
        (u(B_URL), DValue::text(&b.console_url)),
        (u(B_IDENTITY), DValue::text(&b.console_identity)),
        (u(B_PIN), pin_value(&b.console_pin)),
        (u(B_GENERATION), u(b.binding_generation)),
        (u(B_CEILING), group_array(&b.card_ceiling)),
        (u(B_STATE), u(b.state.code())),
        (u(B_CHANNEL), u(u64::from(b.channel_enabled))),
    ];
    if let Some(e) = &b.established {
        m.extend([
            (
                u(B_CONSOLE_ID),
                DValue::Bytes(e.console_id.as_bytes().to_vec()),
            ),
            (u(B_CRED_GEN), u(e.credential_generation)),
            (u(B_KEY_EPOCH), u(e.key_epoch)),
            (
                u(B_CHAIN),
                DValue::Array(
                    e.credential_chain
                        .iter()
                        .map(|c| DValue::Bytes(c.clone()))
                        .collect(),
                ),
            ),
            (u(B_NOT_AFTER), u(e.credential_not_after)),
            (u(B_DELEGATED), group_array(&e.delegated_actions)),
            (u(B_DELEGATION_REV), u(e.delegation_revision)),
            (
                u(B_ROLE),
                u(match e.console_role {
                    ConsoleRole::Production => 0,
                    ConsoleRole::Pdk => 1,
                }),
            ),
            (u(B_DESIRED_KEY), DValue::Bytes(e.desired_state_key.clone())),
            (u(B_ESTABLISHED_AT), u(e.established_at)),
        ]);
    }
    if let Some(r) = b.last_desired_revision {
        m.push((
            u(B_DESIRED_REV),
            DValue::Array(vec![u(r.revision), DValue::Bytes(r.digest.to_vec())]),
        ));
    }
    if let Some(r) = b.revoked_credential_floor {
        m.push((u(B_REVOKED_FLOOR), u(r)));
    }
    if let Some(r) = &b.reservation {
        m.push((u(B_FLOOR), u(r.binding_floor)));
        m.push((
            u(B_CLAMPS),
            DValue::Map(
                r.clamps
                    .iter()
                    .map(|c| {
                        (
                            DValue::Array(vec![
                                DValue::Bytes(c.id.to_vec()),
                                DValue::Bytes(c.subject.to_vec()),
                            ]),
                            DValue::Array(vec![u(c.signed_bound), u(c.clamp)]),
                        )
                    })
                    .collect(),
            ),
        ));
    }
    finish(m)
}

/// Decodes a `0x8021` payload of the given `payload_version`.
///
/// # Errors
/// [`CodecError::UnknownPayloadVersion`] before any byte is read; [`CodecError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`CodecError::UnknownKey`] for a key outside 1..=23 (or inside a `console-pin`); otherwise
/// [`CodecError::Rule`].
pub fn decode_binding(bytes: &[u8], payload_version: u16) -> Res<ConsoleBinding> {
    let value = decode_item(bytes, payload_version)?;
    let e = map_entries(&value, B_CLAMPS, "the 0x8021 payload is not a map")?;
    if field(e, B_TRANSFER).is_some() {
        return Err(CodecError::Rule(
            "key 20 transfer-pending has no CDDL before the transfer slice",
        ));
    }
    let binding_id = ConsoleBindingId::from_bytes(id16(
        need(e, B_ID, "key 1 binding_id is missing")?,
        "key 1 binding_id is not a 16-byte ID",
    )?)
    .map_err(|_| CodecError::Rule("key 1 binding_id is not a 16-byte ID"))?;
    let state = BindingState::from_code(uint(
        need(e, B_STATE, "key 14 state is missing")?,
        "key 14 is not a uint",
    )?)
    .ok_or(CodecError::Rule("key 14 state is not 0-4"))?;
    let channel_enabled = match uint(
        need(e, B_CHANNEL, "key 15 is missing")?,
        "key 15 is not a uint",
    )? {
        0 => false,
        1 => true,
        _ => return Err(CodecError::Rule("key 15 channel-state-cfg is not 0 or 1")),
    };
    let present: Vec<bool> = ESTABLISHED_KEYS
        .iter()
        .map(|k| field(e, *k).is_some())
        .collect();
    let established = if present.iter().all(|p| *p) {
        Some(decode_established(e)?)
    } else if present.iter().any(|p| *p) {
        return Err(CodecError::Rule(
            "the redeemed keys 5, 7-11, 13, 16-18 are not all present or all absent",
        ));
    } else {
        None
    };
    let reservation = match (field(e, B_FLOOR), field(e, B_CLAMPS)) {
        (Some(f), Some(c)) => Some(Reservation {
            binding_floor: uint(f, "key 22 binding_floor is not a uint")?,
            clamps: decode_clamps(c)?,
        }),
        (None, None) => None,
        _ => {
            return Err(CodecError::Rule(
                "keys 22 and 23 are not both present or both absent",
            ));
        }
    };
    let b = ConsoleBinding {
        binding_id,
        console_url: text(
            need(e, B_URL, "key 2 console_url is missing")?,
            "key 2 is not text",
        )?
        .to_owned(),
        console_identity: text(
            need(e, B_IDENTITY, "key 3 console_identity is missing")?,
            "key 3 is not text",
        )?
        .to_owned(),
        console_pin: decode_pin(need(e, B_PIN, "key 4 console-pin is missing")?)?,
        binding_generation: positive(
            need(e, B_GENERATION, "key 6 binding_generation is missing")?,
            "key 6 binding_generation is not a uint >= 1",
        )?,
        established,
        card_ceiling: groups(
            need(e, B_CEILING, "key 12 card ceiling is missing")?,
            "key 12 is not strictly ascending action-group codes",
        )?,
        state,
        channel_enabled,
        last_desired_revision: field(e, B_DESIRED_REV)
            .map(decode_desired_seen)
            .transpose()?,
        revoked_credential_floor: field(e, B_REVOKED_FLOOR)
            .map(|v| uint(v, "key 21 is not a uint"))
            .transpose()?,
        reservation,
    };
    check_binding(&b)?;
    Ok(b)
}

fn decode_established(e: &[(DValue, DValue)]) -> Res<Established> {
    let want = |k: u64| need(e, k, "a redeemed key is missing");
    let DValue::Array(chain) = want(B_CHAIN)? else {
        return Err(CodecError::Rule("key 9 credential chain is not an array"));
    };
    Ok(Established {
        console_id: ConsoleId::from_bytes(id16(
            want(B_CONSOLE_ID)?,
            "key 5 console_id is not a 16-byte ID",
        )?)
        .map_err(|_| CodecError::Rule("key 5 console_id is not a 16-byte ID"))?,
        credential_generation: positive(
            want(B_CRED_GEN)?,
            "key 7 credential_generation is not a uint >= 1",
        )?,
        key_epoch: uint(want(B_KEY_EPOCH)?, "key 8 is not a uint")?,
        credential_chain: chain
            .iter()
            .map(|c| bytes(c, "key 9 holds a non-bstr item").map(<[u8]>::to_vec))
            .collect::<Res<Vec<_>>>()?,
        credential_not_after: uint(want(B_NOT_AFTER)?, "key 10 is not a uint")?,
        delegated_actions: groups(
            want(B_DELEGATED)?,
            "key 11 is not strictly ascending action-group codes",
        )?,
        delegation_revision: uint(want(B_DELEGATION_REV)?, "key 13 is not a uint")?,
        console_role: match uint(want(B_ROLE)?, "key 16 is not a uint")? {
            0 => ConsoleRole::Production,
            1 => ConsoleRole::Pdk,
            _ => return Err(CodecError::Rule("key 16 console-role is not 0 or 1")),
        },
        desired_state_key: bytes(want(B_DESIRED_KEY)?, "key 17 is not a bstr")?.to_vec(),
        established_at: uint(want(B_ESTABLISHED_AT)?, "key 18 is not a uint")?,
    })
}

/// Encodes a `0x8023` console claim: the envelope `{1: kind, 2: console-claim-v1}` (SEAM-17 §3.13.1) with its body.
///
/// # Errors
/// [`CodecError::Rule`] for `rev` 0, keys 6-10 present in another state than `authorized` or absent from it, key 11
/// present in another state than `failed` or absent from it, a key 6 that is not [`SEALED_LEN`] bytes, or a key 7 or
/// 8 of 0; [`CodecError::Malformed`] past the payload bound.
pub fn encode_console_claim(c: &ConsoleClaim) -> Res<Vec<u8>> {
    if c.rev == 0 {
        return Err(CodecError::Rule("console-claim-v1 key 5 rev is 0"));
    }
    check_state_keys(c.state, c.sealed.as_ref(), c.issued.as_ref(), c.cause)?;
    let u = |n: u64| DValue::Uint(n);
    let mut body = vec![
        (u(C_CLAIM_ID), DValue::Bytes(c.claim_id.as_bytes().to_vec())),
        (
            u(C_BINDING_ID),
            DValue::Bytes(c.binding_id.as_bytes().to_vec()),
        ),
        (
            u(C_REQUEST_ID),
            DValue::Bytes(c.request_id.as_bytes().to_vec()),
        ),
        (u(C_STATE), u(c.state.code())),
        (u(C_REV), u(c.rev)),
    ];
    if let Some(s) = &c.sealed {
        body.push((u(C_SEALED), DValue::Bytes(s.sealed.clone())));
        body.push((u(C_SEAL_EPOCH), u(s.seal_key_epoch)));
    }
    if let Some(i) = &c.issued {
        body.push((u(C_EXPIRES_AT), u(i.expires_at_unix_ms)));
        body.push((
            u(C_CONSOLE_ID),
            DValue::Bytes(i.console_id.as_bytes().to_vec()),
        ));
        body.push((u(C_CONSOLE_ROLE), u(i.console_role.code())));
    }
    if let Some(cause) = c.cause {
        body.push((u(C_CAUSE), u(cause.code())));
    }
    finish(vec![
        (u(E_KIND), u(c.kind.code())),
        (u(E_BODY), DValue::Map(body)),
    ])
}

/// R-S1, OQ-3 and OQ-4: keys 6-10 are present exactly in state 2 (key 6 [`SEALED_LEN`] bytes, keys 7 and 8 ≥ 1), and
/// key 11 exactly in state 3.
fn check_state_keys(
    state: ClaimState,
    sealed: Option<&SealedSecrets>,
    issued: Option<&IssuedFacts>,
    cause: Option<ClaimCause>,
) -> Res<()> {
    let authorized = state == ClaimState::Authorized;
    if sealed.is_some() != authorized {
        return Err(CodecError::Rule(
            "console-claim-v1 keys 6 and 7 are not present exactly in state 2 (authorized)",
        ));
    }
    if issued.is_some() != authorized {
        return Err(CodecError::Rule(
            "console-claim-v1 keys 8-10 are not present exactly in state 2 (authorized)",
        ));
    }
    if cause.is_some() != (state == ClaimState::Failed) {
        return Err(CodecError::Rule(
            "console-claim-v1 key 11 is not present exactly in state 3 (failed)",
        ));
    }
    if let Some(s) = sealed {
        if s.sealed.len() != SEALED_LEN {
            return Err(CodecError::Rule("key 6 sealed is not 117 bytes"));
        }
        if s.seal_key_epoch == 0 {
            return Err(CodecError::Rule("key 7 seal_key_epoch is 0"));
        }
    }
    if issued.is_some_and(|i| i.expires_at_unix_ms == 0) {
        return Err(CodecError::Rule("key 8 expires_at_unix_ms is 0"));
    }
    Ok(())
}

/// Decodes a `0x8023` payload that holds a console claim.
///
/// # Errors
/// [`CodecError::UnknownPayloadVersion`] before any byte is read; [`CodecError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`CodecError::UnknownKey`] for a key outside the envelope's or the body's table;
/// [`CodecError::UnknownKind`] for a kind other than 1, 2 or 3 (kinds 4 and 5 are SEAM-17's bodies); otherwise
/// [`CodecError::Rule`].
pub fn decode_console_claim(payload: &[u8], payload_version: u16) -> Res<ConsoleClaim> {
    let value = decode_item(payload, payload_version)?;
    let env = map_entries(&value, E_BODY, "the 0x8023 payload is not a map")?;
    let kind = uint(
        need(env, E_KIND, "the claim kind is missing")?,
        "the claim kind is not a uint",
    )?;
    let kind = ConsoleClaimKind::from_code(kind).ok_or(CodecError::UnknownKind)?;
    let body = map_entries(
        need(env, E_BODY, "the claim body is missing")?,
        C_CAUSE,
        "console-claim-v1 is not a map",
    )?;
    let id = |k: u64, what: &'static str| need(body, k, what).and_then(|v| id16(v, what));
    let state = ClaimState::from_code(uint(
        need(body, C_STATE, "console-claim-v1 key 4 state is missing")?,
        "key 4 is not a uint",
    )?)
    .ok_or(CodecError::Rule(
        "console-claim-v1 key 4 state is not 1 (pending), 2 (authorized) or 3 (failed)",
    ))?;
    let sealed = match (field(body, C_SEALED), field(body, C_SEAL_EPOCH)) {
        (None, None) => None,
        (Some(s), Some(e)) => Some(SealedSecrets {
            sealed: bytes(s, "key 6 sealed is not a bstr")?.to_vec(),
            seal_key_epoch: uint(e, "key 7 seal_key_epoch is not a uint")?,
        }),
        _ => {
            return Err(CodecError::Rule(
                "console-claim-v1 keys 6 and 7 are not both present or both absent",
            ));
        }
    };
    let issued = match (
        field(body, C_EXPIRES_AT),
        field(body, C_CONSOLE_ID),
        field(body, C_CONSOLE_ROLE),
    ) {
        (None, None, None) => None,
        (Some(e), Some(c), Some(r)) => Some(IssuedFacts {
            expires_at_unix_ms: uint(e, "key 8 expires_at_unix_ms is not a uint")?,
            console_id: ConsoleId::from_bytes(id16(c, "key 9 console_id is not a 16-byte ID")?)
                .map_err(|_| CodecError::Rule("key 9 console_id is not a 16-byte ID"))?,
            console_role: ConsoleRole::from_code(uint(r, "key 10 is not a uint")?)
                .ok_or(CodecError::Rule("key 10 console_role is not 0 or 1"))?,
        }),
        _ => {
            return Err(CodecError::Rule(
                "console-claim-v1 keys 8-10 are not all present or all absent",
            ));
        }
    };
    let cause = field(body, C_CAUSE)
        .map(|v| {
            ClaimCause::from_code(uint(v, "key 11 cause is not a uint")?)
                .ok_or(CodecError::Rule("key 11 cause is not 1-8"))
        })
        .transpose()?;
    // SEAM-23 INV-CON-05: keys 6-10 exactly in state 2, with their sizes (rulings R-S1, OQ-3); key 11 exactly in state 3
    check_state_keys(state, sealed.as_ref(), issued.as_ref(), cause)?;
    let bad = |what: &'static str| move |_: nv_stx_types::DomainError| CodecError::Rule(what);
    Ok(ConsoleClaim {
        kind,
        claim_id: EnrollmentClaimId::from_bytes(id(
            C_CLAIM_ID,
            "key 1 claim_id is not a 16-byte ID",
        )?)
        .map_err(bad("key 1 claim_id is not a 16-byte ID"))?,
        binding_id: ConsoleBindingId::from_bytes(id(
            C_BINDING_ID,
            "key 2 binding_id is not a 16-byte ID",
        )?)
        .map_err(bad("key 2 binding_id is not a 16-byte ID"))?,
        request_id: RequestId::from_bytes(id(
            C_REQUEST_ID,
            "key 3 request_id is not a 16-byte ID",
        )?)
        .map_err(bad("key 3 request_id is not a 16-byte ID"))?,
        state,
        rev: positive(
            need(body, C_REV, "key 5 rev is missing")?,
            "key 5 rev is not a uint >= 1",
        )?,
        sealed,
        issued,
        cause,
    })
}

/// Encodes a `0x8020` `ConsumedClaim`.
///
/// # Errors
/// [`CodecError::Malformed`] past the payload bound (the struct's types already hold every other rule).
pub fn encode_consumed_claim(c: &ConsumedClaim) -> Res<Vec<u8>> {
    let u = |n: u64| DValue::Uint(n);
    finish(vec![
        (u(K_CLAIM_ID), DValue::Bytes(c.claim_id.as_bytes().to_vec())),
        (u(K_KIND), u(c.kind.code())),
        (u(K_REQUEST_KEY), DValue::Bytes(c.request_key.to_vec())),
        (
            u(K_CONSOLE_ID),
            DValue::Bytes(c.console_id.as_bytes().to_vec()),
        ),
        (u(K_CONSUMED_AT), u(c.consumed_at)),
        (u(K_PRUNE), u(c.prune_not_before)),
    ])
}

/// Decodes a `0x8020` payload of the given `payload_version`.
///
/// # Errors
/// [`CodecError::UnknownPayloadVersion`] before any byte is read; [`CodecError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`CodecError::UnknownKey`] for a key outside 1..=6; [`CodecError::UnknownKind`] for a key 2 other
/// than 1, 2 or 3; otherwise [`CodecError::Rule`] (a missing key, an all-zero ID, a key 3 that is not 32 bytes).
pub fn decode_consumed_claim(bytes: &[u8], payload_version: u16) -> Res<ConsumedClaim> {
    let value = decode_item(bytes, payload_version)?;
    let e = map_entries(&value, K_PRUNE, "the 0x8020 payload is not a map")?;
    let kind = ConsoleClaimKind::from_code(uint(
        need(e, K_KIND, "key 2 kind is missing")?,
        "key 2 kind is not a uint",
    )?)
    .ok_or(CodecError::UnknownKind)?;
    Ok(ConsumedClaim {
        claim_id: EnrollmentClaimId::from_bytes(id16(
            need(e, K_CLAIM_ID, "key 1 claim_id is missing")?,
            "key 1 claim_id is not a 16-byte ID",
        )?)
        .map_err(|_| CodecError::Rule("key 1 claim_id is not a 16-byte ID"))?,
        kind,
        request_key: fixed::<32>(
            need(e, K_REQUEST_KEY, "key 3 is missing")?,
            "key 3 is not 32 bytes",
        )?,
        console_id: ConsoleId::from_bytes(id16(
            need(e, K_CONSOLE_ID, "key 4 console_id is missing")?,
            "key 4 console_id is not a 16-byte ID",
        )?)
        .map_err(|_| CodecError::Rule("key 4 console_id is not a 16-byte ID"))?,
        consumed_at: uint(
            need(e, K_CONSUMED_AT, "key 5 is missing")?,
            "key 5 is not a uint",
        )?,
        prune_not_before: uint(need(e, K_PRUNE, "key 6 is missing")?, "key 6 is not a uint")?,
    })
}

#[cfg(test)]
mod tests;
