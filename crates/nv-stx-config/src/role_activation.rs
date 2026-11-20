//! The host-journal record `RoleActivation`, `payload_version` 1 (the SEAM-19 co-owners' "ruling 2" of 13 November
//! 2026, KMS launch token slice (b0); SEAM-19 §3.20 register, its row owed to the daily docs PR; a DEP payload,
//! **non-critical**). It journals one activation of a role's release: the `roles/<role>/active` link and
//! `roles/<role>/generation` file (SEAM-19 §3.9) that the helper's `ActivateGeneration { target: Role }` writes, as the
//! `0x8032` record journals an installation's (§3.17). `ServiceRole::Kms` (the co-owners' Q2 lift),
//! `ServiceRole::Storage` (storage admission without an agent restart, PR1; the XO's q134), `ServiceRole::Lb`
//! (S4.22, the XO's option (b)), and `ServiceRole::MetadataTikv` and `ServiceRole::MetadataPd` (the
//! `third-party-runtime` TiKV and PD members, OQ-D0-17 (B) slice 2) are activated; every other role is reserved and
//! refused.
//!
//! **The number and the critical bit (ruling 2, condition C1).** The §3.20 frame rule is "bit 15 = critical: an
//! unknown critical type makes the journal read-only for this version", so criticality is the code itself. The
//! co-owners lean non-critical: a critical type would make a core older than this slice open its journal read-only at
//! the first record, so a rollback past it would stop management; ignoring the record is safe, since an older helper
//! refuses every role target. The number is therefore `0x0084` (bit 15 clear), beside the critical `0x8080..0x8082`
//! DEP rows, as SEAM-26's non-critical `0x00A4`/`0x00A5` sit beside its `0x80A0..0x80A3`. `nv-stx-journal`'s recovery
//! test `a_reader_without_0x0084_keeps_a_role_activation_frame` pins what an older reader does with it.
//!
//! The one encoder and decoder. The payload is an `nvstx-dcbor-v1` map with uint keys (SEAM-02 §3.16b, through
//! `nv-stx-dcbor`), decoded strictly, as [`crate::provider_desired`] does; the `payload_version` travels in the frame:
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `role` | uint, a SEAM-02 `ServiceRole` code; only 2 (`lb`), 3 (`storage`), 4 (`kms`), 8 (`metadata-tikv`) and 9 (`metadata-pd`) are accepted, every other registered role is reserved |
//! | 2 | `artifact` | bstr, 32 bytes: the release's `ArtifactDigest`, never all zero |
//! | 3 | `generation` | uint in 1..=[`MAX_GENERATION`]: the generation the activation writes |
//! | 4 | `state` | uint, an [`ActivationState`] code: 1 activating, 2 active, 3 failed (append-only, never 0) |
//!
//! Every key is required. An unknown key, a missing key, a wrong type, an unknown `payload_version` and a value outside
//! its rule are typed refusals, and [`encode`] refuses what [`decode`] refuses. A new field, code or rule is
//! `payload_version` 2.
//!
//! [`fold`] reduces the journal's frames to each role's last record and last `active` record. [`reconcile`] is the
//! pure crash-reconciliation table (ruling 2, condition C2, after §3.18.2's core-upgrade table); the agent's start
//! applies it (slice (b)).

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::topology::ServiceRole;

use crate::helper::MAX_GENERATION;

/// The host-journal record type of this payload: non-critical, bit 15 clear (module doc).
pub const RECORD_TYPE: u16 = 0x0084;
/// The one payload version this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;

/// The roles an activation may name: `kms` (the co-owners' Q2 lift), `storage` (the XO's q134: storage admitted
/// without an agent restart), `lb` (S4.22, the XO's option (b): the lb launched by the agent as storage is), and
/// `metadata-tikv` and `metadata-pd` (OQ-D0-17 (B) slice 2: a `third-party-runtime` TiKV or PD release activated one
/// member at a time; slice 3 drives the roll). Adding a role is a reviewed change.
pub const ACTIVATED_ROLES: &[ServiceRole] = &[
    ServiceRole::Kms,
    ServiceRole::Storage,
    ServiceRole::Lb,
    ServiceRole::MetadataTikv,
    ServiceRole::MetadataPd,
];

/// Whether `role` may be activated ([`ACTIVATED_ROLES`]).
#[must_use]
pub fn activated(role: ServiceRole) -> bool {
    ACTIVATED_ROLES.contains(&role)
}

/// Where one activation stands. The codes are append-only and never 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActivationState {
    /// 1: journalled before the helper's `ActivateGeneration`; never a start authority.
    Activating,
    /// 2: the helper switched the link and wrote the generation.
    Active,
    /// 3: the activation did not happen; the previous active state stands.
    Failed,
}

impl ActivationState {
    /// Every value, in code order.
    pub const ALL: [ActivationState; 3] = [Self::Activating, Self::Active, Self::Failed];

    /// The value's code in the payload.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Activating => 1,
            Self::Active => 2,
            Self::Failed => 3,
        }
    }

    /// The value for a payload code, or `None` for a code outside the table.
    #[must_use]
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|s| u64::from(s.code()) == code)
    }

    /// The value's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Activating => "activating",
            Self::Active => "active",
            Self::Failed => "failed",
        }
    }
}

/// The payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleActivation {
    /// Key 1: an [`activated`] role.
    pub role: ServiceRole,
    /// Key 2: never all zero.
    pub artifact: ArtifactDigest,
    /// Key 3: the generation this activation writes, 1..=[`MAX_GENERATION`].
    pub generation: NonZeroU64,
    /// Key 4.
    pub state: ActivationState,
}

/// Why a payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..4.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A field rule is broken; the text names it.
    Rule(&'static str),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "RoleActivation payload: {e}"),
            Self::UnknownKey => write!(f, "RoleActivation payload: unknown key"),
            Self::UnknownPayloadVersion(v) => {
                write!(f, "RoleActivation payload: unknown payload_version {v}")
            }
            Self::Rule(r) => write!(f, "RoleActivation payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_ROLE: u64 = 1;
const K_ARTIFACT: u64 = 2;
const K_GENERATION: u64 = 3;
const K_STATE: u64 = 4;
const K_LAST: u64 = K_STATE;

/// Decodes a payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for a top-level key outside 1..4; otherwise [`RecordError::Rule`]
/// for the first rule broken (a missing key, a wrong type, a reserved role or a bad value).
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<RoleActivation, RecordError> {
    if payload_version != PAYLOAD_VERSION {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    // a key outside the v1 table is refused, never skipped
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=K_LAST).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let need = |key: u64, what: &'static str| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
            .ok_or(RecordError::Rule(what))
    };
    let role = match need(K_ROLE, "role is missing")? {
        DValue::Uint(n) => u16::try_from(*n)
            .ok()
            .and_then(|c| ServiceRole::from_code(c).ok())
            .ok_or(RecordError::Rule("role is not a ServiceRole code"))?,
        _ => return Err(RecordError::Rule("role is not a uint")),
    };
    let artifact = match need(K_ARTIFACT, "artifact is missing")? {
        DValue::Bytes(b) => ArtifactDigest(
            <[u8; 32]>::try_from(b.as_slice())
                .map_err(|_| RecordError::Rule("artifact is not a 32-byte bstr"))?,
        ),
        _ => return Err(RecordError::Rule("artifact is not a 32-byte bstr")),
    };
    let generation = match need(K_GENERATION, "generation is missing")? {
        DValue::Uint(n) => NonZeroU64::new(*n).ok_or(RecordError::Rule("generation is 0"))?,
        _ => return Err(RecordError::Rule("generation is not a uint")),
    };
    let state = match need(K_STATE, "state is missing")? {
        DValue::Uint(n) => ActivationState::from_code(*n).ok_or(RecordError::Rule(
            "state is not 1 (activating), 2 (active) or 3 (failed)",
        ))?,
        _ => return Err(RecordError::Rule("state is not a uint")),
    };
    let record = RoleActivation {
        role,
        artifact,
        generation,
        state,
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a field rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &RoleActivation) -> Result<Vec<u8>, RecordError> {
    record.validate()?;
    let map = vec![
        (
            DValue::Uint(K_ROLE),
            DValue::Uint(u64::from(record.role.code())),
        ),
        (
            DValue::Uint(K_ARTIFACT),
            DValue::Bytes(record.artifact.0.to_vec()),
        ),
        (
            DValue::Uint(K_GENERATION),
            DValue::Uint(record.generation.get()),
        ),
        (
            DValue::Uint(K_STATE),
            DValue::Uint(u64::from(record.state.code())),
        ),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

impl RoleActivation {
    /// The rules the types cannot hold: an activated role, a non-zero artifact, a bounded generation.
    ///
    /// # Errors
    /// [`RecordError::Rule`] for the first rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        // the co-owners' Q2 lift, the XO's q134, S4.22 and OQ-D0-17 (B): kms, storage, lb, metadata-tikv and
        // metadata-pd; every other role is reserved
        if !activated(self.role) {
            return Err(RecordError::Rule(
                "role is reserved: only kms, storage, lb, metadata-tikv and metadata-pd are activated",
            ));
        }
        if self.artifact.0 == [0u8; 32] {
            return Err(RecordError::Rule("artifact is the all-zero digest"));
        }
        if self.generation.get() > MAX_GENERATION {
            return Err(RecordError::Rule("generation is larger than 2^53 - 1"));
        }
        Ok(())
    }
}

/// One committed host-journal frame as the journal reader yields it, after its CRC and batch checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The frame's sequence number.
    pub seq: u64,
    /// The frame's record type.
    pub record_type: u16,
    /// The frame's payload version.
    pub payload_version: u16,
    /// The payload bytes.
    pub payload: &'a [u8],
}

/// A record and the seq of its frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The frame's seq.
    pub seq: u64,
    /// The decoded record.
    pub record: RoleActivation,
}

/// One role's fold: its last record, and its last `active` record (the activation that set its current link and
/// generation, when the helper's writes are complete).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleFold {
    /// The role's last record.
    pub last: Seen,
    /// The role's last `active` record.
    pub last_active: Option<Seen>,
}

/// Why the frames cannot be folded: corrupt activation state, never "no activation".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldError {
    /// The frame at `seq` is a record of this type whose payload is refused.
    Record {
        /// The frame's seq.
        seq: u64,
        /// The refusal.
        error: RecordError,
    },
    /// A role's generation went backwards.
    GenerationBackwards {
        /// The role's code.
        role: u16,
        /// The generation folded so far.
        last: u64,
        /// The lower generation of the later frame.
        got: u64,
    },
    /// A record reuses the generation of the role's `active` record with different content (an exact repeat is an
    /// idempotent replay).
    GenerationReused {
        /// The role's code.
        role: u16,
        /// The repeated generation.
        generation: u64,
    },
}

impl std::fmt::Display for FoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Record { seq, error } => write!(f, "seq {seq}: {error}"),
            Self::GenerationBackwards { role, last, got } => write!(
                f,
                "RoleActivation fold: role {role}'s generation goes back from {last} to {got}"
            ),
            Self::GenerationReused { role, generation } => write!(
                f,
                "RoleActivation fold: role {role}'s active generation {generation} is reused by a different record"
            ),
        }
    }
}

impl std::error::Error for FoldError {}

/// Folds the journal's frames into each role's [`RoleFold`], keyed by the role's code. Frames of other record types
/// are skipped. Within a role a generation never goes backwards; the same generation may follow an `activating` or
/// `failed` record (its outcome, or a retry), but never an `active` one unless the record repeats exactly.
///
/// # Errors
/// [`FoldError::Record`] for the first frame of this type [`decode`] refuses; [`FoldError::GenerationBackwards`];
/// [`FoldError::GenerationReused`]. None is ever folded around.
pub fn fold<'a, I>(frames: I) -> Result<BTreeMap<u16, RoleFold>, FoldError>
where
    I: IntoIterator<Item = Frame<'a>>,
{
    let mut out: BTreeMap<u16, RoleFold> = BTreeMap::new();
    for frame in frames {
        if frame.record_type != RECORD_TYPE {
            continue;
        }
        let record =
            decode(frame.payload, frame.payload_version).map_err(|error| FoldError::Record {
                seq: frame.seq,
                error,
            })?;
        let role = record.role.code();
        let seen = Seen {
            seq: frame.seq,
            record,
        };
        if let Some(prev) = out.get_mut(&role) {
            let (last, got) = (
                prev.last.record.generation.get(),
                seen.record.generation.get(),
            );
            if got < last {
                return Err(FoldError::GenerationBackwards { role, last, got });
            }
            if got == last
                && prev.last.record.state == ActivationState::Active
                && prev.last.record != seen.record
            {
                return Err(FoldError::GenerationReused {
                    role,
                    generation: got,
                });
            }
            if seen.record.state == ActivationState::Active {
                prev.last_active = Some(seen.clone());
            }
            prev.last = seen;
        } else {
            let last_active = (seen.record.state == ActivationState::Active).then(|| seen.clone());
            out.insert(
                role,
                RoleFold {
                    last: seen,
                    last_active,
                },
            );
        }
    }
    Ok(out)
}

/// What the agent's start does with a role's activation state (ruling 2, condition C2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reconcile {
    /// The helper's writes completed: journal `active` at the last record's generation.
    JournalActive,
    /// Nothing changed on disk: journal `failed` at the last record's generation.
    JournalFailed,
    /// The disk is neither the activation's result nor the state before it (a link switched with its generation
    /// unwritten, or drift): journal nothing, and every role start stays refused until a new activation completes.
    FailClosed,
    /// The journal and the disk agree; nothing to do.
    Nothing,
}

/// The crash-reconciliation table (ruling 2, condition C2), pure: `last` is the role's last record,
/// `previous_active` the last `active` record before it (`None` when the role was never active), and the observed
/// state is the release `roles/<role>/active` names (`None` when absent) and the `roles/<role>/generation` value (0
/// when absent).
///
/// | `last` | observed | answer |
/// |---|---|---|
/// | `activating` | `last`'s (artifact, generation) | [`Reconcile::JournalActive`] |
/// | `activating` | `previous_active`'s, or (none, 0) with none | [`Reconcile::JournalFailed`] |
/// | `activating` | anything else | [`Reconcile::FailClosed`] |
/// | `active` | `last`'s | [`Reconcile::Nothing`] |
/// | `failed` | `previous_active`'s, or (none, 0) with none | [`Reconcile::Nothing`] |
/// | `active` or `failed` | anything else | [`Reconcile::FailClosed`] |
#[must_use]
pub fn reconcile(
    last: &RoleActivation,
    previous_active: Option<&RoleActivation>,
    observed_active: Option<&ArtifactDigest>,
    observed_generation: u64,
) -> Reconcile {
    let observed = (observed_active, observed_generation);
    let is_last = observed == (Some(&last.artifact), last.generation.get());
    let is_previous = match previous_active {
        Some(p) => observed == (Some(&p.artifact), p.generation.get()),
        None => observed == (None, 0),
    };
    match last.state {
        ActivationState::Activating if is_last => Reconcile::JournalActive,
        ActivationState::Activating if is_previous => Reconcile::JournalFailed,
        ActivationState::Active if is_last => Reconcile::Nothing,
        ActivationState::Failed if is_previous => Reconcile::Nothing,
        _ => Reconcile::FailClosed,
    }
}
