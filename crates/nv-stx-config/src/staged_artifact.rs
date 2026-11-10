//! The host-journal `0x8030` payload, `VerificationRecord` + staged state, version 1 (SEAM-19 §3.20 registry row
//! `0x8030`, critical; §3.15 `VerificationRecord`; `schemas/formats/verification-record.v1.schema.json` is its JSON
//! form; WP-D0-07 S1.7 PR-2b, the payload text a seam note, code first under pilot).
//!
//! The one encoder and decoder of the record. nv-stx-agent's packages store writes one record per staged artifact
//! digest, in the same journal batch as the session's `0x0031` `verified` record, and folds them at start; nothing else
//! reads the bytes. The payload is an `nvstx-dcbor-v1` map with uint keys (SEAM-02 §3.16b, through `nv-stx-dcbor`),
//! decoded strictly. Text lengths in "chars" count Unicode scalar values, as the JSON schema's `minLength`/`maxLength`.
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `artifact` | bstr, 32 bytes: the SEAM-19 `artifact_digest` |
//! | 2 | `kind` | tstr, one of the nine SEAM-02 §3.7c `ArtifactKind` text forms |
//! | 3 | `name` | tstr matching `^[a-z0-9-]{1,64}$` |
//! | 4 | `version` | tstr, 5..=128 chars |
//! | 5 | `mode` | uint, a [`Mode`] code: 1 production, 2 development |
//! | 6 | `development_epoch` | uint ≥ 1; present exactly when `mode` is 2 |
//! | 7 | `signature_status` | uint, a [`SignatureCode`]: 1 verified, 2 not_required_development |
//! | 8 | `provenance_status` | uint, a [`ProvenanceCode`]: 1 verified, 2 unverified |
//! | 9 | `signers` | array of at most [`MAX_SIGNERS`] `[key_id, alg, publisher_id]`: `key_id` matches `^[a-z0-9][a-z0-9._-]{0,63}$`, `alg` a [`SignerAlg`] code (1 ed25519, 2 ecdsa-p256-sha256, 3 ml-dsa-65), `publisher_id` matches `^[a-z0-9][a-z0-9.-]{0,63}$` |
//! | 10 | `builder` | optional tstr, 1..=256 chars |
//! | 11 | `trust_generation` | uint ≤ [`MAX_SAFE_INTEGER`] (0: no trust policy consulted) |
//! | 12 | `trust_timestamp_sequence` | optional uint, 1..=[`MAX_SAFE_INTEGER`] |
//! | 13 | `platform_match` | array of unique [`PlatformFact`] codes (1-11) |
//! | 14 | `verified_at_journal_seq` | uint, 1..=[`MAX_SAFE_INTEGER`] |
//! | 15 | `verifier_version` | tstr, 1..=128 chars |
//! | 16 | `staged_state` | uint, a [`StagedState`] code (1 staged, 2 removed; append-only, never 0) |
//! | 17 | `upload_id` | bstr, 16 bytes: the SEAM-02 `PackageUploadId` of the session that staged it, never all-zero |
//! | 18 | `owner` | bstr, 16 bytes: that session's SEAM-02 `PrincipalId`, never all-zero |
//! | 19 | `release_id` | tstr, 1..=[`MAX_TEXT_BYTES`] bytes |
//! | 20 | `removed_by` | `payload_version` 2 only, and there required: bstr, 16 bytes, the public SEAM-02 `PrincipalId` that initiated the removal, never all-zero |
//! | 21 | `removal_key` | `payload_version` 2 only, and there required: tstr, the removal's `Idempotency-Key` header value as received (SEAM-17's bound, 16..=128 bytes, `nv_stx_mgmt_api::operation::{MIN,MAX}_IDEMPOTENCY_KEY_BYTES`; SEAM-20 §3.17's `[A-Za-z0-9._~-]`) |
//!
//! Every key is required except 6 (by rule), 10 and 12. An unknown key, a broken rule or an unknown `payload_version`
//! is a typed refusal, and [`encode`] refuses what [`decode`] refuses. The code tables are owned here and are
//! append-only; a new field, code or rule is a new `payload_version`.
//!
//! **Version 2** (S2.2 task 5c, `DELETE /v1/system/plugin-packages/staged/{artifact_digest}`; code first, the SEAM-19
//! rows in the daily docs PR): the record of a staged artifact's removal. It is version 1's map with key 16 =
//! 2 `removed` and keys 20 and 21, the [`Removal`] (who removed it, under which `Idempotency-Key`, so a replay after a
//! restart answers the first removal and nothing is removed twice). Key 20 is only the initiator's public
//! `PrincipalId` and key 21 only the `Idempotency-Key` bytes as received (an over-long key is refused, never
//! truncated); neither ever holds a request body or a digest of one. Each record has one encoding: `staged` is always
//! version 1 (keys 20 and 21 absent, the bytes unchanged from before version 2), `removed` always version 2 (both
//! present). The SEAM-19 owner pins the exact shape (as for `0x8032`'s `DesiredShape`):
//! - a version-1 frame carrying key 20 or 21 is [`RecordError::UnknownKey`] (as on a version-1-only reader);
//! - a version-2 frame without key 20, without key 21, or whose key 16 is anything but 2 (`removed`: absent, 1, an
//!   unknown code or not a uint) is [`RecordError::RemovalShape`], checked right after the key table and before every
//!   field rule.
//!
//! A version-1 frame with key 16 = 2 (and neither key 20 nor 21) is a [`RecordError::Rule`] refusal. A reader of
//! version 1 only ([`decode_up_to`] with [`PAYLOAD_VERSION`], an older core) refuses a version-2 frame as
//! [`RecordError::UnknownPayloadVersion`] before reading a byte; the journal store then opens `ReadOnly` (SEAM-19
//! §3.20), never unclaimed.
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/staged_artifact_ref.py`, never from this
//! codec.

use std::str::FromStr;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::ArtifactKind;
use nv_stx_types::id::{PackageUploadId, PrincipalId};

/// The host-journal record type of this payload (SEAM-19 §3.20; critical, bit 15 set).
pub const RECORD_TYPE: u16 = 0x8030;
/// The payload version of a `staged` record (keys 20 and 21 absent).
pub const PAYLOAD_VERSION: u16 = 1;
/// The payload version of a `removed` record, and only of it (module doc, "Version 2").
pub const PAYLOAD_VERSION_REMOVED: u16 = 2;
/// The most signers a record holds (the schema's `maxItems`).
pub const MAX_SIGNERS: usize = 8;
/// The longest `release_id`, in UTF-8 bytes (as the `0x0031` payload's texts).
pub const MAX_TEXT_BYTES: usize = 256;
/// The schema's integer bound, 2^53 - 1.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A closed, append-only code table of the payload: each value has a code (never 0) and the schema's text form.
pub trait CodeTable: Copy + Eq + 'static {
    /// Every value, in code order.
    const ALL: &'static [Self];

    /// The payload code.
    fn code(self) -> u8;

    /// The schema's text form.
    fn as_str(self) -> &'static str;

    /// The value for a payload code, or `None` outside the table.
    fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|v| u64::from(v.code()) == code)
    }

    /// The value for the schema's text form, or `None`.
    fn from_text(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == text)
    }
}

/// The admission mode the artifact was verified under: 1 production, 2 development.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    Production,
    Development,
}

impl CodeTable for Mode {
    const ALL: &'static [Self] = &[Mode::Production, Mode::Development];
    fn code(self) -> u8 {
        match self {
            Mode::Production => 1,
            Mode::Development => 2,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Mode::Production => "production",
            Mode::Development => "development",
        }
    }
}

/// `signature_status` (PDE §3 L62): 1 verified, 2 not_required_development.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureCode {
    Verified,
    NotRequiredDevelopment,
}

impl CodeTable for SignatureCode {
    const ALL: &'static [Self] = &[
        SignatureCode::Verified,
        SignatureCode::NotRequiredDevelopment,
    ];
    fn code(self) -> u8 {
        match self {
            SignatureCode::Verified => 1,
            SignatureCode::NotRequiredDevelopment => 2,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            SignatureCode::Verified => "verified",
            SignatureCode::NotRequiredDevelopment => "not_required_development",
        }
    }
}

/// `provenance_status` (PDE §3 L62): 1 verified, 2 unverified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProvenanceCode {
    Verified,
    Unverified,
}

impl CodeTable for ProvenanceCode {
    const ALL: &'static [Self] = &[ProvenanceCode::Verified, ProvenanceCode::Unverified];
    fn code(self) -> u8 {
        match self {
            ProvenanceCode::Verified => 1,
            ProvenanceCode::Unverified => 2,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            ProvenanceCode::Verified => "verified",
            ProvenanceCode::Unverified => "unverified",
        }
    }
}

/// A signer's algorithm: 1 ed25519, 2 ecdsa-p256-sha256, 3 ml-dsa-65.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignerAlg {
    Ed25519,
    EcdsaP256Sha256,
    MlDsa65,
}

impl CodeTable for SignerAlg {
    const ALL: &'static [Self] = &[
        SignerAlg::Ed25519,
        SignerAlg::EcdsaP256Sha256,
        SignerAlg::MlDsa65,
    ];
    fn code(self) -> u8 {
        match self {
            SignerAlg::Ed25519 => 1,
            SignerAlg::EcdsaP256Sha256 => 2,
            SignerAlg::MlDsa65 => 3,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            SignerAlg::Ed25519 => "ed25519",
            SignerAlg::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            SignerAlg::MlDsa65 => "ml-dsa-65",
        }
    }
}

/// A platform fact compared at SEAM-19 §3.15 step 5, coded in the schema's closed-list order (1-11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlatformFact {
    Triple,
    CpuFeatures,
    Glibc,
    Kernel,
    Os,
    Bsp,
    Doca,
    Card,
    ElfMachine,
    DeploymentProfile,
    HostClass,
}

impl CodeTable for PlatformFact {
    const ALL: &'static [Self] = &[
        PlatformFact::Triple,
        PlatformFact::CpuFeatures,
        PlatformFact::Glibc,
        PlatformFact::Kernel,
        PlatformFact::Os,
        PlatformFact::Bsp,
        PlatformFact::Doca,
        PlatformFact::Card,
        PlatformFact::ElfMachine,
        PlatformFact::DeploymentProfile,
        PlatformFact::HostClass,
    ];
    fn code(self) -> u8 {
        match self {
            PlatformFact::Triple => 1,
            PlatformFact::CpuFeatures => 2,
            PlatformFact::Glibc => 3,
            PlatformFact::Kernel => 4,
            PlatformFact::Os => 5,
            PlatformFact::Bsp => 6,
            PlatformFact::Doca => 7,
            PlatformFact::Card => 8,
            PlatformFact::ElfMachine => 9,
            PlatformFact::DeploymentProfile => 10,
            PlatformFact::HostClass => 11,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            PlatformFact::Triple => "triple",
            PlatformFact::CpuFeatures => "cpu_features",
            PlatformFact::Glibc => "glibc",
            PlatformFact::Kernel => "kernel",
            PlatformFact::Os => "os",
            PlatformFact::Bsp => "bsp",
            PlatformFact::Doca => "doca",
            PlatformFact::Card => "card",
            PlatformFact::ElfMachine => "elf_machine",
            PlatformFact::DeploymentProfile => "deployment_profile",
            PlatformFact::HostClass => "host_class",
        }
    }
}

/// The staged state of the verified tree: 1 staged, 2 removed (version 2 only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StagedState {
    Staged,
    /// The tree was removed and the artifact is no longer served (S2.2 task 5c); carries a [`Removal`].
    Removed,
}

impl CodeTable for StagedState {
    const ALL: &'static [Self] = &[StagedState::Staged, StagedState::Removed];
    fn code(self) -> u8 {
        match self {
            StagedState::Staged => 1,
            StagedState::Removed => 2,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            StagedState::Staged => "staged",
            StagedState::Removed => "removed",
        }
    }
}

/// Who removed a staged artifact and under which `Idempotency-Key` (keys 20 and 21; version 2 only). Never a request
/// body, or a digest of one, in either field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    /// Key 20: the initiator's public `PrincipalId`, never all-zero (SEAM-02 INV-DM-24).
    pub by: PrincipalId,
    /// Key 21: the `Idempotency-Key` header value as received, within SEAM-17's bound (16..=128 bytes,
    /// `nv_stx_mgmt_api::operation::{MIN,MAX}_IDEMPOTENCY_KEY_BYTES`, which this L1 crate cannot import: the agent's
    /// tests pin the two together) of SEAM-20 §3.17's `[A-Za-z0-9._~-]`. Refused past the bound, never truncated.
    pub key: String,
}

/// An admitted signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    pub key_id: String,
    pub alg: SignerAlg,
    pub publisher_id: String,
}

/// The `0x8030` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedArtifactRecord {
    /// Key 1.
    pub artifact: [u8; 32],
    /// Key 2.
    pub kind: ArtifactKind,
    /// Key 3.
    pub name: String,
    /// Key 4.
    pub version: String,
    /// Key 5.
    pub mode: Mode,
    /// Key 6: present exactly when `mode` is development.
    pub development_epoch: Option<u64>,
    /// Key 7.
    pub signature_status: SignatureCode,
    /// Key 8.
    pub provenance_status: ProvenanceCode,
    /// Key 9.
    pub signers: Vec<Signer>,
    /// Key 10.
    pub builder: Option<String>,
    /// Key 11.
    pub trust_generation: u64,
    /// Key 12.
    pub trust_timestamp_sequence: Option<u64>,
    /// Key 13.
    pub platform_match: Vec<PlatformFact>,
    /// Key 14.
    pub verified_at_journal_seq: u64,
    /// Key 15.
    pub verifier_version: String,
    /// Key 16.
    pub staged_state: StagedState,
    /// Key 17.
    pub upload_id: PackageUploadId,
    /// Key 18.
    pub owner: PrincipalId,
    /// Key 19.
    pub release_id: String,
    /// Keys 20 and 21: present exactly when `staged_state` is [`StagedState::Removed`] (payload version 2).
    pub removal: Option<Removal>,
}

/// Why a payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..19 (version 1) or 1..21 (version 2).
    UnknownKey,
    /// A version-2 frame without key 20, without key 21, or whose key 16 is not 2 (`removed`): version 2 holds only a
    /// removed record with its removal. Refused right after the key table, before any field rule (module doc,
    /// "Version 2"; the SEAM-19 owner's ruling, as `0x8032`'s `DesiredShape`). A refusal like every other: the
    /// journal store treats it as it treats [`RecordError::Malformed`].
    RemovalShape,
    /// A `payload_version` the reader does not read: other than [`PAYLOAD_VERSION`] and [`PAYLOAD_VERSION_REMOVED`],
    /// or above the reader's maximum ([`decode_up_to`]).
    UnknownPayloadVersion(u16),
    /// A rule of the module table is broken; the text names it.
    Rule(&'static str),
}

impl RecordError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            RecordError::Malformed(_) => "Malformed",
            RecordError::UnknownKey => "UnknownKey",
            RecordError::RemovalShape => "RemovalShape",
            RecordError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            RecordError::Rule(_) => "Rule",
        }
    }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Malformed(e) => write!(f, "0x8030 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x8030 payload: unknown key"),
            RecordError::RemovalShape => write!(
                f,
                "0x8030 payload: payload_version 2 holds only a removed record (key 16 = 2 with keys 20 and 21)"
            ),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x8030 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x8030 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_ARTIFACT: u64 = 1;
const K_KIND: u64 = 2;
const K_NAME: u64 = 3;
const K_VERSION: u64 = 4;
const K_MODE: u64 = 5;
const K_EPOCH: u64 = 6;
const K_SIGNATURE: u64 = 7;
const K_PROVENANCE: u64 = 8;
const K_SIGNERS: u64 = 9;
const K_BUILDER: u64 = 10;
const K_TRUST_GEN: u64 = 11;
const K_TRUST_SEQ: u64 = 12;
const K_PLATFORM: u64 = 13;
const K_SEQ: u64 = 14;
const K_VERIFIER: u64 = 15;
const K_STAGED: u64 = 16;
const K_UPLOAD_ID: u64 = 17;
const K_OWNER: u64 = 18;
const K_RELEASE: u64 = 19;
const K_REMOVED_BY: u64 = 20;
const K_REMOVAL_KEY: u64 = 21;

/// The artifact digest a payload names, read without judging the rest: the bytes are one `nvstx-dcbor-v1` map whose
/// key 1 is a 32-byte bstr. The packages store uses it to stop serving exactly the digest an undecodable record
/// belongs to; `None` means the record cannot be attributed.
pub fn artifact_hint(bytes: &[u8]) -> Option<[u8; 32]> {
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).ok()?;
    match value.get(&DValue::Uint(K_ARTIFACT))? {
        DValue::Bytes(b) => <[u8; 32]>::try_from(b.as_slice()).ok(),
        _ => None,
    }
}

/// Decodes a `0x8030` payload of the given `payload_version`: [`decode_up_to`] with this build's newest version,
/// [`PAYLOAD_VERSION_REMOVED`].
///
/// # Errors
/// As [`decode_up_to`].
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<StagedArtifactRecord, RecordError> {
    decode_up_to(bytes, payload_version, PAYLOAD_VERSION_REMOVED)
}

/// Decodes a `0x8030` payload of the given `payload_version` as a reader of versions 1..=`max_version` does: the one
/// codec, with the version gate a build reads at. A reader of version 1 only (`max_version` [`PAYLOAD_VERSION`], an
/// older core) refuses a version-2 frame before reading a byte (module doc, "Version 2").
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside 1..19 (version 1) or 1..21 (version
/// 2); [`RecordError::RemovalShape`] for a version-2 frame without key 20, without key 21, or whose key 16 is not 2;
/// otherwise [`RecordError::Rule`] for the first rule broken.
pub fn decode_up_to(
    bytes: &[u8],
    payload_version: u16,
    max_version: u16,
) -> Result<StagedArtifactRecord, RecordError> {
    // an unknown payload_version is a typed refusal, before any byte is parsed
    if !(PAYLOAD_VERSION..=max_version.min(PAYLOAD_VERSION_REMOVED)).contains(&payload_version) {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let last = if payload_version == PAYLOAD_VERSION {
        K_RELEASE
    } else {
        K_REMOVAL_KEY
    };
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    // a key outside the version's table is refused, never skipped
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=last).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let opt = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    // the SEAM-19 owner's exact-shape rule (as 0x8032's): version 2 holds only a removed record with its removal, so a
    // version-2 frame without key 20 or 21, or whose key 16 is anything but 2 (absent, staged, an unknown code, not a
    // uint), is refused before any field rule
    if payload_version == PAYLOAD_VERSION_REMOVED
        && (opt(K_STAGED) != Some(&DValue::Uint(u64::from(StagedState::Removed.code())))
            || opt(K_REMOVED_BY).is_none()
            || opt(K_REMOVAL_KEY).is_none())
    {
        return Err(RecordError::RemovalShape);
    }
    let need = |key: u64, what: &'static str| opt(key).ok_or(RecordError::Rule(what));
    let record = StagedArtifactRecord {
        artifact: fixed(
            need(K_ARTIFACT, "artifact is missing")?,
            "artifact is not a 32-byte bstr",
        )?,
        kind: ArtifactKind::from_str(text(
            need(K_KIND, "kind is missing")?,
            "kind is not a tstr",
        )?)
        .map_err(|_| RecordError::Rule("kind is not an ArtifactKind text form"))?,
        name: text(need(K_NAME, "name is missing")?, "name is not a tstr")?.to_owned(),
        version: text(
            need(K_VERSION, "version is missing")?,
            "version is not a tstr",
        )?
        .to_owned(),
        mode: Mode::from_code(uint(
            need(K_MODE, "mode is missing")?,
            "mode is not a uint",
        )?)
        .ok_or(RecordError::Rule("mode is not a code of the mode table"))?,
        development_epoch: opt(K_EPOCH)
            .map(|v| uint(v, "development_epoch is not a uint"))
            .transpose()?,
        signature_status: SignatureCode::from_code(uint(
            need(K_SIGNATURE, "signature_status is missing")?,
            "signature_status is not a uint",
        )?)
        .ok_or(RecordError::Rule(
            "signature_status is not a code of its table",
        ))?,
        provenance_status: ProvenanceCode::from_code(uint(
            need(K_PROVENANCE, "provenance_status is missing")?,
            "provenance_status is not a uint",
        )?)
        .ok_or(RecordError::Rule(
            "provenance_status is not a code of its table",
        ))?,
        signers: signers(need(K_SIGNERS, "signers is missing")?)?,
        builder: opt(K_BUILDER)
            .map(|v| text(v, "builder is not a tstr").map(str::to_owned))
            .transpose()?,
        trust_generation: uint(
            need(K_TRUST_GEN, "trust_generation is missing")?,
            "trust_generation is not a uint",
        )?,
        trust_timestamp_sequence: opt(K_TRUST_SEQ)
            .map(|v| uint(v, "trust_timestamp_sequence is not a uint"))
            .transpose()?,
        platform_match: platform(need(K_PLATFORM, "platform_match is missing")?)?,
        verified_at_journal_seq: uint(
            need(K_SEQ, "verified_at_journal_seq is missing")?,
            "verified_at_journal_seq is not a uint",
        )?,
        verifier_version: text(
            need(K_VERIFIER, "verifier_version is missing")?,
            "verifier_version is not a tstr",
        )?
        .to_owned(),
        staged_state: StagedState::from_code(uint(
            need(K_STAGED, "staged_state is missing")?,
            "staged_state is not a uint",
        )?)
        .ok_or(RecordError::Rule("staged_state is not a code of its table"))?,
        // SEAM-02 INV-DM-24: an all-zero ID is no ID
        upload_id: PackageUploadId::from_bytes(fixed(
            need(K_UPLOAD_ID, "upload_id is missing")?,
            "upload_id is not a 16-byte bstr",
        )?)
        .map_err(|_| RecordError::Rule("upload_id is all-zero, not a PackageUploadId"))?,
        // SEAM-02 INV-DM-24: an all-zero ID is no ID
        owner: PrincipalId::from_bytes(fixed(
            need(K_OWNER, "owner is missing")?,
            "owner is not a 16-byte bstr",
        )?)
        .map_err(|_| RecordError::Rule("owner is all-zero, not a PrincipalId"))?,
        release_id: text(
            need(K_RELEASE, "release_id is missing")?,
            "release_id is not a tstr",
        )?
        .to_owned(),
        removal: removal(opt(K_REMOVED_BY), opt(K_REMOVAL_KEY))?,
    };
    // one encoding per record: staged is version 1 only, removed version 2 only (a version-2 frame that is not removed
    // never reaches here: RemovalShape above)
    if record.payload_version() != payload_version {
        return Err(RecordError::Rule(
            "staged_state is not the payload version's (1 staged, 2 removed)",
        ));
    }
    record.validate()?;
    Ok(record)
}

/// Keys 20 and 21: both present (a [`Removal`]) or both absent; which one the state needs is [`validate`]'s rule.
///
/// [`validate`]: StagedArtifactRecord::validate
fn removal(by: Option<&DValue>, key: Option<&DValue>) -> Result<Option<Removal>, RecordError> {
    match (by, key) {
        (None, None) => Ok(None),
        (Some(by), Some(key)) => Ok(Some(Removal {
            // SEAM-02 INV-DM-24: an all-zero ID is no ID
            by: PrincipalId::from_bytes(fixed(by, "removed_by is not a 16-byte bstr")?)
                .map_err(|_| RecordError::Rule("removed_by is all-zero, not a PrincipalId"))?,
            key: text(key, "removal_key is not a tstr")?.to_owned(),
        })),
        _ => Err(RecordError::Rule(
            "removed_by and removal_key are not present together",
        )),
    }
}

/// Encodes a record as the bytes of its [`StagedArtifactRecord::payload_version`] (1 staged, 2 removed).
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &StagedArtifactRecord) -> Result<Vec<u8>, RecordError> {
    record.validate()?;
    let t = |s: &str| DValue::Text(s.to_owned());
    let u = |n: u64| DValue::Uint(n);
    let mut map = vec![
        (u(K_ARTIFACT), DValue::Bytes(record.artifact.to_vec())),
        (u(K_KIND), t(record.kind.as_str())),
        (u(K_NAME), t(&record.name)),
        (u(K_VERSION), t(&record.version)),
        (u(K_MODE), u(u64::from(record.mode.code()))),
        (u(K_SIGNATURE), u(u64::from(record.signature_status.code()))),
        (
            u(K_PROVENANCE),
            u(u64::from(record.provenance_status.code())),
        ),
        (
            u(K_SIGNERS),
            DValue::Array(
                record
                    .signers
                    .iter()
                    .map(|s| {
                        DValue::Array(vec![
                            t(&s.key_id),
                            u(u64::from(s.alg.code())),
                            t(&s.publisher_id),
                        ])
                    })
                    .collect(),
            ),
        ),
        (u(K_TRUST_GEN), u(record.trust_generation)),
        (
            u(K_PLATFORM),
            DValue::Array(
                record
                    .platform_match
                    .iter()
                    .map(|p| u(u64::from(p.code())))
                    .collect(),
            ),
        ),
        (u(K_SEQ), u(record.verified_at_journal_seq)),
        (u(K_VERIFIER), t(&record.verifier_version)),
        (u(K_STAGED), u(u64::from(record.staged_state.code()))),
        (
            u(K_UPLOAD_ID),
            DValue::Bytes(record.upload_id.as_bytes().to_vec()),
        ),
        (u(K_OWNER), DValue::Bytes(record.owner.as_bytes().to_vec())),
        (u(K_RELEASE), t(&record.release_id)),
    ];
    if let Some(e) = record.development_epoch {
        map.push((u(K_EPOCH), u(e)));
    }
    if let Some(b) = &record.builder {
        map.push((u(K_BUILDER), t(b)));
    }
    if let Some(s) = record.trust_timestamp_sequence {
        map.push((u(K_TRUST_SEQ), u(s)));
    }
    if let Some(r) = &record.removal {
        map.push((u(K_REMOVED_BY), DValue::Bytes(r.by.as_bytes().to_vec())));
        map.push((u(K_REMOVAL_KEY), t(&r.key)));
    }
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)?;
    // decode caps at MAX_CAP (the journal's payload bound), so encode never writes more
    if bytes.len() > MAX_CAP {
        return Err(RecordError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

/// `^[a-z0-9-]{1,64}$`.
fn name_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `^[a-z0-9][<rest>]{0,63}$`, where `rest` adds the given punctuation to `[a-z0-9]`.
fn id_ok(s: &str, punct: &[u8]) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=64).contains(&s.len())
        && s.bytes().next().is_some_and(alnum)
        && s.bytes().all(|b| alnum(b) || punct.contains(&b))
}

/// A text of `min..=max` Unicode scalar values.
fn chars_ok(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.chars().count())
}

impl StagedArtifactRecord {
    /// The payload version this record is written as: [`PAYLOAD_VERSION`] for `staged`, [`PAYLOAD_VERSION_REMOVED`]
    /// for `removed` (module doc, "Version 2").
    #[must_use]
    pub const fn payload_version(&self) -> u16 {
        match self.staged_state {
            StagedState::Staged => PAYLOAD_VERSION,
            StagedState::Removed => PAYLOAD_VERSION_REMOVED,
        }
    }

    /// The rules the types cannot hold.
    ///
    /// # Errors
    /// [`RecordError::Rule`] for the first rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        let rule = |ok: bool, what: &'static str| {
            if ok {
                Ok(())
            } else {
                Err(RecordError::Rule(what))
            }
        };
        rule(name_ok(&self.name), "name does not match ^[a-z0-9-]{1,64}$")?;
        rule(
            chars_ok(&self.version, 5, 128),
            "version is not 5..128 chars",
        )?;
        rule(
            match self.mode {
                Mode::Production => self.development_epoch.is_none(),
                Mode::Development => self.development_epoch.is_some_and(|e| e >= 1),
            },
            "development_epoch is not present exactly when mode is development, or is 0",
        )?;
        rule(
            self.signers.len() <= MAX_SIGNERS,
            "signers holds more than 8 entries",
        )?;
        for s in &self.signers {
            rule(
                id_ok(&s.key_id, b"._-"),
                "a signer's key_id does not match its pattern",
            )?;
            rule(
                id_ok(&s.publisher_id, b".-"),
                "a signer's publisher_id does not match its pattern",
            )?;
        }
        rule(
            self.builder.as_deref().is_none_or(|b| chars_ok(b, 1, 256)),
            "builder is not 1..256 chars",
        )?;
        rule(
            self.trust_generation <= MAX_SAFE_INTEGER,
            "trust_generation is past 2^53 - 1",
        )?;
        rule(
            self.trust_timestamp_sequence
                .is_none_or(|s| (1..=MAX_SAFE_INTEGER).contains(&s)),
            "trust_timestamp_sequence is not 1..2^53 - 1",
        )?;
        for (i, p) in self.platform_match.iter().enumerate() {
            rule(
                !self
                    .platform_match
                    .get(..i)
                    .is_some_and(|prev| prev.contains(p)),
                "platform_match repeats a fact",
            )?;
        }
        rule(
            (1..=MAX_SAFE_INTEGER).contains(&self.verified_at_journal_seq),
            "verified_at_journal_seq is not 1..2^53 - 1",
        )?;
        rule(
            chars_ok(&self.verifier_version, 1, 128),
            "verifier_version is not 1..128 chars",
        )?;
        rule(
            (1..=MAX_TEXT_BYTES).contains(&self.release_id.len()),
            "release_id is empty or too long",
        )?;
        rule(
            (self.staged_state == StagedState::Removed) == self.removal.is_some(),
            "removed_by and removal_key are not present exactly when staged_state is removed",
        )?;
        rule(
            self.removal.as_ref().is_none_or(|r| key_ok(&r.key)),
            "removal_key is not 16..128 bytes of [A-Za-z0-9._~-]",
        )
    }
}

/// SEAM-20 §3.17's `Idempotency-Key` form within SEAM-17's bound: 16..=128 bytes (`nv_stx_mgmt_api::operation`'s
/// `MIN_IDEMPOTENCY_KEY_BYTES`..=`MAX_IDEMPOTENCY_KEY_BYTES`; nv-stx-mgmt-api depends on this crate, so the bound is
/// restated here and the agent's tests pin it to those constants) of `[A-Za-z0-9._~-]`.
fn key_ok(k: &str) -> bool {
    (16..=128).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
}

fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], RecordError> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| RecordError::Rule(what)),
        _ => Err(RecordError::Rule(what)),
    }
}

fn uint(v: &DValue, what: &'static str) -> Result<u64, RecordError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(RecordError::Rule(what)),
    }
}

fn text<'a>(v: &'a DValue, what: &'static str) -> Result<&'a str, RecordError> {
    match v {
        DValue::Text(t) => Ok(t),
        _ => Err(RecordError::Rule(what)),
    }
}

fn signers(v: &DValue) -> Result<Vec<Signer>, RecordError> {
    let DValue::Array(items) = v else {
        return Err(RecordError::Rule("signers is not an array"));
    };
    if items.len() > MAX_SIGNERS {
        return Err(RecordError::Rule("signers holds more than 8 entries"));
    }
    items
        .iter()
        .map(|item| match item {
            DValue::Array(triple) => match triple.as_slice() {
                [
                    DValue::Text(key_id),
                    DValue::Uint(alg),
                    DValue::Text(publisher_id),
                ] => Ok(Signer {
                    key_id: key_id.clone(),
                    alg: SignerAlg::from_code(*alg).ok_or(RecordError::Rule(
                        "a signer's alg is not a code of its table",
                    ))?,
                    publisher_id: publisher_id.clone(),
                }),
                _ => Err(RecordError::Rule(
                    "a signer is not [key_id, alg, publisher_id]",
                )),
            },
            _ => Err(RecordError::Rule("a signer is not an array")),
        })
        .collect()
}

fn platform(v: &DValue) -> Result<Vec<PlatformFact>, RecordError> {
    let DValue::Array(items) = v else {
        return Err(RecordError::Rule("platform_match is not an array"));
    };
    items
        .iter()
        .map(|item| match item {
            DValue::Uint(n) => PlatformFact::from_code(*n).ok_or(RecordError::Rule(
                "platform_match holds a code outside its table",
            )),
            _ => Err(RecordError::Rule("platform_match holds a non-uint")),
        })
        .collect()
}
