//! The host-journal payloads of node scope (WP-D0-05 slice S4b): the one encoder and decoder of record `0x8023`
//! `EnrollmentClaim` (SEAM-17 §3.13.1 owns every byte: the envelope and the kind-4 `node_activation` body) and of
//! record `0x8060` `LocalAccountVerifier` (SEAM-14 §3.19). The agent's journal store calls these for the two record
//! types and never decodes CBOR itself.
//!
//! Each payload is one `nvstx-dcbor-v1` item (SEAM-02 §3.16b, through `nv-stx-dcbor`) with integer keys, decoded
//! strictly: a non-canonical encoding, an unknown key and an unknown `payload_version` are refused, never skipped.
//!
//! `0x8023` `enrollment-claim-v1` (`schemas/records/mgmt/host-journal-mgt.v1.cddl`):
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `kind` | uint 1..5, the SEAM-17 §3.17.1 code ([`ClaimKind`]) |
//! | 2 | `body` | kind 4: `node-activation-claim-v1` below; kinds 1, 2, 3, 5: any item, not interpreted |
//!
//! `node-activation-claim-v1`: 1 `claim_id` (bstr 16, an `EnrollmentClaimId`), 2 `secret_hash` (bstr 32), 3
//! `secret_generation` (uint ≥ 1), 4 `state` (1 open, 2 consumed), 5 `consumed_by` (bstr 16, a `PrincipalId`, present
//! exactly when the state is consumed), 6 `rev` (uint ≥ 1), 7 `realm` (bstr 16, the node `RealmId`).
//!
//! `0x8060` `local-account-verifier-v1` (`schemas/records/auz/host-journal-auz.v1.cddl`): 1 `credential_id`, 2
//! `principal_id`, 3 `realm` (bstr 16 each), 4 `login` (tstr 1..=64 bytes, a SEAM-14 §3.3 [`LoginName`]), 5
//! `verifier` (tstr 1..=[`VERIFIER_MAX`] bytes meeting every §3.4 verifier rule: Argon2id v1.3, a 16-byte salt, a
//! 32-byte output, m, t and p within `PasswordPolicy::FLOOR..=CEILING`), 6 `generation` (uint ≥ 1), 7 `must_change`
//! (bool), 8 `state` (1 active, 2 disabled, 3 revoked), 9 `roles` (0..=4 of the node-local-account roles
//! [`NODE_LOCAL_ROLES`] of SEAM-14 §3.19, strictly ascending). A verifier outside those rules is a damaged record, never
//! a stale form to rehash; any other role text (`node.recovery`, `node.console-delegate`, `dev.session`, `node-root`,
//! an unknown `node.x`) is refused.
//!
//! Every ID is checked through its SEAM-02 constructor, so an all-zero one is refused (INV-DM-24). Each encoder
//! refuses a value its decoder would refuse, and `decode(encode(x)) == x`. The golden vectors come from the independent
//! reference `tools/fixture-ref/auz_host_journal_ref.py`, written from the CDDL, never from this codec.
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use core::fmt;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, EnrollmentClaimId, PrincipalId, RealmId};

use super::bootstrap::{ActivationClaim, ClaimState};
use crate::local::{CredentialState, LocalCredentialRecord, LoginName, PhcString};
use crate::token::TokenHash;

/// Record type `0x8023` `EnrollmentClaim` (SEAM-19 §3.20, SEAM-17 §3.13.1; critical).
pub const CLAIM_RECORD_TYPE: u16 = 0x8023;
/// Record type `0x8060` `LocalAccountVerifier` (SEAM-19 §3.20, SEAM-14 §3.19; critical).
pub const ACCOUNT_RECORD_TYPE: u16 = 0x8060;
/// The one payload version these codecs read and write, for both record types.
pub const PAYLOAD_VERSION: u16 = 1;
/// The role of the first node administrator (SEAM-14 §3.19 node roles).
pub const NODE_ADMIN_ROLE: &str = "node.admin";
/// The roles a `0x8060` node-local account may hold, in bytewise order: exactly the SEAM-14 §3.19 node roles obtained
/// by a node-local account (the node-role table's "Obtained by" column). The others (`node.recovery`, `node.console-delegate`, `dev.session`) come from a recovery
/// credential, a console binding or a development session, never from this record.
pub const NODE_LOCAL_ROLES: [&str; 4] = [
    NODE_ADMIN_ROLE,
    "node.kms-officer",
    "node.operator",
    "node.read-only",
];
/// The longest `0x8060` verifier text, in bytes.
pub const VERIFIER_MAX: usize = 128;

/// The enrollment-claim kinds of SEAM-17 §3.17.1, with their codes. The table is append-only and no code is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimKind {
    /// 1 `console_pairing`
    ConsolePairing,
    /// 2 `transfer`
    Transfer,
    /// 3 `reauthorization`
    Reauthorization,
    /// 4 `node_activation`
    NodeActivation,
    /// 5 `cluster_join`
    ClusterJoin,
}

impl ClaimKind {
    /// Every kind, in code order.
    pub const ALL: [ClaimKind; 5] = [
        ClaimKind::ConsolePairing,
        ClaimKind::Transfer,
        ClaimKind::Reauthorization,
        ClaimKind::NodeActivation,
        ClaimKind::ClusterJoin,
    ];

    /// The kind's code in the payload.
    pub const fn code(self) -> u8 {
        match self {
            ClaimKind::ConsolePairing => 1,
            ClaimKind::Transfer => 2,
            ClaimKind::Reauthorization => 3,
            ClaimKind::NodeActivation => 4,
            ClaimKind::ClusterJoin => 5,
        }
    }

    /// The kind of a payload code, or `None` for a code outside the table.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|k| u64::from(k.code()) == code)
    }

    /// The kind's SEAM-17 name.
    pub const fn name(self) -> &'static str {
        match self {
            ClaimKind::ConsolePairing => "console_pairing",
            ClaimKind::Transfer => "transfer",
            ClaimKind::Reauthorization => "reauthorization",
            ClaimKind::NodeActivation => "node_activation",
            ClaimKind::ClusterJoin => "cluster_join",
        }
    }
}

/// A kind-4 `node_activation` record: the claim and the node realm written with it (SEAM-17 §3.13.1 key 7). `Debug`
/// prints no secret hash ([`ActivationClaim`]'s own `Debug` omits it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeActivationRecord {
    /// The claim.
    pub claim: ActivationClaim,
    /// The node realm.
    pub realm: RealmId,
}

/// A decoded `0x8023` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimRecord {
    /// Kind 4, with its body decoded.
    NodeActivation(NodeActivationRecord),
    /// A registered kind other than 4. Its body is a well-formed item this codec does not interpret.
    Other(ClaimKind),
}

/// A `0x8060` record: one node-local account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRecord {
    /// The account's login.
    pub login: LoginName,
    /// Its local password credential.
    pub record: LocalCredentialRecord,
    /// Its node roles: [`NODE_LOCAL_ROLES`] members, sorted ascending with no duplicates.
    pub roles: Vec<String>,
}

/// Why a payload is refused. No variant carries payload bytes, so neither `Display` nor `Debug` can print a hash, a
/// verifier or a login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalCodecError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A map key outside the payload's table.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A `0x8023` kind outside the SEAM-17 §3.17.1 table.
    UnknownKind,
    /// A payload rule is broken; the text names it.
    Rule(&'static str),
}

impl JournalCodecError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            JournalCodecError::Malformed(_) => "Malformed",
            JournalCodecError::UnknownKey => "UnknownKey",
            JournalCodecError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            JournalCodecError::UnknownKind => "UnknownKind",
            JournalCodecError::Rule(_) => "Rule",
        }
    }
}

impl fmt::Display for JournalCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalCodecError::Malformed(e) => write!(f, "host-journal payload: {e}"),
            JournalCodecError::UnknownKey => write!(f, "host-journal payload: unknown key"),
            JournalCodecError::UnknownPayloadVersion(v) => {
                write!(f, "host-journal payload: unknown payload_version {v}")
            }
            JournalCodecError::UnknownKind => write!(f, "0x8023 payload: unknown claim kind"),
            JournalCodecError::Rule(r) => write!(f, "host-journal payload: {r}"),
        }
    }
}

impl std::error::Error for JournalCodecError {}

type Res<T> = Result<T, JournalCodecError>;

const E_KIND: u64 = 1;
const E_BODY: u64 = 2;

const C_CLAIM_ID: u64 = 1;
const C_SECRET_HASH: u64 = 2;
const C_SECRET_GENERATION: u64 = 3;
const C_STATE: u64 = 4;
const C_CONSUMED_BY: u64 = 5;
const C_REV: u64 = 6;
const C_REALM: u64 = 7;

const CLAIM_OPEN: u64 = 1;
const CLAIM_CONSUMED: u64 = 2;

const A_CREDENTIAL_ID: u64 = 1;
const A_PRINCIPAL_ID: u64 = 2;
const A_REALM: u64 = 3;
const A_LOGIN: u64 = 4;
const A_VERIFIER: u64 = 5;
const A_GENERATION: u64 = 6;
const A_MUST_CHANGE: u64 = 7;
const A_STATE: u64 = 8;
const A_ROLES: u64 = 9;

const ACCOUNT_ACTIVE: u64 = 1;
const ACCOUNT_DISABLED: u64 = 2;
const ACCOUNT_REVOKED: u64 = 3;

/// The payload version is checked before any byte is read; then one strict dcbor decode.
fn decode_item(bytes: &[u8], payload_version: u16) -> Res<DValue> {
    if payload_version != PAYLOAD_VERSION {
        return Err(JournalCodecError::UnknownPayloadVersion(payload_version));
    }
    nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(JournalCodecError::Malformed)
}

/// The entries of a map whose keys are all uints in `1..=last`; any other key is refused, never skipped.
fn map_entries<'a>(
    v: &'a DValue,
    last: u64,
    not_a_map: &'static str,
) -> Res<&'a [(DValue, DValue)]> {
    let DValue::Map(entries) = v else {
        return Err(JournalCodecError::Rule(not_a_map));
    };
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=last).contains(n)))
    {
        return Err(JournalCodecError::UnknownKey);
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
    field(entries, key).ok_or(JournalCodecError::Rule(what))
}

fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Res<[u8; N]> {
    match v {
        DValue::Bytes(b) => {
            <[u8; N]>::try_from(b.as_slice()).map_err(|_| JournalCodecError::Rule(what))
        }
        _ => Err(JournalCodecError::Rule(what)),
    }
}

fn uint(v: &DValue, what: &'static str) -> Res<u64> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(JournalCodecError::Rule(what)),
    }
}

fn positive(v: &DValue, what: &'static str) -> Res<u64> {
    match uint(v, what)? {
        0 => Err(JournalCodecError::Rule(what)),
        n => Ok(n),
    }
}

fn text<'a>(v: &'a DValue, what: &'static str) -> Res<&'a str> {
    match v {
        DValue::Text(t) => Ok(t),
        _ => Err(JournalCodecError::Rule(what)),
    }
}

fn finish(map: Vec<(DValue, DValue)>) -> Res<Vec<u8>> {
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(JournalCodecError::Malformed)?;
    // the decoder caps at MAX_CAP (the journal's payload bound), so the encoder never writes more
    if bytes.len() > MAX_CAP {
        return Err(JournalCodecError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

/// Decodes a `0x8023` payload of the given `payload_version`.
///
/// # Errors
/// [`JournalCodecError::UnknownPayloadVersion`] before any byte is read; [`JournalCodecError::Malformed`] when the
/// bytes are not `nvstx-dcbor-v1`; [`JournalCodecError::UnknownKey`] for a key outside the envelope's or the kind-4
/// body's table; [`JournalCodecError::UnknownKind`] for a kind outside 1..5; otherwise [`JournalCodecError::Rule`].
pub fn decode_claim_record(bytes: &[u8], payload_version: u16) -> Res<ClaimRecord> {
    let value = decode_item(bytes, payload_version)?;
    let env = map_entries(&value, E_BODY, "the 0x8023 payload is not a map")?;
    let kind = uint(
        need(env, E_KIND, "the claim kind is missing")?,
        "the claim kind is not a uint",
    )?;
    let body = need(env, E_BODY, "the claim body is missing")?;
    // SEAM-17 INV-MGT-32: a kind outside the §3.17.1 table is refused (§3.13.1), never skipped, so a record the
    // reader cannot place makes the journal damaged rather than letting it read as an unclaimed node
    let kind = ClaimKind::from_code(kind).ok_or(JournalCodecError::UnknownKind)?;
    match kind {
        ClaimKind::NodeActivation => node_activation(body).map(ClaimRecord::NodeActivation),
        // the other kinds' bodies are their owners' (MGT/CON); the whole envelope already decoded strictly
        other => Ok(ClaimRecord::Other(other)),
    }
}

fn node_activation(body: &DValue) -> Res<NodeActivationRecord> {
    let b = map_entries(body, C_REALM, "the node_activation body is not a map")?;
    let state = match uint(need(b, C_STATE, "state is missing")?, "state is not a uint")? {
        CLAIM_OPEN => {
            if field(b, C_CONSUMED_BY).is_some() {
                return Err(JournalCodecError::Rule(
                    "consumed_by is present on an open claim",
                ));
            }
            ClaimState::Open
        }
        CLAIM_CONSUMED => {
            let by = fixed(
                need(
                    b,
                    C_CONSUMED_BY,
                    "consumed_by is missing on a consumed claim",
                )?,
                "consumed_by is not a 16-byte bstr",
            )?;
            ClaimState::Consumed {
                by: PrincipalId::from_bytes(by)
                    .map_err(|_| JournalCodecError::Rule("consumed_by is all-zero"))?,
            }
        }
        _ => return Err(JournalCodecError::Rule("state is not 1 or 2")),
    };
    let claim = ActivationClaim {
        // SEAM-02 INV-DM-24: an all-zero ID is refused by its constructor
        claim_id: EnrollmentClaimId::from_bytes(fixed(
            need(b, C_CLAIM_ID, "claim_id is missing")?,
            "claim_id is not a 16-byte bstr",
        )?)
        .map_err(|_| JournalCodecError::Rule("claim_id is all-zero"))?,
        secret_hash: TokenHash::from_bytes(fixed(
            need(b, C_SECRET_HASH, "secret_hash is missing")?,
            "secret_hash is not a 32-byte bstr",
        )?),
        secret_generation: positive(
            need(b, C_SECRET_GENERATION, "secret_generation is missing")?,
            "secret_generation is not a uint >= 1",
        )?,
        state,
        rev: positive(need(b, C_REV, "rev is missing")?, "rev is not a uint >= 1")?,
    };
    let realm = RealmId::from_bytes(fixed(
        need(b, C_REALM, "realm is missing")?,
        "realm is not a 16-byte bstr",
    )?)
    .map_err(|_| JournalCodecError::Rule("realm is all-zero"))?;
    Ok(NodeActivationRecord { claim, realm })
}

/// Encodes a kind-4 `node_activation` record as its `0x8023` `payload_version` 1 bytes (envelope and body).
///
/// # Errors
/// [`JournalCodecError::Rule`] for a `secret_generation` or `rev` of 0, which the decoder refuses.
pub fn encode_node_activation(rec: &NodeActivationRecord) -> Res<Vec<u8>> {
    let c = &rec.claim;
    if c.secret_generation == 0 {
        return Err(JournalCodecError::Rule(
            "secret_generation is not a uint >= 1",
        ));
    }
    if c.rev == 0 {
        return Err(JournalCodecError::Rule("rev is not a uint >= 1"));
    }
    let mut body = vec![
        (
            DValue::Uint(C_CLAIM_ID),
            DValue::Bytes(c.claim_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(C_SECRET_HASH),
            DValue::Bytes(c.secret_hash.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(C_SECRET_GENERATION),
            DValue::Uint(c.secret_generation),
        ),
        (DValue::Uint(C_REV), DValue::Uint(c.rev)),
        (
            DValue::Uint(C_REALM),
            DValue::Bytes(rec.realm.as_bytes().to_vec()),
        ),
    ];
    match c.state {
        ClaimState::Open => body.push((DValue::Uint(C_STATE), DValue::Uint(CLAIM_OPEN))),
        ClaimState::Consumed { by } => {
            body.push((DValue::Uint(C_STATE), DValue::Uint(CLAIM_CONSUMED)));
            body.push((
                DValue::Uint(C_CONSUMED_BY),
                DValue::Bytes(by.as_bytes().to_vec()),
            ));
        }
    }
    finish(vec![
        (
            DValue::Uint(E_KIND),
            DValue::Uint(u64::from(ClaimKind::NodeActivation.code())),
        ),
        (DValue::Uint(E_BODY), DValue::Map(body)),
    ])
}

/// The roles rule: 0..=4 of [`NODE_LOCAL_ROLES`], strictly ascending (so no duplicates).
fn check_roles(roles: &[String]) -> Res<()> {
    if roles.len() > NODE_LOCAL_ROLES.len() {
        return Err(JournalCodecError::Rule("more than 4 roles"));
    }
    // SEAM-14 INV-AUZ-13: a node-local account holds only the node roles a node-local account obtains (§3.19); a
    // recovery, console-delegate or development role in the journal would hand a password login that authority
    if !roles.iter().all(|r| NODE_LOCAL_ROLES.contains(&r.as_str())) {
        return Err(JournalCodecError::Rule(
            "a role is not a §3.19 node-local-account role",
        ));
    }
    if roles.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
        return Err(JournalCodecError::Rule(
            "roles are not strictly ascending (unsorted or duplicated)",
        ));
    }
    Ok(())
}

/// The rules an [`AccountRecord`]'s types cannot hold: the verifier bound and §3.4 rules, and the roles rule.
fn check_account(rec: &AccountRecord) -> Res<()> {
    let verifier = &rec.record.verifier;
    if !(1..=VERIFIER_MAX).contains(&verifier.as_str().len()) {
        return Err(JournalCodecError::Rule("verifier is not 1..128 bytes"));
    }
    // SEAM-14 INV-AUZ-44: a verifier below the floor or above the ceiling is a damaged record, refused here rather
    // than left for a login to find (and never treated as a stale, rehashable form)
    if !verifier.is_policy_verifier() {
        return Err(JournalCodecError::Rule(
            "verifier breaks a §3.4 rule (Argon2id v=19, 16-byte salt, 32-byte output, m/t/p in bounds)",
        ));
    }
    check_roles(&rec.roles)
}

/// Decodes a `0x8060` payload of the given `payload_version`.
///
/// # Errors
/// [`JournalCodecError::UnknownPayloadVersion`] before any byte is read; [`JournalCodecError::Malformed`] when the
/// bytes are not `nvstx-dcbor-v1`; [`JournalCodecError::UnknownKey`] for a key outside 1..9; otherwise
/// [`JournalCodecError::Rule`] for the first rule broken.
pub fn decode_account(bytes: &[u8], payload_version: u16) -> Res<AccountRecord> {
    let value = decode_item(bytes, payload_version)?;
    let a = map_entries(&value, A_ROLES, "the 0x8060 payload is not a map")?;
    let id16 = |key: u64, missing: &'static str, shape: &'static str| -> Res<[u8; 16]> {
        fixed(need(a, key, missing)?, shape)
    };
    // SEAM-02 INV-DM-24: an all-zero ID is refused by its constructor
    let credential_id = CredentialId::from_bytes(id16(
        A_CREDENTIAL_ID,
        "credential_id is missing",
        "credential_id is not a 16-byte bstr",
    )?)
    .map_err(|_| JournalCodecError::Rule("credential_id is all-zero"))?;
    let principal_id = PrincipalId::from_bytes(id16(
        A_PRINCIPAL_ID,
        "principal_id is missing",
        "principal_id is not a 16-byte bstr",
    )?)
    .map_err(|_| JournalCodecError::Rule("principal_id is all-zero"))?;
    let realm = RealmId::from_bytes(id16(
        A_REALM,
        "realm is missing",
        "realm is not a 16-byte bstr",
    )?)
    .map_err(|_| JournalCodecError::Rule("realm is all-zero"))?;
    // the login grammar (SEAM-14 §3.3) is checked on decode, never trusted from the journal
    let login = LoginName::new(text(
        need(a, A_LOGIN, "login is missing")?,
        "login is not a tstr",
    )?)
    .map_err(|_| JournalCodecError::Rule("login is not a §3.3 login name"))?;
    let verifier = PhcString::from_stored(
        text(
            need(a, A_VERIFIER, "verifier is missing")?,
            "verifier is not a tstr",
        )?
        .to_owned(),
    );
    let generation = CredentialGeneration::new(positive(
        need(a, A_GENERATION, "generation is missing")?,
        "generation is not a uint >= 1",
    )?)
    .ok_or(JournalCodecError::Rule("generation is not a uint >= 1"))?;
    let must_change = match need(a, A_MUST_CHANGE, "must_change is missing")? {
        DValue::Bool(b) => *b,
        _ => return Err(JournalCodecError::Rule("must_change is not a bool")),
    };
    let state = match uint(need(a, A_STATE, "state is missing")?, "state is not a uint")? {
        ACCOUNT_ACTIVE => CredentialState::Active,
        ACCOUNT_DISABLED => CredentialState::Disabled,
        ACCOUNT_REVOKED => CredentialState::Revoked,
        _ => return Err(JournalCodecError::Rule("state is not 1, 2 or 3")),
    };
    let DValue::Array(items) = need(a, A_ROLES, "roles is missing")? else {
        return Err(JournalCodecError::Rule("roles is not an array"));
    };
    let roles = items
        .iter()
        .map(|r| text(r, "a role is not a tstr").map(str::to_owned))
        .collect::<Res<Vec<String>>>()?;
    let rec = AccountRecord {
        login,
        record: LocalCredentialRecord {
            credential_id,
            principal_id,
            realm,
            verifier,
            generation,
            must_change,
            state,
        },
        roles,
    };
    check_account(&rec)?;
    Ok(rec)
}

/// Encodes an account as its `0x8060` `payload_version` 1 bytes.
///
/// # Errors
/// [`JournalCodecError::Rule`] when the verifier or the roles break their rule, so the codec never writes a payload
/// [`decode_account`] refuses.
pub fn encode_account(rec: &AccountRecord) -> Res<Vec<u8>> {
    check_account(rec)?;
    let r = &rec.record;
    let state = match r.state {
        CredentialState::Active => ACCOUNT_ACTIVE,
        CredentialState::Disabled => ACCOUNT_DISABLED,
        CredentialState::Revoked => ACCOUNT_REVOKED,
    };
    finish(vec![
        (
            DValue::Uint(A_CREDENTIAL_ID),
            DValue::Bytes(r.credential_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(A_PRINCIPAL_ID),
            DValue::Bytes(r.principal_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(A_REALM),
            DValue::Bytes(r.realm.as_bytes().to_vec()),
        ),
        (DValue::Uint(A_LOGIN), DValue::text(rec.login.as_str())),
        (DValue::Uint(A_VERIFIER), DValue::text(r.verifier.as_str())),
        (DValue::Uint(A_GENERATION), DValue::Uint(r.generation.get())),
        (DValue::Uint(A_MUST_CHANGE), DValue::Bool(r.must_change)),
        (DValue::Uint(A_STATE), DValue::Uint(state)),
        (
            DValue::Uint(A_ROLES),
            DValue::Array(rec.roles.iter().map(|s| DValue::text(s)).collect()),
        ),
    ])
}
