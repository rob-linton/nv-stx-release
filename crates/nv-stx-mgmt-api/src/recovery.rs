//! The node's recovery policy (SEAM-17 §3.19; WP-D1-18 slice 1a, owner rulings D118a-R1..R8 of 8 November 2026, with
//! nv-stx7's SEAM-14 amendment of the same day for map key 2.3): the host-journal record `0x8012` `RecoveryPolicy`
//! payload v1, its fold, and the wire types of `POST|GET /local/v1/recovery/policy` on `agent.mgmt.local`.
//!
//! Pure: no I/O. The payload is one `nvstx-dcbor-v1` map (SEAM-02 §3.16b) whose rule is `recovery-policy-v1` in
//! `schemas/records/mgmt/host-journal-mgt.v1.cddl`. SEAM-19's `0x8012` row names MGT (with AUZ) as the payload owner.
//! Golden vectors come from the independent reference `tools/fixture-ref/recovery_policy_ref.py` (written from the CDDL,
//! never from this codec) and live in `tests/vectors/host-journal-mgt-recovery-policy-v1.txt`.
//!
//! - **Map:** 1 `policy_generation` (uint >= 1); 2 `keys`, 1..=8 entries of `{1 alg (1 = ed25519), 2 public_key (bstr
//!   32), ? 3 principal_id (bstr 16, a non-zero SEAM-02 `PrincipalId`), 4 key_generation (uint >= 1, at most
//!   policy_generation)}`, sorted bytewise by public key with no duplicates; 4 `set_unix_ms` (uint, display only).
//!   Key 3 is reserved and refused; any other key, at either level, is refused; a new field is payload_version 2.
//! - **alg:** 1 = ed25519 is the only code v1 accepts. 0 is invalid; 2 (ML-DSA-65) is reserved and refused in v1.
//! - **principal_id:** optional in v1 (records written by the 1a agent have none). From slice 1b the writer always sets
//!   it (ruling D118b-R1): the agent mints one with the CSPRNG for every key that has none ([`with_principals`]); this
//!   crate mints nothing.
//! - **Fold:** every frame is kept. Generations run 1, 2, 3, ... (+1 each). A key carried from one generation to the next
//!   keeps its `key_generation`, and its `principal_id` when it has one; a new key's `key_generation` is the new
//!   generation; a `principal_id` never moves to another key, and once the history has seen it, it never reappears on a
//!   key that did not carry it (a key removed and added again gets a new one). Anything else is a damaged history.
//! - **Login (slice 1b):** the wire types of `POST /v1/recovery/challenges`, `POST /v1/recovery/sessions` and
//!   `GET /v1/recovery` on `agent.recovery.local`, and the signed message's framing ([`login_message`]).
//! - **key_id:** `"sha256:" + hex(SHA-256(public_key))`, derived and never stored; not a TypedId.
//! - **Evidence (slice 2, rulings D118c-E1..E9):** the body of `GET /v1/recovery/evidence` ([`RecoveryEvidence`]). Every
//!   section is an [`EvidenceSection`]: `{"available": true, "value": {...}}` when its source was read, else
//!   `{"available": false, "reason": "<CODE>"}` with a registered, active SEAM-20 code name. A section is never empty or
//!   missing. No section carries key bytes, a token, a nonce, a seal or a file path (E7).

use core::fmt;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::PrincipalId;
use serde::{Deserialize, Serialize};

/// The policy route on `agent.mgmt.local` (SEAM-17 §3.10.4, §3.19).
pub const LOCAL_RECOVERY_POLICY_PATH: &str = "/local/v1/recovery/policy";
/// The host-journal record type (SEAM-19 §3.20 registry).
pub const RECORD_TYPE: u16 = 0x8012;
/// The only payload version this codec reads or writes.
pub const PAYLOAD_VERSION: u16 = 1;
/// The most keys a policy holds.
pub const MAX_KEYS: usize = 8;
/// The length of an Ed25519 public key.
pub const ED25519_KEY_LEN: usize = 32;
/// The one algorithm name the wire accepts.
pub const ALG_ED25519: &str = "ed25519";

/// A recovery-key algorithm. Append-only code table; 0 is never valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlg {
    /// Pure Ed25519 over a raw 32-byte public key (code 1).
    Ed25519,
}

impl KeyAlg {
    /// The payload code.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            KeyAlg::Ed25519 => 1,
        }
    }
    /// The algorithm of `code`; `None` for 0, for the reserved 2 (ML-DSA-65, not accepted in v1) and for any other.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(KeyAlg::Ed25519),
            _ => None,
        }
    }
    /// The wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            KeyAlg::Ed25519 => ALG_ED25519,
        }
    }
}

/// One recovery key of a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryKey {
    pub alg: KeyAlg,
    pub public_key: [u8; ED25519_KEY_LEN],
    /// The key's recovery principal (map key 2.3), absent in every record the 1a agent writes.
    pub principal_id: Option<PrincipalId>,
    /// The policy generation that added the key.
    pub key_generation: u64,
}

/// A decoded `0x8012` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPolicy {
    pub policy_generation: u64,
    /// Sorted bytewise by public key, no duplicates, 1..=8.
    pub keys: Vec<RecoveryKey>,
    /// Wall clock at the write, Unix milliseconds; display only (no trusted time).
    pub set_unix_ms: u64,
}

/// Why a payload is refused. No variant carries payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryCodecError {
    /// The bytes are not one `nvstx-dcbor-v1` item.
    Malformed(DcborError),
    /// A map key outside the v1 set (the reserved key 3 included), at the top level or in a key entry.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// An `alg` code other than 1 (0 and the reserved 2 included).
    UnknownAlg,
    /// A payload rule is broken; the text names it.
    Rule(&'static str),
}

impl RecoveryCodecError {
    /// The class name the golden vectors use.
    #[must_use]
    pub fn class(&self) -> &'static str {
        match self {
            RecoveryCodecError::Malformed(_) => "Malformed",
            RecoveryCodecError::UnknownKey => "UnknownKey",
            RecoveryCodecError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            RecoveryCodecError::UnknownAlg => "UnknownAlg",
            RecoveryCodecError::Rule(_) => "Rule",
        }
    }
}

impl fmt::Display for RecoveryCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecoveryCodecError::Malformed(e) => write!(f, "0x8012 payload: {e}"),
            RecoveryCodecError::UnknownKey => write!(f, "0x8012 payload: unknown or reserved key"),
            RecoveryCodecError::UnknownPayloadVersion(v) => {
                write!(f, "0x8012 payload: unknown payload_version {v}")
            }
            RecoveryCodecError::UnknownAlg => write!(f, "0x8012 payload: unknown alg"),
            RecoveryCodecError::Rule(r) => write!(f, "0x8012 payload: {r}"),
        }
    }
}

impl std::error::Error for RecoveryCodecError {}

type Res<T> = Result<T, RecoveryCodecError>;

const K_GENERATION: u64 = 1;
const K_KEYS: u64 = 2;
const K_SET_UNIX_MS: u64 = 4;
const K_ALG: u64 = 1;
const K_PUBLIC_KEY: u64 = 2;
const K_PRINCIPAL_ID: u64 = 3;
const K_KEY_GENERATION: u64 = 4;

fn field(entries: &[(DValue, DValue)], key: u64) -> Option<&DValue> {
    entries
        .iter()
        .find(|(k, _)| *k == DValue::Uint(key))
        .map(|(_, v)| v)
}

fn uint(v: Option<&DValue>, what: &'static str) -> Res<u64> {
    match v {
        Some(DValue::Uint(n)) => Ok(*n),
        _ => Err(RecoveryCodecError::Rule(what)),
    }
}

/// The rules every policy obeys, checked by the decoder after parsing and by the encoder before writing, so the encoder
/// never writes what the decoder refuses.
fn check(p: &RecoveryPolicy) -> Res<()> {
    if p.policy_generation == 0 {
        return Err(RecoveryCodecError::Rule(
            "policy_generation is not a uint >= 1",
        ));
    }
    if p.keys.is_empty() || p.keys.len() > MAX_KEYS {
        return Err(RecoveryCodecError::Rule("keys is not 1..=8 entries"));
    }
    if p.keys
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.public_key >= b.public_key))
    {
        return Err(RecoveryCodecError::Rule(
            "keys are not sorted by public_key, or one repeats",
        ));
    }
    for k in &p.keys {
        if k.key_generation == 0 || k.key_generation > p.policy_generation {
            return Err(RecoveryCodecError::Rule(
                "key_generation is not 1..=policy_generation",
            ));
        }
    }
    Ok(())
}

fn decode_key(v: &DValue) -> Res<RecoveryKey> {
    let DValue::Map(m) = v else {
        return Err(RecoveryCodecError::Rule("a key entry is not a map"));
    };
    // SEAM-17 INV-MGT-32: an unknown key is refused, never skipped (a new field is payload_version 2)
    if m.iter().any(|(k, _)| {
        !matches!(k, DValue::Uint(n) if [K_ALG, K_PUBLIC_KEY, K_PRINCIPAL_ID, K_KEY_GENERATION].contains(n))
    }) {
        return Err(RecoveryCodecError::UnknownKey);
    }
    let alg = KeyAlg::from_code(uint(field(m, K_ALG), "alg is missing or not a uint")?)
        .ok_or(RecoveryCodecError::UnknownAlg)?;
    let public_key = match field(m, K_PUBLIC_KEY) {
        Some(DValue::Bytes(b)) => <[u8; ED25519_KEY_LEN]>::try_from(b.as_slice())
            .map_err(|_| RecoveryCodecError::Rule("public_key is not a 32-byte bstr"))?,
        _ => return Err(RecoveryCodecError::Rule("public_key is not a 32-byte bstr")),
    };
    let principal_id = match field(m, K_PRINCIPAL_ID) {
        None => None,
        Some(DValue::Bytes(b)) => {
            let raw = <[u8; 16]>::try_from(b.as_slice())
                .map_err(|_| RecoveryCodecError::Rule("principal_id is not a 16-byte bstr"))?;
            // SEAM-02 INV-DM-24: an all-zero ID is refused by its constructor
            Some(
                PrincipalId::from_bytes(raw)
                    .map_err(|_| RecoveryCodecError::Rule("principal_id is all-zero"))?,
            )
        }
        Some(_) => {
            return Err(RecoveryCodecError::Rule(
                "principal_id is not a 16-byte bstr",
            ));
        }
    };
    let key_generation = uint(
        field(m, K_KEY_GENERATION),
        "key_generation is missing or not a uint",
    )?;
    Ok(RecoveryKey {
        alg,
        public_key,
        principal_id,
        key_generation,
    })
}

/// Decodes a `0x8012` payload of the given `payload_version`.
///
/// # Errors
/// [`RecoveryCodecError::UnknownPayloadVersion`] before any byte is read; [`RecoveryCodecError::Malformed`] when the
/// bytes are not `nvstx-dcbor-v1`; [`RecoveryCodecError::UnknownKey`] for a key outside the v1 set (3 included);
/// [`RecoveryCodecError::UnknownAlg`] for an alg other than 1; otherwise [`RecoveryCodecError::Rule`].
pub fn decode_recovery_policy(bytes: &[u8], payload_version: u16) -> Res<RecoveryPolicy> {
    if payload_version != PAYLOAD_VERSION {
        return Err(RecoveryCodecError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecoveryCodecError::Malformed)?;
    let DValue::Map(m) = &value else {
        return Err(RecoveryCodecError::Rule("the 0x8012 payload is not a map"));
    };
    // SEAM-17 INV-MGT-32: key 3 is reserved and refused like any unknown key
    if m.iter().any(
        |(k, _)| !matches!(k, DValue::Uint(n) if [K_GENERATION, K_KEYS, K_SET_UNIX_MS].contains(n)),
    ) {
        return Err(RecoveryCodecError::UnknownKey);
    }
    let policy_generation = uint(
        field(m, K_GENERATION),
        "policy_generation is missing or not a uint",
    )?;
    let keys = match field(m, K_KEYS) {
        Some(DValue::Array(a)) => a.iter().map(decode_key).collect::<Res<Vec<_>>>()?,
        _ => return Err(RecoveryCodecError::Rule("keys is missing or not an array")),
    };
    let set_unix_ms = uint(
        field(m, K_SET_UNIX_MS),
        "set_unix_ms is missing or not a uint",
    )?;
    let p = RecoveryPolicy {
        policy_generation,
        keys,
        set_unix_ms,
    };
    check(&p)?;
    Ok(p)
}

/// Encodes a policy as its `0x8012` `payload_version` 1 bytes.
///
/// # Errors
/// [`RecoveryCodecError::Rule`] for every policy the decoder refuses.
pub fn encode_recovery_policy(p: &RecoveryPolicy) -> Res<Vec<u8>> {
    check(p)?;
    let keys = p
        .keys
        .iter()
        .map(|k| {
            let mut e = vec![
                (DValue::Uint(K_ALG), DValue::Uint(k.alg.code())),
                (
                    DValue::Uint(K_PUBLIC_KEY),
                    DValue::Bytes(k.public_key.to_vec()),
                ),
                (
                    DValue::Uint(K_KEY_GENERATION),
                    DValue::Uint(k.key_generation),
                ),
            ];
            if let Some(pid) = &k.principal_id {
                e.push((
                    DValue::Uint(K_PRINCIPAL_ID),
                    DValue::Bytes(pid.as_bytes().to_vec()),
                ));
            }
            DValue::Map(e)
        })
        .collect();
    let map = vec![
        (
            DValue::Uint(K_GENERATION),
            DValue::Uint(p.policy_generation),
        ),
        (DValue::Uint(K_KEYS), DValue::Array(keys)),
        (DValue::Uint(K_SET_UNIX_MS), DValue::Uint(p.set_unix_ms)),
    ];
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecoveryCodecError::Malformed)?;
    if bytes.len() > MAX_CAP {
        return Err(RecoveryCodecError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

/// Why a history of `0x8012` records is damaged. Each one leaves the policy unusable, never "latest wins".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyFoldError {
    /// Record `index` (0-based among the `0x8012` frames) does not decode.
    Undecodable { index: usize },
    /// Record `index` is not generation `expected` (the first is 1, then +1 each).
    GenerationGap {
        index: usize,
        expected: u64,
        found: u64,
    },
    /// Record `index` changed the `key_generation` of a key it carried.
    KeyGenerationChanged { index: usize },
    /// Record `index` added a key whose `key_generation` is not its own generation.
    NewKeyGeneration { index: usize },
    /// Record `index` changed or dropped the `principal_id` of a key it carried.
    PrincipalChanged { index: usize },
    /// Record `index` put a `principal_id` on a key other than the one that first held it.
    PrincipalMoved { index: usize },
    /// Record `index` gave a key that it did not carry (one removed and added again) a `principal_id` the history had
    /// already bound: a removed key's principal never comes back.
    PrincipalReused { index: usize },
}

impl fmt::Display for PolicyFoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyFoldError::Undecodable { index } => {
                write!(f, "0x8012 record {index} does not decode")
            }
            PolicyFoldError::GenerationGap {
                index,
                expected,
                found,
            } => write!(
                f,
                "0x8012 record {index} is generation {found}, expected {expected}"
            ),
            PolicyFoldError::KeyGenerationChanged { index } => {
                write!(
                    f,
                    "0x8012 record {index} changed a carried key's key_generation"
                )
            }
            PolicyFoldError::NewKeyGeneration { index } => write!(
                f,
                "0x8012 record {index} added a key whose key_generation is not the record's"
            ),
            PolicyFoldError::PrincipalChanged { index } => {
                write!(
                    f,
                    "0x8012 record {index} changed a carried key's principal_id"
                )
            }
            PolicyFoldError::PrincipalMoved { index } => {
                write!(
                    f,
                    "0x8012 record {index} moved a principal_id to another key"
                )
            }
            PolicyFoldError::PrincipalReused { index } => write!(
                f,
                "0x8012 record {index} gave a re-added key a principal_id the history had already bound"
            ),
        }
    }
}

impl std::error::Error for PolicyFoldError {}

/// Checks that `next` may follow `prev` (`None`: no policy yet) at record `index`; `owners` is every `principal_id`
/// the history has bound so far, with its public key.
fn step(
    prev: Option<&RecoveryPolicy>,
    next: &RecoveryPolicy,
    index: usize,
    owners: &mut Vec<(PrincipalId, [u8; ED25519_KEY_LEN])>,
) -> Result<(), PolicyFoldError> {
    let expected = prev.map_or(Some(1), |p| p.policy_generation.checked_add(1));
    if expected != Some(next.policy_generation) {
        return Err(PolicyFoldError::GenerationGap {
            index,
            expected: expected.unwrap_or(u64::MAX),
            found: next.policy_generation,
        });
    }
    for k in &next.keys {
        let carried = prev.and_then(|p| p.keys.iter().find(|o| o.public_key == k.public_key));
        match carried {
            Some(old) => {
                if old.key_generation != k.key_generation {
                    return Err(PolicyFoldError::KeyGenerationChanged { index });
                }
                // a carried key keeps the principal it has; one without may gain one (slice 1b sets it)
                if old.principal_id.is_some() && old.principal_id != k.principal_id {
                    return Err(PolicyFoldError::PrincipalChanged { index });
                }
            }
            None => {
                if k.key_generation != next.policy_generation {
                    return Err(PolicyFoldError::NewKeyGeneration { index });
                }
            }
        }
        if let Some(pid) = k.principal_id {
            // kept: the carried key already held exactly this principal in the record before
            let kept = carried.is_some_and(|old| old.principal_id == Some(pid));
            if !kept {
                // SEAM-17 INV-MGT-32: a principal the history has seen never reappears on a key that did not carry it
                match owners.iter().find(|(p, _)| *p == pid) {
                    Some((_, pk)) if *pk != k.public_key => {
                        return Err(PolicyFoldError::PrincipalMoved { index });
                    }
                    Some(_) => return Err(PolicyFoldError::PrincipalReused { index }),
                    None => owners.push((pid, k.public_key)),
                }
            }
        }
    }
    Ok(())
}

/// `p` with a fresh `principal_id` from `mint` on every key that has none: a new key (first added, or removed and added
/// again, which [`next_policy`] never carries), or a key carried from a record written before slice 1b. A key that has
/// one keeps it. `None` when `mint` fails, so nothing is written without a principal on every key (ruling D118b-R1).
pub fn with_principals(
    mut p: RecoveryPolicy,
    mut mint: impl FnMut() -> Option<PrincipalId>,
) -> Option<RecoveryPolicy> {
    for k in &mut p.keys {
        if k.principal_id.is_none() {
            k.principal_id = Some(mint()?);
        }
    }
    Some(p)
}

/// Folds the `0x8012` records of a journal, in seq order, as `(payload_version, payload)`: the current policy, or
/// `None` when there is none.
///
/// # Errors
/// [`PolicyFoldError`]: the history is damaged.
pub fn fold<'a>(
    records: impl IntoIterator<Item = (u16, &'a [u8])>,
) -> Result<Option<RecoveryPolicy>, PolicyFoldError> {
    let mut current: Option<RecoveryPolicy> = None;
    let mut owners = Vec::new();
    for (index, (version, bytes)) in records.into_iter().enumerate() {
        let next = decode_recovery_policy(bytes, version)
            .map_err(|_| PolicyFoldError::Undecodable { index })?;
        step(current.as_ref(), &next, index, &mut owners)?;
        current = Some(next);
    }
    Ok(current)
}

/// The policy that replaces `prev` with `public_keys` (sorted, unique, 1..=8): generation +1; a key carried from
/// `prev` keeps its `key_generation` and `principal_id`; a new key gets the new generation and no principal.
///
/// # Errors
/// [`RecoveryCodecError::Rule`] when the generation would overflow or the keys break a payload rule.
pub fn next_policy(
    prev: Option<&RecoveryPolicy>,
    public_keys: &[[u8; ED25519_KEY_LEN]],
    set_unix_ms: u64,
) -> Res<RecoveryPolicy> {
    let policy_generation = prev
        .map_or(Some(1), |p| p.policy_generation.checked_add(1))
        .ok_or(RecoveryCodecError::Rule("policy_generation overflows"))?;
    let mut keys: Vec<RecoveryKey> = public_keys
        .iter()
        .map(
            |pk| match prev.and_then(|p| p.keys.iter().find(|k| k.public_key == *pk)) {
                Some(old) => old.clone(),
                None => RecoveryKey {
                    alg: KeyAlg::Ed25519,
                    public_key: *pk,
                    principal_id: None,
                    key_generation: policy_generation,
                },
            },
        )
        .collect();
    keys.sort_by_key(|k| k.public_key);
    let p = RecoveryPolicy {
        policy_generation,
        keys,
        set_unix_ms,
    };
    check(&p)?;
    Ok(p)
}

/// The `key_id` of a public key whose SHA-256 is `digest`: `"sha256:"` and 64 lowercase hex characters.
#[must_use]
pub fn key_id(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(71);
    s.push_str("sha256:");
    for b in digest {
        for nibble in [b >> 4, b & 0x0f] {
            s.push(HEX.get(usize::from(nibble)).map_or('0', |h| char::from(*h)));
        }
    }
    s
}

const HEX: &[u8; 16] = b"0123456789abcdef";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Unpadded base64url (RFC 4648 §5) of `bytes`.
#[must_use]
pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let digits = chunk.len().saturating_add(1);
        for i in 0..digits {
            let shift = 18u32.saturating_sub(u32::try_from(i).unwrap_or(0).saturating_mul(6));
            let idx = usize::try_from((n >> shift) & 63).unwrap_or(0);
            out.push(B64URL.get(idx).map_or('A', |c| char::from(*c)));
        }
    }
    out
}

fn b64_decode(text: &str, alphabet: &[u8; 64], padded: bool) -> Option<Vec<u8>> {
    let body = if padded {
        if !text.len().is_multiple_of(4) {
            return None;
        }
        text.trim_end_matches('=')
    } else {
        text
    };
    if padded && text.len().saturating_sub(body.len()) > 2 {
        return None;
    }
    let digits: Vec<u32> = body
        .bytes()
        .map(|c| {
            alphabet
                .iter()
                .position(|a| *a == c)
                .and_then(|p| u32::try_from(p).ok())
        })
        .collect::<Option<_>>()?;
    if digits.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len().saturating_mul(3) / 4);
    for chunk in digits.chunks(4) {
        let mut n = 0u32;
        for (i, d) in chunk.iter().enumerate() {
            n |= d << (18u32.saturating_sub(u32::try_from(i).unwrap_or(0).saturating_mul(6)));
        }
        let [_, b0, b1, b2] = n.to_be_bytes();
        let bytes = [b0, b1, b2];
        let take = chunk.len().saturating_sub(1);
        // canonical: the bits after the last whole byte are zero
        let unused = match take {
            1 => n & 0xFFFF,
            2 => n & 0xFF,
            _ => 0,
        };
        if unused != 0 {
            return None;
        }
        out.extend_from_slice(bytes.get(..take)?);
    }
    Some(out)
}

/// Decodes canonical unpadded base64url; `None` for any other text.
#[must_use]
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    b64_decode(text, B64URL, false)
}

/// Decodes canonical padded standard base64 (RFC 4648 §4, as PEM carries it); `None` for any other text.
#[must_use]
pub fn b64_std_decode(text: &str) -> Option<Vec<u8>> {
    b64_decode(text, B64STD, true)
}

/// One key of [`RecoveryPolicyRequest`]. `alg` is the algorithm's name; a number or any name other than `ed25519` is a
/// field error, never a 400.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKeyInput {
    pub alg: AlgInput,
    /// Unpadded base64url of the raw 32-byte public key.
    pub public_key: String,
}

/// The `alg` member as sent: a name, or a number (never accepted, so the field error names it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AlgInput {
    Name(String),
    Code(u64),
}

/// The body of `POST /local/v1/recovery/policy`: the whole new key set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicyRequest {
    pub keys: Vec<RecoveryKeyInput>,
}

impl RecoveryPolicyRequest {
    /// The request's public keys, sorted and checked: 1..=8 keys, each `ed25519` with a 32-byte base64url key, none
    /// twice. `None` for anything else (the route's 422 `MGT_FIELD_INVALID`, field `keys`).
    #[must_use]
    pub fn public_keys(&self) -> Option<Vec<[u8; ED25519_KEY_LEN]>> {
        if self.keys.is_empty() || self.keys.len() > MAX_KEYS {
            return None;
        }
        let mut out = Vec::with_capacity(self.keys.len());
        for k in &self.keys {
            if k.alg != AlgInput::Name(ALG_ED25519.to_owned()) {
                return None;
            }
            let raw = b64url_decode(&k.public_key)?;
            out.push(<[u8; ED25519_KEY_LEN]>::try_from(raw.as_slice()).ok()?);
        }
        out.sort_unstable();
        if out.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return None;
        }
        Some(out)
    }
}

/// One key of [`RecoveryPolicyView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKeyView {
    /// `sha256:` and the hex SHA-256 of the public key.
    pub key_id: String,
    pub alg: String,
    /// Unpadded base64url of the raw public key (not a secret).
    pub public_key: String,
    /// The policy generation that added the key, as a decimal string (SEAM-02 §3.8).
    pub key_generation: String,
}

/// The answer of both policy routes. `generation` is a decimal string: `"0"` with no keys when no policy is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicyView {
    pub generation: String,
    pub keys: Vec<RecoveryKeyView>,
}

impl RecoveryPolicyView {
    /// The view of `p` (`None`: no policy), with `sha256` the caller's SHA-256 (this crate has no digest).
    #[must_use]
    pub fn of(p: Option<&RecoveryPolicy>, sha256: impl Fn(&[u8]) -> [u8; 32]) -> Self {
        match p {
            None => RecoveryPolicyView {
                generation: "0".to_owned(),
                keys: Vec::new(),
            },
            Some(p) => RecoveryPolicyView {
                generation: p.policy_generation.to_string(),
                keys: p
                    .keys
                    .iter()
                    .map(|k| RecoveryKeyView {
                        key_id: key_id(&sha256(&k.public_key)),
                        alg: k.alg.name().to_owned(),
                        public_key: b64url_encode(&k.public_key),
                        key_generation: k.key_generation.to_string(),
                    })
                    .collect(),
            },
        }
    }
}

/// The status route on `agent.recovery.local` (SEAM-17 §3.19).
pub const RECOVERY_PATH: &str = "/v1/recovery";
/// The challenge route (pre-authentication).
pub const RECOVERY_CHALLENGES_PATH: &str = "/v1/recovery/challenges";
/// The session route (pre-authentication).
pub const RECOVERY_SESSIONS_PATH: &str = "/v1/recovery/sessions";
/// The evidence route (slice 2), behind the recovery session.
pub const RECOVERY_EVIDENCE_PATH: &str = "/v1/recovery/evidence";
/// The resume route (slice 3), behind the recovery session.
pub const RECOVERY_RESUME_PATH: &str = "/v1/recovery/resume";
/// The reinstall-provider route (slice 4), behind the recovery session: the node's installation create
/// ([`crate::installation::InstallationCreate`] in, [`crate::installation::InstallationAccepted`] out).
pub const RECOVERY_PROVIDERS_PATH: &str = "/v1/recovery/providers";
/// The import-bundle route (slice 5), behind the recovery session: [`RecoveryBundleImport`] in,
/// [`RecoveryBundleImported`] out.
pub const RECOVERY_BUNDLES_PATH: &str = "/v1/recovery/bundles";
/// The journal-rebuild route (S2.18), behind the recovery session: [`RecoveryJournalRebuild`] in,
/// [`RecoveryJournalRebuildReport`] out.
pub const RECOVERY_JOURNAL_REBUILD_PATH: &str = "/v1/recovery/journal/rebuild";
/// The control-state route (S2.19 slice 12), behind the recovery session: a reserved row (stage D1) the node answers
/// 501 `ERR_FEATURE_PLANNED`, with no body either way.
pub const RECOVERY_CONTROL_STATE_PATH: &str = "/v1/recovery/control-state";
/// The domain string that starts every signed recovery-login message (nv-stx7's SEAM-14 ruling 3).
pub const LOGIN_DOMAIN: &[u8] = b"nv-stx/recovery-login/v1";
/// The length of a challenge nonce.
pub const NONCE_LEN: usize = 32;
/// The length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// `SessionView.mechanism` of a recovery session.
pub const MECHANISM_RECOVERY_KEY: &str = "recovery_key";
/// `SessionView.assurance` of a recovery session: SEAM-14 §3.6 factor bit 1.
pub const FACTOR_PUBLIC_KEY: &str = "public_key";

/// The 32 digest bytes of a `key_id` (`"sha256:"` and 64 lowercase hex characters); `None` for any other text.
#[must_use]
pub fn parse_key_id(text: &str) -> Option<[u8; 32]> {
    let hex = text.strip_prefix("sha256:")?;
    if hex.len() != 64 {
        return None;
    }
    let nibble = |c: u8| {
        HEX.iter()
            .position(|h| *h == c)
            .and_then(|p| u8::try_from(p).ok())
    };
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let [hi, lo] = pair else { return None };
        *o = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(out)
}

/// The message a recovery key signs: `"nv-stx/recovery-login/v1" 0x00 ‖ audience (UTF-8) ‖ 0x00 ‖ nonce (32) ‖
/// SHA-256(public_key) (32)`, with `key_digest` the caller's SHA-256 of the public key (this crate has no digest).
#[must_use]
pub fn login_message(audience: &str, nonce: &[u8; NONCE_LEN], key_digest: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(
        LOGIN_DOMAIN
            .len()
            .saturating_add(audience.len())
            .saturating_add(2 + NONCE_LEN + 32),
    );
    m.extend_from_slice(LOGIN_DOMAIN);
    m.push(0);
    m.extend_from_slice(audience.as_bytes());
    m.push(0);
    m.extend_from_slice(nonce);
    m.extend_from_slice(key_digest);
    m
}

/// The body of `POST /v1/recovery/challenges`: the challenge is issued for this one key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryChallengeRequest {
    pub key_id: String,
}

/// The 201 of `POST /v1/recovery/challenges`. Issued for any well-formed `key_id`, known or not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryChallenge {
    /// Unpadded base64url of the 32-byte nonce.
    pub challenge: String,
    pub key_id: String,
    pub node_id: String,
    /// `nv-stx-recovery:node:<node_id>`.
    pub audience: String,
    /// Display wall time of the expiry (the host's monotonic clock decides).
    pub expires_at: crate::meta::Rfc3339Millis,
}

/// The body of `POST /v1/recovery/sessions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySessionRequest {
    pub key_id: String,
    /// The challenge's base64url nonce, as returned.
    pub challenge: String,
    /// Unpadded base64url of the 64-byte Ed25519 signature over [`login_message`].
    pub signature: String,
}

/// The 201 of `POST /v1/recovery/sessions`: the `nvx1v_` token, returned once, and the session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySessionResponse {
    pub recovery_token: crate::auth::Secret,
    /// `mechanism` `recovery_key`, `assurance` `["public_key"]`, `refresh_expires_at` the absolute expiry.
    pub session: crate::auth::SessionView,
}

/// The recovery session in [`RecoveryStatus`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySessionRef {
    pub session_id: String,
    pub key_id: String,
    pub expires_at: crate::meta::Rfc3339Millis,
}

/// The host journal's state in [`RecoveryStatus`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryJournalView {
    pub writable: bool,
    /// The audit reserve tier (SEAM-18 §3.9), its lowercase name.
    pub audit_tier: String,
}

/// One §3.19 operation in [`RecoveryStatus`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryOperationView {
    pub operation: String,
    pub method: String,
    pub path: String,
    pub possible: bool,
    /// A registered code name when `possible` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The 200 of `GET /v1/recovery`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryStatus {
    pub node_id: String,
    pub audience: String,
    /// A decimal string (SEAM-02 §3.8).
    pub policy_generation: String,
    pub session: RecoverySessionRef,
    pub journal: RecoveryJournalView,
    pub operations: Vec<RecoveryOperationView>,
}

/// One section of [`RecoveryEvidence`]: the value read from its source, or why it could not be.
///
/// Serialized as `{"available": true, "value": {...}}` or `{"available": false, "reason": "<CODE>"}`; decoding refuses
/// any other combination, an unknown member, and a reason that is not an active registered SEAM-20 code name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceSection<T> {
    /// The source was read.
    Available(T),
    /// The source was not read; `reason` is a registered code name.
    Unavailable {
        /// An active registered SEAM-20 code name (`ERR_DEPENDENCY_UNAVAILABLE`, `ERR_FEATURE_PLANNED`, ...).
        reason: String,
    },
}

impl<T> EvidenceSection<T> {
    /// The section for a source that was not read, refused with `code`; a code this build does not know renders as
    /// `ERR_INTERNAL`, never as an empty reason.
    #[must_use]
    pub fn unavailable(code: nv_stx_errors::ErrorCode) -> Self {
        let reason = code
            .name()
            .or_else(|| nv_stx_errors::err::ERR_INTERNAL.name())
            .unwrap_or("ERR_INTERNAL")
            .to_owned();
        Self::Unavailable { reason }
    }

    /// Whether the source was read.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available(_))
    }
}

impl<T: Serialize> Serialize for EvidenceSection<T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("EvidenceSection", 2)?;
        match self {
            Self::Available(v) => {
                st.serialize_field("available", &true)?;
                st.serialize_field("value", v)?;
            }
            Self::Unavailable { reason } => {
                st.serialize_field("available", &false)?;
                st.serialize_field("reason", reason)?;
            }
        }
        st.end()
    }
}

/// The wire form [`EvidenceSection`] decodes through.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceSectionWire<T> {
    available: bool,
    #[serde(default = "Option::default")]
    value: Option<T>,
    #[serde(default)]
    reason: Option<String>,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for EvidenceSection<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let w = EvidenceSectionWire::<T>::deserialize(d)?;
        match (w.available, w.value, w.reason) {
            (true, Some(v), None) => Ok(Self::Available(v)),
            (false, None, Some(reason)) => {
                let registered = nv_stx_errors::registry::lookup_name(&reason)
                    .is_some_and(|e| e.status() == nv_stx_errors::registry::CodeStatus::Active);
                if registered {
                    Ok(Self::Unavailable { reason })
                } else {
                    Err(D::Error::custom(
                        "an evidence section's reason is not an active registered code name",
                    ))
                }
            }
            _ => Err(D::Error::custom(
                "an evidence section is {available: true, value} or {available: false, reason}",
            )),
        }
    }
}

/// The host journal in [`RecoveryEvidence`]: what the journal's own in-memory state says, no scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEvidence {
    pub writable: bool,
    /// The audit reserve tier (SEAM-18 §3.9), its lowercase name, `unknown` when the journal cannot say.
    pub audit_tier: String,
    /// The last committed frame's `seq`, a decimal string; `"0"` for an empty journal.
    pub last_seq: String,
    /// The frames the journal holds in its live segments (compacted audit excluded), a decimal string.
    pub live_records: String,
    /// The state share's used and budget bytes; `null` when the journal cannot say.
    pub state_share: Option<StateShareEvidence>,
}

/// The journal's state share in [`JournalEvidence`], decimal strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateShareEvidence {
    pub used_bytes: String,
    pub budget_bytes: String,
}

/// The node's identity and mode in [`RecoveryEvidence`] (SEAM-19 §3.21).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEvidence {
    pub node_id: String,
    /// The SEAM-19 §3.21 mode's wire name (`production`, `development`, or a transitional state).
    pub mode: String,
    /// A decimal string; `"1"` for a node that never entered development.
    pub development_epoch: String,
}

/// The `0x8013 IdentityFloors` values in [`RecoveryEvidence`] (SEAM-13 §3.3). Generations are decimal strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorsEvidence {
    pub node_id: String,
    pub cluster_id: Option<String>,
    pub key_epoch: String,
    /// The SEAM-13 §3.5 fingerprint of the current `MK` over `node_id` (a digest; never the key).
    pub mk_fingerprint: String,
    pub development_epoch: String,
    pub mode: String,
    pub trust_bundle_generation: Option<String>,
    pub revocation_feed_generation: Option<String>,
    /// The last accepted admission generation per role, in role-code order.
    pub role_admission: Vec<RoleAdmissionFloor>,
}

/// One role's admission floor in [`FloorsEvidence`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleAdmissionFloor {
    /// The SEAM-02 `ServiceRole` code.
    pub role_code: u16,
    pub generation: String,
}

/// The installed providers in [`RecoveryEvidence`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvidersEvidence {
    pub providers: Vec<ProviderEvidence>,
    /// The latest `0x8032` installation record of each hosted instance that has one, in instance order.
    pub installations: Vec<InstallationEvidence>,
}

/// One provider process in [`ProvidersEvidence`], as the services list reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEvidence {
    /// The SEAM-19 §3.2 service name (`nv-stx-provider@<instance>`).
    pub name: String,
    /// The artifact digest of the instance's latest installation record; `null` while it has none.
    pub release: Option<String>,
    /// `running`, `unavailable` or `not_installed`.
    pub state: String,
}

/// One hosted instance's latest installation record (`0x8032`) in [`ProvidersEvidence`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationEvidence {
    /// The `InstallationId` text.
    pub installation_id: String,
    /// The hosted provider instance (SEAM-19 `HOSTABLE_PROVIDERS`).
    pub instance: String,
    /// The release's `ArtifactDigest`.
    pub artifact_digest: String,
    /// The installation generation, a decimal string.
    pub generation: String,
    /// `activating`, `active`, `failed`, `removed` or `revoked`.
    pub state: String,
    /// The registered code of a `failed` installation; `null` otherwise.
    pub dep_code: Option<String>,
}

/// The pending operations in [`RecoveryEvidence`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOperationsEvidence {
    /// The non-terminal operations of the operations store, newest first.
    pub operations: Vec<PendingOperation>,
    /// The operations marked corrupt (their records do not decode), by id only: never a payload. Listed so evidence
    /// never hides a broken operation behind `available: true`.
    pub corrupt_operations: Vec<CorruptOperation>,
    /// The number of entries in `corrupt_operations`, as a decimal string.
    pub corrupt_count: String,
    /// The core upgrade in progress, from its own source.
    pub core_upgrade: EvidenceSection<PendingOperation>,
}

/// One operation marked corrupt in [`PendingOperationsEvidence`]: its id and the marker, nothing of its record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorruptOperation {
    /// The `op_` id.
    pub id: String,
    /// Always `true`.
    pub corrupt: bool,
}

/// One pending operation in [`PendingOperationsEvidence`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOperation {
    /// The snake_case operation kind.
    pub kind: String,
    pub id: String,
    /// The snake_case state.
    pub state: String,
}

/// The last admission in [`RecoveryEvidence`]. The agent holds no admission record yet, so this section is
/// `available: false`; the members arrive with the slice that gives the agent an admission source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionEvidence {}

/// The 200 of `GET /v1/recovery/evidence` (SEAM-17 §3.19 Evidence row): journal state, identity, floors, provider and
/// install states, pending operations and the last admission, each read or refused on its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryEvidence {
    pub node_id: String,
    pub collected_at: crate::meta::Rfc3339Millis,
    /// The recovery session that collected it.
    pub session: RecoverySessionRef,
    pub journal: EvidenceSection<JournalEvidence>,
    pub identity: EvidenceSection<IdentityEvidence>,
    pub floors: EvidenceSection<FloorsEvidence>,
    pub providers: EvidenceSection<ProvidersEvidence>,
    pub pending_operations: EvidenceSection<PendingOperationsEvidence>,
    pub last_admission: EvidenceSection<AdmissionEvidence>,
}

/// The 200 of `POST /v1/recovery/resume` (SEAM-17 §3.19 Resume row): the readiness re-evaluated after the resume was
/// audited, and whether the provider ticker was asked to recompute the run set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryResumed {
    pub node_id: String,
    pub resumed_at: crate::meta::Rfc3339Millis,
    /// `false` when the agent has no provider set or packages store to ask.
    pub reconcile_requested: bool,
    /// The installed providers, as [`RecoveryEvidence::providers`] reports them.
    pub providers: EvidenceSection<ProvidersEvidence>,
    /// The body `GET /v1/readiness` answers, with a nullable `installed_count`.
    pub readiness: ResumeReadiness,
}

/// The `readiness` member of [`RecoveryResumed`]: the `GET /v1/readiness` body, except that `installed_count` is JSON
/// `null` when the agent cannot read the count, never 0 and never omitted, and the same response's `providers` section
/// is `unavailable` with the reason (SEAM-17 owner ruling, 13 November 2026). The resume's audit record is already
/// durable when this is built, so the unreadable count cannot refuse the route.
pub type ResumeReadiness = crate::discovery::Readiness<Option<u32>>;

/// The body of `POST /v1/recovery/bundles` (SEAM-17 §3.19 Import bundle row): a digest the §3.14.2 uploads staged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryBundleImport {
    pub staged_artifact_digest: nv_stx_types::ArtifactDigest,
}

/// What the import found for one artifact of a bundle: `Staged`, or the first check that failed, in this order.
/// Append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleVerdict {
    /// Served, eligible at the node's mode and epoch now, its kept manifest matching its digest and, when signed, a
    /// signer the trust policy in force still admits for its kind, unrevoked.
    Staged,
    /// No served staged record at the digest (a pin only: an unserved bundle is refused).
    NotStaged,
    /// Development-verified, and the node is not in development at that record's epoch (`DEP_DEV_ONLY_ARTIFACT`).
    DevOnlyIneligible,
    /// Signed, and no recorded signer is a key the trust policy in force admits for the kind, or the digest or a
    /// signer's key is revoked.
    Untrusted,
    /// The kept manifest is missing or does not hash to the digest.
    ManifestUnreadable,
    /// A pin whose staged record's kind or name differs from the pin's.
    PinMismatch,
}

impl BundleVerdict {
    /// The SEAM-19 code of a failing verdict (the import's `ext.package.rejected` record and `nv-stxctl`'s exit);
    /// `None` for `Staged`.
    #[must_use]
    pub fn error_code(self) -> Option<nv_stx_errors::ErrorCode> {
        use nv_stx_errors::dep;
        match self {
            Self::Staged => None,
            Self::NotStaged | Self::PinMismatch => Some(dep::DEP_DEPENDENCY_MISSING),
            Self::DevOnlyIneligible => Some(dep::DEP_DEV_ONLY_ARTIFACT),
            Self::Untrusted => Some(dep::DEP_SIGNER_NOT_TRUSTED),
            Self::ManifestUnreadable => Some(dep::DEP_ARTIFACT_DIGEST_MISMATCH),
        }
    }
}

/// One artifact of [`RecoveryBundleImported`]: the staged record's kind, name and version, or the pin's kind and
/// name (and an empty version) when nothing is staged at the digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleMember {
    pub artifact_digest: nv_stx_types::ArtifactDigest,
    pub kind: nv_stx_types::ArtifactKind,
    pub name: String,
    pub version: String,
    pub verdict: BundleVerdict,
}

/// The 200 of `POST /v1/recovery/bundles` (SEAM-17 §3.19 Import bundle row: "Verifies signed release/configuration/
/// recovery bundle; stages only"): the bundle's verdict and, for a `profile`, each pin's in manifest order. Nothing is
/// installed, activated, staged or removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryBundleImported {
    pub node_id: String,
    pub checked_at: crate::meta::Rfc3339Millis,
    pub bundle: BundleMember,
    pub members: Vec<BundleMember>,
    /// `true` exactly when the bundle and every member are [`BundleVerdict::Staged`].
    pub importable: bool,
}

impl RecoveryBundleImported {
    /// Whether `bundle` and every one of `members` are staged: the value [`Self::importable`] carries.
    #[must_use]
    pub fn all_staged(bundle: &BundleMember, members: &[BundleMember]) -> bool {
        bundle.verdict == BundleVerdict::Staged
            && members.iter().all(|m| m.verdict == BundleVerdict::Staged)
    }
}

/// The `remedy` every [`RecoveryJournalRebuildReport`] carries: the route is the in-place alternative to a restart.
pub const JOURNAL_REBUILD_REMEDY: &str = "A restart of nv-stx-agent is the documented first remedy for a read-only host \
     journal; this route is the in-place alternative.";

/// The body of `POST /v1/recovery/journal/rebuild` (SEAM-17 §3.19 Journal rebuild row): `apply: false` reports what a
/// rebuild would keep and cut (Phase A only, nothing written); `apply: true` rebuilds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryJournalRebuild {
    pub apply: bool,
}

/// What the rebuild found or did. Append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalRebuildOutcome {
    /// The journal takes appends: there is nothing to rebuild.
    NotNeeded,
    /// A dry run: the journal is read-only after an I/O error and an apply would rebuild it in place.
    Rebuildable,
    /// The journal was rebuilt in place and its audit record written; it takes appends again.
    Rebuilt,
    /// A dry run that an apply would refuse; `reason` says why.
    NotRebuildable,
}

/// Why there is nothing to rebuild, or why it would be refused. Append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalRebuildReason {
    /// The journal takes appends.
    JournalWritable,
    /// Read-only for damage, not after an I/O error, or the files diverge from the acknowledged frames: a later slice.
    Damaged,
    /// The files hold a complete batch that was never acknowledged: the restart's replay decides it (SEAM-20 INV-ERR-13).
    UnacknowledgedFramesDurable,
    /// An interrupted compaction is left for the open to finish: the restart does it.
    CompactionPending,
    /// The audit share is at `recovery-floor`: the rebuild's audit record could not be written.
    AuditFloor,
    /// A journal file could not be read.
    Unreadable,
}

/// The journal's state in a [`RecoveryJournalRebuildReport`]: after the rebuild when one ran, else now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRebuildState {
    pub writable: bool,
    /// The read-only reason's snake_case name, `null` while writable.
    pub read_only_reason: Option<String>,
    /// The open rule Phase A picked (`0`, `1`, `1b`, `2`, `3`, `4` or `5`); `null` when the files were not read.
    pub open_rule: Option<String>,
    /// Decimal strings: the newest snapshot's seq (0: none), the last acknowledged seq and the acknowledged frames kept.
    pub snapshot_seq: String,
    pub last_seq: String,
    pub records: String,
}

/// What a rebuild cuts (dry run) or cut (apply): never an acknowledged frame. Decimal strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRebuildDropped {
    /// The unacknowledged tail, cut back to the last acknowledged frame boundary.
    pub truncated_bytes: String,
    /// The whole frames that tail holds.
    pub unacknowledged_frames: String,
    /// Temporary files of a failed segment roll.
    pub temporary_files: String,
}

/// What a rebuild never changes: the node, the last identity-floors frame and the recovery policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRebuildPreserved {
    pub node_id: String,
    /// The seq of the last `0x8013` frame, a decimal string; `null` before activation.
    pub floors_seq: Option<String>,
    /// A decimal string; `null` when no policy is set.
    pub recovery_policy_generation: Option<String>,
}

/// The 200 of `POST /v1/recovery/journal/rebuild` (SEAM-17 §3.19 Journal rebuild row: "From the last valid snapshot
/// and readable frames; never resets identity or floors").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryJournalRebuildReport {
    pub node_id: String,
    pub checked_at: crate::meta::Rfc3339Millis,
    /// Whether this request rebuilt the journal.
    pub applied: bool,
    pub outcome: JournalRebuildOutcome,
    /// Set exactly when `outcome` is `not_needed` or `not_rebuildable`.
    pub reason: Option<JournalRebuildReason>,
    pub journal: JournalRebuildState,
    pub dropped: JournalRebuildDropped,
    pub preserved: JournalRebuildPreserved,
    /// Always [`JOURNAL_REBUILD_REMEDY`].
    pub remedy: String,
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn key_ids_parse_only_in_their_canonical_form() {
        let d = [0xABu8; 32];
        assert_eq!(parse_key_id(&key_id(&d)), Some(d));
        let good = key_id(&d);
        for bad in [
            good.replace("sha256:", "sha512:"),
            good.to_uppercase(),
            good[..good.len() - 1].to_owned(),
            format!("{good}0"),
            good.replace('a', "g"),
            String::new(),
        ] {
            assert_eq!(parse_key_id(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_login_message_is_the_ruled_framing() {
        let m = login_message("nv-stx-recovery:node:nd_x", &[7; 32], &[9; 32]);
        let mut want = b"nv-stx/recovery-login/v1\0nv-stx-recovery:node:nd_x\0".to_vec();
        want.extend_from_slice(&[7; 32]);
        want.extend_from_slice(&[9; 32]);
        assert_eq!(m, want);
    }

    /// The import-bundle wire forms. DENY: an unknown member in the request or a verdict entry, a digest that is not
    /// `sha256:` + 64 lowercase hex, an unknown verdict, a retired kind. ALLOW: both bodies round-trip with the
    /// snake_case verdicts and kebab-case kinds the components document names, and `importable` is `all_staged`.
    #[test]
    fn the_bundle_bodies_round_trip_and_refuse_unknown_members() {
        let d = format!("sha256:{}", "ab".repeat(32));
        let req: RecoveryBundleImport =
            serde_json::from_str(&format!(r#"{{"staged_artifact_digest":"{d}"}}"#)).unwrap();
        assert_eq!(req.staged_artifact_digest.to_string(), d);
        for bad in [
            format!(r#"{{"staged_artifact_digest":"{d}","x":1}}"#),
            format!(r#"{{"staged_artifact_digest":"{}"}}"#, d.to_uppercase()),
            r#"{"staged_artifact_digest":"sha256:ab"}"#.to_owned(),
            "{}".to_owned(),
        ] {
            assert!(
                serde_json::from_str::<RecoveryBundleImport>(&bad).is_err(),
                "{bad}"
            );
        }
        let member = |verdict| BundleMember {
            artifact_digest: req.staged_artifact_digest,
            kind: nv_stx_types::ArtifactKind::NativeDependency,
            name: "n".into(),
            version: "1.0.0".into(),
            verdict,
        };
        let all = [
            (BundleVerdict::Staged, "staged"),
            (BundleVerdict::NotStaged, "not_staged"),
            (BundleVerdict::DevOnlyIneligible, "dev_only_ineligible"),
            (BundleVerdict::Untrusted, "untrusted"),
            (BundleVerdict::ManifestUnreadable, "manifest_unreadable"),
            (BundleVerdict::PinMismatch, "pin_mismatch"),
        ];
        for (v, text) in all {
            let j = serde_json::to_value(member(v)).unwrap();
            assert_eq!(j["verdict"], text);
            assert_eq!(j["kind"], "native-dependency");
            assert_eq!(
                serde_json::from_value::<BundleMember>(j).unwrap(),
                member(v)
            );
        }
        let codes: Vec<_> = all
            .iter()
            .map(|(v, _)| v.error_code().and_then(|c| c.name()))
            .collect();
        assert_eq!(
            codes,
            [
                None,
                Some("DEP_DEPENDENCY_MISSING"),
                Some("DEP_DEV_ONLY_ARTIFACT"),
                Some("DEP_SIGNER_NOT_TRUSTED"),
                Some("DEP_ARTIFACT_DIGEST_MISMATCH"),
                Some("DEP_DEPENDENCY_MISSING"),
            ]
        );
        let mut j = serde_json::to_value(member(BundleVerdict::Staged)).unwrap();
        j["verdict"] = serde_json::json!("installed");
        assert!(serde_json::from_value::<BundleMember>(j.clone()).is_err());
        j["verdict"] = serde_json::json!("staged");
        j["extra"] = serde_json::json!(0);
        assert!(serde_json::from_value::<BundleMember>(j.clone()).is_err());
        j.as_object_mut().unwrap().remove("extra");
        j["kind"] = serde_json::json!("debug-tool");
        assert!(serde_json::from_value::<BundleMember>(j).is_err());
        let ok = member(BundleVerdict::Staged);
        assert!(RecoveryBundleImported::all_staged(&ok, &[]));
        assert!(RecoveryBundleImported::all_staged(
            &ok,
            std::slice::from_ref(&ok)
        ));
        assert!(!RecoveryBundleImported::all_staged(
            &ok,
            &[ok.clone(), member(BundleVerdict::NotStaged)]
        ));
        assert!(!RecoveryBundleImported::all_staged(
            &member(BundleVerdict::Untrusted),
            &[]
        ));
    }

    /// The journal-rebuild wire forms. DENY: a request without `apply`, with another member or a non-boolean `apply`; a
    /// report with an unknown member, an unknown outcome or reason. ALLOW: both bodies round-trip with the snake_case
    /// outcomes and reasons the components document names, `null` members included.
    #[test]
    fn the_journal_rebuild_bodies_round_trip_and_refuse_unknown_members() {
        for (text, apply) in [(r#"{"apply":false}"#, false), (r#"{"apply":true}"#, true)] {
            let r: RecoveryJournalRebuild = serde_json::from_str(text).unwrap();
            assert_eq!(r.apply, apply);
            assert_eq!(serde_json::to_string(&r).unwrap(), text);
        }
        for bad in [
            "{}",
            r#"{"apply":1}"#,
            r#"{"apply":"true"}"#,
            r#"{"apply":true,"x":1}"#,
            "[]",
        ] {
            assert!(
                serde_json::from_str::<RecoveryJournalRebuild>(bad).is_err(),
                "{bad}"
            );
        }
        let report = RecoveryJournalRebuildReport {
            node_id: "nd_0123456789abcdefghjkmnpqrs".into(),
            checked_at: crate::meta::Rfc3339Millis::try_from("2026-11-12T01:02:03.004Z".to_owned())
                .unwrap(),
            applied: false,
            outcome: JournalRebuildOutcome::NotRebuildable,
            reason: Some(JournalRebuildReason::UnacknowledgedFramesDurable),
            journal: JournalRebuildState {
                writable: false,
                read_only_reason: Some("after_io_error".into()),
                open_rule: None,
                snapshot_seq: "0".into(),
                last_seq: "7".into(),
                records: "7".into(),
            },
            dropped: JournalRebuildDropped {
                truncated_bytes: "0".into(),
                unacknowledged_frames: "0".into(),
                temporary_files: "0".into(),
            },
            preserved: JournalRebuildPreserved {
                node_id: "nd_0123456789abcdefghjkmnpqrs".into(),
                floors_seq: None,
                recovery_policy_generation: Some("1".into()),
            },
            remedy: JOURNAL_REBUILD_REMEDY.into(),
        };
        let j = serde_json::to_value(&report).unwrap();
        assert_eq!(j["outcome"], "not_rebuildable");
        assert_eq!(j["reason"], "unacknowledged_frames_durable");
        assert!(j["journal"]["open_rule"].is_null() && j["preserved"]["floors_seq"].is_null());
        assert_eq!(
            serde_json::from_value::<RecoveryJournalRebuildReport>(j.clone()).unwrap(),
            report
        );
        for (o, text) in [
            (JournalRebuildOutcome::NotNeeded, "not_needed"),
            (JournalRebuildOutcome::Rebuildable, "rebuildable"),
            (JournalRebuildOutcome::Rebuilt, "rebuilt"),
            (JournalRebuildOutcome::NotRebuildable, "not_rebuildable"),
        ] {
            assert_eq!(serde_json::to_value(o).unwrap(), text);
        }
        for (r, text) in [
            (JournalRebuildReason::JournalWritable, "journal_writable"),
            (JournalRebuildReason::Damaged, "damaged"),
            (
                JournalRebuildReason::UnacknowledgedFramesDurable,
                "unacknowledged_frames_durable",
            ),
            (
                JournalRebuildReason::CompactionPending,
                "compaction_pending",
            ),
            (JournalRebuildReason::AuditFloor, "audit_floor"),
            (JournalRebuildReason::Unreadable, "unreadable"),
        ] {
            assert_eq!(serde_json::to_value(r).unwrap(), text);
        }
        let mut bad = j.clone();
        bad["extra"] = serde_json::json!(0);
        assert!(serde_json::from_value::<RecoveryJournalRebuildReport>(bad).is_err());
        let mut bad = j.clone();
        bad["outcome"] = serde_json::json!("reset");
        assert!(serde_json::from_value::<RecoveryJournalRebuildReport>(bad).is_err());
        let mut bad = j;
        bad["reason"] = serde_json::json!("unclaimed");
        assert!(serde_json::from_value::<RecoveryJournalRebuildReport>(bad).is_err());
    }

    #[test]
    fn the_login_bodies_refuse_unknown_members() {
        assert!(serde_json::from_str::<RecoveryChallengeRequest>(r#"{"key_id":"k"}"#).is_ok());
        assert!(
            serde_json::from_str::<RecoveryChallengeRequest>(r#"{"key_id":"k","node":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<RecoverySessionRequest>(
                r#"{"key_id":"k","challenge":"c","signature":"s","extra":0}"#
            )
            .is_err()
        );
    }

    /// E2: a section is `{available: true, value}` or `{available: false, reason}` and nothing else. DENY: both
    /// members, neither, a value beside `false`, an unknown member, an unregistered reason, a retired code name.
    /// ALLOW: both forms round-trip, and `unavailable` writes the code's registered name.
    #[test]
    fn evidence_sections_are_a_value_or_a_registered_reason() {
        type S = EvidenceSection<StateShareEvidence>;
        let ok = S::Available(StateShareEvidence {
            used_bytes: "1".into(),
            budget_bytes: "2".into(),
        });
        let text = serde_json::to_string(&ok).unwrap();
        assert_eq!(
            text,
            r#"{"available":true,"value":{"used_bytes":"1","budget_bytes":"2"}}"#
        );
        assert_eq!(serde_json::from_str::<S>(&text).unwrap(), ok);
        let no = S::unavailable(nv_stx_errors::err::ERR_FEATURE_PLANNED);
        let text = serde_json::to_string(&no).unwrap();
        assert_eq!(
            text,
            r#"{"available":false,"reason":"ERR_FEATURE_PLANNED"}"#
        );
        assert_eq!(serde_json::from_str::<S>(&text).unwrap(), no);
        assert!(!no.is_available() && ok.is_available());
        let retired = nv_stx_errors::registry::entries()
            .find(|e| e.status() == nv_stx_errors::registry::CodeStatus::Retired)
            .map(|e| e.name().to_owned());
        let mut bad = vec![
            r#"{"available":true}"#.to_owned(),
            r#"{"available":false}"#.to_owned(),
            r#"{"available":true,"value":{"used_bytes":"1","budget_bytes":"2"},"reason":"ERR_INTERNAL"}"#.to_owned(),
            r#"{"available":false,"value":{"used_bytes":"1","budget_bytes":"2"},"reason":"ERR_INTERNAL"}"#.to_owned(),
            r#"{"available":false,"reason":"ERR_INTERNAL","note":1}"#.to_owned(),
            r#"{"available":false,"reason":"ERR_NOT_A_CODE"}"#.to_owned(),
            r#"{"available":false,"reason":""}"#.to_owned(),
            r#"{"value":{"used_bytes":"1","budget_bytes":"2"}}"#.to_owned(),
        ];
        if let Some(r) = retired {
            bad.push(format!(r#"{{"available":false,"reason":"{r}"}}"#));
        }
        for b in &bad {
            assert!(serde_json::from_str::<S>(b).is_err(), "{b}");
        }
    }

    /// R1: a minted principal lands on every key without one, a carried key keeps its own, and a key removed and added
    /// again gets a new one; the fold refuses a history that reuses the removed key's principal.
    #[test]
    fn principals_are_minted_once_per_key_and_never_reused() {
        let mut n = 0u8;
        let mut mint = || {
            n += 1;
            PrincipalId::from_bytes([n; 16]).ok()
        };
        let g1 = with_principals(
            next_policy(None, &[[1; 32], [2; 32]], 0).unwrap(),
            &mut mint,
        )
        .unwrap();
        let (p1, p2) = (
            g1.keys[0].principal_id.unwrap(),
            g1.keys[1].principal_id.unwrap(),
        );
        assert_ne!(p1, p2);
        // carried: key 1 keeps p1
        let g2 =
            with_principals(next_policy(Some(&g1), &[[1; 32]], 0).unwrap(), &mut mint).unwrap();
        assert_eq!(g2.keys[0].principal_id, Some(p1));
        // re-added: key 2 comes back with a new principal, never p2
        let g3 = with_principals(
            next_policy(Some(&g2), &[[1; 32], [2; 32]], 0).unwrap(),
            &mut mint,
        )
        .unwrap();
        assert_eq!(g3.keys[0].principal_id, Some(p1));
        let p2b = g3.keys[1].principal_id.unwrap();
        assert!(p2b != p2 && p2b != p1);
        let enc = |p: &RecoveryPolicy| encode_recovery_policy(p).unwrap();
        let (e1, e2, e3) = (enc(&g1), enc(&g2), enc(&g3));
        assert_eq!(
            fold([(1, e1.as_slice()), (1, e2.as_slice()), (1, e3.as_slice())]).unwrap(),
            Some(g3.clone())
        );
        // DENY: the same history with the removed key's old principal back on it is damaged
        let mut bad = g3.clone();
        bad.keys[1].principal_id = Some(p2);
        assert_eq!(
            fold([
                (1, e1.as_slice()),
                (1, e2.as_slice()),
                (1, enc(&bad).as_slice())
            ]),
            Err(PolicyFoldError::PrincipalReused { index: 2 })
        );
        // a 1a record's key (no principal) gains one at the next write, and the fold accepts it
        let a = next_policy(None, &[[3; 32]], 0).unwrap();
        assert_eq!(a.keys[0].principal_id, None);
        let b = with_principals(next_policy(Some(&a), &[[3; 32]], 0).unwrap(), &mut mint).unwrap();
        assert!(b.keys[0].principal_id.is_some());
        assert!(fold([(1, enc(&a).as_slice()), (1, enc(&b).as_slice())]).is_ok());
        // a failing mint writes nothing
        assert!(with_principals(next_policy(None, &[[4; 32]], 0).unwrap(), || None).is_none());
    }

    fn key(b: u8, generation: u64) -> RecoveryKey {
        RecoveryKey {
            alg: KeyAlg::Ed25519,
            public_key: [b; 32],
            principal_id: None,
            key_generation: generation,
        }
    }

    #[test]
    fn base64_round_trips_and_refuses_non_canonical_text() {
        for n in 0..40usize {
            let b: Vec<u8> = (0..n).map(|i| u8::try_from(i * 7 % 256).unwrap()).collect();
            assert_eq!(b64url_decode(&b64url_encode(&b)).unwrap(), b, "{n}");
        }
        assert_eq!(b64url_encode(b"\xfb\xff"), "-_8");
        assert_eq!(b64url_decode("-_8").unwrap(), b"\xfb\xff");
        // non-canonical trailing bits, padding, a lone digit and a foreign character are refused
        assert!(b64url_decode("-_9").is_none());
        assert!(b64url_decode("-_8=").is_none());
        assert!(b64url_decode("A").is_none());
        assert!(b64url_decode("+/8").is_none());
        assert_eq!(b64_std_decode("+/8=").unwrap(), b"\xfb\xff");
        assert!(b64_std_decode("+/8").is_none());
        assert!(b64_std_decode("+/9=").is_none());
    }

    #[test]
    fn alg_codes_other_than_1_are_refused() {
        assert_eq!(KeyAlg::from_code(1), Some(KeyAlg::Ed25519));
        for c in [0, 2, 3, u64::MAX] {
            assert_eq!(KeyAlg::from_code(c), None, "{c}");
        }
    }

    #[test]
    fn the_request_keys_are_checked_sorted_and_unique() {
        let k = |alg: AlgInput, pk: &[u8]| RecoveryKeyInput {
            alg,
            public_key: b64url_encode(pk),
        };
        let ed = || AlgInput::Name("ed25519".into());
        let r = RecoveryPolicyRequest {
            keys: vec![k(ed(), &[2; 32]), k(ed(), &[1; 32])],
        };
        assert_eq!(r.public_keys().unwrap(), vec![[1; 32], [2; 32]]);
        for bad in [
            vec![],
            (0..9u8).map(|i| k(ed(), &[i; 32])).collect(),
            vec![k(ed(), &[1; 32]), k(ed(), &[1; 32])],
            vec![k(ed(), &[1; 31])],
            vec![k(ed(), &[1; 33])],
            vec![k(AlgInput::Name("ml-dsa-65".into()), &[1; 32])],
            vec![k(AlgInput::Name("ED25519".into()), &[1; 32])],
            vec![k(AlgInput::Code(0), &[1; 32])],
            vec![k(AlgInput::Code(1), &[1; 32])],
            vec![k(AlgInput::Code(2), &[1; 32])],
        ] {
            assert!(
                RecoveryPolicyRequest { keys: bad.clone() }
                    .public_keys()
                    .is_none(),
                "{bad:?}"
            );
        }
        // a member the body does not define is refused by the parser
        assert!(serde_json::from_str::<RecoveryPolicyRequest>(r#"{"keys":[],"x":1}"#).is_err());
        assert!(
            serde_json::from_str::<RecoveryPolicyRequest>(
                r#"{"keys":[{"alg":"ed25519","public_key":"AA","principal_id":"x"}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn next_policy_carries_key_generations_and_principals() {
        let pid = PrincipalId::from_bytes([7; 16]).unwrap();
        let mut g1 = next_policy(None, &[[1; 32], [2; 32]], 5).unwrap();
        assert_eq!(g1.policy_generation, 1);
        g1.keys[0].principal_id = Some(pid);
        let g2 = next_policy(Some(&g1), &[[3; 32], [1; 32]], 6).unwrap();
        assert_eq!(g2.policy_generation, 2);
        assert_eq!(
            g2.keys[0],
            RecoveryKey {
                principal_id: Some(pid),
                ..key(1, 1)
            }
        );
        assert_eq!(g2.keys[1], key(3, 2));
        let a = encode_recovery_policy(&g1).unwrap();
        let b = encode_recovery_policy(&g2).unwrap();
        assert_eq!(
            fold([(1, a.as_slice()), (1, b.as_slice())]).unwrap(),
            Some(g2)
        );
        assert_eq!(fold(std::iter::empty()).unwrap(), None);
    }

    #[test]
    fn a_damaged_history_is_refused_by_the_fold() {
        let enc = |p: &RecoveryPolicy| encode_recovery_policy(p).unwrap();
        let g1 = next_policy(None, &[[1; 32]], 0).unwrap();
        let g2 = next_policy(Some(&g1), &[[1; 32], [2; 32]], 0).unwrap();
        let mut g3 = next_policy(Some(&g2), &[[1; 32], [2; 32]], 0).unwrap();
        let (e1, e2) = (enc(&g1), enc(&g2));
        // a gap: generation 1 then 3
        assert!(matches!(
            fold([(1, e1.as_slice()), (1, enc(&g3).as_slice())]),
            Err(PolicyFoldError::GenerationGap {
                index: 1,
                expected: 2,
                found: 3
            })
        ));
        // a first record that is not generation 1
        assert!(matches!(
            fold([(1, e2.as_slice())]),
            Err(PolicyFoldError::GenerationGap { index: 0, .. })
        ));
        // a carried key whose key_generation changed
        let mut bad = g2.clone();
        bad.keys[0].key_generation = 2;
        assert!(matches!(
            fold([(1, e1.as_slice()), (1, enc(&bad).as_slice())]),
            Err(PolicyFoldError::KeyGenerationChanged { index: 1 })
        ));
        // a new key whose key_generation is not the record's
        let mut bad = g2.clone();
        bad.keys[1].key_generation = 1;
        assert!(matches!(
            fold([(1, e1.as_slice()), (1, enc(&bad).as_slice())]),
            Err(PolicyFoldError::NewKeyGeneration { index: 1 })
        ));
        // principal_id: a carried key's changes (or is dropped), or one moves to another key
        let (p, q) = (
            PrincipalId::from_bytes([7; 16]).unwrap(),
            PrincipalId::from_bytes([8; 16]).unwrap(),
        );
        let mut g2p = g2.clone();
        g2p.keys[0].principal_id = Some(p);
        let e2p = enc(&g2p);
        for (k0, k1, want) in [
            (
                Some(q),
                None,
                PolicyFoldError::PrincipalChanged { index: 2 },
            ),
            (None, None, PolicyFoldError::PrincipalChanged { index: 2 }),
            (
                Some(p),
                Some(p),
                PolicyFoldError::PrincipalMoved { index: 2 },
            ),
        ] {
            g3.keys[0].principal_id = k0;
            g3.keys[1].principal_id = k1;
            assert_eq!(
                fold([
                    (1, e1.as_slice()),
                    (1, e2p.as_slice()),
                    (1, enc(&g3).as_slice())
                ]),
                Err(want),
                "{k0:?} {k1:?}"
            );
        }
        // PRESERVE: the carried key keeps p, and the other key gains a principal of its own
        g3.keys[0].principal_id = Some(p);
        g3.keys[1].principal_id = Some(q);
        assert_eq!(
            fold([
                (1, e1.as_slice()),
                (1, e2p.as_slice()),
                (1, enc(&g3).as_slice())
            ])
            .unwrap(),
            Some(g3.clone())
        );
        // an undecodable record
        assert!(matches!(
            fold([(1, e1.as_slice()), (2, e2.as_slice())]),
            Err(PolicyFoldError::Undecodable { index: 1 })
        ));
    }
}
