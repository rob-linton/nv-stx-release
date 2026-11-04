//! The challenge wire form (SEAM-13 §3.8; v1 0.18, **v2 0.25**): the bytes `OpenChallenge` returns, a
//! `nvstx-dcbor-v1` map (SEAM-02 §3.16b) that carries the verifier's `EvidenceRequest` to the agent's collector.
//!
//! **v2, provider-typed (0.25).** Key 1 is `2`. Key 7 is `[provider, selector]`: `provider` is the evidence-format code
//! (the provider id: SEAM-13's static table maps it to the owning attestation provider, and `Collect` carries it as
//! `format_code`), and `selector` is 1-256 opaque bytes the core never parses. Key 7 is present exactly when the
//! format's table row takes a selector, and `provider` must equal key 6. A v1 map (key 1 = `1`) is refused
//! ([`WireError::UnsupportedVersion`]): nothing deployed produces it (`schemas/records/id/challenge.v1.cddl` stays as
//! the historic file).
//!
//! **Unsigned.** The challenge travels on the `MK`-authenticated (before admission) or `svc` mTLS session that
//! `OpenChallenge` requires (§3.17, INV-ID-44). Changing `request` in transit cannot weaken anything: row 6 reads the
//! verifier's own stored challenge (0.16), so evidence over another selection is refused.
//!
//! **Times are the verifier's.** The decoder checks only `issued_at_ms < expires_at_ms`. A collector never compares
//! them with its own wall clock, which may be far behind after a reboot (the fsp01 card), and it checks `node_id`
//! against its own `NodeId` before collecting.
//!
//! **Feature-free:** the verifier encodes and the agent decodes; nothing here parses device evidence or a selector.

use nv_stx_dcbor::{DValue, DcborError};

use super::{ChallengePurpose, EvidenceFormat, EvidenceRequest, Selector};

/// Largest encoded challenge the decoder reads (a v2 challenge with a 256-byte selector is 380 bytes, the
/// `v-selector-256` vector).
pub const MAX_CHALLENGE_LEN: usize = 512;

/// The wire version this release writes and reads (SEAM-13 §3.8, 0.25).
pub const CHALLENGE_VERSION: u64 = 2;

const K_VERSION: u64 = 1;
const K_CHALLENGE_ID: u64 = 2;
const K_NONCE: u64 = 3;
const K_NODE_ID: u64 = 4;
const K_PURPOSE: u64 = 5;
const K_FORMAT: u64 = 6;
const K_REQUEST: u64 = 7;
const K_ISSUED_AT_MS: u64 = 8;
const K_EXPIRES_AT_MS: u64 = 9;
const K_VERIFIER: u64 = 10;
const K_POLICY_GENERATION: u64 = 11;
const K_EXTENSIONS: u64 = 21;
const KNOWN: [u64; 12] = [
    K_VERSION,
    K_CHALLENGE_ID,
    K_NONCE,
    K_NODE_ID,
    K_PURPOSE,
    K_FORMAT,
    K_REQUEST,
    K_ISSUED_AT_MS,
    K_EXPIRES_AT_MS,
    K_VERIFIER,
    K_POLICY_GENERATION,
    K_EXTENSIONS,
];

/// A challenge in its wire form: the SEAM-02 identifiers as their 16 bytes (the verifier service maps its typed IDs).
/// `Debug` leaves the nonce out, as `Challenge`'s does: it is public once sent, but a one-time value kept out of logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ChallengeWire {
    /// Key 2: the `ChallengeId` (SEAM-02 kind 0x00E0).
    pub challenge_id: [u8; 16],
    /// Key 3: the 32-byte CSPRNG nonce.
    pub nonce: [u8; 32],
    /// Key 4: the node the challenge is for.
    pub node_id: [u8; 16],
    /// Key 5.
    pub purpose: ChallengePurpose,
    /// Key 6.
    pub format: EvidenceFormat,
    /// Key 7 (absent = `None`): what the collector must produce beyond the nonce.
    pub request: EvidenceRequest,
    /// Key 8: verifier clock.
    pub issued_at_ms: u64,
    /// Key 9: verifier clock; valid while the verifier's time is before it.
    pub expires_at_ms: u64,
    /// Key 10: the issuing verifier member.
    pub verifier: [u8; 16],
    /// Key 11: the admission policy generation at issue.
    pub policy_generation: u64,
    /// Key 21: non-critical extensions (unsigned or text keys), kept opaque; a critical (negative) key is refused.
    pub extensions: Vec<(DValue, DValue)>,
}

impl core::fmt::Debug for ChallengeWire {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChallengeWire")
            .field("challenge_id", &self.challenge_id)
            .field("node_id", &self.node_id)
            .field("purpose", &self.purpose)
            .field("format", &self.format)
            .field("request", &self.request)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("verifier", &self.verifier)
            .field("policy_generation", &self.policy_generation)
            .field("extensions", &self.extensions.len())
            .finish_non_exhaustive()
    }
}

/// Why a challenge could not be encoded or decoded. (0.25: `BadSelection` is retired; a v2 challenge never parses a
/// selector.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    /// Longer than [`MAX_CHALLENGE_LEN`].
    TooLarge,
    /// Not a `nvstx-dcbor-v1` item.
    Encoding(DcborError),
    /// Not a map, a required key missing, or a value of the wrong type or length; the detail names it.
    Malformed(&'static str),
    /// A key the wire form does not define.
    UnknownKey,
    /// `version` is not 2 (a v1 challenge included).
    UnsupportedVersion,
    /// A purpose code this release does not know (0 included).
    UnknownPurpose,
    /// A format code the table does not list (0 included).
    UnknownFormat,
    /// The request does not fit the format: a selector-taking format without key 7, or key 7 on a format whose row
    /// takes no selector.
    RequestMismatch,
    /// Key 7's `provider` is not key 6's format code.
    ProviderMismatch,
    /// Key 7's selector is 0 or more than 256 bytes.
    SelectorLength,
    /// `expires_at_ms` is not after `issued_at_ms`.
    BadValidity,
    /// A critical (negative-key) extension: the wire form knows none (SEAM-13 §5 item 2).
    CriticalExtension,
    /// `challenge_id`, `node_id` or `verifier` is all zero, which no SEAM-02 identifier ever is (INV-DM-24).
    ZeroId,
}

fn bytes<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], WireError> {
    match v {
        DValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| WireError::Malformed(what)),
        _ => Err(WireError::Malformed(what)),
    }
}

fn uint(v: &DValue, what: &'static str) -> Result<u64, WireError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(WireError::Malformed(what)),
    }
}

/// The rules the encoder and the decoder both hold, so the verifier never sends a challenge the agent refuses.
fn check(c: &ChallengeWire) -> Result<(), WireError> {
    // SEAM-02 INV-DM-24: an all-zero identifier is never valid, so it never names a challenge, node or member
    if [&c.challenge_id, &c.node_id, &c.verifier]
        .iter()
        .any(|id| id.iter().all(|b| *b == 0))
    {
        return Err(WireError::ZeroId);
    }
    // SEAM-13 INV-ID-59: key 7's provider is key 6's format, and key 7 is present exactly when the table says (0.25)
    if let EvidenceRequest::Provider { provider, .. } = &c.request
        && *provider != c.format.code()
    {
        return Err(WireError::ProviderMismatch);
    }
    // SEAM-13 INV-ID-06: the request travels in the single-use challenge and must fit its format (0.16, 0.18)
    if !c.request.fits(c.format) {
        return Err(WireError::RequestMismatch);
    }
    if c.expires_at_ms <= c.issued_at_ms {
        return Err(WireError::BadValidity);
    }
    for (k, _) in &c.extensions {
        match k {
            DValue::Uint(_) | DValue::Text(_) => {}
            DValue::Nint(_) => return Err(WireError::CriticalExtension),
            _ => return Err(WireError::Malformed("extension key type")),
        }
    }
    Ok(())
}

/// The `nvstx-dcbor-v1` bytes of `c` (SEAM-13 §3.8, v2 0.25).
pub fn encode_challenge(c: &ChallengeWire) -> Result<Vec<u8>, WireError> {
    check(c)?;
    let b = |k: u64, v: &[u8]| (DValue::Uint(k), DValue::Bytes(v.to_vec()));
    let u = |k: u64, v: u64| (DValue::Uint(k), DValue::Uint(v));
    let mut m = vec![
        u(K_VERSION, CHALLENGE_VERSION),
        b(K_CHALLENGE_ID, &c.challenge_id),
        b(K_NONCE, &c.nonce),
        b(K_NODE_ID, &c.node_id),
        u(K_PURPOSE, c.purpose.code()),
        u(K_FORMAT, c.format.code()),
        u(K_ISSUED_AT_MS, c.issued_at_ms),
        u(K_EXPIRES_AT_MS, c.expires_at_ms),
        b(K_VERIFIER, &c.verifier),
        u(K_POLICY_GENERATION, c.policy_generation),
    ];
    match &c.request {
        EvidenceRequest::None => {}
        EvidenceRequest::Provider { provider, selector } => m.push((
            DValue::Uint(K_REQUEST),
            DValue::Array(vec![
                DValue::Uint(*provider),
                DValue::Bytes(selector.as_bytes().to_vec()),
            ]),
        )),
    }
    if !c.extensions.is_empty() {
        m.push((
            DValue::Uint(K_EXTENSIONS),
            DValue::Map(c.extensions.clone()),
        ));
    }
    let out = nv_stx_dcbor::encode(&DValue::Map(m)).map_err(WireError::Encoding)?;
    if out.len() > MAX_CHALLENGE_LEN {
        return Err(WireError::TooLarge);
    }
    Ok(out)
}

/// Decode and check a challenge (SEAM-13 §3.8, v2 0.25), failing closed: at most [`MAX_CHALLENGE_LEN`] bytes, a strict
/// `nvstx-dcbor-v1` map, every key known, every required key present, `version` 2, known purpose and format codes, key
/// 7 present exactly when the format takes a selector, its `provider` equal to the format and its selector 1-256 bytes
/// (never parsed), `issued_at_ms < expires_at_ms` and no critical extension. The caller (the agent) still compares
/// `node_id` with its own `NodeId`, and never compares the times with its own clock.
pub fn decode_challenge(bytes_in: &[u8]) -> Result<ChallengeWire, WireError> {
    if bytes_in.len() > MAX_CHALLENGE_LEN {
        return Err(WireError::TooLarge);
    }
    let v = nv_stx_dcbor::decode(bytes_in, MAX_CHALLENGE_LEN).map_err(WireError::Encoding)?;
    let DValue::Map(entries) = v else {
        return Err(WireError::Malformed("not a map"));
    };
    for (k, _) in &entries {
        let DValue::Uint(k) = k else {
            return Err(WireError::UnknownKey);
        };
        if !KNOWN.contains(k) {
            return Err(WireError::UnknownKey);
        }
    }
    let get = |key: u64| {
        entries.iter().find_map(|(k, v)| match k {
            DValue::Uint(n) if *n == key => Some(v),
            _ => None,
        })
    };
    let req = |key: u64, what: &'static str| get(key).ok_or(WireError::Malformed(what));
    // SEAM-13 INV-ID-59: only v2 is read; a v1 challenge (key 7 = [1, TPMS_PCR_SELECTION]) is refused (0.25)
    if uint(req(K_VERSION, "version")?, "version")? != CHALLENGE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let purpose = ChallengePurpose::from_code(uint(req(K_PURPOSE, "purpose")?, "purpose")?)
        .ok_or(WireError::UnknownPurpose)?;
    let format = EvidenceFormat::from_code(uint(req(K_FORMAT, "format")?, "format")?)
        .ok_or(WireError::UnknownFormat)?;
    let request = match get(K_REQUEST) {
        None => EvidenceRequest::None,
        Some(DValue::Array(a)) => match a.as_slice() {
            [DValue::Uint(provider), DValue::Bytes(sel)] => EvidenceRequest::Provider {
                provider: *provider,
                // SEAM-13 INV-ID-59: 1..=256 opaque bytes, never parsed here
                selector: Selector::new(sel.clone()).map_err(|_| WireError::SelectorLength)?,
            },
            _ => return Err(WireError::Malformed("request")),
        },
        Some(_) => return Err(WireError::Malformed("request")),
    };
    let extensions = match get(K_EXTENSIONS) {
        None => Vec::new(),
        Some(DValue::Map(e)) => e.clone(),
        Some(_) => return Err(WireError::Malformed("extensions")),
    };
    let c = ChallengeWire {
        challenge_id: bytes(req(K_CHALLENGE_ID, "challenge_id")?, "challenge_id")?,
        nonce: bytes(req(K_NONCE, "nonce")?, "nonce")?,
        node_id: bytes(req(K_NODE_ID, "node_id")?, "node_id")?,
        purpose,
        format,
        request,
        issued_at_ms: uint(req(K_ISSUED_AT_MS, "issued_at_ms")?, "issued_at_ms")?,
        expires_at_ms: uint(req(K_EXPIRES_AT_MS, "expires_at_ms")?, "expires_at_ms")?,
        verifier: bytes(req(K_VERIFIER, "verifier")?, "verifier")?,
        policy_generation: uint(
            req(K_POLICY_GENERATION, "policy_generation")?,
            "policy_generation",
        )?,
        extensions,
    };
    check(&c)?;
    Ok(c)
}
