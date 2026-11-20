//! The revocation feed (SEAM-13 §3.16; WP-D3-17 task 2, S4.17 slice (a)): `RevocationFeed` v1 as an untagged
//! COSE_Sign1 (ES256) by a verifier member key over a `nvstx-dcbor-v1` payload, content type [`CONTENT_TYPE`]
//! (distinct from the decision content type, because one member key signs both, §3.4 key 8), at most [`FEED_CAP`]
//! bytes; `schemas/records/id/revocation-feed.v1.cddl`.
//!
//! **Feature-free.** Every consumer verifies the feed, so decoding, verification and [`RevocationView`] need no
//! feature; only signing is the verifier's (`decision::signer::AdmissionSigner::sign_feed`).
//!
//! **Subjects in this build:** `Node`, `DeviceDecision`, `Service` and `Certificate`. The other §3.16 subject kinds
//! (`ReferenceSet` 5, `Release` 6, `VerifierMember` 7, `ConsoleBinding` 8) are refused as
//! [`FeedError::UnsupportedSubject`], so a consumer never installs a feed it cannot fully apply (fail closed).
//!
//! **The consumer path.** [`RevocationView::apply`] takes a snapshot (`base_generation` 0) or a delta (`base` equal to
//! the held generation); entries are only ever added, never removed (a later snapshot with fewer entries, for
//! example from a restarted development verifier, does not lift an installed entry). [`RevocationView::verify_decision`]
//! is `decision::verify_decision` with the view's subjects applied at the §3.10 rule 2 revocation step.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, verify1};
#[cfg(any(feature = "verifier", test))]
use nv_stx_dcbor::cose::{Sign1Header, sign1};
use nv_stx_dcbor::{DValue, MAX_CAP};

use crate::decision::codec::verify_decision_with;
use crate::decision::{
    AdmissionDecision, DecisionError, MemberKey, VerifiedDecision, VerifyContext,
};
use crate::evidence::IdCode;

pub mod client;
pub mod quorum;
pub mod watch;

/// The protected-header content type of every v1 feed message (§3.16, 0.30 r11).
pub const CONTENT_TYPE: &str = "application/nvstx-revocation-feed+cbor;v=1";
/// The COSE `external_aad`: empty; the content type separates feeds from decisions.
pub const EXTERNAL_AAD: &[u8] = b"";
/// The largest feed message.
pub const FEED_CAP: usize = MAX_CAP;
/// The most entries one message carries.
pub const MAX_ENTRIES: usize = 256;
/// The most entries a [`RevocationView`] holds; an apply that would exceed it is refused (never truncated).
pub const MAX_VIEW_ENTRIES: usize = 4096;
/// The most member keys tried for one message (as decisions, OD-ID-30 (a)).
pub const MAX_MEMBER_KEYS: usize = crate::decision::codec::MAX_MEMBER_KEYS;
/// The longest certificate serial (X.509: at most 20 octets).
const MAX_SERIAL: usize = 20;
/// The longest qualifier.
const MAX_QUALIFIER: usize = 256;
/// The longest trust domain.
const MAX_TRUST_DOMAIN: usize = 64;

/// Entry reason: a newer admission of the same subject superseded it (the development verifier's re-admission).
pub const REASON_SUPERSEDED: u64 = 1;
/// (S5.4 P4) Entry reason: the node was replaced by a new card (SEAM-13 §3.22 step 1): a `Node` entry with no
/// `below_key_epoch`, every decision of the old `NodeId`; the node stays quarantined if it returns (INV-ID-34).
pub const REASON_NODE_REPLACED: u64 = 2;

// Payload keys (§3.16 table).
const K_VERSION: u64 = 1;
const K_CLUSTER_ID: u64 = 2;
const K_TRUST_DOMAIN: u64 = 3;
const K_GENERATION: u64 = 4;
const K_BASE_GENERATION: u64 = 5;
const K_ISSUED_AT_MS: u64 = 6;
const K_ENTRIES: u64 = 7;
const K_TRUST_BUNDLE_GENERATION: u64 = 8;
const K_HEARTBEAT: u64 = 9;
const FEED_KEYS: [u64; 9] = [
    K_VERSION,
    K_CLUSTER_ID,
    K_TRUST_DOMAIN,
    K_GENERATION,
    K_BASE_GENERATION,
    K_ISSUED_AT_MS,
    K_ENTRIES,
    K_TRUST_BUNDLE_GENERATION,
    K_HEARTBEAT,
];
// Entry keys.
const E_ID: u64 = 1;
const E_SUBJECT: u64 = 2;
const E_REASON: u64 = 3;
const E_EFFECTIVE_GENERATION: u64 = 4;
const E_EFFECTIVE_FROM_MS: u64 = 5;
const E_ISSUED_BY: u64 = 6;
const ENTRY_KEYS: [u64; 6] = [
    E_ID,
    E_SUBJECT,
    E_REASON,
    E_EFFECTIVE_GENERATION,
    E_EFFECTIVE_FROM_MS,
    E_ISSUED_BY,
];
// Subject codes (§3.16 order).
const S_NODE: u64 = 1;
const S_DEVICE_DECISION: u64 = 2;
const S_SERVICE: u64 = 3;
const S_CERTIFICATE: u64 = 4;
const S_REFERENCE_SET: u64 = 5;
const S_CONSOLE_BINDING: u64 = 8;

/// What an entry revokes (§3.16 `subject`), the kinds this build applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// Every decision of the node, or (with `below_key_epoch`) those admitted under an `MK` epoch below it.
    Node {
        /// The node.
        node_id: [u8; 16],
        /// Only decisions whose `key_epoch` is below this.
        below_key_epoch: Option<u64>,
    },
    /// A device lineage below a generation; also every service decision bound to it (§3.15 check 6).
    DeviceDecision {
        /// The device lineage's `AdmissionId`.
        admission_id: [u8; 16],
        /// Generations below this are revoked.
        below_generation: u64,
    },
    /// Every service decision of `(node, role, qualifier)` below a generation, whatever its lineage.
    Service {
        /// The node.
        node_id: [u8; 16],
        /// SEAM-02 `ServiceRole` code.
        role: u64,
        /// The qualifier, if any; `None` matches only unqualified decisions.
        qualifier: Option<String>,
        /// Generations below this are revoked.
        below_generation: u64,
    },
    /// The service decision bound to one certificate serial.
    Certificate {
        /// The serial's content octets.
        serial: Vec<u8>,
    },
}

impl Subject {
    /// Whether this subject revokes `d`.
    pub fn revokes(&self, d: &AdmissionDecision) -> bool {
        let c = &d.common;
        match self {
            Subject::Node {
                node_id,
                below_key_epoch,
            } => c.node_id == *node_id && below_key_epoch.is_none_or(|e| c.key_epoch < e),
            Subject::DeviceDecision {
                admission_id,
                below_generation,
            } => {
                (d.service.is_none()
                    && c.admission_id == *admission_id
                    && c.generation < *below_generation)
                    || d.service.as_ref().is_some_and(|s| {
                        s.device_decision.0 == *admission_id
                            && s.device_decision.1 < *below_generation
                    })
            }
            Subject::Service {
                node_id,
                role,
                qualifier,
                below_generation,
            } => d.service.as_ref().is_some_and(|s| {
                c.node_id == *node_id
                    && s.role == *role
                    && s.qualifier == *qualifier
                    && c.generation < *below_generation
            }),
            Subject::Certificate { serial } => d
                .service
                .as_ref()
                .is_some_and(|s| !serial.is_empty() && s.cert_serial == *serial),
        }
    }

    #[cfg(any(feature = "verifier", test))]
    fn encode(&self) -> DValue {
        match self {
            Subject::Node {
                node_id,
                below_key_epoch,
            } => DValue::Array(vec![
                DValue::Uint(S_NODE),
                DValue::Bytes(node_id.to_vec()),
                below_key_epoch.map_or(DValue::Null, DValue::Uint),
            ]),
            Subject::DeviceDecision {
                admission_id,
                below_generation,
            } => DValue::Array(vec![
                DValue::Uint(S_DEVICE_DECISION),
                DValue::Bytes(admission_id.to_vec()),
                DValue::Uint(*below_generation),
            ]),
            Subject::Service {
                node_id,
                role,
                qualifier,
                below_generation,
            } => DValue::Array(vec![
                DValue::Uint(S_SERVICE),
                DValue::Bytes(node_id.to_vec()),
                DValue::Uint(*role),
                qualifier
                    .as_ref()
                    .map_or(DValue::Null, |q| DValue::Text(q.clone())),
                DValue::Uint(*below_generation),
            ]),
            Subject::Certificate { serial } => DValue::Array(vec![
                DValue::Uint(S_CERTIFICATE),
                DValue::Bytes(serial.clone()),
            ]),
        }
    }

    fn decode(v: &DValue) -> Result<Subject, FeedError> {
        let DValue::Array(a) = v else {
            return Err(FeedError::Malformed("subject is not an array"));
        };
        let code = match a.first() {
            Some(DValue::Uint(c)) => *c,
            _ => return Err(FeedError::Malformed("subject code")),
        };
        // §3.16 (SEAM-13): a subject kind this build cannot apply is refused, never skipped (fail closed).
        if (S_REFERENCE_SET..=S_CONSOLE_BINDING).contains(&code) {
            return Err(FeedError::UnsupportedSubject(code));
        }
        match (code, a.as_slice()) {
            (S_NODE, [_, n, e]) => Ok(Subject::Node {
                node_id: id16(n, "node_id")?,
                below_key_epoch: match e {
                    DValue::Null => None,
                    DValue::Uint(x) => Some(*x),
                    _ => return Err(FeedError::Malformed("below_key_epoch")),
                },
            }),
            (S_DEVICE_DECISION, [_, id, g]) => Ok(Subject::DeviceDecision {
                admission_id: id16(id, "admission_id")?,
                below_generation: uint(g, "below_generation")?,
            }),
            (S_SERVICE, [_, n, r, q, g]) => Ok(Subject::Service {
                node_id: id16(n, "node_id")?,
                role: uint(r, "role")?,
                qualifier: match q {
                    DValue::Null => None,
                    DValue::Text(t) if !t.is_empty() && t.len() <= MAX_QUALIFIER => Some(t.clone()),
                    _ => return Err(FeedError::Malformed("qualifier")),
                },
                below_generation: uint(g, "below_generation")?,
            }),
            (S_CERTIFICATE, [_, DValue::Bytes(s)]) if !s.is_empty() && s.len() <= MAX_SERIAL => {
                Ok(Subject::Certificate { serial: s.clone() })
            }
            (S_NODE | S_DEVICE_DECISION | S_SERVICE | S_CERTIFICATE, _) => {
                Err(FeedError::Malformed("subject shape"))
            }
            _ => Err(FeedError::UnsupportedSubject(code)),
        }
    }
}

/// One feed entry (§3.16 key 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEntry {
    /// SEAM-02 kind 0x00E6 `RevocationId`.
    pub id: [u8; 16],
    /// What it revokes.
    pub subject: Subject,
    /// Why (for example [`REASON_SUPERSEDED`]); informational.
    pub reason: u64,
    /// The feed generation from which the entry is in force.
    pub effective_generation: u64,
    /// (0.8) The instant trust ended, never later than the message's `issued_at_ms` (rule 7).
    pub effective_from_ms: u64,
    /// The verifier member that issued it.
    pub issued_by: [u8; 16],
}

/// One feed message: a snapshot (`base_generation` 0) or a delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationFeed {
    /// Key 2.
    pub cluster_id: [u8; 16],
    /// Key 3.
    pub trust_domain: String,
    /// Key 4: the `RevocationFeedGeneration` after applying this message.
    pub generation: u64,
    /// Key 5: the generation this delta extends; 0 for a snapshot.
    pub base_generation: u64,
    /// Key 6.
    pub issued_at_ms: u64,
    /// Key 7.
    pub entries: Vec<RevocationEntry>,
    /// Key 8.
    pub trust_bundle_generation: u64,
    /// Key 9: true exactly when `entries` is empty.
    pub heartbeat: bool,
}

/// Why a feed message was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedError {
    /// Larger than [`FEED_CAP`], or more than [`MAX_ENTRIES`] entries.
    TooLarge,
    /// More member keys than [`MAX_MEMBER_KEYS`].
    TooManyMemberKeys,
    /// Not a v1 COSE_Sign1 feed, a missing or unknown key, or a field out of its form.
    Malformed(&'static str),
    /// The content type is not [`CONTENT_TYPE`] (for example a decision).
    WrongContentType,
    /// No current member key verifies it, or more than one does.
    UnknownSigner,
    /// Another trust domain or cluster.
    TrustDomainMismatch,
    /// A delta whose base is not the held generation, a delta before any snapshot, or a generation that goes back.
    NotNext,
    /// A subject kind this build cannot apply.
    UnsupportedSubject(u64),
    /// The view would hold more than [`MAX_VIEW_ENTRIES`] entries.
    ViewFull,
    /// (§3.16 rule 3, 0.30 r10) `issued_at_ms` is later than the consumer's time plus the allowed skew: refused and
    /// not applied, so a future-dated message cannot keep the feed fresh.
    FutureDated,
    /// (§3.3 item 8, 0.30 r10) A restart-read answer issued more than the staleness bound before the consumer's time:
    /// it does not count.
    Stale,
    /// (§3.3 item 8, r10) A restart-read answer that is not a snapshot (`base_generation` 0).
    NotASnapshot,
}

impl FeedError {
    /// The §6.1 code: the consumer holds no current verified feed.
    pub fn code(&self) -> IdCode {
        IdCode::RevocationFeedStale
    }
}

impl core::fmt::Display for FeedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "revocation feed refused: {self:?}")
    }
}

impl std::error::Error for FeedError {}

fn uint(v: &DValue, what: &'static str) -> Result<u64, FeedError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(FeedError::Malformed(what)),
    }
}

fn id16(v: &DValue, what: &'static str) -> Result<[u8; 16], FeedError> {
    match v {
        DValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| FeedError::Malformed(what)),
        _ => Err(FeedError::Malformed(what)),
    }
}

/// The value at uint key `k` of a map whose keys must all be in `allowed` (unknown keys refused).
fn fields<'a>(
    v: &'a DValue,
    allowed: &[u64],
    what: &'static str,
) -> Result<impl Fn(u64) -> Result<&'a DValue, FeedError> + use<'a>, FeedError> {
    let DValue::Map(m) = v else {
        return Err(FeedError::Malformed(what));
    };
    for (k, _) in m {
        match k {
            DValue::Uint(k) if allowed.contains(k) => {}
            _ => return Err(FeedError::Malformed(what)),
        }
    }
    Ok(move |k: u64| {
        m.iter()
            .find(|(key, _)| *key == DValue::Uint(k))
            .map(|(_, v)| v)
            .ok_or(FeedError::Malformed(what))
    })
}

#[cfg(any(feature = "verifier", test))]
fn encode_payload(f: &RevocationFeed) -> DValue {
    let entries = f
        .entries
        .iter()
        .map(|e| {
            DValue::Map(vec![
                (DValue::Uint(E_ID), DValue::Bytes(e.id.to_vec())),
                (DValue::Uint(E_SUBJECT), e.subject.encode()),
                (DValue::Uint(E_REASON), DValue::Uint(e.reason)),
                (
                    DValue::Uint(E_EFFECTIVE_GENERATION),
                    DValue::Uint(e.effective_generation),
                ),
                (
                    DValue::Uint(E_EFFECTIVE_FROM_MS),
                    DValue::Uint(e.effective_from_ms),
                ),
                (
                    DValue::Uint(E_ISSUED_BY),
                    DValue::Bytes(e.issued_by.to_vec()),
                ),
            ])
        })
        .collect();
    DValue::Map(vec![
        (DValue::Uint(K_VERSION), DValue::Uint(1)),
        (
            DValue::Uint(K_CLUSTER_ID),
            DValue::Bytes(f.cluster_id.to_vec()),
        ),
        (
            DValue::Uint(K_TRUST_DOMAIN),
            DValue::Text(f.trust_domain.clone()),
        ),
        (DValue::Uint(K_GENERATION), DValue::Uint(f.generation)),
        (
            DValue::Uint(K_BASE_GENERATION),
            DValue::Uint(f.base_generation),
        ),
        (DValue::Uint(K_ISSUED_AT_MS), DValue::Uint(f.issued_at_ms)),
        (DValue::Uint(K_ENTRIES), DValue::Array(entries)),
        (
            DValue::Uint(K_TRUST_BUNDLE_GENERATION),
            DValue::Uint(f.trust_bundle_generation),
        ),
        (DValue::Uint(K_HEARTBEAT), DValue::Bool(f.heartbeat)),
    ])
}

fn decode_payload(v: &DValue) -> Result<RevocationFeed, FeedError> {
    let get = fields(v, &FEED_KEYS, "feed key")?;
    if uint(get(K_VERSION)?, "version")? != 1 {
        return Err(FeedError::Malformed("version"));
    }
    let trust_domain = match get(K_TRUST_DOMAIN)? {
        DValue::Text(t) if !t.is_empty() && t.len() <= MAX_TRUST_DOMAIN => t.clone(),
        _ => return Err(FeedError::Malformed("trust_domain")),
    };
    let DValue::Array(raw) = get(K_ENTRIES)? else {
        return Err(FeedError::Malformed("entries"));
    };
    if raw.len() > MAX_ENTRIES {
        return Err(FeedError::TooLarge);
    }
    let mut entries = Vec::with_capacity(raw.len());
    for e in raw {
        let g = fields(e, &ENTRY_KEYS, "entry key")?;
        entries.push(RevocationEntry {
            id: id16(g(E_ID)?, "id")?,
            subject: Subject::decode(g(E_SUBJECT)?)?,
            reason: uint(g(E_REASON)?, "reason")?,
            effective_generation: uint(g(E_EFFECTIVE_GENERATION)?, "effective_generation")?,
            effective_from_ms: uint(g(E_EFFECTIVE_FROM_MS)?, "effective_from_ms")?,
            issued_by: id16(g(E_ISSUED_BY)?, "issued_by")?,
        });
    }
    let heartbeat = match get(K_HEARTBEAT)? {
        DValue::Bool(b) => *b,
        _ => return Err(FeedError::Malformed("heartbeat")),
    };
    let f = RevocationFeed {
        cluster_id: id16(get(K_CLUSTER_ID)?, "cluster_id")?,
        trust_domain,
        generation: uint(get(K_GENERATION)?, "generation")?,
        base_generation: uint(get(K_BASE_GENERATION)?, "base_generation")?,
        issued_at_ms: uint(get(K_ISSUED_AT_MS)?, "issued_at_ms")?,
        entries,
        trust_bundle_generation: uint(get(K_TRUST_BUNDLE_GENERATION)?, "trust_bundle_generation")?,
        heartbeat,
    };
    check_shape(&f)?;
    Ok(f)
}

/// The structural rules every message satisfies, on both sides.
fn check_shape(f: &RevocationFeed) -> Result<(), FeedError> {
    if f.generation == 0 {
        return Err(FeedError::Malformed("generation 0"));
    }
    if f.heartbeat != f.entries.is_empty() {
        return Err(FeedError::Malformed(
            "heartbeat is not exactly an empty message",
        ));
    }
    if f.base_generation > f.generation
        || (f.base_generation != 0 && !f.entries.is_empty() && f.base_generation == f.generation)
    {
        return Err(FeedError::Malformed("base_generation"));
    }
    if f.entries
        .iter()
        .any(|e| e.effective_generation > f.generation || e.effective_generation == 0)
    {
        return Err(FeedError::Malformed("effective_generation"));
    }
    Ok(())
}

/// (S5.4, OD-ID-03 (a)) The unsigned feed payload `f` as `nvstx-dcbor-v1` bytes: the exact §3.16 payload a signed
/// message carries, for the verifier journal's records. Never a wire message: a consumer only takes signed feeds
/// ([`verify_feed`]).
///
/// # Errors
/// [`FeedError::TooLarge`] past [`MAX_ENTRIES`] or [`FEED_CAP`]; [`FeedError::Malformed`] for a shape the wire refuses.
#[cfg(feature = "verifier")]
pub fn encode_unsigned(f: &RevocationFeed) -> Result<Vec<u8>, FeedError> {
    if f.entries.len() > MAX_ENTRIES {
        return Err(FeedError::TooLarge);
    }
    check_shape(f)?;
    let out = nv_stx_dcbor::encode(&encode_payload(f))
        .map_err(|_| FeedError::Malformed("not encodable"))?;
    if out.len() > FEED_CAP {
        return Err(FeedError::TooLarge);
    }
    Ok(out)
}

/// (S5.4) The inverse of [`encode_unsigned`], with every check a signed message's payload gets.
///
/// # Errors
/// [`FeedError`] for bytes that are not one §3.16 payload.
#[cfg(feature = "verifier")]
pub fn decode_unsigned(bytes: &[u8]) -> Result<RevocationFeed, FeedError> {
    let v = nv_stx_dcbor::decode(bytes, FEED_CAP).map_err(|_| FeedError::Malformed("not dcbor"))?;
    decode_payload(&v)
}

/// Sign a feed message with `sign` (ES256, fixed `r || s`). Only the verifier signs feeds, through
/// `AdmissionSigner::sign_feed`.
#[cfg(any(feature = "verifier", test))]
pub(crate) fn sign_feed(
    f: &RevocationFeed,
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, FeedError> {
    if f.entries.len() > MAX_ENTRIES {
        return Err(FeedError::TooLarge);
    }
    check_shape(f)?;
    let mut header = Sign1Header::new(CoseAlg::Es256);
    header.content_type = Some(CONTENT_TYPE.to_owned());
    let out = sign1(&header, &encode_payload(f), EXTERNAL_AAD, sign)
        .map_err(|_| FeedError::Malformed("not signable"))?;
    if out.len() > FEED_CAP {
        return Err(FeedError::TooLarge);
    }
    Ok(out)
}

/// Verify a feed message with exactly one of `member_keys` (as decisions, OD-ID-30 (a)) and decode it. Returns the
/// message and the member whose key verified it.
pub fn verify_feed(
    bytes: &[u8],
    member_keys: &[MemberKey<'_>],
) -> Result<(RevocationFeed, [u8; 16]), FeedError> {
    if bytes.len() > FEED_CAP {
        return Err(FeedError::TooLarge);
    }
    if member_keys.len() > MAX_MEMBER_KEYS {
        return Err(FeedError::TooManyMemberKeys);
    }
    let mut content_ok = false;
    let mut matched = Vec::new();
    let verified = verify1(bytes, FEED_CAP, EXTERNAL_AAD, |header, tbs, signature| {
        content_ok =
            header.content_type.as_deref() == Some(CONTENT_TYPE) && header.alg == CoseAlg::Es256;
        if !content_ok {
            return false;
        }
        for (i, k) in member_keys.iter().enumerate() {
            if UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, k.public_key)
                .verify(tbs, signature)
                .is_ok()
            {
                matched.push(i);
            }
        }
        matched.len() == 1
    });
    let verified = match verified {
        Ok(v) => v,
        Err(Sign1Error::BadSignature) if !content_ok => return Err(FeedError::WrongContentType),
        Err(Sign1Error::BadSignature) => return Err(FeedError::UnknownSigner),
        Err(_) => return Err(FeedError::Malformed("not a v1 COSE_Sign1")),
    };
    let [i] = matched.as_slice() else {
        return Err(FeedError::UnknownSigner);
    };
    let signer = member_keys
        .get(*i)
        .ok_or(FeedError::UnknownSigner)?
        .member_id;
    Ok((decode_payload(&verified.payload)?, signer))
}

/// A consumer's installed feed: the generation it holds and every entry it has installed.
#[derive(Debug, Clone)]
pub struct RevocationView {
    trust_domain: String,
    cluster_id: [u8; 16],
    generation: Option<u64>,
    entries: Vec<RevocationEntry>,
    /// The `issued_at_ms` of the last message applied (§3.16 rule 3's age is measured from it, never from arrival).
    last_issued_at_ms: Option<u64>,
}

impl RevocationView {
    /// An empty view for the feed of `trust_domain` and `cluster_id`; it holds no generation until a snapshot.
    pub fn new(trust_domain: &str, cluster_id: [u8; 16]) -> Self {
        Self {
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            generation: None,
            entries: Vec::new(),
            last_issued_at_ms: None,
        }
    }

    /// The trust domain whose feed this view holds.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// The cluster whose feed this view holds.
    pub fn cluster_id(&self) -> [u8; 16] {
        self.cluster_id
    }

    /// The generation held, or `None` before the first snapshot.
    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    /// The installed entries.
    pub fn entries(&self) -> &[RevocationEntry] {
        &self.entries
    }

    /// Verify and apply one message. A snapshot (`base_generation` 0) is accepted at or above the held generation; a
    /// delta only when its base is the held generation. Entries are added (by `id`), never removed. Returns the
    /// generation now held. A refused message changes nothing.
    ///
    /// # Errors
    /// Every [`FeedError`]; each is `ID_REVOCATION_FEED_STALE` to the consumer.
    pub fn apply(&mut self, bytes: &[u8], member_keys: &[MemberKey<'_>]) -> Result<u64, FeedError> {
        self.apply_checked(bytes, member_keys, None)
    }

    /// [`RevocationView::apply`] at the consumer's time `now_ms` (§3.16 rule 3, 0.30 r10): a message whose
    /// `issued_at_ms` is later than `now_ms + max_skew_ms` is refused ([`FeedError::FutureDated`]) and not applied, so
    /// it cannot keep the feed fresh. `now_ms` is SEAM-06 `QualifiedNow.upper` in production; a development bed passes
    /// its named stand-in for it.
    ///
    /// # Errors
    /// As [`RevocationView::apply`], and [`FeedError::FutureDated`].
    pub fn apply_at(
        &mut self,
        bytes: &[u8],
        member_keys: &[MemberKey<'_>],
        now_ms: u64,
        max_skew_ms: u64,
    ) -> Result<u64, FeedError> {
        self.apply_checked(bytes, member_keys, Some(now_ms.saturating_add(max_skew_ms)))
    }

    /// The age of the feed at `now_ms` (§3.16 rule 3): `now_ms` minus the `issued_at_ms` of the last message applied;
    /// `None` before the first.
    pub fn age_ms(&self, now_ms: u64) -> Option<u64> {
        self.last_issued_at_ms.map(|t| now_ms.saturating_sub(t))
    }

    /// Whether the feed is current at `now_ms` (§3.16 rule 3): a snapshot is held and the last applied message is at
    /// most `max_staleness_ms` old. WP-D3-17 L2b (operator ruling q122): a consumer that finds it stale raises the stale
    /// alert and keeps serving on unexpired admissions and every entry already applied ([`watch`]).
    pub fn is_fresh(&self, now_ms: u64, max_staleness_ms: u64) -> bool {
        self.generation.is_some() && self.age_ms(now_ms).is_some_and(|a| a <= max_staleness_ms)
    }

    fn apply_checked(
        &mut self,
        bytes: &[u8],
        member_keys: &[MemberKey<'_>],
        latest_ms: Option<u64>,
    ) -> Result<u64, FeedError> {
        let (f, _) = verify_feed(bytes, member_keys)?;
        // SEAM-13 INV-ID-10: §3.16 rule 3, a future-dated message is refused and never refreshes the feed
        if latest_ms.is_some_and(|l| f.issued_at_ms > l) {
            return Err(FeedError::FutureDated);
        }
        if f.trust_domain != self.trust_domain || f.cluster_id != self.cluster_id {
            return Err(FeedError::TrustDomainMismatch);
        }
        // SEAM-13 INV-ID-10: the generation never goes back, and a delta extends exactly what is held
        match (f.base_generation, self.generation) {
            (0, Some(held)) if f.generation < held => return Err(FeedError::NotNext),
            (0, _) => {}
            (base, Some(held)) if base == held => {}
            _ => return Err(FeedError::NotNext),
        }
        let new: Vec<&RevocationEntry> = f
            .entries
            .iter()
            // SEAM-13 INV-ID-10: an entry is the same only if it is equal whole: an `id` reused with another subject or
            // bound (a decoy) never hides the entry it collides with; both are kept (fail closed)
            .filter(|e| !self.entries.contains(e))
            .collect();
        if self.entries.len().saturating_add(new.len()) > MAX_VIEW_ENTRIES {
            return Err(FeedError::ViewFull);
        }
        self.entries.extend(new.into_iter().cloned());
        self.generation = Some(f.generation);
        // never moves back: a delayed message does not make the feed look older than one already applied
        self.last_issued_at_ms = Some(
            self.last_issued_at_ms
                .map_or(f.issued_at_ms, |t| t.max(f.issued_at_ms)),
        );
        Ok(f.generation)
    }

    /// (§3.3 item 8, r11) Enforces `entries` now (each kept unless an equal one is held, never removed; an `id` reused
    /// with other content is a second entry) without moving anything else: the
    /// generation, the age and so freshness stay as they are. A restart-read answer's entries are enforced on receipt
    /// this way, before the quorum completes.
    ///
    /// # Errors
    /// [`FeedError::ViewFull`]; nothing is added then.
    pub fn enforce(&mut self, entries: &[RevocationEntry]) -> Result<(), FeedError> {
        let mut new: Vec<&RevocationEntry> = Vec::new();
        for e in entries {
            // SEAM-13 INV-ID-10: whole-entry equality, so a decoy reusing an `id` hides nothing
            if !self.entries.contains(e) && !new.contains(&e) {
                new.push(e);
            }
        }
        if self.entries.len().saturating_add(new.len()) > MAX_VIEW_ENTRIES {
            return Err(FeedError::ViewFull);
        }
        self.entries.extend(new.into_iter().cloned());
        Ok(())
    }

    /// (§3.3 item 8, r10) Installs a completed restart read ([`quorum::QuorumRead::complete`]): its union of entries,
    /// at its generation, dated by its oldest answer. Returns the generation now held.
    ///
    /// # Errors
    /// [`FeedError::TrustDomainMismatch`] for another feed's read, [`FeedError::NotNext`] below the held generation,
    /// [`FeedError::ViewFull`]. A refused install changes nothing.
    pub fn install_quorum(&mut self, q: &quorum::QuorumSnapshot) -> Result<u64, FeedError> {
        if q.trust_domain() != self.trust_domain || q.cluster_id() != self.cluster_id {
            return Err(FeedError::TrustDomainMismatch);
        }
        // SEAM-13 INV-ID-10: the generation never goes back
        if self.generation.is_some_and(|held| q.generation() < held) {
            return Err(FeedError::NotNext);
        }
        self.enforce(q.entries())?;
        self.generation = Some(q.generation());
        self.last_issued_at_ms = Some(
            self.last_issued_at_ms
                .map_or(q.issued_at_ms(), |t| t.max(q.issued_at_ms())),
        );
        Ok(q.generation())
    }

    /// Whether an installed entry revokes `d`.
    pub fn revokes(&self, d: &AdmissionDecision) -> bool {
        self.entries.iter().any(|e| e.subject.revokes(d))
    }

    /// Whether an installed entry revokes a leaf presented without decision bytes (§3.13.1 rule 1, §3.19.1 signer
    /// check): its certificate `serial` (DER INTEGER content octets), its `node` or one of its admission `lineage`s
    /// (SAN URI 2).
    ///
    /// The leaf carries neither its decision's generation nor its `MK` key epoch, so a `Node` entry revokes the leaf
    /// whatever its `below_key_epoch`, and a `DeviceDecision` entry naming one of the leaf's lineages revokes it whatever
    /// its `below_generation` (fail closed). `Service` subjects are not consulted: §3.13.1 and §3.19.1 name the
    /// serial, the lineage and the node, and a `Service` entry's generation bound cannot be compared without the
    /// decision.
    pub fn revokes_leaf(&self, serial: &[u8], node: &[u8; 16], lineage: &[[u8; 16]]) -> bool {
        // SEAM-13 INV-ID-49: a revoked serial, lineage or node never signs an accepted assertion
        self.entries.iter().any(|e| match &e.subject {
            Subject::Certificate { serial: s } => !s.is_empty() && s.as_slice() == serial,
            Subject::Node { node_id, .. } => node_id == node,
            Subject::DeviceDecision { admission_id, .. } => lineage.contains(admission_id),
            Subject::Service { .. } => false,
        })
    }

    /// `decision::verify_decision` with this view's entries applied at the §3.10 rule 2 revocation step (with
    /// `ctx.is_revoked` still consulted). A decision an installed entry covers is [`DecisionError::Revoked`]
    /// (`ID_ADMISSION_REVOKED`). A view that holds no snapshot yet refuses nothing by itself (WP-D3-17 L2b: a stale or
    /// unread feed is an alert, [`watch`], never a refusal); every entry it does hold is applied.
    ///
    /// # Errors
    /// As `verify_decision`.
    pub fn verify_decision(
        &self,
        bytes: &[u8],
        ctx: &VerifyContext<'_>,
    ) -> Result<VerifiedDecision, DecisionError> {
        verify_decision_with(bytes, ctx, &|d| self.revokes(d))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    const TD: &str = "dev-0123456789abcdef";
    const CL: [u8; 16] = [0xC1; 16];

    struct Key(EcdsaKeyPair, [u8; 16]);

    impl Key {
        fn new(id: u8) -> Self {
            Key(
                EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
                [id; 16],
            )
        }
        fn member(&self) -> MemberKey<'_> {
            MemberKey {
                member_id: self.1,
                public_key: self.0.public_key().as_ref(),
            }
        }
        fn sign(&self, f: &RevocationFeed) -> Result<Vec<u8>, FeedError> {
            sign_feed(f, |tbs| {
                self.0
                    .sign(&SystemRandom::new(), tbs)
                    .ok()
                    .map(|s| s.as_ref().to_vec())
            })
        }
    }

    fn entry(id: u8, generation: u64, subject: Subject) -> RevocationEntry {
        RevocationEntry {
            id: [id; 16],
            subject,
            reason: REASON_SUPERSEDED,
            effective_generation: generation,
            effective_from_ms: 1_000,
            issued_by: [0x4D; 16],
        }
    }

    fn feed(base: u64, generation: u64, entries: Vec<RevocationEntry>) -> RevocationFeed {
        RevocationFeed {
            cluster_id: CL,
            trust_domain: TD.to_owned(),
            generation,
            base_generation: base,
            issued_at_ms: 2_000,
            heartbeat: entries.is_empty(),
            entries,
            trust_bundle_generation: 1,
        }
    }

    fn service(node: u8, below: u64) -> Subject {
        Subject::Service {
            node_id: [node; 16],
            role: 5,
            qualifier: None,
            below_generation: below,
        }
    }

    #[test]
    fn a_snapshot_then_deltas_apply_in_order_and_round_trip() {
        let k = Key::new(1);
        let mut v = RevocationView::new(TD, CL);
        let snap = feed(0, 10, vec![entry(1, 10, service(7, 10))]);
        let bytes = k.sign(&snap).unwrap();
        assert_eq!(verify_feed(&bytes, &[k.member()]).unwrap().0, snap);
        assert_eq!(v.apply(&bytes, &[k.member()]), Ok(10));
        // a heartbeat at the held generation, then a delta extending it
        assert_eq!(
            v.apply(&k.sign(&feed(10, 10, vec![])).unwrap(), &[k.member()]),
            Ok(10)
        );
        let d = feed(
            10,
            12,
            vec![entry(2, 12, Subject::Certificate { serial: vec![9] })],
        );
        assert_eq!(v.apply(&k.sign(&d).unwrap(), &[k.member()]), Ok(12));
        assert_eq!(v.entries().len(), 2);
        // a later snapshot with fewer entries lifts nothing that is installed
        assert_eq!(
            v.apply(&k.sign(&feed(0, 20, vec![])).unwrap(), &[k.member()]),
            Ok(20)
        );
        assert_eq!(v.entries().len(), 2);
    }

    #[test]
    fn a_wrong_base_a_step_back_or_a_delta_first_is_refused_and_changes_nothing() {
        let k = Key::new(1);
        let mut v = RevocationView::new(TD, CL);
        let delta = k
            .sign(&feed(5, 6, vec![entry(1, 6, service(7, 6))]))
            .unwrap();
        assert_eq!(
            v.apply(&delta, &[k.member()]),
            Err(FeedError::NotNext),
            "a delta before any snapshot"
        );
        v.apply(&k.sign(&feed(0, 10, vec![])).unwrap(), &[k.member()])
            .unwrap();
        let wrong = k
            .sign(&feed(9, 11, vec![entry(1, 11, service(7, 11))]))
            .unwrap();
        assert_eq!(
            v.apply(&wrong, &[k.member()]),
            Err(FeedError::NotNext),
            "a delta from another base"
        );
        let back = k.sign(&feed(0, 9, vec![])).unwrap();
        assert_eq!(
            v.apply(&back, &[k.member()]),
            Err(FeedError::NotNext),
            "a snapshot that goes back"
        );
        assert_eq!((v.generation(), v.entries().len()), (Some(10), 0));
    }

    #[test]
    fn a_foreign_key_another_domain_or_a_decision_is_refused() {
        let (k, other) = (Key::new(1), Key::new(2));
        let mut v = RevocationView::new(TD, CL);
        let bytes = other.sign(&feed(0, 10, vec![])).unwrap();
        assert_eq!(
            v.apply(&bytes, &[k.member()]),
            Err(FeedError::UnknownSigner)
        );
        let mut f = feed(0, 10, vec![]);
        f.trust_domain = "dev-ffffffffffffffff".to_owned();
        assert_eq!(
            v.apply(&k.sign(&f).unwrap(), &[k.member()]),
            Err(FeedError::TrustDomainMismatch)
        );
        assert_eq!(v.generation(), None);
        assert_eq!(
            FeedError::UnknownSigner.code().as_str(),
            "ID_REVOCATION_FEED_STALE"
        );
    }

    #[test]
    fn an_unknown_or_unsupported_subject_is_refused_never_skipped() {
        let k = Key::new(1);
        for code in [S_REFERENCE_SET, 6, 7, S_CONSOLE_BINDING, 99] {
            let f = feed(0, 10, vec![entry(1, 10, service(7, 10))]);
            let mut payload = encode_payload(&f);
            // replace the subject with [code, h'00']
            if let DValue::Map(m) = &mut payload {
                for (key, val) in m.iter_mut() {
                    if *key == DValue::Uint(K_ENTRIES)
                        && let DValue::Array(es) = val
                        && let Some(DValue::Map(e)) = es.first_mut()
                    {
                        for (ek, ev) in e.iter_mut() {
                            if *ek == DValue::Uint(E_SUBJECT) {
                                *ev =
                                    DValue::Array(vec![DValue::Uint(code), DValue::Bytes(vec![0])]);
                            }
                        }
                    }
                }
            }
            let mut header = Sign1Header::new(CoseAlg::Es256);
            header.content_type = Some(CONTENT_TYPE.to_owned());
            let bytes = sign1(&header, &payload, EXTERNAL_AAD, |tbs| {
                k.0.sign(&SystemRandom::new(), tbs)
                    .ok()
                    .map(|s| s.as_ref().to_vec())
            })
            .unwrap();
            let mut v = RevocationView::new(TD, CL);
            assert_eq!(
                v.apply(&bytes, &[k.member()]),
                Err(FeedError::UnsupportedSubject(code))
            );
            assert_eq!(v.generation(), None);
        }
    }

    #[test]
    fn the_shape_rules_hold_on_the_signing_side_too() {
        let k = Key::new(1);
        let mut f = feed(0, 10, vec![]);
        f.heartbeat = false;
        assert!(k.sign(&f).is_err(), "an empty message must be a heartbeat");
        assert!(k.sign(&feed(0, 0, vec![])).is_err(), "generation 0");
        assert!(
            k.sign(&feed(0, 10, vec![entry(1, 11, service(7, 11))]))
                .is_err(),
            "an entry effective after the message"
        );
    }

    #[test]
    fn staleness_is_the_age_of_the_last_applied_message_and_a_future_dated_one_is_refused() {
        let k = Key::new(1);
        let mut v = RevocationView::new(TD, CL);
        // no snapshot yet: never fresh
        assert!(!v.is_fresh(2_000, 120_000));
        // issued_at 2_000; at now 1_500 with 1_000 skew it is within the skew and applies
        assert_eq!(
            v.apply_at(
                &k.sign(&feed(0, 10, vec![])).unwrap(),
                &[k.member()],
                1_500,
                1_000
            ),
            Ok(10)
        );
        assert_eq!(v.age_ms(2_500), Some(500));
        assert!(v.is_fresh(122_000, 120_000), "exactly max_staleness old");
        assert!(!v.is_fresh(122_001, 120_000), "older than max_staleness");
        // DENY: issued_at 2_000 at now 500 with 1_000 skew is future-dated: refused, nothing changes
        let mut w = RevocationView::new(TD, CL);
        assert_eq!(
            w.apply_at(
                &k.sign(&feed(0, 10, vec![])).unwrap(),
                &[k.member()],
                500,
                1_000
            ),
            Err(FeedError::FutureDated)
        );
        assert_eq!((w.generation(), w.age_ms(500)), (None, None));
        // a heartbeat issued later refreshes the age; an older one never moves it back
        let mut later = feed(10, 10, vec![]);
        later.issued_at_ms = 50_000;
        v.apply_at(&k.sign(&later).unwrap(), &[k.member()], 50_000, 0)
            .unwrap();
        assert_eq!(v.age_ms(60_000), Some(10_000));
        v.apply_at(
            &k.sign(&feed(10, 10, vec![])).unwrap(),
            &[k.member()],
            60_000,
            0,
        )
        .unwrap();
        assert_eq!(v.age_ms(60_000), Some(10_000));
    }

    // ---- WP-D3-17 L2b: the feed watch (unit level; the end-to-end halves are nv-stx-storage's
    // storage_revocation_feed.rs and the services' own tests)

    /// The clock of the L2b client tests: the feed messages are issued at 2_000.
    fn at_2_500() -> u64 {
        2_500
    }

    /// The clock after the verifier went away: 10 min past the last message's `issued_at_ms`.
    fn ten_minutes_later() -> u64 {
        2_000 + 600_000
    }

    /// A service decision of node `node`, lineage `lineage`, generation 5, key epoch 1 (the fields the subjects read).
    fn decision(node: u8, lineage: u8) -> AdmissionDecision {
        use crate::decision::codec::{
            DecisionCommon, DecisionMode, NamespaceScope, Separation, ServiceScope, ServiceTerms,
        };
        AdmissionDecision {
            common: DecisionCommon {
                admission_id: [0xAD; 16],
                generation: 5,
                trust_domain: TD.to_owned(),
                cluster_id: CL,
                node_id: [node; 16],
                key_epoch: 1,
                hardware_class: String::new(),
                evidence_digest: [0; 32],
                challenge_id: [0; 16],
                claims: Vec::new(),
                policy: ([0; 16], 0),
                reference_set: ([0; 16], 0),
                collateral_generation: 0,
                verifier: ([0; 16], String::new()),
                issued_at_ms: 1_000,
                not_after_ms: 1_000_000,
                audience: vec!["peers".to_owned()],
                mode: DecisionMode::Development,
                extensions: Vec::new(),
                separation: Separation::Dpu,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: ([lineage; 16], 3),
                role: 5,
                qualifier: None,
                service_key_spki_sha256: [0; 32],
                cert_serial: vec![0x51],
                software: Vec::new(),
                scope: ServiceScope {
                    pools: Vec::new(),
                    namespaces: NamespaceScope::Pool,
                    scope_generation: 0,
                },
                config_generation: 0,
                development_epoch: 0,
                instance_id: None,
            }),
        }
    }

    #[test]
    fn l2b_the_age_gauge_is_absent_until_the_first_apply_then_set() {
        // SEAM-13 INV-ID-10: (nv-stx3's SEAM-18 row condition 6) never applied is no value, never a fake 0 or a huge one
        let k = Key::new(1);
        let c = client::FeedClient::detached(TD, CL, 120_000, at_2_500);
        assert_eq!((c.age_seconds(), c.last_applied_seq()), (None, None));
        // a fresh start that has not read the feed is stale (alert and serve)
        assert!(c.is_stale());
        assert_eq!(
            c.apply_for_test(&k.sign(&feed(0, 10, vec![])).unwrap(), &[k.member()]),
            Ok(10)
        );
        assert_eq!((c.age_seconds(), c.last_applied_seq()), (Some(0), Some(10)));
        assert!(!c.is_stale());
    }

    #[test]
    fn l2b_a_revocation_applied_before_the_feed_went_stale_stays_enforced() {
        let k = Key::new(1);
        let lb = decision(0x1B, 0x2B);
        // DENY: a Node entry applied while fresh, then the verifier goes away (10 min, far past max_staleness)
        let fresh = client::FeedClient::detached(TD, CL, 120_000, at_2_500);
        let check = watch::RevocationCheck::new(lb.clone());
        let snap = feed(
            0,
            10,
            vec![entry(
                1,
                10,
                Subject::Node {
                    node_id: [0x1B; 16],
                    below_key_epoch: None,
                },
            )],
        );
        fresh
            .apply_for_test(&k.sign(&snap).unwrap(), &[k.member()])
            .unwrap();
        assert!(check.revoked(&fresh));
        let stale = client::FeedClient::detached(TD, CL, 120_000, ten_minutes_later);
        stale
            .apply_for_test(&k.sign(&snap).unwrap(), &[k.member()])
            .unwrap();
        assert!(stale.is_stale(), "older than max_staleness");
        let check = watch::RevocationCheck::new(lb);
        assert!(check.revoked(&stale), "stale never lifts an applied entry");
        // ALLOW: another node's decision keeps serving on the same stale feed
        let other = watch::RevocationCheck::new(decision(0x1C, 0x2C));
        assert!(!other.revoked(&stale));
    }

    #[test]
    fn l2b_the_per_dispatch_check_reads_one_atomic_until_the_set_grows() {
        let k = Key::new(1);
        let c = client::FeedClient::detached(TD, CL, 120_000, at_2_500);
        let d = decision(0x1B, 0x2B);
        let check = watch::RevocationCheck::new(d);
        c.apply_for_test(
            &k.sign(&feed(0, 10, vec![entry(1, 10, service(9, 10))]))
                .unwrap(),
            &[k.member()],
        )
        .unwrap();
        assert!(!check.revoked(&c));
        assert_eq!(c.revision(), 1);
        // a heartbeat grows nothing: the next look is the atomic only (same revision)
        c.apply_for_test(&k.sign(&feed(10, 10, vec![])).unwrap(), &[k.member()])
            .unwrap();
        assert_eq!(c.revision(), 1);
        assert!(!check.revoked(&c));
        // DENY: each subject kind the per-Dispatch check must see, applied by a delta, is seen on the next request
        for (i, subject) in [
            Subject::DeviceDecision {
                admission_id: [0x2B; 16],
                below_generation: 4,
            },
            Subject::Service {
                node_id: [0x1B; 16],
                role: 5,
                qualifier: None,
                below_generation: 6,
            },
            Subject::Node {
                node_id: [0x1B; 16],
                below_key_epoch: Some(2),
            },
        ]
        .into_iter()
        .enumerate()
        {
            let c = client::FeedClient::detached(TD, CL, 120_000, at_2_500);
            let check = watch::RevocationCheck::new(decision(0x1B, 0x2B));
            c.apply_for_test(&k.sign(&feed(0, 10, vec![])).unwrap(), &[k.member()])
                .unwrap();
            assert!(!check.revoked(&c), "{i}: clear before the entry");
            c.apply_for_test(
                &k.sign(&feed(10, 11, vec![entry(2, 11, subject)])).unwrap(),
                &[k.member()],
            )
            .unwrap();
            assert!(check.revoked(&c), "{i}: revoked after the entry");
        }
    }

    /// A thread-scoped capture of every event: `LEVEL name=value ...` (string values quoted, as `Debug` prints them).
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    struct Line(String);

    impl tracing::field::Visit for Line {
        fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
            use core::fmt::Write as _;
            let _ = write!(self.0, " {}={v:?}", f.name());
        }
    }

    impl tracing::Subscriber for Captured {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            let mut l = Line(e.metadata().level().to_string());
            e.record(&mut l);
            self.0.lock().unwrap().push(l.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// The WARN lines the client's watch loop logs over about 1.5 s (its first two ticks), on this thread.
    fn watch_warns(c: &client::FeedClient) -> Vec<String> {
        let cap = Captured::default();
        tracing::subscriber::with_default(cap.clone(), || {
            // harness: a callsite another test thread hit first with no subscriber keeps a cached "never" interest
            tracing::callsite::rebuild_interest_cache();
            c.watch_here_for(std::time::Duration::from_millis(1_500));
        });
        let lines = cap.0.lock().unwrap().clone();
        lines
            .into_iter()
            .filter(|l| l.starts_with("WARN"))
            .collect()
    }

    /// `name=<u64>` in `line`, if present.
    fn field_u64(line: &str, name: &str) -> Option<u64> {
        let at = line.find(&format!(" {name}="))? + name.len() + 2;
        line[at..]
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    }

    /// WP-D3-17 L2b coverage (operator ruling q122: a stale feed alerts), through the watch thread's own loop
    /// (`client::watch`, run on the test thread so its WARN is captured): the alert's WARN, the advisory it names and
    /// the gauge `nvstx_id_revocation_feed_age_seconds` it carries (SEAM-18 condition 5 fields), one WARN per crossing.
    /// - ALERT, never applied (a fresh start): one WARN naming `advisory="revocation_feed_stale"` and
    ///   `never_applied=true`, with no age field (never a fake value); the client's gauge reads `None`.
    /// - ALERT, applied then stale (the verifier gone 10 min on the feed's clock): one WARN with the gauge equal to its
    ///   `age_s`, the client's `age_seconds()` (whole seconds on the monotonic clock since the apply), the last applied
    ///   generation and the threshold.
    /// - ALLOW pair: the same feed applied and fresh logs no WARN.
    #[test]
    fn l2b_the_watch_loop_warns_on_a_stale_feed_with_its_advisory_and_gauge_and_never_when_fresh() {
        let k = Key::new(1);
        let never = client::FeedClient::detached(TD, CL, 120_000, at_2_500);
        assert!(never.is_stale());
        assert_eq!(never.age_seconds(), None);
        let w = watch_warns(&never);
        assert_eq!(w.len(), 1, "one WARN per crossing: {w:?}");
        assert!(
            w[0].contains("advisory=\"revocation_feed_stale\"")
                && w[0].contains("never_applied=true")
                && w[0].contains("max_staleness_s=120"),
            "{w:?}"
        );
        assert!(
            !w[0].contains("nvstx_id_revocation_feed_age_seconds") && !w[0].contains(" age_s="),
            "never applied: no fake age: {w:?}"
        );

        let stale = client::FeedClient::detached(TD, CL, 120_000, ten_minutes_later);
        stale
            .apply_for_test(&k.sign(&feed(0, 10, vec![])).unwrap(), &[k.member()])
            .unwrap();
        assert!(stale.is_stale(), "10 min past the last message");
        let before = stale.age_seconds().expect("the gauge is set by the apply");
        let w = watch_warns(&stale);
        let after = stale.age_seconds().unwrap();
        assert_eq!(w.len(), 1, "one WARN per crossing: {w:?}");
        let gauge = field_u64(&w[0], "nvstx_id_revocation_feed_age_seconds")
            .unwrap_or_else(|| panic!("the WARN carries the gauge: {w:?}"));
        assert_eq!(field_u64(&w[0], "age_s"), Some(gauge), "{w:?}");
        assert!(
            (before..=after).contains(&gauge),
            "the gauge is the client's age_seconds ({before}..={after}): {w:?}"
        );
        assert_eq!(field_u64(&w[0], "last_applied_seq"), Some(10), "{w:?}");
        assert_eq!(field_u64(&w[0], "max_staleness_s"), Some(120), "{w:?}");
        assert!(
            w[0].contains("advisory=\"revocation_feed_stale\"") && !w[0].contains("never_applied"),
            "{w:?}"
        );

        // ALLOW pair: fresh, no alert
        let fresh = client::FeedClient::detached(TD, CL, 120_000, at_2_500);
        fresh
            .apply_for_test(&k.sign(&feed(0, 10, vec![])).unwrap(), &[k.member()])
            .unwrap();
        assert!(!fresh.is_stale());
        assert_eq!(watch_warns(&fresh), Vec::<String>::new());
    }
}
