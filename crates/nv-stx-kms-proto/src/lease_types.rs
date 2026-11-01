//! Lease-path value types that both sides of `nvkms/1` need (SEAM-15 §3.1, 0.2): the client builds and checks them,
//! and `nv-stx-kms-core` records and decides over them (SEAM-22 §3.10 `SessionFacts`, `LeaseProposal`,
//! `LeaseRecord`). They live here because the KMS links this crate and not `nv-stx-kms-client`, which re-exports
//! them.
//!
//! - [`KeySelector`] (§3.9): which key version a lease asks for.
//! - [`AuthorityStamp`] (§3.11): the quorum decision a grant was issued under, ordered lexicographically.
//! - [`KeyTransportReport`] (§3.19): what a session negotiated. It is construct-validated for honesty (labelling
//!   rules 1-7), and acceptance is the separate [`KeyTransportReport::meets_profile`] check, so a report can describe
//!   a session that a profile then refuses. Its canonical bytes (`KeyTransportReport v1`, SEAM-15 0.3) are a SEAM-02
//!   DM-CBE/1 struct with code `0x1502`, embedded by SEAM-22 in `SessionFacts` and hashed for
//!   `LeaseRecord.transport_digest`.
//!
//! The lease identifiers `LeaseId` (`kl`) and `KeyRequestId` (`kq`) are SEAM-02 types in `nv_stx_types::id` and are
//! used as they are.

use std::fmt;

use nv_stx_types::canon::{Cbe, NAME_MAX, Reader, StructCode, Writer};
use nv_stx_types::error::DomainError;
use nv_stx_types::id::{KeyAuthorityId, KeyId, KmsMemberId};
use nv_stx_types::profile::ProfileRef;

use crate::keyref::KeyVersion;
use crate::registry::{ProfileError, TLS_GROUP_X25519MLKEM768, TransportProfile};

/// Which key version a lease request selects (SEAM-15 §3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeySelector {
    /// The domain's current version for new writes.
    CurrentForWrite,
    /// One exact key version (reads of existing records).
    Exact {
        /// The key.
        key_id: KeyId,
        /// Its version.
        version: KeyVersion,
    },
}

/// The quorum decision a grant was issued under (SEAM-15 §3.11 `stamp`; proto `AuthorityStamp`).
///
/// The derived order is lexicographic on (`term`, `commit_index`, `member_id` bytes), in field order (§3.11, 0.2).
/// Two stamps with equal term and index but different members can only come from a faulty authority; they are
/// ordered by member bytes so the comparison stays total and deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthorityStamp {
    term: u64,
    commit_index: u64,
    member_id: KmsMemberId,
}

impl AuthorityStamp {
    /// A stamp.
    pub const fn new(term: u64, commit_index: u64, member_id: KmsMemberId) -> Self {
        Self {
            term,
            commit_index,
            member_id,
        }
    }

    /// Consensus term of the deciding entry.
    pub const fn term(&self) -> u64 {
        self.term
    }

    /// Commit index of the deciding entry.
    pub const fn commit_index(&self) -> u64 {
        self.commit_index
    }

    /// The deciding member (SEAM-02 `KmsMemberId`).
    pub const fn member_id(&self) -> KmsMemberId {
        self.member_id
    }

    /// Whether a grant carrying this stamp is stale against the highest stamp already seen for the same authority.
    pub fn is_stale_against(&self, highest_seen: &AuthorityStamp) -> bool {
        // SEAM-15 INV-KEY-08: a grant whose stamp is lexicographically lower than the highest seen is
        // STALE_AUTHORITY, so a deposed minority can neither renew nor roll back. Equal is not stale (a retry).
        self < highest_seen
    }
}

/// `KeySelector` variant codes (SEAM-15 §3.3 embedded forms, 0.6).
const SELECTOR_CURRENT_FOR_WRITE: u16 = 0x0001;
const SELECTOR_EXACT: u16 = 0x0002;

impl Cbe for KeySelector {
    /// Enum u16 (SEAM-15 §3.3, 0.6): `0x0001` `CurrentForWrite`; `0x0002` `Exact` = key ID(16) ‖ version u64.
    fn encode(&self, w: &mut Writer) {
        match self {
            KeySelector::CurrentForWrite => w.u16(SELECTOR_CURRENT_FOR_WRITE),
            KeySelector::Exact { key_id, version } => {
                w.u16(SELECTOR_EXACT);
                key_id.encode(w);
                w.u64(version.get());
            }
        }
    }
    // SEAM-15 INV-KEY-25: an unknown variant code and version 0 are refused.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            SELECTOR_CURRENT_FOR_WRITE => Ok(KeySelector::CurrentForWrite),
            SELECTOR_EXACT => {
                let key_id = KeyId::decode(r)?;
                let version =
                    KeyVersion::new(r.u64()?).map_err(|_| DomainError::MalformedEncoding)?;
                Ok(KeySelector::Exact { key_id, version })
            }
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

impl Cbe for AuthorityStamp {
    /// 32 bytes, no struct header (SEAM-15 §3.3, 0.6): term u64 ‖ commit_index u64 ‖ member_id(16).
    fn encode(&self, w: &mut Writer) {
        w.u64(self.term);
        w.u64(self.commit_index);
        self.member_id.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let term = r.u64()?;
        let commit_index = r.u64()?;
        Ok(Self::new(term, commit_index, KmsMemberId::decode(r)?))
    }
}

/// How the client reached the authority (SEAM-15 §3.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// TCP to a KMS member.
    Tcp,
    /// The colocated development socket (`kms.local`).
    LocalUds,
}

impl TransportKind {
    /// DM-CBE variant code (§3.19 table; append-only, `0x0000` invalid).
    pub const fn code(self) -> u16 {
        match self {
            Self::Tcp => 0x0001,
            Self::LocalUds => 0x0002,
        }
    }

    /// The variant for a code, if registered.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::Tcp),
            0x0002 => Some(Self::LocalUds),
            _ => None,
        }
    }
}

/// Key-exchange class of the negotiated group (SEAM-15 §3.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KxClass {
    /// A hybrid post-quantum group.
    HybridPq,
    /// A classical group.
    Classical,
}

impl KxClass {
    /// DM-CBE variant code (§3.19 table; append-only, `0x0000` invalid).
    pub const fn code(self) -> u16 {
        match self {
            Self::HybridPq => 0x0001,
            Self::Classical => 0x0002,
        }
    }

    /// The variant for a code, if registered.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::HybridPq),
            0x0002 => Some(Self::Classical),
            _ => None,
        }
    }
}

/// Peer-authentication class (SEAM-15 §3.19), reported separately from the key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthClass {
    /// Classical signatures.
    Classical,
    /// Post-quantum signatures.
    Pq,
    /// Hybrid signatures.
    Hybrid,
}

impl AuthClass {
    /// DM-CBE variant code (§3.19 table; append-only, `0x0000` invalid).
    pub const fn code(self) -> u16 {
        match self {
            Self::Classical => 0x0001,
            Self::Pq => 0x0002,
            Self::Hybrid => 0x0003,
        }
    }

    /// The variant for a code, if registered.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::Classical),
            0x0002 => Some(Self::Pq),
            0x0003 => Some(Self::Hybrid),
            _ => None,
        }
    }
}

/// One downstream hop of the authority and its protection profile (SEAM-15 §3.12 `ProviderCapabilities`
/// `downstream_hops[{hop, protection_profile}]`, for example KMS-to-HSM).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HopProtection {
    hop: String,
    protection_profile: ProfileRef,
}

impl HopProtection {
    /// A hop.
    ///
    /// # Errors
    /// `HopLabel` for an empty label, one with control characters (§3.19 rule 6) or one longer than 63 bytes (the
    /// SEAM-02 name type, rule 7).
    pub fn new(hop: String, protection_profile: ProfileRef) -> Result<Self, TransportReportError> {
        if hop.is_empty() || hop.len() > NAME_MAX || hop.chars().any(char::is_control) {
            return Err(TransportReportError::HopLabel);
        }
        Ok(Self {
            hop,
            protection_profile,
        })
    }

    /// The hop label.
    pub fn hop(&self) -> &str {
        &self.hop
    }

    /// The hop's protection profile.
    pub const fn protection_profile(&self) -> &ProfileRef {
        &self.protection_profile
    }
}

/// Encodes one hop: the label as a name type, then the profile (§3.19 field 14).
fn encode_hop(w: &mut Writer, hop: &str, protection_profile: &ProfileRef) {
    // A label reaching here is at most NAME_MAX bytes (HopProtection::new, or the decoder's name8), so name8 cannot
    // fail; the guard keeps a broken invariant from writing a profile without its label.
    if w.name8(hop.as_bytes()).is_ok() {
        protection_profile.encode(w);
    }
}

impl Cbe for HopProtection {
    fn encode(&self, w: &mut Writer) {
        encode_hop(w, &self.hop, &self.protection_profile);
    }

    /// Decodes one hop; a label that breaks rule 6 or 7 is `MalformedEncoding` here (the report decoder names it).
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let label = core::str::from_utf8(r.name8()?).map_err(|_| DomainError::MalformedEncoding)?;
        let profile = ProfileRef::decode(r)?;
        Self::new(label.to_owned(), profile).map_err(|_| DomainError::MalformedEncoding)
    }
}

/// The observed values a [`KeyTransportReport`] is built from (SEAM-15 §3.19 field list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTransportReportParts {
    /// The key authority.
    pub authority: KeyAuthorityId,
    /// Transport profile (`hybrid-kms@1`, `pqc-authenticated-kms@1`, `legacy-classical-only@1`).
    pub profile: ProfileRef,
    /// TCP or the local socket.
    pub transport: TransportKind,
    /// Negotiated TLS version code point.
    pub tls_version: u16,
    /// Negotiated cipher-suite code point.
    pub cipher_suite: u16,
    /// Negotiated supported-group code point.
    pub kx_group: u16,
    /// Class of `kx_group`.
    pub kx_class: KxClass,
    /// Server signature scheme code point.
    pub server_auth_alg: u16,
    /// Client signature scheme code point.
    pub client_auth_alg: u16,
    /// Authentication class.
    pub auth_class: AuthClass,
    /// Whether the session was resumed.
    pub resumed: bool,
    /// Whether a resumption ran a fresh key exchange.
    pub fresh_kx_on_resumption: bool,
    /// Custody profile (one of the four `kms-custody-*`).
    pub custody: ProfileRef,
    /// Downstream hops from `GetCapabilities`.
    pub downstream_hops: Vec<HopProtection>,
    /// Whether this is a development boundary.
    pub development_boundary: bool,
}

/// What one session with a key authority negotiated (SEAM-15 §3.19), built only through [`KeyTransportReport::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTransportReport {
    parts: KeyTransportReportParts,
    transport_profile: TransportProfile,
}

/// Why a report is refused at construction: it is dishonest or inconsistent (SEAM-15 §3.19 rules 1-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportReportError {
    /// Rule 1: `profile` is not a registered transport profile.
    UnknownProfile,
    /// Rule 1: `custody` is not one of the four custody profiles at version 1.
    UnknownCustody,
    /// Rule 1: `custody` is the reserved `kms-custody-colocated-production`.
    CustodyNotImplemented,
    /// Rule 2: `development_boundary` disagrees with the custody profile.
    DevelopmentBoundary,
    /// Rule 3: `kx_class` disagrees with `kx_group`.
    KxClassLabel,
    /// Rule 4: a classical-authentication profile reports a PQ or hybrid authentication class.
    AuthClassLabel,
    /// Rule 5: a fresh key exchange on resumption is reported without a resumption.
    FreshKxWithoutResumption,
    /// Rules 6 and 7: a hop label is empty, has control characters or is longer than 63 bytes.
    HopLabel,
    /// Rule 7: the same hop is listed twice.
    DuplicateHop,
    /// Rule 7: more hops than a DM-CBE set count can carry.
    TooManyHops,
}

impl fmt::Display for TransportReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::UnknownProfile => "transport profile is not registered",
            Self::UnknownCustody => "custody profile is not registered",
            Self::CustodyNotImplemented => "custody profile is reserved and not implemented",
            Self::DevelopmentBoundary => "development_boundary disagrees with the custody profile",
            Self::KxClassLabel => "kx_class disagrees with kx_group",
            Self::AuthClassLabel => {
                "profile authenticates classically but reports a PQ or hybrid class"
            }
            Self::FreshKxWithoutResumption => "fresh_kx_on_resumption reported without resumption",
            Self::HopLabel => {
                "downstream hop label is empty, has control characters or exceeds 63 bytes"
            }
            Self::DuplicateHop => "a downstream hop is listed twice",
            Self::TooManyHops => "more downstream hops than a set count can carry",
        };
        f.write_str(s)
    }
}

impl std::error::Error for TransportReportError {}

/// Why an honest report does not meet a required profile (SEAM-15 §3.19 `meets_profile`); each maps to
/// `TRANSPORT_PROFILE_MISMATCH` (SEAM-22 §3.10 row 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportMismatch {
    /// The session ran a different profile.
    Profile {
        /// The profile the session reported.
        reported: TransportProfile,
    },
    /// The required profile has no wire pins in this build (M2, or explicit selection only).
    ProfileNotPinned(ProfileError),
    /// Negotiated TLS version differs from the pin.
    TlsVersion(u16),
    /// Negotiated cipher suite differs from the pin.
    CipherSuite(u16),
    /// Negotiated group differs from the pin.
    KxGroup(u16),
    /// The key exchange is not hybrid PQ.
    KxClass,
    /// A resumption without a fresh key exchange.
    ResumptionWithoutFreshKx,
}

impl fmt::Display for TransportMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile { reported } => write!(f, "session ran {reported}"),
            Self::ProfileNotPinned(e) => {
                write!(f, "required profile has no pins in this build: {e}")
            }
            Self::TlsVersion(v) => write!(f, "TLS version {v:#06x} is not the pinned version"),
            Self::CipherSuite(v) => write!(f, "cipher suite {v:#06x} is not the pinned suite"),
            Self::KxGroup(v) => write!(f, "group {v:#06x} is not the pinned group"),
            Self::KxClass => f.write_str("key exchange is not hybrid PQ"),
            Self::ResumptionWithoutFreshKx => f.write_str("resumed without a fresh key exchange"),
        }
    }
}

impl std::error::Error for TransportMismatch {}

/// DM-CBE struct code of `KeyTransportReport v1` (SEAM-02 §3.16a registry, SEAM-15 block).
pub const KEY_TRANSPORT_REPORT_STRUCT_CODE: u16 = 0x1502;
/// The only schema version this build reads or writes.
pub const KEY_TRANSPORT_REPORT_SCHEMA_VERSION: u16 = 1;

/// Why `KeyTransportReport v1` bytes are refused (SEAM-15 §3.19 decode order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportReportDecodeError {
    /// Malformed DM-CBE, a different struct code, a zero ID or an invalid name.
    Encoding(DomainError),
    /// A schema version other than 1.
    UnknownSchemaVersion(u16),
    /// An unregistered `TransportKind` variant code.
    UnknownTransportKind(u16),
    /// An unregistered `KxClass` variant code.
    UnknownKxClass(u16),
    /// An unregistered `AuthClass` variant code.
    UnknownAuthClass(u16),
    /// Well-formed bytes of a report the constructor refuses (rules 1-7).
    Report(TransportReportError),
}

impl fmt::Display for TransportReportDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encoding(e) => write!(f, "malformed KeyTransportReport v1: {e:?}"),
            Self::UnknownSchemaVersion(v) => {
                write!(f, "unknown KeyTransportReport schema version {v}")
            }
            Self::UnknownTransportKind(c) => write!(f, "unknown transport kind code {c:#06x}"),
            Self::UnknownKxClass(c) => write!(f, "unknown kx class code {c:#06x}"),
            Self::UnknownAuthClass(c) => write!(f, "unknown auth class code {c:#06x}"),
            Self::Report(e) => write!(f, "refused KeyTransportReport: {e}"),
        }
    }
}

impl std::error::Error for TransportReportDecodeError {}

impl From<DomainError> for TransportReportDecodeError {
    fn from(e: DomainError) -> Self {
        Self::Encoding(e)
    }
}

/// The encoded bytes of one hop, which are also its set-order key.
fn hop_bytes(hop: &str, protection_profile: &ProfileRef) -> Vec<u8> {
    let mut w = Writer::new();
    encode_hop(&mut w, hop, protection_profile);
    w.into_bytes()
}

/// Registered hybrid PQ groups (§3.19 rule 3).
const HYBRID_GROUPS: [u16; 1] = [TLS_GROUP_X25519MLKEM768];

/// The four custody profile IDs SEAM-15 §3.19 accepts (SEAM-02 §3.12).
const CUSTODY_IDS: [&str; 4] = [
    "kms-custody-dedicated-dpu",
    "kms-custody-external-hsm",
    "kms-custody-tpm-bootstrap",
    CUSTODY_COLOCATED_DEV,
];
const CUSTODY_COLOCATED_DEV: &str = "kms-custody-colocated-dev";
const CUSTODY_COLOCATED_PRODUCTION: &str = "kms-custody-colocated-production";
/// SEAM-02 §3.12 lists the custody IDs without versions and every registered profile text is `@1`; any other
/// version is unknown.
const CUSTODY_VERSION: u16 = 1;

/// Checks a custody profile and returns whether it is the colocated development profile.
fn custody_is_development(custody: &ProfileRef) -> Result<bool, TransportReportError> {
    let id = custody.id.as_str();
    if id == CUSTODY_COLOCATED_PRODUCTION {
        // SEAM-15 INV-KEY-39: the reserved colocated production profile is recognised and refused, never reported
        // as another profile.
        return Err(TransportReportError::CustodyNotImplemented);
    }
    // SEAM-15 INV-KEY-25: an unknown custody profile or version is refused before use.
    if custody.version != CUSTODY_VERSION || !CUSTODY_IDS.contains(&id) {
        return Err(TransportReportError::UnknownCustody);
    }
    Ok(id == CUSTODY_COLOCATED_DEV)
}

impl KeyTransportReport {
    /// A report, if it is honest and consistent (SEAM-15 §3.19 rules 1-7). It may still fail
    /// [`meets_profile`](Self::meets_profile). The hops are kept in canonical order (sorted by their encoded bytes).
    ///
    /// # Errors
    /// The [`TransportReportError`] naming the first rule broken.
    pub fn new(mut parts: KeyTransportReportParts) -> Result<Self, TransportReportError> {
        // SEAM-15 INV-KEY-25: exact registry match on `id@version`; no default and no prefix match.
        let transport_profile = TransportProfile::parse(&format!(
            "{}@{}",
            parts.profile.id.as_str(),
            parts.profile.version
        ))
        .map_err(|_| TransportReportError::UnknownProfile)?;
        let is_dev = custody_is_development(&parts.custody)?;
        // SEAM-15 INV-KEY-39: the colocated development profile is always reported as a development boundary, and
        // nothing else is.
        if parts.development_boundary != is_dev {
            return Err(TransportReportError::DevelopmentBoundary);
        }
        // SEAM-15 INV-KEY-20: the key-exchange class is the class of the negotiated group; a classical group is
        // never labelled hybrid PQ, and the hybrid group is never under-reported.
        let group_is_hybrid = HYBRID_GROUPS.contains(&parts.kx_group);
        if group_is_hybrid != (parts.kx_class == KxClass::HybridPq) {
            return Err(TransportReportError::KxClassLabel);
        }
        // SEAM-15 INV-KEY-20: hybrid-kms and legacy-classical-only authenticate classically; a report of either is
        // never labelled PQ-authenticated.
        let classical_auth_profile = matches!(
            transport_profile,
            TransportProfile::HybridKms1 | TransportProfile::LegacyClassicalOnly1
        );
        if classical_auth_profile && parts.auth_class != AuthClass::Classical {
            return Err(TransportReportError::AuthClassLabel);
        }
        if parts.fresh_kx_on_resumption && !parts.resumed {
            return Err(TransportReportError::FreshKxWithoutResumption);
        }
        // Rule 7: distinct hops in canonical order, so a report has exactly one encoding.
        if u32::try_from(parts.downstream_hops.len()).is_err() {
            return Err(TransportReportError::TooManyHops);
        }
        parts
            .downstream_hops
            .sort_by_cached_key(|h| hop_bytes(&h.hop, &h.protection_profile));
        if parts
            .downstream_hops
            .windows(2)
            .any(|w| w.first() == w.get(1))
        {
            return Err(TransportReportError::DuplicateHop);
        }
        Ok(Self {
            parts,
            transport_profile,
        })
    }

    /// Decodes `KeyTransportReport v1` from exactly `bytes` (no trailing bytes).
    ///
    /// # Errors
    /// The [`TransportReportDecodeError`] for the first refusal in the §3.19 decode order.
    pub fn from_cbe_bytes(bytes: &[u8]) -> Result<Self, TransportReportDecodeError> {
        let mut r = Reader::new(bytes);
        let report = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(report)
    }

    /// Decodes one `KeyTransportReport v1` from `r`, leaving the reader after it (for embedding in a SEAM-22
    /// struct).
    ///
    /// Order (SEAM-15 §3.19): struct code and schema version (header), malformed DM-CBE in the fields, variant
    /// codes, then the construction rules, so a refused report is never returned.
    ///
    /// # Errors
    /// The [`TransportReportDecodeError`] for the first refusal.
    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, TransportReportDecodeError> {
        // SEAM-15 INV-KEY-25: another struct code or an unknown schema version is refused before use.
        let code = StructCode::new(KEY_TRANSPORT_REPORT_STRUCT_CODE)?;
        let version = r.struct_header(code)?;
        if version != KEY_TRANSPORT_REPORT_SCHEMA_VERSION {
            return Err(TransportReportDecodeError::UnknownSchemaVersion(version));
        }
        let authority = KeyAuthorityId::decode(r)?;
        let profile = ProfileRef::decode(r)?;
        let transport_code = r.u16()?;
        let tls_version = r.u16()?;
        let cipher_suite = r.u16()?;
        let kx_group = r.u16()?;
        let kx_code = r.u16()?;
        let server_auth_alg = r.u16()?;
        let client_auth_alg = r.u16()?;
        let auth_code = r.u16()?;
        let resumed = r.bool()?;
        let fresh_kx_on_resumption = r.bool()?;
        let custody = ProfileRef::decode(r)?;
        let raw_hops = decode_hop_set(r)?;
        let development_boundary = r.bool()?;

        // Variant codes are checked after the whole struct is known to be well-formed.
        let transport = TransportKind::from_code(transport_code).ok_or(
            TransportReportDecodeError::UnknownTransportKind(transport_code),
        )?;
        let kx_class = KxClass::from_code(kx_code)
            .ok_or(TransportReportDecodeError::UnknownKxClass(kx_code))?;
        let auth_class = AuthClass::from_code(auth_code)
            .ok_or(TransportReportDecodeError::UnknownAuthClass(auth_code))?;

        let mut downstream_hops = Vec::with_capacity(raw_hops.len());
        for (label, protection_profile) in raw_hops {
            downstream_hops.push(
                HopProtection::new(label, protection_profile)
                    .map_err(TransportReportDecodeError::Report)?,
            );
        }
        Self::new(KeyTransportReportParts {
            authority,
            profile,
            transport,
            tls_version,
            cipher_suite,
            kx_group,
            kx_class,
            server_auth_alg,
            client_auth_alg,
            auth_class,
            resumed,
            fresh_kx_on_resumption,
            custody,
            downstream_hops,
            development_boundary,
        })
        .map_err(TransportReportDecodeError::Report)
    }

    /// Whether the session meets `required` (SEAM-15 §3.19 acceptance; SEAM-22 §3.10 row 1).
    ///
    /// # Errors
    /// The [`TransportMismatch`] naming the first difference.
    pub fn meets_profile(&self, required: TransportProfile) -> Result<(), TransportMismatch> {
        // SEAM-15 INV-KEY-17: no other profile stands in for the required one.
        if self.transport_profile != required {
            return Err(TransportMismatch::Profile {
                reported: self.transport_profile,
            });
        }
        // Fail closed: a profile without pins in this build is refused, never accepted unchecked.
        let pins = required
            .tls_pins()
            .map_err(TransportMismatch::ProfileNotPinned)?;
        // SEAM-15 INV-KEY-15: TLS 1.3 only, exactly the pinned group and suite.
        if self.parts.tls_version != pins.tls_version {
            return Err(TransportMismatch::TlsVersion(self.parts.tls_version));
        }
        if self.parts.cipher_suite != pins.cipher_suite {
            return Err(TransportMismatch::CipherSuite(self.parts.cipher_suite));
        }
        if self.parts.kx_group != pins.kx_group {
            return Err(TransportMismatch::KxGroup(self.parts.kx_group));
        }
        if self.parts.kx_class != KxClass::HybridPq {
            return Err(TransportMismatch::KxClass);
        }
        // SEAM-15 INV-KEY-16: resumption only with a fresh hybrid key exchange.
        if self.parts.resumed && !self.parts.fresh_kx_on_resumption {
            return Err(TransportMismatch::ResumptionWithoutFreshKx);
        }
        Ok(())
    }

    /// The parsed transport profile.
    pub const fn transport_profile(&self) -> TransportProfile {
        self.transport_profile
    }

    /// The key authority.
    pub const fn authority(&self) -> KeyAuthorityId {
        self.parts.authority
    }

    /// The transport profile as reported.
    pub const fn profile(&self) -> &ProfileRef {
        &self.parts.profile
    }

    /// TCP or the local socket.
    pub const fn transport(&self) -> TransportKind {
        self.parts.transport
    }

    /// Negotiated TLS version code point.
    pub const fn tls_version(&self) -> u16 {
        self.parts.tls_version
    }

    /// Negotiated cipher-suite code point.
    pub const fn cipher_suite(&self) -> u16 {
        self.parts.cipher_suite
    }

    /// Negotiated supported-group code point.
    pub const fn kx_group(&self) -> u16 {
        self.parts.kx_group
    }

    /// Key-exchange class.
    pub const fn kx_class(&self) -> KxClass {
        self.parts.kx_class
    }

    /// Server signature scheme code point.
    pub const fn server_auth_alg(&self) -> u16 {
        self.parts.server_auth_alg
    }

    /// Client signature scheme code point.
    pub const fn client_auth_alg(&self) -> u16 {
        self.parts.client_auth_alg
    }

    /// Authentication class.
    pub const fn auth_class(&self) -> AuthClass {
        self.parts.auth_class
    }

    /// Whether the session was resumed.
    pub const fn resumed(&self) -> bool {
        self.parts.resumed
    }

    /// Whether a resumption ran a fresh key exchange.
    pub const fn fresh_kx_on_resumption(&self) -> bool {
        self.parts.fresh_kx_on_resumption
    }

    /// Custody profile.
    pub const fn custody(&self) -> &ProfileRef {
        &self.parts.custody
    }

    /// Downstream hops.
    pub fn downstream_hops(&self) -> &[HopProtection] {
        &self.parts.downstream_hops
    }

    /// Whether this is a development boundary (true exactly for `kms-custody-colocated-dev`).
    pub const fn development_boundary(&self) -> bool {
        self.parts.development_boundary
    }
}

/// Reads the hop set: a u32 count, then entries in strictly increasing order of their bytes (sorted, no
/// duplicates). Labels are returned unvalidated against rules 6-7 so the caller can name that refusal after the
/// whole struct is known to be well-formed.
fn decode_hop_set(r: &mut Reader<'_>) -> Result<Vec<(String, ProfileRef)>, DomainError> {
    let count = usize::try_from(r.u32()?).map_err(|_| DomainError::MalformedEncoding)?;
    // Every entry is at least one byte, so a count beyond the remaining input is refused before any allocation.
    if count > r.remaining() {
        return Err(DomainError::MalformedEncoding);
    }
    let mut out: Vec<(String, ProfileRef)> = Vec::with_capacity(count);
    let mut prev: Option<Vec<u8>> = None;
    for _ in 0..count {
        let label = core::str::from_utf8(r.name8()?)
            .map_err(|_| DomainError::MalformedEncoding)?
            .to_owned();
        let profile = ProfileRef::decode(r)?;
        // DM-CBE encodings are canonical, so re-encoding yields exactly the bytes just consumed.
        let this = hop_bytes(&label, &profile);
        if prev.as_ref().is_some_and(|p| *p >= this) {
            return Err(DomainError::MalformedEncoding);
        }
        prev = Some(this);
        out.push((label, profile));
    }
    Ok(out)
}

impl Cbe for KeyTransportReport {
    /// `KeyTransportReport v1` (SEAM-15 §3.19 table, fields 0-15).
    fn encode(&self, w: &mut Writer) {
        let p = &self.parts;
        // The struct code is a registered SEAM-15 code, so StructCode::new cannot fail; written directly otherwise.
        w.u16(KEY_TRANSPORT_REPORT_STRUCT_CODE);
        w.u16(KEY_TRANSPORT_REPORT_SCHEMA_VERSION);
        p.authority.encode(w);
        p.profile.encode(w);
        w.u16(p.transport.code());
        w.u16(p.tls_version);
        w.u16(p.cipher_suite);
        w.u16(p.kx_group);
        w.u16(p.kx_class.code());
        w.u16(p.server_auth_alg);
        w.u16(p.client_auth_alg);
        w.u16(p.auth_class.code());
        w.bool(p.resumed);
        w.bool(p.fresh_kx_on_resumption);
        p.custody.encode(w);
        // `new` refused more than u32::MAX hops and holds them sorted and distinct, so this is a valid DM-CBE set.
        w.u32(u32::try_from(p.downstream_hops.len()).unwrap_or(u32::MAX));
        for h in &p.downstream_hops {
            h.encode(w);
        }
        w.bool(p.development_boundary);
    }

    /// As [`KeyTransportReport::decode_from`], with the refusal folded into a [`DomainError`]: `UnsupportedSchema`
    /// for an unknown schema version, the encoding error itself, and `MalformedEncoding` for an unknown variant code
    /// or a refused report. Use `decode_from` where the rule name matters.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::decode_from(r).map_err(|e| match e {
            TransportReportDecodeError::Encoding(d) => d,
            TransportReportDecodeError::UnknownSchemaVersion(_) => DomainError::UnsupportedSchema,
            _ => DomainError::MalformedEncoding,
        })
    }
}
