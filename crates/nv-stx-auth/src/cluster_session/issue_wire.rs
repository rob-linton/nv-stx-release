//! The bodies of the host-internal dispatch operations `internal.auz.account_lookup` and `internal.auz.session_issue`
//! (`schemas/rpc/auz/session-issue.v1.proto`; S1.18 cluster session issuer): their hand-written prost mirror, shared by
//! nv-stx-storage's Authorization role (decode the request, encode the result) and the agent's `agent.mgmt.cluster`
//! login (the reverse).
//!
//! - **Lookup.** The request names the cluster's product realm and the canonical login
//!   (`crate::local::canonical_login`). The result is `FOUND` with the LocalCredential `0x25` row's fields and the
//!   principal's facts from its Principal `0x04` row, or `NOT_FOUND`: one encoding for every miss (no realm, a disabled
//!   realm, no login row, a row fault, a home or principal or realm that does not bind), byte for byte the same.
//! - **Issue.** The request is either a real issue (the verified credential at its generation, the principal's home
//!   from the lookup, the SHA-256 of the access token the agent minted) or a probe (`probe = true`, every other field
//!   empty) that storage refuses without writing (nv-stx7's ruling Q4 (a)). The result is `ISSUED` (the session ID
//!   storage minted and the deadlines it set from its qualified time; `replayed` when the token hash already named this
//!   principal's session) or `REFUSED`, one encoding for every refusal.
//!
//! - **Revoke** (S4.21 cluster logout, `internal.auz.session_revoke`). The request is the presented access token's
//!   SHA-256 and the agent's verified session ID, in the canonical encoding and nothing else (an unknown field, a token
//!   included, is refused). The result is `REVOKED`, `ALREADY_REVOKED` or `REFUSED`, the outcome alone.
//!
//! Secrets: the lookup answer carries the PHC verifier from storage to the agent and nowhere else. Neither result's
//! `Debug` prints it, the token hash, or the login name ([`AccountLookupResult`], [`AccountLookupRequest`],
//! [`SessionIssueRequest`]); the decoded [`FoundAccount`] holds the verifier in a zeroized string. Nothing here logs.

use core::fmt;

use prost::Message as _;
use zeroize::Zeroizing;

use super::wire::TOKEN_HASH_LEN;

/// `AccountLookupOutcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AccountLookupOutcome {
    Unspecified = 0,
    Found = 1,
    NotFound = 2,
}

/// `AccountLookupRequest`: the product realm and the canonical login. The login is never printed.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct AccountLookupRequest {
    /// 16 B RealmId.
    #[prost(bytes = "vec", tag = "1")]
    pub realm_id: Vec<u8>,
    /// The canonical login name's bytes.
    #[prost(string, tag = "2")]
    pub login: String,
}

impl fmt::Debug for AccountLookupRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-41: a login name never reaches a log (nv-stx5's ruling Q1)
        f.debug_struct("AccountLookupRequest")
            .field("login_len", &self.login.len())
            .finish_non_exhaustive()
    }
}

/// `AccountLookupResult`. `FOUND` carries every field; `NOT_FOUND` carries the outcome alone.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct AccountLookupResult {
    #[prost(enumeration = "AccountLookupOutcome", tag = "1")]
    pub outcome: i32,
    /// 16 B CredentialId (the `0x25` row's).
    #[prost(bytes = "vec", tag = "2")]
    pub credential_id: Vec<u8>,
    /// 16 B PrincipalId.
    #[prost(bytes = "vec", tag = "3")]
    pub principal_id: Vec<u8>,
    /// 16 B RealmId.
    #[prost(bytes = "vec", tag = "4")]
    pub realm_id: Vec<u8>,
    /// The Argon2id PHC verifier, 1..=128 bytes. Never printed.
    #[prost(string, tag = "5")]
    pub verifier: String,
    /// CredentialGeneration, >= 1.
    #[prost(uint64, tag = "6")]
    pub generation: u64,
    #[prost(bool, tag = "7")]
    pub must_change: bool,
    /// The credential's state: 1 Active, 2 Disabled, 3 Revoked.
    #[prost(uint32, tag = "8")]
    pub state: u32,
    /// The principal's SEAM-02 `PrincipalKind` code 1..=6.
    #[prost(uint32, tag = "9")]
    pub principal_kind: u32,
    /// The principal's home: empty = System, else a 16 B TenantId.
    #[prost(bytes = "vec", tag = "10")]
    pub home_tenant_id: Vec<u8>,
    /// The principal's state: 1 Active, 2 Suspended, 3 Deleted.
    #[prost(uint32, tag = "11")]
    pub principal_state: u32,
    /// The principal's state generation, >= 1.
    #[prost(uint64, tag = "12")]
    pub principal_state_generation: u64,
}

impl fmt::Debug for AccountLookupResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: a verifier never appears in logs, traces or diagnostics (#2308 review L1: prost's derived
        // Debug prints every field)
        f.debug_struct("AccountLookupResult")
            .field("outcome", &self.outcome)
            .field("generation", &self.generation)
            .field("state", &self.state)
            .field("principal_state", &self.principal_state)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: it carries a password verifier, which has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for AccountLookupResult {}

/// `SessionIssueOutcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SessionIssueOutcome {
    Unspecified = 0,
    Issued = 1,
    Refused = 2,
}

/// `SessionIssueRequest`. A probe sets `probe` and nothing else. The token hash is never printed.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct SessionIssueRequest {
    #[prost(bool, tag = "1")]
    pub probe: bool,
    /// 16 B RealmId.
    #[prost(bytes = "vec", tag = "2")]
    pub realm_id: Vec<u8>,
    /// 16 B PrincipalId.
    #[prost(bytes = "vec", tag = "3")]
    pub principal_id: Vec<u8>,
    /// 16 B CredentialId.
    #[prost(bytes = "vec", tag = "4")]
    pub credential_id: Vec<u8>,
    /// The credential generation the agent verified, >= 1.
    #[prost(uint64, tag = "5")]
    pub credential_generation: u64,
    /// The principal's home as the lookup answered it: empty = System, else a 16 B TenantId.
    #[prost(bytes = "vec", tag = "6")]
    pub home_tenant_id: Vec<u8>,
    /// SHA-256 of the access token the agent minted, 32 B.
    #[prost(bytes = "vec", tag = "7")]
    pub token_hash: Vec<u8>,
}

impl fmt::Debug for SessionIssueRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: the token hash is a credential (the 0x29 index key)
        f.debug_struct("SessionIssueRequest")
            .field("probe", &self.probe)
            .field("credential_generation", &self.credential_generation)
            .finish_non_exhaustive()
    }
}

/// `SessionIssueResult`. `ISSUED` carries every field; `REFUSED` the outcome alone.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SessionIssueResult {
    #[prost(enumeration = "SessionIssueOutcome", tag = "1")]
    pub outcome: i32,
    /// 16 B CredentialId: the session ID storage minted (or, replayed, the one it minted first).
    #[prost(bytes = "vec", tag = "2")]
    pub session_id: Vec<u8>,
    /// The Principal `0x04` row's state generation the session binds, >= 1.
    #[prost(uint64, tag = "3")]
    pub principal_state_generation: u64,
    /// Unix ms (storage's qualified time), > 0.
    #[prost(uint64, tag = "4")]
    pub auth_time_ms: u64,
    #[prost(uint64, tag = "5")]
    pub access_expires_at_ms: u64,
    #[prost(uint64, tag = "6")]
    pub idle_expires_at_ms: u64,
    #[prost(uint64, tag = "7")]
    pub absolute_expires_at_ms: u64,
    /// 16 B ClusterId: the session's authority and audience.
    #[prost(bytes = "vec", tag = "8")]
    pub cluster_id: Vec<u8>,
    /// The token hash already named this session: nothing was minted or written now.
    #[prost(bool, tag = "9")]
    pub replayed: bool,
}

/// What a `FOUND` lookup decodes to. The verifier is held in a zeroized string and never printed.
pub struct FoundAccount {
    pub credential_id: [u8; 16],
    pub principal_id: [u8; 16],
    pub realm_id: [u8; 16],
    pub verifier: Zeroizing<String>,
    pub generation: u64,
    pub must_change: bool,
    /// 1 Active, 2 Disabled, 3 Revoked.
    pub state: u32,
    pub principal_kind: u32,
    /// `None`: the System home.
    pub home: Option<[u8; 16]>,
    /// 1 Active, 2 Suspended, 3 Deleted.
    pub principal_state: u32,
    pub principal_state_generation: u64,
}

impl fmt::Debug for FoundAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the verifier
        f.debug_struct("FoundAccount")
            .field("generation", &self.generation)
            .field("state", &self.state)
            .field("principal_state", &self.principal_state)
            .finish_non_exhaustive()
    }
}

/// What a `ISSUED` issue decodes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuedSession {
    pub session_id: [u8; 16],
    pub principal_state_generation: u64,
    pub auth_time_ms: u64,
    pub access_expires_at_ms: u64,
    pub idle_expires_at_ms: u64,
    pub absolute_expires_at_ms: u64,
    pub cluster_id: [u8; 16],
    pub replayed: bool,
}

/// A body the decoder refused; its caller answers it as an unreadable store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MalformedBody;

impl fmt::Display for MalformedBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed internal.auz account lookup or session issue body")
    }
}

impl std::error::Error for MalformedBody {}

fn id16(b: &[u8]) -> Result<[u8; 16], MalformedBody> {
    match <[u8; 16]>::try_from(b) {
        Ok(a) if a != [0; 16] => Ok(a),
        _ => Err(MalformedBody),
    }
}

fn home_of(b: &[u8]) -> Result<Option<[u8; 16]>, MalformedBody> {
    if b.is_empty() {
        Ok(None)
    } else {
        id16(b).map(Some)
    }
}

/// The `NOT_FOUND` lookup body: the outcome alone, the same bytes for every miss.
#[must_use]
pub fn encode_lookup_not_found() -> Vec<u8> {
    AccountLookupResult {
        outcome: AccountLookupOutcome::NotFound as i32,
        ..AccountLookupResult::default()
    }
    .encode_to_vec()
}

/// The `FOUND` lookup body of `a` (storage's side). The verifier's plain copy in the message is wiped once encoded; the
/// returned bytes carry it to the agent only.
#[must_use]
pub fn encode_lookup_found(a: &FoundAccount) -> Vec<u8> {
    use zeroize::Zeroize as _;
    let mut r = AccountLookupResult {
        outcome: AccountLookupOutcome::Found as i32,
        credential_id: a.credential_id.to_vec(),
        principal_id: a.principal_id.to_vec(),
        realm_id: a.realm_id.to_vec(),
        verifier: a.verifier.as_str().to_owned(),
        generation: a.generation,
        must_change: a.must_change,
        state: a.state,
        principal_kind: a.principal_kind,
        home_tenant_id: a.home.map_or_else(Vec::new, |h| h.to_vec()),
        principal_state: a.principal_state,
        principal_state_generation: a.principal_state_generation,
    };
    let out = r.encode_to_vec();
    r.verifier.zeroize();
    out
}

/// The lookup request of `login` (its canonical form) in `realm` (the agent's side).
#[must_use]
pub fn encode_lookup_request(realm: &[u8; 16], login: &str) -> Vec<u8> {
    AccountLookupRequest {
        realm_id: realm.to_vec(),
        login: login.to_owned(),
    }
    .encode_to_vec()
}

/// The real issue request of `i` (the agent's side).
#[must_use]
pub fn encode_issue_request(i: &IssueInput) -> Vec<u8> {
    SessionIssueRequest {
        probe: false,
        realm_id: i.realm_id.to_vec(),
        principal_id: i.principal_id.to_vec(),
        credential_id: i.credential_id.to_vec(),
        credential_generation: i.credential_generation,
        home_tenant_id: i.home.map_or_else(Vec::new, |h| h.to_vec()),
        token_hash: i.token_hash.to_vec(),
    }
    .encode_to_vec()
}

/// Decodes a lookup result: `Ok(None)` for `NOT_FOUND`, `Ok(Some(_))` for a whole `FOUND`.
///
/// # Errors
/// [`MalformedBody`] for anything else: an unset outcome, a `NOT_FOUND` carrying any field, a `FOUND` field outside
/// its rule.
pub fn decode_lookup(body: &[u8]) -> Result<Option<FoundAccount>, MalformedBody> {
    let mut r = AccountLookupResult::decode(body).map_err(|_| MalformedBody)?;
    match AccountLookupOutcome::try_from(r.outcome) {
        Ok(AccountLookupOutcome::NotFound) => {
            let bare = AccountLookupResult {
                outcome: r.outcome,
                ..AccountLookupResult::default()
            };
            if r == bare {
                Ok(None)
            } else {
                Err(MalformedBody)
            }
        }
        Ok(AccountLookupOutcome::Found) => {
            let verifier = Zeroizing::new(core::mem::take(&mut r.verifier));
            if verifier.is_empty()
                || verifier.len() > 128
                || r.generation == 0
                || !(1..=3).contains(&r.state)
                || !(1..=6).contains(&r.principal_kind)
                || !(1..=3).contains(&r.principal_state)
                || r.principal_state_generation == 0
            {
                return Err(MalformedBody);
            }
            Ok(Some(FoundAccount {
                credential_id: id16(&r.credential_id)?,
                principal_id: id16(&r.principal_id)?,
                realm_id: id16(&r.realm_id)?,
                verifier,
                generation: r.generation,
                must_change: r.must_change,
                state: r.state,
                principal_kind: r.principal_kind,
                home: home_of(&r.home_tenant_id)?,
                principal_state: r.principal_state,
                principal_state_generation: r.principal_state_generation,
            }))
        }
        _ => Err(MalformedBody),
    }
}

/// The `REFUSED` issue body: the outcome alone, the same bytes for every refusal (a probe's included).
#[must_use]
pub fn encode_issue_refused() -> Vec<u8> {
    SessionIssueResult {
        outcome: SessionIssueOutcome::Refused as i32,
        ..SessionIssueResult::default()
    }
    .encode_to_vec()
}

/// The `ISSUED` issue body of `s`.
#[must_use]
pub fn encode_issued(s: &IssuedSession) -> Vec<u8> {
    SessionIssueResult {
        outcome: SessionIssueOutcome::Issued as i32,
        session_id: s.session_id.to_vec(),
        principal_state_generation: s.principal_state_generation,
        auth_time_ms: s.auth_time_ms,
        access_expires_at_ms: s.access_expires_at_ms,
        idle_expires_at_ms: s.idle_expires_at_ms,
        absolute_expires_at_ms: s.absolute_expires_at_ms,
        cluster_id: s.cluster_id.to_vec(),
        replayed: s.replayed,
    }
    .encode_to_vec()
}

/// Decodes an issue result: `Ok(None)` for `REFUSED`, `Ok(Some(_))` for a whole `ISSUED`.
///
/// # Errors
/// [`MalformedBody`] for anything else: an unset outcome, a `REFUSED` carrying any field, an `ISSUED` whose ids are
/// not 16 non-zero bytes or whose deadlines are out of order.
pub fn decode_issue(body: &[u8]) -> Result<Option<IssuedSession>, MalformedBody> {
    let r = SessionIssueResult::decode(body).map_err(|_| MalformedBody)?;
    match SessionIssueOutcome::try_from(r.outcome) {
        Ok(SessionIssueOutcome::Refused) => {
            let bare = SessionIssueResult {
                outcome: r.outcome,
                ..SessionIssueResult::default()
            };
            if r == bare {
                Ok(None)
            } else {
                Err(MalformedBody)
            }
        }
        Ok(SessionIssueOutcome::Issued) => {
            if r.principal_state_generation == 0
                || r.auth_time_ms == 0
                || r.access_expires_at_ms <= r.auth_time_ms
                || r.idle_expires_at_ms > r.absolute_expires_at_ms
                || r.access_expires_at_ms > r.absolute_expires_at_ms
            {
                return Err(MalformedBody);
            }
            Ok(Some(IssuedSession {
                session_id: id16(&r.session_id)?,
                principal_state_generation: r.principal_state_generation,
                auth_time_ms: r.auth_time_ms,
                access_expires_at_ms: r.access_expires_at_ms,
                idle_expires_at_ms: r.idle_expires_at_ms,
                absolute_expires_at_ms: r.absolute_expires_at_ms,
                cluster_id: id16(&r.cluster_id)?,
                replayed: r.replayed,
            }))
        }
        _ => Err(MalformedBody),
    }
}

/// What a decoded issue request asks for.
pub enum IssueAsk {
    /// A probe: refuse without writing.
    Probe,
    /// A real issue.
    Issue(IssueInput),
}

/// A real issue's input, every field checked.
pub struct IssueInput {
    pub realm_id: [u8; 16],
    pub principal_id: [u8; 16],
    pub credential_id: [u8; 16],
    pub credential_generation: u64,
    pub home: Option<[u8; 16]>,
    pub token_hash: [u8; TOKEN_HASH_LEN],
}

impl fmt::Debug for IssueInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the token hash
        f.debug_struct("IssueInput")
            .field("credential_generation", &self.credential_generation)
            .finish_non_exhaustive()
    }
}

/// Decodes an issue request (storage's side).
///
/// # Errors
/// [`MalformedBody`]: not the message, a probe carrying any other field, or a real issue with a field outside its rule.
pub fn decode_issue_request(body: &[u8]) -> Result<IssueAsk, MalformedBody> {
    let r = SessionIssueRequest::decode(body).map_err(|_| MalformedBody)?;
    if r.probe {
        let bare = SessionIssueRequest {
            probe: true,
            ..SessionIssueRequest::default()
        };
        return if r == bare {
            Ok(IssueAsk::Probe)
        } else {
            Err(MalformedBody)
        };
    }
    if r.credential_generation == 0 {
        return Err(MalformedBody);
    }
    Ok(IssueAsk::Issue(IssueInput {
        realm_id: id16(&r.realm_id)?,
        principal_id: id16(&r.principal_id)?,
        credential_id: id16(&r.credential_id)?,
        credential_generation: r.credential_generation,
        home: home_of(&r.home_tenant_id)?,
        token_hash: <[u8; TOKEN_HASH_LEN]>::try_from(r.token_hash.as_slice())
            .map_err(|_| MalformedBody)?,
    }))
}

/// The probe request: `probe` and nothing else.
#[must_use]
pub fn encode_probe() -> Vec<u8> {
    SessionIssueRequest {
        probe: true,
        ..SessionIssueRequest::default()
    }
    .encode_to_vec()
}

/// Decodes a lookup request (storage's side): the realm and the login bytes.
///
/// # Errors
/// [`MalformedBody`]: not the message, a realm that is not 16 non-zero bytes, an empty or over-long login.
pub fn decode_lookup_request(body: &[u8]) -> Result<([u8; 16], String), MalformedBody> {
    let r = AccountLookupRequest::decode(body).map_err(|_| MalformedBody)?;
    // the node realm's grammar bounds a login to 64 bytes; the canonical form is checked again by the key encoder
    if r.login.is_empty() || r.login.len() > 64 {
        return Err(MalformedBody);
    }
    Ok((id16(&r.realm_id)?, r.login))
}

/// `RealmConfirmResult`: the answer to `internal.auz.realm_confirm` (S1.18 wiring), the product realm storage confirmed
/// from its own bootstrap statement and the cluster of storage's verified catalog. Its request body is empty. Neither
/// ID is a secret.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RealmConfirmResult {
    /// 16 B RealmId, `bootstrap_realm_id` of storage's verified statement, its `0x03` row present and Active.
    #[prost(bytes = "vec", tag = "1")]
    pub realm_id: Vec<u8>,
    /// 16 B ClusterId, storage's verified catalog's.
    #[prost(bytes = "vec", tag = "2")]
    pub cluster_id: Vec<u8>,
}

/// The confirmed realm's body (storage's side).
#[must_use]
pub fn encode_realm_confirmed(realm: &[u8; 16], cluster: &[u8; 16]) -> Vec<u8> {
    RealmConfirmResult {
        realm_id: realm.to_vec(),
        cluster_id: cluster.to_vec(),
    }
    .encode_to_vec()
}

/// Decodes a confirmed realm's body (the agent's side): `(realm, cluster)`.
///
/// # Errors
/// [`MalformedBody`]: not the message in its canonical encoding (an unknown field included), or an ID that is not 16
/// non-zero bytes.
pub fn decode_realm_confirmed(body: &[u8]) -> Result<([u8; 16], [u8; 16]), MalformedBody> {
    let r = RealmConfirmResult::decode(body).map_err(|_| MalformedBody)?;
    if r.encode_to_vec() != body {
        return Err(MalformedBody);
    }
    Ok((id16(&r.realm_id)?, id16(&r.cluster_id)?))
}

/// `SessionRevokeOutcome` (S4.21 cluster logout).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SessionRevokeOutcome {
    Unspecified = 0,
    Revoked = 1,
    AlreadyRevoked = 2,
    Refused = 3,
}

/// `SessionRevokeRequest` (S4.21 cluster logout): the presented access token's hash and the agent's verified session,
/// nothing else. Its `Debug` prints neither.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct SessionRevokeRequest {
    /// 32 B: SHA-256 of the presented access token, never the token.
    #[prost(bytes = "vec", tag = "1")]
    pub token_hash: Vec<u8>,
    /// 16 B non-zero: the session the agent's verify resolved for that token.
    #[prost(bytes = "vec", tag = "2")]
    pub session_id: Vec<u8>,
}

impl fmt::Debug for SessionRevokeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: the token hash is a credential (the 0x29 index key)
        f.debug_struct("SessionRevokeRequest")
            .finish_non_exhaustive()
    }
}

/// `SessionRevokeResult`: the outcome alone.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SessionRevokeResult {
    #[prost(enumeration = "SessionRevokeOutcome", tag = "1")]
    pub outcome: i32,
}

/// A decoded revoke request (storage's side), every field checked. Its `Debug` prints neither field.
pub struct RevokeAsk {
    pub token_hash: [u8; TOKEN_HASH_LEN],
    pub session_id: [u8; 16],
}

impl fmt::Debug for RevokeAsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the token hash
        f.debug_struct("RevokeAsk").finish_non_exhaustive()
    }
}

/// What a revoke answered (the agent's side).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoked {
    /// This request's revocation committed.
    Revoked,
    /// The session was already revoked by a logout: nothing written.
    AlreadyRevoked,
    /// Refused, nothing written.
    Refused,
}

/// The revoke request of `token_hash` and `session_id` (the agent's side).
#[must_use]
pub fn encode_revoke_request(token_hash: &[u8; TOKEN_HASH_LEN], session_id: &[u8; 16]) -> Vec<u8> {
    SessionRevokeRequest {
        token_hash: token_hash.to_vec(),
        session_id: session_id.to_vec(),
    }
    .encode_to_vec()
}

/// Decodes a revoke request (storage's side).
///
/// # Errors
/// [`MalformedBody`]: not the message in its canonical encoding (an unknown field, such as a token, a repeated or
/// out-of-order field included), a hash that is not 32 bytes, or a session ID that is not 16 non-zero bytes.
pub fn decode_revoke_request(body: &[u8]) -> Result<RevokeAsk, MalformedBody> {
    let r = SessionRevokeRequest::decode(body).map_err(|_| MalformedBody)?;
    // SEAM-14 INV-AUZ-42: (nv-stx5's condition 5) the hash and the session only: an unknown field (a token, any other)
    // is refused, never skipped, by requiring the canonical bytes
    if r.encode_to_vec() != body {
        return Err(MalformedBody);
    }
    Ok(RevokeAsk {
        token_hash: <[u8; TOKEN_HASH_LEN]>::try_from(r.token_hash.as_slice())
            .map_err(|_| MalformedBody)?,
        session_id: id16(&r.session_id)?,
    })
}

/// The revoke result body of `outcome` (storage's side).
#[must_use]
pub fn encode_revoke_result(outcome: Revoked) -> Vec<u8> {
    let o = match outcome {
        Revoked::Revoked => SessionRevokeOutcome::Revoked,
        Revoked::AlreadyRevoked => SessionRevokeOutcome::AlreadyRevoked,
        Revoked::Refused => SessionRevokeOutcome::Refused,
    };
    SessionRevokeResult { outcome: o as i32 }.encode_to_vec()
}

/// Decodes a revoke result (the agent's side).
///
/// # Errors
/// [`MalformedBody`]: not the message in its canonical encoding, or an unset or unknown outcome.
pub fn decode_revoke_result(body: &[u8]) -> Result<Revoked, MalformedBody> {
    let r = SessionRevokeResult::decode(body).map_err(|_| MalformedBody)?;
    if r.encode_to_vec() != body {
        return Err(MalformedBody);
    }
    match SessionRevokeOutcome::try_from(r.outcome) {
        Ok(SessionRevokeOutcome::Revoked) => Ok(Revoked::Revoked),
        Ok(SessionRevokeOutcome::AlreadyRevoked) => Ok(Revoked::AlreadyRevoked),
        Ok(SessionRevokeOutcome::Refused) => Ok(Revoked::Refused),
        _ => Err(MalformedBody),
    }
}

/// (S4.10 P2 (c)) The longest verifier a redeem request carries (the policy ceiling's PHC string is 99 bytes).
const MAX_REDEEM_VERIFIER: usize = 128;

/// (S4.10 P2 (c)) One `internal.auz.credential_reset_redeem` request as storage reads it: the presented token's locator
/// (it names the row, it grants nothing), the SHA-256 of its secret half and the new Argon2id verifier the agent
/// computed. Never the token text or the password.
pub struct RedeemAsk {
    /// The token's locator.
    pub locator: crate::token::ResetLocator,
    /// SHA-256 of the token's secret half (compared by CP-019 in constant time).
    pub token_hash: crate::token::TokenHash,
    /// The new verifier (PHC text; printed by nothing).
    pub verifier: crate::local::PhcString,
}

impl fmt::Debug for RedeemAsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the hash or the verifier
        f.debug_struct("RedeemAsk").finish_non_exhaustive()
    }
}

/// (S4.10 P2 (c)) The redeem request body (the agent's side): tenant ‖ principal ‖ credential ‖ the 32-byte hash ‖ the
/// verifier's text.
#[must_use]
pub fn encode_redeem_request(
    locator: &crate::token::ResetLocator,
    token_hash: &crate::token::TokenHash,
    verifier: &crate::local::PhcString,
) -> Vec<u8> {
    [
        locator.tenant.as_slice(),
        &locator.principal,
        &locator.credential,
        token_hash.as_bytes(),
        verifier.as_str().as_bytes(),
    ]
    .concat()
}

/// (S4.10 P2 (c)) Decodes a redeem request (storage's side).
///
/// # Errors
/// [`MalformedBody`]: an ID that is not 16 non-zero bytes, or a verifier that is empty, longer than 128 bytes or not
/// UTF-8.
pub fn decode_redeem_request(body: &[u8]) -> Result<RedeemAsk, MalformedBody> {
    let (ids, rest) = body.split_at_checked(48).ok_or(MalformedBody)?;
    let (hash, verifier) = rest.split_at_checked(TOKEN_HASH_LEN).ok_or(MalformedBody)?;
    if verifier.is_empty() || verifier.len() > MAX_REDEEM_VERIFIER {
        return Err(MalformedBody);
    }
    let verifier = core::str::from_utf8(verifier).map_err(|_| MalformedBody)?;
    let id = |r: core::ops::Range<usize>| id16(ids.get(r).ok_or(MalformedBody)?);
    Ok(RedeemAsk {
        locator: crate::token::ResetLocator {
            tenant: id(0..16)?,
            principal: id(16..32)?,
            credential: id(32..48)?,
        },
        token_hash: crate::token::TokenHash::from_bytes(
            <[u8; TOKEN_HASH_LEN]>::try_from(hash).map_err(|_| MalformedBody)?,
        ),
        verifier: crate::local::PhcString::from_stored(verifier.to_owned()),
    })
}

/// (S4.10 P2 (c)) The redeem result body (storage's side): `[1] ‖ u64 generation` redeemed, `[0]` refused (one answer
/// for every cause: unknown, expired, used, superseded, another principal's, a wrong secret).
#[must_use]
pub fn encode_redeem_result(generation: Option<u64>) -> Vec<u8> {
    generation.map_or_else(|| vec![0], |g| [&[1u8][..], &g.to_be_bytes()].concat())
}

/// (S4.10 P2 (c)) Decodes a redeem result (the agent's side): the credential's new generation, `None` refused.
///
/// # Errors
/// [`MalformedBody`]: any other body, or a generation of 0.
pub fn decode_redeem_result(body: &[u8]) -> Result<Option<u64>, MalformedBody> {
    match body.split_first() {
        Some((0, [])) => Ok(None),
        Some((1, g)) => <[u8; 8]>::try_from(g)
            .map(u64::from_be_bytes)
            .ok()
            .filter(|g| *g != 0)
            .map(Some)
            .ok_or(MalformedBody),
        _ => Err(MalformedBody),
    }
}

#[cfg(test)]
#[path = "issue_wire_tests.rs"]
mod tests;
