//! One `nvkms/1` client session to the colocated development KMS on `kms.local` (SEAM-15 §3.12-§3.13; WP-D3-15
//! slice 1). Blocking, one request at a time:
//!
//! 1. connect the Unix stream socket (SEAM-12 `kms.local` 0x0032; the path is the caller's, normally
//!    `/run/nv-stx/kms/local.sock`, SEAM-19 §3.9);
//! 2. the `kms-mtls-v1` handshake with `nv_stx_identity::tls::kms_client_config_pinned_uri` (TLS 1.3 only, exactly
//!    `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384`, no early data, no resumption; the KMS authenticated by its
//!    pinned root and its one `role/kms` identity URI), then `verify_negotiated` against `TlsProfile::KmsMtlsV1`
//!    before any frame is sent;
//! 3. `HELLO` → `HELLO_ACK`: the server's own transport report must meet `hybrid-kms@1`;
//! 4. each [`KmsSession::acquire`]: one `REQUEST` `AcquireLease` → `RESPONSE` with a `LeaseGrant`, checked against the
//!    request, the session's recipient and the highest authority stamp seen, and returned as a [`Lease`] whose
//!    deadline is anchored at the request's first send ([`crate::lease`]).
//!
//! The client role filter ([`crate::filter`], SEAM-15 §3.4 "the client filters by its compiled role as defence in
//! depth") runs on this path: [`KmsSession::connect`] builds it from `HelloParams::role` and `lb_ingress` and checks
//! the `HELLO` purposes before the socket is opened; [`KmsSession::acquire`] checks the request's purpose and
//! operations before anything else, and a refused request writes no frame.
//!
//! 5. (WP-M0-20 task 4c slice 2a) [`KmsSession::issue_dek_batch`] and [`KmsSession::unwrap_deks`]: pool-mode DEKs
//!    (SEAM-15 §3.6 mode 2), landed in the caller's [`DekArena`] ([`crate::pool`]).
//! 6. (S4.12b C2b-1) [`KmsSession::acquire_working_key`]: a mode-1 (`leased-working-key`) lease and its working key,
//!    landed in a locked slot of the purpose's length ([`crate::secret::WorkingKey`]); [`KmsSession::acquire`] refuses
//!    mode 1 before any frame.
//! 7. (S4.3) [`KmsSession::rewrap_envelopes`]: same-profile rewrap of record envelopes to a later key version inside
//!    the KMS; the answer carries new WRAPPED_DEK values only, never a DEK, so it is never read as a secret frame.
//!
//! Frames go through `nv_stx_kms_proto::frame` (header checked before the body is read). A `SECRET_BODY` frame is
//! refused before its body is read except as the answer to `IssueDekBatch`, `UnwrapDeks` or a mode-1 `AcquireLease`,
//! whose body is read into a locked buffer and whose keys are copied into slots taken before the request was sent
//! (SEAM-15 INV-KEY-12). Any failure past the filter
//! and the local checks leaves the session unusable; the caller opens a new one.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::{
    NegotiatedSecurity, TlsConfigError, TlsProfile, TlsProfileError, kms_client_config_pinned_uri,
    kms_client_config_pinned_uri_signed, verify_negotiated,
};
use nv_stx_kms_proto::envelope::KeyContext;
use nv_stx_kms_proto::frame::{
    ALPN, DEFAULT_MAX_BODY, Flags, FrameError, FrameHeader, HEADER_LEN, decode_body, encode_frame,
};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyVersion};
use nv_stx_kms_proto::lease_types::{AuthorityStamp, KeySelector, TransportMismatch};
use nv_stx_kms_proto::messages::{
    self as wire, Message, Method, ProtocolVersion, TRACE_CONTEXT_LEN, working_key_len,
};
use nv_stx_kms_proto::registry::{
    KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode, TransportProfile,
};
use nv_stx_locks::MonotonicClock;
use nv_stx_types::id::{BucketEncryptionProfileId, InstanceId, KeyAuthorityId, NodeId};
use nv_stx_types::profile::{KeyAuthorityRef, ProfileRef as DmProfileRef};
use nv_stx_types::scope::NamespaceScope;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{ClientConnection, StreamOwned};

use crate::KeyError;
use crate::filter::{ClientRoleFilter, FilterError, LbKeyPath};
use crate::lease::{GrantFacts, Lease, LeaseRequest, MonoInstant};
use crate::pool::{DekBatch, RewrapRequest, Rewrapped, UnwrapRequest, Unwrapped};
use crate::secret::{Dek, DekArena, SecretArena, WorkingKey, land_working_key, working_key_slot};

/// The name the colocated client dials (SEAM-12 `kms.local`). Never the KMS's identity: the pinned-URI verifier
/// ignores it.
pub const KMS_LOCAL_SERVER_NAME: &str = "kms.local";

/// The transport profile every session of this client requires.
const REQUIRED_PROFILE: TransportProfile = TransportProfile::HybridKms1;

/// How to reach and authenticate the colocated KMS, and authenticate to it.
pub struct LocalKmsConfig {
    /// The `kms.local` socket path.
    pub socket: PathBuf,
    /// The one trust anchor the KMS chain must end at.
    pub pinned_root: CertificateDer<'static>,
    /// The KMS identity URI, `nvstx://<domain>/<cluster>/node/<node>/role/kms`.
    pub expected_kms_uri: String,
    /// This service's certificate chain, leaf first.
    pub chain: Vec<CertificateDer<'static>>,
    /// This service's private key, or the signer holding it.
    pub key: ClientKey,
    /// Bound on the handshake and on every later read and write.
    pub io_timeout: Duration,
    /// `Request.deadline_ms` of each call (non-zero).
    pub call_deadline_ms: u32,
}

/// The private key of the client chain's leaf.
pub enum ClientKey {
    /// A PKCS#8 key the caller holds (tests and tools).
    Der(PrivateKeyDer<'static>),
    /// A signer that holds the key, such as `nv_stx_identity::tls::mgmt::KeyStoreTlsKey` over the service's role key
    /// store: every handshake signature is the store's and the private key never leaves it (SEAM-13 INV-ID-14).
    Signer(Arc<dyn SigningKey>),
}

impl From<PrivateKeyDer<'static>> for ClientKey {
    fn from(key: PrivateKeyDer<'static>) -> Self {
        Self::Der(key)
    }
}

impl core::fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // the kind only: nothing here prints key bytes
        f.write_str(match self {
            Self::Der(_) => "ClientKey::Der(..)",
            Self::Signer(_) => "ClientKey::Signer(..)",
        })
    }
}

/// What the client declares in `HELLO` (SEAM-15 §3.12.4). The codec checks every field when the frame is encoded.
#[derive(Debug, Clone)]
pub struct HelloParams {
    /// The session's one namespace scope; every request repeats it.
    pub scope: NamespaceScope,
    /// The key role.
    pub role: KmsClientRole,
    /// This node.
    pub node_id: NodeId,
    /// This service instance.
    pub instance_id: InstanceId,
    /// Its generation, non-zero.
    pub instance_generation: u64,
    /// The SEAM-13 signed admission result, 1..=4096 bytes.
    pub admission_result: Vec<u8>,
    /// `NODE_MODE_PRODUCTION` or `NODE_MODE_DEVELOPMENT`.
    pub node_mode: u32,
    /// 0 in production, non-zero in development.
    pub development_epoch: u64,
    /// SHA-256 of the running release (audit only).
    pub software_digest: [u8; 32],
    /// The purposes this session will use (role-filtered: each must be one `role` may request some operation of).
    pub purposes: Vec<KeyPurpose>,
    /// The last revocation sequence this client applied.
    pub last_revocation_seq: u64,
    /// The lb's configured ingress purposes (SEAM-15 §3.20; OD-KEY-04 (a): empty by default). Not sent: it feeds the
    /// client role filter ([`ClientRoleFilter`]) with `role`, and must be empty for every role but `Lb`.
    pub lb_ingress: Vec<KeyPurpose>,
}

/// Why a session or a call failed. Every variant leaves the session unusable, except a [`ClientError::Refused`] from
/// the client role filter (`error_code` and `retry` 0), which wrote nothing.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClientError {
    /// The `kms-mtls-v1` client configuration could not be built.
    Config(TlsConfigError),
    /// The role and ingress configuration is refused by [`ClientRoleFilter::new`] (for example an lb ingress purpose
    /// that is not one per §3.20): `connect` fails before the socket is opened.
    RoleConfig(FilterError),
    /// The socket failed or the stream ended.
    Io(io::Error),
    /// The TLS handshake failed; a refused KMS certificate is `InvalidCertificate`.
    Handshake(rustls::Error),
    /// The negotiated version, group or suite is not `kms-mtls-v1`'s (SEAM-15 INV-KEY-15).
    Downgrade(TlsProfileError),
    /// The KMS's own transport report does not meet `hybrid-kms@1`.
    Transport(TransportMismatch),
    /// A frame could not be encoded, or the KMS sent one the codec refuses.
    Frame(FrameError),
    /// The KMS sent key material on a call that carries none (`HELLO_ACK`, an `AcquireLease` answer): refused before
    /// the body is read (SEAM-15 INV-KEY-12).
    SecretBody,
    /// The KMS ended the session with `SESSION_ERROR` and this raw status.
    SessionClosed(u32),
    /// The KMS refused the request: its `KeyStatus` and the `ErrorStatus` code and retry class the client acts on. The
    /// client role filter refuses with the `KeyStatus` the KMS would answer (`DENIED_ROLE`, or `PROTOCOL_VIOLATION`
    /// for a malformed operation set), `error_code` and `retry` 0 (no `ErrorStatus`), before any byte is written.
    Refused {
        /// The `KeyStatus`.
        status: KeyStatus,
        /// The SEAM-20 `ErrorCode`.
        error_code: u32,
        /// The SEAM-20 `RetryClass` wire value.
        retry: u32,
    },
    /// The KMS answered with something other than the expected frame, or a grant that does not answer the request
    /// (the named field).
    Unexpected(&'static str),
    /// A key-path refusal (for example [`KeyError::StaleAuthority`]).
    Key(KeyError),
    /// The session already failed.
    Unusable,
}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        ClientError::Io(e)
    }
}

impl From<FrameError> for ClientError {
    fn from(e: FrameError) -> Self {
        ClientError::Frame(e)
    }
}

/// A request the role filter refused, as the refusal the KMS would answer; no `ErrorStatus` (code and retry 0).
fn filter_refusal(e: FilterError) -> ClientError {
    match e.status() {
        Some(status) => ClientError::Refused {
            status,
            error_code: 0,
            retry: 0,
        },
        None => ClientError::RoleConfig(e),
    }
}

/// Checks that `role` may request at least one operation of each `HELLO` purpose (§3.12.4: "role-filtered").
fn check_hello_purposes(
    filter: &ClientRoleFilter,
    purposes: &[KeyPurpose],
) -> Result<(), ClientError> {
    for &purpose in purposes {
        let supported = purpose.ops();
        let may_request_one = (0..u16::BITS)
            .filter_map(|bit| KeyOps::from_bits(1u16 << bit))
            .filter(|op| supported.contains(*op))
            .any(|op| filter.check(purpose, op).is_ok());
        if !may_request_one {
            return Err(filter_refusal(FilterError::DeniedRole {
                role: filter.role(),
                purpose,
                ops: supported,
            }));
        }
    }
    Ok(())
}

/// A handshake I/O error: the rustls error inside it when there is one.
fn handshake_error(e: io::Error) -> ClientError {
    match e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(tls) => ClientError::Handshake(tls.clone()),
        None => ClientError::Io(e),
    }
}

type Tls = StreamOwned<ClientConnection, UnixStream>;

/// One established `nvkms/1` session.
pub struct KmsSession {
    tls: Tls,
    negotiated: NegotiatedSecurity,
    hello: HelloParams,
    /// The compiled role and the lb's ingress purposes; every request passes it before a byte is written.
    filter: ClientRoleFilter,
    client_spki_sha256: [u8; 32],
    authority_id: Vec<u8>,
    /// The highest stamp seen (`HELLO_ACK`'s, then each grant's); `None` only before `HELLO_ACK`.
    highest_stamp: Option<AuthorityStamp>,
    /// (nv-stx7's SEAM-15 condition Q4 (a)) This session's `HELLO_ACK.custody_profile`, set only in `run_hello` once
    /// the ack's custody equalled its transport report's and the report met [`REQUIRED_PROFILE`]; `None` before then.
    custody: Option<DmProfileRef>,
    /// (nv-stx7's SEAM-15 condition Q4 (c)) The compiled [`REQUIRED_PROFILE`] as a SEAM-02 `ProfileRef`, set with
    /// `custody` once the server's report met it; `None` before then.
    transport: Option<DmProfileRef>,
    highest_revocation_seq: u64,
    max_body: u32,
    call_deadline_ms: u32,
    next_stream: u64,
    usable: bool,
}

impl KmsSession {
    /// Connects to the colocated KMS, completes and checks the handshake, and runs `HELLO`.
    ///
    /// # Errors
    /// [`ClientError`]: the configuration, the socket, the handshake (a KMS leaf that is not the pinned identity is
    /// [`ClientError::Handshake`] with `InvalidCertificate`, before any frame), the negotiated profile, or `HELLO`.
    /// Before the socket is opened: a role and ingress configuration the filter refuses
    /// ([`ClientError::RoleConfig`]; an lb with no ingress purpose is `RoleConfig(FilterError::LbWithoutIngress)`: its
    /// key path is `Absent` and it opens no session), and a `HELLO` purpose the role may request no operation of
    /// ([`ClientError::Refused`] with `DENIED_ROLE`).
    pub fn connect(cfg: &LocalKmsConfig, hello: HelloParams) -> Result<KmsSession, ClientError> {
        // SEAM-15 INV-KEY-09: the role filter is built before the socket is opened, so an lb configured with a purpose
        // it may never receive (object-record, fingerprint, ...) sends nothing; the KMS enforces the same table
        let filter = if hello.role == KmsClientRole::Lb {
            // SEAM-15 INV-KEY-09 OD-KEY-04: (a), §3.20 [ARCH]: an lb with no configured ingress purpose is
            // KeyProviderHandle::Absent and opens no KMS session at all
            match LbKeyPath::for_lb(&hello.lb_ingress).map_err(ClientError::RoleConfig)? {
                LbKeyPath::Absent(_) => {
                    return Err(ClientError::RoleConfig(FilterError::LbWithoutIngress));
                }
                LbKeyPath::Configured(filter) => filter,
            }
        } else {
            ClientRoleFilter::new(hello.role, &hello.lb_ingress).map_err(ClientError::RoleConfig)?
        };
        check_hello_purposes(&filter, &hello.purposes)?;
        let client_spki_sha256 = cfg
            .chain
            .first()
            .and_then(|leaf| leaf_spki_sha256(leaf.as_ref()))
            .ok_or(ClientError::Unexpected("client chain"))?;
        let mut tls_cfg = match &cfg.key {
            ClientKey::Der(key) => kms_client_config_pinned_uri(
                cfg.pinned_root.clone(),
                &cfg.expected_kms_uri,
                cfg.chain.clone(),
                key.clone_key(),
            ),
            ClientKey::Signer(signer) => kms_client_config_pinned_uri_signed(
                cfg.pinned_root.clone(),
                &cfg.expected_kms_uri,
                CertifiedKey::new(cfg.chain.clone(), Arc::clone(signer)),
            ),
        }
        .map_err(ClientError::Config)?;
        // SEAM-15 INV-KEY-16: no early data and no resumption, so every session is a fresh hybrid exchange
        if tls_cfg.enable_early_data {
            return Err(ClientError::Unexpected("early data enabled"));
        }
        tls_cfg.alpn_protocols = vec![ALPN.to_vec()];
        let sock = UnixStream::connect(&cfg.socket)?;
        sock.set_read_timeout(Some(cfg.io_timeout))?;
        sock.set_write_timeout(Some(cfg.io_timeout))?;
        let name = ServerName::try_from(KMS_LOCAL_SERVER_NAME)
            .map_err(|_| ClientError::Unexpected("server name"))?;
        let conn =
            ClientConnection::new(Arc::new(tls_cfg), name).map_err(ClientError::Handshake)?;
        let mut tls = StreamOwned::new(conn, sock);
        while tls.conn.is_handshaking() {
            tls.conn
                .complete_io(&mut tls.sock)
                .map_err(handshake_error)?;
        }
        // SEAM-15 INV-KEY-15: the version, group and suite are verified before the first frame is sent
        let negotiated = match verify_negotiated(&tls.conn, TlsProfile::KmsMtlsV1) {
            Ok(n) => n,
            Err(e) => {
                // the client-side `key.downgrade.rejected` audit (SEAM-15 §3.12.2) arrives with the audit wiring
                close(&mut tls);
                return Err(ClientError::Downgrade(e));
            }
        };
        let mut session = KmsSession {
            tls,
            negotiated,
            hello,
            filter,
            client_spki_sha256,
            authority_id: Vec::new(),
            highest_stamp: None,
            custody: None,
            transport: None,
            highest_revocation_seq: 0,
            max_body: DEFAULT_MAX_BODY,
            call_deadline_ms: cfg.call_deadline_ms,
            next_stream: 1,
            usable: true,
        };
        match session.run_hello() {
            Ok(()) => Ok(session),
            Err(e) => {
                close(&mut session.tls);
                Err(e)
            }
        }
    }

    /// What the handshake negotiated (verified against `kms-mtls-v1`).
    #[must_use]
    pub const fn negotiated(&self) -> &NegotiatedSecurity {
        &self.negotiated
    }

    /// The authority this session's `HELLO_ACK` named.
    #[must_use]
    pub fn authority_id(&self) -> &[u8] {
        &self.authority_id
    }

    /// (S4.14 keys-list e2e; SEAM-14 owner ruling R2, 16 November 2026) The authority and the deciding member this
    /// session's `HELLO_ACK` (or a later grant's higher stamp) named: the audience and key 13 `member` of a
    /// `KmsAdminAssertion` storage mints. `None` before `HELLO_ACK`, or for an authority ID that is not a
    /// `KeyAuthorityId`.
    #[must_use]
    pub fn key_authority(&self) -> Option<(KeyAuthorityId, nv_stx_types::id::KmsMemberId)> {
        let authority =
            KeyAuthorityId::from_bytes(<[u8; 16]>::try_from(self.authority_id.as_slice()).ok()?)
                .ok()?;
        Some((authority, self.highest_stamp?.member_id()))
    }

    /// (nv-stx7's SEAM-15 ruling Q4, 22 November 2026) Read only: the SEAM-02 `KeyAuthorityRef` of this session (the
    /// authority its `HELLO_ACK` named, that ack's custody profile, and the compiled transport profile the server's
    /// report met) with the deciding member, as [`Self::key_authority`]. Every value is this session's own, set by its
    /// one `HELLO`; a new session (a reconnect) carries its own. `None` before `HELLO_ACK`, once the session is
    /// unusable, or for an authority ID that is not a `KeyAuthorityId`: never a default custody or transport.
    /// (nv-stx7's SEAM-15 condition Q4 (d)) Called by nv-stx-storage only.
    #[must_use]
    pub fn key_authority_ref(&self) -> Option<(KeyAuthorityRef, nv_stx_types::id::KmsMemberId)> {
        // SEAM-15 INV-KEY-03: an unusable session names no authority; the caller fails explicitly
        if !self.usable {
            return None;
        }
        let (authority, member) = self.key_authority()?;
        Some((
            KeyAuthorityRef {
                authority,
                custody: self.custody.clone()?,
                transport: self.transport.clone()?,
            },
            member,
        ))
    }

    /// (S4.12b part (b), nv-stx7's R1') The highest revocation sequence this session has seen, read only. Known limit:
    /// it moves only on `HELLO_ACK` and on lease grants (this client does not yet consume revocation notices), so an
    /// unchanged value is the best this session can say, never a proof that nothing was revoked.
    #[must_use]
    pub const fn highest_revocation_seq(&self) -> u64 {
        self.highest_revocation_seq
    }

    fn run_hello(&mut self) -> Result<(), ClientError> {
        let h = &self.hello;
        let (profile_id, profile_version) = REQUIRED_PROFILE
            .as_str()
            .split_once('@')
            .and_then(|(id, v)| Some((id, v.parse::<u32>().ok()?)))
            .ok_or(ClientError::Unexpected("transport profile"))?;
        let required = wire::ProfileRef {
            id: profile_id.to_owned(),
            version: profile_version,
        };
        let mut purposes: Vec<u32> = h.purposes.iter().map(|p| u32::from(p.code())).collect();
        purposes.sort_unstable();
        purposes.dedup();
        let msg = Message::Hello(wire::Hello {
            version: Some(ProtocolVersion::CURRENT),
            required_features: 0,
            optional_features: 0,
            scope: Some(wire::SessionScope::namespace(&h.scope)),
            role: u32::from(h.role.code()),
            node_id: h.node_id.as_bytes().to_vec(),
            instance_id: h.instance_id.as_bytes().to_vec(),
            instance_generation: h.instance_generation,
            admission_result: h.admission_result.clone(),
            transport_profile: Some(required.clone()),
            node_mode: h.node_mode,
            development_epoch: h.development_epoch,
            max_body: DEFAULT_MAX_BODY,
            software_digest: h.software_digest.to_vec(),
            purposes,
            last_revocation_seq: h.last_revocation_seq,
        });
        self.send(0, &msg)?;
        let ack = match self.recv()? {
            (_, Message::HelloAck(a)) => a,
            (_, Message::SessionError(e)) => return Err(ClientError::SessionClosed(e.status)),
            _ => return Err(ClientError::Unexpected("HELLO answer")),
        };
        // SEAM-15 INV-KEY-15: the server's observation of the same handshake must meet the required profile too
        let report = ack.transport_report()?;
        report
            .meets_profile(REQUIRED_PROFILE)
            .map_err(ClientError::Transport)?;
        // (nv-stx7's SEAM-15 condition Q4 (a)) the custody is taken only past the HelloAck::check equality (the ack's
        // custody equals its report's, run when the frame decoded) and the profile check above; it is checked against
        // the report again here, so no other path can set it
        let custody = ack
            .custody_profile
            .as_ref()
            .ok_or(ClientError::Unexpected("HELLO_ACK custody"))?
            .to_typed("custody_profile")?;
        if &custody != report.custody() {
            return Err(ClientError::Unexpected("HELLO_ACK custody"));
        }
        // (nv-stx7's SEAM-15 condition Q4 (c)) the transport is the compiled REQUIRED_PROFILE the report just met
        let transport = required.to_typed("transport_profile")?;
        if &transport != report.profile() {
            return Err(ClientError::Unexpected("HELLO_ACK transport"));
        }
        let stamp = ack
            .stamp
            .as_ref()
            .ok_or(ClientError::Unexpected("HELLO_ACK stamp"))?
            .to_typed()?;
        let limits = ack
            .limits
            .as_ref()
            .ok_or(ClientError::Unexpected("HELLO_ACK limits"))?;
        self.authority_id = ack.authority_id.clone();
        self.highest_stamp = Some(stamp);
        // SEAM-15 INV-KEY-20: the custody is reported as the KMS stated it, separately from the transport
        self.custody = Some(custody);
        self.transport = Some(transport);
        self.highest_revocation_seq = ack.revocation_seq;
        self.max_body = DEFAULT_MAX_BODY.min(limits.max_body);
        Ok(())
    }

    /// Sends `req` (its first attempt or a retry, with the same `request_id` and body) and returns the granted
    /// [`Lease`]. The deadline is anchored at the request's first send, read from `clock` just before the frame is
    /// written, so a slow answer or a retry never moves it later.
    ///
    /// # Errors
    /// [`ClientError`]: a refusal ([`ClientError::Refused`]), a grant that does not answer `req`, a stale authority
    /// ([`KeyError::StaleAuthority`]), or a failed session. Any error leaves this session unusable, except the role
    /// filter's refusal: `DENIED_ROLE` (or `PROTOCOL_VIOLATION` for an empty or unsupported operation set) with
    /// `error_code` and `retry` 0, returned before any frame is written and before `req` is marked sent.
    pub fn acquire(
        &mut self,
        req: &mut LeaseRequest,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
    ) -> Result<Lease, ClientError> {
        // SEAM-15 INV-KEY-09: the client filters by its compiled role first (defence in depth): a refused request never
        // reaches the wire, and the refusal carries the KeyStatus the KMS would answer
        self.filter
            .check(req.domain.purpose(), req.ops)
            .map_err(filter_refusal)?;
        // a mode-1 grant carries a working key: only acquire_working_key reads it into a locked slot
        if req.mode == ReleaseMode::LeasedWorkingKey {
            return Err(ClientError::Key(KeyError::ModeNotSupported));
        }
        if !self.usable {
            return Err(ClientError::Unusable);
        }
        let r = self.acquire_once(req, trace_context, clock);
        if r.is_err() {
            self.usable = false;
            close(&mut self.tls);
        }
        r
    }

    /// `AcquireLease` in mode 1 (`leased-working-key`, SEAM-15 §3.13): the lease and its working key, landed in a
    /// locked slot of exactly the purpose's length taken before the request is sent. The answer is the only
    /// `AcquireLease` answer read as a `SECRET_BODY` frame. The deadline is anchored as for [`KmsSession::acquire`];
    /// the key is the caller's to drop when the lease ends.
    ///
    /// # Errors
    /// Before any frame: the role filter's refusal; [`KeyError::ModeNotSupported`] for a request in another mode;
    /// [`KeyError::SecretMemory`] when no locked slot can be had (the session stays usable). After: a refusal
    /// ([`ClientError::Refused`]: `MODE_NOT_PERMITTED` when export is not permitted, `KEY_REVOKED` for a revoked
    /// version), a grant that does not answer `req` or carries no working key of the right length, a stale
    /// authority, or a failed session; each leaves the session unusable.
    pub fn acquire_working_key(
        &mut self,
        req: &mut LeaseRequest,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
    ) -> Result<(Lease, WorkingKey), ClientError> {
        // SEAM-15 INV-KEY-09: the role filter first; a refused request never reaches the wire
        self.filter
            .check(req.domain.purpose(), req.ops)
            .map_err(filter_refusal)?;
        if req.mode != ReleaseMode::LeasedWorkingKey {
            return Err(ClientError::Key(KeyError::ModeNotSupported));
        }
        let len = working_key_len(req.domain.purpose())
            .ok_or(ClientError::Key(KeyError::ModeNotSupported))?;
        // SEAM-15 INV-KEY-12: the key's locked slot exists before the request leaves
        let slot = working_key_slot(len).map_err(|_| ClientError::Key(KeyError::SecretMemory))?;
        let body = wire::request::Body::AcquireLease(wire::AcquireLease::new(
            &req.domain,
            &req.selector,
            req.ops,
            req.mode,
            req.requested_ttl_ms,
            "",
        ));
        self.guarded(|s| {
            let request_id = req.request_id.as_bytes().to_vec();
            let (mut resp, anchor) = s.call_secret(
                Method::AcquireLease,
                request_id,
                body,
                trace_context,
                Some((&mut *req, clock)),
            )?;
            let anchor = anchor.ok_or(ClientError::Unexpected("anchor"))?;
            let g = resp
                .lease_grant_mut()
                .ok_or(ClientError::Unexpected("LeaseGrant"))?;
            let facts = s.check_grant(req, g, true)?;
            let key = g
                .take_working_key()
                .ok_or(ClientError::Unexpected("grant.material"))?;
            let key = land_working_key(slot, &key)
                .ok_or(ClientError::Unexpected("grant.material.length"))?;
            Ok((Lease::from_grant(facts, req.requested_ttl_ms, anchor), key))
        })
    }

    fn acquire_once(
        &mut self,
        req: &mut LeaseRequest,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
    ) -> Result<Lease, ClientError> {
        let stream = self.next_stream;
        self.next_stream = stream
            .checked_add(2)
            .ok_or(ClientError::Unexpected("stream ids exhausted"))?;
        let msg = Message::Request(wire::Request {
            method: u32::from(Method::AcquireLease.code()),
            request_id: req.request_id.as_bytes().to_vec(),
            deadline_ms: self.call_deadline_ms,
            trace_context: trace_context.to_vec(),
            scope: Some(wire::SessionScope::namespace(&self.hello.scope)),
            body: Some(wire::request::Body::AcquireLease(wire::AcquireLease::new(
                &req.domain,
                &req.selector,
                req.ops,
                req.mode,
                req.requested_ttl_ms,
                "",
            ))),
        });
        let frame = encode_frame(stream, &msg, self.max_body)?;
        // SEAM-15 INV-KEY-30: t_send is read from the monotonic clock before the bytes leave, never at receipt
        let anchor = req.mark_sent(MonoInstant::now(clock));
        self.tls.write_all(frame.wire())?;
        self.tls.flush()?;
        let resp = match self.recv()? {
            (h, Message::Response(r)) if h.stream_id == stream => r,
            (_, Message::SessionError(e)) => return Err(ClientError::SessionClosed(e.status)),
            _ => return Err(ClientError::Unexpected("RESPONSE")),
        };
        let status = u8::try_from(resp.status)
            .ok()
            .and_then(KeyStatus::from_code)
            .ok_or(ClientError::Unexpected("status"))?;
        if status != KeyStatus::Ok {
            // SEAM-15 OD-KEY-20: the client acts on the ErrorStatus code and retry class, not on KeyStatus alone
            let (error_code, retry) = resp.error.as_ref().map_or((0, 0), |e| (e.code, e.retry));
            return Err(ClientError::Refused {
                status,
                error_code,
                retry,
            });
        }
        let g = resp
            .lease_grant()
            .ok_or(ClientError::Unexpected("LeaseGrant"))?;
        let facts = self.check_grant(req, g, false)?;
        Ok(Lease::from_grant(facts, req.requested_ttl_ms, anchor))
    }

    /// Sends one request on a new stream (the deadline anchor of `req`, when given, read just before the frame is
    /// written) and reads its `RESPONSE`, a `SECRET_BODY` one included (only these calls carry material). Returns the
    /// response if its status is OK, else the refusal.
    fn call_secret(
        &mut self,
        method: Method,
        request_id: Vec<u8>,
        body: wire::request::Body,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        anchor: Option<(&mut LeaseRequest, &dyn MonotonicClock)>,
    ) -> Result<(wire::Response, Option<MonoInstant>), ClientError> {
        self.call(method, request_id, body, trace_context, anchor, true)
    }

    /// [`Self::call_secret`], with a `SECRET_BODY` answer refused before its body is read unless `secret_ok`.
    fn call(
        &mut self,
        method: Method,
        request_id: Vec<u8>,
        body: wire::request::Body,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        anchor: Option<(&mut LeaseRequest, &dyn MonotonicClock)>,
        secret_ok: bool,
    ) -> Result<(wire::Response, Option<MonoInstant>), ClientError> {
        let stream = self.next_stream;
        self.next_stream = stream
            .checked_add(2)
            .ok_or(ClientError::Unexpected("stream ids exhausted"))?;
        let msg = Message::Request(wire::Request {
            method: u32::from(method.code()),
            request_id,
            deadline_ms: self.call_deadline_ms,
            trace_context: trace_context.to_vec(),
            scope: Some(wire::SessionScope::namespace(&self.hello.scope)),
            body: Some(body),
        });
        let frame = encode_frame(stream, &msg, self.max_body)?;
        // SEAM-15 INV-KEY-30: t_send is read from the monotonic clock before the bytes leave, never at receipt
        let anchor = anchor.map(|(req, clock)| req.mark_sent(MonoInstant::now(clock)));
        self.tls.write_all(frame.wire())?;
        self.tls.flush()?;
        let resp = match self.recv_frame(secret_ok)? {
            (h, Message::Response(r)) if h.stream_id == stream => r,
            (_, Message::SessionError(e)) => return Err(ClientError::SessionClosed(e.status)),
            _ => return Err(ClientError::Unexpected("RESPONSE")),
        };
        let status = u8::try_from(resp.status)
            .ok()
            .and_then(KeyStatus::from_code)
            .ok_or(ClientError::Unexpected("status"))?;
        if status != KeyStatus::Ok {
            // SEAM-15 OD-KEY-20: the client acts on the ErrorStatus code and retry class, not on KeyStatus alone
            let (error_code, retry) = resp.error.as_ref().map_or((0, 0), |e| (e.code, e.retry));
            return Err(ClientError::Refused {
                status,
                error_code,
                retry,
            });
        }
        Ok((resp, anchor))
    }

    /// Runs `f` and leaves the session unusable if it fails (a failure past the filter and the local checks).
    fn guarded<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ClientError>,
    ) -> Result<T, ClientError> {
        if !self.usable {
            return Err(ClientError::Unusable);
        }
        let r = f(self);
        if r.is_err() {
            self.usable = false;
            close(&mut self.tls);
        }
        r
    }

    /// `IssueDekBatch` (SEAM-15 §3.13, mode 2): `count` single-use DEKs for `bep` and record suite `suite` on
    /// `domain`'s current key version, landed in `arena`. The slots are taken before the request is sent, so the
    /// client never receives a DEK it cannot hold; each DEK is copied from the wiped `SECRET_BODY` frame buffer into
    /// its slot. Not idempotent: a retry is a new call and a new batch.
    ///
    /// # Errors
    /// Before any frame: the role filter's refusal; [`ClientError::Frame`] for a count or suite the codec refuses;
    /// [`KeyError::SecretMemory`] when the arena has fewer than `count` free slots (the session stays usable). After:
    /// a refusal ([`ClientError::Refused`]), a grant that does not answer the request (another domain, ops, mode,
    /// recipient, count), a stale authority, or a failed session; each leaves the session unusable.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_dek_batch(
        &mut self,
        domain: KeyDomain,
        bep: BucketEncryptionProfileId,
        suite: u16,
        count: u16,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
        arena: &DekArena,
    ) -> Result<DekBatch, ClientError> {
        // SEAM-15 INV-KEY-09: the role filter first; a refused request never reaches the wire
        self.filter
            .check(domain.purpose(), KeyOps::WRAP)
            .map_err(filter_refusal)?;
        let body = wire::IssueDekBatch::new(&domain, bep, suite, count);
        wire::Body::check(&body)?;
        let authority = KeyAuthorityId::from_bytes(
            <[u8; 16]>::try_from(self.authority_id.as_slice())
                .map_err(|_| ClientError::Unexpected("authority"))?,
        )
        .map_err(|_| ClientError::Unexpected("authority"))?;
        // SEAM-15 INV-KEY-12: every DEK of the answer has its locked slot before the request leaves
        let slots = (0..count)
            .map(|_| arena.alloc())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ClientError::Key(KeyError::SecretMemory))?;
        let mut req = LeaseRequest::new(
            domain,
            KeySelector::CurrentForWrite,
            KeyOps::WRAP,
            ReleaseMode::PrewrappedPool,
            u32::MAX,
        )
        .map_err(ClientError::Key)?;
        self.guarded(|s| {
            let request_id = req.request_id.as_bytes().to_vec();
            let (mut resp, anchor) = s.call_secret(
                Method::IssueDekBatch,
                request_id,
                wire::request::Body::IssueDekBatch(body),
                trace_context,
                Some((&mut req, clock)),
            )?;
            let anchor = anchor.ok_or(ClientError::Unexpected("anchor"))?;
            let g = resp
                .dek_batch_grant_mut()
                .ok_or(ClientError::Unexpected("DekBatch grant"))?;
            let facts = s.check_grant(&req, g, true)?;
            let items = g
                .take_dek_batch()
                .ok_or(ClientError::Unexpected("grant.material"))?;
            if items.len() != usize::from(count) {
                return Err(ClientError::Unexpected("grant.material.count"));
            }
            let mut landed = Vec::with_capacity(items.len());
            for (slot, item) in slots.into_iter().zip(items) {
                let slot = crate::secret::land(slot, &item.dek)
                    .ok_or(ClientError::Key(KeyError::SecretMemory))?;
                landed.push((slot, item.wrapped_dek_value));
            }
            let key_context = KeyContext {
                purpose: domain.purpose(),
                key_provider: authority,
                bep,
            }
            .to_bytes();
            // the pool lease's deadline: the first send plus the granted TTL, less the drift margin
            Ok(DekBatch::new(
                Lease::from_grant(facts, u32::MAX, anchor),
                key_context,
                landed,
            ))
        })
    }

    /// `UnwrapDeks` (SEAM-15 §3.13, mode 2 cold reads): one outcome per item, in order: the DEK landed in `arena`, or
    /// the KMS's refusal status for that item. Slots for every item are taken before the request is sent.
    ///
    /// # Errors
    /// As [`KmsSession::issue_dek_batch`] (the filter checks `UNWRAP`; 1..=64 items); an answer with another number
    /// of outcomes is [`ClientError::Unexpected`].
    pub fn unwrap_deks(
        &mut self,
        domain: KeyDomain,
        items: &[UnwrapRequest],
        trace_context: [u8; TRACE_CONTEXT_LEN],
        arena: &DekArena,
    ) -> Result<Vec<Unwrapped>, ClientError> {
        self.filter
            .check(domain.purpose(), KeyOps::UNWRAP)
            .map_err(filter_refusal)?;
        let body = wire::UnwrapDeks {
            domain: {
                let mut w = nv_stx_types::canon::Writer::new();
                nv_stx_types::canon::Cbe::encode(&domain, &mut w);
                w.into_bytes()
            },
            items: items
                .iter()
                .map(|i| wire::UnwrapItem {
                    bep: i.bep.as_bytes().to_vec(),
                    key_context: i.key_context.to_vec(),
                    wrapped_dek_value: i.wrapped_dek_value.clone(),
                    record_id: i.record_id.as_bytes().to_vec(),
                })
                .collect(),
        };
        wire::Body::check(&body)?;
        let slots = (0..items.len())
            .map(|_| arena.alloc())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ClientError::Key(KeyError::SecretMemory))?;
        // a fresh request ID from the OS generator (SEAM-15 INV-KEY-07); the call is safe to repeat
        let request_id = LeaseRequest::new(
            domain,
            KeySelector::CurrentForWrite,
            KeyOps::UNWRAP,
            ReleaseMode::PrewrappedPool,
            1,
        )
        .map_err(ClientError::Key)?
        .request_id();
        self.guarded(|s| {
            let (mut resp, _) = s.call_secret(
                Method::UnwrapDeks,
                request_id.as_bytes().to_vec(),
                wire::request::Body::UnwrapDeks(body),
                trace_context,
                None,
            )?;
            let result = resp
                .unwrapped_deks_mut()
                .ok_or(ClientError::Unexpected("UnwrapDeksResult"))?;
            if result.items.len() != slots.len() {
                return Err(ClientError::Unexpected("unwrapped.count"));
            }
            let mut out = Vec::with_capacity(slots.len());
            for (slot, item) in slots.into_iter().zip(core::mem::take(&mut result.items)) {
                out.push(match &item.outcome {
                    Some(wire::unwrapped_dek::Outcome::Dek(d)) => Ok(Dek::from_slot(
                        crate::secret::land(slot, d)
                            .ok_or(ClientError::Key(KeyError::SecretMemory))?,
                    )),
                    Some(wire::unwrapped_dek::Outcome::Status(code)) => Err(u8::try_from(*code)
                        .ok()
                        .and_then(KeyStatus::from_code)
                        .ok_or(ClientError::Unexpected("unwrapped.status"))?),
                    None => return Err(ClientError::Unexpected("unwrapped.outcome")),
                });
            }
            Ok(out)
        })
    }

    /// `RewrapEnvelopes` (SEAM-15 §3.13; SEAM-22 §3.10 "Same-profile rewrap"): each record envelope's DEK moved by the
    /// KMS to version `to` of its key; one outcome per item, in order: the new WRAPPED_DEK value (stored by the caller
    /// as a SEAM-03 superseding envelope with the record's unchanged KEY_CONTEXT) or the KMS's refusal status. No DEK
    /// reaches the client: a `SECRET_BODY` answer is refused before its body is read.
    ///
    /// # Errors
    /// Before any frame: the role filter's refusal (`WRAP | UNWRAP`), [`ClientError::Frame`] for 0 or more than 64
    /// items or an envelope out of bounds. After: a refusal ([`ClientError::Refused`]), an answer with another number
    /// of outcomes ([`ClientError::Unexpected`]), or a failed session; each leaves the session unusable.
    pub fn rewrap_envelopes(
        &mut self,
        domain: KeyDomain,
        to: KeyVersion,
        items: &[RewrapRequest],
        trace_context: [u8; TRACE_CONTEXT_LEN],
    ) -> Result<Vec<Rewrapped>, ClientError> {
        let ops = KeyOps::WRAP.union(KeyOps::UNWRAP);
        self.filter
            .check(domain.purpose(), ops)
            .map_err(filter_refusal)?;
        let body = wire::RewrapEnvelopes {
            domain: {
                let mut w = nv_stx_types::canon::Writer::new();
                nv_stx_types::canon::Cbe::encode(&domain, &mut w);
                w.into_bytes()
            },
            to_version: to.get(),
            items: items
                .iter()
                .map(|i| wire::RewrapItem {
                    key_context: i.key_context.to_vec(),
                    wrapped_dek_value: i.wrapped_dek_value.clone(),
                })
                .collect(),
        };
        wire::Body::check(&body)?;
        // a fresh request ID from the OS generator (SEAM-15 INV-KEY-07); the call is safe to repeat
        let request_id = LeaseRequest::new(
            domain,
            KeySelector::CurrentForWrite,
            ops,
            ReleaseMode::PrewrappedPool,
            1,
        )
        .map_err(ClientError::Key)?
        .request_id();
        self.guarded(|s| {
            // SEAM-15 INV-KEY-12: this answer never carries key material, so a secret frame is refused unread
            let (resp, _) = s.call(
                Method::RewrapEnvelopes,
                request_id.as_bytes().to_vec(),
                wire::request::Body::RewrapEnvelopes(body),
                trace_context,
                None,
                false,
            )?;
            let result = resp
                .rewrapped_envelopes()
                .ok_or(ClientError::Unexpected("RewrapEnvelopesResult"))?;
            if result.items.len() != items.len() {
                return Err(ClientError::Unexpected("rewrapped.count"));
            }
            result
                .items
                .iter()
                .map(|item| match &item.outcome {
                    Some(wire::rewrapped_envelope::Outcome::WrappedDekValue(w)) => {
                        Ok(Ok(w.clone()))
                    }
                    Some(wire::rewrapped_envelope::Outcome::Status(code)) => {
                        Ok(Err(u8::try_from(*code)
                            .ok()
                            .and_then(KeyStatus::from_code)
                            .ok_or(ClientError::Unexpected("rewrapped.status"))?))
                    }
                    None => Err(ClientError::Unexpected("rewrapped.outcome")),
                })
                .collect()
        })
    }

    /// The grant answers `req` on this session, and is not stale. Material is accepted only where the call carries it
    /// (`material_ok`: the `IssueDekBatch` and `acquire_working_key` answers).
    fn check_grant(
        &mut self,
        req: &LeaseRequest,
        g: &wire::LeaseGrant,
        material_ok: bool,
    ) -> Result<GrantFacts, ClientError> {
        let key = g.key_ref()?;
        if key.authority().as_bytes().as_slice() != self.authority_id.as_slice() {
            return Err(ClientError::Unexpected("grant.key.authority"));
        }
        // SEAM-15 INV-KEY-10: the grant is for the requested domain and selected key, never another namespace's
        if key.domain() != &req.domain {
            return Err(ClientError::Unexpected("grant.key.domain"));
        }
        if let KeySelector::Exact { key_id, version } = req.selector
            && (key.key_id() != &key_id || key.version() != version)
        {
            return Err(ClientError::Unexpected("grant.key.version"));
        }
        let ops = u16::try_from(g.ops)
            .ok()
            .and_then(KeyOps::from_bits)
            .filter(|o| !o.is_empty() && req.ops.contains(*o))
            .ok_or(ClientError::Unexpected("grant.ops"))?;
        let mode = u8::try_from(g.mode)
            .ok()
            .and_then(ReleaseMode::from_code)
            .filter(|m| *m == req.mode)
            .ok_or(ClientError::Unexpected("grant.mode"))?;
        if g.material.is_some() != material_ok {
            return Err(if material_ok {
                ClientError::Unexpected("grant.material")
            } else {
                ClientError::SecretBody
            });
        }
        // SEAM-15 INV-KEY-05: the grant names this session's recipient and its mTLS key
        let h = &self.hello;
        let recipient_ok = g.recipient.as_ref().is_some_and(|r| {
            r.node_id == h.node_id.as_bytes()
                && r.instance_id == h.instance_id.as_bytes()
                && r.instance_generation == h.instance_generation
                && r.role == u32::from(h.role.code())
                && r.client_spki_sha256 == self.client_spki_sha256
        });
        if !recipient_ok {
            return Err(ClientError::Unexpected("grant.recipient"));
        }
        let stamp = g.stamp()?;
        // SEAM-15 INV-KEY-08: a lower stamp or revocation sequence than already seen is STALE_AUTHORITY
        let Some(highest) = self.highest_stamp else {
            return Err(ClientError::Unexpected("grant before HELLO_ACK"));
        };
        if stamp.is_stale_against(&highest) || g.revocation_seq < self.highest_revocation_seq {
            return Err(ClientError::Key(KeyError::StaleAuthority));
        }
        self.highest_stamp = Some(stamp);
        self.highest_revocation_seq = g.revocation_seq;
        Ok(GrantFacts {
            lease_id: g.lease_id()?,
            key,
            ops,
            mode,
            stamp,
            policy_generation: g.policy_generation,
            revocation_seq: g.revocation_seq,
            version_state: g.version_state,
            ttl_ms: g.ttl_ms,
        })
    }

    fn send(&mut self, stream: u64, msg: &Message) -> Result<(), ClientError> {
        let f = encode_frame(stream, msg, self.max_body)?;
        self.tls.write_all(f.wire())?;
        self.tls.flush()?;
        Ok(())
    }

    /// Reads one frame that may not carry key material (`HELLO_ACK`, the `AcquireLease` answer).
    fn recv(&mut self) -> Result<(FrameHeader, Message), ClientError> {
        self.recv_frame(false)
    }

    /// Reads one frame: the header is checked before the body is read or allocated. A `SECRET_BODY` frame is refused
    /// before its body is read unless `secret_ok` (the answer to `IssueDekBatch` or `UnwrapDeks`); then its body is
    /// read into a locked, non-dumpable buffer, which is wiped when it drops. Decoding copies it into the codec's own
    /// buffers (the decode copy and the canonical re-encode check): ordinary, unlocked heap, wiped on drop and live
    /// only until the caller copies the DEKs into arena slots. The TLS stack's plaintext buffers are neither locked
    /// nor wiped.
    fn recv_frame(&mut self, secret_ok: bool) -> Result<(FrameHeader, Message), ClientError> {
        let mut head = [0u8; HEADER_LEN];
        self.tls.read_exact(&mut head)?;
        let header = FrameHeader::decode(&head, self.max_body)?;
        let len =
            usize::try_from(header.body_len).map_err(|_| ClientError::Unexpected("body length"))?;
        if header.flags.contains(Flags::SECRET_BODY) {
            // SEAM-15 INV-KEY-12: key material is read only on the calls that carry it, into a locked buffer
            if !secret_ok || len == 0 {
                return Err(ClientError::SecretBody);
            }
            let arena =
                SecretArena::new(len, len).map_err(|_| ClientError::Key(KeyError::SecretMemory))?;
            let mut buf = arena
                .alloc()
                .map_err(|_| ClientError::Key(KeyError::SecretMemory))?;
            buf.fill(|b| self.tls.read_exact(b))
                .ok_or(ClientError::Key(KeyError::SecretMemory))??;
            let msg = buf
                .expose(|b| decode_body(&header, b))
                .ok_or(ClientError::Key(KeyError::SecretMemory))??;
            return Ok((header, msg));
        }
        let mut body = vec![0u8; len];
        self.tls.read_exact(&mut body)?;
        let msg = decode_body(&header, &body)?;
        Ok((header, msg))
    }
}

impl Drop for KmsSession {
    fn drop(&mut self) {
        close(&mut self.tls);
    }
}

/// Sends `close_notify`, best effort.
fn close(tls: &mut Tls) {
    tls.conn.send_close_notify();
    let _ = tls.flush();
}
