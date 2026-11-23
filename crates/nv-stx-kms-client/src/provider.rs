//! [`KmsProvider`]: the key provider of a service whose data-KMS is configured (`KeyProviderHandle::Present`, SEAM-15
//! §3.9; WP-M0-20 task 4c slice 1).
//!
//! It holds the `kms.local` configuration ([`LocalKmsConfig`]) and the service-wide `HELLO` inputs
//! ([`ProviderHello`]: role, node, instance and generation, the SEAM-13 admission result, and the node mode, which
//! storage's builder [`ProviderHello::storage`] takes from its own verified decision), and opens one
//! [`KmsSession`] per namespace scope lazily (a session is bound to one scope, SEAM-15 §3.12.4), at most
//! [`MAX_SESSIONS`] at a time. [`KmsProvider::status`] reports whether the last connect and `HELLO` succeeded, with the
//! SEAM-15 §3.23 status values ([`DataKmsStatus`]).
//!
//! [`KmsProvider::acquire`] asks for a lease's identifiers only. Slice 2a (WP-M0-20 task 4c):
//! [`KmsProvider::issue_dek_batch`] and [`KmsProvider::unwrap_deks`] bring pool-mode DEKs into the provider's locked
//! [`DekArena`], built on the first DEK request. No CP-011 consumer uses them yet (slice 2b), so the kernel's key-using
//! requests are still refused ([`crate::KeyProviderHandle::admit`]). A session that cannot be opened fails closed with
//! [`KeyError::AuthorityUnavailable`]: never another authority, mode or the raw path (SEAM-15 INV-KEY-03).
//!
//! Every call is blocking and runs under one lock (one request at a time across scopes). Reconnects are not paced yet
//! (the SEAM-20 `kms.reconnect` profile arrives with the renewal scheduler) and idle sessions are not closed after
//! 600 s (§3.24); both are later slices.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use nv_stx_identity::decision::DecisionMode;
use nv_stx_kms_proto::keyref::{KeyDomain, KeyVersion};
use nv_stx_kms_proto::messages::TRACE_CONTEXT_LEN;
/// The proto codes [`ProviderHello`] names, re-exported so a service that holds a provider links only this client
/// (SEAM-01 §3.6: storage's artifact links `nv-stx-kms-client`).
pub use nv_stx_kms_proto::messages::{NODE_MODE_DEVELOPMENT, NODE_MODE_PRODUCTION};
pub use nv_stx_kms_proto::registry::{KeyPurpose, KeyStatus, KmsClientRole};
use nv_stx_locks::MonotonicClock;
use nv_stx_types::id::{BucketEncryptionProfileId, InstanceId, NodeId};
use nv_stx_types::scope::NamespaceScope;

use nv_stx_kms_proto::lease_types::KeySelector;
use nv_stx_kms_proto::registry::{KeyOps, ReleaseMode};

use crate::lease::{Lease, LeaseRequest};
use crate::pool::{DekBatch, RewrapRequest, Rewrapped, UnwrapRequest, Unwrapped};
use crate::secret::{DekArena, WorkingKey};
use crate::session::{ClientError, HelloParams, KmsSession, LocalKmsConfig};
use crate::working::WorkingKeyLease;
use crate::{DataKmsStatus, KeyError, Unavailable};

/// The most sessions (namespace scopes) a provider holds open; opening one more first closes the session of the lowest
/// scope held (it reopens on its next use).
pub const MAX_SESSIONS: usize = 64;

/// The `HELLO` inputs every session of a provider shares (SEAM-15 §3.12.4); the scope is per session.
#[derive(Debug, Clone)]
pub struct ProviderHello {
    /// The key role (storage: [`KmsClientRole::Storage`]).
    pub role: KmsClientRole,
    /// This node.
    pub node_id: NodeId,
    /// This service instance.
    pub instance_id: InstanceId,
    /// Its generation, non-zero.
    pub instance_generation: u64,
    /// The service's own SEAM-13 signed admission result (its audience must list `kms`).
    pub admission_result: Vec<u8>,
    /// `NODE_MODE_PRODUCTION` or `NODE_MODE_DEVELOPMENT`.
    pub node_mode: u32,
    /// 0 in production, non-zero in development.
    pub development_epoch: u64,
    /// SHA-256 of the running release (audit only).
    pub software_digest: [u8; 32],
    /// The purposes the sessions will use.
    pub purposes: Vec<KeyPurpose>,
}

/// Why [`ProviderHello::storage`] has no `HELLO` for a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloRefused {
    /// A development decision with `development_epoch` 0, which `HELLO` cannot carry (development needs a non-zero
    /// epoch).
    DevelopmentEpochZero,
}

impl ProviderHello {
    /// Storage's `HELLO` inputs (the one builder storage's `[kms]` uses): role `Storage`, purpose `object-record`, and
    /// the node mode and development epoch of storage's own verified SEAM-13 admission decision (`admission_result`),
    /// never a constant: a development decision (only ever in a `dev-*` trust domain, SEAM-13 INV-ID-17) sends
    /// `NODE_MODE_DEVELOPMENT` with its `development_epoch` (key 38); a production decision sends `NODE_MODE_PRODUCTION`
    /// with epoch 0, which the colocated development KMS refuses (SEAM-22 INV-KMS-27).
    ///
    /// # Errors
    /// [`HelloRefused::DevelopmentEpochZero`].
    pub fn storage(
        node_id: NodeId,
        instance_id: InstanceId,
        instance_generation: u64,
        admission_result: Vec<u8>,
        mode: DecisionMode,
        development_epoch: u64,
    ) -> Result<Self, HelloRefused> {
        let (node_mode, development_epoch) = match mode {
            DecisionMode::Production => (NODE_MODE_PRODUCTION, 0),
            DecisionMode::Development if development_epoch == 0 => {
                return Err(HelloRefused::DevelopmentEpochZero);
            }
            DecisionMode::Development => (NODE_MODE_DEVELOPMENT, development_epoch),
        };
        Ok(Self {
            role: KmsClientRole::Storage,
            node_id,
            instance_id,
            instance_generation,
            admission_result,
            node_mode,
            development_epoch,
            // audit only (SEAM-15 §3.12.4): storage has no release digest source yet
            software_digest: [0u8; 32],
            // S4.12b C2b-2: storage also leases the manifest-auth working key that tags its sealed stripe descriptors
            // (SEAM-15 §3.4: Storage may hold ManifestAuth MAC/MAC_VERIFY)
            // S4.15 MV-a: CP-019 metadata-value sealing leases its working key on the same session
            // S4.9 slice 1: CP-009 dedup fingerprints under the namespace's fingerprint working key (SEAM-15 §3.4:
            // Storage may hold Fingerprint FINGERPRINT); codes ascend, as HELLO requires
            purposes: vec![
                KeyPurpose::ObjectRecord,
                KeyPurpose::ManifestAuth,
                KeyPurpose::Fingerprint,
                KeyPurpose::MetadataValue,
            ],
        })
    }

    /// The `HELLO` of `scope`'s session.
    #[must_use]
    pub fn params(&self, scope: NamespaceScope) -> HelloParams {
        HelloParams {
            scope,
            role: self.role,
            node_id: self.node_id,
            instance_id: self.instance_id,
            instance_generation: self.instance_generation,
            admission_result: self.admission_result.clone(),
            node_mode: self.node_mode,
            development_epoch: self.development_epoch,
            software_digest: self.software_digest,
            purposes: self.purposes.clone(),
            last_revocation_seq: 0,
            // SEAM-15 OD-KEY-04: ruling (a), a service-wide provider has no lb ingress purpose
            lb_ingress: Vec::new(),
        }
    }
}

/// The `Present` key provider: the configured `kms.local` authority and the sessions open to it.
pub struct KmsProvider {
    cfg: LocalKmsConfig,
    hello: ProviderHello,
    sessions: Mutex<BTreeMap<NamespaceScope, KmsSession>>,
    /// The outcome of the last connect and `HELLO`; [`DataKmsStatus::Acquiring`] before the first.
    last: Mutex<DataKmsStatus>,
    /// The locked arena every DEK of this provider lands in, built on the first DEK request (none before: a provider
    /// that never asks for a key holds no locked pages).
    arena: OnceLock<DekArena>,
}

/// DEK slots of a provider's arena: 4 096 DEKs (128 KiB locked), the SEAM-15 §3.16 read-cache bound per namespace,
/// shared here by every scope of the provider (pooled write DEKs included).
pub const DEK_ARENA_SLOTS: usize = 4096;

impl core::fmt::Debug for KmsProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // the socket and the status only: the configuration holds the client key
        f.debug_struct("KmsProvider")
            .field("socket", &self.cfg.socket)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

/// The status a failed connect or `HELLO` leaves: the KMS's answer refusing the session (or the client role filter
/// refusing its purposes) is not admitted; anything before an answer is unreachable.
fn unavailability(e: &ClientError) -> Unavailable {
    match e {
        ClientError::SessionClosed(_)
        | ClientError::Refused { .. }
        | ClientError::RoleConfig(_) => Unavailable::NotAdmitted,
        _ => Unavailable::Unreachable,
    }
}

impl KmsProvider {
    /// A provider that has opened nothing yet ([`DataKmsStatus::Acquiring`]).
    #[must_use]
    pub fn new(cfg: LocalKmsConfig, hello: ProviderHello) -> Self {
        Self {
            cfg,
            hello,
            sessions: Mutex::new(BTreeMap::new()),
            last: Mutex::new(DataKmsStatus::Acquiring),
            arena: OnceLock::new(),
        }
    }

    /// The provider's arena, built on first use (fail closed: no arena, no DEK request).
    fn arena(&self) -> Result<&DekArena, ClientError> {
        if let Some(a) = self.arena.get() {
            return Ok(a);
        }
        let built = DekArena::new(DEK_ARENA_SLOTS).map_err(|e| {
            tracing::warn!(error = %e, "data-KMS: the locked DEK arena could not be built; no DEK is requested");
            ClientError::Key(KeyError::SecretMemory)
        })?;
        Ok(self.arena.get_or_init(|| built))
    }

    /// `IssueDekBatch` on `domain`'s scope (opening its session first if needed): `count` single-use DEKs for `bep`
    /// and record suite `suite`, each with its envelope values, in the provider's locked arena ([`KmsSession::issue_dek_batch`]).
    /// A session the call leaves unusable is closed, and the next call opens a new one.
    ///
    /// # Errors
    /// [`ClientError::Key`] with [`KeyError::AuthorityUnavailable`] when the session cannot be opened, or
    /// [`KeyError::SecretMemory`] when the arena cannot be built or is full; otherwise the session's errors.
    pub fn issue_dek_batch(
        &self,
        domain: KeyDomain,
        bep: BucketEncryptionProfileId,
        suite: u16,
        count: u16,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
    ) -> Result<DekBatch, ClientError> {
        let arena = self.arena()?;
        let scope = domain.scope();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let session = self
            .session(&mut sessions, scope)
            .map_err(ClientError::Key)?;
        let r = session.issue_dek_batch(domain, bep, suite, count, trace_context, clock, arena);
        if r.is_err() {
            sessions.remove(scope);
        }
        r
    }

    /// `UnwrapDeks` on `domain`'s scope: one DEK (in the provider's locked arena) or refusal status per item, in
    /// order ([`KmsSession::unwrap_deks`]).
    ///
    /// # Errors
    /// As [`KmsProvider::issue_dek_batch`].
    pub fn unwrap_deks(
        &self,
        domain: KeyDomain,
        items: &[UnwrapRequest],
        trace_context: [u8; TRACE_CONTEXT_LEN],
    ) -> Result<Vec<Unwrapped>, ClientError> {
        let arena = self.arena()?;
        let scope = domain.scope();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let session = self
            .session(&mut sessions, scope)
            .map_err(ClientError::Key)?;
        let r = session.unwrap_deks(domain, items, trace_context, arena);
        if r.is_err() {
            sessions.remove(scope);
        }
        r
    }

    /// (S4.12b part (b), nv-stx7's R1') [`Self::unwrap_deks`], and the scope's session's highest revocation sequence read
    /// under the same lock right after the answer (an `UnwrapDeks` never moves it, so it is the sequence the unwrap ran
    /// under). The caller compares it with [`Self::revocation_seq`] before it acts on what the DEKs opened.
    ///
    /// # Errors
    /// As [`Self::unwrap_deks`].
    pub fn unwrap_deks_observed(
        &self,
        domain: KeyDomain,
        items: &[UnwrapRequest],
        trace_context: [u8; TRACE_CONTEXT_LEN],
    ) -> Result<(Vec<Unwrapped>, u64), ClientError> {
        let arena = self.arena()?;
        let scope = domain.scope();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let session = self
            .session(&mut sessions, scope)
            .map_err(ClientError::Key)?;
        let r = session.unwrap_deks(domain, items, trace_context, arena);
        let seq = session.highest_revocation_seq();
        if r.is_err() {
            sessions.remove(scope);
        }
        r.map(|answers| (answers, seq))
    }

    /// (S4.12b part (b), nv-stx7's R1') Read only: the highest revocation sequence of `scope`'s open session, or `None`
    /// when no session is open for it (none was, or the last call closed it). Opens nothing and sends nothing. Known
    /// limit: the sequence moves only on `HELLO_ACK` and lease grants ([`KmsSession::highest_revocation_seq`]).
    #[must_use]
    pub fn revocation_seq(&self, scope: &NamespaceScope) -> Option<u64> {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(scope)
            .map(KmsSession::highest_revocation_seq)
    }

    /// `RewrapEnvelopes` on `domain`'s scope: one new WRAPPED_DEK value or refusal status per item, in order
    /// ([`KmsSession::rewrap_envelopes`]). No DEK reaches this process.
    ///
    /// # Errors
    /// [`ClientError::Key`] with [`KeyError::AuthorityUnavailable`] when the session cannot be opened; otherwise the
    /// session's errors.
    pub fn rewrap_envelopes(
        &self,
        domain: KeyDomain,
        to: KeyVersion,
        items: &[RewrapRequest],
        trace_context: [u8; TRACE_CONTEXT_LEN],
    ) -> Result<Vec<Rewrapped>, ClientError> {
        let scope = domain.scope();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let session = self
            .session(&mut sessions, scope)
            .map_err(ClientError::Key)?;
        let r = session.rewrap_envelopes(domain, to, items, trace_context);
        if r.is_err() {
            sessions.remove(scope);
        }
        r
    }

    /// (S4.14 keys-list e2e; SEAM-14 owner ruling R2) The `KeyAuthorityId` and the deciding `KmsMemberId` the KMS
    /// named in `HELLO_ACK` on `scope`'s session (opened first if needed): the audience and member a cluster-authority
    /// `KmsAdminAssertion` binds. Learned from the KMS only, never configured.
    ///
    /// # Errors
    /// [`KeyError::AuthorityUnavailable`]: no session could be opened, or its `HELLO_ACK` named no usable authority.
    pub fn key_authority(
        &self,
        scope: &NamespaceScope,
    ) -> Result<
        (
            nv_stx_types::id::KeyAuthorityId,
            nv_stx_types::id::KmsMemberId,
        ),
        KeyError,
    > {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let session = self.session(&mut sessions, scope)?;
        session
            .key_authority()
            .ok_or(KeyError::AuthorityUnavailable)
    }

    /// (nv-stx7's SEAM-15 ruling Q4, 22 November 2026) The SEAM-02 `KeyAuthorityRef` (authority, custody, transport)
    /// and the deciding `KmsMemberId` of `scope`'s session (opened first if needed), read only from that session's
    /// `HELLO_ACK` ([`KmsSession::key_authority_ref`]): a reconnect yields the new session's values, never a cached or
    /// default one. (nv-stx7's SEAM-15 condition Q4 (d)) Called by nv-stx-storage only, which maps the error to
    /// `503 ERR_DEPENDENCY_UNAVAILABLE`.
    ///
    /// # Errors
    /// [`KeyError::AuthorityUnavailable`]: no session could be opened, or the session has no usable value.
    pub fn key_authority_ref(
        &self,
        scope: &NamespaceScope,
    ) -> Result<
        (
            nv_stx_types::profile::KeyAuthorityRef,
            nv_stx_types::id::KmsMemberId,
        ),
        KeyError,
    > {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let session = self.session(&mut sessions, scope)?;
        // SEAM-15 INV-KEY-03: no session or no value is an explicit failure, never a default authority or custody
        session
            .key_authority_ref()
            .ok_or(KeyError::AuthorityUnavailable)
    }

    /// The data-KMS status: whether the last connect and `HELLO` succeeded.
    #[must_use]
    pub fn status(&self) -> DataKmsStatus {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens `scope`'s session if it has none (connect, `kms-mtls-v1`, `HELLO`), recording the outcome in
    /// [`Self::status`]. A start-up probe; nothing is requested on the session.
    ///
    /// # Errors
    /// [`KeyError::AuthorityUnavailable`]: the KMS is unreachable or refused the session (the cause is logged and
    /// reported by [`Self::status`]).
    pub fn probe(&self, scope: &NamespaceScope) -> Result<(), KeyError> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        self.session(&mut sessions, scope).map(|_| ())
    }

    /// Acquires a lease's identifiers on `scope`'s session, opening it first if needed. A session the call leaves
    /// unusable is closed, and the next call opens a new one.
    ///
    /// # Errors
    /// [`ClientError::Key`] with [`KeyError::AuthorityUnavailable`] when the session cannot be opened (fail closed);
    /// otherwise [`KmsSession::acquire`]'s errors.
    pub fn acquire(
        &self,
        scope: &NamespaceScope,
        req: &mut LeaseRequest,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
    ) -> Result<Lease, ClientError> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let session = self
            .session(&mut sessions, scope)
            .map_err(ClientError::Key)?;
        let r = session.acquire(req, trace_context, clock);
        if r.is_err() {
            sessions.remove(scope);
        }
        r
    }

    /// A leased working key of `purpose` in `scope` (S4.15 MV-a; [`crate::working::WorkingKeySource`]), through the
    /// scope's session's [`KmsSession::acquire_working_key`]: the key lands in its own locked slot. A failed call drops
    /// the scope's session, as every other call does.
    ///
    /// # Errors
    /// [`KeyError::ModeNotSupported`] for a purpose without a leased working key (no session is opened);
    /// [`KmsSession::acquire_working_key`]'s errors.
    pub fn lease_working_key(
        &self,
        scope: &NamespaceScope,
        purpose: KeyPurpose,
        ops: KeyOps,
        selector: KeySelector,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
    ) -> Result<WorkingKeyLease, ClientError> {
        let domain = crate::working::working_domain(scope, purpose)?;
        let mut req = LeaseRequest::new(
            domain,
            selector,
            ops,
            ReleaseMode::LeasedWorkingKey,
            crate::working::WORKING_KEY_TTL_MS,
        )
        .map_err(ClientError::Key)?;
        self.acquire_working_key(scope, &mut req, trace_context, clock)
            .map(|(lease, key)| WorkingKeyLease::new(lease, key))
    }

    /// (S4.12b C2b-2) Acquires a leased working key on `scope`'s session, opening it first if needed
    /// ([`KmsSession::acquire_working_key`]): the lease and the key, which lives in its own locked slot. A session the
    /// call leaves unusable is closed, and the next call opens a new one.
    ///
    /// # Errors
    /// [`ClientError::Key`] with [`KeyError::AuthorityUnavailable`] when the session cannot be opened (fail closed);
    /// otherwise [`KmsSession::acquire_working_key`]'s errors.
    pub fn acquire_working_key(
        &self,
        scope: &NamespaceScope,
        req: &mut LeaseRequest,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
    ) -> Result<(Lease, WorkingKey), ClientError> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let session = self
            .session(&mut sessions, scope)
            .map_err(ClientError::Key)?;
        // the S4.12b C2b-1 mode-1 lease: the key lands in its own locked slot of the purpose's length
        let r = session.acquire_working_key(req, trace_context, clock);
        if r.is_err() {
            sessions.remove(scope);
        }
        r
    }

    fn session<'a>(
        &self,
        sessions: &'a mut BTreeMap<NamespaceScope, KmsSession>,
        scope: &NamespaceScope,
    ) -> Result<&'a mut KmsSession, KeyError> {
        if !sessions.contains_key(scope) {
            let opened = KmsSession::connect(&self.cfg, self.hello.params(*scope));
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            match opened {
                Ok(s) => {
                    *last = DataKmsStatus::Ready;
                    if sessions.len() >= MAX_SESSIONS {
                        sessions.pop_first();
                    }
                    sessions.insert(*scope, s);
                }
                Err(e) => {
                    let why = unavailability(&e);
                    *last = DataKmsStatus::Unavailable(why);
                    tracing::warn!(
                        data_kms = "unavailable",
                        reason = why.as_str(),
                        error = ?e,
                        socket = %self.cfg.socket.display(),
                        "data-KMS session refused or unreachable; every key-using request fails closed"
                    );
                    // SEAM-15 INV-KEY-03: no session is an explicit failure, never the raw path or another authority
                    return Err(KeyError::AuthorityUnavailable);
                }
            }
        }
        sessions
            .get_mut(scope)
            .ok_or(KeyError::AuthorityUnavailable)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn hello(mode: DecisionMode, epoch: u64) -> Result<ProviderHello, HelloRefused> {
        ProviderHello::storage(
            NodeId::from_bytes([0x22; 16]).unwrap(),
            InstanceId::from_bytes([0x33; 16]).unwrap(),
            1,
            b"decision".to_vec(),
            mode,
            epoch,
        )
    }

    /// Storage's HELLO takes its node mode from its verified decision: development with the decision's epoch,
    /// production with epoch 0 (never the epoch the decision carries); a development decision with epoch 0 has no HELLO.
    #[test]
    fn storage_hello_takes_the_mode_and_epoch_of_its_decision() {
        let dev = hello(DecisionMode::Development, 5).unwrap();
        assert_eq!(
            (dev.node_mode, dev.development_epoch),
            (NODE_MODE_DEVELOPMENT, 5)
        );
        assert_eq!(dev.role, KmsClientRole::Storage);
        assert_eq!(
            dev.purposes,
            vec![
                KeyPurpose::ObjectRecord,
                KeyPurpose::ManifestAuth,
                KeyPurpose::Fingerprint,
                KeyPurpose::MetadataValue
            ]
        );
        let prod = hello(DecisionMode::Production, 5).unwrap();
        assert_eq!(
            (prod.node_mode, prod.development_epoch),
            (NODE_MODE_PRODUCTION, 0)
        );
        assert_eq!(
            hello(DecisionMode::Development, 0).unwrap_err(),
            HelloRefused::DevelopmentEpochZero
        );
        let p = dev.params(NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x44; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x55; 16]).unwrap(),
        });
        assert_eq!(
            (p.node_mode, p.development_epoch),
            (NODE_MODE_DEVELOPMENT, 5)
        );
        assert!(p.lb_ingress.is_empty());
    }

    /// S4.12b part (b) (nv-stx7's R1'): the revocation-sequence getter is read only. A provider with no session for a
    /// scope answers `None` and opens nothing (its status stays `Acquiring`: no connect was attempted), and the
    /// `Absent` handle answers `None` with no call.
    #[test]
    fn the_revocation_seq_getter_reads_only_and_answers_none_without_a_session() {
        use crate::session::{ClientKey, LocalKmsConfig};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let local = LocalKmsConfig {
            socket: std::env::temp_dir().join(format!(
                "nvstx-kms-client-seq-{}-nobody-listens.sock",
                std::process::id()
            )),
            pinned_root: CertificateDer::from(vec![0u8; 4]),
            expected_kms_uri: "spiffe://dev-test/kms".to_owned(),
            chain: vec![CertificateDer::from(vec![0u8; 4])],
            key: ClientKey::Der(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0u8; 4]))),
            io_timeout: std::time::Duration::from_millis(50),
            call_deadline_ms: 50,
        };
        let provider = KmsProvider::new(local, hello(DecisionMode::Development, 5).unwrap());
        let scope = NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x44; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x55; 16]).unwrap(),
        };
        assert_eq!(provider.revocation_seq(&scope), None);
        assert_eq!(
            provider.status(),
            DataKmsStatus::Acquiring,
            "the getter attempted no connect"
        );
        assert_eq!(
            crate::KeyProviderHandle::Absent.revocation_seq(&scope),
            None
        );
    }
}
