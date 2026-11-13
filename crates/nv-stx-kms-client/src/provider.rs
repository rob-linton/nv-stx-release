//! [`KmsProvider`]: the key provider of a service whose data-KMS is configured (`KeyProviderHandle::Present`, SEAM-15
//! §3.9; WP-M0-20 task 4c slice 1).
//!
//! It holds the `kms.local` configuration ([`LocalKmsConfig`]) and the service-wide `HELLO` inputs
//! ([`ProviderHello`]: role, node, instance and generation, the SEAM-13 admission result, node mode), and opens one
//! [`KmsSession`] per namespace scope lazily (a session is bound to one scope, SEAM-15 §3.12.4), at most
//! [`MAX_SESSIONS`] at a time. [`KmsProvider::status`] reports whether the last connect and `HELLO` succeeded, with the
//! SEAM-15 §3.23 status values ([`DataKmsStatus`]).
//!
//! Nothing requests key material in this slice: no CP-011 consumer exists and the client has no locked arena (OD-KEY-07),
//! so every key-using request of the kernel is refused ([`crate::KeyProviderHandle::admit`]). [`KmsProvider::acquire`]
//! asks for a lease's identifiers only. A session that cannot be opened fails closed with
//! [`KeyError::AuthorityUnavailable`]: never another authority, mode or the raw path (SEAM-15 INV-KEY-03).
//!
//! Every call is blocking and runs under one lock (one request at a time across scopes). Reconnects are not paced yet
//! (the SEAM-20 `kms.reconnect` profile arrives with the renewal scheduler) and idle sessions are not closed after
//! 600 s (§3.24); both are later slices.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use nv_stx_kms_proto::messages::TRACE_CONTEXT_LEN;
/// The proto codes [`ProviderHello`] names, re-exported so a service that holds a provider links only this client
/// (SEAM-01 §3.6: storage's artifact links `nv-stx-kms-client`).
pub use nv_stx_kms_proto::messages::{NODE_MODE_DEVELOPMENT, NODE_MODE_PRODUCTION};
pub use nv_stx_kms_proto::registry::{KeyPurpose, KmsClientRole};
use nv_stx_locks::MonotonicClock;
use nv_stx_types::id::{InstanceId, NodeId};
use nv_stx_types::scope::NamespaceScope;

use crate::lease::{Lease, LeaseRequest};
use crate::session::{ClientError, HelloParams, KmsSession, LocalKmsConfig};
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

/// The `Present` key provider: the configured `kms.local` authority and the sessions open to it.
pub struct KmsProvider {
    cfg: LocalKmsConfig,
    hello: ProviderHello,
    sessions: Mutex<BTreeMap<NamespaceScope, KmsSession>>,
    /// The outcome of the last connect and `HELLO`; [`DataKmsStatus::Acquiring`] before the first.
    last: Mutex<DataKmsStatus>,
}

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
        }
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

    fn session<'a>(
        &self,
        sessions: &'a mut BTreeMap<NamespaceScope, KmsSession>,
        scope: &NamespaceScope,
    ) -> Result<&'a mut KmsSession, KeyError> {
        if !sessions.contains_key(scope) {
            let opened = KmsSession::connect(&self.cfg, self.hello_for(*scope));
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

    fn hello_for(&self, scope: NamespaceScope) -> HelloParams {
        let h = &self.hello;
        HelloParams {
            scope,
            role: h.role,
            node_id: h.node_id,
            instance_id: h.instance_id,
            instance_generation: h.instance_generation,
            admission_result: h.admission_result.clone(),
            node_mode: h.node_mode,
            development_epoch: h.development_epoch,
            software_digest: h.software_digest,
            purposes: h.purposes.clone(),
            last_revocation_seq: 0,
            // SEAM-15 OD-KEY-04 (a): a storage-wide provider has no lb ingress purpose
            lb_ingress: Vec::new(),
        }
    }
}
