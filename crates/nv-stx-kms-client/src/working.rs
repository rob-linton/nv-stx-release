//! Leased working keys (SEAM-15 §3.6 mode 1 `leased-working-key`; S4.15 MV-a): the provider-level port of a
//! `metadata-value` (or `audit-seal`) lease, whose grant carries the purpose's 32-byte working key in a `SECRET_BODY`
//! frame. The lease itself is [`crate::session::KmsSession::acquire_working_key`] (S4.12b C2b-1); this module adds the
//! per-namespace provider call, the release guard and the test double.
//!
//! The key lands in its own locked, non-dumpable slot ([`crate::secret::WorkingKey`]) straight from the wiped frame
//! buffer and is held by a [`WorkingKeyLease`]: not `Clone`, redacted `Debug`, no byte accessor. Its
//! one way out is [`WorkingKeyLease::expose_to`], behind the lease's release guard: the `local_deadline`
//! (SEAM-15 INV-KEY-07, INV-KEY-30) read on the caller's monotonic clock, as CP-011 takes its DEKs
//! (`DekBatch::next_write_key`). No `KeyUseEpoch` exists in this crate yet (revocation notices are not consumed on
//! this path), so the guard is the deadline alone; a revoked key stays usable locally until its deadline, as for
//! every other lease of this client today.
//!
//! [`WorkingKeySource`] is the port a consumer holds (CP-019 metadata-value sealing, through nv-stx-storage):
//! [`crate::KeyProviderHandle`] implements it over the data-KMS, and, behind feature `test-provider`,
//! [`test_provider::TestWorkingKeys`] implements it in process for unit tests.

use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef};
use nv_stx_kms_proto::lease_types::KeySelector;
use nv_stx_kms_proto::messages::TRACE_CONTEXT_LEN;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose};
use nv_stx_locks::MonotonicClock;
use nv_stx_types::scope::NamespaceScope;

use crate::KeyError;
use crate::lease::{Lease, MonoInstant};
use crate::secret::{KeyImportSink, WorkingKey};
use crate::session::ClientError;

/// The TTL a working-key lease asks for; the KMS clamps it to the policy's `max_ttl_ms` (900 s in development).
pub const WORKING_KEY_TTL_MS: u32 = 900_000;

/// Whether a [`WorkingKeySource`] leases `purpose`'s working key: `metadata-value` and `audit-seal`, the namespace-wide
/// purposes whose consumer holds a 32-byte working key per namespace. A session-level mode-1 lease
/// ([`crate::session::KmsSession::acquire_working_key`]) admits every purpose with a working key; this port is narrower.
#[must_use]
pub const fn leases_working_key(purpose: KeyPurpose) -> bool {
    matches!(purpose, KeyPurpose::MetadataValue | KeyPurpose::AuditSeal)
}

/// A granted working key and its lease. Not `Clone`; `Debug` names the lease and never the key; the key is wiped when
/// this drops ([`WorkingKey`] zeroizes its slot).
pub struct WorkingKeyLease {
    lease: Lease,
    key: WorkingKey,
}

impl core::fmt::Debug for WorkingKeyLease {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WorkingKeyLease")
            .field("key", self.lease.key())
            .field("deadline", &self.lease.deadline())
            .field("working_key", &"<redacted>")
            .finish()
    }
}

impl WorkingKeyLease {
    pub(crate) fn new(lease: Lease, key: WorkingKey) -> WorkingKeyLease {
        WorkingKeyLease { lease, key }
    }

    /// The lease (its `KeyRef`, operations, TTL and `local_deadline`).
    #[must_use]
    pub const fn lease(&self) -> &Lease {
        &self.lease
    }

    /// The leased key version: key ID and version, which a sealed value records so its opener can ask for exactly
    /// this version ([`KeySelector::Exact`]).
    #[must_use]
    pub const fn key(&self) -> &KeyRef {
        self.lease.key()
    }

    /// The `local_deadline`; a consumer re-leases before it.
    #[must_use]
    pub const fn deadline(&self) -> MonoInstant {
        self.lease.deadline()
    }

    /// Hands the 32-byte working key to `sink`, read in place from its locked slot, if the release guard admits it at
    /// `clock`'s reading. The sink builds its own key state (an HKDF or AES-GCM key in aws-lc's memory; the caller
    /// tags that site with the SEAM-15 OD-KEY-23 comment).
    ///
    /// # Errors
    /// [`KeyError::LeaseExpired`] at or after the deadline: the sink is not called. [`KeyError::SecretMemory`] when
    /// the slot cannot be read.
    pub fn expose_to(
        &self,
        clock: &dyn MonotonicClock,
        sink: &mut dyn KeyImportSink,
    ) -> Result<(), KeyError> {
        // SEAM-15 INV-KEY-28: the release guard runs before any key byte leaves the slot (deadline only: module docs)
        self.lease.check_live_on(clock)?;
        self.key.expose_to(sink)
    }
}

/// The source of leased working keys a consumer holds (S4.15: CP-019's value sealer in nv-stx-storage).
pub trait WorkingKeySource: core::fmt::Debug + Send + Sync {
    /// Leases `purpose`'s working key of `scope` for `ops`: the current `Active` version
    /// ([`KeySelector::CurrentForWrite`], to seal) or exactly the version a sealed value names
    /// ([`KeySelector::Exact`], to open, `Active` or `DecryptOnly`).
    ///
    /// # Errors
    /// [`ClientError::Key`] with [`KeyError::NotConfigured`] when no key authority is configured (no call is made);
    /// [`KeyError::ModeNotSupported`] for a purpose without a leased working key; otherwise the authority's refusal or
    /// failure, each fail-closed.
    fn lease_working_key(
        &self,
        scope: &NamespaceScope,
        purpose: KeyPurpose,
        ops: KeyOps,
        selector: KeySelector,
        trace_context: [u8; TRACE_CONTEXT_LEN],
        clock: &dyn MonotonicClock,
    ) -> Result<WorkingKeyLease, ClientError>;
}

/// The key domain of `purpose`'s working key in `scope`: namespace-wide, no security domain.
pub(crate) fn working_domain(
    scope: &NamespaceScope,
    purpose: KeyPurpose,
) -> Result<KeyDomain, ClientError> {
    if !leases_working_key(purpose) {
        return Err(ClientError::Key(KeyError::ModeNotSupported));
    }
    KeyDomain::new(*scope, None, purpose).map_err(|_| ClientError::Key(KeyError::ModeNotSupported))
}

/// An in-process [`WorkingKeySource`] for unit tests (feature `test-provider`, and this crate's own tests; a consumer
/// enables it on its dev-dependency only, so it never reaches a release build: SEAM-15
/// `TestKeyProvider` rule). Each (scope, purpose) gets one fresh random working key of the purpose's length at version
/// 1 from the OS-backed generator, held in a locked slot, and each lease a [`WorkingKey`] copied slot to slot; leases run [`WORKING_KEY_TTL_MS`] from the clock's reading. A scope it was not
/// given refuses ([`KeyError::AuthorityUnavailable`]), as an unassigned namespace would.
#[cfg(any(test, feature = "test-provider"))]
pub mod test_provider {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, PoisonError};

    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use nv_stx_kms_proto::keyref::{KeyRef, KeyVersion};
    use nv_stx_kms_proto::lease_types::{AuthorityStamp, KeySelector};
    use nv_stx_kms_proto::messages::{TRACE_CONTEXT_LEN, working_key_len};
    use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, ReleaseMode};
    use nv_stx_locks::MonotonicClock;
    use nv_stx_types::id::{KeyAuthorityId, KeyId, KmsMemberId, LeaseId};
    use nv_stx_types::scope::NamespaceScope;

    use super::{WORKING_KEY_TTL_MS, WorkingKeyLease, WorkingKeySource, working_domain};
    use crate::KeyError;
    use crate::lease::{GrantFacts, Lease, MonoInstant};
    use crate::secret::{SecretSlot, land_working_key, working_key_slot};
    use crate::session::ClientError;

    /// The in-process working-key authority of a test.
    pub struct TestWorkingKeys {
        authority: KeyAuthorityId,
        scopes: Vec<NamespaceScope>,
        keys: Mutex<BTreeMap<(NamespaceScope, u16), (KeyId, SecretSlot)>>,
        calls: AtomicUsize,
    }

    impl core::fmt::Debug for TestWorkingKeys {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("TestWorkingKeys")
                .field("scopes", &self.scopes.len())
                .field("calls", &self.calls())
                .finish_non_exhaustive()
        }
    }

    fn random16() -> Result<[u8; 16], KeyError> {
        let mut b = [0u8; 16];
        SystemRandom::new()
            .fill(&mut b)
            .map_err(|_| KeyError::RequestIdUnavailable)?;
        Ok(b)
    }

    impl TestWorkingKeys {
        /// An authority serving working keys for `scopes` only.
        ///
        /// # Errors
        /// [`KeyError::RequestIdUnavailable`] when the random source fails.
        pub fn new(scopes: &[NamespaceScope]) -> Result<TestWorkingKeys, KeyError> {
            Ok(TestWorkingKeys {
                authority: KeyAuthorityId::from_bytes(random16()?)
                    .map_err(|_| KeyError::RequestIdUnavailable)?,
                scopes: scopes.to_vec(),
                keys: Mutex::new(BTreeMap::new()),
                calls: AtomicUsize::new(0),
            })
        }

        /// How many leases were asked for (an unselected path's oracle: it must stay 0).
        #[must_use]
        pub fn calls(&self) -> usize {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl WorkingKeySource for TestWorkingKeys {
        fn lease_working_key(
            &self,
            scope: &NamespaceScope,
            purpose: KeyPurpose,
            ops: KeyOps,
            selector: KeySelector,
            _trace_context: [u8; TRACE_CONTEXT_LEN],
            clock: &dyn MonotonicClock,
        ) -> Result<WorkingKeyLease, ClientError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let domain = working_domain(scope, purpose)?;
            if ops.is_empty() || !purpose.ops().contains(ops) {
                return Err(ClientError::Key(KeyError::ModeNotSupported));
            }
            if !self.scopes.contains(scope) {
                return Err(ClientError::Key(KeyError::AuthorityUnavailable));
            }
            let v1 = KeyVersion::new(1).map_err(|_| ClientError::Unexpected("version"))?;
            let len =
                working_key_len(purpose).ok_or(ClientError::Key(KeyError::ModeNotSupported))?;
            let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = match keys.entry((*scope, purpose.code())) {
                std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::btree_map::Entry::Vacant(v) => {
                    let mut slot = working_key_slot(len)
                        .map_err(|_| ClientError::Key(KeyError::SecretMemory))?;
                    slot.fill(|b| SystemRandom::new().fill(b))
                        .ok_or(ClientError::Key(KeyError::SecretMemory))?
                        .map_err(|_| ClientError::Key(KeyError::SecretMemory))?;
                    let id = KeyId::from_bytes(random16().map_err(ClientError::Key)?)
                        .map_err(|_| ClientError::Unexpected("key id"))?;
                    v.insert((id, slot))
                }
            };
            let key_id = entry.0;
            if let KeySelector::Exact { key_id: k, version } = selector
                && (k != key_id || version != v1)
            {
                // another namespace's or an unknown version reads as missing (KEY_UNAVAILABLE)
                return Err(ClientError::Key(KeyError::AuthorityUnavailable));
            }
            // the lease's own locked slot, filled slot to slot (as the session lands a granted key)
            let slot =
                working_key_slot(len).map_err(|_| ClientError::Key(KeyError::SecretMemory))?;
            let copy = entry
                .1
                .expose(|src| land_working_key(slot, src))
                .flatten()
                .ok_or(ClientError::Key(KeyError::SecretMemory))?;
            drop(keys);
            let anchor = MonoInstant::now(clock);
            let lease = Lease::from_grant(
                GrantFacts {
                    lease_id: LeaseId::from_bytes(random16().map_err(ClientError::Key)?)
                        .map_err(|_| ClientError::Unexpected("lease id"))?,
                    key: KeyRef::new(self.authority, domain, key_id, v1),
                    ops,
                    mode: ReleaseMode::LeasedWorkingKey,
                    stamp: AuthorityStamp::new(
                        1,
                        1,
                        KmsMemberId::from_bytes([1; 16])
                            .map_err(|_| ClientError::Unexpected("member"))?,
                    ),
                    policy_generation: 1,
                    revocation_seq: 0,
                    version_state: nv_stx_kms_proto::messages::VERSION_STATE_ACTIVE,
                    ttl_ms: WORKING_KEY_TTL_MS,
                },
                WORKING_KEY_TTL_MS,
                anchor,
            );
            Ok(WorkingKeyLease::new(lease, copy))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use std::sync::atomic::{AtomicU64, Ordering};

    use nv_stx_types::id::{NamespaceId, TenantId};

    use super::test_provider::TestWorkingKeys;
    use super::*;
    use crate::KeyProviderHandle;

    struct Clock(AtomicU64);
    impl MonotonicClock for Clock {
        fn boottime_ns(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    struct NoClock;
    impl MonotonicClock for NoClock {
        fn boottime_ns(&self) -> u64 {
            panic!("an Absent handle read the clock")
        }
    }

    /// A sink that keeps what it was given (the test's view of the key bytes).
    #[derive(Default)]
    struct Keep(Vec<u8>, usize);
    impl KeyImportSink for Keep {
        fn import(&mut self, key: &[u8]) {
            self.0 = key.to_vec();
            self.1 += 1;
        }
    }

    fn scope(n: u8) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
        }
    }

    const SEAL: KeyOps = KeyOps::SEAL;

    /// ALLOW: the test double leases a 32-byte metadata-value working key (current version to seal, the same version
    /// by exact selection to open), exposed only through the sink under the deadline guard. DENY: at the deadline the
    /// sink is never called; another purpose, another namespace and another version are refused; `Debug` names no
    /// key byte.
    #[test]
    fn test_double_leases_a_metadata_value_working_key_under_its_deadline() {
        let keys = TestWorkingKeys::new(&[scope(1)]).unwrap();
        let clock = Clock(AtomicU64::new(1_000_000_000));
        let lease = keys
            .lease_working_key(
                &scope(1),
                KeyPurpose::MetadataValue,
                SEAL,
                KeySelector::CurrentForWrite,
                [0; TRACE_CONTEXT_LEN],
                &clock,
            )
            .unwrap();
        assert_eq!(lease.key().domain().purpose(), KeyPurpose::MetadataValue);
        assert_eq!(lease.key().domain().security_domain(), None);
        assert_eq!(lease.key().version().get(), 1);
        let mut sealed = Keep::default();
        lease.expose_to(&clock, &mut sealed).unwrap();
        assert_eq!(
            sealed.0.len(),
            32,
            "the metadata-value working key is 32 bytes"
        );
        let shown = format!("{lease:?}");
        assert!(shown.contains("<redacted>"), "{shown}");
        let hex: String = sealed.0.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.contains(&hex[..8]), "key bytes in Debug: {shown}");

        // ALLOW: the version the sealed value names opens with the same key
        let open = keys
            .lease_working_key(
                &scope(1),
                KeyPurpose::MetadataValue,
                KeyOps::OPEN,
                KeySelector::Exact {
                    key_id: *lease.key().key_id(),
                    version: lease.key().version(),
                },
                [0; TRACE_CONTEXT_LEN],
                &clock,
            )
            .unwrap();
        let mut opened = Keep::default();
        open.expose_to(&clock, &mut opened).unwrap();
        assert_eq!(opened.0, sealed.0);

        // DENY: at the local deadline nothing leaves the slot
        clock
            .0
            .store(lease.deadline().as_nanos(), Ordering::Relaxed);
        let mut late = Keep::default();
        assert_eq!(
            lease.expose_to(&clock, &mut late),
            Err(KeyError::LeaseExpired)
        );
        assert_eq!(late.1, 0, "the sink was called after the deadline");

        // DENY: a purpose without a leased working key, another namespace, another version
        let refused = |scope: NamespaceScope, purpose, selector| {
            keys.lease_working_key(&scope, purpose, SEAL, selector, [0; 32], &clock)
                .err()
                .unwrap()
        };
        assert!(matches!(
            refused(
                scope(1),
                KeyPurpose::ObjectRecord,
                KeySelector::CurrentForWrite
            ),
            ClientError::Key(KeyError::ModeNotSupported)
        ));
        assert!(matches!(
            refused(
                scope(2),
                KeyPurpose::MetadataValue,
                KeySelector::CurrentForWrite
            ),
            ClientError::Key(KeyError::AuthorityUnavailable)
        ));
        let other_version = KeySelector::Exact {
            key_id: *lease.key().key_id(),
            version: nv_stx_kms_proto::keyref::KeyVersion::new(2).unwrap(),
        };
        assert!(matches!(
            refused(scope(1), KeyPurpose::MetadataValue, other_version),
            ClientError::Key(KeyError::AuthorityUnavailable)
        ));
        assert_eq!(keys.calls(), 5);
    }

    /// SEAM-15 INV-KEY-01/-03. DENY: an `Absent` handle refuses a working-key lease with `NotConfigured` and reads no
    /// clock (no session, socket or arena exists for the call).
    #[test]
    fn absent_handle_refuses_a_working_key_without_a_call() {
        let r = KeyProviderHandle::Absent.lease_working_key(
            &scope(1),
            KeyPurpose::MetadataValue,
            SEAL,
            KeySelector::CurrentForWrite,
            [0; TRACE_CONTEXT_LEN],
            &NoClock,
        );
        assert!(matches!(r, Err(ClientError::Key(KeyError::NotConfigured))));
    }
}
