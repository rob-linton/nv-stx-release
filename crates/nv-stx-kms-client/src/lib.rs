//! `nv-stx-kms-client`: KeyProvider trait and the nv-stx-kms client (SEAM-15).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-15-key-provider.md`.
//! Bodies arrive with the work packages that own this crate. So far (WP-D0-13 task 7): [`KeyProviderHandle::Absent`],
//! the handle of a service whose key-consumer set is empty, which makes no key call, opens no session and reports the
//! data-KMS `not_used` (SEAM-15 §3.9, INV-KEY-02; the DEV-0 row).
//!
//! WP-D3-15 slice 1: [`session::KmsSession`], a blocking `nvkms/1` client of the colocated KMS on `kms.local`
//! (`kms-mtls-v1`, `HELLO`, `AcquireLease`), and [`lease::Lease`], a grant's identifiers with a `local_deadline` on
//! the monotonic clock that nothing moves later. No key material, cache or renewal scheduler yet.
//!
//! WP-M0-20 task 4c slice 1: [`KeyProviderHandle::Present`] over [`provider::KmsProvider`], a configured `kms.local`
//! authority with one lazily opened session per namespace scope, whose [`DataKmsStatus`] says whether the last connect
//! and `HELLO` succeeded. It serves no key-using request yet: [`KeyProviderHandle::admit`] refuses every one.
//!
//! SEAM-15 OD-KEY-07 (b), slice 1: [`secret::DekArena`], the client's locked, non-dumpable arena from the shared
//! `nv-stx-secret-mem` crate, built fail closed.
//!
//! WP-M0-20 task 4c slice 2a: pool-mode DEKs. [`KeyProviderHandle::issue_dek_batch`] and
//! [`KeyProviderHandle::unwrap_deks`] receive DEKs over `nvkm/1` (`IssueDekBatch`, `UnwrapDeks`) into that arena; their
//! bytes reach only a [`secret::KeyImportSink`]. `Absent` makes no call. [`KeyProviderHandle::admit`] still refuses
//! every key-using request until storage consumes them (slice 2b).
#![forbid(unsafe_code)]

use std::sync::Arc;

pub mod filter;
pub mod lease;
pub mod pool;
pub mod provider;
pub mod secret;
pub mod session;
pub mod working;

/// The key-version retirement timing constants (S4.3), shared with the KMS.
pub use nv_stx_kms_proto::retire;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-15-key-provider.md`).
pub const SEAM_VERSION: &str = "1.0";

/// A service's key provider (SEAM-15 §3.9).
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub enum KeyProviderHandle {
    /// No selected consumer for this role: no session, no secret memory, no readiness probe.
    #[default]
    Absent,
    /// A configured data-KMS ([`provider::KmsProvider`]), shared by every clone of the handle.
    Present(Arc<provider::KmsProvider>),
}

impl PartialEq for KeyProviderHandle {
    /// `Absent` equals `Absent`; two `Present` handles are equal when they share one provider.
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Absent, Self::Absent) => true,
            (Self::Present(a), Self::Present(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for KeyProviderHandle {}

/// A refusal of the key path, before any provider call (SEAM-15 client-only `KeyError` values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The request selects a key-using feature and no key authority is configured: an explicit failure, never a
    /// fallback to the raw path.
    NotConfigured,
    /// The lease's `local_deadline` has passed: nothing may use it, and only a new `AcquireLease` with full checks
    /// gives a usable lease (SEAM-15 INV-KEY-07).
    LeaseExpired,
    /// A grant's authority stamp or revocation sequence is lower than one already seen (SEAM-15 INV-KEY-08).
    StaleAuthority,
    /// The release mode would deliver a working key where none can land: a purpose without one (`key-record-verify`),
    /// a call that does not read material ([`session::KmsSession::acquire`]; only
    /// [`session::KmsSession::acquire_working_key`] lands one in a locked slot, SEAM-15 INV-KEY-12), or a
    /// [`working::WorkingKeySource`] purpose other than `metadata-value` and `audit-seal`.
    ModeNotSupported,
    /// The OS random source could not mint a request ID: no request is made.
    RequestIdUnavailable,
    /// A data-KMS is configured but unreachable, or it did not admit this service's session: the key-using request
    /// fails closed, never on the raw path or another authority (SEAM-15 INV-KEY-03).
    AuthorityUnavailable,
    /// The data-KMS is configured, but no key-using consumer of it exists yet (storage's CP-011 path arrives in slice
    /// 2b): the request fails closed (SEAM-15 §6 client-only `PurposeNotImplemented`).
    PurposeNotImplemented,
    /// The locked arena could not be built, is full, or a slot could not be read: no key is requested or held
    /// outside it (SEAM-15 INV-KEY-12, fail closed).
    SecretMemory,
}

/// The data-KMS status a service reports (SEAM-15 §6 status row; the §3.23 values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DataKmsStatus {
    /// No key consumer is configured: the data-KMS is not used, which is not unhealthy (INV-KEY-02).
    NotUsed,
    /// Configured; no session has been opened yet.
    Acquiring,
    /// Configured; the last connect and `HELLO` succeeded.
    Ready,
    /// Configured; the last connect or `HELLO` failed, and every key-using request fails closed.
    Unavailable(Unavailable),
}

/// Why a configured data-KMS is unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unavailable {
    /// No session: the socket, the handshake or the transport check failed before the KMS answered `HELLO`.
    Unreachable,
    /// The KMS answered `HELLO` with a refusal (for example `DENIED_ADMISSION`), or the client role filter refused the
    /// session's purposes.
    NotAdmitted,
}

impl Unavailable {
    /// The reason's report name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::NotAdmitted => "not_admitted",
        }
    }
}

impl DataKmsStatus {
    /// The status's report name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotUsed => "not_used",
            Self::Acquiring => "acquiring",
            Self::Ready => "ready",
            Self::Unavailable(_) => "unavailable",
        }
    }

    /// The unavailability reason's report name, for [`Self::Unavailable`] only.
    #[must_use]
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Unavailable(u) => Some(u.as_str()),
            _ => None,
        }
    }
}

impl KeyProviderHandle {
    /// The handle for a key-consumer set: an empty set gives [`Self::Absent`] (SEAM-15 §3.9 "Nothing selected").
    #[must_use]
    pub fn for_consumers(consumers: usize) -> Option<Self> {
        (consumers == 0).then_some(Self::Absent)
    }

    /// The data-KMS status this handle reports.
    #[must_use]
    pub fn status(&self) -> DataKmsStatus {
        match self {
            Self::Absent => DataKmsStatus::NotUsed,
            Self::Present(p) => p.status(),
        }
    }

    /// Admits one request on the key path. `selected` says whether the request's bucket selects a key-using feature
    /// (an encrypted profile). An unselected request proceeds with no key call (SEAM-15 INV-KEY-01, the raw-path
    /// rule); a selected one is refused: no provider is present, or the present one cannot serve it yet.
    ///
    /// # Errors
    /// For a `selected` request: [`KeyError::NotConfigured`] with an [`Self::Absent`] handle;
    /// [`KeyError::AuthorityUnavailable`] when the configured KMS's last connect or `HELLO` failed; otherwise
    /// [`KeyError::PurposeNotImplemented`] (no key-using consumer exists yet).
    pub fn admit(&self, selected: bool) -> Result<(), KeyError> {
        match (self, selected) {
            (_, false) => Ok(()),
            (Self::Absent, true) => Err(KeyError::NotConfigured),
            // SEAM-15 INV-KEY-03: a selected feature the provider cannot serve fails explicitly, never as plaintext
            (Self::Present(p), true) => match p.status() {
                DataKmsStatus::Unavailable(_) => Err(KeyError::AuthorityUnavailable),
                _ => Err(KeyError::PurposeNotImplemented),
            },
        }
    }

    /// [`Self::admit`] for a caller that seals and opens records itself (WP-M0-20 task 4c slice 2b: storage's
    /// `provider-cp-011` build, the one key-using consumer): an unselected request proceeds with no key call, and a
    /// selected one proceeds when a configured KMS has not failed its last connect or `HELLO`. The DEK requests that
    /// follow fail closed on their own if the KMS then refuses (SEAM-15 INV-KEY-03). A caller without a record sealer
    /// keeps [`Self::admit`], which refuses every selected request.
    ///
    /// # Errors
    /// For a `selected` request: [`KeyError::NotConfigured`] with an [`Self::Absent`] handle;
    /// [`KeyError::AuthorityUnavailable`] when the configured KMS's last connect or `HELLO` failed.
    pub fn admit_sealing(&self, selected: bool) -> Result<(), KeyError> {
        match (self, selected) {
            (_, false) => Ok(()),
            (Self::Absent, true) => Err(KeyError::NotConfigured),
            // SEAM-15 INV-KEY-03: a KMS known to be unavailable refuses before any byte, never a raw write
            (Self::Present(p), true) => match p.status() {
                DataKmsStatus::Unavailable(_) => Err(KeyError::AuthorityUnavailable),
                _ => Ok(()),
            },
        }
    }

    /// Pool-mode write DEKs (SEAM-15 §3.13 `IssueDekBatch`; slice 2a): `count` single-use DEKs for `bep` and record
    /// suite `suite` in the provider's locked arena, each with its envelope values. Taken one at a time with
    /// [`pool::DekBatch::next_write_key`].
    ///
    /// # Errors
    /// [`session::ClientError::Key`] with [`KeyError::NotConfigured`] on an [`Self::Absent`] handle, which makes no call
    /// (SEAM-15 INV-KEY-01, -03); otherwise [`provider::KmsProvider::issue_dek_batch`]'s errors.
    pub fn issue_dek_batch(
        &self,
        domain: nv_stx_kms_proto::keyref::KeyDomain,
        bep: nv_stx_types::id::BucketEncryptionProfileId,
        suite: u16,
        count: u16,
        trace_context: [u8; nv_stx_kms_proto::messages::TRACE_CONTEXT_LEN],
        clock: &dyn nv_stx_locks::MonotonicClock,
    ) -> Result<pool::DekBatch, session::ClientError> {
        match self {
            Self::Absent => Err(session::ClientError::Key(KeyError::NotConfigured)),
            Self::Present(p) => p.issue_dek_batch(domain, bep, suite, count, trace_context, clock),
        }
    }

    /// Read DEKs (SEAM-15 §3.13 `UnwrapDeks`; slice 2a): one DEK in the provider's locked arena, or the item's
    /// refusal, per record envelope, in order.
    ///
    /// # Errors
    /// As [`Self::issue_dek_batch`].
    pub fn unwrap_deks(
        &self,
        domain: nv_stx_kms_proto::keyref::KeyDomain,
        items: &[pool::UnwrapRequest],
        trace_context: [u8; nv_stx_kms_proto::messages::TRACE_CONTEXT_LEN],
    ) -> Result<Vec<pool::Unwrapped>, session::ClientError> {
        match self {
            Self::Absent => Err(session::ClientError::Key(KeyError::NotConfigured)),
            Self::Present(p) => p.unwrap_deks(domain, items, trace_context),
        }
    }

    /// (S4.12b part (b), nv-stx7's R1') [`Self::unwrap_deks`] and the revocation sequence the unwrap ran under
    /// ([`provider::KmsProvider::unwrap_deks_observed`]).
    ///
    /// # Errors
    /// As [`Self::issue_dek_batch`].
    pub fn unwrap_deks_observed(
        &self,
        domain: nv_stx_kms_proto::keyref::KeyDomain,
        items: &[pool::UnwrapRequest],
        trace_context: [u8; nv_stx_kms_proto::messages::TRACE_CONTEXT_LEN],
    ) -> Result<(Vec<pool::Unwrapped>, u64), session::ClientError> {
        match self {
            Self::Absent => Err(session::ClientError::Key(KeyError::NotConfigured)),
            Self::Present(p) => p.unwrap_deks_observed(domain, items, trace_context),
        }
    }

    /// (S4.12b part (b), nv-stx7's R1') Read only: `scope`'s session's highest revocation sequence, `None` with no open
    /// session or an [`Self::Absent`] handle ([`provider::KmsProvider::revocation_seq`]). Opens nothing.
    #[must_use]
    pub fn revocation_seq(&self, scope: &nv_stx_types::scope::NamespaceScope) -> Option<u64> {
        match self {
            Self::Absent => None,
            Self::Present(p) => p.revocation_seq(scope),
        }
    }

    /// Move record envelopes to version `to` of their key (SEAM-15 §3.13 `RewrapEnvelopes`; S4.3): one new WRAPPED_DEK
    /// value, or the item's refusal, per envelope, in order. No DEK reaches this process.
    ///
    /// # Errors
    /// As [`Self::issue_dek_batch`].
    pub fn rewrap_envelopes(
        &self,
        domain: nv_stx_kms_proto::keyref::KeyDomain,
        to: nv_stx_kms_proto::keyref::KeyVersion,
        items: &[pool::RewrapRequest],
        trace_context: [u8; nv_stx_kms_proto::messages::TRACE_CONTEXT_LEN],
    ) -> Result<Vec<pool::Rewrapped>, session::ClientError> {
        match self {
            Self::Absent => Err(session::ClientError::Key(KeyError::NotConfigured)),
            Self::Present(p) => p.rewrap_envelopes(domain, to, items, trace_context),
        }
    }
}

impl working::WorkingKeySource for KeyProviderHandle {
    /// A leased working key (S4.15 MV-a; SEAM-15 §3.13 `AcquireLease`, mode `leased-working-key`) in the provider's
    /// locked arena. An [`Self::Absent`] handle makes no call (SEAM-15 INV-KEY-01, -03).
    fn lease_working_key(
        &self,
        scope: &nv_stx_types::scope::NamespaceScope,
        purpose: nv_stx_kms_proto::registry::KeyPurpose,
        ops: nv_stx_kms_proto::registry::KeyOps,
        selector: nv_stx_kms_proto::lease_types::KeySelector,
        trace_context: [u8; nv_stx_kms_proto::messages::TRACE_CONTEXT_LEN],
        clock: &dyn nv_stx_locks::MonotonicClock,
    ) -> Result<working::WorkingKeyLease, session::ClientError> {
        match self {
            Self::Absent => Err(session::ClientError::Key(KeyError::NotConfigured)),
            Self::Present(p) => {
                p.lease_working_key(scope, purpose, ops, selector, trace_context, clock)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn an_empty_consumer_set_is_absent_and_not_used() {
        let h = KeyProviderHandle::for_consumers(0).unwrap();
        assert_eq!(h, KeyProviderHandle::Absent);
        assert_eq!(h.status().as_str(), "not_used");
        assert_eq!(KeyProviderHandle::for_consumers(1), None);
    }

    #[test]
    fn absent_admits_the_raw_path_and_refuses_a_selected_feature() {
        let h = KeyProviderHandle::default();
        assert_eq!(h.admit(false), Ok(()));
        assert_eq!(h.admit(true), Err(KeyError::NotConfigured));
        // slice 2b: a record-sealing caller is refused the same way when no KMS is configured
        assert_eq!(h.admit_sealing(false), Ok(()));
        assert_eq!(h.admit_sealing(true), Err(KeyError::NotConfigured));
    }

    /// SEAM-15 INV-KEY-01/-03, slice 2a. DENY: an `Absent` handle refuses `IssueDekBatch`, `UnwrapDeks` and (S4.3)
    /// `RewrapEnvelopes` with
    /// `NotConfigured`; it has no provider, so no session, socket or arena exists for the call to use.
    #[test]
    fn absent_refuses_dek_requests_without_a_call() {
        use nv_stx_kms_proto::keyref::KeyDomain;
        use nv_stx_kms_proto::registry::KeyPurpose;
        use nv_stx_types::id::{BucketEncryptionProfileId, NamespaceId, TenantId};
        use nv_stx_types::scope::NamespaceScope;
        struct NoClock;
        impl nv_stx_locks::MonotonicClock for NoClock {
            fn boottime_ns(&self) -> u64 {
                panic!("an Absent handle read the clock")
            }
        }
        let h = KeyProviderHandle::Absent;
        let scope = NamespaceScope {
            tenant: TenantId::from_bytes([1; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
        };
        let sd = nv_stx_types::id::SecurityDomainId::from_bytes([4; 16]).unwrap();
        let domain = KeyDomain::new(scope, Some(sd), KeyPurpose::ObjectRecord).unwrap();
        let bep = BucketEncryptionProfileId::from_bytes([3; 16]).unwrap();
        let issued = h.issue_dek_batch(domain, bep, 1, 1, [0; 32], &NoClock);
        assert!(matches!(
            issued,
            Err(session::ClientError::Key(KeyError::NotConfigured))
        ));
        let unwrapped = h.unwrap_deks(domain, &[], [0; 32]);
        assert!(matches!(
            unwrapped,
            Err(session::ClientError::Key(KeyError::NotConfigured))
        ));
        let to = nv_stx_kms_proto::keyref::KeyVersion::new(2).unwrap();
        let rewrapped = h.rewrap_envelopes(domain, to, &[], [0; 32]);
        assert!(matches!(
            rewrapped,
            Err(session::ClientError::Key(KeyError::NotConfigured))
        ));
    }

    #[test]
    fn data_kms_status_report_names() {
        assert_eq!(DataKmsStatus::NotUsed.as_str(), "not_used");
        assert_eq!(DataKmsStatus::NotUsed.reason(), None);
        assert_eq!(DataKmsStatus::Acquiring.as_str(), "acquiring");
        assert_eq!(DataKmsStatus::Ready.as_str(), "ready");
        assert_eq!(DataKmsStatus::Ready.reason(), None);
        let down = DataKmsStatus::Unavailable(Unavailable::Unreachable);
        assert_eq!(
            (down.as_str(), down.reason()),
            ("unavailable", Some("unreachable"))
        );
        let refused = DataKmsStatus::Unavailable(Unavailable::NotAdmitted);
        assert_eq!(refused.reason(), Some("not_admitted"));
    }
}
