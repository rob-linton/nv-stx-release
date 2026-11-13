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
//! `nv-stx-secret-mem` crate, built fail closed and not yet used by the session.
#![forbid(unsafe_code)]

use std::sync::Arc;

pub mod filter;
pub mod lease;
pub mod provider;
pub mod secret;
pub mod session;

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
    /// The release mode would deliver key material, which this client cannot hold before its locked arena
    /// (SEAM-15 OD-KEY-07).
    ModeNotSupported,
    /// The OS random source could not mint a request ID: no request is made.
    RequestIdUnavailable,
    /// A data-KMS is configured but unreachable, or it did not admit this service's session: the key-using request
    /// fails closed, never on the raw path or another authority (SEAM-15 INV-KEY-03).
    AuthorityUnavailable,
    /// The data-KMS is configured, but this client serves no key-using purpose yet (no consumer, no locked arena,
    /// OD-KEY-07): the request fails closed (SEAM-15 §6 client-only `PurposeNotImplemented`).
    PurposeNotImplemented,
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
}

#[cfg(test)]
mod tests {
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
