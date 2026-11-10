//! The namespace lifecycle state machine (SEAM-02 §3.15).
//!
//! DM owns the states, the suspension reason and the allowed transitions; the guards (grants, tenant state, fence
//! evidence, drained work) and the effects (endpoints, epochs, credentials, key domains) belong to the seams the
//! §3.15 table names, and run before and after [`NamespaceState::apply`]. This module is the pure transition
//! function: every pair the §3.15 table does not list is [`DomainError::IllegalTransition`] (INV-DM-28).

use crate::error::DomainError;

/// Why a namespace is `Suspended` (§3.15). Code 0 is invalid; codes are append-only and never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NamespaceSuspensionReason {
    /// Suspended by an operator (`suspend`, or a restore promoted into `Suspended`).
    Operator = 1,
    /// Fenced because the namespace was DR-promoted on another deployment (SEAM-24 §3.15.3; OD-DM-21).
    DrFenced = 2,
}

/// A namespace's lifecycle state (§3.15). `Suspended` always carries its reason, so a suspended state without one,
/// or a reason on any other state, cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NamespaceState {
    /// Created; its records are being committed. No runtime resources and no endpoint.
    Provisioning,
    /// Records committed (or a DR target registered); no endpoint published.
    Unavailable,
    /// Endpoint published; serving.
    Active,
    /// New access denied, capabilities fenced.
    Suspended(NamespaceSuspensionReason),
    /// Restore or DR promotion in progress; every customer operation rejected.
    Restoring,
    /// Draining work and expiring credentials before teardown.
    Deleting,
    /// Retired forever; the ID is never reused (INV-DM-27).
    Tombstoned,
}

/// An event that drives the namespace lifecycle (§3.15, the "Event" column and the diagram's creation abort).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum NamespaceEvent {
    /// Profile, policy root, credentials and service assignments are durable.
    RecordsCommitted = 1,
    /// Creation aborted before its records were committed; the ID is retired.
    CreationAborted = 2,
    /// Dependencies pass and the endpoint is published (NET).
    Publish = 3,
    /// Operator suspend.
    Suspend = 4,
    /// DR fence: this `NamespaceId` was DR-promoted on another deployment.
    DrFence = 5,
    /// Operator reactivate.
    Reactivate = 6,
    /// Restore promotion begins (staging ran while `Active` or `Suspended`).
    RestorePromotionBegins = 7,
    /// DR promotion begins on a registered DR target (old-authority fence evidence recorded).
    DrPromotionBegins = 8,
    /// Promotion complete; the namespace returns to `Active`.
    PromotionCompleteActive = 9,
    /// Promotion complete; the namespace returns to `Suspended` (`operator`).
    PromotionCompleteSuspended = 10,
    /// Delete.
    Delete = 11,
    /// Work drained, credentials expired, no retained protection remains.
    TeardownComplete = 12,
}

impl NamespaceState {
    /// The state a namespace is created in (`POST /v1/tenants/{tenant_id}/namespaces`).
    pub const CREATED: Self = Self::Provisioning;
    /// The state a DR target is registered in (SEAM-24 §3.15.3: the source `NamespaceId`, no endpoint).
    pub const DR_TARGET_REGISTERED: Self = Self::Unavailable;

    /// The state's code, carried in [`DomainError::IllegalTransition`]. `Suspended` is one state whatever its reason.
    pub const fn code(self) -> u16 {
        match self {
            Self::Provisioning => 1,
            Self::Unavailable => 2,
            Self::Active => 3,
            Self::Suspended(_) => 4,
            Self::Restoring => 5,
            Self::Deleting => 6,
            Self::Tombstoned => 7,
        }
    }

    /// The state after `event`, or [`DomainError::IllegalTransition`] for every pair §3.15 does not allow.
    ///
    /// # Errors
    /// [`DomainError::IllegalTransition`] with this state's code and the event's code.
    pub const fn apply(self, event: NamespaceEvent) -> Result<Self, DomainError> {
        use NamespaceEvent as E;
        use NamespaceState as S;
        use NamespaceSuspensionReason::{DrFenced, Operator};
        match (self, event) {
            (S::Provisioning, E::RecordsCommitted) => Ok(S::Unavailable),
            (S::Provisioning, E::CreationAborted) => Ok(S::Tombstoned),
            (S::Unavailable, E::Publish) => Ok(S::Active),
            (S::Active, E::Suspend) => Ok(S::Suspended(Operator)),
            // SEAM-02 OD-DM-21: a dr_fenced namespace is not fenced again and leaves only through delete
            (S::Unavailable | S::Active | S::Suspended(Operator), E::DrFence) => {
                Ok(S::Suspended(DrFenced))
            }
            (S::Suspended(Operator), E::Reactivate) => Ok(S::Active),
            // SEAM-02 INV-DM-29: Restoring only when promotion begins, never while staging
            (S::Active | S::Suspended(Operator), E::RestorePromotionBegins) => Ok(S::Restoring),
            (S::Unavailable, E::DrPromotionBegins) => Ok(S::Restoring),
            (S::Restoring, E::PromotionCompleteActive) => Ok(S::Active),
            (S::Restoring, E::PromotionCompleteSuspended) => Ok(S::Suspended(Operator)),
            (S::Unavailable | S::Active | S::Suspended(_), E::Delete) => Ok(S::Deleting),
            (S::Deleting, E::TeardownComplete) => Ok(S::Tombstoned),
            _ => Err(DomainError::IllegalTransition {
                from: self.code(),
                event: event as u16,
            }),
        }
    }

    /// The suspension reason: `Some` exactly when the state is `Suspended` (§3.15).
    pub const fn suspension_reason(self) -> Option<NamespaceSuspensionReason> {
        match self {
            Self::Suspended(r) => Some(r),
            _ => None,
        }
    }
}
