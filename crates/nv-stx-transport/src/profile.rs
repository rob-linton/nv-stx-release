//! Transport kinds, protection classes, profiles and selection (SEAM-09 §3.2, §3.3). Pure: the caller supplies the
//! path facts (admission, reachability, freshness); nothing here probes a device or reads a clock.
//!
//! The mapping of [`SelectionError`] to the `TR_*` registry (SEAM-20, `schemas/errors/tr.v1.toml`) arrives with
//! `error.rs`.

use nv_stx_types::generation::ConfigGeneration;

/// The concrete mechanism that moved the bytes (§3.2), reported per leg (INV-TR-20).
#[repr(u8)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportKind {
    LocalIpc = 0x01,
    RdmaNixl = 0x02,
    RdmaDoca = 0x03,
    CuObjectDirect = 0x04,
    CompatTlsTcp = 0x05,
    ClientHttps = 0x06,
    InProcess = 0x07,
}

/// What protects the payload on the leg (§3.2). Plaintext RDMA is declared, never implied.
#[repr(u8)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FabricProtection {
    LocalProcess = 0x01,
    PlaintextIsolatedFabric = 0x02,
    EncryptedFabric = 0x03,
    StoredCiphertext = 0x04,
    TlsStream = 0x05,
}

/// A set of [`FabricProtection`] values (the §3.2 `BitSet<FabricProtection>`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtectionSet(u8);

impl ProtectionSet {
    pub const fn empty() -> Self {
        Self(0)
    }
    pub const fn with(self, p: FabricProtection) -> Self {
        Self(self.0 | (1 << (p as u8)))
    }
    pub const fn contains(self, p: FabricProtection) -> bool {
        self.0 & (1 << (p as u8)) != 0
    }
}

/// A TR-owned profile name (§3.2 profile table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportProfileId {
    AcceleratedStrict,
    AcceleratedCompat,
    DevelopmentLocal,
    CompatOnly,
}

impl TransportProfileId {
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceleratedStrict => "accelerated-strict",
            Self::AcceleratedCompat => "accelerated-compat",
            Self::DevelopmentLocal => "development-local",
            Self::CompatOnly => "compat-only",
        }
    }
}

/// Remote internal bulk (TL-01..TL-04) policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteBulkPolicy {
    RdmaOnly,
    RdmaPreferredCompat,
    LocalOnly,
    CompatOnly,
}

/// Accelerated client (TL-05) policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientPolicy {
    CuObjectStrict,
    CuObjectOrHttps,
    HttpsOnly,
}

/// A namespace's transport profile (§3.2), audited versioned configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportProfile {
    pub id: TransportProfileId,
    pub generation: ConfigGeneration,
    pub remote_bulk: RemoteBulkPolicy,
    pub accelerated_client: ClientPolicy,
    pub allowed_protection: ProtectionSet,
    /// 0 = disabled (OD-TR-09).
    pub inline_threshold_bytes: u32,
    /// Explicit bounded queueing instead of rejection; `None` = reject.
    pub queue_when_unavailable: Option<u32>,
}

/// The legs selection decides (§3.1). TL-06..TL-08 are not selected here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferLeg {
    Tl01GetRelay,
    Tl02PutRelay,
    Tl03EncodedFetch,
    Tl04ProtectionWrite,
    Tl05CuObjectDirect,
}

impl TransferLeg {
    const fn is_internal_bulk(self) -> bool {
        !matches!(self, Self::Tl05CuObjectDirect)
    }
}

/// What the caller knows about the actual path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reachability {
    /// No fact for this path.
    Unknown,
    /// A fact older than its freshness bound.
    Stale,
    Unreachable,
    /// Reachable now, with the protection the path actually provides.
    Reachable(FabricProtection),
}

/// The facts about one candidate and leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathFacts {
    /// The candidate passed peer admission (verifier result, service identity, namespace authority).
    pub peer_admitted: bool,
    /// The scheduler chose a same-DPU candidate for this request.
    pub same_dpu_selected: bool,
    pub reachability: Reachability,
    /// Selection already asked CP-013 for one other worker for transport reasons.
    pub alternative_tried: bool,
    /// Part of this client operation already moved over RDMA.
    pub partial_client_rdma: bool,
    /// The kind already used for that partial transfer.
    pub previous_kind: Option<TransportKind>,
    /// TL-05: the part is larger than one cuObject client registration.
    pub exceeds_client_registration: bool,
    /// Multi-registration sequencing is qualified (false until M2).
    pub multi_registration_qualified: bool,
}

/// Why a degraded path was used (reported, never a metric label).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DegradedReason {
    RdmaUnavailable,
    CuObjectUnavailable,
    RequiresMultiRegistration,
}

/// Why another worker is tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathReason {
    RdmaUnavailable,
}

/// Why selection refused the leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionError {
    PeerNotAdmitted,
    PathUnavailable,
    ProtectionUnavailable,
    RemoteLegInLocalProfile,
    KindChangeAfterPartialRdma,
    ProfileBypassesRdma,
}

/// The selection result (not SEAM-02 `Selection<T>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportSelection {
    Use {
        kind: TransportKind,
        protection: FabricProtection,
    },
    TryOtherWorker {
        reason: PathReason,
    },
    Degraded {
        kind: TransportKind,
        protection: FabricProtection,
        reason: DegradedReason,
    },
    /// Bounded queueing, then re-run selection from step 1.
    Queue {
        bound: u32,
    },
    Reject(SelectionError),
}

/// Selects the transport for one leg and candidate, in the §3.3 order.
pub fn select_transport(
    leg: TransferLeg,
    profile: &TransportProfile,
    f: &PathFacts,
) -> TransportSelection {
    use TransportSelection as T;
    let allowed = |p| profile.allowed_protection.contains(p);
    // Step 1. SEAM-09 INV-TR-26: every candidate, same-DPU ones included, passes peer admission first.
    if !f.peer_admitted {
        return T::Reject(SelectionError::PeerNotAdmitted);
    }
    // Step 2. SEAM-09 INV-TR-09: local IPC only for a scheduler-chosen same-DPU candidate; no other branch below
    // yields LocalIpc, so it can never be a fallback for remote RDMA.
    if f.same_dpu_selected && leg.is_internal_bulk() {
        return if allowed(FabricProtection::LocalProcess) {
            T::Use {
                kind: TransportKind::LocalIpc,
                protection: FabricProtection::LocalProcess,
            }
        } else {
            T::Reject(SelectionError::ProtectionUnavailable)
        };
    }
    if leg.is_internal_bulk() && profile.remote_bulk == RemoteBulkPolicy::LocalOnly {
        return T::Reject(SelectionError::RemoteLegInLocalProfile);
    }
    // TL-05, a part above one client registration. SEAM-09 INV-TR-44 OD-TR-16: served over HTTPS and reported,
    // never capped and never counted as accelerated, in every profile (OD-TR-16 recommended default (a)).
    if leg == TransferLeg::Tl05CuObjectDirect
        && f.exceeds_client_registration
        && !f.multi_registration_qualified
    {
        return T::Degraded {
            kind: TransportKind::ClientHttps,
            protection: FabricProtection::TlsStream,
            reason: DegradedReason::RequiresMultiRegistration,
        };
    }
    // An https-only client profile: HTTPS is that client's ordinary path, not a fallback (§3.2 profile table).
    if leg == TransferLeg::Tl05CuObjectDirect
        && profile.accelerated_client == ClientPolicy::HttpsOnly
    {
        return if allowed(FabricProtection::TlsStream) {
            T::Use {
                kind: TransportKind::ClientHttps,
                protection: FabricProtection::TlsStream,
            }
        } else {
            T::Reject(SelectionError::ProtectionUnavailable)
        };
    }
    let preferred = if leg.is_internal_bulk() {
        TransportKind::RdmaNixl
    } else {
        TransportKind::CuObjectDirect
    };
    // SEAM-09 INV-TR-16: no transport change after partial client RDMA (drain/fence and a negotiated retry first).
    if f.partial_client_rdma && f.previous_kind.is_some_and(|k| k != preferred) {
        return T::Reject(SelectionError::KindChangeAfterPartialRdma);
    }
    // Steps 3-4: only a fresh Reachable fact counts; unknown or stale reachability is unavailable.
    if let Reachability::Reachable(p) = f.reachability {
        let rdma_profile = match leg {
            TransferLeg::Tl05CuObjectDirect => {
                profile.accelerated_client != ClientPolicy::HttpsOnly
            }
            _ => profile.remote_bulk != RemoteBulkPolicy::CompatOnly,
        };
        if !rdma_profile {
            // compat-only is selectable only where no qualified admitted RDMA path exists (§3.2, MVP §12 L942).
            // SEAM-09 INV-TR-08 OD-TR-19: per request a refusal, never a substitution; the configuration-time
            // refusal (SEAM-17/PCFG) is the primary guard and this stays as defence in depth.
            if leg.is_internal_bulk() {
                return T::Reject(SelectionError::ProfileBypassesRdma);
            }
        } else if allowed(p) {
            return T::Use {
                kind: preferred,
                protection: p,
            };
        } else {
            // SEAM-09 INV-TR-19: a protection outside the profile's set is rejected, never downgraded.
            return T::Reject(SelectionError::ProtectionUnavailable);
        }
    }
    // Step 5: one other eligible worker, at most once.
    let compat_leg = match leg {
        TransferLeg::Tl05CuObjectDirect => {
            profile.accelerated_client != ClientPolicy::CuObjectStrict
        }
        _ => matches!(
            profile.remote_bulk,
            RemoteBulkPolicy::RdmaPreferredCompat | RemoteBulkPolicy::CompatOnly
        ),
    };
    let rdma_wanted = match leg {
        TransferLeg::Tl05CuObjectDirect => profile.accelerated_client != ClientPolicy::HttpsOnly,
        _ => profile.remote_bulk != RemoteBulkPolicy::CompatOnly,
    };
    if rdma_wanted && !f.alternative_tried {
        return T::TryOtherWorker {
            reason: PathReason::RdmaUnavailable,
        };
    }
    // Step 6. SEAM-09 INV-TR-08: a compatibility path only where the profile permits it, always reported.
    if compat_leg {
        if !allowed(FabricProtection::TlsStream) {
            return T::Reject(SelectionError::ProtectionUnavailable);
        }
        let (kind, reason) = if leg.is_internal_bulk() {
            (TransportKind::CompatTlsTcp, DegradedReason::RdmaUnavailable)
        } else {
            (
                TransportKind::ClientHttps,
                DegradedReason::CuObjectUnavailable,
            )
        };
        return T::Degraded {
            kind,
            protection: FabricProtection::TlsStream,
            reason,
        };
    }
    // Step 7: explicit bounded queueing. Step 8: reject.
    match profile.queue_when_unavailable {
        Some(bound) => T::Queue { bound },
        None => T::Reject(SelectionError::PathUnavailable),
    }
}
