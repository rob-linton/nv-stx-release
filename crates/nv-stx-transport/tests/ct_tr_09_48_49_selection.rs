//! CT-TR-09, CT-TR-48 (unit half) and CT-TR-49 (unit half), SEAM-09 §10: transport selection
//! (`nv_stx_transport::profile::select_transport`, §3.3).
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_transport::profile::{
    ClientPolicy, DegradedReason, FabricProtection as P, PathFacts, PathReason, ProtectionSet,
    RdmaKind, Reachability as Reach, RemoteBulkPolicy, SelectionError as E, TransferLeg as Leg,
    TransportKind as K, TransportProfile, TransportProfileId, TransportSelection as S,
    select_transport,
};
use nv_stx_types::generation::ConfigGeneration;

fn set(ps: &[P]) -> ProtectionSet {
    ps.iter().fold(ProtectionSet::empty(), |s, p| s.with(*p))
}

const ALL_PROT: [P; 5] = [
    P::LocalProcess,
    P::PlaintextIsolatedFabric,
    P::EncryptedFabric,
    P::StoredCiphertext,
    P::TlsStream,
];

fn profile(id: TransportProfileId) -> TransportProfile {
    let (remote_bulk, accelerated_client) = match id {
        TransportProfileId::AcceleratedStrict => {
            (RemoteBulkPolicy::RdmaOnly, ClientPolicy::CuObjectStrict)
        }
        TransportProfileId::AcceleratedCompat => (
            RemoteBulkPolicy::RdmaPreferredCompat,
            ClientPolicy::CuObjectOrHttps,
        ),
        TransportProfileId::DevelopmentLocal => {
            (RemoteBulkPolicy::LocalOnly, ClientPolicy::CuObjectOrHttps)
        }
        TransportProfileId::CompatOnly => (RemoteBulkPolicy::CompatOnly, ClientPolicy::HttpsOnly),
        TransportProfileId::Generic => (RemoteBulkPolicy::RelayBaseline, ClientPolicy::HttpsOnly),
    };
    TransportProfile {
        id,
        generation: ConfigGeneration::FIRST,
        remote_bulk,
        accelerated_client,
        allowed_protection: set(&ALL_PROT),
        inline_threshold_bytes: 0,
        queue_when_unavailable: None,
    }
}

const PROFILES: [TransportProfileId; 4] = [
    TransportProfileId::AcceleratedStrict,
    TransportProfileId::AcceleratedCompat,
    TransportProfileId::DevelopmentLocal,
    TransportProfileId::CompatOnly,
];
const BULK: [Leg; 4] = [
    Leg::Tl01GetRelay,
    Leg::Tl02PutRelay,
    Leg::Tl03EncodedFetch,
    Leg::Tl04ProtectionWrite,
];

fn facts(reach: Reach) -> PathFacts {
    PathFacts {
        peer_admitted: true,
        same_dpu_selected: false,
        // The `bluefield` facts (SEAM-09 0.4): NIXL is the registered internal-bulk provider and a cuObject server
        // is registered, so every assertion below is the pre-0.4 behaviour.
        rdma_provider: Some(RdmaKind::Nixl),
        cuobject_registered: true,
        reachability: reach,
        alternative_tried: false,
        partial_client_rdma: false,
        previous_kind: None,
        exceeds_client_registration: false,
        multi_registration_qualified: false,
    }
}

fn is_local(s: S) -> bool {
    matches!(
        s,
        S::Use {
            kind: K::LocalIpc,
            ..
        }
    )
}

#[test]
fn ct_tr_09_selection_table() {
    let plain = Reach::Reachable(P::PlaintextIsolatedFabric);
    // Remote bulk, reachable RDMA: strict and compat use NIXL; development-local rejects a remote leg; compat-only
    // may not bypass an available admitted RDMA path.
    for leg in BULK {
        let f = facts(plain);
        assert_eq!(
            select_transport(leg, &profile(TransportProfileId::AcceleratedStrict), &f),
            S::Use {
                kind: K::RdmaNixl,
                protection: P::PlaintextIsolatedFabric
            }
        );
        assert_eq!(
            select_transport(leg, &profile(TransportProfileId::AcceleratedCompat), &f),
            S::Use {
                kind: K::RdmaNixl,
                protection: P::PlaintextIsolatedFabric
            }
        );
        assert_eq!(
            select_transport(leg, &profile(TransportProfileId::DevelopmentLocal), &f),
            S::Reject(E::RemoteLegInLocalProfile)
        );
        assert_eq!(
            select_transport(leg, &profile(TransportProfileId::CompatOnly), &f),
            S::Reject(E::ProfileBypassesRdma)
        );
    }
    // RDMA unavailable, unknown or stale, alternative already tried: strict rejects, compat degrades (reported).
    for reach in [Reach::Unreachable, Reach::Unknown, Reach::Stale] {
        for leg in BULK {
            let f = PathFacts {
                alternative_tried: true,
                ..facts(reach)
            };
            assert_eq!(
                select_transport(leg, &profile(TransportProfileId::AcceleratedStrict), &f),
                S::Reject(E::PathUnavailable),
                "{reach:?} {leg:?}"
            );
            assert_eq!(
                select_transport(leg, &profile(TransportProfileId::AcceleratedCompat), &f),
                S::Degraded {
                    kind: K::CompatTlsTcp,
                    protection: P::TlsStream,
                    reason: DegradedReason::RdmaUnavailable
                }
            );
            // First failure: one other worker is tried before any compat or reject (at most once).
            let first = PathFacts {
                alternative_tried: false,
                ..f
            };
            assert_eq!(
                select_transport(leg, &profile(TransportProfileId::AcceleratedCompat), &first),
                S::TryOtherWorker {
                    reason: PathReason::RdmaUnavailable
                }
            );
        }
    }
    // Local IPC never results unless a same-DPU candidate was chosen: every profile, leg, reachability and retry.
    for id in PROFILES {
        for leg in BULK.into_iter().chain([Leg::Tl05CuObjectDirect]) {
            for reach in [Reach::Unknown, Reach::Stale, Reach::Unreachable, plain] {
                for tried in [false, true] {
                    let f = PathFacts {
                        alternative_tried: tried,
                        ..facts(reach)
                    };
                    assert!(
                        !is_local(select_transport(leg, &profile(id), &f)),
                        "{id:?} {leg:?} {reach:?}"
                    );
                }
            }
        }
        // ... and a chosen same-DPU candidate gets local IPC for every bulk leg (paired positive).
        for leg in BULK {
            let f = PathFacts {
                same_dpu_selected: true,
                ..facts(Reach::Unknown)
            };
            assert!(
                is_local(select_transport(leg, &profile(id), &f)),
                "{id:?} {leg:?}"
            );
        }
    }
    // Bounded queueing when the profile asks for it, instead of a reject.
    let mut q = profile(TransportProfileId::AcceleratedStrict);
    q.queue_when_unavailable = Some(4);
    let f = PathFacts {
        alternative_tried: true,
        ..facts(Reach::Unreachable)
    };
    assert_eq!(
        select_transport(Leg::Tl01GetRelay, &q, &f),
        S::Queue { bound: 4 }
    );
}

#[test]
fn ct_tr_09_protection_is_rejected_never_downgraded() {
    let mut enc = profile(TransportProfileId::AcceleratedStrict);
    enc.allowed_protection = set(&[P::EncryptedFabric]);
    let plain = facts(Reach::Reachable(P::PlaintextIsolatedFabric));
    assert_eq!(
        select_transport(Leg::Tl03EncodedFetch, &enc, &plain),
        S::Reject(E::ProtectionUnavailable)
    );
    // Paired positive: the path's protection is allowed.
    let encrypted = facts(Reach::Reachable(P::EncryptedFabric));
    assert_eq!(
        select_transport(Leg::Tl03EncodedFetch, &enc, &encrypted),
        S::Use {
            kind: K::RdmaNixl,
            protection: P::EncryptedFabric
        }
    );
    // A compat profile without TlsStream cannot degrade to the TLS relay.
    let mut c = profile(TransportProfileId::AcceleratedCompat);
    c.allowed_protection = set(&[P::PlaintextIsolatedFabric]);
    let f = PathFacts {
        alternative_tried: true,
        ..facts(Reach::Unreachable)
    };
    assert_eq!(
        select_transport(Leg::Tl01GetRelay, &c, &f),
        S::Reject(E::ProtectionUnavailable)
    );
    // No kind change after partial client RDMA.
    let partial = PathFacts {
        partial_client_rdma: true,
        previous_kind: Some(K::CuObjectDirect),
        ..facts(Reach::Reachable(P::PlaintextIsolatedFabric))
    };
    assert_eq!(
        select_transport(
            Leg::Tl01GetRelay,
            &profile(TransportProfileId::AcceleratedStrict),
            &partial
        ),
        S::Reject(E::KindChangeAfterPartialRdma)
    );
}

#[test]
fn ct_tr_49_admission_is_checked_first_for_every_candidate() {
    for id in PROFILES {
        for leg in BULK.into_iter().chain([Leg::Tl05CuObjectDirect]) {
            for same_dpu in [false, true] {
                let admitted = PathFacts {
                    same_dpu_selected: same_dpu,
                    ..facts(Reach::Reachable(P::PlaintextIsolatedFabric))
                };
                let refused = PathFacts {
                    peer_admitted: false,
                    ..admitted
                };
                // A non-admitted candidate, local or remote, is rejected before any other step.
                assert_eq!(
                    select_transport(leg, &profile(id), &refused),
                    S::Reject(E::PeerNotAdmitted)
                );
                // Paired positive: the same candidate admitted is never rejected for admission.
                assert_ne!(
                    select_transport(leg, &profile(id), &admitted),
                    S::Reject(E::PeerNotAdmitted)
                );
            }
        }
    }
}

#[test]
fn ct_tr_48_oversize_part_goes_over_https_in_every_profile() {
    let reach = Reach::Reachable(P::PlaintextIsolatedFabric);
    for id in PROFILES {
        let f = PathFacts {
            exceeds_client_registration: true,
            ..facts(reach)
        };
        assert_eq!(
            select_transport(Leg::Tl05CuObjectDirect, &profile(id), &f),
            S::Degraded {
                kind: K::ClientHttps,
                protection: P::TlsStream,
                reason: DegradedReason::RequiresMultiRegistration
            },
            "{id:?}"
        );
    }
    // Paired positive: a part within one registration under strict is direct cuObject.
    assert_eq!(
        select_transport(
            Leg::Tl05CuObjectDirect,
            &profile(TransportProfileId::AcceleratedStrict),
            &facts(reach)
        ),
        S::Use {
            kind: K::CuObjectDirect,
            protection: P::PlaintextIsolatedFabric
        }
    );
    // Qualified multi-registration (M2) lets the oversize part stay direct.
    let qualified = PathFacts {
        exceeds_client_registration: true,
        multi_registration_qualified: true,
        ..facts(reach)
    };
    assert_eq!(
        select_transport(
            Leg::Tl05CuObjectDirect,
            &profile(TransportProfileId::AcceleratedStrict),
            &qualified
        ),
        S::Use {
            kind: K::CuObjectDirect,
            protection: P::PlaintextIsolatedFabric
        }
    );
    // https-only: HTTPS is the ordinary path, not a degradation.
    assert_eq!(
        select_transport(
            Leg::Tl05CuObjectDirect,
            &profile(TransportProfileId::CompatOnly),
            &facts(reach)
        ),
        S::Use {
            kind: K::ClientHttps,
            protection: P::TlsStream
        }
    );
}
