//! CT-TR-52 (SEAM-09 §10, unit, 0.4): selection by the registered provider's kind (OD-TR-20) and the `generic`
//! profile (§3.19), with both halves: `generic` selects the relay where no admitted RDMA path exists, and an admitted
//! RDMA path is refused under `generic` while the accelerated profiles select it by its provider's kind.
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_transport::profile::{
    ClientPolicy, DegradedReason, FabricProtection as P, NodeTransportFacts, PathFacts, PathReason,
    ProfileConfigError as CE, ProtectionSet, RdmaKind, Reachability as Reach, RemoteBulkPolicy,
    SelectionError as E, TransferLeg as Leg, TransportKind as K, TransportProfile,
    TransportProfileId as Id, TransportSelection as S, check_profile_config, select_transport,
};
use nv_stx_types::generation::ConfigGeneration;

const ALL_PROT: [P; 5] = [
    P::LocalProcess,
    P::PlaintextIsolatedFabric,
    P::EncryptedFabric,
    P::StoredCiphertext,
    P::TlsStream,
];
const BULK: [Leg; 4] = [
    Leg::Tl01GetRelay,
    Leg::Tl02PutRelay,
    Leg::Tl03EncodedFetch,
    Leg::Tl04ProtectionWrite,
];
const KINDS: [(RdmaKind, K); 4] = [
    (RdmaKind::Nixl, K::RdmaNixl),
    (RdmaKind::Doca, K::RdmaDoca),
    (RdmaKind::Verbs, K::RdmaVerbs),
    (RdmaKind::Libfabric, K::RdmaLibfabric),
];
const ALL_IDS: [Id; 5] = [
    Id::AcceleratedStrict,
    Id::AcceleratedCompat,
    Id::DevelopmentLocal,
    Id::CompatOnly,
    Id::Generic,
];

fn set(ps: &[P]) -> ProtectionSet {
    ps.iter().fold(ProtectionSet::empty(), |s, p| s.with(*p))
}

fn profile_with(id: Id, allowed: ProtectionSet) -> TransportProfile {
    let (remote_bulk, accelerated_client) = match id {
        Id::AcceleratedStrict => (RemoteBulkPolicy::RdmaOnly, ClientPolicy::CuObjectStrict),
        Id::AcceleratedCompat => (
            RemoteBulkPolicy::RdmaPreferredCompat,
            ClientPolicy::CuObjectOrHttps,
        ),
        Id::DevelopmentLocal => (RemoteBulkPolicy::LocalOnly, ClientPolicy::CuObjectOrHttps),
        Id::CompatOnly => (RemoteBulkPolicy::CompatOnly, ClientPolicy::HttpsOnly),
        Id::Generic => (RemoteBulkPolicy::RelayBaseline, ClientPolicy::HttpsOnly),
    };
    TransportProfile {
        id,
        generation: ConfigGeneration::FIRST,
        remote_bulk,
        accelerated_client,
        allowed_protection: allowed,
        inline_threshold_bytes: 0,
        queue_when_unavailable: None,
    }
}

fn profile(id: Id) -> TransportProfile {
    profile_with(id, set(&ALL_PROT))
}

/// A generic host: no RDMA provider and no cuObject server registered.
fn generic_facts(reach: Reach) -> PathFacts {
    PathFacts {
        peer_admitted: true,
        same_dpu_selected: false,
        rdma_provider: None,
        cuobject_registered: false,
        reachability: reach,
        alternative_tried: false,
        partial_client_rdma: false,
        previous_kind: None,
        exceeds_client_registration: false,
        multi_registration_qualified: false,
    }
}

fn with_provider(kind: RdmaKind, reach: Reach) -> PathFacts {
    PathFacts {
        rdma_provider: Some(kind),
        ..generic_facts(reach)
    }
}

const RELAY: S = S::Use {
    kind: K::CompatTlsTcp,
    protection: P::TlsStream,
};

#[test]
fn ct_tr_52_generic_selects_the_relay_as_its_declared_path() {
    // (a) Preserve half: with no admitted RDMA path the relay is `Use`, never `Degraded`, for every bulk leg and
    // every reachability fact, including a Reachable fact with no registered provider (no provider = unavailable).
    let g = profile(Id::Generic);
    for leg in BULK {
        for reach in [
            Reach::Unknown,
            Reach::Stale,
            Reach::Unreachable,
            Reach::Reachable(P::PlaintextIsolatedFabric),
        ] {
            assert_eq!(
                select_transport(leg, &g, &generic_facts(reach)),
                RELAY,
                "{leg:?} {reach:?}"
            );
        }
        // A provider registered but its path not reachable (unknown, stale, unreachable) is not an admitted path.
        for reach in [Reach::Unknown, Reach::Stale, Reach::Unreachable] {
            assert_eq!(
                select_transport(leg, &g, &with_provider(RdmaKind::Verbs, reach)),
                RELAY
            );
        }
    }
    // (g) TL-05 under generic: client HTTPS as the ordinary path.
    assert_eq!(
        select_transport(Leg::Tl05CuObjectDirect, &g, &generic_facts(Reach::Unknown)),
        S::Use {
            kind: K::ClientHttps,
            protection: P::TlsStream
        }
    );
}

#[test]
fn ct_tr_52_an_admitted_rdma_path_is_refused_under_generic_and_wins_under_accelerated() {
    let plain = Reach::Reachable(P::PlaintextIsolatedFabric);
    for (rk, tk) in KINDS {
        for leg in BULK {
            let f = with_provider(rk, plain);
            // (b) Deny half: never bypass an admitted RDMA path, never substitute it.
            assert_eq!(
                select_transport(leg, &profile(Id::Generic), &f),
                S::Reject(E::ProfileBypassesRdma),
                "{rk:?} {leg:?}"
            );
            assert_eq!(
                select_transport(leg, &profile(Id::CompatOnly), &f),
                S::Reject(E::ProfileBypassesRdma)
            );
            // (c) The same path under the accelerated profiles is selected by its provider's kind.
            for id in [Id::AcceleratedStrict, Id::AcceleratedCompat] {
                assert_eq!(
                    select_transport(leg, &profile(id), &f),
                    S::Use {
                        kind: tk,
                        protection: P::PlaintextIsolatedFabric
                    },
                    "{id:?} {rk:?} {leg:?}"
                );
            }
        }
    }
}

#[test]
fn ct_tr_52_no_provider_is_unavailable_under_the_accelerated_profiles() {
    // (d) No provider registered, even with a Reachable fact: strict tries one other worker, then rejects; compat
    // reports the relay as degraded. Generic, by contrast, uses it as its declared path (test (a)).
    let plain = Reach::Reachable(P::PlaintextIsolatedFabric);
    for leg in BULK {
        let first = generic_facts(plain);
        let second = PathFacts {
            alternative_tried: true,
            ..first
        };
        for id in [Id::AcceleratedStrict, Id::AcceleratedCompat] {
            assert_eq!(
                select_transport(leg, &profile(id), &first),
                S::TryOtherWorker {
                    reason: PathReason::RdmaUnavailable
                }
            );
        }
        assert_eq!(
            select_transport(leg, &profile(Id::AcceleratedStrict), &second),
            S::Reject(E::PathUnavailable)
        );
        assert_eq!(
            select_transport(leg, &profile(Id::AcceleratedCompat), &second),
            S::Degraded {
                kind: K::CompatTlsTcp,
                protection: P::TlsStream,
                reason: DegradedReason::RdmaUnavailable
            }
        );
        // Generic never tries another worker for transport reasons.
        assert_eq!(select_transport(leg, &profile(Id::Generic), &first), RELAY);
    }
    // TL-05 with no cuObject server registered: strict tries another worker, then rejects.
    let f = generic_facts(plain);
    assert_eq!(
        select_transport(Leg::Tl05CuObjectDirect, &profile(Id::AcceleratedStrict), &f),
        S::TryOtherWorker {
            reason: PathReason::RdmaUnavailable
        }
    );
}

#[test]
fn ct_tr_52_generic_keeps_admission_local_ipc_and_protection_rules() {
    let g = profile(Id::Generic);
    for leg in BULK {
        // (f) Peer admission first, for every candidate.
        let refused = PathFacts {
            peer_admitted: false,
            ..generic_facts(Reach::Unknown)
        };
        assert_eq!(
            select_transport(leg, &g, &refused),
            S::Reject(E::PeerNotAdmitted)
        );
        // (f) A scheduler-chosen same-node candidate uses local IPC.
        let local = PathFacts {
            same_dpu_selected: true,
            ..generic_facts(Reach::Unknown)
        };
        assert_eq!(
            select_transport(leg, &g, &local),
            S::Use {
                kind: K::LocalIpc,
                protection: P::LocalProcess
            }
        );
        // (e) A profile that does not allow TlsStream rejects the relay rather than downgrading.
        let no_tls = profile_with(Id::Generic, set(&[P::LocalProcess, P::EncryptedFabric]));
        assert_eq!(
            select_transport(leg, &no_tls, &generic_facts(Reach::Unknown)),
            S::Reject(E::ProtectionUnavailable)
        );
    }
}

#[test]
fn ct_tr_52_check_profile_config_refuses_and_accepts() {
    // (h) OD-TR-19's configuration-time check.
    let generic_no_rdma = NodeTransportFacts {
        generic_host_node: true,
        admitted_rdma_provider: None,
    };
    let bf_no_rdma = NodeTransportFacts {
        generic_host_node: false,
        admitted_rdma_provider: None,
    };
    let bf_rdma = NodeTransportFacts {
        generic_host_node: false,
        admitted_rdma_provider: Some(RdmaKind::Nixl),
    };
    let generic_rdma = NodeTransportFacts {
        generic_host_node: true,
        admitted_rdma_provider: Some(RdmaKind::Libfabric),
    };
    // Refusals.
    assert_eq!(
        check_profile_config(Id::Generic, &bf_no_rdma),
        Err(CE::GenericOnBluefield)
    );
    assert_eq!(
        check_profile_config(Id::Generic, &bf_rdma),
        Err(CE::GenericOnBluefield)
    );
    assert_eq!(
        check_profile_config(Id::Generic, &generic_rdma),
        Err(CE::BypassesAdmittedRdma)
    );
    assert_eq!(
        check_profile_config(Id::CompatOnly, &bf_rdma),
        Err(CE::BypassesAdmittedRdma)
    );
    assert_eq!(
        check_profile_config(Id::CompatOnly, &generic_rdma),
        Err(CE::BypassesAdmittedRdma)
    );
    // Paired acceptances.
    assert_eq!(check_profile_config(Id::Generic, &generic_no_rdma), Ok(()));
    assert_eq!(check_profile_config(Id::CompatOnly, &bf_no_rdma), Ok(()));
    for id in [
        Id::AcceleratedStrict,
        Id::AcceleratedCompat,
        Id::DevelopmentLocal,
    ] {
        for node in [generic_no_rdma, bf_no_rdma, bf_rdma, generic_rdma] {
            assert_eq!(check_profile_config(id, &node), Ok(()), "{id:?} {node:?}");
        }
    }
    // Every id has a stable name; `generic` is the new one.
    let names: Vec<&str> = ALL_IDS.iter().map(|i| i.name()).collect();
    assert_eq!(
        names,
        [
            "accelerated-strict",
            "accelerated-compat",
            "development-local",
            "compat-only",
            "generic"
        ]
    );
}

#[test]
fn ct_tr_52_vendor_neutral_kind_codes_are_appended() {
    // OD-TR-20 (a): append-only codes; 0x02-0x04 keep their meaning.
    assert_eq!(K::RdmaNixl as u8, 0x02);
    assert_eq!(K::RdmaDoca as u8, 0x03);
    assert_eq!(K::CuObjectDirect as u8, 0x04);
    assert_eq!(K::RdmaVerbs as u8, 0x08);
    assert_eq!(K::RdmaLibfabric as u8, 0x09);
    for (rk, tk) in KINDS {
        assert_eq!(rk.transport_kind(), tk);
    }
}
