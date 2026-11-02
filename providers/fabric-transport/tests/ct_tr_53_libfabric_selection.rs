//! CT-TR-53 (SEAM-09 §10, unit, 0.6): `RdmaLibfabric` end to end through the fabric provider, off hardware.
//!
//! The provider's selection outcome (SEAM-10 §3.24, NIXL first) becomes the SEAM-09 fact `PathFacts.rdma_provider`
//! through `rdma_provider()`, and that fact drives the real `select_transport` and `check_profile_config`. Every
//! registration is `Some(Libfabric)` and every refusal is `None`, so no refusal can ever produce `RdmaLibfabric`.
//! Mock backends stand in for NIXL and direct libfabric. The live half runs the real null shim
//! (`NVSTX_FABRIC_SHIM_LIB`; ignored without it, and NO DATA, not a pass, if run with `--ignored` but unset).
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_fabric_transport::{
    AdmissionError, AllRefused, Candidate, Emulation, FabricBackend, FabricBackendKind as Slot,
    FabricBuildInfo, FabricError, FabricReport, NodeMode, Selected, rdma_provider, select_backend,
};
use nv_stx_transport::profile::{
    ClientPolicy, DegradedReason, FabricProtection as P, NodeTransportFacts, PathFacts, PathReason,
    ProfileConfigError as CE, ProtectionSet, RdmaKind, Reachability as Reach, RemoteBulkPolicy,
    SelectionError as E, TransferLeg as Leg, TransportKind as K, TransportProfile,
    TransportProfileId as Id, TransportSelection as S, check_profile_config, select_transport,
};
use nv_stx_types::generation::ConfigGeneration;

const BULK: [Leg; 4] = [
    Leg::Tl01GetRelay,
    Leg::Tl02PutRelay,
    Leg::Tl03EncodedFetch,
    Leg::Tl04ProtectionWrite,
];
const ALL_IDS: [Id; 5] = [
    Id::AcceleratedStrict,
    Id::AcceleratedCompat,
    Id::DevelopmentLocal,
    Id::CompatOnly,
    Id::Generic,
];
const RELAY: S = S::Use {
    kind: K::CompatTlsTcp,
    protection: P::TlsStream,
};
const PLAIN: Reach = Reach::Reachable(P::PlaintextIsolatedFabric);

fn profile(id: Id) -> TransportProfile {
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
    let all = [
        P::LocalProcess,
        P::PlaintextIsolatedFabric,
        P::EncryptedFabric,
        P::StoredCiphertext,
        P::TlsStream,
    ];
    TransportProfile {
        id,
        generation: ConfigGeneration::FIRST,
        remote_bulk,
        accelerated_client,
        allowed_protection: all.iter().fold(ProtectionSet::empty(), |s, p| s.with(*p)),
        inline_threshold_bytes: 0,
        queue_when_unavailable: None,
    }
}

/// The facts a dispatcher on a generic host would build, with `rdma_provider` taken from the provider's outcome.
fn facts(rdma: Option<RdmaKind>, alternative_tried: bool) -> PathFacts {
    PathFacts {
        peer_admitted: true,
        same_dpu_selected: false,
        rdma_provider: rdma,
        cuobject_registered: false,
        reachability: PLAIN,
        alternative_tried,
        partial_client_rdma: false,
        previous_kind: None,
        exceeds_client_registration: false,
        multi_registration_qualified: false,
    }
}

#[derive(Debug)]
struct Mock {
    build: FabricBuildInfo,
    report: Result<FabricReport, FabricError>,
}

impl FabricBackend for Mock {
    fn build(&self) -> &FabricBuildInfo {
        &self.build
    }
    fn probe(&self) -> Result<FabricReport, FabricError> {
        self.report.clone()
    }
}

fn backend(slot: Slot, provider: &str, devices: u32, write: Emulation) -> Candidate<Mock> {
    Candidate {
        slot,
        loaded: Ok(Mock {
            build: FabricBuildInfo {
                abi_major: 0,
                abi_minor: 1,
                build_flags: 0,
                backend: slot.name().into(),
                seam_version: "0.6".into(),
            },
            report: Ok(FabricReport {
                provider: provider.into(),
                device_count: devices,
                write,
                read: Emulation::Real,
            }),
        }),
    }
}

type Outcome = Result<Selected<Mock>, AllRefused>;

/// Outcomes that register: NIXL directly, and NIXL refused (tcp) with libfabric serving.
fn registered() -> Vec<(&'static str, Outcome)> {
    let m = NodeMode::Production;
    vec![
        (
            "nixl on efa",
            select_backend(vec![backend(Slot::Nixl, "efa", 1, Emulation::Real)], m),
        ),
        (
            "nixl tcp, libfabric efa",
            select_backend(
                vec![
                    backend(Slot::Nixl, "tcp", 1, Emulation::Real),
                    backend(Slot::Libfabric, "efa", 2, Emulation::Real),
                ],
                m,
            ),
        ),
    ]
}

/// Outcomes that refuse, including every reason the scaffold's rule and the selection rule can give.
fn refused() -> Vec<(&'static str, Outcome)> {
    let m = NodeMode::Production;
    let fault = Candidate {
        slot: Slot::Nixl,
        loaded: Err(FabricError::Admission(AdmissionError::DigestMismatch)),
    };
    vec![
        (
            "nixl tcp only",
            select_backend(vec![backend(Slot::Nixl, "tcp", 1, Emulation::Real)], m),
        ),
        (
            "both sockets",
            select_backend(
                vec![
                    backend(Slot::Nixl, "sockets", 1, Emulation::Real),
                    backend(Slot::Libfabric, "sockets", 1, Emulation::Real),
                ],
                m,
            ),
        ),
        (
            "efa emulated write",
            select_backend(
                vec![backend(Slot::Libfabric, "efa", 1, Emulation::Emulated)],
                m,
            ),
        ),
        (
            "efa unknown write",
            select_backend(
                vec![backend(Slot::Libfabric, "efa", 1, Emulation::Unknown)],
                m,
            ),
        ),
        (
            "efa no device",
            select_backend(vec![backend(Slot::Nixl, "efa", 0, Emulation::Real)], m),
        ),
        ("nothing offered", select_backend(vec![], m)),
        (
            "fault on nixl, libfabric would qualify",
            select_backend(
                vec![fault, backend(Slot::Libfabric, "efa", 1, Emulation::Real)],
                m,
            ),
        ),
    ]
}

#[test]
fn ct_tr_53_a_registration_is_the_only_source_of_some_libfabric() {
    for (name, o) in registered() {
        assert_eq!(rdma_provider(&o), Some(RdmaKind::Libfabric), "{name}");
    }
    for (name, o) in refused() {
        assert!(o.is_err(), "{name}");
        assert_eq!(rdma_provider(&o), None, "{name}");
    }
    // The fallback is named, not hidden: the serving backend is in the BackendId.
    let (_, fell_back) = registered().remove(1);
    let s = fell_back.unwrap();
    assert_eq!(s.registration.backend_id, "fabric-shim-0.1/libfabric/efa");
    assert_eq!(s.fell_back_from.len(), 1);
}

#[test]
fn ct_tr_53_registered_libfabric_is_selected_by_accelerated_and_refused_by_relay_profiles() {
    for (name, o) in registered() {
        let f = facts(rdma_provider(&o), false);
        for leg in BULK {
            for id in [Id::AcceleratedStrict, Id::AcceleratedCompat] {
                assert_eq!(
                    select_transport(leg, &profile(id), &f),
                    S::Use {
                        kind: K::RdmaLibfabric,
                        protection: P::PlaintextIsolatedFabric
                    },
                    "{name} {id:?} {leg:?}"
                );
            }
            // Never bypassed, never substituted (MVP §12 L942).
            for id in [Id::CompatOnly, Id::Generic] {
                assert_eq!(
                    select_transport(leg, &profile(id), &f),
                    S::Reject(E::ProfileBypassesRdma),
                    "{name} {id:?} {leg:?}"
                );
            }
        }
        // OD-TR-19 at configuration time, on a generic host with the provider admitted.
        let node = NodeTransportFacts {
            generic_host_node: true,
            admitted_rdma_provider: rdma_provider(&o),
        };
        assert_eq!(
            check_profile_config(Id::Generic, &node),
            Err(CE::BypassesAdmittedRdma)
        );
        assert_eq!(
            check_profile_config(Id::CompatOnly, &node),
            Err(CE::BypassesAdmittedRdma)
        );
        assert_eq!(check_profile_config(Id::AcceleratedStrict, &node), Ok(()));
        assert_eq!(check_profile_config(Id::AcceleratedCompat, &node), Ok(()));
    }
}

#[test]
fn ct_tr_53_a_refused_provider_never_yields_libfabric() {
    for (name, o) in refused() {
        let first = facts(rdma_provider(&o), false);
        let second = facts(rdma_provider(&o), true);
        for leg in BULK {
            for id in ALL_IDS {
                for f in [&first, &second] {
                    let s = select_transport(leg, &profile(id), f);
                    let kind = match s {
                        S::Use { kind, .. } | S::Degraded { kind, .. } => Some(kind),
                        _ => None,
                    };
                    assert_ne!(kind, Some(K::RdmaLibfabric), "{name} {id:?} {leg:?}");
                }
            }
            // Strict: one other worker, then a rejection. Compat: a visible degraded relay. Generic: its relay.
            assert_eq!(
                select_transport(leg, &profile(Id::AcceleratedStrict), &first),
                S::TryOtherWorker {
                    reason: PathReason::RdmaUnavailable
                },
                "{name}"
            );
            assert_eq!(
                select_transport(leg, &profile(Id::AcceleratedStrict), &second),
                S::Reject(E::PathUnavailable),
                "{name}"
            );
            assert_eq!(
                select_transport(leg, &profile(Id::AcceleratedCompat), &second),
                S::Degraded {
                    kind: K::CompatTlsTcp,
                    protection: P::TlsStream,
                    reason: DegradedReason::RdmaUnavailable
                },
                "{name}"
            );
            assert_eq!(
                select_transport(leg, &profile(Id::Generic), &first),
                RELAY,
                "{name}"
            );
        }
        // With no admitted provider the generic profile is configurable on a generic host.
        let node = NodeTransportFacts {
            generic_host_node: true,
            admitted_rdma_provider: rdma_provider(&o),
        };
        assert_eq!(check_profile_config(Id::Generic, &node), Ok(()), "{name}");
    }
}

/// The live half: the real null fabric shim, through the real loader and `select_backend`, is `None`.
#[test]
#[cfg(target_os = "linux")]
#[ignore = "needs NVSTX_FABRIC_SHIM_LIB (a built null fabric shim)"]
fn ct_tr_53_live_null_shim_is_never_an_rdma_path() {
    use nv_stx_fabric_transport::{FabricArtifact, FabricShim, SignatureState};
    use std::os::unix::fs::PermissionsExt;

    let src = std::env::var_os("NVSTX_FABRIC_SHIM_LIB").expect(
        "NO DATA: NVSTX_FABRIC_SHIM_LIB is unset; build native/fabric-shim and point it at the .so",
    );
    let bytes = std::fs::read(&src).unwrap();
    let dir = std::env::temp_dir().join(format!("nv-stx-ct-tr-53-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("libnvstx_fabric_shim.so.0");
    std::fs::write(&path, &bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref());
    let artifact = |signature| FabricArtifact {
        path: path.clone(),
        sha256,
        signature,
    };
    // Development: the null shim loads, stands in for the nixl slot, and is refused (a capability refusal).
    let dev = select_backend(
        vec![Candidate {
            slot: Slot::Nixl,
            loaded: FabricShim::load(
                &artifact(SignatureState::UnsignedDevelopment),
                NodeMode::Development,
            ),
        }],
        NodeMode::Development,
    );
    // Production: admission refuses the null build, which is a fault that stops the selection.
    let prod = select_backend(
        vec![Candidate {
            slot: Slot::Nixl,
            loaded: FabricShim::load(&artifact(SignatureState::Signed), NodeMode::Production),
        }],
        NodeMode::Production,
    );
    let _ = std::fs::remove_dir_all(&dir);
    let dev = dev.unwrap_err();
    assert!(!dev.fatal, "{dev}");
    assert_eq!(dev.refusals.len(), 1);
    let prod = prod.unwrap_err();
    assert!(prod.fatal, "{prod}");
    for o in [Err::<Selected<FabricShim>, _>(dev), Err(prod)] {
        assert_eq!(rdma_provider(&o), None);
        let f = facts(rdma_provider(&o), true);
        assert_eq!(
            select_transport(Leg::Tl01GetRelay, &profile(Id::AcceleratedStrict), &f),
            S::Reject(E::PathUnavailable)
        );
    }
}
