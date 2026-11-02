//! `nv-stx-fabric-transport`: the non-NVIDIA RDMA transport provider over the fabric shim (D35 item 4).
//!
//! Scaffolding only (SEAM-10 §3.24): the shim has the null backend only, so this provider cannot register on any
//! host. It is linked only under the nv-stx-lb and nv-stx-storage feature `provider-fabric`, which no default and no
//! `generic` feature set includes (SEAM-01 §3.6). No CP number is minted (like `providers/authn-reference`).
//!
//! The qualification rule (SEAM-10 §3.24, nv-stx's rulings of 2 November 2026): the provider registers
//! `RdmaKind::Libfabric` (SEAM-09 `TransportKind::RdmaLibfabric`) only on libfabric's `efa` provider, with at least
//! one device and real (not emulated) RDMA write, from a build that is not a null backend outside development.
//! Anything else is a typed refusal: NIXL's LIBFABRIC backend falls through cxi, efa, tcp and sockets, and a
//! fallthrough must never be reported as RDMA (SEAM-09 INV-TR-08, INV-TR-20). The kind names the mechanism;
//! qualification keys on the provider recorded in the `backend_id`, never on the kind alone.
//!
//! Backend selection (SEAM-10 §3.24 "Backend selection, NIXL first"; module [`selection`]) picks which shim
//! artifact serves: `nixl` first, then `libfabric`.
#![forbid(unsafe_code)]

use std::fmt;

pub use nv_stx_fabric::{
    AdmissionError, Emulation, FabricArtifact, FabricBuildInfo, FabricError, FabricReport,
    FabricShim, LoadError, NodeMode, SignatureState,
};
use nv_stx_transport::profile::RdmaKind;

pub mod selection;
pub use selection::{
    AllRefused, Candidate, FabricBackend, FabricBackendKind, Selected, rdma_provider,
    select_backend,
};

/// The one libfabric provider this transport qualifies on (SEAM-10 §3.24 rule (i)).
pub const QUALIFIED_PROVIDER: &str = "efa";

/// A registration the transport broker may record: the kind and the backend it was qualified on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration {
    /// Always `RdmaKind::Libfabric`.
    pub kind: RdmaKind,
    /// `fabric-shim-<abi major>.<abi minor>/<backend>/<provider>`, for example `fabric-shim-0.1/libfabric/efa`.
    pub backend_id: String,
}

/// Why the provider refused to register. Every refusal is final for this probe; none degrades to another kind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Rule (iv): a null-backend build outside development.
    NullBuildOutsideDevelopment,
    /// Rule (i): the provider is not exactly `efa` (`tcp`, `sockets`, `verbs`, `cxi`, empty, ...).
    ProviderNotQualified {
        /// The provider the backend reported.
        provider: String,
    },
    /// Rule (ii): no device.
    NoDevice,
    /// Rule (iii): RDMA write is emulated or unknown (pull-only is a later step, SEAM-09 OD-TR-08).
    WriteNotReal(Emulation),
    /// The probe itself failed.
    ProbeFailed(FabricError),
    /// The candidate artifact did not load (an admission error is fatal; a `dlopen` or ABI-query failure is not).
    LoadFailed(FabricError),
    /// The artifact's `build_info.backend` differs from the slot it was offered for (fatal: a mislabelled artifact).
    BackendMismatch {
        /// The slot the artifact was offered for.
        slot: FabricBackendKind,
        /// The backend its build reports.
        actual: String,
    },
    /// Two artifacts were offered for one slot (fatal: an ambiguous configuration).
    DuplicateCandidate(FabricBackendKind),
}

impl Refusal {
    /// Whether this refusal is an integrity or configuration fault that stops backend selection, rather than a
    /// capability refusal that lets the next backend be tried (SEAM-10 §3.24 "Backend selection, NIXL first").
    pub fn is_fatal(&self) -> bool {
        match self {
            Self::NullBuildOutsideDevelopment
            | Self::BackendMismatch { .. }
            | Self::DuplicateCandidate(_)
            | Self::LoadFailed(FabricError::Admission(_)) => true,
            Self::ProviderNotQualified { .. }
            | Self::NoDevice
            | Self::WriteNotReal(_)
            | Self::ProbeFailed(_)
            | Self::LoadFailed(_) => false,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullBuildOutsideDevelopment => {
                write!(
                    f,
                    "fabric provider refused: null-backend build outside development"
                )
            }
            Self::ProviderNotQualified { provider } => write!(
                f,
                "fabric provider refused: libfabric provider {provider:?} is not {QUALIFIED_PROVIDER:?}"
            ),
            Self::NoDevice => write!(f, "fabric provider refused: no device"),
            Self::WriteNotReal(e) => write!(f, "fabric provider refused: RDMA write is {e:?}"),
            Self::ProbeFailed(e) => write!(f, "fabric provider refused: probe failed: {e}"),
            Self::LoadFailed(e) => write!(f, "fabric provider refused: shim did not load: {e}"),
            Self::BackendMismatch { slot, actual } => write!(
                f,
                "fabric provider refused: artifact for slot {:?} reports backend {actual:?}",
                slot.name()
            ),
            Self::DuplicateCandidate(slot) => write!(
                f,
                "fabric provider refused: more than one artifact for slot {:?}",
                slot.name()
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// The qualification rule (SEAM-10 §3.24). Pure: the same report, build and mode always give the same answer.
pub fn qualify(
    report: &FabricReport,
    build: &FabricBuildInfo,
    mode: NodeMode,
) -> Result<Registration, Refusal> {
    // SEAM-10 INV-FFI-24: §3.24 rule (iv), a null backend never registers outside development.
    if build.is_null_backend() && mode != NodeMode::Development {
        return Err(Refusal::NullBuildOutsideDevelopment);
    }
    // SEAM-09 INV-TR-08: SEAM-10 §3.24 rule (i), only efa is RDMA here; tcp, sockets and any other provider are
    // refused, never reported as RdmaLibfabric (no silent fallback).
    if report.provider != QUALIFIED_PROVIDER {
        return Err(Refusal::ProviderNotQualified {
            provider: report.provider.clone(),
        });
    }
    // SEAM-09 INV-TR-20: SEAM-10 §3.24 rule (ii), a provider with no device has no path to report.
    if report.device_count == 0 {
        return Err(Refusal::NoDevice);
    }
    // SEAM-09 INV-TR-20: SEAM-10 §3.24 rule (iii), an emulated or unknown write is not the RDMA path it would claim.
    if report.write != Emulation::Real {
        return Err(Refusal::WriteNotReal(report.write));
    }
    Ok(Registration {
        kind: RdmaKind::Libfabric,
        backend_id: format!(
            "fabric-shim-{}.{}/{}/{}",
            build.abi_major, build.abi_minor, build.backend, report.provider
        ),
    })
}

/// Probes a loaded shim and applies `qualify`: the provider's registration step.
pub fn register(shim: &FabricShim, mode: NodeMode) -> Result<Registration, Refusal> {
    let report = shim.probe().map_err(Refusal::ProbeFailed)?;
    qualify(&report, shim.build(), mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use NodeMode::{Development, Production};
    use nv_stx_transport::profile::TransportKind;

    fn report(provider: &str, device_count: u32, write: Emulation) -> FabricReport {
        FabricReport {
            provider: provider.into(),
            device_count,
            write,
            read: Emulation::Real,
        }
    }
    fn build(backend: &str, null: bool) -> FabricBuildInfo {
        FabricBuildInfo {
            abi_major: 0,
            abi_minor: 1,
            build_flags: u32::from(null),
            backend: backend.into(),
            seam_version: "0.5".into(),
        }
    }

    /// CT-FFI-38 (unit, DENY): every report that is not efa with a device and real write is refused with its typed
    /// reason, in both modes, and never yields RdmaLibfabric.
    #[test]
    fn ct_ffi_38_qualification_denies() {
        let real = build("libfabric", false);
        for mode in [Production, Development] {
            for p in [
                "tcp",
                "sockets",
                "verbs",
                "cxi",
                "",
                "EFA",
                "efa ",
                "efa;ofi_rxm",
                "shm",
            ] {
                assert_eq!(
                    qualify(&report(p, 4, Emulation::Real), &real, mode),
                    Err(Refusal::ProviderNotQualified { provider: p.into() }),
                    "provider {p:?} in {mode:?}"
                );
            }
            assert_eq!(
                qualify(&report("efa", 0, Emulation::Real), &real, mode),
                Err(Refusal::NoDevice)
            );
            for w in [Emulation::Emulated, Emulation::Unknown] {
                assert_eq!(
                    qualify(&report("efa", 1, w), &real, mode),
                    Err(Refusal::WriteNotReal(w))
                );
            }
        }
        // rule (iv): a null build outside development is refused even with a qualifying report
        assert_eq!(
            qualify(
                &report("efa", 1, Emulation::Real),
                &build("null", true),
                Production
            ),
            Err(Refusal::NullBuildOutsideDevelopment)
        );
        // what the null backend actually reports is refused in every mode
        let null_report = report("", 0, Emulation::Unknown);
        for mode in [Production, Development] {
            assert!(qualify(&null_report, &build("null", true), mode).is_err());
        }
    }

    /// CT-FFI-38 (unit, PRESERVE): efa, one device, real write registers Libfabric, whose transport kind is
    /// RdmaLibfabric, with a backend_id naming the provider; read emulation does not matter for the push path.
    #[test]
    fn ct_ffi_38_qualification_preserves_efa() {
        let mut r = report("efa", 1, Emulation::Real);
        let g = qualify(&r, &build("libfabric", false), Production).unwrap();
        assert_eq!(g.kind, RdmaKind::Libfabric);
        assert_eq!(g.kind.transport_kind(), TransportKind::RdmaLibfabric);
        assert_eq!(g.backend_id, "fabric-shim-0.1/libfabric/efa");
        assert!(g.backend_id.ends_with("/efa"));
        r.read = Emulation::Emulated;
        r.device_count = 8;
        assert!(qualify(&r, &build("libfabric", false), Production).is_ok());
        // rule (iv) bites only outside development, as SEAM-10 §3.24 states it
        assert!(qualify(&r, &build("null", true), Development).is_ok());
    }
}
