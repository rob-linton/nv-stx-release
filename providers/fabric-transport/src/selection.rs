//! Backend selection, NIXL first (SEAM-10 §3.24, 0.6; D35 item 4, design note §8 Q3).
//!
//! The provider is given at most one admitted shim artifact per backend slot. It tries them in a fixed order: `nixl`
//! (NIXL's LIBFABRIC backend), then `libfabric` (direct libfabric).
//! - A **capability** refusal of one slot lets the next slot be tried. Examples: the library does not load, a table
//!   call fails, the report is malformed, or qualification refuses it.
//! - An **integrity or configuration** fault refuses the whole selection: an admission error, a mislabelled artifact,
//!   a duplicate slot, or a null build outside development (`Refusal::is_fatal`).
//!
//! Every selected registration is `RdmaKind::Libfabric` on `efa` with real write, because `qualify` is the only way
//! to register. A backend fallback is therefore never a transport fallback (SEAM-09 INV-TR-08). The serving backend
//! is named in `backend_id`, and the earlier refusals are kept in `fell_back_from`.

use std::fmt;

use nv_stx_transport::profile::RdmaKind;

use crate::{
    FabricBuildInfo, FabricError, FabricReport, FabricShim, NodeMode, Refusal, Registration,
    qualify,
};

/// A backend slot of the fabric shim (SEAM-10 §3.24 "Backends"), in preference order.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FabricBackendKind {
    /// NIXL's LIBFABRIC backend: tried first.
    Nixl,
    /// Direct libfabric: the documented fallback.
    Libfabric,
}

impl FabricBackendKind {
    /// The fixed selection order.
    pub const PREFERENCE: [Self; 2] = [Self::Nixl, Self::Libfabric];

    /// The identifier in `build_info.backend` and in `NVSTX_FABRIC_BACKEND`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Nixl => "nixl",
            Self::Libfabric => "libfabric",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Nixl => 0,
            Self::Libfabric => 1,
        }
    }
}

/// What selection needs from a loaded shim: its build information and its probe. `FabricShim` implements it; the
/// unit and contract tests implement it with safe Rust mocks.
pub trait FabricBackend {
    /// The shim's build information.
    fn build(&self) -> &FabricBuildInfo;
    /// Runs the backend probe.
    fn probe(&self) -> Result<FabricReport, FabricError>;
}

impl FabricBackend for FabricShim {
    fn build(&self) -> &FabricBuildInfo {
        FabricShim::build(self)
    }
    fn probe(&self) -> Result<FabricReport, FabricError> {
        FabricShim::probe(self)
    }
}

/// One offered artifact: the slot it is offered for, and the result of loading it (`FabricShim::load`).
#[derive(Debug)]
pub struct Candidate<B> {
    /// The slot.
    pub slot: FabricBackendKind,
    /// The loaded shim, or why it did not load.
    pub loaded: Result<B, FabricError>,
}

/// The selected backend and its registration.
#[derive(Debug)]
pub struct Selected<B> {
    /// The registration (always `RdmaKind::Libfabric`).
    pub registration: Registration,
    /// The slot that served.
    pub slot: FabricBackendKind,
    /// The loaded backend that served.
    pub backend: B,
    /// The earlier slots' capability refusals, in the order tried.
    pub fell_back_from: Vec<(FabricBackendKind, Refusal)>,
}

/// No backend registered.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllRefused {
    /// Every refusal, in the order tried. Empty when no candidate was offered.
    pub refusals: Vec<(FabricBackendKind, Refusal)>,
    /// Whether an integrity or configuration fault stopped the selection (the last refusal is that fault).
    pub fatal: bool,
}

impl fmt::Display for AllRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.refusals.is_empty() {
            return write!(f, "fabric provider refused: no backend artifact offered");
        }
        let stop = if self.fatal {
            " (stopped by a fault)"
        } else {
            ""
        };
        write!(f, "fabric provider refused every backend{stop}:")?;
        for (slot, r) in &self.refusals {
            write!(f, " [{}: {r}]", slot.name())?;
        }
        Ok(())
    }
}

impl std::error::Error for AllRefused {}

fn try_candidate<B: FabricBackend>(
    slot: FabricBackendKind,
    loaded: Result<B, FabricError>,
    mode: NodeMode,
) -> Result<(Registration, B), Refusal> {
    let backend = loaded.map_err(Refusal::LoadFailed)?;
    let build = backend.build();
    if build.is_null_backend() {
        // SEAM-10 INV-FFI-24: a null build stands in for a slot only in development, where qualification refuses it.
        if mode != NodeMode::Development {
            return Err(Refusal::NullBuildOutsideDevelopment);
        }
    } else if build.backend != slot.name() {
        // SEAM-10 INV-FFI-21: an artifact offered as one backend but built as another is refused, never used.
        return Err(Refusal::BackendMismatch {
            slot,
            actual: build.backend.clone(),
        });
    }
    let report = backend.probe().map_err(Refusal::ProbeFailed)?;
    let registration = qualify(&report, backend.build(), mode)?;
    Ok((registration, backend))
}

/// Selects the serving backend, NIXL first (SEAM-10 §3.24). See the module documentation for the rules.
pub fn select_backend<B: FabricBackend>(
    candidates: Vec<Candidate<B>>,
    mode: NodeMode,
) -> Result<Selected<B>, AllRefused> {
    for slot in FabricBackendKind::PREFERENCE {
        if candidates.iter().filter(|c| c.slot == slot).count() > 1 {
            return Err(AllRefused {
                refusals: vec![(slot, Refusal::DuplicateCandidate(slot))],
                fatal: true,
            });
        }
    }
    let mut ordered = candidates;
    ordered.sort_by_key(|c| c.slot.rank());
    let mut refusals = Vec::new();
    for Candidate { slot, loaded } in ordered {
        match try_candidate(slot, loaded, mode) {
            Ok((registration, backend)) => {
                return Ok(Selected {
                    registration,
                    slot,
                    backend,
                    fell_back_from: refusals,
                });
            }
            Err(r) => {
                let fatal = r.is_fatal();
                refusals.push((slot, r));
                // SEAM-09 INV-TR-08: a fault is fixed, not routed around; only capability refusals fall through.
                if fatal {
                    return Err(AllRefused {
                        refusals,
                        fatal: true,
                    });
                }
            }
        }
    }
    Err(AllRefused {
        refusals,
        fatal: false,
    })
}

/// The SEAM-09 fact `PathFacts.rdma_provider` for this provider: `Some(kind)` only for a registration, `None` for
/// every refusal. This is the one place the fact comes from (SEAM-09 CT-TR-53).
pub fn rdma_provider<B>(outcome: &Result<Selected<B>, AllRefused>) -> Option<RdmaKind> {
    // SEAM-09 INV-TR-20: only a qualified registration is reported as an RDMA path; a refusal is "unavailable".
    outcome.as_ref().ok().map(|s| s.registration.kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AdmissionError, Emulation};
    use FabricBackendKind::{Libfabric, Nixl};
    use NodeMode::{Development, Production};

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

    fn build(backend: &str, null: bool) -> FabricBuildInfo {
        FabricBuildInfo {
            abi_major: 0,
            abi_minor: 1,
            build_flags: u32::from(null),
            backend: backend.into(),
            seam_version: "0.6".into(),
        }
    }
    fn report(provider: &str, write: Emulation) -> FabricReport {
        FabricReport {
            provider: provider.into(),
            device_count: 1,
            write,
            read: Emulation::Real,
        }
    }
    /// A backend built as `slot` that reports `provider` with `write`.
    fn mock(slot: FabricBackendKind, provider: &str, write: Emulation) -> Candidate<Mock> {
        Candidate {
            slot,
            loaded: Ok(Mock {
                build: build(slot.name(), false),
                report: Ok(report(provider, write)),
            }),
        }
    }
    fn efa(slot: FabricBackendKind) -> Candidate<Mock> {
        mock(slot, "efa", Emulation::Real)
    }
    fn not_loaded(slot: FabricBackendKind, e: FabricError) -> Candidate<Mock> {
        Candidate {
            slot,
            loaded: Err(e),
        }
    }
    fn dlopen_failed() -> FabricError {
        FabricError::Load(crate::LoadError::Dlopen("no such file".into()))
    }

    /// CT-FFI-39 (unit, PRESERVE): NIXL wins when it qualifies, even when libfabric also qualifies, in either input
    /// order; the registration is Libfabric on efa, served by nixl.
    #[test]
    fn ct_ffi_39_nixl_first_whatever_the_input_order() {
        for order in [[Nixl, Libfabric], [Libfabric, Nixl]] {
            let s = select_backend(order.iter().map(|k| efa(*k)).collect(), Production).unwrap();
            assert_eq!(s.slot, Nixl, "{order:?}");
            assert!(s.fell_back_from.is_empty());
            assert_eq!(s.registration.kind, RdmaKind::Libfabric);
            assert_eq!(s.registration.backend_id, "fabric-shim-0.1/nixl/efa");
            assert_eq!(s.backend.build.backend, "nixl");
        }
        // Only libfabric offered: it serves, with nothing to fall back from.
        let s = select_backend(vec![efa(Libfabric)], Production).unwrap();
        assert_eq!(
            (s.slot, s.registration.backend_id.as_str()),
            (Libfabric, "fabric-shim-0.1/libfabric/efa")
        );
    }

    /// CT-FFI-39 (unit): a capability refusal of nixl falls back to libfabric, and the refusal is recorded.
    #[test]
    fn ct_ffi_39_capability_refusals_fall_back_to_libfabric() {
        let cases = [
            (
                mock(Nixl, "tcp", Emulation::Real),
                Refusal::ProviderNotQualified {
                    provider: "tcp".into(),
                },
            ),
            (
                mock(Nixl, "efa", Emulation::Emulated),
                Refusal::WriteNotReal(Emulation::Emulated),
            ),
            (
                not_loaded(Nixl, dlopen_failed()),
                Refusal::LoadFailed(dlopen_failed()),
            ),
        ];
        for (nixl, why) in cases {
            let s = select_backend(vec![nixl, efa(Libfabric)], Production).unwrap();
            assert_eq!(s.slot, Libfabric);
            assert_eq!(s.registration.kind, RdmaKind::Libfabric);
            assert!(s.registration.backend_id.ends_with("/libfabric/efa"));
            assert_eq!(s.fell_back_from, vec![(Nixl, why)]);
        }
    }

    /// CT-FFI-39 (unit, DENY): both refused reports every reason, never a registration; an empty list is refused.
    #[test]
    fn ct_ffi_39_both_refused_and_none_offered() {
        let r = select_backend(
            vec![
                mock(Nixl, "sockets", Emulation::Real),
                mock(Libfabric, "tcp", Emulation::Real),
            ],
            Production,
        )
        .unwrap_err();
        assert!(!r.fatal);
        assert_eq!(
            r.refusals,
            vec![
                (
                    Nixl,
                    Refusal::ProviderNotQualified {
                        provider: "sockets".into()
                    }
                ),
                (
                    Libfabric,
                    Refusal::ProviderNotQualified {
                        provider: "tcp".into()
                    }
                ),
            ]
        );
        let none = select_backend::<Mock>(vec![], Production).unwrap_err();
        assert_eq!(
            none,
            AllRefused {
                refusals: vec![],
                fatal: false
            }
        );
        assert!(rdma_provider(&Err::<Selected<Mock>, _>(none)).is_none());
    }

    /// CT-FFI-39 (unit, DENY): an integrity or configuration fault on nixl refuses everything, even though libfabric
    /// would qualify.
    #[test]
    fn ct_ffi_39_faults_refuse_the_whole_selection() {
        let faults = [
            (
                not_loaded(Nixl, FabricError::Admission(AdmissionError::DigestMismatch)),
                Refusal::LoadFailed(FabricError::Admission(AdmissionError::DigestMismatch)),
            ),
            (
                not_loaded(
                    Nixl,
                    FabricError::Admission(AdmissionError::UnsignedInProduction),
                ),
                Refusal::LoadFailed(FabricError::Admission(AdmissionError::UnsignedInProduction)),
            ),
            (
                Candidate {
                    slot: Nixl,
                    loaded: Ok(Mock {
                        build: build("libfabric", false),
                        report: Ok(report("efa", Emulation::Real)),
                    }),
                },
                Refusal::BackendMismatch {
                    slot: Nixl,
                    actual: "libfabric".into(),
                },
            ),
            (
                Candidate {
                    slot: Nixl,
                    loaded: Ok(Mock {
                        build: build("null", true),
                        report: Ok(report("efa", Emulation::Real)),
                    }),
                },
                Refusal::NullBuildOutsideDevelopment,
            ),
        ];
        for (nixl, why) in faults {
            let r = select_backend(vec![nixl, efa(Libfabric)], Production).unwrap_err();
            assert!(r.fatal);
            assert_eq!(r.refusals, vec![(Nixl, why)]);
        }
        // A duplicate slot refuses before anything is tried.
        let dup =
            select_backend(vec![efa(Nixl), efa(Nixl), efa(Libfabric)], Production).unwrap_err();
        assert_eq!(
            dup,
            AllRefused {
                refusals: vec![(Nixl, Refusal::DuplicateCandidate(Nixl))],
                fatal: true
            }
        );
    }

    /// CT-FFI-39 (unit): in development a null build stands in for a slot and is refused by qualification (a
    /// capability refusal), so selection falls through and still never registers it.
    #[test]
    fn ct_ffi_39_null_build_in_development_is_tried_and_refused() {
        let null = |slot| Candidate {
            slot,
            loaded: Ok(Mock {
                build: build("null", true),
                report: Ok(FabricReport {
                    provider: String::new(),
                    device_count: 0,
                    write: Emulation::Unknown,
                    read: Emulation::Unknown,
                }),
            }),
        };
        let r = select_backend(vec![null(Nixl), null(Libfabric)], Development).unwrap_err();
        assert!(!r.fatal);
        assert_eq!(r.refusals.len(), 2);
        // A probe failure is a capability refusal too.
        let failing = Candidate {
            slot: Nixl,
            loaded: Ok(Mock {
                build: build("nixl", false),
                report: Err(FabricError::MissingMember("probe")),
            }),
        };
        let s = select_backend(vec![failing, efa(Libfabric)], Production).unwrap();
        assert_eq!(s.slot, Libfabric);
        assert!(matches!(s.fell_back_from[0].1, Refusal::ProbeFailed(_)));
    }
}
