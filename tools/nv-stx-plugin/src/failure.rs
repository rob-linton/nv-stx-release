//! Why a non-run command failed, as an `ErrorKind`, and the exit code it gives (SEAM-20 §3.26: nv-stx-plugin's
//! non-run commands use the nv-stxctl table through `nv_stx_errors::map::cli::exit_code`; WP-D1-06 task 8).
//!
//! The tool's own failures take the kind of what failed (usage, missing input, existing target, ...). A self-verify
//! refusal takes its code's registered kind from the SEAM-20 registry, never a hand-picked exit. Every code the
//! verifier raises today is registered (`EXT_PACKAGE_REJECTED` in `schemas/errors/ext.v1.toml`; the interim
//! `EXT_CHECKS_NOT_IMPLEMENTED` is retired there, since every step-8 extension check is implemented); a code added later
//! without a registry entry exits as `internal`, and its name stays on stderr so the cause is visible (owner ruling,
//! 1 Nov 2026).

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind, registry};
use nv_stx_package::{DepCode, VerifyError};
use std::fmt;
use std::path::Path;

/// One failed command: its kind and the operator-facing detail (paths and field names only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) kind: ErrorKind,
    pub(crate) detail: String,
    /// What already happened when it failed: `none` for every command but `core bootstrap|update`, whose failures after
    /// the install or the deployment exit with that effect's code (SEAM-20 §3.26).
    pub(crate) effect: Effect,
}

impl Failure {
    pub(crate) fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Failure {
            kind,
            detail: detail.into(),
            effect: Effect::None,
        }
    }

    /// A failure after a side effect (`core bootstrap|update`): `effect` is `committed` or `unknown`.
    pub(crate) fn after(kind: ErrorKind, effect: Effect, detail: impl Into<String>) -> Self {
        Failure {
            kind,
            detail: detail.into(),
            effect,
        }
    }

    /// A malformed command line: unknown or repeated flag, missing value, bad number or name.
    pub(crate) fn usage(detail: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidArgument, detail)
    }

    /// An input that exists but is not what it must be (build record, lockfile, SDK checkout, package content).
    pub(crate) fn invalid(detail: impl Into<String>) -> Self {
        Self::new(ErrorKind::ValidationFailed, detail)
    }

    /// A fault of the tool itself or of the local system that no input change fixes.
    pub(crate) fn internal(detail: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, detail)
    }

    /// An I/O failure on `path`. Missing means `NotFound` on the error itself, never a match on message text.
    pub(crate) fn io(path: &Path, e: &std::io::Error) -> Self {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        };
        Self::new(kind, format!("{}: {e}", path.display()))
    }

    /// A self-verify refusal: a verdict takes its code's registered kind; a stream or sink failure is `internal`.
    pub(crate) fn self_verify(e: &VerifyError) -> Self {
        match e.rejection() {
            Some(r) => Self::refusal(r.code.as_str(), registered_kind(r.code), e),
            None => Self::internal(format!("self-verify could not run: {e}")),
        }
    }

    /// A refusal of code `name`, whose registered kind is `kind` (`None`: not registered, so `internal`, and the
    /// code name stays in the detail; owner condition (a)).
    fn refusal(name: &str, kind: Option<ErrorKind>, e: &impl fmt::Display) -> Self {
        match kind {
            Some(kind) => Self::new(kind, format!("self-verify refused the package: {e}")),
            None => Self::internal(format!(
                "self-verify refused the package: {e} ({name} is not a registered code yet)"
            )),
        }
    }

    /// The process exit code for the kind and the effect (`none` unless built by [`Failure::after`]).
    pub(crate) fn exit(&self) -> u8 {
        // `None` is unreachable: only (cancelled, committed) has no exit (SEAM-20 §3.26); a failure never exits 0
        exit_code(self.kind, self.effect).unwrap_or(1)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.detail, self.kind.public_code())
    }
}

/// The kind the SEAM-20 registry gives a verification code, or `None` when the code is not registered.
pub(crate) fn registered_kind(code: DepCode) -> Option<ErrorKind> {
    registry::lookup_name(code.as_str()).map(|entry| entry.kind())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_package::Rejection;

    /// Every `DepCode` the verifier can raise today (`crates/nv-stx-package/src/error.rs`).
    const ALL: [DepCode; 17] = [
        DepCode::ArtifactLayoutInvalid,
        DepCode::ManifestUnknownRequired,
        DepCode::ArtifactDigestMismatch,
        DepCode::TargetMismatch,
        DepCode::AbiIncompatible,
        DepCode::DependencyMissing,
        DepCode::PrivilegeExceeded,
        DepCode::PresetUnfit,
        DepCode::ExtPackageRejected,
        DepCode::SourceArtifactRejected,
        DepCode::SignatureRequired,
        DepCode::SignerNotTrusted,
        DepCode::ProvenanceInvalid,
        DepCode::RevocationStale,
        DepCode::ArtifactRevoked,
        DepCode::RollbackRefused,
        DepCode::DevOnlyArtifact,
    ];

    fn refused(code: DepCode) -> VerifyError {
        VerifyError::Rejected(Rejection {
            code,
            detail: "test detail".into(),
            raised_at: None,
        })
    }

    #[test]
    fn every_code_the_verifier_raises_is_registered() {
        // the pin (owner condition b), flipped by SEAM-16 0.7's schemas/errors/ext.v1.toml: no DepCode is
        // unregistered any more, so a new DepCode without a registry entry fails here
        let unregistered: Vec<&str> = ALL
            .into_iter()
            .filter(|c| registered_kind(*c).is_none())
            .map(DepCode::as_str)
            .collect();
        assert!(unregistered.is_empty(), "{unregistered:?}");
    }

    #[test]
    fn a_registered_refusal_takes_the_registry_kind() {
        for code in ALL {
            let Some(kind) = registered_kind(code) else {
                continue;
            };
            let f = Failure::self_verify(&refused(code));
            assert_eq!(f.kind, kind, "{}", code.as_str());
            assert!(f.detail.contains(code.as_str()), "{}", f.detail);
            assert_ne!(f.exit(), 0);
        }
        // and one against the §3.26 table text (an oracle independent of exit_code): DEP_ARTIFACT_LAYOUT_INVALID is
        // registered `validation_failed`, which §3.26 row 2 ("Usage or request invalid") lists
        let f = Failure::self_verify(&refused(DepCode::ArtifactLayoutInvalid));
        assert_eq!(f.kind, ErrorKind::ValidationFailed);
        assert_eq!(f.exit(), 2);
    }

    #[test]
    fn the_ext_refusal_exits_by_its_registered_kind() {
        // formerly unregistered (it exited 1 as `internal`); SEAM-16 0.7 registers it. The expected kind comes from the
        // EXT row of SEAM-20 §3.6 and the exit from the §3.26 table text (row 2 "Usage or request invalid" = 2 for
        // validation_failed), not from exit_code. Owner condition (a) still holds: the code name and detail stay
        // visible on stderr.
        let code = DepCode::ExtPackageRejected;
        let f = Failure::self_verify(&refused(code));
        assert_eq!(f.kind, ErrorKind::ValidationFailed, "{}", code.as_str());
        assert_eq!(f.exit(), 2, "{}", code.as_str());
        let shown = f.to_string();
        assert!(
            shown.contains(code.as_str()) && shown.contains("test detail"),
            "{shown}"
        );
        // the interim EXT_CHECKS_NOT_IMPLEMENTED is retired, never deleted: still listed, at its ordinal, never raised
        let retired = registry::lookup_name("EXT_CHECKS_NOT_IMPLEMENTED").unwrap();
        assert_eq!(retired.status(), registry::CodeStatus::Retired);
        assert_eq!(retired.code().get(), 0x1000_0002);
        assert!(retired.static_error().is_none());
    }

    #[test]
    fn an_unregistered_refusal_exits_internal_and_keeps_its_code_name() {
        // the branch every code reached before SEAM-16 0.7 registered the EXT codes, still taken by any code added later
        // without a registry entry (owner condition (a): the cause stays visible)
        let f = Failure::refusal("DEP_SOMETHING_NEW", None, &"step 8 (test detail)");
        assert_eq!((f.kind, f.exit()), (ErrorKind::Internal, 1));
        let shown = f.to_string();
        assert!(
            shown.contains("DEP_SOMETHING_NEW") && shown.contains("test detail"),
            "{shown}"
        );
        // paired positive: the same refusal with a registered kind takes that kind
        let g = Failure::refusal("DEP_SOMETHING_NEW", Some(ErrorKind::ValidationFailed), &"x");
        assert_eq!((g.kind, g.exit()), (ErrorKind::ValidationFailed, 2));
    }

    #[test]
    fn a_stream_failure_is_internal_not_a_verdict() {
        let e = VerifyError::Io(std::io::Error::other("short read"));
        assert_eq!(Failure::self_verify(&e).kind, ErrorKind::Internal);
    }

    #[test]
    fn io_not_found_is_5_and_other_io_is_1() {
        let p = Path::new("/x");
        let nf = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(Failure::io(p, &nf).exit(), 5);
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(Failure::io(p, &denied).exit(), 1);
    }

    #[test]
    fn the_tool_kinds_exit_as_section_3_26_lists_them() {
        // literal numbers from the §3.26 table text, not from exit_code
        let cases = [
            (Failure::usage("x"), 2),
            (Failure::invalid("x"), 2),
            (Failure::new(ErrorKind::NotFound, "x"), 5),
            (Failure::new(ErrorKind::AlreadyExists, "x"), 6),
            (Failure::new(ErrorKind::UnsupportedFeature, "x"), 9),
            (Failure::new(ErrorKind::DependencyUnavailable, "x"), 10),
            (Failure::internal("x"), 1),
        ];
        for (f, want) in cases {
            assert_eq!(f.exit(), want, "{f}");
        }
    }
}
