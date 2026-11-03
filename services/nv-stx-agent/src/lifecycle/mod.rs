//! Agent startup (SEAM-19 §3.12): load `node.toml` (step 2), then the platform BOM preflight (§3.27) before any role
//! starts. Each failure carries its process exit status: a configuration error is 78 and never restarted (§3.12 step 2,
//! INV-DEP-30, CT-DEP-28); an unsupported platform is 69 with card workloads untouched (§6 `DEP_PLATFORM_UNSUPPORTED`).
//! The service main calls these when it lands; until then they are exercised by their tests only.

pub(crate) mod bootstrap;
pub(crate) mod facts;

use std::fmt;
use std::io;

use nv_stx_config::bom::{BomExpectation, PlatformUnsupported, preflight as bom_preflight};
use nv_stx_config::bootstrap::BootstrapError;

use facts::ProbeSnapshot;

/// sysexits `EX_CONFIG`: a configuration error, never restarted by the supervisor (SEAM-19 §3.12 step 2).
pub(crate) const EX_CONFIG: u8 = 78;
/// sysexits `EX_UNAVAILABLE`: the platform is not the qualified one (SEAM-19 §6 `DEP_PLATFORM_UNSUPPORTED`).
pub(crate) const EX_UNAVAILABLE: u8 = 69;

/// Why startup stopped. No variant carries file contents.
#[derive(Debug)]
pub(crate) enum StartupError {
    /// The bootstrap file could not be opened or read.
    Unreadable { kind: io::ErrorKind },
    /// The bootstrap file is larger than [`bootstrap::MAX_BOOTSTRAP_BYTES`].
    TooLarge,
    /// The bootstrap file is not UTF-8.
    NotUtf8,
    /// The bootstrap file was refused by the `nv-stx.node-bootstrap.v1` parser.
    Config(BootstrapError),
    /// The node is not the platform the preset's BOM qualifies.
    Platform(PlatformUnsupported),
}

impl StartupError {
    /// The process exit status for this error.
    pub(crate) const fn exit_code(&self) -> u8 {
        match self {
            Self::Unreadable { .. } | Self::TooLarge | Self::NotUtf8 | Self::Config(_) => EX_CONFIG,
            Self::Platform(_) => EX_UNAVAILABLE,
        }
    }
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { kind } => write!(f, "cannot read {}: {kind}", bootstrap::NODE_TOML),
            Self::TooLarge => {
                write!(
                    f,
                    "{} is larger than {} bytes",
                    bootstrap::NODE_TOML,
                    bootstrap::MAX_BOOTSTRAP_BYTES
                )
            }
            Self::NotUtf8 => write!(f, "{} is not UTF-8", bootstrap::NODE_TOML),
            Self::Config(e) => e.fmt(f),
            Self::Platform(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for StartupError {}

/// The §3.27 preflight over the node's one snapshot: Ok, or [`StartupError::Platform`] (exit 69) listing every mismatch.
pub(crate) fn preflight(
    bom: &BomExpectation,
    snapshot: &ProbeSnapshot,
) -> Result<(), StartupError> {
    let (node, _platform) = facts::facts(snapshot);
    bom_preflight(bom, &node).map_err(StartupError::Platform)
}

#[cfg(test)]
mod tests;
