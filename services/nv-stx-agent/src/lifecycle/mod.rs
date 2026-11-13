//! Agent startup (SEAM-19 §3.12): load `node.toml` (step 2), then the platform BOM preflight (§3.27) before any role
//! starts. Each failure carries its process exit status: a configuration error is 78 and never restarted (§3.12 step 2,
//! INV-DEP-30, CT-DEP-28); an unsupported platform is 69 with card workloads untouched (§6 `DEP_PLATFORM_UNSUPPORTED`).
//! [`serve::run`] is the service main that sequences them (WP-D0-04 tasks 1 and 2).

pub(crate) mod bootstrap;
pub(crate) mod facts;
pub(crate) mod preset;
pub(crate) mod probe;
pub(crate) mod serve;

use std::fmt;
use std::io;

use nv_stx_config::bom::PlatformUnsupported;
use nv_stx_config::bootstrap::BootstrapError;
use nv_stx_config::preset::PresetUnfit;
use nv_stx_errors::ErrorCode;

/// sysexits `EX_CONFIG`: a configuration error, never restarted by the supervisor (SEAM-19 §3.12 step 2). One
/// definition: `nv_stx_runtime::exit`.
pub(crate) const EX_CONFIG: u8 = nv_stx_runtime::exit::CONFIG;
/// sysexits `EX_UNAVAILABLE`: the platform is not the qualified one (SEAM-19 §6 `DEP_PLATFORM_UNSUPPORTED`).
pub(crate) const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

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
    /// The selected preset or the BOM it binds is absent, unreadable or invalid (fail closed: no invented default).
    Preset(preset::PresetError),
    /// One or more required platform facts have no readable source (fail closed: never a default value).
    Facts(probe::MissingFacts),
    /// The node is not the platform the preset's BOM qualifies.
    Platform(PlatformUnsupported),
    /// The selected preset's budget does not fit the node (SEAM-19 §3.8, §3.12; `DEP_PRESET_UNFIT`, exit 78): a
    /// configuration change is needed, so the supervisor never restarts it.
    Unfit(PresetUnfit),
}

impl StartupError {
    /// The process exit status for this error.
    pub(crate) const fn exit_code(&self) -> u8 {
        match self {
            Self::Unreadable { .. }
            | Self::TooLarge
            | Self::NotUtf8
            | Self::Config(_)
            | Self::Preset(_)
            | Self::Facts(_)
            // interim (SEAM-19 §3.12): an unfit data-role budget exits 78 until a role supervisor exists; then it
            // refuses those roles (management stays up), and only an unfit management/agent budget (R5, R6) keeps
            // exit 78
            | Self::Unfit(_) => EX_CONFIG,
            Self::Platform(_) => EX_UNAVAILABLE,
        }
    }

    /// The registered SEAM-20 code, where one exists (`DEP_CONFIG_UNKNOWN_KEY`, `DEP_PLATFORM_UNSUPPORTED`,
    /// `DEP_PRESET_UNFIT`). The other
    /// refusals have none yet: `DEP_CONFIG_INVALID` is not registered (SEAM-19's owner owes it).
    pub(crate) fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Config(e) => e.code(),
            Self::Platform(e) => Some(e.code()),
            Self::Unfit(e) => Some(e.code()),
            Self::Unreadable { .. }
            | Self::TooLarge
            | Self::NotUtf8
            | Self::Preset(_)
            | Self::Facts(_) => None,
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
            Self::Preset(e) => e.fmt(f),
            Self::Facts(e) => e.fmt(f),
            Self::Platform(e) => e.fmt(f),
            Self::Unfit(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for StartupError {}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_fit;
#[cfg(test)]
mod tests_probe;
#[cfg(test)]
mod tests_serve;
