//! Loading `/etc/nv-stx/node.toml` (SEAM-19 §3.12 startup step 2, §3.10 layer L3).
//!
//! The file is read with a size bound, parsed by `nv_stx_config::bootstrap`, and its digest is recorded (§3.10 L3:
//! "file digest recorded at load"). No environment variable is read: the environment is not a configuration layer
//! (§3.10 rules). Every failure is a configuration error, exit 78 with no restart loop (see [`super::StartupError`]).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use nv_stx_config::bootstrap::NodeBootstrap;
use nv_stx_package::{Sha256Bytes, sha256};

use super::StartupError;

/// Where the bootstrap file lives and its size bound (SEAM-19 §3.10), shared with `nv-stxctl core enable`.
pub(crate) use nv_stx_config::bootstrap::{MAX_BOOTSTRAP_BYTES, NODE_TOML};

/// A loaded bootstrap file and the digest of its exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Loaded {
    pub(crate) config: NodeBootstrap,
    pub(crate) sha256: Sha256Bytes,
}

/// Reads, bounds, parses and digests the bootstrap file at `path`.
pub(crate) fn load(path: &Path) -> Result<Loaded, StartupError> {
    let file = File::open(path).map_err(|e| StartupError::Unreadable { kind: e.kind() })?;
    // read at most one byte past the bound, so a larger file is refused without being read whole
    let mut bytes = Vec::new();
    file.take(MAX_BOOTSTRAP_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| StartupError::Unreadable { kind: e.kind() })?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_BOOTSTRAP_BYTES) {
        return Err(StartupError::TooLarge);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| StartupError::NotUtf8)?;
    let config = NodeBootstrap::parse(text).map_err(StartupError::Config)?;
    Ok(Loaded {
        config,
        sha256: sha256(&bytes),
    })
}
