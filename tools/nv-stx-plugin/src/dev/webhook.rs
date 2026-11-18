//! `dev --webhook-destinations <file.toml>` (S4.23 slice 2 piece A): the webhook destinations a `dev` run's broker
//! egress reaches, as an operator would configure them for a namespace.
//!
//! ```toml
//! trust_anchors = "ca.pem"            # PEM certificates the destinations' servers must chain to (never the OS store)
//!
//! [[destination]]
//! name      = "ops-hook"              # what a binding's settings name: [a-z0-9][a-z0-9._-]{0,63}
//! url       = "https://hooks.example.com/in"
//! key_file  = "ops-hook.key"          # the signing key, 24-64 raw bytes, a regular file of mode 0600 or 0400
//! namespace = "ns_00000000000000000000000002"   # optional; absent: the run's own namespace (local_dev::DEV_NAMESPACE)
//! ```
//!
//! Relative paths are read from the file's directory. The key never reaches the worker, the report or a log: the broker
//! signs with it (SEAM-16 INV-EXT-31). A destination of another namespace exists to show the refusal: the worker's
//! binding is in the run's namespace, so it is told such a destination does not exist.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_extension::sandbox::local_dev::webhook_files::{self, MAX_ANCHOR_FILE as MAX_FILE};
use nv_stx_extension::sandbox::local_dev::{
    ConfigGeneration, DEV_NAMESPACE, EgressNet, NamespaceId, WebhookDestination,
    WebhookDestinations,
};
use serde::Deserialize;

use crate::failure::Failure;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    trust_anchors: PathBuf,
    #[serde(default)]
    destination: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    url: String,
    key_file: PathBuf,
    namespace: Option<String>,
}

/// `path` relative to `base` unless absolute.
fn under(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        base.join(path)
    }
}

/// Reads at most `max` bytes of the regular file `path` (the broker's shared reader), refusing a larger file.
fn read_bounded(path: &Path, max: u64, what: &str) -> Result<Vec<u8>, Failure> {
    webhook_files::read_bounded_file(path, max)
        .map_err(|e| Failure::invalid(format!("{what} {}: {e}", path.display())))
}

/// A signing key file (the broker's shared reader: a regular file of mode 0600 or 0400, never through a symlink). The
/// bytes move into the destination, which zeroes them when dropped; nothing about them but the length check is ever
/// reported.
fn read_key(path: &Path) -> Result<Vec<u8>, Failure> {
    webhook_files::read_key_file(path)
        .map_err(|e| Failure::invalid(format!("key_file {}: {e}", path.display())))
}

/// The run's destinations and how the broker reaches them, from the TOML file at `path`.
///
/// # Errors
/// An invalid file (`invalid`): unreadable, over 64 KiB, unknown keys, a bad name, URL, namespace or key, a key file
/// with group or other access, unusable trust anchors, a duplicate name or more than 64 destinations.
pub(crate) fn webhook_destinations(
    path: &Path,
) -> Result<(Arc<WebhookDestinations>, EgressNet), Failure> {
    let text = read_bounded(path, MAX_FILE, "--webhook-destinations")?;
    let text = std::str::from_utf8(&text)
        .map_err(|_| Failure::invalid("--webhook-destinations: not UTF-8"))?;
    let file: File = toml::from_str(text)
        .map_err(|e| Failure::invalid(format!("--webhook-destinations: {e}")))?;
    let base = path.parent().unwrap_or(Path::new("."));
    let mut items = Vec::with_capacity(file.destination.len());
    for d in file.destination {
        let namespace = match &d.namespace {
            None => DEV_NAMESPACE,
            Some(t) => NamespaceId::parse_text(t).map_err(|_| {
                Failure::invalid(format!(
                    "destination {:?}: namespace is not an ns_ ID",
                    d.name
                ))
            })?,
        };
        let key = read_key(&under(base, &d.key_file))?;
        let item = WebhookDestination::new(&d.name, namespace, &d.url, key)
            .map_err(|e| Failure::invalid(format!("destination {:?}: {e}", d.name)))?;
        items.push(item);
    }
    // one configuration generation for the run's lifetime: the file is read once, before any launch
    let generation = ConfigGeneration::new(1)
        .ok_or_else(|| Failure::internal("configuration generation 1 is not valid"))?;
    let set = WebhookDestinations::new(generation, items)
        .map_err(|e| Failure::invalid(format!("--webhook-destinations: {e}")))?;
    let pem = read_bounded(&under(base, &file.trust_anchors), MAX_FILE, "trust_anchors")?;
    let net = EgressNet::production_from_pem(&pem)
        .map_err(|e| Failure::invalid(format!("trust_anchors: {e}")))?;
    Ok((Arc::new(set), net))
}

#[cfg(test)]
mod tests;
