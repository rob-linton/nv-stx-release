//! `console packages cache evict <sha256:hex>` (WP-D3-29; SEAM-23 §3.16.4, §3.23): `DELETE
//! /v1/system/package-cache/{digest}` with no body. The console evicts the entry only when no deployment job pins it
//! (`CON_TARGET_INELIGIBLE` otherwise); an unknown digest is its concealed 404 (exit 5), and a lost answer is 12
//! (`outcome_unknown`), like every mutating console verb. `console packages cache` still lists the cache.
//!
//! The digest is checked before any connection: exactly `sha256:` and 64 lowercase hex digits, the text a cache entry's
//! `artifact` carries, so the argument can never reshape the path.

use super::PACKAGE_CACHE_PATH;

/// An artifact digest argument in its canonical form only.
pub(super) fn digest(s: &str) -> Result<String, String> {
    s.strip_prefix("sha256:")
        .filter(|h| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .map(|_| s.to_owned())
        .ok_or_else(|| "the artifact digest must be sha256:<64 lowercase hex digits>".to_owned())
}

/// The cache entry's path for a digest [`digest`] accepted.
pub(super) fn evict_path(digest: &str) -> String {
    format!("{PACKAGE_CACHE_PATH}/{digest}")
}
