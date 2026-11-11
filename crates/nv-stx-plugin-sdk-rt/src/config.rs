//! The binding's settings as the worker received them in `HELLO_ACK` (WP-D2-02 slice 4; SEAM-16 §3.13 contexts,
//! §3.16 `config_digest`, INV-EXT-45).
//!
//! A worker serves exactly one `(binding, binding_generation)` (INV-EXT-29), so the settings arrive once, in
//! `HELLO_ACK`, and every invocation of the session sees the same bytes. The session checks them in the handshake
//! ([`BindingSettings::from_wire`]); a failure is a protocol violation (`SESSION_ERROR`, exit 1).
//!
//! [DESIGN] The worker does not recompute the digest. SHA-256 would need a new dependency edge for the plugin SDK
//! (`sha2` is `[tool]` and `aws-lc-rs` native in `schemas/workspace/dependency-policy.toml`), so the runtime checks
//! only that the digest is 32 bytes; the broker computes it from the bytes it sends. Nor does the runtime parse the
//! JSON: it checks UTF-8, the 32 KiB bound and that the first character after JSON whitespace is `{`.

use std::fmt;
use std::sync::Arc;

use crate::proto;

/// The most bytes the settings may have (the broker refuses to start a session over it; never truncated).
pub const MAX_SETTINGS_JSON: usize = 32 * 1024;

/// The settings of a configless package and of a context built with `::new`: `{}`.
pub const EMPTY_SETTINGS_JSON: &str = "{}";

/// SHA-256 of `{}`, the digest of [`EMPTY_SETTINGS_JSON`].
pub const EMPTY_SETTINGS_DIGEST: [u8; 32] = [
    0x44, 0x13, 0x6f, 0xa3, 0x55, 0xb3, 0x67, 0x8a, 0x11, 0x46, 0xad, 0x16, 0xf7, 0xe8, 0x64, 0x9e,
    0x94, 0xfb, 0x4f, 0xc2, 0x1f, 0xe7, 0x7e, 0x83, 0x10, 0xc0, 0x60, 0xf6, 0x1c, 0xaa, 0xff, 0x8a,
];

/// The binding's validated settings: canonical JSON (RFC 8785) and its SHA-256.
#[derive(Clone, PartialEq, Eq)]
pub struct BindingSettings {
    json: Box<str>,
    digest: [u8; 32],
}

impl Default for BindingSettings {
    fn default() -> BindingSettings {
        BindingSettings {
            json: EMPTY_SETTINGS_JSON.into(),
            digest: EMPTY_SETTINGS_DIGEST,
        }
    }
}

// The settings are the binding's data: `Debug` shows their length and digest, never their content.
impl fmt::Debug for BindingSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest: String = self.digest.iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("BindingSettings")
            .field("len", &self.json.len())
            .field("digest", &digest)
            .finish()
    }
}

/// JSON whitespace (RFC 8259 §2).
fn json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

impl BindingSettings {
    /// Checks the `HELLO_ACK` config: present, no unknown critical extension, a 32-byte digest, settings of at most
    /// 32 KiB, UTF-8, whose first character after JSON whitespace is `{`. `Err` names the violation.
    pub(crate) fn from_wire(
        c: Option<proto::BindingConfig>,
    ) -> Result<BindingSettings, &'static str> {
        let c = c.ok_or("HELLO_ACK without the binding config")?;
        // SEAM-16 INV-EXT-75: an unknown critical extension is never ignored
        if proto::has_unknown_critical(&c.extensions) {
            return Err("unknown critical extension in the binding config");
        }
        let digest: [u8; 32] = c
            .config_digest
            .as_slice()
            .try_into()
            .map_err(|_| "the binding config digest is not 32 bytes")?;
        if c.settings_json.len() > MAX_SETTINGS_JSON {
            return Err("the binding settings are over 32 KiB");
        }
        let json =
            String::from_utf8(c.settings_json).map_err(|_| "the binding settings are not UTF-8")?;
        if json.bytes().find(|b| !json_ws(*b)) != Some(b'{') {
            return Err("the binding settings are not a JSON object");
        }
        Ok(BindingSettings {
            json: json.into_boxed_str(),
            digest,
        })
    }

    /// The settings as canonical JSON (RFC 8785); `{}` for a configless package.
    pub fn json(&self) -> &str {
        &self.json
    }

    /// SHA-256 of [`Self::json`]'s bytes, as the broker computed it.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// The settings of the session running this handler; outside a running handler (a context a unit test built), the
/// empty settings `{}`.
pub fn current() -> Arc<BindingSettings> {
    crate::host::settings().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;

    fn wire(json: &[u8], digest_len: usize) -> Option<proto::BindingConfig> {
        Some(proto::BindingConfig {
            settings_json: json.to_vec(),
            config_digest: vec![0xAB; digest_len],
            extensions: Default::default(),
        })
    }

    /// ALLOW: an object (after JSON whitespace) of up to 32 KiB with a 32-byte digest is kept as sent; DENY: an absent
    /// config, a digest of another length, settings over 32 KiB, not UTF-8 or not an object, or an unknown critical
    /// extension.
    #[test]
    fn the_handshake_config_checks() {
        let ok = BindingSettings::from_wire(wire(br#"{"a":1}"#, 32)).unwrap();
        assert_eq!((ok.json(), ok.digest()), (r#"{"a":1}"#, [0xAB; 32]));
        assert!(BindingSettings::from_wire(wire(b" \t\r\n{}", 32)).is_ok());
        let mut full = vec![b' '; MAX_SETTINGS_JSON - 2];
        full.extend_from_slice(b"{}");
        assert!(
            BindingSettings::from_wire(wire(&full, 32)).is_ok(),
            "exactly 32 KiB"
        );
        let mut over = full.clone();
        over.insert(0, b' ');
        let mut critical = wire(b"{}", 32).unwrap();
        critical.extensions.insert(
            "x".to_owned(),
            proto::Extension {
                critical: true,
                value: Vec::new(),
            },
        );
        for (case, c) in [
            ("absent", None),
            ("31-byte digest", wire(b"{}", 31)),
            ("33-byte digest", wire(b"{}", 33)),
            ("no digest", wire(b"{}", 0)),
            ("over 32 KiB", wire(&over, 32)),
            ("not UTF-8", wire(b"{\"\xff\":1}", 32)),
            ("an array", wire(b"[1]", 32)),
            ("a string", wire(b"\"{}\"", 32)),
            ("empty", wire(b"", 32)),
            ("whitespace only", wire(b"  ", 32)),
            ("a form feed is not JSON whitespace", wire(b"\x0c{}", 32)),
            ("critical extension", Some(critical)),
        ] {
            assert!(BindingSettings::from_wire(c).is_err(), "{case}");
        }
    }

    /// Outside a handler the settings are `{}` with its digest; `Debug` shows no content.
    #[test]
    fn outside_a_handler_the_settings_are_empty() {
        let s = current();
        assert_eq!((s.json(), s.digest()), ("{}", EMPTY_SETTINGS_DIGEST));
        let secret = BindingSettings::from_wire(wire(br#"{"token":"hunter2"}"#, 32)).unwrap();
        assert!(!format!("{secret:?}").contains("hunter2"));
    }
}
