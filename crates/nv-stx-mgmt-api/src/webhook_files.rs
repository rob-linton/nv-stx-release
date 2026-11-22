//! The storage service's webhook files (CP-001 / S4.23 T2 (b) P1; operator and XO ruling: webhook CA and key delivery is
//! a product route): `PUT /v1/system/config/webhook-files/{name}` (`system.config.webhook_files.put`, node authority,
//! `node.admin`, `Idempotency-Key` required).
//!
//! - **Name.** `name` is a `[webhook_egress]` destination name, `[a-z0-9][a-z0-9._-]{0,63}` ([`name_ok`]; storage's
//!   `nv_stx_extension::broker::egress::WebhookDestination::new` refuses every other name), so it never holds `/`, a
//!   NUL or a leading `.`. The caller never names a path: the node derives it ([`file_name`]) below the storage
//!   service's webhook directory ([`WEBHOOK_DIR`]).
//! - **Body** ([`WebhookFilePut`]): `{"kind": "key" | "trust_anchor", "content_b64": "<padded standard base64>"}`.
//!   A key is the raw signing key, [`KEY_MIN`] to [`KEY_MAX`] bytes (the signer's range); a trust anchor is one or
//!   more PEM certificates, at most [`MAX_ANCHOR_BYTES`] (storage's `MAX_ANCHOR_FILE`), as storage loads them.
//! - **Answer** ([`WebhookFileDelivered`]): the name, the kind, the path the file was written to, its SHA-256 and its
//!   length. Never the content: the content's only form after the request is the file itself (SEAM-17 INV-MGT-13).

use serde::{Deserialize, Serialize};

/// The route's path prefix; the name follows it.
pub const PATH_PREFIX: &str = "/v1/system/config/webhook-files/";
/// The route's operation name (SEAM-17 §3.2).
pub const PUT_OPERATION: &str = "system.config.webhook_files.put";
/// The storage service's webhook directory on a card (`/var/lib/nv-stx/services/storage/webhook`, the storage
/// release's tmpfiles fragment): every file this route writes is directly in it.
pub use nv_stx_config::webhook_file::{KEY_MAX, KEY_MIN, MAX_ANCHOR_BYTES, MAX_NAME, WEBHOOK_DIR};
/// The route's body bound: the largest anchor file's padded base64 (87 384 bytes) and the JSON around it.
pub const MAX_BODY_BYTES: usize = 96 * 1024;
/// The problem field a bad name is refused with.
pub const FIELD_NAME: &str = "name";
/// The problem field a bad or missing kind is refused with.
pub const FIELD_KIND: &str = "kind";
/// The problem field bad content is refused with (never its value).
pub const FIELD_CONTENT: &str = "content_b64";

/// Whether `name` is a webhook destination name: `[a-z0-9][a-z0-9._-]{0,63}`.
#[must_use]
pub fn name_ok(name: &str) -> bool {
    nv_stx_config::webhook_file::name_ok(name)
}

/// What a webhook file is: the two files storage's `[webhook_egress]` reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookFileKind {
    /// A destination's signing key (`key_file`): `<name>.key`.
    Key,
    /// The trust anchors the destinations' servers chain to (`webhook_trust_anchors`): `<name>-ca.pem`.
    TrustAnchor,
}

impl WebhookFileKind {
    /// The wire word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.record().as_str()
    }

    /// The kind as the shared definition (`nv_stx_config::webhook_file`) names it.
    #[must_use]
    pub const fn record(self) -> nv_stx_config::webhook_file::WebhookFileKind {
        match self {
            Self::Key => nv_stx_config::webhook_file::WebhookFileKind::Key,
            Self::TrustAnchor => nv_stx_config::webhook_file::WebhookFileKind::TrustAnchor,
        }
    }
}

/// The file name of `name`'s file of `kind`, directly in [`WEBHOOK_DIR`]; `None` for a name outside [`name_ok`].
#[must_use]
pub fn file_name(name: &str, kind: WebhookFileKind) -> Option<String> {
    kind.record().file_name(name)
}

/// The request body. `Debug` never shows the content.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookFilePut {
    /// The file's kind.
    pub kind: WebhookFileKind,
    /// The file's bytes, padded standard base64 (RFC 4648 §4), no whitespace.
    pub content_b64: String,
}

impl std::fmt::Debug for WebhookFilePut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookFilePut")
            .field("kind", &self.kind)
            .field(
                "content_b64",
                &format_args!("<{} chars>", self.content_b64.len()),
            )
            .finish()
    }
}

/// The `200` answer: where the file is and what it holds, by digest only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookFileDelivered {
    /// The destination name.
    pub name: String,
    /// The file's kind.
    pub kind: WebhookFileKind,
    /// The absolute path the node wrote.
    pub path: String,
    /// The content's SHA-256, 64 lowercase hex.
    pub sha256: String,
    /// The content's length.
    pub bytes: u64,
}

const B64STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Padded standard base64 (RFC 4648 §4) of `bytes`: what `content_b64` carries.
#[must_use]
pub fn b64_std_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4u32 {
            if usize::try_from(i).unwrap_or(4) > chunk.len() {
                out.push('=');
                continue;
            }
            let idx = usize::try_from((n >> (18u32.saturating_sub(i.saturating_mul(6)))) & 63)
                .unwrap_or(0);
            out.push(B64STD.get(idx).map_or('A', |c| char::from(*c)));
        }
    }
    out
}

/// Decodes canonical padded standard base64; `None` for any other text (whitespace, URL alphabet, missing or extra
/// padding, non-zero trailing bits).
#[must_use]
pub fn b64_std_decode(text: &str) -> Option<Vec<u8>> {
    crate::recovery::b64_std_decode(text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// DENY: `/`, `..`, a NUL, an empty or 65-byte name, an upper-case or leading `.`/`-`/`_` one; ALLOW the grammar's.
    #[test]
    fn the_name_grammar_is_storages() {
        for bad in [
            "", "a/b", "/a", "..", "../a", "a\0b", ".a", "-a", "_a", "A", "a b", "a:b", "é",
        ] {
            assert!(!name_ok(bad), "{bad:?}");
            assert!(file_name(bad, WebhookFileKind::Key).is_none());
        }
        assert!(!name_ok(&"a".repeat(65)));
        for good in ["a", "0", "hooks", "a.b-c_d", "a..b", &"z".repeat(64)] {
            assert!(name_ok(good), "{good:?}");
        }
        assert_eq!(
            file_name("hooks", WebhookFileKind::Key).as_deref(),
            Some("hooks.key")
        );
        assert_eq!(
            file_name("hooks", WebhookFileKind::TrustAnchor).as_deref(),
            Some("hooks-ca.pem")
        );
    }

    /// The constants are storage's and the signer's, restated here (no L1 edge to nv-stx-extension).
    #[test]
    fn the_bounds_are_storages() {
        assert_eq!((KEY_MIN, KEY_MAX, MAX_ANCHOR_BYTES), (24, 64, 65_536));
        assert!(b64_std_encode(&vec![0u8; MAX_ANCHOR_BYTES]).len() + 64 < MAX_BODY_BYTES);
        assert_eq!(PATH_PREFIX, "/v1/system/config/webhook-files/");
    }

    /// The encoder and the canonical decoder round-trip every length; the RFC 4648 §10 vectors.
    #[test]
    fn base64_round_trips() {
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_std_encode(raw.as_bytes()), enc);
            assert_eq!(b64_std_decode(enc).unwrap(), raw.as_bytes());
        }
        for n in 0..70u8 {
            let v: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(b64_std_decode(&b64_std_encode(&v)).unwrap(), v);
        }
        for bad in ["Zg", "Zg=", "Zh==", "Zm9v\n", "Zm-v", " Zm9v"] {
            assert!(b64_std_decode(bad).is_none(), "{bad:?}");
        }
    }

    /// The body is strict, and its `Debug` never shows the content.
    #[test]
    fn the_body_is_strict_and_its_debug_redacted() {
        let p: WebhookFilePut =
            serde_json::from_str(r#"{"kind":"trust_anchor","content_b64":"c2VjcmV0LWtleQ=="}"#)
                .unwrap();
        assert_eq!(p.kind, WebhookFileKind::TrustAnchor);
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("c2VjcmV0"), "{dbg}");
        for bad in [
            r#"{"kind":"cert","content_b64":""}"#,
            r#"{"kind":"key"}"#,
            r#"{"kind":"key","content_b64":"","path":"/etc/x"}"#,
        ] {
            assert!(
                serde_json::from_str::<WebhookFilePut>(bad).is_err(),
                "{bad}"
            );
        }
    }
}
