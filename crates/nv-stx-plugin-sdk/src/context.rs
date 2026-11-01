//! What a metadata gate sees (SEAM-16 §3.9 "Input"; INV-EXT-32: no body handle).

use std::collections::BTreeMap;

use nv_stx_plugin_sdk_rt::proto;

/// Read-only request metadata given to a metadata gate. It holds no handle to object bytes.
///
/// [DESIGN] interim: SEAM-16 §3.13 sketches `MetadataContext<Settings>` passed by value with typed configuration.
/// Configuration (`#[config]`, PCFG) is not in WP-M0-15 slice 2, so the context has no settings parameter yet; a
/// defaulted type parameter can add it without breaking authors (Gate B2 SDK freeze).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetadataContext {
    hook: String,
    user_metadata: BTreeMap<String, String>,
    content_type: String,
}

impl MetadataContext {
    /// Builds a context (the runtime builds it from `INVOKE`; tests build it directly).
    pub fn new(
        hook: &str,
        user_metadata: BTreeMap<String, String>,
        content_type: &str,
    ) -> MetadataContext {
        MetadataContext {
            hook: hook.to_owned(),
            user_metadata,
            content_type: content_type.to_owned(),
        }
    }

    pub(crate) fn from_input(hook: &str, input: &proto::MetadataInput) -> MetadataContext {
        MetadataContext::new(hook, input.user_metadata.clone(), &input.content_type)
    }

    /// The hook being run, for example `put.admit`.
    pub fn hook(&self) -> &str {
        &self.hook
    }

    /// One user metadata value.
    pub fn user_metadata(&self, key: &str) -> Option<&str> {
        self.user_metadata.get(key).map(String::as_str)
    }

    /// Every user metadata key, in order.
    pub fn user_metadata_keys(&self) -> impl Iterator<Item = &str> {
        self.user_metadata.keys().map(String::as_str)
    }

    /// The content type.
    pub fn content_type(&self) -> &str {
        &self.content_type
    }
}
