//! The effective role configuration file (SEAM-19 §3.10): `nv-stx.effective-config.v1`, canonical JSON (RFC 8785),
//! one per role generation, read by the role process at start from `--config <path>`.
//!
//! The envelope is `{ schema, role, generation, release, preset, values, provenance, digest }`. `values` is the role
//! release's typed struct (`T`, `deny_unknown_fields`). `digest` is the SHA-256, lowercase hex, of the canonical JSON
//! of the object without `digest`.
//!
//! This reader accepts only canonical bytes, so a writer and a reader can never disagree about the digest. The RFC
//! 8785 subset accepted here is the one SEAM-19's rules allow:
//! - objects with keys in code-point order;
//! - no insignificant whitespace;
//! - integers only (SEAM-19 §3.10: "limits are integers, never floats");
//! - strings of printable ASCII only, where the only escapes are `\"` and `\\`.
//!
//! Anything else is refused, never normalised. A full RFC 8785 implementation is owed before a role release needs
//! non-ASCII values.

use aws_lc_rs::digest;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The envelope schema tag.
pub const SCHEMA: &str = "nv-stx.effective-config.v1";
/// The largest effective-config file a role reads (a bound before parsing untrusted bytes).
pub const MAX_FILE_BYTES: usize = 1 << 20;

/// A validated effective configuration for one role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveConfig<T> {
    /// The role it was rendered for (SEAM-02 `ServiceRole` name, for example `lb`).
    pub role: String,
    /// The configuration generation (SEAM-02, decimal string on the wire, never 0).
    pub generation: u64,
    /// The role release whose schema validated it: SHA-256 lowercase hex.
    pub release: String,
    /// The resource preset.
    pub preset: String,
    /// The role release's values.
    pub values: T,
    /// Which layer set each key (SEAM-19 §3.10): key path → layer name.
    pub provenance: std::collections::BTreeMap<String, String>,
    /// The verified digest, lowercase hex.
    pub digest: String,
}

/// Why a file is refused. A role exits 78 on any of them (SEAM-19 L553, §6), with no restart loop.
///
/// SEAM-19 §6 names the codes `DEP_CONFIG_INVALID` and `DEP_CONFIG_UNKNOWN_KEY`. `DEP_CONFIG_UNKNOWN_KEY` is registered
/// (SEAM-20 0.20, DEP ordinal 20) and [`ConfigError::code`] returns it. `DEP_CONFIG_INVALID` is not registered yet,
/// so the other refusals report no code and [`ConfigError::rule`] names them as text until it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Larger than [`MAX_FILE_BYTES`].
    TooLarge,
    /// Not JSON, not an object, or a value outside the accepted subset (a float, a non-ASCII string).
    Malformed(String),
    /// Valid JSON, but not in canonical form.
    NotCanonical,
    /// An envelope field is missing, of the wrong type, or has a bad value.
    Envelope(&'static str),
    /// `schema` is not [`SCHEMA`].
    Schema,
    /// `role` is not the reading process's role.
    Role,
    /// `digest` does not match the canonical bytes.
    Digest,
    /// A key the schema does not declare (`DEP_CONFIG_UNKNOWN_KEY`), or a `values` field that fails its type.
    Values(String),
}

impl ConfigError {
    /// An unknown key: the envelope check and serde's `deny_unknown_fields` both say "unknown field `<name>`". A
    /// `values` type failure that merely echoes such text (`invalid type: string "unknown field", ...`) is not one.
    fn is_unknown_key(&self) -> bool {
        matches!(self, ConfigError::Values(m) if m.starts_with("unknown field `"))
    }

    /// The registered SEAM-20 code of this refusal: `DEP_CONFIG_UNKNOWN_KEY` (DEP 20) for an unknown key; `None` for
    /// the other refusals (SEAM-19 §6 `DEP_CONFIG_INVALID`, not registered yet), never an invented code.
    pub fn code(&self) -> Option<nv_stx_errors::ErrorCode> {
        // SEAM-20 INV-ERR-02: the registered code, from the generated registry (SEAM-19 INV-DEP-41's refusal)
        self.is_unknown_key()
            .then_some(nv_stx_errors::dep::DEP_CONFIG_UNKNOWN_KEY)
    }

    /// The SEAM-19 §6 name of the refusal: the registry's name of [`code`](Self::code) (`DEP_CONFIG_UNKNOWN_KEY`) for
    /// an unknown key, else `DEP_CONFIG_INVALID`.
    pub fn rule(&self) -> &'static str {
        self.code()
            .and_then(nv_stx_errors::ErrorCode::name)
            .unwrap_or("DEP_CONFIG_INVALID")
    }
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ConfigError::TooLarge => write!(f, "larger than {MAX_FILE_BYTES} bytes"),
            ConfigError::Malformed(m) => write!(f, "malformed: {m}"),
            ConfigError::NotCanonical => write!(f, "not canonical JSON (RFC 8785 subset)"),
            ConfigError::Envelope(field) => {
                write!(f, "envelope field `{field}` missing or invalid")
            }
            ConfigError::Schema => write!(f, "schema is not `{SCHEMA}`"),
            ConfigError::Role => write!(f, "rendered for another role"),
            ConfigError::Digest => write!(f, "digest does not match the canonical bytes"),
            ConfigError::Values(m) => write!(f, "values: {m}"),
        }
    }
}

// Every value inside the accepted subset: integers, printable-ASCII strings, booleans, null, arrays and objects of them.
fn check_subset(v: &Value) -> Result<(), ConfigError> {
    match v {
        Value::Null | Value::Bool(_) => Ok(()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Ok(()),
        Value::Number(_) => Err(ConfigError::Malformed("a non-integer number".into())),
        Value::String(s) => check_ascii(s),
        Value::Array(a) => a.iter().try_for_each(check_subset),
        Value::Object(o) => o.iter().try_for_each(|(k, v)| {
            check_ascii(k)?;
            check_subset(v)
        }),
    }
}

fn check_ascii(s: &str) -> Result<(), ConfigError> {
    if s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        Ok(())
    } else {
        Err(ConfigError::Malformed(
            "a string outside printable ASCII".into(),
        ))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The canonical bytes of a value in the accepted subset. `serde_json`'s map is ordered (no `preserve_order`) and its
/// compact writer emits no whitespace, so for this subset its output is the RFC 8785 serialization.
pub fn canonical(v: &Value) -> Result<Vec<u8>, ConfigError> {
    check_subset(v)?;
    serde_json::to_vec(v).map_err(|e| ConfigError::Malformed(e.to_string()))
}

/// The digest of an envelope: SHA-256, lowercase hex, of its canonical JSON without the `digest` member.
pub fn digest_of(envelope: &serde_json::Map<String, Value>) -> Result<String, ConfigError> {
    digest_without(envelope, "digest")
}

/// Renders a role's effective configuration file (SEAM-19 §3.10, the agent's side of [`EffectiveConfig::parse`]): the
/// envelope around `values`, its digest over the canonical JSON without `digest`, as canonical bytes. It refuses what
/// `parse` would refuse (generation 0, a release that is not 64 lowercase hex digits, an empty preset, a value outside
/// the canonical subset), so every file it returns parses for `role`. Pure: the file is written by the caller
/// (`nv_stx_runtime::effective_file::install`).
pub fn render(
    role: &str,
    generation: u64,
    release: &str,
    preset: &str,
    values: Value,
    provenance: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<u8>, ConfigError> {
    if role.is_empty() {
        return Err(ConfigError::Envelope("role"));
    }
    if generation == 0 {
        return Err(ConfigError::Envelope("generation"));
    }
    if !is_lower_hex_64(release) {
        return Err(ConfigError::Envelope("release"));
    }
    if preset.is_empty() {
        return Err(ConfigError::Envelope("preset"));
    }
    let mut env = serde_json::Map::new();
    // Per SEAM-02: the generation is a decimal string on the wire
    env.insert("generation".into(), Value::String(generation.to_string()));
    env.insert("preset".into(), Value::String(preset.to_owned()));
    env.insert(
        "provenance".into(),
        Value::Object(
            provenance
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect(),
        ),
    );
    env.insert("release".into(), Value::String(release.to_owned()));
    env.insert("role".into(), Value::String(role.to_owned()));
    env.insert("schema".into(), Value::String(SCHEMA.to_owned()));
    env.insert("values".into(), values);
    let d = digest_of(&env)?;
    env.insert("digest".into(), Value::String(d));
    let bytes = canonical(&Value::Object(env))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ConfigError::TooLarge);
    }
    Ok(bytes)
}

/// SHA-256, lowercase hex, of the canonical JSON of `map` without its `member`. The one code path of
/// [`digest_of`] (`digest`) and `bom::digest_of` (`bom_digest`, SEAM-19 §3.27), so the two cannot drift.
pub(crate) fn digest_without(
    map: &serde_json::Map<String, Value>,
    member: &str,
) -> Result<String, ConfigError> {
    let mut without = map.clone();
    without.remove(member);
    let bytes = canonical(&Value::Object(without))?;
    Ok(hex(digest::digest(&digest::SHA256, &bytes).as_ref()))
}

fn field<'a>(
    o: &'a serde_json::Map<String, Value>,
    name: &'static str,
) -> Result<&'a Value, ConfigError> {
    o.get(name).ok_or(ConfigError::Envelope(name))
}

fn string<'a>(
    o: &'a serde_json::Map<String, Value>,
    name: &'static str,
) -> Result<&'a str, ConfigError> {
    field(o, name)?.as_str().ok_or(ConfigError::Envelope(name))
}

const ENVELOPE_FIELDS: [&str; 8] = [
    "digest",
    "generation",
    "preset",
    "provenance",
    "release",
    "role",
    "schema",
    "values",
];

impl<T: DeserializeOwned> EffectiveConfig<T> {
    /// Reads and checks an effective-config file for `role`: bounded, canonical, the envelope's fields and schema,
    /// the role, the digest, then `values` into `T` (which refuses unknown keys).
    pub fn parse(bytes: &[u8], role: &str) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let v: Value =
            serde_json::from_slice(bytes).map_err(|e| ConfigError::Malformed(e.to_string()))?;
        // SEAM-19 INV-DEP-41: refused, never normalised; canonical bytes are the only accepted form
        if canonical(&v)? != bytes {
            return Err(ConfigError::NotCanonical);
        }
        let Value::Object(o) = v else {
            return Err(ConfigError::Malformed("not an object".into()));
        };
        // SEAM-19 INV-DEP-41: an unknown envelope key is refused
        if let Some(k) = o.keys().find(|k| !ENVELOPE_FIELDS.contains(&k.as_str())) {
            return Err(ConfigError::Values(format!(
                "unknown field `{k}` in the envelope"
            )));
        }
        if string(&o, "schema")? != SCHEMA {
            return Err(ConfigError::Schema);
        }
        let role_text = string(&o, "role")?;
        if role_text != role {
            return Err(ConfigError::Role);
        }
        let generation = string(&o, "generation")?
            .parse::<u64>()
            .ok()
            .filter(|g| *g != 0)
            .ok_or(ConfigError::Envelope("generation"))?;
        let release = string(&o, "release")?;
        if !is_lower_hex_64(release) {
            return Err(ConfigError::Envelope("release"));
        }
        let preset = string(&o, "preset")?;
        if preset.is_empty() {
            return Err(ConfigError::Envelope("preset"));
        }
        let digest = string(&o, "digest")?;
        if !is_lower_hex_64(digest) || digest_of(&o)? != digest {
            return Err(ConfigError::Digest);
        }
        let provenance = match field(&o, "provenance")? {
            Value::Object(p) => p
                .iter()
                .map(|(k, v)| {
                    v.as_str()
                        .map(|s| (k.clone(), s.to_owned()))
                        .ok_or(ConfigError::Envelope("provenance"))
                })
                .collect::<Result<_, _>>()?,
            _ => return Err(ConfigError::Envelope("provenance")),
        };
        let values = serde_json::from_value::<T>(field(&o, "values")?.clone())
            .map_err(|e| ConfigError::Values(e.to_string()))?;
        Ok(Self {
            role: role_text.to_owned(),
            generation,
            release: release.to_owned(),
            preset: preset.to_owned(),
            values,
            provenance,
            digest: digest.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests;
