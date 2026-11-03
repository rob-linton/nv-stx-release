//! Configuration layering (SEAM-19 §3.10): layers L0-L5 merged in precedence order, then security floors.
//!
//! A [`Registry`] declares every key a role accepts: its kind, its L0 default, its scope, which layers may set it,
//! how a change applies and its floor. [`merge`] takes the layer inputs in order and returns the merged values with
//! the layer that set each one (the provenance map), or the first refusal. It is pure: no file, clock, environment or
//! crypto. The `EffectiveConfig` envelope around the result (generation, release digest, canonical-JSON digest) is
//! rendered by the agent.
//!
//! Who may set what (§3.10 layering table):
//! - L0 `Default`: the registry's defaults (never an input);
//! - L1 `Release`: keys the release declares settable (`release_may_set`);
//! - L2 `Preset`: resource keys only (`resource`);
//! - L3 `Bootstrap` (`node.toml`): keys with scope `node-bootstrap` only;
//! - L4 `Desired`: keys with scope `desired` (audited with the revision);
//! - L5 `LocalOverride`: keys flagged `local_override` (audited).
//!
//! Floors apply after the merge and cannot be lowered by any layer: a violating value is rejected, never clamped
//! (§3.10 "violations rejected").

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A configuration key: a dotted path of snake_case segments (§3.10 key rules).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyPath(String);

/// The node's mode and development epoch are never keys (INV-DEP-14): these whole paths are refused, and the segment
/// `development_epoch` anywhere. (`tls.mode` or `lock.epoch` name other things and stay valid.)
const FORBIDDEN_PATHS: &[&str] = &[
    "mode",
    "epoch",
    "development.mode",
    "development.epoch",
    "development.development_epoch",
];
const FORBIDDEN_SEGMENTS: &[&str] = &["development_epoch"];
/// No layer can enable unsigned policy or debugging (§3.10 rules): no segment may contain these words.
const FORBIDDEN_WORDS: &[&str] = &["unsigned", "debug"];
/// The one key outside snake_case: the MVP §11 example key kept verbatim.
const POWER_DOMAIN: &str = "topology.power-domain";

impl KeyPath {
    /// Validates a dotted key path.
    ///
    /// # Errors
    /// [`LayeringError::BadKeyPath`] for an empty segment, a character outside `[a-z0-9_]` (except
    /// `topology.power-domain`), a segment not starting with a letter, or a forbidden segment or word.
    pub fn new(path: &str) -> Result<Self, LayeringError> {
        let bad = |reason: &'static str| LayeringError::BadKeyPath {
            path: path.to_owned(),
            reason,
        };
        if path.is_empty() {
            return Err(bad("is empty"));
        }
        // SEAM-19 INV-DEP-14: the node's mode and development epoch are never configuration keys
        if FORBIDDEN_PATHS.contains(&path) {
            return Err(bad(
                "names the node mode or development epoch, which are never configuration keys",
            ));
        }
        for seg in path.split('.') {
            let mut chars = seg.chars();
            match chars.next() {
                None => return Err(bad("has an empty segment")),
                Some(c) if !c.is_ascii_lowercase() => {
                    return Err(bad("has a segment not starting with a-z"));
                }
                Some(_) => {}
            }
            let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
            if !chars.all(ok) && path != POWER_DOMAIN {
                return Err(bad("has a character outside a-z, 0-9 and _"));
            }
            if FORBIDDEN_SEGMENTS.contains(&seg) || FORBIDDEN_WORDS.iter().any(|w| seg.contains(w))
            {
                return Err(bad(
                    "names the development epoch, unsigned policy or debugging, never configuration keys",
                ));
            }
        }
        Ok(Self(path.to_owned()))
    }

    /// The dotted path.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The kind of a key's value. There is no float kind: limits are integers (§3.10 key rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// `true` or `false`.
    Bool,
    /// A whole number.
    Integer,
    /// Text.
    String,
    /// A list of text values.
    StringList,
}

/// A configuration value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigValue {
    /// `true` or `false`.
    Bool(bool),
    /// A whole number.
    Integer(i64),
    /// Text.
    String(String),
    /// A list of text values.
    StringList(Vec<String>),
}

impl ConfigValue {
    /// The value's kind.
    pub const fn kind(&self) -> ValueKind {
        match self {
            Self::Bool(_) => ValueKind::Bool,
            Self::Integer(_) => ValueKind::Integer,
            Self::String(_) => ValueKind::String,
            Self::StringList(_) => ValueKind::StringList,
        }
    }
}

/// How a changed key takes effect (§3.10; PCFG §2 "Application behavior").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    /// Applied without a restart.
    HotReload,
    /// Affected workers restart.
    WorkerRestart,
    /// The service restarts (with its drain).
    ServiceRestart,
    /// Set only when the resource is created.
    CreationOnly,
}

/// Which file or delivery may set a key besides the defaults, release and preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// L3 `node.toml` only.
    NodeBootstrap,
    /// L4 signed desired state.
    Desired,
}

/// A security floor checked on the merged value (§3.10 "Floors").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Floor {
    /// An integer at least this value.
    AtLeast(i64),
    /// Exactly this value (a fixed policy no layer may change).
    Exactly(ConfigValue),
}

impl Floor {
    fn admits(&self, v: &ConfigValue) -> bool {
        match (self, v) {
            (Self::AtLeast(min), ConfigValue::Integer(i)) => i >= min,
            (Self::AtLeast(_), _) => false,
            (Self::Exactly(want), got) => want == got,
        }
    }
}

/// One declared key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDecl {
    /// The key.
    pub path: KeyPath,
    /// Its value kind.
    pub kind: ValueKind,
    /// The L0 compiled default, if it has one.
    pub default: Option<ConfigValue>,
    /// Whether L3 or L4 may set it.
    pub scope: Scope,
    /// Whether the release descriptor (L1) may set it.
    pub release_may_set: bool,
    /// Whether it is a resource key the preset (L2) may set.
    pub resource: bool,
    /// Whether a local node override (L5) may set it.
    pub local_override: bool,
    /// How a change applies.
    pub apply: Apply,
    /// Its security floor.
    pub floor: Option<Floor>,
}

/// The keys a role accepts.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    keys: BTreeMap<KeyPath, KeyDecl>,
}

impl Registry {
    /// Builds a registry.
    ///
    /// # Errors
    /// [`LayeringError::BadDeclaration`] for a repeated path, a default of another kind, or a default its own floor
    /// refuses.
    pub fn new(decls: impl IntoIterator<Item = KeyDecl>) -> Result<Self, LayeringError> {
        let mut keys = BTreeMap::new();
        for d in decls {
            let bad = |reason: &'static str| LayeringError::BadDeclaration {
                path: d.path.clone(),
                reason,
            };
            if let Some(def) = &d.default {
                if def.kind() != d.kind {
                    return Err(bad("has a default of another kind"));
                }
                if d.floor.as_ref().is_some_and(|f| !f.admits(def)) {
                    return Err(bad("has a default its floor refuses"));
                }
            }
            if keys.contains_key(&d.path) {
                return Err(bad("is declared twice"));
            }
            keys.insert(d.path.clone(), d);
        }
        Ok(Self { keys })
    }

    /// The declaration of a key.
    pub fn get(&self, path: &KeyPath) -> Option<&KeyDecl> {
        self.keys.get(path)
    }
}

/// A configuration layer, lowest to highest precedence (§3.10 `Layer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// L0 compiled defaults.
    Default,
    /// L1 signed release descriptor defaults.
    Release,
    /// L2 admitted resource preset.
    Preset,
    /// L3 `/etc/nv-stx/node.toml`.
    Bootstrap,
    /// L4 signed desired-state generation.
    Desired {
        /// Its revision.
        revision: u64,
    },
    /// L5 local node override.
    LocalOverride {
        /// Its revision.
        revision: u64,
    },
}

impl Layer {
    /// The precedence rank, 0 (L0) to 5 (L5).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Release => 1,
            Self::Preset => 2,
            Self::Bootstrap => 3,
            Self::Desired { .. } => 4,
            Self::LocalOverride { .. } => 5,
        }
    }

    /// Whether a change through this layer is audited (§3.10 "Audited": L4 and L5).
    pub const fn audited(self) -> bool {
        matches!(self, Self::Desired { .. } | Self::LocalOverride { .. })
    }

    fn may_set(self, d: &KeyDecl) -> bool {
        match self {
            Self::Default => false,
            Self::Release => d.release_may_set,
            Self::Preset => d.resource,
            Self::Bootstrap => d.scope == Scope::NodeBootstrap,
            Self::Desired { .. } => d.scope == Scope::Desired,
            Self::LocalOverride { .. } => d.local_override,
        }
    }
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("L0 defaults"),
            Self::Release => f.write_str("L1 release"),
            Self::Preset => f.write_str("L2 preset"),
            Self::Bootstrap => f.write_str("L3 node.toml"),
            Self::Desired { revision } => write!(f, "L4 desired state r{revision}"),
            Self::LocalOverride { revision } => write!(f, "L5 local override r{revision}"),
        }
    }
}

/// One layer's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerInput {
    /// The layer.
    pub layer: Layer,
    /// Its values.
    pub values: BTreeMap<KeyPath, ConfigValue>,
}

/// The merged configuration and where each value came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// Every key's merged value.
    pub values: BTreeMap<KeyPath, ConfigValue>,
    /// The layer that set each value.
    pub provenance: BTreeMap<KeyPath, Layer>,
}

impl Merged {
    /// The keys whose value came from an audited layer (L4, L5): the agent audits them with the revision.
    pub fn audited(&self) -> BTreeSet<&KeyPath> {
        self.provenance
            .iter()
            .filter(|(_, l)| l.audited())
            .map(|(k, _)| k)
            .collect()
    }
}

/// Why a merge or registry was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayeringError {
    /// A malformed or forbidden key path.
    BadKeyPath {
        /// The path.
        path: String,
        /// Why.
        reason: &'static str,
    },
    /// A malformed registry entry.
    BadDeclaration {
        /// The key.
        path: KeyPath,
        /// Why.
        reason: &'static str,
    },
    /// The layer inputs are not in strictly increasing L1..L5 order, or include L0.
    LayerOrder {
        /// The out-of-order layer.
        layer: Layer,
    },
    /// A key no declaration names (SEAM-19 §3.10 `DEP_CONFIG_UNKNOWN_KEY`).
    UnknownKey {
        /// The key.
        path: KeyPath,
        /// The layer that set it.
        layer: Layer,
    },
    /// The layer may not set this key.
    NotPermitted {
        /// The key.
        path: KeyPath,
        /// The layer.
        layer: Layer,
    },
    /// The value has another kind than the declaration.
    WrongKind {
        /// The key.
        path: KeyPath,
        /// The layer.
        layer: Layer,
    },
    /// A key with no default that no layer set.
    Missing {
        /// The key.
        path: KeyPath,
    },
    /// The merged value violates the key's floor (rejected, never clamped).
    FloorViolation {
        /// The key.
        path: KeyPath,
        /// The layer whose value won.
        layer: Layer,
    },
}

impl fmt::Display for LayeringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadKeyPath { path, reason } => write!(f, "configuration key `{path}` {reason}"),
            Self::BadDeclaration { path, reason } => {
                write!(f, "configuration key `{path}` {reason}")
            }
            Self::LayerOrder { layer } => write!(f, "{layer} is out of order or repeated"),
            Self::UnknownKey { path, layer } => {
                write!(f, "{layer}: unknown configuration key `{path}`")
            }
            Self::NotPermitted { path, layer } => write!(f, "{layer} may not set `{path}`"),
            Self::WrongKind { path, layer } => {
                write!(f, "{layer}: `{path}` has the wrong kind of value")
            }
            Self::Missing { path } => write!(f, "configuration key `{path}` has no value"),
            Self::FloorViolation { path, layer } => {
                write!(f, "{layer}: `{path}` is below its security floor")
            }
        }
    }
}

impl LayeringError {
    /// The registered SEAM-20 code of this refusal: `DEP_CONFIG_UNKNOWN_KEY` (DEP 20) for an unknown key. The other
    /// refusals are SEAM-19 §6 `DEP_CONFIG_INVALID`, which is not registered yet, so they report no code (`None`).
    pub const fn code(&self) -> Option<nv_stx_errors::ErrorCode> {
        match self {
            // SEAM-20 INV-ERR-02: the registered code, from the generated registry (SEAM-19 INV-DEP-41's refusal)
            Self::UnknownKey { .. } => Some(nv_stx_errors::dep::DEP_CONFIG_UNKNOWN_KEY),
            Self::BadKeyPath { .. }
            | Self::BadDeclaration { .. }
            | Self::LayerOrder { .. }
            | Self::NotPermitted { .. }
            | Self::WrongKind { .. }
            | Self::Missing { .. }
            | Self::FloorViolation { .. } => None,
        }
    }
}

impl std::error::Error for LayeringError {}

/// Merges the layers over the registry's defaults (§3.10).
///
/// # Errors
/// The first [`LayeringError`]: layer order, an unknown key, a key the layer may not set, a wrong kind, a key with no
/// value, or a floor violation.
pub fn merge(registry: &Registry, layers: &[LayerInput]) -> Result<Merged, LayeringError> {
    let mut values = BTreeMap::new();
    let mut provenance = BTreeMap::new();
    for (path, d) in &registry.keys {
        if let Some(def) = &d.default {
            values.insert(path.clone(), def.clone());
            provenance.insert(path.clone(), Layer::Default);
        }
    }
    let mut last = Layer::Default.rank();
    for input in layers {
        let layer = input.layer;
        if layer.rank() <= last {
            return Err(LayeringError::LayerOrder { layer });
        }
        last = layer.rank();
        for (path, v) in &input.values {
            // SEAM-19 INV-DEP-41: unknown configuration keys are rejected
            let d = registry
                .get(path)
                .ok_or_else(|| LayeringError::UnknownKey {
                    path: path.clone(),
                    layer,
                })?;
            if !layer.may_set(d) {
                return Err(LayeringError::NotPermitted {
                    path: path.clone(),
                    layer,
                });
            }
            if v.kind() != d.kind {
                return Err(LayeringError::WrongKind {
                    path: path.clone(),
                    layer,
                });
            }
            values.insert(path.clone(), v.clone());
            provenance.insert(path.clone(), layer);
        }
    }
    for path in registry.keys.keys() {
        if !values.contains_key(path) {
            return Err(LayeringError::Missing { path: path.clone() });
        }
    }
    for (path, d) in &registry.keys {
        // floors after the merge: a violation is rejected, never clamped (SEAM-19 §3.10 "Floors")
        if let (Some(floor), Some(v)) = (&d.floor, values.get(path))
            && !floor.admits(v)
        {
            let layer = provenance.get(path).copied().unwrap_or(Layer::Default);
            return Err(LayeringError::FloorViolation {
                path: path.clone(),
                layer,
            });
        }
    }
    Ok(Merged { values, provenance })
}
