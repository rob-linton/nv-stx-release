//! Capability names, sets and the effective-rights intersection (SEAM-16 §3.14.1-§3.14.2).

use std::collections::BTreeSet;

use crate::hooks::HookId;

/// A validated capability name: ASCII `[a-z0-9.:-]{1,96}` (SEAM-16 §3.3 `CapabilityName`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityName(String);

/// Why a capability name was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityNameError {
    /// Empty or longer than 96 bytes.
    Length,
    /// A byte outside `[a-z0-9.:-]`.
    Character,
}

impl CapabilityName {
    /// Validates and wraps a capability name.
    pub fn new(name: &str) -> Result<CapabilityName, CapabilityNameError> {
        if name.is_empty() || name.len() > 96 {
            return Err(CapabilityNameError::Length);
        }
        if !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b':' | b'-')
        }) {
            return Err(CapabilityNameError::Character);
        }
        Ok(CapabilityName(name.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A set of capabilities.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilitySet(BTreeSet<CapabilityName>);

impl CapabilitySet {
    /// An empty set.
    pub fn new() -> CapabilitySet {
        CapabilitySet::default()
    }

    /// Builds a set from validated names.
    pub fn from_names<I: IntoIterator<Item = CapabilityName>>(names: I) -> CapabilitySet {
        CapabilitySet(names.into_iter().collect())
    }

    /// Whether the set holds `name`.
    pub fn contains(&self, name: &str) -> bool {
        self.0.iter().any(|c| c.as_str() == name)
    }

    /// The members in order.
    pub fn iter(&self) -> impl Iterator<Item = &CapabilityName> {
        self.0.iter()
    }

    /// Number of members.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Set intersection.
    pub fn intersect(&self, other: &CapabilitySet) -> CapabilitySet {
        CapabilitySet(self.0.intersection(&other.0).cloned().collect())
    }

    /// The set minus the given names.
    pub fn without<I: IntoIterator<Item = CapabilityName>>(&self, remove: I) -> CapabilitySet {
        let mut s = self.0.clone();
        for r in remove {
            s.remove(&r);
        }
        CapabilitySet(s)
    }

    /// The members for which `keep` holds.
    pub fn filter(&self, keep: impl Fn(&CapabilityName) -> bool) -> CapabilitySet {
        CapabilitySet(self.0.iter().filter(|c| keep(c)).cloned().collect())
    }
}

/// Whether a capability reaches object bytes or the buffers that hold them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyClass {
    /// Reads, maps or moves object bytes or buffers; never given to a hook without byte access.
    Body,
    /// Reaches no object bytes.
    NonBody,
}

/// The SEAM-16 §3.14.1 capability registry, each name classified for the hook mask. A row ending in `:` is the
/// prefix of a parameterised name (`egress:<destination-profile>`, `native.op:<operation>`,
/// `mutation.propose:{copy,tag,delete}`).
///
/// [DESIGN] The body class is derived from the "Grants" column. `native.op:`, `native.map-window` and
/// `transfer.remote` are `Body` because they act on buffers that hold object bytes. A test keeps this table equal to
/// the seam table, so a capability added to the seam and not classified here fails the build.
pub const CAPABILITY_REGISTRY: [(&str, BodyClass); 17] = [
    ("metadata.read", BodyClass::NonBody),
    ("source.read", BodyClass::Body),
    ("source.range", BodyClass::Body),
    ("source.inspect-quarantined", BodyClass::Body),
    ("derived.create", BodyClass::NonBody),
    ("metadata.propose", BodyClass::NonBody),
    ("mutation.propose:", BodyClass::NonBody),
    ("state.private", BodyClass::NonBody),
    ("catalog.list", BodyClass::NonBody),
    ("catalog.snapshot", BodyClass::NonBody),
    ("job.submit", BodyClass::NonBody),
    ("egress:", BodyClass::NonBody),
    ("native.op:", BodyClass::Body),
    ("native.map-window", BodyClass::Body),
    ("transfer.remote", BodyClass::Body),
    ("metric.emit", BodyClass::NonBody),
    ("log.emit", BodyClass::NonBody),
];

/// The registry class of `name`; `None` for a name the registry does not list (a bare prefix such as `egress:` is
/// not a capability either).
pub fn body_class(name: &str) -> Option<BodyClass> {
    CAPABILITY_REGISTRY.iter().find_map(|(entry, class)| {
        let hit = if entry.ends_with(':') {
            name.len() > entry.len() && name.starts_with(entry)
        } else {
            name == *entry
        };
        hit.then_some(*class)
    })
}

/// The inputs whose intersection is the effective capability set of one `(binding generation, hook)`.
#[derive(Clone, Debug, Default)]
pub struct CapabilityInputs {
    /// What the package manifest requests.
    pub manifest: CapabilitySet,
    /// What the platform supports and qualifies.
    pub platform: CapabilitySet,
    /// The tenant administrator's ceiling for the installation.
    pub tenant_ceiling: CapabilitySet,
    /// The namespace security policy.
    pub namespace_policy: CapabilitySet,
    /// What the bucket binding selects.
    pub binding: CapabilitySet,
}

/// Effective capabilities: the intersection of every input and the hook's mask (SEAM-16 §3.14.2).
pub fn effective(inputs: &CapabilityInputs, hook: HookId) -> CapabilitySet {
    // SEAM-16 INV-EXT-14: intersection only; no input can add a capability absent from any other.
    let joined = inputs
        .manifest
        .intersect(&inputs.platform)
        .intersect(&inputs.tenant_ceiling)
        .intersect(&inputs.namespace_policy)
        .intersect(&inputs.binding);
    hook.descriptor().mask(&joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIVERSE: [&str; 8] = [
        "metadata.read",
        "source.read",
        "source.range",
        "derived.create",
        "state.private",
        "metric.emit",
        "log.emit",
        "egress:https-webhook-v1",
    ];

    fn cap(n: &str) -> CapabilityName {
        match CapabilityName::new(n) {
            Ok(c) => c,
            Err(e) => panic!("{n}: {e:?}"),
        }
    }

    /// xorshift64*: deterministic, dependency-free pseudo-random source for the property test.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn set(&mut self) -> CapabilitySet {
            let bits = self.next();
            CapabilitySet::from_names(
                UNIVERSE
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| bits & (1 << i) != 0)
                    .map(|(_, n)| cap(n)),
            )
        }
    }

    fn inputs(r: &mut Rng) -> CapabilityInputs {
        CapabilityInputs {
            manifest: r.set(),
            platform: r.set(),
            tenant_ceiling: r.set(),
            namespace_policy: r.set(),
            binding: r.set(),
        }
    }

    fn hooks() -> Vec<HookId> {
        crate::hooks::CATALOGUE.iter().map(|d| d.id).collect()
    }

    /// The property: no output capability is absent from any input.
    fn holds(f: impl Fn(&CapabilityInputs, HookId) -> CapabilitySet) -> bool {
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        let hooks = hooks();
        (0..10_000).all(|i| {
            let inp = inputs(&mut r);
            let hook = hooks[i % hooks.len()];
            let out = f(&inp, hook);
            out.iter().all(|c| {
                [
                    &inp.manifest,
                    &inp.platform,
                    &inp.tenant_ceiling,
                    &inp.namespace_policy,
                    &inp.binding,
                ]
                .iter()
                .all(|s| s.contains(c.as_str()))
            })
        })
    }

    #[test]
    fn ct_ext_16_capability_intersection() {
        assert!(holds(effective));
        // Falsification: a union-based variant must break the property, or the test could not fail.
        let union = |i: &CapabilityInputs, _h: HookId| {
            CapabilitySet::from_names(
                [
                    &i.manifest,
                    &i.platform,
                    &i.tenant_ceiling,
                    &i.namespace_policy,
                    &i.binding,
                ]
                .iter()
                .flat_map(|s| s.iter().cloned()),
            )
        };
        assert!(!holds(union));
    }

    #[test]
    fn metadata_hook_gets_no_body_capability() {
        let all = CapabilitySet::from_names(UNIVERSE.iter().map(|n| cap(n)));
        let inp = CapabilityInputs {
            manifest: all.clone(),
            platform: all.clone(),
            tenant_ceiling: all.clone(),
            namespace_policy: all.clone(),
            binding: all,
        };
        let admit = HookId::from_name("put.admit").map(|h| effective(&inp, h));
        assert!(
            admit
                .as_ref()
                .is_some_and(|s| !s.contains("source.read") && !s.contains("source.range"))
        );
        assert!(admit.is_some_and(|s| s.contains("metadata.read")));
        let inspect = HookId::from_name("put.inspect").map(|h| effective(&inp, h));
        assert!(inspect.is_some_and(|s| s.contains("source.read")));
    }

    /// The capability names of the SEAM-16 §3.14.1 table (first column only), parameterised names as prefixes.
    fn seam_registry_names() -> BTreeSet<String> {
        let doc = include_str!("../../../PLANS/architecture/seams/SEAM-16-plugin-extension.md");
        let section = doc
            .split("#### 3.14.1 Capability registry")
            .nth(1)
            .and_then(|s| s.split("#### 3.14.2").next())
            .unwrap_or("");
        let mut out = BTreeSet::new();
        for line in section.lines().filter(|l| l.starts_with("| `")) {
            let first = line.split('|').nth(1).unwrap_or("");
            for tok in first.split('`').skip(1).step_by(2) {
                let name = match tok.find(['<', '{']) {
                    Some(i) => &tok[..i],
                    None => tok,
                };
                out.insert(name.to_owned());
            }
        }
        out
    }

    #[test]
    fn registry_matches_seam_table() {
        let seam = seam_registry_names();
        assert!(
            seam.len() >= 15,
            "parsed only {} names: {seam:?}",
            seam.len()
        );
        let ours: BTreeSet<String> = CAPABILITY_REGISTRY
            .iter()
            .map(|(n, _)| (*n).to_owned())
            .collect();
        assert_eq!(ours.len(), CAPABILITY_REGISTRY.len(), "duplicate row");
        assert_eq!(ours, seam, "registry and SEAM-16 §3.14.1 differ");
    }

    #[test]
    fn body_class_lookup() {
        assert_eq!(body_class("source.read"), Some(BodyClass::Body));
        assert_eq!(body_class("native.op:lz4"), Some(BodyClass::Body));
        assert_eq!(body_class("egress:hook-v1"), Some(BodyClass::NonBody));
        assert_eq!(body_class("metadata.read"), Some(BodyClass::NonBody));
        // a bare prefix and an unregistered name are unclassified
        assert_eq!(body_class("egress:"), None);
        assert_eq!(body_class("source.peek"), None);
    }

    #[test]
    fn capability_name_validation() {
        assert!(CapabilityName::new("egress:https-webhook-v1").is_ok());
        assert!(CapabilityName::new("native.op:lz4-decompress").is_ok());
        assert_eq!(CapabilityName::new(""), Err(CapabilityNameError::Length));
        assert_eq!(
            CapabilityName::new(&"a".repeat(97)),
            Err(CapabilityNameError::Length)
        );
        assert!(CapabilityName::new(&"a".repeat(96)).is_ok());
        assert_eq!(
            CapabilityName::new("Source.Read"),
            Err(CapabilityNameError::Character)
        );
        assert_eq!(
            CapabilityName::new("source read"),
            Err(CapabilityNameError::Character)
        );
    }
}
