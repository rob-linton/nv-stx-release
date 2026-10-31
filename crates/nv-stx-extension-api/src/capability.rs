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
