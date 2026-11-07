//! SEAM-16 V10's authority half and V11 (§3.6), run inside SEAM-19 verification step 8, and their inputs: the
//! capability registry (§3.14.1, `schemas/records/ext-capability-registry.v1.json`), the installing authority and the
//! ceilings that `VerificationPolicy` carries (OD-EXT-34, interim default (a)).
//!
//! - **The registry** ([`CapabilityRegistry::v1`]) is the committed file, compiled in and parsed once. A load failure
//!   refuses the artifact, as the hook catalogue's does.
//! - **The authority** ([`InstallAuthority`]): `Node` (the node or system administrator) or `Tenant`. A tenant can never
//!   be wider than the node: its effective ceiling is the node ceiling intersected with the tenant's own
//!   ([`Ceilings::effective`]), and V10 refuses under tenant authority a privileged class (every class but
//!   `bucket-plugin`), an unsafe exception and a native dependency whose `sha256` is not in the node's
//!   system-qualified set (`class_not_permitted`). A privileged capability (`privileged` in the registry) is V11's:
//!   the tenant ceiling always excludes it (`capability_ceiling`).
//! - **The ceilings** ([`Ceilings`]): per class the admissible capability names, and the worker-resource maxima.
//!   SEAM-21 supplies the maxima; until it does, the interim stand-in is SEAM-16 §3.30's sandbox maxima
//!   ([`SANDBOX_MAXIMA`]). `None` refuses (`capability_ceiling`): a missing input never passes (INV-EXT-08).
//! - **V11** ([`check_ceilings`]): every requested capability is in the registry at its registered version, is
//!   admissible for the artifact's class and within the effective ceiling (`capability_ceiling`); for a bucket plugin
//!   the requested worker resources (core `memory_bytes` and `cpu_milli`, `extension.worker_resources`) are at most
//!   the maxima (`resource_ceiling`).
//!
//! A parameterised capability (`egress:<destination-profile>`, `native.op:<operation>`,
//! `mutation.propose:{copy,tag,delete}`) is ceilinged by its family name: a ceiling admits `egress` or not, never one
//! destination profile (a narrower per-parameter ceiling is installation's, §3.14.2).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::OnceLock;

use serde::Deserialize;

use super::manifest::{ExtensionClass, ExtensionManifest};
use crate::manifest::ResourceRequest;

/// The SEAM-16 capability registry (§3.14.1, `schemas/records/ext-capability-registry.v1.json`), as committed.
pub const CAPABILITY_REGISTRY_V1_JSON: &str =
    include_str!("../../../../schemas/records/ext-capability-registry.v1.json");

/// The registry's `schema` tag.
pub const CAPABILITY_REGISTRY_SCHEMA: &str = "nv-stx.ext.capability-registry.v1";

/// §3.14.1's body class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BodyClass {
    Body,
    NonBody,
}

/// The parameter of a parameterised capability name (`<name>:<parameter>`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityParameter {
    pub name: String,
    /// The closed set of values, or `None` for any value the manifest schema's name grammar admits.
    #[serde(default)]
    pub values: Option<Vec<String>>,
}

/// One registry entry.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredCapability {
    pub name: String,
    pub version: String,
    /// The extension classes the capability is admissible for.
    pub classes: Vec<ExtensionClass>,
    /// Never admitted under tenant authority (V10).
    pub privileged: bool,
    pub body_class: BodyClass,
    #[serde(default)]
    pub parameters: Option<CapabilityParameter>,
}

/// The capability registry.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRegistry {
    #[serde(rename = "x-nv-stx-seam")]
    pub seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    pub seam_version: String,
    pub schema: String,
    pub description: String,
    pub capabilities: Vec<RegisteredCapability>,
}

impl CapabilityRegistry {
    /// The committed registry ([`CAPABILITY_REGISTRY_V1_JSON`]), parsed once.
    pub fn v1() -> Result<&'static CapabilityRegistry, String> {
        static REGISTRY: OnceLock<Result<CapabilityRegistry, String>> = OnceLock::new();
        REGISTRY
            .get_or_init(|| Self::parse(CAPABILITY_REGISTRY_V1_JSON))
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Parses a registry: an unknown `schema` tag, a duplicate name, an entry with no class or an empty closed
    /// parameter set is an error.
    pub fn parse(text: &str) -> Result<Self, String> {
        let r: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if r.schema != CAPABILITY_REGISTRY_SCHEMA {
            return Err(format!("unknown capability registry schema {}", r.schema));
        }
        let mut names = BTreeSet::new();
        for c in &r.capabilities {
            if !names.insert(c.name.as_str()) {
                return Err(format!("capability {} listed twice", c.name));
            }
            if c.classes.is_empty() {
                return Err(format!("capability {} is admissible for no class", c.name));
            }
            if c.parameters
                .as_ref()
                .and_then(|p| p.values.as_ref())
                .is_some_and(Vec::is_empty)
            {
                return Err(format!(
                    "capability {}: an empty closed parameter set",
                    c.name
                ));
            }
        }
        Ok(r)
    }

    /// The entry a requested name resolves to: the name itself, or `<family>:<parameter>` for a parameterised
    /// entry whose closed set (if any) holds the parameter. `None` for anything else.
    pub fn resolve(&self, requested: &str) -> Option<&RegisteredCapability> {
        let (family, param) = match requested.split_once(':') {
            Some((f, p)) => (f, Some(p)),
            None => (requested, None),
        };
        let e = self.capabilities.iter().find(|c| c.name == family)?;
        match (&e.parameters, param) {
            (None, None) => Some(e),
            (Some(p), Some(v))
                if !v.is_empty()
                    && p.values.as_ref().is_none_or(|vs| vs.iter().any(|x| x == v)) =>
            {
                Some(e)
            }
            _ => None,
        }
    }
}

/// Who installs (SEAM-16 §3.6 V10; the §3.6 sketch's `InstallAuthority` without the `system` arm, which `Node` covers
/// at staging).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallAuthority {
    /// The node (or system) administrator.
    Node,
    /// A tenant administrator: never wider than the node (V10).
    Tenant,
}

/// The worker-resource maxima: the core `resources` a bucket-plugin worker requests and its
/// `extension.worker_resources` (`output_ratio` in permille).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerMaxima {
    pub memory_bytes: u64,
    pub cpu_milli: u64,
    pub pids: u64,
    pub fds: u64,
    pub scratch_bytes: u64,
    pub output_ratio: u64,
}

impl WorkerMaxima {
    /// The smaller of each maximum.
    pub fn min(&self, o: &WorkerMaxima) -> WorkerMaxima {
        WorkerMaxima {
            memory_bytes: self.memory_bytes.min(o.memory_bytes),
            cpu_milli: self.cpu_milli.min(o.cpu_milli),
            pids: self.pids.min(o.pids),
            fds: self.fds.min(o.fds),
            scratch_bytes: self.scratch_bytes.min(o.scratch_bytes),
            output_ratio: self.output_ratio.min(o.output_ratio),
        }
    }
}

/// SEAM-16 §3.30's sandbox maxima ("Worker memory / CPU / pids / fds / scratch": 256 MiB / 1 CPU / 32 / 64 / 64 MiB;
/// "output ratio" 8, i.e. 8000 permille). Interim stand-in for SEAM-21's worker ceilings until SEAM-21 supplies them.
// SEAM-16 OD-EXT-34: interim default (a), the §3.30 maxima stand in for SEAM-21's resource ceilings
pub const SANDBOX_MAXIMA: WorkerMaxima = WorkerMaxima {
    memory_bytes: 256 << 20,
    cpu_milli: 1000,
    pids: 32,
    fds: 64,
    scratch_bytes: 64 << 20,
    output_ratio: 8000,
};

/// One authority's ceiling: the admissible capability names per class, and the worker maxima.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CeilingSet {
    pub capabilities: BTreeMap<ExtensionClass, BTreeSet<String>>,
    pub worker: WorkerMaxima,
}

impl CeilingSet {
    /// Every registry name, for each class the registry admits it for, with `worker` as the maxima.
    pub fn from_registry(registry: &CapabilityRegistry, worker: WorkerMaxima) -> CeilingSet {
        let mut capabilities: BTreeMap<ExtensionClass, BTreeSet<String>> = BTreeMap::new();
        for c in &registry.capabilities {
            for class in &c.classes {
                capabilities
                    .entry(*class)
                    .or_default()
                    .insert(c.name.clone());
            }
        }
        CeilingSet {
            capabilities,
            worker,
        }
    }

    /// The intersection: a name both admit, the smaller of each maximum.
    pub fn intersect(&self, o: &CeilingSet) -> CeilingSet {
        let capabilities = self
            .capabilities
            .iter()
            .filter_map(|(class, names)| {
                let other = o.capabilities.get(class)?;
                Some((*class, names.intersection(other).cloned().collect()))
            })
            .collect();
        CeilingSet {
            capabilities,
            worker: self.worker.min(&o.worker),
        }
    }

    fn admits(&self, class: ExtensionClass, family: &str) -> bool {
        self.capabilities
            .get(&class)
            .is_some_and(|names| names.contains(family))
    }
}

/// The ceilings of one verification (OD-EXT-34 (a)): the node's, the tenant's own (needed under tenant authority) and
/// the `sha256` of every native dependency the node has system-qualified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ceilings {
    pub node: CeilingSet,
    pub tenant: Option<CeilingSet>,
    pub system_qualified_native: BTreeSet<String>,
}

impl Ceilings {
    /// The interim node ceilings: every registry capability for its classes and [`SANDBOX_MAXIMA`]; no tenant
    /// ceiling and no system-qualified native dependency.
    pub fn interim_node() -> Result<Ceilings, String> {
        Ok(Ceilings {
            node: CeilingSet::from_registry(CapabilityRegistry::v1()?, SANDBOX_MAXIMA),
            tenant: None,
            system_qualified_native: BTreeSet::new(),
        })
    }

    /// The ceiling `authority` installs under: the node's, or the node's intersected with the tenant's own
    /// (`None` under tenant authority without a tenant ceiling).
    pub fn effective(&self, authority: InstallAuthority) -> Option<CeilingSet> {
        match authority {
            InstallAuthority::Node => Some(self.node.clone()),
            // SEAM-16 INV-EXT-14: a tenant ceiling only narrows; it can never add to the node's
            InstallAuthority::Tenant => self.tenant.as_ref().map(|t| self.node.intersect(t)),
        }
    }
}

/// A V10-authority or V11 refusal: the SEAM-16 §3.6 subcode and the detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CeilingProblem {
    pub subcode: &'static str,
    pub detail: String,
}

impl fmt::Display for CeilingProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.subcode, self.detail)
    }
}

/// V10's authority subcode (SEAM-16 owner ruling, 7 November 2026: the authority half shares §6.1's
/// `class_not_permitted`; `manifest_inconsistent` stays the consistency half's).
pub const CLASS_NOT_PERMITTED: &str = "class_not_permitted";
/// V11's capability subcode.
pub const CAPABILITY_CEILING: &str = "capability_ceiling";
/// V11's resource subcode.
pub const RESOURCE_CEILING: &str = "resource_ceiling";

fn problem<T>(subcode: &'static str, detail: impl Into<String>) -> Result<T, CeilingProblem> {
    Err(CeilingProblem {
        subcode,
        detail: detail.into(),
    })
}

/// The wire name of a class.
pub fn class_name(c: ExtensionClass) -> &'static str {
    match c {
        ExtensionClass::BucketPlugin => "bucket-plugin",
        ExtensionClass::ProductService => "product-service",
        ExtensionClass::DataPathProvider => "data-path-provider",
    }
}

/// V10's authority half (SEAM-16 §3.6, subcode `class_not_permitted`): node authority admits every class; tenant
/// authority refuses, in this order, a privileged class, an unsafe exception and a native dependency that is not
/// system-qualified (`ceilings` `None`: none is). A privileged capability is V11's: the tenant ceiling excludes it
/// ([`check_ceilings`]).
pub fn check_authority(
    authority: InstallAuthority,
    ext: &ExtensionManifest,
    ceilings: Option<&Ceilings>,
) -> Result<(), CeilingProblem> {
    if authority == InstallAuthority::Node {
        return Ok(());
    }
    // SEAM-16 INV-EXT-01: tenant authority admits only bucket plugins (T4 sandboxed workers)
    if ext.class != ExtensionClass::BucketPlugin {
        return problem(
            CLASS_NOT_PERMITTED,
            format!(
                "class {} is privileged: tenant authority cannot admit it",
                class_name(ext.class)
            ),
        );
    }
    // SEAM-16 INV-EXT-11: an unsafe exception needs node authority
    if !ext.unsafe_inventory.forbid_unsafe {
        return problem(
            CLASS_NOT_PERMITTED,
            "an unsafe exception (unsafe_inventory.forbid_unsafe = false): tenant authority cannot admit it",
        );
    }
    // SEAM-16 INV-EXT-10: a native dependency is admitted for a tenant only once the node has qualified it
    let qualified = ceilings.map(|c| &c.system_qualified_native);
    if let Some(d) = ext
        .native_dependencies
        .iter()
        .find(|d| !qualified.is_some_and(|q| q.contains(&d.sha256)))
    {
        return problem(
            CLASS_NOT_PERMITTED,
            format!(
                "native dependency {} is not system-qualified on this node",
                d.name
            ),
        );
    }
    Ok(())
}

/// V11 (SEAM-16 §3.6): capabilities then worker resources against the effective ceiling (module doc).
pub fn check_ceilings(
    authority: InstallAuthority,
    ext: &ExtensionManifest,
    resources: &ResourceRequest,
    registry: &CapabilityRegistry,
    ceilings: Option<&Ceilings>,
) -> Result<(), CeilingProblem> {
    // SEAM-16 INV-EXT-08 OD-EXT-34: no ceilings means nothing to check against, so the artifact is refused
    let Some(ceilings) = ceilings else {
        return problem(
            CAPABILITY_CEILING,
            "no ceilings were supplied to this verification (fail closed)",
        );
    };
    let Some(eff) = ceilings.effective(authority) else {
        return problem(
            CAPABILITY_CEILING,
            "tenant authority without a tenant ceiling (fail closed)",
        );
    };
    let class = ext.class;
    for c in &ext.capabilities {
        let Some(e) = registry.resolve(&c.name) else {
            return problem(
                CAPABILITY_CEILING,
                format!("capability {} is not in the capability registry", c.name),
            );
        };
        if e.version != c.version {
            return problem(
                CAPABILITY_CEILING,
                format!(
                    "capability {} version {} is not the registered version {}",
                    c.name, c.version, e.version
                ),
            );
        }
        if !e.classes.contains(&class) {
            return problem(
                CAPABILITY_CEILING,
                format!(
                    "capability {} is not admissible for class {}",
                    c.name,
                    class_name(class)
                ),
            );
        }
        // SEAM-16 INV-EXT-14: §3.14.1 "never via tenant approval": the tenant ceiling excludes a privileged
        // capability, whatever the tenant's own ceiling lists
        if authority == InstallAuthority::Tenant && e.privileged {
            return problem(
                CAPABILITY_CEILING,
                format!(
                    "capability {} is privileged: the tenant ceiling excludes it",
                    c.name
                ),
            );
        }
        // SEAM-16 INV-EXT-14: the request must be inside the ceiling; nothing outside it is granted
        if !eff.admits(class, &e.name) {
            return problem(
                CAPABILITY_CEILING,
                format!(
                    "capability {} is outside the installing authority's ceiling",
                    c.name
                ),
            );
        }
    }
    if class != ExtensionClass::BucketPlugin {
        return Ok(());
    }
    let Some(w) = ext.worker_resources else {
        return problem(RESOURCE_CEILING, "a bucket plugin without worker_resources");
    };
    let max = eff.worker;
    for (what, got, cap) in [
        (
            "resources.memory_bytes",
            resources.memory_bytes,
            max.memory_bytes,
        ),
        ("resources.cpu_milli", resources.cpu_milli, max.cpu_milli),
        ("worker_resources.pids", w.pids, max.pids),
        ("worker_resources.fds", w.fds, max.fds),
        (
            "worker_resources.scratch_bytes",
            w.scratch_bytes,
            max.scratch_bytes,
        ),
        (
            "worker_resources.output_ratio",
            w.output_ratio,
            max.output_ratio,
        ),
    ] {
        if got > cap {
            return problem(
                RESOURCE_CEILING,
                format!("{what} {got} is above the ceiling {cap}"),
            );
        }
    }
    Ok(())
}
