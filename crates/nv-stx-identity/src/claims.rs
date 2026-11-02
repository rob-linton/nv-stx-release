//! Typed claims with provenance (SEAM-13 §3.6; INV-ID-04, INV-ID-05; CT-ID-02).
//!
//! Every claim carries exactly one [`ClaimClass`], fixed per key by the registry
//! (`schemas/records/id/claim-keys.v1.toml`, mirrored by [`ClaimKey::class`]); no code path upgrades it. The class
//! is a private field set only by [`Claim::new`] from the key, so an upgrade does not compile:
//!
//! ```compile_fail
//! use nv_stx_identity::claims::{Claim, ClaimClass, ClaimKey, ClaimSource, ClaimValue, Coverage};
//! let mut c = Claim::new(ClaimKey::SoftwareLoadedDigest, ClaimValue::Bool(true),
//!     ClaimSource::Agent { key_epoch: 1 }, Coverage::NotCovered).unwrap();
//! c.class = ClaimClass::HardwareMeasured; // private: refused by the compiler
//! ```
//!
//! `Unknown` and `NotCovered` are coverage, never a class: a HardwareMeasured claim is a measurement only with
//! [`Coverage::Covered`] ([`Claim::is_measurement`]), so an uncovered setting reads "not measured", never inferred.

pub use nv_stx_types::ClaimClass;

/// The kind of source a key is fixed to (the registry's `source` column).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// Verified device evidence (SPDM chain or measurements).
    DeviceEvidence,
    /// The evidence collector (transport facts only).
    Collector,
    /// Administrator-approved inventory.
    Inventory,
    /// Desired state or policy.
    Policy,
    /// The agent on the card.
    Agent,
}

impl SourceKind {
    /// The registry spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::DeviceEvidence => "DeviceEvidence",
            SourceKind::Collector => "Collector",
            SourceKind::Inventory => "Inventory",
            SourceKind::Policy => "Policy",
            SourceKind::Agent => "Agent",
        }
    }
}

/// A claim key of the registry (SEAM-13 §3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimKey {
    /// `device.identity`
    DeviceIdentity,
    /// `device.firmware.measurements`
    DeviceFirmwareMeasurements,
    /// `device.security_config`
    DeviceSecurityConfig,
    /// `device.security_version`
    DeviceSecurityVersion,
    /// `device.collection_path`
    DeviceCollectionPath,
    /// `node.device_association`
    NodeDeviceAssociation,
    /// `node.mk_fingerprint`
    NodeMkFingerprint,
    /// `role.assignment`
    RoleAssignment,
    /// `role.namespace_scope`
    RoleNamespaceScope,
    /// `software.approved_release`
    SoftwareApprovedRelease,
    /// `software.loaded_digest`
    SoftwareLoadedDigest,
    /// `software.signature_verified`
    SoftwareSignatureVerified,
    /// `node.mode`
    NodeMode,
    /// `node.development_epoch`
    NodeDevelopmentEpoch,
    /// `service.key_spki`
    ServiceKeySpki,
    /// `measured_boot.<name>`: only from a qualified measured-boot path, otherwise absent.
    MeasuredBoot(String),
}

/// The fixed keys with their registry text, class and source (the `measured_boot.*` family is separate).
pub const FIXED_KEYS: [(&str, ClaimClass, SourceKind); 15] = [
    (
        "device.identity",
        ClaimClass::HardwareMeasured,
        SourceKind::DeviceEvidence,
    ),
    (
        "device.firmware.measurements",
        ClaimClass::HardwareMeasured,
        SourceKind::DeviceEvidence,
    ),
    (
        "device.security_config",
        ClaimClass::HardwareMeasured,
        SourceKind::DeviceEvidence,
    ),
    (
        "device.security_version",
        ClaimClass::HardwareMeasured,
        SourceKind::DeviceEvidence,
    ),
    (
        "device.collection_path",
        ClaimClass::RuntimeObserved,
        SourceKind::Collector,
    ),
    (
        "node.device_association",
        ClaimClass::AdministratorAuthorized,
        SourceKind::Inventory,
    ),
    (
        "node.mk_fingerprint",
        ClaimClass::AdministratorAuthorized,
        SourceKind::Inventory,
    ),
    (
        "role.assignment",
        ClaimClass::AdministratorAuthorized,
        SourceKind::Policy,
    ),
    (
        "role.namespace_scope",
        ClaimClass::AdministratorAuthorized,
        SourceKind::Policy,
    ),
    (
        "software.approved_release",
        ClaimClass::AdministratorAuthorized,
        SourceKind::Policy,
    ),
    (
        "software.loaded_digest",
        ClaimClass::RuntimeObserved,
        SourceKind::Agent,
    ),
    (
        "software.signature_verified",
        ClaimClass::RuntimeObserved,
        SourceKind::Agent,
    ),
    ("node.mode", ClaimClass::RuntimeObserved, SourceKind::Agent),
    (
        "node.development_epoch",
        ClaimClass::RuntimeObserved,
        SourceKind::Agent,
    ),
    (
        "service.key_spki",
        ClaimClass::RuntimeObserved,
        SourceKind::Agent,
    ),
];

/// The `measured_boot.*` family's prefix.
pub const MEASURED_BOOT_PREFIX: &str = "measured_boot.";

const FIXED: [ClaimKey; 15] = [
    ClaimKey::DeviceIdentity,
    ClaimKey::DeviceFirmwareMeasurements,
    ClaimKey::DeviceSecurityConfig,
    ClaimKey::DeviceSecurityVersion,
    ClaimKey::DeviceCollectionPath,
    ClaimKey::NodeDeviceAssociation,
    ClaimKey::NodeMkFingerprint,
    ClaimKey::RoleAssignment,
    ClaimKey::RoleNamespaceScope,
    ClaimKey::SoftwareApprovedRelease,
    ClaimKey::SoftwareLoadedDigest,
    ClaimKey::SoftwareSignatureVerified,
    ClaimKey::NodeMode,
    ClaimKey::NodeDevelopmentEpoch,
    ClaimKey::ServiceKeySpki,
];

impl ClaimKey {
    fn index(&self) -> Option<usize> {
        FIXED.iter().position(|k| k == self)
    }

    /// The registry text form.
    pub fn text(&self) -> String {
        match (self, self.index()) {
            (ClaimKey::MeasuredBoot(name), _) => format!("{MEASURED_BOOT_PREFIX}{name}"),
            (_, Some(i)) => FIXED_KEYS
                .get(i)
                .map_or_else(String::new, |r| r.0.to_owned()),
            (_, None) => String::new(),
        }
    }

    /// Parse a registry text form; `None` for an unknown key (never a fallback key).
    pub fn parse(text: &str) -> Option<ClaimKey> {
        if let Some(name) = text.strip_prefix(MEASURED_BOOT_PREFIX) {
            return (!name.is_empty()).then(|| ClaimKey::MeasuredBoot(name.to_owned()));
        }
        let i = FIXED_KEYS.iter().position(|r| r.0 == text)?;
        FIXED.get(i).cloned()
    }

    /// The class the registry fixes for this key (SEAM-13 INV-ID-04).
    pub fn class(&self) -> ClaimClass {
        match self.index().and_then(|i| FIXED_KEYS.get(i)) {
            Some(r) => r.1,
            // measured_boot.*: HardwareMeasured, and only from a qualified measured-boot path
            None => ClaimClass::HardwareMeasured,
        }
    }

    /// The source kind the registry fixes for this key.
    pub fn source_kind(&self) -> SourceKind {
        match self.index().and_then(|i| FIXED_KEYS.get(i)) {
            Some(r) => r.2,
            None => SourceKind::DeviceEvidence,
        }
    }
}

/// A claim value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValue {
    /// Opaque bytes.
    Bytes(Vec<u8>),
    /// Text.
    Text(String),
    /// Unsigned integer.
    Uint(u64),
    /// Boolean.
    Bool(bool),
    /// A digest with its algorithm code.
    Digest {
        /// Algorithm code.
        alg: u16,
        /// Digest bytes.
        bytes: Vec<u8>,
    },
}

/// Where a claim came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimSource {
    /// Verified device evidence of the given format.
    DeviceEvidence {
        /// Evidence format code.
        format: u16,
    },
    /// The collector.
    Collector,
    /// Administrator-approved inventory at a topology generation.
    Inventory {
        /// Topology generation.
        topology_gen: u64,
    },
    /// Desired state or policy at a policy generation.
    Policy {
        /// Policy generation.
        policy_gen: u64,
    },
    /// The agent, under its management key epoch.
    Agent {
        /// The node's key epoch.
        key_epoch: u64,
    },
}

impl ClaimSource {
    /// The source's kind.
    pub fn kind(&self) -> SourceKind {
        match self {
            ClaimSource::DeviceEvidence { .. } => SourceKind::DeviceEvidence,
            ClaimSource::Collector => SourceKind::Collector,
            ClaimSource::Inventory { .. } => SourceKind::Inventory,
            ClaimSource::Policy { .. } => SourceKind::Policy,
            ClaimSource::Agent { .. } => SourceKind::Agent,
        }
    }
}

/// What the evidence actually measures for a claim (SEAM-13 §3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// Measured by the evidence.
    Covered,
    /// Known not to be measured.
    NotCovered,
    /// Not known to be measured; never inferred.
    Unknown,
}

/// Why a claim could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimError {
    /// The source is not the one the registry fixes for the key.
    WrongSource,
}

/// One typed claim. The class is private and derived from the key (SEAM-13 INV-ID-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    key: ClaimKey,
    value: ClaimValue,
    class: ClaimClass,
    source: ClaimSource,
    coverage: Coverage,
}

impl Claim {
    /// Build a claim; the class comes from the key.
    ///
    /// # Errors
    /// [`ClaimError::WrongSource`] when `source` is not the key's registry source, so a value from the agent can
    /// never be presented under a HardwareMeasured or AdministratorAuthorized key.
    pub fn new(
        key: ClaimKey,
        value: ClaimValue,
        source: ClaimSource,
        coverage: Coverage,
    ) -> Result<Claim, ClaimError> {
        // SEAM-13 INV-ID-04: the class is fixed by (key, source) in the registry; the source must match.
        if source.kind() != key.source_kind() {
            return Err(ClaimError::WrongSource);
        }
        let class = key.class();
        Ok(Claim {
            key,
            value,
            class,
            source,
            coverage,
        })
    }

    /// The key.
    pub fn key(&self) -> &ClaimKey {
        &self.key
    }
    /// The value.
    pub fn value(&self) -> &ClaimValue {
        &self.value
    }
    /// The class (fixed by the registry).
    pub fn class(&self) -> ClaimClass {
        self.class
    }
    /// The source.
    pub fn source(&self) -> ClaimSource {
        self.source
    }
    /// The coverage.
    pub fn coverage(&self) -> Coverage {
        self.coverage
    }

    /// True only for a HardwareMeasured claim the evidence actually covers.
    pub fn is_measurement(&self) -> bool {
        self.class == ClaimClass::HardwareMeasured && self.coverage == Coverage::Covered
    }
}

/// The inputs of an enrolled-service association (WP-M0-17 task 4).
#[derive(Debug, Clone)]
pub struct ServiceAssociation {
    /// The device identity the administrator associated with the node (opaque bytes).
    pub device_identity: Vec<u8>,
    /// SHA-256 fingerprint of the node's MK public key.
    pub mk_fingerprint: [u8; 32],
    /// The roles the node may run.
    pub roles: Vec<String>,
    /// The pools or namespaces the role serves.
    pub namespace_scope: Vec<String>,
    /// SHA-256 of the service key's SPKI from the relayed CSR.
    pub service_key_spki_sha256: [u8; 32],
    /// The inventory's topology generation.
    pub topology_gen: u64,
    /// The policy generation.
    pub policy_gen: u64,
    /// The node's key epoch.
    pub key_epoch: u64,
}

/// The claim set binding a service key to a node: the node association, MK link, roles and scope are
/// AdministratorAuthorized and the key itself RuntimeObserved; none is HardwareMeasured (SEAM-13 INV-ID-05).
///
/// # Errors
/// Never in practice (each key gets its registry source); propagated for completeness.
pub fn service_association(a: &ServiceAssociation) -> Result<Vec<Claim>, ClaimError> {
    // SEAM-13 INV-ID-05: node/device association and role/namespace bindings are AdministratorAuthorized.
    let inventory = ClaimSource::Inventory {
        topology_gen: a.topology_gen,
    };
    let policy = ClaimSource::Policy {
        policy_gen: a.policy_gen,
    };
    let text_list = |v: &[String]| ClaimValue::Text(v.join(","));
    Ok(vec![
        Claim::new(
            ClaimKey::NodeDeviceAssociation,
            ClaimValue::Bytes(a.device_identity.clone()),
            inventory,
            Coverage::NotCovered,
        )?,
        Claim::new(
            ClaimKey::NodeMkFingerprint,
            ClaimValue::Bytes(a.mk_fingerprint.to_vec()),
            inventory,
            Coverage::NotCovered,
        )?,
        Claim::new(
            ClaimKey::RoleAssignment,
            text_list(&a.roles),
            policy,
            Coverage::NotCovered,
        )?,
        Claim::new(
            ClaimKey::RoleNamespaceScope,
            text_list(&a.namespace_scope),
            policy,
            Coverage::NotCovered,
        )?,
        Claim::new(
            ClaimKey::ServiceKeySpki,
            ClaimValue::Digest {
                alg: 1,
                bytes: a.service_key_spki_sha256.to_vec(),
            },
            ClaimSource::Agent {
                key_epoch: a.key_epoch,
            },
            Coverage::NotCovered,
        )?,
    ])
}
