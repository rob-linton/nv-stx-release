//! Node inventory report prototype (SEAM-11 §3.4-§3.5; WP-M0-14 task 5).
//!
//! The agent reports what it can observe and the operator supplies what software cannot prove; the three claim
//! classes stay separate (MVP §3 L262). This prototype implements the §3.5 subset whose types exist today:
//! - `node_id` is carried as raw 16 bytes until SEAM-02 declares `NodeId` (SEAM-02 §3.2); this crate declares no
//!   identity newtype.
//! - Not yet representable, so omitted rather than stubbed: `roles_present` (SEAM-02 `ServiceRole`/`InstanceRef`,
//!   SEAM-19 `RoleReadiness`), `development_mode` (SEAM-17/19), `accelerators` (SEAM-10/09 capability report),
//!   `chassis_hint` (SEAM-26 adapter), `resident_baseline`, and `storage_discoveries` (absent in the empty core).
//! - `content_digest` is the SHA-256 of [`NodeInventoryReport::canonical_body`]; this L2 crate links no crypto, so
//!   the agent computes it.
//! - The `InventoryClaimSource` variants that need `AdmissionRef`, `PrincipalRef` or an adapter ref are absent, so a
//!   `HardwareMeasured` claim cannot be constructed yet.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use nv_stx_types::ClaimClass;

/// Record schema of the report (§3.5).
pub const SCHEMA: &str = "nv-stx.top.node-inventory-report/1";
/// Bound on the canonical body (§3.5: at most 64 KiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Bound on reported NICs (§3.5).
pub const MAX_NICS: usize = 64;

/// The DPU class of a card (§3.4 `dpu_class`): never inferred from a product name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DpuClass {
    /// BlueField-3 DPU.
    Bf3Dpu,
    /// BlueField-4 DPU.
    Bf4Dpu,
    /// Vera BlueField-4 STX processor (a distinct target, never merged with `Bf4Dpu`).
    VeraBf4StxProcessor,
    /// Not in the qualified table.
    Unknown,
}

/// Part-number prefixes of qualified SKUs. Only fsp01's BF3 B3220 family is qualified today; BF4 and Vera rows are
/// added when a part number is qualified (operator decision, 31 October 2026 (D8): no BF4 yet).
const QUALIFIED_PARTS: &[(&str, DpuClass)] = &[("900-9D3B6-", DpuClass::Bf3Dpu)];

impl DpuClass {
    /// The class of a part number from the qualified table; anything else, including a product-name string, is
    /// `Unknown`.
    #[must_use]
    pub fn from_part_number(part_number: &str) -> Self {
        // SEAM-11 INV-TOP-37: no capability or class is inherited by product name; only a qualified part number maps.
        QUALIFIED_PARTS
            .iter()
            .find(|(prefix, _)| part_number.starts_with(prefix))
            .map_or(Self::Unknown, |(_, class)| *class)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Bf3Dpu => "bf3_dpu",
            Self::Bf4Dpu => "bf4_dpu",
            Self::VeraBf4StxProcessor => "vera_bf4_stx_processor",
            Self::Unknown => "unknown",
        }
    }
}

/// DPU execution mode, from the firmware `INTERNAL_CPU_MODEL` setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecutionMode {
    /// `INTERNAL_CPU_MODEL=EMBEDDED_CPU`: DPU mode.
    Dpu,
    /// `INTERNAL_CPU_MODEL=SEPARATED_HOST`: NIC mode.
    NicMode,
    /// Absent or unrecognised.
    Unknown,
}

impl ExecutionMode {
    /// Parses the `INTERNAL_CPU_MODEL=<value>` token out of a firmware-configuration text.
    #[must_use]
    pub fn from_mlxconfig(text: &str) -> Self {
        let value = text
            .split(|c: char| c.is_whitespace() || c == ';' || c == '(')
            .find_map(|t| t.strip_prefix("INTERNAL_CPU_MODEL="));
        match value {
            Some("EMBEDDED_CPU") => Self::Dpu,
            Some("SEPARATED_HOST") => Self::NicMode,
            _ => Self::Unknown,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Dpu => "dpu",
            Self::NicMode => "nic_mode",
            Self::Unknown => "unknown",
        }
    }
}

/// What a network interface is on the card. NICs are attributes of a node, never nodes (INV-TOP-37).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NicKind {
    /// Physical uplink port (`p0`, `p1`).
    Uplink,
    /// Host-facing physical function representor (`pf0hpf`).
    HostPf,
    /// Scalable function netdev (`enp3s0f0s0`).
    SubFunction,
    /// Out-of-band management interface (`oob_net0`).
    Management,
    /// RShim interface to the host (`tmfifo_net0`); never used by nv-stx (SEAM-12).
    RShim,
    /// Anything else.
    Other,
}

impl NicKind {
    /// Classifies an interface by its name only (a prototype rule; SEAM-26 owns resource ownership).
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if name.starts_with("oob_net") {
            Self::Management
        } else if name.starts_with("tmfifo_net") {
            Self::RShim
        } else if name.strip_prefix('p').is_some_and(digits) {
            Self::Uplink
        } else if name.starts_with("pf") && name.ends_with("hpf") {
            Self::HostPf
        } else if name.starts_with("en")
            && name.contains('s')
            && name.rsplit_once('s').is_some_and(|(_, n)| digits(n))
        {
            Self::SubFunction
        } else {
            Self::Other
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Uplink => "uplink",
            Self::HostPf => "host_pf",
            Self::SubFunction => "sub_function",
            Self::Management => "management",
            Self::RShim => "rshim",
            Self::Other => "other",
        }
    }
}

/// Where an inventory claim came from (§3.5 `InventoryClaimSource`, prototype subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InventoryClaimSource {
    /// Read by the agent on the running card.
    AgentProbe {
        /// Probe name.
        probe: &'static str,
    },
    /// The operator's inventory import.
    OperatorInventory {
        /// Import identifier.
        import_id: u64,
    },
}

/// When a claim was observed: boot identity and monotonic time; the wall clock is advisory only (fsp01's clock can
/// be a year behind after reboot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedAt {
    /// Boot ID of the observing card.
    pub boot_id: [u8; 16],
    /// Monotonic time of the observation.
    pub monotonic_ns: u64,
    /// Wall-clock time, advisory.
    pub wall_clock_advisory: Option<u64>,
}

/// A value with its claim class and source. The class is fixed by the constructor that matches the source, so a
/// runtime observation can never be presented as hardware-measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claimed<T> {
    value: T,
    class: ClaimClass,
    source: InventoryClaimSource,
    observed_at: ObservedAt,
}

impl<T> Claimed<T> {
    /// A value read by the agent on the running card: always `RuntimeObserved`.
    #[must_use]
    pub fn agent_probe(value: T, probe: &'static str, observed_at: ObservedAt) -> Self {
        // SEAM-11 INV-TOP-42: an agent observation is RuntimeObserved, never HardwareMeasured.
        Self {
            value,
            class: ClaimClass::RuntimeObserved,
            source: InventoryClaimSource::AgentProbe { probe },
            observed_at,
        }
    }

    /// A value from the operator's inventory import: always `AdministratorAuthorized`.
    #[must_use]
    pub fn operator_inventory(value: T, import_id: u64, observed_at: ObservedAt) -> Self {
        // SEAM-11 INV-TOP-42: operator-supplied facts are AdministratorAuthorized.
        Self {
            value,
            class: ClaimClass::AdministratorAuthorized,
            source: InventoryClaimSource::OperatorInventory { import_id },
            observed_at,
        }
    }

    /// The value.
    pub fn value(&self) -> &T {
        &self.value
    }

    /// The claim class.
    pub fn class(&self) -> ClaimClass {
        self.class
    }

    /// The source.
    pub fn source(&self) -> InventoryClaimSource {
        self.source
    }

    /// When it was observed.
    pub fn observed_at(&self) -> ObservedAt {
        self.observed_at
    }
}

/// Host facts (§3.5 `host`): reported by the empty core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFacts {
    /// OS distribution and version.
    pub os: String,
    /// Kernel release.
    pub kernel: String,
    /// BSP (`bf-release`) version.
    pub bsp_release: String,
    /// CPU description.
    pub cpu: String,
    /// Installed memory.
    pub memory_bytes: u64,
}

/// DPU facts (§3.5 `dpu`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpuFacts {
    /// Part number.
    pub part_number: String,
    /// PSID (shared per SKU; tag validation matches the card serial, not this).
    pub psid: String,
    /// Running firmware version.
    pub firmware: String,
    /// Execution mode.
    pub execution_mode: ExecutionMode,
    /// DPU class.
    pub dpu_class: DpuClass,
}

/// One network interface (§3.5 `nics`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NicFacts {
    /// Interface name.
    pub name: String,
    /// What it is.
    pub kind: NicKind,
}

/// Facts the agent has already collected; the builder only arranges them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbeFacts {
    /// Part number.
    pub part_number: String,
    /// PSID.
    pub psid: String,
    /// Running firmware version.
    pub firmware: String,
    /// Firmware-configuration text carrying `INTERNAL_CPU_MODEL`.
    pub mlxconfig: String,
    /// OS distribution and version.
    pub os: String,
    /// Kernel release.
    pub kernel: String,
    /// BSP version.
    pub bsp_release: String,
    /// CPU description.
    pub cpu: String,
    /// Installed memory.
    pub memory_bytes: u64,
    /// Interface names.
    pub nic_names: Vec<String>,
}

/// Node inventory report (§3.5 prototype subset; see the module documentation for the omitted fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInventoryReport {
    /// Record schema, [`SCHEMA`].
    pub schema: &'static str,
    /// `NodeId` bytes (SEAM-02 §3.2), minted by the card.
    pub node_id: [u8; 16],
    /// Strictly increasing per `node_id` across boots.
    pub report_seq: u64,
    /// Agent build identity.
    pub agent_build: String,
    /// Host facts.
    pub host: HostFacts,
    /// DPU facts with their claim.
    pub dpu: Claimed<DpuFacts>,
    /// Network interfaces with their claims; attributes of the node, never nodes.
    pub nics: Vec<Claimed<NicFacts>>,
}

/// A report that breaks a §3.5 bound.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InventoryError {
    /// `node_id` is all zero.
    ZeroNodeId,
    /// No NIC, or more than [`MAX_NICS`].
    NicCount {
        /// The count found.
        count: usize,
    },
    /// Two NICs share a name.
    DuplicateNic {
        /// The repeated name.
        name: String,
    },
    /// The canonical body exceeds [`MAX_BODY_BYTES`].
    TooLarge {
        /// Its size.
        bytes: usize,
    },
    /// A text field holds a control character (or a NIC name holds `=`), which would let it forge lines of the
    /// canonical body.
    UnsafeText {
        /// The field.
        field: &'static str,
    },
}

/// Builds a report from facts the agent already holds. Pure: no I/O.
///
/// SEAM-11 INV-TOP-43: the builder probes nothing (no storage probe, network scan, vendor SDK or BMC poll); it only
/// arranges supplied host and card facts.
#[must_use]
pub fn build_report(
    probe: &ProbeFacts,
    node_id: [u8; 16],
    report_seq: u64,
    agent_build: &str,
    at: ObservedAt,
) -> NodeInventoryReport {
    let dpu = DpuFacts {
        part_number: probe.part_number.clone(),
        psid: probe.psid.clone(),
        firmware: probe.firmware.clone(),
        execution_mode: ExecutionMode::from_mlxconfig(&probe.mlxconfig),
        dpu_class: DpuClass::from_part_number(&probe.part_number),
    };
    let nics = probe
        .nic_names
        .iter()
        .map(|n| {
            Claimed::agent_probe(
                NicFacts {
                    name: n.clone(),
                    kind: NicKind::from_name(n),
                },
                "netlink-links",
                at,
            )
        })
        .collect();
    NodeInventoryReport {
        schema: SCHEMA,
        node_id,
        report_seq,
        agent_build: agent_build.to_owned(),
        host: HostFacts {
            os: probe.os.clone(),
            kernel: probe.kernel.clone(),
            bsp_release: probe.bsp_release.clone(),
            cpu: probe.cpu.clone(),
            memory_bytes: probe.memory_bytes,
        },
        dpu: Claimed::agent_probe(dpu, "mlxconfig-flint", at),
        nics,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        },
    )
}

impl NodeInventoryReport {
    /// Checks the §3.5 bounds.
    ///
    /// # Errors
    /// The first [`InventoryError`] found.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.node_id == [0u8; 16] {
            return Err(InventoryError::ZeroNodeId);
        }
        // Text reaches `canonical_body` as `key=value` lines: a control character could forge a line, and so two
        // different reports could share a body and a `content_digest`.
        let d = self.dpu.value();
        let texts: [(&'static str, &str); 8] = [
            ("agent_build", &self.agent_build),
            ("host.os", &self.host.os),
            ("host.kernel", &self.host.kernel),
            ("host.bsp_release", &self.host.bsp_release),
            ("host.cpu", &self.host.cpu),
            ("dpu.part_number", &d.part_number),
            ("dpu.psid", &d.psid),
            ("dpu.firmware", &d.firmware),
        ];
        for (field, text) in texts {
            if text.chars().any(char::is_control) {
                return Err(InventoryError::UnsafeText { field });
            }
        }
        for nic in &self.nics {
            let name = &nic.value().name;
            if name.is_empty()
                || name
                    .chars()
                    .any(|c| c.is_control() || c == '=' || c.is_whitespace())
            {
                return Err(InventoryError::UnsafeText { field: "nic.name" });
            }
        }
        if self.nics.is_empty() || self.nics.len() > MAX_NICS {
            return Err(InventoryError::NicCount {
                count: self.nics.len(),
            });
        }
        let mut seen = BTreeSet::new();
        for nic in &self.nics {
            if !seen.insert(nic.value().name.as_str()) {
                return Err(InventoryError::DuplicateNic {
                    name: nic.value().name.clone(),
                });
            }
        }
        let bytes = self.canonical_body().len();
        if bytes > MAX_BODY_BYTES {
            return Err(InventoryError::TooLarge { bytes });
        }
        Ok(())
    }

    /// Deterministic `key=value` lines of every field, each claimed field with its claim-class code; the agent hashes
    /// these bytes for `content_digest`. NICs are listed in name order, so the digest does not depend on the order in
    /// which interfaces were enumerated. Prototype encoding: the frozen `node-inventory-report.v1` schema is M0 work.
    #[must_use]
    pub fn canonical_body(&self) -> String {
        let mut s = String::new();
        let mut line = |k: &str, v: &str| {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        };
        line("schema", self.schema);
        line("node_id", &hex(&self.node_id));
        line("report_seq", &self.report_seq.to_string());
        line("agent_build", &self.agent_build);
        line("host.os", &self.host.os);
        line("host.kernel", &self.host.kernel);
        line("host.bsp_release", &self.host.bsp_release);
        line("host.cpu", &self.host.cpu);
        line("host.memory_bytes", &self.host.memory_bytes.to_string());
        let d = self.dpu.value();
        line("dpu.class_code", &self.dpu.class().code().to_string());
        line("dpu.part_number", &d.part_number);
        line("dpu.psid", &d.psid);
        line("dpu.firmware", &d.firmware);
        line("dpu.execution_mode", d.execution_mode.label());
        line("dpu.dpu_class", d.dpu_class.label());
        let mut nics: Vec<&Claimed<NicFacts>> = self.nics.iter().collect();
        nics.sort_by(|a, b| a.value().name.cmp(&b.value().name));
        for nic in nics {
            let n = nic.value();
            line(
                &format!("nic.{}", n.name),
                &format!("{} class_code={}", n.kind.label(), nic.class().code()),
            );
        }
        s
    }
}

/// Node and NIC counts over a set of reports (CT-TOP-37).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeCount {
    /// Distinct nodes (one per distinct `node_id`).
    pub nodes: usize,
    /// Nodes per DPU class; classes are never merged.
    pub by_class: BTreeMap<DpuClass, usize>,
    /// NICs across those nodes; never counted as nodes.
    pub nics: usize,
}

/// Counts nodes, per-class nodes and NICs. A repeated `node_id` counts once (its first report).
#[must_use]
pub fn count_nodes(reports: &[NodeInventoryReport]) -> NodeCount {
    let mut seen = BTreeSet::new();
    let mut out = NodeCount::default();
    for r in reports {
        if !seen.insert(r.node_id) {
            continue;
        }
        // SEAM-11 INV-TOP-37: DPU counts stay distinct from NICs, and BF3, BF4 and Vera BF4 STX are never merged.
        out.nodes = out.nodes.saturating_add(1);
        let c = out.by_class.entry(r.dpu.value().dpu_class).or_insert(0);
        *c = c.saturating_add(1);
        out.nics = out.nics.saturating_add(r.nics.len());
    }
    out
}
