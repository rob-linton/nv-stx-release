//! The node's inventory view (SEAM-17 §3.12 node routes; SEAM-11 §3.5 `NodeInventoryReport`):
//! `GET /v1/system/nodes/{node_id}/inventory`, view v1 (owner ruling G2-R2).
//!
//! The agent builds the report only through `nv_stx_topology::report::build_report` (bluefield) or
//! `build_generic_report` (generic-host), checks it with `validate()`, and maps it into this view; this L1 crate never
//! depends on nv-stx-topology, so every member is a plain string, a list or a nested object of strings. Integers that
//! can exceed 2^53 (`report_seq`, `memory_bytes`, `monotonic_ns`) are decimal strings. `content_digest` is
//! `sha256:<64 lowercase hex>` of the report's `canonical_body()`, computed by the agent (this crate links no crypto).
//!
//! Every wire word the view emits is a const here, and nowhere else. This is a RESPONSE view: it tolerates unknown
//! members when read, so a newer agent's additions never break an older `nv-stxctl`; the server-side tests pin the
//! exact member set instead.

use serde::{Deserialize, Serialize};

use crate::node::NODES_PATH;

/// `GET /v1/system/nodes/{node_id}/inventory` (SEAM-17 §3.12).
#[must_use]
pub fn inventory_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/inventory")
}

/// The operation name of the route.
pub const OPERATION: &str = "system.nodes.inventory.get";

/// `content_digest`'s prefix: the SHA-256 of the canonical body follows as 64 lowercase hex digits.
pub const DIGEST_PREFIX: &str = "sha256:";

/// `dpu.execution_mode`: `INTERNAL_CPU_MODEL=EMBEDDED_CPU`.
pub const EXECUTION_MODE_DPU: &str = "dpu";
/// `dpu.execution_mode`: `INTERNAL_CPU_MODEL=SEPARATED_HOST`.
pub const EXECUTION_MODE_NIC_MODE: &str = "nic_mode";
/// `dpu.execution_mode`: absent or unrecognised (never a guessed mode).
pub const EXECUTION_MODE_UNKNOWN: &str = "unknown";
/// The `dpu.execution_mode` words.
pub const EXECUTION_MODES: [&str; 3] = [
    EXECUTION_MODE_DPU,
    EXECUTION_MODE_NIC_MODE,
    EXECUTION_MODE_UNKNOWN,
];

/// `dpu.dpu_class`: BlueField-3 DPU.
pub const DPU_CLASS_BF3: &str = "bf3_dpu";
/// `dpu.dpu_class`: BlueField-4 DPU.
pub const DPU_CLASS_BF4: &str = "bf4_dpu";
/// `dpu.dpu_class`: Vera BlueField-4 STX processor.
pub const DPU_CLASS_VERA_BF4_STX: &str = "vera_bf4_stx_processor";
/// `dpu.dpu_class`: a part number outside the qualified table.
pub const DPU_CLASS_UNKNOWN: &str = "unknown";
/// The `dpu.dpu_class` words.
pub const DPU_CLASSES: [&str; 4] = [
    DPU_CLASS_BF3,
    DPU_CLASS_BF4,
    DPU_CLASS_VERA_BF4_STX,
    DPU_CLASS_UNKNOWN,
];

/// `nics[].kind`: a physical uplink port.
pub const NIC_KIND_UPLINK: &str = "uplink";
/// `nics[].kind`: a host-facing physical function representor.
pub const NIC_KIND_HOST_PF: &str = "host_pf";
/// `nics[].kind`: a scalable function netdev.
pub const NIC_KIND_SUB_FUNCTION: &str = "sub_function";
/// `nics[].kind`: the out-of-band management interface.
pub const NIC_KIND_MANAGEMENT: &str = "management";
/// `nics[].kind`: the RShim interface to the host.
pub const NIC_KIND_RSHIM: &str = "rshim";
/// `nics[].kind`: anything else (every NIC of a generic host).
pub const NIC_KIND_OTHER: &str = "other";
/// The `nics[].kind` words.
pub const NIC_KINDS: [&str; 6] = [
    NIC_KIND_UPLINK,
    NIC_KIND_HOST_PF,
    NIC_KIND_SUB_FUNCTION,
    NIC_KIND_MANAGEMENT,
    NIC_KIND_RSHIM,
    NIC_KIND_OTHER,
];

/// `claim.source` of an agent probe: `agent_probe:<probe name>`.
pub const SOURCE_AGENT_PROBE: &str = "agent_probe";
/// `claim.source` of an operator inventory import: `operator_inventory:<import id>`.
pub const SOURCE_OPERATOR_INVENTORY: &str = "operator_inventory";

/// The exact members of view v1, in their wire order.
pub const MEMBERS: [&str; 10] = [
    "schema",
    "node_id",
    "report_seq",
    "agent_build",
    "host",
    "dpu",
    "host_class",
    "nics",
    "debug_qualification",
    "content_digest",
];
/// The exact members of `debug_qualification`, in their wire order.
pub const DEBUG_QUALIFICATION_MEMBERS: [&str; 5] = [
    "lockdown",
    "ptrace_scope",
    "core_pattern",
    "perf_event_paranoid",
    "memlock",
];
/// The exact members of `host`, in their wire order.
pub const HOST_MEMBERS: [&str; 6] = [
    "os",
    "kernel",
    "bsp_release",
    "cpu",
    "memory_bytes",
    "machine",
];
/// The exact members of a `claim`, in their wire order.
pub const CLAIM_MEMBERS: [&str; 3] = ["class", "source", "observed_at"];

/// When a claim was observed: the observing boot's identity and monotonic time; the wall clock is advisory only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedAtView {
    /// The observing boot's 16-byte identity, 32 lowercase hex digits.
    pub boot_id: String,
    /// Monotonic nanoseconds of the observation, a decimal string.
    pub monotonic_ns: String,
    /// Wall-clock milliseconds since the Unix epoch, advisory, a decimal string; null when not recorded.
    pub wall_clock_advisory: Option<String>,
}

/// A claimed value's claim (SEAM-11 §3.5; SEAM-02 §3.7 `ClaimClass` text form).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimView {
    /// `hardware_measured`, `administrator_authorized` or `runtime_observed`.
    pub class: String,
    /// [`SOURCE_AGENT_PROBE`]`:<probe>` or [`SOURCE_OPERATOR_INVENTORY`]`:<import id>`.
    pub source: String,
    /// When it was observed.
    pub observed_at: ObservedAtView,
}

/// `host`: the host facts the empty core reports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostView {
    /// OS distribution and version.
    pub os: String,
    /// Kernel release.
    pub kernel: String,
    /// BSP release; empty on a generic host.
    pub bsp_release: String,
    /// CPU description; empty where none was probed.
    pub cpu: String,
    /// Installed memory in bytes, a decimal string.
    pub memory_bytes: String,
    /// The machine architecture.
    pub machine: String,
}

/// `dpu`: the card's facts with their claim (a `bluefield` node only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpuView {
    /// Part number.
    pub part_number: String,
    /// PSID.
    pub psid: String,
    /// Running firmware version.
    pub firmware: String,
    /// One of [`EXECUTION_MODES`].
    pub execution_mode: String,
    /// One of [`DPU_CLASSES`].
    pub dpu_class: String,
    /// The claim.
    pub claim: ClaimView,
}

/// `host_class`: a `generic-host` node's SEAM-02 `HostClass` with its claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostClassView {
    /// The host class text (`generic-x86_64-nvme`, `generic-aarch64-nvme`).
    pub value: String,
    /// The claim.
    pub claim: ClaimView,
}

/// One network interface with its claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicView {
    /// Interface name.
    pub name: String,
    /// One of [`NIC_KINDS`].
    pub kind: String,
    /// The claim.
    pub claim: ClaimView,
}

/// `debug_qualification` (S2.11, WP-D1-11 task 1): the kernel settings that bound development profiling and dumps, read
/// once at agent startup, read-only, from fixed `/proc` and `/sys` files only. Each is the file's value as text, or null
/// when the file is absent, unreadable or not of its expected form (never a guessed value). Changing any of them needs
/// the operator's go; this view only reports them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugQualificationView {
    /// `/sys/kernel/security/lockdown`: the selected mode (`none`, `integrity` or `confidentiality`).
    pub lockdown: Option<String>,
    /// `/proc/sys/kernel/yama/ptrace_scope`: a decimal integer.
    pub ptrace_scope: Option<String>,
    /// `/proc/sys/kernel/core_pattern`: at most 128 printable ASCII bytes.
    pub core_pattern: Option<String>,
    /// `/proc/sys/kernel/perf_event_paranoid`: a decimal integer, possibly negative.
    pub perf_event_paranoid: Option<String>,
    /// The agent's `Max locked memory` from `/proc/self/limits`: `<soft>/<hard>`, each a decimal byte count or
    /// `unlimited`.
    pub memlock: Option<String>,
}

/// `GET /v1/system/nodes/{node_id}/inventory`: the node's inventory report v1. Exactly one of `dpu` and `host_class`
/// is non-null; null is serialised, never omitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInventoryView {
    /// The report's record schema (`nv-stx.top.node-inventory-report/1`).
    pub schema: String,
    /// This node's ID text.
    pub node_id: String,
    /// The report sequence, a decimal string.
    pub report_seq: String,
    /// The agent's build identity.
    pub agent_build: String,
    /// The host facts.
    pub host: HostView,
    /// The card facts on a `bluefield` node; null on a generic host.
    pub dpu: Option<DpuView>,
    /// The host class on a `generic-host` node; null on a card.
    pub host_class: Option<HostClassView>,
    /// The network interfaces, in the report's order.
    pub nics: Vec<NicView>,
    /// The debug qualification read at startup (S2.11 task 1). Not part of the report, so not under
    /// `content_digest`; absent from an older agent's view, which reads as null.
    #[serde(default)]
    pub debug_qualification: Option<DebugQualificationView>,
    /// `sha256:<64 lowercase hex>` of the report's canonical body.
    pub content_digest: String,
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn claim(class: &str, source: &str) -> ClaimView {
        ClaimView {
            class: class.to_owned(),
            source: source.to_owned(),
            observed_at: ObservedAtView {
                boot_id: "00".repeat(16),
                monotonic_ns: "0".to_owned(),
                wall_clock_advisory: None,
            },
        }
    }

    fn generic() -> NodeInventoryView {
        NodeInventoryView {
            schema: "nv-stx.top.node-inventory-report/1".to_owned(),
            node_id: "nd_x".to_owned(),
            report_seq: "18446744073709551615".to_owned(),
            agent_build: "0.1.0+abc".to_owned(),
            host: HostView {
                os: "ubuntu-24.04".to_owned(),
                kernel: "6.8".to_owned(),
                bsp_release: String::new(),
                cpu: "c".to_owned(),
                memory_bytes: "1024".to_owned(),
                machine: "x86_64".to_owned(),
            },
            dpu: None,
            host_class: Some(HostClassView {
                value: "generic-x86_64-nvme".to_owned(),
                claim: claim("administrator_authorized", "operator_inventory:0"),
            }),
            nics: vec![NicView {
                name: "eth0".to_owned(),
                kind: NIC_KIND_OTHER.to_owned(),
                claim: claim("runtime_observed", "agent_probe:netlink-links"),
            }],
            debug_qualification: Some(DebugQualificationView {
                lockdown: Some("integrity".to_owned()),
                ptrace_scope: Some("1".to_owned()),
                core_pattern: None,
                perf_event_paranoid: Some("-1".to_owned()),
                memlock: Some("8388608/unlimited".to_owned()),
            }),
            content_digest: format!("{DIGEST_PREFIX}{}", "0".repeat(64)),
        }
    }

    #[test]
    fn the_inventory_words_and_members_are_pinned() {
        assert_eq!(inventory_path("nd_x"), "/v1/system/nodes/nd_x/inventory");
        assert_eq!(OPERATION, "system.nodes.inventory.get");
        assert_eq!(EXECUTION_MODES, ["dpu", "nic_mode", "unknown"]);
        assert_eq!(
            DPU_CLASSES,
            ["bf3_dpu", "bf4_dpu", "vera_bf4_stx_processor", "unknown"]
        );
        assert_eq!(
            NIC_KINDS,
            [
                "uplink",
                "host_pf",
                "sub_function",
                "management",
                "rshim",
                "other"
            ]
        );
        let v = serde_json::to_value(generic()).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        let mut want = MEMBERS.to_vec();
        want.sort_unstable();
        assert_eq!(keys, want, "serde_json maps sort their keys");
        let host: Vec<&str> = v["host"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut want = HOST_MEMBERS.to_vec();
        want.sort_unstable();
        assert_eq!(host, want);
        let c: Vec<&str> = v["nics"][0]["claim"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut want = CLAIM_MEMBERS.to_vec();
        want.sort_unstable();
        assert_eq!(c, want);
        let q: Vec<&str> = v["debug_qualification"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut want = DEBUG_QUALIFICATION_MEMBERS.to_vec();
        want.sort_unstable();
        assert_eq!(q, want);
        // an unreadable value is null, never omitted
        assert!(v["debug_qualification"]["core_pattern"].is_null());
    }

    #[test]
    fn the_inventory_view_round_trips_and_keeps_its_nulls() {
        let text = serde_json::to_string(&generic()).unwrap();
        assert!(text.contains(r#""dpu":null"#), "{text}");
        assert!(text.contains(r#""wall_clock_advisory":null"#), "{text}");
        assert_eq!(
            serde_json::from_str::<NodeInventoryView>(&text).unwrap(),
            generic()
        );
        // a response view: a newer agent's member is ignored, never a refusal
        let mut v = serde_json::to_value(generic()).unwrap();
        v["later"] = serde_json::json!(1);
        assert_eq!(
            serde_json::from_value::<NodeInventoryView>(v).unwrap(),
            generic()
        );
        // an older agent's view without the member reads as null
        let mut v = serde_json::to_value(generic()).unwrap();
        v.as_object_mut().unwrap().remove("debug_qualification");
        assert_eq!(
            serde_json::from_value::<NodeInventoryView>(v)
                .unwrap()
                .debug_qualification,
            None
        );
    }
}
