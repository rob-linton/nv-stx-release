# SEAM-26 NVIDIA platform software integration and resource ownership

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-26 / nvidia-platform / NVP |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 2 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-nvidia-platform/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-agent** with its built-in management host (the node agent: bounded inventory of platform resources and baseline services, the per-node resource-ownership registry and `OwnershipGuard`, supervisor of every NVIDIA adapter provider process, controller-task journal, planned-maintenance orchestration, integration-state projection on node `/capabilities` and `/services`; it never links vendor libraries). **nv-stx-helper** and **nv-stx-updater** (privileged oneshots: pool provisioning only with an ownership claim from the agent's guard check (`OwnershipClaim`, §3.8); never flash firmware/BFB or touch NIC/eSwitch/clock). **`nv-stx-provider@nvi-*`** adapter processes (the `PlatformLifecycleAdapter`, `SecuritySignalSource`, `RuntimePolicyAdvisor`, `ClockQualitySource` and vendor `TelemetrySource`/`ExportSink` implementations, supervised by nv-stx-agent). **`nv-stx-provider@cp-006`, `@cp-020`, `@cp-023`** (telemetry export and rack publication consume vendor observations; CP-023 projects descriptors, ownership and matrix rows in cluster scope). **nv-stx-lb** (drained, fenced or contained by lifecycle and enforcement actions; uses network functions/queues only under a delegation; executes transfer-grant and ingress containment after kernel revalidation; default ingress path is unchanged by the inspection profile; where it runs its own SEAM-06 time evaluator, always on ingress-only and embedded-ingress cards, it receives `ClockQualitySource` observations). **nv-stx-storage** (same as lb for storage roles; CP-014 claims writable disks and CP-015 claims RDMA functions/queues through the registry; hosts a SEAM-06 trusted-time evaluator that receives `ClockQualitySource` observations; the kernel revalidates every `EnforcementProposal`). **nv-stx-kms** (dedicated-card lifecycle: a KMS card's lifecycle owner must sit inside the KMS trust boundary; one-member-at-a-time maintenance with KMS quorum checks; no adapter can cause key release). **nv-stx-verifier** (device evidence and re-admission after firmware/BSP change or replacement; security signals never substitute for evidence). **nv-stx-console** (stores and advertises platform matrix rows only with linked evidence; carries descriptors inside signed packages; never forwards vendor commands). **`nv-stx-tikv` / `nv-stx-pd`** units (store the cluster-desired ownership family and owner catalogue; their members are quorum-checked before maintenance). **`nv-stx-frontend`** (optional on-BF HAProxy: default TCP ingress, drained by lifecycle; the Tower profile is a separate ingress profile). **Extension host and isolated plugin workers** (bucket plugins can never request hardware ownership or platform contract families). **nv-stxctl** (`platform` and `node ownership` commands over the management API). **nv-stx-plugin** and the **PDK MCP adapter** (`nv-stx-pdk-mcp`, `tools/pdk-mcp/`: adapter authoring, real-card adapter scenarios, ownership-collision and maintenance faults on the development card). Third parties: NVIDIA/OEM platform software (DPF, DMS, OVS/HBN, DOCA Telemetry Service, kubelet/containerd, BMC/Redfish/RShim, Firefly/linuxptp, SNAP/SPDK, Sentry/Tower/OpenShell, Argus/App Shield, Flow Inspector, UROM, Mission Control, BCM, NetQ, UFM, OEM preload) |
| Owning crates | `crates/nv-stx-platform/` (proposed by SEAM-01 §3.1, OD-WS-08: NVP-local ids and re-exports of the shared platform types, ownership registry state machine and journal codecs, `OwnershipGuard`, baseline/coexistence types, `SoftwareIntegrationDescriptor`, integration status, matrix rows, adapter traits and dispatch bodies, enforcement proposals, inspection coverage); NVP-tagged modules in `services/nv-stx-agent/src/platform/` (registry host, adapter supervision, maintenance orchestration). The shared reference types `ResourceOwnerRef` and `ClockQualityObservation` and their components are declared in `crates/nv-stx-types/src/platform.rs` (SEAM-02 §3.7a: SEAM-02 declaration and encoding, semantics here) under OD-NVP-19 (b) = SEAM-01 OD-WS-20 (b) [PROPOSED] |
| Consuming crates/services | **Depend on `nv-stx-platform`** (allowed only from L3 upward, SEAM-01 §3.2-§3.3; the agent link is SEAM-01 §3.6): `crates/nv-stx-kernel/` (proposal revalidation, L6 denials); `providers/cp-013-placement/`, `providers/cp-014-xfs-store/`, `providers/cp-015-nvidia-transport/`, `providers/cp-006-telemetry-export/`, `providers/cp-020-rack-telemetry/`, `providers/cp-023-admin/`, `providers/nvi-NN-*` adapter crates (OD-NVP-04); `services/nv-stx-agent/` (direct link, SEAM-01 §3.6); `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-kms/` (only transitively, through the kernel and providers above). **Take SEAM-26 types from `nv-stx-types` (OD-NVP-19 (b)) or from code generated from `schemas/records/nvp/*`, `schemas/errors/nvp.v1.toml`, `schemas/openapi/nvp-*.json` and the SEAM-17 SCC schema, never from `nv-stx-platform`** (L0-L2 crates other than `nv-stx-platform` have no edge to it, and SEAM-01 §3.6 links it into no other service): `crates/nv-stx-net/` (`ResourceOwnerRef` in plane bindings and the network-requirements declaration), `crates/nv-stx-transport/` (`RdmaDeviceReport.ownership`), `crates/nv-stx-locks/` (`ClockQualityObservation`), `crates/nv-stx-config/` (platform baseline into presets, helper-request `OwnershipClaim`, §3.8), `crates/nv-stx-telemetry/` (vendor observations, coverage, `nvp.*` audit details), `crates/nv-stx-mgmt-api/` (projections, route bodies, SCC messages), `crates/nv-stx-errors/` (`NVP_*` codes), `crates/nv-stx-topology/` (offline-safety callee, fleet advice), `crates/nv-stx-identity/` (refresh triggers, `HardwareClass` rows); `services/nv-stx-console/`, `services/nv-stx-verifier/`. **Schema or registry data only:** `crates/nv-stx-auth/` (owns `Advice`, which `nv-stx-platform` imports; auth never depends on platform), `crates/nv-stx-extension-api/` (contract-family registry entries), `crates/nv-stx-package/` (`manifest.integration` file reference), `crates/nv-stx-metadata/` (MD's protobuf storage mapping of infra family `0x10`, §3.6); `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/` (L8: management API and JSON schemas only); `tests/scenarios/` |
| Machine-readable schemas | `nvp.*` rows of `schemas/telemetry/audit-kinds.v1.toml` (range `0x000Exxxx`, §3.30; the file is SEAM-18's, this seam supplies the rows and their `details`) |
| Planned schemas (created with the code that first needs them) | `schemas/records/nvp/resource-ownership.v1.schema.json`, `schemas/records/nvp/owner.v1.schema.json`, `schemas/records/nvp/controller-task.v1.schema.json`, `schemas/records/nvp/platform-baseline.v1.schema.json`, `schemas/records/nvp/coexistence-report.v1.schema.json`, `schemas/records/nvp/integration-descriptor.v1.schema.json`, `schemas/records/nvp/integration-status.v1.schema.json`, `schemas/records/nvp/platform-matrix-row.v1.schema.json`, `schemas/records/nvp/enforcement-proposal.v1.schema.json`, `schemas/records/nvp/security-observation.v1.schema.json`, `schemas/records/nvp/inspection-coverage.v1.schema.json`, `schemas/rpc/nvp/platform-families.v1.cddl` (`nvpv/1` DISPATCH bodies), `schemas/formats/nvp/resource-id.v1.abnf` plus `schemas/records/nvp/fixtures/` golden vectors, `schemas/errors/nvp.v1.toml` (merged by SEAM-20), `schemas/openapi/nvp-*.json` fragments (merged by SEAM-17), All to be created |
| Architecture sources | NVI §1 (L9-L13), §2 (L17-L119), §3 (L123-L138), §4 (L142-L148), §5 (L152-L160), §6 (L164-L179); MVP §1 (L16, L48), §2 L76, §3 (L82, L170, L173, L181-L214, L234, L262-L278), §4 (L333, L349), §6 (L387, L424-L426), §10 (L665, L676), §11 L793, §12 L876, §16 (L1091, L1107), §18 (L1316, L1360), §19 (L1392-L1408), §20 (L1418, L1540, L1542), §21 (L1560-L1582), §22 L1670, §23 L1740; ADMIN §1.1 (L36-L46), §1.2 (L50-L54), §3 (L100, L106), §9.3 (L295-L307), §9.7 (L356-L368); COV §5 L143, §6 L155; CPD intro (L15, L31), §1 (L39-L53), §4 (L171-L183); MKT intro L15, §1 L31, §9 (L442-L454, L493); PDE §7 (L145-L149), §8 (L157-L171); CONF (L108, L351); FUTURE-AI-DATA-CENTER-PLAN (L23, L153, L180); FUTURE-FEATURES L208 |

## 1 Purpose and boundary

nv-stx runs on BlueField cards (`bluefield` profile; `generic-host`: §3.31) that already carry NVIDIA/OEM software: OVS, the DOCA Telemetry Service,
kubelet, DMS, BMC/RShim, and on managed fleets DPF, Mission Control or BCM. This seam is the contract that
lets nv-stx coexist with that software without ever competing with it. It fixes **who owns each platform
resource, how ownership is delegated and versioned, how pre-existing software is counted, how an integration
and a hardware/software combination are described and qualified, and the typed adapter contracts through which
nv-stx observes, asks for maintenance and proposes containment**.

[ARCH] The NVIDIA integration plan owns compatibility, resource/control ownership and selected-profile acceptance
(MVP §3 L214). [ARCH] Optional adapters connect existing NVIDIA services through admitted plugin/provider
contracts; the core does not install or start those services automatically (MVP §3 L212). [ARCH] These are
planned nv-stx interfaces, not claimed vendor API names (MVP §20 L1540; NVI §1 L13).

What crosses this seam:

| # | Crossing item | Producer | Consumer |
|---|---|---|---|
| 1 | Resource-ownership records, owner catalogue entries, delegations and `ResourceOwnerRef` | Node administrator (`node.admin`) through nv-stx-agent at node authority, or a system administrator through CP-023 desired state (cluster) (§3.26) | Every nv-stx component that touches a platform resource: CP-014, CP-015, NET binding, helper, lifecycle adapters, LK time evaluator |
| 2 | `OwnershipView`, `OwnershipRelease` and the other NVP messages of §3.6 over the supervisor channel (SEAM-17 SCC) | nv-stx-agent ⇄ nv-stx-lb, nv-stx-storage, nv-stx-kms | Local guards, kernels and time evaluators inside those services |
| 3 | `PlatformBaselineDeclaration` and `CoexistenceReport` | nv-stx-agent (bounded local observation + operator declaration) | SEAM-19 fit check, management API, M0 measurement |
| 4 | `SoftwareIntegrationDescriptor` (inside the signed package via `manifest.integration`) | Adapter authors (`nv-stx-plugin pack`) | Package verifier, agent admission, CP-023, console |
| 5 | `IntegrationStatus` projection (installed, running, admitted, qualified, healthy, effective) | nv-stx-agent | Node `/capabilities`, `/services`; console; nv-stxctl |
| 6 | `PlatformMatrixRow` and node matrix bindings | Qualification runs (evidence) and release engineering | nv-stx-console (advertise), `S/qualification-manifests`, ID `HardwareClass`, FFI vendor-pins |
| 7 | `nv-stx.platform.*.v1` dispatch bodies over `nvpv/1` | nv-stx-agent ⇄ adapter provider processes | Both |
| 8 | `ControllerTaskRecord` and maintenance phases | nv-stx-agent, lifecycle adapters | `S/maintenance-jobs`, `/v1/operations`, SEAM-20 reconciliation |
| 9 | `SecurityObservation`, `Advice`, `EnforcementProposal` | Security adapters | Kernel (L6 denials, revalidation), executing owner |
| 10 | `InspectionCoverageReport` | nv-stx-lb, inspection-profile adapter | TEL, management API, tenants (filtered) |

Non-goals and neighbours:

| Topic | Owner |
|---|---|
| Native C ABI to DOCA/cuObject/NIXL, vendor pins, capability discovery inside data services | SEAM-10 FFI |
| Package container, signature, manifest framing, provider admission machinery, `nvpv/1` frame layout | SEAM-16 EXT (manifest field `integration` carries this seam's descriptor) |
| Core footprint budgets, presets, fit check arithmetic, units/slices, host journal framing, helper queue | SEAM-19 DEP (this seam supplies the baseline declaration and adapter budgets) |
| Trusted-time policy, qualified-time computation, retention expiry | SEAM-06 LK (this seam owns the `ClockQualitySource` adapter and clock-servo ownership) |
| Listener/port registry, plane bindings, `NetworkRequirementsDeclaration` content | SEAM-12 NET (this seam owns the network functions and steering domains it references) |
| Transfer grants, registered memory, DMA fencing | SEAM-09 TR |
| Device evidence, `AttestationProvider`, `AdmissionPolicy`, refresh triggers | SEAM-13 ID |
| `AdditionalDenial`/`Advice` evaluation at L6 | SEAM-14 AUZ |
| Inventory, rack truth, offline-safety, fleet advice consumption | SEAM-11 TOP |
| Route registration, OpenAPI, `S/qualification-manifests` format envelope, operations, supervisor-channel (SCC) message set and schema (§3.21.1 there; socket SEAM-19 §3.7) | SEAM-17 MGT |
| Vendor telemetry merge, cadence and coverage publication | SEAM-18 TEL |
| Error taxonomy and reconciliation types | SEAM-20 ERR |
| Infrastructure-catalog key bytes and transactions | SEAM-03 MD |
| Plaintext-recipient approval of the confidential layer | CONF (future C-stage); this seam keeps the coverage and recipient fields |

```mermaid
flowchart LR
  subgraph Card["One BlueField card"]
    AG["nv-stx-agent<br/>registry + OwnershipGuard<br/>adapter supervisor"]
    H["nv-stx-helper"]
    LB["nv-stx-lb"]
    ST["nv-stx-storage<br/>CP-014 / CP-015 / kernel"]
    AD["nv-stx-provider@nvi-*<br/>adapters (nvpv/1)"]
    BL["Platform baseline<br/>OVS, kubelet+DTS, DMS, BMC, ..."]
  end
  CTRL["External owners<br/>DPF, Mission Control, BCM, NetQ, UFM"]
  CON["nv-stx-console"]
  VER["nv-stx-verifier"]
  AG -- OwnershipView --> LB
  AG -- OwnershipView --> ST
  AG -- ownership claim --> H
  AG <-- nvpv/1 --> AD
  AD -- supported vendor API only --> BL
  AD -- supported vendor API only --> CTRL
  AG -- refresh trigger --> VER
  CON -- matrix rows (evidence-linked) --> AG
```

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-agent` + built-in management host | Registry host, adapter supervisor, maintenance orchestrator, projection server | Keep one admitted owner per resource and enforce explicit, versioned delegations [ARCH] (NVI §4 L142); run adapters only after install and explicit configuration [ARCH] (ADMIN §9.7 L368); preserve local recovery if an adapter crashes [ARCH] (NVI §3 L138); project actual integration state on node `/capabilities` and `/services` [ARCH] (ADMIN §9.7 L358) | Poll NVIDIA, Kubernetes or fleet services, scan the network or initialize an SDK in the empty core [ARCH] (ADMIN §9.7 L368; NVI §3 L138); link vendor libraries or provider crates (SEAM-01 forbidden edges); silently seize an absent owner's role [ARCH] (NVI §3 L131) |
| `nv-stx-helper` / `nv-stx-updater` | Privileged executors | Require an ownership claim (`OwnershipClaim`, §3.8) for every device-touching action (pool provision/mount) [PROPOSED] | Flash firmware/BFB, change NIC/eSwitch/OVS state, routes, firewall or clock [ARCH] (MVP §3 L183, L189; ADMIN §1.2 L50; NVI §2 NVI-11 L85; NVI §2 NVI-08 L67); applying these architecture rules to the helper/updater units specifically is [PROPOSED] |
| `nv-stx-provider@nvi-*` adapter processes | Implement `nv-stx.platform.*.v1` families and vendor `TelemetrySource`/`ExportSink` | Use the vendor's supported, pinned interface for the selected profile [ARCH] (NVI §2 NVI-05 L49; NVI §1 L13); be written in Rust with vendor C/C++ narrowly wrapped [ARCH] (NVI §3 L138); run only allowlisted operations [ARCH] (ADMIN §9.7 L366) | Forward arbitrary vendor commands [ARCH] (NVI §2 NVI-10 L79; ADMIN §9.3 L307); edit a controller's generated objects behind it [ARCH] (NVI §2 NVI-04 L43); approve its own identity or key release [ARCH] (NVI §2 NVI-12 L91) |
| `nv-stx-provider@cp-006` / `@cp-020` | Consumers of vendor telemetry | Keep source timestamps, actual cadence, gaps, counter identity and trusted scope mapping [ARCH] (MVP §16 L1107) | Treat vendor exports as audit, billing or reliable-delivery acknowledgments [ARCH] (NVI §3 L132) |
| `nv-stx-provider@cp-023` | Cluster product configuration | Describe deployment, dependencies, compatibility and resource/control ownership through the existing package/configuration APIs [ARCH] (CPD §4 L177); projecting cluster-desired ownership records and matrix rows in cluster scope is [PROPOSED] (OD-NVP-01, OD-NVP-13) | Create a separate integration control plane or database [ARCH] (ADMIN §9.7 L358; NVI §3 L123) |
| `nv-stx-lb` | Contained/drained party; ingress | Use only delegated functions/queues [ARCH] (NVI §4 L142); drain and fence before releasing a delegation [ARCH] (NVI §5 L156), reported through `OwnershipRelease` [PROPOSED]; keep the default HAProxy TCP → nv-stx-lb TLS path [ARCH] (NVI §5 L152); report inspection coverage per path [ARCH] (NVI §5 L154) | Accept a proxy's workload context as a replacement for SigV4 or namespace authorization [ARCH] (NVI §5 L152) |
| `nv-stx-storage` | Contained/drained party; CP-014/CP-015 claimant; kernel | Claim disks/functions/queues through the registry [PROPOSED] (one admitted owner per resource, NVI §4 L142); revalidate every proposal against current authority, protection/retention, grants and DMA fencing [ARCH] (MKT §9 L449; NVI §3 L130) | Assign a writable device that another engine owns [ARCH] (NVI §2 NVI-09 L73); free or reuse memory before physical drain/fence [ARCH] (NVI §5 L156) |
| `nv-stx-kms` | Dedicated-card member | Keep BMC/firmware-management authority inside its trust boundary [ARCH] (MVP §10 L665); accept member maintenance only with quorum checks [PROPOSED] | Release or export keys on any adapter signal or proposal [ARCH] (NVI §3 L129-L130) |
| `nv-stx-verifier` | Post-change admission | Require fresh hardware evidence after device/firmware changes and replacement [ARCH] (MVP §3 L276, L278) | Treat a security event, GPU attestation or capability report as DPU evidence [ARCH] (NVI §2 NVI-12 L91) |
| `nv-stx-console` | Matrix distribution | Advertise a matrix row as qualified only with linked test evidence [ARCH] (NVI §6 L166) | Forward vendor API calls [ARCH] (NVI §3 L138); load native vendor code [PROPOSED] |
| `nv-stx-tikv` / `nv-stx-pd` | Store cluster-desired ownership (infra family `0x10`) | Be quorum-checked before maintenance of their members [ARCH] (NVI §4 L146) | Be treated as an authority on node-local enforcement when unreachable [PROPOSED] (§3.6); allow cluster-desired ownership changes without the infrastructure quorum [PROPOSED] (OD-NVP-01), by analogy with MVP §6 L426, which requires the infrastructure quorum for membership, budget-allocation and placement changes |
| `nv-stx-frontend` (HAProxy on BF, optional) | Default ingress | Stay the default TCP forwarder [ARCH] (MVP §12 L876) | Terminate TLS or hold customer TLS keys or plaintext: nv-stx-lb terminates TLS [ARCH] (NVI §5 L152; MVP §12 L876) |
| Extension host and bucket plugin workers | Isolation boundary | Reject any platform family or ownership request from a bucket package [ARCH] (MKT §9 L454) | Gain hardware authority through installation or binding [ARCH] (ADMIN §9.7 L362) |
| `nv-stxctl` | CLI | Use the same management API as remote clients [ARCH] (MVP §3 L173) | Offer a vendor-command passthrough [ARCH] (ADMIN §9.3 L307) |
| `nv-stx-plugin`, `nv-stx-pdk-mcp` | Adapter developer tooling | Build adapters with the same public SDK/tools as independent developers on the real ARM64 developer environment, test on the physical card [ARCH] (NVI §6 L164, L172); compile off card [ARCH] (PDE §7 L146); `nv-stx-plugin pack` validates the descriptor against `integration-descriptor.v1.schema.json` and refuses to pack an invalid one [PROPOSED] | Substitute off-card tests for hardware claims [ARCH] (NVI §6 L172) |
| Platform owners on the card (OVS, DTS, kubelet, DMS, BMC, RShim, Firefly, SNAP) | Baseline services and owners | Remain running and counted in the baseline [ARCH] (MVP §3 L214) | Be disabled by nv-stx to meet its footprint [ARCH] (MVP §3 L214) |
| External controllers (DPF, Mission Control, BCM, NetQ, UFM) | Owners of lifecycle/steering or advisory sources | Execute the operations they own; keep their own task IDs [ARCH] (NVI §4 L146) | Have nv-stx reconcile the same resource concurrently [ARCH] (NVI §4 L142); transfer ownership by being unreachable [ARCH] (NVI §2 NVI-16 L119) |

Naming notes: `nv-stx-console` and `nv-stx-verifier` are [PROPOSED] names, decision "named by product owner 31 Oct
2026"; the architecture describes the headless console and the device verifier/service-admission workers without
naming them (MVP §3 L169; MVP §21 L1566). `nv-stx-agent`, `nv-stxctl` and `nv-stx-plugin` are architecture names
[ARCH] (MVP §3 L170, L173; MKT §11). The unit names `nv-stx-helper`, `nv-stx-updater`, `nv-stx-provider@*`,
`nv-stx-tikv`, `nv-stx-pd` and `nv-stx-frontend` and the package name `nv-stx-pdk-mcp` are SEAM-19/SEAM-01
proposals [PROPOSED].

## 3 Contract

### 3.1 Crate layout, dependency direction and seam tags

```text
crates/nv-stx-platform/                 L2 contract crate, #![forbid(unsafe_code)], portable
  Cargo.toml   [package.metadata.nv-stx] seams-owned = ["SEAM-26"]
               seams-consumed = ["SEAM-02", "SEAM-14", "SEAM-16", "SEAM-18", "SEAM-20"]
  src/lib.rs           pub const SEAM_VERSION: &str = "0.1";
  src/ids.rs           re-exports of nv-stx-types::platform (PlatformResourceKind, Selector, ResourceId, OwnerId,
                       DelegationId, ResourceOwnerRef; OD-NVP-19 (b)); NVP-local VendorTaskHandle,
                       EnforcementProposalId, IntegrationId
  src/ownership/       record.rs  registry.rs (pure state machine)  guard.rs (OwnershipGuard)
                       codec.rs (CBOR payloads for host-journal records; the infra 0x10 value is MD's
                       protobuf mirror, SEAM-03 §3.5, §3.6 here)  conflict.rs
  src/baseline.rs      PlatformBaselineDeclaration, CoexistenceReport
  src/descriptor.rs    SoftwareIntegrationDescriptor and validation
  src/status.rs        IntegrationStatus facets and the effective rule
  src/matrix.rs        PlatformMatrixRow, dimension digest, re-qualification diff
  src/lifecycle.rs     PlatformLifecycleAdapter, operation catalogue, ControllerTaskRecord, MaintenancePhase
  src/security.rs      SecuritySignalSource, SecurityObservation, replay window, RuntimePolicyAdvisor
  src/enforcement.rs   EnforcementProposal, action allowlist, state machine
  src/clock.rs         ClockQualitySource trait; re-export of nv-stx-types ClockQualityObservation, SyncState,
                       EvidenceProvenance (OD-NVP-14; field-identical to SEAM-06 §3.15.4)
  src/coverage.rs      InspectionCoverageReport
  src/families.rs      nv-stx.platform.*.v1 DISPATCH bodies
  src/audit.rs         typed `details` payloads of the nvp.* audit kinds (§3.30); envelope types are SEAM-18's
services/nv-stx-agent/src/platform/     registry host, journal records, adapter supervision, maintenance
providers/nvi-NN-<name>/                one crate per adapter (OD-NVP-04), package nv-stx-nvi-NN-<name>
```

| Rule | Tag |
|---|---|
| `nv-stx-platform` is an L2 contract crate with no I/O beyond trait definitions; the registry state machine is pure and deterministic | [PROPOSED] (SEAM-01 §3.2 lists it L2, forbid, portable) |
| The only same-layer edge for this crate in `schemas/workspace/layers.toml` is `nv-stx-platform → nv-stx-auth` (for `Advice`), as SEAM-01 §3.3 lists it. `ResourceOwnerRef` with the types it embeds (`PlatformResourceKind`, `Selector`, `ResourceId`, `OwnerId`, `DelegationId`) and `ClockQualityObservation` with `SyncState` and `EvidenceProvenance` are declared in `nv-stx-types` (SEAM-02 §3.7a: SEAM-02 declaration and encoding, SEAM-26 semantics) and re-exported from `nv_stx_platform::{ids, clock}`; `nv-stx-net`, `nv-stx-transport` and `nv-stx-locks` take them from `nv-stx-types`, so no net/transport/locks → platform edge exists. The matrix release digests (`nv_stx_release`, `plugin_bundle`) use `ArtifactDigest` from `nv-stx-types` (SEAM-02 §3.7b; SEAM-19 semantics), not a type from `nv-stx-package` or `nv-stx-extension-api`. `nv-stx-platform` depends on none of net, transport, locks, topology, identity, and not on `nv-stx-extension-api` (not in the SEAM-01 allowlist; under OD-NVP-19 (a) it would also close the cycle platform → extension-api → transport → platform); contract-family IDs and schema references are plain validated strings (`ContractFamilyId(BoundedAscii<64>)`) checked against `schemas/records/ext-contract-families.v1.json` | [PROPOSED] (OD-NVP-19 (b), OD-NVP-14 = SEAM-01 OD-WS-20 (b)) |
| nv-stx-agent depends on `nv-stx-platform` but never on `providers/*` or `nv-stx-nvidia*`; an adapter that needs a vendor C API may depend on `nv-stx-nvidia` only after (1) SEAM-10 adds that engine to the shim ABI as a minor bump (SEAM-10 §1, §5: ABI v1 defines no engine for any NVI adapter) and (2) the adapter package is added by name to `layers.toml` `[native-providers]` in the same change (SEAM-01 §3.3); until then no adapter reaches a vendor C API through `nv-stx-nvidia` | [ARCH] zero-plugin host needs no DOCA or RDMA device (MVP §20 L1418; SEAM-01 §3.3 forbidden edges); edge [PROPOSED] (SEAM-01 §3.3 L5 row and `[native-providers]`; SEAM-01 §11 SEAM-26 row) |
| Every enforcement point carries `// SEAM-26 INV-NVP-NN: <reason>` | [PROPOSED] (brief §4 convention) |
| All nv-stx-written adapter, collector and API code is Rust; required vendor C/C++ dependencies stay explicitly declared and narrowly wrapped behind the FFI boundary | [ARCH] (NVI §3 L138) |

### 3.2 Vocabulary and identifiers

```rust
// crates/nv-stx-types/src/platform.rs (SEAM-02 §3.7a; semantics and codes here), re-exported as nv_stx_platform::ids
// [PROPOSED shapes and home (OD-NVP-19 (b) = SEAM-01 OD-WS-20 (b)); resource classes ARCH (NVI §4 L142; MVP §3 L212)]
#[repr(u16)]
pub enum PlatformResourceKind {
    DeviceLifecycle   = 0x0001, // firmware/provisioning lifecycle of one card (NIC fw, BMC fw, BFB/OS, UEFI, reset/power)
    SteeringDomain    = 0x0010, // one eSwitch/OVS/flow domain (root forwarding configuration)
    MirrorSession     = 0x0011, // capture/mirror resources inside a steering domain (NVI §2 NVI-07 L61)
    NetworkFunction   = 0x0020, // one PF or VF
    SubFunction       = 0x0021, // one SF
    QueueAllocation   = 0x0022, // NIC/RDMA queue budget on one function
    WritableDisk      = 0x0030, // one writable block device / namespace
    StorageController = 0x0031, // NVMe controller, NVMe-oF subsystem or emulation controller
    ClockServo        = 0x0040, // servo of one clock domain (system clock, PHC)
    RecoveryChannel   = 0x0050, // RShim backend, BMC Redfish/console, UART
    // 0x0060-0x7FFF reserved for future kinds (append-only); 0xFF00-0xFFFF registry metadata (§3.6)
}

/// node_id (16 bytes, SEAM-02 canonical form) || selector (ASCII, ≤ 200 bytes, grammar below).
pub struct ResourceId { pub node: NodeId, pub selector: Selector }

/// Deployment-scoped owner ordinal. 0 and 0xFFFF invalid; 1 = nv-stx; 2 = operator-manual;
/// 3 = platform-os (unmanaged baseline service); 0x0004-0x7FFF cluster-allocated; 0x8000-0xFFFE node-local.
pub struct OwnerId(pub u16);

pub struct DelegationId(pub u32);              // per record, never reused

/// The reference other seams embed (SEAM-12 PlaneBinding.owner_ref, SEAM-09 RdmaDeviceReport.ownership).
pub struct ResourceOwnerRef {
    pub kind: PlatformResourceKind,
    pub resource: ResourceId,
    pub owner: OwnerId,
    pub generation: u64,                       // record generation at the time of the check
    pub delegation: Option<(DelegationId, u32 /* delegation version */)>,
}
```

```rust
// crates/nv-stx-platform/src/ids.rs   [PROPOSED]
/// NVP-local opaque handles: 16 CSPRNG bytes drawn by nv-stx-agent, never time-derived, all-zero invalid (NVP rule).
/// They are not SEAM-02 ID kinds (no prefix, no text form, never a `TypedId`); they travel as raw 16 bytes, e.g. in
/// SEAM-20 `ReconcileRef::VendorTask { task }`, the `nvpv/1` `correlation`, the §3.6 SCC messages and audit `details`.
pub struct VendorTaskHandle(pub [u8; 16]);    // assigned before submission (§3.17)
pub struct EnforcementProposalId(pub [u8; 16]); // assigned when a proposal is Received (§3.20); distinct from SEAM-02 ProposalId (0x0026, IO)
pub struct IntegrationId(pub BoundedAscii<48>); // "nvi-06-dts", "nvi-10-dms", ... [a-z0-9-]
```

**Selector grammar** (`schemas/formats/nvp/resource-id.v1.abnf`) [PROPOSED]. Characters `[a-z0-9:./_%-]`; any byte
outside that set in a vendor identifier is written `%hh` (lower-case hex); maximum 200 bytes; one canonical form
per resource (lower-case PCI BDF with domain, no leading zeros dropped).

```abnf
selector   = lifecycle / esw / mirror / fn / sf / queues / blk / ctrl / clock / rec
lifecycle  = "lifecycle/card" [ "/" component ]            ; component sub-delegation only (§3.5)
component  = "nic-fw" / "bmc-fw" / "dpu-os" / "uefi" / "power"
esw        = "esw/" bdf                                     ; PF0 of the eSwitch, e.g. esw/0000:03:00.0
mirror     = "mirror/" bdf "/" 1*3DIGIT
fn         = "fn/" bdf                                      ; PF or VF
sf         = "sf/" bdf "/" 1*5DIGIT                         ; parent PF + sfnum
queues     = "q/" ( fn / sf ) "/" qclass
qclass     = "eth" / "rdma" / "doca-" 1*16(ALPHA / DIGIT)
blk        = "blk/" ( "eui." 16HEXDIG / "nguid." 32HEXDIG / "wwn." 1*64HEXDIG
                      / "nvmeof." nqn "/" 1*10DIGIT / "serial." 1*64sel-char "/" 1*10DIGIT
                      / "mmc." mmc-host )                  ; mmc: 0.2, a soldered eMMC by position
mmc-host   = "acpi." 1*8lcalnum ":" 1*16lcalnum          ; ACPI _HID ":" _UID attributes (lower-cased), never sysfs :NN
           / "acpipath." 1*120path-char                  ; ACPI namespace path when no _UID exists, e.g. %5c_sb_.mmc0
           / "dt." 1*150path-char                        ; device-tree node path; "blk/mmc.dt." (11) + 150 <= 200
lcalnum    = %x61-7A / DIGIT
path-char  = %x61-7A / DIGIT / ":" / "." / "_" / "%" / "-"   ; no "/": a "/" inside a host path is written %2f
sel-char   = %x61-7A / DIGIT / ":" / "." / "/" / "_" / "%" / "-"   ; 0.2: the character set stated above
nqn        = 1*178path-char                              ; 0.2: "blk/nvmeof." (11) + 178 + "/" + 10 digits = 200
                                                         ; (SEAM-02 §3.7a cap); a longer NQN (NVMe allows 223) is
                                                         ; refused, never truncated
ctrl       = "ctrl/" ( bdf / "nvmeof." nqn )
clock      = "clock/system" / "clock/phc." bdf
rec        = "rec/" ( "rshim" / "bmc-redfish" / "bmc-console" / "uart" )
bdf        = 4HEXDIG ":" 2HEXDIG ":" 2HEXDIG "." 1HEXDIG
```

Display form [PROPOSED]: `<NodeId canonical text>:<selector>`, where the NodeId text is SEAM-02's `nd_<26 Crockford
base32>` form, e.g. `nd_00000000000000000000000001:esw/0000:03:00.0` (the §3.6 example node).
Netdev names (`p0`, `enp3s0f0s0`) and RDMA device names (`mlx5_2`) are hints recorded in observations, never
identities, because they can change across reboots [PROPOSED].

**eMMC selector** (0.2) [PROPOSED]. `blk/mmc.<host>` names a soldered eMMC by **position**: the platform's stable
identifier of the eMMC host controller, scoped to its card like a BDF (the `ResourceId` carries the node). The forms,
in order of preference:
- `acpi.<hid>:<uid>`: the controller's ACPI `hid` and `uid` attributes (`/sys/bus/acpi/devices/<HID>:<NN>/hid` and
  `/uid`), lower-cased. The `:<NN>` of the sysfs device name is the kernel's instance counter (enumeration order) and
  is never used.
- `acpipath.<path>`: when the firmware defines no `_UID`, the ACPI namespace path (the `path` attribute, for example
  `\_SB_.MMC0`), which is position-stable, lower-cased with `\` written `%5c`.
- `dt.<path>`: on a device-tree boot, the node path, with `/` written `%2f`.

Canonical form: every byte outside the selector set is written `%hh` in lower-case hex (`@` is `%40`, `,` is `%2c`,
an upper-case letter is its `%hh`; ACPI names alone are lower-cased instead, because ACPI names are case-insensitive).
A host path never contains a literal `/`, so a parser that splits a selector on `/` cannot misread it, and one
controller has exactly one selector. It is never a kernel enumeration name (`mmcblk0`,
`mmc0`, `mmcN:RRRR`), which depends on probe order, and never derived from the CID register, which contains the
product serial (a digest of the CID can be brute-forced back to it). It does not detect a replaced eMMC, which is
acceptable because the part is soldered: replacing it means replacing the card and so the node identity. If content
identity is ever needed, it comes from the GPT/filesystem UUIDs this seam already records, never the CID. The exact
identifier on a given card is "qualify in M0" (verify on the card) from a read-only probe that reads the `hid`,
`uid` and `path` attributes, or the DT node path, explicitly. With no stable platform identifier the record stays NO
DATA, never an index fallback. Committed records and fixtures use non-serial forms (`eui.`, `nguid.`,
`wwn.`, `nvmeof.`, `mmc.`); `serial.` stays in the grammar for adapters that have nothing else, but is never
committed: the XO's ruling of 1 November 2026, as applied by lane nv-stx2, bans device serials from committed
records, and a low-entropy digest of a serial counts as one.

### 3.3 Resource-kind catalogue

[ARCH] Maintain one admitted owner for each firmware/provisioning lifecycle, eSwitch/OVS/flow domain, PF/VF/SF
and queue allocation, writable disk/controller, clock servo and recovery channel; a delegation is explicit and
versioned (NVI §4 L142; MVP §3 L212). [ARCH] Integrate admitted DPF, management-service or BMC operations with one
owner for each device/flow/firmware control (CPD §4 L179). In the table below the "Never" column and the cited
owner classes are [ARCH]; the "What nv-stx may hold" delegations are [PROPOSED].

| Kind | Typical owner (production) | What nv-stx may hold | Never | Sources |
|---|---|---|---|---|
| `DeviceLifecycle` | DPF, Mission Control, BCM, BMC-driven operator workflow, or `operator-manual` | Nothing by default; at most an `Operate` delegation for allowlisted read/observe operations, or a request path through the owner's adapter | Flash a BFB or firmware as a core/package side effect; repeat a flash/reset after an uncertain outcome | [ARCH] (NVI §2 NVI-11 L85; ADMIN §9.7 L366) |
| `SteeringDomain` | OVS/HBN/DPF network owner, or `platform-os` (OVS) | Nothing; nv-stx declares requirements to the owner (SEAM-12 §3.13) | Replace the root forwarding configuration or interfere with existing host traffic | [ARCH] (NVI §2 NVI-05 L49) |
| `MirrorSession` | The steering-domain owner | `Use` delegation for an admitted capture profile | Allocate mirrors itself | [ARCH] (NVI §2 NVI-07 L61) |
| `NetworkFunction`, `SubFunction` | Network owner | `Use` delegation to nv-stx-lb/nv-stx-storage for a dedicated function | Create SF/VF itself; use an owner-created function before the delegation is recorded | [ARCH] (NVI §2 NVI-05 L49; SEAM-12 §3.2) |
| `QueueAllocation` | Network owner | `Allocate{quota}` delegation to CP-015 | Exceed the quota; change queue configuration | [ARCH] one owner per queue allocation; NIC queues are a declared profile budget (NVI §4 L142, L144) |
| `WritableDisk`, `StorageController` | nv-stx-storage (CP-014) for DPU-owned XFS pools; SNAP/SPDK for an emulation profile; host for host-exported targets | `Owner` (CP-014) or `Use` (development-only host export) | Assign the same writable backing device to kernel XFS and an independently owning SPDK/SNAP engine | [ARCH] (NVI §2 NVI-09 L73; MVP §5 L367 via SEAM-04) |
| `ClockServo` | Firefly/linuxptp, chrony/NTP under the OS, or `platform-os` with no servo | Nothing; nv-stx only reads clock quality | Run a competing servo or change time | [ARCH] (NVI §2 NVI-08 L67) |
| `RecoveryChannel` | Operator (host-side RShim), BMC administrator, fleet controller | `Observe` (and for ID evidence collection, an `Operate{evidence.collect}` delegation over the BMC) | Seize RShim automatically | [ARCH] (NVI §2 NVI-11 L85); evidence path [PROPOSED] (SEAM-13 OD-ID-05) |

[PROPOSED] Binding sockets on an existing, OS-configured interface (for example the management listener on
`oob_net0`) is ordinary OS networking and needs no delegation; a dedicated function created for nv-stx, any RDMA
device context, queue budget or capture resource does. This keeps the zero-plugin host manageable with an empty
registry (INV-NVP-05) while satisfying the SF/VF rule of SEAM-12.

### 3.4 Owner catalogue

```rust
// crates/nv-stx-platform/src/ownership/record.rs   [PROPOSED]
pub struct OwnerRecord {
    pub id: OwnerId,
    pub kind: OwnerKind,                       // NvStx | OperatorManual | PlatformOs | ExternalController
    pub product: Option<IntegrationId>,        // e.g. nvi-04-dpf, nvi-16-mission-control, nvi-05-ovs
    pub instance: BoundedString<128>,          // controller instance label (cluster/site), never a credential
    pub adapter: Option<InstallationRef>,      // nv-stx adapter installation that speaks to this owner, if any
    pub trust_boundary: TrustBoundaryDecl,     // Baseline | InsideKmsBoundary (§3.25)
    pub runbook_ref: Option<BoundedString<256>>,
    pub revision: u64,
}
```

| Rule | Tag |
|---|---|
| Owners are created only by system administrators or explicitly delegated infrastructure roles | [ARCH] (ADMIN §9.7 L362; ADMIN §9.3 L307) |
| An owner without an adapter is legal (`operator-manual`, `platform-os`): nv-stx then only observes and waits for the operator | [PROPOSED] (NVI §2 NVI-11 L85 "observe progress") |
| `OwnerId` values are never reused; an owner is retired, not deleted, while any task or audit record references it | [PROPOSED] |
| Owner records never carry credentials; credential references are bound to the adapter, destination and permitted actions | [ARCH] (ADMIN §9.7 L362) |

### 3.5 Ownership records and delegations

```rust
// crates/nv-stx-platform/src/ownership/record.rs   [PROPOSED]
pub struct ResourceOwnershipRecord {
    pub schema: u16,                           // 1
    pub kind: PlatformResourceKind,
    pub resource: ResourceId,
    pub generation: u64,                       // +1 on any change of state, owner or delegation set
    pub state: OwnershipState,
    pub owner: OwnerId,                        // OwnerId(0) only while Unassigned
    pub basis: OwnerBasis,                     // AdministratorAssigned { approval: AuditRef } | DesiredState { config_generation, signed_digest }
    pub delegations: Vec<Delegation>,          // ≤ 16
    pub observation: Option<ControllerObservation>,
    pub dispute: Option<Dispute>,
    pub scope: RecordScope,                    // NodeLocal | ClusterDesired { config_generation }
    pub qualification_eligible: bool,          // false e.g. for a host-exported NVMe-oF development disk
    pub updated_by: AuditRef,
}
pub enum OwnershipState { Unassigned = 0, Assigned = 1, Disputed = 2, OwnerUnavailable = 3, Releasing = 4, Retired = 5 }

pub struct Delegation {
    pub id: DelegationId,
    pub version: u32,                          // +1 on any change of rights, scope or expiry
    pub delegate: OwnerId,                     // usually OwnerId(1) = nv-stx
    pub delegate_role: Option<ServiceRoleRef>, // e.g. storage/CP-014, lb/CP-015, verifier/evidence (SEAM-13)
    pub rights: DelegatedRights,
    pub sub_selector: Option<BoundedAscii<128>>, // e.g. a component of lifecycle/card
    pub not_after_ms: Option<u64>,             // evaluated on the agent's monotonic-anchored clock (OD-NVP-11)
    pub state: DelegationState,                // Active | Revoking | Revoked
    pub granted_by: OwnerId,                   // must equal the record owner
    pub approval: AuditRef,
}
pub enum DelegatedRights {
    Observe,
    Use,                                       // exclusive use of a function/device by the named role
    Allocate { quota: u32 },                   // queues, mirrors
    Operate { ops: Vec<LifecycleOpId> },       // allowlisted lifecycle operations (§3.16)
    Own,                                       // only for WritableDisk/StorageController claimed by CP-014
}
pub struct ControllerObservation {
    pub observer: ObserverRef,                 // agent local probe or an adapter installation
    pub observed_boottime_ns: u64,
    pub controller_hint: BoundedString<128>,   // e.g. "ovs-vswitchd bridge br-ovs", "dmsd"
    pub consistent_with_owner: bool,
}
pub struct Dispute { pub since_boottime_ns: u64, pub evidence: Vec<ObservationRef>, pub competing_hint: BoundedString<128> }
```

Field table of the logical record schema. Its canonical encoding is CBOR (integer map keys, RFC 8949 deterministic encoding, ≤ 4 KiB per record), used for the host-journal record `0x80A0` (§3.6; every NVP journal payload, `0x80A0`-`0x80A3` and `0x00A4`-`0x00A5`, follows the same CBOR conventions) and the golden fixtures; the infrastructure-catalog value of family `0x10` is MD's protobuf mirror of the same fields (§3.6, SEAM-03 §3.5) [PROPOSED]:

| Key | Field | Type / size | Rule | Tag |
|---|---|---|---|---|
| 0 | `schema` | u16 | `1`; unknown major ⇒ reject (§5) | [PROPOSED] |
| 1 | `kind` | u16 | §3.2 | [PROPOSED] |
| 2 | `resource` | bytes, 17-216 | `node_id[16]` ∥ selector | [PROPOSED] |
| 3 | `generation` | u64 | starts at 1, strictly increasing | [ARCH] versioned delegation (NVI §4 L142) |
| 4 | `state` | u8 | §3.5 state machine | [PROPOSED] |
| 5 | `owner` | u16 | exactly one owner when `Assigned` | [ARCH] (NVI §4 L142) |
| 6 | `basis` | map | who assigned it and under which approval | [ARCH] system administrators configure ownership (ADMIN §9.3 L307) |
| 7 | `delegations` | array ≤ 16 | `granted_by == owner` | [ARCH] explicit, versioned (NVI §4 L142) |
| 8 | `observation` | map, optional | last bounded observation | [ARCH] observe before requesting changes (NVI §4 L142) |
| 9 | `dispute` | map, optional | present only in `Disputed` | [PROPOSED] |
| 10 | `scope` | map | node-local or cluster-desired with config generation | [PROPOSED] (OD-NVP-01) |
| 11 | `qualification_eligible` | bool | `false` blocks production qualification claims that depend on the resource | [ARCH] host-exported disk is development-only (MVP §1 L48 via brief §6) |
| 12 | `updated_by` | `AuditRef` | audit record of the change | [ARCH] audited administrator changes (MVP §3 L270) |

```mermaid
stateDiagram-v2
    [*] --> Unassigned: inventory or administrator declaration
    Unassigned --> Assigned: administrator assigns owner (owner observed consistent or confirmed)
    Assigned --> Disputed: competing controller observed (§3.9)
    Disputed --> Assigned: administrator resolves, competitor removed or fenced
    Assigned --> OwnerUnavailable: owner adapter reports controller unreachable
    OwnerUnavailable --> Assigned: owner reachable again
    Assigned --> Releasing: administrator requests release or transfer
    Releasing --> Unassigned: all delegations Revoked and owner confirms release
    Releasing --> Assigned: transfer committed to the new owner (generation +1)
    Unassigned --> Retired: resource absent after replacement
    Assigned --> Retired: resource absent after replacement and owner confirms
    Retired --> [*]
```

```mermaid
stateDiagram-v2
    [*] --> Active: owner grants (approval recorded)
    Active --> Active: version +1 (rights, scope, expiry changed)
    Active --> Revoking: owner revokes, expiry, record leaves Assigned
    Revoking --> Revoked: delegate reports release (drained, DMA fenced, handles closed)
    Revoked --> [*]
```

| Rule | Tag |
|---|---|
| In `Unassigned`, `Disputed`, `OwnerUnavailable` and `Releasing`, no new `Use`, `Allocate`, `Operate` or `Own` action is granted; observation continues | [ARCH] one owner, no independent reconciliation (NVI §4 L142); state handling [PROPOSED] |
| `OwnerUnavailable` never moves ownership; operations that need the owner fail with `NVP_OWNER_UNAVAILABLE`; existing `Use` delegations stay valid until their expiry or explicit revocation | [ARCH] controller outage does not transfer ownership (NVI §2 NVI-16 L119; ADMIN §9.7 L368); delegation persistence [PROPOSED] |
| A delegation reaches `Revoked` only after the delegate reports that use ended, including physical DMA fencing for RDMA functions and queues; a stopped process alone is not proof of release | [ARCH] (NVI §5 L156; NVI §2 NVI-09 L73) |
| A transfer commits atomically (one generation step) only after the old owner confirms release or an administrator records that the old owner is removed and fenced | [ARCH] never silently seize (NVI §3 L131); mechanism [PROPOSED] |
| `Retired` records are tombstones; the same `ResourceId` on a replacement card is a new record because `node_id` differs | [PROPOSED] |

### 3.6 Storage and distribution

[ARCH] Implement these contracts with the existing SDK/provider host, configuration descriptors, management jobs
and scope enforcement, not a second integration daemon or database (NVI §3 L123). [ARCH] The host journal is
never replayed or imported as tenant or cluster authority (CPD §1 L45, L49; SEAM-19 §3.20). [ARCH] The local journal
stores only node identity/trust, installation/configuration/operation state and audit, and cannot act as a fallback
cluster database (MVP §20 L1418; ADMIN §1.1 L36): node-local ownership records are node configuration state,
controller tasks and proposals are operation state. [ARCH] The shared infrastructure catalog holds "only the minimum
protected tenant/namespace ownership, endpoint routing, placement, opaque budget allocations and aggregate-health
records needed to operate the appliance" (MVP §6 L424); platform resource ownership is not named in that list, so
the cluster-desired family below is an open decision (OD-NVP-01), not a settled catalog record. Two levels follow
[PROPOSED] (OD-NVP-01):

| Level | Where | Authority | Written by |
|---|---|---|---|
| Node-local enforced registry | nv-stx-agent host journal (SEAM-19 §3.20) records below | The only enforcement source on the card; works with zero plugins, without TiKV, on KMS and ingress-only cards | nv-stx-agent after a node-scope management request or after accepting signed cluster desired state |
| Cluster-desired ownership | Infrastructure-catalog family `0x10` PlatformResourceOwnership (SEAM-03 §3.4.5) through CP-019/CP-023 | Desired intent for cluster members, delivered as signed desired configuration with a generation | CP-023 on an administrator request |

Host journal record types [PROPOSED] (framing SEAM-19 §3.20, where bit 15 marks a critical type; payload owner NVP;
registered in SEAM-19 §3.20; payloads are the canonical CBOR of §3.5):

| Type | Name | Critical | Content |
|---|---|---|---|
| `0x80A0` | `ResourceOwnership` | yes | `ResourceOwnershipRecord` (§3.5) |
| `0x80A1` | `OwnerCatalogEntry` | yes | `OwnerRecord` (§3.4) |
| `0x80A2` | `ControllerTask` | yes | `ControllerTaskRecord` (§3.17); losing it could cause a duplicate flash |
| `0x80A3` | `EnforcementProposalState` | yes | Proposal record and executor outcome (§3.20) |
| `0x00A4` | `PlatformBaselineDeclaration` | no | §3.10 |
| `0x00A5` | `MatrixBinding` | no | Node's bound matrix rows and observed dimension digest (§3.13) |

Infrastructure-catalog keys [PROPOSED] (bytes per SEAM-03 §3.4.1-§3.4.2; family `0x10` is a SEAM-03 [PROPOSED]
reservation, §3.4.5):

```text
01 10 10 <kind:u16 BE> esc(node_id[16] || selector)      PlatformResourceOwnership (desired record)
01 10 10 FF 01 esc(owner_id:u16 BE)                         OwnerCatalogEntry (registry metadata kind 0xFF01)
```

Example: desired ownership of `esw/0000:03:00.0` on a node whose 16-byte ID is fifteen `0x00` bytes then `0x01`:
`01 10 10 | 00 10 | 00 FF ×15, 01, 65 73 77 2F 30 30 30 30 3A 30 33 3A 30 30 2E 30 | 00 01`
(header, family, kind `0x0010`; then `esc(node_id ∥ "esw/0000:03:00.0")` with each `0x00` written `00 FF`; then the
`esc` terminator `00 01`). The golden vector lives in `schemas/records/nvp/fixtures/infra-key-esw.hex` (CT-NVP-01).

Infrastructure-catalog values [PROPOSED] (SEAM-03 §3.5 neighbour-schema rule): the value body of family `0x10` is
protobuf, not this seam's CBOR. MD keeps `schemas/records/md/nvp/*.proto` (SEAM-03 §3.5 `<code>` mapping) as a
field-for-field mirror of the §3.5 `ResourceOwnershipRecord` (message `PlatformResourceOwnership`) and §3.4
`OwnerRecord` (message `OwnerCatalogEntry`, kind `0xFF01`), checked against this seam's golden fixtures in
`schemas/records/nvp/fixtures/`. NVP assigns the `schema_id` low bytes (SEAM-03 §3.5 allocation: the high byte is the
owning seam's number in binary, `0x1A` = SEAM-26, the same byte as this seam's SEAM-20 error domain (§6.1); not the
`0x26xx` hex-digit block that SEAM-02 §3.16a uses for DM-CBE struct codes): `0x1A01` PlatformResourceOwnership,
`0x1A02` OwnerCatalogEntry, both `schema_version` 1; these tell desired-ownership
records from registry metadata inside the family (SEAM-03 §3.4.5). Storing the CBOR bytes verbatim instead would
need a third verbatim exception in SEAM-03 §3.5 and is not assumed.

| Rule | Tag |
|---|---|
| The agent applies cluster-desired ownership only from signed desired configuration whose generation is newer than the applied one; the node registry records `scope = ClusterDesired{config_generation}` | [PROPOSED] (same path as SEAM-19 `RoleDesiredState`) |
| Desired state that conflicts with a node-local record whose owner is different moves the record to `Disputed`; it is never applied by overwrite | [ARCH] no competing reconciliation (NVI §4 L142); mechanism [PROPOSED] |
| On cluster join, node-local records are reported to the cluster as observations; they become cluster-desired only after an administrator confirms them | [ARCH] journal never imported as cluster authority (CPD §1 L45, L49); mechanism [PROPOSED] |
| Losing CP-019/TiKV leaves the node registry enforcing its last applied generation; it never promotes local state to cluster authority and never drops a delegation because the cluster is unreachable; cluster-desired ownership changes wait for the infrastructure quorum | [ARCH] no promotion of local state (CPD §1 L49 via SEAM-03 §3.19); waiting for the quorum [PROPOSED] (OD-NVP-01), by analogy with MVP §6 L426, which requires the infrastructure quorum for membership, budget-allocation and placement changes and lets only operations under a still-valid signed configuration generation continue; delegation retention [PROPOSED] |
| Registry-wide `registry_generation: u64` (per node) increments on every record change and is carried in every `OwnershipView` | [PROPOSED] |

Supervisor-channel messages: additions to SEAM-17's `schemas/rpc/mgmt/v1/service-control.proto` (SEAM-17 §3.21.1 owns
the message set, framing and versioning; socket, direction and peer check SEAM-19 §3.7) [PROPOSED]. Every NVP message
below is listed in SEAM-17 §3.21.1 (platform additions) with exactly these fields; a field change goes through
SEAM-17's change protocol and changes both documents in the same commit series:

```protobuf
message OwnershipView {                 // AgentToRole, on Hello and on every relevant change
  uint64 registry_generation = 1;
  repeated OwnerRefEntry entries = 2;   // only records with a delegation to this role
}
message OwnerRefEntry {
  uint32 kind = 1; bytes resource = 2; uint32 owner = 3; uint64 generation = 4;
  uint32 delegation_id = 5; uint32 delegation_version = 6; uint32 rights = 7; uint32 quota = 8;
  uint32 state = 9;                     // Active | Revoking
}
message OwnershipRelease {              // RoleToAgent
  uint32 kind = 1; bytes resource = 2; uint32 delegation_id = 3; uint32 delegation_version = 4;
  bool dma_fenced = 5; repeated string unresolved = 6;   // never empty-claimed (SEAM-17 §3.21.1 StopReady rule)
}
message AdviceSetUpdate {               // AgentToRole (lb, storage): the validated active advice set for the local kernel (§3.19)
  uint64 advice_generation = 1;         // strictly increasing per node; a role applies only a newer generation
  repeated bytes envelopes = 2;         // canonical CBOR of each validated AdviceEnvelope (§3.19); full set, not a delta
  uint32 part = 3; bool last = 4;       // a set above one SCC message (≤ 64 KiB) is split; applied only after `last`
}
message ClockQualityBatch {             // AgentToRole: forwarded to every local SEAM-06 time evaluator (§3.14, §3.22)
  repeated bytes observations = 1;      // DM-CBE ClockQualityObservation (SEAM-02 §3.7a), ≤ 256 per message
}
message ProposalRevalidate {            // AgentToRole: kernel revalidation of a validated proposal (§3.20)
  bytes proposal_id = 1;                // EnforcementProposalId (16 bytes)
  bytes proposal = 2;                   // canonical CBOR of EnforcementProposal
}
message ProposalExecute {               // AgentToRole: execute a revalidated proposal whose executor is this role's kernel or CP-015
  bytes proposal_id = 1; uint64 ownership_generation = 2; uint64 policy_generation = 3;
}
message ProposalOutcome {               // RoleToAgent: answer to ProposalRevalidate or ProposalExecute
  bytes proposal_id = 1;
  uint32 outcome = 2;                   // Revalidated | Rejected | Executed | Failed | Uncertain
  string reason = 3;                    // SEAM-20 code name when Rejected or Failed
  repeated string unresolved = 4;       // e.g. registrations not yet fenced; never empty-claimed
}
```

### 3.7 Assignment, delegation, release and transfer

```mermaid
sequenceDiagram
  participant SA as Node administrator (node.admin via nv-stxctl)
  participant AG as nv-stx-agent registry
  participant OA as Owner adapter (e.g. nvi-05 network owner)
  participant ST as nv-stx-storage (CP-015)
  SA->>AG: PUT node /resource-ownership {esw/..., owner=OVS-owner} If-Match: rev
  AG->>AG: audit, journal 0x80A0 (Assigned, gen g)
  SA->>AG: grant delegation sf/0000:03:00.0/1 Use -> storage/CP-015 (approval)
  AG->>OA: DISPATCH lifecycle.observe(resource) (only if an adapter is configured)
  OA-->>AG: consistent_with_owner = true
  AG->>AG: journal (gen g+1, delegation d v1 Active)
  AG->>ST: OwnershipView (registry_generation r)
  ST->>AG: (device open) local guard check passes with ResourceOwnerRef{gen g+1, d v1}
  Note over SA,ST: later: owner revokes the delegation
  SA->>AG: revoke delegation d
  AG->>ST: OwnershipView (d Revoking)
  ST->>ST: drain transfers, revoke grants, fence DMA, close device context
  ST->>AG: OwnershipRelease {d, dma_fenced = true}
  AG->>AG: journal (gen g+2, d Revoked)
```

| Step rule | Tag |
|---|---|
| An administrator assignment of an existing service as owner is preceded by a bounded observation of that service when an adapter or local probe exists; without one, the assignment records `observation = None` and the administrator's statement | [ARCH] observe an existing service before requesting changes (NVI §4 L142); probe-optional [PROPOSED] |
| Only the record's owner (through its administrator approval) grants or revokes a delegation; nv-stx roles cannot self-delegate | [ARCH] explicit delegation (NVI §4 L142); no self-authorization [ARCH] (NVI §2 NVI-12 L91) |
| Every mutation is an audited management operation with `If-Match` revision and idempotency key | [ARCH] (ADMIN §3 L100 via SEAM-17) |

### 3.8 Enforcement points

```rust
// crates/nv-stx-platform/src/ownership/guard.rs   [PROPOSED]
pub enum ResourceAction { Observe, Use, Allocate { count: u32 }, Configure, Provision, Lifecycle(LifecycleOpId), Recover }
pub struct ActorRef { pub owner: OwnerId, pub role: Option<ServiceRoleRef>, pub installation: Option<InstallationRef> }
pub struct OwnershipProof { pub owner_ref: ResourceOwnerRef, pub registry_generation: u64, pub checked_boottime_ns: u64 }

pub trait OwnershipGuard: Send + Sync {
    /// Ok only if the record is Assigned and the actor is the owner, or holds an Active delegation
    /// whose rights cover `action` at the current generation.
    fn check(&self, actor: &ActorRef, kind: PlatformResourceKind, res: &ResourceId,
             action: ResourceAction) -> Result<OwnershipProof, NvpError>;
    /// Re-validates a proof held across an operation; stale generation ⇒ NVP_OWNERSHIP_STALE.
    fn revalidate(&self, proof: &OwnershipProof) -> Result<(), NvpError>;
    fn registry_generation(&self) -> u64;
}
```

| Enforcement point | Action checked | Seam of the call site | Tag |
|---|---|---|---|
| `nv-stx-helper` `ProvisionPool`, `MountPool` | `Provision`/`Use` on `WritableDisk` and its `StorageController`. The agent runs the guard and puts the result in the helper request as a field addition to SEAM-19 `HelperRequest` (`crates/nv-stx-config`, L1), built only from types available below L2: `ownership: Vec<OwnershipClaim>` on `ProvisionPool` and `MountPool`, one entry per checked resource (the `WritableDisk` and, where recorded, its `StorageController`), with `OwnershipClaim { owner_ref: ResourceOwnerRef /* nv-stx-types, OD-NVP-19 (b) */, registry_generation: u64 }`. SEAM-19 declares the type as `nv_stx_config::helper::OwnershipClaim` and serialises it in `schemas/config/helper-request.v1.schema.json` (SEAM-19 §3.6); this seam owns its meaning. `registry_generation` is the agent's registry generation at the check (§3.6), copied into the helper result and audit and never compared. `OwnershipProof` (L2, `nv-stx-platform`) never crosses to the helper, which links only runtime, config, package, types and errors (SEAM-01 `[artifacts]`). The helper refuses in these cases: the vector is empty or lacks an entry for the target `WritableDisk` (or, where recorded, its `StorageController`); an entry's `owner_ref` owner, generation or delegation differs from the latest `ResourceOwnership` (`0x80A0`) record for that resource in the host journal up to and including `journal_seq`; or that record is not `Assigned` (rule and error causes: SEAM-19 §3.6) | SEAM-04, SEAM-19 | [ARCH] device not owned by another owner (NVI §2 NVI-09 L73); field [PROPOSED] |
| CP-015 device context open, queue/QP creation, registration pool sizing | `Use` on `NetworkFunction`/`SubFunction`, `Allocate{n}` on `QueueAllocation` | SEAM-09 | [ARCH] (NVI §4 L142, L144) |
| NET plane binding to an owner-created SF/VF | `Use` | SEAM-12 §3.2 | [ARCH] (NVI §4 L142; MVP §3 L212) |
| ID evidence collection over the BMC | `Lifecycle(evidence.collect)` on `rec/bmc-redfish` | SEAM-13 | [PROPOSED] (OD-ID-05) |
| Lifecycle adapter operation dispatch | `Lifecycle(op)` on `DeviceLifecycle` (and `SteeringDomain` for network operations) | this seam §3.16 | [ARCH] reject operations outside the admitted allocation (ADMIN §9.7 L366) |
| Enforcement-proposal execution | Executor must be the record owner or hold `Operate{containment.*}` | this seam §3.20 | [ARCH] the selected device/network owner executes (NVI §3 L130) |
| Mirror/capture profile activation | `Allocate` on `MirrorSession` | SEAM-18 capture profiles | [ARCH] (NVI §2 NVI-07 L61) |
| Clock | No nv-stx action exists; the guard rejects any `Configure` on `ClockServo` from an nv-stx actor | SEAM-06 | [ARCH] (NVI §2 NVI-08 L67) |
| Recovery channel | `Recover` only after an administrator explicitly selects the path | this seam, SEAM-17 recovery | [ARCH] RShim never seized (NVI §2 NVI-11 L85) |

### 3.9 Competing-controller detection and rejection

[ARCH] Do not have DPF, Mission Control, DMS and nv-stx independently reconcile the same resource (NVI §4 L142).
[ARCH] Acceptance includes competing-controller rejection and no duplicate flash or data-device ownership (NVI §6
L173). Detection points [PROPOSED]:

| # | Situation | Detection | Result |
|---|---|---|---|
| 1 | A second owner is assigned to an `Assigned` resource | Registry transition check | `NVP_OWNERSHIP_CONFLICT`, no change |
| 2 | Two adapter installations declare `owned_resources` that overlap with `rights = Own` in their descriptors | Admission of the second installation | Installation admission rejected, `NVP_OWNERSHIP_CONFLICT` |
| 3 | Two external controllers are configured as lifecycle owner for the same card (for example DPF and Mission Control) | Owner catalogue + record check | Second assignment rejected |
| 4 | An adapter observes a controller task on a resource whose recorded owner is a different controller | Adapter `observe` reports `foreign_task` | Record → `Disputed`, alarm, no nv-stx action on that resource |
| 5 | Post-change verification sees a state change not explained by any tracked owner task (firmware version, eSwitch mode, SF set, clock source) | §3.17 step 9 diff | `Disputed`; readiness held |
| 6 | An nv-stx component acts without a proof | `OwnershipGuard::check` | `NVP_NOT_DELEGATED` |

`Disputed` is cleared only by an administrator who confirms the owner and records that the competitor was removed
or fenced; nv-stx never "wins" a dispute by acting first [ARCH] (NVI §3 L131).

### 3.10 Platform baseline and coexistence accounting

[ARCH] A pre-existing OEM service such as DTS remains part of the declared platform baseline; do not disable it to
satisfy nv-stx's incremental footprint target; report empty-core overhead, selected adapter/vendor-service cost
and the aggregate card budget separately (MVP §3 L214). [ARCH] The tiny-host target applies to incremental core
cost; activated vendor containers and providers have separate measured budgets plus an aggregate card total;
reject combinations that cannot fit rather than consuming another service's reserves (NVI §4 L144). [ARCH] The
core's presence must not commandeer resources used by the card's existing networking, storage or security
workloads (MVP §3 L181). [ARCH] Where an OEM image already runs a service, preserve and identify that baseline in
footprint/coexistence measurements; vendor containers, inspection engines and collectors stay outside the empty-core
resident budget (CPD §4 L183). [PROPOSED] A production card's declared platform baseline contains no toolchain: no
`build-essential`, and no `cc`/`gcc`/`g++`/`ld`/`make` on PATH for any card user; nv-stx installs none and adds no build
hook (EX-D0-07, card half; XO ruling of 20 Nov 2026). A lab image that ships one (the fsp01-bf3 BFB: `build-essential`
12.10ubuntu1, `gcc-13`) is a development-card exception, never baseline. Tested by DCR-01c r2 step 09 (run record
`evidence/runs/dev0-dcr01c2-09-nocompiler/`).

```rust
// crates/nv-stx-platform/src/baseline.rs   [PROPOSED]
pub struct PlatformBaselineDeclaration {
    pub node: NodeId,
    pub revision: u64,
    pub image: ImageRef,                       // bfb, bf_release, os, kernel, oem_preload label
    pub services: Vec<BaselineService>,        // ≤ 64
    pub measured: Option<BaselineMeasurement>, // with evidence; None until measured
}
pub struct BaselineService {
    pub name: BoundedString<64>,               // "ovs-vswitchd", "doca-telemetry-service", "dmsd"
    pub unit: BaselineUnit,                    // Systemd { unit } | KubeletPod { namespace, name } | Container { id_hint } | Process { comm }
    pub product: Option<IntegrationId>,        // nvi-05, nvi-06, nvi-10 ...
    pub owner: OwnerId,                        // platform-os unless a controller manages it
    pub owns: Vec<ResourceOwnerRef>,           // e.g. OVS owns esw/...
    pub origin: BaselineOrigin,                // OemPreinstalled | OperatorInstalled | ControllerDeployed { owner }
}
pub struct BaselineMeasurement {
    pub memory_bytes: u64, pub cpu_millicores_idle: u32, pub reserved_cpus: CpuSet,
    pub method: MeasurementMethodRef, pub evidence: EvidenceRef,
}
pub struct CoexistenceReport {
    pub node: NodeId,
    pub baseline: Measured<PlatformResourceVector>,            // pre-existing platform services
    pub core_incremental: Measured<PlatformResourceVector>,    // SEAM-19 FootprintReport, never netted against baseline
    pub adapters: Vec<(IntegrationId, Measured<PlatformResourceVector>)>,
    pub activated_vendor_services: Vec<(IntegrationId, Measured<PlatformResourceVector>)>,
    pub data_roles: Measured<PlatformResourceVector>,
    pub aggregate: Measured<PlatformResourceVector>,
    pub capacity: PlatformResourceVector,                      // card RAM, cores, memlock ceiling, hugepages, queues
    pub verdict: FitVerdict,                                   // over the PlatformResourceVector sums above: Fits | Unfit { reasons } | Inconclusive { reason }
}
/// ADM `ResourceVector` (SEAM-21) is the admission budget vector; this is the NVIDIA platform footprint.
pub struct PlatformResourceVector { pub memory_bytes: u64, pub cpu_millicores: u32, pub hugepages_2m: u32,
                                    pub pinned_bytes: u64, pub nic_queues: u32, pub accelerator_slots: u32 }
```

`PlatformResourceVector` is used by the coexistence report, the descriptor budget (§3.11) and the fit verdict;
SEAM-21 admission budgets keep ADM's own `ResourceVector`, and adapter budgets are reserved outside data-role
admission (§11 SEAM-21 row) [PROPOSED].

How each pre-installed or adjacent product is counted [ARCH where cited; categorisation PROPOSED]:

| Software | Placement | Counted as | Ownership role |
|---|---|---|---|
| OVS / OVS-DOCA (`ovs-vswitchd`) | On card, pre-installed | Platform baseline [ARCH] (MVP §3 L214) | Owner of `SteeringDomain` (as `platform-os` or under DPF/HBN) |
| DOCA Telemetry Service pod + kubelet/containerd | On card, may be bundled and auto-started [ARCH] (NVI §2 NVI-06 L53) | Platform baseline; never disabled [ARCH] (NVI §2 NVI-06 L55) | Owns no nv-stx-relevant resource; `TelemetrySource` input |
| DMS (`dmsd`) | On card | Platform baseline | Candidate `DeviceLifecycle` owner or read-only inventory source [ARCH] (NVI §2 NVI-10 L79) |
| BMC (`mlx_ipmid` on card side; integrated BMC) | Card BMC | Platform baseline (on-card helpers) | Owner of `rec/bmc-*`; Redfish task executor [ARCH] (NVI §2 NVI-11 L85) |
| DPF | Off-card Kubernetes control plane plus on-card deployed services | Off-card: zero card budget; on-card services: baseline if pre-existing, adapter/vendor budget if activated for an nv-stx profile [ARCH] (NVI §4 L144) | `DeviceLifecycle` and often `SteeringDomain` owner; `DPUDeployment` owns generated objects [ARCH] (NVI §2 NVI-04 L41) |
| Mission Control / BCM | Off-card | Zero card budget; any on-card agent they install is baseline | Candidate `DeviceLifecycle` owner [ARCH] (NVI §2 NVI-16 L117) |
| NetQ / UFM | Off-card | Zero card budget | Advisory topology/fabric sources only [ARCH] (NVI §2 NVI-16 L119) |
| Firefly / linuxptp | On card when deployed | Baseline if pre-existing, otherwise vendor budget | `ClockServo` owner [ARCH] (NVI §2 NVI-08 L65-L67) |
| SNAP / SPDK | On card when deployed | Vendor budget with explicit CPU/hugepage/device requirements [ARCH] (NVI §2 NVI-09 L71) | `WritableDisk`/`StorageController` owner for its devices |
| XLIO/VMA daemons, rasdaemon, watchdog, dnsmasq, NetworkManager, systemd-networkd, sshd | On card (fsp01) | Platform baseline [ARCH] SSH and OS supervision are baseline (PDE §8 L171) | `platform-os` |
| OEM preload of the nv-stx core itself (dormant) | On card | Measured as the `dormant` state: no process, listener or traffic [ARCH] (MVP §3 L185) | none |

| Rule | Tag |
|---|---|
| The baseline is declared by the operator (service list) and confirmed by an on-request, bounded local observation of systemd units, kubelet static-pod manifests visible on the filesystem and cgroup memory; no vendor API poll, Kubernetes API call or network scan. The mechanism is generic core (§3.31): systemd units and cgroup memory on every host. The static-pod read, which is how the `bluefield` profile sees the DTS pod, runs only where a kubelet runs, and reads nothing NVIDIA-specific on a generic host | [ARCH] no autonomous scan or vendor poll (NVI §3 L138; ADMIN §9.7 L368); mechanism [PROPOSED] (OD-NVP-10, closed in draft (a), 0.4) |
| `BaselineMeasurement` feeds `PlatformBaseline` in the SEAM-19 resource preset; the SEAM-19 fit check rejects an unfit profile with `DEP_PRESET_UNFIT`; NVP adds adapter and activated-vendor budgets to the same sum and reports `NVP_INTEGRATION_UNFIT` for an adapter that does not fit | [ARCH] (NVI §4 L144); split [PROPOSED] |
| The core-incremental figure is never computed by subtracting baseline usage that the core itself caused, and shared libraries newly loaded by the core count toward the core | [ARCH] (MVP §3 L191, L196 via SEAM-19 §3.23) |
| Co-resident measurements on physical BF3/BF4 cover throughput/p99, forwarding, accelerator contention, CPU/memory/queues, management responsiveness and failure behavior for the claimed profile | [ARCH] (NVI §6 L172) |
| A result that cannot resolve the 1 % workload-impact effect is reported `Inconclusive`, not as non-interference | [ARCH] (MVP §3 L208) |

### 3.11 SoftwareIntegrationDescriptor

[ARCH] Record exact vendor release, interface, device/BSP compatibility, process placement, resource budgets and
single-owner device/network control in a signed `SoftwareIntegrationDescriptor`; installing an adapter does not
enable its external service or authorize firmware, network or storage changes (CPD §4 L173). [ARCH] Required
content: product, artifact digest/license, vendor/API schema version, source date, supported
SKU/BSP/kernel/firmware/DOCA, execution placement and standalone/DPF profile; dependencies, privileges, owned
resources, known incompatibilities and measured budget; separate installed, running, admitted, qualified, healthy
and effective states; actual TLS/RDMA/inspection coverage, source cadence and evidence references (NVI §3 L127).

The descriptor travels inside the signed package as the file named by `manifest.integration` (SEAM-16 §3.4.2);
it is canonical JSON (RFC 8785), `deny_unknown_fields` outside `extensions`, at most 64 KiB [PROPOSED].

```rust
// crates/nv-stx-platform/src/descriptor.rs   [PROPOSED shapes; required content ARCH (NVI §3 L127)]
pub struct SoftwareIntegrationDescriptor {
    pub schema: SchemaTag,                         // "nv-stx.platform.integration-descriptor/1"
    pub required_features: BTreeSet<FeatureName>,  // unknown ⇒ reject
    pub integration: IntegrationId,                // "nvi-06-dts"
    pub nvi_area: u8,                              // 1..=16 (NVI §2)
    pub families: Vec<ContractFamilyId>,           // nv-stx.platform.*.v1, nv-stx.telemetry.v1
    pub product: VendorProduct,                    // vendor, name, component
    pub artifact: VendorArtifact,
    pub availability: Availability,
    pub api: VendorApi,
    pub platforms: Vec<PlatformSupport>,           // ≤ 32
    pub placement: Placement,
    pub deployment: DeploymentProfile,
    pub dependencies: Vec<Dependency>,             // ≤ 32
    pub privileges: Vec<Privilege>,                // ≤ 32
    pub owned_resources: Vec<OwnershipRequirement>,// what the adapter needs; never self-granting
    pub operations: Vec<SupportedOperation>,       // allowlist (§3.16); empty for observe-only adapters
    pub known_incompatibilities: Vec<Incompatibility>,
    pub budget: MeasuredBudget,
    pub coverage: CoverageDecl,
    pub credentials: Vec<CredentialRequirement>,   // references only
    pub security: SecurityDecl,
    pub tenant_projection: TenantProjection,       // which status fields a tenant may see (filtered)
    pub evidence: Vec<EvidenceRef>,
    pub extensions: BTreeMap<String, ManifestExtension>,
}
```

| Field | Type / size | Rule | Tag |
|---|---|---|---|
| `integration` | `[a-z0-9-]{3,48}` | Stable ID; `nvi-NN-<name>` for NVI areas | [PROPOSED] |
| `product` | `{vendor ≤ 64, name ≤ 64, component ≤ 64}` | Vendor wording only; nv-stx names are not presented as vendor API names | [ARCH] (MVP §20 L1540) |
| `artifact` | `{kind: Library / Service / Container / ControllerApi / Cli / Firmware, version ≤ 64, immutable_ref: Digest / Commit(40 hex), license: {spdx / text_ref, redistribution: Allowed / Restricted / NotAllowed / Unknown}}` | Moving branches are discovery references only; release records use immutable commits or digests | [ARCH] (NVI §1 L13; NVI §6 L170, L179) |
| `availability` | `{status: Ga / Beta / TechPreview / Alpha / EarlyAccess / Announced / Unknown, source_ref ≤ 512, source_date}` | `Announced` can never be `qualified` or `effective`; a GA label is not a qualification of the combined workload | [ARCH] (NVI §1 L13; MVP §18 L1360) |
| `api` | `{kind: Crd / Rest / Redfish / Grpc / JsonRpc / Cli / CApi / Ipc / Prometheus / Otlp / Syslog / Json, schema_version, schema_digest, discovery: Configured}` | Pinned schema; endpoint discovery only from explicit configuration | [ARCH] (NVI §1 L13; NVI §3 L138) |
| `platforms[]` | `{bf_generation: Bf3 / Bf4 / Bf4Stx, sku: pattern, mode: Dpu / NicMode / Other, bsp, kernel, firmware, doca: version ranges, deployment: Standalone / Dpf{version}, status: Supported / Beta / TechPreview / NotSupported / Unknown, evidence: [EvidenceRef]}` | BF4 DPU and Vera BF4 STX are distinct targets; standalone and DPF support are separate dimensions; never a generic "BF4 supported" flag | [ARCH] (NVI §1 L11; NVI §2 NVI-04 L39) |
| `placement` | `BlueFieldResident / AttachedHost / ExternalController` | Explicit; ARM64 availability alone is not BlueField compatibility | [ARCH] (NVI §1 L11) |
| `deployment` | `Standalone / DpfManaged / Both` | Kubernetes/DPF never mandatory for the storage service | [ARCH] (MVP §19 L1396; NVI §2 NVI-04 L43) |
| `privileges[]` | `DeviceAccess{selector} / HostMemoryDma / NetAdmin / KubernetesApi{scope} / BmcSession / RootHelper{verb}` | Host-memory DMA privileges are never available to a bucket plugin; introspection is never enabled on installation | [ARCH] (NVI §2 NVI-03 L35) |
| `owned_resources[]` | `{kind, selector_pattern, rights: Own / Use / Allocate / Observe / Operate}` | Requests only; the administrator assigns (§3.5); overlapping `Own` requests conflict (§3.9) | [ARCH] (NVI §3 L136) |
| `operations[]` | §3.16 `SupportedOperation` | Only listed operation IDs can be dispatched | [ARCH] (ADMIN §9.7 L366) |
| `known_incompatibilities[]` | `{with: IntegrationId / ProfileId / PlatformSelector, reason ≤ 256, ref}` | Unsupported combinations fail explicitly | [ARCH] (NVI §6 L170) |
| `budget` | `{per_instance: PlatformResourceVector, status: Proposed / Measured{evidence}}` | Separate from the core budget | [ARCH] (NVI §4 L144) |
| `coverage` | `{tls: CoveragePath, rdma: CoveragePath, inspection: [PathCoverageDecl; 5], cadence: {declared_ms, measured_ms?}}` | Actual coverage and source cadence | [ARCH] (NVI §3 L127) |
| `credentials[]` | `{name, bound_destination, permitted_ops}` | References only; secrets never in status or diagnostics | [ARCH] (ADMIN §9.7 L362) |
| `security` | `{plaintext_exposure: None / Metadata / Plaintext, confidential_compatibility: PassThrough / ProtectedComponent / Incompatible / Unassessed, privileged_observer: bool}` | A TLS inspection proxy or memory-introspection service adds a privileged observer | [ARCH] (CPD §4 L183; NVI §5 L160) |
| `tenant_projection` | list of status field paths | A tenant sees only filtered coverage/status for its own service | [ARCH] (NVI §3 L136) |

Descriptor admission (in addition to SEAM-16 §3.19.1 provider admission) [PROPOSED]:

1. Schema valid; `required_features` known; `availability ≠ Announced` for any family the deployment marks required.
2. `platforms` contains an entry matching the node's observed SKU/mode/BSP/firmware/DOCA; otherwise the
   installation is allowed only as `Unqualified` and never `effective` outside development (§3.12).
3. Every `owned_resources` entry resolves to a record whose owner or delegation matches what the
   administrator assigned to this installation; no overlap with another installation's `Own` claim.
4. `privileges` are within the system-installation ceiling; `KubernetesApi` and `BmcSession` require explicit
   credential references.
5. Budget fits (§3.10); otherwise `NVP_INTEGRATION_UNFIT`.

#### 3.11.1 Sub-types, wire spellings and the untyped-sub-tree rule

**As built** (`crates/nv-stx-platform/src/descriptor.rs`, #1570, CT-NVP-14; XO ruling of 8 November 2026, option (a))
[PROPOSED]:

- **One entry point.** `SoftwareIntegrationDescriptor::admit(bytes, ceiling)` runs, in order: the 64 KiB bound on the
  raw bytes before parsing, the strict parse (an unknown, missing or duplicated field, a wrong type and trailing
  non-whitespace are refused), the field rules, then admission step 4 for the installation's ceiling. The type is not
  `Deserialize` outside the crate and cannot be built from a struct literal, so no caller holds a descriptor that
  skipped a step. Every refusal is `NVP_DESCRIPTOR_INVALID` (§6).
- **Untyped security-relevant sub-trees are refused when filled.** Until a code PR types them, `dependencies`,
  `known_incompatibilities`, `credentials`, `tenant_projection` and `extensions` must be absent or empty; a descriptor
  that fills one is refused (`Untyped`). Because `credentials` cannot be filled, step 4 refuses `KubernetesApi` and
  `BmcSession` on a system installation for now.
- **The other untyped sub-trees are bounded and recorded, never interpreted.** `operations`, `budget`, `coverage`,
  `evidence` and each `platforms[].evidence` are held as opaque JSON, each element at most 8 KiB serialized, lists at
  most 32. Nothing dispatches from `operations` until `SupportedOperation` is typed (INV-NVP-35).
- **Wire spellings.** Field names and enum labels are the Rust names in snake_case (`controller_api`, `tech_preview`,
  `early_access`, `bf4_stx`, `nic_mode`, `dpf_managed`, `bluefield_resident`, `not_allowed`, `pass_through`,
  `host_memory_dma`, `kubernetes_api`, `root_helper`). `Privilege` and `PlatformDeployment` are internally tagged by
  `kind`, and every variant is a struct variant, field-less ones included (`{"kind": "net_admin"}`); a unit variant would
  let serde drop unknown fields. `ImmutableRef` is `{"kind": "digest" | "commit", "value": ...}`: a digest is
  `sha256:` + 64 lower-case hex, a commit 40 lower-case hex. `source_date` is `YYYY-MM-DD`.

**Shapes for the typing PR** (the fields the §3.11 table names but does not shape) [PROPOSED]. Each is
`deny_unknown_fields`, struct variants only, bounded as written; none states a vendor fact, and vendor values stay
"qualify in M0" per descriptor:

```rust
pub struct Dependency {                        // ≤ 32 per descriptor
    pub on: DependencyTarget,                  // Integration { id: IntegrationId } | PlatformService { name ≤ 64 }
    pub version: Option<BoundedString<64>>,    // a version range in the vendor's own notation; None = any
    pub required: bool,                        // false = optional: absence degrades, never refuses
}
pub struct SupportedOperation {                // ≤ 32; the §3.16 allowlist
    pub id: LifecycleOpId,                     // the closed §3.16 catalogue, unique in the descriptor; an unknown
                                               // value is refused at parse (§5), never a free-form or vendor name
                                               // (INV-NVP-35)
    pub correlation_support: CorrelationSupport, // ClientCorrelation | TargetScan | None (§3.16)
    pub resources: Vec<SelectorPattern>,       // ≤ 8; each must fall inside owned_resources
}
pub enum CoveragePath { Covered {}, Partial { reason: BoundedString<256> }, NotCovered {}, NotApplicable {}, Unknown {} }
pub struct PathCoverageDecl { pub path: CoveredPath, pub coverage: CoveragePath, pub bypass: Option<BoundedString<256>> }
                                               // `coverage.inspection` holds exactly the five §3.23 paths, each once
pub struct EvidenceRef {                       // ≤ 32 per list
    pub run_record: Digest,                    // sha256 of a committed run record
    pub claim: BoundedString<128>,
    pub uri: Option<BoundedString<512>>,
    pub date: IsoDate,
}
pub struct ManifestExtension {                 // ≤ 16 keys, key [a-z0-9.-]{3,64}
    pub critical: bool,                        // true and unknown to this build ⇒ installation rejected (§5)
    pub value: serde_json::Value,              // ≤ 4 KiB serialized; recorded, never interpreted
}
```

The table's shapes stand for the rest, with these bounds: `Incompatibility.reason` ≤ 256 and `ref` an `EvidenceRef`;
`CredentialRequirement.name` `[a-z0-9-]{1,64}`, `bound_destination` ≤ 128 naming a configured destination (never a URL
with credentials), `permitted_ops` ≤ 32 `LifecycleOpId`s, each listed in `operations`; `TenantProjection` ≤ 32 field paths from the
closed §3.12 `IntegrationStatus` set. A typing PR lifts the "refused when filled" rule only for the sub-tree it types,
with its golden cases, and CT-NVP-14 keeps one refusal per sub-tree still untyped.

### 3.12 Integration state model and projections

[ARCH] Inspection distinguishes available, installed, running, admitted and qualified state for each named node and
service; unknown, stale, unsupported and unqualified remain distinct from absent or healthy; live state retains its
source, observation time and freshness; a descriptor may be inspected statically while the provider is stopped
(ADMIN §9.7 L360). [ARCH] Separate installed, running, admitted, qualified, healthy and effective states (NVI §3
L127).

```rust
// crates/nv-stx-platform/src/status.rs   [PROPOSED]
pub struct IntegrationStatus {
    pub node: NodeId,
    pub integration: IntegrationId,
    pub installation: Option<InstallationRef>,
    pub available: Facet<Availability2>,   // Available { artifact } | NotAvailable
    pub installed: Facet<Installed>,       // Installed { generation, release } | NotInstalled
    pub running: Facet<Running>,           // Running { since_boottime_ns } | Stopped | Failed { reason } | Unknown
    pub admitted: Facet<Admitted>,         // Admitted { decision, not_after } | NotAdmitted { reason } | Expired | Revoked
    pub qualified: Facet<Qualified>,       // Qualified { row } | Unqualified { reason } | DevelopmentOnly { label } | Unsupported | Announced
    pub healthy: Facet<Healthy>,           // Healthy | Degraded { reasons } | Unhealthy { reason } | Stale { last } | Unknown
    pub ownership: Facet<OwnershipOk>,     // Confirmed { refs } | Missing { kinds } | Disputed { refs }
    pub desired: DesiredState,             // Enabled | Disabled
    pub effective: Effective,              // Effective | NotEffective { blocking: Vec<FacetName> }
    pub observed_config_generation: Option<u64>,
    pub external: ExternalFacts,           // device SKU/generation, BSP/firmware/DOCA, external API/CRD version, deployment mode
    pub supported_operations: Vec<LifecycleOpId>,
    pub credential_requirements: Vec<CredentialRequirementView>, // names and satisfied flag only
    pub granted_resources: Vec<ResourceOwnerRef>,
    pub failure_reasons: Vec<ReasonCode>,
}
pub struct Facet<T> { pub value: T, pub source: FacetSource, pub observed_boottime_ns: Option<u64>, pub fresh: FacetFreshness }
/// Status-facet freshness; distinct from TEL's telemetry `Freshness` (SEAM-18 §3.24), which also travels on the export path.
pub enum FacetFreshness { Fresh, Stale { age_ms: u64 }, Static /* from descriptor, provider stopped */, Unknown }
```

Effective rule [PROPOSED; the conjuncts are ARCH requirements cited in §4]:

```text
effective =  desired == Enabled
          ∧  installed ∧ running
          ∧  admitted (decision current)
          ∧  (qualified == Qualified  ∨  (development_mode ∧ qualified == DevelopmentOnly))
          ∧  healthy ∈ {Healthy, Degraded}  (Degraded only for optional observability adapters)
          ∧  ownership == Confirmed for every owned_resources entry
          ∧  availability.status ≠ Announced
```

An *optional observability adapter* [PROPOSED] is an installation whose descriptor `families` contain only
`nv-stx.telemetry.v1` and/or `nv-stx.platform.security-signal.v1`, whose `operations` list is empty, and which no
`RequiredFresh` advisor policy depends on; only such an adapter may be `effective` while `Degraded`, matching the
"optional observability may degrade with visible gaps" rule [ARCH] (NVI §4 L148). Every other adapter needs `Healthy`.

| Projection | Content | Route owner | Tag |
|---|---|---|---|
| Node `/capabilities` | `integrations[]` entries with every facet, source, observation time and freshness; reserved/announced integrations appear only as `planned` | SEAM-17 | [ARCH] (ADMIN §9.7 L358, L360; COV §6 L155 via SEAM-17) |
| Node `/services` | Adapter processes and observed baseline/vendor services with owner and granted resources | SEAM-17 | [ARCH] (ADMIN §9.3 L295; ADMIN §9.7 L358) |
| System installations `/status`, `/health`, `/jobs` | Same facets for the installation | SEAM-16/17 | [ARCH] (ADMIN §9.7 L358) |
| Tenant views | `tenant_projection` fields for the tenant's own service impact only | SEAM-17 | [ARCH] (ADMIN §9.7 L362; NVI §3 L136) |

[ARCH] Reading status never triggers discovery: a stopped adapter's live facets are `Unknown`/`Stale` with their
last source, not refreshed by an unrequested vendor call (ADMIN §9.7 L360).

### 3.13 Platform compatibility and qualification matrix

[ARCH] Maintain a tested matrix of Rubin/other client system, GPU/NIC, CUDA/cuObject/NIXL, BlueField SKU,
DOCA/BSP/firmware, switch configuration, component placement and storage topology; re-run data-integrity and
throughput qualification when any matrix component changes (MVP §19 L1408). [ARCH] The ADC-007 matrix adds
kernel/XFS, metadata client/server, crypto providers, plugin bundle and execution placement; BF4 DPU and Vera
BF4 STX are distinct (FUTURE-AI-DATA-CENTER-PLAN §10 L153). [ARCH] A platform matrix row must link to the
applicable test evidence before the console advertises it as qualified (NVI §6 L166).

```rust
// crates/nv-stx-platform/src/matrix.rs   [PROPOSED]
pub struct PlatformMatrixRow {
    pub schema: SchemaTag,                  // "nv-stx.platform.matrix-row/1"
    pub row_id: [u8; 32],                   // SHA-256 over the canonical CBOR of `dimensions`
    pub slug: BoundedAscii<64>,             // "dev-bf3-b3220-doca3.5-combined"
    pub version: u32,                       // +1 on any non-dimension change (status, evidence, limitations)
    pub class: QualificationClass,          // Development | Production
    pub dimensions: MatrixDimensions,
    pub claims: Vec<ClaimScope>,            // features/profiles this row covers
    pub status: RowStatus,
    pub evidence: Vec<EvidenceLink>,
    pub limitations: Vec<BoundedString<256>>,
    pub approved_by: Vec<ApprovalRecord>,
}
pub struct MatrixDimensions {
    pub client_system: Option<ClientSystem>,        // Rubin/other, CPU, OS
    pub gpu: Option<String>, pub client_nic: Option<String>,
    pub cuda: Option<String>, pub cuobject_client: Option<String>, pub cuobject_server: Option<String>,
    pub nixl: Option<Commit>, pub ucx: Option<String>,
    pub bf_generation: BfGeneration,                // Bf3 | Bf4 | Bf4Stx
    pub bf_sku: SkuIdentity,                        // part number + PSID
    pub execution_mode: ExecutionMode,              // Dpu (fsp01: INTERNAL_CPU_MODEL=EMBEDDED_CPU) | NicMode | Other(BoundedAscii<32>); same set as descriptor `platforms[].mode`
    pub firmware: String, pub bfb: String, pub bf_release: String, pub doca: String,
    pub os: String, pub kernel: String, pub glibc: String, pub xfs: String,
    pub metadata: MetadataVersions,                 // TiKV, PD, Rust client
    pub crypto_providers: Vec<String>,
    pub switch_config: Option<SwitchConfig>,        // model, OS, fabric profile ref (MTU/ECN/PFC)
    pub fabric: FabricKind,                         // RoCEv2 | InfiniBand | None (single card)
    pub placement_profile: PlacementProfileRef,     // SEAM-19 §3.3 profile id
    pub storage_topology: StorageTopology,          // DpuOwnedNvme { model, count } | HostExportedDevOnly { .. } | None
    pub deployment_mode: DeploymentMode,            // Systemd | Dpf { version }
    pub nv_stx_release: ArtifactDigest,             // OD-NVP-09
    pub plugin_bundle: Option<ArtifactDigest>,
    pub integrations: Vec<(IntegrationId, String /* descriptor version */)>,
    pub vendor_pins_profile: String,                // SEAM-10 vendor-pins profile
    pub resource_preset: String,                    // SEAM-19 preset id@revision
}
pub enum RowStatus { Draft, Measured, Qualified, Superseded { by: [u8; 32] }, Withdrawn { reason: BoundedString<256> } }
pub struct EvidenceLink { pub claim: ClaimScope, pub run_record: Digest, pub scenarios: Vec<String>,
                          pub uri: Option<BoundedString<512>>, pub date: IsoDate, pub physical: bool }
```

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Measured: measurement evidence attached (fit, footprint)
    Measured --> Qualified: every claim has ≥ 1 physical EvidenceLink and approval
    Qualified --> Superseded: a newer row covers the same dimensions
    Qualified --> Withdrawn: defect, vendor withdrawal, evidence invalidated
    Measured --> Withdrawn
    Draft --> Withdrawn
```

| Rule | Tag |
|---|---|
| `Qualified` requires, for every entry in `claims`, at least one `EvidenceLink` with `physical = true` whose run record is a SEAM-01 evidence record; nv-stx-console refuses to advertise any other row as qualified | [ARCH] (NVI §6 L166; NVI §6 L172) |
| A `Development` row (for example the single fsp01 card with host-exported NVMe-oF) never satisfies a `Production` claim; BF3 development results are reported separately | [ARCH] (MVP §21 L1573; MVP §19 L1408) |
| Rows are distributed as signed artifacts by nv-stx-console and imported into `S/qualification-manifests`; user-submitted results cannot self-admit unsupported hardware | [ARCH] (ADMIN §9.3 L306); distribution [PROPOSED] (OD-NVP-13, OD-MGT-23) |
| `row_id` changes whenever any dimension changes, so a changed component can never inherit an old row's evidence | [ARCH] re-run on any change (MVP §19 L1408); digest [PROPOSED] |
| The node keeps a `MatrixBinding` (journal `0x00A5`): bound row IDs plus a digest of the observed dimensions (from SEAM-10 capability report, SEAM-11 inventory, SEAM-19 release) | [PROPOSED] |

Re-qualification triggers [ARCH any matrix component change (MVP §19 L1408); actions PROPOSED]:

| Observed change | Node binding | Other effect |
|---|---|---|
| Firmware, BFB/BSP, UEFI or security configuration | `Unqualified(ComponentChanged)` | SEAM-13 `RefreshTrigger::FirmwareChange`/`SecurityConfigChange`: fresh device evidence before service resumes [ARCH] (MVP §3 L276, L278) |
| DOCA, kernel, glibc, cuObject, NIXL, UCX, CUDA | `Unqualified(ComponentChanged)` | Re-qualification on any matrix change [ARCH] (MVP §19 L1408); SEAM-10 capability re-discovery and a new vendor-pins profile as the trigger [PROPOSED] (SEAM-10 §3.12) |
| Switch config, fabric profile, placement profile, storage topology | `Unqualified(ComponentChanged)` | Claims depending on the dimension shown unqualified; readiness policy per OD-NVP-06 |
| nv-stx release, plugin bundle, integration descriptor version | `Unqualified(ComponentChanged)` | Release gate (SEAM-19/SEAM-16) |
| Card replacement | New node binding; old binding retired | Fresh admission [ARCH] (MVP §3 L278) |

### 3.14 Adapter hosting and process placement

[ARCH] Adapters use the existing SDK/provider host, not a second integration daemon or database (NVI §3 L123);
they are optional admitted packages with no extra mandatory CP identifier (MVP §20 L1542). [ARCH] The management
supervisor runs separately from loadable native provider processes; a provider crash leaves the management host
available (ADMIN §1.1 L44). [ARCH] No provider is ever hosted inside the management host (CPD intro L31 via
SEAM-16 §3.2). The architecture does not name the hosting process; this seam decides [PROPOSED] (OD-NVP-02):

| Contract | Process that runs the implementation | Process that hosts authority (registry, admission, revalidation) | Why |
|---|---|---|---|
| `PlatformLifecycleAdapter` | `nv-stx-provider@nvi-NN-*` (process-mode provider, `nvstx-prov.slice`) | nv-stx-agent (registry, task journal, maintenance orchestration) | Node lifecycle is node-agent scope (MVP §3 L170 "service lifecycle, updates"); outside data-path failure domains |
| `SecuritySignalSource`, `RuntimePolicyAdvisor` | `nv-stx-provider@nvi-NN-*` | nv-stx-agent validates and forwards `Advice` to local kernels (`AdviceSetUpdate`, §3.6); the kernel in nv-stx-lb/nv-stx-storage evaluates L6 | Advice outside metadata transactions (NVI §3 L129) |
| `EnforcementProposal` | Produced by the security adapter | Validated by nv-stx-agent; revalidated by the kernel of the affected service; executed by the registry owner (§3.20) | (NVI §3 L130) |
| `ClockQualitySource` | `nv-stx-provider@nvi-08-firefly` (or another clock adapter) | nv-stx-agent forwards observations (`ClockQualityBatch`, §3.6) over the authenticated local channel to every local SEAM-06 evaluator: nv-stx-storage, and nv-stx-lb where it runs its own evaluator, as on ingress-only and embedded-ingress cards | SEAM-06 §3.15.1 placement |
| `TelemetrySource`/`ExportSink` (vendor) | `nv-stx-provider@nvi-06-dts`, `@nvi-07-flow-inspector`, fleet adapters | CP-006/CP-020 provider processes merge; TEL owns semantics | (MVP §16 L1107); CP-015 keeps DOCA/NIC device counters in-service (SEAM-18 §3.28) |
| Transport/storage/cache adapters (NVI-09, NVI-13) | Inside the existing CP-013/014/015/021 providers or FP-03 | Kernel and existing providers | No parallel raw-device or storage path (NVI §3 L134) |
| UROM execution backend (NVI-15) | System-admitted native workers behind the existing job/worker and registered-buffer contracts (SEAM-16 jobs) | Kernel buffer broker and `JobCoordinator` | (NVI §2 NVI-15 L113) |

| Rule | Tag |
|---|---|
| The adapter unit is `nv-stx-provider@nvi-NN-<name>.service` in `nvstx-prov.slice`, started by nv-stx-agent only after installation, explicit configuration and admission; it is never started by package installation | [ARCH] install and configure before discovery/subscriptions run (ADMIN §9.7 L368); unit name [PROPOSED] (SEAM-19 §3.2 naming) |
| One process per adapter installation per node; no per-namespace instance | [ARCH] no per-namespace service instance (NVI §5 L158) |
| The adapter reaches nv-stx only through `nvpv/1` to the agent; it reaches vendor software only through its declared, pinned interface and credential references | [ARCH] (NVI §3 L138); transport [PROPOSED] (SEAM-16 §3.19.5) |
| Disabling an adapter fences its authority and new work; its in-flight lifecycle tasks stay recorded as owner tasks to observe, not cancelled by assumption | [ARCH] (ADMIN §9.7 L368, L366) |
| An adapter crash leaves the agent, local management and recovery usable; dependent optional observability shows gaps | [ARCH] (NVI §3 L138; NVI §4 L148) |
| The crashed adapter unit restarts under systemd backoff (`Restart=on-failure`, start-limit per SEAM-19 unit policy); repeated failure leaves it `Failed` with `NVP_ADAPTER_UNAVAILABLE` | [PROPOSED] |

### 3.15 Adapter contract families and dispatch bodies

Contract family IDs (registered in SEAM-16 §3.19.2 as `nv-stx.platform.*.v1`, trait home `nv-stx-platform`)
[PROPOSED IDs; family names ARCH (MVP §20 L1540)]:

| Family ID | Trait | DISPATCH methods (body schema in `schemas/rpc/nvp/platform-families.v1.cddl`) |
|---|---|---|
| `nv-stx.platform.lifecycle.v1` | `PlatformLifecycleAdapter` | `inventory`, `readiness`, `resource_status`, `plan`, `start`, `observe`, `find_tasks`, `cancel`, `post_change_report`, `export_readiness` |
| `nv-stx.platform.security-signal.v1` | `SecuritySignalSource` | `subscribe` (bounded stream of `SecurityObservation`), `ack`, `health` |
| `nv-stx.platform.policy-advisor.v1` | `RuntimePolicyAdvisor` | `advice_stream` (bounded `AdviceEnvelope`), `heartbeat`, `proposals` (`EnforcementProposal` stream), `proposal_outcome` |
| `nv-stx.platform.clock-quality.v1` | `ClockQualitySource` | `observations` (bounded `ClockQualityObservation` stream), `health` |
| `nv-stx.telemetry.v1` (TEL-owned) | `TelemetrySource`/`ExportSink` | per SEAM-18 §3.28 |

Development owners of each family [ARCH] (CPD §4 L177-L181); this seam's crate and the agent registry are framework
work shared by them:

| Family | Development owner per CPD §4 | Boundary the owner must keep |
|---|---|---|
| `SoftwareIntegrationDescriptor` | Framework with CP-023 product configuration and the selected provider team (L177) | Unsupported or announced vendor interfaces stay explicit; qualify the vendor wire API per release |
| `security-signal`, `policy-advisor`, `EnforcementProposal` | Framework security owners with CP-006/CP-020 observations, CP-018 authorization integration and CP-015/CP-021 transport enforcement (L178) | No identities, roles, namespace grants or key releases; Sentry/Tower inspection coverage qualified separately from direct RDMA and host-introspection coverage |
| `lifecycle` | Deployment/framework owners with CP-023 configuration and affected CP-013/CP-015 providers (L179) | One owner per device/flow/firmware control; node operation never reinterpreted as cluster authority |
| `telemetry`, `clock-quality` | CP-006/CP-020 and the existing trusted-time authority owners (L180) | Vendor best-effort delivery never acknowledges audit or reliable rack state; clock quality never advances retention authority |
| Transport/storage/cache | CP-015 with CP-013/CP-014 and FP-03 owners (L181) | No independent raw-device path or extra mandatory storage engine |

`nvpv/1` DISPATCH [PROPOSED]: frame layout and dispatch header are SEAM-16 §3.19.5's (`family`, `method`,
`request_id`, `deadline_ms`, `correlation`, `trace` = SEAM-18 `TraceContext` v1 of 32 bytes, `body`); this seam does
not restate them. For the `nv-stx.platform.*.v1` families, `correlation` carries the maintenance job `OperationId` or
the `EnforcementProposalId`, and this seam defines only the body:

| Body rule | Value |
|---|---|
| Encoding | deterministic CBOR (RFC 8949), family `body_encoding = cbor-deterministic` in `ext-contract-families.v1.json` |
| Size | ≤ `max_body` from `HELLO_ACK` (default 256 KiB, SEAM-16 §3.19.5) |
| Schema | `schemas/rpc/nvp/platform-families.v1.cddl`, per family and method |
| Unknown keys | integer keys ≥ 1000 are required: an unknown required key ⇒ reject; an unknown key below 1000 is ignored (same rule as §5) |

Stream methods deliver at most 256 items per frame and stop on `DRAIN`; the agent applies backpressure by not
granting further credit (credit window 4 frames) [PROPOSED].

### 3.16 PlatformLifecycleAdapter

[ARCH] Inventory, readiness, dependency/resource status, planned drain, controller task identity, fencing,
activation/restart and post-change evidence/readiness; preserve node/cluster authority and one owner per resource;
never silently seize an absent owner's role (NVI §3 L131). [ARCH] It maps only explicitly supported vendor
SDK/API/CRD operations into existing drain, maintenance and upgrade state machines (ADMIN §9.7 L366). [ARCH] Expose
readiness/drain and resource requirements to the existing controller; do not edit its generated objects behind it
(NVI §2 NVI-04 L43).

```rust
// crates/nv-stx-platform/src/lifecycle.rs   [PROPOSED]
#[async_trait::async_trait]
pub trait PlatformLifecycleAdapter: Send + Sync {
    fn descriptor(&self) -> &SoftwareIntegrationDescriptor;
    /// Bounded, configured targets only; never a scan.
    async fn inventory(&self, req: &InventoryRequest, dl: Deadline) -> Result<PlatformInventory, NvpError>;
    async fn readiness(&self, t: &TargetRef, dl: Deadline) -> Result<ControllerReadiness, NvpError>;
    async fn resource_status(&self, t: &TargetRef, dl: Deadline) -> Result<Vec<ResourceStatus>, NvpError>;
    /// Pure description of effects; no side effects at the owner.
    async fn plan(&self, req: &LifecyclePlanRequest, dl: Deadline) -> Result<LifecyclePlan, NvpError>;
    /// Submits an allowlisted operation to the owner. The task record is journaled before this call.
    async fn start(&self, op: &AuthorizedLifecycleOp, dl: Deadline) -> Result<ControllerTaskRef, NvpError>;
    async fn observe(&self, task: &ControllerTaskRef, dl: Deadline) -> Result<TaskObservation, NvpError>;
    /// Adoption after a crash or uncertain submission: find tasks by correlation/target, never resubmit.
    async fn find_tasks(&self, t: &TargetRef, corr: &Correlation, dl: Deadline) -> Result<Vec<ControllerTaskRef>, NvpError>;
    async fn cancel(&self, task: &ControllerTaskRef, dl: Deadline) -> Result<CancelOutcome, NvpError>;
    /// RuntimeObserved facts after a change: versions, modes, function sets. Never hardware-measured evidence.
    async fn post_change_report(&self, t: &TargetRef, dl: Deadline) -> Result<PostChangeReport, NvpError>;
    /// Publish nv-stx readiness to the owner through its supported mechanism (OD-NVP-16).
    async fn export_readiness(&self, r: &ReadinessExport, dl: Deadline) -> Result<(), NvpError>;
}

pub struct AuthorizedLifecycleOp {
    pub op: LifecycleOpId,
    pub target: TargetRef,                      // node + resource selectors
    pub owner_proof: OwnershipProof,            // owner of DeviceLifecycle (or SteeringDomain) + Operate delegation
    pub task: VendorTaskHandle,                 // pre-assigned, journaled
    pub correlation: Correlation,               // sent to the owner where its API supports client correlation
    pub maintenance_job: OperationId,           // SEAM-17 S/maintenance-jobs
    pub expected: ExpectedState,                // versions/modes the owner should reach
}
pub struct ReadinessExport { pub node: NodeId, pub state: NvStxNodeState, pub safe_for_disruption: bool,
                             pub reasons: Vec<ReasonCode>, pub generation: u64 }
pub enum NvStxNodeState { Serving, Draining, Drained, Fenced, NotServing }
pub enum CancelOutcome { Cancelled, NotCancellable { reason: ReasonCode }, Uncertain }
pub struct TaskObservation { pub phase: TaskPhase, pub vendor_state: BoundedString<64>, pub percent: Option<u8>,
                             pub messages: Vec<BoundedString<256>>, pub foreign_task: bool, pub observed_boottime_ns: u64 }
```

Operation catalogue (`LifecycleOpId`, closed in v1, append-only) [PROPOSED IDs; classes follow ARCH rules cited]:

| Op ID | Class | Resource owner that executes | Disruptive | Notes |
|---|---|---|---|---|
| `inventory.read` | read-only | owner of the queried resource | no | [ARCH] DMS adapter initially read-only (NVI §2 NVI-10 L79) |
| `readiness.read`, `task.observe` | read-only | owner | no | |
| `evidence.collect` | read-only | `rec/bmc-redfish` owner | no | SEAM-13 path; HTTP 2xx is never evidence |
| `firmware.stage` | planned | `DeviceLifecycle` | no (until activation) | [ARCH] distinguish staging, activation, reboot (NVI §2 NVI-11 L85) |
| `firmware.activate` | disruptive | `DeviceLifecycle` | yes | Requires completed drain/fence (§3.17) |
| `os.reprovision` | disruptive, destructive | `DeviceLifecycle` | yes | BFB/flavor change can reprovision the device [ARCH] (NVI §2 NVI-04 L41); local state loss is planned as card replacement |
| `device.reset`, `card.power-cycle` | disruptive | `DeviceLifecycle` | yes | |
| `vendor-service.restart` | disruptive for that service | owner of the service's resources | yes when the service owns a resource that holds an `Active` delegation to nv-stx (drain/fence first); otherwise no | |
| `network.apply-requirements` | planned | `SteeringDomain` | as stated by the owner's `plan` result; treated as yes (full §3.17 sequence) when `plan` cannot state it | Carries SEAM-12 `NetworkRequirementsDeclaration` as opaque canonical bytes |
| `containment.*` | containment | per §3.20 | yes | Only through an `EnforcementProposal` |

| Rule | Tag |
|---|---|
| Show planned effects, target identities, drain/fencing and protection checks, operation/task IDs, cancellation limitations, activation/reboot status, post-change evidence and re-attestation/readiness | [ARCH] (ADMIN §9.7 L366) |
| No arbitrary command forwarding; no assumption that a legacy model equals a new REST/gNMI API | [ARCH] (NVI §2 NVI-10 L79) |
| Generation-specific Redfish paths are discovered through Redfish service discovery and pinned schemas, per platform row | [ARCH] (NVI §2 NVI-11 L83, L85) |
| Kubernetes and an external DPF controller remain optional; bare-package installation and empty-host recovery stay independent | [ARCH] (NVI §2 NVI-04 L43) |
| A node operation is not reinterpreted as cluster authority | [ARCH] (CPD §4 L179) |
| Core package installation does not flash a BFB or reconfigure the NIC | [ARCH] (NVI §2 NVI-11 L85) |

### 3.17 Planned maintenance, task adoption and post-change admission

[ARCH] For planned maintenance: stop new admissions, check replica/EC/quorum and rack-survival constraints, drain or
safely fence in-flight work, checkpoint necessary progress, then let the owner execute the update; track the
owner's task ID across retries; verify firmware/device evidence, identity and resource ownership before returning to
readiness; emergency external containment is a node/device failure, not a fabricated successful drain; controller
access never authorizes customer object operations (NVI §4 L146). [ARCH] Once a vendor operation starts, timeout or
connection loss means an uncertain outcome to reconcile with that owner, never permission to repeat a flash/reset or
take over another controller (ADMIN §9.7 L366).

```mermaid
sequenceDiagram
  participant OP as Administrator / S/maintenance-jobs
  participant AG as nv-stx-agent
  participant TOP as nv-stx-topology offline_safety
  participant R as nv-stx-lb / nv-stx-storage / nv-stx-kms
  participant AD as nv-stx-provider@nvi (lifecycle)
  participant OW as Owner (DPF / Mission Control / BMC)
  participant V as nv-stx-verifier
  OP->>AG: maintenance job (op firmware.activate, node N)
  AG->>AG: ownership check (DeviceLifecycle owner, Operate delegation)
  AG->>R: Drain {Maintenance, StopAdmissions} (stop new admissions)
  R-->>AG: DrainProgress {Draining} (admissions stopped)
  AG->>TOP: offline_safety({N}) incl. replica/EC/metadata/KMS quorum, ingress capacity
  TOP-->>AG: Safe (Unknown ⇒ Unsafe)
  AG->>R: Drain {Maintenance, Full} (revoke capabilities, fence DMA, checkpoint)
  R-->>AG: DrainProgress {Drained, dma_fenced=true, unresolved=[]}
  Note over AG,R: PrepareStop / StopReady {dma_fenced=true} only if the op stops or reboots the role (phase 4)
  AG->>AD: export_readiness(Drained, safe_for_disruption=true)
  AG->>AG: journal ControllerTask {handle H, Requested}
  AG->>AD: start(op, H, correlation C)
  AD->>OW: owner's pinned, supported update/task API (exact Redfish/DPF/Mission Control resources: qualify in M0)
  OW-->>AD: task id T
  AD-->>AG: ControllerTaskRef {H, T}
  AG->>AG: journal {H, Accepted, T}
  loop until terminal
    AG->>AD: observe(T)
    AD-->>AG: Staging / Activating / Rebooting / Completed
  end
  AG->>AD: post_change_report(N)
  AG->>V: re-admission (RefreshTrigger FirmwareChange), fresh evidence
  V-->>AG: Admit
  AG->>AG: ownership diff, capability re-discovery (SEAM-10), matrix binding check
  AG->>R: Resume (ordinary admission, durability, readiness checks)
```

Maintenance phases (persisted in the SEAM-17 operation record of the maintenance job) [PROPOSED]:

| # | Phase | Exit condition | On failure |
|---|---|---|---|
| 1 | `Planned` | Plan shows effects, targets, owner, cancellation limits | Rejected before any effect |
| 2 | `AdmissionStopped` | Every role answers the SCC `Drain {kind: Maintenance, stage: StopAdmissions}` with `DrainProgress {state: Draining}`: new work is refused, while admitted work, capabilities and registrations are kept until phase 4 (SEAM-17 §3.21.1) | Resume, abort job |
| 3 | `SafetyChecked` | `offline_safety` = `Safe` | `NVP_MAINTENANCE_UNSAFE`; resume; abort [ARCH] check replica/EC/quorum and rack-survival constraints (NVI §4 L146); `Unknown` ⇒ `Unsafe` because uncertain domains are never treated as safe (MVP §11 L793 via SEAM-11 §3.15) |
| 4 | `Draining` → `Fenced` | Every role answers the SCC `Drain {kind: Maintenance, stage: Full}` with `DrainProgress {state: Drained, dma_fenced = true, unresolved = []}` (SEAM-17 §3.21.1); a `Draining` report with a non-empty `unresolved` keeps the phase open. Only where the operation stops or reboots the role (`firmware.activate`, `os.reprovision`, `device.reset`, `card.power-cycle`) does the agent then send `PrepareStop` and wait for `StopReady { dma_fenced = true }` | Stay fenced; abort only by explicit resume |
| 5 | `Checkpointed` | Required job progress checkpointed (SEAM-16 jobs, SEAM-24 backup) | Abort |
| 6 | `HandedToOwner` | Task record `Requested` journaled, then `start` returns `Accepted{T}` | `Uncertain` (step 8) |
| 7 | `OwnerTaskRunning` | Owner reports `Completed` | `Failed`: node stays fenced; operator decides |
| 8 | `OwnerOutcomeUncertain` | `find_tasks(C)` resolves the task, or the operator records the outcome | Never resubmitted; `NVP_VENDOR_OUTCOME_UNCERTAIN` |
| 9 | `PostChangeVerification` | Fresh device evidence admitted; service identity valid; ownership diff clean; capability re-discovery done; matrix binding re-evaluated | Readiness held; `NVP_POST_CHANGE_UNVERIFIED`; drift ⇒ `Disputed` |
| 10 | `Readmitted` → `Ready` | Ordinary admission, durability and readiness checks pass | Not ready |

```rust
// crates/nv-stx-platform/src/lifecycle.rs   (journal 0x80A2) [PROPOSED]
pub struct ControllerTaskRecord {
    pub handle: VendorTaskHandle,              // ReconcileRef::VendorTask { owner, task: handle } (SEAM-20)
    pub owner: OwnerId,
    pub node: NodeId,
    pub op: LifecycleOpId,
    pub correlation: Correlation,              // 16 bytes; equals the maintenance job operation ID
    pub vendor_task_id: Option<BoundedString<256>>, // Redfish task URI, DPF object name+uid, controller job id
    pub phase: TaskPhase,                      // Requested | Accepted | Staging | Staged | Activating | Rebooting | Completed | Failed | Cancelled | Uncertain
    pub submissions: u8,                       // 1; a second submission is only legal while phase == Requested and the owner proved absence
    pub last: Option<TaskObservation>,
    pub maintenance_job: OperationId,
}
```

```mermaid
stateDiagram-v2
    [*] --> Requested: journaled before start()
    Requested --> Accepted: owner returned task id
    Requested --> Uncertain: crash, timeout or connection loss after submission
    Uncertain --> Accepted: find_tasks(correlation) located it
    Uncertain --> Requested: owner proves no such task exists (NotCommitted)
    Accepted --> Staging
    Staging --> Staged
    Staged --> Activating
    Activating --> Rebooting
    Rebooting --> Completed
    Accepted --> Failed
    Activating --> Failed
    Accepted --> Cancelled: cancel() before the owner's unsafe boundary
    Completed --> [*]
    Failed --> [*]
    Cancelled --> [*]
```

| Rule | Tag |
|---|---|
| Write-ahead: the task record is journaled `Requested` before `start`; agent restart replays it and reconciles with `find_tasks` | [PROPOSED] implementing [ARCH] track the owner's task across retries (NVI §4 L146) |
| A task in `Uncertain` is never resubmitted unless the owner proves absence (`Reconciled::NotCommitted`, SEAM-20 §3.17); if the owner cannot correlate, the operator records the outcome | [ARCH] never repeat a flash/reset (ADMIN §9.7 L366) |
| Adapters declare `correlation_support: ClientCorrelation / TargetScan / None` in each `SupportedOperation`; `None` ⇒ the operation is disabled for automated maintenance and offered only as an operator-observed workflow | [PROPOSED] (OD-NVP-12) |
| Emergency external containment (owner or fabric isolates the card without a drain) is reported to SEAM-11 as node failure; the maintenance job, if any, becomes `Failed(ExternalContainment)`; no "drained" status is fabricated | [ARCH] (NVI §4 L146; MVP §3 L212) |
| Interrupted maintenance before activation returns through `Resume` only after a fresh readiness check; after activation, phase 9 is mandatory | [ARCH] verify evidence/identity/ownership before readiness and resume only after ordinary checks (NVI §4 L146; ADMIN §9.7 L366); tested by acceptance item 4 (NVI §6 L173) and ADMIN §9.7 L368; before/after split [PROPOSED] |
| The card's unreliable wall clock (fsp01) never decides task timeouts; deadlines use the monotonic clock | [PROPOSED] (brief §6 fact) |

### 3.18 SecuritySignalSource

[ARCH] Authenticated source, device/workload binding, event/schema ID, timestamp/expiry, sequence/gaps, policy
generation and mapping confidence; deduplicate and reject stale/replayed events; tenant association needs a trusted
binding, and an arbitrary process name, IP or log field is insufficient (NVI §3 L128). [ARCH] Correlate admitted
workload identities without treating a security event as a login (NVI §2 NVI-01 L23). [ARCH] Process arguments,
paths and connection relationships are sensitive; unresolved mappings stay system-only (NVI §2 NVI-03 L35).

```rust
// crates/nv-stx-platform/src/security.rs   [PROPOSED]
pub struct SecurityObservation {
    pub source: AdapterInstanceRef,            // admitted installation + descriptor version
    pub source_auth: SourceAuth,               // MutualTls { peer } | Oidc { issuer } | LocalPeerCred { uid } | VendorSigned { key_id }
    pub schema: EventSchemaId,                 // vendor schema name + pinned version
    pub event_id: BoundedBytes<64>,            // vendor event ID, or SHA-256 of the canonical event when absent
    pub sequence: Option<u64>,
    pub gap: Option<GapInfo>,                  // { from_seq, to_seq } or { lost_count }
    pub event_time_ms: Option<u64>,            // vendor time (advisory while time is unqualified, OD-NVP-11)
    pub received_boottime_ns: u64,
    pub max_age_ms: u32,                       // after which the observation is stale for decisions
    pub subject: SubjectBinding,
    pub category: SignalCategory,              // ProcessIntegrity | HostMemory | NetworkPolicy | AgentRuntime | InspectionFinding | DeviceHealth
    pub severity: Severity,                    // Info | Low | Medium | High | Critical
    pub policy_generation: u64,                // vendor/advisor policy generation that produced it
    pub sensitivity: Sensitivity,              // SystemRestricted (default) | ScopeVisible
    pub detail: BoundedJson<4096>,             // redacted per profile; arguments/paths/peers only when the profile allows
}
pub struct SubjectBinding {
    pub device: Option<DeviceRef>,             // enrolled device (SEAM-13 inventory association)
    pub host: Option<HostRef>,
    pub workload: Option<WorkloadIdentityRef>, // admitted workload/service identity
    pub scope: Option<ScopeRef>,               // namespace/tenant only through a trusted binding
    pub basis: BindingBasis,                   // EnrolledIdentity { ref } | AdmittedWorkload { ref } | Unresolved
    pub confidence: MappingConfidence,         // Exact | Derived { rule } | Unresolved
}
```

| Rule | Tag |
|---|---|
| Duplicate `(source, event_id)` within the replay window (default 24 h or 1,048,576 entries per source, whichever is smaller) is dropped and counted | [ARCH] dedupe (NVI §3 L128); window [PROPOSED] |
| An observation older than `max_age_ms` at receipt, or with a sequence number below the source's high-water mark, is rejected as stale/replayed (`NVP_SIGNAL_REJECTED`, reason) | [ARCH] (NVI §3 L128) |
| `basis = Unresolved` keeps `sensitivity = SystemRestricted` and `scope = None`; it may drive only system-scope advice | [ARCH] (NVI §2 NVI-03 L35; MVP §16 L1107) |
| Observations are not principals, roles, namespace grants or proof of tenant confidentiality | [ARCH] (MKT §9 L448) |
| A security observation, Sentry event or GPU attestation never substitutes for DPU device evidence | [ARCH] (NVI §2 NVI-12 L91) |
| Observations are bound to enrolled host/device/workload identity before any scoped use | [ARCH] (NVI §2 NVI-03 L35) |
| `source_auth` records the transport actually qualified for that source; it is never inferred from a vendor client library. OpenShell 0.1.6's documented Rust/Tonic client uses HTTPS/OIDC and does not support mTLS client certificates, so an OpenShell-backed source is `Oidc` unless M0 qualification proves otherwise | [ARCH] (NVI §2 NVI-01 L21, L23); variant choice [PROPOSED] |

### 3.19 RuntimePolicyAdvisor

[ARCH] Bounded additional-denial or step-up advice under a configured policy and explicit freshness/outage rules;
no role creation, credential minting, ACL expansion or direct key release; advice runs outside metadata
transactions, and final authority is checked at the existing commit/release boundary (NVI §3 L129). [ARCH] A
profile that requires fresh security approval stops affected operations when freshness expires; it never silently
downgrades to uninspected access (NVI §4 L148).

```rust
// crates/nv-stx-platform/src/security.rs   [PROPOSED]; Advice/AdditionalDenial are SEAM-14 types
pub struct AdviceEnvelope {
    pub advice: nv_stx_auth::Advice,           // Deny(AdditionalDenial) | StepUp { min_aal, scope, expires_at_ms }
    pub advisor: AdapterInstanceRef,
    pub basis: Vec<ObservationRef>,            // ≤ 16
    pub advisor_generation: u64,
    pub ttl_ms: u32,                           // ≤ policy.max_advice_ttl_ms
}
pub struct AdvisorPolicy {                     // system configuration of the installation (PCFG descriptor)
    pub mode: AdvisorMode,                     // Disabled | Advisory | RequiredFresh { freshness_ms }
    pub max_advice_ttl_ms: u32,                // default 3_600_000
    pub max_active_denials: u32,               // default 4_096 per node
    pub allowed_scopes: Vec<DenialScopeKind>,  // Namespace | Bucket | Object | Principal | ServiceInstance
    pub affected_operations: Vec<ActionClass>, // for RequiredFresh: which operations stop on expiry
}
pub trait RuntimePolicyAdvisor: Send + Sync {
    fn descriptor(&self) -> &SoftwareIntegrationDescriptor;
    /// Pushes advice; never called synchronously inside a metadata transaction.
    fn advice_stream(&self) -> BoxStream<'static, AdviceEnvelope>;
    /// Liveness of the approval source used by RequiredFresh.
    fn heartbeat(&self) -> BoxStream<'static, AdvisorHeartbeat>;
}
```

| Rule | Tag |
|---|---|
| The agent validates an envelope (advisor admitted, scope allowed, TTL bounded, scope resolved through a trusted binding) and forwards it to the local kernels over the supervisor channel (`AdviceSetUpdate`, §3.6); the kernel holds the active advice set in memory and consults it at L6 | [ARCH] L6 additional denials (SEAM-14 §3.17 citing NVI §3 L129); transport [PROPOSED] |
| An expired denial no longer applies and never becomes an allow | [ARCH] (SEAM-14 `AdditionalDenial` rule; NVI §3 L129) |
| `RequiredFresh`: when the newest heartbeat is older than `freshness_ms`, the listed operations fail with `NVP_SECURITY_FRESHNESS_EXPIRED` (kind `freshness_unavailable`) until fresh again | [ARCH] (NVI §4 L148) |
| `Advisory` (default when enabled): advisor loss removes no denial early and adds none; the gap is visible | [ARCH] optional observability degrades with visible gaps (NVI §4 L148) |
| Advice is node-local by default; a cluster-wide denial is an AUZ policy change or an approved `AddDenial` proposal (§3.20) | [PROPOSED] (OD-NVP-08) |
| Neither telemetry ingestion nor an external policy engine can mint an authentication result or override `AuthenticationProvider`, CP-018 or the broker | [ARCH] (MKT §9 L454) |

### 3.20 EnforcementProposal lifecycle

[ARCH] Allowlisted containment action, trusted target/scope, reason/evidence, current generation and expiry; kernel
revalidation plus the selected device/network owner executes it; no generic shell/OPA command-to-root bridge,
object deletion, retention reduction or key export (NVI §3 L130). [ARCH] Map containment to current CP-015
transfer grants, device endpoints and registered ranges; revoking an application token or receiving a timeout is
not physical DMA completion; drain, invalidate/revoke the qualified registration or fence the device before
freeing/reusing memory (NVI §5 L156).

```rust
// crates/nv-stx-platform/src/enforcement.rs   [PROPOSED]
pub struct EnforcementProposal {
    pub id: EnforcementProposalId,             // NVP-local 16-byte handle assigned by nv-stx-agent when Received (§3.2)
    pub source: AdapterInstanceRef,
    pub action: ContainmentAction,
    pub target: TrustedTarget,
    pub reason: BoundedString<256>,
    pub evidence: Vec<ObservationRef>,         // ≤ 16
    pub basis: GenerationSet,                  // generations the proposal was computed against
    pub created_boottime_ns: u64,
    pub expires_after_ms: u32,                 // relative; ≤ policy.max_proposal_ttl_ms (default 900_000)
    pub requested_duration_ms: Option<u32>,    // for time-bounded effects (denials, quarantines)
}
pub enum ContainmentAction {                   // closed allowlist (v1)
    AddDenial { scope: DenialScope, actions: Option<Vec<ActionId>> },
    RequireStepUp { scope: DenialScope, min_aal: u8 },
    RevokeTransferGrants { scope: TransferScope },     // CP-015 grants, endpoints, registered ranges
    DrainServiceInstance { instance: InstanceRef },
    QuarantineFlow { steering: ResourceOwnerRef, selector: FlowSelector },
    IsolateNode { node: NodeId },                       // executed by DeviceLifecycle/SteeringDomain owner; treated as node failure
    SuspendAdapter { installation: InstallationRef },
}
pub enum TrustedTarget {                       // resolved only from trusted bindings, never from a log field
    Scope(ScopeRef), Principal(PrincipalId), ServiceInstance(InstanceRef),
    TransferGrants(TransferScope), Flow(ResourceOwnerRef), Node(NodeId), Installation(InstallationRef),
}
pub struct GenerationSet { pub policy_generation: u64, pub target_generation: u64, pub ownership_generation: Option<u64> }
```

Executors (resolved from the registry and the action; never chosen by the proposer) [PROPOSED; executor principle ARCH (NVI §3 L130)].
The agent reaches the kernel of the affected service with `ProposalRevalidate` and `ProposalExecute` and receives
`ProposalOutcome` over the supervisor channel (§3.6):

| Action | Validated by | Revalidated by | Executed by | Effect is |
|---|---|---|---|---|
| `AddDenial`, `RequireStepUp` | nv-stx-agent | Kernel (AUZ L6) in nv-stx-lb/nv-stx-storage | Kernel | Time-bounded additional denial |
| `RevokeTransferGrants` | nv-stx-agent | Kernel + CP-015 (current grants, registered ranges) | CP-015 in the affected service | Grants revoked, registrations invalidated/fenced; memory kept pinned until fence succeeds |
| `DrainServiceInstance` | nv-stx-agent + `offline_safety` | Kernel of that instance | nv-stx-agent supervisor (SCC `Drain {kind: Enforcement, stage: Full}`, complete on `DrainProgress {state: Drained}`, SEAM-17 §3.21.1) | Safe drain; `Unsafe` ⇒ `Rejected(UnsafeDrain)` |
| `QuarantineFlow` | nv-stx-agent (ownership) | n/a (no customer authority) | `SteeringDomain` owner through its adapter | Owner-side flow change |
| `IsolateNode` | nv-stx-agent (ownership) | n/a | `DeviceLifecycle` or `SteeringDomain` owner | Node failure under the durability protocol |
| `SuspendAdapter` | nv-stx-agent | n/a | nv-stx-agent | Adapter fenced (authority and new work) |

Forbidden, rejected at schema level (`NVP_PROPOSAL_ACTION_FORBIDDEN`): object or version deletion, retention or
legal-hold reduction, key export/release, role/credential/ACL creation or expansion, arbitrary command/shell/OPA bridge
[ARCH] (NVI §3 L129-L130; MVP §12 L876); routing rewrite and hardware-policy changes such as a firmware flash [ARCH]
(a signal/advisor cannot directly rewrite authorization, routing or hardware policy, ADMIN §9.7 L364); object
placement rewrite [ARCH] (nv-stx owns object placement, NVI §2 NVI-16 L119). Representing all of these as
unrepresentable schema variants rather than runtime checks is [PROPOSED].

```mermaid
stateDiagram-v2
    [*] --> Received
    Received --> Rejected: schema, forbidden action, unadmitted source, unresolvable target
    Received --> Validated: allowlisted, target resolved via trusted binding, generations current
    Validated --> AwaitingApproval: action class policy = operator-approval
    Validated --> Revalidating: action class policy = auto
    AwaitingApproval --> Revalidating: administrator approves
    AwaitingApproval --> Rejected: administrator rejects
    Revalidating --> Rejected: kernel/owner revalidation fails (authority, protection, grants, stale generation)
    Revalidating --> Executing: executor = registry owner
    Executing --> Executed: owner/kernel reports effect
    Executing --> Failed
    Executing --> Uncertain: owner timeout or connection loss (reconcile, never repeat)
    Executed --> Lifted: duration ends or administrator lifts (isolation: owner restores + re-admission)
    Received --> Expired
    Validated --> Expired
    AwaitingApproval --> Expired
    Validated --> Superseded: newer proposal for the same target generation
```

| Rule | Tag |
|---|---|
| Each action class has a policy `Disabled / OperatorApproval / Auto { max_duration_ms }`; default `Disabled` for every class; `AddDenial` and `RequireStepUp` may be set to `Auto` by a system administrator | [PROPOSED] (OD-NVP-07) |
| A proposal whose `basis` generation differs from the current target, policy or ownership generation at revalidation is `Rejected(StaleGeneration)`; the source may propose again | [ARCH] current generation (NVI §3 L130) |
| An expired proposal never executes; expiry is evaluated on the monotonic clock from receipt | [ARCH] expiry (NVI §3 L130); clock [PROPOSED] |
| `RevokeTransferGrants` completes only after physical drain/invalidate/fence; pins are preserved until then; stale rkeys/tokens and delayed completions are tested against the exact SDK behaviour | [ARCH] (NVI §5 L156; MVP §12 L876) |
| `IsolateNode` and any owner-side emergency containment are recorded as node/device failure, not as a drain | [ARCH] (NVI §4 L146) |
| Proposal records, approvals and outcomes are audited (SEAM-18; `nvp.proposal.*` kinds, §3.30) and journaled (`0x80A3`) | [ARCH] audit administrator changes (MVP §3 L270); journal [PROPOSED] |
| A security finding may add a scoped denial but cannot supply object grants | [ARCH] (MVP §12 L876; NVI §2 NVI-02 L29) |

### 3.21 TelemetrySource / ExportSink boundary

[ARCH] Reuse CP-006/CP-020 bounded schemas, provenance, scoped filtering, backpressure, gaps and actual cadence;
keep protected audit, billing and reliable delivery acknowledgments separate from best-effort vendor exports (NVI §3
L132). [ARCH] Report slower measurements as slower; do not manufacture 30 Hz evidence by repeating a one-second
sample; prevent duplicate counter accounting and high-cardinality leaks; a Prometheus scrape is not a durable audit
acknowledgment (NVI §2 NVI-06 L55). The observation type and merge rules are SEAM-18 §3.28 (`VendorObservation`).
This seam owns only [PROPOSED]:

| NVP-owned item | Content |
|---|---|
| Descriptor `coverage.cadence` | Declared and measured source cadence per counter family; the measured value replaces the declared one in status |
| Counter-identity ownership | Each vendor counter family has one producing integration per node; when both DTS and CP-015 can report the same NIC/DOCA counter, the descriptor names which is authoritative and the other is suppressed (no double accounting) |
| Baseline relationship | The DTS pod, if present, is a baseline service; the nvi-06 adapter reads one of DTS's documented export paths (Prometheus, Fluent Bit, OpenTelemetry or remote-write [ARCH] NVI §2 NVI-06 L53), selected and pinned per descriptor; the Telemetry Exporter C API/IPC is a producer path into DTS, not a read path. Which path the fsp01 DTS pod (DOCA 3.5.0098, D26) actually exposes: qualify in M0. The adapter never restarts, reconfigures or disables DTS unless it is the delegated owner |
| Fleet/fabric metrics (NetQ, UFM) | Carry their actual cadence and timestamps; InfiniBand and Ethernet/RoCE capabilities stay separate [ARCH] (NVI §2 NVI-16 L119) |

### 3.22 ClockQualitySource boundary

[ARCH] `ClockQualitySource` reports clock domain, offset, uncertainty, synchronization state and discontinuities;
the existing trusted-time authority decides whether that evidence is suitable; accurate PTP is not automatically
authenticated, rollback-resistant time; do not run competing clock servos or change time to expire Object Locks;
loss of qualified time preserves the refusal of unsafe expiry/deletion (NVI §2 NVI-08 L67). [ARCH] Observations feed
existing time policy rather than advancing retention authority directly (NVI §3 L133; ADMIN §9.7 L364).

```rust
// crates/nv-stx-types/src/platform.rs (SEAM-02 §3.7a; semantics here)   [PROPOSED] (OD-NVP-14, OD-NVP-19 (b) = SEAM-01 OD-WS-20 (b))
// defined in nv-stx-types, re-exported by nv-stx-platform (`clock`) and nv-stx-locks; field-identical to SEAM-06 §3.15.4
pub struct ClockQualityObservation {
    pub clock_id: String, pub domain: String,
    pub offset_ns: i64, pub uncertainty_ns: u64,
    pub sync_state: SyncState,                 // Locked | Holdover | Freerun | Unknown
    pub discontinuity: bool,
    pub provenance: EvidenceProvenance,        // adapter, source servo, owner of clock/<domain>
    pub observed_boottime_ns: u64,
}
// crates/nv-stx-platform/src/clock.rs   [PROPOSED]: the adapter trait stays here
pub trait ClockQualitySource: Send + Sync {
    fn descriptor(&self) -> &SoftwareIntegrationDescriptor;
    fn observations(&self) -> BoxStream<'static, ClockQualityObservation>;
}
```

| NVP-owned item | Rule | Tag |
|---|---|---|
| `ClockServo` record per clock domain | Exactly one owner (Firefly/linuxptp, OS time daemon, or `platform-os` with no servo); nv-stx never holds it | [ARCH] (NVI §2 NVI-08 L67; NVI §4 L142) |
| SEAM-19 `[time] servo_owner` | Must equal the registry owner of `clock/system`; SEAM-19's string value maps to an `OwnerId` (`"platform"` ⇒ `OwnerId(3)` `platform-os`; any other value names an `OwnerRecord.instance`); mismatch ⇒ `Disputed` | [PROPOSED] |
| Firefly support statements | BF4 Firefly under DPF is not assumed from generic BlueField statements | [ARCH] (NVI §2 NVI-08 L65) |
| Effect on LK | Observations cannot set a retention frontier or independently advance retention authority; LK decides whether the evidence is suitable. LK's stricter rule that observations may only raise uncertainty, mark discontinuity or raise an alarm, and never qualify time, is a SEAM-06 choice | [ARCH] frontier and retention authority (ADMIN §9.7 L364; CPD §4 L180; NVI §3 L133), trusted-time authority decides (NVI §2 NVI-08 L67); stricter rule [PROPOSED] (SEAM-06 §3.15.4 rule 7) |

### 3.23 Inspection-gateway (Tower) profile and inspection coverage

[ARCH] Keep the baseline ingress topology unchanged: HAProxy forwards TCP to an active nv-stx-lb, which terminates
TLS; Tower inspection is a separately enabled profile with explicit certificates, trust recipients, routing and
failure semantics; qualify SNI/authority, signed Host/path/query/headers, encoded keys, presigned URLs, multipart,
range, streaming signatures/trailers, checksums and connection reuse; a proxy's authenticated workload context may
supplement policy but cannot replace SigV4 or namespace authorization; re-encrypt forwarded control traffic (NVI §5
L152). [ARCH] Report separate coverage for HTTP control, HTTPS plaintext, RDMA payload, local IPC and host-memory
observations; a deployment requiring full payload inspection uses a qualified path providing it or rejects that
profile/operation; it cannot claim full inspection while enabling a bypass (NVI §5 L154). [ARCH] Sentry/Tower is
announced with planned early-2027 availability and no public versioned SDK; adapters are reserved, not invented
(NVI §2 NVI-01 L19; NVI §2 NVI-02 L27-L29).

```rust
// crates/nv-stx-platform/src/coverage.rs   [PROPOSED]
pub enum IngressProfile { BaselineTcp, InspectionGateway { gateway: IntegrationId, profile_rev: u32 } }
pub enum CoveredPath { HttpControl = 1, HttpsPlaintext = 2, RdmaPayload = 3, LocalIpc = 4, HostMemory = 5 }
pub struct PathCoverage {
    pub path: CoveredPath,
    pub state: CoverageState,                  // Inspected { by } | PassThrough | Uninspected | NotApplicable | Unknown
    pub ops_total: u64, pub ops_inspected: u64,// counted, not assumed
    pub bypass: Option<BypassDecl>,            // e.g. direct cuObject/NIXL RDMA payloads bypass the HTTP gateway
}
pub struct InspectionCoverageReport {
    pub profile: IngressProfile,
    pub scope: CoverageScope,                  // node | ingress group | namespace (filtered)
    pub window: (u64, u64),                    // monotonic window with wall-clock quality flag
    pub paths: [PathCoverage; 5],
    pub plaintext_recipients: Vec<RecipientRef>, // every component that sees plaintext (gateway, nv-stx-lb, ...)
    pub claim: CoverageClaim,                  // Full | Partial | None
    pub confidential_recipient_approval: Option<RecipientApprovalRef>, // reserved for CONF (C-stage); always None in baseline
}
pub enum InspectionRequirement { None, RequiredForPaths(Vec<CoveredPath>) }
```

| Rule | Tag |
|---|---|
| `claim = Full` only if every enabled path is `Inspected` and no `bypass` is enabled; otherwise `Partial` or `None` | [ARCH] (NVI §5 L154) |
| Under `RequiredForPaths`, an operation that would use an uncovered path (for example direct RDMA) is moved to a qualified covered path before dispatch or rejected with SEAM-09's `TR_INSPECTION_NOT_COVERED` (kind `unsupported_feature`, retry `reselect` to a qualified inspecting path, then surfaced; SEAM-09 §6, SEAM-20 §3.6); a profile that cannot cover it is rejected at configuration (`NVP_INSPECTION_PROFILE_UNSUPPORTED`) | [ARCH] select a covered path or reject the operation/profile (NVI §5 L154; MVP §12 L876); codes [PROPOSED] |
| Never assert that transparent HTTPS interception accelerates or inspects all RDMA traffic | [ARCH] (NVI §5 L154) |
| Tower findings may add a scoped denial; they never supply object grants or replace CP-018 | [ARCH] (NVI §2 NVI-02 L29) |
| Plaintext recipients are recorded for every profile; the confidential layer must explicitly approve each plaintext recipient (future CONF scope); this seam only keeps the fields and the security-profile tag | [ARCH] (NVI §2 NVI-02 L29; NVI §5 L160; MVP §12 L876 "the confidential layer separately admits every plaintext observer"; FUTURE-FEATURES §Shared requirements L208); field-only scope [PROPOSED] |
| Traffic visibility (Flow Inspector) does not identify an authorized tenant, decrypt TLS or prove semantic coverage of RDMA object transfers | [ARCH] (NVI §2 NVI-07 L61) |
| Coverage is published through TEL (SEAM-18 §3.28) and the management API; tenants see only their own scope | [ARCH] (ADMIN §9.7 L364; NVI §3 L136) |

### 3.24 Embedded-BlueField coexistence profile

[ARCH] Add an optional qualified embedded-BlueField profile for the scoped pooled TLS/RDMA load balancer and rack
telemetry publisher; hardware presence does not prove spare capacity or permission to install nv-stx (MVP §19
L1392). [ARCH] Admit it only after documenting the exact SKU and Arm execution mode, the operator/OEM-supported
installation and upgrade path, approved OS/BSP/firmware/DOCA/certificates and reserved resources for mandatory
networking/security/management functions; identify who owns flow rules, port configuration and device lifecycle
before co-location; an OEM-managed DPU must not introduce a mandatory external orchestration runtime into the
storage service (MVP §19 L1394).

Admission checklist (`EmbeddedProfileAdmission`, evaluated by nv-stx-agent before the lb role is assigned)
[PROPOSED form of the ARCH items]:

| # | Check | Source |
|---|---|---|
| 1 | The owners of `DeviceLifecycle` and `SteeringDomain` (flow rules, port configuration) are recorded, with their records `Assigned`, before the lb role is assigned | [ARCH] (MVP §19 L1394) |
| 1a | nv-stx's delegations on this profile are those OD-NVP-20 selects; default (b): `Use` on one dedicated SF/VF, `Allocate{quota}` on its queues and `Operate{readiness.read, task.observe}` through the owner's adapter | [PROPOSED] (OD-NVP-20) |
| 2 | Matrix row with `placement_profile = prod-embedded-ingress` (SEAM-19 §3.3 profile id; card class `embedded-ingress`) and exact SKU/mode/BSP/firmware/DOCA exists (Production rows need evidence) | [ARCH] (MVP §19 L1394, L1408); profile id [PROPOSED] (SEAM-19 §3.3) |
| 3 | Baseline declaration includes the mandatory infrastructure/security services; their reserve is outside every nv-stx budget | [ARCH] (MVP §19 L1394; NVI §4 L144) |
| 4 | No client GPU workload receives infrastructure credentials, TLS keys or another namespace's data | [ARCH] (MVP §19 L1394) |
| 5 | Tray cache/boot drives are not enrolled (no `WritableDisk` delegation to CP-014 on this profile) | [ARCH] (MVP §3 L82; MVP §18 L1316) |
| 6 | Physical rack truth: SEAM-11 rack tag stays the compute rack | [ARCH] (MVP §19 L1400) |
| 7 | Tray/DPU reset is a planned-maintenance or node-failure event for both the compute client's connectivity and nv-stx ingress (drain and fence accordingly) | [ARCH] (MVP §19 L1398) |
| 8 | The physical BlueField and its execution mode are recorded from inventory of the actual tray; Mission Control noDPU/DPU mode settings and management-address counts are not counts of physical BlueFields and never stand in for that inventory | [ARCH] (MVP §19 L1392) |
| 9 | Deployment path is the qualified signed/systemd bundle unless a separately validated DPF integration is chosen; DPF's BF4 status (Beta, selected partners/customers, restricted software/firmware) is a release gate, and neither DPF nor Kubernetes becomes mandatory | [ARCH] (MVP §19 L1396; NVI §2 NVI-04 L39, L43) |

[ARCH] Failure of any coexistence gate leaves the shared ingress-only DPU profile as the supported option, without
changing object formats or console contracts (MVP §18 L1316; MVP §19 L1398).

The architecture requires that the owners of flow rules, port configuration and device lifecycle be identified
before co-location (MVP §19 L1394) but does not say which party that is on an OEM-managed compute-tray BF4 or what,
if anything, nv-stx may be delegated there. That split is open: OD-NVP-20.

### 3.25 Dedicated KMS card lifecycle

[ARCH] The KMS trusted boundary includes the dedicated card's firmware, the authorized KMS administrators and
BMC/firmware-management authority; configure restricted/host-isolation mode, IOMMU/DMA restrictions,
management-network separation, signed boot/update policy and controlled debug/RShim/BMC access before admitting the
card (MVP §10 L665). [ARCH] Three independent KMS members normally, across three racks where they exist (MVP §10
L676).

| Rule | Tag |
|---|---|
| On a `kms-card`, the owner of `DeviceLifecycle` and of `rec/*` must have `trust_boundary = InsideKmsBoundary`; assigning an owner outside the boundary (for example a general fleet controller not admitted into it) is rejected | [ARCH] boundary content (MVP §10 L665); check [PROPOSED] |
| Planned maintenance of a KMS member runs `offline_safety` including the KMS voter group; only one member is offline at a time unless the five-member profile allows two | [ARCH] quorum and placement (MVP §10 L676); one-at-a-time [PROPOSED] |
| No advice, security signal or `EnforcementProposal` can export or release keys | [ARCH] (NVI §3 L129-L130; NVI §2 NVI-12 L91) |
| No adapter admitted on a KMS card holds the `KubernetesApi` or `HostMemoryDma` privilege, and no adapter there has any path to key material | [PROPOSED], derived from the boundary's IOMMU/DMA restrictions and controlled access (MVP §10 L665) |
| After any firmware/BSP change on a KMS card, the member is re-admitted with fresh evidence before it rejoins quorum | [ARCH] (MVP §3 L276, L278) |
| Emergency containment of a KMS card is a member loss for quorum accounting | [ARCH] (NVI §4 L146; MVP §10 L676) |

### 3.26 Management, CLI and console projections

[ARCH] Reuse the system package/installations, configuration schemas, validation, lifecycle and runtime inspection
APIs; node `/capabilities` and `/services` project integration state; `S/qualification-manifests` links evidence;
`/v1/operations`, installation `/jobs`, `S/maintenance-jobs` and `S/upgrades` carry the declared operations; no
separate integration control plane, universal vendor-command endpoint or mandatory new CP provider (ADMIN §9.7
L358). Routes are registered by SEAM-17; NVP supplies bodies [PROPOSED where marked]:

| Route (owner MGT) | NVP body | Authority | Tag |
|---|---|---|---|
| `GET /v1/system/nodes/{node_id}/resource-ownership` (`Builtin` at node authority, served by the agent; `{node_id}` other than self ⇒ `not_found`, SEAM-17 §3.12, §3.20) | Records, owners, delegations, `registry_generation` | Node administrator (`node.admin`) at node authority; read-only for `node.read-only` (SEAM-14 §3.19 node roles) | [PROPOSED] (OD-NVP-03, closed in draft (a), 0.4; generic core: served on both profiles, §3.31) |
| `PUT/PATCH .../resource-ownership` (`If-Match`, idempotency key) | Assign/release/transfer, grant/revoke delegation, resolve dispute | Node administrator (`node.admin`) at node authority, the node-scope form of the system administrator ADMIN names; cluster system administrators act on ownership only through the `S/config` ownership section below | [PROPOSED]; administrator-configured ownership [ARCH] (ADMIN §9.3 L307) |
| `GET/PUT .../platform-baseline` (same route class) | `PlatformBaselineDeclaration`, last `CoexistenceReport` | `node.admin` at node authority; read-only for `node.read-only` | [PROPOSED] |
| Node `/capabilities`, `/services` | §3.12 projections | Session; tenants filtered | [ARCH] (ADMIN §9.7 L358, L362) |
| `S/config` (desired configuration) | Cluster-desired ownership section | Super administrator | [ARCH] route (ADMIN §9.3 L305); section [PROPOSED] (OD-NVP-03 (a)) |
| `S/qualification-manifests`, `/{manifest_id}/artifacts` | `PlatformMatrixRow` and evidence links | System administrator | [ARCH] (ADMIN §9.3 L306) |
| `S/maintenance-jobs`, `/v1/operations`; `POST /v1/operations/{operation_id}/approve` and `/reject` (SEAM-17 §3.12) | Maintenance phases, `ControllerTaskRecord` view, proposals as operations of kind `platform.enforcement-proposal`, approved or rejected through those two routes | System administrator | [ARCH] (ADMIN §9.7 L358); proposal kind and approval routes [PROPOSED] (OD-NVP-07) |
| System installations `/status`, `/health`, `/jobs` | `IntegrationStatus` | System administrator | [ARCH] (ADMIN §9.7 L358) |

**The resource-ownership GET body, view v1** [PROPOSED] (#1260, S1.6 S6j; ruling by lane nv-stx8, SEAM-26 owner):
- **Source.** The agent serves its live ownership registry, built from `nv_stx_platform::ownership::m0_baseline()`.
  `Registry::snapshot()` reads the records and the generation under one read lock. On a card today that is one record:
  `clock-servo/system`, owned by `platform-os`, with nv-stx delegated `observe`.
- **Fields.** `node_id` and `registry_generation`.
  - `owners`: every owner id a record or delegation names, ascending by number, without 0. The §3.4 well-known ids carry
    their name: 1 `nv-stx`, 2 `operator-manual`, 3 `platform-os` (`nv_stx_mgmt_api::ownership::owner_name`, #1577); the
    others are null. The M0 clock servo's owner is 3, as `nv_stx_types::platform::OwnerId::PLATFORM_OS` and the
    committed fsp01 registry (`tests/benchmarks/m0/platform/fsp01-registry.v0.json`) record it.
  - `records`: sorted by `PlatformResourceKind::name()`, then by resource, compared as byte strings. Each record has
    `kind`, `resource`, `generation`, `state`, `owner_id` and `delegations {delegate_id, rights, active}`.
- **Encoding.** u64 values are decimal strings. `rights` is one closed snake_case word (`observe|use|own`); future quota
  and operations go in separate additive fields. The `ETag` is `"<registry_generation>"`.
- **Wire text.** `name()`, the state words and the rights words are append-only wire text, and a rename is a new view
  version. `active: bool` stays, and a later delegation `state` goes beside it. The §3.5 fields the code does not hold
  yet are added later, additively.
- **As built.** The GET needs `node.admin`, so the `node.read-only` read in the table above is not served yet.

`nv-stxctl` command group [PROPOSED] (grammar owned by SEAM-17):

```text
nv-stxctl node ownership list|show <selector>|assign <selector> --owner <id>|release|transfer --to <id>
nv-stxctl node ownership delegate <selector> --to <role> --rights use|allocate:N|observe|operate:<op,...>
nv-stxctl node ownership revoke <selector> --delegation <id>
nv-stxctl node ownership resolve <selector> --owner <id> --competitor-removed
nv-stxctl platform baseline show|declare --file baseline.json|measure
nv-stxctl platform integrations [--node N]           # facets per integration
nv-stxctl platform matrix list|show <row>|binding [--node N]
nv-stxctl platform maintenance plan|start|status|reconcile <job>
nv-stxctl platform proposals list|approve|reject <id>
```

[ARCH] nv-stx-console advertises a matrix row as qualified only with linked evidence (NVI §6 L166) and never
forwards an arbitrary vendor API (NVI §3 L138). [ARCH] Tenants receive only filtered service-impact,
scope-authorized security signals and effective capability status (ADMIN §9.7 L362).

### 3.27 NVI-01..NVI-16 integration map

| NVI | Product (status per NVI, researched 31 Oct 2026) | Family / boundary | Resources it may own or claim | Placement | Gate |
|---|---|---|---|---|---|
| 01 | Sentry, OpenShell | `security-signal`, `policy-advisor` | none | external / host | Sentry announced (planned early 2027), no public versioned SDK: reserved, vendor-discovery gate; OpenShell 0.1.6 Rust/Tonic client is HTTPS/OIDC without mTLS client certificates and its Arm64 support is not BF3/BF4 certification [ARCH] (NVI §2 L19-L23; NVI §6 L164) |
| 02 | DOCA Tower | inspection profile, `EnforcementProposal` | none (ingress profile) | BF4 | Announced: reserved [ARCH] (NVI §2 L29) |
| 03 | Argus, App Shield | `security-signal` | `HostMemoryDma` privilege only by system admission | BF3+ DPU mode | Qualify per release; Argus not supported under DPF 26.8.0 on BF4 [ARCH] (NVI §2 L33-L35, L39) |
| 04 | DPF | `lifecycle` | `DeviceLifecycle`, often `SteeringDomain` | external controller | DPF 26.8.0: BF3 HBN/SNAP GA; BF4 HBN/DTS Beta; BF4 Weave/XPlane Tech Preview; BF4 SNAP, Firefly, Argus not supported; BF4 access restricted to selected partners/customers. Recorded per service and generation, never as a generic BF4 flag [ARCH] (NVI §2 L39) |
| 05 | HBN, OVS-DOCA, XPlane, DPL | `lifecycle` (`network.apply-requirements`) | `SteeringDomain`, functions, queues | on card | Single steering authority [ARCH] (NVI §2 L49) |
| 06 | DTS, Telemetry Exporter | `telemetry` | none | on card (baseline) | [ARCH] (NVI §2 L53-L55) |
| 07 | Flow Inspector | `telemetry` | `MirrorSession` (owner allocates) | on card | [ARCH] (NVI §2 L61) |
| 08 | Firefly | `clock-quality` | `ClockServo` | on card | Hardware/firmware-dependent; generic BlueField statements do not override the DPF BF4 limitation [ARCH] (NVI §2 L65-L67) |
| 09 | SNAP4, SNAP Virtio-FS | CP-013/CP-014 attachment profile, `lifecycle` | `WritableDisk`, `StorageController` | on card | Standalone SNAP 4.11.0 adds BF4, DPF 26.8.0 does not support BF4 SNAP; Virtio-FS has its own matrix; exclusive with kernel XFS per device [ARCH] (NVI §2 L71-L73) |
| 10 | DMS, BlueMan | `lifecycle` (read-only first) | candidate `DeviceLifecycle` | on card | DMS Alpha in catalog [ARCH] (NVI §2 L77-L79) |
| 11 | BMC, Redfish, RShim | `lifecycle`, ID evidence path | `RecoveryChannel`, `DeviceLifecycle` via BMC | card BMC | RShim never seized [ARCH] (NVI §2 L85) |
| 12 | Device attestation | SEAM-13 | none here | card | [ARCH] (NVI §2 L91) |
| 13 | NIXL, cuObject, GDS, DOCA libraries | SEAM-09/10 inside CP-015/CP-021 | functions/queues via CP-015 delegation | card / client | [ARCH] (NVI §2 L97-L101) |
| 14 | Dynamo, KVBM, CMX, Memos | FP-03 (future) | none | external / STX | Memos API undiscovered: reserved [ARCH] (NVI §2 L107) |
| 15 | UROM | job/worker backend (system-admitted native only) | queues/DMA budget by delegation | card | [ARCH] (NVI §2 L113) |
| 16 | Mission Control, BCM, NetQ, UFM | `lifecycle` (fleet), topology/health advice | `DeviceLifecycle` (Mission Control/BCM) | external | Advice only for topology [ARCH] (NVI §2 L119) |

[ARCH] Implement adapters only as selected optional profiles with a usable vendor contract; do not make all sixteen
areas mandatory MVP packages; initial order: inventory/compatibility and ownership contracts; DTS plus
device-admission observations; a selected lifecycle/network profile; accelerator coexistence and scoped containment;
then announced security and future AI adapters when available (NVI §6 L164, L166).

### 3.28 Development card mapping (fsp01, BF3 B3220)

Facts from brief §6 (read-only probe, 31 October 2026); the `lifecycle/card` pins and the matrix row below are the
post-upgrade measurements of operator decision, 1 November 2026 (D26), and the other facts are re-probed read-only
in the next card window (0.2). Owner assignments are the M0 starting registry for the
development card [PROPOSED]; BDFs and selectors are recorded at M0.

| Resource (selector) | Owner on fsp01 | nv-stx delegation | Notes |
|---|---|---|---|
| `lifecycle/card` | `operator-manual` (lab operator) | none (`Observe`) | BFB and firmware change only as a recorded upgrade the operator authorised (D26: latest GA BFB authorised; the DOCA pin moves only with a recorded upgrade); fw 32.50.1002, BFB `bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod`, DOCA 3.5.0098 (operator decision, 1 November 2026 (D26)) |
| `esw/<p0 PF>` (OVS bridges present) | `platform-os` (OVS) | none | nv-stx changes no OVS/eSwitch state |
| `sf/<pf>/<n>` for `enp3s0f0s0` (192.168.98.2) | `platform-os` | `Use` to storage only if a profile needs it (NVMe-oF path is host-provided) | Netdev name is a hint |
| `fn/` for `mlx5_0..mlx5_3`, `q/.../rdma` | `platform-os` | `Use` / `Allocate{n}` to CP-015 for loopback RDMA development runs; same-card loopback is never remote-RDMA evidence [ARCH] (PDE §8 L169) | Whether the running XLIO/VMA daemons or the DTS pod hold contexts or queues on these devices is unverified: confirm read-only at M0 before granting `Allocate` |
| `blk/nvmeof.<subnqn>/<nsid>` (`/mnt/kingston1tb`, XFS) | host fsp01 (NVMe-oF target): external owner `OwnerId 0x8000` `host-fsp01-nvmeof-target`, a node-local ordinal (§3.2) [PROPOSED, 0.2] | `Use` to CP-014, `qualification_eligible = false` | Development-only; does not meet MVP §1 L48. Holds the XFS object pool and the TiKV/PD state (operator decision, 31 October 2026 (D24)) |
| `blk/` boot NVMe (KIOXIA BG4 behind the SoC bridge, `06:00.0`) | `platform-os` (root ext4) | none | Only the OS, the installed nv-stx software and packages, configuration, the host journal and the development KMS state at `/var/lib/nv-stx/dev/kms`; no pool and no TiKV/PD state (D24; operator decision, 1 November 2026 (D28) (a); SEAM-19 §3.26) |
| `blk/mmc.<host>` eMMC 38.8 GB | `Unassigned` | none | Never formatted or wiped as part of the plan (D24). Selector: the eMMC host controller's stable platform identifier (§3.2 eMMC selector, 0.2), "qualify in M0" by a read-only probe; NO DATA until then |
| `clock/system` | `platform-os`, no servo | none | No time sync; clock > 1 year behind after reboot ⇒ LK `Unqualified` |
| `rec/rshim` (`tmfifo_net0` 192.168.100.2/30) | `operator-manual` via host fsp01 | `Observe` | Never seized |
| `rec/bmc-redfish`, `rec/bmc-console` | `operator-manual` | `Operate{inventory.read, evidence.collect}` only if the operator enables it | BMC GracefulRestart recovered the SSD on 29 Oct 2026; disruptive BMC actions stay manual |

Platform baseline on fsp01 (brief §6): containerd + kubelet (`doca-telemetry-service` pod), OVS
(`ovs-vswitchd` ≈ 390 MB RSS), DMS (`dmsd`), `mlx_ipmid`, XLIO and VMA daemons, rasdaemon, watchdog, dnsmasq,
NetworkManager + systemd-networkd, `clx`, sshd; ≈ 2.0 GB of 32 GB used at idle. All stay running and counted
[ARCH] (MVP §3 L214). No external controller manages this card's kubelet, so the kubelet and its DTS static pod are
owned by `platform-os` (OD-NVP-17, closed 0.4). Evidence: the read-only probe of 31 October 2026 found a standalone
kubelet with no kubeconfig and no API server, `staticPodPath /etc/kubelet.d/`, and the DTS pod listed by crictl
(`evidence/runs/m0-fsp01-probe-20261101-s1/probe-record.v0.json`, `od_nvp_17_fact`, on DOCA 3.0). After the D26
upgrade, the DTS pod is a "static pod, standalone kubelet, Ready" on DOCA 3.5
(`evidence/runs/bf3-upgrade-20261101-up1/README.md`). nv-stx2 confirmed the same two facts from that session's
owner-only raw capture on 2 November 2026: both post-upgrade probes show an empty `kubeconfig_path`, `staticPodPath
/etc/kubelet.d/`, and the kubelet command line `--config=/var/lib/kubelet/config.yaml` with no `--kubeconfig`; these
facts are committed in the same README's bullet "The kubelet is standalone, before and after the upgrade" (#267). A BFB
change ships a new static pod, so the next BFB change re-confirms this.

Development matrix row (Draft at M0) [PROPOSED, 0.2]: `dev-bf3-b3220-doca3.5-combined`, class `Development`,
dimensions = the D26 measured pin (DOCA 3.5.0098, BSP 4.16.0, NIC firmware 32.50.1002, BFB
`bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod`, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, 4 KiB pages; operator
decision, 1 November 2026 (D26)) and the brief §6 values for the rest, `storage_topology = HostExportedDevOnly`,
`fabric = None` (p0↔p1 loopback), `deployment_mode = Systemd`, `vendor_pins_profile = dev-bf3-b3220-doca-3_5_0098`
(SEAM-10), limitations "single card; host-exported NVMe-oF; port-to-port loopback; no time sync; throttle-only
thermal control with a `card-guard` heartbeat (D25)".

The earlier row `dev-bf3-b3220-doca3.0-combined` (`vendor_pins_profile = dev-bf3-b3220-doca-3_0_0058`) was only ever
`Draft`, so it moves `Draft → Withdrawn` with reason "the D26 upgrade replaced DOCA 3.0.0058 on the card" (§3.13
state machine; `Superseded` applies only to a `Qualified` row). It is kept, never edited in place (§13 item 8).

### 3.29 Defaults and limits

| Item | Default / limit | Tag |
|---|---|---|
| Resource kinds per node record set | ≤ 512 records per node; ≤ 16 delegations per record | [PROPOSED] |
| Selector length | ≤ 200 bytes | [PROPOSED] |
| Ownership record payload | ≤ 4 KiB CBOR | [PROPOSED] |
| Owners per deployment | ≤ 32,764 cluster-allocated, ≤ 32,767 node-local | [PROPOSED] |
| Descriptor size | ≤ 64 KiB canonical JSON | [PROPOSED] |
| Matrix rows per deployment | ≤ 4,096 active (Qualified or Measured) | [PROPOSED] |
| DISPATCH body | ≤ 256 KiB; stream frames ≤ 256 items; credit window 4 | [PROPOSED] |
| Security replay window | 24 h or 1,048,576 entries per source | [PROPOSED] |
| Observation detail | ≤ 4 KiB redacted JSON | [PROPOSED] |
| Advice TTL | default max 1 h; ≤ 4,096 active denials per node | [PROPOSED] |
| Proposal TTL | default max 15 min before execution; default class policy `Disabled` | [PROPOSED] |
| Controller task records retained | all non-terminal + last 64 terminal per node in the journal | [PROPOSED] |
| Adapter DISPATCH default deadline | 30 s read-only, 120 s `start`; owner task observation interval 5 s with backoff to 60 s | [PROPOSED] (qualify in M0) |
| Journal share | NVP records ≤ 512 KiB of the 4 MiB journal budget (SEAM-19 §3.20) | [PROPOSED] |

### 3.30 Audit events

[ARCH] Audit administrator changes and admission decisions (MVP §3 L270). [ARCH] Audit every administrative
mutation with old/new revisions, actor/service identity, target scope, effective permissions, idempotency/operation
ID and outcome (ADMIN §3 L106). [ARCH] Instance enrollment/removal and topology edits go to privileged
infrastructure audit (MVP §16 L1091). [PROPOSED] NVP kinds use the SEAM-18 code range `0x000Exxxx` (domain `nvp`)
and are published as `nvp.*` rows of `schemas/telemetry/audit-kinds.v1.yaml`. SEAM-18 owns that file, the
`nvstx.audit.v1` envelope (SEAM-18 §3.5), stream assignment and requirement class; this seam supplies the rows and
their typed `details`. SEAM-18 §3.6 lists the `0x000Exxxx` `nvp` range row; the codes below are its rows.

| Code | Kind | Emitted when | Proposed stream / path (SEAM-18 §3.7) | Requirement | Mandatory `details` |
|---|---|---|---|---|---|
| `0x000E0001` | `nvp.ownership.assigned` | A record enters `Assigned` from `Unassigned` (§3.5, §3.7) | node (J1 host journal) for `NodeLocal`; infrastructure (T2 audit head) for `ClusterDesired` | A1 | `kind`, `resource`, `owner`, `generation`, `approval` (`AuditRef` or desired-state `config_generation` + `signed_digest`) |
| `0x000E0002` | `nvp.ownership.released` | `Releasing` → `Unassigned`: all delegations `Revoked` and owner confirmed | as above | A1 | `kind`, `resource`, `owner` (releasing), `generation`, `approval` |
| `0x000E0003` | `nvp.ownership.transferred` | `Releasing` → `Assigned` with a new owner (one generation step) | as above | A1 | `kind`, `resource`, `owner` (new), `previous_owner`, `generation`, `approval`, `release_basis` (`OwnerConfirmed` or `AdministratorRecordedFenced`) |
| `0x000E0004` | `nvp.ownership.disputed` | Record enters `Disputed` (§3.9 rows 4-5; §3.6 conflicting desired state) | as above | A1 | `kind`, `resource`, `generation`, `competitors` (recorded `owner`, `competing_hint`, evidence `ObservationRef`s ≤ 16), `detection` (§3.9 row number) |
| `0x000E0005` | `nvp.ownership.resolved` | Administrator clears `Disputed` (§3.9) | as above | A1 | `kind`, `resource`, `generation`, `competitors`, `resolution` (confirmed `owner`, `CompetitorRemoved` or `CompetitorFenced`), `approval` |
| `0x000E0010` | `nvp.delegation.granted` | A delegation becomes `Active` or its `version` increments | as for the record | A1 | `resource`, `delegation_id`, `version`, `role` (`delegate` + `delegate_role`), `rights`, `not_after_ms`, `approval` |
| `0x000E0011` | `nvp.delegation.revoked` | A delegation reaches `Revoked` (after the delegate's release, §3.5) | as for the record | A1 | `resource`, `delegation_id`, `version`, `role`, `rights`, `dma_fenced`, `trigger` (`OwnerRevoked`, `Expired`, `RecordLeftAssigned`) |
| `0x000E0020` | `nvp.task.submitted` | `ControllerTaskRecord` journaled `Requested`, before `start` (§3.17) | node (J1) | A1 | `task` (`ControllerTaskRecord.handle`), `operation` (`LifecycleOpId`), `owner`, `node`, `correlation`, `maintenance_job` |
| `0x000E0021` | `nvp.task.outcome_recorded` | A task reaches `Completed`, `Failed` or `Cancelled`, or the operator records the outcome of an `Uncertain` task | node (J1) | A1 | `task`, `operation`, `outcome` (terminal `TaskPhase`, or `OperatorRecorded { phase }`), `vendor_task_id` if known, `submissions` |
| `0x000E0030` | `nvp.proposal.approved` | `AwaitingApproval` → `Revalidating`, or `Validated` → `Revalidating` under an `Auto` class policy (§3.20) | node (J1) | A1 | `proposal` (`EnforcementProposalId`), `action` (`ContainmentAction` variant), `target`, `executor` (resolved from the registry), `approval` (`Administrator` or `AutoPolicy { class }`) |
| `0x000E0031` | `nvp.proposal.rejected` | Proposal enters `Rejected` | node (J1) | A1 | `proposal`, `action`, `executor` if resolved, `reason` (`Schema`, `Forbidden`, `UnadmittedSource`, `UnresolvableTarget`, `Administrator`, `StaleGeneration`, `RevalidationFailed`, `UnsafeDrain`) |
| `0x000E0032` | `nvp.proposal.executed` | Proposal enters `Executed`, `Failed` or `Uncertain` | node (J1) | A1 | `proposal`, `action`, `executor`, `outcome` (`Executed`, `Failed { code }`, `Uncertain`), `effect_until_ms` if time-bounded |
| `0x000E0040` | `nvp.baseline.declared` | `PUT .../platform-baseline` commits a new `PlatformBaselineDeclaration` revision (§3.10, §3.26) | node (J1) | A1 | `baseline_digest` (SHA-256 of the canonical declaration), `revision`, `services` (count), `measured` (bool) |

| Rule | Tag |
|---|---|
| The management mutation that causes one of these transitions is acknowledged only after its `nvp.*` event is admitted (requirement class A1); `ResourceOwnershipRecord.updated_by` and `Delegation.approval` hold that event's `AuditRef` | [ARCH] persist audit before acknowledging (ADMIN §3 L100); field use [PROPOSED] |
| `details` carry IDs, selectors, generations and references only; never credentials, vendor tokens, secret configuration or customer content | [ARCH] audit stores no keys or plaintext payloads (MVP §16 L1095); secret exclusion (ADMIN §9.7 L362) |
| Codes are append-only; a retired kind stays listed as "Retired" and its code is never reused | [PROPOSED] (SEAM-18 §3.6) |

### 3.31 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). SEAM-19 §3.28 defines the profiles, the host classes and when "a BlueField
exists"; this subsection does not redefine them. It splits this seam by profile: a **generic core** that means the
same on any host, and the **`bluefield`-only** parts. Every `bluefield` rule stays as written: the generic profile
adds rules and never relaxes one.

- **Status** [ARCH] (MVP §24 L1780). A `generic-host` node is not deployable, and records no generic-host evidence,
  until D35 item 2 lands (SEAM-19 §3.28). Until the operator decides D35.2, `generic-host` is for development and
  test only (MVP §24 L1776).
- **No NVIDIA adapter on a generic host** [ARCH] (MVP §24 L1775; SEAM-19 §3.28.1). A generic host carries no
  NVIDIA/OEM BlueField software and gets no SEAM-26 NVIDIA adapter. A ConnectX NIC on a plain host does not change
  this.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §1 premise "nv-stx runs on BlueField cards" and the §2 "One BlueField card" diagram | As written (marked) | A generic host has no BlueField platform software. Only the generic core below applies |
| **Generic core.** §3.3 `WritableDisk` and `StorageController`; §3.8 `OwnershipGuard` and the helper `ProvisionPool`/`MountPool` enforcement point; INV-NVP-01, -02, -37, -45 | As written | Applies. nv-stx-storage (CP-014) owns the host's own direct NVMe and its controller through `OwnershipGuard` (SEAM-04 OD-PF-23), and the helper refuses `ProvisionPool`/`MountPool` without a matching `OwnershipClaim` (§3.8). On EC2, only instance-store NVMe is eligible (SEAM-19 INV-DEP-60). The §3.2 selector for each host class's NVMe is qualified in phase 0 [PROPOSED] |
| **Generic core.** §3.3 `ClockServo`; §3.22 `ClockQualitySource`; INV-NVP-30 | As written | Applies. The servo owner is the OS time service (for example chrony) or `platform-os`; nv-stx only reads clock quality and never sets time. On EC2 the clock source is the host's own configuration; which source it is and what quality it reports are qualified in phase 0 |
| **Generic core.** §3.4-§3.7 owner catalogue, ownership records, delegations, storage and transfer; INV-NVP-03, -04, -44 | As written | Applies unchanged, reading "card" as "node" |
| **Generic core.** §3.10 platform baseline; INV-NVP-07, -08, -09 | As written | Applies. The baseline is the host's pre-existing OS services, declared and counted, never disabled or capped |
| **Generic core.** §3.12 `IntegrationStatus` and its facets; INV-NVP-12, -13; INV-NVP-05 | As written | Applies. With zero adapters, status shows no integration, and the empty core makes no vendor call |
| **Generic core.** §3.13 `PlatformMatrixRow`; INV-NVP-10, -11 | As written | Applies, with the generic rows proposed below |
| INV-NVP-06 (no BFB or firmware flash; no NIC, eSwitch, OVS, routing or clock change) | As written | Holds. nv-stx changes no firmware, NIC, routing or clock state on a generic host either |
| **`bluefield` only.** §3.3 `DeviceLifecycle` (DPF, BMC); §3.16 `PlatformLifecycleAdapter`; §3.17 owner-executed maintenance and task adoption; INV-NVP-14 to -18 | As written | No subject: no lifecycle owner or adapter exists. The rules are not relaxed |
| **`bluefield` only.** §3.3 `SteeringDomain` (OVS), `MirrorSession`, `NetworkFunction`/`SubFunction` (SF/VF), `QueueAllocation`; the §3.8 CP-015, NET plane-binding and mirror enforcement points | As written | No subject: no CP-015, OVS or eSwitch exists. Binding sockets on an OS-configured interface needs no delegation (§3.3 note) |
| **`bluefield` only.** §3.3 `RecoveryChannel` (RShim, BMC); §3.8 BMC evidence point; INV-NVP-38 | As written (marked) | No subject |
| **`bluefield` only.** §3.11 `SoftwareIntegrationDescriptor`; §3.14-§3.15 adapter hosting and families; §3.18-§3.21 security signals, advice, enforcement proposals and DTS telemetry; §3.27 NVI map; INV-NVP-19 to -27, -31, -35, -36 | As written | No subject: no NVIDIA adapter is installed. INV-NVP-40 holds (no adapter is mandatory), and no rule is relaxed |
| INV-NVP-32 to -34, -39, -41 (isolation, tenant views, credential references, no hardware authority or host-memory DMA through bucket bindings) | As written | Hold unchanged |
| **`bluefield` only.** §3.23 inspection-gateway (Tower) profile | As written | No Tower profile exists. INV-NVP-28 coverage reporting and INV-NVP-29 apply unchanged; no RDMA payload path exists to cover |
| **`bluefield` only.** §3.24 embedded-BlueField profile; INV-NVP-42; OD-NVP-20 | As written (marked) | No subject |
| **`bluefield` only.** §3.25 dedicated KMS card; INV-NVP-43 | As written (marked) | No subject. Until D35.2, a generic host runs only the development KMS (`kms-custody-colocated-dev`, SEAM-22 §3.25; MVP §24 L1776) |
| **`bluefield` only.** §3.28 fsp01 mapping | As written | No subject |
| **`bluefield` only.** INV-NVP-46 (DPU device evidence) | As written (marked) | A generic host has no DPU evidence and is admitted only for development until D35.2 (SEAM-13 OD-ID-26). No observation, attestation or report substitutes for device evidence, and no integration approves its own identity |
| **`bluefield` only.** INV-NVP-47 (BlueField count and mode) | As written (marked) | No subject. A generic host never claims a BlueField |
| §9 stage table and real-card CTs | As written; card rows unchanged | A generic-host result is generic-host evidence only. It never satisfies a card or BlueField row, and those rows stay open [ARCH] (MVP §24 L1777, L1779; SEAM-19 INV-DEP-61) |

**Generic matrix rows** [PROPOSED, D35 item 2]. These are proposals, not records:

| Proposed slug | Class | Dimensions that differ from a card row |
|---|---|---|
| `gen-x86_64-nvme-dev` | `Development` | Host class `generic-x86_64-nvme` and CPU model; OS, kernel and glibc (on EC2, Ubuntu 22.04 with glibc 2.35, SEAM-19 §3.28.4); XFS; TiKV/PD; storage topology on the host's own NVMe (on EC2, instance store, ephemeral); no BlueField generation, SKU, firmware, BFB, DOCA, NIXL, UCX or cuObject dimension; TCP-only fabric |
| `gen-aarch64-graviton-nvme-dev` | `Development` | As above, with host class `generic-aarch64-nvme` and an AWS Graviton CPU |

- `MatrixDimensions` makes `bf_generation` and `bf_sku` required today, and `FabricKind` has no TCP-only value. A
  generic row needs a host dimension in place of the BlueField ones, and a TCP-only fabric value. That is code for
  D35 item 2, and nothing exists yet.
- Until D35.2 is decided, generic rows are `Development` class only. A generic row never satisfies a `bluefield`
  claim (INV-NVP-10).

**Where the WP-M0-04 Gate A decisions sit** (0.4). Each closure is placed by profile, and NVIDIA-only content stays on
the `bluefield` side:

| Decision | Side | What applies on each profile |
|---|---|---|
| OD-NVP-03 (a): node `/resource-ownership` and the `S/config` ownership section (§3.26) | **Generic core** | Both profiles serve the routes, because the registry and `OwnershipGuard` are generic core (table above). On `generic-host` they carry only the generic kinds: `WritableDisk`, `StorageController` and `ClockServo`. The `bluefield`-only kinds (`SteeringDomain`, `NetworkFunction`, `SubFunction`, `QueueAllocation`, `DeviceLifecycle`, `RecoveryChannel`, `MirrorSession`) have no subject there and are refused like any absent resource |
| OD-NVP-10 (a): operator declaration plus an on-request, bounded local read, with no vendor API or discovery (§3.10) | **Generic core** for the mechanism; the DTS read is `bluefield` content | Every host: systemd units and cgroup memory of the declared baseline services. `bluefield`: also the kubelet static-pod manifests, which is how the DTS pod is seen. `generic-host`: a static-pod read happens only where the operator declared a kubelet, and reads nothing NVIDIA-specific |
| OD-NVP-17: no external controller on fsp01; kubelet and DTS owned by `platform-os` (§3.28) | **`bluefield` only** | `bluefield` (fsp01): closed on evidence, re-confirmed at the next BFB change. `generic-host`: no subject. A generic host's kubelet, if any, is an operator-declared baseline service under OD-NVP-10, never assumed |

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-NVP-01 | For every `(kind, ResourceId)` at most one owner is admitted at any registry generation; a second assignment without a committed release/transfer fails `NVP_OWNERSHIP_CONFLICT` | [ARCH] (NVI §4 L142; MVP §3 L212; ADMIN §9.7 L366) | CT-NVP-02, CT-NVP-03 |
| INV-NVP-02 | Every nv-stx use, allocation, configuration, provisioning or lifecycle action on a platform resource presents an `OwnershipProof` at the current generation (at `nv-stx-helper`, the `OwnershipClaim` entries built from it and matched against the host journal, §3.8); otherwise `NVP_NOT_DELEGATED` or `NVP_OWNERSHIP_STALE` | [ARCH] explicit, versioned delegation (NVI §4 L142) | CT-NVP-04 |
| INV-NVP-03 | Owner outage, adapter disable or controller loss never transfers ownership and never lets nv-stx act in the owner's place | [ARCH] (NVI §3 L131; NVI §2 NVI-16 L119; ADMIN §9.7 L368) | CT-NVP-05 |
| INV-NVP-04 | A competing controller is rejected at assignment or admission, or moves the record to `Disputed`; nv-stx never reconciles the same resource concurrently with another owner | [ARCH] (NVI §4 L142; NVI §6 L173) | CT-NVP-06, CT-NVP-07 |
| INV-NVP-05 | The empty core starts, serves management and recovers with zero adapters and an empty registry; it performs no NVIDIA/Kubernetes/fleet poll, network scan, SDK initialization or collector start | [ARCH] (ADMIN §9.7 L368; NVI §3 L138; MVP §3 L189, L214) | CT-NVP-11 |
| INV-NVP-06 | Core installation, enablement, upgrade and the helper never flash a BFB/firmware or change NIC, eSwitch, OVS, routing or clock state | [ARCH] (NVI §2 NVI-11 L85; MVP §3 L189; NVI §2 NVI-08 L67) | CT-NVP-11, CT-NVP-08 |
| INV-NVP-07 | Pre-existing platform services stay running and are counted in the baseline; nv-stx never disables or caps them to meet a footprint target | [ARCH] (MVP §3 L214; NVI §2 NVI-06 L55) | CT-NVP-12 |
| INV-NVP-08 | Core-incremental, adapter/vendor-service and aggregate card budgets are reported separately; no cost is hidden in another bucket | [ARCH] (MVP §3 L214; NVI §4 L144) | CT-NVP-13 |
| INV-NVP-09 | A profile or adapter whose summed budget (baseline, core, roles, adapters, reserves) does not fit is rejected; nv-stx never consumes another service's reserve | [ARCH] (NVI §4 L144) | CT-NVP-12 |
| INV-NVP-10 | A matrix row is advertised as qualified only with physical evidence linked for every claim; development rows never satisfy production claims | [ARCH] (NVI §6 L166, L172; MVP §21 L1573) | CT-NVP-16, CT-NVP-42 |
| INV-NVP-11 | Any change of a matrix dimension on a node invalidates that node's bound qualification until re-qualified; firmware/BSP changes also trigger fresh device evidence before service resumes | [ARCH] (MVP §19 L1408; MVP §3 L276, L278) | CT-NVP-17 |
| INV-NVP-12 | Installed, running, admitted, qualified, healthy and effective are reported as distinct facets with source, observation time and freshness; unknown/stale/unsupported/unqualified never render as absent or healthy | [ARCH] (NVI §3 L127; ADMIN §9.7 L360) | CT-NVP-15 |
| INV-NVP-13 | An `Announced` integration is never reported implemented, qualified or effective | [ARCH] (MVP §18 L1360; NVI §6 L164) | CT-NVP-41 |
| INV-NVP-14 | After a vendor operation starts, a timeout or connection loss yields `NVP_VENDOR_OUTCOME_UNCERTAIN`; the operation is reconciled with the owner and never resubmitted without proven absence | [ARCH] (ADMIN §9.7 L366) | CT-NVP-19, CT-NVP-20 |
| INV-NVP-15 | The controller task record is journaled before submission | [PROPOSED] | CT-NVP-19 |
| INV-NVP-16 | Planned maintenance follows: stop admissions → safety check → drain/fence → checkpoint → owner executes → evidence/identity/ownership verification → readiness | [ARCH] (NVI §4 L146) | CT-NVP-21 |
| INV-NVP-17 | Data service resumes only after ordinary admission, durability and readiness checks; after device/firmware change, only with fresh device evidence | [ARCH] (ADMIN §9.7 L366; MVP §3 L276, L278) | CT-NVP-21 |
| INV-NVP-18 | Emergency external containment is recorded as node/device failure; no successful drain is fabricated | [ARCH] (NVI §4 L146; MVP §3 L212) | CT-NVP-22 |
| INV-NVP-19 | Controller or adapter access never authorizes customer object operations | [ARCH] (NVI §4 L146) | CT-NVP-24 |
| INV-NVP-20 | Security observations and advice never authenticate, create roles, mint credentials, expand ACLs or release keys; advice is only additional denial or step-up | [ARCH] (NVI §3 L128-L130; ADMIN §9.7 L364; MKT §9 L454) | CT-NVP-24 |
| INV-NVP-21 | Tenant association of an observation requires a trusted binding; unresolved observations stay system-only | [ARCH] (NVI §3 L128; NVI §2 NVI-03 L35; MVP §16 L1107) | CT-NVP-23 |
| INV-NVP-22 | Duplicate, stale and replayed observations are rejected and counted; sequence gaps are reported | [ARCH] (NVI §3 L128) | CT-NVP-23 |
| INV-NVP-23 | Advice is never evaluated inside a metadata transaction; final authority is checked at the commit/release boundary | [ARCH] (NVI §3 L129) | CT-NVP-25 |
| INV-NVP-24 | Under a `RequiredFresh` advisor policy, expired freshness stops the affected operations; nothing downgrades to uninspected access | [ARCH] (NVI §4 L148) | CT-NVP-26 |
| INV-NVP-25 | Only allowlisted containment actions exist; deletion, retention reduction, key export, grants and command bridges are unrepresentable | [ARCH] (NVI §3 L130) | CT-NVP-27 |
| INV-NVP-26 | A proposal executes only with current generations, before expiry, after kernel revalidation, and by the registry owner of the target | [ARCH] (NVI §3 L130; MKT §9 L449) | CT-NVP-27 |
| INV-NVP-27 | Transfer containment frees or reuses memory only after physical drain/invalidate/fence; token revocation or timeout is not completion | [ARCH] (NVI §5 L156; MVP §12 L876) | CT-NVP-28 |
| INV-NVP-28 | Inspection coverage is reported per path (HTTP control, HTTPS plaintext, RDMA payload, local IPC, host memory); a full-inspection claim is impossible with an enabled bypass; required inspection selects a qualified covered path or rejects the operation (`TR_INSPECTION_NOT_COVERED`) or the profile | [ARCH] (NVI §5 L154; MVP §12 L876); code [PROPOSED] (SEAM-09 §6) | CT-NVP-29 |
| INV-NVP-29 | The default HAProxy TCP → nv-stx-lb TLS path is unchanged; an inspection proxy's context never replaces SigV4 or namespace authorization | [ARCH] (NVI §5 L152; MVP §12 L876) | CT-NVP-30 |
| INV-NVP-30 | nv-stx holds no `ClockServo` ownership and never sets time; clock observations cannot set a retention frontier or independently advance retention authority; in addition they cannot qualify time and may only widen uncertainty, mark a discontinuity or raise an alarm | [ARCH] no servo, no time change, no frontier or retention authority (NVI §2 NVI-08 L67; ADMIN §9.7 L364; CPD §4 L180); cannot qualify time / widen-only [PROPOSED] (SEAM-06 §3.15.4 rule 7) | CT-NVP-31 |
| INV-NVP-31 | Vendor telemetry keeps its actual cadence and counter identity; 30 Hz is never manufactured; a counter is accounted once; vendor exports are never audit, billing or reliable-delivery acknowledgments | [ARCH] (NVI §2 NVI-06 L55; NVI §3 L132) | CT-NVP-32 |
| INV-NVP-32 | No adapter introduces cross-namespace dedupe, shared customer caches, unscoped database access or per-namespace databases, volumes or service instances | [ARCH] (NVI §5 L158) | CT-NVP-33 |
| INV-NVP-33 | Tenants see only filtered status for their own service; never another tenant's observations, global inventory, controller credentials or raw device access | [ARCH] (NVI §3 L136; ADMIN §9.7 L362) | CT-NVP-33 |
| INV-NVP-34 | Credential references are bound to adapter, destination and permitted actions; secret values never appear in status, diagnostics or bundles | [ARCH] (ADMIN §9.7 L362) | CT-NVP-34 |
| INV-NVP-35 | Adapters dispatch only operation IDs in their descriptor's allowlist; there is no generic vendor-command proxy | [ARCH] (ADMIN §9.3 L307; ADMIN §9.7 L358; NVI §2 NVI-10 L79) | CT-NVP-18 |
| INV-NVP-36 | An adapter crash or disable leaves local host management and recovery usable and fences the adapter's authority and new work | [ARCH] (NVI §3 L138; ADMIN §9.7 L368) | CT-NVP-35 |
| INV-NVP-37 | The same writable backing device is never owned by kernel XFS (CP-014) and an independently owning SNAP/SPDK engine at the same time; a stopped vendor process does not prove release | [ARCH] (NVI §2 NVI-09 L73) | CT-NVP-40, CT-NVP-09 |
| INV-NVP-38 | A recovery channel (RShim, BMC) is used only after explicit selection; it is never seized automatically (`bluefield` profile; no subject in `generic-host`, §3.31) | [ARCH] (NVI §2 NVI-11 L85) | CT-NVP-39 |
| INV-NVP-39 | Bucket bindings and tenant installations never confer hardware authority or platform contract families | [ARCH] (ADMIN §9.7 L362; MKT §9 L454) | CT-NVP-36 |
| INV-NVP-40 | Adapters are optional packages: no mandatory CP identifier, no second integration daemon or database, nothing started by installation alone | [ARCH] (MVP §20 L1542; NVI §3 L123; CPD §4 L173) | CT-NVP-11 |
| INV-NVP-41 | Host-memory DMA privileges are never granted to a bucket plugin, and introspection is never enabled automatically on installation | [ARCH] (NVI §2 NVI-03 L35) | CT-NVP-36 |
| INV-NVP-42 | The embedded-BlueField profile is admitted only with recorded owners for flow rules, port configuration and device lifecycle, reserved infrastructure resources, no enrolled tray drives and unchanged rack truth (`bluefield` profile; no subject in `generic-host`, §3.31) | [ARCH] (MVP §19 L1394, L1400; MVP §3 L82) | CT-NVP-37 |
| INV-NVP-43 | A KMS card's lifecycle and recovery-channel owners are inside the KMS trust boundary; no adapter or proposal can cause key release (`bluefield` profile; no subject in `generic-host`, §3.31) | [ARCH] (MVP §10 L665; NVI §3 L129-L130) | CT-NVP-38 |
| INV-NVP-44 | The host journal's ownership records are never imported as cluster authority; cluster-desired ownership arrives only as signed desired configuration | [ARCH] (CPD §1 L45, L49; SEAM-19 §3.20); mechanism [PROPOSED] | CT-NVP-10 |
| INV-NVP-45 | A delegation is `Revoked` only after the delegate confirms release including DMA fencing | [ARCH] (NVI §5 L156; NVI §2 NVI-09 L73) | CT-NVP-09 |
| INV-NVP-46 | Security observations, GPU attestation results and capability reports never substitute for DPU device evidence; no integration approves its own identity or key release (DPU evidence: `bluefield` profile; `generic-host`: §3.31) | [ARCH] (NVI §2 NVI-12 L91) | CT-NVP-24 |
| INV-NVP-47 | A physical BlueField count, its presence or its DPU execution mode is never derived from fleet-manager mode settings or management-address counts (Mission Control noDPU/DPU); hardware presence never implies spare capacity or permission to install nv-stx (`bluefield` profile; no subject in `generic-host`, §3.31) | [ARCH] (MVP §19 L1392) | CT-NVP-43 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Seam version | `SEAM_VERSION = "0.1"` in `nv-stx-platform`; bumps with this document | [PROPOSED] (brief §4) |
| Record schemas (`ResourceOwnershipRecord`, `OwnerRecord`, `ControllerTaskRecord`, proposal) | `schema: u16`; CBOR integer keys append-only; keys ≥ 1000 are "required": an unknown required key or unknown major makes the record unreadable, the journal critical-record rule applies (SEAM-19 §3.20: journal becomes read-only for that version, diagnostics stay available) | [ARCH] unknown required ⇒ reject (MVP §4 L333); mechanism [PROPOSED] |
| `PlatformResourceKind`, `LifecycleOpId`, `ContainmentAction` | Closed enums in v1; additions are minor versions; an unknown kind/op/action received from a newer peer is rejected, never mapped to a weaker one | [ARCH] never select a weaker implementation (MVP §4 L333) |
| Descriptor | `schema` tag with major; `required_features`; unknown required feature ⇒ installation rejected | [ARCH] (MKT §9 L493 via SEAM-16) |
| Family versions | `nv-stx.platform.<family>.v1`; minor additions negotiated in `HELLO`; a major change is a new family ID; the agent supports N and N-1 majors during an upgrade window | [PROPOSED] |
| Matrix rows | `row_id` is content-addressed on dimensions; `version` covers non-dimension edits; rows are superseded, never edited in place | [ARCH] re-qualify on change (MVP §19 L1408); mechanism [PROPOSED] |
| Vendor API versions | Pinned per descriptor; a vendor schema change is a new descriptor version and a matrix dimension change; moving branches never appear in release records | [ARCH] (NVI §1 L13) |
| Adapter changes | Follow the normal warning-only plugin-change policy; active DMA and current authorization safety checks are not historical-plugin migration machinery | [ARCH] (NVI §4 L148) |
| Selector grammar | v1 grammar frozen at M0; new selector forms only with new kinds or new prefixes | [PROPOSED] |

## 6 Failure semantics

### 6.1 Error codes (domain `0x1A`, fragment `schemas/errors/nvp.v1.toml`, registered with SEAM-20)

| Code | Kind | Retry | Raised when | Tag |
|---|---|---|---|---|
| `NVP_OWNERSHIP_CONFLICT` | `state_conflict` | `no` | Second owner, overlapping `Own` claims, conflicting desired state | [ARCH] (ADMIN §9.7 L366); already in SEAM-20 §3.6 |
| `NVP_VENDOR_OUTCOME_UNCERTAIN` | `outcome_unknown` | `reconcile` (`ReconcileRef::VendorTask`) | Started vendor operation lost its outcome | [ARCH] (ADMIN §9.7 L366); already in SEAM-20 §3.6 |
| `NVP_OWNERSHIP_STALE` | `stale_generation` | `refresh` | Proof generation older than the record | [PROPOSED] |
| `NVP_NOT_DELEGATED` | `permission_denied` | `no` | Actor holds no active delegation covering the action | [PROPOSED] |
| `NVP_OWNERSHIP_DISPUTED` | `state_conflict` | `after_change` | Record in `Disputed` | [PROPOSED] |
| `NVP_OWNER_UNAVAILABLE` | `dependency_unavailable` | `backoff` | Owner controller or its adapter unreachable | [ARCH] fixed kind name (ADMIN §1.1 L42); code [PROPOSED] |
| `NVP_OPERATION_NOT_ALLOWLISTED` | `unsupported_feature` | `no` | Operation not in the descriptor allowlist | [ARCH] (ADMIN §9.7 L366) |
| `NVP_OPERATION_OUTSIDE_ALLOCATION` | `permission_denied` | `no` | Operation targets resources outside the admitted allocation | [ARCH] (ADMIN §9.7 L366) |
| `NVP_ADAPTER_NOT_INSTALLED` | `feature_not_installed` | `after_change` | Known integration function without its adapter | [ARCH] (ADMIN §1.1 L42) |
| `NVP_ADAPTER_UNAVAILABLE` | `provider_unavailable` | `backoff` | Configured adapter failed or not running | [ARCH] (ADMIN §1.1 L42) |
| `NVP_VENDOR_API_INCOMPATIBLE` | `runtime_abi_incompatible` | `after_change` | Vendor API/CRD/schema version outside the pinned range | [PROPOSED] |
| `NVP_INTEGRATION_UNQUALIFIED` | `unsupported_feature` | `after_change` | No matching platform row in production | [ARCH] unsupported combinations fail explicitly (NVI §6 L170) |
| `NVP_INTEGRATION_UNFIT` | `insufficient_capacity` | `after_change` | Adapter/vendor budget does not fit | [ARCH] (NVI §4 L144) |
| `NVP_DESCRIPTOR_INVALID` | `validation_failed` | `no` | Descriptor schema or admission check failed | [PROPOSED] |
| `NVP_MATRIX_EVIDENCE_MISSING` | `validation_failed` | `no` | Attempt to mark a row `Qualified` without evidence per claim | [ARCH] (NVI §6 L166) |
| `NVP_MAINTENANCE_UNSAFE` | `insufficient_capacity` | `after_change` | `offline_safety` not `Safe` | [ARCH] (NVI §4 L146) |
| `NVP_POST_CHANGE_UNVERIFIED` | `not_ready` | `after_change` | Phase 9 checks incomplete or failed | [ARCH] (NVI §4 L146) |
| `NVP_SIGNAL_REJECTED` | `payload_invalid` | `no` | Stale, replayed, duplicate, unauthenticated or unbound observation | [ARCH] (NVI §3 L128) |
| `NVP_SECURITY_FRESHNESS_EXPIRED` | `freshness_unavailable` | `backoff` | `RequiredFresh` advisor stale | [ARCH] (NVI §4 L148) |
| `NVP_PROPOSAL_ACTION_FORBIDDEN` | `permission_denied` | `no` | Action outside the allowlist | [ARCH] (NVI §3 L130) |
| `NVP_PROPOSAL_STALE` | `stale_generation` | `no` (source may re-propose) | Generation mismatch at revalidation | [ARCH] (NVI §3 L130) |
| `NVP_PROPOSAL_EXPIRED` | `deadline_exceeded` | `no` | Expired before execution | [ARCH] (NVI §3 L130) |
| `NVP_INSPECTION_PROFILE_UNSUPPORTED` | `unsupported_feature` | `no` | Required inspection cannot be covered by the profile | [ARCH] (NVI §5 L154) |
| `NVP_INSPECTION_PATH_UNCOVERED` | - | - | **Retired** (never issued; name never reused): an operation on an uncovered path under required inspection raises SEAM-09's `TR_INSPECTION_NOT_COVERED` (`unsupported_feature`, `reselect` to a qualified inspecting path, then surfaced; SEAM-20 §3.6), §3.23 | [PROPOSED] |

S3 mapping follows SEAM-20 §3.20 by kind (for example `permission_denied` ⇒ `AccessDenied`,
`freshness_unavailable` ⇒ `503 ServiceUnavailable`); management mapping follows SEAM-20 §3.21.

### 6.2 Failure handling

| Failure | Behaviour | Tag |
|---|---|---|
| Optional observability adapter fails | Degrade with visible gaps; data service unaffected | [ARCH] (NVI §4 L148) |
| Required security approval stale | Affected operations stop; others continue | [ARCH] (NVI §4 L148) |
| Lifecycle adapter crash mid-task | Agent keeps the journaled task; on adapter restart `find_tasks` adopts; until then the job shows `OwnerOutcomeUncertain` | [ARCH] (ADMIN §9.7 L366; NVI §4 L146) |
| Agent crash mid-maintenance | Journal replay restores phase and task; roles stay drained/fenced (they do not self-resume) | [PROPOSED] |
| Owner controller outage | `OwnerUnavailable`; no transfer; operations requiring it fail `NVP_OWNER_UNAVAILABLE`; data service continues if not affected | [ARCH] (NVI §2 NVI-16 L119; ADMIN §9.7 L368) |
| Failed hardware/network owner | Local host management stays usable, without claiming the data service is healthy | [ARCH] (ADMIN §9.7 L368) |
| Journal corruption of a critical NVP record | Journal read-only (SEAM-19 rule); no new delegations or tasks; diagnostics available | [ARCH] (ADMIN §1.1 L36 via SEAM-19) |
| CP-019/TiKV unavailable | Node registry enforces last applied generation; cluster-desired changes wait | [PROPOSED] |
| Delegate cannot fence in time | Delegation stays `Revoking` with `unresolved` reasons; owner is told it is still in use | [ARCH] (NVI §5 L156) |
| Vendor API version drift observed | Adapter health `Unhealthy(api_incompatible)`; operations refused with `NVP_VENDOR_API_INCOMPATIBLE`; matrix binding demoted | [ARCH] pinned API schema and qualification of controller/API-version failure (NVI §1 L13; ADMIN §9.7 L368); behaviour [PROPOSED] |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| System administrators or explicitly delegated infrastructure roles admit/configure adapters, endpoints, system secret references and hardware operations; tenant administrators and bucket owners keep only their existing rights within granted capabilities | [ARCH] (ADMIN §9.7 L362; NVI §3 L136) |
| Integration admission is a system/provider operation, never authority acquired through a bucket binding | [ARCH] (MKT §9 L454) |
| All shared services keep private per-namespace data, records, buffers and telemetry access through every adapter | [ARCH] (NVI §5 L158) |
| Security observations are sensitive; they cannot become tenant-visible merely because they originated on shared hardware | [ARCH] (MKT §9 L454; NVI §2 NVI-03 L35) |
| Cache hits, vendor metadata and network addresses cannot bypass namespace identity or current source authority | [ARCH] (NVI §5 L156) |
| Client/GPU libraries run on their qualified compute targets; never inherit ambient host credentials for a tenant | [ARCH] (NVI §2 NVI-13 L97) |
| Tenant bindings cannot load arbitrary libraries into UROM, receive global host credentials or acquire unbounded DMA | [ARCH] (NVI §2 NVI-15 L113) |
| PCC and other firmware-level fabric features belong to an admitted system/fabric profile, never bucket-installed code | [ARCH] (NVI §2 NVI-13 L101) |
| Device measurements, host process observations, approved software identity and confidential-workload proof stay distinct; ordinary device/host security telemetry never yields a provider-confidential claim | [ARCH] (NVI §2 NVI-12 L91; NVI §6 L177; CONF L351) |
| A TLS inspection proxy or memory-introspection service is a privileged observer; the future confidential profile must approve it or reject the combination | [ARCH] (CPD §4 L183; NVI §5 L160) |
| Adapter processes run as their own service accounts in `nvstx-prov.slice` with only the privileges in their descriptor; adapters never receive TiKV credentials, root keys or the management host's credentials | [ARCH] (MVP §6 L387; CPD §1 L53; SEAM-16 §3.19.5); accounts [PROPOSED] |
| Ownership changes, delegations, task submissions, proposal approvals and dispute resolutions are audited events (SEAM-18), using the `nvp.*` kinds and mandatory `details` of §3.30 | [ARCH] (MVP §3 L270; ADMIN §3 L106); kinds [PROPOSED] |

## 8 Performance and resource budgets

| Item | Budget | Tag |
|---|---|---|
| Empty core with zero adapters | Registry adds no resident process, timer or wakeup; registry state is loaded on demand from the journal; included in the SEAM-19 core budgets (64 MiB RSS, 0.1 % core, ≤ 1 wakeup/s) | [ARCH] targets (MVP §3 L191-L202); attribution [PROPOSED] |
| Ownership check on the data path | None per request: services check at device open, queue/QP creation and pool attach; the local guard is an in-memory map lookup (< 1 µs target) | [PROPOSED] |
| `OwnershipView` push | Event-driven, only on change; ≤ 64 KiB per message | [ARCH] event-driven waits (MVP §3 L187); size [PROPOSED] |
| Adapter process | Its descriptor's measured budget; counted outside the core and inside the aggregate card total | [ARCH] (NVI §4 L144; CPD §4 L183) |
| Adapter polling | Only configured subscriptions with explicit intervals, backoff and traffic accounting | [ARCH] (MVP §3 L189; ADMIN §9.7 L368) |
| Security signal ingestion | Bounded queue (default 4,096 observations per source) with backpressure to the vendor stream; overflow counted as a gap | [PROPOSED]; bounded overhead [ARCH] (NVI §6 L176) |
| Co-resident measurement | Throughput/p99, forwarding, accelerator contention, CPU/memory/queues, management responsiveness and failure behaviour on physical cards | [ARCH] (NVI §6 L172) |
| Existing workload impact | Enabled-empty vs absent ≤ 1 % regression target with confidence bounds; adapters measured separately | [ARCH] (MVP §3 L202, L208) |

## 9 Stage applicability

| Stage | Frozen / built / qualified for NVP | On the single fsp01 BF3 (brief §6) | Needs more hardware or other evidence |
|---|---|---|---|
| M0 | Freeze: resource kinds, selector grammar and golden vectors, `ResourceOwnerRef`, ownership/owner/task/proposal record schemas and journal types `0x80A0`-`0x80A3` and `0x00A4`-`0x00A5`, infra family `0x10` value schema, `SoftwareIntegrationDescriptor` v1, `IntegrationStatus` facets, `PlatformMatrixRow` v1, family IDs and DISPATCH CDDL, operation and containment allowlists, `NVP_*` codes; resolve OD-NVP items marked M0. Reserve descriptors and provider boundaries [ARCH] (NVI §6 L164). Exact SKU/OS/BSP matrix [ARCH] (MVP §21 L1570). Optional embedded-BF4 placement feasibility: record who owns flow rules/ports/lifecycle [ARCH] (MVP §21 L1570; MVP §19 L1394) | fsp01 baseline declaration and measurement (≈ 2.0 GB idle; the full §3.28 service list); starting ownership registry of §3.28 written by hand and validated; `dev-bf3-b3220-doca3.5-combined` row as `Draft`/`Measured` (0.2; the `doca3.0` row is `Withdrawn`, §3.28), class `Development`; confirm no external controller manages the card (OD-NVP-17); read-only probes of the DTS export path and DMS schema version on DOCA 3.5.0098 (D26) for descriptor pins, and of Redfish only if the operator enables BMC access. **Cannot** supply M0's DPU-owned XFS or "access local disks without host services" evidence: the data disk is host-exported NVMe-oF (MVP §21 L1570, L1582; MVP §1 L48), so every fsp01 `WritableDisk` record stays `qualification_eligible = false` | BF4 SKU/BSP/DOCA row and its baseline (M0 requires both BF3 and BF4 development targets, MVP §21 L1570; stop/go items are SEAM-10/19); a BF3/BF4 with a DPU-owned NVMe for qualification-eligible disk ownership; embedded-BF4 compute tray if that feasibility is selected; DPF 26.8 CRD/readiness mechanism (OD-NVP-16) needs a Kubernetes control plane; Sentry/Tower and Memos have no public SDK (vendor-discovery gate) |
| DEV-0 | Registry host in nv-stx-agent with zero adapters; `OwnershipGuard` enforced at CP-014 pool attach (helper `OwnershipClaim`), CP-015 device/queue claims and NET SF binding; absent/dormant/enabled-empty measurement with the baseline running [ARCH] (PDE §7 L145; NVI §6 L171) | The BF3 half: empty-host independence (no adapter, no poll), CP-014 `Use` of the host-exported disk labelled `qualification_eligible = false`, CP-015 same-card loopback RDMA under `Use`/`Allocate` (functional only, not remote-RDMA evidence, PDE §8 L169), refusal tests (eMMC unassigned, OVS-owned eSwitch). The 30-minute idle window and 24-hour state/write-drift run (MVP §3 L208; PDE §8 L171) are in scope on fsp01 with a `card-guard` heartbeat timeout, pulling back only on a throttle signal (operator decision, 1 November 2026 (D25)); temperatures are recorded, never a pull-back trigger (recorded: the card idles 84-91 °C; the SSD dropped off the bus on 29 Oct 2026); an interrupted or noisy run is reported `Inconclusive` | BF4 card for the BF4 half of the absent/dormant/enabled-empty comparison (MVP §3 L208); DPU-owned NVMe for a qualification-eligible `WritableDisk` record |
| DEV-1 | Management projections (`/resource-ownership`, `/platform-baseline`, `/capabilities` integration facets), `nv-stxctl node ownership` and `platform` commands, PDK scenarios `nvp-*` and named faults (ownership collision, delegation revocation, agent crash with a journaled task) [ARCH] PDE §7 L146 tooling | Yes: collision and revocation faults on real devices; agent-restart task replay with an `operator-manual` owner (no vendor operation submitted) | - |
| DEV-2 | Reference plugins prove the negative boundary: a bucket package requesting a platform family, hardware privilege or ownership is rejected [ARCH] (MKT §9 L454) | Yes | - |
| DEV-3 | First adapters as parallel packages in the NVI §6 order [ARCH] (NVI §6 L166): `nvi-06-dts` TelemetrySource (read-only), `nvi-10-dms` and `nvi-11-redfish` read-only inventory/task observation, `ClockQualitySource` contract, a contract-test security source driving `Advice`/`EnforcementProposal` end to end (labelled test source, not vendor qualification) | DTS pod and `dmsd` are present: real cadence, counter reset and dedupe against CP-015 counters; Redfish read-only inventory on the integrated BMC if the operator enables access; clock adapter reports unsynced/unknown (no PTP); `RevokeTransferGrants` with local fencing on loopback RDMA (functional only, PDE §8 L169); one operator-approved card reboot to exercise post-change re-admission and task adoption (no firmware change, lab rule) | Firmware staging/activation through a real owner; DPF; Firefly/PTP grandmaster; SNAP (NVMe emulation disabled on fsp01) |
| DEV-4 | Multi-card coexistence and lifecycle qualification: competing controllers (DPF vs Mission Control vs nv-stx), interrupted maintenance before/after activation, emergency containment as node failure, offline-safety with real quorum, KMS-member maintenance [ARCH] (NVI §6 L173; PDE §7 L149). These multi-card items are M0-M3 release-gate evidence run only on operator-provided hardware; they never gate DEV-4, which is completable on the single fsp01 BF3 (operator decision, 31 October 2026 (D24); registry §1) | Not provable on one card beyond the single-node items above; reported `NOT_AVAILABLE` on fsp01, never a pass (D24) | ≥ 3 BF3/BF4 nodes with independent failure domains, a switch fabric, a lifecycle controller (DPF or Mission Control/BCM) and BMC access approved for updates; dedicated KMS cards |
| M1 | Registry, descriptor schema, status projections and matrix rows delivered for the M1 profiles (combined BF3/BF4 single-node development and 3-4-node BF4); descriptors and APIs ship with each delivered integration, not every NVIDIA service [ARCH] (ADMIN §9.7 L358; NVI §6 L164); empty-host boot/install/recovery with every adapter absent [ARCH] (NVI §6 L171); coexistence report with three budgets for each M1 profile [ARCH] (MVP §3 L214) | Single-node development row and evidence, reported as BF3 development. Not the M1 combined-DPU exit evidence "no host storage process" (MVP §21 L1571): the fsp01 data path runs through the host's NVMe-oF target | BF4 single-node and multi-node rows and BF4 baseline measurements (M1 requires combined BF3 and BF4 single-node development, MVP §21 L1571, L1580); a card with DPU-owned NVMe for the no-host-storage exit evidence |
| M2 | Accelerator coexistence and scoped containment: CP-015 transfer-grant revocation with physical fencing on real remote RDMA; inspection coverage reporting including direct RDMA bypass; clock-quality tests within key/retention/clock tests [ARCH] (MVP §21 L1572; NVI §6 L175-L176) | Functional regression only | Multi-card RDMA fabric, cuObject/NIXL clients, PTP-capable fabric |
| M3 | Supported compatibility manifest and runbooks; embedded-BF4 profile coexistence evidence when selected; lifecycle adapters under rolling upgrades at 8-64 nodes; BF3 development results reported separately [ARCH] (MVP §21 L1573; NVI §6 L168-L177) | Reported separately, never production evidence | 8-64-node BF4 deployment, Rubin clients, embedded compute-tray BF4 |
| Vendor-gated / C-stage | Sentry/Tower adapters and inspection profile when a versioned SDK exists; Memos when its contract exists; confidential-profile compatibility tests at C-stage admission [ARCH] (NVI §6 L164, L177, L179) | - | Vendor artifacts; confidential hardware |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-NVP-01 | Selector grammar and `ResourceId` canonical form: golden vectors, percent-encoding, case rules, infra key bytes with `esc` of `0x00` in node IDs; family `0x10` value fixtures carry value-header `schema_id` `0x1A01` (PlatformResourceOwnership) / `0x1A02` (OwnerCatalogEntry), `schema_version` 1, matching the SEAM-03 `key-layout.v1.toml` rows for family `0x10` | golden-fixture |
| CT-NVP-02 | Property test over random assign/delegate/revoke/transfer/dispute sequences: ≤ 1 owner per resource, generations strictly increasing, no delegation granted by a non-owner | unit |
| CT-NVP-03 | Second assignment ⇒ `NVP_OWNERSHIP_CONFLICT`; transfer only after release confirmation or recorded fencing of the old owner | unit |
| CT-NVP-04 | Action without delegation ⇒ `NVP_NOT_DELEGATED`; stale proof ⇒ `NVP_OWNERSHIP_STALE` at revalidation | unit |
| CT-NVP-05 | Owner adapter stopped/unreachable ⇒ `OwnerUnavailable`, no takeover, dependent operations fail, existing delegations persist | unit + real-card |
| CT-NVP-06 | Overlapping `Own` claims in two descriptors, or two lifecycle owners for one card ⇒ second rejected | unit + multi-card (DPF + Mission Control) |
| CT-NVP-07 | Post-change diff with an unexplained change ⇒ `Disputed`, readiness held, non-owner actions blocked | unit + real-card |
| CT-NVP-08 | Helper `ProvisionPool`/`MountPool` refused with an empty `ownership`, without an `OwnershipClaim` for the target `WritableDisk` (or, where recorded, its `StorageController`), with a claim whose `owner_ref` owner, generation or delegation differs from the latest `0x80A0` record for that resource up to `journal_seq`, with a SNAP-owned device, or with an `Unassigned` device (fsp01 eMMC); adopt of the delegated host-exported XFS succeeds with `qualification_eligible = false` | unit + real-card |
| CT-NVP-09 | Delegation revocation: CP-015 drains, revokes grants, fences DMA, then `OwnershipRelease`; record stays `Revoking` until then; killed process alone does not release | unit + real-card |
| CT-NVP-10 | Journal round trip of `0x80A0`-`0x80A3` and `0x00A4`-`0x00A5`; torn tail truncation; unknown critical type ⇒ read-only; cluster join reports node records as observations only | unit + real-card |
| CT-NVP-11 | Empty host with zero adapters: no vendor/Kubernetes/fleet traffic, no SDK load, no collector, no new process; install of an adapter package starts nothing until configured and admitted | real-card |
| CT-NVP-12 | Baseline services keep running and uncapped; fit check includes baseline; unfit adapter ⇒ `NVP_INTEGRATION_UNFIT`, unfit preset ⇒ `DEP_PRESET_UNFIT` | unit + real-card |
| CT-NVP-13 | Coexistence report shows baseline, core-incremental, adapter, activated vendor and aggregate separately; core figure not netted | real-card |
| CT-NVP-14 | Descriptor validation: required fields, immutable refs, availability labels, platform entries, privilege ceilings, unknown required feature | unit + golden-fixture |
| CT-NVP-15 | Status facets truth table for the effective rule; stale/unknown never shown healthy; static descriptor inspection with the adapter stopped | unit |
| CT-NVP-16 | Row cannot become `Qualified` without physical evidence per claim; console refuses to advertise it; development rows cannot satisfy production claims | unit + golden-fixture |
| CT-NVP-17 | Changing each dimension (firmware, DOCA, kernel, switch config, placement, release) demotes the node binding; firmware change raises the SEAM-13 refresh trigger | unit + real-card (observed vs pinned values) |
| CT-NVP-18 | Dispatch of an operation outside the allowlist or allocation ⇒ rejected; no passthrough route exists in the OpenAPI document | unit |
| CT-NVP-19 | Crash injection between journal `Requested` and owner ack ⇒ `Uncertain` ⇒ `find_tasks` adoption; no second submission without proven absence | unit + real-card (agent kill) |
| CT-NVP-20 | Interrupted maintenance before and after activation; owner timeout ⇒ `NVP_VENDOR_OUTCOME_UNCERTAIN` | unit + multi-card |
| CT-NVP-21 | Maintenance order enforced; `offline_safety` Unknown/Unsafe ⇒ refused; readiness only after fresh evidence, ownership diff, capability re-discovery and matrix check; phase 2 exits only on `DrainProgress {state: Draining}` answering `Drain {Maintenance, StopAdmissions}`, and phase 4 only on `DrainProgress {state: Drained, dma_fenced = true, unresolved = []}` from every role | unit + multi-card |
| CT-NVP-22 | Owner-side isolation without drain is reported as node failure; no drained status | multi-card |
| CT-NVP-23 | Forged source, stale, replayed, duplicate and gapped observations; unknown tenant mapping stays system-only | unit + real-card (contract-test source) |
| CT-NVP-24 | No observation/advice/controller path yields a login, role, credential, ACL expansion, key release or object grant; advice limited to Deny/StepUp; Sentry/GPU attestation never accepted as DPU evidence | unit |
| CT-NVP-25 | Kernel never calls an advisor inside a metadata transaction; denial checked at the commit/release boundary | unit |
| CT-NVP-26 | `RequiredFresh` heartbeat expiry stops listed operations with `NVP_SECURITY_FRESHNESS_EXPIRED`; no downgrade path | unit + real-card |
| CT-NVP-27 | Forbidden actions unrepresentable; stale-generation and expired proposals rejected; executor resolved from the registry; kernel revalidation failure rejects | unit |
| CT-NVP-28 | `RevokeTransferGrants`: memory stays pinned until fence; stale rkeys/tokens and delayed completions against the exact SDK | real-card (local loopback) + multi-card (remote RDMA, M2) |
| CT-NVP-29 | Coverage report per five paths; `Full` impossible with bypass; required inspection rejects direct RDMA operations or the profile | unit + multi-card |
| CT-NVP-30 | Inspection profile SigV4 conformance: SNI/authority, signed headers, encoded keys, presigned, multipart, range, streaming signatures/trailers, checksums, connection reuse, re-encryption | multi-card (vendor-gated) |
| CT-NVP-31 | Clock observation cannot qualify or advance time; discontinuity raises a block; no servo started by nv-stx; fsp01 unsynced ⇒ `Unqualified` | unit + real-card |
| CT-NVP-32 | DTS cadence reported as measured; no 30 Hz synthesis; counter reset handling; single accounting vs CP-015; scrape not an audit ack | real-card |
| CT-NVP-33 | Tenant projections filtered; no other tenant's observations, inventory or credentials; no per-namespace adapter instance | unit + real-card |
| CT-NVP-34 | Secrets absent from status, diagnostics, support bundles and audit details | unit + real-card |
| CT-NVP-35 | Adapter crash/disable: management and recovery stay available; adapter authority fenced; no ownership change | real-card |
| CT-NVP-36 | Bucket package requesting `nv-stx.platform.*`, `HostMemoryDma` or ownership ⇒ rejected (DEV-2 negative) | unit + real-card |
| CT-NVP-37 | Embedded-profile admission refuses missing owners, enrolled tray drives or relabelled rack | unit + multi-card (M3) |
| CT-NVP-38 | KMS card: lifecycle owner outside the boundary rejected; maintenance one member at a time with KMS quorum check | unit + multi-card |
| CT-NVP-39 | RShim/BMC paths never used without explicit selection; fsp01 host keeps `tmfifo_net0` | real-card |
| CT-NVP-40 | Same device cannot be delegated to CP-014 and owned by SNAP/SPDK | unit + real-card (refusal path; SNAP disabled on fsp01) |
| CT-NVP-41 | `Announced` integrations appear only as `planned` and never effective | unit |
| CT-NVP-42 | fsp01 row stays `Development`; host-exported disk `qualification_eligible = false` blocks production claims | golden-fixture + real-card |
| CT-NVP-43 | Inventory and embedded-profile admission refuse a BlueField count, presence or DPU-mode claim sourced only from fleet-manager mode settings or management-address counts; a fixture with Mission Control-style DPU-mode addresses but no tray inventory stays `Unassigned`/not admitted | unit + golden-fixture; multi-card (M3, embedded profile) |
| CT-NVP-44 | Every §3.30 transition emits its `nvp.*` kind with all mandatory `details` before the mutation is acknowledged; `updated_by`/`approval` resolve to that event; `nvp.*` rows in `audit-kinds.v1.yaml` match §3.30 codes and names | unit + golden-fixture + real-card |

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 WS | Owns crate placement of `nv-stx-platform` (OD-WS-08), layering edges and type homes: only `nv-stx-platform → nv-stx-auth`, shared types in `nv-stx-types` (OD-WS-20 (b) = OD-NVP-19 (b), OD-NVP-14); `[native-providers]` entries for adapters; provider directory naming for adapters (OD-NVP-04) | `layers.toml` edges §3.1 |
| SEAM-02 DM | `NodeId`, `HardwareClass`; `admitted_hardware` values come from matrix rows; declares and encodes (DM-CBE) the shared platform types in `nv-stx-types` (§3.7a there), with NVP semantics; `ProposalId` (0x0026) is IO's, so NVP uses `EnforcementProposalId` (§3.2) | `NodeId`, `HardwareClass`, `PlatformResourceKind`, `ResourceId`, `OwnerId`, `DelegationId`, `ResourceOwnerRef`, `ClockQualityObservation`, `SyncState`, `EvidenceProvenance`, `ArtifactDigest` (§3.7b there; matrix release digests) |
| SEAM-03 MD | Infra family `0x10` PlatformResourceOwnership and owner catalogue keys; protobuf storage mapping of the value (SEAM-03 §3.5 neighbour-schema rule), checked against NVP golden fixtures | key bytes and `schema_id` `0x1A01`/`0x1A02` (high byte `0x1A` = seam 26, SEAM-03 §3.5) §3.6 |
| SEAM-04 PF | Pool provisioning requires a `WritableDisk` proof; SNAP/SPDK exclusion | `ResourceOwnerRef` in provisioning policy |
| SEAM-05 IO | Lifecycle drain/fence of storage roles; containment as failure | maintenance phases |
| SEAM-06 LK | Clock-servo ownership and `ClockQualitySource`; LK decides time; evaluators in nv-stx-storage and nv-stx-lb receive `ClockQualityBatch` | `ClockQualityObservation` (from `nv-stx-types`, re-exported by `nv-stx-locks`; OD-NVP-14) |
| SEAM-07 S3 | Inspection profile must preserve SigV4 semantics; error mapping of NVP denials | coverage, `NVP_INSPECTION_PROFILE_UNSUPPORTED`, `TR_INSPECTION_NOT_COVERED` |
| SEAM-08 RPC | Drain/GOAWAY semantics used by maintenance and `DrainServiceInstance` | §3.22 of SEAM-08 |
| SEAM-09 TR | Function/queue ownership for RDMA devices; transfer-grant containment and DMA fencing; required-inspection path selection | `RdmaDeviceReport.ownership` (`ResourceOwnerRef` from `nv-stx-types`), `RevokeTransferGrants`, `TR_INSPECTION_NOT_COVERED` |
| SEAM-10 FFI | Vendor pins and capability reports feed matrix dimensions; re-discovery after lifecycle changes | `vendor_pins_profile`, `CapabilityReport` |
| SEAM-11 TOP | `offline_safety`, inventory, rack truth, fleet advice | `SafetyReport`, `OfflineSet` |
| SEAM-12 NET | SF/VF and steering ownership; `NetworkRequirementsDeclaration` delivered to the owner | `ResourceOwnerRef` (from `nv-stx-types`), `network.apply-requirements` |
| SEAM-13 ID | Post-change re-admission, refresh triggers, BMC evidence path ownership | `RefreshTrigger`, `evidence.collect` |
| SEAM-14 AUZ | Consumes `Advice`/`AdditionalDenial` at L6 | `Advice` |
| SEAM-15 KEY | Advice cannot release keys; denial only | KEY §3.13 row 11 |
| SEAM-16 EXT | Package mechanics, `manifest.integration`, family registry, `nvpv/1`, provider admission | `SchemaRef`, family IDs |
| SEAM-17 MGT | Routes (node-authority `/resource-ownership` and `/platform-baseline`, operation approve/reject), OpenAPI, operations, `S/qualification-manifests` (OD-MGT-23), CLI grammar; owns the supervisor-channel message set in `schemas/rpc/mgmt/v1/service-control.proto` to which NVP adds its messages | route table §3.26; supervisor messages §3.6 |
| SEAM-18 TEL | Vendor observations, coverage publication, audit events (TEL owns the envelope and `audit-kinds.v1.yaml`; NVP supplies the `nvp.*` rows and `details`); TEL's telemetry `Freshness` is distinct from NVP's `FacetFreshness` | `VendorObservation`, coverage, `nvp.*` audit kinds (range `0x000Exxxx`, §3.30) |
| SEAM-19 DEP | Baseline in presets, fit check, units/slices, journal framing and record types, `HelperRequest` ownership field, supervisor socket and peer check (§3.7 there) | `PlatformBaseline`, journal `0x80A0`-`0x80A3` and `0x00A4`-`0x00A5`, `OwnershipClaim` (declared by DEP as `nv_stx_config::helper::OwnershipClaim`, meaning §3.8) |
| SEAM-20 ERR | `NVP_*` codes, `ReconcileRef::VendorTask` | domain `0x1A` |
| SEAM-21 ADM | Adapter budgets reserved outside data-role admission; overload of signal ingestion | budgets; ADM `ResourceVector` (admission budget) is distinct from NVP `PlatformResourceVector` (platform footprint, §3.10) |
| SEAM-22 KMS | Dedicated-card trust boundary for lifecycle owners | `TrustBoundaryDecl::InsideKmsBoundary` |
| SEAM-23 CON | Console stores and advertises matrix rows; distributes adapter packages | evidence-linked rows |
| SEAM-24 BAK | Checkpoint step before owner execution; ownership records are host-journal state (not namespace backup) | maintenance phase 5 |
| SEAM-25 BIL | Adapter work is not billable customer usage unless a meter is defined; vendor exports never feed the ledger | (NVI §3 L132) |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-NVP-01 | Where is ownership authoritative? MVP §6 L424 limits the shared infrastructure catalog to "only the minimum" ownership/routing/placement/budget/health records and does not name platform resource ownership, so a catalog family needs explicit acceptance | (a) node journal only; (b) infra catalog only; (c) cluster-desired in infra `0x10` + node-local enforced registry in the journal; (d) cluster-desired ownership only as a section of the signed `S/config` desired configuration (CP-023), with no new catalog family, + node-local enforced registry | Interim (M0 freeze, 6 November 2026): (c), §3.6, if the M0 review accepts platform ownership as a record "needed to operate the appliance" under MVP §6 L424 (it is placement-adjacent: CP-014/CP-015 cannot place without it); otherwise (d). Both keep the node registry as the only enforcement source, work without TiKV and on KMS/ingress cards, and never import the journal as cluster authority (MVP §20 L1418) | M0 (with SEAM-03, SEAM-19, SEAM-06 OD-LK-08, which has the same L424 question) |
| OD-NVP-02 | Which nv-stx process hosts the adapters? NVI §3 L123 requires the existing SDK/provider host and forbids a second integration daemon but never names the process | (a) nv-stx-agent supervises process-mode providers and holds authority; (b) providers inside nv-stx-storage/nv-stx-lb; (c) a separate integration daemon | Interim (M0 freeze, 6 November 2026): (a): node lifecycle and service lifecycle are node-agent duties (MVP §3 L170); providers stay outside the management host's failure boundary (ADMIN §1.1 L44; CPD §1 L45); (b) couples vendor failures to data services; (c) is forbidden (NVI §3 L123). SEAM-06 §3.15.1 lists the `ClockQualitySource` adapter under nv-stx-agent; under (a) the agent forwards from the `nv-stx-provider@nvi-08-*` process | M0, decided jointly with SEAM-19 DEP (units), SEAM-11 TOP (inventory/offline-safety caller) and SEAM-17 MGT (routes) |
| OD-NVP-03 | Management surface for ownership | (a) new node subresource `/resource-ownership` + `S/config` section; (b) fold into `/resource-policy`; (c) only via adapter installation configuration | **Closed (8 November 2026, WP-M0-07 task 8 Gate A confirmation): (a)**, settled by the frozen 1.0 text, §3.26 "Management, CLI and console projections" and SEAM-17 §3.20 (the co-owner's confirmation is recorded there: "confirmed by this seam's owner on #265"), as built on main (`system.nodes.resource_ownership.get`, #1260); closed in draft 2 November 2026 (WP-M0-04, SEAM-26 0.4). Ownership exists without any adapter (operator-manual, platform-os), so it needs its own surface, not an adapter's configuration (c) and not `/resource-policy` (b), which carries placement and budget policy. SEAM-17 already registers the routes as node-authority routes requested by this seam (SEAM-17 §3.20; CLI `node ownership`), so no SEAM-17 change is needed; SEAM-17's owner confirms as co-owner in review. Generic core: served on both profiles, with only the generic kinds on `generic-host` (§3.31) | M0 (with SEAM-17); closed in draft 2 November 2026 |
| OD-NVP-04 | Adapter crate location and naming | `providers/nvi-NN-<name>/`; `plugins/`; `providers/platform-*` | Interim (M0 freeze, 6 November 2026): `providers/nvi-NN-<name>/`, package `nv-stx-nvi-NN-<name>`, `link-mode = "process"` | M0 (with SEAM-01) |
| OD-NVP-05 | Granularity of `DeviceLifecycle` | one record per card with component sub-delegations; one per component | Interim (M0 freeze, 6 November 2026): One per card; components only as sub-delegations from that owner (prevents two owners racing on one card) | M0 |
| OD-NVP-06 | Effect of a non-firmware matrix dimension change on readiness | block data readiness; demote claims and alarm | Interim (M0 freeze, 6 November 2026): Demote claims and alarm; firmware/BSP/security changes block via SEAM-13 re-admission | M0 |
| OD-NVP-07 | Proposal approval defaults and approval route | auto; operator-approval; disabled; route via `/v1/operations/{id}` action vs `S/maintenance-jobs` | Interim (M0 freeze, 6 November 2026): All classes `Disabled` by default; administrator may set `OperatorApproval`, and `Auto` only for `AddDenial`/`RequireStepUp`; proposals listed as operations of kind `platform.enforcement-proposal`, approved or rejected through SEAM-17's `POST /v1/operations/{operation_id}/approve` and `/reject` (SEAM-17 §3.12) | M0 (with SEAM-17, SEAM-14) |
| OD-NVP-08 | Cluster-wide propagation of advice | node-local only; replicate via CP-023; AUZ policy change | Node-local; cluster-wide only via AUZ policy change or an approved `AddDenial` proposal | M1 |
| OD-NVP-09 | Is the nv-stx release a matrix dimension? | yes; no | Interim (M0 freeze, 6 November 2026): Yes (stricter; any component change re-qualifies) | M0 |
| OD-NVP-10 | Baseline observation mechanism | operator declaration + on-request local read; automatic discovery | **Closed (8 November 2026, WP-M0-07 task 8 Gate A confirmation): (a)**, settled by the frozen 1.0 text, §3.10 "Platform baseline and coexistence accounting", and measured that way on fsp01 (`evidence/runs/m0-fsp01-probe-20261101-s1/`); closed in draft 2 November 2026 (WP-M0-04, SEAM-26 0.4). An operator declaration plus an on-request, bounded local read of systemd units, cgroup memory and, where a kubelet runs, static-pod manifest files; no vendor API, Kubernetes API, network scan or automatic discovery (NVI §3 L138; ADMIN §9.7 L368). The fsp01 probe of 31 October 2026 measured the baseline exactly this way, read-only (`evidence/runs/m0-fsp01-probe-20261101-s1/`). Generic core for the mechanism; the DTS static-pod read is `bluefield` content (§3.10, §3.31) | M0; closed in draft 2 November 2026 |
| OD-NVP-11 | Freshness/expiry when the wall clock is unqualified (fsp01 clock > 1 year behind) | wall clock; monotonic receipt ages | Interim (M0 freeze, 6 November 2026): Monotonic receipt-age for expiry and replay windows; vendor timestamps advisory while LK time is unqualified | M0 (with SEAM-06) |
| OD-NVP-12 | Owners whose API lacks client correlation IDs | allow with target scan; disable automation | Interim (M0 freeze, 6 November 2026): Declare `correlation_support`; `None` ⇒ operator-observed workflow only | M0 per adapter |
| OD-NVP-13 | Matrix row storage and signing | signed artifacts distributed by console and imported into `S/qualification-manifests`; CP-023 records only | Interim (M0 freeze, 6 November 2026): Signed artifacts + import (aligns with OD-MGT-23) | M0 (with SEAM-17, SEAM-23) |
| OD-NVP-14 | `ClockQualityObservation` type home | `nv-stx-platform` (locks re-exports); `nv-stx-locks` (platform depends on locks); `nv-stx-types` (SEAM-02 §3.7a), re-exported by `nv-stx-platform` and `nv-stx-locks` | Interim (M0 freeze, 6 November 2026): `nv-stx-types`, re-exported by `nv-stx-platform` and `nv-stx-locks`, field-identical to SEAM-06 §3.15.4's reference table: the same decision and default as SEAM-01 OD-WS-20 (b) and OD-NVP-19 (b) | M0 (with SEAM-01 OD-WS-20, SEAM-02, SEAM-06) |
| OD-NVP-15 | May a `DrainServiceInstance` proposal that fails offline-safety escalate to isolation automatically? | yes; no | Interim (M0 freeze, 6 November 2026): No: reject; an administrator may request `IsolateNode` explicitly | M0 |
| OD-NVP-16 | How nv-stx readiness is exported to DPF/Kubernetes | node condition; readiness gate; DPU service status field; annotation | Interim (M0 freeze, 6 November 2026): Qualify against the DPF 26.8 API in M0; whichever is supported without editing generated objects | M0 (needs DPF lab) |
| OD-NVP-17 | Does any external controller manage the fsp01 kubelet/DTS pod? | none (standalone static pods); DPF/other | **Closed (2 November 2026, WP-M0-04, SEAM-26 0.4): none ⇒ `platform-os` owns the kubelet and its DTS static pod.** Read-only evidence: the 31 October 2026 probe found a standalone kubelet (no kubeconfig, no API server), `staticPodPath /etc/kubelet.d/` and the DTS pod listed by crictl, on DOCA 3.0 (`probe-record.v0.json` `od_nvp_17_fact`); after the D26 upgrade the DTS pod is a "static pod, standalone kubelet, Ready" on DOCA 3.5 (`bf3-upgrade-20261101-up1/README.md`), and nv-stx2 confirmed from that session's raw capture an empty `kubeconfig_path`, `staticPodPath /etc/kubelet.d/` and a kubelet run with `--config` only, in both post-upgrade probes (committed in that README by #267). The next BFB change re-confirms it. `bluefield` only (§3.28, §3.31) | M0; closed 2 November 2026 |
| OD-NVP-18 | Unit/slice for adapters | `nvstx-prov.slice` shared with CP providers; dedicated `nvstx-integration.slice` | Interim (M0 freeze, 6 November 2026): `nvstx-prov.slice` with per-unit budgets from descriptors (no new slice) | M0 (with SEAM-19) |
| OD-NVP-19 | Dependency direction of `nv-stx-platform` among L2 crates | (a) platform → auth only, net/transport/locks → platform; (b) move `ResourceOwnerRef`/ids into `nv-stx-types` (DM) so no same-layer edge is needed; (c) platform → extension-api | Interim (M0 freeze, 6 November 2026): (b), as SEAM-01 OD-WS-20 (b), which records the same decision with the same default: `ResourceOwnerRef` (with `PlatformResourceKind`, `Selector`, `ResourceId`, `OwnerId`, `DelegationId`) and `ClockQualityObservation` (with `SyncState`, `EvidenceProvenance`) are declared in `nv-stx-types` (SEAM-02 §3.7a: SEAM-02 encoding, SEAM-26 semantics) and re-exported by `nv-stx-platform`; the only same-layer edge is platform → auth. (b) also lets the L1 `HelperRequest` carry `ResourceOwnerRef` (§3.8). (a) stays the alternative and requires all three edges net/transport/locks → platform to be added together, acyclic only with the SEAM-01 §3.3 `nv-stx-auth` forbidden edges in force. (c) is rejected: not in the SEAM-01 allowlist, and under (a) it closes a cycle through `nv-stx-transport` | M0 (with SEAM-01 OD-WS-20, SEAM-02, SEAM-06, SEAM-14) |
| OD-NVP-20 | Embedded compute-tray BF4: who owns `DeviceLifecycle`, `SteeringDomain` (flow rules, port configuration) and the recovery channels, and what may nv-stx hold? MVP §19 L1394 requires the owners to be identified before co-location but names none; the tray may be OEM-managed, under Mission Control (noDPU/DPU modes, MVP §19 L1392) or under DPF (BF4 Beta, MVP §19 L1396) | (a) OEM/fleet owner holds lifecycle and steering; nv-stx gets only `Use` on one dedicated SF/VF and `Allocate{quota}` on queues, no lifecycle delegation; (b) as (a) plus an `Operate{readiness.read, task.observe}` delegation through the owner's adapter; (c) operator hands nv-stx lifecycle of the tray DPU | Interim (M0 freeze, 6 November 2026): (b): keeps one owner per resource and lets maintenance observe the owner's tasks; (c) is not recommended: the tray DPU's lifecycle also governs the compute client's connectivity (MVP §19 L1398), and it is legal only as an explicit operator/OEM assignment, never by nv-stx taking an existing controller's role (NVI §3 L131). Whichever owner is chosen, it must not make an external orchestration runtime mandatory for the storage service (MVP §19 L1394) | M0 embedded-feasibility record when selected (MVP §21 L1570); evidence at M3 (MVP §21 L1573) |
| OD-NVP-21 | Seam shape after D35: this seam now holds a generic platform core that applies on any host (disk and controller ownership, clock quality, baseline, status, matrix) beside the `bluefield`-only NVIDIA integration (§3.31) | (a) keep one profile-tagged document, with §3.31's scope table marking the generic core and the `bluefield`-only parts; (b) split the NVIDIA integration into a separate seam later and keep SEAM-26 as the generic platform core | Interim (M0 freeze, 6 November 2026): (a) until the M0 freeze: one document keeps the IDs, the code home `nv-stx-platform` and the cross-seam citations stable while the D35 code is pending; the choice is reviewed at the freeze | M0 freeze |

## 13 Change protocol

[ARCH] Changes to §4 contract decisions update the architecture plan and affected companion contracts in the same
change (MVP §4 L349). [PROPOSED] A change to this seam changes, in the same commit or PR (see router skill
`nv-stx-seams`):

1. This document (version, changelog, affected INV/CT/OD rows; IDs append-only, retired IDs marked "Retired").
2. `crates/nv-stx-platform/**` and its `SEAM_VERSION`; `services/nv-stx-agent/src/platform/**`.
3. Every site found by `grep -rn "SEAM-26" crates providers plugins services tools` that the change affects
   (helper `OwnershipClaim` check, CP-014 pool attach, CP-015 device/queue claims, NET binding, kernel L6 and proposal
   revalidation, LK clock intake, console row advertisement).
4. `schemas/records/nvp/**`, `schemas/rpc/nvp/platform-families.v1.cddl`, `schemas/formats/nvp/resource-id.v1.abnf`
   and golden fixtures, `schemas/errors/nvp.v1.toml`, `schemas/openapi/nvp-*.json`,
   `nvp.*` rows of `schemas/telemetry/audit-kinds.v1.yaml`.
5. Neighbour documents whose interface rows change: SEAM-03 (family `0x10` protobuf mirror and `schema_id`
   `0x1A01`/`0x1A02`, owner-catalogue kind `0xFF01`), SEAM-19 (journal types `0x80A0`-`0x80A3` and `0x00A4`-`0x00A5`,
   `HelperRequest` `ownership: Vec<OwnershipClaim>` on `ProvisionPool`/`MountPool` with the `journal_seq` match rule,
   baseline in presets), SEAM-17 (routes, CLI, supervisor-channel messages `OwnershipView`, `OwnershipRelease`,
   `AdviceSetUpdate`, `ClockQualityBatch`, `ProposalRevalidate`, `ProposalExecute`, `ProposalOutcome` (listed in
   SEAM-17 §3.21.1 platform additions) and the `Drain` `kind`/`stage` and `DrainProgress`
   `state`/`dma_fenced`/`unresolved` fields that §3.17 depends on, in `service-control.proto`), SEAM-16 (family
   registry, `manifest.integration`,
   `nvpv/1` dispatch header), SEAM-02 (§3.7a platform types and their DM-CBE encoding), SEAM-12 (`ResourceOwnerRef`),
   SEAM-09 (`RdmaDeviceReport.ownership`, `TR_INSPECTION_NOT_COVERED`), SEAM-06 (`ClockQualityObservation` home),
   SEAM-13 (refresh triggers, BMC path), SEAM-14 (`Advice`), SEAM-18 (coverage, vendor observations, `nvp.*` audit
   kinds and the `0x000Exxxx` range row of §3.6), SEAM-20 (codes), SEAM-01 (layer edges, type homes under OD-WS-20,
   `[native-providers]`, adapter crate paths), SEAM-10 (an engine for any adapter that needs a vendor C API),
   SEAM-11 (offline-safety callers), SEAM-23 (row advertisement).
6. `tests/scenarios/nvp-*` real-card scenarios and `crates/nv-stx-testkit/` fixtures; the fsp01 registry and
   baseline fixtures when card facts change.
7. `.claude/skills/nv-stx-seam-nvidia-platform/SKILL.md` when the enforcement checklist changes.
8. When a vendor release changes (DOCA, BSP, firmware, DPF, DMS schema): the descriptor, the vendor-pins profile
   (SEAM-10) and a new matrix row; never an in-place edit of a qualified row.

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Optional versioned adapters through the existing plugin framework; vendor containers are not tenant plugins | NVI §1 L9 |
| Three placements; ARM64 ≠ BlueField compatibility; BF4 DPU ≠ STX; standalone vs DPF separate | NVI §1 L11 |
| GA label is not qualification; pin artifacts; immutable commits | NVI §1 L13 |
| Sentry/OpenShell status and plan | NVI §2 NVI-01 L19-L23 |
| Tower plan: HAProxy default, inspection profile, denial-only | NVI §2 NVI-02 L27-L29 |
| Argus/App Shield: bindings, sensitivity, no DMA to bucket plugins | NVI §2 NVI-03 L33-L35 |
| DPF matrix and CRDs; do not edit generated objects | NVI §2 NVI-04 L39-L43 |
| Single steering authority; declare requirements | NVI §2 NVI-05 L47-L49 |
| DTS baseline, cadence, no duplicate accounting | NVI §2 NVI-06 L53-L55 |
| Flow Inspector: owner allocates mirrors | NVI §2 NVI-07 L59-L61 |
| Firefly / clock quality; no competing servo | NVI §2 NVI-08 L65-L67 |
| SNAP: no shared writable device; stopped process ≠ release | NVI §2 NVI-09 L71-L73 |
| DMS read-only, allowlisted; no command forwarding | NVI §2 NVI-10 L77-L79 |
| Redfish/RShim; never seize RShim; no BFB flash by core | NVI §2 NVI-11 L83-L85 |
| Device evidence distinct; no self-approval | NVI §2 NVI-12 L89-L91 |
| Accelerator integration rules | NVI §2 NVI-13 L95-L101 |
| Memos reserved | NVI §2 NVI-14 L105-L107 |
| UROM restrictions | NVI §2 NVI-15 L111-L113 |
| Fleet systems advice only; outage no transfer; no repeat | NVI §2 NVI-16 L117-L119 |
| No second integration daemon or database | NVI §3 L123 |
| Descriptor content and six states | NVI §3 L127 |
| SecuritySignalSource | NVI §3 L128 |
| RuntimePolicyAdvisor | NVI §3 L129 |
| EnforcementProposal | NVI §3 L130 |
| PlatformLifecycleAdapter | NVI §3 L131 |
| TelemetrySource/ExportSink | NVI §3 L132 |
| ClockQualitySource | NVI §3 L133 |
| Transport/storage/cache providers | NVI §3 L134 |
| Configuration description, admin authority, tenant filtering | NVI §3 L136 |
| Bounded discovery; Rust; local recovery | NVI §3 L138 |
| One owner per resource class; versioned delegation; no concurrent reconciliation | NVI §4 L142; MVP §3 L212 |
| Profile budgets; baseline; reject unfit | NVI §4 L144 |
| Planned maintenance sequence; emergency containment | NVI §4 L146 |
| Failure policies | NVI §4 L148 |
| TLS ingress, Tower profile | NVI §5 L152; MVP §12 L876 |
| Coverage per path; bypass | NVI §5 L154 |
| DMA containment | NVI §5 L156 |
| Namespace isolation through adapters | NVI §5 L158 |
| Confidential recipient approval | NVI §5 L160; FUTURE-FEATURES L208; CONF L351 |
| Delivery order, M0/M1 reservation, matrix evidence | NVI §6 L164-L166 |
| Acceptance items 1-8 | NVI §6 L168-L177 |
| Remaining vendor questions | NVI §6 L179 |
| Integration surface summary | MVP §2 L76 |
| OEM preinstallation must not commandeer resources | MVP §3 L181 |
| Dormant vs enabled-empty | MVP §3 L185 |
| Empty-core startup prohibitions | MVP §3 L189 |
| Footprint targets and measurement | MVP §3 L191-L208 |
| Coexistence with NVIDIA platform software | MVP §3 L212-L214 |
| Agent duties | MVP §3 L170 |
| Device admission, claims, refresh | MVP §3 L262-L278 |
| KMS trust boundary and quorum | MVP §10 L665, L676 |
| Vendor telemetry into CP-006/CP-020 | MVP §16 L1107 |
| Audit of administrator changes and admission decisions; administrative-mutation audit content; audit before acknowledgment; privileged infrastructure audit | MVP §3 L270; ADMIN §3 L100, L106; MVP §16 L1091, L1095 |
| Embedded profile checks | MVP §18 L1316; MVP §19 L1392-L1400; MVP §3 L82 |
| Mission Control noDPU/DPU modes; management addresses are not physical BlueField counts | MVP §19 L1392 |
| DPF BF4 Beta is a release gate; DPF/Kubernetes never mandatory | MVP §19 L1396 |
| Infrastructure catalog holds only minimum records; behaviour during catalog unavailability | MVP §6 L424-L426 |
| Local journal content limits; no fallback cluster database | MVP §20 L1418; ADMIN §1.1 L36 |
| M0 stop/go: DPU access to local disks without host services | MVP §21 L1570, L1582; MVP §1 L48 |
| M1 exit evidence "no host storage process"; combined BF3 and BF4 single-node development | MVP §21 L1571, L1580 |
| Same-card loopback is not remote-RDMA evidence | PDE §8 L169 |
| Development owners of each adapter family | CPD §4 L177-L181 |
| One owner per device/flow/firmware control | CPD §4 L179 |
| OpenShell Rust client transport (HTTPS/OIDC, no mTLS client certificates) | NVI §2 NVI-01 L21, L23 |
| Signals/advisors cannot rewrite authorization, routing or hardware policy | ADMIN §9.7 L364 |
| Helper/updater never change NIC/eSwitch/forwarding/firewall; no firmware flash at install | MVP §3 L183; ADMIN §1.2 L50 |
| NVIDIA integration qualification item | MVP §18 L1360 |
| Matrix and re-qualification | MVP §19 L1408; FUTURE-AI-DATA-CENTER-PLAN §10 L153 |
| Adapter contracts reuse SDK; optional packages | MVP §20 L1540-L1542 |
| Stages | MVP §21 L1560-L1582; PDE §7 L145-L149; PDE §8 L157-L171 |
| Integration management, state, authority, adapter rules | ADMIN §9.7 L358-L368 |
| Platform operations table | ADMIN §9.3 L295-L307 |
| Zero-plugin host, provider separation | ADMIN §1.1 L36-L46 |
| Coexistence without NIC/eSwitch change | ADMIN §1.2 L50-L54 |
| API-P13 coverage | COV §5 L143 |
| Optional NVIDIA integration ownership (CPD) | CPD §4 L171-L183; CPD intro L15 |
| Adapter extension roles (MKT) | MKT §9 L442-L454; MKT intro L15 |
| Factory-dormant preload rules | CPD §1 L39; MKT §1 L31 |
| Baseline accounting of SSH/OS supervision | PDE §8 L171 |
| DPU security products are not tenant confidentiality | CONF L108 |
| ADC consumption of integration profiles | FUTURE-AI-DATA-CENTER-PLAN L23, L180 |
| Follow-up 45 and decision record | MVP §22 L1670; MVP §23 L1740 |
| fsp01 card facts | brief §6 (verified read-only 31 October 2026) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-26/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Verification pass (no ID renumbered): corrected citations (SEAM-01 edge reference, queue-allocation, safety-check, forbidden-proposal and helper sources, `MVP §3 L82`); retagged unsupported [ARCH] parts as [PROPOSED]; removed or qualified unverified vendor details (Redfish resource name, DTS read path, XLIO/VMA device use, generic BF4 DPF status); aligned display form and task handle with SEAM-02; added MVP §6 L424 tension to OD-NVP-01, hosting rationale to OD-NVP-02, OD-NVP-20 (embedded ownership split), INV-NVP-47 and CT-NVP-43 (Mission Control modes), CPD §4 development owners, OpenShell transport rule; made the stage table explicit about what the single fsp01 BF3 with a host-exported NVMe-oF disk cannot prove |
| 0.1 | 31 October 2026 | cross-seam audit fixes: added §3.30 audit events (`nvp.*` kinds in SEAM-18 range `0x000Exxxx` with mandatory `details`; §3.1 `src/audit.rs`; §3.20, §7, §11, §14 rows; CT-NVP-44 appended); audit kinds published as `nvp.*` rows of `schemas/telemetry/audit-kinds.v1.yaml` instead of the unversioned `schemas/telemetry/audit/nvp-events.json` (header, §13); renamed `ResourceVector` to `PlatformResourceVector` (§3.10, §3.11) to avoid colliding with SEAM-21's admission `ResourceVector`; renamed status `Freshness` to `FacetFreshness` (§3.12) to avoid colliding with SEAM-18's telemetry `Freshness`. No IDs renumbered |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: OD-NVP-19 and OD-NVP-14 defaults set to (b) / `nv-stx-types`, matching SEAM-01 OD-WS-20 (b) and SEAM-02 §3.7a (shared platform types declared in `nv-stx-types`, re-exported by `nv-stx-platform` and `nv-stx-locks`; only same-layer edge platform → auth; header consumer list split by dependency kind); `VendorTaskHandle` and the new `EnforcementProposalId` (replacing the colliding SEAM-02 `ProposalId`) are NVP-local opaque handles outside the ID registry; `NVP_INSPECTION_PATH_UNCOVERED` retired in favour of SEAM-09 `TR_INSPECTION_NOT_COVERED`; §3.15 defers the dispatch header (with `trace`) to SEAM-16 §3.19.5 and uses one required-key rule (≥ 1000); supervisor messages moved to SEAM-17's `service-control.proto`, with new `AdviceSetUpdate`, `ClockQualityBatch`, `ProposalRevalidate`/`ProposalExecute`/`ProposalOutcome` and maintenance phase 4 on `DrainProgress` (`PrepareStop`/`StopReady` only when the role stops); infra family `0x10` value is MD's protobuf mirror with NVP-assigned `schema_id` values (§3.6), CBOR kept for the journal; helper `OwnershipClaim` field; node-authority routes for `node.admin`/`node.read-only` and the operation approve/reject route; clock observations forwarded to every local evaluator, including nv-stx-lb; §3.24 row 1 split ([ARCH] owners recorded; [PROPOSED] delegations per OD-NVP-20) and `prod-embedded-ingress`; retagged quorum, clock-qualification and re-discovery claims as [PROPOSED] and cited NET binding to NVI/MVP directly; adapter `nv-stx-nvidia` use gated on SEAM-10 and `[native-providers]`; stale SEAM-18/SEAM-19 registration notes updated. No IDs renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): family `0x10` value-header `schema_id` brought to the SEAM-03 §3.5 rule (high byte = seam number in binary, `0x1A` = SEAM-26, the same byte as the §6.1 error domain): `0x1A01` PlatformResourceOwnership and `0x1A02` OwnerCatalogEntry, `schema_version` 1 (formerly `0x2601`/`0x2602`, which name no seam under that rule and were never released); §3.6, CT-NVP-01, §11 SEAM-03 row and §13 item 5 updated |
| 0.1 | 31 October 2026 | SCC alignment with SEAM-17 §3.21.1: §3.6 messages are listed there with these fields; §3.17 phase 2 uses `Drain {Maintenance, StopAdmissions}` → `DrainProgress {Draining}` and phase 4 uses `Drain {Maintenance, Full}` → `DrainProgress {Drained, dma_fenced = true, unresolved = []}` (fields now defined by SEAM-17, no longer requested); `DrainServiceInstance` uses `Drain {Enforcement, Full}`; CT-NVP-21 extended; no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication (helper ownership field): SEAM-19 adopts `ownership: Vec<OwnershipClaim>` on `ProvisionPool`/`MountPool`. §3.8 names `nv_stx_config::helper::OwnershipClaim` as the type's declaration (meaning stays here), says `registry_generation` is carried for correlation and never compared, and states the match against the latest `0x80A0` record up to `journal_seq`. INV-NVP-02, CT-NVP-08, the DEV-0 row and the §11 SEAM-19 row follow; no ID renumbered |
| 0.1 | 31 October 2026 | Matrix `nv_stx_release`/`plugin_bundle` typed `ArtifactDigest` from `nv-stx-types` (SEAM-02 §3.7b), because `nv-stx-platform` has no edge to `nv-stx-extension-api` or `nv-stx-package`; §3.1 crate rule and §11 SEAM-02 row updated |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: family `0x10` `schema_id` `0x1A01`/`0x1A02` under the SEAM-03 §3.5 seam-number rule; SCC `Drain` `kind`/`stage` and `DrainProgress` `state`/`dma_fenced`/`unresolved` mirrored from SEAM-17 §3.21.1 in §3.6, §3.17, §3.20 and CT-NVP-21; helper `ownership: Vec<OwnershipClaim>` declared as `nv_stx_config::helper::OwnershipClaim` with the latest-`0x80A0`-up-to-`journal_seq` match (§3.8, INV-NVP-02, CT-NVP-08); matrix digests typed `ArtifactDigest` (SEAM-02 §3.7b); no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2 (helper ownership field): §13 item 3 names the helper site as the `OwnershipClaim` check. The guarding checklist §B helper items now say `ProvisionPool`/`MountPool` carry `ownership: Vec<OwnershipClaim>`, never an `OwnershipProof`, with the SEAM-19 §3.6 refusal causes. No change to §3.8, INV-NVP-02 or CT-NVP-08; no ID renumbered |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): DTS, DMS and the `lifecycle/card` row name the D26 pin (firmware 32.50.1002, BFB `bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod`, DOCA 3.5.0098) and D26's recorded-upgrade rule; the dev-card limitations and the §9 DEV-0 idle/drift runs follow D25 (`card-guard` heartbeat, throttle-signal pull-back, in scope on fsp01); the SEAM-10 `vendor_pins_profile` ID is left to SEAM-10; "never flash BFB from the core" (NVI-11) unchanged; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | Freeze tensions T1-T12 (lane nv-stx3, WP-M0-04 design note §6, #163 README; content agreed with lane nv-stx8). §3.2: new eMMC selector `blk/mmc.<host>` (T10), a card-scoped position naming the eMMC host controller by its ACPI `hid`:`uid` attributes (never the sysfs `:NN` instance counter), its ACPI namespace path when no `_UID` exists, or its device-tree path, in one canonical `%hh` form with no literal `/` inside the host path, never a kernel name or anything CID-derived (the CID contains the serial), "qualify in M0" with NO DATA if no stable identifier exists; the ABNF now defines the previously undefined `sel-char` and `nqn` (T12), with `nqn` bounded at 178 bytes so `blk/nvmeof.<nqn>/<nsid>` fits SEAM-02 §3.7a's 200-byte selector cap (a longer NQN is refused, never truncated; nv-stx review); committed records use non-serial forms (lane nv-stx2 redaction rule). §3.28: the NVMe-oF owner is `OwnerId 0x8000` `host-fsp01-nvmeof-target` (node-local, T7); the boot NVMe holds no pool and no TiKV/PD state (D24, D28 (a), T1); the eMMC is never formatted or wiped as part of the plan (D24, T2); the preamble says which facts are D26 post-upgrade. Matrix: new Draft row `dev-bf3-b3220-doca3.5-combined` with the D26 measured pin and `vendor_pins_profile = dev-bf3-b3220-doca-3_5_0098` (SEAM-10 0.2, #161; T8, T11); the `doca3.0` row was only `Draft`, so it is `Withdrawn` with its reason (the §3.13 state machine has no `Draft → Superseded`), never edited in place; the §3.13 slug example and the §9 M0 row name the 3.5 row. §9: DEV-0 temperatures are recorded, never a pull-back trigger (D25; T3, T9); DEV-4's multi-card items are release-gate evidence that never gates DEV-4 and report `NOT_AVAILABLE` on fsp01 (D24; T4); D24/D26/D28 cited where rows changed (T5). The guarding skill's red-flag note on SEAM-06's `ClockQualityObservation` re-export is resolved (SEAM-06 §3.15.4 already re-exports it from `nv-stx-types`; T6). No INV, CT or OD added, renumbered or retired; no [ARCH] statement changed. `SEAM_VERSION` 0.2 in `nv-stx-platform` and the catalogue. Dependent seams need no change: SEAM-19 §3.26 already places TiKV/PD on the 1 TB NVMe (D24), and SEAM-10 0.2 already defines the 3.5 vendor-pins profile |
| 0.3 | 2 November 2026 | D35 contract PR (a), lane nv-stx. Operator directive D35 adds the `generic-host` deployment profile beside `bluefield`. This version applies the XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026 (MVP §24). D35.2 is still pending, so `generic-host` is for development and test only. The new §3.31 splits this seam by profile in a scope table. The generic core applies on any host: disk and controller ownership through `OwnershipGuard`, including a generic host's direct NVMe, the helper pool guard, clock quality, the platform baseline, `IntegrationStatus` and `PlatformMatrixRow`. The `bluefield`-only parts are device lifecycle, steering, SF/VF, queues, recovery channels, the adapter families, the embedded-BlueField profile, the KMS card and the fsp01 mapping. A generic host gets no SEAM-26 NVIDIA adapter. Two generic matrix rows, x86_64 and Graviton aarch64, are proposed. Same-line markers are added to the §1 premise and to INV-NVP-38, -42, -43, -46 and -47. One ID is added: OD-NVP-21, on keeping one profile-tagged document until the M0 freeze or splitting out an NVIDIA-platform seam later. No INV or CT is added, and no ID is renumbered or retired. No `bluefield` rule is relaxed. The matrix code for generic rows is D35 item 2 and is not implemented yet; the `SEAM_VERSION` constant and the catalogue are stamped by the lead |
| 0.4 | 2 November 2026 | WP-M0-04 Gate A, lane nv-stx8 (SEAM-26 owner), stacked on 0.3 (#260); held for review. Three open decisions are closed at their recommended defaults and placed on the §3.31 split. **OD-NVP-03** closed in draft (a): node `/resource-ownership` and the `S/config` ownership section; generic core; SEAM-17 already registers the routes, so no SEAM-17 change; co-owner confirmation in review. **OD-NVP-10** closed in draft (a): operator declaration plus an on-request, bounded local read; generic core for the mechanism, the DTS static-pod read `bluefield` content (§3.10). **OD-NVP-17** closed on evidence: no external controller on fsp01, so `platform-os` owns the kubelet and DTS pod; `bluefield` only (§3.28, with the probe and upgrade records cited). §3.31 gains a placement table; §3.26 route rows cite OD-NVP-03. `tests/benchmarks/m0/platform` regenerated (the DTS qualify row records the closure). No INV or CT is added, and no ID is renumbered or retired; no [ARCH] statement changes. `SEAM_VERSION` 0.4 |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 17 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 8 November 2026 | #1260 (S1.6 S6j; ruling by lane nv-stx8, SEAM-26 owner): §3.26 states the resource-ownership GET body, view v1 (`node_id`, `registry_generation`, ordered `owners` and `records` with `delegations {delegate_id, rights, active}`; decimal-string u64s; closed `rights` word `observe\|use\|own`; append-only wire words; `ETag` the registry generation), and that as built the GET needs `node.admin` (the `node.read-only` read is owed). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | Docs PR by lane nv-stx8 (SEAM-26 owner), on the XO's order. New §3.11.1 records the descriptor as built (#1570, CT-NVP-14): one `admit()` entry point; under the XO ruling of 8 November 2026, option (a), the five security-relevant untyped sub-trees (`dependencies`, `known_incompatibilities`, `credentials`, `tenant_projection`, `extensions`) are refused when filled, and `KubernetesApi`/`BmcSession` are refused on a system installation for that reason; the other untyped sub-trees are bounded (8 KiB each) and recorded; the wire spellings (snake_case; struct variants only). It also gives the shapes still owed to the typing PR (`Dependency`, `SupportedOperation`, `CoveragePath`, `PathCoverageDecl`, `EvidenceRef`, `ManifestExtension`) and bounds for the table's shapes. §3.26 view v1 names the §3.4 well-known owners 1 `nv-stx`, 2 `operator-manual`, 3 `platform-os` (#1577), replacing "2 `platform-os`". Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | WP-M0-07 task 8 Gate A confirmation (XO ruling: "closed in draft" does not count for the gate): §12 OD-NVP-03 (a) and OD-NVP-10 (a) move from closed in draft to Closed. The frozen texts settle them: §3.26 with SEAM-17 §3.20, where the co-owner confirmed on #265, and §3.10 with the fsp01 probe. Main serves the ownership GET (#1260). Clarified in place at 1.0. No section, ID, code or default changed |
| 1.0 | 16 November 2026 | Daily docs 20261116b: SEAM-26 owner ruling (nv-stx8, S1.6 task 5, recorded at their request through nv-stx3's rows of 16 November 2026), §3.26: the platform-baseline GET body, view v1: `{ node_id, source: "preset", preset_id, declaration: null, preset_baseline: { memory_bytes, reserved_cpus?, services, measurement? }, coexistence_report: null }`. The nulls are explicit; the baseline carries no revision or ETag and is never called a declaration; `measurement.evidence` is a reference; 503 without an admitted preset baseline; roles are those of the resource_ownership row (node.admin, node.operator, node.read-only), so the "node.read-only not served yet" line is stale once the code merges. Code: nv-stx3 PR/platform-baseline. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.12, §3.14 and §3.21, the first NVIDIA integration adapter, recorded as built (S4.28 slice 1, WP-D3-28 task 1; operator's selection of the DTS + Redfish adapter profile, 15 November 2026; lane nv-stx8; code #2822). `nvi-06-dts` is a provider process (`providers/nvi-06-dts`, bin `nv-stx-nvi-06-dts`, `nvpv/1`, family `nv-stx.telemetry.v1`), hosted by the supervisor like CP-006 and on the closed hostable list; `schemas/workspace/layers.toml` refuses any `nv-stx-nvi-*` dependency of the agent and of nv-stxctl, so core links only `nv-stx-platform`. Its client can only `GET http://127.0.0.1:9100/metrics` (DTS's Prometheus export; any other method, host or path is refused before a client exists), follows no redirect, refuses transfer and content encodings, and is bounded at 4 MiB per answer (16 KiB head), 1 s connect and 3 s per read. It reads at most 64 counter families every `NVSTX_NVI06DTS_INTERVAL_S` (1-300 s, default 10), measures cadence and last success, counts counter resets, and never writes to DTS (§3.21). It is observe-only: its descriptor has no operations and every DISPATCH is refused (INV-NVP-35, CT-NVP-15). It reports to the agent through host method 3 `integration_status` of `nv-stx.telemetry.v1` (`crates/nv-stx-platform/src/status.rs:479`; 16 KiB, strict JSON, served only to the hosted DTS adapter). `GET /v1/system/nodes/{node_id}/capabilities` fills `integrations[]` with the §3.12 status facets (source, observation time, freshness) from the last report the agent holds, never calling DTS; with no installation record the list is `[]`. Descriptor admission at install is not built, so `admitted` shows `not_admitted` (INV-NVP-12) and the entry is never effective. Redfish, DMS, merging DTS output into CP-006/CP-020 and the helper unit and service-account rows are not built. No new INV, CT, OD or error code; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 21 November 2026 | Docs (nv-stx8 owed lines): RDMA function ownership claims, recorded as built by #2976 (S4.13 task 5, WP-D3-13 task 5). `nv-stx-platform` adds the kinds `NetworkFunction` (`network-function`, registry code 0x0020) and `QueueAllocation` (`queue-allocation`, 0x0022), the right `Allocate{quota}` and the action `Allocate{count}` (covered only by an Allocate quota that holds it, or by Own; `covers()` keeps the old rule for the existing actions), and a delegation id and version on a delegation. §3.28 development baseline: on development nodes only, the agent seeds `fn/<bdf>` per RDMA function (owner platform-os, Use delegated to nv-stx, `qualification_eligible` false) and `q/fn/<bdf>/rdma` with Observe only; production nodes get no RDMA records until an administrator assign route exists; Allocate is not granted on fsp01 until a read-only check confirms no XLIO/VMA daemon or DTS pod holds contexts or queues on these devices. The agent passes the functions nv-stx may Use to storage as the closed `rdma_claims` member of `admitted-native.json` at each storage launch (agent and storage ship together: an older storage refuses the member), and CP-015's `open_claimed` refuses `not_delegated` before any native open (INV-NVP-02). |
<!-- nv-stx:seam-changelog end -->
