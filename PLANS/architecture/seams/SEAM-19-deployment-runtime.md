# SEAM-19 Process model, packaging, configuration and on-card layout

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-19 / deployment-runtime / DEP |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-deployment-runtime/SKILL.md` |
| nv-stx services and tools involved | Every nv-stx runtime component is deployed, supervised, configured and budgeted under this seam. **Producers/enforcers:** `nv-stx-agent` with its built-in management host (the one resident core process; owner of the host installation journal, development-mode state machine, role lifecycle, footprint reporting, and the lazily launched privileged helper/updater oneshots); the off-card builder (`cargo xtask dist`, SEAM-01) and `nv-stx-plugin pack` (artifact producers). **Supervised processes:** `nv-stx-lb`, `nv-stx-storage` (with the extension host and its isolated plugin workers and configuration preview workers), `nv-stx-kms` (dedicated KMS cards, or a separate development process), `nv-stx-verifier` (device verifier and service-admission workers; name confirmed by the product owner 31 Oct 2026, not named by the architecture), `nv-stx-console` (headless console and PDK console backend; name confirmed by the product owner 31 Oct 2026, not named by the architecture), trusted provider processes (CP-023 administration, CP-020 rack telemetry publisher and 1 Hz baseline, CP-005 backup, CP-006 telemetry export, authentication providers, SEAM-26 NVIDIA adapters `nv-stx-provider@nvi-NN-<name>`). **Tools:** `nv-stxctl` (local enable/disable, `development enable/disable`, `console register`, footprint and status inspection), `nv-stx-plugin` and the PDK MCP adapter `nv-stx-pdk-mcp` (deploy through the production path, read mode/epoch and supervision state), the Claude Code `nv-stx-dev-*` skills (SSH/OS recovery that must discover the published supervision profile). **Third parties under this seam's process model:** systemd and the OS package manager, TiKV and PD (shared metadata), HAProxy when it runs on a BlueField, and the pre-existing NVIDIA/OEM platform services (OVS, DOCA Telemetry Service, DMS, kubelet) as the protected platform baseline |
| Owning crates | `crates/nv-stx-config/` (L1: config schema, layering, paths, resource presets, helper request, BOM record; `devmode::NodeMode` and the readiness record types `readiness::{NodeReadiness, RoleReadiness, RoleDesired, ProcessState, DataReady, AdmissionView, FootprintState}`, homed at L1 so L1/L2 consumers can use them: SEAM-13 §3.3, SEAM-17 §3.18.3, SEAM-11 OD-TOP-25 (a); brief §4); `crates/nv-stx-runtime/` (L4: shared service main, panic policy, signals, `sd_notify`, supervisor channel, readiness behaviour, re-exporting the `nv-stx-config` readiness types; proposed by SEAM-01 §3.1); `crates/nv-stx-package/` (artifact container, digests, signature envelope, trust policy, verification policy and records; co-owned with SEAM-16, which owns the extension sections of the manifest, SEAM-01 §3.4); agent modules `services/nv-stx-agent/src/{journal,devmode,lifecycle,supervisor,footprint,upgrade,hardening,bom}/` and the helper binary `services/nv-stx-agent/src/bin/nv-stx-helper.rs` (proposed); `packaging/` (systemd units, `sysusers.d`/`tmpfiles.d`, core-only `.deb` recipe; proposed top-level directory, OD-DEP-19) |
| Consuming crates/services | `services/nv-stx-agent/`, `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-kms/`, `services/nv-stx-console/`, `services/nv-stx-verifier/`; `crates/nv-stx-extension/` (worker spawn placement, cgroup and UID rules, `PackageVerifier` use), `crates/nv-stx-mgmt-api/` (upgrade, footprint, readiness, mode status resources; `NodeMode` through the L1 edge `nv-stx-mgmt-api` → `nv-stx-config`, SEAM-01 §3.3), `crates/nv-stx-console-proto/` (artifact digests and kinds in transfer), `crates/nv-stx-identity/` (identity key location, credential rotation at re-entry, `NodeMode`), `crates/nv-stx-telemetry/` (log/audit locations and budgets), `crates/nv-stx-admission/` (preset budgets, rendered `ResourceEnvelope` values), `crates/nv-stx-topology/` (instance tags from bootstrap config, per-role readiness record), `crates/nv-stx-net/` (bind addresses), `crates/nv-stx-kms-core/` (state directory), `crates/nv-stx-transport/` and `crates/nv-stx-rpc/` (socket paths), `crates/nv-stx-nvidia/` (memlock/hugepage limits); `providers/cp-0xx-*`; `plugins/*` (artifact format); `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/`, `tools/xtask/`; `tests/scenarios/` |
| Machine-readable schemas | `schemas/config/node-bootstrap.v1.schema.json`, `schemas/config/resource-preset.v1.schema.json` (the §3.8 `ResourcePreset`, since #2103; the shipped presets are JSON at `share/presets/<name>@<revision>.json`), `schemas/config/presets/*.toml` (the EC2 device mapping file, §3.28.4), `schemas/formats/artifact-container.v1.md`, `schemas/formats/artifact-manifest.v1.schema.json`, `schemas/formats/dsse-artifact-statement.v1.schema.json`, `schemas/formats/trust-policy.v1.schema.json`, `schemas/formats/verification-record.v1.schema.json`, `schemas/formats/fixtures/{artifact,host-journal}/`, `schemas/records/dep/host-journal-dep.v1.cddl` (DEP's host-journal payloads: `0x8041`, §3.18.1, since 0.23; `0x8042`, §3.18.3; `0x8002`, §3.20, since 0.44), `schemas/telemetry/footprint-report.v1.schema.json` (shared with SEAM-18), `schemas/errors/dep.v1.toml` (shared with SEAM-20) (all to be created) |
| Planned schemas (created with the code that first needs them) | `schemas/config/effective-config.v1.schema.json`, `schemas/config/supervision-profile.v1.schema.json`, `schemas/config/helper-request.v1.schema.json`, `schemas/config/platform-bom.v1.schema.json`, `schemas/formats/host-journal.v1.md`, `schemas/records/dep/{devmode,core-upgrade,installation,card-hardening}.v1.schema.json`, The supervisor channel's message schema is SEAM-17's `schemas/rpc/mgmt/v1/service-control.proto` (§3.7) |
| Architecture sources | MVP §1 (L6-L22, L36-L40, L48-L50), §2 (L56-L57), §3 (L80-L82, L155-L283), §4 (L288-L314, L343), §5 (L355-L367), §6 (L391-L397, L428-L440), §10 (L663-L682, L720-L724), §11 (L762, L783-L788, L814), §12 (L822-L866, L908, L934-L938, L956), §15 (L1017-L1081), §16 (L1141-L1195), §17 (L1199-L1208), §18 (L1221, L1230-L1237, L1243-L1249, L1282-L1291, L1299, L1309-L1310, L1316-L1364), §19 (L1370-L1408), §20 (L1416-L1420, L1448, L1530-L1546), §21 (L1556-L1584), §22 (L1592-L1674), §23 (L1678-L1756); ADMIN §1 (L17), §1.1 (L21-L46), §1.2 (L50-L54), §1.3 (L58-L74), §3 (L95-L106), §4 (L140), §5.2 (L196-L202), §8 (L256), §9.3 (L295-L307), §9.4 (L313-L322), §9.5 (L328-L346), §9.7 (L360-L368); PDE §1-§8 (L11-L176); DIST §1-§6 (L9-L155); CPD intro (L9-L31), §1 (L35-L61), §4 (L162-L183), §6 (L249-L277); MKT §1 (L21-L35), §2 (L65-L66), §3 (L74-L129), §5 (L169-L188), §13 (L628, L661), §16 (L712-L724), §17 (L741-L776); PCFG §1 (L13-L15), §2 (L38), §3 (L56-L81), §7 (L193-L213); COV §2 (L33-L62), §3 (L75-L91), §5 (L136-L148); NVI §1-§6 (L9-L179); CONF §1 (L15-L23), §5.6 (L247), §12 (L465), §15.1 (L621); CHECK (L98, L218, L228); FUTURE-FEATURES (L207); FUTURE-AI-DATA-CENTER-PLAN §3 (L45); brief §6 (dev-card facts) |

## 1 Purpose and boundary

SEAM-19 is the contract between the nv-stx binaries and the card they run on. It fixes **which processes
exist, where they run, as whom, under which supervisor and resource limits, from which files, with which
configuration, how they are packaged, signed, verified, installed, upgraded and recovered, and what the
development mode changes**. It is the M0 draft of the "native Rust artifact/signature" contract and the
"core-bootstrap procedure and measured on-card resource presets" that M0 must freeze and deliver
[ARCH] (MVP §21 L1566).

What crosses this seam:

| Crossing item | Producer | Consumer |
|---|---|---|
| Process catalogue, units, users, slices and supervision rules (§3.2-§3.7) | This seam (`packaging/`, `nv-stx-runtime`) | systemd, `nv-stx-agent` lifecycle, every service main, SSH/OS recovery tooling |
| Resource presets and the whole-stack fit check (§3.8) | This seam (`nv-stx-config`) | `nv-stx-agent` (renders limits), SEAM-21 admission, SEAM-26 platform budgets, M0 measurement |
| On-card filesystem layout, ownership and modes (§3.9) | This seam | Every service, SEAM-04 pool roots, SEAM-22 KMS state, SEAM-18 log/audit files, SEAM-08/09 sockets |
| Configuration files, layers, precedence, effective config (§3.10) | This seam (schema), SEAM-17 (desired-state delivery) | Every service; `nv-stxctl` |
| Node lifecycle states, per-role readiness model (§3.11) | `nv-stx-config` (types), `nv-stx-runtime`, `nv-stx-agent` | SEAM-17 `/v1/health`, `/v1/readiness`; SEAM-12 HAProxy readiness; SEAM-11 node inventory report |
| Artifact container, manifest core, signature envelope, trust policy, verification records (§3.14-§3.15) | Builder (`xtask dist`, `nv-stx-plugin pack`), signer, `nv-stx-agent` | SEAM-23 console import/transfer, SEAM-16 package manifest sections, SEAM-17 upload/install routes |
| Core-only package, installation store, activation, core and role upgrade mechanics (§3.16-§3.19) | This seam | `nv-stx-agent`, helper/updater, SEAM-17 `/v1/system/upgrades` and `/v1/system/service-upgrades`, SEAM-23 rollout |
| Host installation journal format (§3.20) | `nv-stx-agent` | SEAM-17 (local operation evidence, configuration), SEAM-23 (bindings, claims), SEAM-14 (local account verifiers), SEAM-18 (local audit) |
| Development-mode state machine and `DevelopmentEpoch` (§3.21) | `nv-stx-agent` (only via the local privileged path) | SEAM-17, SEAM-23, SEAM-13, SEAM-16, PCFG previews, `nv-stx-plugin`/MCP (read-only) |
| Supervision profile for SSH/OS recovery (§3.22) | Core-only package | Operators, Claude Code `nv-stx-dev-*` skills |
| Footprint measurements and measurement protocol (§3.23) | `nv-stx-agent`, qualification harness | SEAM-17 node inventory/config/health/operations, SEAM-18 metrics, qualification evidence |
| Platform bill of materials record (§3.27) | M0 qualification, operators | Agent preflight, presets, SEAM-17 qualification manifests, SEAM-26 |

Explicit non-goals (owned elsewhere; this seam states only the interface):

| Topic | Owner |
|---|---|
| Management routes, OpenAPI, `nv-stxctl` verb grammar, problem documents | SEAM-17 MGT |
| Console registry, enrollment ceremony, outbound channel framing, resumable transfer protocol, rollout records | SEAM-23 CON |
| Identity keys, certificates, mTLS, device evidence, admission results | SEAM-13 ID |
| Port numbers, interface planes, listener registry, HAProxy semantics | SEAM-12 NET |
| Log and audit record formats, metric names, trace context | SEAM-18 TEL |
| Quota and admission algorithms (this seam supplies the budgets) | SEAM-21 ADM |
| Hook/provider/capability sections of the package manifest, worker RPC, sandbox policy content | SEAM-16 EXT |
| KMS state store format, unseal protocol, key hierarchy | SEAM-22 KMS |
| TiKV/PD key layout, transactions, GC | SEAM-03 MD |
| XFS pool format, pool verification before writes | SEAM-04 PF |
| NVIDIA/OEM resource-ownership registry and adapter contracts (this seam supplies core footprint budgets and the per-card hardening record) | SEAM-26 NVP |
| Workspace, toolchain, build record, ELF checks | SEAM-01 WS |
| Error code catalogue and retry classes (this seam proposes `DEP_*` names) | SEAM-20 ERR |

The repository has no Rust code yet; every path below is a contract for code to be written.

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-agent` + built-in management host | The one resident core process when enabled; lifecycle owner of every other nv-stx role on the card; owner of the host journal, mode state machine, verification policy and footprint report | Be the only resident nv-stx process when enabled and idle [ARCH] (MVP §3 L187); start with zero plugins, no TiKV, data disk, KMS, RDMA, marketplace or console [ARCH] (MVP §20 L1418; ADMIN §1.1 L21, §1.3 L58); bind only configured management addresses [ARCH] (MVP §3 L185; ADMIN §1.2 L50); persist mutations and audit before acknowledging [ARCH] (ADMIN §1.1 L36); keep management readiness separate from data readiness [ARCH] (MVP §20 L1420); need only the qualified OS, networking and writable host state storage [ARCH] (ADMIN §1.1 L21) | Load provider or plugin code [ARCH] (MVP §20 L1416; CPD §1 L45); approve its own attestation [ARCH] (MVP §3 L170); create hugepages, pinned buffers, RDMA queues, device contexts, collectors or storage services in the empty profile [ARCH] (MVP §3 L189); load NVIDIA integration providers or poll NVIDIA, Kubernetes or external fleet services while empty [ARCH] (ADMIN §9.7 L368; NVI §3 L138); store customer catalogues, tenant local-account records or act as a quorum fallback [ARCH] (MVP §20 L1418; MVP §1 L18) |
| `nv-stx-helper` / updater (oneshots launched by systemd path units for the agent) | Typed privileged actions: unit control, release installation and activation, preset drop-ins, pool mount/provision under policy, core update | Accept only typed requests from the agent's queue with a fixed schema [PROPOSED]; persist its own step journal before replacing the core [ARCH] (ADMIN §1.1 L38) | Stay resident [ARCH] lazily launched updater (ADMIN §1.1 L38); run shell commands, fetch from the network or compile [ARCH] (DIST §4 L119; PDE §5 L105) |
| `nv-stx-lb` | Supervised ingress role (and host card of the CP-020 publisher) | Run as its own supervised service separate from storage [ARCH] (MVP §3 L218); drain in the MVP §12 order [ARCH] (MVP §12 L860); keep only disposable state, so a replacement member reconstructs its configuration and warms its caches without copying a predecessor's local filesystem [ARCH] (MVP §12 L852) | Depend on storage's process lifetime or assume storage DMA stopped [ARCH] (MVP §12 L938); hold durable authority, so an lb restart can never erase storage/lock/multipart or plugin/job state or revive a cancelled job [ARCH] (MVP §12 L852; MVP §3 L236; MVP §17 L1199) |
| `nv-stx-storage` (with the extension host) | Supervised object-execution role; spawner of plugin workers in its delegated cgroup subtree | Place each worker in its own cgroup leaf with its own UID [PROPOSED] (OD-DEP-06); allocate workers lazily from shared capacity [ARCH] (MKT §16 L714) | Run tenant code in its own address space [ARCH] (MKT §5 L184); reserve a process or VF per inactive namespace [ARCH] (MVP §6 L430) |
| `nv-stx-kms` | Supervised key service on dedicated BF3/BF4 cards, or a separate development process | Keep state on independent DPU-local storage with the unseal secret elsewhere [ARCH] (MVP §10 L678); run only where selected features need keys [ARCH] (MVP §10 L663) | Run on production storage/LB cards in the enterprise profile [ARCH] (MVP §10 L682); exist per namespace [ARCH] (MVP §10 L667) |
| `nv-stx-verifier` | Supervised verifier/admission pool in trusted shared management services | Run on admitted BlueField cards, like the other ordinary management processes (MVP §3 L260 lists the verifier among processes "running on an admitted card"; all server services on BlueField, MVP §22 L1592, L1606) [ARCH]; run separate from requesters and key-custody credentials [ARCH] (MVP §3 L274); bootstrap through the built-in restricted host-maintenance path [ARCH] (MVP §3 L274) | Decide admission for the card it runs on [ARCH] no self-approval (MVP §3 L169; ADMIN §1.1 L46); run on an x86 or other non-BlueField host [ARCH] (MVP §3 L80; MVP §22 L1606) |
| `nv-stx-console` | Headless console backend on approved management infrastructure; the PDK console backend on the workstation or approved management infrastructure | Run off the cards' tiny core [ARCH] (DIST §4 L113; PDE §4 L72); share one logical identity across HA replicas [ARCH] (MVP §15 L1025) | Be a dependency of empty-host boot [ARCH] (ADMIN §1.3 L58); become a runtime dependency of storage, lb or KMS: the remote admin console is a permitted integration endpoint and the cluster keeps serving authorized work during console loss [ARCH] (MVP §3 L80) |
| Extension host and plugin workers; configuration preview workers | Confined native ARM64 Rust processes | Run under per-worker CPU/memory/process/fd/output limits and default-deny OS capabilities [ARCH] (MVP §4 L312; MKT §5 L186-L188) | Share a UID or process with trusted services [ARCH] (DIST §1 L19); be reused across bindings without a fresh process [ARCH] (MVP §4 L312) |
| Trusted provider processes (CP-023, CP-020, CP-005, CP-006, authentication providers such as `providers/authn-reference`, SEAM-26 NVIDIA adapters `nvi-NN-<name>`) | Supervised `nv-stx-provider@<instance>` units (§3.2) | Run outside the management host's failure boundary with their own budget [ARCH] (CPD §1 L45; MVP §16 L1141; NVI §4 L144) | Be started by an empty-host boot or by package installation [ARCH] (MVP §20 L1418; ADMIN §9.7 L368) |
| `nv-stxctl` | Local and remote CLI; the only path for `development enable/disable`; local `core enable/disable` | Send `development enable/disable` only to the agent's root-only `admin.sock` [ARCH] local privileged path (ADMIN §9.5 L332); [PROPOSED] socket; run `core enable/disable` as a direct root systemd action, never an agent route (§3.16: `core enable` runs while no agent socket exists); use `mgmt.sock` for node routes and the other `LocalOnly` routes (SEAM-17 §3.10.4) [PROPOSED] | Offer a remote mode change [ARCH] (ADMIN §9.5 L332) |
| `nv-stx-plugin`, `nv-stx-pdk-mcp` | Workstation PDK CLI and MCP adapter | Produce compiled digest-bound bundles with provenance off card [ARCH] (MKT §11 L543), in the `.nvx` container [PROPOSED] (OD-DEP-07); read mode/epoch, readiness and supervision state [ARCH] (ADMIN §9.5 L332) | Enable development mode or install through SSH [ARCH] (PDE §3 L56; PDE §4 L74) |
| Off-card builder (`cargo xtask dist`, release CI) and signer | Artifact producers | Build without signing keys; sign only finalized digests after checks [ARCH] (DIST §2 L27) | Run on the card [ARCH] (MVP §4 L310) |
| Claude Code `nv-stx-dev-*` skills, operators over SSH | Development-card recovery | Discover the actual unit, executable and supervision profile before acting [ARCH] (ADMIN §9.5 L340) | Guess unit names, kill unrelated processes or copy packages over SSH [ARCH] (PDE §5 L113) |
| Third party: systemd and the OS package manager | Supervisor and core-package installer | Supervise every nv-stx process in production [ARCH] (MVP §3 L175); install the core in one supported operation [ARCH] (MVP §3 L183) | Be replaced by Kubernetes as a mandatory dependency [ARCH] (MVP §3 L175; MVP §19 L1396) |
| Third party: TiKV and PD | Shared metadata processes on admitted cards | Run pinned ARM64 releases with explicit resource settings [ARCH] (MVP §6 L395; PDE §8 L176) | Run off-DPU or per namespace [ARCH] (MVP §6 L391; MVP §22 L1601) |
| Third party: HAProxy | Frontend tier, optionally on BlueFields | Run as a separately sized tier when DPU-hosted [ARCH] (MVP §3 L80) | Receive TLS keys or object metadata [ARCH] (MVP §3 L155) |
| Third party: NVIDIA/OEM platform services (OVS, DTS, DMS, kubelet) | Platform baseline | Stay in the declared baseline and keep their resources [ARCH] (MVP §3 L214; NVI §2 NVI-06 L55) | Be disabled to meet nv-stx footprint targets [ARCH] (MVP §3 L214) |
| Third party: NVIDIA native libraries (DOCA, cuObject, NIXL) | Declared native dependencies of data services and providers | Ship as pinned `native-dependency` artifacts behind the `native/nvidia-shim` boundary and load only in admitted data services/providers [ARCH] declared versioned dependencies (DIST §1 L13; MVP §4 L300); artifact kind [PROPOSED] | Be installed, initialized or discovered by the empty core [ARCH] (MVP §3 L183, L189); turn an NVIDIA container into a tenant plugin [ARCH] (NVI §1 L9) |
| Third party: external HSM/KMS, identity providers, telemetry and backup destinations | Permitted integration endpoints | Be reached only by admitted providers/adapters with explicit configuration [ARCH] (MVP §3 L80, L177; CPD §1 L59) | Become a host-startup, storage or lb runtime dependency or need an x86 host-side shim [ARCH] (MVP §3 L80; MVP §10 L734; COV §2 L64) |

## 3 Contract

### 3.1 Card classes and forbidden runtime locations

| Card class (config id) | Definition | nv-stx roles permitted | Source |
|---|---|---|---|
| `dev-card` | Dedicated qualified BF3 or BF4 in a development profile | All roles as separate processes, including a development KMS process; single-member TiKV/PD | [ARCH] (MVP §3 L222-L224, L230) |
| `storage-card` | Qualified BF4 with storage the DPU owns or accesses without a host storage service; no Rubin GPU needed | storage, metadata members (TiKV, PD), optionally lb (combined), optionally verifier members when no KMS fleet exists (OD-DEP-15) | [ARCH] (MVP §3 L225-L227; MVP §1 L48; MVP §19 L1370, L1408); verifier placement [PROPOSED] |
| `ingress-card` | Qualified BF4 without enrolled data storage | lb and the CP-020 publisher; not an execution candidate | [ARCH] (MVP §12 L908; MVP §3 L82) |
| `embedded-ingress` | Operator-controlled BF4 in a Rubin compute tray or infrastructure node, after §19 qualification | lb and CP-020 publisher only, on the DPU Arm domain; no cache/boot drive enrollment, no metadata voters | [ARCH] (MVP §3 L82; MVP §19 L1392-L1394) |
| `frontend-card` | Qualified BlueField hosting the HAProxy frontend tier in a complete DPU-hosted deployment (the tier may instead be customer infrastructure) | HAProxy only, sized and qualified as its own tier; never holds TLS keys or object metadata | [ARCH] (MVP §3 L80, L155) |
| `kms-card` | Qualified BF3 or BF4 running only KMS, its state store and required platform/management services; BF3 KMS support is qualified separately for the key-service workload and never implies BF3 storage support | kms, optionally verifier | [ARCH] (MVP §3 L228; MVP §3 L274; MVP §19 L1408) |
| `mgmt-card` | Qualified BF3/BF4 in the trusted shared management pool, used only when verifier members are not placed on KMS or storage cards | verifier (and optionally CP-023) | [ARCH] verifier runs on admitted cards (MVP §3 L260, L274); class [PROPOSED] (OD-DEP-15) |
| `mgmt-host` | Approved management infrastructure outside the appliance data path (the remote admin console is a permitted integration endpoint) | headless console backend only; never verifier, lb, storage, KMS or TiKV/PD | [ARCH] console on management infrastructure (DIST §4 L113); lb/storage/KMS never on an x86 host (MVP §3 L80); TiKV/PD never off DPU (MVP §6 L391); verifier only on admitted BlueField cards (MVP §3 L260; MVP §22 L1592, L1606; INV-DEP-45); host platform OD-DEP-16 |
| `workstation` | Developer or build machine, any supported architecture | PDK console backend, CLI/MCP, builds; never a product runtime | [ARCH] (PDE §1 L13; MVP §3 L240) |
| `network-services-node` | A network-services node explicitly fitted with an operator-accessible BlueField | none until its bill of materials is established and qualified; then at most the `embedded-ingress` role set | [ARCH] conditional option (MVP §19 L1388, L1392) |

Forbidden runtime locations (`bluefield` profile; the `generic-host` profile is §3.28) for every nv-stx server process (lb, storage, KMS, agent, verifier, providers,
workers, TiKV/PD; the console backend on `mgmt-host` is the only off-card nv-stx service, as a permitted
integration endpoint) [ARCH]: x86 host processes, host-mounted filesystems, external metadata databases and
external orchestration clusters (MVP §3 L80; MVP §22 L1592, L1606); the host Vera CPU and switch management CPUs
(MVP §3 L82); NVLink/Spectrum switch control CPUs (MVP §12 L826; MVP §19 L1388). Ordinary BF4 DPUs, the
Vera BlueField-4 STX Storage Processor, compute trays and switch CPUs are distinct classes and are never
conflated in inventory or presets [ARCH] (CHECK L98; MVP §19 L1386, L1404). BF3 storage/ingress production
support remains a separate, undecided decision and is not a supported card class here; initial storage/ingress
production pools are BF4 and BF3 development uses the same formats without implying BF3 production support or
BF4-equivalent throughput [ARCH] (MVP §2 L56; MVP §19 L1408). Mixed-generation lab clusters need their own codec,
capability, resource and scheduling qualification [ARCH] (MVP §19 L1408). Specifications of a different STX
processor are never imported into a BF4 preset [ARCH] (MVP §2 L57). The exact OEM bill of materials, rack counts
and placement are pinned per deployment [ARCH] (MVP §19 L1374). Independent backup systems and telemetry or
notification destinations are permitted external endpoints; no external workflow engine, CPU processing service,
GPU, Kubernetes cluster or undisclosed host helper is ever a mandatory runtime [ARCH] (CPD §1 L59;
FUTURE-AI-DATA-CENTER-PLAN §3 L45). A server-side component that does not fit a qualified BlueField needs an
explicit architecture decision, and every new server-side process needs an explicit row in §3.2, a card class, a
preset budget and placement/resource qualification [ARCH] (FUTURE-FEATURES L207; FUTURE-AI-DATA-CENTER-PLAN §3 L45). The `generic-host` deployment profile is such an architecture decision (D35.1; MVP §24 L1766-L1781; §3.28).

### 3.2 Process catalogue

| Process | Binary (in its release tree) | systemd unit | Runs as | Resident | Card classes | Source |
|---|---|---|---|---|---|---|
| Management host + node agent | `bin/nv-stx-agent` (core-only package) | `nv-stx-agent.service` | `nvstx-agent` | Yes, the only one in the empty core | every nv-stx card | [ARCH] one resident host process (MVP §3 L187); agent duties (MVP §3 L170); one process and binary for both: decided, operator decision, 31 October 2026 (D16) (OD-DEP-18 closed; brief §4 `services/nv-stx-agent`) |
| Privileged helper | `bin/nv-stx-helper` (core-only package) | `nv-stx-helper.path` → `nv-stx-helper.service` (oneshot) | root, bounded capability set | No | every nv-stx card | [PROPOSED] (OD-DEP-04) |
| Core updater | `bin/nv-stx-helper core-update` | `nv-stx-updater.path` → `nv-stx-updater.service` (oneshot) | root | No | every nv-stx card | [ARCH] lazily launched trusted host updater (ADMIN §1.1 L38); unit [PROPOSED] |
| Ingress | `bin/nv-stx-lb` (data-service release) | `nv-stx-lb.service` | `nvstx-lb` | When role assigned | dev-card, ingress-card, storage-card (combined), embedded-ingress | [ARCH] (MVP §3 L162, L218) |
| Storage + extension host | `bin/nv-stx-storage` (data-service release) | `nv-stx-storage.service` | `nvstx-storage` | When role assigned | dev-card, storage-card | [ARCH] (MVP §3 L163-L164, L177) |
| Plugin workers, configuration preview workers | `entrypoints[kind=worker]` of the plugin/provider package, executed by the trusted worker launcher (SEAM-16 §12.2 R-20) | `nvstx-worker@<uid>.service`, an instance of the root-owned template of §3.5, started, stopped and killed by `nv-stx-storage` over D-Bus under the §3.5 polkit rule, in `nvstx-data-workers.slice` | the slot's uid and gid (§3.4 slot map), set by systemd (PID 1); no nv-stx process calls `setuid`/`setgid` for a worker | No, lazy, bounded warm pool | where storage runs | [ARCH] lazy workers (MKT §16 L714; PCFG §3 L81); placement and template route [PROPOSED] (OD-DEP-06, D-9; OD-DEP-17) |
| Provider processes | `entrypoint` of the provider package | `nv-stx-provider@cp-023.service`, `@cp-020`, `@cp-005`, `@cp-006`, each with its `nv-stx-provider@<cp>.socket` (the `nvpv/1` channel to its host, §3.5, §3.9) and, for `@cp-005` and `@cp-020` (hosted by nv-stx-storage and nv-stx-lb, handlers of `nv-stx.mgmt-handler.v1`), `nv-stx-provider-mgmt@<cp>.socket` (the `nvpv/1` management-dispatch channel to nv-stx-agent, §3.5, §3.9) | `nvstx-cp023`, `nvstx-cp020`, ... | When installed and configured | per provider | [ARCH] CP-023 across the host process boundary (CPD §1 L45); CP-020 companion (MVP §16 L1141); process link mode [PROPOSED] (SEAM-01 §3.6; OD-DEP-26); socket units [PROPOSED] (SEAM-16 OD-EXT-27 (a), §3.19.5; SEAM-12 0x0062, 0x0063) |
| NVIDIA adapter providers | `entrypoint` of the `nv-stx-nvi-NN-<name>` package (`providers/nvi-NN-<name>/`, SEAM-26 OD-NVP-04) | `nv-stx-provider@nvi-NN-<name>.service` with its `.socket`, in `nvstx-prov.slice` | per the account rule below, for example `nvstx-nvi06dts` | When installed, explicitly configured and admitted; never on package installation | per the descriptor's `placement` (SEAM-26 §3.11, §3.14) | [ARCH] install and configure before discovery/subscriptions run (ADMIN §9.7 L368); no second integration daemon (NVI §3 L123); separate measured budgets (NVI §4 L144); unit, slice and account [PROPOSED] (SEAM-26 §3.14, OD-NVP-18) |
| Authentication providers | `entrypoint` of the provider package (first: `providers/authn-reference`, SEAM-01 §3.6) | `nv-stx-provider@authn-<name>.service` with its `.socket`, in `nvstx-prov.slice` | per the account rule below, for example `nvstx-authnreference` | When installed and configured | cards whose host (nv-stx-agent, or nv-stx-lb) uses it | [ARCH] one real developer reference integration in M1 (CPD §2 L91); providers outside the host's failure boundary (CPD §1 L45); instance name, process link mode and account [PROPOSED] (SEAM-01 §3.6; SEAM-12 0x0062) |
| TiKV | server binary of the pinned TiKV release (third-party runtime artifact; executable name and flags qualified in M0) | `nv-stx-tikv.service` | `nvstx-tikv` | When metadata member | dev-card, storage-card | [ARCH] (MVP §3 L167; MVP §6 L395) |
| PD | server binary of the pinned PD release (third-party runtime artifact; qualified in M0) | `nv-stx-pd.service` | `nvstx-tikv` | When PD member | dev-card, three (or five) storage cards | [ARCH] (MVP §3 L168) |
| KMS (state store embedded) | `bin/nv-stx-kms` (KMS release) | `nv-stx-kms.service` | `nvstx-kms` | When role assigned and selected features need keys | kms-card; dev-card (development profile only) | [ARCH] (MVP §3 L165; MVP §10 L663, L674); embedded store [PROPOSED] (OD-DEP-14) |
| Verifier: admission signer + verifier worker (two processes under one unit, SEAM-13 §3.17) | `bin/nv-stx-verifier` (management-service release): the signer process (decision-signing and issuing keys, replicated verifier journal, API listener) spawns `bin/nv-stx-verifier worker` as a child (parses untrusted evidence and CSRs; seccomp; no network except the signer channel and the collateral mirror SEAM-13 §3.17 allows; never holds a signing key) | `nv-stx-verifier.service` (`CAP_SETUID CAP_SETGID` in its bounding and ambient sets only to start the worker under its own uid) | signer `nvstx-verifier`; worker `nvstx-verifier-worker` | When role assigned | kms-card when a KMS fleet exists; otherwise storage-card or mgmt-card; dev-card for functional tests only (never admits its own card) | [ARCH] runs on admitted cards, may colocate with KMS (MVP §3 L169, L260, L274); placement [PROPOSED] (OD-DEP-15, aligned with SEAM-13 OD-ID-07); signer/worker split and uids [PROPOSED] (SEAM-13 §3.17); name: [PROPOSED] decision, named by product owner 31 Oct 2026 (the architecture does not name it) |
| Console | `bin/nv-stx-console` | `nv-stx-console.service` (production); user process (PDK) | `nvstx-console` | On its host only | mgmt-host; workstation or mgmt-host (PDK) | [ARCH] (DIST §4 L113; PDE §4 L72); name: [PROPOSED] decision, named by product owner 31 Oct 2026 (the architecture does not name it) |
| HAProxy (optional on BF) | `bin/haproxy` (third-party runtime artifact), built without an embedded interpreter (no `USE_LUA`: step 9 refuses an entrypoint that links `liblua*`, CT-DEP-48; 0.9, owner-confirmed; a future Lua need comes back as an OD-DEP row) | `nv-stx-frontend.service` | `nvstx-frontend` | When the DPU-hosted frontend profile is selected | frontend-card | [ARCH] (MVP §3 L80); unit [PROPOSED]; configuration semantics SEAM-12 |
| `nv-stxctl` | `bin/nv-stxctl` (core-only package) | none | invoking user (root for local mode and enable verbs) | No | every nv-stx card; workstation | [ARCH] (MVP §3 L173, L183) |
| `nv-stx-plugin`, `nv-stx-pdk-mcp` | workstation binaries | none | developer | No | workstation | [ARCH] (PDE §4 L72) |

Rules:

- [ARCH] The extension host is shared code inside the existing services, not a fourth global authority or
  a resident daemon per installed package (MVP §3 L177). There is no per-namespace daemon, timer or service
  instance (MVP §5 L361; MVP §16 L1171; ADMIN §1 L17).
- [ARCH] `nv-stx-lb` and `nv-stx-storage` are separate supervised services sharing libraries and versioned
  schemas; a same-process implementation is not required (MVP §3 L218; MVP §4 L288).
- [PROPOSED] (SEAM-03/SEAM-19 owner decision, lane nv-stx, 11 November 2026) A metadata catalog change is applied to
  `nv-stx-storage` by restarting it. Product storage loads the signed catalog once at start and has no reload: it
  ignores `SIGHUP` (`services/nv-stx-storage/src/product_meta.rs`, `serve.rs`). Until the restart it serves the
  generation it loaded (SEAM-03 §3.18).
- [PROPOSED] (#1879, S1.23 P6, lane nv-stx6; on main at 6bb9b1cc3) **`nv-stx-storage` argv.** The service form is
  `nv-stx-storage --config <path>` and nothing else (exit 64 otherwise). Builds with the `first-tenant` feature (in
  `default` and `generic`) add two one-shot forms, recognised only when the subcommand is argv[1] (`--config <p>
  check-front` stays 64). They are never started by systemd, never report READY, install no ring and write no metadata
  record (the META host build registers an MVCC broker lease that nothing renews; it expires on its own). Each prints
  exactly one stdout line, the launcher contract (`services/nv-stx-storage/src/main.rs`, `first_tenant.rs`):
  - `check-front --config <path> --tenant <tn_…> --namespace <ns_…>` (flags in any order, each once) checks the pair
    against the first-tenant latch (CP-019 `check_front_against_latch`, under the kernel-minted ClusterBootstrap scope,
    for the configured `identity.store.bootstrap_statement`, current or expired): `front: ok` exit 0, `front: refused
    NotLatched` 3, `front: refused OtherTenant` 4, `front: refused OtherNamespace` 5, `front: unchecked <reason>` 1 (bad
    flags, configuration refused, unsynchronised clock, latch not read);
  - `read-latch --config <path>` reads the latch (CP-019 `read_latch`): `latch: <tn_…> <ns_…>` exit 0, `latch: none` 3,
    `latch: unchecked <reason>` 1. Public IDs only.

  Service start: with a bootstrap statement configured, `product_prestart` runs the first-tenant claim after the META
  host build and before the exec server and READY (`serve.rs`). It exits 78 (never restarted) when the META host's
  identity or meta-plane credential is refused, when storage's own admission no longer verifies at the claim (checked
  again just before the irreversible latch write), when CP-019 answers `MD_CONFLICT` (another statement's latch, or an
  expired statement no latch records), or when a statement is configured without a meta-plane credential; it exits 70
  when PD is unreachable or on any other store failure. #1879 adds no config key: the statement path is storage's
  existing `identity.store.bootstrap_statement` (P9; `services/nv-stx-storage/src/config.rs`), which §3.10 does not
  list yet (owed).
- [ARCH] No dedicated nv-stx debug relay, debug daemon, second listener or channel-preservation process
  exists (MVP §3 L252; ADMIN §9.5 L340; MVP §23 L1752, L1756).
- [ARCH] Vendor containers, inspection engines and collectors stay outside the minimal empty-core resident
  budget (CPD §4 L183); NVIDIA adapters add no integration daemon (MVP §20 L1542; NVI §3 L123).
- [PROPOSED] Process names (`comm`) equal the binary names above so `pgrep -x` and the supervision profile
  agree.
- [PROPOSED] Provider unit instance names are `cp-NNN`, `nvi-NN-<name>` (SEAM-26) or `authn-<name>`, all
  `[a-z0-9-]`. Each instance's service account is `nvstx-` followed by the instance name with its dashes removed
  (`cp-023` → `nvstx-cp023`, `nvi-06-dts` → `nvstx-nvi06dts`, `authn-reference` → `nvstx-authnreference`), at most
  31 characters (a conservative OS user-name limit, qualified per OS in M0); an instance whose account name would
  be longer is refused at installation. Every provider unit runs in `nvstx-prov.slice` with the per-unit budget of
  §3.8. (#1696; nv-stx3 ruling, agreed by nv-stx, 9 November 2026) A provider instance name matches
  `^[a-z0-9][a-z0-9-]{0,31}$` (`nv_stx_config::provider_desired::is_instance_name`, at most 32 bytes); the derived
  account name's 31-character limit is checked separately, at installation.
- [ARCH] No plugin gets its own web server or listener; configuration and status go through the shared
  management API (MKT intro L9; PCFG §1 L13; MVP §23 L1716). [PROPOSED] Plugin and provider packages may ship
  `units` only for the execution classes in §3.14 that own a service process; no package may install cron jobs,
  systemd timers, shell access or administrator permissions [ARCH] (CPD §5 L238).
- [ARCH] No unimplemented future service runs as a placeholder process or becomes an MVP runtime prerequisite
  (MVP §18 L1352); no vector database, inference engine, tenant-specific service, GPU scheduler, CUDA model runtime,
  TEE runtime or workflow engine is a mandatory core dependency or resident in the tiny host (MVP §20 L1546;
  NVI §2 NVI-14 L107; CONF §12 L465; MKT §10 L505).
- [ARCH] The confidential-phase contracts are internal Rust/API boundaries; they add no daemon, network hop or
  confidential hardware to MVP deployments (MVP §4 L318).
- [ARCH] The built-in core contains the development capability gates and dispatch hooks; debug workers, symbols
  and analysis tooling load only for explicit development sessions (ADMIN §9.5 L338).

### 3.3 Placement profiles

Profile identifiers are configuration values (`deployment.profile`) [PROPOSED]; the role sets are [ARCH]
(MVP §3 L220-L234).

| Process ↓ / profile → | `empty-core` | `dev-combined` | `dev-combined-kms` | `prod-storage` | `prod-ingress` | `prod-combined` | `prod-embedded-ingress` | `kms-dedicated` | `mgmt-services` | `prod-frontend` | `console-host` |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Card class | any nv-stx card | dev-card | dev-card | storage-card | ingress-card | storage-card | embedded-ingress | kms-card | mgmt-card | frontend-card | mgmt-host (not an nv-stx card) |
| nv-stx-agent | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | – |
| nv-stx-lb | – | ● | ● | – | ● | ● | ● | – | – | – | – |
| nv-stx-storage + workers | – | ● | ● | ● | – | ● | – | – | – | – | – |
| TiKV | – | ● (1 member) | ● (1 member) | ○ member | – | ○ member | – | – | – | – | – |
| PD | – | ● (1 member) | ● (1 member) | ○ (3 or 5 cards) | – | ○ | – | – | – | – | – |
| CP-020 publisher | – | ● (one, no successor) | ● | – | ● | ● | ● | – | – | – | – |
| CP-020 1 Hz baseline | – | ● (local) | ● | ○ | ○ | ○ | – | – | – | – | – |
| CP-023 provider | – | ● | ● | ○ | ○ | ○ | – | – | ○ | – | – |
| nv-stx-kms | – | – | ● (separate process) | – | – | – (not offered in M1; OD-DEP-28 closed, D16) | – | ● | – | – | – |
| nv-stx-verifier | – | ○ (functional tests only; a decision for its own card is refused) | ○ (same) | ○ (no KMS fleet, OD-DEP-15) | – | ○ (no KMS fleet, OD-DEP-15) | – | ○ | ● | – | – |
| HAProxy (`nv-stx-frontend`) | – | – (direct development ingress, MVP §3 L232) | – | – | – | – | – | – | – | ● | – |
| nv-stx-console | – | – (PDK on workstation or mgmt-host) | – | – | – | – | – | – | – | – | ● |

● required · ○ optional (placement policy) · – absent. Profile identifiers and the card-class row are [PROPOSED];
the role sets per profile are [ARCH] as cited in the rules below.

| Rule | Tag |
|---|---|
| Single-card development uses explicitly configured single-member TiKV/PD (and KMS) groups and never fabricates replicas, EC domains or voters with extra processes | [ARCH] (MVP §3 L230, L232) |
| The key-using development profile adds a separate `nv-stx-kms` process with independent local key state; it never qualifies as a dedicated production key boundary | [ARCH] (MVP §3 L230, L236; MVP §10 L674) |
| Production KMS placement is dedicated by default; KMS on a production storage/LB card is a separate, explicitly weaker trust-boundary profile not covered by the enterprise profile; that profile is not offered in M1: M1 runs only the dedicated KMS topology, and the profile id `prod-kms-colocated` is reserved for a separate qualification after M1 (OD-DEP-28 closed (b), operator decision, 31 October 2026 (D16)) (MVP §3 L218 also says "combined LB/storage placement remains supported") | [ARCH] (MVP §3 L218; MVP §10 L682); not offered in M1 (OD-DEP-28 closed, D16) |
| A deployment without key-using features runs no `nv-stx-kms` unit at all | [ARCH] (MVP §10 L663; MKT §3 L86; MVP §18 L1342) |
| PD runs on three approved DPUs initially, five for a two-failure control-plane target; KMS normally three independent members | [ARCH] (MVP §3 L168, L228; MVP §10 L676) |
| An ingress-only card is not an execution candidate, enrolls no cache/boot drives and hosts no metadata voters | [ARCH] (MVP §12 L908; MVP §3 L82) |
| Co-hosting roles counts as one storage node and at most one ingress failure domain | [ARCH] (MVP §3 L234) |
| The 1 Hz baseline service may colocate with an LB node under its own budget but must not depend solely on one fast publisher | [ARCH] (MVP §16 L1151) |
| Co-hosting storage with ingress on a compute-tray DPU needs explicitly enrolled DPU-accessible storage and the complete resource gate | [ARCH] (MVP §19 L1370) |
| Moving roles between approved DPUs never changes S3 behaviour, object formats, namespace identity or metadata authority; removing the storage role first drains/migrates its responsibilities | [ARCH] (MVP §3 L218) |
| Kubernetes and DPF are optional deployment choices; the default is the signed systemd bundle | [ARCH] (MVP §19 L1396; NVI §2 NVI-04 L43) |
| Where an existing DPF, network or fleet owner manages the card, nv-stx integrates with it (readiness/drain and resource requirements through `PlatformLifecycleAdapter`, SEAM-26) and never edits that controller's generated objects or competes with its reconciliation; bare-package installation and empty-host recovery stay independent of any controller; an OEM-managed DPU never makes an external orchestration runtime mandatory | [ARCH] (MVP §3 L212; NVI §2 NVI-04 L43; MVP §19 L1394) |
| Production ingress uses `1+N` active lb members per participating rack (`G_r = 1 + N_r`, `N_r ≥ 1`), shared across namespace endpoints; replicas on one physical server add no server-failure tolerance; adding an ingress role adds no database voter, storage replica or EC fragment | [ARCH] (MVP §12 L822) |
| The embedded-BF4 ingress profile is admitted only after the exact SKU and Arm execution mode, the OEM/operator-supported install/upgrade path, approved OS/BSP/firmware/DOCA/certificates and reserved resources for the card's mandatory networking/security/management functions are documented; nv-stx runs there with bounded CPU, RAM, pinned buffers, accelerator/RDMA queues and network bandwidth; owners of flow rules, port configuration and device lifecycle are identified first (SEAM-26); failure of any coexistence gate leaves the shared ingress-only DPU profile as the supported option | [ARCH] (MVP §19 L1394; MVP §18 L1316) |
| Separate-role and local-versus-remote scheduling stay functional in every profile; a single-card or local-only success never qualifies multi-node, remote RDMA or independent-failure claims | [ARCH] (MVP §18 L1317; MVP §3 L223; PDE §8 L169) |

### 3.4 Users, groups and permissions

All accounts are system accounts created declaratively from the core-only package's
`/usr/lib/nv-stx/core/share/sysusers.d/nv-stx.conf` and from role releases' `sysusers` fragments installed by the
helper [PROPOSED]. The core fragment is applied by `nv-stx-helper prepare` at first enable (§3.16), never by the boot
`systemd-sysusers.service`, because a dormant package must not act at boot (INV-DEP-01; 0.24). The core-only fragment
declares the `nvstx-agent` account and the groups the agent joins (`nvstx-admin`, `nvstx-recovery`, `nvstx-mdadmin`);
every other account and group in the table below comes with the release that uses it (0.24).

| Account | Used by | Supplementary groups | Notes |
|---|---|---|---|
| `nvstx-agent` | `nv-stx-agent` | `nvstx-admin`, `nvstx-recovery` (only so the agent can give `mgmt.sock` and `recovery.sock` their group without `CAP_CHOWN`; grants nothing else); `nvstx-mdadmin` (only to reach the CP-019 broker socket `mdbroker/broker.sock`, SEAM-12 0x0026) | Owns `/var/lib/nv-stx/agent`, `/var/lib/nv-stx/packages`; never owns release trees; never traverses `/run/nv-stx/storage/` |
| `nvstx-lb` | `nv-stx-lb` | `nvstx-kmsclient` (only if ingress key purposes are configured); `nvstx-telemetry` | Owns `/var/lib/nv-stx/keys/lb` (service and endpoint keys) and `/var/lib/nv-stx/producers/nvstx-lb` (producer epoch counter, §3.9); owns the lb worker UID range [1 065 536, 1 069 631] (SEAM-16 OD-EXT-04 (a), closed; #1889) |
| `nvstx-storage` | `nv-stx-storage` | `nvstx-kmsclient` (only when selected features need keys); `nvstx-telemetry` | Owns pool roots (SEAM-04 §3.4), `/var/lib/nv-stx/keys/storage`, `/var/lib/nv-stx/producers/nvstx-storage` (producer epoch counter, §3.9) and the worker UID range |
| `nvstx-tikv` | TiKV, PD | – | Owns metadata data directories and `/var/lib/nv-stx/keys/tikv` |
| `nvstx-kms` | `nv-stx-kms` | – | Owns `/var/lib/nv-stx/kms` and `/var/lib/nv-stx/keys/kms` |
| `nvstx-verifier` | `nv-stx-verifier` signer process | – | Owns `/var/lib/nv-stx/verifier/{journal,signer}`; never shares its uid with the worker (SEAM-13 §3.17) |
| `nvstx-verifier-worker` | `nv-stx-verifier worker` child process | none | Unprivileged; no writable state directory; no access to `verifier/` key or journal directories [PROPOSED] (SEAM-13 §3.17) |
| `nvstx-console`, `nvstx-frontend` | their services | – | `nvstx-frontend` owns `/var/lib/nv-stx/keys/frontend` (readiness client key, SEAM-13 §3.12) |
| `nvstx-cp023`, `nvstx-cp020`, `nvstx-cp005`, `nvstx-cp006`, and one `nvstx-<instance>` account per NVIDIA adapter or authentication provider instance (§3.2 account rule) | provider processes | – (`nvstx-cp023`: `nvstx-mdadmin`, only to reach the CP-019 broker socket, SEAM-12 0x0026) | One account per provider process; `nvstx-cp020` owns `/run/nv-stx/cp020/`; a provider that produces telemetry (CP-020's collector) owns `/var/lib/nv-stx/producers/<its account>` (producer epoch counter, §3.9) |
| Worker UIDs | plugin and preview workers | none | Reserved range of `nvstx-storage`: [1 000 000, 1 001 023], 1 024 slots (#1755: `nv-stx-config` `worker_slots`, the polkit rule's expression and the records generator). No `/etc/passwd` or `/etc/group` entry: each slot resolves through a static userdb record pair in `/run/userdb`, read in-process by nss-systemd (`systemd` on the nsswitch passwd and group lines; systemd-userdbd is not required), written at boot by a root oneshot (slot map below); a slot UID is not reused until its previous process has exited and its files are removed; no login, no home (OD-DEP-06). Slot map below. (#1889; SEAM-16 OD-EXT-04 (a), closed) `nvstx-lb` has its own range [1 065 536, 1 069 631], 4 096 slots, with the same rules (`worker_slots` `LB_SLOT_UID_FIRST`/`LAST`, disjoint from storage's by a compile-time assert). Each data-service release writes the `/run/userdb` records of its own range only, with the same generator (`nv-stx-worker-slots-userdb storage\|lb [DIR]`, any other usage exit 64): storage's `nv-stx-worker-slots.service` for storage's range (`nvstx-w-<uid>`), and the lb release's root oneshot `nv-stx-lbworker-slots.service` (`Before=nv-stx-lb.service`, which `Requires=` it) for the lb's (`nvstx-lw-<uid>`). The file sets are disjoint, so a combined card needs no ordering between the two and an lb-only card gets the lb records |
| Group `nvstx-admin` | Operators allowed to use the local management socket | – | Membership does not authenticate; local login still applies [ARCH] (MVP §15 L1071) |
| Group `nvstx-recovery` | Operators allowed to reach `agent/recovery.sock` | – | Membership does not authenticate; a recovery session with the independently provisioned recovery identity is still required [ARCH] (ADMIN §9.4 L320); group [PROPOSED] |
| Group `nvstx-telemetry` | Supervised telemetry producers (`nvstx-lb`, `nvstx-storage`, and `nvstx-kms` where it produces samples) reaching the CP-020 local sockets | – | [PROPOSED] (SEAM-12 0x0015, 0x00A0) |
| Group `nvstx-kmsclient` | Access to the development KMS local socket | – | Only on `dev-combined-kms` |
| Group `nvstx-mdadmin` | `nvstx-agent` and `nvstx-cp023` reaching the CP-019 broker socket `/run/nv-stx/mdbroker/broker.sock` for `InfraCatalog`/`AdminDomain` operations and metadata health (E-22) | – | Grants no traversal of `/run/nv-stx/storage/` (data-path sockets stay lb-only) [PROPOSED] (SEAM-12 0x0026, OD-NET-23 (a); SEAM-03 OD-MD-09) |

Permission rules [PROPOSED] unless tagged:

| Rule | Tag |
|---|---|
| Release trees, binaries, unit files and manifests are `root:root`, directories 0755, files 0444/0555; no service account can modify code it executes | [PROPOSED] (INV-DEP-36) |
| Each service account can write only its own state, cache and runtime directories | [PROPOSED] |
| Worker UIDs cannot traverse agent state, pool roots, KMS state, other workers' directories or the storage service's sockets; their only data path is the broker | [ARCH] brokered reads/writes are the only customer-data paths (MKT §5 L186) |
| Pool roots: owner `nvstx-storage`, mode 0700, files 0600 | per SEAM-04 §3.4 |
| No nv-stx service uses `setuid` binaries; the helper and updater are the only root nv-stx code and run only on request | [PROPOSED] |
| A worker's uid and gid are set by systemd (PID 1) when it starts an `nvstx-worker@<uid>` instance (§3.5). `nv-stx-storage` holds no capability, and no nv-stx process calls `setuid`/`setgid` or writes a uid map for a worker. This adds no root nv-stx code | [PROPOSED] (OD-DEP-06, D-9; INV-DEP-55) |

**Worker slot map** [PROPOSED] (OD-DEP-06, D-9):

- **Mapping:** slot `n` ∈ [0, 1 023] ↔ uid = gid = 1 000 000 + `n` ↔ unit instance `nvstx-worker@<uid>.service`
  ↔ user and group name `nvstx-w-<uid>` (#1755: `nv_stx_config::worker_slots::{SLOT_UID_FIRST, SLOT_COUNT,
  SLOT_UID_LAST, SlotUid}`).
  The instance name is the slot's uid in decimal, because a systemd template cannot compute a uid from a slot
  number (`User=` takes the instance through the `%i` specifier, with no arithmetic).
- **Ownership:** `nv-stx-storage` owns the map. At its start every slot is free, because `PartOf=` stopped every
  worker with it. A slot is reused only after its unit is inactive, its broker socket is removed and its scratch
  files are removed.
- **Two independent range checks, and nothing else starts a worker:**
  - storage accepts only the decimal uid of a free slot in [1 000 000, 1 001 023], with no sign, no leading zero
    and no other character, before it makes the D-Bus call (the check is `SlotUid::parse`, #1755: ASCII digits
    only, at most seven, no leading zero, in range);
  - the §3.5 polkit rule admits only that range by its own regular expression (`worker_slot_polkit.rs` checks that
    the two agree with the numeric range, CT-DEP-92);
  - the trusted launcher (SEAM-16 §12.2 R-20) refuses, as its first action, to run unless `getuid()` and
    `getgid()` both equal its `--slot-uid` argument and that value is in range (exit 78, never restarted). This is
    how the template itself refuses (SEAM-16 §12.2 R-03).
- **Broker sockets:**
  - `/run/nv-stx/workers/` is created by the data-service release's `tmpfiles.d` fragment
    `d /run/nv-stx/workers 0711 nvstx-storage nvstx-storage -`: traversal only, no listing.
  - Storage creates `/run/nv-stx/workers/<uid>.sock` (`SOCK_SEQPACKET`) before it starts the instance and removes
    it when the instance stops.
  - The socket's mode is 0666, because storage holds no `CAP_CHOWN` to give it to the slot uid. Authorization is
    the broker's `SO_PEERCRED` check: the uid must equal the slot and the pid's cgroup must be that unit (SEAM-16
    §12.2 R-21). The file mode is not the boundary.
  - The worker sees only its own socket, bound into its empty root (§3.5).
  - Storage accepts exactly one connection that passes the peer check on each socket, then closes and removes the
    listener. A refused peer is logged and dropped, and does not use up the slot. So a local process that can
    traverse `/run/nv-stx/workers/` can neither take over a slot nor keep its listener busy.
- **Why records are needed.** systemd 255 refuses a numeric `User=` that NSS cannot resolve: the unit exits
  `217/USER`, "Failed to determine user credentials" ([EVIDENCE] window r2, all four slots tried). Without a record
  no worker unit can start as its slot.
- **Who writes the records** [PROPOSED] (OD-DEP-06; #1755, `packaging/storage/`, installed by the storage release):
  - the root generator `/usr/lib/nv-stx/storage/libexec/nv-stx-worker-slots-userdb` (root:root 0755) writes, for
    every slot of the range, `nvstx-w-<uid>.user` and `nvstx-w-<uid>.group` (0644) in `/run/userdb` (0755), with
    the numeric symlinks `<uid>.user` and `<uid>.group`: uid = gid, home `/`, shell `/usr/sbin/nologin`, no group
    membership and no other field. A second run rewrites the same records;
  - it runs only from the root oneshot `nv-stx-worker-slots.service` at boot (`Type=oneshot`, `RemainAfterExit=yes`,
    empty `CapabilityBoundingSet=`, `NoNewPrivileges=yes`, `ProtectSystem=strict` with `RuntimeDirectory=userdb`
    (0755, preserved) its only writable path, `WantedBy=multi-user.target`, `After=local-fs.target
    systemd-tmpfiles-setup.service`, `Before=nv-stx-storage.service`);
  - no nv-stx process writes, removes or changes a record at run time: not nv-stx-storage, not a launcher, and
    releasing a slot removes nothing. No root nv-stx code is added (the generator is a packaged shell script).
- **Cost** ([EVIDENCE] card window od06-r1, lane nv-stx2, 10 November 2026, BF3, systemd 255; manifest
  `evidence/verification/2026/od-dep-06-worker-slot-records.json`; raw output
  `/var/tmp/nvstx-nv-stx2/od06/out-r1/od06-window-r1/workload.stdout`): per slot a 160 B user file, a 46 B group file
  and two symlinks, so 4 096 entries for 1 024 slots, about 211 KB of content and 8 192 KiB of `/run` tmpfs at 4 KiB
  pages. The unit ran in 3 577 ms, over the owner's 2 s bound for the sysinit path, so it runs in
  `multi-user.target`, ordered before nv-stx-storage. The same window: `getent` resolved 1000000 and 1001023 and
  found 999999 and 1001024 absent; a unit started with each end's uid ran with `/proc` Uid and Gid = the slot,
  `CapEff` 0 and `NoNewPrivs` 1; and a non-root uid with no capability (65534 and 1000000, standing in for
  `nvstx-storage`, which the card does not have) could not create, link, remove, rename or overwrite anything in
  `/run/userdb` (Permission denied), with the 4 096 entries intact after.
- **Open** (OD-DEP-06 owners): whether the range shrinks further, to the §3.8 worker-pool bound (the fallback of
  static nologin entries in `/etc/passwd` becomes viable only with a small range). `DynamicUser=` is rejected: it
  loses the slot map, the uid-reuse rule and the nv-stx-lb range.
- **Platform baseline:** the records need `systemd` on the nsswitch passwd and group lines and libnss-systemd
  installed. [EVIDENCE] the development card's Ubuntu 24.04 image has both (`files systemd`; libnss-systemd 255).

**Tier-P window evidence for OD-DEP-06** (card evidence of 9 November 2026, attached to the [PROPOSED] rows above).
These are observations only; the contract above is unchanged. They come from nv-stx6's kit `wp-m0-15-tierp2` (branch `PR/tierp2-worker-kit`, closure note
`CLOSURE.md` at 749152b60; not on main), windows r2 and r3 on the development card (systemd 255). Raw output:
`/var/tmp/nvstx-nv-stx2/tierp2/out-r2/tierp2-window-r2/workload.stdout` and `…/out-r3/tierp2-window-r3/workload.stdout`.
The windows ran the template with stand-ins: a temporary `nvstx-storage` account, a stand-in launcher,
`BindReadOnlyPaths`, inlined preset values without `CPUWeight`, and the kit's polkit rule at `49-` in `/etc`. They are
evidence for the open decision, not a pass of CT-DEP-65..68. Since #1755 (a7c164ebd, 10 November 2026) the polkit
rule and the `/run/userdb` records writer are on main (slot map above); the `nvstx-worker@` template is not.

- **A numeric `User=` with no NSS entry does not start (r2).** For each slot tried (1000000, 1000042, 1000044, 1065535),
  systemd 255 logged "Failed to determine user credentials: No such process", and the unit exited `217/USER`. The "no
  passwd entries" premise of the Worker UIDs row and of CT-DEP-68's PRESERVE half fails on this systemd. CT-DEP-68
  already names a fallback (a document change), and the choice stays open under OD-DEP-06. (Since #1755 the slots
  resolve through the static `/run/userdb` records of the slot map.)
- **userdb drop-in records resolve without systemd-userdbd (r3, arm 1).** Each of the four slots had a record pair in
  `/run/userdb`: `nvstx-w-<uid>.user` and `.group`, with `<uid>.user` and `<uid>.group` symlinks (uid = gid, home
  `/`, shell nologin). systemd-userdbd's socket and service were both inactive. `getent` resolved every slot through
  nss-systemd, and every worker ran with uid = gid = its slot (peer check `uid=1000042 gid=1000042`, and likewise for
  1000000, 1000044 and 1065535). The card's `/etc/nsswitch.conf` has `files systemd` on its passwd and group lines.
  The matching SEAM-26 platform-baseline row is held with the contract wording.
- **Cost at the 9 November §3.4 range (computed, not measured at this scale; #1755 has since cut the range to 1 024
  slots, whose measured cost is in the slot map).** At four entries per slot (r3), 65 536 slots
  need 262 144 entries. That is about 13.5 MB of record content, taking nv-stx4's figures of about 206 B per slot
  (a 160 B user record and a 46 B group record). tmpfs, however, allocates at least one 4 KiB page per regular file. A
  later window with 1 024 slots (od06-r1, nv-stx6, 9 November 2026, run with #1755's generator, merged since)
  measured 4 096 entries in 8 192 KiB of `/run`, or 8 KiB per slot. That scales to about 512 MiB of `/run` for
  65 536 slots. Whether the range shrinks is open with OD-DEP-06.
- **polkit refused `StartTransientUnit` with `User=root` (r2, r3).** As `nvstx-storage`, a transient unit with an
  in-range `nvstx-worker@<uid>` name and `User=root` was refused (`REFUSED_POLKIT`), both with the template loaded and
  with it not loaded. The root-written marker was absent, and a positive root control succeeded. The kit's polkit
  rule made the refusal, so systemd's fragment refusal (§3.5 table) was not exercised and remains unqualified.
- **Open, LOW (r2, r3).** `/sys/fs/cgroup` was reachable from inside the worker (`host.reach./sys/fs/cgroup=ok`; the
  template has `Delegate=yes` and no `ProtectControlGroups=`). Whether workers need cgroup delegation (D-9) decides
  between `ProtectControlGroups=yes` and dropping `Delegate=`.

### 3.5 systemd units, slices and supervision

Production supervision is systemd [ARCH] (MVP §3 L175). Unit text ships inside the release that owns the
binary; the helper installs it, digest-checked, into `/usr/local/lib/systemd/system/` (role and provider
units) or dpkg installs it into `/usr/lib/systemd/system/` (core-only package) [PROPOSED].

**Slice tree** [PROPOSED]. Slice names avoid the `nv-stx` prefix because systemd treats every dash in a slice
name as a hierarchy separator (`nv-stx-core.slice` would be a child of `nv-stx.slice` and of `nv.slice`):

```text
-.slice
├─ system.slice, kubepods..., ...      platform baseline: untouched by nv-stx (MVP §3 L214)
└─ nvstx.slice                         all nv-stx processes
   ├─ nvstx-core.slice                 nv-stx-agent, nv-stx-helper, nv-stx-updater
   ├─ nvstx-meta.slice                 nv-stx-tikv, nv-stx-pd
   ├─ nvstx-data.slice                 nv-stx-lb, nv-stx-storage (no Delegate=: workers are their own units, D-9)
   │  └─ nvstx-data-workers.slice      nvstx-worker@<uid>.service (one per running worker; the §3.8 pool budget)
   │     └─ nvstx-data-workers-lb.slice  nvstx-lbworker@<uid>.service (SEAM-16 OD-EXT-04 (a); MemoryMax=256M, each
   │                                   worker MemoryMax=64M; #1889)
   ├─ nvstx-prov.slice                 nv-stx-provider@*.service (their nv-stx-provider@*.socket units hold no process)
   ├─ nvstx-kms.slice                  nv-stx-kms
   ├─ nvstx-mgmt.slice                 nv-stx-verifier, nv-stx-console, nv-stx-frontend
   └─ nvstx-dev.slice                  development-only dump writers (absent outside development)
```

Every slice above carries `IPAccounting=yes` in a `[Slice]` section, as every nv-stx service and socket unit does
(supervision rule "IP accounting" below; INV-DEP-67) [PROPOSED].

**Core unit** (core-only package; installed disabled, so the package is dormant until enabled):

```ini
# /usr/lib/systemd/system/nv-stx-agent.service  (sketch; directive set qualified per OS in M0, OD-DEP-23)
[Unit]
Description=nv-stx built-in management host and node agent
Documentation=file:/usr/lib/nv-stx/core/share/supervision-profile.json
After=network.target
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=notify
NotifyAccess=main
User=nvstx-agent
Group=nvstx-agent
Slice=nvstx-core.slice
ExecStartPre=+/usr/lib/nv-stx/core/bin/nv-stx-helper prepare      # idempotent: sysusers/tmpfiles, directory modes
ExecStart=/usr/lib/nv-stx/core/bin/nv-stx-agent --config /etc/nv-stx/node.toml
Restart=on-failure
RestartSec=2s
RestartPreventExitStatus=64 69 78       # usage, platform unsupported, config invalid: explicit failure, no loop
WatchdogSec=60s                         # one ping per 30 s (OD-DEP-21)
TimeoutStartSec=30s
TimeoutStopSec=30s
KillMode=mixed
UMask=0077
RuntimeDirectory=nv-stx/agent
RuntimeDirectoryMode=0755                 # admin.sock is 0600 itself; supervision-state.json is world-readable
RuntimeDirectoryPreserve=no
StateDirectory=nv-stx/agent
StateDirectoryMode=0700
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/var/lib/nv-stx/packages /var/lib/nv-stx/services -/var/lib/nv-stx/dev /var/cache/nv-stx /run/nv-stx/helper/queue /run/nv-stx/updater/queue
# "-" prefix: /var/lib/nv-stx/dev exists only in development mode; without it the unit would fail to start in production
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
LimitNOFILE=4096
TasksMax=64
CPUWeight=20
IPAccounting=yes                        # IPv4/IPv6 counters read at each window's start and end (§3.23, INV-DEP-67)
MemoryHigh=112M
MemoryMax=256M                          # active-profile cap; idle targets in §3.23

[Install]
WantedBy=multi-user.target
```

**Role unit** (data-service release; rendered limits come from a drop-in, never from edits to the unit):

```ini
# /usr/local/lib/systemd/system/nv-stx-storage.service  (sketch)
[Unit]
Description=nv-stx storage role
After=nv-stx-agent.service nv-stx-tikv.service       # ordering only: no Requires=/BindsTo= between roles (INV-DEP-23)

[Service]
Type=notify
NotifyAccess=main
User=nvstx-storage
Group=nvstx-storage
Slice=nvstx-data.slice
# no Delegate=: workers are nvstx-worker@<uid> units in nvstx-data-workers.slice, not sub-cgroups of storage (D-9)
ExecStartPre=-+/usr/lib/nv-stx/core/bin/nv-stx-helper pool-readahead   # q121: root, no argument; the pool disks' read_ahead_kb (§3.6 "pool-readahead"); "-": never blocks the start
ExecStart=/var/lib/nv-stx/roles/storage/active/bin/nv-stx-storage --config /var/lib/nv-stx/services/storage/current.json
Restart=on-failure
RestartSec=5s
RestartPreventExitStatus=64 69 78
TimeoutStopSec=180s                                     # >= drain bound + DMA fence bound (§3.13)
KillMode=mixed
# /run/nv-stx/storage is created by the release's tmpfiles.d fragment "d /run/nv-stx/storage 0750 nvstx-storage nvstx-lb -"
# so nv-stx-lb can reach rpc.sock (SEAM-08); RuntimeDirectory= cannot assign a foreign group. The same fragment creates
# "d /run/nv-stx/mdbroker 0750 nvstx-storage nvstx-mdadmin -" for the CP-019 broker socket (SEAM-12 0x0026, §3.9)
NoNewPrivileges=yes
CapabilityBoundingSet=                                  # empty: storage holds no capability (D-9, INV-DEP-55; CT-DEP-67)
# no AmbientCapabilities=: systemd sets each worker's uid when it starts nvstx-worker@<uid> (§3.4 slot map)
ProtectSystem=strict
ReadWritePaths=/srv/nv-stx/pools /var/lib/nv-stx/storage /var/lib/nv-stx/keys/storage /var/lib/nv-stx/producers/nvstx-storage
                                                        # 0.46: the S1 spool <pool mount>/nv-stx-spool/storage/ (§3.9 spool rule) is
                                                        # under /srv/nv-stx/pools, so this line grants no separate spool path; nothing
                                                        # in this unit confines storage to the spool subtree within its pool mounts
ReadWritePaths=/run/nv-stx/storage /run/nv-stx/mdbroker /run/nv-stx/supervisor/storage /run/nv-stx/workers   # its sockets (§3.9, §3.4 broker sockets); ProtectSystem=strict leaves /run read-only
ProtectHome=yes
PrivateTmp=yes
SystemCallArchitectures=native
LimitNOFILE=262144
LimitCORE=0                                             # production: no core dumps of key-holding roles (§3.5 rules)
IPAccounting=yes                                        # every nv-stx .service, .socket and .slice (INV-DEP-67); every sketch below inherits this line
# 50-nv-stx-preset.conf drop-in supplies AllowedCPUs, MemoryHigh, MemoryMax, LimitMEMLOCK, TasksMax, IOWeight
```

```ini
# /usr/local/lib/systemd/system/nv-stx-storage.service.d/50-nv-stx-preset.conf  (rendered; generation-stamped)
# nv-stx preset=dev-combined-bf3-b3220@1 generation=12 digest=sha256:...
[Service]
AllowedCPUs=7-10
MemoryHigh=3584M
MemoryMax=4G
LimitMEMLOCK=320M
TasksMax=4096
IOWeight=200
```

**Other role and provider units** (sketches; only the lines that differ from the storage sketch) [PROPOSED]:

```ini
# /usr/local/lib/systemd/system/nv-stx-lb.service
[Service]
User=nvstx-lb
Group=nvstx-lb
Slice=nvstx-data.slice
ExecStart=/var/lib/nv-stx/roles/lb/active/bin/nv-stx-lb --config /var/lib/nv-stx/services/lb/current.json
CapabilityBoundingSet=CAP_NET_BIND_SERVICE              # lb.s3 binds 443 as non-root (SEAM-12 0x0010, SEAM-12 §11)
AmbientCapabilities=CAP_NET_BIND_SERVICE
ReadWritePaths=/var/lib/nv-stx/keys/lb /var/lib/nv-stx/producers/nvstx-lb /run/nv-stx/supervisor/lb   # no spool path: OD-DEP-36 (0.46)
# SEAM-16 OD-EXT-04 (a), closed; as built by #1889 (packaging/lb/): the shipped nv-stx-lb.service also has
# Requires=/After= nv-stx-lbworker-slots.service (a unit of its own release, so INV-DEP-23 allows it) and
# /run/nv-stx/lbworkers in ReadWritePaths (from the lb tmpfiles line "d /run/nv-stx/lbworkers 0711 nvstx-lb nvstx-lb -";
# without it the bind of /run/nv-stx/lbworkers/<uid>.sock fails under ProtectSystem=strict and every gated PUT is
# refused, fail closed). A second template nvstx-lbworker@.service mirrors nvstx-worker@.service below except
# PartOf=nv-stx-lb.service, Slice=nvstx-data-workers-lb.slice, MemoryMax=64M, its socket bound from
# /run/nv-stx/lbworkers/%i.sock and the lb worker UID range of §3.4 [1 065 536, 1 069 631]. Its polkit rule
# 51-nv-stx-lbworker.rules lets subject nvstx-lb start, stop and kill only an in-range nvstx-lbworker@<uid>.service,
# else NO. nv-stx-lb keeps only CAP_NET_BIND_SERVICE: it gains no CAP_SETUID/CAP_SETGID and no Delegate= (D-9).

# /usr/local/lib/systemd/system/nv-stx-frontend.service  (HAProxy on a frontend-card)
[Service]
User=nvstx-frontend
Group=nvstx-frontend
Slice=nvstx-mgmt.slice
CapabilityBoundingSet=CAP_NET_BIND_SERVICE              # VIP:443 (SEAM-12 0x0080)
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecReload=<graceful reload of the pinned HAProxy release, qualified in M0>   # helper UnitOp::Reload (§3.6; SEAM-12 §3.10.4)

# /usr/lib/systemd/system/nv-stx-provider@.socket  (shipped in the core .deb since #1383, packaging/core/systemd/; installed by dpkg, not by the helper's InstallUnit; SEAM-16 OD-EXT-27 (a); SEAM-12 0x0062)
[Socket]
ListenStream=/run/nv-stx/providers/%i/nvpv.sock
FileDescriptorName=nvpv
SocketMode=0660
IPAccounting=yes                                        # a socket unit's traffic is its own, never its service's (§3.23)
# SocketUser=nvstx-<instance> and SocketGroup=<host group> come from a helper-rendered drop-in
# nv-stx-provider@<instance>.socket.d/50-nv-stx.conf, because the instance name (cp-023, nvi-06-dts) is not the account
# name (nvstx-cp023, nvstx-nvi06dts; §3.2 account rule); the host group is nvstx-agent for CP-023, NVIDIA adapters and
# authentication providers hosted by the agent, nvstx-lb or nvstx-storage for providers they host.
# nv-stx-provider@<instance>.service is socket-activated from this unit; the host connects (nv-stx-agent never does
# when the host is nv-stx-lb or nv-stx-storage; it uses nv-stx-provider-mgmt@.socket below). No provider opens a TCP
# listener for nvpv/1; a provider binds only the SEAM-12 registry rows assigned to it, through nv_stx_net::bind::Binder
# (today only CP-020: 0x0004 and 0x00A1 TCP, 0x0013 and 0x0014 UDP, plus its local sockets 0x0015 and 0x00A0).

# /usr/local/lib/systemd/system/nv-stx-provider-mgmt@.socket  (SEAM-16 §3.19.5, OD-EXT-27 (a); SEAM-12 0x0063)
[Socket]
ListenStream=/run/nv-stx/provider-mgmt/%i/mgmt.sock
FileDescriptorName=mgmt
Service=nv-stx-provider@%i.service
SocketMode=0660
SocketGroup=nvstx-agent
IPAccounting=yes
# Present only when the provider's host is nv-stx-lb or nv-stx-storage and its admitted manifest declares
# nv-stx.mgmt-handler.v1 (today cp-005, cp-020); the helper renders it and the agent starts it with the provider's units.
# SocketUser=nvstx-<instance> comes from the drop-in nv-stx-provider-mgmt@<instance>.socket.d/50-nv-stx.conf; the drop-in
# nv-stx-provider@<instance>.service.d/50-nv-stx.conf sets Sockets=nv-stx-provider@<instance>.socket
# nv-stx-provider-mgmt@<instance>.socket, so either socket activates the service, which receives both descriptors and
# tells them apart by LISTEN_FDNAMES (nvpv, mgmt). A separate unit is needed because SocketUser/SocketGroup/SocketMode
# apply to every socket of one unit. Only nv-stx-agent connects here (SO_PEERCRED), never the host.
```

**Worker template and its polkit rule** [PROPOSED] (OD-DEP-06 recommended default (d), D-9; the confinement
controls are SEAM-16 §12.2 R-10..R-17 and are mirrored here because this seam owns the unit text). Both files ship
in the data-service release and are installed by the helper as `root:root 0444` (as built, at `InstallRelease`, not
`InstallUnit`: next paragraph). Neither has an `[Install]` section or a timer: no worker unit exists until storage
starts one, so the empty core and an idle storage role are unchanged (§3.23).

**The storage release's role files, as built** [PROPOSED] (#3941 3bda878b50, S4.23 T2 P3; OD-DEP-06; q134).
- **What the release carries.** `cargo xtask package-service --role storage` packs seven `packaging/storage/` files
  under `role-files/` (`@` written `+`, the §3.14 path rule): `nv-stx-storage.service`, `nv-stx-worker-slots.service`,
  `nv-stx-worker-ctl-storage.socket`, `nv-stx-worker-ctl-storage+.service`, `nvstx-worker+.service`,
  `50-nv-stx-worker.rules` (mode `read-only`) and the slots' userdb generator `nv-stx-worker-slots-userdb`
  (`executable`) (`tools/xtask/src/service_nvx.rs:92-138`). `--worker-ctl-dist` packs `bin/nv-stx-worker-ctl` as a
  `tool` entrypoint of the same build, under the launcher's same-build rule (`service_nvx.rs:350-368`, `:404-445`).
  The other roles' releases are unchanged.
- **Where the helper installs them: `InstallRelease`** (`services/nv-stx-agent/src/bin/nv-stx-helper/install.rs:86-96`,
  `:1379-1433`), where the release's bytes are verified. The authority is the helper's own compiled copy of the same
  files (`role_files::STORAGE_ROLE_FILES`, `role_files.rs:62-125`): a release file is only evidence that the release
  was built for those bytes. For a storage release (kind `data-service`, `units[]` exactly `nv-stx-storage.service`,
  `role_files.rs:153-156`) that lists anything under `role-files/`, every row must be listed at its mode, size and
  SHA-256, nothing else may be listed or staged there, and the installed copies must equal the compiled bytes; any
  failure refuses the whole install before a destination is written. A storage release listing nothing there, and
  every kms and lb release, writes none of these destinations.
- **What it writes.** The compiled bytes, never the release's: the five units to `/usr/local/lib/systemd/system/` and
  the rule to `/usr/share/polkit-1/rules.d/50-nv-stx-worker.rules`, `root:root 0444`; the generator to
  `/usr/lib/nv-stx/storage/libexec/nv-stx-worker-slots-userdb`, `root:root 0755`. Each through a temporary file
  (`O_CREAT|O_EXCL|O_NOFOLLOW`), `fsync`, `fchown`, `fchmod`, `renameat` and a directory `fsync`; every directory on the
  way must be root-owned and writable by no one else (missing ones are created root 0755) (`role_files.rs:16-22`).
- **Then** exactly one `systemctl daemon-reload` (`unit_control.rs:2175-2181`). Nothing is enabled or started, and no
  unit text changes. Starting `nv-stx-worker-slots.service` and `nv-stx-worker-ctl-storage.socket` on the product path
  is agent `UnitControl` work not on main at this revision.

**The storage release's pinned EC library, as built** [PROPOSED] (CP-012 PR 3: #4033 2edfa13c6b, #4036 9c17ba76c7,
#4039 1e16058321; the SEAM-19 owner's rulings P1-P3 and conditions 1-5, nv-stx, 23 November 2026; the library is the
§3.15 cdylib native-dependency of #4027).
- **The pin.** `cargo xtask package-service --pin-native NVX` adds the native-dependency to the storage release's
  `dependencies[]` as `{name, artifact_kind, artifact_digest}`, by the native-dependency's ARTIFACT digest, never its
  library's file digest. It is refused for any role but storage, any name but `cp-012-ec` (`PINNABLE_NATIVE`), another
  triple or another deployment profile (`tools/xtask/src/service_nvx.rs:613-660`).
- **Activation.** A role release that pins a native-dependency is refused, except storage's: the helper's
  `activate_role` verifies storage's pin exactly as an installation's step 4 (staged manifest at the pin's digest, kind
  and name, installed tree), refusing with nothing written (`DEP_DEPENDENCY_MISSING` for a missing staged manifest or
  tree), and binds nothing (`services/nv-stx-agent/src/bin/nv-stx-helper/install.rs:243-245`, `:2116-2140`).
- **The render.** At storage's launch the agent reads the active storage release's kept `dependencies[]` and resolves a
  pinned `cp-012-ec` that a succeeded service upgrade installed (`nv_stx_package::admitted_native::resolve_library`,
  `crates/nv-stx-package/src/admitted_native.rs:232`: the record and kept manifest checked as the shim's, the path
  canonical inside the release directory and a regular file). It renders `values.ec_provider {library, sha256}` with
  provenance `agent`; the `sha256` is the library's FILE digest from the kept manifest
  (`services/nv-stx-agent/src/mgmt/admitted_native.rs:105-161`, called from `mgmt/storage_launch.rs:670`). No pin
  renders nothing. An unresolved pin, or a staged storage release whose kept manifest is missing or unreadable, refuses
  the launch with `DEP_DEPENDENCY_MISSING` and one ERROR; a release no `0x8030` record ever named (adopted, q134) renders
  nothing with a WARN ("no kept manifest: EC provider not pinned"). An applied document that sets `ec_provider` itself
  while a pin exists never overrides it: the apply is answered, and the role's install refuses it at launch (#4036
  review L1: the generic `DEP_INSTALL_INCOMPLETE`, not refused at apply). The relaunch-on-apply digest skips `agent`
  keys (`mgmt/desired_config.rs:66-70`). With
  no applied storage entry, an upgrade to a release pinning another library re-renders the installed `current.json` as
  the next generation, and an unpinned release drops the key (#4039).
- **Retention.** A native-dependency a succeeded service upgrade names is kept (`DELETE staged` answers
  `EXT_PACKAGE_REFERENCED`), and so is the storage release the role's last `RoleActivation` or last `active` record names
  (`services/nv-stx-agent/src/mgmt/package/staged_remove.rs:18-24`, `:491-500`; fail closed when the fold refuses).
  Storage loads the library by path, checks the SHA-256 of the opened descriptor against `[ec_provider]` before init and
  logs it at INFO (#4007, `services/nv-stx-storage/src/ec/cabi.rs:65-80`, `:116-117`).

```ini
# /usr/local/lib/systemd/system/nvstx-worker@.service  (sketch; instance = the slot's uid, §3.4 slot map)
[Unit]
Description=nv-stx plugin/preview worker, uid %i
PartOf=nv-stx-storage.service                 # stopping or restarting storage stops every worker
After=nv-stx-storage.service

[Service]
Type=exec
User=%i                                       # numeric; resolves through the slot's /run/userdb record (§3.4 slot map; 217/USER without one, r2)
Group=%i
Slice=nvstx-data-workers.slice
Delegate=yes                                  # the worker's own leaf only (SEAM-16 §12.2)
ExecStart=/var/lib/nv-stx/roles/storage/active/bin/nv-stx-worker-launch --slot-uid %i   # trusted launcher, SEAM-16 §12.2 R-20; artifact form open (R-30)
Restart=no
KillMode=control-group
NoNewPrivileges=yes                           # R-13
CapabilityBoundingSet=
AmbientCapabilities=
PrivateNetwork=yes                            # R-11: loopback only
PrivateIPC=yes                                # R-11; PID isolation only where the D26 systemd supports it (R-32)
TemporaryFileSystem=/                         # R-12: empty root
BindReadOnlyPaths=<runtime-library set>       # R-12: listed in the release manifest, qualified per OS in M0
BindPaths=/run/nv-stx/workers/%i.sock         # its own broker socket only (§3.4); read-only bind behaviour for connect() is qualified
LimitMEMLOCK=0                                # R-15
LimitCORE=0
MemorySwapMax=0                               # R-14
IPAccounting=yes                              # loopback only under PrivateNetwork=yes; counted all the same (INV-DEP-67)
# 50-nv-stx-preset.conf drop-in for the template (nvstx-worker@.service.d/, rendered by the agent from the §3.8
# per_worker limits and SEAM-21's envelope): MemoryMax, CPUQuota, CPUWeight, TasksMax, LimitNOFILE
```

```js
// /usr/share/polkit-1/rules.d/50-nv-stx-worker.rules  (as shipped by #1755: packaging/storage/polkit-1/rules.d/)
// nvstx-storage may start, stop and kill nvstx-worker@<uid>.service for uid in [1000000, 1001023], and nothing else:
// every other action of nvstx-storage, StartTransientUnit included (no "unit" detail), is NO. Every other subject
// falls through to the system's other rules. The range expression is independent of storage's SlotUid::parse;
// worker_slot_polkit.rs runs it (regex crate) against the numeric range over 999000..=1002100 and a list of
// non-canonical names (zero-padded, signed, spaced, path-like, a second suffix), CT-DEP-92.
polkit.addRule(function (action, subject) {
    if (subject.user !== "nvstx-storage") { return polkit.Result.NOT_HANDLED; }
    if (action.id !== "org.freedesktop.systemd1.manage-units") { return polkit.Result.NO; }
    var unit = action.lookup("unit"), verb = action.lookup("verb");
    var slot = /^nvstx-worker@100(0[0-9]{3}|10[01][0-9]|102[0-3])\.service$/;
    if (slot.test(unit) && (verb === "start" || verb === "stop" || verb === "kill")) { return polkit.Result.YES; }
    return polkit.Result.NO;
});
```

Worker-template rules [PROPOSED] (D-9):

| Rule | Tag |
|---|---|
| The worker's uid switch happens in systemd (PID 1), for an instance of this template only. nv-stx-storage holds no capability, and nothing in nv-stx calls `setuid`/`setgid` or writes a uid map for a worker | [PROPOSED] (INV-DEP-55; OD-DEP-06) |
| `StartTransientUnit` uses the same `manage-units` action with verb `start`, so the rule alone cannot tell starting the template instance from creating a transient unit with that name and the caller's own `User=` and `ExecStart=`. The route relies on systemd refusing a transient unit whose name has a unit-file fragment ("already loaded or has a fragment file"), which every in-range name has through this template. That is to be qualified on the card (CT-DEP-65). If it does not hold, this route is not safe as written, and OD-DEP-06 returns to its owners. (Since #1755 see the root refusal guard row: the shipped rule refuses `StartTransientUnit` itself, and systemd's fragment refusal is not relied on) | [PROPOSED]; systemd behaviour: qualify in M0 |
| **Root refusal guard.** A `StartTransientUnit` by `nvstx-storage` of any `nvstx-worker@<uid>` name with `User=root` is refused by the polkit rule. As shipped (#1755) the rule returns NO for every `nvstx-storage` action except `manage-units` start, stop or kill of an in-range `nvstx-worker@<uid>.service`; an absent `unit` detail (`StartTransientUnit`) or an out-of-range uid is NO. [EVIDENCE] windows r2 and r3 (the kit's rule): `REFUSED_POLKIT`, both with the template loaded and not loaded, with a positive root control ok and the root-written marker absent. systemd's own existing-fragment refusal is untested and is not relied on | [PROPOSED] (OD-DEP-06; CT-DEP-65) |
| **Open, LOW (window r3).** `/sys/fs/cgroup` is reachable inside the worker (`Delegate=yes` and no `ProtectControlGroups=`). Decide between `ProtectControlGroups=yes` and dropping `Delegate=`, against whether workers need cgroup delegation (D-9) | [PROPOSED] |
| The rule grants no other verb (`reload`, `restart`, `set-property`, ...) and never grants `org.freedesktop.systemd1.manage-unit-files` (enable, link, mask). `KillUnit` on a worker is allowed so storage can end a worker that ignores `StopUnit` | [PROPOSED] |
| Which details systemd passes to polkit for `manage-units` (`unit`, `verb`) on the D26 systemd, and that polkitd is present in the fsp01 platform baseline, are qualified on the card (CT-DEP-65; §3.23) | [PROPOSED]; qualify in M0 |
| No worker runs on the card under this route until CT-DEP-65's `StartTransientUnit` deny has passed there: that refusal is a precondition of the route, not one result among others (nv-stx's SEAM-01 note on #129) | [PROPOSED] (0.7) |

Supervision rules:

| Rule | Tag |
|---|---|
| Role and provider units are **not** enabled at boot; the agent starts them according to its persisted desired role state after rendering presets, and on agent restart it adopts running role units instead of restarting them | [PROPOSED] (OD-DEP-05); agent owns service lifecycle [ARCH] (MVP §3 L170) |
| Readiness and restart state are kept per role; restarting one role never restarts another | [ARCH] (MVP §3 L236; MVP §12 L938) |
| Missing optional product capabilities never cause restart loops; a role that cannot start for a configuration or platform reason exits with 78/69 and stays failed with an explicit reason | [ARCH] (ADMIN §1.1 L42, §1.2 L50); exit codes [PROPOSED] |
| `Type=notify` `READY=1` means the process finished local startup; data readiness is reported separately over the supervisor channel (§3.7, §3.11) | [PROPOSED] |
| Unit names are stable and published in the supervision profile (§3.22); nothing renames a unit across upgrades | [ARCH] discover actual unit (ADMIN §9.5 L340); stability [PROPOSED] |
| Process exit, `SIGKILL` after `TimeoutStopSec` or supervisor restart is never treated as DMA completion | [ARCH] (PDE §5 L119; MKT §5 L188) |
| Processes that cache intermediate keys or unwrapped DEKs (`nv-stx-kms`, `nv-stx-storage`, `nv-stx-lb` with ingress key purposes) keep them in locked, non-dumpable memory (`mlock` plus `MADV_DONTDUMP`, zeroized on eviction) inside their unit's `LimitMEMLOCK`; production units set `LimitCORE=0`; development mode may raise core-dump limits only for the disposable workload inside `nvstx-dev.slice` budgets | [ARCH] locked, non-dumpable key caches (MVP §10 L643); dumps only in development (PDE §3 L66; DIST §2.1 L63); unit settings [PROPOSED] |
| Every role's readiness/health is answerable before a qualification run starts (through the agent's `/v1/readiness` projection of §3.11); a run that never reached the service is reported as a transport/harness failure, `NO DATA`, never as a product result | [ARCH] (MVP §18 L1282-L1284, L1291); projection [PROPOSED] |
| **IP accounting.** Every nv-stx `.service`, `.socket` and `.slice` unit (core, role, provider, worker and third-party units alike) sets `IPAccounting=yes`, in its own type section. `.path` and `.timer` units have no cgroup and never carry it. A socket unit's traffic is accounted to the socket unit, never to the service it activates (systemd.resource-control, systemd 259), so a socket-activated provider is read from both. The counters see IPv4 and IPv6 sockets only, never RDMA or other kernel-bypass traffic, so they never stand for the data path's traffic; their per-packet cost on data-plane units is unmeasured and owed to the §3.23 workload-impact work | [PROPOSED] (INV-DEP-67, CT-DEP-83, CT-DEP-84; WP-D0-04 task 11); the socket-unit rule is systemd's documented behaviour (systemd.resource-control, systemd 259, read 4 November 2026), and the slice-subtree and D26-systemd behaviour are qualified on the card (CT-DEP-84): on fsp01 on 4 November 2026 22:06:14-22:14:43Z (5 November AEDT; `dev0-ct-dep-84-02-measure`, single BF3, development evidence) the slice's deltas equalled its one transient unit's and the `PrivateNetwork=yes` unit read 0, and a unit that is not loaded read `[no data]`, never a number |

Exit codes for every nv-stx service [PROPOSED]: `0` clean stop; `64` usage; `69` platform unsupported
(actionable failure, ADMIN §1.2 L50); `70` internal error; `75` temporary failure (restart allowed);
`78` configuration invalid; abort (SIGABRT) for fail-stop scopes of SEAM-01 §3.12.

nv-stx-lb and a storage outage (operator ruling q81, #1666) [PROPOSED]: the lb exits 75 only when no storage session
forms at start. A session lost after READY is re-established with backoff (1 s to 8 s, each attempt cut at 10 s); the
lb never exits for it. After 30 s down it keeps READY and `lb.s3` open, logs one ERROR and sends `STATUS=degraded...`,
then `STATUS=serving` when the session forms. Per the 0.37 interim row (§3.11), `STATUS=` is display text, not a
readiness signal. While a session is down the lb answers 503 with SEAM-20 §3.12's 1 s `Retry-After` hint.

### 3.6 Privileged helper and updater

The agent runs unprivileged. Every action that needs root goes through a typed request that systemd
delivers to a short-lived oneshot [PROPOSED] (OD-DEP-04). This keeps the resident footprint at one process
[ARCH] (MVP §3 L187) and matches the "lazily launched trusted host updater" [ARCH] (ADMIN §1.1 L38).

```ini
# /usr/lib/systemd/system/nv-stx-helper.path
[Path]
DirectoryNotEmpty=/run/nv-stx/helper/queue
Unit=nv-stx-helper.service
[Install]
WantedBy=nv-stx-agent.service            # enabled together with the agent; absent while dormant

# /usr/lib/systemd/system/nv-stx-helper.service
[Service]
Type=oneshot
Slice=nvstx-core.slice
ExecStart=/usr/lib/nv-stx/core/bin/nv-stx-helper drain-queue --queue /run/nv-stx/helper/queue
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SYS_ADMIN CAP_KILL
NoNewPrivileges=yes
PrivateNetwork=yes                       # the helper never uses the network
IPAccounting=yes                         # counted like every nv-stx unit; each run is a new invocation, so its counters are an observation, never a window (INV-DEP-67)
TimeoutStartSec=300s
```

`nv-stx-updater.path`/`.service` are identical except for the queue `/run/nv-stx/updater/queue`, the verb
`core-update`, and the broader privileges required by the OS package manager (OD-DEP-02).

Queue protocol [PROPOSED]:

1. The agent first persists the authorizing journal record (§3.20), then writes
   `/run/nv-stx/helper/queue/<request_id>.json.tmp`, `fsync`s it and renames it to `<request_id>.json`.
2. The helper accepts a file only if it is a regular file owned by `nvstx-agent`, mode 0600, in a directory
   `root:nvstx-agent 0770`; it validates against `schemas/config/helper-request.v1.schema.json`, rejects
   unknown fields, executes, writes `/run/nv-stx/helper/results/<request_id>.json` and removes the request.
3. Requests are idempotent by `request_id`; the helper keeps a 256-entry completed-ID ring in
   `/run/nv-stx/helper/done` so a duplicate returns the recorded result.

Queue protocol as built [PROPOSED] (#1323, WP-D0-02 (B) 2b; #1383, S1.18 slice 2a, nv-stx3's rulings (1)-(3) and R-D;
`services/nv-stx-agent/src/bin/nv-stx-helper/`):
- **Argv.** The helper's argv is matched before any file is read: `prepare`, `core-update --queue
  /run/nv-stx/updater/queue`, `drain-queue --queue /run/nv-stx/helper/queue` and `--version`. Any other word, queue
  path or extra argument is usage (64). Each verb exits 0, 70 (transient) or 78 (refused).
- **Consume first** (`queue.rs`). A run takes one request. Every entry but a `*.json.tmp` (a request the agent is
  still writing) is unlinked beneath the queue's descriptor, and the directory `fsync`ed, before anything is acted
  on, also when the directory or the accounts fail their checks. A request that could not be removed is never acted
  on. So no run leaves an entry the path unit can fire on again. `nv-stx-updater.path` uses
  `PathExistsGlob=/run/nv-stx/updater/queue/*.json`, so a `.json.tmp` never triggers it. Results are
  `results/<request_id>.json` (`root:nvstx-agent` 0640, written through a temporary name, `fsync`ed and renamed in
  the 0770 results directory). The done ring is `/run/nv-stx/helper/done` (root 0600; refusals are recorded too, so a
  re-delivered request gets the same refusal).
- **Request shapes.** `helper-request.v1` (`nv_stx_config::helper`) builds only the `unit_control` verb. Its
  `instance_token` is any 1..=256 graphic ASCII until the role-unit `UnitControl` slice narrows it to the §3.7
  `InstanceToken` (64 lowercase hex), and it is refused for a provider socket. The core updater's request
  (`nv_stx_config::core_update::CoreUpdateRequest`) is the same envelope with the verb `core_update`
  `{upgrade_id, artifact, manifest}`, where `manifest` is the exact manifest the agent verified, as a JSON string.
  `launch_debugger` is a retired verb (operator ruling q78), never reused.
- **`UnitControl`** (`unit_control.rs`; the units of the compiled table
  `nv_stx_config::bootstrap::INTERIM_PROVIDER_UNITS`: `nv-stx-provider@cp-023.socket` and, since WP-D3-07 slice 4c,
  `authn-reference`'s). `Stop` needs only the
  exact unit and a valid request, never hosted, the release or the epoch, so a provider can always be stopped; it
  stops the socket then the service and writes no drop-in. `Start` also needs: `[providers]` hosting the instance,
  the admitted release (§3.9 R-D rule) equal to `expected_release`, the persisted epoch, and the instance's service
  account (from the compiled table, present in `/etc/passwd` and `/etc/group`, uid and gid not 0). It then writes the
  §3.9 drop-ins, runs `systemctl daemon-reload` and starts the socket. Anything else is `DEP_HELPER_REFUSED` with the
  cause in the result and no `systemctl` call. `systemctl` runs with a fixed argv, a cleared environment and no
  shell.
  [PROPOSED] (#1931 27f38ecd3, S2.2 tasks 5d-b-1 and 5d-b; the merged rule of #1931 and #1808, XO, 11 November 2026)
  The helper reads the host journal itself, once per run, read-only through `nv-stx-journal`'s recovery scan, never
  the agent's word; that one read feeds the epoch gate and the binding. The rules above are the binding of an
  instance the journal holds **no** `0x8032` record of (`journal_seq` then binds nothing). For an instance with **any**
  `0x8032` record, the frame at the request's `journal_seq` must be a `0x8032` record of that instance and its
  deciding record (below); `Stop` needs that record not to be active and enabled; `Start` needs it active and enabled,
  its artifact equal to `expected_release` and to the admitted release, the persisted epoch, the service account and
  the release's provider entrypoint equal to the row's compiled one, and node.toml is not read. When the journal
  cannot be read whole, `Stop` still passes on the unit rule (logged at warn) and `Start` fails closed
  (`bin/nv-stx-helper/unit_control.rs:13-37`).
- **The run set and the stop set** [PROPOSED] (#1931 27f38ecd3; `nv_stx_config::provider_run`, the one rule the
  helper and the agent share, `crates/nv-stx-config/src/provider_run.rs:1-24`). An instance's **deciding record** is
  its current installation's latest `0x8032` record (the current installation is the one with the instance's
  highest-generation `active` record), or, when none of its installations was ever active, its latest record; a
  replaced installation's later disable or removal never decides. An instance **runs** iff its deciding record is
  `active` with desired state enabled (`runs`, `:45`); it is **stopped** iff that record neither runs nor is
  `activating` (desired disabled, `failed`, `removed` or `revoked`; `stops`, `:67`), or, with no installation ever
  active, every installation's latest record is `removed` (`Fold::stop_set`). Any `0x8032` record decides for its
  instance; only an instance with no record ever falls back to node.toml's interim `[providers] hosted`
  (`Fold::run_set`). A `0x8032` frame that does not decode refuses the whole fold (A1): nothing new starts and the
  agent's stop path stops nothing. So a revoked installation never starts at boot (#1909 4259febd2). Producers:
  the agent's `ProviderSet` (`mgmt/providers.rs`, `HOSTED` = CP-023 and CP-020) supervises the run set and queues the
  Stops of the stop set, each bound to the deciding record's seq; at agent start `unit_requests::route`
  (`mgmt/unit_requests.rs:226-290`) keeps node.toml's Start or Stop only for rows the journal never recorded, drops
  journal-decided rows the `ProviderSet` owns, and gives every other journal-decided row of the table (today
  `authn-reference`) one request bound to its deciding record's seq: `Start` when it runs, else `Stop`. A read-only
  journal or an undecodable `0x8032` frame sends only node.toml's Stops (`:345-353`).
- **The core updater** (`core_update.rs`). After consuming the queue, it refuses an `upgrade_id` the updater journal
  already holds a step for (one run per upgrade, the stand-in for the done ring) and binds `manifest` to `artifact` by
  digest. It reads the `.deb` once from the staged tree, checks it (§3.16) and records `accepted`. It writes exactly
  the checked bytes to a fresh 0600 file in `/var/lib/nv-stx/core-updater/install/` (root:root 0700) and records
  `installing`. It runs `/usr/bin/dpkg --install` (no `--force-*`, fixed environment) and removes the file whatever
  the result, then records `installed` and `restart_requested` and runs `systemctl restart nv-stx-agent.service`.
  Every refusal before `dpkg` leaves the installed core untouched and is recorded `failed` with its `DEP_*` code.
- **Owed.** The core updater's results file and done ring. Of §3.18's step "re-verify digest + epoch" (and so of
  §3.18.3's `accepted` row), only the digest half is built: the re-check that `journal_seq` names a `0x8041` record authorizing this install at the expected
  epoch (a read-only root reader through `nv_stx_journal` recover) is owed.

```rust
// crates/nv-stx-config/src/helper.rs (sketch; serialised to schemas/config/helper-request.v1.schema.json)
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequest {
    pub schema: SchemaTag,                 // "nv-stx.helper-request.v1"
    pub request_id: OperationId,           // equals the management operation ID where one exists
    pub node_id: NodeId,                   // SEAM-02
    pub journal_seq: u64,                  // agent journal record that authorized this action
    pub expected_development_epoch: DevelopmentEpoch,   // OD-DEP-12: one name everywhere
    pub action: HelperAction,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperAction {
    /// Control only units listed in an installed, verified release manifest; name must match `nv-stx-[a-z0-9@-]+\.(service|socket)`.
    /// `instance_token`: on start/restart of a role unit, the per-launch supervisor-channel token (§3.7) placed in that
    /// launch's unit environment through a runtime drop-in only root can write; absent for every other unit.
    UnitControl { unit: UnitName, op: UnitOp, expected_release: ArtifactDigest, instance_token: Option<InstanceToken> },
    /// Copy a verified staged tree into /var/lib/nv-stx/releases/<digest>/ as root:root read-only, re-hashing every file.
    InstallRelease { artifact: ArtifactDigest, staged_dir: StagedDirId },
    /// Atomic symlink switch of roles/<role>/active or installations/<id>/active (rename of a prepared link).
    ActivateGeneration { target: ActivationTarget, artifact: ArtifactDigest, generation: u64 },
    /// Install unit text whose digest is listed in the release manifest, plus a rendered preset drop-in.
    InstallUnit { unit: UnitName, artifact: ArtifactDigest, dropin: Option<PresetDropIn> },
    /// SEAM-04 pool provisioning: only with an explicit provisioning policy and verified device identity (MVP §5 L367).
    /// `ownership`: one `OwnershipClaim` per resource the agent's SEAM-26 `OwnershipGuard::check` passed for `Provision`:
    /// the `WritableDisk` and, where the registry records one, its `StorageController` (SEAM-26 §3.8).
    ProvisionPool { policy: ProvisioningPolicyRef, device: DeviceIdentity, mkfs: MkfsProfileId, ownership: Vec<OwnershipClaim> },
    /// Mounts by fs UUID at /srv/nv-stx/pools/<pool_id>/ only; `ownership` as above, checked for `Use`.
    MountPool { fs_uuid: FsUuid, pool_id: PoolId, ownership: Vec<OwnershipClaim> },
    UnmountPool { pool_id: PoolId },
    /// Development only; refused unless expected_development_epoch is a current development epoch.
    ResetDevWorkspace { workspace: WorkspaceId },
    /// `launch_debugger`: retired by operator ruling q78 (9 November 2026); refused with `ERR_UNSUPPORTED`; never reused (`RETIRED_VERBS`).
    RemoveRelease { artifact: ArtifactDigest }, // refused while any process maps it (§3.17)
    /// Plugin release withdraw (§3.17; ruling of 20 November 2026): bound to the `removed` plugin `0x8032` record of the
    /// last live installation of `artifact`; writes the marker `releases-withdrawn/<hex>` beside `releases/`, never
    /// inside it (`nv_stx_config::helper`, `HelperAction::WithdrawRelease`).
    WithdrawRelease { artifact: ArtifactDigest },
    /// [PROPOSED] (as built, #3953; CP-001 / S4.23 T2 (b) P1; `crates/nv-stx-config/src/helper.rs:376-391`): write one
    /// storage webhook file, bound to the §3.20 `0x0045` `WebhookFileDelivery` record at `journal_seq`, whose name, kind
    /// and SHA-256 must equal these. No path and no content in the request: the helper reads the agent's staged copy
    /// `/var/lib/nv-stx/agent/webhook-staged/<sha256 hex>` and writes `<name>.key` or `<name>-ca.pem` (below).
    InstallWebhookFile { service: "storage", name: String, kind: WebhookFileKind, sha256: [u8; 32] },
}

/// SEAM-26 §3.8 ownership claim: meaning SEAM-26, Rust declaration and JSON schema this seam. It is built only from L0
/// types, so neither `nv-stx-config` (L1) nor `nv-stx-helper` links `nv-stx-platform` (SEAM-01 §3.3, §3.6).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipClaim {
    pub owner_ref: nv_stx_types::platform::ResourceOwnerRef, // SEAM-02 §3.7a (SEAM-01 OD-WS-20 (b), SEAM-26 OD-NVP-19 (b))
    pub registry_generation: u64,  // agent registry generation at the check (SEAM-26 §3.6); copied to result and audit, never compared
}

pub enum UnitOp {
    Start, Stop, Restart,
    Reload,          // `systemctl reload`: the unit's graceful ExecReload= (HAProxy frontend, SEAM-12 §3.10.4); refused for a unit without ExecReload=
    ReloadDropins,   // `systemctl daemon-reload` after a drop-in change
}
```

`OwnershipClaim` is declared by this seam in `crates/nv-stx-config/src/helper.rs`
(`nv_stx_config::helper::OwnershipClaim`). `schemas/config/helper-request.v1.schema.json` serialises it as the
`ownership` array (1-2 items, each `{owner_ref, registry_generation}`, unknown fields rejected). SEAM-26 §3.8 owns
what it means. It uses only `ResourceOwnerRef` from L0 `nv-stx-types` (SEAM-02 §3.7a; SEAM-01 OD-WS-20 (b); SEAM-26
OD-NVP-19 (b)), so neither `nv-stx-config` nor `nv-stx-helper` gains an edge to `nv-stx-platform`. SEAM-26's
`OwnershipProof` (L2) stays inside the agent and never crosses to the helper [PROPOSED].

| Helper rule | Tag |
|---|---|
| No shell, no `system()`, no arbitrary path or argument; every value is typed and range-checked | [PROPOSED] |
| Never formats or reclaims an occupied device without an explicit remotely supplied provisioning policy; never erases an existing filesystem silently | [ARCH] (MVP §5 L367; ADMIN §9.3 L296) |
| Never flashes firmware/BFB, changes NIC/eSwitch/OVS state, routes, firewall or clock | [ARCH] (MVP §3 L189; NVI §2 NVI-11 L85; NVI §2 NVI-08 L67) |
| Refuses `UnitControl` on units outside the nv-stx set | [PROPOSED]; never kill unrelated processes [ARCH] (PDE §5 L113) |
| `install_webhook_file` (#3953, as built; `services/nv-stx-agent/src/bin/nv-stx-helper/webhook_install.rs:1-25`): after the epoch check, `service` must be `storage` and its account the one `core_layout::role_account(nv-stx-storage.service)` names (never uid or gid 0); the helper re-reads the host journal itself, and the frame at `journal_seq` must be a `0x0045` record of exactly this name, kind and SHA-256, else refused with nothing written; the staged copy is opened beneath each directory's descriptor with `O_NOFOLLOW` (each directory the agent's, not group- or other-writable), read to at most the kind's bound, and must match the record's SHA-256 and length; `var/lib/nv-stx/services/storage/webhook/` is opened the same way, or created 0700 for the storage account when absent (the storage release's tmpfiles line `d /var/lib/nv-stx/services/storage/webhook 0700 nvstx-storage nvstx-storage -`, `packaging/storage/tmpfiles.d/nv-stx-storage.conf:15`); a target that is a symlink or not a regular file is refused, one that already holds exactly these bytes, 0600, the storage account's, is success with nothing written (idempotent); otherwise `.tmp-<file>` is created `O_CREAT\|O_EXCL\|O_NOFOLLOW`, owned by the storage account, 0600, written, `fsync`ed, renamed over the target and the directory `fsync`ed. Logs and the result carry the name, kind, SHA-256 and length only | [PROPOSED] (operator and XO ruling: webhook CA and key delivery is a product route; XO grant of `0x0045`, 23 November 2026) |
| `launch_debugger`: retired by operator ruling q78 (9 November 2026); refused with `ERR_UNSUPPORTED` (exit 78, before anything is read or run), never the generic `DEP_HELPER_REFUSED` shape refusal; never reused (`RETIRED_VERBS`) | operator ruling q78 (9 November 2026) |
| Refuses any action whose `expected_development_epoch` differs from the persisted epoch | [ARCH] mode change invalidates stale work (DIST §2.1 L55); check [PROPOSED] |
| `ProvisionPool`/`MountPool` refuse a device whose writable ownership is recorded for another engine (for example an SPDK/SNAP service) or another owner in the SEAM-26 ownership registry, and never mount a boot/cache drive that was not explicitly enrolled | [ARCH] one owner per writable disk/controller (MVP §3 L212; NVI §2 NVI-09 L73); no implicit cache/boot drive enrollment (MVP §3 L82; MVP §18 L1316) |
| `ProvisionPool`/`MountPool` are refused (`DEP_HELPER_REFUSED`) with cause `NVP_NOT_DELEGATED` in any of these cases: `ownership` is empty; no entry's `owner_ref.resource` names the target `WritableDisk` (the device named by `device` for `ProvisionPool`, the device holding `fs_uuid` for `MountPool`) or, where the registry records one, its `StorageController`; the latest `ResourceOwnership` record (`0x80A0`) for an entry's resource in the host journal up to and including `journal_seq` is missing or not `Assigned`, or does not hold the entry's delegation as `Active`; or the entry's `owner_ref.owner` differs from that record. They are refused with cause `NVP_OWNERSHIP_STALE` when the entry's `owner_ref.generation` or delegation version differs from that record. `registry_generation` is copied into the result and audit and is never compared. The helper reads the journal read-only and never writes it | [ARCH] explicit, versioned delegation (NVI §4 L142); claim field and match rule [PROPOSED] (SEAM-26 §3.8, INV-NVP-02, CT-NVP-08) |
| Never edits `authorized_keys`, sudoers or other OS access policy unless OD-DEP-22 qualifies a typed verb | [PROPOSED] (OD-DEP-22) |
| `MkfsProfileId` values come from a fixed list owned by SEAM-04; none enables a lower-layer content-deduplication or clone mechanism that could create cross-namespace shared customer extents | [ARCH] (MVP §5 L375); list ownership [PROPOSED] (SEAM-04 OD-PF-06) |
| fs-UUID source, a pointer to SEAM-04 OD-PF-22 (recorded in SEAM-04 0.6): discovery in nv-stx-storage reads the filesystem UUID from udev (`ID_FS_UUID`) and never opens a raw block device. The authoritative superblock read stays inside the helper's `ProvisionPool`, adoption and `MountPool` verbs, which run as root and check fs UUID plus device identity against the provisioning policy (SEAM-04 INV-PF-22) before acting. No new helper verb | [PROPOSED] (pointer to SEAM-04 OD-PF-22; recommended default (c) there) |
| `pool-readahead` (q121, XO GO of 13 November 2026; the piece of pool start that `MountPool` folds in when it is built): an argv verb, `nv-stx-helper pool-readahead`, with no argument, run as root by the storage unit's `ExecStartPre=-+` (§3.5 sketch) before each start. It reads only `/var/lib/nv-stx/services/storage/current.json`, and only if the §3.9 layout proves it written by root or `nvstx-agent` alone (XO ruling (a), 13 November 2026; the agent already drives the helper queue): the directory owned by one of them and not other-writable; `current.json` a regular file or exactly one link to a sibling `effective-<digits>.json`; that file regular, owned by one of them, writable by no group and no other, opened with no symlink in any component; `nvstx-agent`'s uid read from a root-owned `/etc/passwd` (else only root is trusted). Anything else refuses the whole run and changes nothing. For each `pools` entry that is exactly a mount point (the opened directory's mount ID names a mountinfo entry with that mount point) on a whole disk, it sets that disk's `queue/read_ahead_kb` to 4096 on x86_64 and reads it back, logging the value before and after; on other architectures it logs the value unchanged (arm64 uses storage's `data_read_advice`). It refuses a partition, a stacked device, a `devices/virtual` device other than a native-multipath NVMe namespace, any disk behind an OS mount (`/`, `/boot`, `/boot/efi`, `/var`, `/var/lib/nv-stx`) and a symlinked path; an OS mount whose disk it cannot resolve refuses the run (fail closed, as SEAM-04 §3.2's discovery). The helper links no provider (SEAM-01 §3.6), so these are its own copies of CP-014's rules. Exit 0, 70 (a step failed or a write did not take) or 78 (refused); the `-` keeps either from blocking the storage start | [PROPOSED] (q121 rwx3 evidence, `evidence/runs/rwx3-get-readahead-ab-20261113/`) |

### 3.7 Supervisor channel (agent ⇄ role services)

The agent drives drain, configuration apply and readiness of every role over a local channel; this is the
"local supervisor channel" assumed by SEAM-08 OD-RPC-13 [PROPOSED]. Roles do not expose their own
management listeners; the public surface stays on the agent's router [PROPOSED] (SEAM-17 owns the routes).

This is SEAM-17's service control channel (SCC, SEAM-17 §3.21.1) and SEAM-12 listener `svc.supervisor`
(0x0005). SEAM-17 owns the complete message set and its versioning (`schemas/rpc/mgmt/v1/service-control.proto`,
generated types in `nv-stx-mgmt-api`); this seam owns the socket path, the direction (role binds, agent connects;
SEAM-12 OD-NET-21 (1a)), the peer check and the packetization [PROPOSED].

| Property | Value |
|---|---|
| Socket | `/run/nv-stx/supervisor/<role>/supervisor.sock`, `AF_UNIX` `SOCK_SEQPACKET`; the role binds, the agent connects; directory `<role account>:nvstx-agent 0750` created by the role release's `tmpfiles.d` fragment; socket owner role account, group `nvstx-agent`, mode 0660. Kept apart from `/run/nv-stx/<role>/` so the agent never gains traversal of data-path sockets (SEAM-08/09) |
| Peer check | `SO_PEERCRED` uid must equal `nvstx-agent` (role side) or the role account (agent side), plus the per-launch `instance_token` placed in the unit environment (SEAM-17 §3.21.1): the agent generates a fresh token for every start/restart and passes it with the helper's `UnitControl` (§3.6); after the agent's `Hello`, the role returns that token in `HelloAck`, and the agent manages the role only when it matches, so a stale or foreign process with the right uid is never managed as the current launch |
| Messages and versioning | SEAM-17 §3.21.1 (`schemas/rpc/mgmt/v1/service-control.proto`); the major of `Hello.protocol` must match (§5) |
| Packetization | (this seam) exactly one protobuf message per `SOCK_SEQPACKET` packet, ≤ 64 KiB, with no `nvrpc/1` frame or header (SEAM-17 §3.21.1, OD-MGT-02) |
| Library | `nv-stx-runtime::supervisor` implements both ends; it has no `nv-stx-rpc` dependency, so `nv-stx-agent` links no `nv-stx-rpc` (SEAM-01 §3.3 `[artifacts]`, §3.6; SEAM-17 OD-MGT-02) |

Messages this seam's procedures depend on (names and fields are SEAM-17 §3.21.1's): `Hello`/`HelloAck` (role start
and launch proof, §3.11-§3.12), `Readiness` (readiness, drain and development preconditions, with `lease_count`,
`outstanding_registered_buffers` and `in_flight_work`), `ApplyConfig`/`ConfigApplied` (§3.17 step 5),
`Drain` (`kind`; `stage` `StopAdmissions` or `Full`)/`Resume`/`DrainProgress` (`state` `Draining` or `Drained`,
`dma_fenced`, `unresolved`; `Drained` only with `dma_fenced = true` and nothing `unresolved`) (§3.13, §3.19),
`PrepareStop`/`StopReady` (`dma_fenced`, `unresolved`, never empty-claimed; §3.13), `FenceEpoch`
(`development_epoch`: reject work bound to older epochs; §3.21 disable sequence), `StatusQuery`/`FootprintReport`
(on-request per-role resource sample for §3.23). The management additions `CapabilityReport`,
`StorageDiscoveryReport`, `DiagnosticsQuery`/`DiagnosticsResult`, `KmsAdmin`/`KmsAdminResult`,
`ProductDispatch`/`ProductDispatchResult` and `DevControl` are SEAM-17's. `ProductDispatch`/`ProductDispatchResult`
carry product dispatch to CP-018/CP-019 in nv-stx-storage and CP-021 in nv-stx-lb, split into parts that each fit one
packet (SEAM-17 §3.2.1), and SEAM-26 §3.6 adds `OwnershipView`, `OwnershipRelease`, `AdviceSetUpdate`,
`ClockQualityBatch`, `ProposalRevalidate`, `ProposalExecute` and `ProposalOutcome` to the same schema through
SEAM-17's change protocol (listed in SEAM-17 §3.21.1).

Rules: a role sends `Readiness` only on change (event-driven, no polling) [ARCH] event-driven waits
(MVP §3 L187); `StopReady`, and `DrainProgress` with `state = Drained`, are sent only after capabilities are
revoked and DMA is drained or fenced [ARCH] (MVP §12 L860); if the `PrepareStop` deadline or the drain bound passes
first, the role reports `unresolved` (in `StopReady`, or in `DrainProgress` with `state = Draining`) and stays alive
unless systemd kills it [PROPOSED].

### 3.8 cgroups and resource presets

Resource admission covers the sum of every colocated role and dependency, including development KMS when
selected, with reserved CPU/memory, bounded caches, registered/local buffers, accelerator queues, disk I/O,
NIC bandwidth and telemetry subscribers [ARCH] (MVP §3 L234). A preset is the machine-readable form of that
budget. M0 measures and publishes the presets [ARCH] (MVP §21 L1566); every number in a preset is
`status = proposed` until measured [ARCH] (MVP §1 L50).

```rust
// crates/nv-stx-config/src/preset.rs (sketch; schemas/config/resource-preset.v1.schema.json)
pub struct ResourcePreset {
    pub id: PresetId,                       // "dev-combined-bf3-b3220@1": name@revision
    pub schema: SchemaTag,                  // "nv-stx.resource-preset.v1"
    pub profile: DeploymentProfile,         // §3.3 profile id
    pub card: CardMatch,                    // part/PSID patterns, min_cores, min_ram_bytes, os, bsp, kernel
    pub bom: PlatformBomRef,                // §3.27 bill of materials the preset was measured on (digest)
    pub platform_baseline: PlatformBaseline,// measured non-nv-stx usage kept untouched (MVP §3 L214)
    pub slices: Vec<SliceBudget>,
    pub reserves: Reserves,
    pub status: PresetStatus,               // Proposed | Measured { evidence } | Qualified { evidence }
}

pub struct SliceBudget {
    pub slice: SliceName,                   // nvstx-core.slice, nvstx-data.slice, ...
    pub units: Vec<UnitBudget>,             // per-unit limits rendered as drop-ins
}

pub struct UnitBudget {
    pub unit: UnitName,
    pub allowed_cpus: Option<CpuSet>,       // AllowedCPUs; follows actual device topology (MVP §18 L1230)
    pub cpu_weight: u16,                    // 1..=10000
    pub cpu_quota_milli: Option<u32>,       // CPUQuota in thousandths of one core
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub memlock_bytes: u64,                 // LimitMEMLOCK: registered/pinned memory ceiling
    pub hugepages_2m: u32,                  // 0 unless the profile qualifies hugepages
    pub tasks_max: u32,
    pub nofile_max: u32,
    pub io_weight: u16,
    pub disk_budget_bytes: Option<u64>,     // state/spool/data directory budget (accounted, not a filesystem quota)
    pub worker_pool: Option<WorkerPoolBudget>,
    pub irq_cpus: Option<CpuSet>,           // IRQ placement the role expects; applied only by the NIC owner (SEAM-26)
    pub nic_queues: Option<u16>,            // NIC queue/steering-table entries reserved from the owner's allocation
    pub accelerators: Vec<AcceleratorBudget>, // { kind: crypto|compress|ec|dma|rdma_qp, units, owner_ref }; budgets only,
                                            // no device allocation by DEP (MVP §3 L212; NVI §4 L144)
}

pub struct WorkerPoolBudget {               // nvstx-data-workers.slice and the nvstx-worker@ template drop-in (OD-DEP-06, D-9)
    pub max_workers: u16,
    pub warm_workers: u16,                  // bounded warm pool (MVP §6 L428)
    pub per_worker: WorkerLimits,           // memory_max_bytes, cpu_quota_milli, pids_max, nofile_max, output_bytes, wall_ms
    pub aggregate_memory_max_bytes: u64,
}

pub struct PlatformBaseline {
    pub memory_bytes: u64,                  // measured idle + headroom for OVS, kubelet/DTS, DMS, ...
    pub reserved_cpus: CpuSet,              // cores nv-stx slices never pin to
    pub services: Vec<String>,              // names recorded for the coexistence report (MVP §3 L214)
}

pub struct Reserves {
    pub kernel_and_page_cache_bytes: u64,
    pub management_recovery_bytes: u64,     // never consumed by data roles (ADMIN §1.2 L54)
    pub audit_reserve_bytes: u64,           // (MVP §16 L1195)
}
```

Fit check (`nv-stx-config::preset::check_fit`) [PROPOSED]; any failure rejects the profile with
`DEP_PRESET_UNFIT` rather than consuming another service's reserve [ARCH] (NVI §4 L144; MVP §6 L391). SEAM-26 adds
adapter and activated-vendor budgets to the same sums; a failure caused by adding an NVIDIA adapter or an
activated vendor service is reported as `NVP_INTEGRATION_UNFIT` and any other failure as `DEP_PRESET_UNFIT`
(SEAM-26 §3.10, INV-NVP-09) [PROPOSED]. "Vendor services" below are the services an installed
`SoftwareIntegrationDescriptor` activates for an nv-stx profile (for example SNAP, Firefly or Flow Inspector
containers): neither nv-stx units nor the pre-existing platform baseline; each counts with its descriptor's
`budget.per_instance` (`PlatformResourceVector`, SEAM-26 §3.10-§3.11) [ARCH] separate measured budgets plus an
aggregate card total (NVI §4 L144):

1. `Σ memory_max(nv-stx units, provider units included) + Σ aggregate worker memory + Σ vendor-service
   memory_bytes + platform_baseline.memory + reserves ≤ card RAM`.
2. `Σ memlock_bytes + Σ vendor-service pinned_bytes ≤ card registered-memory ceiling`; each unit's
   `memlock_bytes` = its registered pool ceiling + its locked secret arena (SEAM-15 §8: storage 64 MiB, lb 4 MiB)
   and is `≥` the registered pool it declares (SEAM-09/SEAM-10 budgets); the registered ceilings of nv-stx-lb and
   nv-stx-storage together stay within the SEAM-09 §8 hard cap (512 MiB in the starting profile; SEAM-21 §8);
   `memlock_bytes` never exceeds the OS limit recorded in the BOM. The declared registered pool itself satisfies
   `registered memory budget ≥ concurrent windows × bytes per window + transformation scratch + repair reserve`
   [ARCH] (MVP §18 L1221).
3. `allowed_cpus` of nv-stx units never intersect `platform_baseline.reserved_cpus`; completion-worker cores
   for lb/storage do not overlap metadata, compression, administration and repair cores where the preset
   declares separation [ARCH] (MVP §18 L1230); `Σ cpu` of nv-stx units and vendor services fits the cores outside
   the platform reservation, and `Σ nic_queues` of nv-stx units and vendor services stays within the NIC owner's
   allocation (SEAM-26). The `allowed_cpus` of `nv-stx-lb` and `nv-stx-storage` may overlap each other: MVP §18
   L1230 puts network and storage completion workers on the same side, and this rule separates them only from
   metadata, compression, administration and repair cores. `Σ cpu` still counts each unit's own `cpu_quota_milli`,
   never the size of its set [PROPOSED] (lane nv-stx, SEAM-19 owner, 9 November 2026).
4. `hugepages_2m > 0` only in a profile whose evidence qualifies hugepages; the empty core always has 0
   [ARCH] (MVP §3 L189); `Σ hugepages_2m` of nv-stx units and vendor services ≤ the hugepages the BOM records.
5. The management/recovery reserve and audit reserve stay outside every data-role budget [ARCH]
   (MVP §18 L1237; ADMIN §1.2 L54).
6. A local limit change through the node API cannot allocate cluster capacity or cut below the minimum
   needed for secure login, durable state and recovery [ARCH] (ADMIN §1.2 L54).
7. The combined-development fit includes the OS, native adapters, selected encryption/compression/deduplication
   providers, disk buffers, audit reserve, reliable 1 Hz service, local 30 Hz publisher, required product
   plugins, isolated workers, on-demand development instrumentation, bounded job queues and enabled
   representative bundled packages; a fit measured on an empty plugin host is not evidence for the profile
   [ARCH] (MVP §3 L230; CPD §6 L277).
8. A fit failure is an actionable failed prerequisite naming the missing capacity or hardware; it never selects
   a simulated, off-card or host-resident runtime and never moves metadata off the DPU [ARCH] (PDE §2 L25;
   MKT §11 L513; MVP §6 L391).

[PROPOSED] (#2103 97d9ab739, S1.4 WP-D0-04 pieces 1-2, lane nv-stx3; SEAM-19 owner rulings, 13 November 2026) **As
built.**
- **The record.** `nv_stx_config::preset::ResourcePreset` reads a preset strictly against
  `schemas/config/resource-preset.v1.schema.json`. Every object is closed. There is no duplicate key, no `null`, and
  every integer is at most 2^53-1.
- **How it differs from the sketch above.**
  - The budget block (`card`, `platform_baseline`, `reserves`, `slices`) is present whole or absent.
  - `card` holds card totals: `cpus`, `ram_bytes`, `registered_memory_ceiling_bytes`, `os_memlock_limit_bytes`,
    `hugepages_2m`, `nic_queues`. It is not a card-match pattern.
  - A unit may carry `registered` (`pool_bytes`, `secret_arena_bytes`, `concurrent_windows`, `bytes_per_window`,
    `transform_scratch_bytes`, `repair_reserve_bytes`) and `worker_pool`, which sits on the storage unit.
  - A unit budget may be slice-level: it sits in its own slice.
  - Top-level `cpu_separation` (rule 3) and `evidence`, which is present exactly when `status` is not `proposed`.
- **The fit check.** `check_fit` is pure and evaluates rules 1-7, reporting every failure (rule 8) as
  `DEP_PRESET_UNFIT`.
  - **Unbudgeted presets.** A preset without the budget block is `Unbudgeted`: not evaluated and never a pass. Only
    the `empty-core` profile may be unbudgeted; any other profile without a budget fails rule 7.
  - **Separation.** `cpu_separation` needs the completion and metadata units pinned to CPU sets.
  - **Floors [PROPOSED].** With a data role, both reserves are above 0 (rule 5). The agent's `memory_max_bytes` is at
    least 128 MiB (the §3.23 idle target) and its `tasks_max` at least 64, the shipped unit's value (rule 6;
    `AGENT_MEMORY_FLOOR_BYTES`, `AGENT_TASKS_FLOOR`).
  - **Registered cap.** The nv-stx-lb plus nv-stx-storage registered cap is the code constant
    `REGISTERED_HARD_CAP_BYTES` = 512 MiB, copied from SEAM-09 §8. The owner's view is that it belongs in a preset
    field; that needs the SEAM-09 owner.
  - **Memlock source.** Rule 2 checks each unit's `memlock_bytes` against the preset's
    `card.os_memlock_limit_bytes`, which records the BOM's value. The fsp01 r3 BOM's `memlock_login_shell_kib`
    (4,094,592 KiB) is the login shell's `RLIMIT_MEMLOCK`, a proxy, unmeasured for units.
  - **Not yet summed.** SEAM-26 vendor-service budgets (`NVP_INTEGRATION_UNFIT`) and worker-pool CPU.
- **At the agent (§3.12).** The agent's preflight runs the check against the node's MemTotal and online CPUs. An
  unfit preset stops the start before READY with exit 78 and `DEP_PRESET_UNFIT` (`lifecycle/preset.rs`). Exit 78 is
  INTERIM: the target refuses the roles with `DEP_PRESET_UNFIT` while management stays up, except that an unfit agent
  or management budget (rules 5 and 6) stays exit 78.

Provider unit budgets [PROPOSED]: the `UnitBudget` of a `nv-stx-provider@<instance>` unit is rendered from its
descriptor's `budget.per_instance` for an NVIDIA adapter (SEAM-26 §3.11, OD-NVP-18) and from the manifest
`resources` (§3.14) for every other provider; it counts in the fit check like any other unit and outside the core
budget [ARCH] (NVI §4 L144; CPD §4 L183).

Render outputs [PROPOSED]: for each admitted unit the agent renders (1) its `50-nv-stx-preset.conf` drop-in (§3.5)
and (2) the process's `ResourceEnvelope` (type owned by SEAM-21 §3.12, §3.17.5; values from the admitted preset:
cgroup memory, CPU, `LimitMEMLOCK`, queue counts and the `WorkerPoolBudget` values), delivered to the role inside
its effective configuration generation (§3.10). SEAM-21 uses the envelope as its pool capacities and never raises
it [ARCH] (MVP §3 L204); the split of static fit (DEP) and runtime admission (ADM) is SEAM-21 OD-ADM-18 (a).

Preset status rules: `Measured` and `Qualified` presets reference their evidence through the qualification
manifests of SEAM-17 (`S/qualification-manifests`); user-submitted results cannot self-admit an unsupported card
or profile, and a missing test result is never presented as passed [ARCH] (ADMIN §9.3 L306; COV §3 L75).
Minimum/recommended card profiles are published only after the complete selected stack has been exercised
[ARCH] (PDE §8 L157). Supported namespace counts and topology are published per DPU SKU next to throughput
[ARCH] (MVP §18 L1364).

Starting preset for the single fsp01 card, BF3 B3220 (16 × Cortex-A78AE, 32 GB, memlock ≈ 4 GB, no
hugepages, baseline ≈ 2.0 GB used at idle; brief §6). **These are starting values to measure in M0, not
commitments** [PROPOSED]:

| Unit / reserve | CPUs | MemoryMax | memlock | Notes |
|---|---|---|---|---|
| Platform baseline (OVS, kubelet + DTS pod, DMS, XLIO/VMA, OS) | 0-1 reserved for nv-stx placement; platform keeps its own placement | 4 GiB (≈2.0 GB measured + headroom) | – | Never disabled or capped by nv-stx [ARCH] (MVP §3 L214) |
| `nv-stx-agent` (+ helper oneshots) | any, `CPUWeight=20` | 256 MiB (idle target 128 MiB cgroup) | 0 | §3.23 |
| `nv-stx-tikv` | 2-5 | 6 GiB (block cache 2 GiB) | 0 | SEAM-03 §8 starting preset (4 cores) |
| `nv-stx-pd` | 6 | 1 GiB | 0 | SEAM-03 §8 (1 core) |
| `nv-stx-storage` (incl. CP-019 broker 1 GiB) | 7-10 | 4 GiB | 320 MiB | registered ceiling 256 MiB (transform scratch 128 MiB + repair reserve 64 MiB + relay share 64 MiB, SEAM-09 §8) + secret arena 64 MiB (SEAM-15 §8) |
| `nv-stx-lb` | 11-12 | 2 GiB | 196 MiB | registered ceiling 192 MiB (relay windows 128 MiB + margin, SEAM-09 §8) + secret arena 4 MiB (SEAM-15 §8); network completion cores kept apart from worker/metadata cores (MVP §18 L1230). lb + storage registered ceilings 448 MiB ≤ the 512 MiB hard cap, steady target ≤ 320 MiB (SEAM-09 §8; SEAM-21 §8) |
| Plugin/preview worker pool (`nvstx-data-workers.slice`; aggregate on the slice, per-worker on the `nvstx-worker@` template drop-in, D-9) | 13-14 shared | 2 GiB aggregate, 256 MiB per worker, max 8 | 0 (64 MiB only for qualified native workers; the template's `LimitMEMLOCK=0`, SEAM-16 §12.2 R-15, leaves that exception to be placed with SEAM-16) | lazy, warm ≤ 2 |
| `nv-stx-provider@cp-020` (publisher + 1 Hz baseline) | 15 | 256 MiB | 0 | resource-bounded companion [ARCH] (MVP §16 L1141) |
| `nv-stx-provider@cp-023` | any, low weight | 512 MiB | 0 | |
| `nv-stx-kms` (only `dev-combined-kms`) | 15 | 512 MiB | 64 MiB | locked non-dumpable key memory (MVP §10 L643) |
| `nvstx-dev.slice` (dumps, instrumentation) | any | 2 GiB | 0 | separately disclosed development envelope [ARCH] (PDE §8 L171; DIST §2.1 L63) |
| Kernel, page cache, XFS buffers, reserve | – | remainder of the RAM the OS reports (≈ 7-9 GiB; the usable total is recorded in the M0 BOM, §3.27) | – | |

TiKV upstream guidance warns below 8 cores or 32 GiB for production [ARCH] (CHECK L228); the dev preset
is explicitly a development profile and its fit is evidence only for that profile [ARCH] (MVP §3 L230).

### 3.9 On-card filesystem layout

[ARCH] The built-in host uses ordinary OS state storage, never the customer XFS/TiKV stack (MVP §1 L14;
ADMIN §1.1 L36; CPD §1 L45). Paths are configuration references, not identities (MVP §5 L357). Layout
[PROPOSED]:

```text
/usr/lib/nv-stx/core/                          core-only package payload (dpkg-owned; root:root 0755, files 0555/0444)
  bin/nv-stx-agent  bin/nv-stx-helper  bin/nv-stxctl
  share/sbom/<bin>.cdx.json  share/build-records/<bin>.v1.json  (one per binary, from `cargo xtask dist`)
  share/supervision-profile.json  share/node.toml.example
                                               (no release manifest or DSSE here: they name the .deb's digest, §3.16)
  share/presets/<name>@<revision>.json         root:root 0444: a `ResourcePreset` (§3.8) the agent's preflight reads
                                               (`schema`, `id`, `bom` in this version; 0.29)
  share/bom/<bom_digest>.json                  root:root 0444: the `nv-stx.platform-bom.v1` record a preset's `bom`
                                               names, file name = its `bom_digest` (64 lowercase hex, §3.27; 0.29).
                                               Both are dpkg-owned and under no `/etc` path; no config layer names or
                                               overrides them (a layer key for them is an unknown key, INV-DEP-41)
/usr/bin/nv-stxctl -> /usr/lib/nv-stx/core/bin/nv-stxctl
/usr/lib/systemd/system/                       nv-stx-agent.service, nv-stx-helper.{path,service},
                                               nv-stx-updater.{path,service}, nvstx*.slice
/usr/lib/systemd/system-preset/90-nv-stx.preset  `disable nv-stx-*` only (INV-DEP-01; 0.24)
/usr/lib/nv-stx/core/share/{sysusers.d,tmpfiles.d}/nv-stx.conf  core fragments, applied by `prepare` at first enable,
                                               never scanned at boot (INV-DEP-01; 0.24)
/usr/local/lib/systemd/system/                 role/provider/third-party units + <unit>.d/50-nv-stx-preset.conf (helper-written)
/etc/nv-stx/node.toml                          node bootstrap configuration (root:nvstx-agent 0640)
/etc/nv-stx/trust/                             operator-provisioned bootstrap trust anchors (root 0644)
/var/lib/nv-stx/                               root:root 0755
  agent/                                       nvstx-agent 0700
    journal/                                   host installation journal (§3.20)
    audit/                                     bounded local audit segments (format SEAM-18, framing §3.20)
    log/                                       bounded operational log ring (format SEAM-18)
    identity/                                  node identity and management key material (format SEAM-13), 0700
    recovery/                                  independently provisioned recovery identity/policy (SEAM-17/13)
  core/                                        root 0700: verified core artifacts kept until commit (the updater step
                                               journal moved to core-updater/ in 0.27);
                                               <artifact-digest>/manifest.json and release.dsse.json of each verified
                                               core release (the release manifest and its signature, §3.16; 0.24)
  core-updater/                                root:nvstx-agent 0750 (0.27): updater.journal, root:nvstx-agent 0640, the
                                               core updater's step journal (§3.18.3), written only by the root updater
    install/                                   root:root 0700 (#1323): the checked core `.deb` bytes `dpkg` reads, one
                                               fresh 0600 file per run, removed after `dpkg` whatever the result (§3.6)
  packages/                                    nvstx-agent 0750
    uploads/<upload-id>/                       resumable upload staging (separate bounded budget)
    staged/<artifact-digest>/                  verified, inert, unpacked trees awaiting installation
  releases/<artifact-digest>/                  root:root 0755, files 0444/0555: installed immutable release trees
  roles/<role>/active -> ../../releases/<d>    root-owned symlink; roles/<role>/generation (text, u64)
  installations/<installation-id>/active -> ../../releases/<d>   providers, plugins, third-party runtimes
  services/<role>/                             nvstx-agent:nvstx-<role> 0750: effective-<gen>.json (0440), current.json -> effective-<gen>.json
  storage/                                     nvstx-storage 0700: worker scratch roots, quarantine bookkeeping (not authoritative)
  spool/                                       root:root 0755
    lb/                                        unused (0.46): reserved for the nv-stx-lb S1 spool until OD-DEP-36 places it; nothing creates,
                                               writes or reads it. The storage spool moved to the data NVMe (`nv-stx-spool/` below; 0.46)
  producers/                                   root:root 0755
    <account>/                                 <producer process account> 0700 (its release tmpfiles.d): `boot-seq` (text u32), the SEAM-18
                                               §3.18 producer epoch counter of that process (OD-TEL-11); never authority, loss = recorded reset
  tikv/  pd/                                   nvstx-tikv 0700 (production: on a DPU-accessible NVMe metadata device; a development card keeps
                                               no TiKV/PD state on its boot SSD: fsp01 puts it on the 1 TB NVMe beside the pool root, D24, §3.26)
  kms/                                         nvstx-kms 0700 (kms-card: independent filesystem; never beside the unseal secret)
    state/                                     0700 (#1479; the same tree under `dev/kms/` in development): `kms-state.redb`, the SEAM-22
                                               §3.12 state store, created only by a genesis (`Store::genesis`; today `kms-feasibility genesis`),
                                               never by `nv-stx-kms serve`, which refuses an absent or empty store (`KMS_STATE_CORRUPT`, exit 78)
    unseal/                                    0700: `manifest.v1`, the SEAM-22 §3.14 unseal manifest (non-secret; never holds a share)
  keys/                                        root:root 0755: role key stores (SEAM-13 §3.12 "role key store under the role's uid, mode 0600")
    lb/                                        nvstx-lb 0700, files 0600: lb service keys and namespace endpoint keys
    storage/                                   nvstx-storage 0700, files 0600: storage service keys incl. the CP-019 `meta` key
    kms/                                       nvstx-kms 0700, files 0600: KMS service identity keys (KMS key state stays in kms/)
    tikv/                                      nvstx-tikv 0700, files 0600: TiKV and PD keys, in the form the pinned build accepts (SEAM-13 §3.12, OD-ID-16)
    frontend/                                  nvstx-frontend 0700, files 0600: HAProxy readiness client key (frontend-card only)
  verifier/                                    root:root 0755 (cards running nv-stx-verifier; SEAM-13 §3.17)
    journal/                                   nvstx-verifier 0700: replicated verifier journal
    signer/                                    nvstx-verifier 0700, files 0600: decision-signing, issuing CA and feed-signing keys
  dev/                                         nvstx-agent 0750, present only in development mode
    workspace/  dumps/  tools/  kms/
/var/cache/nv-stx/code/                        globally admitted immutable code cache only (bounded) [ARCH] (DIST §4 L119);
                                               nvstx-agent 0750 under root:root 0755 /var/cache/nv-stx (0.24)
/srv/nv-stx/pools/<pool-id>/                   data pool mountpoints: root:root 0000 + immutable attribute (SEAM-04 owns content)
  nv-stx-meta/{tikv,pd}/                       development card with one data disk only (fsp01, D24): TiKV/PD data directories on the pool's
                                               filesystem, beside the SEAM-04 pool root `nv-stx/` and never under it; nvstx-tikv 0700
  nv-stx-spool/                                (0.46) nvstx-storage 0700, created by nv-stx-storage after the §3.9 spool rule's pre-write checks
    storage/                                   nvstx-storage 0700, files 0600, created the same way: the SEAM-18 S1 node protected audit spool
                                               (§3.7 there; §3.20 "The node spool") when this pool is the spool pool (§3.9 rule); beside the pool
                                               root `nv-stx/`, never under it; budget 256 MiB per node, ≥ 64 MiB (SEAM-18 §8), from the storage
                                               unit's `disk_budget_bytes`, reserved at open (§3.9 rule)
/srv/nv-stx/meta/<media-id>/                   metadata device mountpoints (same protection)
/run/nv-stx/                                   root 0755 (tmpfs; recreated each boot)
  agent/                                       nvstx-agent 0755 (RuntimeDirectory)
    admin.sock                                 root-only: `POST /local/v1/development/enable|disable`, `/local/v1/core/update` (#1473) and
                                               `/local/v1/trust/reprovision` (#1249) only (SEAM-17 §3.1, §3.10.4, §3.18.2; OD-DEP-13), 0600 (SEAM-12 0x0006)
    mgmt.sock                                  local management API for nv-stxctl, nvstx-agent:nvstx-admin 0660 (SEAM-12 0x0002): node routes, and the
                                               other `/local/v1/*` `LocalOnly` routes (node claim, claim-info, development status, external evidence,
                                               recovery policy) for a uid-0 peer mapped to `node-root` (SEAM-17 §3.10.4)
    recovery.sock                              recovery identity only (SEAM-12 0x0003), nvstx-agent:nvstx-recovery 0660
    supervision-state.json                     actual installed units, active digests, mode/epoch (0644, §3.22)
  helper/{queue,results}/  updater/{queue,results}/    root:nvstx-agent 0770
  storage/{rpc.sock,payload.sock}              dir nvstx-storage:nvstx-lb 0750, sockets 0660 (SEAM-08/09; SEAM-12 0x0021): nv-stx-lb only
  mdbroker/broker.sock                         CP-019 broker in nv-stx-storage for nv-stx-agent and nvstx-cp023 (`InfraCatalog`/`AdminDomain`, metadata
                                               health; E-22): dir nvstx-storage:nvstx-mdadmin 0750 (storage release tmpfiles.d), socket
                                               nvstx-storage:nvstx-mdadmin 0660; present with the storage role and CP-019 (SEAM-12 0x0026, OD-NET-23 (a)).
                                               As built (#1390): a `bed-config-source` storage with a META host creates `mdbroker/` (0750) when
                                               absent and binds with its own effective gid; the product group is owed with the product listener
  workers/<uid>.sock                           per-slot nvwk/1 broker sockets (SOCK_SEQPACKET) of nv-stx-storage, one per running worker (D-9, §3.4
                                               slot map): dir nvstx-storage:nvstx-storage 0711 (storage release tmpfiles.d; traversal only), socket
                                               0666 created and removed by storage, authorized by SO_PEERCRED uid + cgroup, not by mode (SEAM-16
                                               §12.2 R-21); each worker sees only its own socket. SEAM-12 registry row: requested from SEAM-12 [PROPOSED]
  kms/local.sock                               dev-combined-kms only, dir nvstx-kms:nvstx-kmsclient 0750
  supervisor/<role>/supervisor.sock            dir <role account>:nvstx-agent 0750, socket 0660 (§3.7; SEAM-12 0x0005)
  cp020/telemetry.sock  cp020/collector.sock   CP-020 local ingest and collector sockets (SEAM-12 0x0015, 0x00A0); dir nvstx-cp020:nvstx-telemetry 0750, sockets 0660
  providers/<instance>/nvpv.sock               created by nv-stx-provider@<instance>.socket (<instance> = cp-NNN, nvi-NN-<name> or authn-<name>, §3.2);
                                               dir <account>:<host group> 0750 (provider release tmpfiles.d), socket <account>:<host group> 0660,
                                               <account> per the §3.2 rule (nvstx-cp023, nvstx-nvi06dts) (SEAM-16 OD-EXT-27 (a), SEAM-12 0x0062)
  provider-mgmt/<instance>/mgmt.sock           created by nv-stx-provider-mgmt@<instance>.socket only for a provider hosted by nv-stx-lb or nv-stx-storage
                                               whose admitted manifest declares nv-stx.mgmt-handler.v1 (today cp-005, cp-020); dir <account>:nvstx-agent 0750
                                               (rendered by the helper with the socket unit), socket <account>:nvstx-agent 0660; nv-stx-agent only, never the host
                                               (SEAM-16 §3.19.5, OD-EXT-27 (a); SEAM-12 0x0063)
  (no workers/ entry)                          plugin workers use an inherited socketpair on fd 3, no filesystem socket (SEAM-16 §3.12.1; SEAM-12 0x0060)
```

| Rule | Tag |
|---|---|
| A missing mount never causes writes into its empty mountpoint: mountpoint directories are `0000` and immutable, and SEAM-04 verifies fs UUID and descriptor before any write | [ARCH] (MVP §5 L357); mechanism [PROPOSED] |
| TiKV WAL/SST files never live under a pool root; in production they sit on a DPU-accessible NVMe metadata device kept apart from bulk object writes. A development card with one data disk (fsp01) puts them on that disk's filesystem in `nv-stx-meta/`, beside the pool root so segment access from it never reaches them; metadata and bulk writes then share one device, so its metadata performance is development evidence only | [PROPOSED] (consistent with SEAM-04 §3.4 and MVP §5 L359, "shared database files are governed by Section 6, not exposed through namespace segment access"); NVMe metadata isolated from bulk writes [ARCH] (MVP §18 L1232); fsp01 placement: operator decision, 31 October 2026 (D24) |
| On a development card the boot SSD (OS root) carries only the OS and the installed nv-stx software, packages, configuration and host journal (the bounded `/var/lib/nv-stx` node state above) and the colocated development KMS state at `/var/lib/nv-stx/dev/kms`, never TiKV/PD state or a data pool, so the empty host boots and reaches management readiness with no data disk | Operator decisions, 31 October 2026 (D24) and 1 November 2026 (D28 (a)); empty host needs no data disk or TiKV [ARCH] (MVP §20 L1418; ADMIN §1.1 L21) |
| Any directly exposed subtree (worker scratch, broker-served paths) is resolved race-safely (`openat2`-style confined resolution) under filesystem permissions/MAC | [ARCH] (MVP §5 L359) |
| The host journal, audit and logs live only under `/var/lib/nv-stx/agent/`; package staging and cache use separately bounded budgets | [ARCH] (MVP §3 L197; DIST §4 L119) |
| Nothing under `/var/lib/nv-stx/` holds customer objects, namespace catalogues or billing ledgers outside the data pools and TiKV directories | [ARCH] (ADMIN §1.1 L36) |
| `/var/lib/nv-stx/dev/` exists only in development mode and is removed at production re-entry | [ARCH] removal of development artifacts (ADMIN §9.5 L344); path [PROPOSED] |
| The development root store is `/var/lib/nv-stx/agent/dev-identity/` (0700 `nvstx-agent`, files 0600), inside the agent's StateDirectory. It exists only in `Development` or `Disabling`, and a start in any other mode removes it, with one warning, before any request or key read. It is in no export or backup set. It is not under `/var/lib/nv-stx/dev/`: that directory exists only in development mode (row above), while prepare's core tmpfiles run in production with no argument (INV-DEP-66) (#1070, XO ruling (a)) | [PROPOSED] |
| (0.46) The storage S1 spool (`<pool mount>/nv-stx-spool/storage/`) holds only audit events of the SEAM-18 §3.7 S1 path; it is never storage, lock, multipart, plugin or job authority. It lives on a data pool, never on the boot SSD (D24's boot-SSD content list, whose one exception is D28 (a)'s development KMS state). There is no lb spool (OD-DEP-36, decided by D9-4's lb-side audit or M1). **Placement (nv-stx's ruling; revision 2 of 0.46 removes a metadata-device clause that no ruling made):** the spool pool is the pool whose mount equals the storage config's `audit_spool_pool` (§3.10 row: a mount path, exactly one of `pools`); with no key, the only pool when `pools` has exactly one entry; with no key and several pools, the configuration is refused (exit 78). Storage never picks by list order, and the choice is the same across boots. **Pre-write checks before anything is created:** storage runs SEAM-04 §3.4's pre-write checks on that pool first, as written there (`statfs` type XFS, the mount ID, the fs UUID, `POOL.desc`), so an unmounted mountpoint, which is a plain directory on the boot SSD (on fsp01 an unmounted `/mnt/kingston1tb` is one), never gets a spool. **Resolution:** from the verified mount's `O_PATH`/`O_DIRECTORY`/`O_NOFOLLOW` descriptor, storage opens or creates `nv-stx-spool/` and then `nv-stx-spool/storage/` with `openat2` and the resolve flags `RESOLVE_BENEATH`, `RESOLVE_NO_XDEV` and `RESOLVE_NO_SYMLINKS` (SEAM-04 §3.4's resolution rule; MVP §5 L359). `RESOLVE_NO_SYMLINKS` implies `RESOLVE_NO_MAGICLINKS` (`openat2(2)`), so these three flags are the same rule as SEAM-04 §3.4's four (revision 3 of 0.46, nv-stx3 N4). So a symlink, a `..` or another filesystem at either name is refused. **Creator, owner and mode:** nv-stx-storage creates both directories itself, as `nvstx-storage`, mode 0700 (files 0600), as for the SEAM-04 pool root; no tmpfiles.d line and no helper verb creates them; an existing directory with another owner or a wider mode is refused, never repaired. The spool sits beside the pool root `nv-stx/`, never under it. **Unit sandbox:** the storage unit's `ReadWritePaths` already grants `/srv/nv-stx/pools` (§3.5), which covers the spool; no unit setting confines storage to the spool subtree within a pool mount, and the confinement is the resolution rule above. **Reserved budget (nv-stx3 MED-4):** the spool budget (256 MiB per node, ≥ 64 MiB, SEAM-18 §8, the storage unit's `disk_budget_bytes` share for the spool) is reserved on the pool when the spool opens, before the first event is admitted, so tenant writes on the same filesystem can never take the space audit needs ([ARCH] audit reserves protected, MVP §6 L460). The mechanism, `fallocate` of the budget or pool capacity admission subtracting it, is **owed** against SEAM-04 (pool free-space accounting) and SEAM-21 (capacity admission); this change does not edit either seam, and X10b names the one it implements. A reservation that fails leaves the spool unavailable. **Fail closed:** if the configured mount is absent, fails a pre-write check, or the reservation fails, the spool is unavailable: storage refuses work that needs S1 audit and never falls back to another pool or to `/var/lib/nv-stx`. It refuses with a code that does not read as "full": SEAM-20's registered `ERR_DEPENDENCY_UNAVAILABLE` until SEAM-18 registers its §6 `TEL_AUDIT_UNAVAILABLE` (owed: SEAM-18 classifies it and gives it its next code position; no code is assigned here), never `TEL_AUDIT_RESERVE_FULL`, which keeps its meaning of a full reserve (SEAM-18 §3.9). Storage readiness names the absent or unverified spool mount distinctly from a full reserve. The lb row `spool/lb/` is unused | [ARCH] bounded spools (MVP §16 L1195); audit reserves protected (MVP §6 L460); a missing mount never causes writes (MVP §5 L357); development data off the boot SSD (operator decisions, 31 October 2026 (D24) and 1 November 2026 (D28 (a))); path, choice, checks and budget [PROPOSED] (SEAM-04 §3.4; SEAM-18 §3.7, §8; X10 rulings of 5 November 2026) |
| `producers/<account>/boot-seq` holds only the SEAM-18 §3.18 producer epoch counter of one producer process (written temp file, `fdatasync`, rename, directory `fsync`). nv-stx-storage may raise it once more within one run: its S1 spool writes the boot it chose back to this file before that boot's first segment (SEAM-18 §3.8 "Boot", revision 3 of 0.46), so a value above the one the process read is that write-back, never corruption. It is never authority: a replacement card or a lost file starts again at 1 with `reset_seen`, so nv-stx-lb still reconstructs without copying local state. Each producer unit's `ReadWritePaths` names its own `producers/<account>/` directory (lb and storage above; CP-020 and other producer providers in their release units) | [PROPOSED] (SEAM-18 OD-TEL-11; lb holds no durable authority, MVP §12 L852) |
| The CP-019 broker socket lives in `mdbroker/`, never under `storage/`: `nvstx-mdadmin` grants the agent and CP-023 only that socket, and `storage/` traversal stays limited to the lb group | [PROPOSED] (SEAM-12 0x0026, OD-NET-23 (a); SEAM-03 OD-MD-09) |
| Node-local account verifiers live in the host journal; tenant/product local-account records live only in the shared product metadata authority (CP-019 under CP-023) once installed and are never written to `/var/lib/nv-stx/agent` as a fallback | [ARCH] (MVP §1 L18; CPD §1 L41; COV §3 L89) |
| Source and ARM64 symbol files stay on the workstation by default; when on-card symbols are needed they are deployed as development-only data under `/var/lib/nv-stx/dev/tools/`, matched to the executable digest | [ARCH] symbols may stay on the workstation; matched by digest (PDE §5 L111; DIST §2.1 L61); path [PROPOSED] |
| The admitted release of a hosted provider (interim, R-D of the SEAM-19 and SEAM-16 owners; #1383, `nv_stx_config::bootstrap::INTERIM_CP023_ACTIVE`; one implementation, `nv-stx-helper` `release.rs`, shared by the helper's `UnitControl` and the agent's CP-023 supervisor): `<d>` is the final component of the target of `installations/<instance>/active`, a root-owned symlink in a root-owned directory whose target is exactly `../../releases/<d>` or `/var/lib/nv-stx/releases/<d>`; `<d>` is 64 lowercase hex digits, parsed as an `ArtifactDigest`, never all zero. Every directory from the root down to `releases/<d>/bin/` is opened beneath its parent with `O_NOFOLLOW`, root-owned on a card and not group- or other-writable, and the entrypoint is a regular file under the same rule. The executable's bytes are never hashed for admission: only `InstallRelease` writes `releases/<digest>/`, after steps 1-15, so production stays unavailable until `InstallRelease` or the installation record exists (follow-up: compare the installation record's `artifact_digest` with `<d>`) | [PROPOSED] (#1383) |
| CP-023's drop-ins (`/usr/local/lib/systemd/system/<unit>.d/50-nv-stx.conf`, root 0644, written by `UnitControl` `Start` through a temporary name into a root-owned, not group- or other-writable directory) come from a compiled per-instance table, never from `%i` or the request: the socket's `SocketUser=nvstx-cp023`, `SocketGroup=nvstx-agent`; the service's `User=` and `Group=` (`INTERIM_PROVIDER_SERVICE_ACCOUNTS`, present in `/etc/passwd` and `/etc/group` with uid and gid not 0) plus `Environment=NVSTX_PROVIDER_RELEASE_DIGEST=<d>` (the admitted release, 64 hex) and `Environment=NVSTX_PROVIDER_HOST_UID`. The template unit carries no `User=`. Interim: the provider service's entrypoint (`bin/nv-stx-cp-023-admin`) comes from the same compiled constants until the installation record names it | [PROPOSED] (#1383; nv-stx3's ruling (a)) |
| Card identity, console association, revocation floors and production recovery state live outside `dev/` and survive a workspace reset | [ARCH] (PDE §2 L37) |
| KMS bootstrap credentials, trust anchors, encrypted key state and recovery records stay on independent DPU-local storage with protected independent backups; the automatic unseal secret is never placed beside the encrypted database | [ARCH] (MVP §10 L678) |
| Each `keys/<role>/` store is writable and readable only by its role account (nv-stx roles generate their own keys and the agent relays CSRs only; TiKV/PD and frontend keys are delivered as SEAM-13 §3.12 states); the verifier worker uid has no access to `verifier/`; development exit destroys every role key store's contents (SEAM-13 §3.12) | [PROPOSED] (SEAM-13 §3.12, §3.17) |

### 3.10 Configuration: files, layers and precedence

Kinds of configuration [PROPOSED]:

| Kind | Format | Location | Writer | Reader |
|---|---|---|---|---|
| Node bootstrap | TOML (OD-DEP-11) | `/etc/nv-stx/node.toml` | Operator or provisioning image | `nv-stx-agent`, `nv-stxctl` |
| Desired state (signed, versioned) | JSON over the management API | Host journal (node-local scope) or the installed product backend (cluster scope) | SEAM-17/SEAM-23 delivery | `nv-stx-agent` |
| Effective role configuration | Canonical JSON (RFC 8785), schema per role release | `/var/lib/nv-stx/services/<role>/effective-<gen>.json` | `nv-stx-agent` | the role process |
| Resource preset | JSON (`schemas/config/resource-preset.v1.schema.json`, since #2103) | `share/presets/<name>@<revision>.json` in the core package (`packaging/core/share/presets/`) | Release pipeline | agent preflight and fit check (§3.8, §3.27) |
| Third-party config (TiKV, PD, HAProxy) | Native format rendered from typed config | `/var/lib/nv-stx/services/<svc>/` | agent | third-party process |

Bootstrap file (keys from the [ARCH] example configuration shape, MVP §11 L783-L788):

```toml
# /etc/nv-stx/node.toml
schema = "nv-stx.node-bootstrap.v1"
instance_id = "bf-instance-017"

[topology]                       # MVP §11 L783-L788; SEAM-11 owns semantics
site = "melbourne-dc1"
rack = "rack-07"
server = "storage-server-012"
power-domain = "feed-a-b"        # MVP example key kept verbatim (the one exception to snake_case, rules below)

[management]                     # SEAM-12 owns planes and the port registry
bind = ["10.9.1.2:7443"]         # SEAM-12 agent.mgmt default port; explicit address:port only, no wildcard
interface = "oob_net0"           # wait for this interface/address; never fall back to another
local_socket = true

# No [enrollment] table: the console URL and expected trust are set only by `sudo nv-stxctl console register --url U
# [--ca-file F]` and persist in the ConsoleBinding record 0x8021 (SEAM-17 §3.17.3; SEAM-23 §3.5.1). Without a binding
# the agent opens no outbound channel (MVP §3 L200).

[resources]
preset = "empty-core@2"
state_budget_bytes = 16777216            # 16 MiB core-owned mutable state (MVP §3 L197)
staging_budget_bytes = 2147483648        # separately bounded package staging (DIST §4 L119)

[development]
dedicated_card = false           # operator declaration required before `development enable` (§3.21)

[time]
servo_owner = "platform"         # nv-stx never runs a clock servo; must match SEAM-26 clock/system owner (§3.25)

[providers]                      # interim (S1.18); replaced by the system installation record
hosted = ["cp-023"]              # provider instances the agent supervises; absent or [] hosts nothing
```

[PROPOSED] `[providers] hosted` (interim, S1.18 slice 1, #1365; replaced by the system installation record) names the
provider instances nv-stx-agent supervises over `nvpv/1`. It is a closed list, `nv_stx_config::bootstrap::
HOSTABLE_PROVIDERS`, which is `["cp-023", "cp-020"]` on main (`cp-020` since #1591, WP-D3-21 slice 3) and matches the
`enum` of `schemas/config/node-bootstrap.v1.schema.json`.
A name outside the list, a repeated name, or a value that is not an array of strings is refused at bootstrap parse,
never ignored (INV-DEP-41). An absent table or key, or an empty list, hosts nothing, so the empty core is unchanged. For
a hosted `cp-023`, the agent measures the resolved `installations/cp-023/active` executable, checks the peer uid and
the `HELLO` release digest, keeps the session alive with reader-thread liveness and reconnects with a 1-30 s backoff.
`/services` reports `nv-stx-provider@cp-023` as `running`, `unavailable` or `not_installed` (SEAM-17 §3.12).
For `cp-020` (#1591) "hosted" means only that the agent supervises CP-020's management session on
`provider-mgmt/cp-020/mgmt.sock` (SEAM-12 `0x0063`), where the provider's `HELLO` may offer only
`nv-stx.mgmt-handler.v1` (SEAM-16 §3.19.5); nv-stx-lb stays CP-020's data host (§3.2), and the agent is refused on its
`nvpv.sock`. The admitted release comes from the same `installations/<instance>/active` rule as CP-023's, keyed by
CP-020's own instance and entrypoint, and `/services` reports `nv-stx-provider@cp-020` from that supervisor alone. The
CP-020 process reads the lb account's uid (`NVSTX_PROVIDER_HOST_UID`, the only peer served on `nvpv`) and the agent's
(`NVSTX_PROVIDER_AGENT_UID`, the only peer served on `mgmt`, which must differ) from its environment; no unit text on
main sets them for CP-020 yet.

[PROPOSED] The `node.toml` default becomes `preset = "empty-core@2"` (XO ruling (a), 7 November 2026). empty-core@2 is
empty-core@1's values bound to the fsp01 platform BOM r3 (card.part_number in the DMI product_sku form,
900-9D3B6-00CV-AA0). empty-core@1 stays unchanged, bound to r2, and is still shipped (§5: a preset revision is
immutable). The empty-core@2 preset file has shipped since #1008; since #1023 (9c78d80f8) main's compiled default
(`nv-stx-config` bootstrap) and the packaged `packaging/core/share/node.toml.example` resolve `empty-core@2`, so a
node.toml that names no preset gets empty-core@2, and a node.toml that names `empty-core@1` still resolves it. The
example above shows `empty-core@2`: CT-DEP-33 parses it as the independent source of the format and the defaults.

Layering (lowest to highest precedence) [PROPOSED]:

| Layer | Source | May set | Audited |
|---|---|---|---|
| L0 | Compiled defaults in `nv-stx-config` | everything with a default | no |
| L1 | Signed release descriptor defaults (PCFG) | keys the release declares | release digest recorded |
| L2 | Admitted resource preset | resource keys only | preset id + revision |
| L3 | `/etc/nv-stx/node.toml` | keys with scope `node-bootstrap` only (identity tags, management bind, preset choice, dedicated-card declaration, time servo owner); never the console URL or trust, which live only in `ConsoleBinding` `0x8021` | file digest recorded at load |
| L4 | Signed desired-state generation (cluster or node authority) | keys with scope `desired` | yes, revision + redacted diff [ARCH] (MVP §15 L1027) |
| L5 | Local node override through the node API | keys flagged `local_override` | yes [ARCH] (ADMIN §1.2 L54) |
| Floors | Security floors applied after the merge (signature policy, TLS minimums, audit retention, enrollment/revocation floors) | cannot be lowered by any layer | violations rejected |

| Rule | Tag |
|---|---|
| Mode and development epoch are read-only host control metadata, never configuration keys, schema fields or plugin settings | [ARCH] (PCFG §3 L58) |
| No layer, alias, dynamic option or console-generated form can enable unsigned policy or debugging | [ARCH] (PCFG §3 L58; MVP §3 L250) |
| Security floors (password hashing, TLS/evidence/signature validation, audit persistence, revocation floors) cannot be weakened to meet footprint targets | [ARCH] (MVP §3 L206; ADMIN §1.2 L54) |
| Unknown keys are rejected (`DEP_CONFIG_UNKNOWN_KEY`); the agent never renders a key the role release's schema does not declare | [PROPOSED]; unknown required ⇒ reject [ARCH] (MKT §9 L493) |
| Environment variables are not a configuration layer; only `NOTIFY_SOCKET`, `LISTEN_FDS`/`LISTEN_PID`/`LISTEN_FDNAMES`, `WATCHDOG_USEC` from systemd and the per-launch supervisor-channel `instance_token` (§3.7) are read | [PROPOSED] |
| Keys are `snake_case` dotted paths; quantities carry units in the name (`_bytes`, `_ms`, `_s`, `_milli`, `_count`); limits are integers, never floats. The one exception is the MVP §11 example key `topology.power-domain`, kept verbatim as SEAM-11's desired-state form also keeps it (OD-DEP-11: same key names as the MVP example) | [PROPOSED]; exact decimal handling [ARCH] (MVP §15 L1059); `power-domain` [ARCH] example key (MVP §11 L783-L788) |
| Cluster-derived keys other seams name are ordinary scope-`desired` keys delivered as configuration generations: `billing.metering_enabled: bool` (default `false`; source CP-023 `S/billing/settings`, `BillingSystem` kind 2; reaches nv-stx-lb and nv-stx-storage, whose reported effective generation SEAM-25 uses before writing `MeteringBoundary::Enabled`), apply `hot_reload` | [PROPOSED] (SEAM-25 §3.22.4); raw storage need not wait for billing [ARCH] (MVP §21 L1566; PDE §7 L151) |
| Each key declares `apply`: `hot_reload`, `worker_restart`, `service_restart` or `creation_only`; framework rules may narrow a release's declaration | [ARCH] (PCFG §2 L38) |
| An authorised reapplication of earlier settings is a new generation, never an automatic rollback, and cannot weaken retention or revive fenced ownership | [ARCH] (MVP §15 L1027) |
| (0.34) nv-stx-storage's bed-only keys (`nv-stx.storage-config.v1`). **`[metadata] bed_source`** is the path to CP-019's bed metadata source file (`nv-stx.bed-metadata-source.v1`, SEAM-03 §3.16 skeleton item (e)), in storage's existing `[metadata]` table beside `pd_endpoints`. It is accepted only in a build with storage's `bed-config-source` feature. Every other build, including `default`, `generic` and `bed-file-identity` alone, refuses it as an unknown key (exit 78, INV-DEP-41), and never ignores it. It is not an identity file, so it is not under `identity.files`. **`identity.files.metadata_trust_bundle`** is a PEM path to the anchors for PD/TiKV server chains. It is admitted with the rest of `identity.files` only in a `bed-file-identity` build, and is required whenever `metadata_cert_chain` is present. The rule that CP-019 never uses the service-plane `trust_bundle` for the meta plane is SEAM-03 §3.1's. SEAM-13 §3.15a is the authoritative list of storage's `identity.files` keys and their file rules; this row does not repeat it | [PROPOSED] (lane nv-stx, owner, 5 November 2026; lane nv-stx7, SEAM-13 owner, option (b)); unknown required ⇒ reject [ARCH] (MKT §9 L493) |
| nv-stx-storage's `[metadata]` link keys (`nv-stx.storage-config.v1`), in every build. **`metadata.tikv_connections_per_store`** (#1132, S6.12) is an integer 1-16, the gRPC connections CP-019 opens per TiKV store. It is optional and defaults to 4. Any other value is refused by field name ("must be 1-16"), exit 78. **`metadata.tikv_link`** (#1135, operator ruling q40) is `"mtls"` (the default, also when absent) or `"loopback-plaintext"`. The latter is accepted only when every `metadata.pd_endpoints` entry is a loopback IP (127.0.0.0/8 or ::1), else it is refused by field name, exit 78. Any other value is refused ("must be mtls or loopback-plaintext"). The link rule itself is SEAM-03 §3.1's and SEAM-13 INV-ID-61's. The bed launcher passes both through `NVSTX_STORAGE_TIKV_CONNS` and `NVSTX_STORAGE_TIKV_LINK` | [PROPOSED] (lane nv-stx5, #1132/#1135; operator ruling q40, 7 November 2026); unknown required ⇒ reject [ARCH] (MKT §9 L493) |
| (0.46) nv-stx-storage's **`audit_spool_pool`** (`nv-stx.storage-config.v1`, optional, apply `service_restart`) names the spool pool by its mount: an absolute path equal, byte for byte, to one entry of `pools` (the same form as `pools`' entries; any other value is refused, exit 78). That mount holds the S1 spool directory `nv-stx-spool/storage/` (§3.9 spool rule), created only after SEAM-04 §3.4's pre-write checks verify the pool's identity (fs UUID and `POOL.desc`), never on the path's word alone. When it is absent, a node with exactly one pool uses that pool, and a node with more than one refuses to start (exit 78): storage never picks by list order. The key is specified here in X10a; storage's config code (`services/nv-stx-storage/src/config.rs`) accepts and reads it from X10b, and until then a file carrying it is refused as an unknown key | [PROPOSED] (X10 rulings of 5 November 2026) |
| Quiet placement, in nv-stx-lb's and nv-stx-storage's effective config (`nv-stx.lb-config.v1`, `nv-stx.storage-config.v1`), table `placement`, apply `service_restart`, set by an L2 preset or an L4 desired generation, default **off**. **`placement.quiet_cpus`** is a CPU list (`a-b,c`: ascending, non-overlapping, each CPU below 1,024, at most 64 bytes); absent means off. **`placement.quiet_threshold_count`** (1-1,024, default 1) and **`placement.quiet_settle_ms`** (10-60,000, default 200) are accepted only beside `quiet_cpus`, and refused (exit 78) without it. While a role's own load (lb: relays in flight to storage; storage: session threads holding a request) has stayed at or below the threshold for the settle time, the role narrows the CPU affinity of each of its threads to `quiet_cpus`; the first reading above the threshold widens each thread back to the mask it had. The mechanism is service-internal (per-thread `sched_setaffinity` inside the unit's `AllowedCPUs`, which the cgroup bounds, so it never reaches reserved or management cores, §3.8 rule 5): no new wire field, unit line or helper verb. The agent renders the same `quiet_cpus` into both roles. Every switch is logged with its load and duration (SEAM-18 fields). A preset that turns it on needs that card class's measurement first: x86 C6 evidence (64 KiB GET c1 +26 %, c32 flat) does not carry to the BF3's Arm idle states | [PROPOSED] (lane nv-stx, SEAM-19 owner, 9 November 2026: tunables are effective-config rows, default off) |

```rust
// crates/nv-stx-config/src/effective.rs (sketch)
pub struct EffectiveConfig<T> {
    pub schema: SchemaTag,              // "nv-stx.effective-config.v1"
    pub role: ServiceRole,              // SEAM-02
    pub generation: ConfigGeneration,   // SEAM-02, +1 per rendered change
    pub release: ArtifactDigest,        // the role release whose schema validated it
    pub preset: PresetId,
    pub values: T,                      // typed per-role struct, deny_unknown_fields
    pub provenance: BTreeMap<KeyPath, Layer>,   // which layer set each key
    pub digest: Sha256,                 // over the canonical JSON without this field
}
pub enum Layer { Default, Release, Preset, Bootstrap, Desired { revision: u64 }, LocalOverride { revision: u64 } }
```

### 3.11 Node lifecycle states and readiness

Footprint states [ARCH] (MVP §18 L1358): `absent` (package not installed), `dormant` (installed, unit
disabled: no process, listener, background job or traffic [ARCH] MVP §3 L185), `enabled-empty`
(management ready, zero installations), `active-management` (serving administration, installs, logins),
`enrolled-maintenance` (enrolled: bounded channel and credential/evidence refresh). The three node states
of COV — dormant factory staging, enabled zero-plugin host, installed product roles — are exposed through
existing config/status/operations [ARCH] (COV §2 L33).

The readiness record types live in L1 `nv-stx-config` so that L1 `nv-stx-mgmt-api` and L2 `nv-stx-topology`
(SEAM-11 §3.5, §3.9 embed `RoleReadiness` in `NodeInventoryReport`) can use them; `nv-stx-runtime::readiness` (L4)
re-exports them and keeps only the behaviour (`sd_notify`, transitions, reporting) [PROPOSED]. This adopts
SEAM-11 OD-TOP-25 option (a), as the type owner (OD-DEP-29; SEAM-01 §3.4).

```rust
// crates/nv-stx-config/src/readiness.rs (sketch; re-exported by nv-stx-runtime::readiness;
// projected by SEAM-17 into /v1/health, /v1/readiness; embedded by SEAM-11 node inventory)
pub struct NodeReadiness {
    pub host_live: bool,
    pub management_ready: bool,               // true on a healthy empty host (ADMIN §1.1 L42)
    pub journal: JournalState,                // Writable | ReadOnly { reason } (mutations refused)
    pub mode: NodeMode,                       // nv_stx_config::devmode::NodeMode (§3.21)
    pub development_epoch: DevelopmentEpoch,  // read-only (PCFG §3 L58)
    pub footprint_state: FootprintState,      // EnabledEmpty | ActiveManagement | EnrolledMaintenance
    pub roles: Vec<RoleReadiness>,
}

pub enum FootprintState { Absent, Dormant, EnabledEmpty, ActiveManagement, EnrolledMaintenance }   // MVP §18 L1358; SEAM-17 §3.11.1
pub enum RunningState { EnabledEmpty, ActiveManagement, EnrolledMaintenance }   // From<RunningState> for FootprintState; what a running agent reports (§3.23)

pub struct RoleReadiness {
    pub role: ServiceRole,                    // SEAM-02: Lb, Storage, Kms, Verifier, Console, MetadataTikv, MetadataPd, ...
    pub desired: RoleDesired,                 // Absent | Present { artifact, config_generation }
    pub process: ProcessState,
    pub data_ready: DataReady,
    pub admission: AdmissionView,             // projection of SEAM-13 results: Admitted{gen} | NotAdmitted | Expired | DevelopmentOnly
    pub effective_generation: Option<ConfigGeneration>,
    pub loaded_artifact: Option<ArtifactDigest>,
    pub restarts: u32,
    pub last_exit: Option<ExitInfo>,          // code/signal, timestamp
}

pub enum ProcessState { NotInstalled, Stopped, Starting, Running, Draining, Stopping, FencePending, Failed { code: DepCode } }
pub enum DataReady { Unconfigured, NotReady { reasons: Vec<ReasonCode> }, Ready, Unavailable { dependency: DependencyRef } }
```

```mermaid
stateDiagram-v2
  [*] --> NotInstalled
  NotInstalled --> Stopped: release installed and activated
  Stopped --> Starting: agent UnitControl start (desired present)
  Starting --> Running: READY=1 + SCC Hello/HelloAck (instance token matches)
  Starting --> Failed: exit 64/69/78 or start limit
  Running --> Draining: Drain (Upgrade, Maintenance, ScaleIn, ModeChange, Enforcement)
  Draining --> Running: Resume
  Draining --> Stopping: PrepareStop
  Running --> Stopping: PrepareStop
  Stopping --> Stopped: StopReady with dma_fenced
  Stopping --> FencePending: deadline passed or killed with unresolved resources
  Running --> FencePending: crash with outstanding device work
  FencePending --> Stopped: device completion or qualified fencing observed (SEAM-09/10)
  Failed --> Stopped: operator or desired-state retry
```

| Rule | Tag |
|---|---|
| An empty healthy host reports `management_ready = true` and data readiness `Unconfigured`; it never appears ready to HAProxy | [ARCH] (ADMIN §1.1 L42; MVP §20 L1420) |
| Unused transforms or an absent data-KMS are not unhealthy; a missing selected provider is an error | [ARCH] (MVP §15 L1027; COV §4 L125) |
| HAProxy readiness of an lb member = lb `data_ready == Ready` and not draining and admitted (probe semantics SEAM-12) | [ARCH] readiness/drain integration (MVP §3 L161); composition [PROPOSED] |
| Single-node development status shows its limitations (no successor, no failure tolerance, no production durability) | [ARCH] (MVP §3 L232) |
| `FencePending` holds registered memory, code mappings and buffers until completion or fencing is observed; production readiness stays closed meanwhile | [ARCH] (ADMIN §9.5 L336; PDE §5 L119) |
| (0.37) `NotReady { reasons }` means the role's own preconditions are not met yet (starting, not opened, not admitted); `Unavailable { dependency }` means a required external dependency is down or failing. One fact has one shape: metadata being down is `Unavailable { dependency: Metadata }`, never a reason; pools not opened yet is the reason `PoolsNotOpen`, and a pool failing after it opened is `Unavailable { dependency: Pools }` | [PROPOSED] (lane nv-stx's ruling, 5 November 2026) |
| (0.37) A configured role is never `Unconfigured`: that state is the empty host's (no data function configured). A storage role whose configuration names its pools reports `NotReady { reasons: [PoolsNotOpen] }` until they are open | [PROPOSED] |
| (0.37) Only `Ready` is ready. A `ReasonCode` or `DependencyRef` a reader does not know is kept as unknown and never reads as ready | [PROPOSED] |
| (0.39) `UnknownCode` applies to both `ReasonCode` and `DependencyRef`: their `Unknown` variant carries a private non-zero code that only `from_code` builds. `from_code` maps every known code to its named variant, so `Unknown` never holds a known code, and an unknown code reads as not ready | [PROPOSED] (lane nv-stx's ruling, 5 November 2026) |
| (0.37) nv-stx-storage maps its hosted engines' health (nv-stx-object-io `Health`) onto `DataReady`: a stage with no live worker, or an engine whose health source is gone, is `EngineStageNoWorker`; a stage past its respawn cap is `EngineStageCapped`; an open role with no engine is `EngineStageNoWorker`. The bridge is event-driven and publishes only changes | [PROPOSED] |
| (0.37) **Interim** until the supervisor channel (§3.7, SEAM-17 SCC `service-control.proto`; WP-M0-08 task 5): a role's `DataReady` stays in its own process (an in-process value, a log line on each change, and sd_notify `STATUS=` text for display only, never a readiness signal, L547). WP-M0-08 task 5 lifts this; no other wire form is defined meanwhile | [PROPOSED] (XO ruling, 5 November 2026) |
| (0.37) The lb listener's readiness (SEAM-12 `ReasonCode`) reads the lb role's `DataReady`; where a data-readiness reason has a listener counterpart it carries the same name (`ClockUntrusted`). The two enums stay separate: different subjects (a role's data readiness, a listener's readiness to HAProxy) and owners | [PROPOSED] |

**Readiness codes (0.37)** [PROPOSED]. Code: `crates/nv-stx-config/src/readiness.rs` (`DataReady`, `ReasonCode`, `DependencyRef`). Both sets are `u16`, append-only, 0 invalid; the names are the snake_case wire names (SEAM-17's projection). The rest of the sketch above (`NodeReadiness`, `RoleReadiness`, ...) arrives with the supervisor channel. The set is shared with SEAM-11's per-role readiness semantics (OD-TOP-25 (a)).

| `ReasonCode` | Name | Meaning | Raised by |
|---|---|---|---|
| 1 | `engine_stage_no_worker` | an engine stage has no live worker (a replacement may come), an engine's health source is gone, or an open role hosts no engine | nv-stx-storage |
| 2 | `engine_stage_capped` | an engine stage has no live worker and reached its respawn cap; only a restart clears it | nv-stx-storage |
| 3 | `pools_not_open` | the role's configured pools are not open yet | nv-stx-storage |
| 4 | `admission_not_current` | the role's admission is pending or expired (SEAM-13 INV-ID-47; the detail is in `RoleReadiness.admission`) | any admitted role |
| 5 | `clock_untrusted` | the node's clock is not trusted (as SEAM-12's listener reason) | any role |

| `DependencyRef` | Name | Meaning |
|---|---|---|
| 1 | `metadata` | the metadata store (TiKV/PD through CP-019) |
| 2 | `pools` | an opened data pool that failed |
| 3 | `kms` | the selected data-KMS (an unselected one is never a failing dependency) |

### 3.12 Startup sequences

**Agent startup** [PROPOSED] (target ≤ 3 s from launch to local management readiness [ARCH] MVP §3 L201):

| Step | Action | Must not | Failure behaviour |
|---|---|---|---|
| 1 | `helper prepare` (ExecStartPre): users, directories, modes | create devices, mounts, hugepages | exit 70 |
| 2 | Parse `node.toml`, validate against `node-bootstrap.v1` | read env as config | exit 78, no restart loop |
| 3 | Open journal, replay, truncate torn tail (§3.20) | discard records silently | corruption ⇒ `JournalState::ReadOnly`, continue for diagnosis [ARCH] (ADMIN §1.1 L36) |
| 4 | Load node identity; on **first** activation generate it (SEAM-13) | ship or reuse factory credentials | – [ARCH] unique identity on first enabled start, not while dormant (MVP §15 L1017; MVP §3 L185) |
| 5 | Load trust policy and `DevelopmentModeRecord` | infer mode from anything else | – |
| 6 | Bind the configured management address(es) and local sockets through the SEAM-12 Binder (the only listen path, INV-NET-05); if the address is absent, wait on netlink events | bind wildcard, change routes/firewall | report `NET_BIND_ADDRESS_ABSENT` (SEAM-12 Binder), stay up and retry on netlink events [ARCH] (MVP §3 L185; ADMIN §1.2 L50) |
| 7 | `sd_notify(READY=1)`; management readiness true | load providers, start collectors, probe storage | – |
| 8 | Lazily: adopt running role units (read-only systemd query), connect to each role's supervisor socket, send `Hello` and wait for its `HelloAck` (§3.7) | restart running roles | per-role status |
| 9 | If an active `ConsoleBinding` (`0x8021`) exists: open the outbound console channel with backoff (SEAM-23) | open any channel without a binding | channel status [ARCH] (ADMIN §1.3 L74) |
| 10 | Reconcile uncertain operations from the journal (core upgrade, installs, mode transitions) | repeat ambiguous mutations blindly | operation status [ARCH] (PDE §5 L115) |

**Agent argv and the preflight's place** [PROPOSED] (0.29, WP-D0-04 tasks 1-2). The agent's argv is exactly
`--config <path>` or `--version`; anything else is exit 64. The §3.27 platform preflight runs after step 2 and before
step 3 (before any role, and before `READY=1`): the selected preset's BOM absent, unreadable or invalid, or a required
platform fact with no readable source, is exit 78 naming each one; a mismatch is exit 69 `DEP_PLATFORM_UNSUPPORTED`.
Until steps 3-6 exist, `READY=1` means local startup only and is never management-readiness evidence (§3.5). A build
with the test-only, sealed cargo feature `bed-probe-root` (SEAM-01 §3.5, §3.9, §3.14) also admits `--probe-root <dir>`
(every probe path is read under it, and the §3.27 card-facts file below it) and `--preset-dir <dir>` (the `presets/`
and `bom/` directories), each at most once; without the feature either flag is exit 64. No environment variable or
`node.toml` key selects either (§3.10).

**Role startup on a storage card** (the agent sequences roles; systemd ordering is advisory only):

```mermaid
sequenceDiagram
  participant A as nv-stx-agent
  participant H as nv-stx-helper (oneshot)
  participant M as nv-stx-tikv / nv-stx-pd
  participant S as nv-stx-storage
  participant L as nv-stx-lb
  participant P as nv-stx-provider@cp-020
  A->>A: desired roles + preset fit check (DEP_PRESET_UNFIT stops here)
  A->>H: InstallUnit + preset drop-ins; MountPool (verified UUIDs, SEAM-04)
  A->>H: UnitControl start nv-stx-pd, nv-stx-tikv (metadata members only)
  M-->>A: process up; quorum health via SEAM-03 status
  A->>H: UnitControl start nv-stx-storage
  S-->>A: READY=1 (sd_notify)
  A->>S: Hello(protocol)
  S-->>A: HelloAck(loaded artifact digest, instance token)
  S-->>A: Readiness(not ready: admission, metadata, pools, time policy)
  Note over S: admission (SEAM-13), metadata reachable (SEAM-03), pools verified (SEAM-04), time evaluator (SEAM-06)
  S-->>A: Readiness(ready)
  A->>H: UnitControl start nv-stx-lb
  L-->>A: Readiness(ready) → eligible for HAProxy (SEAM-12)
  A->>H: UnitControl start nv-stx-provider@cp-020
```

(0.39) Storage start writes nothing to a pool [PROPOSED] (lane nv-stx's ruling, 5 November 2026). (0.46) This is
about the pool root and its contents. From X10b storage also creates the S1 spool subtree `nv-stx-spool/storage/`
beside the pool root, never under it (§3.9 spool rule). It does so only after SEAM-04 §3.4's pre-write checks of
that mount, at the spool's open and never at start, so the two rules agree. A pool root is
created only by adoption (SEAM-04 OD-PF-06; on the development bed, its init tool). "Pools verified" above is SEAM-04's
`PoolLifecycle::open`, which runs the §3.4 checks before its first write, the pool's `LOCK`. A missing
`<mount>/nv-stx/` therefore means the pool is not open: the role reports `NotReady { reasons: [PoolsNotOpen] }`, the
start is not refused, and the unit stays up. Storage start still refuses a configured mount that is not a real
directory, and an `nv-stx` that exists but is not one.

Role startup rules: each role selects its codec/crypto/provider implementations once at service
initialization where practical, not per request [ARCH] (MVP §4 L343); `nv-stx-lb` and `nv-stx-storage` run
versioned compatibility checks against each other before the lb routes to a storage instance (SEAM-08 owns the
handshake) [ARCH] (MVP §4 L288); a service launch or configuration change still requires the software and role
checks of SEAM-13, while a device/firmware change requires fresh hardware evidence before the role starts
[ARCH] (MVP §3 L267, L276).

**KMS card** (sequence [PROPOSED]; prerequisites [ARCH] MVP §10 L665, L676-L678): agent → preflight of the
card-hardening record (§3.25) → `nv-stx-kms` start → sealed state → independent unseal path (SEAM-22) → peer
admission before replication or unseal [ARCH] (MVP §3 L269) → ready. Rebooting all members together requires the
independent unseal path [ARCH] (MVP §10 L678).

**Card replacement** [ARCH] (MVP §17 L1202; MVP §12 L852): a replacement BlueField is enrolled as a new card
identity, its hardware/software capabilities and fresh NVIDIA evidence are validated against approved
references/policy (SEAM-13), and only then is its desired configuration recovered from the surviving quorum and
its roles started; nothing is copied from the failed card's local state, and operational identity/key leases
are issued only after role admission.

### 3.13 Drain, stop and restart ordering

| Role | Ordered steps | Source |
|---|---|---|
| `nv-stx-lb` | (1) desired state marks the member draining after rack/group capacity checks; (2) HAProxy stops selecting it; (3) graceful shutdown per protocol: close HTTP/1.1 keep-alive after completed responses, HTTP/2 `GOAWAY` if supported; (4) finish admitted work within the bounded drain interval; reconcile/cancel the rest; (5) revoke capabilities; (6) drain/fence DMA; (7) release TLS/NIC buffer references; (8) destroy registrations and service identity; (9) `StopReady`; exit | Steps 1-8 [ARCH] (MVP §12 L860); step 9 [PROPOSED] |
| `nv-stx-storage` | (1) stop admitting new executions; (2) cancel workers with deadline, then terminate unresponsive ones; (3) complete or abandon staging per SEAM-05 (never publish on error); (4) drain/fence DMA and registered buffers; (5) flush and release pools (`LOCK`, SEAM-04); (6) `StopReady`; exit | [ARCH] worker deadlines (MKT §5 L188); DMA before reuse (MVP §4 L312); order [PROPOSED] |
| Storage role removal | Drain/migrate data and metadata responsibilities first | [ARCH] (MVP §3 L218) |
| `nv-stx-kms` | Stop issuing new leases; existing leases run to their documented expiry; persist; exit | Step order [PROPOSED]; issued leases stay usable only until their documented revocation/expiry deadline [ARCH] (MVP §10 L676) |
| TiKV/PD | The database's supported rolling procedure (SEAM-03); never more members than quorum allows | [ARCH] (MVP §15 L1081) |
| Plugin worker | Cooperative cancel with deadline → terminate → fence grants/DMA → clear buffers → slot relabel; reassignment needs a fresh process | [ARCH] (MKT §16 L714; MVP §4 L312) |

`TimeoutStopSec` for a role is rendered as `drain_deadline_ms + fence_deadline_ms + 10 s` [PROPOSED]. A role
killed by systemd restarts into `FencePending` and reports unresolved resources [ARCH] (ADMIN §9.5 L336).
Restarting or draining one role never assumes the other role's work or DMA stopped [ARCH] (MVP §12 L938).

### 3.14 Artifact container and manifest

One immutable package format serves unsigned development iteration and signed production release
[ARCH] (DIST §2 L27); the sole executable target is native ARM64 Linux Rust, compiled off card
[ARCH] (MVP §4 L310; DIST §1 L17); OCI-compatible distribution and offline export preserve package identity
[ARCH] (DIST §2 L27; MKT §13 L628). The concrete container is not chosen by the architecture; this section
proposes it (OD-DEP-07).

**Container `.nvx` v1** [PROPOSED] (OD-DEP-07 (a), closed in draft 0.4); the byte-level rules are normative in
`schemas/formats/artifact-container.v1.md`, with golden fixtures in `schemas/formats/fixtures/artifact/` written by
the independent reference `tools/fixture-ref/nvx.py` (each `*.expect.json` file's `seam_version` is the SEAM-19
version of the tree, a SEAM-01 derived region since SEAM-01 0.61: the stamp PR moves it with the catalogue, `nvx.py`
writes the catalogue's value, and it is metadata beside the fixture, never in the `.nvx` bytes or their digest):

| Property | Value |
|---|---|
| Outer format | POSIX ustar tar of 512-byte blocks, not compressed as a whole; streamable. Every header has magic `ustar\0`, version `00` and a valid checksum; a pax extended header (`x`) is allowed only immediately before its entry and only with the keys `path` and `size`; every entry's padding (after its data, up to the next 512-byte boundary, a pax header's included) is all zero, so a non-zero padding byte is `DEP_ARTIFACT_LAYOUT_INVALID` at step 2 (0.5, XO decision of 1 November 2026, INV-DEP-53); after the last entry at least two zero blocks and nothing but zero bytes |
| Entry order | `nvx-layout` (exactly the 6 bytes `nvx 1\n`), `manifest.json`, then every file listed in `manifest.files` in listed order, then zero to 16 `signatures/NNN.dsse.json` (`NNN` = `000`, `001`, ... contiguous; each ≤ 64 KiB; at most one envelope per `payloadType`) |
| Allowed entry types | regular files only (type `0` or NUL). Directories, symlinks, hard links, devices, FIFOs, contiguous files, pax global headers and every GNU record (`L`, `K`, `S`, ...) are rejected; directory entries carry no meaning (modes come from the manifest, parents are implied), so 0.4 drops them from the allowed set |
| Names | relative, normalized, `[A-Za-z0-9._+/-]`, no `.`/`..` segments, no `//`, no leading or trailing `/`, ≤ 255 bytes; every file entry must appear in `manifest.files` exactly once |
| Manifest bytes | the `manifest.json` entry is I-JSON (RFC 7493: UTF-8, no duplicate keys, integers only in `0..=2^53-1`, no `null`), at most 1 MiB, and its bytes equal the JCS (RFC 8785) serialization of the parsed value; a non-canonical manifest is `DEP_ARTIFACT_LAYOUT_INVALID`, so a verifier never canonicalizes |
| Metadata from tar headers | ignored (uid, gid, mtime, mode); modes come only from the manifest (`0444` or `0555`) |
| Limits | `files` ≤ 4 096 entries; `total_size_bytes` ≤ 2 GiB (2 147 483 648) and never above the card's `staging_budget_bytes`, the single artifact maximum that SEAM-16 (package size), SEAM-17 §3.27 (upload size) and SEAM-23 (`source.max_artifact_bytes`) cite; `total_size_bytes` and per-file sizes declared in the manifest and checked while streaming; the reservation's expected size bounds the stream [ARCH] bounded size, safe extraction (ADMIN §5.2 L202); 2 GiB [PROPOSED] |
| Per-file encoding | `none` or `zstd`; for `zstd` the manifest declares `stored_size`/`stored_sha256` and decoded `size`/`sha256`; decoding stops at the declared size (expansion defence) [ARCH] resist expansion attacks (DIST §4 L117). The tar size equals `stored_size` (`zstd`, exactly one frame, window ≤ 8 MiB so decoder memory on the card stays bounded) or `size` (`none`); output beyond `size` or short of it is `DEP_ARTIFACT_LAYOUT_INVALID`; `total_size_bytes` equals the sum of the stored sizes [PROPOSED] |
| Artifact identity | `artifact_digest = "sha256:" + lowercase hex(SHA-256(JCS(manifest.json)))`, which (manifest bytes row) is the SHA-256 of the `manifest.json` entry bytes; JCS = RFC 8785 canonical JSON. The manifest binds every file digest, so the digest identifies all bytes. Exactly 64 lowercase hex digits; uppercase, another prefix or another length is rejected [PROPOSED]. Rust type `ArtifactDigest`, declared in `nv-stx-types` (SEAM-02 §3.7b) and re-exported by `nv-stx-package` |
| Install hooks | none: installation is data-driven; no file is executed during staging or installation [ARCH] (DIST §4 L117; PDE §3 L62) |
| OCI projection | an OCI image manifest with `artifactType = application/vnd.nv-stx.artifact.v1`, config blob = `manifest.json` (`application/vnd.nv-stx.manifest.v1+json`), one layer per file (title annotation = path), signatures attached as referrers; the identity remains `artifact_digest`, the OCI digest is only a transport handle |

**Manifest core** (`schemas/formats/artifact-manifest.v1.schema.json`); SEAM-16 owns the `extension` object
(hooks, provider ABI details, capabilities); PCFG/SEAM-16 own the configuration descriptor it references:

| Field | Type | Req. | Meaning | Tag |
|---|---|---|---|---|
| `schema` | `"nv-stx.artifact.v1"` | yes | Manifest schema; unknown major ⇒ reject | [PROPOSED] |
| `artifact_kind` | enum (below) | yes | Selects install path; `core` never uses plugin installation routes | [ARCH] `artifact_kind=core` (ADMIN §1.1 L30); enum [PROPOSED] (OD-DEP-09) |
| `name`, `version` | `[a-z0-9-]{1,64}`, SemVer 2.0 | yes | Release name and version | [PROPOSED] |
| `release_id` | string ≤ 128 | yes | Publisher-scoped immutable release identity | [ARCH] (DIST §2 L31) |
| `publisher` | `{ id, display }` | yes | `id = "dev-local"` for unsigned development builds; never a fabricated publisher identity | [ARCH] publisher identity (DIST §2 L31); no fabricated publisher evidence (ADMIN §5.2 L196); `dev-local` value [PROPOSED] |
| `execution_class` | enum `core`, `data-service`, `kms-service`, `management-service`, `product-service-provider`, `data-path-provider`, `processing-worker`, `auth-provider`, `integration-adapter`, `third-party-runtime`, `profile` (`debug-tool`: retired execution class (q78), refused at staging; never reused) | yes | Privilege class of the same native target | [ARCH] classes are privilege classes, not formats (MVP §4 L312; DIST §1 L21); enum values [PROPOSED] |
| `target` | `{ triple, deployment_profile?, cpu_features[], glibc_max, kernel_min, os[], bsp[], doca?, cards[] }` | yes | `triple` is one of `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu` (step 3); `deployment_profile` is `bluefield` or `generic-host`, absent = `bluefield` (step 3, 0.17); the (profile, triple) pair, the node's host class and the rest are checked against the node at step 5 (§3.28.2); a `generic-host` target carries no `cards` and no `doca` | [ARCH] CPU/Linux/BSP/ABI checks (MVP §4 L310; ADMIN §1.3 L72); profile and triple [ARCH] (MVP §24 L1775), mechanism [PROPOSED, D35 item 2] |
| `abi` | `{ sdk?, worker_rpc?, provider_abi?, mgmt_api?, supervisor? }` | yes | Versions checked at step 6 against the inventory of the verification's ABI basis (§3.15 "ABI basis"; #1126, lane nv-stx3) | [ARCH] (ADMIN §5.2 L196, L200) |
| `entrypoints` | `[{ name, path, kind: service\|worker\|tool }]` | per kind | Executables; `path` must be a `0555` file | [PROPOSED] |
| `units` | `[{ unit, path, sha256 }]` | data-service, third-party | Unit text shipped with the release (§3.5) | [PROPOSED] |
| `files` | `[{ path, size, sha256, mode, encoding, stored_size?, stored_sha256? }]` | yes | Complete file inventory | [ARCH] payload digests (DIST §2 L32) |
| `dependencies` | `[{ name, artifact_kind, artifact_digest }]` | yes (may be empty) | Exact digests only; no ranges, tags or "latest" | [ARCH] exact compatible versions (DIST §4 L119; MVP §15 L1079) |
| `privileges` | object (class ceiling request; detail SEAM-16) | yes | Requests are not permissions | [ARCH] (MKT §9 L493) |
| `resources` | `{ memory_bytes, memlock_bytes, cpu_milli, hugepages_2m, disk_bytes, workers? }` | yes | Input to preset fit (§3.8) and SEAM-21 | [ARCH] declared resource requirements (DIST §2 L32) |
| `config` | `{ descriptor_path, schema_sha256 }` | yes (empty schema allowed) | Configuration descriptor. For `plugin` and `provider` artifacts `descriptor_path` holds a packed `ReleaseDescriptor` (SEAM-17 §3.16.2) and `schema_sha256` is its `schema_digest` as bare lowercase hex, checked by SEAM-16 V9 (`schema_digest_mismatch`, step 8); for other kinds it is the SHA-256 of the schema file (0.19, nv-stx ruling D2; no new check here) | [ARCH] (PCFG §1 L13); encoding [PROPOSED, 0.19] |
| `build` | `{ source_revision, source_tree_sha256, lockfile_sha256, toolchain_rustc?, records: [{ entrypoint, path }] }` | yes | Projection of the SEAM-01 §3.16 build records with their field meanings: `source_revision` = `source.revision` (git commit; a dirty tree is rejected for release), `source_tree_sha256` = `source.tree_sha256`, `lockfile_sha256` = digest of `Cargo.lock`, `toolchain_rustc` = `toolchain.rustc` (full `rustc -vV` output; required when `records` is non-empty). `records` (0.4, replacing the single `build_record_path`, because one build record covers one binary and the core release has several) has exactly one entry per entrypoint built from first-party Rust, naming the record file listed in `files`; the §3.15 build-record binding checks each one. Entrypoints that are not first-party Rust (`third-party-runtime`, `native-dependency`) will carry SEAM-01's sibling upstream-build record (own schema ID, OD-DEP-30 closed in draft) under the same binding; until SEAM-01 defines it they carry no record | [ARCH] (DIST §2 L31; PDE §5 L105); field names and `records` [PROPOSED] (SEAM-01 §3.16) |
| `sbom` | `{ path, format }` | yes | CycloneDX or SPDX inventory | [ARCH] (MVP §10 L724; ADMIN §5.2 L196; MKT §13 L661) |
| `vex` | `{ path, format }` | no | Vulnerability disposition for the SBOM (CycloneDX VEX) | [ARCH] vulnerability disposition (MKT §13 L661); field [PROPOSED] |
| `provenance` | Retired before first use (0.4) | - | Build provenance travels only as the in-toto DSSE envelope in `signatures/` (§3.15): its subject is `artifact_digest`, so a provenance file listed in `files` would be inside the bytes it names, which is circular | [ARCH] build provenance required (MKT §2 L66; MKT §13 L661); placement [PROPOSED] (OD-DEP-08) |
| `qualification_refs` | `[{ kind: test\|qualification\|benchmark, ref, digest }]` | no (empty for development builds) | Test/qualification references bound by the release | [ARCH] (DIST §2 L34); shape [PROPOSED] |
| `license` | `{ spdx, redistribution }` | yes | | [ARCH] (DIST §2 L34) |
| `development_only` | bool | yes | `true` for debug builds and debug tools; production rejects | [ARCH] (ADMIN §9.5 L344) |
| `security_version` | u32 | yes | Anti-rollback counter per `name` | [ARCH] rollback/freeze protection for releases (MKT §13 L667); revocation floors kept across core upgrade (ADMIN §1.1 L38); counter [PROPOSED] |
| `total_size_bytes` | u64 | yes | Sum of stored sizes | [PROPOSED] |
| `extension` | object | per kind | SEAM-16 owned; present only for `artifact_kind` `plugin` or `provider` | - |
| `extensions` | map name → `{ critical: bool, value }` | no | Forward-compatible additions to the core, the same shape as SEAM-16's (INV-EXT-75). Unknown top-level fields are rejected (`deny_unknown_fields`); an entry this verifier does not know is rejected when `critical` (`DEP_MANIFEST_UNKNOWN_REQUIRED`) and ignored and preserved otherwise. This is how a later minor adds an optional field without a new major (§5); manifest v1 defines no entries | [ARCH] unknown required ⇒ reject, optional may be added (MKT §9 L493); map [PROPOSED] |

`artifact_kind` values [PROPOSED] (OD-DEP-09): `core` (core-only package release), `data-service`
(`nv-stx-lb`/`nv-stx-storage` releases), `kms-service`, `management-service` (`nv-stx-verifier`,
`nv-stx-console`), `provider`, `plugin`, `native-dependency` (for example the `native/nvidia-shim`
library, SEAM-10), `third-party-runtime` (TiKV, PD, HAProxy), `debug-tool` (retired kind (q78, operator ruling of 9 November 2026), refused at staging; an upload reservation naming it is answered 501 `ERR_UNSUPPORTED`; never reused),
`profile` (signed release/profile manifest pinning exact digests per role for one deployment profile
[ARCH] MVP §3 L175).

Content rules for every kind [ARCH] unless tagged: entrypoints are prebuilt native ARM64 Linux executables
(for a `generic-host` x86_64 target, x86-64 Linux executables; §3.28.2, MVP §24 L1775)
built from Rust (or, for `third-party-runtime` and `native-dependency`, the declared vendor/third-party binaries);
interpreters, embedded scripting engines, arbitrary scripts, Python/C/C++ worker implementations and install
scripts are rejected as a way around the Rust-only rule; schemas, rules and model data are non-executable package
data (MKT §5 L178; DIST §1 L11; MKT §5 L169). Mechanically [PROPOSED] (0.4): every `entrypoints[].path` file is
`0555` and starts with an ELF64 little-endian header, otherwise `DEP_SOURCE_ARTIFACT_REJECTED` (step 9); its
`e_machine` must be the manifest triple's machine (AArch64 183, x86-64 62; §3.28.2, 0.17), otherwise
`DEP_TARGET_MISMATCH` (step 5); a `.crate`, `.rs` or `Cargo.toml` file
anywhere in `files` is `DEP_SOURCE_ARTIFACT_REJECTED`. Each ELF entrypoint's `DT_VERNEED` table is read within the
bounded capture: the table and its names lie inside the 256 KiB prefix, with at most 64 needs entries and 1,024
versions. Its highest `GLIBC_<release version>` must be at most the node's glibc, the manifest's `target.glibc_max`
and the entrypoint's build-record `binary.glibc_max` (`""` = no glibc need), otherwise `DEP_TARGET_MISMATCH`
(step 5). Other names, such as `GLIBC_PRIVATE` and `GCC_3.0`, are ignored. A malformed version-needs table is refused
at step 5; any other ELF structure stays step 9's (#1087; goldens `glibc-need-within-target`,
`glibc-need-above-manifest`, `glibc-need-above-record`).

A manifest self-claim such as `language=rust` is never evidence of
the build inputs; only verified provenance is (DIST §2 L37). Additional models, signature feeds and dynamic
dependencies are pinned by digest in `dependencies`; arbitrary runtime downloads are prohibited (MKT §9 L493).
Debug and failpoint-enabled builds (named development failpoints, MVP §20 L1536) set `development_only = true`
so production admission rejects them; fault injection runs only in controlled environments through a documented
test API (COV §3 L91) [PROPOSED] binding of failpoints to `development_only`.

```rust
// crates/nv-stx-package/src/manifest.rs (sketch; DEP-owned core; SEAM-16 adds `extension`)
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifest {
    pub schema: SchemaTag,
    pub artifact_kind: ArtifactKind,
    pub name: ArtifactName,
    pub version: semver::Version,
    pub release_id: ReleaseId,
    pub publisher: Publisher,
    pub execution_class: ExecutionClass,
    pub target: TargetSpec,
    pub abi: AbiSpec,
    #[serde(default)] pub entrypoints: Vec<Entrypoint>,
    #[serde(default)] pub units: Vec<UnitFile>,
    pub files: Vec<FileEntry>,
    pub dependencies: Vec<Dependency>,
    pub privileges: serde_json::Value,     // validated by SEAM-16 schema
    pub resources: ResourceRequest,
    pub config: ConfigRef,
    pub build: BuildRef,
    pub sbom: InventoryRef,
    #[serde(default)] pub vex: Option<InventoryRef>,
    #[serde(default)] pub qualification_refs: Vec<QualificationRef>,
    pub license: LicenseInfo,
    pub development_only: bool,
    pub security_version: u32,
    pub total_size_bytes: u64,
    #[serde(default)] pub extension: Option<serde_json::Value>,
    #[serde(default)] pub extensions: BTreeMap<String, ManifestExtension>, // { critical, value }; unknown critical ⇒ reject
}
pub struct BuildRef { pub source_revision: GitRevision, pub source_tree_sha256: [u8; 32], pub lockfile_sha256: [u8; 32],
                      pub toolchain_rustc: Option<String>, pub records: Vec<BuildRecordRef> }
pub struct BuildRecordRef { pub entrypoint: EntrypointName, pub path: RelPath }
pub use nv_stx_types::ArtifactDigest;          // declared in nv-stx-types (SEAM-02 §3.7b), re-exported here; text "sha256:" + 64 lowercase hex
pub struct FileEntry { pub path: RelPath, pub size: u64, pub sha256: [u8; 32], pub mode: FileMode,
                       pub encoding: Encoding, pub stored_size: Option<u64>, pub stored_sha256: Option<[u8; 32]> }
```

`ArtifactDigest` is declared in `nv-stx-types` (L0) and re-exported here. SEAM-02 §3.7b owns the Rust declaration and
its DM-CBE and JSON encodings; this seam owns its meaning and text form (the Artifact identity row above). L1
`nv-stx-config` (`HelperRequest`, `EffectiveConfig`, the §3.11 readiness record, `PlatformBom`) and
`nv-stx-console-proto` (SEAM-23) can therefore use it without an L1 → L2 edge. SEAM-16's release digest
(`nv-stx-extension-api`), SEAM-24, SEAM-26 and SEAM-13 use the same type. SEAM-01 §3.4 records the home [PROPOSED].
`ArtifactKind` (OD-DEP-09) is declared and encoded in SEAM-02 §3.7c (`nv-stx-types::artifact`, re-exported by
`nv-stx-package`); SEAM-19 keeps its meaning and the set of kinds (0.19, nv-stx's ruling for nv-stx4's WP-D1-03 task 2
slice 3a; no rename, no wire change) [PROPOSED].

### 3.15 Signatures, trust policy and verification

A digest identifies bytes, a signature identifies an authorized signer and provenance describes the admitted
build; all applicable checks are required and the expected signer/issuer and builder are checked, not mere
mathematical validity [ARCH] (DIST §2 L37; MKT §2 L66; MKT §13 L661). Build scripts never receive signing
keys; a separate signing step signs finalized digests after policy checks [ARCH] (DIST §2 L27).

**Signature envelope** [PROPOSED] (OD-DEP-08): DSSE envelopes in `signatures/*.dsse.json`.

| Envelope | `payloadType` | Payload | Signer |
|---|---|---|---|
| Release signature | `application/vnd.nv-stx.release-statement.v1+json` | `{ artifact_digest, artifact_kind, name, version, security_version, release_id }` (JCS) | Publisher key admitted in the trust policy |
| Build provenance | `application/vnd.in-toto+json` | in-toto Statement, subject = `artifact_digest`, predicate = SLSA provenance (builder id, source revision, lockfile digest, toolchain) | Admitted builder identity |
| Revocation/freshness metadata | `application/vnd.nv-stx.trust-timestamp.v1+json` | `{ sequence, issued_at, expires_at, revoked_digests[], revoked_keys[], min_security_version{name→u32} }` | Trust-root key |

Envelope encoding [PROPOSED] (OD-DEP-08 (a), closed in draft 0.4; `schemas/formats/dsse-artifact-statement.v1.schema.json`):
each `signatures/NNN.dsse.json` is `{ payloadType, payload, signatures: [{ keyid, sig }] }` with standard base64
(padded) `payload` and `sig`; signatures are over the DSSE v1 pre-authentication encoding
`PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body` (decimal byte lengths). The release-statement
payload is the JCS form of `{ schema: "nv-stx.release-statement.v1", artifact_digest, artifact_kind, name, version,
security_version, release_id }`, and every field must equal the manifest's. The provenance payload is an in-toto
Statement v1 with one subject whose `digest.sha256` is the artifact digest's hex and a SLSA provenance v1 predicate
naming `runDetails.builder.id` and `buildDefinition.externalParameters.{source_repository, source_revision}`. The
trust timestamp is never shipped inside an `.nvx`; the trust route accepts it into `TrustPolicy.freshness`.

[PROPOSED] (#2158 13c989b41 and #2166 df1ea123f, lane nv-stx3, F3 of #2150; SEAM-19 owner conditions, 13 November
2026) **Freshness only from a trust-root-signed timestamp** (INV-DEP-11). `TrustPolicy.freshness`, the revocation
state step 12 judges, changes through the two trust PUT routes only with a verified trust timestamp, and on those
routes its `sequence` never goes back.
- **Carriage.** Both trust PUT routes, the card's `PUT /v1/system/trust` (SEAM-17 §3.12) and the console's `S/trust`
  (SEAM-23 §3.16.4), take the envelope in the header `X-Nv-Stx-Trust-Timestamp` as unpadded base64url.
- **Recovery is not covered.** The node-root break-glass verb `POST /local/v1/trust/reprovision` (`nv-stxctl trust
  reprovision`, `PackageHost::reprovision_trust` in `services/nv-stx-agent/src/mgmt/package.rs`) replaces the whole
  policy, `freshness` included, with no timestamp and no `sequence` check: only parse, admissibility, an unchanged
  class and a higher generation. A node root reprovisioning from an older policy file can therefore roll `freshness`
  and its revocation lists back; it is node-root authorised, the same model as rotation below.
- **Verification.** `nv_stx_package::trust::verify_trust_timestamp(envelope, roots)` requires:
  - the exact `payloadType`;
  - every signature by a listed root, verifying over PAE (an unknown key or a bad signature refuses the envelope);
  - the strict `nv-stx.trust-timestamp.v1` body, with unknown members refused.
- **Acceptance.** The verified block must equal the policy's `freshness`, and its `sequence` must be above the stored
  one (`DEP_ROLLBACK_REFUSED`).
- **Which roots.** A changed block verifies against the STORED policy's roots. A rotation is therefore two PUTs: the
  new roots with `freshness` unchanged, then the new root's timestamp.
- **Clock.** The +300 s `issued_at_s` bound applies on qualified trusted time. Without it, only that bound is skipped,
  with a WARN and the audit clock `unqualified`.
- **Re-signing.** `tools/signing/nvx-sign.py timestamp` re-signs a policy's timestamp with its key set's root
  (`packaging/trust/SIGNING-ROOTS.md`, "Freshness re-sign").

[PROPOSED] (operator ruling M1, 13 November 2026) **The trust model.** Trust-root rotation is node-admin authorised:
the two-step PUT that replaces the roots is a node-admin action, as setting the trust policy already is. The trust
timestamp (`X-Nv-Stx-Trust-Timestamp`) guards against replay and rollback of an older trust snapshot. It does not guard
against a hostile node admin, who can rotate to roots of their own and sign their own freshness. **Recorded future
hardening (no code today, no OD number):** cross-signed rotation, in which the old roots sign the new ones.

[PROPOSED] (#1613, WP-D3-29 task 3; rulings of lane nv-stx3 as SEAM-19 co-owner; on main at c7baa7276) A `profile`
artifact's pins are its manifest `dependencies[]` entries (§3.14 table: name, `artifact_kind`, `artifact_digest`);
`nv-stxctl plugins import-dir` matches every bundled `.nvx` against them by digest, name and kind (SEAM-23 §3.16).
The trust timestamp envelope has no card route of its own. `PUT /v1/system/trust` takes it only as the
`X-Nv-Stx-Trust-Timestamp` header of a whole-`TrustPolicy` PUT (since #2166, above). A card-direct offline bundle's
envelope is shape-checked by `import-dir` and not sent: its reason line names `nv-stxctl trust update --timestamp`. The
card's step 12 freshness check runs against the policy already in force.

Algorithms: ECDSA P-256/SHA-256 and Ed25519 through `aws-lc-rs`; ML-DSA-65 reserved as an optional second
signature [PROPOSED] (OD-DEP-08). Signature bytes: Ed25519 the raw 64 bytes; ECDSA P-256 ASN.1 DER (Cosign-compatible);
ML-DSA-65 rejected until a trust-policy generation admits it. Public keys in the trust policy: Ed25519 raw 32 bytes,
P-256 SEC1 uncompressed 65 bytes, with `fingerprint = "sha256:" + hex(SHA-256(public key bytes))`. Key IDs match
`[a-z0-9][a-z0-9._-]{0,63}`; the prefix `fixture-` is reserved for golden fixtures and tests (MASTER_PLAN F83,
INV-DEP-52): a `production` or `pre-release` trust policy listing such a key is invalid, a card never accepts a
`fixture`-class policy, and `xtask dist` refuses an artifact that names a `fixture-` key (SEAM-01 CT-WS-06, requested). The actual algorithm of every accepted signature is recorded in the
`VerificationRecord` [PROPOSED], by analogy with the architecture's rule that actual hardware-signature algorithms
are recorded independently of PQ transport (MVP §3 L280, which concerns device evidence, not artifact signatures).

**Signing step contract** [PROPOSED] (the architecture fixes the rules; no seam defines the signer interface, so
DEP does): the signer is a separate service from the builder and accepts only `{ artifact_digest, manifest,
provenance envelope }`. It verifies that the provenance subject equals `artifact_digest`, that the builder is
admitted for the source repository and that the required release checks passed, then emits the release DSSE
envelope; it never receives build inputs, never runs build scripts and its keys never reach the build
environment [ARCH] (DIST §2 L27; PDE §5 L105). Development success never promotes an artifact's trust: a build
that ran unsigned enters the normal release test/review/signing pipeline as a new signing request, and a
console or tenant can never turn an untrusted binary into an approved release by wrapping or re-signing it
[ARCH] (PDE §5 L107; DIST §2 L37).

**Trust policy record** (host journal record type `0x8011`, §3.20; changed only through the separately authorized and
audited trust route of SEAM-17, `/v1/system/trust` [ARCH] (DIST §4 L121; ADMIN §4 L140)):

```rust
// crates/nv-stx-package/src/trust.rs (sketch; schemas/formats/trust-policy.v1.schema.json)
pub struct TrustPolicy {
    pub policy_class: PolicyClass,                  // Production | PreRelease | Fixture (F83; a card never accepts Fixture)
    pub generation: u64,
    pub roots: Vec<TrustKeyRef>,                    // sign revocation/freshness metadata
    pub publishers: Vec<PublisherRule>,             // { publisher_id, keys: Vec<TrustKeyRef>, allowed_kinds, allowed_classes }
    pub builders: Vec<BuilderRule>,                 // { builder_id, keys: Vec<TrustKeyRef>, allowed_source_repos }
    pub freshness: FreshnessState,                  // last accepted trust timestamp
    pub freshness_max_age_s: u32,                   // production revocation freshness bound (M0 value)
    pub anti_rollback: BTreeMap<ArtifactName, u32>, // minimum security_version per artifact name
}
/// Package-trust signing key (publisher, builder or trust-root key). Not SEAM-15's `KeyRef`, the KMS key reference.
pub struct TrustKeyRef { pub key_id: String, pub alg: SigAlg, pub public_key: Vec<u8>, pub fingerprint: [u8; 32] }
pub enum SigAlg { EcdsaP256Sha256, Ed25519, MlDsa65 }
```

Initial trust for the very first core bootstrap comes from operator-provisioned anchors
(`/etc/nv-stx/trust/` or the PDK bootstrap tool's trust store), never from inside the package being verified
[PROPOSED]; the bootstrap package is verified through the normal trust policy before it is enabled
[ARCH] (PDE §2 L27; DIST §2.2 L69).

Built-in pre-release anchors [PROPOSED] (#1078, WP-D0-02 task 4):
- The core package installs `packaging/trust/pre-release.trust-policy.json` read-only (0444) at
  `/usr/lib/nv-stx/core/share/trust/policy.json`.
- The agent reads the operator policy `/etc/nv-stx/trust/policy.json` whenever it exists.
  - An operator policy that cannot be read or parsed, or that INV-DEP-52 does not admit, means no trust policy (fail
    closed); the built-in policy is never consulted.
  - The built-in policy is read only when the operator file is absent (`NotFound`).
- INV-DEP-52's admissibility filter (`admissible_policy`) applies to both, so a fixture-class anchor shipped by
  mistake is dropped in a default build.
- These are anchors from inside the core package, not from the package being verified, so the rule above holds.

**Verification policy** is computed per verification and never accepted from a request:

```rust
// crates/nv-stx-package/src/verify.rs (sketch)
pub enum AdmissionMode {
    Production,
    Development { epoch: DevelopmentEpoch },     // only from the persisted DevelopmentModeRecord (§3.21)
}
pub struct VerificationPolicy<'a> {
    pub mode: AdmissionMode,
    pub trust: &'a TrustPolicy,
    pub platform: &'a PlatformFacts,              // card triple, CPU features, glibc, kernel, OS/BSP, DOCA, SKU (forms: "Version facts")
    pub installed_abis: &'a AbiInventory,
    pub budgets: &'a StagingBudgets,
}
impl VerificationPolicy<'_> {
    /// allow_unsigned is derived, never stored or settable (ADMIN §9.5 L344).
    pub fn allow_unsigned(&self) -> bool { matches!(self.mode, AdmissionMode::Development { .. }) }
}

pub struct VerificationRecord {                  // journal record 0x8030 (§3.20); schemas/formats/verification-record.v1.schema.json
    pub artifact: ArtifactDigest,
    pub kind: ArtifactKind,
    pub name: ArtifactName,
    pub version: semver::Version,
    pub mode: AdmissionModeTag,                  // "production" | "development"
    pub development_epoch: Option<DevelopmentEpoch>,
    pub signature_status: SignatureStatus,
    pub provenance_status: ProvenanceStatus,
    pub signers: Vec<VerifiedSigner>,            // key_id, alg, publisher_id
    pub builder: Option<String>,
    pub trust_generation: u64,
    pub trust_timestamp_sequence: Option<u64>,
    pub platform_match: PlatformMatch,           // which facts were compared
    pub verified_at_journal_seq: u64,
    pub verifier_version: String,
}
pub enum SignatureStatus { Verified, NotRequiredDevelopment }      // "verified" | "not_required_development" (PDE §3 L62)
pub enum ProvenanceStatus { Verified, Unverified }                 // "verified" | "unverified" (PDE §3 L62)
```

Verification steps, in order; each failure stops verification with the listed code [ARCH] for the checks
(ADMIN §1.3 L72; DIST §2.1 L53; DIST §4 L117-L123; PDE §3 L62), order and codes [PROPOSED]:

| # | Check | Production | Development | Code on failure |
|---|---|---|---|---|
| 1 | Upload bound to authenticated authority, target node, expected digest and generation (SEAM-17/23) | ✔ | ✔ | `DEP_UPLOAD_UNBOUND` |
| 2 | Container layout while streaming (entry types, names, order, counts, sizes, encodings) | ✔ | ✔ | `DEP_ARTIFACT_LAYOUT_INVALID` |
| 3 | Manifest core schema (`schemas/formats/artifact-manifest.v1.schema.json`), plus the `extension` object and the `privileges` field against SEAM-16's `schemas/records/ext-package-manifest.v1.schema.json` (SEAM-16 §3.6 V3); `extension_version` supported; no unknown required field, `required_features` entry, critical `extensions` entry, hook, capability or profile; a `units[]` name other than `.service`, `.socket`, `.slice` or `.path` (so no systemd timer, CT-DEP-48). Since 0.18 both verifiers run the SEAM-16 half for a `plugin` or `provider` artifact as SEAM-16 0.10 §3.6 V3 states it (`privileges` and a present `extension` against the schema, then any `required_features` entry and any critical `extensions` entry refused); other kinds keep `privileges = {}`, checked at step 8 | ✔ | ✔ | `DEP_MANIFEST_UNKNOWN_REQUIRED` |
| 4 | Every file digest; whole-artifact digest equals the reserved expected digest; the build-record binding (below) | ✔ | ✔ | `DEP_ARTIFACT_DIGEST_MISMATCH` |
| 5 | Target: the (profile, triple) pair, the node's facts and host class, the profile match (§3.28.2, 0.17); triple, CPU features ⊆ node features, `glibc_max` ≤ node glibc, `kernel_min` ≤ node kernel, OS/BSP, SKU, DOCA, every version read strictly ("Version facts" below, 0.32); every ELF entrypoint's `e_machine` is the triple's, and its highest `DT_VERNEED` `GLIBC_` version is at most the node's glibc and the manifest's and build record's `glibc_max` | ✔ | ✔ | `DEP_TARGET_MISMATCH` |
| 6 | ABI versions against the inventory of the policy's ABI basis: at staging (upload completion) the platform release's host ABIs; at installation the installed host and services ("ABI basis" below; #1126) | ✔ | ✔ | `DEP_ABI_INCOMPATIBLE` |
| 7 | Dependencies present and admitted, or supplied, at exact digests. Before that, for a core-kind artifact on a `generic-host` target, the vendor-pins rule of §3.28.2 (#2040, #2042) | ✔ | ✔ | `DEP_DEPENDENCY_MISSING`; `DEP_PRIVILEGE_EXCEEDED` (vendor-pins rule, reported at step 7) |
| 8 | Privilege ceiling for the class, then resources. For an artifact carrying an `extension` object (`artifact_kind` `plugin` or `provider`, SEAM-16 §3.4.2), SEAM-16's extension checks V8 (extension part), V9, V10, V11 and V12 run here in that order and are the privilege-ceiling check (SEAM-16 §3.6); for any other `artifact_kind`, `privileges` must lie within the ceiling of its `execution_class`, and a `.path` trigger unit is within only the `core` kind's ceiling (0.9, INV-DEP-49, CT-DEP-48). V8's extension part (SEAM-16 §3.6.1, 0.19) reads only the `DT_NEEDED` names row 9's bounded capture already holds and the first four decoded bytes of every file, so it adds no bound. Then resources must fit the staging budget and preset | ✔ | ✔ | `EXT_PACKAGE_REJECTED` with a SEAM-16 subcode (extension artifacts); `DEP_PRIVILEGE_EXCEEDED` (other kinds only); `DEP_PRESET_UNFIT` |
| 9 | Source-only content (`.crate`, `.rs`, `Cargo.toml`, source tree), build hooks, install scripts, an entrypoint that is not an ELF; and, read from the entrypoint's bytes (never the build record) within a bounded capture (the first 256 KiB plus `PT_DYNAMIC` of at most 64 KiB, no second full copy): a `PT_INTERP` other than `/lib/ld-linux-aarch64.so.1`, a `DT_NEEDED` interpreter runtime (`libpython*`, `libperl*`, `libruby*`, `libnode*`, `liblua*`, `libtcl*`, `libjvm*`), or a dynamic section that is malformed or lies outside that capture (refused, never skipped). Every artifact kind, `third-party-runtime` included: such a runtime is built without an embedded interpreter (0.9, INV-DEP-10, CT-DEP-48) | reject | reject | `DEP_SOURCE_ARTIFACT_REJECTED` |
| 10 | Release signature by an admitted publisher key for this kind/class (outcome rules below) | required | optional (verified and recorded if present) | `DEP_SIGNATURE_REQUIRED`, `DEP_SIGNER_NOT_TRUSTED` |
| 11 | Builder provenance: subject = digest, builder admitted, source repo allowed, every bound build record clean (`source.dirty = false`) | required | not required (`unverified`; `verified` when a present envelope passes) | `DEP_PROVENANCE_INVALID` |
| 12 | Revocation freshness: `issued_at_s ≤ now ≤ expires_at_s` and `now - issued_at_s ≤ freshness_max_age_s`; digest and keys not revoked | required | revocations still enforced when known | `DEP_REVOCATION_STALE`, `DEP_ARTIFACT_REVOKED` |
| 13 | `security_version ≥ anti_rollback[name]` | required | required | `DEP_ROLLBACK_REFUSED` |
| 14 | `development_only == false` | required | no | `DEP_DEV_ONLY_ARTIFACT` |
| 15 | Persist `VerificationRecord` and the staged state in one journal append | ✔ | ✔ | `MGT_LOCAL_PERSIST_FAILED` when the batch is refused before its first write (SEAM-17 §3.8; §6); (0.28) a failed `write()` or `fdatasync()` is SEAM-20 `ERR_OUTCOME_UNKNOWN` with a `ReconcileRef::Operation` (§3.20) |

Step 2 needs only the shape of `files` (string `path`, integer `size`, `encoding`, and `stored_size` for `zstd`); a
malformed `files` table is `DEP_ARTIFACT_LAYOUT_INVALID`, and the full manifest schema is step 3 [PROPOSED].

**Build-record binding** (step 4, INV-DEP-51) [PROPOSED]: for every `build.records[i]` the record file is listed in
`files` (so `artifact_digest` binds its bytes), is at most 64 KiB, is a SEAM-01 `nv-stx.workspace.build-record.v1` document conforming to that whole schema, and its
`binary.sha256` equals the decoded SHA-256 of the named entrypoint's file; its `source.revision`,
`source.tree_sha256`, `lockfile_sha256` and `toolchain.rustc` equal the manifest `build` projection. A mismatch is
`DEP_ARTIFACT_DIGEST_MISMATCH`. A dirty-tree record is accepted in development and refused in production at step 11.
"The whole schema" is the current SEAM-01 version's, including SEAM-01 0.6's optional `artifact_kind` (`bin` when
absent). A record with `artifact_kind = "example"` is test tooling built with `xtask dist --example`. It is
schema-valid but never packaged (SEAM-01 INV-WS-50), so it is `DEP_ARTIFACT_DIGEST_MISMATCH` at step 4 in both modes
(INV-DEP-56, CT-DEP-69), and `nv-stx-plugin pack` refuses to produce one [PROPOSED] (0.7).
A record's optional `deployment_profile` (SEAM-01 0.14 §3.22) must equal the manifest's `target.deployment_profile`,
absent meaning `bluefield` on both sides; otherwise `DEP_ARTIFACT_DIGEST_MISMATCH` (§3.28.2) [PROPOSED] (0.17).
The release signature binds `artifact_digest`, the manifest binds each record's bytes, and each record binds its
binary's digest and source, so a signed release names exactly the binaries the admitted builder produced.

**A `cdylib` record on a native-dependency, as built** [PROPOSED] (#4027 a786966553, CP-012 EC packaging PR 2; the
SEAM-19 owner's ruling (A), nv-stx, 23 November 2026: no signed-manifest change; SEAM-01 `artifact_kind = "cdylib"`,
#4019). A build record with `artifact_kind = "cdylib"` is admitted only on a `native-dependency`, else
`DEP_ARTIFACT_DIGEST_MISMATCH` at step 4 (`crates/nv-stx-package/src/verify.rs:1258-1276`). It must be the
artifact's one record and its `entrypoint` is the manifest `name` (a native-dependency has no entrypoints); the
manifest lists no entrypoint, no executable file and nothing under `bin/`; the payload holds exactly one ELF, at
`lib/*.so`, and the record's `binary.sha256` binds that file (all `DEP_ARTIFACT_DIGEST_MISMATCH`); the library must be
an ELF64 little-endian `ET_DYN` of the manifest triple's machine and the record built for the manifest triple (both
`DEP_TARGET_MISMATCH`) (`cdylib_library`, `verify.rs:2020-2090`). Step 11 admits a cdylib record only with build type
`xtask-dist`, never `native-cmake` (`verify.rs:2138-2142`). The rule fires only on a cdylib record: a
native-dependency with no record (R37) or with entrypoints and `bin` records is unchanged, and a verifier before
#4027 refuses a cdylib package at step 4 (an unknown `artifact_kind`), the accepted behaviour. The producer is
`cargo xtask package-native-dep --nvx --name cp-012-ec --dist DIR` (`tools/xtask/src/cdylib_nvx.rs:1-20`): one
`dist --cdylib` output packed unsigned, `lib/lib<crate>.so` 0444 beside its record, SBOM, unsafe inventory and the
configless descriptor, class `data-service`; it refuses (`check_dist`) a record that is not a clean, non-development
release cdylib record of the package binding the library, SBOM and inventory, a `DT_NEEDED` outside the base set, and a library that is not an ELF64 LE `ET_DYN` of the record's
target. `tools/fixture-ref/nvx.py` applies the same rule (#4033).

**Version facts** (step 5, INV-DEP-12) [PROPOSED] (0.32). Every version step 5 compares is read strictly, and a value it
cannot read is `DEP_TARGET_MISMATCH` in both modes, never a number. Before 0.32 the Rust verifier read an unparsable
part as the largest number, so an empty or non-numeric node fact passed every target, and the reference raised.
- A **release version** is 2 to `n` dot-separated parts, each 1 to 9 ASCII digits, with no sign, space or empty part.
- **The node's kernel** (`PlatformFacts.kernel`) is the kernel release as the BOM's `os.kernel` and `uname -r` give it,
  the same value the §3.27 preflight compares (one probe snapshot; `nv-stx-config` `NodeFacts`). Its version is the
  release version (`n` = 4) before the first `-`. If a `-` is present, the rest must be non-empty and in
  `[A-Za-z0-9._+~-]`, and it is ignored: `6.8.0-1030-bluefield` reads as 6.8.0, and a prerelease `6.8-rc1` reads as
  6.8, so it meets a `6.8` minimum. `""`, `6.x`, `v6.8`, `6`, `6.8.0-` and `6.8.0+` are refused, the last only at an
  availability cost.
- **The node's glibc** (`PlatformFacts.glibc`) is a release version (`n` = 3) with no suffix, the
  `gnu_get_libc_version()` form (`2.39`).
- **The target's** `kernel_min` (`n` = 4) and `glibc_max` (`n` = 3) are read the same way, after step 3's grammar
  (`N.N` and `2.N`).
- **Comparison** is numeric part by part, and a missing trailing part reads as 0 (`6.8` = `6.8.0`).
- **Order and message:** the facts and targets are read after step 5's profile and consistency checks and before the
  field comparison, and the refusal message names the fact, never a node or manifest value.
- **OS, BSP, card and DOCA** stay exact matches against the node's fact as reported. `PlatformFacts.bsp` is the BOM's
  `os.bsp` form (`4.16.0.14075` on fsp01 r2), so a target label such as `BF-BSP-4.16.0` never matches it by prefix, by
  number or after normalisation (OD-DEP-35).
- Both verifiers (`verify.rs`, `tools/fixture-ref/nvx.py` reference v10) implement this rule from this text, and
  CT-DEP-11's goldens compare them.

**Step 10 outcome rules** [PROPOSED], in order: (1) no release envelope ⇒ `DEP_SIGNATURE_REQUIRED` in production,
`signature_status = not_required_development` in development; (2) a cryptographically invalid signature by a key the
policy lists ⇒ `DEP_SIGNER_NOT_TRUSTED` in both modes (tamper evidence); (3) no valid signature by a key admitted for
this `publisher.id`, `artifact_kind` and `execution_class` ⇒ `DEP_SIGNER_NOT_TRUSTED` in production and
`not_required_development` in development (a signature by a key absent from the policy is never recorded as
verified; under a `production` or `pre-release` policy a `fixture-` key is never admitted, F83); (4) a validly signed
statement whose fields differ from the manifest ⇒ `DEP_SIGNER_NOT_TRUSTED` (the signer did not sign this artifact).

Before activation the agent re-checks that the current `AdmissionMode` equals the one recorded at
verification; a development acceptance from an older epoch, or any development acceptance after the card has
left development mode, is refused with `DEP_MODE_EPOCH_STALE` [ARCH] (ADMIN §5.2 L200; DIST §4 L123).
Offline export/import uses this same mode-aware verification path and preserves the artifact digest and the
available trust evidence; an unsigned offline bundle is admissible only in development mode [ARCH] (DIST §4 L123;
ADMIN §1.3 L74). An artifact installed or restored during node recovery still needs current cluster admission
before it serves product requests [ARCH] (MKT §16 L712; CPD §1 L49).

**ABI basis** (#1126, lane nv-stx3; nv-stx ruling R2). [ARCH] Upload completion is verified staging only, and
execution needs a separately authorised installation (ADMIN §5.2 L200); the same verifier serves both modes (ADMIN
§5.2 L196). So step 6 reads one of two inventories, named by the verification policy (`VerificationPolicy.abi_basis`;
every caller states it, there is no default) [PROPOSED]:

| Basis | When | Inventory step 6 reads | Wire name |
|---|---|---|---|
| `PlatformRelease` | Staging: the upload complete path (SEAM-17 §3.14.2), which is inert | The host ABIs the nv-stx release defines, by `abi` key: `mgmt_api` (SEAM-17 §5 `MGMT_API_ABI`) and `worker_rpc` (SEAM-16 §3.4.2: `"<rpc_version>.0"` from `nv-stx-extension-api::nvwk::RPC_VERSION`) | `platform_release` |
| `InstalledHost` | Installation (`/v1/system/plugin-installations`, `/v1/system/service-upgrades`, core upgrades) | `PlatformFacts.installed_abis`: the agent binary's ABIs, plus `worker_rpc` only when a worker host (nv-stx-storage with the extension host, the data-service release) is installed | `installed_host` |

Installation re-checks every declared `abi` key against the installed host and refuses `DEP_ABI_INCOMPATIBLE` when
no compatible host is installed; a missing host is never "nothing to check" (fail closed, INV-DEP-12). A key the
selected inventory lacks refuses on either basis. The `0x8030` record does not carry the basis (its payload bytes are
unchanged); the served upload view names it (SEAM-17 §3.14.2). Until the agent has an installation route, the
installation half is the verifier policy (`AbiBasis::InstalledHost`) and the agent's `installed_host_abis()`, which
detects no worker host in this build. Golden coverage: reference `tools/fixture-ref/nvx.py` v12, run key
`abi_basis`, files `abis-platform-release.json` and `platform-fixture-worker-host.json`, golden `plugin-worker-rpc`
(CT-DEP-11).

**Console precheck (target-independent)** [PROPOSED] (#1652, WP-D1-14, lane nv-stx4):
`nv_stx_package::verify_target_independent` (`crates/nv-stx-package/src/verify.rs`) runs the §3.15 steps over a
streamed artifact with no target.
- **Policy.** It takes a `PrecheckPolicy`: the console role's `AdmissionMode`, its `TrustPolicy` (required in
  production), trusted time, the reservation's expected digest and a byte bound (`max_bytes`; one more byte is
  `DEP_ARTIFACT_LAYOUT_INVALID`).
- **Steps.** Steps 5-8, which read the node's platform facts, ABI basis, ceilings and install authority, are skipped
  and reported `NotEvaluated`, never a pass. Steps 12-13 (revocation and freshness, anti-rollback) are also reported
  `NotEvaluated` when `policy.trust` is `None` (a development console with no `TrustPolicy`): their checks read the
  trust policy, so they never ran. Every step that runs keeps its order and its DEP code (the same `evaluate` as the
  card's `verify_stream`, with `target = false`).
- **Use.** The console runs it at upload completion (`services/nv-stx-console/src/api/packages.rs`, SEAM-23
  §3.16.3, nv-stx3's C-PRE-1..4). `Production` refuses an unsigned or `development_only` artifact, and a production
  precheck without trusted time fails closed at step 12.
- **Trust on a production console** (#2124, lane nv-stx, S4.26 slice 1). Uploads and imports take `policy.trust` from
  the console's stored `S/trust` policy (`precheck_trust`, `packages.rs` L546-559), and `now_unix_s` from the console's
  clock, read once per precheck. The policy is used only while `freshness` holds at that time (`verify`, L589-593,
  SEAM-23 INV-CON-53).
  - A stale or absent policy is no policy, so step 10 refuses: `CON_UNSIGNED_REJECTED` at step 10.
  - A store that cannot be read refuses the precheck with `ERR_DEPENDENCY_UNAVAILABLE`, never "no policy".
  - A PDK console passes no trust.
  - Tests: `production_precheck_admits_the_trusted_signer_and_refuses_wrong_signer_and_revoked` and
    `production_precheck_on_stale_or_absent_trust_fails_closed_at_step_10` (`packages.rs`).
- **Not authority.** The precheck is never authority (SEAM-23 INV-CON-20) and is not a verification record. Every
  card runs the full §3.15 itself.

Tests: `crates/nv-stx-package/tests/dev_pack.rs`.

**Migration, provider socket (#1383).** [PROPOSED] (lane nv-stx3 as SEAM-19 co-owner; XO ruling "document it, build no
migration", 10 November 2026) The core `.deb` ships `nv-stx-provider@.socket` since #1383 (26770d515): `package-core`
installs every `packaging/core/systemd/` unit at `/usr/lib/systemd/system/<unit>` (`tools/xtask/src/package_core.rs`).
An nv-stx-helper older than #1770 (d4ede83e5) accepts only `.service`, `.path` and `.slice` units in a core package, so
it refuses any core containing #1383 (`DEP_ARTIFACT_LAYOUT_INVALID`). The old helper logs only `status=78`, so this
cause is a strong hypothesis from the card's T9 run, not a decoded log. Such a node upgrades once by the manual
bootstrap: `dpkg -i` of the release's core `.deb`, then `systemctl daemon-reload` (c4e17be96). From then on the helper
(#1770 or later) upgrades normally. No production installs exist, so no automatic migration is built.

### 3.16 Core-only package

[ARCH] One signed ARM64 core-only package contains the minimal Rust host, the small CLI, mandatory runtime
dependencies and the service/configuration manifest; one supported package-manager/provisioning operation
installs it on an already qualified OS; offline verification/install and inventory/removal use normal host
tooling; it needs no firmware/BSP flash, container/Kubernetes stack, data volume, TiKV/PD, DOCA, Python/Node,
compiler, SDK, VM image or browser console (MVP §3 L183; CPD §1 L37; MKT §1 L29; PDE §2 L29).

| Content | Path | Size budget [PROPOSED] |
|---|---|---|
| `nv-stx-agent` (management host + node agent, built-in TLS/local authentication/signature verification) | `/usr/lib/nv-stx/core/bin/` | ≤ 36 MiB |
| `nv-stxctl` | same | ≤ 14 MiB |
| `nv-stx-helper` (prepare, typed actions, `core-update`) | same | ≤ 8 MiB |
| Units, slices, `sysusers.d`, `tmpfiles.d`, one SBOM and one build record per binary, supervision profile, example config, the shipped preset and BOM files (`share/presets/`, `share/bom/`, §3.9; 0.29) (the release manifest and its signature are outside the `.deb`; see "Container" below) | `/usr/lib/systemd/system/`, `/usr/lib/systemd/system-preset/`, `/usr/lib/nv-stx/core/share/` (with the `sysusers.d`/`tmpfiles.d` fragments; nothing in a boot-scanned directory, INV-DEP-01) (§3.9) | ≤ 2 MiB |
| Newly required shared libraries beyond the pinned base OS | none targeted; any `NEEDED` entry outside the base-OS manifest counts against the budget | ≤ 4 MiB |
| **Total uncompressed incremental installed bytes** | | **≤ 64 MiB** [ARCH] (MVP §3 L195) |

Excluded from the core-only package [ARCH] (MVP §3 L175, L195; MVP §23 L1736; PDE §2 L29; MKT §3 L119;
NVI §2 NVI-14 L107): plugins, providers, data-service releases, TiKV/PD, DOCA, the native shim, debug symbols,
source, the debugger, the PDK and SDK, model assets, heavy AI libraries, inference schedulers or CUDA runtimes,
an embedded console, and any data-plane initialization code path that runs at install or enable.

Prerequisites outside the package [ARCH]: bootstrap networking and firmware come from a prepared qualified OS
image or a supported out-of-band provisioning path, never from the management API or the package (MVP §15
L1029; ADMIN §9.4 L322). Vendor/OEM preinstallation on BF3/BF4 needs an authorized vendor/OEM image and exact
platform/support qualification; the OEM support policy itself is business qualification outside this seam, and
DEP owns only its technical consequences (dormant state, package contents, no resource commandeering) (MVP §3
L181; MKT §1 L31; CPD §1 L39). Disk or platform changes a provider needs are explicit later operations, never
side effects of installing or enabling the empty core (MVP §3 L183).

Container [PROPOSED] (OD-DEP-01): on Ubuntu-based BlueField OS images (the dev card runs Ubuntu 24.04.4 since 1 November 2026, operator decision D26), the
core-only release is published as one `.nvx` artifact whose payload is a Debian package
`nv-stx-core_<version>_arm64.deb` **with no maintainer scripts**; users and directories are declared in
`sysusers.d`/`tmpfiles.d` fragments under `/usr/lib/nv-stx/core/share/` and materialized by `nv-stx-helper prepare`
at first enable (`systemd-sysusers <file>`, then `systemd-tmpfiles --create <file>`), never by the boot units, so an
installed but never-enabled package creates no account and no directory (INV-DEP-01; #437 review, 0.24). Until
`prepare` implements this (the helper's WP), enabling the agent from this package is not supported. The bootstrap tool
verifies the `.nvx` (§3.15) and then installs the extracted `.deb` from a local file with the OS package
manager and no network sources. Other OS images are qualified per OS in M0.

Package details [PROPOSED] (0.24, WP-D0-02):

- **Architecture in the name.** The Debian architecture follows the manifest's `target.triple`: `arm64` for
  `aarch64-unknown-linux-gnu` and `amd64` for `x86_64-unknown-linux-gnu`. A `generic-host` x86_64 core (§3.28.2) is
  `nv-stx-core_<version>_amd64.deb`; `_arm64` in this section stands for either.
- **The release manifest and its DSSE are not in the `.deb`.** The `.deb` is the `.nvx` payload, and the manifest and
  its signature name the `.deb`'s digest, so the `.deb` cannot contain them. The bootstrap tool, or the updater for a
  core upgrade, keeps the verified `manifest.json` and `release.dsse.json` in `/var/lib/nv-stx/core/<artifact-digest>/`
  (§3.9). Recovery and inventory read them there.
- **The `.deb` dialect**, so a producer and an independent reader agree on the bytes:
  - an `ar` archive (`!<arch>\n`) with exactly three members, in order: `debian-binary` (`2.0\n`), `control.tar` and
    `data.tar`, both uncompressed (`dpkg` reads them since 1.17.6);
  - `control.tar` holds only `./control`: no `preinst`, `postinst`, `prerm`, `postrm`, `config`, `triggers`,
    `conffiles`, `md5sums` or other member. `md5sums` is optional for `dpkg`; the `.nvx` manifest already binds every
    payload byte by SHA-256, and MD5 would need a second hash library beside `aws-lc-rs` (SEAM-01 INV-WS-10).
    So installing the `.deb` never restarts `nv-stx-agent`: the updater owns the restart (OD-DEP-02; §3.6 "as
    built" step 7). A manual `dpkg -i` (bootstrap or recovery) is followed by an explicit agent restart and a check of
    the running binary (`/proc/<MainPID>/exe` not `(deleted)`, its SHA-256 equal to the installed file's), never
    `--version` of the file [PROPOSED] (XO-confirmed ruling of 8 November 2026; EX-D0-01 step 07, register row 197:
    an agent from the previous day kept serving after the package moved and answered 404 for the new build's routes);
  - `control` names `Package: nv-stx-core`, `Version`, `Architecture`, `Maintainer`, `Installed-Size` (KiB, rounded up),
    `Section`, `Priority` and `Description`. It has no `Depends`, because `NEEDED` stays within the base-OS allowlist
    (SEAM-01 INV-WS-09);
  - `data.tar` entries are ustar, owned by uid and gid 0 (`root`), sorted by path, with every parent directory listed,
    and with mtime equal to the source commit time (`SOURCE_DATE_EPOCH`);
  - modes follow §3.9: directories 0755, executables 0555, other files 0444; `/usr/bin/nv-stxctl` is the one symlink;
  - no debug file (`*.debug`), source or build input enters `data.tar` (the excluded list above).
- **The core `.nvx` around the `.deb`** is open: OD-DEP-34 asks how its manifest exposes the core executables to step 9
  while the payload is the `.deb` (recommended default (a): the binaries as entrypoints plus the `.deb`, and a
  byte-identity check before install). The pilot's interim follows (a) (#1068). `cargo xtask package-core --nvx`
  writes the unsigned core `.nvx`: `nv-stx-agent`, `nv-stx-helper` and `nv-stxctl` are its entrypoints, so step 9 sees
  their ELF facts, and the `.deb` rides beside them as `payload/<deb>`. It also writes `signing-request.json`. Nothing
  is signed on the builder: `tools/signing/nvx-sign.py` signs on the signing host and appends the release and
  provenance envelopes. The bootstrap tool's byte-identity check before install is still owed, so OD-DEP-34 stays
  open.
- **Installed bytes** are the sum of `data.tar` regular-file sizes, reported per budget row above, with `NEEDED`
  libraries outside the base-OS allowlist counted against their row (none are expected). A build whose total exceeds
  64 MiB, or whose row exceeds its budget, is refused off card (CT-DEP-41 build half).

Lifecycle of the package itself [PROPOSED] (local CLI verbs owned by SEAM-17; actions owned here):

| Action | Command (proposed) | Effect |
|---|---|---|
| Install (dormant) | `apt install ./nv-stx-core_<v>_arm64.deb` after verification | Files installed; units disabled; no process, listener, timer or traffic [ARCH] (MVP §3 L185) |
| Enable | `sudo nv-stxctl core enable` | Validates `node.toml`, enables `nv-stx-agent.service` and the helper/updater path units, starts the agent; first start creates identity [ARCH] explicit enable/claim (MVP §3 L183; MVP §15 L1017) |
| Disable (back to dormant) | `sudo nv-stxctl core disable` | Requires no running roles (or drains them first through the agent); stops and disables units; keeps state |
| Remove | `apt remove nv-stx-core` | Allowed only after `core disable` (no running role, provider or helper unit; `nv-stxctl` refuses otherwise and the package's absence of maintainer scripts means nothing stops roles implicitly); removes code; keeps `/var/lib/nv-stx` (identity, journal, floors) and the role release trees, which stay inert without the agent |
| Purge | `apt purge nv-stx-core` plus an explicit state-removal confirmation | Destroys local identity; console-side binding and revocation floors remain, so the card can only re-enroll as a new identity [ARCH] cannot silently reset to unclaimed (ADMIN §1.1 L36) |

### 3.17 Installation store and activation

Applies to every artifact kind except `core` [ARCH] core never uses `/plugin-installations` (ADMIN §1.1 L30).

| Local state (ADMIN §1.1 L36) | Per-card rollout state (DIST §5 L138) | Meaning on the card |
|---|---|---|
| – | `desired`, `downloading` | Console-side; card has an upload reservation |
| `staged` | `verified/staged` | `VerificationRecord` persisted; tree unpacked inert under `packages/staged/<digest>/` |
| `waiting-for-dependencies` | `waiting` | Exact dependency digests not yet installed/admitted |
| – | `installing` | Helper `InstallRelease` copying into `releases/<digest>/` |
| `active` | `active` | `active` link points at the release; generation persisted |
| `failed` | `failed` | Explicit reason code; previous active generation unchanged if failure preceded the switch |
| `removed` | `cancelled` / removed | Link removed; release tree eligible for deletion when unreferenced |

Activation [ARCH] is an atomic local generation transition after valid staging and safety checks
(DIST §5 L138). Mechanism [PROPOSED]:

1. Journal append `InstallationRecord { state: Activating, generation: n+1, artifact }`.
2. Helper `InstallRelease` (idempotent; re-hashes every file into `releases/<digest>/`).
3. Helper `ActivateGeneration` with the expected current generation `n` (a mismatch is refused, as every node
   mutation checks the local installation/configuration generation [ARCH] ADMIN §1.1 L34): create
   `active.tmp` → `rename(active.tmp, active)`; `fsync` the directory.
4. Journal append `InstallationRecord { state: Active, generation: n+1 }`.
5. Apply per the release's declared `apply` behaviour (framework rules may narrow it) [ARCH] (PCFG §2 L38;
   MKT §11 L543 drain/restart or qualified reload, never native hot-swap); mapping [PROPOSED]:
   `hot_reload` → supervisor `ApplyConfig` with no drain; `worker_restart` → cancel affected workers with their
   deadline, fence their grants/DMA, launch fresh workers from the new release; `service_restart` → `Drain`,
   `PrepareStop`, `UnitControl restart`, readiness gate (§3.19 step 6), `Resume`; `creation_only` → refused for
   existing instances (`DEP_APPLY_REQUIRES_RECREATE`). Code and memory of the previous release are reclaimed only
   after in-flight DMA has drained or been fenced [ARCH] (DIST §5 L140).

Crash recovery: on restart the agent compares the journal with the `active` link. Link at `n` and journal
`Activating n+1` ⇒ state `failed(before switch)`, nothing changed [ARCH] a failed transfer leaves the current
installation unchanged (DIST §5 L140). Link at `n+1` and journal `Activating n+1` ⇒ complete step 4 and
report `activation reconciled`. A failure after an authorized activation is reported as explicit
failure/recovery status, never an invented rollback [ARCH] (DIST §5 L140).

Retention [PROPOSED]: a release tree stays while any running process maps it, any in-flight transfer references
it, or any `active` link names it; then it is removed under the staging/cache capacity policy. Cache eviction
never frees an active executable mapping or in-flight transfer [ARCH] (DIST §4 L119). The framework retains no
obsolete versions for historical data [ARCH] (MKT §16 L718; MVP §20 L1448).

Plugin release withdraw [PROPOSED] (ruling of 20 November 2026, (i)-(iv) with amendments A-C, nv-stx3; as built by
#3432):

- **The request.** When the agent removes the last live plugin installation of an artifact, it journals a
  `WithdrawRelease` bound to the `removed` `0x8032` record, as `InstallRelease` is bound to an installed one
  (`services/nv-stx-agent/src/mgmt/installations.rs:2060`, `:2211`). The helper accepts it only for a `removed`
  plugin record whose artifact equals the request's (i) (`services/nv-stx-agent/src/bin/nv-stx-helper/withdraw.rs:76`).
- **(A) The marker.** The helper writes the empty marker `releases-withdrawn/<hex>` beside `releases/`, under the
  same state directory, and leaves `releases/<hex>/` in place (`withdraw.rs:46`, `:93`). Storage refuses a release
  with a marker at tenant-installation create and binding (`installations.rs:135`).
- **(B) Superseded.** The request is a no-op (`Superseded`) when an installed plugin record of the same artifact has a
  journal seq above the removed record's (`withdraw.rs:87`). The helper drains its requests in journal order.
- **(C) A reinstall.** A later `InstallRelease` of the artifact unlinks the marker once it has verified the release
  tree (`services/nv-stx-agent/src/bin/nv-stx-helper/install.rs:61`; `withdraw.rs:141`).
- **(β) No removal while a same-release install is pending** [PROPOSED] (ruling (β) of 21 November 2026, nv-stx3; as
  built by #3452). The agent refuses the `DELETE` of a plugin installation with `ERR_FAILED_PREREQUISITE` (retry
  `after_change`, once it settles) while any other installation of the same artifact digest is install-pending: its
  record is `installed` and its create operation is still `running` or `awaiting_reconciliation`. After an agent
  restart, `awaiting_reconciliation` stays pending until the start-time reconcile settles it. A refused `DELETE`
  journals nothing and queues nothing for the helper (`installations.rs:2539`, `pending_sibling` at `:869`). So at
  removal time a **live** installation is one that is installed with a settled `succeeded` create, and the agent's count
  of live installations decides whether `WithdrawRelease` is queued; (B) and (C) are unchanged. Why: a successful plugin
  `InstallRelease` journals only its operation's `succeeded` rev, and the record keeps the create's seq, while (B)
  reads only the journal fold; a pending installation's `InstallRelease` drains before a later withdraw, so without (β)
  a settled, installed installation would have its release withdrawn. The alternative (α), journalling a fresh
  installed record when `InstallRelease` succeeds, was rejected: it keeps a race between the helper's drain and the
  agent's journal write.

### 3.18 Core upgrade

[ARCH] Node-scoped `/v1/system/upgrades` with `artifact_kind=core`, a staged artifact digest, the expected
core/mode generation and operation status; built-in host function with zero providers; `POST` plans against an
already staged immutable core artifact, `/start` begins, `/cancel` only before an unsafe boundary; checks
target identity, CPU/BSP/ABI, expected core/configuration/mode generations, signature policy, resources and
required drain; a lazily launched trusted updater persists its journal and replaces/restarts the core through
OS supervision; node/console identity, revocation floors and durable development mode are preserved; interrupted
operations reconcile by stable IDs and the digests actually loaded (ADMIN §1.1 L30, L38; COV §2 L60).

```rust
// services/nv-stx-agent/src/upgrade.rs (sketch). The journal record 0x8041 is the payload of §3.18.1, encoded and
// decoded by `nv_stx_config::upgrade_record` (0.23); whether the unsafe boundary has passed is derived from `state`
// (§3.18.1 state table), never stored.
pub struct CoreUpgrade {
    pub upgrade_id: OperationId,
    pub artifact: ArtifactDigest,               // staged, verified core artifact (payload key 2, to_digest)
    pub from_artifact: ArtifactDigest,          // currently loaded core (payload key 3, from_digest)
    pub expected_core_generation: u64,
    pub expected_config_generation: ConfigGeneration,
    pub expected_development_epoch: DevelopmentEpoch,   // OD-DEP-12
    pub state: CoreUpgradeState,
}
pub enum CoreUpgradeState {
    Planned, Started, Draining, Installing /* unsafe boundary */, Restarting,
    Committing, Completed, Cancelled, FailedBeforeBoundary { code: DepCode },
    ActivationUncertain, FailedAfterBoundary { code: DepCode }, RevertedUncommitted,
}
```

```mermaid
sequenceDiagram
  participant C as Console / nv-stxctl
  participant A as nv-stx-agent (old)
  participant U as nv-stx-updater (oneshot, root)
  participant N as nv-stx-agent (new)
  C->>A: POST /v1/system/upgrades {artifact_kind: core, digest, expected generations}
  A->>A: re-verify (§3.15) + generation/mode/resource checks → Planned
  C->>A: POST /{id}/start
  A->>A: journal Started; drain roles if the plan requires it
  A->>U: updater request core-update (journal_seq, expected epoch)
  U->>U: re-verify digest + epoch; updater step journal "installing" (unsafe boundary)
  U->>U: install payload with the OS package manager from the local file
  U->>A: systemctl restart nv-stx-agent
  N->>N: startup; compute SHA-256 of /proc/self/exe; compare with manifest
  N->>N: journal Committing → Completed (core_generation+1) once management-ready
  N-->>C: channel reconnect; operation status Completed with loaded digest
  Note over U,N: no readiness within health_gate_s and not committed ⇒ ActivationUncertain / FailedAfterBoundary reported; reinstalling from_artifact only on an explicit operator request (RevertedUncommitted, OD-DEP-03)
```

| Rule | Tag |
|---|---|
| Upload or restart success is never reported as completed activation; completion requires the new process to report the expected loaded digest | [ARCH] (DIST §2.2 L71; ADMIN §1.1 L38) |
| `cancel` is refused once the unsafe boundary has passed, that is in every state whose "Boundary passed" cell in §3.18.1 is yes (`DEP_UNSAFE_BOUNDARY_PASSED`) | [ARCH] (ADMIN §1.1 L38) |
| Development unsigned core debug builds use this same operation, only after local development enablement and bound to the current epoch | [ARCH] (ADMIN §9.5 L330; DIST §2.2 L69) |
| Older `security_version` is refused (anti-rollback). A new core that never reaches readiness is reported as explicit failure/recovery status; it is never reverted automatically. Reinstalling the uncommitted `from_artifact` is a separate, explicitly requested and audited recovery operation, refused if that digest is below the current anti-rollback floor; because the failed core's APIs may be unavailable, it runs through the supported bootstrap/provisioning path (operator-authorized SSH or out-of-band provisioning installing the previously verified core package, §3.16), and the restarted core reconciles the updater step journal (§6) | [ARCH] rollback/freeze protection (MKT §13 L667) and revocation floors preserved across core upgrade (ADMIN §1.1 L38); failure after an authorized activation follows explicit failure/recovery status, not an invented rollback (DIST §5 L140; CPD §6 L255); explicit revert operation [PROPOSED] (OD-DEP-03) |
| The built-in core-upgrade path is separate from CP-023 cluster rollout | [ARCH] (ADMIN §1.1 L38) |
| Console interruption during a core update is expected; reconcile the same operation and loaded digest after reconnect | [ARCH] (DIST §2.2 L71) |
| The agent's start is `PackageHost::start_core_update` (WP-D1-03, #1473): the staged record must be served and eligible and of kind core; one unsettled `0x8041` at a time; a plan with any Fail check is journalled `failed_before_boundary` (the first failing check's code) and nothing is queued; all-pass → `started`, and the updater request names its seq. Checks with no source yet (`cpu_bsp_abi`, generations, resources, drain) fail `DEP_NOT_READY`. The local entry is SEAM-17's `POST /local/v1/core/update` on `agent.admin.local` | [PROPOSED] (#1473) |

#### 3.18.1 The `0x8041 CoreUpgrade` payload, version 1

[PROPOSED] (0.23; nv-stx owner rulings D1-D4 and (a)-(g), 2 November 2026; home agreed with nv-stx3, who builds
nv-stx-agent.)
- **Codec:** `nv_stx_config::upgrade_record`, the only encoder and decoder of this payload. The journal store calls
  its `encode` and `decode` for record type `0x8041`, and nothing under `services/nv-stx-agent` reads the bytes
  itself. It uses SEAM-02 §3.16b's `nvstx-dcbor-v1` through `nv-stx-dcbor`: the L1 edge
  `nv-stx-config` → `nv-stx-dcbor` (SEAM-01 §3.3).
- **Encoding:** an `nvstx-dcbor-v1` map with uint keys, decoded strictly (SEAM-02 §3.16b D1-D6) with the cap
  `MAX_CAP`, the journal's `payload_len` bound. `payload_version` is 1.
- **Refusals:**
  - an unknown key, at the top level, is refused;
  - adding a field means `payload_version` 2;
  - a `payload_version` other than 1 is a typed refusal, never a panic, so the journal goes `ReadOnly` (§3.20; §5);
  - `encode` refuses a record that `decode` would refuse, so the codec never writes a payload it cannot read
    (INV-DEP-62).
- **Schema:** `schemas/records/dep/host-journal-dep.v1.cddl`.
- **Fixtures:** the golden vectors in `crates/nv-stx-config/tests/vectors/core-upgrade-v1.txt` come from the
  independent reference `tools/fixture-ref/core_upgrade_ref.py`, written from this text on `dcbor_ref.py`. They are
  never generated by the codec (CT-DEP-76).

| Key | Field | CBOR | Rule |
|---|---|---|---|
| 1 | `upgrade_id` | bstr, 16 bytes | a SEAM-02 `OperationId`, decoded through `OperationId::from_bytes`: all-zero is refused (SEAM-02 §3.2, INV-DM-24) |
| 2 | `to_digest` | bstr, 32 bytes | the staged core's `ArtifactDigest` (SEAM-02 §3.7b) |
| 3 | `from_digest` | bstr, 32 bytes | the loaded core's `ArtifactDigest` when the plan was made. All-zero = "bootstrap core, digest unknown"; after the first completed upgrade it is the previous completed `0x8041`'s `to_digest`; the sentinel never matches or satisfies a digest comparison (owner ruling (a), 8 November 2026, XO approved; #1473) [PROPOSED] |
| 4 | `expected_core_generation` | uint | the journal `core_generation`; 0 allowed |
| 5 | `expected_config_generation` | uint ≥ 1 | SEAM-02 `ConfigGeneration` |
| 6 | `expected_development_epoch` | uint ≥ 1 | `DevelopmentEpoch` |
| 7 | `state` | uint 1..13 (13 since #3905) | a code of the state table below |
| 8 | `dep_code` | tstr matching `DEP_[A-Z0-9_]+` | present if and only if `state` is `failed_before_boundary` (9) or `failed_after_boundary` (11) |
| 9 | `drain` | map | `{1: 1}` for not required, or `{1: 2, 2: deadline_s}` for required with `deadline_s` in 1..2^32−1. Any other key or mode is refused |
| 10 | `checks` | array of exactly 6 | in the order of the SEAM-17 plan-check partition. Each is `[name_code, result]` or `[name_code, result, detail]`: `name_code` equals its 1-based position (code table below), `result` is 1 (pass) or 2 (fail), and `detail` is a non-empty tstr of at most 1024 bytes |
| 11 | `loaded_digest_after_restart` | bstr, 32 bytes | required in `committing`, `completed` and (#3905) `superseded_by_loaded` (`crates/nv-stx-config/src/upgrade_record.rs:192-200`); optional in `failed_after_boundary`, `activation_uncertain` and `reverted_uncommitted`; forbidden in every other state |

Keys 1-7, 9 and 10 are required. `unsafe_boundary_passed` is not stored: it is the state table's last column.

**State codes.** This table owns the codes. It is append-only, and no code is 0. SEAM-17's `state` wire strings map
to it by name, and no code is derived from another seam's ordering:

<!-- core-upgrade-state-codes:start -->
| Code | State | Boundary passed |
|---|---|---|
| 1 | `planned` | no |
| 2 | `started` | no |
| 3 | `draining` | no |
| 4 | `installing` | yes |
| 5 | `restarting` | yes |
| 6 | `committing` | yes |
| 7 | `completed` | yes |
| 8 | `cancelled` | no |
| 9 | `failed_before_boundary` | no |
| 10 | `activation_uncertain` | yes |
| 11 | `failed_after_boundary` | yes |
| 12 | `reverted_uncommitted` | yes |
| 13 | `superseded_by_loaded` | yes |
<!-- core-upgrade-state-codes:end -->

**Check name codes.** A check's code is its position in SEAM-17's plan-check partition. Read it from there: 1
`target_identity`, 2 `cpu_bsp_abi`, 3 `generations`, 4 `signature_policy`, 5 `resources`, 6 `drain`. A new check
appends a code and needs `payload_version` 2.

[PROPOSED] (#1693 WP-D1-03 T6a and #1700 WP-D1-03 task 1, lane nv-stx4; owner-approved) **The card's plan-check
sources as built** (`services/nv-stx-agent/src/upgrade/sources.rs`, `CardSources`, replacing `NoSources`). Every
source fails closed: an absent, unreadable or malformed input fails the check (plan) or gives no decision
(reconciliation), never a pass. Each plan and each start reads them again; only the running executable's digest is
fixed for the process.
- `cpu_bsp_abi`: the staged core's kept manifest against the platform facts the lifecycle preflight admitted (the
  probe and the preset's BOM), through `nv_stx_package::verify::check_target` (step 5's target half and step 6, the
  verifier's own functions, same order and codes). A fact the rule reads that was not probed fails before it.
- `generations`: the host journal's `core_generation` and the configuration generation `GET /v1/system/config`
  serves (0 while no desired configuration is applied).
- `resources`: the manifest's `total_size_bytes` against free space (`statvfs`) on the filesystem holding the
  packages store. Memory and the updater's install copy are not modelled yet.
- `drain`: the role slices' systemd `ActiveState`. All inactive means no drain is required; a running role fails
  closed, because the agent cannot drain roles yet.
- §3.18.2's L: the SHA-256 of `/proc/self/exe`, hashed once at agent start, mapped to the one staged core whose kept
  manifest gives the `nv-stx-agent` entrypoint that digest; no match, or more than one core, is `unknown`. Never a
  digest a request supplied.
- §3.18.2's `updater_active`: false only when the updater's step journal (§3.18.3) reads, shows the upgrade settled,
  and `nv-stx-updater.service` is not running; otherwise true or unknown. A record deferred at start while the
  updater is active is revisited by the later reconciliation passes (before each `GET /v1/system/upgrades/{id}`) once
  the updater settles (`upgrade/reconcile.rs`, #1693 review M1).
- Owed (M2): a bounded timeout on the `systemctl` and `statvfs` reads made under the journal mutex, giving `unknown`.

**Reading `loaded_digest_after_restart`.** It is optional after the boundary because whether the new core reported
before a failure is a fact of the run, so the record must be able to say both. In `activation_uncertain` a present
digest is evidence and never a resolved outcome: the state stays uncertain until the operation reconciles it.

#### 3.18.2 Reconciliation by the loaded digest

[PROPOSED] (0.25; nv-stx owner ruling of 3 November 2026 on the R1-R7 table, with R1 and R4/R5 amended.)

**When it runs.** At agent start, after journal replay, the agent reconciles a `0x8041` record that is not settled.
`nv_stx_mgmt_api::upgrade::reconcile` is the pure rule. The agent supplies its inputs and applies the result: it
replays `events` through SEAM-17 §3.15's transition table, writes the new state, `dep_code` and loaded digest into
the record, and bumps `core_generation` on `completed`.

**Inputs:**
- the record's `state`, `to_digest` and `from_digest`;
- **L**, the running core's artifact digest. The agent maps its executable's SHA-256 through the installed release
  record, and L is `unknown` when that mapping fails. L is classified in this order: `to` if it equals `to_digest`,
  else `from` if it equals `from_digest`, else `other`;
- `updater_active`: whether `nv-stx-updater.service` is still running;
- `reached_installed`: whether the updater's step journal reached "installed";
- `gate`: whether the core became management-ready within `health_gate_s`, measured from the first entry into
  `committing`. It is `ready`, `expired` or `pending`, and only `committing` reads it.
  <!-- committing-gate:begin -->
  (0.26; nv-stx's #492 review.) The agent computes it with `nv_stx_mgmt_api::upgrade::committing_gate`. The gate's
  start is the monotonic time at which this agent process moved the record into `committing` (R3). It is never
  persisted, and the gate never restarts:
  - With no start, the gate is expired. That covers a process that found the record already in `committing`.
  - A clock that ran backwards gives expired.
  - Readiness after the gate gives expired.
  - Readiness within the gate gives ready.
  - Otherwise the gate is pending.

  So a crash-looping new core can never reset its own gate. Any agent restart during the gate, including an operator
  restarting the service, ends in `activation_uncertain` with the loaded digest `to` as evidence, for the operator to
  resolve. The caller re-evaluates the gate when readiness changes and at the gate deadline (INV-DEP-64).
  <!-- committing-gate:end -->

**The rule.** The first matching row wins.
- **Conditions:** `*` matches anything; a comma list matches any of its values.
- **`events`:** the §3.15 events in order. `defer` means no decision yet: the agent reconciles again when an input
  changes. `noop` means the record is settled and stays as it is.
- **`record`:** the loaded digest written to key 11. `to`, `from` or `L` (L's own value); `-` means none.

<!-- reconcile-table:begin -->
| Row | States | Updater active | Reached installed | L | Gate | Events | State | DEP code | Record |
|---|---|---|---|---|---|---|---|---|---|
| R7 | completed, cancelled, failed_before_boundary, reverted_uncommitted, superseded_by_loaded | * | * | * | * | noop | - | - | - |
| R8 | activation_uncertain, failed_after_boundary | * | * | to | ready | Committed | completed | - | to |
| R8 | activation_uncertain, failed_after_boundary | * | * | to | pending | defer | - | - | - |
| R8 | activation_uncertain, failed_after_boundary | * | * | from | * | OperatorRevert | reverted_uncommitted | - | from |
| R8 | activation_uncertain, failed_after_boundary | * | * | to, other, unknown | * | revert | - | - | - |
| R1 | planned, started, draining | * | * | * | * | RecheckOrDrainFailed | failed_before_boundary | DEP_UPGRADE_INTERRUPTED | - |
| R2 | installing, restarting | yes | * | * | * | defer | - | - | - |
| R3 | installing | no | * | to | * | UpdaterRestart, NewCoreStarted | committing | - | to |
| R3 | restarting | no | * | to | * | NewCoreStarted | committing | - | to |
| R4 | installing | no | no | from, other | * | UpdaterRestart, NewCoreFailed | failed_after_boundary | DEP_INSTALL_INCOMPLETE | L |
| R4 | installing | no | yes | from, other | * | UpdaterRestart, NewCoreFailed | failed_after_boundary | DEP_LOADED_DIGEST_MISMATCH | L |
| R4 | restarting | no | no | from, other | * | NewCoreFailed | failed_after_boundary | DEP_INSTALL_INCOMPLETE | L |
| R4 | restarting | no | yes | from, other | * | NewCoreFailed | failed_after_boundary | DEP_LOADED_DIGEST_MISMATCH | L |
| R5 | installing | no | * | unknown | * | UpdaterRestart, OutcomeUncertain | activation_uncertain | - | - |
| R5 | restarting | no | * | unknown | * | OutcomeUncertain | activation_uncertain | - | - |
| R6 | committing | * | * | to | ready | Committed | completed | - | to |
| R6 | committing | * | * | to | expired | OutcomeUncertain | activation_uncertain | - | to |
| R6 | committing | * | * | to | pending | defer | - | - | - |
| R6 | committing | * | * | from, other | * | NewCoreFailed | failed_after_boundary | DEP_LOADED_DIGEST_MISMATCH | L |
| R6 | committing | * | * | unknown | * | OutcomeUncertain | activation_uncertain | - | - |
<!-- reconcile-table:end -->

**Why these rows** (the ruling):
- **R1.** A restart before the boundary lost the agent's in-memory drain and admission state, and nothing was
  installed. So the operation fails at once and is never resumed silently; the operator re-plans.
- **R4 and R5.** The state follows the measured loaded digest. The updater journal only chooses the DEP code; it never
  makes the running core uncertain.
- **`activation_uncertain`** is kept for what cannot be determined: L `unknown`, or a `committing` gate that expired.
  In R6 with an expired gate, L == `to` is recorded as evidence, never as a completion.
- **R8, self-settle (q134, XO 22 November 2026: settled by the product, no operator step; supersedes OD-DEP-03 for
  these two states).** `activation_uncertain` and `failed_after_boundary` are not settled. The gate is this agent
  process's own, opened when its start pass moves the record out of `committing`; a record found already in one of
  these states had its gate in an earlier process and is expired (INV-DEP-64), so a crash loop before readiness
  reverts. L == `to` with a ready gate completes; with a pending gate it waits; L == `from`
  is `reverted_uncommitted` with nothing reinstalled. Anything else (`revert`) reinstalls `from_digest`'s kept artifact
  as a new `started` record (`to_digest` = the old `from_digest`) through the updater; the restart after it settles the
  old record under the L == `from` row. When that artifact is gone, a loaded core that verifies as an accepted signed
  core settles the record `superseded_by_loaded` (key 11 = L); otherwise it stays unsettled with its DEP code.
- **As built** [PROPOSED] (#3905 a06fd7ccd4; #3919 be2a3c49f4):
  - **One meaning of settled.** `StateCode::is_settled()` (`crates/nv-stx-config/src/upgrade_record.rs:152-165`) is
    true for `completed`, `cancelled`, `failed_before_boundary`, `reverted_uncommitted` and `superseded_by_loaded`
    only. The start pass (`services/nv-stx-agent/src/upgrade/start.rs:159`), the staged-artifact removal
    (`mgmt/package/staged_remove.rs:317`), the self-revert (`mgmt/package.rs:2866`), the `0x0044` fold
    (`upgrade/fingerprint.rs:136`) and SEAM-17's `is_terminal` (`crates/nv-stx-mgmt-api/src/upgrade.rs:106-111`) all
    read it; none keeps its own list.
  - **The revert** (`mgmt/package.rs:2846-2896`) is one per upgrade: while a revert of the record is unsettled nothing
    more starts; once a revert ran and the card still does not run `from`, or `from_digest` cannot be reinstalled (it is
    the bootstrap sentinel, equals `to_digest`, or its staged record is not served, not a core or has no readable kept
    manifest, `:2896-2919`), the `superseded_by_loaded` fallback decides. The revert's `started` record carries its
    `dep.upgrade.started` (action 78) with the system `agent` as actor (`mgmt/upgrade_audit.rs:38-41`).
  - **Kept artifacts.** A core artifact that is the `from` or `to` of an upgrade whose latest record is not settled,
    or the installed core, is in use, and its staged removal answers `Referenced` (`staged_remove.rs:216`, `:289-318`).
  - **Audit.** Every self-settle journals `dep.upgrade.settled` (SEAM-18 `0x000A000D`, MGT action 160, operation
    `agent.upgrade.settle`, not a route) in the settling record's batch (`mgmt/upgrade_audit.rs:80-84`, `:420-466`).
  - **R8 (c) for the bootstrap core** (#3919; XO ruling on #3905's MAJOR, option 2). A core installed by `dpkg -i` was
    never staged, so L is `unknown` and its upgrades start from the all-zero `from_digest`: "L == `from`" can never
    match by digest. The input `from_fingerprint_matches` stands for it: true only in the two R8 states, with
    `from_digest` all zero, L `unknown`, and exactly one `0x0044` value recorded for the upgrade equal to this process's
    executable SHA-256 (`services/nv-stx-agent/src/upgrade/reconcile.rs:266-268`, `upgrade/fingerprint.rs:59-110`).
    `reconcile` then settles `reverted_uncommitted` with key 11 absent (`crates/nv-stx-mgmt-api/src/upgrade.rs:351-356`);
    `from_digest` stays zero and no executable hash enters a digest field. No fingerprint, two different ones, a
    different executable or no hash now leaves the record unsettled under the rule above. The reconcile table is
    unchanged: the flag is an input outside its columns.

#### 3.18.3 The updater step journal

[PROPOSED] (0.27; nv-stx owner rulings U1-U5, 3 November 2026.)

The core updater (`nv-stx-helper core-update`, root) records each step of an install in its own journal. The agent
reads that journal to learn §3.18.2's `reached_installed`, which only the updater can know.

**Where, and who may read it (U1).**
- **Location:** `/var/lib/nv-stx/core-updater/updater.journal`. The directory is root:`nvstx-agent` 0750, the file
  root:`nvstx-agent` 0640.
- **Who writes it:** only the root updater. It creates the file and `fsync`s the directory; `prepare` creates the
  directory (core `tmpfiles.d`, §3.9).
- **Framing:** the §3.20 NVJ1 framing.
- **How the agent reads it:** read-only, with `O_NOFOLLOW`. It trusts the file only when `fstat` shows root
  ownership, a regular file, and no group or other write bit. It checks the directory the same way. Otherwise the
  journal is corrupt.
- **Never the host installation journal,** which is the agent's.

**The record (U2): `0x8042 UpdaterStep`, payload version 1.** It is an `nvstx-dcbor-v1` uint-key map decoded under
INV-DEP-62's rules:
- an unknown key, a non-shortest head or a duplicate is refused, never skipped;
- an unknown payload version (carried in the frame, as for `0x8041`) is a typed refusal;
- `encode` refuses whatever `decode` refuses.

The codec is `nv_stx_config::updater_journal`.

| Key | Field | Rule |
|---|---|---|
| 1 | `upgrade_id` | bstr 16, the core upgrade's `OperationId`, never all zero |
| 2 | `request_id` | bstr 16, the §3.6 helper request ID, never all zero |
| 3 | `step` | uint, a code of the table below |
| 4 | `to_digest` | bstr 32 |
| 5 | `dep_code` | tstr `DEP_[A-Z0-9_]+`, present if and only if `step` is `failed` |

**The steps (U3).** Append-only codes, never 0:

<!-- updater-steps:begin -->
| Code | Step | Written |
|---|---|---|
| 1 | `accepted` | the request was read; digest and epoch re-verified |
| 2 | `installing` | before the package manager starts: the unsafe boundary, durable (frame and `fdatasync`) first |
| 3 | `installed` | the package manager returned success |
| 4 | `restart_requested` | before `systemctl restart nv-stx-agent` |
| 5 | `failed` | the updater stopped; `dep_code` says why |
<!-- updater-steps:end -->

**The fold (U4).** `updater_progress(frames, upgrade_id)` returns:
- `last_step`;
- `boundary_passed`: `installing` was seen;
- `reached_installed`: `installed` or `restart_requested` was seen;
- `failed_code`.

The rules:
- Records of another upgrade are ignored, never corrupt.
- A replayed `(request_id, step)` is ignored.
- Steps strictly increase. `failed` may follow any step, and nothing but a replay may follow `failed`.
- A torn last frame is truncated (§3.20).

Each of these is **corrupt**:
- a bad CRC before the end;
- a frame of another record type;
- an undecodable record;
- a `to_digest` that changes within the upgrade;
- any other order.

A corrupt journal means the updater's outcome is unknown, and §3.18.2 can never complete on it.

**Failpoints (U5).** These are names only, under OD-MGT-21 (a); the arming API is SEAM-17's:
- `dep.updater.before_installing`;
- `dep.updater.after_installing`;
- `dep.updater.after_install` (after the package manager, before `installed`);
- `dep.updater.after_installed`;
- `dep.updater.before_restart`.

**Compaction.** Only the updater (root) compacts, and never while an upgrade is unsettled. It keeps the last settled
upgrade's records. (0.46) It writes the compacted file as a new step journal with a format 2 kind 3 header (§3.20):
a temporary file, `fdatasync`, rename over `updater.journal`, then a directory `fsync`. This is the one sanctioned
re-header of an existing step journal. (0.46 revision 2, nv-stx LOW-1) The steps, in order:
- **Leftover.** At start, before it reads `updater.journal`, the updater unlinks a leftover
  `core-updater/updater.journal.tmp` (from a compaction that crashed before its rename; it never held authority,
  `updater.journal` did) and `fsync`s the directory.
- **Temporary file.** `core-updater/updater.journal.tmp`, in the same directory as `updater.journal` (so the rename
  stays on one filesystem), opened from the directory's descriptor with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
  O_CLOEXEC` and mode 0640. (0.46 revision 3, nv-stx LOW-8) The compaction runs under the one-appender lock: the
  exclusive `flock` on `updater.journal` that every append takes (INV-DEP-65). It holds that lock from before the
  leftover step until after the directory `fsync`. So no compliant updater can create the temporary between the
  leftover step and this open, and an `EEXIST` here means something outside the contract wrote it. The compaction
  then stops: it neither unlinks nor writes the temporary, and the journal is left as it was. If this compaction
  was the format 1 re-header that must come before `accepted` (below), and it fails for any reason (`EEXIST`, or an
  I/O error at any step before the directory `fsync`; nv-stx4's #708 LOW), the updater refuses the new upgrade before
  appending `accepted`, so the journal records nothing for it, and a format 1 journal never carries an unsettled
  upgrade into a release that refuses format 1. The refusal's typed code is owed, together with the
  format 1 drop rule's DEP code (§3.20). Otherwise the journal simply stays uncompacted. An appender that was waiting
  on the lock checks, once it holds it, that its descriptor is still the file at `updater.journal` (same `st_dev`
  and `st_ino`). If a compaction renamed over it, the appender reopens the file and locks again, so no append lands
  in the replaced file. A compaction that waited on the lock makes the same check before its leftover step and
  reopens likewise, so it never compacts a replaced file (revision 3, /check-security LOW-3).
  Before any byte is written it is `fchown`ed to root:`nvstx-agent` and `fchmod`ed to 0640, the owner and mode of
  `updater.journal` (U1), so the agent's `fstat` trust check accepts the renamed file.
- **Seq numbering.** The compacted file is a fresh NVJ1 sequence: its `JournalHeader` frame has seq 1 and
  `created_seq` 1, and the kept records follow in their original order with seqs 2, 3, ..., each frame re-framed
  (new seq and header CRC) around its unchanged payload bytes. The next append continues from the last seq + 1.
  Nothing outside this file cites an updater-journal seq (the fold reads `request_id` and `step`), so renumbering
  loses nothing.
- **Commit.** `fdatasync` the temporary file, `renameat` it over `updater.journal`, `fsync` the directory. Only after
  that directory `fsync` does the updater append `accepted` for the new upgrade, so a crash before it leaves either
  the old journal or the complete compacted one, never `accepted` in a file that may not survive.

Before it appends `accepted` for a new upgrade, an updater that finds a format
1 journal whose upgrades are all settled compacts it first, so a node upgraded before X10 does not keep a format 1
journal for good. A format 1 journal with an unsettled upgrade is appended as format 1 (§3.20 "The updater across the
switch").

### 3.19 Role, provider and third-party upgrades

[ARCH] Appliance updates drain one node at a time, check spare capacity/quorum, install a signed release,
validate health and resume service; supported platform release combinations are qualified with clients active
(MVP §15 L1081). CP-023 adds coordinated cluster rollout using bounded rolling groups with rack/EC/quorum checks
(ADMIN §9.3 L305; DIST §5 L138). Package/provider upgrades are pinned and audited; no silent latest-version
changes (MVP §15 L1079). Plugin changes carry the warning-only policy with no automatic migration or rollback
(MVP §15 L1081; MKT §9 L418).

Route and authority [PROPOSED]: on one node these mechanics run as the built-in node operation
`/v1/system/service-upgrades` (plan with `POST`, then `/start`, `/cancel` only before the unsafe boundary; node
authority, zero providers; SEAM-17 §3.12) for staged `data-service`, `kms-service`, `management-service`,
`native-dependency`, `third-party-runtime` and `profile` artifacts (SEAM-17 §3.14.2); `core` uses §3.18 and
`plugin`/`provider` use the installation routes. A CP-023 cluster rollout (`S/upgrades`, ADMIN §9.3 L305; SEAM-17
§3.20) drives the same per-node operation on each node of a bounded rolling group; it adds no second per-node path.

Per-node mechanics [PROPOSED], steps of that operation: (1) staged + verified (§3.15); (2) capacity/quorum check
from SEAM-11/SEAM-03 answers "safe"; (3) `Drain` over the supervisor channel; (4) `InstallRelease` + `InstallUnit` +
`ActivateGeneration`; (5) `UnitControl restart`; (6) readiness gate (`Readiness` ready within
`role_upgrade.health_gate_s`, default 120 s); (7) `Resume`; (8) report per-card effective generation. A readiness-gate failure leaves the role failed
with reason and the rollout paused; no automatic rollback of plugins or providers [ARCH] (DIST §5 L140).
TiKV/PD upgrades follow the database's supported rolling procedure (qualified in M0 for the pinned release) and
rerun SEAM-03 conformance [PROPOSED]; the releases themselves are pinned in M0 [ARCH] (MVP §6 L395). lb rolling
upgrades, scale-in and slow start work with persistent/multiplexed connections and slow clients [ARCH]
(MVP §18 L1310).

`third-party-runtime`, the roll of one TiKV store or PD member, as built [PROPOSED] (OQ-D0-17 (B): slice 1 #3336 the
step (2) gate at plan, slice 2 #3345 the release and the helper roles, slice 3 #3375 the roll, slice 4 the console
job, SEAM-23 §3.18.1):
- **Which member.** A plan `POST` of a staged `third-party-runtime` release reaches the gate, not the kind refusal
  (`services/nv-stx-agent/src/mgmt/package/service_upgrades.rs:279`, `tpr_gate`). The member is read from the kept
  manifest's `units[]`: exactly one of `nv-stx-pd.service` and `nv-stx-tikv.service`. Neither or both is 422
  `MGT_FIELD_INVALID` on `staged_artifact_digest`, never a guess.
- **PD's view.** The agent reads PD's view through the CP-019 broker in nv-stx-storage: the scope-free meta-health read
  on `storage.broker.local` (SEAM-03 §3.11). The agent holds no meta-plane credential and never dials PD or TiKV
  (SEAM-13 INV-ID-25). `node.toml` refuses a `[meta_plane]` table as an unknown key
  (`crates/nv-stx-config/tests/ct_dep_33_node_bootstrap.rs:154`).
- **Local identity.** The local member is found by matching each PD member's client-URL host and each store's address
  against this node's own interface addresses: the IPv4 `LOCAL` routes of `/proc/net/fib_trie` and `/proc/net/if_inet6`,
  loopback included. Only IP literals match, and no name is resolved
  (`services/nv-stx-agent/src/mgmt/package/roll_safety.rs:193`, `assess`).
- **The verdict.** It is pure, SEAM-11's one-member case of the offline-safety check
  (`crates/nv-stx-topology/src/meta_quorum.rs:97`, `meta_roll_verdict`).
  - Any evidence of another roll in the cluster (`other_rolls` > 0, read by the roll's gate below) is `Unsafe` for both
    targets (`meta_quorum.rs:103`). At plan the count is 0.
  - A PD member is `Safe` only when the healthy members other than this one number at least `n/2 + 1` of the `n`
    members.
  - A TiKV store is `Safe` only when all of these hold: PD has a healthy majority now, `max-replicas` ≥ 3, every other
    store is `Up`, and PD reports no down-peer and no miss-peer region.
  - The view is `Unknown` when it names no member, reports `max-replicas` 0, or does not have exactly one local member
    (PD target) or store (TiKV target). It is also `Unknown` when there is no broker, socket or answer (no storage, no
    META host, a timeout, a refusal, a malformed answer) or when this node's addresses are unreadable.
- **The plan's answer.** `Unsafe` and `Unknown` are 409 `DEP_ROLL_QUORUM_UNSAFE`: unknown counts as unsafe, SEAM-11's
  `SafetyReport` rule. The refusal comes after the replay and staged-artifact checks and before any write, so nothing
  is journalled (`service_upgrades.rs:876`). `Safe` plans the upgrade like every served kind: one batch of the `0x0040`
  operation (`queued`), its `0x0042` record and `dep.upgrade.planned`, then 201.
- **Why a 1 PD + 1 TiKV node always refuses.**
  - Taking its only PD member down leaves 0 healthy other members, and 1 is needed (`n` = 1, majority 1), so PD loses
    its quorum.
  - Taking its only TiKV store down leaves every region with no `Up` replica (`max-replicas` 1 < 3, 0 of 1 replicas
    left).
  - So dev, the bed and the single card refuse every `third-party-runtime` plan by design. A real pinned 1+1 PD/TiKV
    reads 1 healthy member, 1 `Up` store, `max-replicas` 1 and 0/0 degraded regions, which is `Unsafe` for both targets
    (`providers/cp-019-tikv-metadata/tests/tikv_authority.rs:577`, `meta_health_on_pinned_tikv_pd`, `--ignored`).
  - On one host running several members of one kind, every member matches the local addresses, so the gate answers
    `Unknown`.
- **The release (slice 2).** `cargo xtask package-runtime --nvx --component tikv|pd` packs one unsigned `.nvx` per
  pinned TiKV/PD v8.5.8 binary, offline, from a supplied TiUP tarball (`tools/xtask/src/runtime_nvx.rs:480`).
  - Before packing, the tarball's length and SHA-256 and the extracted binary's SHA-256 and ELF machine must match the
    pins (`RUNTIMES`, `runtime_nvx.rs:116`).
  - The release has one entrypoint, `bin/tikv-server` or `bin/pd-server`. Its `units[]` names exactly that member's
    unit, packed byte for byte from `packaging/meta/systemd/`.
  - `build.records` is empty. The interim OD-DEP-30 upstream build record sits at `share/upstream-build.json`; its
    `binary_sha256` must be the entrypoint's `files[].sha256` (`crates/nv-stx-package/src/upstream_build.rs:138`).
  - The units `nv-stx-tikv.service` and `nv-stx-pd.service` run as `nvstx-tikv` in `nvstx-meta.slice`. They carry no
    budget and no `[Install]`. Their account and directories come from `packaging/meta/sysusers.d/nv-stx-tikv.conf`
    and `tmpfiles.d/nv-stx-meta.conf`.
- **The helper's roles.** `ROLE_UNITS` gains `metadata-tikv` and `metadata-pd`
  (`services/nv-stx-agent/src/bin/nv-stx-helper/unit_control.rs:252`, `:264`), and `ACTIVATED_ROLES` gains
  `MetadataTikv` and `MetadataPd` (`crates/nv-stx-config/src/role_activation.rs:55`).
  - `InstallRelease` takes a `third-party-runtime` release only when all of these hold: exactly one of the two units,
    that row's one entrypoint, and the upstream record matching its listed SHA-256 and bound to the entrypoint. Any
    other release is refused before any write: a record or binary digest mismatch with `DEP_ARTIFACT_DIGEST_MISMATCH`,
    anything else with `DEP_HELPER_REFUSED` (`nv-stx-helper/install.rs:480`).
  - `UnitControl` `Stop` of a member needs the persisted epoch and a `journal_seq` naming the role's current
    `activating` record, which only the agent's gated roll journals (`unit_control.rs:1376`).
  - `Start` and `Restart` of a member need its rendered `50-nv-stx-preset.conf` (`unit_control.rs:1400`). `InstallUnit`
    writes that drop-in for the two units (`nv-stx-helper/preset_dropin.rs:36`).
- **The start.** A `third-party-runtime` start is refused with `ERR_FAILED_PREREQUISITE` before any journal write in
  two cases: the kept manifest names no single member, or another `third-party-runtime` upgrade on this node is
  `running` or `awaiting_reconciliation`, so one roll at a time runs per node (`service_upgrades.rs:1002`). The other
  start refusals are every kind's. Then one batch writes the `running` rev, its `0x0042` record and
  `dep.upgrade.started`, the start answers 202, and the roll runs on the service-upgrade worker thread.
- **The roll** (`services/nv-stx-agent/src/mgmt/package/meta_roll.rs:295`, `run_job`, over the pure
  `crates/nv-stx-topology/src/meta_roll.rs:439`, `run`). Every PD read and PD action goes through the CP-019 broker
  (SEAM-03 §3.11 `MetaHealth` and `MetaRoll`), named by the holder, the upgrade's operation ID.
  1. `InstallRelease` (inert), only when nothing is journalled past `running`. The member is named as PD names it,
     from PD's view (`roll_safety.rs:238`). No broker, no readable addresses, or not exactly one local member fails the
     upgrade with `DEP_ROLL_QUORUM_UNSAFE` before any roll call (`meta_roll.rs:327`).
  2. The gate, immediately before the drain.
  3. The drain (`topology/src/meta_roll.rs:212`). A store gets PD's evict-leader scheduler, and the roll waits until
     its leader count is 0. A PD member that leads transfers leadership to the first healthy member by name, and the
     roll waits until it no longer leads. Each wait is bounded at 120 reads, one per second (`RollLimits::PRODUCT`,
     `topology/src/meta_roll.rs:143`).
  4. The boundary: the role's `activating` `RoleActivation` is journalled, then `ActivateGeneration` runs, then
     `active` or `failed` is journalled (`meta_roll.rs:204`, `:216`).
  5. The restart (`meta_roll.rs:251`): `InstallUnit` with the admitted preset's drop-in for the unit, else
     `meta_role_default` (`seam19-dev-start@1`; `crates/nv-stx-config/src/preset/dropin.rs:36`). Then `UnitControl`
     `Restart` runs with a fresh launch token, bound to the `active` record. The gate runs again immediately before it
     (`topology/src/meta_roll.rs:376`).
  6. Readiness, bounded at 300 reads, one per second (not `role_upgrade.health_gate_s`; `topology/src/meta_roll.rs:314`,
     `ready` `:242`). It needs a healthy PD majority, and then by target:
     - PD member: the one local member is healthy.
     - TiKV store: PD first shows a new `start_ts` for the store, and then a view read after that mark shows exactly one
       local store, every store `up`, and no down-peer or miss-peer region. A store is `up` only when PD's state is `Up`
       and its `last_heartbeat_ts` falls in a later second than its `start_ts` (SEAM-03 §3.11 "Meta roll").
  7. The resume (`topology/src/meta_roll.rs:281`): PD's scheduler is removed and this roll's lease is released, with up
     to 5 attempts.
- **The gate before the drain and before every restart** (`topology/src/meta_roll.rs:182`). It runs on every path:
  planned, and resumed from any phase.
  - It first holds the cluster's one roll lease for this roll: SEAM-03's infrastructure MetaRollLease `0x25` (schema
    `0x034E`), with expiry from PD's TSO and a 600 s TTL. CP-019 takes or renews it in one optimistic transaction and
    never over another holder's live lease.
  - It then reads `other_rolls`: the stores other than this member that PD's evict-leader scheduler lists, plus 1 when
    another holder's live lease refused this one.
  - It then gives the verdict on PD's view now with that count.
  - A lease not held, another roll's evidence, `Unsafe` or `Unknown` all refuse. Nothing is restarted, the resume runs,
    and the upgrade fails with `DEP_ROLL_QUORUM_UNSAFE`. Each roll writes its evidence before its own check and keeps it
    until its resume, so of two rolls anywhere in the cluster the later check refuses.
- **The ends.** Every abort inside the roll runs the resume, and nothing is rolled back (`topology/src/meta_roll.rs:298`).
  The agent's refusals before the roll runs do not: no single member or a journal phase that is not this upgrade's
  (`ERR_FAILED_PREREQUISITE`), and no broker, no readable addresses or no single local member after the bounded wait
  (`DEP_ROLL_QUORUM_UNSAFE`) return without a resume (`services/nv-stx-agent/src/mgmt/package/meta_roll.rs:297-356`),
  so a resumed roll that had drained keeps PD's evict-leader scheduler; a `failed` upgrade is never resumed at a start.
  The agent's reconcile removes it with no operator step (#3430; q134): every 60 s for the agent's life
  (`meta_roll.rs:160`, `:216`, started at `lifecycle/serve.rs:794`), while no roll of this agent runs (it only
  try-locks the per-host roll guard every roll holds, `meta_roll.rs:175`) and no `third-party-runtime` upgrade is
  unsettled, it takes the newest TiKV roll that ended `failed` (`service_upgrades.rs:1384`). It reads this node's store
  through the broker and, when PD still lists it under the scheduler, resumes it as that roll, which also releases the
  roll's lease (`meta_roll.rs:171`). A broker or PD failure leaves it for the next look, and a roll found clear is not
  read again. The
  operation's final rev is one of these, with no outcome audit record, as for every service upgrade
  (`meta_roll.rs:370`; `service_upgrades.rs:1316`):
  - `succeeded`, shown `activated`, only after readiness and the resume (`service_upgrades.rs:512`);
  - `failed` with `DEP_ROLL_QUORUM_UNSAFE` (gate), `DEP_NOT_READY` (drain, readiness or a roll call), `DEP_HELPER_REFUSED`
    (activation or restart refused), `ERR_INTERNAL` (the boundary was not journalled), the helper's code for a refused
    `InstallRelease`, or `ERR_FAILED_PREREQUISITE` (no single member, or the role's journal is another release's);
  - `awaiting_reconciliation` when the outcome of `InstallRelease` or the activation is unknown, or when the member is
    ready but the resume failed.
- **After an agent restart.** Once the broker client is attached, every `third-party-runtime` upgrade left `running` or
  `awaiting_reconciliation` resumes (`service_upgrades.rs:1377`, called from `lifecycle/serve.rs:792`). Its phase comes
  from the role's `RoleActivation` records journalled after the first `running` rev (`meta_roll.rs:85`, `phase_of`):
  - none: start again from step 1;
  - `activating`: `ActivateGeneration` is asked again under the same record;
  - `active`: the member is restarted again under the gate;
  - `failed`: only the resume runs.

  A resumed roll waits up to 300 s for the broker. `/cancel` stays a Reserved route.

Platform maintenance (firmware, BFB/BSP, OS) [ARCH] (MVP §3 L212; NVI §4 L146; ADMIN §9.7 L366; NVI §2 NVI-11
L85, NVI-16 L119): nv-stx never executes it itself. The order is: stop new admissions, check replica/EC/quorum
and rack-survival constraints, drain or fence in-flight work through §3.13, checkpoint necessary progress, then
the admitted platform owner (DPF, DMS, BMC/fleet controller through `PlatformLifecycleAdapter`, SEAM-26) runs the
update while nv-stx tracks the owner's task ID across retries and distinguishes staging, activation, reboot and
post-update admission. A timeout or lost connection is an uncertain outcome reconciled with the owner, never
permission to repeat a flash/reset or take over the controller; a controller outage never transfers ownership to
nv-stx. Data service resumes only after fresh device evidence, identity and resource ownership are re-verified
and the ordinary admission, durability and readiness checks pass. Emergency external containment is handled as a
node failure under the durability model, not as a successful drain. Whenever any component of the tested platform
matrix (client system, GPU/NIC, CUDA/cuObject/NIXL, BlueField SKU, DOCA/BSP/firmware, switch configuration,
component placement, storage topology) changes, data-integrity and throughput qualification are rerun before the
combination is reported supported [ARCH] (MVP §19 L1408).

### 3.20 Host installation journal format

This section is the only definition of the host-journal file layout, frame format, payload encoding and
record-type registry; SEAM-17 §3.13 and other seams define payload contents only [PROPOSED] (one owner of the
bytes; payloads come from SEAM-13 §3.3, SEAM-14 §3.19, SEAM-17 §3.13, SEAM-18 §3.5, SEAM-23 §3.5.1 and
SEAM-26 §3.6, each through this registry).

[ARCH] Bounded, crash-safe local journal for package artifacts/digests, trust and node credentials, consumed
claims, cluster association, installation/configuration generations, local operations and audit, in the ordinary
OS state area with atomic persistence and resource bounds; no customer objects, namespace catalogue, billing ledger
or substitute TiKV quorum; never merged into customer metadata; an undurable install is never acknowledged
(ADMIN §1.1 L36; MVP §20 L1418; PCFG §1 L15; COV §3 L79). Format [PROPOSED]:

```text
/var/lib/nv-stx/agent/journal/
  snapshot-<seq:016x>.nvj      compacted state up to and including seq S: a JournalHeader at seq S, the kept frames
                               and the 0x8002 tombstone runs (0.44); one after a completed compaction, at most two
                               at any crash point (the older one is deleted by step 8 or at the next open)
  log-<seq:016x>.nvj           append segments starting at seq; rolled at 1 MiB, only between batches; (0.44) after a
                               compaction the lowest live one is the marker segment log-<S+1> (JournalHeader at S+1,
                               0x8002 marker at S+2)
  .tmp-marker-<S+1>            (0.44) the marker segment's temporary file, outside the log- name pattern; linked in
                               as log-<S+1> by compaction step 6, deleted at open
/var/lib/nv-stx/agent/audit/
  audit-<seq:016x>.nvj         (0.44) written only by the compaction that wrote snapshot-S, named by that S: the
                               exact log- bytes (flags included) of every 0x0100 frame in (S_prev, S], strictly
                               increasing seq, no JournalHeader, read under the newest snapshot's header format;
                               never deleted by compaction (payload SEAM-18 §3.5)
```

As built in 0.44, an audit event not tied to a state mutation reaches `audit-` only through compaction (the interim
below); nothing writes `audit-` directly. `*.nvj.tmp` files in either directory are the temporary files of a new
segment, snapshot or `audit-` file and are deleted at open.

**Interim (0.41) audit events outside a mutation; (0.44) compaction moves them to `audit-`** [PROPOSED] (nv-stx
rulings Q6 (a), Q10-Q16, 5 November 2026). An audit event not tied to a state mutation (SEAM-18 §3.7, J1) is its own
one-frame batch (both batch flags and bit1) in the current `log-` segment, with the next seq; its `AuditRef` is
`Journal { node, seq }` of that frame. It is charged to the audit share only, never to the reserve, and is admitted at
`normal`, `warn` and `mutation-floor` and refused at `recovery-floor` with `TEL_AUDIT_RESERVE_FULL` (the SEAM-18 §3.9
treatment of an A2 read-begin record; the `tel.audit.reserve_tier_changed` event, "written from the recovery floor",
takes the tier-change door below instead). The writer takes only a codec-checked SEAM-18 event whose stream is J1 and
whose `stream.scope` is `Node(<this node's NodeId>)`, and stores its exact bytes; any other event, and every event while
the node has no `NodeId` (SEAM-18 defines no pre-claim J1 scope), is refused before the first `write()`
(`MGT_LOCAL_PERSIST_FAILED`, nothing written). (0.44) Compaction moves such a frame to `audit-` keeping its seq, its
exact bytes and its flags (both batch flags and bit1), like every `0x0100` frame (**Compaction (0.44)** below); the
event itself is still written to `log-` first, so this write path stands. Code:
`services/nv-stx-agent/src/journal/store.rs` (`Store::append_audit_event`, the batch class `AuditOnly`).

**The tier-change door (0.42)** [PROPOSED] (nv-stx rulings (b), T1, T2 and Q-C1..Q-C4 (a), 5 November 2026). The
journal decides from its own SEAM-18 §3.9 tier of the audit share whether a crossing is pending: the tier it last
announced differs from the current one. The announced tier is the `to_tier` of the last committed `0x0100` frame that
decodes as a J1 `tel.audit.reserve_tier_changed` event of `Node(<this node>)` whose `reserve` is `HostJournalShare`
(`normal` if there is none). (0.43) The journal counts only an event alone in its batch (both batch flags, as the door
writes it); an event that shares its batch with any other frame never moves the announced tier, which errs towards
"pending again", never a lost crossing (nv-stx's #691 LOW-2). It is derived by one function over the committed
frames, at open and after every commit, and is never persisted, so a crossing that was refused or never announced
before a restart is pending again. Several crossings collapse into one pending pair (from the announced tier to the
current one), and a crossing back to the announced tier leaves nothing pending. The event is built and encoded by
the agent's audit writer (the journal mints nothing) and written through the same writer as above, which admits it
under the batch class `TierChange` only when a crossing is pending, its decoded details' `from_tier` and `to_tier`
equal the pending pair and its `reserve` is `HostJournalShare`; otherwise it is refused before the first `write()`
(`MGT_LOCAL_PERSIST_FAILED`, nothing written), nothing pending included. `TierChange` is exactly one `0x0100` of kind
`0x000C0001` scoped `Node(<this node>)`; the class is chosen by the journal from the decoded event, never by a caller.
It is admitted at every tier, `recovery-floor` included, and uses the shares first and then the reserve under the cap
of the budgets row; when it does not fit it is refused with `TEL_AUDIT_RESERVE_FULL`, nothing written, and the
crossing stays pending. Its commit clears the crossing. A tier-changed event enters the journal only through the door:
a `0x0100` that decodes as that kind in any other batch (ordinary, `LocalOnly` or recovery) is refused before the first
`write()` (`MGT_LOCAL_PERSIST_FAILED`). Code: `Store::append_audit_event`, `Store::pending_crossing`, the batch class
`TierChange`.

**The audit share's status (0.44 text; XO ruling Q9 (a), nv-stx rulings Q-C3 and Q-E4, 5 November 2026)** [PROPOSED].
The status follows the audit share's SEAM-18 §3.9 tier and never reports `Ok` while that tier refuses audited
mutations: below `mutation-floor` it is `Ok`; at `mutation-floor` and `recovery-floor` it is `FullNoExporter` (reason
"audit share full, no exporter") while no exporter can drain the share, and `FullExportPending` (reason "audit share
full, export pending") once one can. An exporter changes only the reason and the way out, never the status class. No
exporter exists until CP-006 (SEAM-18 §3.8 R2 export), so `FullExportPending` is unreachable in 0.44 and no exit from
`FullNoExporter` is claimed; compaction changes neither the tier nor the status (**Compaction (0.44)**). The status is
logged once on entry and once on exit, never per batch, and is a text reason only: no readiness reason code is
registered, and its readiness surface is owed (SEAM-19 with SEAM-11 OD-TOP-25). Code: `Store::audit_status`,
`AuditShareStatus`, `AUDIT_FULL_NO_EXPORTER_REASON`, `AUDIT_FULL_EXPORT_PENDING_REASON`.

Record frame (little-endian; every `log-` segment and every snapshot starts with a `JournalHeader` record; (0.44)
`audit-` files carry none):

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 4 | `magic` | `0x314A564E` ("NVJ1" in byte order) |
| 4 | 2 | `header_len` | 32 |
| 6 | 2 | `flags` | bit0 snapshot record; bit1 audit; bit2 compaction tombstone ((0.44) only on a `0x8002` frame inside a snapshot, always with bit0); bit3 `batch_start`; bit4 `batch_end`; others 0 |
| 8 | 8 | `seq` | strictly increasing by 1 across all segments; (0.44) across the live run of `log-` segments: a snapshot's `JournalHeader` carries S outside the record order, its tombstone runs carry their `last_seq`, `audit-` frames keep their `log-` seqs, and covered segments left below the marker segment may leave gaps between them (**Compaction (0.44)**) |
| 16 | 2 | `record_type` | bit 15 = critical: an unknown critical type makes the journal read-only for this version |
| 18 | 2 | `payload_version` | per record type |
| 20 | 4 | `payload_len` | ≤ 65 536 |
| 24 | 4 | `payload_crc32c` | CRC-32C of the payload |
| 28 | 4 | `header_crc32c` | CRC-32C of bytes 0..28 |
| 32 | n | `payload` | deterministic CBOR (RFC 8949 §4.2.1 core deterministic encoding) (OD-DEP-10); type `0x0100` excepted (below) |

Payload encoding [PROPOSED]: deterministic CBOR (OD-DEP-10) is the only body encoding for every state record type;
no record has a protobuf variant. Payload owners publish CDDL for their payloads (for example SEAM-23
`host-journal-con.v1.cddl`; SEAM-17 publishes its MGT payloads as `schemas/records/mgmt/host-journal-mgt.v1.cddl`; DEP
publishes its own as `schemas/records/dep/host-journal-dep.v1.cddl`, first `0x8041`, §3.18.1, 0.23). A payload whose
CBOR is decoded by code uses SEAM-02 §3.16b's `nvstx-dcbor-v1` through `nv-stx-dcbor`, never a CBOR crate of its own
(SEAM-01 INV-WS-57). The one
exception is record type `0x0100`: it carries the exact `nvstx.audit.v1` protobuf bytes of SEAM-18 §3.5, because
the SEAM-18 §3.8 batch digests cover the exact stored event bytes and a re-encoding would break them.

Batches [PROPOSED]: the records of one mutation (its state records, its `OperationRecord`, its `IdempotencyRecord`
and its `AuditRecord`) form one batch: the first frame sets `batch_start`, the last sets `batch_end`, a one-frame
batch sets both, and frames written outside a mutation (`JournalHeader`, snapshot records, compaction tombstones and
(0.44) the `log-` marker) set neither; (0.41) an audit event not tied to a state mutation is the exception, a one-frame batch that sets both
(the interim above). A mutation is one batch; it is acknowledged only after `fdatasync`; a batch without `batch_end` at
replay is discarded as a whole (SEAM-17 §3.13.1). Group commit may cover batches arriving within 5 ms with one
`fdatasync` (SEAM-17 §3.13.1). Example: console registration is two batches. `POST /v1/system/console-bindings`
writes `ConsoleBinding` `0x8021` in state `pending` together with its `console_pairing` `EnrollmentClaim` `0x8023`
(SEAM-17 §3.17.2; SEAM-23 §3.5.1); enrollment completion (redeem) is then one batch that moves that same `0x8021`
record from `pending` to `active`, with `ConsumedClaim` `0x8020`, the `IdentityFloors` `0x8013` update and the
audit record (SEAM-23 §3.5.1; SEAM-17 §3.6, §3.17.1). Ordering of audit before acknowledgment is [ARCH] (MVP §3
L206; ADMIN §3 L100). Revocation floors have no record of their own: identity and admission floors are in `0x8013`,
the console credential floor in `0x8021` and installation floors in `0x8032` (SEAM-17 §3.13.1).

Record types (append-only registry; a seam needing a new type requests it through §13):

| Type | Name and content | Payload owner | Critical | Name or source elsewhere |
|---|---|---|---|---|
| `0x8001` | `JournalHeader` (format version, node_id, created seq, and since 0.46 in format 2 the file family `kind`; first record of every segment, snapshots included, of every NVJ1 family: below; (0.44) first frame of every `log-` segment and every snapshot, a snapshot's header seq being S, outside the record order; `audit-` files carry no header and are read under the newest snapshot's header format) | DEP | yes | |
| `0x8002` | `CompactionTombstone` (0.44; payload v1 `{1: family, 2: first_seq, 3: last_seq, 4: dropped}`, **Compaction (0.44)**). Legal only as a snapshot tombstone run (flags bit0\|bit2, seq = its `last_seq`) and as the `log-` marker, frame 1 of the marker segment (flags 0, seq S+2); anywhere else the journal is `ReadOnly`. Written only by compaction, never through an append; hidden from `frames()` | DEP | yes | |
| `0x8010` | `NodeIdentityRef` (key id, public fingerprint; private key stays in `identity/`) | ID | yes | SEAM-17 `NodeIdentity` |
| `0x8011` | `TrustPolicy` (§3.15) | DEP | yes | SEAM-17 `TrustAnchor` |
| `0x8012` | `RecoveryPolicy` (recovery public keys, policy generation, allowed operations) | MGT / AUZ | yes | SEAM-17 §3.19, SEAM-14 §3.19 (formerly listed here as `RecoveryIdentityRef`; code unchanged) |
| `0x8013` | `IdentityFloors` (key epoch, MK fingerprint, mode/epoch at last floor advance, trust and revocation-feed generations, per-role admission generations) | ID | yes | SEAM-13 §3.3; SEAM-17 §3.13.1 (identity/admission revocation floors) |
| `0x8020` | `ConsumedClaim` | CON | yes | SEAM-23 §3.5.1 |
| `0x8021` | `ConsoleBinding` (binding and credential generation, `revoked_credential_floor`) | CON | yes | SEAM-23 §3.5.1 |
| `0x0022` | `ClusterAssociation` | TOP / CON | no | SEAM-17 `ClusterAssociation` |
| `0x8023` | `EnrollmentClaim` (pending claims of every kind: kind, secret hash, expiry, state, consumer identity; for console claims the sealed `device_code`, `request_nonce` and request ID; a consumed `node_activation` or `cluster_join` claim stays here with `state = consumed`, a consumed console claim moves to `0x8020`) | MGT / CON | yes | SEAM-17 §3.13.1, §3.17.1; SEAM-23 §3.4.2 pending claim record |
| `0x8030` | `VerificationRecord` + staged state. [PROPOSED] (#1908 103face8e, S2.2 task 5c; codec `nv_stx_config::staged_artifact`, `crates/nv-stx-config/src/staged_artifact.rs:38-55`) Payload version 1 is a `staged` record (key 16 = 1); payload version 2 is a `removed` record and only that: key 16 = 2 with key 20 `removed_by` (the remover's public 16-byte `PrincipalId`, never all-zero) and key 21 `removal_key` (the `Idempotency-Key` as received, 16..=128 bytes; never truncated). Keys 20 or 21 in a version-1 frame are `UnknownKey`; a version-2 frame without either key, or whose key 16 is not 2, is `RemovalShape`, checked before every field rule; a version-1 frame with key 16 = 2 is a `Rule` refusal. A reader of version 1 only refuses a version-2 frame as `UnknownPayloadVersion(2)` before reading a byte. The agent's fold keeps the last record per digest: a `removed` digest is not served and its tree is removed at start, a later `staged` record serves it again, and a digest with a record that does not decode is never served (`mgmt/package.rs` `fold_staged`) | DEP | yes | SEAM-17 `StagedArtifact` |
| `0x0031` | `UploadProgress` (verified ranges, expected size/digest, deadline) | DEP / CON | no | SEAM-17 `UploadSession` |
| `0x8032` | `InstallationRecord` (including `Revoked { floor }`). [PROPOSED] As built (codec `nv_stx_config::installation_record`, `crates/nv-stx-config/src/installation_record.rs:8-86`): an `nvstx-dcbor-v1` map; keys 1 `installation_id`, 2 `instance`, 3 `artifact`, 4 `generation`, 5 `state` (the effective state, 1..5 in every version), 6 `dep_code` (iff `failed`), 7 `floor` (uint ≥ 1, iff `revoked`, or in a removal whose prior state was `revoked`, copied byte for byte). Four payload versions, each record with one encoding: **v1** every record without the keys below; **v2** (#1908 103face8e, S2.2 task 5b) v1 plus key 8 `desired` = 2, written only for desired `disabled` (desired enabled is key 8 absent, always v1); **v3** (#1908, task 5d-a) the removal record only: state 4 `removed` plus keys 20 `removed_by` (`PrincipalId`), 21 `removal_key` (`Idempotency-Key`, 16..=128 bytes), 22 `release_files` = 1 (release directory and active link kept, reclaim pending), 23 `teardown` (1 drain, 2 cancel), 24 `prior_state` (2 active, 3 failed or 5 revoked; equal to the audit details'), key 7 iff key 24 = 5, no key 8; **v4** (#1909 4259febd2) the revoked record only: state 5 with key 7 (the floor, required) and key 25 `reason` (1..=256 bytes of UTF-8 with no Unicode Cc or Cf character, stored as received, never parsed), no key 8 and none of 20-24; every `revoked` record is written as v4 (a v1 `revoked` frame still decodes, reason absent). A key outside a version's table (8 in v1; 20-24 in v1/v2; 25 in v1-v3) is `UnknownKey`; the shape rules are checked right after the key table and before every field rule: `DesiredShape` (v2 without key 8 or with key 8 = 1), `RemovalShape` (any v3 rule above), `RevokedShape` (any v4 rule above); a value outside a field's rule is `Rule`. A reader of versions 1..n refuses a later version as `UnknownPayloadVersion` before reading a byte (`decode_up_to`). On main a refused `0x8032` frame fails the installation routes closed (`ERR_DEPENDENCY_UNAVAILABLE`, `services/nv-stx-agent/src/mgmt/installations.rs:866-875`) and refuses the run fold (§3.6 "The run set and the stop set"); compaction keeps every `0x8032` frame (Keep row below). So a core older than #1908 (or than #1909 for a v4 frame) cannot read the installations of a journal in which any installation was disabled, removed or revoked, and re-enabling does not change that: a downgrade across those changes is unsupported | DEP / EXT | yes | SEAM-17 `Installation` |
| `0x8033` | `LocalConfigGeneration` (node-local installation configuration) | DEP / MGT | yes | SEAM-17 `InstallationConfig` |
| `0x0040` | `OperationRecord` | MGT | no | SEAM-17 `Operation` |
| `0x8041` | `CoreUpgrade` (§3.18; payload v1 §3.18.1, codec `nv_stx_config::upgrade_record`) | DEP | yes | SEAM-17 `CoreUpgrade` |
| `0x8042` | `UpdaterStep` (0.27; §3.18.3, codec `nv_stx_config::updater_journal`). Written only to the updater step journal `core-updater/updater.journal`, never to this journal; the code is unique so a misplaced frame is detectable | DEP | yes | |
| `0x0042` | `IdempotencyRecord` (fields of SEAM-20 §3.16) | MGT / ERR | no | SEAM-17 §3.6, §3.13.1 |
| `0x0043` | `ExternalEvidence` (SSH/OS evidence reconciled after a core outage, with original source and timestamps) | MGT / TEL | no | SEAM-17 §3.13.1 [ARCH] (ADMIN §3 L106) |
| `0x0044` | `CoreUpgradeFromFingerprint`. [PROPOSED] (#3919 be2a3c49f4; XO ruling on #3905's MAJOR, option 2; codec `nv_stx_config::upgrade_from_fingerprint`, `crates/nv-stx-config/src/upgrade_from_fingerprint.rs:15-31`): payload v1, an `nvstx-dcbor-v1` map, both keys required: 1 `upgrade_id` (16-byte `OperationId`, never all-zero), 2 `from_exe_sha256` (32 bytes, never all-zero: the SHA-256 of the agent executable that started the upgrade, hashed once at agent start; a fingerprint, never an artifact digest, so it never fills `from_digest`, key 11 or any other digest field). An unknown key, a missing key, a wrong type or length, an all-zero value and an unknown `payload_version` are typed refusals, and `encode` refuses what `decode` refuses. Written only in the batch of a `started` `0x8041` record whose `from_digest` is the all-zero bootstrap sentinel, after that record and before the audit record that closes the batch; never for a real `from`, a failed plan, or when the executable could not be hashed (logged) (`services/nv-stx-agent/src/mgmt/package.rs:2140-2155`, `upgrade/fingerprint.rs:36-56`). Read only by §3.18.2's R8 (c) extension. Compaction: in `FOLD_ELIGIBLE` and `WHOLE_GROUP_ELIGIBLE` (`journal/fold.rs:48-55`), owner `upgrade::fingerprint::FromFingerprintFold`: keyed by `upgrade_id`, a group is kept whole while its upgrade's latest `0x8041` record is not settled (`StateCode::is_settled`) and dropped whole once it is; a record that does not decode is kept verbatim, and an undecodable `0x8041` record means nothing is dropped (`upgrade/fingerprint.rs:112-186`; like the other owners it has no service caller of `Store::compact` yet, `:115`). Schema: `host-journal-dep.v1.cddl` `core-upgrade-from-fingerprint-v1` | DEP | no | |
| `0x0045` | `WebhookFileDelivery`. [PROPOSED] (#3953, a1d9343c9c; CP-001 / S4.23 T2 (b) P1; XO grant of 23 November 2026: non-critical, the fold keeps the last record per (name, kind); codec `nv_stx_config::webhook_file`, `crates/nv-stx-config/src/webhook_file.rs:1-31`, `decode` `:227`, `encode` `:277`). Not SEAM-02 ID kind `0x0045` (`JobId`), a separate number space. Payload v1, an `nvstx-dcbor-v1` map, every key required: 1 `name` (a `[webhook_egress]` destination name, `[a-z0-9][a-z0-9._-]{0,63}`), 2 `kind` (1 `key`, a destination's signing key, 24-64 bytes, written `<name>.key`; 2 `trust_anchor`, PEM certificates of at most 64 KiB, written `<name>-ca.pem`), 3 `sha256` (32 bytes, the content's SHA-256), 4 `bytes` (the content's length, within the kind's bounds). An unknown or missing key, a wrong type, a value outside its rule and an unknown `payload_version` are typed refusals, and `encode` refuses what `decode` refuses; the content itself is never in the record. Written by the agent's `PUT /v1/system/config/webhook-files/{webhook_file_name}` (SEAM-17 §3.22) in one batch with its `dep.storage.webhook_file_installed` audit record (SEAM-18 `0x000A000E`), the `0x0045` record last, so the batch's seq is its seq (`services/nv-stx-agent/src/mgmt/webhook_files.rs:1-20`, `:259`); the helper's `install_webhook_file` (§3.6) is bound to it. In the store's `KNOWN_TYPES` (`crates/nv-stx-journal/src/recover.rs:33-38`) and `FOLD_ELIGIBLE` (`services/nv-stx-agent/src/journal/fold.rs:48-53`). No `host-journal-dep.v1.cddl` entry yet | DEP | no | SEAM-17 §3.22 |
| `0x8050` | `DevelopmentModeTransition` (§3.21) | DEP | yes | SEAM-17 `DevelopmentMode` |
| `0x0051` | `DevelopmentGrant` (session grant bound to epoch; its debug-grant use is retired (q78), never reused) | MGT / CON | no | |
| `0x8060` | `LocalAccountVerifier` | AUZ | yes | SEAM-17 `LocalAccount` |
| `0x0061` | `SessionRevocation` (node-scope sessions: token hashes, principal, issuer, audience, expiries, generation, and their revocations) | AUZ | no | SEAM-17 `Session` (§3.13.1) |
| `0x8070` | `ResourcePolicy` (local limits, revision) | DEP / ADM | yes | SEAM-17 `LocalResourcePolicy` |
| `0x8080` | `RoleDesiredState` (node-local projection of role assignments, generation) | DEP | yes | |
| `0x8081` | `NodeDesiredConfig` (node-scope desired configuration document digest and body) | MGT | yes | SEAM-17 §3.13.1, §3.22 |
| `0x8082` | `ProviderDesiredState` [PROPOSED] (#1696, S1.18 slice 2b prep; allocated by the owner, 8-9 November 2026): payload v1, an `nvstx-dcbor-v1` map, every key required: 1 `instance` (an instance name, §3.2), 2 `desired` (1 running, 2 stopped; append-only, never 0), 3 `expected_release` (the release directory `<d>`, 64 lowercase hex, not all zero), 4 `generation` ≥ 1, 5 `request_id` (16-byte `OperationId`, not all zero). Interim until `0x8032` carries a provider's desired state. The one codec is `nv_stx_config::provider_desired` (INV-DEP-69); its reader `fold` keeps the last record per instance and refuses a generation that goes backwards, or a reused generation with a different record, as corruption. It is not in compaction's `FOLD_ELIGIBLE` (§3.20 "What may fold"), so compaction keeps every frame; no service writes it on main yet | DEP | yes | |
| `0x8090` | `CardHardeningRecord` (§3.25) | DEP | yes | |
| `0x80A0` | `ResourceOwnership` | NVP | yes | SEAM-26 §3.6 |
| `0x80A1` | `OwnerCatalogEntry` | NVP | yes | SEAM-26 §3.6 |
| `0x80A2` | `ControllerTask` | NVP | yes | SEAM-26 §3.6 |
| `0x80A3` | `EnforcementProposalState` | NVP | yes | SEAM-26 §3.6 |
| `0x00A4` | `PlatformBaselineDeclaration` | NVP | no | SEAM-26 §3.6 |
| `0x00A5` | `MatrixBinding` | NVP | no | SEAM-26 §3.6 |
| `0x0100` | `AuditRecord` (exact `nvstx.audit.v1` protobuf bytes, SEAM-18 §3.5; inside a mutation's batch in `log-` segments, moved to `audit-` segments by compaction ((0.44) as built: byte-exact with its flags, keeping its seq, never dropped and never folded, **Compaction (0.44)**); (0.41, interim) an event not tied to a state mutation is a one-frame batch of its own in `log-`; (0.42) a `tel.audit.reserve_tier_changed` event only as the tier-change door's one-frame batch. Every frame of this type carries bit1, and no frame of another type does) | TEL | no | SEAM-17 `AuditRecord` |

| Rule | Tag |
|---|---|
| Append: write the batch's frames, `fdatasync` once, then acknowledge; a new segment is created as a temp file, `fsync`ed, renamed, then the directory is `fsync`ed; a batch never spans two segments | [PROPOSED]; never acknowledge undurable mutations [ARCH] (ADMIN §1.1 L36) |
| A mutation is one batch (`batch_start` ... `batch_end`) holding its state records, its `OperationRecord`, its `IdempotencyRecord` and its `AuditRecord`; it is acknowledged only after `fdatasync`; a batch without `batch_end` at replay is discarded as a whole (SEAM-17 §3.13.1); if the batch is refused before its first `write()` (journal `ReadOnly`, state budget refused, journal not openable), the mutation is rejected with `MGT_LOCAL_PERSIST_FAILED` (SEAM-17 §3.8, the one management-host persistence code) and nothing is acknowledged; (0.28) if the `write()` or `fdatasync()` itself fails, the batch may or may not be durable, so nothing is acknowledged and the caller gets SEAM-20 `ERR_OUTCOME_UNKNOWN` with a `ReconcileRef::Operation`. The journal then turns `ReadOnly` (`AfterIoError`), and the restart replay decides the outcome (SEAM-20 INV-ERR-13; nv-stx ruling, 4 November 2026). A failed segment roll (the new segment's temp file, `fsync`, rename or directory `fsync`) also reports the batch as unknown although none of its bytes were written: conservative, never a false "not applied" | [ARCH] audit before acknowledgment (MVP §3 L206; ADMIN §3 L100); batch mechanism [PROPOSED] |
| Recovery: scan segments in order; a torn final frame (short read or CRC mismatch at the tail) is truncated together with the rest of its unfinished batch; a CRC mismatch before the tail, a missing seq, or a `batch_start` followed by another `batch_start` before `batch_end` makes the journal `ReadOnly` (mutations refused, diagnostics available); (0.41) bit1 is set on exactly the `0x0100` frames, so a CRC-valid frame whose bit1 disagrees with its type (a `0x0100` without it, any other type with it) makes the journal `ReadOnly` wherever it is, inside an unfinished batch at the tail included: it was written that way, so it is never truncated as a torn write, while the same bytes with consistent flags in a torn tail are still truncated (nv-stx rulings Q4, Q13); (0.44) with a snapshot, an `audit-` file or a `0x8002` present, the open classifies first and acts second under the open rules of **Compaction (0.44)** (rules 0-5): the live run and each leftover segment below the marker are scanned separately, damage in frame 0 or 1 of a marker segment is corruption, never a torn tail, a corrupt `audit-` file makes the journal `ReadOnly`, and an `audit-` file that cannot be read (an I/O error) fails the open with nothing changed (`MGT_LOCAL_PERSIST_FAILED`, as an unreadable `log-` or `snapshot-` file or journal directory does); (0.44, nv-stx's ruling on the plan's Q-D5) such a failed open is never latched: nothing is persisted, so the next start retries the open from the same bytes; the open's Phase A reads (the journal and `audit/` directory listings and the whole-file reads of `log-`, `snapshot-` and `audit-` files) log the file's name and its errno class (`tracing::error!`, fields `f.file` and `f.errno_class`, the `io::ErrorKind`); the open's remaining I/O errors (Phase B's directory listings, `load`'s stat, existence probe and append-open) fail closed without that log line until WP-D0-05 S4c-2d, which logs every open-time I/O error and makes readiness report a failed open (**Compaction (0.44)**, Phase A) | [ARCH] read-only diagnosis preserved (ADMIN §1.1 L36); mechanism [PROPOSED] |
| (S2.18 as built, #2062, lane nv-stx3; SEAM-19 owner rulings Q1, Q2 (a)-(f), 12 November 2026) **In-place rebuild.** A journal that is `ReadOnly(AfterIoError)` may leave that state in process, through SEAM-17 §3.19's `POST /v1/recovery/journal/rebuild`; a restart, whose open runs the same recovery, stays the first remedy. **Plan** (Phase A, nothing written): only `AfterIoError` is rebuildable. The files must classify as rule 0 or 1 with a writable live scan and no compaction left to finish, and the committed frames must equal the acknowledged frames the store holds; a complete batch past them is refused, because a restart decides it (SEAM-20 INV-ERR-13). **Cut:** the torn tail is cut back to the last acknowledged frame boundary through a fresh descriptor: `ftruncate`, `fdatasync`, then `fsync` of the directory. **Verify:** Phase A runs again on fresh reads and the journal reopens on fresh descriptors (the `journal.lock` description is kept). Every acknowledged frame's seq and CRC must read back equal, nothing may lie past them, and the identity, floors and recovery-policy frames and the node must be byte-identical; any difference keeps the old store `ReadOnly`. **Audit:** exactly one audit record (`mgt.recovery.journal_rebuilt`, action 88) is the first append on the reopened journal. Any failure leaves the journal `ReadOnly(AfterIoError)` with nothing appended. A journal damaged at open is refused (Q1: a later slice). Code: `services/nv-stx-agent/src/journal/rebuild.rs` (`rebuild_plan` L265, `rebuild` L364) | [PROPOSED] |
| Compaction writes a snapshot of live state, moves audit records from covered `log-` segments into `audit-` segments, then deletes covered segments; security records (trust, claims, bindings, identity and revocation floors, mode transitions, revocations, recovery policy, NVP controller tasks) and their history floors are never dropped; an unexported audit record is never dropped. (0.44) How this is read and done: **Compaction (0.44)** below (the fold reading of nv-stx's ruling of 5 November 2026 on Q-E1 (b), accepted by the operator; `FOLD_ELIGIBLE`; the owner contract and the store-side post-condition; the crash-safe order; the open rules) | [ARCH] compaction cannot discard required security records (MVP §3 L206); the 0.44 reading and protocol [PROPOSED] |
| Budgets inside 16 MiB: identity/config 1 MiB, journal 4 MiB, audit 6 MiB, logs 4 MiB, reserve 1 MiB. The audit share follows the SEAM-18 §3.9 tiers: at `mutation-floor` audited mutations fail with `TEL_AUDIT_RESERVE_FULL` (SEAM-18 OD-TEL-17: one code for a full audit reserve) while reads and recovery stay available; at `recovery-floor` only recovery, break-glass and reserve-relief batches are admitted. A full state budget outside the audit share rejects mutations with `MGT_LOCAL_PERSIST_FAILED` (SEAM-17 §3.8), reads and recovery staying available. (0.41) A recovery-class batch (teardown, recovery identity, break-glass) carries at least one `0x0100` record and at least one state record; a batch lacking either is refused before its first `write()` with `MGT_LOCAL_PERSIST_FAILED` and nothing is written, at every tier. A recovery batch passes the floors only with its own audit record and state, and the only audit-only writes admitted at a floor are the interim one-frame audit batch, refused at `recovery-floor` (nv-stx ruling on t3b, 5 November 2026), plus (0.42) the tier-change door's `TierChange` batch, admitted at every tier (an ordinary batch of `0x0100` records alone is refused at both floors like every ordinary batch). (0.42, reworded in 0.43) The reserve (MED-4, nv-stx ruling on #680; Q-C1; nv-stx's #691 MED-1): a `LocalOnly` or `TierChange` batch that takes reserve bytes (the reserve held after it exceeds the reserve held before it; a segment roll's `JournalHeader` charged into a full journal share counts) is refused before the first `write()` if the reserve's own SEAM-18 §3.9 tier after it would be `mutation-floor` or worse, or if it would overrun the reserve (`LocalOnly` with `MGT_LOCAL_PERSIST_FAILED`, or `TEL_AUDIT_RESERVE_FULL` when its audit part does not fit; `TierChange` with `TEL_AUDIT_RESERVE_FULL`); one that takes no reserve bytes passes the cap whatever the reserve's tier. So at least 10 % of the reserve is always left for recovery-class batches, which keep the whole reserve. (0.43) A `LocalOnly` batch carries at least one state record; a batch of `0x0100` records alone is refused before the first `write()` with `MGT_LOCAL_PERSIST_FAILED` and nothing is written, at every tier (nv-stx ruling on t3c-1, 5 November 2026: audit-only bytes follow the audit class's own tier rules). (0.44) Compaction is the reserve-relief action of `recovery-floor` (SEAM-18 §3.9; it drops no audit record, so it needs no retention approval): it is not a batch, has no batch class and passes every tier; its transient (the new snapshot and the `audit-` copy) is charged to the total of the journal share, the audit share and the reserve, it may use the reserve for that, and one that does not fit is refused with nothing written (**Compaction (0.44)**) | [ARCH] 16 MiB, reserves (MVP §3 L197; MVP §16 L1195); split and tiers [PROPOSED] (SEAM-18 §3.9); the 0.41 recovery-batch shape [PROPOSED]; the 0.42 door and reserve cap [PROPOSED]; the 0.43 cap wording and `LocalOnly` shape [PROPOSED]; the 0.44 reserve-relief rule [PROPOSED] |
| Missing or corrupt host state never silently resets an enrolled node to unclaimed; recovery follows independently held policy and identity | [ARCH] (ADMIN §1.1 L36) |
| The journal is never replayed or imported as tenant or cluster authority | [ARCH] (CPD §1 L45; MKT §16 L712) |

**Compaction (0.44)** [PROPOSED] (WP-D0-04 task 3 slice t3c-2; nv-stx's ruling of 5 November 2026 on Q-E1 (b) with
constraints 1-3, accepted by the operator the same day; nv-stx's rulings on the `log-` marker, the `0x8060` rehash
bound and the open rules, and its reviews of the plan up to revision 8; SEAM-17 consent for the kind-4-only `0x8023`
fold from nv-stx, SEAM-23 non-author consent from lane nv-stx7, sole-owner stand-in). The [ARCH] source is MVP §3
L206, "State compaction cannot discard required security records", which the Compaction row above restates; this
paragraph is how that row is read and done. Code: `services/nv-stx-agent/src/journal/store.rs` (`Store::compact`,
`Store::compaction_due`, the open), `services/nv-stx-agent/src/journal/layout.rs` (the open's classification, rules
0-5), `services/nv-stx-agent/src/journal/fold.rs` (`FOLD_ELIGIBLE`, `FoldOwner`), the
owners in `identity_floors.rs` and `bootstrap_store.rs`, and `crates/nv-stx-journal` (the snapshot and `audit-`
scans, the `0x8002` codec, `KNOWN_TYPES` with `0x8002`).

**The reading of the [ARCH] row.** Keep the current security state and its rollback floors, plus every security
event; older same-key copies may fold. A superseded frame folds only when all three hold:
1. the snapshot keeps its key's last (highest-seq) frame, and every monotone field (generations, epochs, floors) is
   carried at its maximum, in that frame or in `0x8013`: no fold lowers a floor;
2. event-type security records never fold: every instance is kept;
3. an unexported audit record is never dropped.

**What may fold.** `FOLD_ELIGIBLE` is a closed allowlist of (record type, owner). Adding a type is a `FOLD_ELIGIBLE`
change in a SEAM-19 version, under the router.

| Type | Rule | Owner and key | A superseded frame is dropped when |
|---|---|---|---|
| `0x8013` `IdentityFloors` | folds to the last frame | `identity_floors` (SEAM-13 payload), one key | always: `check_step`'s ≤ rules are transitive, so the last frame dominates |
| `0x8023` `EnrollmentClaim`, kind 4 only | folds to the last frame per key | `bootstrap_store` (the `nv-stx-auth` kind-4 codec), key (kind = 4, `claim_id`), never `claim_id` alone | always; a consumed claim folds to its consumed last frame (the owner's own end state), never to absence. Kinds 1-3, and any kind ≥ 5 a later version adds, have no key and are kept verbatim. A frame whose kind or `claim_id` does not decode is damage: compaction is refused, the frame is never folded or skipped. Two checks refuse it: `key` and `check`'s refold over the owner's frames; `key`'s refusal is defence in depth (nv-stx's ruling (3) on the slice) |
| `0x8060` `LocalAccountVerifier` | folds to the last frame per key | `bootstrap_store`, key `credential_id` | only when its generation is strictly lower than the kept frame's; a frame at an equal generation (a rehash) is kept, so every dropped frame is blocked from rollback by a higher generation |
| `0x8050`, `0x8020`, `0x8012`, `0x80A2` | never fold (event-type security records: mode transitions, consumed claims, recovery policy, NVP controller tasks) | none; an owner claiming one is refused | never |
| `0x0100` | never folds: moved to `audit-` byte-exact, never dropped (constraint 3) | none; an owner claiming it is refused | never |
| `0x8001`, `0x8002` | store framing | none; an owner claiming one is refused | only covered `JournalHeader`s and covered markers, counted in the `0x8001` run |
| `0x0044` `CoreUpgradeFromFingerprint` [PROPOSED] (#3919) | whole group (`WHOLE_GROUP_ELIGIBLE`, as `0x0031`) | `upgrade::fingerprint::FromFingerprintFold`, key `upgrade_id`; a frame that does not decode has no key and is kept verbatim | the whole group, newest frame included, once the upgrade's latest `0x8041` record `is_settled()`; never while it is unsettled, and nothing when any `0x8041` record does not decode (`services/nv-stx-agent/src/upgrade/fingerprint.rs:112-186`) |
| `0x0045` `WebhookFileDelivery` [PROPOSED] (#3953) | folds to the last frame per key | `mgmt::webhook_files::WebhookFileFold`, key (`kind`, `name`); a frame that does not decode refuses the compaction (damage is never folded or skipped) | when a later frame has the same (`kind`, `name`); `check` refuses a fold that would change the last delivery of any (name, kind) (`services/nv-stx-agent/src/mgmt/webhook_files.rs:567-615`). Like the other owners it has no service caller of `Store::compact` yet |
| every other type, `0x0061`, `0x8011`, `0x8021`, `0x8032`, `0x0040` and `0x0042` included | Keep: every frame verbatim, until its payload owner registers a rule in a later SEAM-19 version | none; an owner claiming one is refused | never |

- **`0x0061` stays Keep.** SEAM-14 0.25 §3.19 (held) states a session fold rule, but dropping an ended session's entry
  and revocation is not an "older same-key copy" under the accepted reading. Operator ruling q10 (5 November 2026): a
  later card-journal compaction version may drop a `0x0061` node-session revocation only together with a session that
  can never be accepted again (another boot, or past its expiry on the card's monotonic clock); that version cites q10
  and SEAM-14's §3.19 rule.
- **`0x8020` and `0x8021` stay Keep** (a condition of the SEAM-23 consent): SEAM-13 0.32 counts pending and expired
  `0x8021` reservations toward the binding floor, and any later fold of `0x8021` folds only into the maximum and never
  drops one.

**The owner contract.** An owner (`FoldOwner`) is a pure value: it holds codecs, step functions and key material,
locks nothing, and derives any MAC key inside the call. It has `record_types`, `key(frame)` (`None`: keep this frame
verbatim; an error refuses the compaction), `may_drop(superseded, kept)` (an error refuses) and `check(full,
folded)`: the owner's own fold over the frames of its own types succeeds (not damaged or latched) and equals its fold
over the folded view, and every frame with no key is byte-present in the folded view. The store:
1. refuses an owner of a type outside `FOLD_ELIGIBLE` and two owners of one type;
2. keeps every frame of an eligible type that has no owner, so `compact(&[])` writes the verbatim snapshot;
3. routes to each owner only the frames of the types it claims, groups them by (record type, key), keeps the
   highest-seq frame of each group and asks `may_drop` for every other frame of the group;
4. runs each owner's `check`;
5. checks its own post-condition, independent of every owner, before any write: every frame of an unclaimed type is
   in the snapshot under kept-frame equality, the highest-seq frame of every folded key is kept, the drop set holds
   only frames of claimed types, and every `0x0100` frame is moved to `audit-`, never dropped.

Any refusal writes nothing, keeps the store writable and emits `tracing::warn!` naming the type and the reason. The
store never decodes a payload.

**Kept frames (F4) and equality.**
- Every kept frame keeps its record type, payload version, seq and payload bytes exactly as read from disk. Its flags
  are rewritten to bit0 (batch flags stripped) and its CRCs recomputed.
- No frame is synthesised or re-encoded from a decoded value. Apart from the `JournalHeader`s of the snapshot and the
  marker segment, the `0x8002` frames are the only frames compaction writes, and frames are dropped only by an
  allowlisted owner rule.
- **Kept-frame equality:** (record type, payload version, seq, payload) equal, and the snapshot frame's flags exactly
  bit0. Encoded bytes and CRCs are never compared for kept frames.
- **`audit-` equality:** whole-frame byte equality, flags included, so a tier-change door frame keeps
  `batch_start|batch_end` and the announced tier derives the same after a compaction.

**`0x8002 CompactionTombstone`, payload version 1** (DEP; `schemas/records/dep/host-journal-dep.v1.cddl`; codec in
`nv-stx-journal`, hand-encoded like the header). A deterministic CBOR uint-key map; an unknown key or payload version
is refused:

```cddl
compaction-tombstone-v1 = {
  1 => uint .le 65535,            ; family: the dropped run's record type (0x8001 for covered headers and markers;
                                  ; 0x8002 in the log- marker)
  2 => uint .ge 1,                ; first_seq (1 in the marker)
  3 => uint,                      ; last_seq (S in the marker)
  4 => uint .ge 1,                ; dropped: seqs of [first_seq, last_seq] held by no kept or audit- frame
}
```

The same rule is in `schemas/records/dep/host-journal-dep.v1.cddl`; the decoder also refuses first_seq > last_seq and
a `dropped` larger than the run.

- **Snapshot tombstones:** flags bit0|bit2, no batch flags. One merged run per family whose `dropped` is > 0, plus the
  `0x8001` run (which always counts at least one covered header), each extended by every later compaction, so their
  number stays constant. A tombstone's seq is its key 3 (`last_seq`), a dropped seq that no kept frame carries; the
  snapshot is written in seq order.
- **Coverage, (0, S]:** every seq ≤ S is in a kept frame, an `audit-` frame or a run's range, and the number of seqs
  found in no frame equals the sum of the runs' `dropped`, so one lost frame is always detected. As an explicit
  exception, the `0x8001` run also counts the seqs of covered markers.
- **The `log-` marker:** frame 1 of the marker segment `log-<S+1>`, after its `JournalHeader` at seq S+1 (`created_seq`
  S+1); seq S+2, flags 0 (no bit0, no bit2, no batch flags). Same codec: `{1: 0x8002, 2: 1, 3: S, 4: the sum of the
  snapshot tombstones' dropped}`. It is the only legal `0x8002` in `log-`. A pre-0.44 reader, whose known types lack
  `0x8002`, meets an unknown critical type and opens `ReadOnly`: the marker exists for that.
- **Flags:** bit2 on any other type, a snapshot `0x8002` without bit2, bit2 in `log-` or `audit-`, bit2 without bit0,
  or a `0x8002` in `log-` other than a marker segment's frame 1 makes the journal `ReadOnly`.
- **Never served:** tombstones and markers are hidden from `frames()`, from the announced-tier derivation and from
  `pending_crossing`; `tombstones()` is a diagnostic view.

**Definitions.**
- **S:** the snapshot's header seq, the last committed seq the compaction covers. **S_prev:** the newest snapshot's S
  before this compaction (0 if none). **S_new:** the newest snapshot present. **S_m:** the S named by the lowest marker
  segment, if any.
- **Orphan threshold T** = max(S_new, the S named by the highest marker segment); never taken from the snapshots alone.
- **Marker segment:** a `log-<X>` whose frame 0 is the `JournalHeader` at seq X and whose frame 1 is a `0x8002` with
  flags 0 at seq X+1, naming S = X−1. Frames 0 and 1 are written as one temporary file and linked in, so no crash tears
  them apart; frames 2 and later are ordinary appends.
- **Covered segment:** a `log-` whose frames all lie at or below S_new. **Live segment:** one whose first seq is above
  S_new. A segment with frames on both sides **straddles**. **Below the marker:** a `log-` with a lower name than the
  marker segment.
- **Two runs, scanned separately.** The **live run** (the marker segment upward, or every `log-` with no marker) is
  scanned as one 0.43 chain: contiguous +1 seqs across segments, the torn-tail allowance on the globally last segment
  only. The **leftover set** (the `log-` segments below the marker segment) is scanned one segment at a time:
  internally contiguous, no torn tail. Gaps between leftovers, and between the highest leftover and the marker, are
  normal and never a seq gap.

**The order (live path).** Under the journal lock (`&mut` store), never inside an append:

| Step | Action | A failure here |
|---|---|---|
| 0 | Close in memory: no current segment, `next_seq` unchanged, no file created. S = the last committed seq, so the compaction covers through the segment just closed. As built it runs after step 1's checks and the transient check, so a refusal there leaves the current segment open | |
| 1 | Fold in memory over the base (the current snapshot, if any, and the live chain); run the owner checks and the store-side post-condition | nothing written, store writable |
| 2 | First the in-session orphan pass: every `audit-X` with X > S_prev is left by an earlier failed attempt in this session; each needs the one-way proof (each of its `0x0100` frames byte-equal to a frame in live `log-`) and is then unlinked, `audit/` `fsync`ed. Then write a fresh `audit-S` (temporary file opened `create_new`, `fdatasync`, rename, `fsync` `audit/`) | an unproven orphan or a failed unlink: `ReadOnly(AfterIoError)`, nothing else written. `ENOSPC` or `EIO` while writing `audit-S`: only this compaction fails, appends continue |
| 3 | Read `audit-S` back: the covered `0x0100` frames in (S_prev, S] equal `audit-S`'s, byte for byte, both ways. Nothing is unlinked here | `audit-S` stays as an orphan (removed after proof by the next compaction's step 2 or the next open), store writable |
| 4 | Write `snapshot-S`: temporary file, `fdatasync`, rename, `fsync` `journal/` | before the rename: store writable. From the rename on, every failure is `ReadOnly(AfterIoError)` until reopen |
| 5 | Read `snapshot-S` back: CRCs, the snapshot scan, kept-frame equality with the fold, tombstone coverage with the sum of `dropped` | `ReadOnly(AfterIoError)` |
| 6 | The marker: write `.tmp-marker-<S+1>` (header at S+1, marker at S+2), `fdatasync`; `hard_link` it to `log-<S+1>` (no-replace: `EEXIST` is refused, and step 0 makes it unreachable); unlink the temporary file; `fsync` `journal/`. `next_seq` = S+3 and the marker segment is the current segment | `ReadOnly(AfterIoError)` |
| 7 | Unlink the covered `log-` segments (every `log-` whose frames all lie at or below S, an older marker segment included), newest first; `fsync` `journal/` | `ReadOnly(AfterIoError)`; the open finishes the unlinks (rule 1b) |
| 8 | Unlink the older snapshots, never an `audit-` file; `fsync` `journal/` | `ReadOnly(AfterIoError)`; the open finishes (rules 1, 1b) |

Every step boundary has a failpoint (CT-DEP-10). Compaction never unlinks an `audit-X` with X ≤ S_prev: the only
`audit-` files anything unlinks are a proven orphan above the newest snapshot (step 2's pass or the open's orphan
pass) and `audit-S_new` in a rule-3 roll-back after the two-way check. `audit-` files therefore accumulate, one per
compaction, until an R0/R1 trim exists (SEAM-18 §3.8; owed to CP-006 export and a node-stream retention period).

**The open (0.44 reader): classify first, then act.**

Phase A, classification, read-only under the journal lock:
- Take an inventory of snapshots, `audit-` files, `log-` segments, `*.nvj.tmp` and `.tmp-marker-*`. As built, the
  open reads each file whole (the `audit-` files are bounded by the audit share). Today's peak, for a journal this
  store wrote, is the file bytes of the audit share plus the `log-` run and snapshot in the journal share plus the
  reserve spill: `AUDIT_BUDGET` + `JOURNAL_BUDGET` + `RESERVE_BUDGET` = 6,291,456 + 4,194,304 + 1,048,576 =
  11,534,336 B (about 11 MiB; the audit share alone is 5,662,789 B at its floor entry), held as raw `log-` bytes and
  decoded `audit-` and snapshot frames, so the resident peak is of that order (not measured). The streaming open
  (phase A frame by frame, peak buffer ≤ `HEADER_LEN` + `MAX_PAYLOAD` = 65,568 B) and T11
  (`ct_dep_08_open_streams_audit_in_bounded_memory`) green are preconditions of WP-D0-05 S4c-2d; S4c-2d does not merge
  without them (nv-stx ruling, 5 Nov 2026). S4c-2d's other merge conditions (nv-stx's review of t3c-2): every
  open-time I/O error is logged, through one error mapping at the open's return, with a test per site (as built only
  Phase A's reads log, through `layout::read_failed`); `load`'s `exists()` probe becomes `try_exists()?`, so an I/O
  error there fails the open instead of skipping a segment; and the S4c-2d plan lists F7/T11 (the streaming open
  above), OD-DEP-37, the compaction-caller rule ("Trigger" below) and readiness reporting of a failed open. No
  product path opens the journal before S4c-2d.
- Scan the live run and each leftover segment separately (the two runs above), and compute, without applying it, the
  torn-tail truncation of the globally last segment. Never run one whole-chain 0.43 scan over every `log-`.
- **Damage scope.** Corruption applies to frames 0 and 1 of a marker segment only: a `log-<X>` whose frame 1 decodes
  as `0x8002`, or `log-<S_new+1>` when no `log-` lies below it. Every other segment keeps the 0.43 rules: a torn tail
  of the last segment, a torn frame 1 after a roll included, is truncated, and damage anywhere else is corruption. If
  `log-<S_new+1>` is the last segment with a torn frame 1 while the full chain 1..S_new lies below it, the chain is
  whole (a 0.43 roll after a downgrade, or a marker damaged before any unlink): it is truncated and rule 3 rolls back
  losslessly.
- Pick exactly one rule. The preconditions are mutually exclusive, so their order carries no meaning.

| Rule | Precondition | Action (Phase B) |
|---|---|---|
| 0 | No snapshot, no `0x8002` anywhere in `log-`, and at least one `log-` (or a directory empty apart from temporary files) | The 0.43 open, then the cleanup |
| 1 | A marker segment names S_new, no `log-` lies below it, its keys check against `snapshot-S_new` (key 2 = 1, key 3 = S_new, key 4 = the sum of its tombstones' `dropped`), and it is the only marker segment | Delete the snapshots older than S_new, `fsync`. Normal open |
| 1b | A marker segment names S_new, some `log-` lie below it, and no marker segment lies above it. Each segment below lies entirely at or below S_new (a straddle is rule 5) and passes the one-way check keyed by seq: a frame at a seq the snapshot keeps equals that kept frame (kept-frame equality; a mismatch is rule 5); a frame at any other seq lies inside a tombstone run of its own family (an eligible type, a covered header, or an older segment's frame-1 marker naming an older snapshot ≤ S_new), or is a `0x0100` frame byte-equal in the `audit-` file whose range holds its seq | Finish the unlinks newest first, then delete the snapshots older than S_new, with `fsync`s. Normal open |
| 2 | No marker segment exists (a first compaction; so no marker names S_new), the chain is complete 1..S_new, and no committed frame has a seq above S_new | Roll forward after the owner-free re-verify: kept-frame equality, tombstone coverage with the sum of `dropped`, the two-way `audit-S_new` check, and the highest-seq base frame of each folded type kept. Then steps 6-8. A mismatch is rule 5 |
| 3 | No marker segment exists, the chain is complete 1..S_new, and a committed frame has a seq above S_new in any segment (inside the last covered segment, or in a rolled `log-<S_new+1>`, a header-only one included): only a pre-0.44 agent appending after a downgrade produces this | Roll back: the two-way `audit-S_new` check against the whole chain, then delete `snapshot-S_new`, then `audit-S_new`, with `fsync`s, and open the whole chain. A mismatch is rule 5, nothing deleted |
| 4 | All of: (i) no marker names S_new (implied by (ii), kept as documentation); (ii) exactly one marker segment exists, it names a present snapshot S_m < S_new, and no `log-` lies below it; (iii) the chain (S_m, S_new] is complete from the marker's header at S_m+1 (implied by (iv), the live run's scan and the marker's shape; kept as documentation, no mutant, like (i)); (iv) the base check against snapshot-S_m plus the chain (S_m, S_new]: kept frames ≤ S_m equal S_m's, kept frames in (S_m, S_new] equal the chain's, seqs present in S_m but absent from S_new lie in S_new's runs, the growth of the sum of `dropped` equals the frames dropped from that base (covered headers and markers counted), and the two-way `audit-S_new` check over (S_m, S_new] holds | Delete the snapshots older than S_m. With no committed frame above S_new, roll forward (steps 6-8; step 7 also unlinks the old marker segment); otherwise roll back as in rule 3, leaving a rule-1 state. No crash reaches the roll-back branch, which is tested as a forged state |
| 5 | Anything else | `ReadOnly`. Nothing is written or deleted, temporary files and orphans included |

Rule 5 includes a marker naming a missing snapshot; a key mismatch; a seq gap inside the live run or inside one
leftover segment; a straddle below a marker (the straddle check applies only when a marker exists, never in rules 2
and 3); a `0x8002` anywhere other than a marker segment's frame 1; damage in frame 0 or 1 of a marker segment; a
snapshot with no `log-` at all; no `log-` at all while any `audit-` or snapshot file exists; and a chain that is
incomplete below S_new with no marker.

As built, the rules add fail-closed preconditions (the safest reading, reported with the slice): rule 0 requires
the live run to start at seq 1 when it holds frames; rules 2 and 3 require exactly one snapshot, `audit-S_new` present
and no `audit-` file below it; rule 4 requires `audit-S_new` present; rules 1, 1b, 2 and 4 require the newest
snapshot's coverage (its kept seqs, the moved seqs of the `audit-` files at or below it and its runs' `dropped` are
1..S_new exactly). A state failing one of them is rule 5.

Which check catches a missing frame in rule 4 (nv-stx's ruling (2) on the slice): a gap at the base of the chain (the
frames just above S_m) is caught by (iv)'s base check (a kept frame with no equal base frame, or the growth of the sum
of `dropped` differing from the frames dropped from the base); a gap in the middle of the chain by the live run's seq
check and, behind it, the dropped count or the coverage; an `audit-` frame missing on either side by the two-way
`audit-S_new` check. With (ii) in force, (iii) therefore detects nothing on its own; the code keeps its checks, and
they are what refuses a rule-4 state when (ii)'s "only marker segment" clause is dropped (a falsification result).

Phase B, rules 0-4 only, each step crash-safe (temporary file, rename, `fsync`; the directory `fsync`ed after each
rename and unlink), under the journal lock before any writer, with failpoints:
1. apply Phase A's torn-tail truncation of the last segment (a segment torn inside its header is removed, as before);
2. delete `*.nvj.tmp` in `journal/` and `audit/`, and `.tmp-marker-*` in `journal/`, then `fsync` each directory
   touched; step 6 then never meets a stale marker file, and still opens its own with `create_new`;
3. run the rule's action;
4. the orphan pass: an `audit-X` with X > T is unlinked only after the one-way proof that each of its `0x0100` frames is
   byte-equal to a frame in live `log-`; a mismatch is `ReadOnly`, and the file is kept.

After the open, `frames()` is the snapshot's kept frames followed by the live `log-` frames (readers merge by seq and
never assume contiguous seqs), `audit_frames()` streams the moved `0x0100` frames from disk, and the announced tier is
derived over the `audit-` frames up to S and then over `frames()`.

**The 0.43-reader guarantee.** A 0.43 agent reads every crash state of a 0.44 compaction as either complete from
seq 1 (the full old chain) or `ReadOnly` (a seq gap below the marker segment, or the marker's unknown critical type),
never as a silent reset (the [ARCH] row above: missing or corrupt host state never silently resets an enrolled node to
unclaimed). Every crash state keeps at least one `log-` file, because a 0.43 open that finds none creates a fresh,
empty journal. Residual: a 0.43 reader would truncate a corrupted final marker as a torn tail; that needs media
corruption plus a downgrade, and OD-DEP-03 rules out automatic reverts.

**Trigger, relief and failure.**
- **Trigger.** `compaction_due()` and `compact(owners)` are store calls, never made inside an append (SEAM-20
  INV-ERR-13). Compaction is triggered when `compaction_due()` turns true after a commit (at least two live `log-`
  segments, so a closed segment can be covered), the Q-D4 caller model (nv-stx's ruling (1) on the slice). The latest
  point at which a due compaction must run is before the journal accepts its next ordinary mutation, never "some later
  commit": the caller runs it after the commit that made it due and before it admits the next ordinary batch. The
  growth bounds below assume that cadence. No product caller compacts yet: the caller is owed to the journal wiring
  (WP-D0-05 S4c-2d), which carries this rule, and until then the bounds below are a store property, not product
  behaviour; the store itself does not refuse a batch because a compaction is due.
- **A deferred compaction.** A compaction that runs late covers more: its transient copies every `0x0100` frame since
  the last snapshot. One deferred compaction over a full audit share (the 9,647 max-pairing mutations below, with no
  compaction between them) is refused by the transient bound with `Budget` and fails closed.
- **Reserve relief.** Compaction is the reserve-relief action of the budgets row: no batch class, every tier. It is
  refused only when the journal is `ReadOnly`, when the transient does not fit (`Budget`, nothing written), or by a
  fold refusal. It writes nothing (and reports nothing) when the live run holds no frame but `JournalHeader`s and the
  marker.
- **What it frees.** Of the journal share only: the dropped frames, the covered headers and markers, less the
  tombstones and the new snapshot's header and marker. Never audit bytes: `audit_used`, the audit tier and
  `audit_status()` are unchanged, and compaction claims no Q9 exit (`FullNoExporter` stays until CP-006 export and an
  R0/R1 trim exist).
- **Failure.** Before step 4's rename a failure fails only that compaction and appends continue; after it the journal
  is `ReadOnly(AfterIoError)` until reopen, and appends get `MGT_LOCAL_PERSIST_FAILED`.
- **After a `Budget` refusal** (nv-stx's ruling (1) (b) on the slice; CT-DEP-10
  `ct_dep_10_a_refused_compaction_fails_closed_and_reopens_identically`):
  - nothing is written; the journal stays valid, readable and writable (never `ReadOnly`), and a reopen finds every
    file, frame and usage figure identical (rule 0, or the rule it had);
  - the store keeps no memory of the refusal: every later batch is admitted or refused by the budgets row alone, and
    nothing is ever accepted past a share, the reserve cap or the 16 MiB total;
  - in the case above (the audit share at `mutation-floor` or worse), ordinary and `LocalOnly` batches are refused
    with `TEL_AUDIT_RESERVE_FULL` by the audit share's tier gate, not by the reserve cap, until the share is relieved
    (CP-006 export and an R0/R1 trim; compaction does not relieve it); recovery-class batches pass both floors and may
    use the whole reserve; the interim audit-only event is admitted at `mutation-floor` and refused at
    `recovery-floor`; the tier-change door is admitted at every tier under the cap;
  - below the floor, a compaction refused with `Budget` leaves ordinary batches admitted while they fit the shares
    (measured by a probe recorded in the slice's verification manifest: a refused compaction at `normal`, then an
    ordinary batch committed and a second compaction refused again); they are
    refused when a share is full (`Budget` → `MGT_LOCAL_PERSIST_FAILED`, or the audit floor);
  - the transient only grows until a compaction succeeds, so in 0.44 a refused compaction stays refused. 0.44 has no
    bounded way out: no chunked compaction under the transient bound, and no recovery-tier or operator action that
    relieves it. A node can therefore stay fail-closed with no way out, which is not acceptable for the product;
    OD-DEP-37 records the decision, decide by before WP-D0-05 S4c-2d lands.

**Growth bounds** (arithmetic from the §3.20 budgets and the t3c-0 measurement, the max pairing of a 273-B state frame
and a 587-B audit frame per batch; recorded in the slice's verification manifest).
- **Journal share after a compaction:** J ≤ 333,174 + T + P·k′·f + N_sessions·(f_entry + f_revocation) B, where:
  - P is passes of the EX-D0 campaign (68 J1-audited mutations each);
  - T is the tombstone and marker frames: at most four snapshot runs (the three fold families and `0x8001`), each a
    32-byte frame header plus a payload of ≤ 23 B, and the marker, whose key 2 is always 1 (payload ≤ 19 B), while
    seqs and counts stay below 2^32, so T ≤ 4 · 55 + 51 = 271 B (`tombstone::encode`);
  - k′ is the frames per pass of never-fold and Keep types other than `0x0061`, at f B each;
  - N_sessions is the node sessions, each leaving one `0x0061` entry and one revocation.
- **This is not flat.** It grows per security event, never per mutation. The audit share binds first: 9,647 max-size
  events, 141 passes. With `0x0061` counted in k (k = 17 per pass), the transient ceiling below is reached after 241
  (f = 587) to 519 (f = 273) passes.
- **Transient ceiling:** late in life the old and new snapshots coexist, so 2·S0 ≤ 11,534,336 − 332,901 − 715,553 −
  5,662,789 (covered segment state and headers, covered audit copy, audit at floor entry), that is S0 ≤ 2,411,546 B.
  Beyond it every compaction is refused with `Budget` and the journal grows at the uncompacted rate; the existing
  fail-closed path then applies (an ordinary batch is refused with `MGT_LOCAL_PERSIST_FAILED`, `LocalOnly` and recovery
  batches may use the reserve). The journal share has no tier and no status of its own; a journal-share status or
  readiness reason is owed (with SEAM-11 OD-TOP-25).
- **`0x0061` growth.** Until a later SEAM-19 version folds it (q10 above), `0x0061` is the one Keep type that grows
  with logins, bounded by the total of sessions: about 4,415 sessions to the transient ceiling at f = 273 B, about
  2,053 at f = 587 B (about 85 days at one login per hour). No product caller writes `0x0061` yet, and 0.44 is no
  worse than 0.43 here.
- **`0x8060` rehash bound.** Equal-generation `0x8060` frames are kept and counted in k′. There are at most
  HASH_PERMITS (2 in `nv-stx-auth` at this version) per (generation, policy change): SEAM-14 §3.4 rehashes only a
  verifier below the current policy, as a compare-and-set at the same generation, so after one successful rehash none
  follows until the policy changes, and two logins racing on the old verifier write at most two. SEAM-14's
  monotone-successor rule, once WP-D0-05 S4c implements it, tightens this to one.
- **ASSUMED.** The frame sizes f, f_entry and f_revocation, and the per-pass counts in k′ and k, are assumptions:
  `0x8050`, `0x8020`, `0x0061` and `0x8021` have no codec at this version, and no rehash frame has been measured. They
  are restated once those codecs exist; the formula, not the number, is the contract.

**The `JournalHeader` payload and its `kind` (0.46).** [PROPOSED] (X10 rulings of 5 November 2026: nv-stx as
owner; nv-stx3 confirmed the shape; nv-stx4 confirmed kind 3 for the updater journal, the writer's lane.) Three NVJ1
file families share the §3.20 frame: the host installation journal, the core updater's step journal (§3.18.3) and the
node spool (below). The `0x8001` payload says which one a file is, so no reader opens another family's file.
- **Bytes.** An `nvstx-dcbor-v1` map with uint keys in ascending order: 1 `format_version`, 2 `node_id` (16-byte bstr),
  3 `created_seq` (uint), and, in format 2 only, 4 `kind` (uint). Format 1 has exactly keys 1-3; format 2 has exactly
  keys 1-4. `kind` is 1 host installation journal, 2 node spool, 3 core updater step journal; 0 and every other value
  are refused, and the registry is append-only. Any other key, a format 1 header with key 4, a format 2 header
  without it, or a format other than 1 and 2 is refused. The schema is `schemas/records/dep/host-journal-dep.v1.cddl`
  (`journal-header`); the golden vectors come only from `tools/fixture-ref/journal_header_ref.py` (`--check`) into
  `schemas/formats/fixtures/host-journal/journal-header.v1.vectors.txt`, never from the codec (CT-DEP-87).
- **Which reader accepts which header.**

  | Reader | Accepts | Refuses |
  |---|---|---|
  | Host installation journal | format 1; format 2 with kind 1 | format 2 with kind 2 or 3 |
  | Node spool | format 2 with kind 2 only | format 1; format 2 with kind 1 or 3 |
  | Core updater step journal | format 1; format 2 with kind 3 | format 2 with kind 1 or 2 |

  A refused header is corruption for that reader, and nothing is appended to the file: the host journal and the spool
  turn `ReadOnly`, and the updater journal's fold reports it corrupt, so the outcome is unknown, never a completion
  (§3.18.3). CT-DEP-87 has a golden for every accept and every refusal.

  Each segment's header is judged alone, against this table: a reader never infers one segment's format or kind from
  another's. So a host-journal directory that holds format 1 segments (written before X10b) and format 2 kind 1
  segments (written after) is normal, and so is a snapshot of one format beside a `log-` segment of the other. Every
  host-journal file family member is kind 1: `log-`, `snapshot-`, the marker segments and the `audit-` segments that
  compaction writes (§3.9) are all host installation journal files; kind 2 is only the node spool's.
- **`created_seq`.** Key 3 equals the seq of the header frame that carries it, in every family and both formats
  (the host journal's segment roll and the updater writer already write it so: `store.rs`, `updater.rs`; t3c-2 does
  the same). A header whose `created_seq` differs from its own frame's seq is refused by the X10b readers as
  corruption.
- **Writers.** After X10b each writer creates a new file or segment with format 2 and its own kind: the host journal
  kind 1 (every segment, compaction's snapshot and marker segments included), the node spool kind 2, the updater
  journal kind 3. An existing file is never rewritten or re-headered, except by the updater's compaction (§3.18.3).
  The `0x8001` frame's `payload_version` is 1 for both formats: the format is payload key 1 only.
- **The updater across the switch (nv-stx4's conditions).** An upgrade interrupted under the old updater leaves a
  format 1 step journal. The new updater resumes it and keeps appending to it **as format 1**: the header bytes do not
  change, and only a newly created step journal is written as format 2 kind 3 (X10b test: a format 1 file resumed and
  appended keeps its header bytes). A format 1 journal whose upgrades are all settled is compacted to format 2 kind
  3 before the next upgrade's `accepted` (§3.18.3; X10b test: a format 1 file holding one settled upgrade, then a new
  upgrade, gives a format 2 kind 3 file with the settled records plus `accepted`, and the unsettled case keeps its
  bytes). Readers keep accepting format 1 until a release drops it. That release must be installed by an updater that
  already re-headers this way, so its predecessor's updater has compacted every settled format 1 journal and no
  journal is stranded (nv-stx4, #708 review F1).
- **What format 1 cannot prove.** A format 1 header has no `kind`, so a format 1 host journal and a format 1 updater
  journal cannot be told apart by their headers: before X10 a host-journal reader accepts a legacy updater file and the
  reverse, and X10 does not close that for format 1 files. Both stay protected by their paths and ownership (§3.9,
  §3.18.3). The node spool never accepts format 1, so no format 1 file is ever read as a spool.
- **Older readers (revision 2: the first text was false).** No reader before X10b decodes the `0x8001` payload. The
  host-journal recovery scan (`crates/nv-stx-journal/src/recover.rs` L124) and the updater-journal reader
  (`updater.rs` L200) check only that the first frame's `record_type` is `0x8001`, and `0x8001` is in recovery's
  `KNOWN_TYPES` (`recover.rs` L27-L28), so it never reaches the unknown-critical rule. A pre-X10b reader therefore
  accepts a format 2 header and ignores key 4: the three-reader separation of the table above exists only from X10b.
  That is harmless: nothing reverts to a pre-X10b release (OD-DEP-03), and the new family, the spool, sits at another
  path (`<pool mount>/nv-stx-spool/storage/`, §3.9) owned by another account (`nvstx-storage`, where the host journal
  is `nvstx-agent`'s and the updater journal root's), where no pre-X10b reader looks.
- **Dropping format 1 for the host journal (nv-stx's ruling; revision 2 of 0.46).** Only the host installation
  journal's rule; the updater journal's is the bullet "The updater across the switch" above, and the spool never
  accepted format 1. Two halves:
  1. **The predecessor.** The first release that writes format 2 also rotates the active host `log-` segment at agent
     start whenever that segment's header is format 1: it seals it (no further frame is appended to it) and opens a
     new format 2 kind 1 `log-` segment with the next seq, before the first new batch. Compaction then removes the
     covered format 1 segments under the normal rules (§3.20 Compaction: security records and unexported audit kept,
     rewritten into format 2 kind 1 snapshot and `audit-` segments). A release that stops reading format 1 names, as
     its minimum upgrade predecessor, a release that does this rotation and the §3.18.3 updater compaction: release N
     rotates and compacts, and N+1 may refuse format 1. (Revision 3, nv-stx4's observation, nv-stx's LOW-6) Whether
     release N forces the compaction of every sealed format 1 segment at start, or leaves it to the budget-triggered
     compaction and refuses the upgrade to N+1 while any format 1 segment remains, is not decided here. It is owed
     with the fail-closed DEP code below. Either way, N+1 is never installed over a node that still holds a format 1
     segment that N+1 would refuse.
  2. **Fail closed.** A release that does not read format 1 refuses to start the host journal if any format 1
     segment, snapshot or marker segment is present. The refusal is a typed DEP error naming the file, never a silent
     skip, and the agent reports the host journal as unrecoverable by this release (management readiness down, the
     diagnosis kept). The DEP code is **owed** to nv-stx's SEAM-19 follow-up, next to `DEP_CONFIG_INVALID`; no code
     is assigned here. Owed CTs for the drop release, without IDs: a DENY (a format 1 segment present, the journal
     refused with that code and the file named) and a PRESERVE (every segment, snapshot and marker format 2, the
     journal opens).

**The node spool (0.46).** [PROPOSED] (nv-stx's (2a) ruling.) SEAM-18's S1 node protected audit spool (SEAM-18 §3.7,
§3.8) is a second NVJ1 file family. Only nv-stx-storage writes one; there is no lb spool (OD-DEP-36, decided by
D9-4's lb-side audit or M1). It is placed by
§3.9's spool rule. From this section it takes only:
- the frame layout above and both CRCs;
- the `JournalHeader` (format 2, kind 2) as the first frame of every segment, and record type `0x0100` with the audit
  flag (bit 1) for every other frame, each a one-frame batch (`batch_start` and `batch_end` both set; the 0.41 interim
  shape). A spool reader refuses any other record type;
- the Append rule, including the directory `fsync` at segment creation, with one difference (revision 2, nv-stx3 and
  nv-stx MED-1): a new spool segment is linked into place without replacement (`renameat2(RENAME_NOREPLACE)` of its
  `fsync`ed temporary file, or `link` then `unlink` of the temporary), never a replacing rename, so an existing,
  unforwarded segment is never overwritten; `EEXIST` makes the spool `ReadOnly`. The temporary's name, its open
  flags and the cleanup of a leftover at open are SEAM-18 §3.8's (0.46 revision 3, nv-stx MED-2 (b)), as are the
  fail-closed listing and the write-back of the chosen boot to `boot-seq` before the first segment (MED-2 (a), (c));
- torn-tail truncation, and `ReadOnly` on mid-file corruption. A `ReadOnly` spool refuses audited work (fail closed).

Its segment names, its `boot` and the numbering of its seqs are SEAM-18's, stated once in SEAM-18 §3.8 "The spool
segment": the file name carries the boot; at open the boot is `max(boot_seq, 1 + the highest boot of any segment on
disk)`, so a lost or reset `boot-seq` never reuses a position; the NVJ1 frame seq runs from 1 (the header frame of
the boot's first segment) through every segment of one (node, boot), each header's `created_seq` is its own frame's
seq (as above), `AuditRef.spool.seq` is the frame seq of the event's `0x0100` frame, and a boot whose lowest
`created_seq` on disk is above 1 is a detected gap.

It takes none of the host journal's 16 MiB budgets, batch classes, snapshots or compaction: its budget, segments and
reserve tiers are SEAM-18's (§3.7-§3.9 there; OD-TEL-24 records that nothing trims it in SEAM-18 0.15).

[PROPOSED] (#1183, lane nv-stx3) **SEAM-19:** one `0x8021` per renewal; no audit event.

### 3.21 Development-mode state machine

This seam owns the mode state machine and `DevelopmentEpoch` persistence; SEAM-17 exposes them read-only,
SEAM-23 binds channel work and uploads to the epoch, SEAM-13 withdraws and rotates credentials, SEAM-16 and
PCFG bind grants and previews to the epoch [PROPOSED] (the architecture spreads these duties; one owner avoids
divergent semantics).

`NodeMode` lives in L1 `nv-stx-config` (module `devmode`) because L1 `nv-stx-mgmt-api` (SEAM-17 §3.18.3), L2
`nv-stx-identity` (SEAM-13 §3.3) and other consumers (SEAM-10, SEAM-22, SEAM-23) cannot depend on the agent
service crate (SEAM-01 §3.3); this seam keeps ownership of its values, wire tags and transitions, and the agent keeps
the state machine, `DevelopmentModeRecord` and journal record `0x8050` [PROPOSED] (answers SEAM-13 §3.3).

The enum between the `node-mode` markers is the oracle of CT-DEP-82 (0.31): the variants, their
`u8` tags and, by snake_case of the names, the SEAM-17 wire text. CT-DEP-82 also checks that SEAM-17 §3.18.3 and
SEAM-23 channel status field 12 still list those values.

<!-- node-mode:begin -->
```rust
// crates/nv-stx-config/src/devmode.rs (sketch; values and transitions owned here)
#[derive(Clone, Copy, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]          // SEAM-17 wire values; SEAM-23 channel status field 12 uses the u8 tag
pub enum NodeMode {
    Production = 0,              // production verification policy in force (not a claim of production readiness)
    EnteringDevelopment = 1,     // preconditions passed; production admission denied; not yet accepting unsigned code
    Development = 2,             // unsigned admission and development capabilities allowed under `epoch`
    Disabling = 3,               // stopping test work, fencing, revoking (the debug part is retired by operator ruling q78 (9 November 2026); never reused)
    ProductionIneligible = 4,    // requalification pending; management/recovery only, data readiness false
}
```
<!-- node-mode:end -->

**`NodeMode` in code (0.31, WP-D0-05 S1b).** [PROPOSED]
- `nv_stx_config::devmode::NodeMode` holds the five states, with `code()`, `from_code(u64) -> Option` and
  `as_str()`. It holds no transitions. `from_code` takes the decoded integer unnarrowed, so 256 can never read as 0.
- The tag is never written to SEAM-13 admission-decision key 20 `mode`, which has its own codes.
- Mode is never a configuration key (INV-DEP-14), so no configuration struct carries a `NodeMode`.
- `DevelopmentModeRecord` and the `0x8050` payload stay this seam's own work package.

**`0x8050` payload v1 (1.0, #1027).** [PROPOSED] The `0x8050` DevelopmentModeRecord payload v1 is an nvstx-dcbor-v1
map {1 `mode` (uint, `NodeMode` code), 2 `development_epoch` (uint ≥ 1), 3 `actor_uid` (uint), 4 `actor_tty` (optional
tstr, printable ASCII, 1..64 bytes)}. An unknown key or `payload_version` is a typed refusal. The CDDL rule is
`devmode-transition-v1` in `host-journal-dep.v1.cddl`, and the vectors come from
`tools/fixture-ref/devmode_record_ref.py`. It is written in ONE `LocalOnly` batch with the `0x8013` floor advance and
the audit record.

**Floor reading of `0x8050` (0.31).** [PROPOSED] A journal with no `0x8050` frame (snapshot frames count) reads as
`(Production, DevelopmentEpoch 1)` (`devmode::NEVER_ENTERED`), but only together with the SEAM-13 §3.3 cross-check:
- Every `0x8050` batch carries the `0x8013` floor advance of `mode` and `development_epoch` in the same batch.
- So an `0x8013` above `(Production, 1)` with `0x8050` absent is `ID_FLOOR_ROLLBACK`.

This is tamper evidence, not a boundary against root (MVP §3 L260). A rollback of the whole journal to an earlier
consistent state is caught remotely, by three things:
- the verifier's epoch record;
- the `prod` decisions revoked at entry;
- the role keys destroyed at entry.

The 0x8050 DevelopmentModeRecord payload v1 codec is `nv_stx_config::devmode_record` (on main since #1027); the
payload v1 paragraph above is the rule, and no interim encoding remains.

```rust
// services/nv-stx-agent/src/devmode.rs (sketch; journal record 0x8050; schemas/records/dep/devmode.v1.schema.json)
use nv_stx_config::devmode::NodeMode;
pub struct DevelopmentModeRecord {
    pub mode: NodeMode,
    pub epoch: DevelopmentEpoch,             // SEAM-02 Generation (NonZeroU64): 1 = never entered; +1 at every enable and every disable
    pub transition_step: Option<TransitionStep>,
    pub actor: LocalActor,                   // uid, login/SSH session id when available, tty
    pub workspace: Option<WorkspaceId>,      // disposable development data area
    pub requalification: Option<Requalification>,
}
pub struct Requalification {                 // all must be true before Production (MVP §3 L256; ADMIN §9.5 L344)
    pub dev_artifacts_removed: bool,
    pub verified_core_restored: bool,        // signed core, VerificationRecord.signature_status == Verified
    pub verified_providers_and_config_restored: bool,
    pub state_sanitized_or_reprovisioned: bool,
    pub credentials_rotated: CredentialGeneration,   // SEAM-13
    pub fresh_admission: Option<AdmissionRef>,       // SEAM-13 result from nv-stx-verifier, never self-issued
}
```

```mermaid
stateDiagram-v2
  [*] --> Production
  Production --> EnteringDevelopment: local root CLI "development enable" + preconditions
  EnteringDevelopment --> Development: production admission/key release denied, epoch+1 persisted
  EnteringDevelopment --> Production: precondition re-check failed (nothing erased)
  Development --> Disabling: local root CLI "development disable" (epoch+1 persisted first)
  Disabling --> ProductionIneligible: debug/test stopped, sessions revoked, transfers fenced, unsigned ineligible
  ProductionIneligible --> Production: requalification complete + fresh independent admission
  ProductionIneligible --> EnteringDevelopment: local root CLI "development enable"
```

Local control path [PROPOSED] (OD-DEP-13): `sudo nv-stxctl development enable|disable` connects to
`/run/nv-stx/agent/admin.sock` (mode 0600, owner `nvstx-agent`), which carries only `POST
/local/v1/development/enable|disable` (SEAM-17 §3.10.4, §3.18.2); the agent accepts the verbs only when
`SO_PEERCRED.uid == 0`; the verbs do not exist on the management listener, the console channel, the PDK
`/dev/v1` surface or MCP. If the agent is down, the mode cannot change (fail closed). An explicit `/nv-dev-core`
invocation may run `sudo nv-stxctl development enable` over authenticated SSH on its named dedicated card after
the nonproduction prerequisites pass; this is the same local command, not a remote API, and it never bypasses
SSH host-key or console TLS verification or takes over a different console binding [ARCH] (ADMIN §9.5 L334;
DIST §3 L94). Ordinary session setup never implies a mode change [ARCH] (ADMIN §9.5 L334).

Enable preconditions, all checked by the agent and re-checked inside the transition [ARCH] unless tagged:

| Check | Source |
|---|---|
| `node.toml [development] dedicated_card = true` (local operator declaration) | [PROPOSED] for "dedicated card" (ADMIN §9.5 L336) |
| No production or customer role assigned in `RoleDesiredState`; no production cluster membership | ADMIN §9.5 L336; DIST §2.1 L51 |
| No production service credentials or key leases held; none renewable | MVP §3 L252; PDE §3 L58 |
| No attached customer data: no pool or namespace whose trust record is production | PDE §3 L58; MVP §3 L252 |
| No active work and no unsafe outstanding DMA (`FencePending` roles block entry) | PDE §3 L58; ADMIN §9.5 L336 |

Ordering [ARCH] (ADMIN §9.5 L336): deny production service admission and key release, persist the transition
and a fresh epoch, and only then accept unsigned code or debug capabilities. Entry preserves logical node
identity, consumed claims, console ownership, credential/revocation generations and security floors; it is not
a reset or unclaim [ARCH] (PDE §3 L58). Firmware/device settings are not changed by the mode [ARCH]
(DIST §2.1 L51).

Disable sequence [ARCH] (ADMIN §9.5 L336, L344; PDE §3 L68; DIST §2.1 L65): persist `Disabling` with epoch+1 →
`FenceEpoch` to every role → stop test jobs → revoke development session/channel capabilities and credentials (SEAM-23/13) → drain or fence active
transfers; keep mappings while DMA is uncertain → mark unsigned and `development_only` installations ineligible
(`failed: DEP_DEV_ONLY_ARTIFACT`) → detach the disposable dataset and key context → `ProductionIneligible`.
Development SSH sessions are closed and scoped development access is revoked through the existing OS access
policy; ordinary administrative recovery access is controlled separately (OD-DEP-22).

Disable as built [PROPOSED] (#1056, S1.8 task 7; #1060; lane nv-stx3):
- **R1.** The `0x8050`/`0x8013` floor accepts an equal `development_epoch` only for `Disabling` →
  `ProductionIneligible`. Any other equal or lower epoch is a rollback.
- **Sequence.** `Disabling` is persisted at epoch+1. The ordered steps follow: `fence_roles`,
  `stop_debug_attachments` (retired effect (q78): the step name stays as a no-op; never reused), `revoke_development_capabilities`, `drain_transfers`, `detach_disposable_data`,
  `mark_unsigned_ineligible`. Then `ProductionIneligible` is persisted at the same epoch.
  - Each record goes in its own LocalOnly batch, with its `0x8013` advance and its A1 audit.
  - In this build the steps are no-ops that log their effect. The exceptions are `mark_unsigned_ineligible` and
    `revoke_development_capabilities`, which destroys the development root (SEAM-13 OD-ID-17) both in-request and on
    resume, before `ProductionIneligible` (#1060).
  - A node found in `Disabling` at start resumes the sequence as actor `agent`. A failed resume stays in `Disabling`,
    never `Production`.
- **R2.** Ineligibility is derived, never journalled. A development-verified `0x8030` is eligible only in
  `Development` at its own epoch; otherwise `DEP_DEV_ONLY_ARTIFACT`, and the `0x8030` payload is unchanged.
- **R3.** Upload sessions are bound to (mode, epoch). Completing one under another (mode, epoch) is
  `DEP_MODE_EPOCH_STALE` (409), with nothing staged.

| Rule | Tag |
|---|---|
| Every development session, command, artifact acceptance, queued operation (and, until retired by operator ruling q78 (9 November 2026), debug grant; never reused) binds node identity, console binding, principal, epoch, target process/build and expiry; a mismatch fails with `DEP_MODE_EPOCH_STALE` | [ARCH] (ADMIN §9.5 L336; DIST §2.1 L55) |
| Mode, epoch and mode history survive reboot, core restart/upgrade, package removal, lost console connection and workspace reset | [ARCH] (PDE §3 L60; PDE §5 L119) |
| A flag toggle cannot report production-ready; interrupted restoration stays fail-closed and recoverable | [ARCH] (PDE §8 L168) |
| Development results never count as production evidence; production gates use production trust and non-debug optimized builds | [ARCH] (PDE §2 L43; PDE §8 L169; CPD intro L23) |
| Development mode cannot satisfy the confidential profile; owner key release and production admission reject it | [ARCH] (CONF §15.1 L621) |

### 3.22 SSH/OS recovery and the supervision profile

[ARCH] When the core stops or is unreachable on a development card, authenticated SSH and existing OS
supervision inspect and restart it, then state is reconciled through the reconnected console; recovery
discovers the actual installed unit, executable and supervision profile and never invents names; it is not a
plugin installer; restart is a new process (MVP §3 L242, L252; ADMIN §9.5 L340; PDE §2 L27; PDE §5 L113-L115).

The core-only package ships a static profile and the agent maintains a runtime state file [PROPOSED]:

```json
{
  "schema": "nv-stx.supervision-profile.v1",
  "core": {
    "unit": "nv-stx-agent.service",
    "executable": "/usr/lib/nv-stx/core/bin/nv-stx-agent",
    "user": "nvstx-agent",
    "readiness": { "local_socket": "/run/nv-stx/agent/mgmt.sock", "route": "GET /v1/readiness" },
    "logs": { "journald_unit": "nv-stx-agent.service", "dir": "/var/lib/nv-stx/agent/log" },
    "restart": ["systemctl", "restart", "nv-stx-agent.service"],
    "start_limit": { "interval_s": 300, "burst": 10 }
  },
  "role_units": ["nv-stx-lb.service", "nv-stx-storage.service", "nv-stx-kms.service", "nv-stx-verifier.service",
                 "nv-stx-tikv.service", "nv-stx-pd.service", "nv-stx-provider@.service", "nv-stx-provider@.socket",
                 "nv-stx-provider-mgmt@.socket", "nv-stx-frontend.service"],
  "state_file": "/run/nv-stx/agent/supervision-state.json",
  "forbidden": ["kill processes outside nvstx.slice", "copy or install packages over SSH",
                "edit files under /var/lib/nv-stx", "change development mode except through nv-stxctl"]
}
```

`/run/nv-stx/agent/supervision-state.json` (0644) lists the `node_id`, the card management-key fingerprint, the
installed role units, their active artifact digests, current mode and epoch, and the agent PID; it is rewritten
atomically on change so it stays readable when the agent is down [PROPOSED]. Because `/run` is tmpfs, after a
reboot without a running agent the tooling falls back to the static profile plus `systemctl list-units
'nv-stx-*'` [PROPOSED].

Recovery tooling rules:

| Rule | Tag |
|---|---|
| Before acting over SSH, verify the SSH host key and that the card's `node_id`/fingerprint and local mode match the assigned development session; a dead console is not permission to pick another target | [ARCH] (DIST §2.1 L59; PDE §4 L76) |
| Inspect/restart only within the already granted development session; no new approval per routine restart and no dependency on the dead core API | [ARCH] (MVP §3 L252; ADMIN §9.5 L340; COV §3 L81) |
| SSH recovery never installs, copies or replaces packages, and never edits `/var/lib/nv-stx`; plugin delivery and configuration resume through the recovered core channel | [ARCH] (PDE §2 L27; PCFG §7 L199; DIST §2.2 L73) |
| A restart is a new process: volatile context is lost and reported; ambiguous operations are not repeated until reconciled | [ARCH] (PDE §5 L115; MKT §11 L547) |
| `/v1/recovery` in the running core may reinstall an operator-supplied admitted management provider; physical replacement, power, initial flashing and out-of-band access stay environmental prerequisites, and runbooks name the actual BMC/hardware dependencies because no API acts on an unpowered or failed card | [ARCH] (ADMIN §9.4 L322; MVP §15 L1029) |
| Runbooks cover loss of PD leadership, database corruption and loss of all local state on a card (re-enrollment as a new identity, §3.16 purge row); a successful fragment repair alone is not proof of full-cluster recoverability | [ARCH] (MVP §17 L1208) |

After an SSH/OS recovery the restarted agent records one `mgt.recovery.reconciled` audit event (SEAM-18 §3.6
`mgt.recovery.*`, block `0x0007xxxx`, node scope, path J1) with the previous exit (from its unclean-shutdown marker
and the unit's restart count), the original timestamps and the session context supplied by the operator or tool,
then reconciles operation IDs, loaded digests, effective configuration and mode epoch before accepting further
mutations. SSH/OS actions taken while the core was unavailable are imported separately as `dev.os_action.reconciled`
events (SEAM-18 §3.6 block `0x000Axxxx`) through `POST /local/v1/audit/external-evidence`, with bulky bodies in record
`0x0043` (SEAM-17 §3.18.7) [ARCH] (ADMIN §3 L106; ADMIN §9.5 L342; PCFG §7 L199); kinds and mechanism [PROPOSED].

### 3.23 Idle footprint budgets and measurement

Targets are proposed engineering acceptance criteria, not measurements; M0 freezes the qualified profile and
the measurement method, M1 requires evidence [ARCH] (MVP §3 L191). Every mandatory incremental library,
helper process and memory charge counts; nothing is hidden in another process or package [ARCH] (MVP §3 L191).

| Measure | Target [ARCH] | Measurement on the card [PROPOSED] |
|---|---|---|
| Installed core runtime | ≤ 64 MiB uncompressed incremental bytes over the pinned base OS; compressed download reported separately (MVP §3 L195) | Sum of package file sizes plus `NEEDED` libraries absent from the base-OS manifest |
| Enabled-empty memory | ≤ 64 MiB steady process RSS and ≤ 128 MiB total cgroup charge incl. file cache, socket/kernel charges and helpers; report PSS, anon/file and peaks (MVP §3 L196) | `/proc/<pid>/smaps_rollup`; `nvstx-core.slice` `memory.current`, `memory.stat`; peaks from `memory.peak` where the kernel provides it, otherwise by sampling `memory.current` at a declared rate and reporting the sampled maximum as `Measured { value, interval_s, method, as_of }` with `method` naming the sampling rate (a lower bound, never labelled as `memory.peak`) (fsp01's 5.15 kernel is expected to lack `memory.peak`; confirm in the M0 BOM) |
| Core-owned mutable state | ≤ 16 MiB default (identity/config, journal, audit, logs) with reserves/compaction (MVP §3 L197) | Directory accounting of `/var/lib/nv-stx/agent` |
| Idle CPU | ≤ 0.1 % of one Arm core over 30 min, CPU-seconds / elapsed (MVP §3 L198) | `cpu.stat usage_usec` delta of `nvstx-core.slice` |
| Idle wakeups and writes | ≤ 1 wakeup/s average; ≤ 1 MiB/day core-attributable writes over 24 h (MVP §3 L199) | Scheduler wakeup counting for the slice (method qualified in M0 with `perf`, present on the card); `io.stat` write bytes plus journal amplification |
| Idle network | Zero unsolicited external traffic unenrolled (MVP §3 L200) | 24 h packet capture of every card interface (`oob_net0`, `tmfifo_net0`, uplinks, SFs) filtered to the agent's cgroup or UID, taken either at the upstream switch/host port or by an on-card capture process in its own measurement slice whose cost is reported separately; listener inventory with `ss -tulpn` at start and end. Every window (any duration, CT-DEP-38's 24 h capture included) also reads the systemd IP accounting counters (`IPEgressPackets`, `IPIngressPackets`, `IPEgressBytes`, `IPIngressBytes`) of `nvstx.slice` and each nv-stx unit at its start and its end, each reading paired with the unit's `InvocationID`: the window's value is end minus start within one invocation. A changed `InvocationID`, an unloaded unit, accounting off, an empty `InvocationID`, a non-decimal value or a decreasing counter makes it `Unavailable { reason }`, never 0. A zero-traffic claim needs a positive control in the same slice first (a transient unit that opens one connection and raises the counter, CT-DEP-84); without it the window is NO DATA for that claim. The counters see IP sockets only (§3.5 rule "IP accounting") |
| Startup | ≤ 3 s launch to secure local management readiness; first activation and restart reported separately (MVP §3 L201) | Unit `ExecMainStartTimestampMonotonic` to the agent's logged `READY=1` monotonic timestamp |
| Existing workload impact | ≤ 1 % regression in declared forwarding/storage throughput and tail latency, enabled-empty vs absent, with confidence bounds, power/temperature deltas; unresolvable ⇒ "inconclusive" (MVP §3 L202, L208) | Paired repeated runs on physical BF3 and BF4 (§9) |

Idle wake-up sources allowed in `enabled-empty` unenrolled [PROPOSED]: the systemd watchdog ping (one per 30 s,
OD-DEP-21) and nothing else (no timers, no polling, no periodic scans [ARCH] MVP §3 L187). In
`enrolled-maintenance`, the console channel keepalive, credential refresh and trust-freshness refresh run under
declared intervals and are counted in the enrolled profile [ARCH] (ADMIN §1.2 L54; ADMIN §1.3 L74).

Active profiles M0 must publish (login, install, recovery, enrolled maintenance) [ARCH] (MVP §3 L204); starting
proposals: package verification streams with ≤ 4 MiB of buffers and never buffers a whole artifact [ARCH]
(MVP §3 L204); one expensive operation at a time by default (installs, core upgrade, schema materialization);
helper and verification work at `CPUWeight=20`; an install burst may use the `MemoryMax=256M` cap of
`nvstx-core.slice` and is rejected or deferred with `DEP_BUDGET_UNAVAILABLE` when the budget is unavailable
[ARCH] (CPD §1 L37).

```rust
// services/nv-stx-agent/src/footprint/ (0.36; schemas/telemetry/footprint-report.v1.schema.json, shared with SEAM-18)
pub struct FootprintReport {
    pub core_version: String,
    pub core_artifact: CoreArtifact,            // 0.36: Known { digest: ArtifactDigest } | Unavailable { reason }; no install record yet
    pub platform: PlatformFacts,
    pub state: FootprintState,                  // 0.36: built only from a RunningState, so never absent or dormant
    pub interval: MeasurementInterval,          // start/end monotonic ms, start/end wall, wall_quality: synchronized | unknown
    pub installed_delta_bytes: Measured<u64>,
    pub rss_bytes: Measured<u64>, pub pss_bytes: Measured<u64>,
    pub cgroup_memory_bytes: Measured<u64>,
    pub cgroup_memory_peak_bytes: Measured<u64>, // 0.36: memory.peak, the high-water mark since the slice started
    pub cpu_usec: Measured<u64>, pub wakeups: Measured<u64>,
    pub write_bytes: Measured<u64>,
    pub network_bytes: Measured<u64>,           // SEAM-18 §3.30's field; method: IPEgressBytes + IPIngressBytes of
                                                // nvstx-core.slice over `interval`, within one invocation (§3.23 Idle network)
    pub ip_egress_packets: Measured<u64>,       // IPEgressPackets delta of nvstx-core.slice, the same rule
    pub ip_ingress_packets: Measured<u64>,      // IPIngressPackets delta of nvstx-core.slice, the same rule
    pub state_bytes: Measured<u64>, pub log_bytes: Measured<u64>, pub package_cache_bytes: Measured<u64>,
    // 0.36: `limits: ResourceLimitsView` and `active_peaks: Vec<OperationPeak>` are not in report v1; they arrive with
    // role units and a preset in force, as footprint-report.v2 (v1 refuses unknown members)
}
// Measured<T> is SEAM-17's wire shape (Measured { value, interval_s, method, as_of } | Unavailable { reason }); never report unavailable as zero (COV §3 L85)
```

Footprint endpoints are read on demand or through an explicitly configured low-rate subscription; they need no
CP-020, 30 Hz collectors, DOCA or monitoring database [ARCH] (ADMIN §1.2 L52; COV §3 L85). Every helper and
scheduled-maintenance cost stays attributed to the core, including work caused by management polling of these
endpoints [ARCH] (ADMIN §1.2 L52). The tiny core is measured separately from providers,
captures, package staging and the off-card PDK backend; existing SSH and OS supervision count in the platform
baseline [ARCH] (PDE §8 L171). Plugin and preview workers (D-9) [PROPOSED]:
- no `nvstx-worker@` unit exists in `enabled-empty` or while storage is idle, so the worker route adds nothing to
  the idle profile;
- each running worker counts in `nvstx-data-workers.slice`, never in the core;
- polkitd is platform baseline, consulted only when storage starts, stops or kills a worker. Whether polkitd is
  already present in the fsp01 baseline is qualified with CT-DEP-65; if it is not, adding it is a §3.27 BOM change
  and an operator decision, never something nv-stx installs. A missed budget is answered by tuning or an explicitly revised qualified target,
never by disabling authentication or audit or by counting burst work as idle [ARCH] (CPD §6 L261; MVP §3 L208).

**Measurement protocol** [PROPOSED] for the absent / dormant / enabled-empty comparison (targets and the
inconclusive rule are [ARCH] MVP §3 L202, L208; PDE §8 L171; COV §3 L87):

| Step | Rule |
|---|---|
| States | `absent` (package not installed), `dormant` (installed, units disabled), `enabled-empty` (agent running, zero installations, unenrolled), then `active-management` and `enrolled-maintenance` as separate profiles (MVP §18 L1358) |
| Order | At least 10 paired runs per state, in randomized interleaved order on the same card, same BOM digest and same independent workload; a reboot between state changes when the state change requires one |
| Workload | The declared forwarding and storage workloads of the card's existing platform services (for example OVS forwarding and the data-disk path), generated off card; nv-stx traffic is absent |
| Windows | Each run: warm-up, then ≥ 30 min measured idle window; one 24 h drift run per state for writes/state growth |
| Metrics | Throughput and p50/p99 latency of the workload; card power and temperature where a sensor exists; the §3.23 core counters |
| Statistic: existing workload | For the declared workload's throughput and tail latency only (MVP §3 L202): report mean difference enabled-empty minus absent with a 95 % confidence interval; the 1 % target is met only if the whole interval is within ±1 %; if the interval half-width exceeds 1 %, the result is `inconclusive`, never `passed` [ARCH] (MVP §3 L202, L208) |
| Statistic: core counters | (OD-DEP-33 (a), [PROPOSED]) Idle CPU, wakeups and memory are judged on the slice-attributed measurements of the table above (`nvstx-core.slice` `cpu.stat`, the slice wakeup count, `memory.current`/`memory.stat`) against their **absolute** [ARCH] budgets (≤ 0.001 CPU-s/s, ≤ 1 wakeup/s, ≤ 64 MiB RSS and ≤ 128 MiB charge; MVP §3 L196-L199), never by a relative ±1 % of an idle baseline. `absent` has no slice, so this is a one-sample bound on `enabled-empty`, not a paired difference. Over the n paired windows, with mean m and sample standard deviation s of the per-window slice rate, the margin is `t(0.95; n − 1) · s / √n`, the **one-sided** 95 % Student-t quantile (1.833 at n = 10, never the two-sided 2.262), and the upper bound is `m + margin`. The verdicts, in this order: (1) `inconclusive` when the margin exceeds 50 % of the budget, never `passed`; (2) `met` when the upper bound is ≤ the budget; (3) `not met` when m itself is > the budget; (4) otherwise `not demonstrated` (m ≤ budget < upper bound), which is not a pass and is reported apart from `not met`. Host-wide deltas are recorded as coexistence context, never as a pass. A host-wide interval that excludes zero above the budget while the slice is met is an unattributed-load finding (MVP §3 L191), and the record states the host-wide resolution, because on a noisy host it detects only gross unattributed load |
| Noise | (OD-DEP-33 (a)) Every window records non-core host background: other slices' CPU and `/proc/stat` irq, softirq and steal. A window whose background exceeds the threshold pre-registered for the run is `NO DATA` and is re-run once; every window stays in the record, and nothing is excluded after scoring. The first pre-registration (nv-stx2, WP-M0-20 G2a, PREREGISTRATION.md addendum 78857e1 on `PR/wp-m0-20-g2a-prereg-original`, written before any further run) uses deltas over the window: (A) non-core busy CPU, `/proc/stat` busy minus the core slice's `cpu.stat` usage, > 0.002 CPU-s/s, where busy is user + nice + system + irq + softirq, never idle, iowait or steal; (B) steal > 0.0005; (C) irq + softirq > 0.001 |
| Guards | Thermal run control is throttle-only: a run pulls back (stops or reduces, waits, continues) on a throttle signal, never on a temperature threshold of its own, and temperatures are recorded, not used as abort limits (operator decision, 1 November 2026 (D25)), with one exception on a card: a reading within the run definition's `thermal_margin_c` of a sensor's own critical threshold, or that sensor's crit alarm, terminates the run at once as `NO DATA` (operator decision, 5 November 2026 (D40); §3.27, INV-DEP-68) [PROPOSED; SEAM-19 0.45]. Every run has a `card-guard` heartbeat timeout covering the whole run and keeps the non-thermal aborts (NVMe loss or reset, mlx5 fatal, card unreachable, memory pressure, free-space floors); aborted runs are reported as `NO DATA`, not failures (MVP §18 L1284); a run with a throttle signal carries the `throttled` label and is excluded from footprint statistics |
| Evidence | Results bind to the BOM digest, preset id, core artifact digest and measurement tool versions, and are registered through `S/qualification-manifests`; VM or host-unit timings never qualify (MKT §17 L771); a `generic-host` footprint is generic-host evidence only, never a BlueField footprint (§3.28, INV-DEP-61) |

### 3.24 KMS card, verifier and console deployment

| Item | Statement | Tag |
|---|---|---|
| KMS card process set | `nv-stx-agent`, `nv-stx-kms` (with its embedded state store, OD-DEP-14) and optionally `nv-stx-verifier`; no lb, storage, TiKV or PD | [ARCH] "running only KMS, its state store and required platform/management services" (MVP §3 L228); verifier may colocate (MVP §3 L274) |
| KMS admission prerequisites | Supported restricted/host-isolation mode, IOMMU/DMA restrictions, management-network separation, signed boot/update policy and controlled debug/RShim/BMC access configured before the card is admitted; recorded in `CardHardeningRecord` and checked by the agent before it starts `nv-stx-kms` in a production profile | [ARCH] (MVP §10 L665); preflight [PROPOSED] |
| KMS state location | `/var/lib/nv-stx/kms` on independent DPU-local storage; protected independent backups; recoverable without S3, storage TiKV/PD, the console or the key it protects; unseal material never beside it | [ARCH] (MVP §10 L678) |
| KMS members | Normally three, across three racks where they exist; five for two failures; one voter per physical card regardless of process count | [ARCH] (MVP §10 L676) |
| Optional TPM | Only after verified production support; never the only recovery copy | [ARCH] (MVP §10 L673, L678) |
| Development KMS | Separate process on the dev card, state under `/var/lib/nv-stx/dev/kms`, authenticated local transport `/run/nv-stx/kms/local.sock` (group `nvstx-kmsclient`); labelled `kms-custody-colocated-dev` | [ARCH] (MVP §10 L674; MVP §3 L276); paths [PROPOSED]; label SEAM-02 |
| Verifier pool | Bounded trusted shared management pool, separate from requesters and key-custody credentials; bootstrap through the restricted host-maintenance path with no CP-018/019/021/022/023 dependency | [ARCH] (MVP §3 L274) |
| Verifier placement | On admitted BlueField cards only: co-located on the KMS cards (separate unit, UID and keys) when a KMS fleet exists; otherwise at least two members on different storage/PD cards, or on dedicated `mgmt-card`s; a member never decides for its own card | [ARCH] admitted cards, KMS colocation allowed (MVP §3 L260, L274); counts and fallback placement [PROPOSED] (OD-DEP-15, aligned with SEAM-13 OD-ID-07) |
| Direct HSM client on a KMS card | Only qualified Linux Arm64 vendor libraries with the card's OS/BSP, ABI and threading/session behaviour, packaged as a pinned `native-dependency` inside the KMS trust boundary; never an x86 host-side shim | [ARCH] (MVP §10 L734; MVP §4 L290) |
| BF3 KMS cards | A BF3 KMS profile is qualified separately for the key-service workload and trust boundary and never implies BF3 storage/ingress support | [ARCH] (MVP §19 L1408; MVP §2 L56) |
| Console | Headless backend on approved management infrastructure, not on every card; HA replicas share one logical identity; the PDK console backend runs on the workstation or approved management infrastructure | [ARCH] (DIST §4 L113; MVP §15 L1025; PDE §4 L72); production host platform OD-DEP-16 |
| Console stores | Management associations, rollout records and a bounded artifact cache; no customer data | [ARCH] (DIST §6 L151) |

### 3.25 Per-card hardening record and time ownership

The baseline trusts the approved DPU OS, firmware and security administrators [ARCH] (MVP §3 L260); signed
boot/update and service-release policies and controlled BMC/debug access are enforced [ARCH] (MVP §3 L262).
These are administrator-authorized claims, never presented as hardware measurements [ARCH] (MVP §3 L262, L274).

```rust
// services/nv-stx-agent/src/hardening.rs (sketch; journal 0x8090; schemas/records/dep/card-hardening.v1.schema.json)
pub struct CardHardeningRecord {
    pub revision: u64,
    pub card_class: CardClass,
    pub items: Vec<HardeningItem>,
}
pub struct HardeningItem {
    pub id: HardeningItemId,           // see table
    pub state: ItemState,              // AdministratorAttested | Observed | NotApplicable | Unknown
    pub evidence_ref: Option<String>,  // document/qualification artifact
    pub claim_class: ClaimClass,       // SEAM-13: AdministratorAuthorized | RuntimeObserved (never HardwareMeasured here)
}
```

The controls in the Source column are [ARCH]; the requirement level per card class (required / recommended /
profile-dependent / restricted) and the item identifiers are [PROPOSED], except the five KMS admission
prerequisites in the `kms-card` column (restricted host mode, IOMMU/DMA restrictions, management-network
separation, signed boot/update policy, controlled debug/RShim/BMC access), which MVP §10 L665 requires before a
KMS card is admitted.

| Item id | storage/ingress card | kms-card | Strict retention (M2) | Source |
|---|---|---|---|---|
| `secure-boot` (state observed; UEFI Secure Boot is enabled on fsp01); boot integrity alone is never claimed to protect a running trusted OS | required | required | required | [ARCH] (MVP §3 L262; MVP §10 L665, L692) |
| `signed-update-policy` | required | required | required | [ARCH] (MVP §3 L262) |
| `restricted-host-mode` / `iommu-dma` | profile-dependent | required | – | [ARCH] (MVP §10 L665) |
| `mgmt-network-separation` | recommended | required | – | [ARCH] (MVP §10 L665) |
| `bmc-rshim-debug-access` (who can use BMC, RShim, debug) | required | required | required | [ARCH] (MVP §3 L262; NVI §2 NVI-11 L85 RShim never seized) |
| `shell-access-policy` (operators, SSH keys, sudo for `nv-stxctl`) | required | required | restricted | [ARCH] (MVP §7 L554) |
| `clock-control` (who may set time; servo owner) | required | required | restricted | [ARCH] (MVP §7 L554; NVI §2 NVI-08 L67) |
| `disk-format-tools` | required | required | restricted | [ARCH] (MVP §7 L554) |
| `key-destruction-path` | – | required | restricted | [ARCH] (MVP §7 L554) |

Time: nv-stx never runs a clock servo or changes time; exactly one admitted owner holds the clock servo
[ARCH] (NVI §2 NVI-08 L67; NVI §4 L142). `[time] servo_owner` is a bootstrap configuration key that names that
owner; the authoritative ownership record is SEAM-26's `ClockServo` record for `clock/system`, and the agent
validates the key against it (`"platform"` maps to SEAM-26 `OwnerId(3)` `platform-os`; a mismatch makes the record
`Disputed`, SEAM-26 §3.22) [PROPOSED]; the time evaluator of SEAM-06 only reads. A card without qualified time keeps expiry-based deletion blocked [ARCH] (MVP §7 L552).

### 3.26 Development card mapping (fsp01, BF3 B3220)

Facts from brief §6; decisions [PROPOSED] unless tagged.

| Item | Mapping |
|---|---|
| Card class / profile | `dev-card`; `dev-combined` first, `dev-combined-kms` when key tests need it [ARCH] (MVP §3 L230) |
| OS / supervisor | Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39, BSP 4.16.0, DOCA 3.5.0098, 4 KiB pages (operator decision, 1 November 2026 (D26)); systemd and cgroup version recorded in the M0 BOM (OD-DEP-23) |
| Management bind | `oob_net0` 10.9.1.2 (management plane per SEAM-12); never `p0`/`p1`/SF or wildcard. [PROPOSED] Since the 9-10 November 2026 network move (point-in-time): `oob_net0` is 192.168.20.55/24 and the live bind is 192.168.98.2:7443 on the SF `enp3s0f0s0`, SEAM-12 OD-NET-14's declared Management+Frontend collapse, a development-profile choice (SEAM-12 §3.18's network-move note); never `p0`/`p1` or wildcard |
| Core package | `.deb` route on Ubuntu (OD-DEP-01); installed by the PDK bootstrap over authenticated SSH/SFTP [ARCH] (PDE §2 L27) |
| TiKV/PD data | On the 1 TB NVMe `/mnt/kingston1tb`, not the boot SSD (operator decision, 31 October 2026 (D24), which supersedes D5's boot-SSD placement, the one that closed SEAM-03 OD-MD-21, for development data). The TiKV and PD data directories are `nv-stx-meta/{tikv,pd}/` on the same XFS filesystem as the development pool (data-pool row), beside the SEAM-04 pool root `nv-stx/` and never under it, owned `nvstx-tikv` 0700 (§3.9). The pool's `MountPool` mounts them before `nv-stx-pd` and `nv-stx-tikv` start (§3.11). The rendered TiKV/PD configuration (§3.10) points their data directories there, and their units' `ReadWritePaths` name only that subtree, never `/mnt` or the pool root. The subtree is created under the provisioning policy that adopts the pool (SEAM-04 OD-PF-20), which names nv-stx as the disk's only writer. The agent stops `nv-stx-tikv` and `nv-stx-pd` before any `UnmountPool` of that pool [PROPOSED]. Metadata and bulk object writes share one host-exported device, so metadata results are development storage evidence only. `/var/lib/nv-stx/tikv` and `/pd` on the boot SSD hold no state. The boot NVMe (ext4, ≈101 GB free) carries only the OS and the installed nv-stx software, packages, configuration and host journal, plus the colocated development KMS state at `/var/lib/nv-stx/dev/kms` (operator decision, 1 November 2026 (D28 (a))). These stay card-local so the empty host boots without a data disk: with the NVMe-oF disk absent the agent still reaches management readiness and the metadata and storage roles stay not ready (INV-DEP-05, CT-DEP-04). The boot NVMe is never repartitioned or reformatted (D5) |
| Data pool | `/mnt/kingston1tb` (XFS) is the host's NVMe exported over NVMe-oF/RDMA, so a host storage service sits in the path; like a host-owned HBA behind a host-side proxy it fails the all-on-BlueField condition [ARCH] (MVP §1 L48; MVP §5 L355). Under SEAM-04 OD-PF-20 (referenced by OD-DEP-20; OD-PF-20 closed, D5, D7, D24) it is used for development only: for the BF3 development target DPU-accessible development storage is enough, so it is acceptable BF3 development storage, labelled as such (operator decision, 31 October 2026 (D7)). It holds all nv-stx development storage, the XFS object pool and the TiKV/PD state (row above), and every development milestone completes on it (operator decision, 31 October 2026 (D24)). Its pool record carries SEAM-04's `attachment = host-exported` (transport NVMe-oF) and `qualification = development-only` (flush profile 99), its BOM attachment `qualification_eligible = false` (SEAM-26), and it is never evidence for durability, MVP §1 L48, the M0 "DPU-owned shared XFS pools" deliverable or the M1 "no host storage process" exit evidence. Its mount follows the unit contract: with the operator's go, the existing `/mnt/kingston1tb` mount is removed and the helper's `MountPool` mounts the filesystem by fs UUID at `/srv/nv-stx/pools/<pool-id>/` (0000/immutable mountpoint guard, §3.9), which is its `mount_ref`; no drop-in widens `nv-stx-storage`'s `ReadWritePaths` to `/mnt`. The card's own unused 38.8 GB eMMC is never wiped as part of the plan (operator decision, 31 October 2026 (D24)). D5's permission to wipe and format it for testing stays, but nothing relies on it. Any format would still run only under an explicit provisioning policy through the helper (MVP §5 L367). DPU-owned or card-owned-disk evidence is M0-M3 release-gate evidence on operator-provided hardware and never gates a development milestone (D24) |
| Fabric | `p0`/`p1` are cabled port-to-port (no switch): same-card loopback never qualifies remote RDMA, which needs at least two real cards and a qualified fabric [ARCH] (PDE §8 L169) |
| Registered memory | memlock ≈ 4 GB; preset total 580 MiB (§3.8: storage 320, lb 196, development KMS 64); no hugepages (none configured) |
| Platform baseline | containerd + kubelet (DTS pod), OVS, DMS (`dmsd`), `mlx_ipmid`, XLIO/VMA daemons, rasdaemon, watchdog, dnsmasq, NetworkManager, systemd-networkd: all left running and counted [ARCH] (MVP §3 L214) |
| Time | No time sync, clock > 1 year behind after reboot: `servo_owner = "platform"` with no admitted source ⇒ SEAM-06 evaluator `Unqualified`; operators set the clock from the host before runs; nv-stx never sets it |
| Debugger | None: no gdb/lldb is on the card, and none is installed by apt (operator ruling q78, 9 November 2026) |
| Builds | Off-card warm-build box (Ubuntu 22.04/glibc 2.35); nothing is built on the card [ARCH] (MVP §4 L310) |
| Thermal | The card idled at 84-91 °C in October 2026; on 5 November 2026 (read-only, point in time) the mlx5 ASIC read 70 °C idle with a highest of 85 °C that boot. Thermal run control is throttle-only and there is no run-length cap (operator decision, 1 November 2026 (D25), superseding D2 and D3's temperature abort): footprint, workload and the 24-hour drift runs pull back only on a throttle signal (on the B3220: the mlx5 hwmon ASIC sensor and kernel thermal or throttle messages; cpufreq and cooling devices are not exposed), carry a `card-guard` heartbeat timeout and the non-thermal aborts, and record temperatures; a run that saw a throttle signal is labelled `throttled` and excluded from fit and footprint statistics. Every fsp01 run is also under D40's critical rule (§3.27, INV-DEP-68): the device thresholds read on 5 November 2026 are the mlx5 ASIC `temp1_crit` 91 °C and module `temp2_crit` 70 °C on both PFs (no `crit_alarm`, no warning point), the boot NVMe Composite `temp1_crit` 85.85 °C (its CCTEMP) with `temp1_max` 81.85 °C, its Sensor 1 without a crit (sentinel max 65 261.85 °C, covered by the Composite), ACPI zones 0-14 with a critical trip at 115 °C and zone 15 at 105 °C, and the NVMe-oF controller `nvme1` reading 0 K (excluded, with its reason, in the run definition). With the operator's 2 °C margin (q5, "Operator answers, terminal /blockers, 2026-11-05 18:33") the cuts are 89 °C (ASIC), 68 °C (modules), 83.85 °C (Composite), 113 °C and 103 °C (zones) |
| Firmware/BFB | No BFB reinstall or firmware update without the operator's go; nv-stx never flashes [ARCH] (NVI §2 NVI-11 L85) |
| DOCA Telemetry Service | Runs as a kubelet-managed pod: it is the pre-existing DTS of MVP §3 L214, part of the baseline and never stopped to meet footprint [ARCH] (MVP §3 L214; NVI §2 NVI-06 L53-L55) |

### 3.27 Platform bill of materials (BOM) record

M0 delivers the actual BF3/BF4 SKU/storage/fabric/firmware/BSP/dependency/debugger bill of materials [ARCH]
(MVP §21 L1566), and each supported development profile publishes a compatibility BOM checked before
installation [ARCH] (PDE §2 L23). Capability use follows the published support matrix for the exact card, BSP/DOCA
release and operation, never inference from the BlueField generation, and ARM64 availability alone never
establishes BlueField compatibility [ARCH] (MVP §10 L686; NVI §1 L11). Record shape [PROPOSED]
(`schemas/config/platform-bom.v1.schema.json`):

```rust
// crates/nv-stx-config/src/bom.rs (sketch)
pub struct PlatformBom {
    pub schema: SchemaTag,                 // "nv-stx.platform-bom.v1"
    pub bom_digest: Sha256,                // over the canonical JSON without this field
    pub card: CardFacts,                   // model, part number, PSID, generation (BF3|BF4), operating/execution mode,
                                           // Arm core count and model, usable RAM bytes as reported by the OS
    pub firmware: String,                  // NIC/DPU firmware version
    pub os: OsFacts,                       // BFB/BSP bundle, distribution release, kernel, glibc, page size,
                                           // systemd version, cgroup mode (OD-DEP-23), memlock limit, hugepages, THP
    pub doca: Option<String>,              // DOCA release and enabled libraries actually present
    pub storage: Vec<StorageAttachment>,   // device, bus path, owner: SEAM-04 attachment vocabulary
                                           // (dpu-pcie | dpu-hba | host-exported { transport } | unknown),
                                           // qualification_eligible: bool (SEAM-26 field)
    pub fabric: Vec<FabricLink>,           // ports, link type, peer (switch | loopback | host), RDMA devices
    pub platform_services: Vec<String>,    // baseline services left running (OVS, kubelet + DTS, DMS, ...)
    pub nv_stx_revision: String,           // source revision of the qualified core/providers
    pub toolchain: ToolchainFacts,         // Rust toolchain, Cargo.lock digest, SDK/RPC/ABI versions
    pub third_party: Vec<PinnedRelease>,   // TiKV, PD, HAProxy, vendor libraries: exact release and artifact digest
    pub debugger: Option<PinnedRelease>,   // field kept (q78, as in code); the kind it pinned is retired, never reused
    pub providers: Vec<ArtifactDigest>,    // provider packages in the profile
    pub limits: BomLimits,                 // recorded operating limits: information only, never an abort (D25)
}

pub struct BomLimits {
    pub published: Vec<PublishedLimit>,    // per part: { part, value, observed } (e.g. ASIC, boot NVMe), with source
    pub abort: Option<core::convert::Infallible>, // always absent (`null`): no temperature is an abort or start bar
}
```

| Rule | Tag |
|---|---|
| The agent's preflight compares `PlatformFacts` with the BOM bound to the selected preset; a mismatch on card, mode, firmware, BSP/DOCA, kernel, glibc, systemd or cgroup mode fails with `DEP_PLATFORM_UNSUPPORTED` before any role starts | [ARCH] check before installation (PDE §2 L23); check point [PROPOSED] |
| The BOM bound to the selected preset (0.29): `node.toml` `resources.preset` names `<name>@<revision>`, read from `share/presets/<name>@<revision>.json` (§3.9). The binding is three members, each failing closed with exit 78: `schema` = `nv-stx.resource-preset.v1`; `id` = the selected preset = the file-name stem; `bom` = 64 lowercase hex. Since #2103 the whole preset is read strictly as the §3.8 `ResourcePreset` (`schemas/config/resource-preset.v1.schema.json`), and a budgeted one is then put through `check_fit` (§3.8 "As built"). The BOM is `share/bom/<bom>.json`. It is accepted only when four values are equal: the file-name stem, the `bom_digest` recomputed over the file (RFC 8785 canonical JSON without the `bom_digest` member, `nv_stx_config::bom::digest_of`; never the file's SHA-256), the file's own `bom_digest` and the preset's `bom`. A BOM outside the canonical subset (a float, an integer beyond 2^53, a string outside printable ASCII, a duplicate key) is refused (78), never normalised. Only then is it read for the preflight. With no preset or BOM shipped, every node exits 78 "preset … not found" | [PROPOSED] |
| Probe sources (0.29): std-only reads of world-readable files, no exec, no root, no vendor tool (INV-DEP-43), one snapshot, all missing facts named in one exit 78. Kernel: `/proc/sys/kernel/osrelease`. glibc: the `release version <X.Y>` string, exactly once, in the `libc.so.6` that `/proc/self/maps` names as executable, read up to a hard cap. systemd: the installed version `N` of the one `libsystemd-shared-<N>.so` in `/usr/lib/<multiarch>/systemd/`, not PID 1's. Cgroup mode: the `/proc/mounts` entry mounted exactly at `/sys/fs/cgroup`, `cgroup2` mapped to `cgroup2fs` (`stat -fc %T`'s name, the BOM's source) and any other type passed through verbatim (so it mismatches, 69). More than one candidate is ambiguous (78). §3.27 card facts are read unprivileged by the agent from the card's own files: psid /sys/class/infiniband/mlx5_*/board_id; firmware …/fw_ver (every function must agree; a disagreement is Unreadable); generation hca_type 41692 = bf3, cross-checked against DMI product_name; bsp DMI bios_version (OD-DEP-35 (a)); execution_mode dpu when some /sys/class/net/*/phys_port_name is c<N>pf<M>, else Absent, never nic; part_number DMI product_sku (compared form is the SKU; the platform BOM records that form: fsp01 r3 900-9D3B6-00CV-AA0, VPD form a note only); doca: /opt/mellanox/doca/VERSION, compared exactly. A missing fact is Absent and fails closed. No fact needs root. `cpu_features` is not probed in this version (an empty, documented snapshot, owed) | [PROPOSED] |
| `PlatformFacts.os` (0.29) is `<ID>-<VERSION_ID>` from `/etc/os-release` (else `/usr/lib/os-release`), values unquoted per os-release(5) and lowercase as os-release(5) requires (an uppercase value is refused (78), never lowercased), and valid under the manifest `target.os` grammar (`nv_stx_package::manifest::valid_target_os`, the one validator). `ID` or `VERSION_ID` given twice is ambiguous (78). It is not a preflight dimension, and it is not the BOM's `os.distribution`. Step 5 compares it with manifest `target.os` exactly, so a wrong form fails closed | [PROPOSED] |
| Test-only card facts (0.29, part of the sealed `bed-probe-root` scope, SEAM-01 §3.5/§3.14): in a build with that feature only, and only when `--probe-root` was given, the injected prober reads the seven card facts from `<probe-root>/nv-stx-test/card-facts`: `key=value` lines, exactly the keys `part_number`, `psid`, `generation`, `execution_mode`, `firmware`, `bsp`, `doca` (`doca=none` means no DOCA). An unknown key, a malformed line or a missing key is exit 78, and a key given twice is ambiguous (78). The production prober never reads it. Under a probe root every probed path, this file included, is resolved through its symlinks and must stay inside the resolved root (else 78). READY reached on injected facts is process-test evidence only, never card or BOM-preflight evidence: `xtask dist` refuses the feature, and a card run binds to a dist record (SEAM-01 INV-WS-49) | [PROPOSED] |
| Standalone and DPF-managed support are separate BOM dimensions; the ordinary BF4 DPU and the Vera BlueField-4 STX Storage Processor are separate BOMs | [ARCH] (NVI §1 L11; MVP §19 L1404) |
| A storage attachment whose `owner` is not DPU-owned (`dpu-pcie` or `dpu-hba`, SEAM-04) has `qualification_eligible = false` | [ARCH] (MVP §1 L48; MVP §5 L355) |
| The exact Rust SDK/ABI, OS dependency versions, BSP support, resource ceilings and performance thresholds are selected in M0 (P0) against maintained releases and actual hardware; until then every BOM is `status = proposed` | [ARCH] (MKT §17 L776; MVP §1 L50) |
| `BomLimits` is information only (INV-DEP-54). No BOM, preset or configuration value starts, gates or aborts a run on a temperature, and the earlier field names `limits.thermal_abort_c` and `limits.nvme_abort_c` are retired before first use. Thermal run control is the §3.23 Guards rule. A run pulls back (stops or reduces, waits, continues) only on a throttle signal: CPU `scaling_cur_freq` below `scaling_max_freq` under load; any `cooling_device*/cur_state` > 0; kernel or mlx5 thermal or throttle messages; on the boot NVMe, new thermal-management transition counts, T2 temperature time increasing (above its measured pre-window idle rate plus a stated margin when the window measured one, operator decision, 1 November 2026 (D31)), or T1 time rising above the idle baseline. The boot NVMe's warning composite temperature time is a temperature counter, not a throttle signal: the guard records it in every run and it never pulls a run back. Its critical composite temperature time is drive protection, not a throttle signal: any growth aborts the run in every `on_throttle` mode (operator decision, 1 November 2026 (D32), correcting D25) [PROPOSED; SEAM-19 0.8]. The boot NVMe's `critical_warning` drive-failure bits are drive protection too: every bit other than bit 1 (bit 0, available spare below threshold; bit 2, reliability degraded; bit 3, media read-only; bit 4, volatile memory backup failed; bit 5, persistent memory region read-only; any reserved bit, as `nvme-critical-warning-unknown-bit`), at the baseline sample or later, aborts the run in every `on_throttle` mode, before every other rule. Its bit 1 (over-temperature) was a temperature reading recorded only (XO decision from standing orders, 1 November 2026 (D33)) [PROPOSED; SEAM-19 0.10]; since 0.12 it is a throttle signal on the boot SSD only (operator decision, 1 November 2026 (D34): "Yes, boot SSD only"): trigger `nvme-critical-warning-over-temperature`, `stop` pulls the run back and `label` labels it, after the drive-failure abort and before the counter rules, and a run never starts while it is set (`StartFailed`, both modes). The guard keeps recording the field in every run. A window resumes at run granularity: `nv-stx-scenarios run-set` does not stop on a bit-1 pull-back or refusal; it samples the field read-only every 10 s for at most 600 s, retries that item once when bit 1 reads clear, and stops as for any other reason if it does not clear or the retry ends on bit 1 again; the waits and their samples are in the set's result. Since 0.49 the wait and the retry happen only when every required guard source of that run's result reads `ok` under the runner's `guard-sources` acceptance (nv-stx's ruling (1), 6 November 2026: "Block the D34 wait-and-retry, and stop the set, when any required source other than the bit-1 signal isn't ok, stale-after-loop included"). The bit-1 trigger leaves `nvme-smart-log` `ok` (the log was read), so the rule is "every required source reads `ok`", and a `nvme-smart-log` that is not `ok` blocks the retry too. Otherwise the set stops at once with no wait and no retry, its stop reason ending `(no bit-1 retry: required guard source(s) not ok: <source>=<value>, …)`. This holds for both bit-1 ends, the pull-back and the start refusal; card-guard records every required source before the start refusal, so a refusal on healthy sources still retries [PROPOSED; SEAM-19 0.49]. Every other temperature reading stays record-only, and T1/T2 thermal-management time stays a throttle signal (XO ruling on D34: no SIGSTOP) [PROPOSED; SEAM-19 0.12], apart from the critical rule below. **Critical rule (card profile; operator decision, 5 November 2026 (D40): "keep an active watch on BF3 heat and terminate the test if temperature becomes critical"; INV-DEP-68) [PROPOSED; SEAM-19 0.45].** Critical means the device's own threshold, never a BOM, preset or configuration value: hwmon `temp<n>_crit`, a thermal zone's lowest `critical` trip point, the NVMe Composite's `temp1_crit` (CCTEMP). The guard reads every hwmon `temp<n>_input` and every thermal zone off its control loop, in a reader thread that sweeps every sensor and starts the next sweep 250 ms after the last one ends, and every control-loop pass (about 100 ms) judges the latest sweep (D40: every sensor, at 2 s or less; #703 review: a slow or hung read must never blind the loop; #703 re-review, nv-stx MED: the `devlink` and `systemctl show` captures run off the loop too, one thread per kind, each capture stamped with the start of its read and its source `source-stale` when the last good stamp is more than 2 s old, so with one cycle a second a capture over about 1 s fails closed; `capture_max_s` records each kind's longest successful capture; since 0.49 (nv-stx's L2, "Kill it after about 2 s") every capture's child runs in its own process group and is killed (SIGKILL to the group) and reaped at 2 s, which counts as unreadable, and the capture in flight when the loop drops its readers is killed then, so no hung `devlink` or `systemctl show` outlives its bound or card-guard; the start-time `devlink` and `systemctl show` captures have the same 2 s bound, so one slower than 2 s at the start records its source `unreadable` and the run can never be a `Pass` (fail closed, consistent with ruling (1)); the IP accounting readings, a measurement rather than a guard source, are bounded at 10 s each), keyed `<hwmon name>:<device>:<label>` (never the hwmon index) or `thermal_zone<N>`. Each reading is stamped with the start of its own read. The run definition carries `thermal_margin_c` (required on a card; missing, negative or not finite is refused; 2 on fsp01, the operator's value: "Operator answers, terminal /blockers, 2026-11-05 18:33", q5, relayed by the XO, replacing the XO's interim 5) and `thermal_rules`, first match wins, each with its reason: `watch`, `exclude` (not a thermal sensor of the card) or `covered-by` (no threshold of its own, covered by named watched sensors). A sensor no rule names is watched, and absent rules mean none, so the definition states every exclusion (XO ruling: the nvme1 exclusion and its reason are in the run definition). It also carries `thermal_required` (required on a card; missing or empty is refused, by the guard and by the runner's plan check): the sensor classes D40 must watch, each a key pattern with its reason (#703 review, nv-stx as this seam's owner: "at least one watched sensor per required class"); on fsp01 `mlx5:*:asic`, `mlx5:*:Module*`, `nvme:nvme0:Composite` and `thermal_zone*`. A card definition may add a class but never drop or widen one of these (each must be listed with its exact pattern, so a `*` entry stands for none of them). A watched sensor needs a plausible threshold (0 < crit ≤ 200 °C; an implausible value is never one and never becomes one), a `covered-by` sensor needs a watched cover, two sensors never share a key (the per-tick lookup would read only one of them), the guard needs at least one sensor and at least one watched sensor with a threshold, and every `thermal_required` pattern must match a watched sensor with a threshold (so no rule set, such as an exclude-everything rule or the ASICs "covered" by the ACPI zones, can leave a class unwatched while the run reports `temperatures: ok`; XO, 5 November 2026). Since 0.49 the class rule holds per match, not per class (nv-stx's ruling (2), 6 November 2026: "Every match of a required class that has its own plausible crit must be watched or covered by a watched sensor. `exclude` is allowed only for sensors with no plausible crit, such as nvme1 at 0 K. Apply the same check at thermal-clear"). Every reading that matches a `thermal_required` pattern and has a plausible crit of its own (hwmon `temp<n>_crit`, or a zone's critical trip) must resolve to `watch` with a cut, or to `covered-by` a pattern that matches a watched sensor with a cut. An `exclude` rule on any sensor whose own crit is plausible is refused, whether or not the sensor is in a required class. With the exclude rule and the cover check in place, the per-match refusal is defence in depth: it is only ever emitted together with `thermal-exclude-plausible-crit:<key>` or `thermal-cover-missing:<key>`. Both rules apply at the start and at `thermal-clear`, which resolve through the same function [PROPOSED; SEAM-19 0.49]. Otherwise the start is refused (`StartFailed` `thermal-threshold-missing:<key>`, `thermal-cover-missing:<key>`, `thermal-duplicate-key:<key>`, `thermal-no-sensors`, `thermal-no-watched-sensor`, `thermal-required-unwatched:<pattern>`, and since 0.49 `thermal-exclude-plausible-crit:<key>` and `thermal-required-unwatched:<pattern>:<key>`), as it is when a reading is already at its cut (`thermal-at-start:<key>`). The `acpitz:*` view is covered by `thermal_zone*` under the XO's ruling of 5 November 2026, conditional on a same-second pairwise capture that met it (16 pairs, 1:1, equal: `evidence/runs/seam19-acpitz-pairwise-fsp01-20261105/`). Each watched sensor's cut is crit − margin; a crit the sensor reports lower during the run moves its cut by the same margin, and a higher, implausible or unreadable one never loosens the start's cut. A reading at or above its cut, or a `temp<n>_crit_alarm` that reads set, ends the run in every `on_throttle` mode, before every other per-tick rule: the guard kills the workload's process group at once (SIGTERM and SIGKILL with no grace), the end is `Aborted` with trigger `thermal-abort` and source `temperatures` (`NO DATA`; no new label), and the result records the trip (sensor, reading, crit, cut, time). D32's critical-composite-time growth is the same end for re-entry: it keeps its trigger and records the trip `nvme-critical-composite-time`. NVMe `temp1_alarm` is D34's bit 1, never a crit alarm. A watched sensor whose last value came from a read that started more than 2 s ago aborts as `source-stale` (`temperatures`): a read still outstanding, one that never returns and one that completes late never refresh it, and a reading at or below 0 m°C is no reading. Freshness starts when the reader starts, just before the workload, never at the start-time read. A sweep is published whole, so a sensor read early in a sweep can be up to about two sweeps plus 0.25 s old at a tick: a sweep slower than about 0.85 s aborts a healthy run (fail closed); every result records the longest sweep (`thermal.max_sweep_s`) as the evidence that the card's sensors fit. The watch goes on through the SIGTERM grace: a trip there, or a watched sensor going stale, sends SIGKILL at once, and a trip ends the run `thermal-abort` with its marker whatever ended the loop; a sensor stale there turns a `Completed` end into `source-stale` (`temperatures`), with no marker, the same rule as during the unit stops. The SIGKILL wait and the IP readings judge nothing themselves, so the temperatures are judged once more after the last stop, and the reader records each watched sensor's return after more than 2 s without a good read, measured as the loop's rule sees it, from the previous good read's start, or the reader's own start before a sensor's first good read (the loop's baseline too), to the publication of the next (so a read that starts in time but completes late counts, and so does a sensor blind from the start). Since 0.49 (nv-stx's L4) every stretch the reader recorded during the run counts as stale, from the reader's start, not only one that came back after the loop ended. So a blind stretch inside one slow loop pass, which the loop never judged, turns a `Completed` end too. A stretch the loop itself saw has already ended the run `source-stale`, and only `Completed` is turned. A stretch of a little over 2 s can also fall between two passes of a healthy loop, since the reader judges at publication and the loop at its pass; that errs towards failing closed. A post-loop stale sensor sets source `temperatures` to `stale-after-loop` whatever the end. **Dead man:** a control-loop pass not completed within 5 s (a hung pressure, cooling, cpufreq, device or data-disk sysfs read: the only blocking work left on the loop) ends the run `Aborted` `guard-stalled` (source `card-guard`, `NO DATA`): the dead man kills the workload's group, writes the re-entry marker first (the temperatures went unjudged with a live workload, so the next run waits for `thermal-clear` as after a trip), stops each of the run's `stop_units` (10 s bound each), writes `result.json` (with the longest sweep so far), prints the result and card-guard exits. A wedged pass that comes back meanwhile ends nothing before the dead man is done (it waits, bounded by the dead man's own work: 7 s plus 10 s per stop unit). It is armed only while the loop runs, so the post-loop phase (grace, stop units, sampler wait) never turns a real end into it; with the loop wedged no other rule runs, so for a stall outside the sensors the blind window is 5 s, not 2 s. **Runner's outer limit:** the runner cuts its own transport client at `max_duration_s` + `grace_s` + 60 s + 30 s per stop unit (card-guard bounds each `systemctl stop` at 25 s, below the runner's 30 s), also after a result while it waits for the stream to end; a stream with no result is `NO DATA` (lost stream), never `Pass` [PROPOSED; SEAM-19 0.45, #703 review]. Every result records each sensor's resolved rule, the margin, the highest watched reading and its sensor, and the smallest headroom (cut − reading); each sample records the hottest reading and the headroom, and `samples.jsonl` keeps the series. **Re-entry:** a thermal end writes a marker in the guard's state directory (`~/.local/state/nv-stx-card-guard/thermal-abort.json`; written to a temporary file, synced, renamed, and the directory synced); while it exists no run starts (`thermal-reentry-pending`). **Post-loop unit stops (#703 re-review):** each stop unit's `systemctl stop` is bounded at 25 s, under the runner's 30 s per unit, and the temperatures are still judged while it runs and once after it returns: a trip there ends the run `thermal-abort` with its trip and marker, and a watched sensor going stale there turns a `Completed` end into `source-stale` (`temperatures`), with no marker; an end that already never counts (an abort, a pull-back, a lost heartbeat) keeps its own cause. Since 0.49 (nv-stx's L1: "A cool stop unit that times out still counts as Completed, and the runner never reads `units_stopped`") a stop unit counts only when it is confirmed stopped. A stop command that exits 0 records `stopped`. Any other result (`timeout`, the stop command killed at the bound; `failed:<status>`; `not-run`) is followed by one read of the unit, `systemctl show -p LoadState,ActiveState <unit>` (unprivileged, bounded at 2 s). `LoadState=not-found` records `stopped:not-loaded`, and an `ActiveState` of `inactive` or `failed` records `stopped:inactive`; both count as confirmed. This is the reading of L1, "not confirmed stopped", flagged to nv-stx. The reason: `systemctl stop` of a unit that is not loaded exits 5 ("Unit … not loaded"), and `systemctl show -p LoadState,ActiveState` of it exits 0 with `LoadState=not-found` and `ActiveState=inactive`. That was read on the fleet box (systemd 259) on 6 November 2026; the card's systemd is to be read on its first run. The CT-DEP-84 measure plans stop transient `systemd-run --collect` units, which have probably been collected after a normal end, and that must not end every such run unconfirmed. Anything else, or an unreadable show, keeps the original value. After the stops and before the post-loop stale turn, a `Completed` end with any unit not confirmed stopped becomes `Aborted` `unit-stop-unconfirmed` (source `units`, `NO DATA`). A late trip still wins (`thermal-abort`), and an end that never counts keeps its cause. Independently, the runner's `guard-units-stopped` probe (on a completed workload, beside `guard-sources`) is healthy only when every `units_stopped` value is `stopped`, `stopped:not-loaded` or `stopped:inactive` (an empty map is healthy), so a guard that still reported `Completed` with an unconfirmed stop gives NoData, never `Pass` [PROPOSED; SEAM-19 0.49]. Owed: the directory is the run account's, so a run under another account does not see it (every fsp01 run uses the one run account); a sensor that appears mid-run (hotplug) is not watched (fsp01 sessions plug nothing during a guarded run; a sensor that disappears goes stale); the excluded `nvme1` input is still read each sweep (recorded in `temps_mc`), to be skipped if `max_sweep_s` shows it slow. A state directory that cannot be read refuses too (`thermal-state-unreadable:<kind>`), and so does one that does not take a write probe at start (`thermal-state-unwritable:<kind>`): a trip there could leave no marker. Only `card-guard thermal-clear` removes it, after every watched sensor stayed below its warning point for `thermal_reentry_s` (600 s, D40's 10 minutes; lower only in a fixture run) without a break; an unread sensor breaks the count, it gives up after three times that long, and then a fresh run starts. The warning point is the sensor's exposed `temp<n>_max` or zone `hot`/`passive` trip when plausible and below the cut, else the cut (the fsp01 mlx5 sensors and zones expose none, so their cut is it; the boot NVMe Composite's `temp1_max` 81.85 °C lies below its 83.85 °C cut and is its warning point). The host profile has no critical rule (§3.28.3). Every run keeps its `card-guard` heartbeat timeout and the non-thermal aborts, and there is no run-length cap; temperatures are recorded in every run record. The guard fails closed on its sources: an unreadable kernel log, pressure or boot-NVMe smart-log at the start aborts the run before the workload starts (`source-unreadable`), a source readable at the start and unsampled for more than 2 s aborts it (`source-stale`), and the runner never classifies a run as `Pass` unless the guard result shows every required source (`kernel-log`, `nvme-smart-log`, `pressure`, `devlink`, `units` and, since 0.45 on a card, `temperatures`) readable, because a run without a source ran without that source's rules [PROPOSED; SEAM-19 0.13, 0.45]. The runner's plan check applies the same `thermal_margin_c` and `thermal_required` refusals before any card command (0.45) | Operator decision, 1 November 2026 (D25, superseding D2 and D3's abort); operator decision, 5 November 2026 (D40, amending D25, D32 and D34 for the critical case); `BomLimits` shape [PROPOSED] (#93's BOM: `"abort": null`, `published`) |

### 3.28 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile beside BlueField, never a replacement (MVP §24
L1766-L1781). This is the "explicit architecture decision" §3.1 requires for a server component off a qualified
BlueField. This subsection is the one place the profiles, host classes and their rules are defined; every other
seam's "Deployment profiles (D35)" subsection cites it. Mechanisms are [PROPOSED].

**Status [ARCH] (MVP §24 L1780):** a `generic-host` node is not deployable, and records no generic-host evidence,
until the rules tagged "D35 item 2" below are implemented: the profile-aware artifact and verifier rules, the
install-time host-class match, the host guard, and SEAM-01's named feature set and graph audit. No DEV-0 exit row
involving data at rest is graded on a generic host before the software CP-011 provider exists (SEAM-16 §3.32,
D35 item 3).

Progress (0.17): the verifier half of the §3.28.2 rules is implemented in both verifiers (the closed triple list,
the profile field, the host-class match, the build-record profile binding, and the ELF checks keyed by triple;
CT-DEP-71 and CT-DEP-72 run as golden fixtures). Still owed: the §3.28.2 step 7 rule, the producer side
(`nv-stx-plugin pack` and `xtask dist` writing generic artifacts), the host guard (CT-DEP-73), the EC2
classification (CT-DEP-74) and SEAM-01's feature set and graph audit. The status above holds until all of them land.

#### 3.28.1 Profiles and host classes

| Profile | Host classes | Execution domain | Data storage | Payload transport | Artifacts |
|---|---|---|---|---|---|
| `bluefield` | The §3.1 card classes | DPU Arm (INV-DEP-39) | DPU-owned or DPU-accessible (SEAM-04 `dpu-pcie`, `dpu-hba`; development: `host-exported`, D24) | SEAM-09 profiles with RDMA and cuObject | `aarch64-unknown-linux-gnu`; may contain the `[native-providers]` crates per its feature set |
| `generic-host` | `generic-x86_64-nvme`, `generic-aarch64-nvme` | The host CPU (SEAM-11 OD-TOP-26) | NVMe on the host's own PCIe, owned by nv-stx (SEAM-04 OD-PF-23); on EC2, instance store only, labelled ephemeral (§3.28.4) | SEAM-09 `generic`: local IPC, the TCP/mTLS relay, client HTTPS | `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`; never an `nv-stx-nvidia*` crate, CP-015, the NVIDIA shim or a DOCA dependency; CP-010..CP-012 only without their DOCA engine feature |

- **A BlueField exists** [ARCH] (MVP §24 L1775) when a qualified BlueField DPU is enrolled as the node's execution
  domain. A ConnectX or other NIC on a plain host, with or without DOCA installed, is **not** a BlueField. That host
  is `generic-host`, and it gets no CP-015, no DOCA engine and no SEAM-26 NVIDIA adapter.
- **One profile per node and per cluster** [PROPOSED]:
  - A node runs exactly one profile (INV-DEP-58).
  - A cluster's nodes all run one profile. No rule here admits a mixed-profile cluster, and one would need its own
    qualification.
- **Roles and processes.** On a `generic-host` node, the process catalogue (§3.2), accounts (§3.4), units and slices
  (§3.5), helper (§3.6), supervisor channel (§3.7), presets (§3.8), filesystem layout (§3.9), configuration (§3.10)
  and the rest of §3 apply unchanged, reading "card" as "node".
  - TiKV/PD state lives in `nv-stx-meta/{tikv,pd}/` beside the pool root on the host's own NVMe, as in §3.26.
  - The console stays on `mgmt-host` (§3.1).
  - Until D35.2 is decided, `nv-stx-verifier` and `nv-stx-kms` run on a generic host only as development processes:
    the verifier for `DevelopmentNone` admission (SEAM-13 OD-ID-26), and the KMS as `kms-custody-colocated-dev`
    (SEAM-22 §3.25) (MVP §24 L1776).
  - The §3.1 forbidden runtime locations stay in force for `bluefield`. In particular, an x86 server that hosts a
    BlueField never runs an nv-stx process in the `bluefield` profile.

#### 3.28.2 Artifacts and the install-time host-class match [PROPOSED, D35 item 2]

- **Profile and triple** (§3.14 manifest `target`; SEAM-01 §3.22 `deployment_profile`). The manifest names both. The
  allowed pairs are:
  - (`bluefield`, `aarch64-unknown-linux-gnu`);
  - (`generic-host`, `aarch64-unknown-linux-gnu`);
  - (`generic-host`, `x86_64-unknown-linux-gnu`).

  Any other pair is `DEP_TARGET_MISMATCH` at step 5.
- **Host-class match at step 5, in both directions.** Step 5 compares the pair with the node's `PlatformFacts` host
  class:
  - a `bluefield` artifact on a generic node is refused;
  - a `generic-host` artifact on a BlueField node is refused;
  - an artifact of the node's own profile and triple installs.

  The refusal code is `DEP_TARGET_MISMATCH`, and nothing is staged: the verdict is an error, so the agent discards
  everything the verifier streamed (INV-DEP-13).
- **The node's facts** (0.17). `PlatformFacts` carries `deployment_profile` (`bluefield` | `generic-host`) and
  `host_class` (`generic-x86_64-nvme` | `generic-aarch64-nvme`, or absent). They must be consistent, or step 5 fails
  closed with `DEP_TARGET_MISMATCH` and installs nothing:
  - `bluefield` ⇒ `card` present and `host_class` absent;
  - `generic-host` ⇒ `host_class` present, `card` absent, and the host class's architecture equal to the node's
    triple.

  Step 5 then checks, in this order: the manifest's (profile, triple) pair is allowed; the node's facts are
  consistent; the manifest profile equals the node's; a `generic-host` manifest names no `target.cards` and no
  `target.doca`; then the §3.14 target fields as before. The verification record's `platform_match` lists
  `deployment_profile` always, `card` for a `bluefield` node and `host_class` for a `generic-host` node.
- **Build record** (0.17; SEAM-01 §3.22). A build record's optional `deployment_profile` must equal the manifest's
  `target.deployment_profile`, absent meaning `bluefield` on both sides, otherwise `DEP_ARTIFACT_DIGEST_MISMATCH` at
  step 4, as for the other build-record bindings.
- **The ELF checks are keyed by the manifest triple** (R-C): `e_machine` at step 5 and `PT_INTERP` at step 9:
  - `aarch64`: `e_machine` 183 and `PT_INTERP` `/lib/ld-linux-aarch64.so.1`, as before;
  - `x86_64`: `e_machine` 62 and `PT_INTERP` `/lib64/ld-linux-x86-64.so.2`.

  Both verifiers (`nv-stx-package` `verify.rs`/`elf.rs` and the F24 reference `tools/fixture-ref/nvx.py`) change
  together. Since 0.17 the manifest check (`manifest.rs`) accepts the closed list of the two triples, in the same
  change as the host-class match (CT-DEP-71, CT-DEP-72).
- **No NVIDIA code in generic artifacts** [ARCH] (MVP §24 L1775). A `generic-host` artifact contains no
  `nv-stx-nvidia*` crate, no CP-015, no NVIDIA shim and no DOCA library on either architecture. CP-010..CP-012 appear
  only as their portable software providers, without the DOCA engine feature (SEAM-16 OD-EXT-31 (a)). SEAM-01 §3.22's graph audit
  enforces this at build time.
- **Step 7 vendor-pins rule, as built** [PROPOSED] (#2040, #2042, #2044, lane nv-stx3; SEAM-19 owner rulings with the
  XO, 12 November 2026). It replaces 0.17's "not yet implemented" note.
  - **Scope.** The rule applies only to a core-kind artifact on a `generic-host` target: `core`, `data-service`,
    `kms-service` or `management-service` (`vendor_pins_apply`, `STEP7_CORE_KINDS`,
    `crates/nv-stx-package/src/verify.rs` L1657-1669). It selects by the declared kind and target, never by name.
    Plugins and providers, generic EFA/libfabric ones included, and every `bluefield` artifact pass step 7 whatever
    they carry.
  - **The set.** `VENDOR_PINNED_NAMES` is compiled from `native/nvidia-shim/vendor-pins.toml` by `cargo xtask codegen`
    into `crates/nv-stx-package/src/generated/vendor_pins.rs`, never read at run time. It holds every
    `[profile.*.libs]` key in its dashed artifact-name form, its `soname` and `file`, plus the shim's target: 52 names.
    `libnuma`, `libnl-3` and `libnl-route-3` are excluded, as general Linux libraries.
  - **Refusals.** Each is `DEP_PRIVILEGE_EXCEEDED`, reported at step 7 (`Rejection::raised_at`) before any dependency's
    presence is checked (`step7_vendor_pins`, `verify.rs` L1753), in this order:
    - (a) a `dependencies[]` entry of any kind has a vendor-pinned name;
    - (b) a dependency's digest is in `PlatformFacts.vendor_linked_dependencies`: its own verification found it
      vendor-linked, or its status is unknown, which counts as linked (fail closed, transitive);
    - (c) a shipped file has a pinned base name, or is an ELF whose `DT_SONAME` or `DT_NEEDED` is pinned, or whose
      names cannot be read within step 9's bounds (fail closed).

    Every match is exact, in manifest order.
  - **Reporting.** Every verification, of any kind and profile, reports `Verified::vendor_linked` (`verify.rs`
    L1609-1615). The agent feeds it into `vendor_linked_dependencies`.
  - **Both verifiers.** `tools/fixture-ref/nvx.py` applies the same rule, and its selftest holds the set equal to the
    generated constant.
  - **Activation (D4, #2044).** When `nv-stx-helper` binds a native-dependency to a core-kind dependent on
    `generic-host`, it re-checks the installed tree with the verifier's own reader, `files_vendor_linked`. The
    dependent's kind and profile come from its own pinned manifest. A pinned base name, `DT_SONAME` or `DT_NEEDED`,
    or an unreadable ELF, is `DEP_PRIVILEGE_EXCEEDED`, and nothing changes
    (`services/nv-stx-agent/src/bin/nv-stx-helper/install.rs` L45-48, L977-978).

#### 3.28.3 Host guard profile [PROPOSED, D35 item 2]

The test-run guard of §3.23 and §3.27 gets a **separate** `host` profile. The card profile does not change:
- it still requires `kernel-log`, `nvme-smart-log`, `pressure`, `devlink` and `units` (and, since 0.45,
  `temperatures`, for D40's critical rule: INV-DEP-68);
- it still aborts on mlx5 `fw_fatal`;
- it keeps every boot-NVMe rule of D25 and D31-D34 (INV-DEP-59).

The `host` profile:
- **Guard device.** It is configured by device path (`/dev/nvmeXnY`), never assumed to be `nvme0`, and never by
  serial number, which must not reach a committed record. It is the data device the run
  writes to.
- **Required sources.** `kernel-log`, `nvme-smart-log`, `pressure` and `units`. `devlink` and the mlx5 patterns are
  absent: on a plain host they guard nothing.
- **Guard device with no smart-log.** The run may proceed only if the record carries `nvme-smart-log-not-exposed` in
  its raw results. No NVMe thermal rule then applies, and the run states it.
- **Unchanged rules.** The 0.13 fail-closed rules (`source-unreadable`, `source-stale`) and the throttle-only rule of
  D25 apply unchanged to the sources the profile requires. cpufreq and cooling may be `not-exposed`. D40's critical
  rule (§3.27) is the card profile's: a `host` definition needs no `thermal_margin_c`, and `temperatures` is not a
  required host source (0.45).

#### 3.28.4 EC2 generic-host mapping and evidence protocol [PROPOSED; D35.4]

| Item | Rule |
|---|---|
| OS | Ubuntu 22.04 AMIs, whose glibc 2.35 equals the SEAM-01 glibc floor. Amazon Linux 2023 (glibc 2.34) is not used |
| Instance types | Non-burstable only (never the `t` families). The type is recorded in every run record |
| Data devices | **Instance-store NVMe only, labelled `ephemeral`** [ARCH] (MVP §24 L1778). A device is classified from its NVMe model string (`/sys/block/<ns>/device/model`), read at preflight, and **fails closed**: a device not positively classified as instance store is not eligible for a pool or for TiKV/PD state. The exact model strings are qualified in the bed's phase 0 and recorded in the EC2 mapping before first use: `schemas/config/presets/ec2-generic-host.v1.toml`, key `instance_store_model_strings`, empty until phase 0 (an empty list makes no device eligible). The runner fills the host guard's list from that file only; a run plan never authors it, and the EBS model string (`Amazon Elastic Block Store`) is refused even when listed |
| EBS | The root filesystem: OS, installed software, configuration, host journal and the development KMS state `/var/lib/nv-stx/dev/kms` (as D28 (a) places it on fsp01's boot SSD). Never a data pool, never TiKV/PD state (INV-DEP-60) |
| Durability | Power-loss durability is **not** proven on EC2. A kernel crash or instance kill there establishes crash consistency only, and the record carries `crash-consistency-only`. Instance stop or terminate is never a power-pull test (INV-DEP-60) |
| Evidence retrieval | All run evidence is copied off the instance **before** any stop, because instance-store data is lost on stop. Soak and durability runs are exempt from the idle stop while they run |
| Run record | `level` `generic-host` or `multi-host`; `target.host_class`, `target.instance_type`, `target.virtualization` (`metal` or `virtual`) and `target.write_cache`; `dev_limitations` `ephemeral-instance-store`, and `virtualized-host` on a virtual instance (SEAM-01 §3.22) |
| Presets and BOM | `ResourcePreset` and `PlatformBom` gain a host match beside `CardMatch` (OD-DEP-32). Until it exists, a generic preset is a proposal and records host facts in the run record only |
| x86 storage/lb hosts: CPU idle profile | Disable the C6 idle state (keep POLL, C1 and C1E) on x86 hosts serving small-object latency-sensitive traffic. Ways to do it: BIOS C-state limit, kernel `intel_idle.max_cstate=2`, a tuned latency profile, or holding `/dev/cpu_dma_latency` below C6's exit latency. The method is the operator's choice and needs root. It was measured with root writes to cpuidle `state3/disable`, run by the XO under operator approval q54. Evidence (#1314, merged 548a22bde: evidence/runs/s618-c6-only-flip-x86-20261107): on c7i.16xlarge, intel_idle C6 has a 190 µs exit latency. Removing C6 alone took 64 KiB GET c1 from 25.4 to 144.7 MiB/s, a ratio to MinIO of 0.34 → 1.14 (MinIO itself 74.0 → 127.1). CPU s/GiB went 29.2 → 7.6. 64 MiB PUT c1: nv-stx 'on' was 8.6–10.0 % above both 'off' rounds (320.4 / 324.6 → 352.6), and MinIO lost 6.8 % (434 → 405). These are single 30 s rounds, so both shifts are near the spread. The off rounds agree within 1 % on GET and 1.3 % on PUT. One round per arm, on a development bed, with binaries older than #1282, so the ratio on main is likely smaller. Not a product fix: a software spin-then-park in the request path (#39, PR/rpc-wait-spin, parked; record #1349) recovered nothing at 50 µs (+1% GET c1, −22% GET c32) and only +15% at 200 µs. x86 only: arm64 (Graviton) showed cpuidle "none". The card (BF3) was not measured, nor was the idle power cost of disabling C6. [PROPOSED] |

#### 3.28.5 Evidence and stage rows [ARCH] (MVP §24 L1777, L1779)

- Generic-host results form the "generic-host qualification" class (SEAM-01 §3.22). They never satisfy a card,
  multi-card, BlueField, DPU-owned-disk or RDMA row (INV-DEP-61).
- A work package re-targeted to generic hosts **adds** a generic-host row. Its card row stays, as a deferred card
  re-run owed before the BlueField release gate.
- §9's card rows are unchanged, and BlueField `NOT_AVAILABLE` rows stay open (D35.5, D24).

## 4 Invariants

| ID | Invariant | Tag |
|---|---|---|
| INV-DEP-01 | A dormant package has no running nv-stx process, listener, timer, path unit, background job or network traffic | [ARCH] no process, listener, background job or traffic (MVP §3 L185; ADMIN §1.2 L50); timer and path unit are this seam's reading of "background job" [PROPOSED] |
| INV-DEP-02 | An enabled-empty host (no role, provider or plugin installed) runs exactly one resident nv-stx process, `nv-stx-agent`; helpers and the updater run only on request | [ARCH] (MVP §3 L187; CPD §1 L37; MVP §23 L1736) |
| INV-DEP-03 | Empty-core startup creates no hugepages, pinned/DMA buffers, RDMA queues, device or GPU contexts; changes no NIC/eSwitch forwarding, routing, offloads or host connectivity; probes, formats or mounts no customer storage; starts no packet capture, DOCA discovery, 1 Hz/30 Hz collectors or storage services | [ARCH] (MVP §3 L189; MKT §1 L31) |
| INV-DEP-04 | The agent binds only explicitly configured management addresses and local sockets; no wildcard fallback, no firewall change | [ARCH] (MVP §3 L185; ADMIN §1.2 L50) |
| INV-DEP-05 | Agent startup requires none of CP-014/018/019/021/022/023, a data disk, TiKV, data-KMS, RDMA, a marketplace or the console | [ARCH] (MVP §20 L1418; ADMIN §1.1 L21; ADMIN §1.3 L58) |
| INV-DEP-06 | No provider or plugin code executes in the agent process; providers run outside its failure boundary | [ARCH] (MVP §20 L1416; CPD §1 L45; MKT §5 L184) |
| INV-DEP-07 | A zero-plugin boot reports zero installations; offline bundles are never auto-installed; no dummy provider exists | [ARCH] (MVP §20 L1418; ADMIN §1.1 L21) |
| INV-DEP-08 | The host journal holds only the record families of §3.20; never customer objects, catalogues, tenant records, billing ledgers or quorum state | [ARCH] (ADMIN §1.1 L36; PCFG §1 L15; COV §3 L79) |
| INV-DEP-09 | A mutation whose state or audit record cannot be durably persisted is rejected; read-only diagnosis remains | [ARCH] (ADMIN §1.1 L36; MVP §20 L1418) |
| INV-DEP-10 | The card never runs Cargo, rustc, a compiler, build hooks or install scripts; every executable is a prebuilt `aarch64-unknown-linux-gnu` artifact | [ARCH] (MVP §4 L310; PDE §3 L62; PDE §5 L105) |
| INV-DEP-11 | Production admission requires the expected publisher signature, admitted builder provenance, fresh revocation state and `development_only == false` | [ARCH] (DIST §4 L121; MKT §13 L661; ADMIN §9.5 L344) |
| INV-DEP-12 | Both modes enforce authenticated transfer, digest, layout, target/CPU/ABI/dependency, privilege, resource and quota checks | [ARCH] (ADMIN §1.3 L72; DIST §2.1 L53; PDE §3 L62) |
| INV-DEP-13 | Partial, corrupt, stale-mode or unauthorized artifacts are never executable; the whole-artifact digest is verified before staging completes | [ARCH] (DIST §4 L117, L123; ADMIN §5.2 L202) |
| INV-DEP-14 | `allow_unsigned` derives only from the persisted local mode; no request field, package flag, configuration key or console command can set it. (1.0, #1027) `allow_unsigned` comes only from the persisted mode at the current epoch | [ARCH] (ADMIN §9.5 L344; PCFG §3 L58) |
| INV-DEP-15 | Development mode changes only through the privileged card-local CLI; every remote surface is read-only for mode. (1.0, #1027) The caller's uid is checked from `SO_PEERCRED` at accept, before the body | [ARCH] (ADMIN §9.5 L332; PDE §3 L56; COV §3 L81) |
| INV-DEP-16 | Development entry is refused while production roles, credentials, key leases, customer data or unsafe DMA remain; nothing is erased or converted | [ARCH] (ADMIN §9.5 L336; PDE §3 L58; DIST §2.1 L51) |
| INV-DEP-17 | On entry, production admission and key release are denied and the transition and fresh epoch are persisted before unsigned code or debug capability is accepted | [ARCH] (ADMIN §9.5 L336) |
| INV-DEP-18 | Disable advances the epoch, revokes development sessions and grants, fences stale work and leaves the card production-ineligible until restoration, credential rotation and fresh independent admission | [ARCH] (ADMIN §9.5 L336, L344; MVP §3 L256; PDE §3 L68) |
| INV-DEP-19 | Node identity, consumed claims, console binding, revocation floors, mode, epoch and the operation journal survive restart, core upgrade, package removal, workspace reset and lost connections | [ARCH] (PDE §3 L58-L60; PDE §5 L119; ADMIN §1.1 L38) |
| INV-DEP-20 | Core artifacts are upgraded only through `/v1/system/upgrades` with `artifact_kind=core`, never through plugin installation routes | [ARCH] (ADMIN §1.1 L30; PDE §2 L27) |
| INV-DEP-21 | Upload, transfer or restart success is never reported as activation; completion requires the loaded digest to match | [ARCH] (DIST §2.2 L71; ADMIN §1.1 L38) |
| INV-DEP-22 | An artifact with `security_version` below the anti-rollback floor is refused | [ARCH] rollback/freeze protection for releases (MKT §13 L667), revocation floors kept across core upgrade (ADMIN §1.1 L38), KMS old-image rollback refused (MVP §18 L1321); the `security_version` floor applied to every artifact kind [PROPOSED] |
| INV-DEP-23 | `nv-stx-lb` and `nv-stx-storage` are separately supervised; no unit dependency stops or restarts one because of the other; neither assumes the other's work or DMA stopped | [ARCH] (MVP §3 L218; MVP §12 L938) |
| INV-DEP-24 | Process exit, timeout, kill or supervisor restart is never DMA completion; resources stay quarantined (`FencePending`) until completion or qualified fencing | [ARCH] (PDE §5 L119; ADMIN §9.5 L336; MKT §5 L188) |
| INV-DEP-25 | No process, volume, database, service instance, VF or device context is allocated per namespace; workers are lazy from shared capacity with bounded warm pools | [ARCH] (MVP §5 L361; MVP §6 L428-L430; MKT §16 L714) |
| INV-DEP-26 | Tenant workers never share a UID, process or address space with trusted services, and a worker is never reused across bindings without a fresh process | [ARCH] (DIST §1 L19; MVP §4 L312; MKT §16 L714) |
| INV-DEP-27 | A profile whose summed budgets (roles, workers, reserves, platform baseline) do not fit the card is rejected; nv-stx never consumes another service's reserve | [ARCH] (MVP §3 L234; NVI §4 L144; MVP §6 L391) |
| INV-DEP-28 | Pre-existing platform services stay running and inside the declared baseline; nv-stx never disables them to meet its footprint | [ARCH] (MVP §3 L214; NVI §2 NVI-06 L55) |
| INV-DEP-29 | No resident debug relay, debug daemon, second listener or public debugger port exists in any mode | [ARCH] (ADMIN §9.5 L340-L342; DIST §2.1 L61) |
| INV-DEP-30 | A missing optional capability never causes a restart loop or makes a node appear S3-ready | [ARCH] (ADMIN §1.1 L42) |
| INV-DEP-31 | Management readiness and data readiness are separate signals, kept per role | [ARCH] (MVP §3 L236; MVP §20 L1420) |
| INV-DEP-32 | The default unenrolled empty core produces zero unsolicited external traffic | [ARCH] (MVP §3 L200; ADMIN §1.2 L54) |
| INV-DEP-33 | Footprint targets are never met by weakening authentication, audit persistence, signature checks, crash safety or enrollment floors | [ARCH] (MVP §3 L206; ADMIN §1.2 L54; COV §3 L87) |
| INV-DEP-34 | nv-stx runs no clock servo and never sets the system clock | [ARCH] (NVI §2 NVI-08 L67; NVI §4 L142) |
| INV-DEP-35 | KMS state lives on independent DPU-local storage; the automatic unseal secret is never stored beside it | [ARCH] (MVP §10 L678) |
| INV-DEP-36 | No service account can modify executables, unit files or manifests it runs from | [PROPOSED] |
| INV-DEP-37 | The core-only package publishes a supervision profile; recovery tooling uses it and never guesses unit names | [ARCH] discover actual unit (ADMIN §9.5 L340); profile [PROPOSED] |
| INV-DEP-38 | Neither core installation nor any helper action flashes firmware/BFB, reconfigures the NIC or formats a device without an explicit provisioning policy | [ARCH] (MVP §3 L183; NVI §2 NVI-11 L85; MVP §5 L367; PDE §2 L27) |
| INV-DEP-39 | nv-stx services execute only on the DPU Arm domain, never on a host CPU, Vera host CPU or switch control CPU (`bluefield` profile; a `generic-host` node runs them on its own host CPU and never mixes profiles, §3.28, INV-DEP-58) | [ARCH] (MVP §3 L82; MVP §12 L826; MVP §19 L1388; MVP §24 L1775) |
| INV-DEP-40 | A deployment without key-using features has no `nv-stx-kms` unit or process, and raw-object I/O is unaffected by its absence | [ARCH] (MVP §10 L663; MKT §3 L86; MVP §18 L1342) |
| INV-DEP-41 | Unknown configuration keys and unknown required manifest fields are rejected | [ARCH] unknown required ⇒ reject (MKT §9 L493); config [PROPOSED] |
| INV-DEP-42 | Activation is atomic: after any crash the active generation is either the old or the new release, never a mix | [ARCH] (DIST §5 L138); mechanism [PROPOSED] |
| INV-DEP-43 | The empty core loads no NVIDIA integration provider and performs no autonomous network scan, vendor/Kubernetes/fleet polling or SDK initialization | [ARCH] (ADMIN §9.7 L368; NVI §3 L138) |
| INV-DEP-44 | Local node management and recovery stay available when any optional adapter or native provider crashes or is removed, without reporting the data service healthy when its hardware/network owner has failed | [ARCH] (ADMIN §1.1 L44; ADMIN §9.7 L368; NVI §3 L138) |
| INV-DEP-45 | `nv-stx-verifier` runs only on admitted BlueField cards and never decides admission for the card it runs on (`bluefield` profile; on `generic-host` a verifier runs only for development admission until D35.2, §3.28) | [ARCH] (MVP §3 L169, L260, L274; MVP §22 L1592, L1606) |
| INV-DEP-46 | Processes holding intermediate keys or unwrapped DEKs keep them only in locked, non-dumpable memory; production units of those roles produce no core dumps | [ARCH] non-dumpable key memory (MVP §10 L643); `LimitCORE=0` [PROPOSED] |
| INV-DEP-47 | A storage attachment that is not owned or accessed by the DPU without a host storage service (for example host-exported NVMe-oF) is never recorded as qualification evidence for DPU-owned storage; a `generic-host` attachment is generic-host evidence only (§3.28, INV-DEP-60, -61) | [ARCH] (MVP §1 L48; MVP §5 L355; MVP §24 L1777); label [PROPOSED] |
| INV-DEP-48 | A core or role that fails after an authorized activation is reported with explicit failure/recovery status; nothing reverts it automatically | [ARCH] (DIST §5 L140; CPD §6 L255) |
| INV-DEP-49 | No package installs cron jobs, systemd timers, shell access, administrator permissions or a per-plugin listener | [ARCH] (CPD §5 L238; MKT intro L9; PCFG §1 L13) |
| INV-DEP-50 | Retired (q78); never reused | retired (q78) |
| INV-DEP-51 | Every entrypoint built from first-party Rust is bound to exactly one SEAM-01 build record inside the artifact whose binary digest equals the entrypoint's bytes and whose source revision, tree, lockfile and toolchain equal the manifest `build` projection; production refuses a record from a dirty tree | [ARCH] the release binds source revision, dependencies, toolchain and build provenance (DIST §2 L31; PDE §5 L105); binding [PROPOSED] (§3.15, 0.4) |
| INV-DEP-52 | A key whose key ID starts with `fixture-` is never trusted outside a `fixture`-class trust policy: production and pre-release policies listing one are invalid, verification under them never admits one, no card accepts a `fixture` policy, and no dist artifact names one | [ARCH] the expected signer is checked, not mere validity (DIST §2 L37); prefix rule [PROPOSED] (MASTER_PLAN F83, §3.15, 0.4) |
| INV-DEP-53 | No byte of a `.nvx` that is neither covered by a digest nor ignored by `schemas/formats/artifact-container.v1.md` §1 may vary: each entry's padding up to its 512-byte boundary is zero, as is everything after the end-of-archive blocks, and a verifier refuses an artifact that breaks this (`DEP_ARTIFACT_LAYOUT_INVALID`, step 2), so two different files never verify under one digest through those bytes. The header fields §1 ignores are OD-DEP-31 | [ARCH] one immutable package format with a preserved identity (DIST §2 L27); rule [PROPOSED] (XO decision, 1 November 2026; 0.5) |
| INV-DEP-54 | No thermal value in a BOM (`BomLimits`), a preset or the configuration is an abort limit or a start condition: thermal run control pulls back only on a throttle signal (§3.23 Guards, §3.27), apart from D40's critical rule, whose thresholds are only the devices' own, read at run time (INV-DEP-68, since 0.45), and every run keeps its `card-guard` heartbeat timeout and the non-thermal aborts | Operator decision, 1 November 2026 (D25); operator decision, 5 November 2026 (D40); rule text [PROPOSED] (0.5, 0.45) |
| INV-DEP-55 | `nv-stx-storage` holds no capability (empty bounding and ambient sets). A plugin or preview worker's uid and gid are set only by systemd starting an in-range `nvstx-worker@<uid>.service` instance of the root-owned template (§3.4 slot map, §3.5). No nv-stx process calls `setuid`/`setgid` or writes a uid map for a worker, and the polkit rule grants storage nothing beyond start, stop and kill of those instances. (#1889; SEAM-16 OD-EXT-04 (a)) The same holds for nv-stx-lb's gate workers: their uid and gid are set only by systemd starting an in-range `nvstx-lbworker@<uid>.service`, nv-stx-lb holds only `CAP_NET_BIND_SERVICE` (no `CAP_SETUID`/`CAP_SETGID`, no `Delegate=`), and its polkit clause grants nothing beyond start, stop and kill of those instances | [PROPOSED] (0.6, D-9; OD-DEP-06 open) |
| INV-DEP-56 | No `.nvx` whose build record says `artifact_kind = "example"` is accepted: such a record is test tooling (SEAM-01 INV-WS-50), refused at step 4 with `DEP_ARTIFACT_DIGEST_MISMATCH` in both modes, and no SEAM-19 producer packs one. A record without the field, or with `"bin"`, binds as before | [PROPOSED] (0.7; SEAM-01 0.6 INV-WS-50) |
| INV-DEP-57 | Retired (q78); never reused | retired (q78) |
| INV-DEP-58 | A node runs exactly one deployment profile. An artifact installs only on a node of its own profile and target triple, and a mismatch is refused in both directions. A `generic-host` artifact never contains an `nv-stx-nvidia*` crate, CP-015, the NVIDIA shim or a DOCA dependency, on either architecture, CP-010..CP-012 appearing only without their DOCA engine feature (§3.28.2) | [ARCH] (MVP §24 L1775); mechanism [PROPOSED, D35 item 2] |
| INV-DEP-59 | The card guard profile keeps every BlueField source and abort (`devlink`, mlx5 `fw_fatal`, the boot-NVMe rules of D25 and D31-D34). The host guard is a separate profile and never relaxes the card profile (§3.28.3) | [PROPOSED, D35 item 2] |
| INV-DEP-60 | On EC2, no data pool or TiKV/PD state is placed on EBS or on a device not positively classified as instance store, and no generic-host result claims power-loss durability (§3.28.4) | [ARCH] (MVP §24 L1778); classification [PROPOSED] |
| INV-DEP-61 | Generic-host results are recorded only as generic-host evidence. They never satisfy or close a card, multi-card or BlueField row: re-targeting adds a generic-host row and keeps the card row (§3.28.5) | [ARCH] (MVP §24 L1777, L1779) |
| INV-DEP-62 | The `0x8041` payload is read and written only by `nv_stx_config::upgrade_record` (§3.18.1). It decodes only an `nvstx-dcbor-v1` map of `payload_version` 1 that meets every §3.18.1 rule. An unknown key, a broken rule or an unknown `payload_version` is a typed refusal, never a panic, a default or a skipped field. `encode` refuses every record that `decode` would refuse | [PROPOSED] (0.23; nv-stx rulings D2, D4) |
| INV-DEP-63 | An interrupted core upgrade is reconciled only by §3.18.2's table (`nv_stx_mgmt_api::upgrade::reconcile`). It reaches `completed` only when L equals `to_digest` and the core became ready within `health_gate_s`. It resolves nothing while the updater runs. It never reverts and never resumes a pre-boundary operation. Every result is a legal §3.15 transition path, and its DEP code and loaded digest meet §3.18.1's presence rules | [PROPOSED] (0.25; nv-stx ruling of 3 November 2026) |
| INV-DEP-64 | The `committing` gate is held by the agent process that moved the record into `committing`, and only by it. It is `ready` only when that process saw readiness within `health_gate_s` of its own monotonic start, and `pending` only before the deadline. With no start (a restart found `committing`), with a clock that ran backwards, or after the deadline, it is `expired`. It is never persisted and never restarted, so no crash loop completes an upgrade or holds it pending | [PROPOSED] (0.26; nv-stx's #492 review, choice (b)) |
| INV-DEP-65 | The updater step journal (§3.18.3) is written only by the root updater, and `installing` is durable before the package manager starts. Its `0x8042` records decode under INV-DEP-62's rules. The agent trusts the file only when it is root-owned, a regular file and not group- or other-writable. The fold ignores other upgrades and replays. It returns corrupt, meaning the outcome is unknown and never a completion, for a bad CRC before the end, a misplaced record type, an undecodable record, a changing `to_digest` or any step that does not move forward (only a replay may follow `failed`). (0.46 revision 3, nv-stx LOW-8) One appender at a time: every append takes the exclusive `flock` on `updater.journal` and holds it until the file is closed, and the updater's compaction holds the same lock from before its leftover step until after its directory `fsync` (§3.18.3 "Temporary file") | [PROPOSED] (0.27; nv-stx rulings U1-U5; the lock, 0.46) |
| INV-DEP-67 | Every nv-stx `.service`, `.socket` and `.slice` unit sets `IPAccounting=yes` (§3.5 rule "IP accounting"). A window's network reading is the end-minus-start delta of the counters within one invocation of the unit. A restart, an unloaded unit, accounting off, an empty `InvocationID`, a value that is not a decimal counter or a decreasing counter makes it `Unavailable`, never 0, and a zero-traffic claim stands only after a positive control raised the same counter (§3.23) | [PROPOSED] (0.35; WP-D0-04 task 11; XO rulings of 4 November 2026) |
| INV-DEP-68 | On a card, `card-guard` watches every sensor with the device's own critical threshold (hwmon `temp<n>_crit`, a zone's lowest `critical` trip, the NVMe Composite's CCTEMP) at least every 2 s (judged every control-loop pass, with every thermal sensor read and the `devlink` and `systemctl show` captures off the loop; a capture is stale 2 s after the start of its last good read, so its budget is about 1 s) and terminates the run at once as `NO DATA` (`Aborted` `thermal-abort`, workload group killed with no grace, trip recorded, re-entry marker written) when a reading reaches crit − `thermal_margin_c` or a crit alarm reads set; D32's critical-composite-time growth is the same end for re-entry. The margin and `thermal_required` (the sensor classes D40 must watch) are required card definition fields (missing, negative or not finite, or no classes, is refused, by the guard and by the runner's plan check); a watched sensor without a plausible threshold, an uncovered `covered-by` sensor, two sensors under one key, no sensor, no watched sensor with a threshold, a required class with no watched sensor with a threshold, a sensor of a required class with a plausible threshold of its own that is neither watched nor covered by a watched sensor (0.49), an `exclude` rule on any sensor with a plausible threshold of its own (0.49; also at `thermal-clear`), a reading at its cut, a pending marker, or a state directory that cannot be read or take a write refuses the start; the sensors are read off the control loop, and a watched sensor whose last value came from a read started more than 2 s ago (outstanding, never returning or late) or reading at or below 0 aborts (`source-stale`); a control-loop pass not completed in 5 s ends the run `guard-stalled` with the workload group killed, and the runner cuts a guarded stream at its outer limit; a crit lowered during the run moves the cut; a sensor no rule names is watched, and every exclusion is written in the definition with its reason; only `thermal-clear`, after every watched sensor stayed below its warning point for 600 s, lifts the marker; `temperatures` is a required card source. The host profile has no critical rule (§3.27, §3.28.3) | Operator decision, 5 November 2026 (D40); the XO's rulings on the fsp01 sensors, 5 November 2026; the operator's 2 °C margin ("Operator answers, terminal /blockers, 2026-11-05 18:33", q5); nv-stx's ruling (2) as SEAM-19 owner, 6 November 2026 (the per-match rule and the exclude restriction); rule text [PROPOSED] (0.45, 0.49) |
| INV-DEP-69 | (#1696; allocated by owner lane nv-stx, 9 November 2026) `0x8082` `ProviderDesiredState` bytes are built and read only through `nv_stx_config::provider_desired`: every refusal is typed, `encode` refuses what `decode` refuses, and its `fold` never lowers an instance's generation (a lower or reused-and-different generation is corruption, never folded around). Tested by CT-DEP-89 [PROPOSED] |

## 5 Versioning and compatibility

| Versioned item | Identifier | Evolution rule | Tag |
|---|---|---|---|
| Seam document and owning crates | `SEAM_VERSION` equal to this document's Version in `nv-stx-config`, `nv-stx-runtime`; `nv-stx-package` exposes `SEAM_VERSIONS` with the SEAM-16 and SEAM-19 document versions; `schemas/workspace/seam-catalogue.toml` and every SEAM-19 schema header carry the same value | Bumped with this document (§13); `cargo xtask check-seams` and `check-schemas` enforce it | [PROPOSED] (brief §4; SEAM-01 §3.8) |
| Artifact container | `nvx-layout` = `nvx 1` | A new major is rejected by older verifiers (`DEP_ARTIFACT_LAYOUT_INVALID`); minor changes only add optional manifest data, as non-critical `extensions` entries | [PROPOSED] |
| Artifact manifest | `schema = "nv-stx.artifact.v1"` | Unknown required fields or capabilities ⇒ reject; optional fields may be added, and because the core is `deny_unknown_fields` an optional addition first ships as a non-critical `extensions` entry, then becomes a field only in a new major; an unknown critical entry ⇒ reject | [ARCH] (MKT §9 L493); mechanism [PROPOSED] (0.4) |
| Signature payload types | `application/vnd.nv-stx.release-statement.v1+json`, in-toto statement | New algorithms are added to `SigAlg` and admitted per trust-policy generation; actual algorithms recorded | [PROPOSED] (recording mirrors MVP §3 L280, which concerns hardware-evidence algorithms) |
| Trust policy | `generation: u64` | Monotonic; changed only by the separately authorized trust route | [ARCH] (DIST §4 L121) |
| Host journal | `JournalHeader.format = 1`, and since 0.46 format 2 with `kind` (§3.20: readers accept format 1 until a release after the first format-2 writer drops it, under §3.20's two-half drop rule, predecessor rotation and fail closed; a format they do not know is refused); per-record `payload_version`; record-type registry of §3.20 (append-only) | Unknown non-critical record types skipped; unknown critical types ⇒ `ReadOnly`; a core upgrade that changes a critical payload writes the new version only after commit, and keeps a reader for the previous version for one release. Payload owners (SEAM-13/14/17/18/23/26) version their payloads; only this seam changes framing, batch flags, encoding or codes. DEP's own `0x8041` is at `payload_version` 1 (§3.18.1): a new field or check means version 2, and the v1 decoder refuses any other version with a typed error (golden `refuse-version` vectors, CT-DEP-76) | [PROPOSED] |
| Bootstrap and effective config | `nv-stx.node-bootstrap.v1`, `nv-stx.effective-config.v1`, per-role release schema | Unknown keys rejected; new keys need defaults; renames are add-new + deprecate-old over one release | [PROPOSED] |
| Resource presets | `name@revision` | A revision is immutable; changing a value creates a new revision with new evidence | [PROPOSED] |
| Supervisor channel | Socket path, direction, peer check and packetization (one protobuf message per packet, no `nvrpc/1`) here; message set and SCC versions (`Hello.protocol`) per SEAM-17 §3.21.1 (`service-control.proto`) | No common SCC version ⇒ the agent refuses to manage that role (`DEP_SUPERVISOR_INCOMPATIBLE`) and reports it; a path or direction change is a rename (row below) | [PROPOSED] |
| Unit names, paths, users | This document | Never renamed in place; a rename is a new name plus a migration step in a core upgrade | [PROPOSED] |
| Core generation | `core_generation: u64` in the journal | +1 per committed core upgrade; expected value checked by `/v1/system/upgrades` | [ARCH] expected core/mode generation (ADMIN §1.1 L30) |
| Platform BOM | `nv-stx.platform-bom.v1`, `bom_digest` (§3.27) | Any change to card, firmware, BSP/DOCA, kernel, OS, systemd/cgroup or pinned third-party release is a new BOM digest; presets and qualification evidence bind to one digest and rerun qualification when it changes | [ARCH] rerun on matrix change (MVP §19 L1408); record [PROPOSED] |
| Development epoch | `DevelopmentEpoch` (SEAM-02 §3.8 `Generation`, `NonZeroU64`) | First value 1 (never entered); +1 at every enable and disable; never decreases; never reset by workspace reset or reinstall without purge | Advanced at enable and at disable [ARCH] (ADMIN §9.5 L336; DIST §2.1 L51, L65); survives restarts, upgrades, package removal and workspace reset [ARCH] (PDE §3 L60); type and first value per SEAM-02 §3.8; purge behaviour [PROPOSED] |

No historical compatibility machinery: the framework keeps no old plugin versions, scans no historical data and
performs no automatic migration or rollback of plugins or providers [ARCH] (MVP §20 L1448; MKT §9 L418;
CPD §1 L57). Formats of customer data are versioned by their owning seams (SEAM-04, SEAM-03), not here.

## 6 Failure semantics

Proposed codes for SEAM-20 (final names, HTTP/problem mapping and retry classes are SEAM-20's). SEAM-20 §3.6 seeds
the kinds of the §3.15 verification codes of steps 1-6 and 9-14; step 8's extension-artifact failures use SEAM-16's
`EXT_PACKAGE_REJECTED` (`validation_failed`). Management
responses keep the ADMIN-level classes: `feature_not_installed`, `provider_unavailable`,
`dependency_unavailable` [ARCH] (ADMIN §1.1 L42). An absent configured management address is reported with
SEAM-12's `NET_BIND_ADDRESS_ABSENT` (§3.12 step 6), a host-journal batch refused before its first write with SEAM-17's
`MGT_LOCAL_PERSIST_FAILED` (one code, as `TEL_AUDIT_RESERVE_FULL` is the one audit-reserve code), and (0.28) a failed
`write()` or `fdatasync()` of a batch with SEAM-20 `ERR_OUTCOME_UNKNOWN` and a `ReconcileRef::Operation` (§3.20), not
DEP codes. Fragment: `schemas/errors/dep.v1.toml`
(SEAM-20 §3.4).

| Proposed code | Raised when | Retry class (SEAM-20) | Behaviour |
|---|---|---|---|
| `DEP_CONFIG_INVALID` | Bootstrap or effective config fails schema validation | not retryable | Service exits 78; no restart loop; explicit status [ARCH] (ADMIN §1.2 L50) |
| `DEP_CONFIG_UNKNOWN_KEY` | Unknown key in any layer | not retryable | Reject the layer; previous generation stays effective |
| `DEP_PLATFORM_UNSUPPORTED` | OS/BSP/kernel/SKU/systemd/cgroup not in the qualified BOM | not retryable | Exit 69; card workloads untouched [ARCH] (ADMIN §1.2 L50) |
| `DEP_PRESET_UNFIT` | Fit check fails (§3.8) | not retryable without a profile change | Reject profile/role assignment [ARCH] (NVI §4 L144) |
| `DEP_BUDGET_UNAVAILABLE` | Active-operation budget exhausted | retry later | Defer or reject before exhaustion [ARCH] (MVP §3 L204) |
| `DEP_STAGING_BUDGET_EXHAUSTED` | Upload would exceed staging budget | retry after cleanup | Reservation refused [ARCH] (ADMIN §5.2 L202) |
| `DEP_UPLOAD_UNBOUND`, `DEP_ARTIFACT_LAYOUT_INVALID`, `DEP_MANIFEST_UNKNOWN_REQUIRED`, `DEP_ARTIFACT_DIGEST_MISMATCH`, `DEP_SOURCE_ARTIFACT_REJECTED` | §3.15 steps 1-4, 9 | not retryable (re-upload a different artifact) | Staging discarded; partial package never executable [ARCH] (ADMIN §5.2 L202) |
| `DEP_TARGET_MISMATCH`, `DEP_ABI_INCOMPATIBLE` | §3.15 steps 5-6 | `after_change`: a compatible release must be supplied (kind `runtime_abi_incompatible`, SEAM-20 §3.6) | Explicit failure; never an on-card rebuild [ARCH] (MKT §5 L182; DIST §2 L39) |
| `DEP_DEPENDENCY_MISSING` | §3.15 step 7: a declared dependency is neither admitted on the card nor supplied, at its exact digest | `after_change`: install or admit the dependency at that digest, then retry the same artifact (XO decision, 1 November 2026; registered in `schemas/errors/dep.v1.toml`) [PROPOSED] | Explicit failure; never an on-card rebuild or a substitute version [ARCH] (MKT §5 L182; DIST §2 L39) |
| `DEP_PRIVILEGE_EXCEEDED` | §3.15 step 8, only for an artifact without an `extension` object (for `plugin`/`provider` artifacts step 8 raises SEAM-16's `EXT_PACKAGE_REJECTED`); also §3.15 step 7's vendor-pins rule for a core-kind `generic-host` artifact (§3.28.2, reported at step 7), and the helper's activation re-check of a native-dependency bound to one (#2044) | not retryable | Explicit failure; never an on-card rebuild [ARCH] (MKT §5 L182; DIST §2 L39) |
| `DEP_SIGNATURE_REQUIRED`, `DEP_SIGNER_NOT_TRUSTED`, `DEP_PROVENANCE_INVALID`, `DEP_ARTIFACT_REVOKED`, `DEP_DEV_ONLY_ARTIFACT` | Production policy failures | not retryable | Reject [ARCH] (ADMIN §9.5 L344) |
| `DEP_REVOCATION_STALE` | Trust freshness older than `freshness_max_age_s` | retry after trust refresh | Reject new admissions; running workloads follow their lease rules [ARCH] (MVP §3 L278) |
| `DEP_ROLLBACK_REFUSED` | `security_version` below floor | not retryable | Reject [ARCH] (MKT §13 L667; ADMIN §1.1 L38) |
| `DEP_MODE_EPOCH_STALE` | Work, upload, grant or preview bound to an older epoch. (1.0, #1027) DEP ordinal 27 (`0x1300001b`), kind `fenced`, retry no; it is raised when a development verification outcome is journalled after its epoch is no longer current | not retryable in that epoch | Fence and reject [ARCH] (DIST §2.1 L55; PCFG §7 L201) |
| `DEP_MODE_TRANSITION_REFUSED` | Enable/disable preconditions fail | retry after operator remediation | No state change; nothing erased [ARCH] (ADMIN §9.5 L336) |
| `DEP_REMOTE_MODE_CHANGE_REFUSED` | Any non-local attempt to change mode | not retryable | Audit and reject [ARCH] (ADMIN §9.5 L332) |
| `DEP_JOURNAL_UNAVAILABLE` | Retired before first use (31 Oct 2026): the cause is reported with `MGT_LOCAL_PERSIST_FAILED` (row below) | – | – |
| `DEP_STATE_BUDGET_EXHAUSTED` | Retired before first use (31 Oct 2026): the cause is reported with `MGT_LOCAL_PERSIST_FAILED` (row below) | – | – |
| `MGT_LOCAL_PERSIST_FAILED` (SEAM-17 code, listed for completeness) | Before the batch's first write: journal `ReadOnly`, the state budget (outside the audit share) reached, or the journal not openable. (0.28) A failed `write()` or `fdatasync()` is SEAM-20 `ERR_OUTCOME_UNKNOWN` (effect `unknown`, `ReconcileRef::Operation`), never this code (§3.20) | `after_change` (SEAM-20) | Mutation rejected, nothing acknowledged; reads, diagnostics and recovery stay available (§3.20) [ARCH] (ADMIN §1.1 L36; MVP §16 L1195; MVP §3 L206) |
| `TEL_AUDIT_RESERVE_FULL` (SEAM-18 code, listed for completeness) | Journal audit share at the SEAM-18 §3.9 `mutation-floor` or `recovery-floor` tier | `after_change` (SEAM-20) | Audited mutations rejected before any side effect; reads and recovery stay available (§3.20) [ARCH] (MVP §16 L1195; MVP §3 L206) |
| `DEP_UNSAFE_BOUNDARY_PASSED` | Cancel after the core upgrade's unsafe boundary | not retryable | Continue to completion or explicit failure [ARCH] (ADMIN §1.1 L38) |
| `DEP_ACTIVATION_UNCERTAIN` | Restart/timeout leaves activation state unknown | retry only after reconciliation | Reconcile by operation ID and loaded digest; never repeat blindly [ARCH] (PDE §5 L115) |
| `DEP_UPGRADE_INTERRUPTED` | (0.25) The agent restarted while a core upgrade was `planned`, `started` or `draining` (§3.18.2 R1): nothing was installed | not retryable; the operator re-plans | The operation goes `failed_before_boundary`, never resumed silently [PROPOSED] (nv-stx ruling, 3 Nov 2026) |
| `DEP_LOADED_DIGEST_MISMATCH` | (0.25) After the boundary, the running core's loaded digest is known and is not `to_digest` (§3.18.2 R4, R6) | not retryable; operator remediation | `failed_after_boundary` with the loaded digest recorded; never an automatic revert (OD-DEP-03) [PROPOSED] (nv-stx ruling, 3 Nov 2026). As built since #3905 (q134): the record is not settled, and the agent then self-settles it under §3.18.2 R8, which may reinstall `from_digest` |
| `DEP_INSTALL_INCOMPLETE` | (0.25) As `DEP_LOADED_DIGEST_MISMATCH`, but the updater's step journal never reached "installed" (§3.18.2 R4) | not retryable; operator remediation | `failed_after_boundary` with the loaded digest recorded; never an automatic revert (OD-DEP-03) [PROPOSED] (nv-stx ruling, 3 Nov 2026). As built since #3905 (q134): the record is not settled, and the agent then self-settles it under §3.18.2 R8, which may reinstall `from_digest` |
| `DEP_SERVICE_START_FAILED`, `DEP_START_LIMIT` | Role exits during start or hits the start limit | operator/desired-state retry | Role `Failed` with reason; other roles untouched |
| `DEP_NOT_READY` | A role's data readiness is false (§3.11 `DataReady` not `Ready`; includes a healthy empty host asked for data function) | `not_ready` / `reselect` (SEAM-20) | Not routed to; management readiness unaffected [ARCH] (MVP §12 L858; ADMIN §1.1 L42) |
| `DEP_DRAINING` | A role is draining (§3.13; `ProcessState::Draining`) | `not_ready` / `reselect` (SEAM-20) | Not selected for new work; admitted work completes within the drain bound [ARCH] (MVP §12 L860) |
| `DEP_DRAIN_TIMEOUT` | Drain deadline passed with in-flight work | retry drain or accept fencing | Report remaining work; never claim drained [ARCH] (MVP §12 L860) |
| `DEP_DMA_CLEANUP_INCOMPLETE` | Stop/restart with unresolved device resources | retry after device cleanup | `FencePending`; production readiness closed [ARCH] (ADMIN §9.5 L336) |
| `DEP_HELPER_REFUSED` | Helper request failed validation or ownership checks | not retryable | Audit; agent reports internal fault |
| `DEP_SUPERVISOR_INCOMPATIBLE` | Supervisor protocol major mismatch | not retryable | Role left running but unmanaged; explicit status |
| `DEP_APPLY_REQUIRES_RECREATE` | A `creation_only` setting changed on an existing instance | not retryable | Change refused; previous generation stays effective [ARCH] (PCFG §2 L38) |
| `DEP_GENERATION_CONFLICT` | `ActivateGeneration` or a local configuration commit names a stale expected generation | retry after re-reading state | Refused; nothing changed [ARCH] (ADMIN §1.1 L34) |
| `DEP_ROLL_QUORUM_UNSAFE` | (1.0, DEP ordinal 29, OQ-D0-17 (B) slice 1) The §3.19 step (2) gate of a `third-party-runtime` plan: restarting this node's PD member or TiKV store would leave PD or TiKV without a quorum, or the quorum could not be read (`Unknown` counts as unsafe) | `insufficient_capacity` / `after_change` (SEAM-20); 409 | Plan refused before any write; effect `none`: nothing journalled, drained or restarted. Add or heal members, then plan again; a 1 PD + 1 TiKV node always refuses (§3.19) [PROPOSED]. (OQ-D0-17 (B) slice 3) Also the `failed` code of a started roll whose gate refuses before the drain or a restart (lease not held, another roll's evidence, `Unsafe`, `Unknown`): the resume has run and the member was not restarted. Also a started roll that finds no broker, no readable addresses or no single local member, before any roll call (§3.19) |

Crash recovery summary [PROPOSED]: the agent reconciles from the journal at start (§3.12 step 10); the helper
and updater are idempotent by `request_id`; activation links are atomic (§3.17); the core updater keeps its own
step journal under `/var/lib/nv-stx/core-updater/` (§3.18.3, 0.27) and either completes or reports `ActivationUncertain` /
`FailedAfterBoundary` for explicit recovery; it never reverts on its own (INV-DEP-48, OD-DEP-03); a role killed
during stop restarts into `FencePending`. As built since #3905 (q134), the agent, not the updater, settles those two
states itself at start, reinstalling `from_digest` through the updater when R8 asks for it (§3.18.2 "As built").

## 7 Security and isolation

- [ARCH] Tenant code never runs in the management host, `nv-stx-lb`, `nv-stx-storage` or `nv-stx-kms` address
  spaces; arbitrary tenant `dlopen` is forbidden (MVP §4 L302; MVP §20 L1448; MKT §5 L173, L184).
- [ARCH] Ordinary workers have process/user isolation, least-privilege credentials, restricted filesystem
  visibility, syscall filtering, default-deny egress and CPU/memory/process/fd/output/time limits; Rust and
  signatures do not replace these (MKT §5 L186-L188; CPD intro L31). [PROPOSED] DEP supplies the UID range,
  cgroup leaf and resource limits; SEAM-16 supplies the sandbox policy.
- [ARCH] Workers receive no raw XFS paths, TiKV sessions, root keys, unrestricted devices, container sockets,
  arbitrary shell, metadata-service access or unfiltered egress (MKT §14 L675).
- [ARCH] A public code cache never contains customer state; private artifacts stay scoped (MVP §6 L490;
  DIST §4 L119).
- [ARCH] Development mode never coexists with production credentials, customer data or key leases; full
  debugging may expose software-held keys, so re-entry rotates them (MVP §3 L252; ADMIN §9.5 L344).
- [ARCH] Development transport remains authenticated and isolated from production; TLS, endpoint identity,
  authorization, digests, target/ABI and resource limits stay enforced in development (MVP §3 L250;
  MVP §20 L1536).
- [ARCH] The console's deployment credential is neither a publisher signing key nor a grant to read tenant
  objects (DIST §4 L121); the card verifies independently of the console's precheck (MVP §15 L1033).
- [ARCH] Node recovery may restore artifacts but cannot approve a new global issuer, bypass cluster admission
  or turn local state into tenant/cluster authority (MKT §9 L436; CPD §1 L49; MKT §16 L712).
- [ARCH] Agent-reported executable hashes are never presented as hardware measurements (MVP §3 L262).
- [PROPOSED] Code and units are root-owned and read-only to service accounts (INV-DEP-36); the helper accepts
  only typed requests from `nvstx-agent`-owned files; the agent has an empty capability bounding set.
- [PROPOSED] The root-only `admin.sock` is the single entry point for mode changes and is never forwarded by
  the console channel or the management listener.
- [ARCH] Strict retention hardening closes OS-level escape paths (shell, clock, format, key destruction) through
  the hardening record of §3.25 (MVP §7 L554); the attestation mechanism is [PROPOSED] (SEAM-06 OD-LK-17).
- [ARCH] Process, UID and cgroup separation protect tenants from tenant workers only; a compromised trusted
  multi-namespace service (lb, storage, KMS, agent) is a baseline TCB failure, not a sandbox guarantee, and any
  isolation failure rejects the affected pooled profile rather than introducing per-namespace infrastructure
  (MVP §18 L1299; MKT §3 L84).
- [ARCH] Performance tuning of units, presets or pinning never bypasses the isolation, admission, key, lock or
  provider tests (MVP §18 L1364).

## 8 Performance and resource budgets

| Item | Value | Tag |
|---|---|---|
| Core installed size, memory, state, idle CPU, wakeups, writes, network, startup, workload impact | §3.23 table | [ARCH] targets (MVP §3 L195-L202), unmeasured |
| Active management/install profiles | Published in M0: CPU, memory, concurrency, write/network bytes, peak duration | [ARCH] (MVP §3 L204) |
| Package verification memory | ≤ 4 MiB of streaming buffers per verification; no whole-artifact buffering | [ARCH] streaming (MVP §3 L204); number [PROPOSED] |
| Concurrent expensive core operations | 1 by default (install, upgrade, schema materialization), others queued at low priority | [ARCH] serialize expensive work (MVP §3 L204); default [PROPOSED] |
| Upload chunk and staging | Chunk default 8 MiB, bounds per SEAM-17 §3.27 (`max_chunk_bytes`); artifact ≤ 2 GiB (§3.14); staging budget separate from the 16 MiB state budget (default 2 GiB on dev cards) | [ARCH] separate staging budget (DIST §4 L119); numbers [PROPOSED] |
| Management work isolation | Separate bounded management queues; quorum, audit, repair and recovery progress keep reserved resources under foreground S3 load | [ARCH] (ADMIN §8 L256; MVP §18 L1237) |
| Worker launch | Lazy; warm pool bounded per preset; launch latency measured in M0 (target to be set from evidence) | [ARCH] lazy, bounded warm (MKT §16 L714) |
| Whole-stack fit | Measured for both development targets (one BF3 SKU, one BF4 SKU) including OS, adapters, providers, buffers, audit reserve, 1 Hz/30 Hz, workers, instrumentation, job queues and representative enabled packages | [ARCH] (MVP §3 L230; MVP §21 L1570) |
| Empty/metadata-hook overhead | Measured in M0 | [ARCH] (MVP §21 L1570) |
| Development debugging | Separately disclosed envelope (`nvstx-dev.slice`); never production overhead evidence | [ARCH] (PDE §8 L171) |
| Namespace density | Published per DPU SKU alongside throughput | [ARCH] (MVP §18 L1364) |

## 9 Stage applicability

Stages per MVP §21 (L1556-L1584) and PDE §7 (L139-L153). DEV-0..DEV-4 are internal M0/M1 dependency
milestones, not replacements for the public M0-M3 gates, and real BF3/BF4 hardware is required from DEV-0
[ARCH] (PDE §7 L141; MVP §21 L1556). "fsp01" is the single BF3 B3220 development card: Ubuntu 24.04.4,
kernel 6.8.0-1030-bluefield, DOCA 3.5.0098, BSP 4.16.0, glibc 2.39, 4 KiB pages (operator decision, 1 November 2026
(D26)), 16 × A78AE, 32 GB, memlock ≈ 4 GB, no hugepages, UEFI Secure Boot enabled, uplinks
cabled port-to-port (no switch), data disk host-exported over NVMe-oF, an unused 38.8 GB eMMC, no time sync,
no gdb/lldb installed, runs
pulling back only on a throttle signal under a `card-guard` heartbeat timeout (D25) and ending at once within 2 °C of a
device's own critical threshold (D40, INV-DEP-68). What fsp01 cannot prove, at any stage: DPU-owned data storage (MVP §1 L48),
remote RDMA (PDE §8 L169), independent failure domains or quorum survival (MVP §3 L223; PDE §2 L41), anything
about BF4, and a production KMS or verifier boundary that needs other cards.

| Stage | Frozen | Built | Qualified / evidence | On fsp01 (single BF3) | Needs more hardware |
|---|---|---|---|---|---|
| **M0** (stop/go) | [ARCH] native Rust artifact/signature/ABI contract (MVP §21 L1566; DIST §6 L153): `.nvx` v1, manifest v1, DSSE envelopes, signing-step contract, trust policy, verification steps and status fields; process catalogue, units, users, slices, paths; config layering and bootstrap schema; host journal v1 (framing, batch flags, encoding, record registry); supervisor socket path, direction, peer check and packetization (message set frozen by SEAM-17); mode state machine and `DevelopmentEpoch`; `artifact_kind` set; BOM record v1; footprint measurement protocol (MVP §3 L191); OD-DEP-01..29 decided or pointed to their owning decisions | `nv-stx-config`, `nv-stx-package` verifier with golden fixtures; `xtask dist` producing `.nvx` + `.deb`; agent prototype with journal and readiness; core-bootstrap procedure | [ARCH] core-bootstrap procedure, **measured on-card resource presets** and BOM including debugger (MVP §21 L1566); whole-stack CPU/RAM/pinned-buffer/accelerator budgets for **both** development targets, local transport ownership, whole-stack plugin resource fit and measured empty/metadata-hook overhead (MVP §21 L1570); DPU-accessible development storage and full ARM64 dependency/resource fit with no non-BlueField fallback (PDE §8 L157); active profiles published (MVP §3 L204). Stop/go: failure to fit the database, data path, required providers and representative packages on the BlueField, to access local disks without host services, or to obtain a supported cuObject/DOCA package forces an architecture revision, never external compute or an unqualified substitute (MVP §21 L1582) | Yes for the BF3 management foundation: dormant/enabled-empty measurements, startup, 30-min idle, journal crash tests, BF3 `dev-combined` preset measurement and BOM (`card-guard` heartbeat, throttle-signal pull-back, D40's critical rule; the 24 h drift run is in scope on fsp01, D25, and may end `inconclusive`). **Not** on fsp01: the DPU-owned shared XFS pool deliverable and the "local disks without host services" stop/go check (the data disk is host-exported and holds the development pool and TiKV/PD state; no eMMC pool is planned, OD-DEP-20, closed with OD-PF-20, D5, D7, D24; only BF4 must own its data drives directly, so the BF3 half of this check is not an M0 stop/go requirement, operator decision, 31 October 2026 (D7)), remote RDMA, dedicated KMS trust-boundary/recovery feasibility, BF4 anything | A BF4 SKU for the second development target and the BF4 presets [ARCH] (MVP §3 L230; MVP §21 L1570); a BF4 with a DPU-owned data device (for BF3, DPU-accessible development storage is enough, D7); a second card and fabric for remote RDMA; dedicated KMS cards |
| **DEV-0** | – | On a dedicated card: bootstrap the verified core; dormant and enabled-empty TLS management; PDK registration over the actual channel; local development enable only after production drain/separation, preserving identity/revocation floors; an unsigned valid plugin transferred through the package API and **rejected outside the mode**; then real CP-014/019/021/013/018/023 slices installed through the production framework; instrumentation from the empty host [ARCH] (PDE §7 L145; MVP §21 L1560) | Full-stack resource fit measured [ARCH] (PDE §7 L145); restart recovery of role processes and journal | Yes for the core, channel, mode and package steps. The storage slices and TiKV/PD run on the 1 TB NVMe (OD-DEP-20, closed with OD-PF-20, D5, D7, D24: host-exported NVMe-oF labelled `qualification_eligible = false`; no eMMC pool, and the boot SSD holds no development data apart from the development KMS state, operator decisions, 31 October 2026 (D24) and 1 November 2026 (D28 (a))); their evidence is development storage evidence only | A DPU-owned data device for any MVP §1 L48 claim (M0-M3 release-gate evidence on operator-provided hardware; it never gates DEV-0, D24) |
| **DEV-1** | – | Off-card builds, unsigned iterative core/provider/plugin deployment after local enablement, core updates through `/v1/system/upgrades`, console/CLI/MCP sessions, traces, plugin/provider source debugging, core trace/dump/SSH restart recovery using the supervision profile, bounded faults [ARCH] (PDE §7 L146; MVP §21 L1561) | No custom debug relay, alternate installer/listener or workstation product runtime demonstrated [ARCH] (PDE §7 L146); core restart reconciliation; mode persistence across restart/reset | Yes, single-card scenarios only | – |
| **DEV-2** | – | CP-007/CP-008 workers as `nvstx-worker@<uid>` units in `nvstx-data-workers.slice` with per-worker limits (D-9); an agent builds, deploys, configures, runs, diagnoses, edits and reruns through published tooling without manual signing or direct database edits [ARCH] (PDE §7 L147; MVP §21 L1562) | Worker crash containment, limit enforcement, management responsiveness under worker abuse | Yes, with the DEV-0 storage caveat | – |
| **DEV-3** | – | Remaining providers as `nv-stx-provider@` units or static providers; KMS development process (`dev-combined-kms`); contract changes rerun real consumers and isolation checks [ARCH] (PDE §7 L148) | Presets updated with real enabled packages (an empty plugin host is insufficient evidence [ARCH] MVP §3 L230); capabilities fsp01 lacks are reported unavailable, never passed [ARCH] (PDE §7 L148; CPD §5 L200) | Yes (development KMS only; no production KMS boundary) | Dedicated KMS cards for the production KMS profile |
| **DEV-4** | – | Production restoration path: restore verified production state, disable debug access, rotate potentially exposed credentials, re-admit identities/roles [ARCH] (PDE §7 L149; MVP §3 L256) | Signed admission, durability, isolation, coexistence, performance and scale qualification on independent nodes with production trust and non-debug optimized builds [ARCH] (PDE §7 L149; PDE §8 L169) | Partial: disable/`ProductionIneligible` mechanics and production-policy rejection of development artifacts. Full re-entry needs a fresh admission from an `nv-stx-verifier` on another admitted card, so it cannot complete on fsp01 alone | Independent nodes, BF4, fabric, KMS cards, verifier pool |
| **M1** | Core-only package and footprint evidence required [ARCH] (MVP §3 L191); headless console distribution [ARCH] (MVP §21 L1566) | Independently managed `nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`; dedicated KMS production topology; combined BF3/BF4 single-node development; 3-4-node BF4 replicated storage with separate/combined roles [ARCH] (MVP §21 L1571) | Separate-role and combined operation/restart tests; crash recovery; fresh/stale/revoked device-admission and service-authorization tests; **no host storage process** (MVP §21 L1571); zero-plugin boot (MVP §18 L1354); development loop acceptance (ADMIN §9.5 L346); combined BF3 **and** BF4 development with the real metadata stack is mandatory [ARCH] (MVP §21 L1580); the same first-party artifacts also pass production signing/admission as a separate release test [ARCH] (DIST §6 L153) | Zero-plugin, mode, upgrade, recovery and footprint tests; combined BF3 development functions. The combined BF3 qualification is **not** complete on fsp01 while its only data disk is host-exported (the "no host storage process" evidence fails); it needs a DPU-owned data device | A BF3 with DPU-owned storage; BF4 card(s) for the combined BF4 profile; 3-4 BF4 nodes; three KMS cards; verifier members; multi-card rolling upgrade |
| **M2** | Strict retention hardening attestation [PROPOSED] (SEAM-06 OD-LK-17) | Hardened OS paths per §3.25; `pqc-authenticated-kms` deployment on dedicated DPUs [ARCH] (MVP §21 L1572) | Dedicated KMS boundary/recovery evidence [ARCH] (MVP §21 L1572) | Hardening checklist mechanics only (Secure Boot state observed) | Dedicated KMS cards, HSM if advertised |
| **M3** | Supported compatibility manifest and runbooks [ARCH] (MVP §21 L1573) | Rolling upgrades at 8-64 nodes across the 1, 3, 4, 8, 16, 32, 64-node qualification sizes (MVP §18 L1249); signed offline updates; operator-supplied plugin restore; embedded-BF4 profile when selected | Combined-role DPU-loss tests; footprint and coexistence published with confidence bounds per SKU; BF3 development results reported separately [ARCH] (MVP §21 L1573; MVP §18 L1358) | No | 8-64 BF4 nodes, racks, Rubin clients |

**Generic-host rows (D35)** [ARCH] (MVP §24 L1777, L1779, L1780). The rows above are the `bluefield` profile and do
not change. The `generic-host` profile adds its own rows; it never replaces one:
- **Prerequisite.** CT-DEP-71..74 are the D35 item 2 prerequisites of any generic-host deployment.
- **DEV-0..DEV-4 deliverables.** Once those exist, the deliverables above may also be run on generic hosts as
  generic-host evidence, subject to two rules:
  - no data-at-rest exit row is graded there before the software CP-011 provider;
  - every card row stays a deferred card re-run owed before the BlueField release gate (§3.28.5).

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-DEP-01 | After package install (dormant): no nv-stx process, listener, timer, path unit or outbound packet over 30 min | real-card |
| CT-DEP-02 | Enabled-empty: exactly one resident nv-stx process; listeners only on configured addresses and local sockets; helper absent when idle | real-card |
| CT-DEP-03 | Enable leaves hugepages, locked memory, RDMA resources, DOCA contexts, mounts, routes, NIC/eSwitch/OVS configuration and firewall unchanged (before/after diff) | real-card |
| CT-DEP-04 | Zero-plugin boot with no TiKV, data disk, KMS, RDMA, marketplace or console: management ready, data `Unconfigured`, zero installations, no dummy providers | real-card |
| CT-DEP-05 | Startup ≤ 3 s target measured for first activation and restart (reported, not asserted as achieved) | real-card |
| CT-DEP-06 | 30-minute idle CPU, RSS/PSS, cgroup charge, wakeups; 24-hour write and state drift; unavailable counters reported as unavailable | real-card |
| CT-DEP-07 | Paired absent/dormant/enabled-empty workload regression with confidence intervals; "inconclusive" when 1 % is unresolvable | real-card (BF3), real-card (BF4) |
| CT-DEP-08 | Host journal golden fixtures: framing, both CRCs, torn tail truncation, mid-file corruption ⇒ read-only, unknown critical/non-critical types; batch flags: a batch without `batch_end` at the tail discarded whole, nested `batch_start` ⇒ read-only; record `0x0100` round-trips the exact SEAM-18 event bytes; every §3.20 registry code decodes with its owner's payload fixture; (0.41) bit1 on exactly the `0x0100` frames: a `0x0100` frame without it, or a frame of another type with it, makes the journal read-only at that frame, mid-file and inside an unfinished tail batch (never truncated), and the flag-consistent twin stays writable, or is truncated as a torn tail as before (`nv-stx-journal` `recover::tests::ct_dep_08_audit_flag_must_match_the_type`; the agent store's `ct_dep_08_a_flag_mismatch_on_disk_opens_read_only`) | golden-fixture |
| CT-DEP-09 | `kill -9` of the agent at every journal step of install, config commit and mode transition; restart recovers; no undurable install acknowledged | unit + real-card |
| CT-DEP-10 | Injected `ENOSPC`/`EIO` on journal and audit: mutations rejected, reads and diagnostics available; audit reserve behaviour. (0.44) The compaction half (§3.20 **Compaction (0.44)**; the `audit-` half owed since 0.41), unit tests in `services/nv-stx-agent/src/journal/compaction_tests.rs` (module `journal::store::compaction_tests`): `ct_dep_10_compaction_moves_audit_and_keeps_every_seq`, `ct_dep_10_compaction_is_reserve_relief`, `ct_dep_10_a_share_full_of_never_fold_frames`, `ct_dep_10_transient_ceiling`, `ct_dep_10_a_refused_compaction_fails_closed_and_reopens_identically`, `ct_dep_10_compaction_order_and_recovery`, `ct_dep_10_snapshot_coverage`, `ct_dep_10_every_crash_point_reopens_safely`, `ct_dep_10_any_subset_of_the_unlink_window_reopens`, `ct_dep_10_a_torn_frame_1_after_a_roll`, `ct_dep_10_no_log_beside_a_snapshot_or_audit_is_read_only`, `ct_dep_10_forged_states_are_read_only`, `ct_dep_10_frames_above_an_unmarked_snapshot_roll_back`, `ct_dep_10_phase_b_truncates_before_the_action`, `ct_dep_10_compaction_never_drops_audit`, `ct_dep_10_audit_half_open_failures`, `ct_dep_10_the_agent_layout_is_journal_and_audit_under_the_state_root`, `ct_dep_10_the_0_43_model_agrees_with_the_real_0_43_open` and `ct_dep_10_real_0_43_downgrade_appends_roll_back`; the frozen oracle's `journal::old_reader` tests `the_0_43_oracle_is_byte_exact_at_12bfd9671` and `the_0_43_scan_refuses_the_0x8002_type`; and in `nv-stx-journal`, `recover::tests::ct_dep_10_snapshot_scan_rules`, `recover::tests::the_0x8002_tombstone_type_is_known`, `frame::tests::read_frame_streams_frames_through_one_buffer` and the `tombstone::tests` codec tests. Oracles: the pre-compaction store's frames, written by the append path and never by compaction, compared under kept-frame equality through the last committed seq; events are SEAM-18 golden vectors, never encoded by the test; each DENY asserts its fixture first and leaves both directories byte-unchanged. **Order and failpoints:** a failpoint at every step boundary of the live path (after `audit-S`, after its read-back, after the snapshot rename, after the snapshot read-back, after the marker's `fdatasync`, link and `fsync`, after each covered unlink, after the old snapshot) and at every open-time action (rule 1b's unlinks, rule 2's marker write, rule 3's deletes); at each, the 0.44 open takes the expected rule and ends read-write with every value equal to the uncompacted chain (PRESERVE), and no value is lost or half-served (DENY). **The W6 matrix** runs this for a first compaction and again on a journal compacted once (a second compaction with a non-zero fold of frames the first snapshot kept), with every non-prefix subset of the step-7 unlinks; a classifier property test enumerates its crash states and asserts exactly one rule's precondition holds for each, the second-compaction states after the new marker's link giving rule 1b, never rule 4. **Open rules:** each of rules 0-5 has a PRESERVE fixture and the rule-5 bullets a DENY each (`ReadOnly`, directory unchanged), among them a marker naming a missing snapshot with `audit-S_new` untouched, a leftover at a kept seq with one payload byte changed (CRC recomputed), a stray second marker, a snapshot with no `log-`, no `log-` beside an `audit-` file (and its twin, a truly empty directory, opening read-write), a torn frame 1 after a roll in its three positions, and the forged rule-4 states: clause (ii) failing alone (a stray marker segment below the marker, plus a marker naming a missing S_m and two marker segments, which also fail other clauses), a seq gap in (S_m, S_new] (clause (iii)'s case, refused by the live run's seq check and the dropped count, since (iii) is implied) and clause (iv) failing alone (a kept frame ≤ S_m changed in snapshot-S_new, CRC recomputed). The rule-3 fixture is the real 0.43 open plus an append on a copy of the state "snapshot renamed, no marker", in both shapes (appended inside the last segment, and rolled to `log-<S+1>`), committed as golden bytes with the producing run in the manifest; without them that row is NOT RUN. The goldens are `services/nv-stx-agent/src/journal/fixtures/real-0.43-downgrade.v1.txt`, a text file (the gated tree is written only through the editor): `#` comment lines naming the producer, then per file a line `file <path> <len> <git blob id> <sha256>`, `h <hex>` literal-byte lines and `r <count> <byte>` run lines, and `end`; the test rebuilds each file and checks its length and git blob id before it uses it, and the file's own SHA-256 is the manifest's record. They are produced only by the real 12bfd9671 `Store::open` plus one `append_batch` in a detached worktree, never by 0.44 code. **Recovery across `log-`, snapshot and `audit-`:** `ENOSPC`/`EIO` while writing `audit-` fails only that compaction and appends continue; a corrupt `audit-` at open, or a failure after the snapshot rename, is `ReadOnly` with appends `MGT_LOCAL_PERSIST_FAILED` until reopen, frames kept for diagnosis, and an I/O error reading an `audit-` file at open fails the open (`MGT_LOCAL_PERSIST_FAILED`, nothing changed); an in-session orphan left by a failed attempt is proven and removed by the next compaction (exactly one `audit-` file per `0x0100` seq, `audit_used` unchanged), and a forged orphan frame missing from `log-` is `ReadOnly` with the file kept; two compactions keep every `0x0100` seq; the transient ceiling refuses one byte over with `Budget`; one deferred compaction over a full audit share (9,647 max-pairing mutations, none compacted) is refused with `Budget`, writes nothing and keeps the store writable, the next ordinary batch with or without its audit record is `TEL_AUDIT_RESERVE_FULL` with nothing written, a reopen finds every file, frame and usage figure identical under rule 0, and a recovery batch still commits; at `recovery-floor` compaction commits with `audit_used`, the tier and `audit_status()` unchanged while an ordinary batch is `TEL_AUDIT_RESERVE_FULL`; a share full of never-fold frames frees only headers. **The frozen 0.43 oracle:** `frame.rs`, `crc32c.rs`, `header.rs` and `recover.rs` of `crates/nv-stx-journal/src/` at 12bfd9671 (PR #698's head), vendored byte for byte as test-only crate-root modules (`services/nv-stx-agent/src/oracle043/`, no `crate::` rewrite) and pinned by git blob id, plus a hand-written model of the 0.43 store open (the `log-` filter; no `log-` creates a fresh journal) cross-checked against the real 12bfd9671 `Store::open` run on copies of the crash-state directories in a detached worktree; every W6 crash state reads as complete from seq 1 or `ReadOnly` under it, never through 0.44's own known-type list. The real open's outcomes over the 43 crash states of a first and a second compaction are the test's `REAL_043` table (also in the manifest): the two F5 states ("snapshot renamed, no marker", small and big segments) and the first compaction's crash points 001-014 (`audit.mkdir` through `marker.link`) open writable with the full old chain, its points 015-020 (after the link) `ReadOnly` (the marker's unknown critical type, or a seq gap at 018 and 019), and all 21 crash points of the second compaction `ReadOnly` (unknown critical type); the model agrees on all 43. **Falsification:** skipping the step-2 orphan pass, skipping the snapshot read-back, tmp cleanup after the rule's action, unlinking orphans before classifying, a whole-chain 0.43 scan in Phase A, rule 4 checked against the chain alone, rule 4's clause (ii) or (iv) dropped (each on its own forged fixture), a two-way check in rule 1b in place of the one-way check, comparing encoded kept frames, deleting an older `audit-`, opening with an unmarked segment written after a snapshot, the straddle check without a marker, or removing the transient check (also in the deferred full-share case) each turns a test red. Recorded results, not red tests: dropping clause (iii) leaves every test green, because (iii) is implied (§3.20 rule 4); dropping (ii)'s "only marker segment" clause leaves them green too, because (iii)'s checks then refuse the state. The real-card half is not run by the 0.44 slice | unit + real-card |
| CT-DEP-11 | `.nvx` golden fixtures (`schemas/formats/fixtures/artifact/`): valid; traversal and absolute names; symlink/hardlink/device/FIFO/directory entries; GNU and pax-global records; unlisted, duplicate or reordered files; missing or later-major `nvx-layout`; trailing bytes; size and total-size mismatches; zstd expansion bomb; zstd window at the 8 MiB cap (accepted) and above it, for both the `Window_Descriptor` and a single-segment frame (window = content size); a build record that violates SEAM-01 `build-record.v1`; non-canonical manifest bytes; file and artifact digest mismatches; target and ELF-machine mismatches; development-only artifact in production; since 0.32 the §3.15 "Version facts" (goldens `node-version-facts`, `node-kernel-release-too-old`, `node-kernel-release-at-minimum` on platform files with one fact changed: the r2 BOM kernel release form and a prerelease accepted against their release, an empty, non-numeric or empty-suffix kernel and an empty or suffixed glibc refused at step 5; `target-bsp-label-vs-bom-form` pins OD-DEP-35 (a)'s exact BSP match; unit tests `verify::ct_dep_11_step5`). Oversize file count and 2 GiB limits are unit tests (a fixture would be too large to commit) | golden-fixture + unit |
| CT-DEP-12 | Manifest unknown top-level field, unknown critical `extensions` entry and malformed digest text ⇒ `DEP_MANIFEST_UNKNOWN_REQUIRED`; an unknown non-critical `extensions` entry is accepted and preserved | golden-fixture |
| CT-DEP-13 | Production policy: unsigned, wrong signer, wrong kind for signer, revoked digest/key, stale freshness, missing/mismatched provenance, `development_only = true`, lower `security_version` all rejected; valid signed artifact accepted | unit + real-card |
| CT-DEP-14 | Development policy: unsigned accepted only with the current epoch; `signature_status = not_required_development`, `provenance_status = unverified` recorded; digest, target, ABI, dependency, privilege and resource checks still reject bad artifacts | real-card |
| CT-DEP-15 | Upload verified in epoch n, activation attempted in epoch n+1 or after disable ⇒ `DEP_MODE_EPOCH_STALE` | real-card |
| CT-DEP-16 | Mode change attempts through the management API, PATCH config, console channel, `/dev/v1`, MCP and a non-root local user are all rejected and audited | real-card |
| CT-DEP-17 | Enable refused with a production role assigned, a key lease, a production-trust pool or `FencePending` role; nothing erased | real-card |
| CT-DEP-18 | Disable ⇒ `ProductionIneligible`; unsigned installations ineligible; a flag-only toggle never reports production-ready; re-entry requires the full requalification record and a verifier admission | real-card (+ verifier on a second card for full re-entry) |
| CT-DEP-19 | Identity, binding, floors, mode, epoch and journal preserved across reboot, core upgrade, package remove/reinstall (without purge) and workspace reset | real-card |
| CT-DEP-20 | Core upgrade: happy path; cancel before boundary; refused cancel after boundary; crash at every updater step; reconcile by loaded digest; console disconnect during update | real-card |
| CT-DEP-21 | Core upgrade with an uncommitted new core that never becomes ready ⇒ explicit `ActivationUncertain`/`FailedAfterBoundary`, no automatic revert; an operator-requested reinstall of the previous verified core through the bootstrap path ⇒ `RevertedUncommitted` and reconciled journal (per OD-DEP-03 outcome); a committed generation is never reverted | real-card |
| CT-DEP-22 | `artifact_kind = core` through `/v1/system/plugin-installations` rejected; plugin artifact through `/v1/system/upgrades` rejected | unit |
| CT-DEP-23 | Provider process crash and removal (including CP-023 and CP-019): agent stays management-ready and can reinstall through the API | real-card |
| CT-DEP-24 | Restart storage while lb runs and vice versa: the other role is not restarted; DMA is not assumed stopped (FencePending observed when induced) | real-card |
| CT-DEP-25 | lb drain order: keep-alive close / GOAWAY, bounded interval, capability revocation and DMA fence before identity destruction, `StopReady` content | real-card (HAProxy on the host for functional forwarding) |
| CT-DEP-26 | Preset fit: unfit combinations rejected with `DEP_PRESET_UNFIT`; platform reserve CPUs never assigned; rendered drop-ins match the preset. Status (#2103): the unit half is done (`crates/nv-stx-config/tests/ct_dep_26_preset_fit.rs`); the real-card half and drop-in rendering are open | unit + real-card |
| CT-DEP-27 | Worker memory/pid/fd/CPU exhaustion contained in its cgroup leaf; management responsive; slot UID not reused until clean | real-card |
| CT-DEP-28 | Missing provider ⇒ no restart loop; config error exit 78 not restarted; start limit leads to explicit `Failed` | real-card |
| CT-DEP-29 | Management address absent at start ⇒ `NET_BIND_ADDRESS_ABSENT` reported, wait without wildcard bind; appears later ⇒ bind; no firewall/route change | real-card |
| CT-DEP-30 | File permissions: service accounts cannot write their binaries/units; worker UIDs cannot read agent state, pool roots, KMS state, role key stores or other workers; each `keys/<role>/` is unreadable to every other account; the `nvstx-verifier-worker` uid cannot read `verifier/` | real-card |
| CT-DEP-31 | SSH/OS recovery path: stop/crash agent, tool reads supervision profile and state file, restarts the discovered unit, reconnect and reconcile; no guessed names | real-card |
| CT-DEP-32 | Socket and listener inventory in development mode shows no debug relay, extra listener or public debugger port | real-card |
| CT-DEP-33 | Config layering: precedence, floors clamp, unknown key rejection, local override audit, provenance map | unit + golden-fixture |
| CT-DEP-34 | Crash during activation link swap: active generation is old or new, never mixed; journal reconciled | real-card |
| CT-DEP-35 | No-KMS deployment: no `nv-stx-kms` unit or process; enrollment, TLS, metadata, audit and raw I/O work | real-card |
| CT-DEP-36 | KMS role refused on a card without a complete `CardHardeningRecord`; unseal path not co-located with state | unit; multi-card (dedicated KMS cards) |
| CT-DEP-37 | Rolling role upgrade one node at a time with capacity/quorum checks, readiness gate and pause on failure | multi-card |
| CT-DEP-38 | 24-hour unenrolled capture: zero unsolicited outbound traffic | real-card |
| CT-DEP-39 | `.crate`, source trees, install scripts and build hooks rejected in both modes; no compiler present or invoked on the card | golden-fixture + real-card |
| CT-DEP-40 | Helper: forged file owner, wrong mode, unknown verb, unit outside the nv-stx set, path traversal, stale epoch all refused and audited | unit + real-card |
| CT-DEP-41 | Installed size of the core-only package against 64 MiB with the `NEEDED` allowlist | golden-fixture (build) + real-card |
| CT-DEP-42 | Purge then reinstall: card re-enrolls only as a new identity; the console keeps the old binding revoked/stale | real-card + console |
| CT-DEP-43 | BOM preflight: a card, firmware, BSP/DOCA, kernel, glibc, systemd or cgroup-mode mismatch against the preset's BOM fails with `DEP_PLATFORM_UNSUPPORTED` before any role starts and leaves platform services untouched | unit + real-card |
| CT-DEP-44 | Verifier placement: a verifier asked to admit its own card refuses; a verifier unit cannot be started on a non-BlueField host profile | unit; multi-card (independent admission) |
| CT-DEP-45 | Key-holding units in production: `LimitCORE=0` effective, key-cache pages excluded from dumps (inspect `/proc/<pid>/smaps` `dd` flag), induced crash leaves no core file; development mode dumps only inside `nvstx-dev.slice` | real-card |
| CT-DEP-46 | Restart an lb member with empty caches and replace it without copying local state: committed objects, quotas, audit evidence, writer locks, multipart and plugin/job state stay correct; a cancelled job stays cancelled | real-card (single-card functional); multi-card (replacement) |
| CT-DEP-47 | A host-exported NVMe-oF attachment is recorded `qualification_eligible = false` and cannot be cited by M0/M1 storage evidence; an unenrolled boot/cache drive is refused by `MountPool` | unit + real-card |
| CT-DEP-48 | Packages carrying a systemd timer, cron entry, interpreter, script entrypoint, Python/C/C++ worker or per-plugin listener are rejected in both modes. **Golden here (0.9), each in the Rust verifier and the reference, each falsified by removing its check:** timer (`systemd-timer-unit`, step 3); script entrypoint (`install-script`, step 9); interpreter (`interpreter-needed`, `interp-custom-loader`, `dynamic-strtab-unmapped`, step 9, paired with `dynamic-entrypoint` accepted); plus the `.path` trigger outside the core (`path-unit-in-data-service`, step 8, paired with `path-unit-in-core` accepted). **Elsewhere:** the Python/C/C++ worker and per-plugin listener classes are SEAM-16 V8/V9 goldens at step 8 (WP-M0-15 step 7); until V8-V12 exist every plugin/provider artifact is refused at step 8. **Not yet refused:** a cron entry is inert today (a release installs only under `releases/<digest>/`), and its payload-layout rule waits on SEAM-16 §3.5. **Limits, stated:** the interpreter rule is a `DT_NEEDED`/`PT_INTERP` heuristic on entrypoints; a statically linked interpreter, or one inside a shared object under `lib/`, is out of scope | golden-fixture |
| CT-DEP-49 | Crash and remove an optional NVIDIA adapter and a native provider: local management and recovery stay available, data readiness reports the failed dependency, nothing is reported healthy | real-card |
| CT-DEP-50 | 24 h enabled-empty run shows no NVIDIA/Kubernetes/fleet polling, network scan or SDK initialization (capture plus process/library inventory) | real-card |
| CT-DEP-51 | Footprint measurement protocol: randomized paired runs, 95 % confidence intervals, `inconclusive` when the interval half-width exceeds 1 %, guard aborts (heartbeat and the other non-thermal aborts; thermal control is throttle-signal pull-back only, D25, plus D40's critical rule on a card, INV-DEP-68) reported `NO DATA`, `throttled` runs excluded from the statistics | real-card (BF3); real-card (BF4) |
| CT-DEP-52 | Platform maintenance through a test platform owner: drain/fence before the owner's update, task ID tracked across retries, timeout reported uncertain with no repeated flash/reset, readiness only after re-admission | multi-card (or real-card with a test owner double for ordering only) |
| CT-DEP-53 | Card replacement: the new card enrolls as a new identity, fresh evidence and admission precede configuration recovery and role start, nothing is copied from the failed card | multi-card |
| CT-DEP-54 | Supervisor channel: the agent refuses a role process whose uid matches but whose `HelloAck` carries a stale or missing `instance_token`; a restart issues a fresh token; the agent only connects, the role only binds; every packet holds exactly one protobuf message ≤ 64 KiB with no `nvrpc/1` header, and `nv-stx-agent` links no `nv-stx-rpc` | unit + real-card |
| CT-DEP-55 | nv-stx-lb (and nv-stx-frontend on a frontend card) bind 443 as non-root with only `CAP_NET_BIND_SERVICE` effective; `UnitOp::Reload` reloads HAProxy without dropping established connections (qualified with the pinned release); `providers/<instance>/nvpv.sock` accepts only the host account (nv-stx-agent is refused there when the host is nv-stx-lb or nv-stx-storage), and `provider-mgmt/<instance>/mgmt.sock` exists only for a provider hosted by nv-stx-lb or nv-stx-storage whose admitted manifest declares `nv-stx.mgmt-handler.v1`, accepts only `nvstx-agent` (the host is refused), and nv-stx-agent can traverse `provider-mgmt/<instance>/` but not that provider's `providers/<instance>/`; no provider opens a TCP listener for `nvpv/1`, and the sockets each provider binds equal the SEAM-12 registry rows assigned to it (today only CP-020: 0x0004, 0x0013, 0x0014, 0x00A1 plus its local sockets) | real-card |
| CT-DEP-56 | Helper ownership claims: these `ProvisionPool`/`MountPool` requests are refused and audited: an empty `ownership`; no claim for the target `WritableDisk` (or, where recorded, its `StorageController`); a claim whose `owner_ref` owner, generation or delegation differs from the latest `0x80A0` record for that resource up to `journal_seq`; a claim whose record is not `Assigned`. A request whose claims all match succeeds whatever its `registry_generation`. `MountPool` mounts only at `/srv/nv-stx/pools/<pool-id>/` | unit + real-card |
| CT-DEP-57 | Socket and directory access: `nvstx-agent` and `nvstx-cp023` reach `mdbroker/broker.sock` but cannot traverse `/run/nv-stx/storage/`; `admin.sock` serves only the development verbs and `mgmt.sock` serves node claim and the other `LocalOnly` routes to uid 0; storage writes its audit spool only under the chosen spool pool's `nv-stx-spool/storage/`, resolved with `openat2` from the verified mount and created only after SEAM-04 §3.4's pre-write checks pass (an unmounted mountpoint gets no spool), and nothing writes `spool/lb/` (0.46; there is no lb spool, OD-DEP-36) | real-card |
| CT-DEP-58 | Step 3 and step 8 codes and order: an unknown field in the `extension` object ⇒ `DEP_MANIFEST_UNKNOWN_REQUIRED` (step 3); a `plugin` package whose capability exceeds the installing authority's ceiling ⇒ `EXT_PACKAGE_REJECTED` (`capability_ceiling`), and a tenant-installed privileged class ⇒ `EXT_PACKAGE_REJECTED` (`class_not_permitted`), never `DEP_PRIVILEGE_EXCEEDED`; a non-extension artifact (for example `data-service`) whose `privileges` exceed its `execution_class` ceiling ⇒ `DEP_PRIVILEGE_EXCEEDED`; a package that passes V8-V12 but does not fit the preset ⇒ `DEP_PRESET_UNFIT` | unit + golden-fixture |
| CT-DEP-59 | Retired (q78); never reused | retired (q78) |
| CT-DEP-60 | Build-record binding (INV-DEP-51): a record whose binary digest or source revision differs from the manifest, that violates the SEAM-01 schema, or that is larger than 64 KiB ⇒ `DEP_ARTIFACT_DIGEST_MISMATCH` (step 4), paired with the matching record accepted; a signed artifact with valid provenance whose only defect is a dirty-tree record ⇒ `DEP_PROVENANCE_INVALID` in production and accepted in development; provenance absent in production ⇒ `DEP_PROVENANCE_INVALID` | golden-fixture |
| CT-DEP-61 | Fixture keys (INV-DEP-52, F83): an artifact signed by `fixture-publisher-1` is accepted under the `fixture` policy and refused with `DEP_SIGNER_NOT_TRUSTED` under a pre-release policy; a pre-release policy listing a `fixture-` key fails to load; `xtask dist` refuses an artifact naming a `fixture-` key (CT-WS-06 part, with SEAM-01) | golden-fixture + unit |
| CT-DEP-62 | DSSE (§3.15): PAE bytes; Ed25519 accept, and a payload changed after signing ⇒ `DEP_SIGNER_NOT_TRUSTED` in both modes; a validly signed statement for another digest ⇒ `DEP_SIGNER_NOT_TRUSTED`; no release envelope in production ⇒ `DEP_SIGNATURE_REQUIRED`; two envelopes of one `payloadType` ⇒ `DEP_ARTIFACT_LAYOUT_INVALID`; a trust timestamp past `expires_at_s` ⇒ `DEP_REVOCATION_STALE`; the recorded statuses `verified`/`not_required_development` and `verified`/`unverified`; ECDSA P-256 DER cases join when the Rust verifier lands | golden-fixture |
| CT-DEP-63 | Zero padding (INV-DEP-53): `nonzero-entry-padding` (`valid-unsigned-development` with the first padding byte after `nvx-layout` set to 1) ⇒ `DEP_ARTIFACT_LAYOUT_INVALID` at step 2, next to its positive pair `valid-unsigned-development` (accepted); the byte-flip falsification of every positive includes an entry-padding byte and must change the outcome; the Rust verifier and the reference agree; a unit test refuses non-zero pax-header padding and accepts the same stream with zeros | golden-fixture + unit |
| CT-DEP-64 | `BomLimits` is information only (INV-DEP-54): a BOM whose `limits.published` values lie below the observed temperatures still passes preflight (the CT-DEP-43 path), and no run is refused, delayed or aborted for a temperature alone below D40's cut (since 0.45 a reading at a device's own crit − margin ends it, CT-DEP-88; the fixtures' readings sit below the cut); each D25 throttle signal (cpufreq below maximum under load, a cooling device > 0, a kernel/mlx5 thermal message, an NVMe thermal-transition count increase, T2 time above its idle rate plus margin (D31), or T1 time above the idle baseline) makes the guard pull back and labels the run `throttled` (paired positive: an idle-baseline T1 count alone does not); since 0.8 (D32) a warning-temperature time series alone never pulls back and is recorded, while a critical-temperature time increase aborts the run in both `stop` and `label` modes; (D34, since 0.12) bit 1 alone pulls back in `stop` and labels in `label`, a run is refused at start while it is set, and `run-set` waits for it to clear and retries the item once, stopping when it does not clear within the bound or the retry ends on bit 1 again; (D33) any other `critical_warning` bit (0, 2, 3, 4, 5 or a reserved bit) aborts the run in both modes, at the baseline sample too, before the bit-1 rule; a missed `card-guard` heartbeat still aborts the run as `NO DATA`; (0.13) an unreadable boot-NVMe smart-log at the start aborts before the workload runs, in both modes, and a completed run whose guard result lacks a readable required source is `NO DATA`, never `Pass` | unit + real-card (BF3) |
| CT-DEP-65 | Worker polkit rule (INV-DEP-55), as `nvstx-storage`. **PRESERVE:** start, stop and kill of `nvstx-worker@1000000.service` and `@1001023.service` succeed (the 1 024-slot range since #1755). **DENY:** `start` of `ssh.service` and of a non-worker nv-stx unit; `reload`, `restart` and `set-property` on a worker; `manage-unit-files` (enable, link, mask) on the template; and a `StartTransientUnit` named `nvstx-worker@1000001.service` with `User=0` and its own `ExecStart=` are each refused, and the system state is unchanged. **DENY (root refusal guard, §3.5):** as `nvstx-storage`, a `StartTransientUnit` of an in-range worker name with `User=root` is refused by polkit, and no root-written marker exists ([EVIDENCE] windows r2 and r3 with the kit's rule: `REFUSED_POLKIT`, marker absent; not yet run with the shipped rule). **Precondition (0.7):** the `StartTransientUnit` deny must pass before any worker runs on the card under this route. **Recorded:** the `unit` and `verb` details systemd passes, and whether polkitd is in the platform baseline. Planned for the next card window (SEAM-16 §12.2 T-02, T-03) | real-card (BF3) |
| CT-DEP-66 | Instance validation (§3.4 slot map). **DENY:** `0`, `999999`, `1001024`, `01000000`, `+1000000`, `1000000/../x`, `nv-stx-agent` and `1000001.service` are refused by storage's check and by the polkit expression, and no worker process starts. **PRESERVE:** `1000000` and `1001023` are accepted. The launcher's own check exits 78 when its uid or gid differs from `--slot-uid`, and the expression's range is also checked off card (CT-DEP-92). The storage-side check is `SlotUid::parse` with its unit tests (#1755: `the_range_is_1024_slots`, `parse_takes_only_the_canonical_in_range_form`); the card half is planned for the next window (SEAM-16 §12.2 T-01) | unit + real-card (BF3) |
| CT-DEP-67 | Storage holds no capability (INV-DEP-55). **DENY:** `CapEff`, `CapPrm` and `CapAmb` are 0 in `/proc/<storage pid>/status`. **PRESERVE:** the same storage process still starts a worker through the rule. Planned for the next card window (SEAM-16 §12.2 T-04) | real-card (BF3) |
| CT-DEP-68 | The uid switch. **PRESERVE:** a started instance's process runs with uid = gid = its slot, `CapEff` = 0 and `NoNewPrivs` = 1; systemd starts it with the numeric `User=` resolved through the slot's `/run/userdb` record (§3.4 slot map, #1755; without a record it exits `217/USER`, window r2; window od06-r1 ran a unit at each range end with `/proc` Uid and Gid = the slot, `CapEff` 0 and `NoNewPrivs` 1, with no template). **DENY (0.7):** inside the worker, `setuid(0)` and `setresuid(0,0,0)` fail with EPERM. **DENY:** the W.3 path (a CAP_SETUID/SETGID-only parent) is rerun with `journalctl -k` captured around the `setresuid` and the `kernel.apparmor_restrict_unprivileged_userns` value recorded, which proves or refutes the EPERM cause that keeps OD-DEP-06 open. Planned for the next card window (SEAM-16 §12.2 T-03, T-05) | real-card (BF3) |
| CT-DEP-91 | The worker slots' static records (§3.4 slot map; OD-DEP-06; #1755, `crates/nv-stx-config/tests/worker_slot_records.rs`, numbered here, out of order beside its neighbours). **DENY (a):** the shipped generator, run into a scratch directory, emits exactly the 4 096 entries of the 1 024 slots and nothing else: each entry is one of the four forms of a `SlotUid::parse` slot, never uid or gid 0, each record byte-equal to the test's own r3 spelling and parsed with exact key sets, with no group-membership field; files 0644, directory 0755, symlinks to their name files. **PRESERVE:** both range ends are present and well-formed; a second run rewrites a stale record and leaves 4 096 entries; the script's range equals `SLOT_UID_FIRST`/`SLOT_UID_LAST`; the unit runs the generator as root (no `User=`, `Group=` or `DynamicUser=`) with an empty `CapabilityBoundingSet=`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `RuntimeDirectory=userdb` 0755, `IPAccounting=yes`, `WantedBy=multi-user.target`, `Before=nv-stx-storage.service` and nothing on the sysinit path. **Card half** (DENY (b): `nvstx-storage` cannot write `/run/userdb`; ALLOW: `getent` resolves both ends and a worker runs as its slot): window od06-r1 (§3.4, stand-in uids, the generator from `/run`), not yet with the packaged release | unit + real-card (BF3) |
| CT-DEP-92 | The two worker-slot range checks agree (§3.4 slot map, §3.5; #1755, `crates/nv-stx-testkit/tests/worker_slot_polkit.rs`, numbered here). **DENY:** the polkit rule's slot expression (run by the `regex` crate) and `SlotUid::parse` each equal `1000000 <= n <= 1001023` over 999000..=1002100, so 999999, 1001024 and 1065535 are refused by both; zero-padded, signed, spaced, exponent, empty, `0` and newline uids and `.service.d`, `.socket`, prefixed, path-like, empty-instance and escaped unit names are refused by both; the rule has exactly one YES, behind the slot match and the verbs start, stop and kill, answers NOT_HANDLED for another subject and NO for every other action of `nvstx-storage`. **PRESERVE:** 1000000 and 1001023 are accepted by both. **Falsification:** widening the expression to `102[0-4]` turns the numeric-range test red | unit |
| CT-DEP-69 | Example build records (INV-DEP-56). **DENY:** golden `build-record-kind-example` (`valid-unsigned-development` whose record says `artifact_kind = "example"`) ⇒ `DEP_ARTIFACT_DIGEST_MISMATCH` at step 4, in the Rust verifier and the reference alike; `nv-stx-plugin pack --dist` refuses an example record before writing anything. **DENY:** golden `build-record-kind-null` (`artifact_kind: null`, outside the schema enum) ⇒ the same, because a present field must be one of the enum's strings. **PRESERVE:** golden `build-record-kind-bin` (`"bin"`) is accepted, as is every record without the field. **Falsification:** removing the check from either verifier alone fails its golden suite on `build-record-kind-example` | golden-fixture + unit |
| CT-DEP-70 | Retired (q78); never reused | retired (q78) |
| CT-DEP-71 | Install-time host-class match (INV-DEP-58, §3.28.2). **PRESERVE:** a `bluefield` aarch64 artifact installs on a BlueField node; a `generic-host` x86_64 artifact installs on a `generic-x86_64-nvme` node; a `generic-host` aarch64 artifact installs on a `generic-aarch64-nvme` node. **DENY:** each of those on a node of the other profile ⇒ `DEP_TARGET_MISMATCH` at step 5 with nothing staged; a (`bluefield`, x86_64) manifest ⇒ `DEP_TARGET_MISMATCH`. **Falsification:** removing the host-class comparison makes the DENY cases install | unit + generic-host (D35 item 2) |
| CT-DEP-72 | Step 9 ELF keyed by triple, in both verifiers (§3.28.2). **PRESERVE:** the existing aarch64 golden fixtures still pass; an x86_64 entrypoint with `e_machine` 62 and `/lib64/ld-linux-x86-64.so.2` passes under a `generic-host` x86_64 manifest. **DENY:** the same x86_64 entrypoint under an aarch64 manifest, and an aarch64 entrypoint under an x86_64 manifest ⇒ `DEP_TARGET_MISMATCH`; an x86_64 entrypoint naming the aarch64 loader ⇒ refused at step 9. **Falsification:** removing the triple key from either verifier alone fails a DENY fixture | golden-fixture (D35 item 2) |
| CT-DEP-73 | Guard profiles stay separate (INV-DEP-59, §3.28.3). **PRESERVE:** the card profile still requires `devlink` and aborts on a synthetic mlx5 `fw_fatal` and on each D33 bit; the host profile runs with no `devlink` and a configured guard device that is not `nvme0`. **DENY:** a card-profile run without `devlink` gives no `Pass`; a host-profile run with an unreadable required source aborts `source-unreadable`. **Falsification:** dropping `devlink` from the card set fails the first DENY case | unit (D35 item 2) |
| CT-DEP-74 | EC2 device classification fails closed (INV-DEP-60, §3.28.4). **PRESERVE:** a device whose model string is the qualified instance-store string is eligible and labelled `ephemeral`. **DENY:** an EBS model string, an unknown model string and an unreadable model are not eligible for a pool or TiKV/PD state; a generic-host run record missing `host_class`, `virtualization` or `crash-consistency-only` is refused by `evidence validate` (SEAM-01 CT-WS-50). **Falsification:** treating unknown as eligible makes the unknown-model DENY case pass | unit + generic-host (D35 item 2) |
| CT-DEP-75 | The §3.23 core-counter statistic (OD-DEP-33 (a)), in the footprint scorer. **PRESERVE:** a fixture of slice measurements whose one-sided 95 % upper bound (`m + t(0.95; n − 1)·s/√n`) is ≤ the budget scores `met`. **DENY:** a mean above the budget scores `not met`; a mean within the budget with an upper bound above it scores `not demonstrated`, never `met`; a margin above 50 % of the budget scores `inconclusive`, never `met`; a fixture where only the two-sided quantile (2.262 at n = 10) would push the bound over the budget scores `met`, so the scorer is proven to use the one-sided 1.833; a relative ±1 % criterion applied to a core counter is refused by the scorer; a window above the pre-registered background threshold scores `NO DATA`, never dropped. **Falsification:** scoring the half-width rule against 100 % instead of 50 % turns the inconclusive fixture into `met` | unit (scorer) + real-card / generic-host |
| CT-DEP-76 | The `0x8041` payload codec (§3.18.1, INV-DEP-62), against the golden vectors of the independent reference `core_upgrade_ref.py` (`--check` keeps the file equal to it). **PRESERVE:** every `accept` vector decodes to its state and re-encodes byte for byte: each of the 12 states; a required drain and the largest `deadline_s`; a failed check with a `detail` of exactly 1024 bytes; `expected_core_generation` 0; `loaded_digest_after_restart` present in `committing` and `completed`, and both present and absent in each of `failed_after_boundary`, `activation_uncertain` and `reverted_uncommitted`. **DENY:** every `refuse` vector is refused with its class. `UnknownKey`: keys 12 and 0. `Rule`: `dep_code` on `planned` and on `activation_uncertain`, missing on either failed state, lowercase or without `DEP_`; a loaded digest in `planned` or `restarting`, missing in `completed` or `committing`, or 31 bytes long; state 0, 13 or text; 5 or 7 checks, checks out of order, `result` 0 or 3, a `detail` of 1025 bytes or empty, a 4-element check; each malformed drain; a 15-byte or all-zero `upgrade_id` and a 33-byte digest; configuration generation or epoch 0; a missing required key; a non-map. `Malformed`: keys out of order, a non-shortest head, an indefinite-length map, a trailing byte, a duplicate key. `refuse-version`: `payload_version` 0 and 2 are `UnknownPayloadVersion`. `encode` refuses each record whose rule `decode` refuses, and refuses a record whose payload would pass `MAX_CAP` (65 536 bytes; a 60 000-byte `dep_code` still round-trips). **Oracles:** the state table between the `core-upgrade-state-codes` markers of this document equals the codec's code, name and boundary, and the check name codes equal the order of SEAM-17's `plan-check-partition` table. **Falsification:** skipping the `dep_code` rule, skipping the loaded-digest presence rule, accepting an unknown key, or giving one state a wrong code each turns a test red | unit + golden |
| CT-DEP-77 | Reconciliation by the loaded digest (§3.18.2, INV-DEP-63), run as SEAM-17's CT-MGT-74 (`crates/nv-stx-mgmt-api/tests/ct_mgt_74_upgrade_reconcile.rs`). **Oracle:** the table between this document's `reconcile-table` markers, applied by the test's own first-match matcher to every combination of the 12 states, L (`to`, `from`, `other`, `unknown`), updater active, reached installed and gate (576 cases), equals `reconcile`. **Consistency:** every resolved result's events replay through §3.15's `next` and end in its state; the DEP code is present exactly in the two failed states; the loaded digest meets §3.18.1 rule (f). **DENY:** at least one per row; for example, L == `to` with the gate expired never reaches `completed`, and an active updater never resolves. **PRESERVE:** R3 reaches `committing`, and R6 with a ready gate reaches `completed`, both with the loaded digest `to`. **Falsification:** R2 placed after R3, R6's expired gate completing, R1 as a no-op, or one DEP code regardless of the updater journal each turns the test red | unit |
| CT-DEP-78 | The `committing` gate across agent restarts (§3.18.2 "Inputs", INV-DEP-64), run as SEAM-17's CT-MGT-75 (`crates/nv-stx-mgmt-api/tests/ct_mgt_75_upgrade_gate.rs`). **Crash loop:** process 1 resolves R3 to `committing` and crashes before readiness. Processes 2 to N each find `committing` with no start, and each, ready or not, reaches `activation_uncertain` with the loaded digest `to`: never `pending` and never `completed`. **Boundaries:** ready at elapsed 0 and at exactly the gate is `ready`; ready one millisecond later is `expired`; not ready at the gate is `pending` and one millisecond later `expired`; a clock that ran backwards is `expired`. A grid of starts, times, gates and readiness equals a second formulation in the test. **PRESERVE:** process 1 ready within the gate completes. **Falsification:** no start giving `pending`, or no start with readiness giving `ready`, turns the crash-loop test red | unit |
| CT-DEP-79 | The updater step journal (§3.18.3, INV-DEP-65), against the golden vectors of the independent reference `tools/fixture-ref/updater_step_ref.py`, plus `crates/nv-stx-config/tests/ct_dep_79_updater_step_journal.rs`. **PRESERVE:** each step decodes and re-encodes byte for byte. The happy path gives `reached_installed`. Each crash prefix (after `accepted`, `installing`, `installed`) gives its progress. Replays and other upgrades are ignored. **DENY:** each refusal vector is refused with its class: unknown keys, steps 0 and 6, `dep_code` presence and form, short or all-zero IDs, missing keys, non-canonical CBOR, payload versions 0 and 2. A backward step, the same step repeated under another `request_id`, a step after `failed`, a bad CRC mid-file, a torn frame before the end, a misplaced record type and a changing `to_digest` are each corrupt. A non-root, wrong-type or group-writable file fails the trust check. **Oracle:** the step table between this document's `updater-steps` markers equals `Step`. **Composition:** an `installing`-only journal gives `reached_installed` false, and an `installed` one gives true. These are the values §3.18.2's R4 takes to choose `DEP_INSTALL_INCOMPLETE` or `DEP_LOADED_DIGEST_MISMATCH` (CT-MGT-74 covers that mapping; no crate edge is added for it). **Falsification:** accepting a backward step, counting `installing` as installed, accepting `dep_code` on `installed`, or a wrong step code each turns a test red. (0.46 revision 3, with the compaction's code, owed to X10b or the updater's next change) **Compaction under the lock:** DENY: a pre-created `updater.journal.tmp` appearing after the leftover step (injected while the compaction holds the `flock`) stops the compaction, and `updater.journal`'s bytes are unchanged; an appender blocked on the `flock` during a compaction's rename appends to the renamed (compacted) file after it acquires the lock, never to the replaced inode, and its record is read back from `updater.journal`; PRESERVE: a compaction with no leftover produces the format 2 kind 3 file with seqs 1, 2, ... and the next append continues from it. **The format 1 re-header before `accepted`** (nv-stx4's LOW): DENY: with an all-settled format 1 journal and an injected `EEXIST` or I/O error in its re-header, the new upgrade is refused and no `accepted` is appended (the journal's bytes unchanged); PRESERVE: the same journal with no fault is re-headered to format 2 kind 3 and then `accepted` is appended to it. Falsification: dropping the `st_dev`/`st_ino` re-check makes the blocked appender's record vanish from `updater.journal` and turns the test red | unit + golden |
| CT-DEP-82 | `nv_stx_config::devmode::NodeMode` (§3.21, 0.31), `crates/nv-stx-config/tests/ct_dep_82_node_mode.rs`. **Oracle:** the enum between this document's `node-mode` markers equals `NodeMode` in names, order and `u8` tags, in both directions. The serde text is the snake_case of each name and round-trips. Two independent sources must agree: SEAM-17 §3.18.3's mode text list, and SEAM-23 channel status field 12's tag and text pairs. **DENY:** `from_code` refuses 5, 255, 256, 2^32 and `u64::MAX`, so a narrowed 256 can never read as `Production`. Non-wire texts are refused. **Never entered:** `NEVER_ENTERED` is `(Production, 1)`. Its floor use (the SEAM-13 cross-check, the interim latch) is run as SEAM-13's CT-ID-70 and the agent's `identity_floors` tests | unit |
| CT-DEP-83 | IP accounting on the shipped core units (§3.5, INV-DEP-67), `crates/nv-stx-config/tests/ct_dep_83_ip_accounting.rs`. **PRESERVE:** every `.service`, `.socket` and `.slice` file under `packaging/core/systemd/` sets `IPAccounting=yes` exactly once, in `[Service]`, `[Socket]` or `[Slice]`. **DENY:** a missing line, a misspelt key, the key under `[Unit]`, the key on a `.path` unit, `=no`, the key set twice and a commented-out line are each refused, and a unit type the rule does not name fails the test. **Oracle:** the file text against the unit-type rule, never a list of the edited files; the test refuses a unit set with fewer than three services, nine slices and two path units (NO DATA). **Falsification:** deleting the line from one shipped slice turns it red | unit |
| CT-DEP-84 | IP accounting on the card (§3.23, INV-DEP-67), inside card-guard with the definition's `ip_accounting_units` set to `nvstx.slice`. **Preconditions:** the slice is active before the guard's first reading (a dormant core leaves it inactive, and its reading is then `Unavailable`, which makes the run NO DATA, never a refutation). **PRESERVE (positive control):** a transient unit `run-<id>-pc` started with `systemd-run --slice=nvstx.slice -p IPAccounting=yes` reads its own counters, opens one TCP connection, then reads them again within one invocation; its `IPEgressPackets` and the slice's rise. **DENY (paired negative):** `run-<id>-nc`, the same unit with `PrivateNetwork=yes`, attempts the same connection; its delta is `Measured` and exactly 0. **Records:** the guard's `ip_accounting` windows and the run record's (SEAM-01 0.65). A positive control that does not rise refutes the slice-subtree or D26-systemd behaviour (§3.5 rule) and is reported, never worked around. **Observation only:** the helper's counters after one of its runs (a oneshot, so a delta across runs is always `restarted`); they become an assertion only if counter reset at restart is shown first | real-card (BF3) |
| CT-DEP-85 | (0.41) Audit events not tied to a state mutation (§3.20 interim) and the recovery-batch shape (§3.20 budgets row), `services/nv-stx-agent/src/journal/store.rs` tests `ct_dep_85_*`. The events are SEAM-18's golden vectors (independent reference `audit_ref.py`), decoded and never encoded by the test. **PRESERVE:** a J1 event of this node is one frame with both batch flags and bit1 at the next seq, holding its exact bytes (a `reencode=lossy` vector is stored byte for byte), charged to the audit share only and found again after a reopen; it commits at `mutation-floor`, and at a roll boundary in a new segment (header n, event n + 1, no seq gap); events and mutations interleave with consecutive seqs and the reopen recounts the same usage; a teardown or recovery action with a state record and its audit record commits at `normal` and at `recovery-floor`. **DENY:** an S1 event, a J1 event moved to S1, an event scoped to another node, and any event on a store with no `NodeId` (decided by the typed decode, SEAM-02 §3.2) are refused before any write; at `recovery-floor` the event is refused with `TEL_AUDIT_RESERVE_FULL` (at a roll boundary too, with no segment created); it never spills into the reserve; a teardown or recovery action with only state or only an audit record is refused at `normal` and at `recovery-floor` (`MGT_LOCAL_PERSIST_FAILED`, nothing written). **Falsification:** admitting the event at `recovery-floor` or refusing it at `mutation-floor`, letting it use the reserve, dropping its batch flags, re-encoding it, dropping the J1 or the node check, checking its tier after the roll, or dropping either half of the recovery-batch rule each turns a test red. (0.42) The tier-change door and the reserve cap (§3.20 door paragraph and budgets row), events again golden vectors (`kind-reserve-tier-changed` restreamed to this node, its details byte-patched by the harness and decoded). **PRESERVE:** at `recovery-floor` with `normal -> recovery-floor` pending the matching event commits as one frame with its exact bytes, uses the reserve and clears the crossing; crossings collapse into one pending pair, logged once per pair; a crossing refused under the cap stays pending across a restart and commits after the reserve is relieved; a crossing back to the announced tier leaves nothing pending; a `LocalOnly` batch that leaves the reserve above its own `mutation-floor` commits and a teardown at the same reserve level commits past it; `audit_status` is `Ok` at `normal` and `warn`; after every committing case a reopen derives the same announced tier and pending crossing. **DENY:** another kind at `recovery-floor`; a second event for the same crossing; from/to swapped, a stale `to`, a wrong `from`, the node spool's reserve or another node's scope; a tier-changed event with nothing pending; the event under the cap when the reserve would reach its floor (`TEL_AUDIT_RESERVE_FULL`, still pending); a tier-changed event inside an ordinary, `LocalOnly`, teardown or recovery batch, at `normal` and at a real pending crossing (each refused, nothing written); a stale event never hides a later real crossing; a `LocalOnly` batch that would take the reserve to its floor; `audit_status` is `FullNoExporter` with the reason "audit share full, no exporter" at `mutation-floor` and `recovery-floor`. **Falsification (0.42):** dropping the from/to check or the pending check, letting `TierChange` skip the cap, not re-deriving the announced tier after a commit, not deriving it at open, judging MED-4 before the batch, accepting the kind in an ordinary batch, or admitting it as an audit-only event with nothing pending each turns a test red. (0.43) The cap counts only reserve bytes taken, an event counts only alone in its batch, and the `LocalOnly` shape (§3.20 budgets row and door paragraph; nv-stx's #691 MED-1, LOW-1, LOW-2 and t3c-1 ruling). **PRESERVE:** with the journal share full and the reserve at its own `mutation-floor`, the door event that fits the audit share without a roll takes no reserve bytes and commits, the reserve unchanged and the crossing cleared; its twin with a segment margin that needs no roll commits too; a door event torn off the tail is cut with its batch at open and the crossing is pending again with the same pair, and the same event then commits; a tier-changed event alone in its batch (hand-written segment) moves the announced tier; a `LocalOnly` batch with a state record commits. **DENY:** at the same reserve a `LocalOnly` batch whose state goes into the full journal share is refused (`MGT_LOCAL_PERSIST_FAILED`, nothing written); a door event that needs a roll, whose 64-byte header charge into the full journal share takes reserve bytes, is `TEL_AUDIT_RESERVE_FULL` with no segment created and the crossing still pending; a tier-changed event first, last or in the middle of a batch beside state records never moves the announced tier; a `LocalOnly` batch of `0x0100` records alone is refused before any write (`MGT_LOCAL_PERSIST_FAILED`) at `normal`, `mutation-floor` and `recovery-floor`, while its twin with a state record at each floor is `TEL_AUDIT_RESERVE_FULL` (the shape is checked before the tier). **Falsification (0.43):** judging the cap on the reserve's tier alone, `>=` for `>` in the taken test, dropping the floor arm, dropping the roll header's charge, dropping the alone-in-batch filter or counting only `batch_start` or only `batch_end`, dropping the `LocalOnly` shape check, moving it after the tier gate, or a `spill_of` that miscounts each turns a test red. (0.44) Compaction and the audit share's status change this surface (§3.20 **Compaction (0.44)** and the audit-status paragraph; nv-stx's Q-E4 ruling), tests in `journal::store::compaction_tests`. **PRESERVE:** `ct_dep_85_a_moved_tier_event_keeps_its_flags_and_still_announces`: the door's tier-changed frame, moved to `audit-` by a compaction, is byte-equal there with both batch flags and bit1, and no crossing is pending again after the compaction or after a reopen (the announced tier is derived over the `audit-` frames, then `frames()`); `ct_dep_85_audit_status_never_ok_at_a_floor`: with an exporter at `warn` the status is `Ok`, and without one at `mutation-floor` it is `FullNoExporter`. **DENY:** with an exporter at `mutation-floor` and at `recovery-floor` the status is `FullExportPending` with its reason, never `Ok`. **Falsification (0.44):** stripping a moved frame's flags in `audit-`, or reporting `Ok` at a floor when an exporter exists, each turns a test red | unit |
| CT-DEP-86 | (0.44) Compaction folding under the reading of MVP §3 L206 (§3.20 **Compaction (0.44)**: `FOLD_ELIGIBLE`, the owner contract, the store-side post-condition, kept frames), unit tests in `services/nv-stx-agent` (the store's tests exercise `journal::fold` through `Store::compact`; the owners' tests sit in `identity_floors.rs` and `bootstrap_store.rs`): in `journal::store::compaction_tests`, `ct_dep_86_event_records_never_fold`, `ct_dep_86_owner_contract_fails_closed`, `ct_dep_86_groups_are_per_record_type`, `ct_dep_86_tombstone_type_rules` and `ct_dep_86_q9_figures_hold_after_folding`; in `identity_floors::tests`, `ct_dep_86_a_floors_fold_never_lowers_a_floor` and `ct_dep_86_same_key_floors_fold_to_the_last`; in `bootstrap_store::tests`, `ct_dep_86_a_fold_never_lowers_a_monotone_field`, `ct_dep_86_a_consumed_claim_never_folds_to_absence`, `ct_dep_86_0x8060_folds_only_below_the_kept_generation`, `ct_dep_86_a_mixed_kind_claim_type_keeps_other_kinds`, `ct_dep_86_one_key_over_two_credentials_is_refused` and `ct_dep_86_equal_generation_frames_are_bounded_per_policy_change`. **Oracle:** the owners' own checkers and reader folds (`identity_floors`'s fold and `check_step`, `bootstrap_store`'s `Fold::from_frames`, `claim_step_ok` and `account_step_ok`) over the pre-compaction frames, which the append path wrote, against the folded view and after a reopen; raw on-disk histories that the append path refuses are written frame by frame. Each DENY: the compaction is refused or the frame kept, both directories byte-unchanged, the store writable, the owner's fold unchanged after a reopen. **DENY classes:** a monotone field lowered by the last frame (`0x8013` once per floor field `check_step` guards; kind-4 `0x8023` consumed then open, or `rev` not increasing; `0x8060` generation decreased; `0x8060` revoked then active) is refused by the owner's `check`; an owner claiming each event type (`0x8050`, `0x8020`, `0x8012`, `0x80A2`), each Keep type (`0x0061`, `0x8011`, `0x8021`, `0x8032`, `0x0040`, `0x0042`), `0x8001` or `0x8002` is refused by the allowlist; a consumed kind-4 `0x8023` going to absence is refused by the post-condition or `check`; an owner claiming `0x0100` is refused and every covered `0x0100` stays byte-equal in `audit-`; a `0x8060` frame at a generation not strictly lower than the kept frame's is kept (a rehash pair, today's non-monotone v1 pair included, keeps both and the compaction succeeds); two owners of one type are refused; a constant `0x8060` key over two credentials keeps both credentials' frames; a console-kind `0x8023` with the same `claim_id` as a kind-4 frame is kept verbatim; an undecodable kind or `claim_id` refuses the compaction. **PRESERVE (same fixtures):** same-key frames (`0x8013` ×5, `0x8060` ×3 at rising generations, kind-4 `0x8023` open, renewed, consumed) fold to the last frame per key, kept-frame equal, with every monotone field at its maximum checked field by field, owner folds and `last_folded_seq` equal before, after and after a reopen, and a reopened store still refusing an older write; never-fold and Keep types beside them keep every instance; `compact(&[])` writes the verbatim snapshot byte for byte; snapshot `0x8002` runs and the marker open writable and are hidden from `frames()`, with both seqs asserted; after a policy raise two logins write one `0x8060` frame, and two logins held at a barrier on the old verifier write at most HASH_PERMITS, a third none (tightened to one when SEAM-14's monotone-successor rule lands); after the 9,647 max-pairing mutations, compacting whenever `compaction_due()` turns true after a commit, and a last `compact()`, `audit_status()` is `FullNoExporter`, `audit_used` is unchanged (5,662,789 B), the rising-generation `0x8060` frames fold to the last and `journal_used` ≤ 333,174 + T (T ≤ 271 B). **Falsification (one mutant per DENY):** skipping `check` for `0x8013`, dominance replaced by `true`, the allowlist accepting each refused type in turn, `0x0100` routed to an owner, a consumed claim's key dropping it, `<=` for `<` in the `0x8060` rule, the `0x8023` key erroring on or keying other kinds, keying by `claim_id` alone, skipping an undecodable frame in both `key` and `check` (in `key` alone it is masked by `check`'s refold refusal: `key`'s refusal is defence in depth, nv-stx's ruling (3)), grouping by key without the record type, duplicate owners accepted, the post-condition removed, `compact(&[])` folding, a `0x8002` accepted without bit2, `frames()` yielding tombstones, keeping the first frame instead of the last, and an always-rehash login each turns a test red | unit |
| CT-DEP-87 | (0.46) The `JournalHeader` `kind` (§3.20, "The `JournalHeader` payload and its `kind`"), against the golden vectors `schemas/formats/fixtures/host-journal/journal-header.v1.vectors.txt` from `tools/fixture-ref/journal_header_ref.py` (`--check`), never from the codec. **PRESERVE:** each reader accepts its own headers (host: format 1 and format 2 kind 1; spool: format 2 kind 2; updater: format 1 and format 2 kind 3), and the writer's bytes for each kind equal the golden. **DENY:** every cross-read in the `read` lines is refused (a spool header by the host and updater readers, a host or updater header by the spool reader, a format 1 header by the spool reader), and every `refuse` line is refused by all three readers, among them (revision 2) the format 1 refusals `v1-extra-key-5` and `v1-node-15-bytes` beside the format 1 PRESERVE `v1-legacy`. **Updater resume (nv-stx4's condition):** a format 1 step journal resumed and appended by the new updater keeps its header bytes. **Falsification:** a reader that ignores `kind`, or reads a missing `kind` as 2, turns the DENY half red. Vectors in X10a; the codec and readers in X10b | unit + golden |
| CT-DEP-88 | (0.45; drafted as CT-DEP-86, renumbered at the merge with 0.44, which took 86 first) D40's critical rule (§3.27, INV-DEP-68): `nv-stx-testkit` `guard::tests::ct_dep_88_*`, `runner::tests::ct_dep_88_*` and the `card-guard` example's `tests::ct_dep_88_*`, on a fixture tree with the fsp01 sensors and thresholds read on 5 November 2026; `tests/scenarios/tests/m0_run_plans.rs` `every_card_definition_carries_the_d40_rules` checks the generators' shared file against `default_thermal_rules` and `default_thermal_required` (written separately) and every committed definition. **#703 review (nv-stx, CHANGES REQUESTED at 83214f12; XO conditions of 5 November 2026):** DENY: a watched input replaced mid-run by a FIFO that never yields ends `source-stale` within 4 s of the swap (timed from the swap, 1 s into the workload: `duration_s` < 5), and so does a FIFO fed every 8 s, whose reads complete late (nv-stx's probe: 32 s and `MaxDuration` before), with the workload group gone; a watched input of 0 mid-run ends `source-stale`; the ASIC's crit dropping mid-run from 91 to 80 °C trips at 79 °C (cut 78); an exclude-everything rule refuses `thermal-no-watched-sensor` and the ASICs covered by the ACPI zones refuse `thermal-required-unwatched:mlx5:*:asic` (and `…:Module*`), each without running the workload and never with `temperatures: ok`; a card definition without `thermal_required` refuses; a control-loop sysfs read that hangs (the memory PSI file replaced by a FIFO 0.5 s in) ends `guard-stalled` with the workload group killed and `result.json` written while the loop is still wedged, and the unwedged loop never overwrites that end; a PSI read that comes back at 8 s while the dead man stops a 4 s unit returns from the run only after the dead man has written the marker, stopped the unit and reported (`ct_dep_88_a_stall_that_comes_back_keeps_the_dead_mans_work`, #703 gates round 2); a guarded stream that never yields a result is cut at the runner's outer limit and ends without a result. PRESERVE: the fsp01 rules and classes start and complete; a smart-log baseline that arrives 2.5 s after start is no stale sensor; a TERM-ignoring workload at its maximum duration with an 8 s grace ends `MaxDuration` and a thermal trip whose stop unit takes 6 s ends `thermal-abort` with its trip (the post-loop phase never turns into `guard-stalled`); a crit that rises, turns implausible or unreadable keeps the start cut; a stream whose result arrives is never cut; the outer limit is max duration + grace + 60 s + 30 s per stop unit. **#703 gates (round 2):** DENY: a definition that drops one of the card's classes or names `*` refuses (guard and runner plan check); a self-cover and an empty cover never resolve; the stalled run's stop unit is stopped and the re-entry marker written, `duration_s` < 7.5 (pins the 5 s limit); a TERM-ignoring workload that heats the ASIC to its cut one second into an 8 s grace is killed at once and ends `thermal-abort` with its trip and marker; `thermal-clear` with the modules' inputs gone refuses `thermal-required-unwatched` and keeps the marker; a one-sweep test shows each reading stamped at its read's start. PRESERVE: an added class is accepted; the reader's first sweep held back 1.2 s after a 2.5 s smart-log baseline completes (freshness from the reader's start); a sensor answering each read after about 0.55 s completes and records the longest sweep; with the modules back `thermal-clear` clears. **Owed (not tested):** the marker under the run account's home, a sensor hotplugged mid-run, the excluded `nvme1` input still read. **PRESERVE:** with the operator's margin 2 (q5) the idle card resolves and completes, every sensor recorded with its rule (nvme1 excluded with its reason, nvme0 Sensor 1 and the acpitz view covered); the ASIC at 88 °C (crit 91, crit − 3) completes with the highest reading and a 1 °C headroom recorded, and so do Module 67, Composite 82.85, zone 112 and zone 15 102; the Composite's warning point is its max 81.85 °C (with margin 5 it would be the cut 80.85); margin 0 is accepted; with margin 3 the ASIC at 87 °C completes, with margin 5 at 85; the excluded controller going unread does not abort; a host definition needs no margin; `thermal-clear` with no marker clears at once, and after a cool 2 s fixture re-entry it removes the marker and a fresh run starts. **DENY:** at crit − 2 (ASIC 89, Module 68, Composite 83.85, zone 113, zone 15 103) the rule trips, and mid-run it kills a TERM-ignoring workload with a 20 s grace in under 10 s, records the trip and writes the marker; with margin 3 the ASIC trips at 88 (which margin 2 lets run), with margin 5 at 86; the Composite at its max 81.85 °C is not below its warning point, so it does not count towards re-entry; a crit alarm trips in `label` mode; a watched zone unread for more than 2 s aborts `source-stale`, without a marker; a missing margin (guard and runner plan check), a negative, NaN or infinite one, a re-entry below 600 s outside a fixture, a `covered_by` on the wrong action, no rules (the 0 K controller is then watched without a crit), a missing module crit, an implausible Composite crit (the sentinel, 0, 0 K), an unknown sensor without a crit, a Sensor 1 whose cover is gone, two sensors under one key (named once), no sensor, a zone already at its cut, a pending marker and a 0500 state directory (`thermal-state-unwritable`, then a writable one runs again and leaves no probe file) each refuse the start without running the workload; a still-hot `thermal-clear` gives up after three times the re-entry time and keeps the marker; a closed stdin ends it; D32 critical-composite-time growth records the `nvme-critical-composite-time` trip and the marker; a guard result without `temperatures: ok` is never `Pass` on a card. **Falsification:** each of dropping the crit alarm, a strict `>` at the cut, an optional margin, an accepted negative margin, `temperatures` dropped from the required sources, the per-tick check disabled, the SIGTERM grace kept, the marker check dropped, the stale check dropped, an uncovered `covered-by` accepted, clearing before the full re-entry time, an implausible crit accepted, a committed definition back at margin 5, the fixture's margin back at 5, a duplicate key accepted and the start-time write probe dropped turns a test red (16 mutants); the #703 review's mutants are in the manifest. **#703 re-review (nv-stx MED, LOW):** a `devlink` capture of 1.8 s never delays the thermal kill (the ASIC at its cut 0.5 s in is killed within 1 s on the workload's own clock: `ct_dep_88_a_slow_capture_never_delays_the_thermal_kill`); DENY a 1.5 s `devlink` ends `source-stale` on `devlink` and a 1.5 s `systemctl show` on `units`, PRESERVE 0.5 s captures complete with `capture_max_s` recorded (`ct_dep_88_a_capture_over_its_budget_is_stale`); a stop unit that heats the ASIC and hangs reports `timeout` within the 25 s bound and ends `thermal-abort` with its marker (`ct_dep_88_a_unit_stop_is_bounded_and_still_watched`); the ASIC heated 50 ms after a tick is killed within 0.7 s (`ct_dep_88_the_temperatures_are_judged_every_pass`); DENY a stop that freezes the reader for 4 s turns a completed run into `source-stale`, PRESERVE a 3 s cool stop stays `Completed` (`ct_dep_88_a_stale_sensor_during_the_unit_stops_never_counts`), neither with a marker; DENY a TERM-ignoring child that freezes the reader inside a 15 s grace turns a completed run into `source-stale` with SIGKILL within 9 s of the freeze, PRESERVE the same child exiting fresh after 2 s stays `Completed` (`ct_dep_88_a_stale_sensor_during_the_grace_never_counts`); a run cut at its maximum duration whose stop freezes the reader keeps `MaxDuration` (`ct_dep_88_a_stale_sensor_after_an_end_that_never_counts_keeps_its_cause`); an IP reading that blanks the ASIC input for 3 s turns a completed run into `source-stale` (`stale-after-loop`) whether the input came back before it returned or not, or came back through one read that started in time and completed 1.3 s late, or was blind from the reader's start until 2.5 s into the IP reading, and a 3 s IP reading with the input untouched stays `Completed` (`ct_dep_88_a_blind_stretch_in_the_ip_readings_never_counts`). **0.49 (nv-stx's rulings (1) and (2), L1, L2 and L4 of 6 November 2026, and the two tests #703 owed):**<br>- **Ruling (1).** `runner::tests::d34_no_bit1_retry_when_a_required_source_is_not_ok`. DENY: a bit-1 pull-back whose result reads `temperatures: stale-after-loop`, or `devlink: unreadable`, and a bit-1 start refusal with `units: unreadable`, are never waited on or retried; the set stops naming the source, and the next plan never runs. PRESERVE: `d34_a_bit1_pull_back_waits_for_clear_retries_once_and_goes_on` (all sources `ok`).<br>- **Ruling (2).** `guard::tests::ct_dep_88_every_plausible_match_of_a_required_class_is_watched`, each case asserting the exact refusal strings. DENY: a module excluded (`thermal-exclude-plausible-crit:mlx5:0000:03:00.1:Module1`); the acpitz view given a crit and excluded, outside every required class; an ASIC covered by an unwatched module (`thermal-cover-missing:…` with `thermal-required-unwatched:mlx5:*:asic:mlx5:0000:03:00.1:asic`); a required-class sensor covered by a pattern that watches nothing; the second ASIC excluded while the first is watched, which the per-class rule passed. PRESERVE: the fsp01 rules resolve with `nvme1` (crit 0) excluded, and a sensor with no plausible crit may be excluded. `ct_dep_88_the_watch_set_must_cover_every_required_class` is strengthened: exclude-everything now names every plausible-crit fsp01 sensor (both ASICs, both modules, the Composite, the 16 zones) and none of `nvme1`, Sensor 1 and the acpitz view. At thermal-clear, `ct_dep_88_thermal_clear_applies_the_required_class_check`: DENY a plausible-crit module excluded keeps the marker; PRESERVE the default definition clears.<br>- **L1.** `ct_dep_88_a_stop_unit_not_confirmed_never_counts`. DENY: a stop past its (test-shortened) bound with an unreadable show, a stop exiting 1, and a stop exiting 5 with `ActiveState=active` each end `unit-stop-unconfirmed` (`units`). PRESERVE: exit 5 with `LoadState=not-found` (`stopped:not-loaded`), exit 5 with `ActiveState=inactive` (`stopped:inactive`) and a stop exiting 0 complete. `runner::tests::a_completed_run_with_an_unconfirmed_unit_stop_is_never_a_pass`: a `Completed` result with `{"u":"timeout"}` is NoData with `guard-units-stopped` unhealthy, and `{"u":"stopped"}` passes. The existing `ct_dep_88_a_unit_stop_is_bounded_and_still_watched` (a `timeout` plus a late trip stays `thermal-abort`) and `ip_accounting_is_read_before_the_workload_and_before_the_stop_units` are PRESERVEs.<br>- **L2.** `ct_dep_88_capture_bounded_kills_and_reaps_at_its_bound`: a capture that hangs returns `None` within 3 s with its child reaped, and `echo` returns its output. `ct_dep_88_capture_reader_drop_kills_the_inflight_capture`: a reader dropped while its capture hangs leaves no child 0.5 s later, under the 2 s bound. `ct_dep_88_a_hung_capture_never_outlives_its_bound_or_the_guard`: a `devlink` that hangs from its second call ends `source-stale` (`devlink`), and a run that completes first leaves no `devlink` child 3 s after card-guard returns. PRESERVE: the 1.5 s and 1.8 s slow-capture tests.<br>- **L4.** `ct_dep_88_a_blind_stretch_inside_one_slow_pass_counts`. DENY: the loop is wedged about 3 s on a PSI FIFO while the ASIC input is blank for about 2.5 s and restored inside the wedge; the run ends `source-stale` with `stale-after-loop`, with no marker. PRESERVE: the same wedge with the input untouched completes.<br>- **#703's owed tests.** `ct_dep_88_a_slow_pass_that_hides_a_sweep_is_seen_by_the_grace` is case (B), which kills m29: a slow pass spans a good sweep and then a blank one, and only the grace's own stale flag sees the stretch. `ct_dep_88_a_first_read_inside_two_seconds_of_the_reader_start_counts` is the PRESERVE of the shared baseline seed: the reader's first sweep is held back 1.4 s and the run completes with `temperatures: ok`.<br>- **Falsification.** c01-c10 and m29 are in the 0.49 manifest. | unit + real-card (BF3) |
| CT-DEP-89 | (#1696, lane nv-stx3; numbered by owner lane nv-stx) The `0x8082` `ProviderDesiredState` codec (§3.20, INV-DEP-69): `crates/nv-stx-config/tests/provider_desired_record.rs` `ct_dep_89_*`. **PRESERVE:** the record type and payload version, hand-built goldens that decode and re-encode byte for byte, and edge values round-trip. **DENY:** an unknown payload version, an unknown or missing key, a wrong type, bad values (instance, `<d>`, generation 0, zero `request_id`) and malformed bytes are each a typed refusal, and `encode` refuses what `decode` refuses |
| CT-DEP-90 | (#1574, WP-D3-14 task 0, lane nv-stx7; numbered by owner lane nv-stx; CT-DEP-89 is the held `0x8082` `ProviderDesiredState` row's, tests `ct_dep_89_*`) The KMS release's role unit, account and directories (§3.2, §3.4, §3.5, §3.7, §3.9): `crates/nv-stx-config/tests/ct_dep_kms_role_unit.rs` reads the three shipped files `packaging/kms/systemd/nv-stx-kms.service`, `packaging/kms/sysusers.d/nv-stx-kms.conf` and `packaging/kms/tmpfiles.d/nv-stx-kms.conf` against these rules, never against a list of what the change edited: the unit runs as `nvstx-kms`, never root, exactly the sysusers `u` line (`ct_dep_kms_role_unit_runs_as_nvstx_kms_matching_its_sysusers_line`); it is hardened and carries no budget of its own (`..._is_hardened_and_carries_no_budget`); its paths match the tmpfiles lines and hold no development-profile path (`..._paths_match_tmpfiles_and_hold_no_dev_profile_path`). The test names carry no CT number yet | unit |

Tests whose hardware, peers or storage are missing on the test bed (for example remote RDMA, BF4 or DPU-owned
storage on fsp01) report `unavailable`/`NO DATA`, never a pass with a substitute, and a run whose harness or
target health check failed is `NO DATA`, not a product failure [ARCH] (CPD §5 L200; MVP §18 L1282-L1291).

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | WS builds; DEP packages. WS proposes `nv-stx-runtime`, `nv-stx-package` and the panic policy installer used by every service main; WS homes `devmode::NodeMode` and the readiness record types in L1 `nv-stx-config` and lists the L1 edge `nv-stx-mgmt-api` → `nv-stx-config`; `nv-stx-agent` links no `nv-stx-rpc` | Build record bound into `manifest.build` (field meanings of SEAM-01 §3.16); ELF/glibc checks; OD-WS-09, OD-WS-14; `nv-stx-helper` links only runtime, config, package, types and errors (§3.6 there), so `HelperRequest` carries no `nv-stx-platform` type: `OwnershipClaim` uses `ResourceOwnerRef` from `nv-stx-types` (OD-WS-20 (b)); `ArtifactDigest` home `nv-stx-types` (SEAM-01 §3.4; SEAM-02 §3.7b). D-9 (0.6): SEAM-01 signed off on the worker template route with no new root binary and `unsafe` only in `sandbox::spawn`; the trusted launcher's artifact row is SEAM-16 §12.2 R-30 (Q1) with SEAM-01. 0.7: when R-30 settles the `nv-stx-worker-launch` artifact form, that same change carries its SEAM-01 §3.2/§3.6 row, with minimal links and no `unsafe` outside `sandbox::spawn` (nv-stx's note on #129). SEAM-01 0.6 `artifact_kind` (INV-WS-50) is consumed at step 4 (INV-DEP-56) |
| SEAM-02 domain-model (DM) | Base types; declares and encodes `ArtifactDigest` in `nv-stx-types` (SEAM-02 §3.7b; DEP owns its meaning and text form, §3.14); the `HelperRequest` `OwnershipClaim` (§3.6) embeds `ResourceOwnerRef` (§3.7a there) | `NodeId`, `ServiceRole`, `DevelopmentEpoch` (`Generation`, `NonZeroU64`, first value 1), `ConfigGeneration`, `CredentialGeneration`, custody labels; `ArtifactDigest` (SEAM-02 §3.7b), `ResourceOwnerRef` (§3.7a) |
| SEAM-03 metadata-store (MD) | DEP runs TiKV/PD processes, data dirs, presets, startup order; MD owns content and the rolling procedure | Starting TiKV/PD preset; host journal is not MD; fsp01 TiKV/PD data directories on the 1 TB NVMe beside the pool root, not the boot SSD (§3.26; operator decision, 31 October 2026 (D24)) |
| SEAM-04 persistence-format (PF) | DEP owns mountpoints, service UID, provisioning helper; PF owns pool format, verification and the pool record vocabulary (`attachment`, `qualification`) that DEP's BOM and fsp01 mapping use | `ProvisionPool`/`MountPool` helper verbs; OD-PF-06; fsp01 development storage OD-PF-20 (OD-DEP-20 points to it; both closed 31 October 2026, D5, D7; placement of the pool and TiKV/PD state on the 1 TB NVMe, D24) |
| SEAM-05 object-io-protocol (IO) | IO defaults are DEP config keys; storage drain completes/abandons staging per IO | Drain step 3 of §3.13 |
| SEAM-06 locking-fencing (LK) | DEP owns the `[time] servo_owner` configuration key and strict OS hardening; the clock-servo ownership record is SEAM-26's registry, and `servo_owner` must match it (SEAM-26 §3.22) | `servo_owner`; OD-LK-17; SEAM-26 `ClockServo` record for `clock/system` |
| SEAM-07 s3-api (S3) | DEP configures budgets and packages CP-021 | Config keys |
| SEAM-08 lb-storage-rpc (RPC) | DEP owns socket paths, users/groups, supervisor channel (OD-RPC-13); `nvrpc/1` carries lb ⇄ storage only, never the supervisor channel or the CP-019 broker hop of the agent or CP-023 (`mdbroker/broker.sock`; SEAM-08 OD-RPC-18 default (b)) | `/run/nv-stx/storage/rpc.sock` (lb group only) |
| SEAM-09 data-transport (TR) | DEP owns memlock/registered budgets and socket directories; TR sets the registered/pinned target and hard cap across lb and storage that the preset respects (SEAM-09 §8) | `memlock_bytes`; `FencePending`; 320 MiB target, 512 MiB cap |
| SEAM-10 native-ffi (FFI) | DEP packages the shim as `native-dependency`, sets memlock, restarts after fail-stop | Abort ⇒ supervisor restart into `FencePending` |
| SEAM-11 cluster-topology (TOP) | Bootstrap tags; capacity/quorum checks before drain; TOP embeds DEP's per-role readiness record in `NodeInventoryReport`, so DEP homes the record types in L1 `nv-stx-config` (SEAM-11 OD-TOP-25 (a), adopted by OD-DEP-29) | `instance_id`, `topology.*` (`power-domain` key as in MVP §11); `RoleReadiness`, `RoleDesired`, `ProcessState`, `DataReady`, `AdmissionView` |
| SEAM-12 network-topology (NET) | Bind addresses, ports, planes, HAProxy readiness/drain and graceful reload, the `frontend-card` HAProxy tier; NET registers the local sockets whose paths, owners and modes DEP lays out (§3.9: `agent.mgmt.local` with the `LocalOnly` routes, `agent.admin.local` with only the development verbs, `agent.recovery.local`, `svc.supervisor`, `storage.rpc.local` for the lb group only, `storage.broker.local` in `mdbroker/`, CP-020 local sockets, `ext.provider.local`, `ext.provider.mgmt.local` (`provider-mgmt/<cp>/mgmt.sock`, agent only); the worker channel has no socket); DEP grants `CAP_NET_BIND_SERVICE` to lb and frontend units; providers bind only their registry rows (CP-020); bind failures use the NET Binder code | `management.bind` (default port 7443); readiness composition (only nv-stx-lb has a readiness probe, `lb.readiness` 0x0012); listeners 0x0002-0x0006, 0x0015, 0x0021, 0x0026, 0x0060, 0x0062, 0x0063, 0x00A0; CP-020 0x0004, 0x0013, 0x0014, 0x00A1; `NET_BIND_ADDRESS_ABSENT`; OD-NET-05, OD-NET-21, OD-NET-23; OD-DEP-13, OD-DEP-25 |
| SEAM-13 service-identity (ID) | Identity key location and role key stores; credential rotation and fresh admission at re-entry; verifier admission; verifier placement (DEP follows SEAM-13 OD-ID-07) and its signer/worker process split; `IdentityFloors` journal record; ID reads `NodeMode` from L1 `nv-stx-config` as SEAM-13 §3.3 requested | `identity/`, `keys/<role>/`, `verifier/` dirs; `nvstx-verifier-worker`; record `0x8013`; `ClaimClass` (`RuntimeObserved`); `Requalification`; `nv_stx_config::devmode::NodeMode`; OD-DEP-15 |
| SEAM-14 authn-authz (AUZ) | Local account verifiers stored in the host journal | Record `0x8060` |
| SEAM-15 key-provider (KEY) | Development KMS local socket; no KMS calls when unselected; SEAM-15 owns the name `KeyRef` (KMS key reference), so DEP's package-trust key is `TrustKeyRef`; KEY's locked secret arenas count in the units' `LimitMEMLOCK` | `nvstx-kmsclient` group; secret arenas (storage 64 MiB, lb 4 MiB, SEAM-15 §8) |
| SEAM-16 plugin-extension (EXT) | Co-owns `nv-stx-package`; owns manifest `extension`, worker RPC (inherited socketpair on fd 3), sandbox; DEP owns worker cgroup/UID placement (storage and lb; OD-EXT-04 (a), closed, #1889) and the `nv-stx-provider@<cp>.socket` and `nv-stx-provider-mgmt@<cp>.socket` units for `nvpv/1`. Since 0.6 (D-9), DEP owns the `nvstx-worker@.service` template text, `nvstx-data-workers.slice`, the slot map and range checks, the broker socket path, owner and mode (`/run/nv-stx/workers/<uid>.sock`), and the polkit rule. EXT owns the trusted launcher, its peer check and the confinement controls the template mirrors (SEAM-16 §12.2 R-01..R-33, T-01..T-05) | `ArtifactManifest`, `PackageVerifier`, OD-DEP-06, OD-EXT-04, OD-EXT-05, OD-EXT-27 |
| SEAM-17 management-api (MGT) | Routes over DEP state: core upgrades (`/v1/system/upgrades`), role/service upgrades (`/v1/system/service-upgrades`, §3.19), readiness, footprint, mode (read-only), trust, local limits, qualification manifests, uploads (one route with immutable `artifact_kind`, OD-MGT-05); `nv-stxctl` verbs; local socket route placement (§3.10.4 there: `LocalOnly` on `mgmt.sock`, development verbs only on `admin.sock`); roles expose no management listener (OD-MGT-14, closed); MGT owns the complete SCC message set and versioning that run over DEP's supervisor socket, the MGT host-journal payloads that DEP frames (§3.20) and the one host persistence code | `NodeReadiness`, `FootprintReport`, `Measured<T>` (MGT wire shape), `CoreUpgrade`, `PlatformBom`, `NodeMode`; `service-control.proto` (`Hello`/`HelloAck`, `Readiness`, `PrepareStop`/`StopReady`, `FenceEpoch`, `StatusQuery`/`FootprintReport`); `host-journal-mgt.v1.cddl`; `MGT_LOCAL_PERSIST_FAILED`; journal records of §3.20 |
| SEAM-18 telemetry-audit (TEL) | Log/audit formats inside DEP-owned files and budgets; footprint metrics; audit reserve tiers and the one reserve-full code; the S1 node protected spool that DEP places (0.46: storage's in `nv-stx-spool/storage/` on the spool pool, §3.9; no lb spool, OD-DEP-36) with its budget reserved at open, framed as the §3.20 node spool with `JournalHeader` kind 2; its segment names, boot and seq numbering are SEAM-18 §3.8's; an unavailable spool refuses with a code that does not read as full (`ERR_DEPENDENCY_UNAVAILABLE` until SEAM-18's `TEL_AUDIT_UNAVAILABLE` is registered, owed) | Audit segments, record `0x0100` (exact `nvstx.audit.v1` bytes), `TEL_AUDIT_RESERVE_FULL`, audit kinds `mgt.recovery.reconciled` and `dev.os_action.reconciled` (§3.22), node audit spool budget (SEAM-18 §8) |
| SEAM-20 errors-retries (ERR) | Final codes for `DEP_*` (including `DEP_NOT_READY`, `DEP_DRAINING`); `DEP_JOURNAL_UNAVAILABLE` and `DEP_STATE_BUDGET_EXHAUSTED` retired before first use in favour of `MGT_LOCAL_PERSIST_FAILED` | `schemas/errors/dep.v1.toml` |
| SEAM-21 admission-quotas (ADM) | Uses preset budgets for admission and backpressure; consumes the per-process `ResourceEnvelope` (type ADM's, values rendered by DEP from the admitted preset, §3.8); static fit DEP, runtime admission ADM (OD-ADM-18 (a)) | `ResourcePreset`, `WorkerPoolBudget`, `ResourceEnvelope`; registered/pinned cap shared with SEAM-09 §8 |
| SEAM-22 kms-service (KMS) | KMS card process set, state location, hardening prerequisites | `/var/lib/nv-stx/kms`, OD-DEP-14 |
| SEAM-23 console-distribution (CON) | Transfers `.nvx` artifacts, binds uploads to authority and epoch, development sessions | `artifact_digest`, upload reservation, epoch binding |
| SEAM-24 backup-recovery (BAK) | KMS state backups and recovery bundles imported through `/v1/recovery`; backups reference package digests | Artifact identity |
| SEAM-25 billing-metering (BIL) | CP-023 process placement and budget; the `billing.metering_enabled` desired key delivered to lb and storage as a configuration generation (§3.10) | `nv-stx-provider@cp-023`; `billing.metering_enabled` |
| SEAM-26 nvidia-platform (NVP) | NVP owns the ownership registry (including the `ClockServo` record that `[time] servo_owner` must match), vendor budgets, `SoftwareIntegrationDescriptor` and `PlatformLifecycleAdapter`; DEP owns the core footprint budget, platform baseline in presets, the fit arithmetic to which NVP adds adapter and activated-vendor budgets (§3.8), the adapter units, slice and accounts (§3.2), the BOM record, the hardening record and the drain/fence half of platform maintenance (§3.19) | `PlatformBaseline`, `PlatformBom`, `CardHardeningRecord`, `AcceleratorBudget`; `nv-stx-provider@nvi-NN-<name>` in `nvstx-prov.slice` (OD-NVP-18); `HelperRequest` `ownership: Vec<OwnershipClaim>` (declared here in `nv_stx_config::helper`, meaning §3.8 there); `NVP_INTEGRATION_UNFIT`; journal records `0x80A0`-`0x80A3`, `0x00A4`-`0x00A5`; SCC `OwnershipView`/`OwnershipRelease` |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-DEP-01 | Container of the core-only package for "one package-manager operation", and whether "offline verification/install and inventory/removal through normal host tooling" (MVP §3 L183) requires a host-native signature in addition to the DSSE envelope | (a) `.nvx` carrying a script-free `.deb` on Ubuntu-based BF OS, verified only by nv-stx tooling; (a') as (a) plus a signed offline apt repository (signed `Release`/`InRelease` metadata) so the OS package manager verifies the same `.deb` with a configured keyring; (b) signed tarball + nv-stx installer; (c) OCI image | **Closed (1 November 2026, WP-M0-08 Gate A): (a'), the recorded default only.** The per-OS qualification (the exact apt signing mechanism, and each other OS image) stays an M0 verification obligation and is not claimed by this closure. The recorded default: (a'): the package manager can verify, install, inventory and remove offline with normal host tooling, and the `.nvx` DSSE verification stays mandatory for nv-stx trust policy; the exact apt signing mechanism and other OS images are qualified per OS in M0 | M0 |
| OD-DEP-02 | Core upgrade mechanism | (a) updater installs the verified `.deb` with the OS package manager (host inventory always exact); (b) A/B release store with an `active` link (atomic, but host tooling shows only the bootstrap version) | **Closed (1 November 2026, WP-M0-08 Gate A): (a), as recommended**: the updater installs the verified `.deb` with the OS package manager. The recorded default: (a) | M0 |
| OD-DEP-03 | New core never reaches readiness before commit | (a) updater automatically reinstalls the previous verified core (generation never committed); (b) report explicit failure/recovery status and leave recovery to an explicit operator action (bootstrap/provisioning path, SSH/OS supervision on a development card), which may reinstall the previous verified core | **Closed (1 November 2026, WP-M0-08 Gate A): (b), as recommended**: no automatic revert. The recorded default: (b): option (a) is an automatic rollback, which DIST §5 L140 ("failure after an authorized activation follows explicit failure/recovery status, not an invented rollback promise") and CPD §6 L255 ("deployment failure does not trigger automatic rollback") exclude; the explicit reinstall is refused below the current anti-rollback floor. **Superseded for `activation_uncertain` and `failed_after_boundary`** by q134 (XO, 22 November 2026: settled by the product, no operator step), as built by #3905 (a06fd7ccd4): the agent self-settles both states at start under §3.18.2 R8, including an agent-initiated reinstall of `from_digest`. The [ARCH] lines this row cites (DIST §5 L140, CPD §6 L255) and INV-DEP-48 are unchanged here: reconciling them with q134 is the operator's decision | M0 |
| OD-DEP-04 | Agent privilege model | (a) unprivileged agent + path-activated typed root helper/updater; (b) agent as root with reduced capabilities; (c) polkit-mediated D-Bus | **Closed (1 November 2026, WP-M0-08 Gate A): (a), as recommended**: an unprivileged agent and a path-activated typed root helper/updater. The recorded default: (a) | M0 |
| OD-DEP-05 | Role unit lifecycle | (a) agent-started, units not enabled, agent adopts running units; (b) units enabled at boot with persistent drop-ins | **Closed (1 November 2026, WP-M0-08 Gate A): (a), as recommended**: agent-started role units, never enabled at boot, adopted when running. The recorded default: (a) (single lifecycle owner, MVP §3 L170) | M0 |
| OD-DEP-06 | Plugin/preview worker spawning and UID allocation | (a) storage `Delegate=` subtree + spawner with `CAP_SETUID/SETGID` over a reserved UID range; (b) transient systemd units per worker; (c) unprivileged user namespaces + Landlock + seccomp; (d) a pre-installed, root-owned template `nvstx-worker@<uid>.service` that systemd starts as the slot uid, with nv-stx-storage holding no capability and a polkit rule allowing it only start/stop/kill of in-range instances (§3.4 slot map, §3.5) | Interim (M0 freeze, 6 November 2026): (d), drafted in 0.6 (D-9). (a) failed on the card: W.3 found that a parent holding only CAP_SETUID/SETGID writes the maps but its child gets EPERM on setresuid; the AppArmor userns restriction is the hypothesis, to be proven from the kernel log. Rejected for D-9 by nv-stx (SEAM-01): a helper verb (`nv-stx-helper` is core-only), CAP_SYS_ADMIN on the spawner, and an AppArmor profile granting storage `userns` (it would give a long-running process that talks to tenant workers the unprivileged-userns attack surface; this holds even if AppArmor proves to be the cause). **Stays open** until the next card window's CT-DEP-68 kernel-log evidence and CT-DEP-65..68; decide with SEAM-16 OD-EXT-05 (§12.2 there). Evidence of 9 November 2026 (tier-P windows r2 and r3, §3.4 "Tier-P window evidence"): a numeric `User=` with no NSS entry exits `217/USER`; `/run/userdb` records resolve through nss-systemd with systemd-userdbd inactive; polkit refused `StartTransientUnit` with `User=root`; `/sys/fs/cgroup` is reachable from a worker (open, LOW). Code of 10 November 2026 (#1755, a7c164ebd): the range is 1 024 slots [1 000 000, 1 001 023]; the storage release ships the root boot generator of the slots' static `/run/userdb` records, its oneshot unit and the §3.5 polkit rule (CT-DEP-91, CT-DEP-92; card window od06-r1 passed its ALLOW and DENY rows); the `nvstx-worker@` template, the launcher and storage's use of the slot map are not on main. Whether OD-DEP-06 closes is the SEAM-19 owners' call; it is not closed here | M0 (SEAM-16), after that window |
| OD-DEP-07 | Artifact container | (a) `.nvx` tar with OCI projection; (b) OCI image layout directory as the native form | **Closed (8 November 2026, WP-M0-07 task 8 Gate A confirmation, lane nv-stx as SEAM-19 owner, which was the review the draft awaited): (a)**, settled by the frozen 1.0 text, §3.14 "Artifact container and manifest", as built on main (`crates/nv-stx-package`, fixtures `schemas/formats/fixtures/artifact/`, test `ct_dep_11_nvx_golden`); closed in draft at 0.4 (WP-M0-08 task 2 draft by nv-stx4): (a), byte rules in `schemas/formats/artifact-container.v1.md` with golden fixtures | M0 freeze |
| OD-DEP-08 | Signature envelope and algorithms | (a) DSSE, ECDSA P-256 and Ed25519, optional ML-DSA-65 co-signature; (b) Cosign bundle only | **Closed (8 November 2026, WP-M0-07 task 8 Gate A confirmation, lane nv-stx as SEAM-19 owner): (a)**, settled by the frozen 1.0 text, §3.15 "Signatures, trust policy and verification", as built on main (`crates/nv-stx-package/src/dsse.rs`, `schemas/formats/dsse-artifact-statement.v1.schema.json`); closed in draft at 0.4 (WP-M0-08 task 2 draft): (a) DSSE v1 PAE; Ed25519 raw and Cosign-compatible ECDSA P-256 DER; ML-DSA-65 reserved; provenance only as an in-toto envelope; `fixture-` key prefix reserved (§3.15) | M0 freeze |
| OD-DEP-09 | Full `artifact_kind` enumeration (only `core` is named) | §3.14 list vs fewer kinds with class flags | **Closed (8 November 2026, WP-M0-07 task 8 Gate A confirmation, lane nv-stx as SEAM-19 owner)**, settled by the frozen 1.0 text, §3.14 (the `artifact_kind` row), as built on main (`schemas/formats/artifact-manifest.v1.schema.json` `$defs.artifact_kind`, ten values); closed in draft at 0.4 (WP-M0-08 task 2 draft): the §3.14 list of ten kinds, fixed in `schemas/formats/artifact-manifest.v1.schema.json` (SEAM-16/17/23 consume it unchanged) | M0 (with SEAM-16/17/23) |
| OD-DEP-10 | Journal payload encoding | deterministic CBOR; canonical JSON | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended.** The recorded default: deterministic CBOR (compact, bounded state budget) | M0 |
| OD-DEP-11 | Bootstrap file format | TOML; YAML (the MVP §11 L782-L789 example is a YAML block) | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended.** The recorded default: TOML with the same key names; `nv-stxctl` may accept YAML for authoring desired state | M0 |
| OD-DEP-12 | Name of the mode counter (PDE "transition generation" vs DIST "mode epoch") | `development_epoch`; `mode_generation` | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**, the same answer as SEAM-23 OD-CON-24 (a) (#211). The recorded default: `development_epoch` (`DevelopmentEpoch`, SEAM-02) everywhere; no alias | M0 |
| OD-DEP-13 | Local privileged path for `development enable/disable` | (a) root-only Unix socket checked with `SO_PEERCRED`; (b) CLI writes the journal directly | **Closed (1 November 2026, WP-M0-08 Gate A): (a), as recommended**: a root-only Unix socket checked with `SO_PEERCRED`. The recorded default: (a); fail closed when the agent is down | M0 |
| OD-DEP-14 | KMS state store process model | (a) embedded maintained consensus/storage library inside `nv-stx-kms`; (b) separate store process | Interim (M0 freeze, 6 November 2026): (a), library chosen by SEAM-22 at M0 (MVP §10 L676) | M0 (SEAM-22) |
| OD-DEP-15 | Verifier placement and member count (the architecture places the pool in "trusted shared management services" on admitted cards, MVP §3 L169, L260, L274, but names neither the service nor the hosting cards when no KMS fleet exists) | (a) co-located on KMS cards when a fleet exists, else ≥ 2 members on different storage/PD cards; (b) dedicated `mgmt-card` BlueFields; (c) colocated with the console on non-BlueField management hosts | Interim (M0 freeze, 6 November 2026): (a), with (b) allowed; (c) is excluded because it would put a server service off BlueField (MVP §22 L1592, L1606); a member never admits its own card; follows SEAM-13 OD-ID-07 | M0 (SEAM-13) |
| OD-DEP-16 | Production platform, process identity and HA model of the headless console backend (OD-WS-09; the verifier is fixed to admitted BlueField cards by OD-DEP-15). The architecture only says "approved management infrastructure" (DIST §4 L113) and one logical identity shared by HA replicas (MVP §15 L1025) | (a) aarch64 Linux only; (b) aarch64 and x86_64 Linux; replicas: single active replica first or active/standby from M1 | **Closed by operator decision, 1 November 2026 (D29 (4), DEV-4 Q12; WP-M0-08 Gate A records it): the production `nv-stx-console` targets x86_64 Linux on the off-card `mgmt-host`; workstation targets for the PDK console backend; HA per SEAM-23 OD-CON-01 (a).** This differs from the recorded default (a) (aarch64 Linux). SEAM-23 OD-CON-07 (0.3) records the same decision; SEAM-01 OD-WS-09's console half closes by D29 (4) in SEAM-01's own pass, and the verifier stays on admitted BlueField cards (OD-DEP-15). MVP §22 L1592 ("all server services on Arm") is not edited here: reconciling it with D29 (4) is the operator's or the architecture owner's. The recorded default: (a) per "all server services on Arm" (MVP §22 L1592), with workstation targets for the PDK console backend; HA model per SEAM-23 OD-CON-01 (single active replica with journal in M0-M1) | M0 |
| OD-DEP-17 | Where configuration preview workers run (PCFG §3 L81) | storage extension host; CP-023 process; agent | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**; SEAM-19 owns this decision, and the SEAM-16 pointer OD-EXT-19 closes in SEAM-16's pass. The recorded default: storage extension host (or CP-023 process when no data service), never the agent; absent ⇒ "pending validation" (ADMIN §1.1 L40) | M0 (SEAM-16/17) |
| OD-DEP-18 | `nv-stx-agent` and the built-in management host as one process and binary | one; two | **Closed: operator decision, 31 October 2026 (D16): one** process and binary for `nv-stx-agent` and its built-in management host, the recommended default (MVP §3 L187 "one supervised resident host process"); an interpretation of the architecture, MVP text unchanged | M0; closed 31 October 2026 |
| OD-DEP-19 | Top-level `packaging/` directory | add; keep under `crates/nv-stx-config/` | **Closed (1 November 2026, WP-M0-08 Gate A): add, as recommended**; SEAM-01 confirms the top-level `packaging/` (SEAM-01 §3.1 layout row and §11 SEAM-19 row) and the directory exists. The recorded default: add (SEAM-01 to confirm) | M0 (SEAM-01) |
| OD-DEP-20 | Pointer (31 Oct 2026; outcome record at 1.0, WP-M0-12 task 6, in SEAM-04 OD-PF-20): tracked by SEAM-04 OD-PF-20, the single owning decision for fsp01 development storage (whether the host-exported NVMe-oF XFS disk satisfies PDE §2 L25 for DEV-0, and how its evidence is labelled) | see SEAM-04 OD-PF-20: (a) NVMe-oF for DEV-0 functional work only; (b) DPU-attached media even for DEV-0; (c) both | **Closed with SEAM-04 OD-PF-20, 31 October 2026 (D5, D7, D24)**: operator decision, 31 October 2026 (D5, D7): (c) with (a)'s labelling, with the development data placement re-decided by operator decision, 31 October 2026 (D24), which supersedes D5 for development data. Only BlueField-4 must own its data drives directly; for the BF3 development target DPU-accessible development storage is enough (D7), so the host-exported NVMe-oF disk is accepted BF3 development storage, labelled as such and never cited as durability or DPU-owned-disk evidence. All nv-stx development storage lives on that 1 TB NVMe `/mnt/kingston1tb`: the XFS object pool and the TiKV/PD state, in `nv-stx-meta/` beside the pool root (§3.9, §3.26; D24). The boot SSD carries only the OS and the installed nv-stx software, packages, configuration and host journal, and the colocated development KMS state at `/var/lib/nv-stx/dev/kms` (D28 (a)), so the empty host boots without a data disk (D24). Repartitioning or reformatting the boot NVMe stays prohibited (D5). The eMMC is never wiped as part of the plan: D5's permission stays but nothing relies on it (D24). Pools labelled `attachment = host-exported` / `qualification = development-only` (SEAM-04), BOM `qualification_eligible = false`. Results from the 1 TB NVMe are development storage evidence only and never satisfy M0 "DPU-owned shared XFS pools" or M1 "no host storage process". DPU-owned or card-owned-disk evidence is M0-M3 release-gate evidence on operator-provided hardware and never gates a development milestone (D24) | DEV-0 (operator and M0 review, with SEAM-04); closed 31 October 2026 (D5, D7, D24) |
| OD-DEP-21 | Agent `WatchdogSec` vs idle wakeups | 60 s; none | **Closed (1 November 2026, WP-M0-08 Gate A) as the interim default**: `WatchdogSec=60` with one ping per 30 s; DEV-0 code tags OD-DEP-21, and WP-M0-20 measures it against the idle-wakeup target and revises it through the change protocol. The recorded default: 60 s (one ping per 30 s), measured against the wakeup target | M0 |
| OD-DEP-22 | Revoking development SSH access on disable | runbook only; helper verb removing recorded key fingerprints | runbook plus recorded fingerprints; helper verb only if M0 qualifies a safe edit of `authorized_keys` | DEV-1 |
| OD-DEP-23 | Minimum systemd/cgroup for qualified OSes | require unified cgroup v2 and a recorded systemd version; support hybrid | **Closed (1 November 2026, WP-M0-08 Gate A): the recorded default only.** fsp01 runs unified v2 (`evidence/runs/bf3-b3220-fsp01-bom-raw-20261101/s3-cgroup.txt`: `cgroup2fs`); the per-OS qualification of each other OS image stays an M0 verification obligation. The recorded default: require unified v2; preflight fails with `DEP_PLATFORM_UNSUPPORTED` otherwise | M0 |
| OD-DEP-24 | Pointer (31 Oct 2026): upload route for core artifacts (ADMIN names only `/v1/system/plugin-packages/uploads`), tracked by SEAM-17 OD-MGT-05 (also SEAM-23 OD-CON-21) | see SEAM-17 OD-MGT-05 | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**, following the owning decision SEAM-17 OD-MGT-05 (a), closed in #196 (SEAM-23 OD-CON-21 follows it, #211). The recorded default: SEAM-17's default (a): the same uploads route with immutable `artifact_kind` (OD-DEP-09) and a per-kind permission action; a `core` upload is never usable for plugin installation | M0 (SEAM-17, with SEAM-19, SEAM-23) |
| OD-DEP-25 | Pointer (31 Oct 2026): "explicitly configured recovery HTTPS access" (ADMIN §9.4 L320), same or separate listener, owned by SEAM-12 OD-NET-05 (listener owner; also SEAM-17 OD-MGT-07) | see SEAM-12 OD-NET-05 | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**, following the owning decision SEAM-12 OD-NET-05 (a), closed in #206 (with SEAM-17 OD-MGT-07 (a)). The recorded default: SEAM-12's default (a): a route family on `agent.mgmt`, disabled unless configured, no second listener; the local recovery socket is always present | M0 (SEAM-12, with SEAM-17) |
| OD-DEP-26 | CP-020 publisher and 1 Hz baseline process model | separate `nv-stx-provider@cp-020` process; in-process in `nv-stx-lb` | Interim (M0 freeze, 6 November 2026): separate process with its own budget ("resource-bounded companion", MVP §16 L1141) | M0 (SEAM-18) |
| OD-DEP-27 | Do `nv-stx-lb`, `nv-stx-storage` and `nv-stx-kms` expose their own management listeners, or are they managed only through the agent (COV §2 L33 lists only node `/roles`, `/services`, start/drain/restart on the agent's router; SEAM-08 OD-RPC-13) | (a) agent-only via the local supervisor channel (§3.7), roles expose only their data/KMS listeners; (b) each role exposes its own management HTTPS listener | **Resolved** (31 Oct 2026) by SEAM-17 OD-MGT-14 (a) and SEAM-12 OD-NET-21 (1a): (a), one management surface through the supervisor channel, no management listener per role; the only role-side probe is nv-stx-lb's `lb.readiness` (SEAM-12 0x0012) for HAProxy | Closed |
| OD-DEP-28 | Is KMS colocated on a production LB/storage card a supported profile in M1? MVP §3 L218 says production KMS placement is dedicated by default and "combined LB/storage placement remains supported"; MVP §10 L682 calls KMS on a production storage/LB card "a separate, explicitly weaker trust-boundary profile"; M1 requires the dedicated KMS production topology (MVP §21 L1571) | (a) offer a labelled `prod-kms-colocated` profile from M1; (b) reserve the profile id, qualify it after M1, dedicated KMS only in M1 | **Closed: operator decision, 31 October 2026 (D16): (b)**, reserve the profile id; dedicated KMS only in M1; colocated production profile qualified after M1. The colocated KMS is not a production profile in the first release: M1 exit evidence names only the dedicated topology, and the weaker profile needs its own qualification and labelling; an interpretation of the architecture, MVP text unchanged | M0; closed 31 October 2026 |
| OD-DEP-29 | Cross-reference (31 Oct 2026): crate home of the per-role readiness record types and `NodeMode`, which L1/L2 consumers need (SEAM-11 OD-TOP-25, owned there; SEAM-13 §3.3 request; SEAM-17 §3.18.3) | SEAM-11 OD-TOP-25: (a) L1 `nv-stx-config`, re-exported by `nv-stx-runtime`; (b) generic report instantiated by the agent; (c) report in the agent | Interim (M0 freeze, 6 November 2026): (a), the same default as OD-TOP-25, adopted by this seam as the type owner in §3.11 and §3.21: `nv_stx_config::readiness` and `nv_stx_config::devmode::NodeMode`; values, wire tags and transitions stay SEAM-19's. Still open: (a) is the working assumption until the M0 freeze (operator decision, 31 October 2026 (D20)), so WP-D0-04 proceeds on (a), tagged with the OD ID in code, and WP-M0-23 confirms it | M0 (SEAM-11 closes OD-TOP-25 with SEAM-01, SEAM-19) |
| OD-DEP-30 | Build record for entrypoints that are not first-party Rust (`third-party-runtime` TiKV/PD/HAProxy, `native-dependency` such as the NVIDIA shim), which the SEAM-01 `build-record.v1` (cargo-shaped: `toolchain.rustc`, `lockfile_sha256`) cannot describe (opened 0.4) | (a) SEAM-01 adds an upstream-source build record (upstream URL, tarball SHA-256, signer fingerprint, recipe digest, configure flags, toolchain), bound by INV-DEP-51 like a Rust record; (b) a separate SEAM-19 `third-party-build.v1` record; (c) no record: production relies on provenance alone | Closed in draft (nv-stx review of #55, 1 November 2026, SEAM-01 owner): (a) as a **sibling** SEAM-01 record with its own schema ID, never by widening `build-record.v1`; SEAM-01 defines that schema, and `build.records[]` then names such records under the same INV-DEP-51 binding (binary digest equal to the entrypoint's). Until the sibling schema exists these entrypoints carry no record and production needs provenance. The OD stays open for these kinds | M0 (with SEAM-01) |
| OD-DEP-31 | Byte-canonical `.nvx` headers (opened 0.5): INV-DEP-53 fixes the padding and the tail, but `artifact-container.v1.md` §1 still ignores `uid`, `gid`, `mtime`, `mode`, `uname`, `gname`, `devmajor` and `devminor`, and fixes neither the octal spelling of the numeric fields (leading zeros, NUL or space terminator) nor the unused header bytes 500-511, so two different files can still share one digest through header bytes | (a) require the writers' exact canonical header (fixed values for the ignored fields, one octal spelling, zero unused bytes) and have the verifier compare every header with its canonical form; (b) keep those fields ignored and define byte identity as the digest-bound content only | Interim (M0 freeze, 6 November 2026): (a), recommended: it completes the XO decision of 1 November 2026 behind INV-DEP-53 (two files must not share one digest); recorded rather than decided because it widens that decision. Both writers (`tools/fixture-ref/nvx.py`, `nv-stx-package` `tar.rs`) already emit fixed values | M0 freeze |
| OD-DEP-32 | The host match for `generic-host` presets and BOMs (D35, §3.28.4): `ResourcePreset.card` is a `CardMatch` (part, PSID) and `PlatformBom.card` holds card facts, and neither can name a generic host | (a) a `HostMatch { host_class, instance_type: Option, cpu_model: Option }` beside `CardMatch` (one of the two required), and `PlatformBom` host facts (`host_class`, CPU model, kernel, glibc, instance type) beside the card facts; (b) a separate `GenericPreset`/`GenericBom` record | (a): one preset and BOM shape for both profiles keeps `check_fit` and preflight single. Code with D35 item 2 | DEV-0 on generic hosts (D35 item 2) |
| OD-DEP-33 | The §3.23 statistic for the idle core counters. nv-stx2's G2a A/A re-run (WP-M0-20; scored strictly per its pre-registration, 4876441 + e7baf8c; 10 pairs × 300 s, seed 20261104) differenced **host-wide** counters. It found RULE 3: 10 pairs cannot resolve ±1 % of an idle baseline for CPU (idle ≈ 0.00098 CPU-s/s; predicted 30-min relative half-width 114 %) or context switches (14.9 %); MemAvailable resolves. A relative bound on a near-zero baseline is meaningless, and the [ARCH] idle budgets are absolute (MVP §3 L196-L199) | (a) core counters judged on slice-attributed measurements against the absolute [ARCH] budgets, as a one-sample, one-sided 95 % upper bound (t(0.95; n − 1), 1.833 at n = 10), inconclusive when the margin exceeds 50 % of the budget, with `not demonstrated` reported apart from `not met`; the relative ±1 % paired comparison kept for workload throughput and tail latency only (MVP §3 L202); host-wide deltas as context, with an unattributed-load finding rule; pre-registered per-window background recording and a `NO DATA`-and-re-run threshold; (b) host-wide differencing with absolute bounds and a pair count sized from the A/A noise (about 50 pairs × 30 min for CPU on the measured host); (c) keep the relative ±1 % with more pairs | Interim (M0 freeze, 6 November 2026): (a): it is what the architecture states, §3.23's measurement column already names the slice counters, and it removes host background from the comparison instead of averaging it out. The windows and pairs stay at least the §3.23 numbers. Agreed with nv-stx2 (2 November 2026) and pre-registered before any further G2a run: PREREGISTRATION.md addendum 78857e137b3cd891cd71449b6b38cdb81ab0ba6c (reachable from `PR/wp-m0-20-g2a-prereg-original`) records (a), the 50 % floor (≤ 0.0005 CPU-s/s for CPU), the background thresholds of the §3.23 "Noise" row and ≥ 30 min × ≥ 10 pairs. Evidence: nv-stx2's A/A results, `evidence/runs/wp-m0-20-g2a-aa2-20261102/` (5738b7c4; the G2a record merged as #356): 300 s half-widths CPU 0.00273 CPU-s/s, ctxt 37.3/s, MemAvailable 10,483 KiB, all host-wide. If the merged text differs from the addendum, nv-stx2 writes a further addendum before any run. The text as merged adds two points to the addendum, both from nv-stx2's own review of this PR: the one-sided t(0.95) quantile named exactly, with the separate `not demonstrated` verdict; and busy defined without steal. So that further addendum is owed | M0 (WP-M0-20; confirmed at WP-M0-23) |
| OD-DEP-34 | How the core `.nvx` exposes the core executables to the §3.15 checks while its payload is the `.deb` (§3.16). Step 9 reads each manifest entrypoint's ELF bytes, but executables inside the `.deb` are invisible to it, so installing the `.deb` would install bytes the verifier never read (raised by WP-D0-02 slice A, 0.24) | (a) the core `.nvx` lists `nv-stx-agent`, `nv-stx-helper` and `nv-stxctl` as `entrypoints` (step 9 checks them) and also carries the `.deb` as a payload file; before installing, the bootstrap tool or the updater checks that each `data.tar` executable is byte-identical (SHA-256) to its verified entrypoint, and installs nothing otherwise; (b) step 9 reads the entrypoints from inside the `.deb`'s `data.tar` (the verifier gains an `ar` and a second tar parser); (c) the `.nvx` carries the install tree, not a `.deb`, and the bootstrap tool builds the `.deb` on the node from verified bytes | (a): the verifier stays as it is, every installed executable has passed step 9, and the cost is download size (the binaries twice, compressible per file with `zstd`). (b) puts a second archive parser in the verifier's trusted path; (c) makes the installed package differ from the bytes the builder produced and the publisher signed | DEV-0 (WP-D0-02 slice B, before the first signed core) |
| OD-DEP-35 | The form of manifest `target.bsp` entries (§3.15 "Version facts", 0.32). `PlatformFacts.bsp` is the BOM's `os.bsp` release (`4.16.0.14075` on fsp01 r2), while the reference fixtures and the package tests use the label `BF-BSP-4.16.0`, which step 5's exact match never pairs with it. So a real artifact naming `BF-BSP-4.16.0` is refused on fsp01 (fail closed: availability, not security) | (a) an entry is the node's `os.bsp` release exactly, as today; (b) a `BF-BSP-<x.y.z>` label matched on whole dotted parts against the release (`4.16.0` matches `4.16.0.14075`, never `4.16.01`), in both verifiers; (c) the agent reports a normalised `BF-BSP-<x.y.z>` fact, which changes the §3.27 preflight's one-snapshot value | Interim (M0 freeze, 6 November 2026): (a): exact match; no parse; the fixtures' label is a fixture value and a producer targeting fsp01 names its release. CT-DEP-11 `target-bsp-label-vs-bom-form` pins it | M0 freeze |
| OD-DEP-36 | Where nv-stx-lb's S1 audit spool lives (0.46). An lb card may have no data NVMe at all (ingress-only or frontend cards), `/var/lib/nv-stx` is on the boot SSD, and the storage spool moved to the data NVMe (§3.9 spool rule). Until this is decided the lb has no `audit-spool` kernel feature, `spool/lb/` is unused, and SEAM-08 §7's lb-side rejections are not audited | (a) a bounded boot-SSD spool under `/var/lib/nv-stx/spool/lb/`, recorded as an exception to D24's boot-SSD content list; (b) lb rejections forwarded to a storage spool over an existing channel; (c) a metadata-device spool where one exists, with (a) or (b) elsewhere | (b) where the lb shares a node with storage, else (a) with an operator exception: recommended, not decided | D9-4's lb-side audit, or M1, whichever is first |
| OD-DEP-37 | The bounded way out of a refused host-journal compaction (§3.20 **Compaction (0.44)**, "After a `Budget` refusal"; nv-stx's ruling (1) (b) on t3c-2). A compaction whose transient (the new snapshot, the `audit-` copy of every `0x0100` frame since the last snapshot and the marker segment) does not fit the total is refused with `Budget`; the transient only grows until a compaction succeeds, so a deferred compaction stays refused. 0.44 has neither a chunked compaction nor a recovery-tier or operator action that relieves it, so a node can stay fail-closed with no way out | (a) chunked compaction: cover only the longest prefix of closed segments whose transient fits, repeated (a protocol change: the marker segment's name `log-<S+1>` is taken when S is not the last committed seq); (b) a recovery-class or operator compaction whose transient may use a fixed headroom outside the three shares, accounted and audited; (c) the caller rule alone: compact before the next ordinary mutation whenever due (§3.20 "Trigger"), retry after a failure, and report a journal-share readiness reason (SEAM-11 OD-TOP-25) while one is refused | (a), with (c)'s cadence kept: the refusal is then bounded by one segment's transient, and the journal stays a store property until the caller exists | Before WP-D0-05 S4c-2d (the product caller of `compact()`) lands |

## 13 Change protocol

When this seam changes, the following change together in one commit or pull request (router skill
`nv-stx-seams`, guarding skill `.claude/skills/nv-stx-seam-deployment-runtime/SKILL.md`):

1. This document: bump **Version**, add a Changelog line, update affected INV/CT/OD rows (IDs are append-only;
   retired IDs are marked "Retired").
2. `crates/nv-stx-config/` (`SEAM_VERSION`, bootstrap/effective schemas, presets, BOM record, helper request
   types, `devmode::NodeMode`, the `readiness` record types), `crates/nv-stx-runtime/` (`SEAM_VERSION`, supervisor
   channel, readiness behaviour and the re-export of the `nv-stx-config` readiness types, exit codes),
   `crates/nv-stx-package/` (`SEAM_VERSIONS`, container, manifest core, DSSE, trust policy, verifier). Seam tagging
   convention (brief §4): `nv-stx-config` and `nv-stx-runtime` declare `[package.metadata.nv-stx] seams-owned =
   ["SEAM-19"]`; `nv-stx-package` declares `seams-owned = ["SEAM-19", "SEAM-16"]`; every consuming crate listed in
   the header adds `"SEAM-19"` to `seams-consumed`.
3. `services/nv-stx-agent/src/{journal,devmode,lifecycle,supervisor,footprint,upgrade,hardening,bom}/`, the helper
   binary, and every enforcement point carrying `// SEAM-19 INV-DEP-NN: <short reason>` (find with
   `grep -rn "SEAM-19"`).
4. `packaging/**` (units, slices, `sysusers.d`, `tmpfiles.d`, `.deb` recipe, supervision profile), and the
   `units` sections of role releases.
5. `schemas/config/**` (including `platform-bom.v1.schema.json`), `schemas/formats/artifact-*`, `schemas/formats/trust-policy*`,
   `schemas/formats/verification-record*`, `schemas/formats/host-journal*` with fixtures,
   `schemas/records/dep/**`, `schemas/telemetry/footprint-report*`, `schemas/errors/dep.v1.toml`.
6. `tools/xtask` (`dist` packaging), `tools/nv-stx-plugin` (`pack`), `tools/nv-stxctl` (local verbs),
   `tools/pdk-mcp` (read-only mode/supervision views), and the Claude Code `nv-stx-dev-*` skills when unit
   names, paths or the supervision profile change.
7. Neighbour seam documents when a shared item changes: SEAM-16 (manifest, worker placement, provider socket
   units), SEAM-17 (routes, SCC message set, MGT journal payloads), SEAM-23 (artifact kinds, epoch binding, CON
   journal payloads), SEAM-13 (re-entry, key stores, verifier processes, `IdentityFloors`), SEAM-14 (AUZ journal
   payloads), SEAM-18 (audit record bytes, reserve tiers), SEAM-08/09 (socket paths), SEAM-03/04 (data
   directories, provisioning), SEAM-26 (baseline, BOM, platform maintenance, NVP journal records), SEAM-01
   (crates, packaging directory, build record, `NodeMode` and readiness type homes), SEAM-12 (frontend-card, local
   sockets including `storage.broker.local`, listener registry rows), SEAM-11 (readiness record in node inventory,
   OD-TOP-25), SEAM-20 (`DEP_*` codes), SEAM-21 (`ResourceEnvelope` render), SEAM-22 (KMS card profile), SEAM-25
   (`billing.metering_enabled`). Any change to the §3.20 registry or framing updates every
   payload owner's citation of it. A change to the worker template, the slot map, the broker socket path or the
   polkit rule (§3.4, §3.5, §3.9; D-9) moves together with SEAM-16 §12.2 (the launcher, peer check and confinement
   controls) and the SEAM-12 local-socket registry row for `/run/nv-stx/workers/<uid>.sock`; settling the launcher's
   artifact form (SEAM-16 R-30) also brings its SEAM-01 §3.2/§3.6 row. A change to SEAM-01's build-record schema is
   followed at step 4 (`verify.rs` `BuildRecord`, `tools/fixture-ref/nvx.py`) and in `pack` in the same change, with a
   golden case for each new field value (the 0.6 → 0.7 lag on `artifact_kind` is why).
8. Rerun CT-DEP tests at the listed levels; contract changes rerun real consumers [ARCH] (PDE §7 L148).
9. This document never edits `PLANS/architecture/*.md`; a needed architecture change is recorded as an open
   decision until the architecture owner makes it.

## 14 Source trace

| Requirement or statement | Citation |
|---|---|
| BF4 production LB/storage; one-card BF3/BF4 development; 64 storage nodes; shared KMS on dedicated cards | MVP header L6; MVP §1 L10 |
| Built-in host uses ordinary host state storage; empty host management-ready, storage unavailable | MVP §1 L14 |
| Small signed core-only package, one enabled process, no data-plane init or unsolicited traffic before enrollment | MVP §1 L16 |
| Card-local development mode; SSH/OS supervision recovery; no debug service | MVP §1 L22 |
| BlueField must own or access disks without a host storage service | MVP §1 L48 |
| Numbers are proposed acceptance criteria | MVP §1 L50 |
| BF3/BF4 roles and qualification | MVP §2 L56-L57 |
| No x86/host/external DB/orchestration dependency; HAProxy tier; embedded ingress on DPU Arm only | MVP §3 L80-L82 |
| Shared trusted processes, isolated tenant execution | MVP §3 L155 |
| Service table (lb, storage, extension host, kms, adapters, TiKV, PD, verifier, agent, telemetry, CP-020, nv-stxctl) | MVP §3 L161-L173 |
| Signed Arm64 packages, systemd, no mandatory Kubernetes, separate core-only package, release/profile manifest | MVP §3 L175 |
| Extension host is shared code; baseline packages on the BlueField | MVP §3 L177 |
| Preinstallation goal, no resource commandeering, qualification | MVP §3 L181 |
| Core-only package contents and installation constraints | MVP §3 L183 |
| Dormant vs enabled-empty; bind only configured interface; identity on activation | MVP §3 L185 |
| One resident process, lazy runtimes, event-driven idle | MVP §3 L187 |
| Empty-core forbidden actions | MVP §3 L189 |
| Footprint targets and measurement framing | MVP §3 L191-L202 |
| Active profiles; streamed verification; serialize expensive work | MVP §3 L204 |
| Never weaken security to meet targets | MVP §3 L206 |
| Absent/dormant/enabled measurements; inconclusive rule | MVP §3 L208 |
| NVIDIA coexistence: one owner per resource; DTS in the baseline | MVP §3 L212-L214 |
| Separate supervised lb/storage; dedicated KMS default; development colocation | MVP §3 L218 |
| Deployment profiles table | MVP §3 L220-L228 |
| Single-DPU development qualification and budget contents | MVP §3 L230-L234 |
| Per-role readiness and restart state | MVP §3 L236 |
| Physical PDK card; bootstrap over SSH/SFTP; SSH/OS recovery | MVP §3 L240-L242 |
| `sudo nv-stxctl development enable`; development state rules; disable and re-entry | MVP §3 L244-L256 |
| Device admission baseline; three claim types; signed boot/update; verifier placement | MVP §3 L260-L282 |
| Common libraries, independent entry points, versioned compatibility | MVP §4 L288 |
| Tenant libraries never in LB/storage/KMS; matching-build linking; versioned C ABI | MVP §4 L302-L304 |
| Kit supplies core installation/update and deployment machinery | MVP §4 L306 |
| Immutable compiled bundles, production verification, development bypass recorded, no on-card compilation | MVP §4 L310 |
| Confined worker processes and lazy allocation; privilege classes | MVP §4 L312-L314 |
| DPU-owned storage qualification; host HBA fails | MVP §5 L355 |
| Paths are references; missing mount never written | MVP §5 L357 |
| Filesystem permissions/MAC, race-safe resolution | MVP §5 L359 |
| No per-namespace volume/database/service instance/node/device | MVP §5 L361 |
| Formatting needs explicit policy; filesystems never silently erased | MVP §5 L367 |
| TiKV resource gate; pin releases in M0; TCP/gRPC exception | MVP §6 L391-L397 |
| Lazy workers; no permanent VF per inactive namespace | MVP §6 L428-L430 |
| Public code cache never holds customer state | MVP §6 L490 |
| Strict retention restricts admin, boot/update, clock, key destruction | MVP §7 L554 |
| Clock rollback/uncertainty blocks expiry | MVP §7 L552 |
| Locked non-dumpable key caches | MVP §10 L643 |
| KMS only when needed; dedicated cards; boundary; sharing; custody profiles | MVP §10 L663-L674 |
| KMS state, members, independent recovery and unseal | MVP §10 L676-L680 |
| Colocated KMS on production cards is a weaker profile | MVP §10 L682 |
| Rust crypto providers; SBOM and advisory checks | MVP §10 L720-L724 |
| One-node development profile | MVP §11 L762 |
| Example management configuration keys | MVP §11 L783-L788 |
| 1+N lb pools; publisher on lb nodes; embedded reuse; no switch CPUs | MVP §12 L822-L826 |
| Stateless lb members; replacement without copying state | MVP §12 L852 |
| Drain ordering | MVP §12 L860 |
| Pooled lb service; same-DPU or separate BF4 | MVP §12 L866 |
| Ingress-only node not an execution candidate | MVP §12 L908 |
| Local IPC between independently supervised services; restart/drain independence | MVP §12 L934-L938 |
| Unique card identity key on first enabled start; registration command | MVP §15 L1017-L1023 |
| One logical console owner; console loss never unclaims | MVP §15 L1025 |
| Signed versioned desired state; previewable diff; reapplication is a new change | MVP §15 L1027 |
| Built-in host always supplies login, package lifecycle, diagnostics and `/v1/recovery`; bootstrap needs a prepared image | MVP §15 L1029 |
| Console delivery and independent card verification; no core registry client | MVP §15 L1033-L1035 |
| Pinned audited upgrades; drain-one-node appliance updates; operator-owned plugin consequences | MVP §15 L1079-L1081 |
| Rack publisher as a resource-bounded companion; single-DPU publisher; 1 Hz baseline placement | MVP §16 L1141-L1151 |
| No daemon per dormant namespace | MVP §16 L1171 |
| Bounded spools; audit reserve behaviour | MVP §16 L1195 |
| Replacement card enrollment and fresh evidence before configuration recovery | MVP §17 L1202 |
| Worker separation and topology-aware pinning; reserves under overload | MVP §18 L1230-L1237 |
| Embedded profile tests; combined profile tests | MVP §18 L1316-L1317 |
| Dedicated-KMS test: old-image/policy rollback refused; development KMS a different boundary | MVP §18 L1321 |
| Rollback/freeze protections for releases depend on trusted metadata/time/state | MKT §13 L667 |
| Development acceptance tests | MVP §18 L1335, L1350 |
| Optional-transform matrix; KMS removal | MVP §18 L1342 |
| Zero-plugin boot acceptance | MVP §18 L1354 |
| Core-only footprint qualification | MVP §18 L1358 |
| NVIDIA integration qualification | MVP §18 L1360 |
| Package/enrollment contract acceptance | MVP §18 L1362 |
| Namespace count per SKU | MVP §18 L1364 |
| BF4 production; no GPU needed; co-hosting gates | MVP §19 L1370 |
| Inventory distinctions; switch CPUs excluded | MVP §19 L1386-L1388 |
| Embedded-BF4 profile admission; no mandatory orchestration | MVP §19 L1392-L1394 |
| Signed systemd bundle by default; DPF/Kubernetes optional | MVP §19 L1396 |
| Tested matrix; BF4-only initial production pools; BF3 KMS separately qualified | MVP §19 L1408 |
| Built-in host duties, separation from providers | MVP §20 L1416 |
| No CP/disk/TiKV/KMS/RDMA/marketplace dependency; journal contents | MVP §20 L1418 |
| Management healthy while S3 false | MVP §20 L1420 |
| Signed compatibility manifest; no tenant dlopen | MVP §20 L1448 |
| Build order: zero-plugin host first | MVP §20 L1530 |
| Development tooling, SSH/OS recovery, failpoints, signed distribution | MVP §20 L1532-L1536 |
| NVIDIA adapters optional, no daemon | MVP §20 L1540-L1542 |
| DEV-0..DEV-4 | MVP §21 L1560-L1564 |
| M0 BOM, bootstrap, presets; freeze artifact/signature/ABI and enrollment | MVP §21 L1566 |
| M0, M1, M2, M3 deliverables and evidence | MVP §21 L1570-L1573 |
| M1 mandatory combined BF3 and BF4 development | MVP §21 L1580 |
| M0 stop/go | MVP §21 L1582 |
| All server services on Arm | MVP §22 L1592 |
| Lightweight core; zero-plugin operation; Rust-only plugins | MVP §22 L1667-L1674 |
| Core-only package for OEM staging; optional runtimes outside | MVP §23 L1736 |
| Compiled signed bundles; no compiler on production cards | MVP §23 L1744 |
| No debug daemon; SSH/OS restart preserves identity and mode | MVP §23 L1752-L1756 |
| No database/filesystem/daemon/deployment per tenant | ADMIN §1 L17 |
| Zero-plugin operation; host dependencies; always-available functions | ADMIN §1.1 L21-L32 |
| Node authority scope; local generation checks | ADMIN §1.1 L34 |
| Host journal contents, persistence and failure | ADMIN §1.1 L36 |
| Core upgrade operation | ADMIN §1.1 L30, L38 |
| Static schema inspection without providers | ADMIN §1.1 L40 |
| Management vs data readiness; no restart loops; error classes | ADMIN §1.1 L42 |
| Management supervisor separate from providers | ADMIN §1.1 L44 |
| Restricted host-maintenance session | ADMIN §1.1 L46 |
| Dormant staging; bind rules; actionable unsupported platform failure | ADMIN §1.2 L50 |
| Footprint inspection endpoints | ADMIN §1.2 L52 |
| Local resource policy; explicit network activity | ADMIN §1.2 L54 |
| Console registration and delivery; card verifies independently | ADMIN §1.3 L58-L74 |
| OpenAPI, desired vs effective state, audit, SSH evidence reconciliation | ADMIN §3 L95-L106 |
| System security routes incl. trust and upgrades | ADMIN §4 L140 |
| Rust-only precompiled packages; upload contract; limits | ADMIN §5.2 L196-L202 |
| Separate bounded management queues | ADMIN §8 L256 |
| Storage provisioning needs policy; upgrades and qualification manifests | ADMIN §9.3 L296, L305-L306 |
| `/v1/recovery` in the built-in host | ADMIN §9.4 L320-L322 |
| PDK on real cards; bootstrap; local-only mode change; preconditions; grants; recovery; re-entry; M1 acceptance | ADMIN §9.5 L328-L346 |
| Integration reports; lifecycle adapter; empty core polls nothing | ADMIN §9.7 L360-L368 |
| PDK requires real BF3/BF4; workstation builds | PDE §1 L11-L17 |
| BOM; empty-host needs; bootstrap; core-only artifact; registration; real stack; reset scope | PDE §2 L23-L43 |
| Development mode commands, entry, persistence, unsigned admission, debug builds, disable | PDE §3 L52-L68 |
| PDK console; no relay; SSH exception; session grant | PDE §4 L72-L76, L87 |
| Builds pinned; packages by digest; worker isolation; symbols; core channel; DMA during pauses | PDE §5 L105-L119 |
| DEV milestones | PDE §7 L141-L151 |
| Qualification, acceptance and footprint measurement | PDE §8 L157-L171 |
| TiKV/PD ARM64 artifacts need qualification | PDE §8 L176 |
| `.crate` is source; Rust-only; no install scripts | DIST §1 L9-L11 |
| Single target; worker confinement; failure outside the management host | DIST §1 L17-L23 |
| Build, sign, bundle bindings, signer/builder checks, no on-card fallback | DIST §2 L27-L41 |
| Development mode semantics, core-owned debug channel, debugger privacy, disable | DIST §2.1 L51-L65 |
| Core bootstrap and iterative deployment | DIST §2.2 L69-L73 |
| `/nv-dev-core` key authorization | DIST §3 L92-L94 |
| Console download, channel, chunks, staging rules, policy, offline bundles | DIST §4 L113-L123 |
| Deployment states; atomic activation; no invented rollback | DIST §5 L127-L140 |
| Routes; built-in host scope; M0 freeze; acceptance | DIST §6 L146-L155 |
| Built-in host owns descriptors; physical target; NVIDIA profiles add no dependency | CPD intro L9-L15 |
| Single target; off-card builds; development enablement; production tests not via development trust | CPD intro L19-L23 |
| Bootstrap path; recovery; debugging exposure; worker confinement | CPD intro L25-L31 |
| Zero-plugin host; minimal package; dormant vs enabled; local accounts | CPD §1 L35-L41 |
| Empty host dependencies and storage; providers outside the host boundary; profile installation | CPD §1 L43-L49 |
| Optional transforms; placement; pooled infrastructure | CPD §1 L55-L61 |
| KMS separate trust boundary; CP-023 not a host prerequisite | CPD §4 L162-L163 |
| Integration descriptors; vendor services outside the empty-core budget | CPD §4 L173-L183 |
| M1 and footprint acceptance | CPD §6 L249-L277 |
| Zero-plugin host; core-only package; dormant preload | MKT §1 L27-L31 |
| OCI/ORAS; Cosign/SLSA/TUF are distinct checks | MKT §2 L65-L66 |
| Built-in host outside extension classes; providers outside its failure boundary | MKT §3 L74, L82 |
| No KMS fleet without KMS features | MKT §3 L86 |
| Executor, lazy workers, no compile on production cards | MKT §3 L117-L123 |
| One target; containers optional; sandbox; resource bounds | MKT §5 L169-L188 |
| Manifest requests are not permissions; unknown required rejected | MKT §9 L493 |
| Registry distribution; signer/builder verification | MKT §13 L628, L661 |
| Host journal scope; lazy workers; restore behaviour | MKT §16 L712-L718 |
| Acceptance items 29, 31-34 | MKT §17 L769-L774 |
| Descriptor in the artifact; zero-plugin configuration API; journal contents | PCFG §1 L13-L15 |
| Application behaviour values | PCFG §2 L38 |
| Host routes; record scopes; mode/epoch read-only | PCFG §3 L56-L58 |
| Card verification policy; preview workers | PCFG §3 L81 |
| SDK/packaging; development; recovery; re-entry | PCFG §7 L193-L201 |
| Node roles/services/capabilities; footprint evidence; core upgrades | COV §2 L33, L56, L60, L62 |
| Zero-plugin state; local state contents; development mode; providers outside the host; footprint exposure and qualification | COV §3 L77-L91 |
| PDK on a dedicated drained card; adapters not core dependencies | COV §5 L136-L148 |
| One owner per resource; profile budgets; maintenance ordering | NVI §4 L142-L146 |
| DTS in the baseline; no clock servo; RShim never seized; no BFB flash at core install | NVI §2 NVI-06 L55; NVI-08 L67; NVI-11 L85 |
| Adapters without a second daemon; no autonomous discovery; preserve local recovery | NVI §3 L123, L138 |
| Baseline deployments without TEE/KMS dependencies; development mode excluded from confidential profile | CONF §1 L15; CONF §12 L465; CONF §15.1 L621 |
| TiKV production sizing warning | CHECK L228 |
| Node classes not conflated | CHECK L98 |
| Development card facts (BF3 B3220, OS, memlock, disks, services, clock, thermal) | brief §6 |
| Tenant local accounts never in the host journal | MVP §1 L18; CPD §1 L41; COV §3 L89 |
| Ingress may reuse embedded BF4; pooled backend infrastructure without shared authority | MVP §1 L36, L40 |
| Confidential contracts add no daemons in the MVP; implementations chosen at initialization | MVP §4 L318, L343 |
| Support matrix per exact card/BSP; secure boot limits; direct HSM on Arm64 without host shim | MVP §10 L686, L692, L734 |
| Card replacement order; runbooks for PD loss, DB corruption, total local-state loss | MVP §17 L1202, L1208 |
| Registered-memory formula; NVMe metadata isolation; cluster sizes | MVP §18 L1221, L1232, L1249 |
| Harness health gate, NO DATA, falsification without disabling security | MVP §18 L1282-L1291 |
| Compromised trusted service is a TCB failure; lb restart/replacement and rolling upgrade tests | MVP §18 L1299, L1309-L1310 |
| OEM BOM pinned per deployment; network-services node conditional | MVP §19 L1374, L1388 |
| No per-plugin web servers | MVP §23 L1716; MKT intro L9 |
| Qualification manifests cannot self-admit hardware | ADMIN §9.3 L306 |
| Missing hardware reported unavailable; no cron/shell/admin permissions for packages | CPD §5 L200, L238 |
| No interpreters/scripts as plugin runtimes; no workflow product on every BlueField | MKT §5 L178; MKT §10 L505 |
| One writable-device owner; no inference runtime in the tiny host; controller outage never transfers ownership | NVI §2 NVI-09 L73, NVI-14 L107, NVI-16 L119 |
| Qualification records never present a missing result as passed | COV §3 L75 |
| New server-side components need placement and resource qualification; no undisclosed host helper | FUTURE-FEATURES L207; FUTURE-AI-DATA-CENTER-PLAN §3 L45 |
| Zero unsolicited traffic, measured by systemd IP accounting with a positive control; IPAccounting on every nv-stx unit and slice, counters read per window (INV-DEP-67) | MVP §3 L200; DEV-0-REAL-FOUNDATION EX-D0-02 L160, WP-D0-04 task 11 L310, WP-D0-10 step 7 L539 |
| The storage S1 spool on a data pool, chosen deterministically from `audit_spool_pool` or the only pool, behind SEAM-04 §3.4's pre-write checks and `openat2` resolution, its budget reserved at open, and fail-closed; no lb spool (OD-DEP-36); the host journal's format 1 drop rule; the updater compaction's temporary file; the node spool as a second NVJ1 family; `JournalHeader` format 2 `kind` and the three readers' rule (§3.5 units, §3.9, §3.10, §3.20, §5, CT-DEP-57, CT-DEP-87) | MVP §16 L1195; MVP §3 L206; MVP §5 L357, L359; MVP §6 L460; operator decisions, 31 October 2026 (D24) and 1 November 2026 (D28 (a)); X10 rulings of 5 November 2026 (nv-stx; nv-stx3; nv-stx4); #708 reviews (nv-stx3 MED-1..MED-5, L6, L7; nv-stx MED-1, MED-3, LOW-1, LOW-4) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-19/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | initial draft for the M0 freeze. |
| 0.1 | 31 October 2026 | (verification pass): corrected misattributed [ARCH] citations (BF3 production status, artifact-signature algorithm recording, TiKV file placement, KMS stop order, epoch citations, PDK console host); fixed journal record type numbers in §3.15/§3.18; moved `nv-stx-verifier` onto admitted BlueField cards (new `mgmt-card` class, `frontend-card`, `console-host`, `prod-frontend` profiles); changed OD-DEP-03's default to explicit recovery (no automatic core revert); fixed unit sketches (`-` prefix on optional `ReadWritePaths`, `AmbientCapabilities` for the worker spawner, `LimitCORE=0`); removed overlapping CPU sets in the fsp01 preset; added §3.27 BOM record, the footprint measurement protocol, platform maintenance, card replacement, signing-step contract, INV-DEP-43..49, CT-DEP-43..53, OD-DEP-27..28; made the stage table explicit about what one BF3 with host-exported storage cannot prove. |
| 0.1 | 31 October 2026 | cross-seam audit fixes (same draft version; no ID renumbered). §3.20 is now the only definition of the host-journal layout, frame, encoding and registry (SEAM-17 §3.13 and others define payloads only): frame flags bit3 `batch_start`/bit4 `batch_end` with one-batch-per-mutation atomicity replacing the audit-first rule; deterministic CBOR for every state record, with `0x0100` carrying the exact SEAM-18 `nvstx.audit.v1` bytes; new records `0x8013 IdentityFloors`, `0x8023 EnrollmentClaim`, `0x8081 NodeDesiredConfig`, `0x0042 IdempotencyRecord`, `0x0043 ExternalEvidence` and SEAM-26 `0x80A0`-`0x80A3`, `0x00A4`-`0x00A5`; `0x8012` renamed `RecoveryPolicy`; `0x0061` covers node-scope sessions; revocation floors stay in `0x8013`/`0x8021`/`0x8032` as SEAM-17 §3.13.1 maps them; `TEL_AUDIT_RESERVE_FULL` with the SEAM-18 §3.9 tiers. §3.7 keeps the socket path, direction, `SO_PEERCRED` check and packetization, adds the per-launch `instance_token`, and defers messages, framing and versioning to SEAM-17 §3.21.1 (`service-control.proto`; the `supervisor.v1.proto` sketch is removed; `StopReady` and `FenceEpoch` requested there); message names in §3.11-§3.13, §3.17, §3.19 follow SEAM-17. §3.9 adds `agent/recovery.sock`, CP-020 local sockets, `providers/<cp>/nvpv.sock`, `keys/<role>/` stores and `verifier/{journal,signer}`; the per-worker `broker.sock` is removed (inherited socketpair on fd 3). Verifier split into signer and worker uids (`nvstx-verifier-worker`); groups `nvstx-recovery`, `nvstx-telemetry`; lb and frontend units get `CAP_NET_BIND_SERVICE`; `nv-stx-provider@.socket` units; `UnitOp::Reload`; conditional lb worker subtree and UID range (SEAM-16 OD-EXT-04 (a)). `DevelopmentEpoch` first value 1 (SEAM-02 §3.8); bootstrap example port 7443; step 6 reports `NET_BIND_ADDRESS_ABSENT` (`DEP_BIND_ADDRESS_UNAVAILABLE` removed); `DEP_NOT_READY`, `DEP_DRAINING` added; `schemas/errors/dep.v1.toml`; `ClaimClass::RuntimeObserved`; manifest `build` fields follow the SEAM-01 §3.16 build record; `expected_development_epoch` (OD-DEP-12); `Measured<T>` deferred to SEAM-17's wire shape; package-trust key renamed `TrustKeyRef`; CT-DEP-08/29/30 extended, CT-DEP-54..55 added. |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: supervisor channel follows SEAM-17 §3.21.1 (one protobuf message per packet, no `nvrpc/1`, no `nv-stx-rpc` in the agent; `Hello`/`HelloAck` carrying the `instance_token`, `Readiness`, `PrepareStop`/`StopReady`, `FenceEpoch`, `StatusQuery`/`FootprintReport`) in §3.7, §3.11-§3.12, §3.17, §3.19, §5, CT-DEP-54; `NodeMode` moved to `nv_stx_config::devmode` and the readiness record types to `nv_stx_config::readiness` (SEAM-13 §3.3; SEAM-11 OD-TOP-25 (a), new cross-reference OD-DEP-29), with an L0 home for `ArtifactDigest` requested from SEAM-02; `DEP_JOURNAL_UNAVAILABLE` and `DEP_STATE_BUDGET_EXHAUSTED` retired before first use for `MGT_LOCAL_PERSIST_FAILED`; `admin.sock` carries only the development verbs and `mgmt.sock` the other `LocalOnly` routes; `core enable/disable` is a direct systemd action; CP-019 broker socket `mdbroker/broker.sock` with group `nvstx-mdadmin` (SEAM-12 0x0026); provider rows, slice and account rule for NVIDIA adapters and authentication providers; providers bind only their SEAM-12 rows (CT-DEP-55); `HelperRequest` ownership field (SEAM-26 §3.8, CT-DEP-56); fit check adds activated vendor budgets and `NVP_INTEGRATION_UNFIT`; `ResourceEnvelope` render output; memlock = registered ceiling + SEAM-15 secret arena within the SEAM-09 §8 cap (lb 196 MiB, total 580 MiB); audit spool `spool/<role>/`; `[enrollment]` removed from `node.toml`; `empty-core@1` (`power-domain` kept as the MVP key); `billing.metering_enabled`; 2 GiB artifact maximum and SEAM-17 chunk bounds; SEAM-04 pool vocabulary and the fsp01 pool mounted under `/srv/nv-stx/pools`; `/v1/system/service-upgrades` for role upgrades; `mgt.recovery.reconciled` and `dev.os_action.reconciled` audit kinds; `servo_owner` validated against SEAM-26; rollback citations (INV-DEP-22); OD-DEP-20, -24, -25 made pointers, OD-DEP-27 closed; CT-DEP-57 added; `nv-stx-verifier`/`nv-stx-console` tagged as product-owner decisions. |
| 0.1 | 31 October 2026 | SEAM-16 mirror: §3.15 step 3 validates SEAM-16's `extension` object and `privileges` schema; step 8 runs SEAM-16's V8 (extension part) to V12 for `plugin`/`provider` artifacts (`EXT_PACKAGE_REJECTED` with subcode) and raises `DEP_PRIVILEGE_EXCEEDED` only for other kinds, before the preset fit; §6 splits the steps 5-6 row (`after_change`; kinds seeded in SEAM-20 §3.6); CT-DEP-58 appended. |
| 0.1 | 31 October 2026 | §3.7 and §3.11 mirror SEAM-17 §3.21.1: `Drain` `kind`/`stage`, `DrainProgress` `state`/`dma_fenced`/`unresolved` (`Drained` never empty-claimed, like `StopReady`), and the seven SEAM-26 §3.6 SCC additions; no ID renumbered. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (helper ownership field): `ProvisionPool`/`MountPool` carry `ownership: Vec<OwnershipClaim>` (formerly `ownership_proof: OwnershipProof`), as SEAM-26 §3.8 defines it. `OwnershipClaim { owner_ref, registry_generation }` is declared in `nv_stx_config::helper` from L0 types only, so there is no L1 → L2 edge. The request for an `nv-stx-types` home for `OwnershipProof` is withdrawn (§3.6; §11 SEAM-01, SEAM-02 and SEAM-26 rows). The helper rule and CT-DEP-56 now match each claim's `owner_ref` against the latest `0x80A0` record up to `journal_seq`; `registry_generation` is carried and never compared. No ID renumbered. |
| 0.1 | 31 October 2026 | (ArtifactDigest home): `ArtifactDigest` is declared in `nv-stx-types` (SEAM-02 §3.7b) and re-exported by `nv-stx-package` (`pub use`), recorded in SEAM-01 §3.4; the text form is fixed as `"sha256:"` + 64 lowercase hex; SEAM-16's release digest, SEAM-24, SEAM-26 and SEAM-13 use the same type; §3.14 and §11 updated. |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: SEAM-16 package-verification mirror (§3.15 steps 3 and 8, §6, CT-DEP-58); agent-only `nv-stx-provider-mgmt@.socket` (`provider-mgmt/<cp>/mgmt.sock`, SEAM-12 0x0063) for `nv-stx.mgmt-handler.v1` providers hosted by nv-stx-lb or nv-stx-storage (§3.2, §3.5, §3.9, §3.10 `LISTEN_FDNAMES`, §3.22, CT-DEP-55, §11); SCC `Drain`/`DrainProgress` fields, `ProductDispatch`/`ProductDispatchResult` and the SEAM-26 additions (§3.7, §3.11); helper `ownership: Vec<OwnershipClaim>` (§3.6, CT-DEP-56, §11); `ArtifactDigest` in `nv-stx-types` (§3.14, §11); SEAM-08 OD-RPC-18 default (b) cited in the §11 SEAM-08 row. No OD-DEP added, changed or closed; no ID renumbered. |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2: the §3.20 batch example now mirrors SEAM-23 §3.5.1 and SEAM-17 §3.17.2. `POST /v1/system/console-bindings` journals `ConsoleBinding` `0x8021` as `pending` with its `console_pairing` `0x8023` claim, and redeem moves that same record to `active` in one batch with `0x8020`, the `0x8013` update and audit. No record type, OD-DEP or ID changed. |
| 0.1 | 31 October 2026 | operator decisions D1-D23 recorded; OD-DEP-18 closed "one" and OD-DEP-28 closed (b) (reserve the profile id; dedicated KMS only in M1; colocated production profile qualified after M1) by D16, both interpretations with the MVP text unchanged; OD-DEP-20 closed with SEAM-04 OD-PF-20 (D5, D7). §3.2 agent row and §3.3 KMS placement cell and rule updated for D16 (`prod-kms-colocated` reserved, not offered in M1); §3.26 TiKV/PD row (boot SSD may hold development state, boot NVMe never repartitioned, D5) and data-pool row (NVMe-oF disk is accepted BF3 development storage, D7; eMMC may be wiped and formatted for testing under a provisioning policy, D5); §9 M0 and DEV-0 rows and §11 SEAM-04 row cite the closure (only BF4 must own its data drives, D7); OD-DEP-29 stays open with (a) as the working assumption (D20). Version kept at 0.1 (pre-freeze draft); no ID renumbered. |
| 0.1 | 31 October 2026 | operator decision D24 recorded (single card, 1 TB NVMe development storage); OD-DEP-20 closure (pointer to SEAM-04 OD-PF-20) restated with D24, which supersedes D5 for development data: the XFS pool and the TiKV/PD state both live on `/mnt/kingston1tb`, the boot SSD carries only the OS, installed software, packages, configuration and host journal, and the eMMC is never wiped as part of the plan. §3.9 adds the development-only `nv-stx-meta/{tikv,pd}/` subtree beside the pool root, updates the TiKV placement rule and adds the boot-SSD rule. §3.26 TiKV/PD and data-pool rows, §9 M0 and DEV-0 rows (card-owned-disk evidence is release-gate evidence that never gates DEV-0), and §11 SEAM-03 and SEAM-04 rows updated. Version kept at 0.1; no ID added, renumbered or retired. |
| 0.2 | 1 November 2026 | the on-card debugger is GDB via the channel (operator answer, 1 November 2026, /blockers; settles DEV-1 OQ-D1-05 and DEV-2 Q3). §3.14 admits `debug-tool` as a development-only third-party binary (GDB `gdbserver` built off card from pinned source, never on the card or from an OS package, `development_only = true`, development mode only, channel delivery only, installed under `dev/tools/<digest>/`, removed on disable). §3.6 adds `HelperAction::LaunchDebugger { debug_tool, target_pid, target_build, grant_id, io }` with its refusal rules (epoch, installed artifact, target inside `nvstx.slice` and never the agent/helper/updater, grant with `Attach` matching the loaded build, one tracer per target), stdio over an agent-owned FIFO pair (no socket), lifetime bound to the grant and orphan reconciliation at agent start. §2 and §3.2 rows split the channel path and the SSH core-stepping path; §3.21 disable removes `dev/tools/`; §3.22 names the channel-path grant check; §3.26 and §3.27 name `gdbserver`; §7 adds the stdio-only rule. New INV-DEP-50 and CT-DEP-59; no OD added, closed or renumbered. Ripple: SEAM-17 §3.18.4 (`dev.processes.attach` queues `LaunchDebugger`), version 0.2. After the SEAM-17 owner review (nv-stx3, #22): the FIFO relay carries `DATA` frames on the attach's SEAM-23 `REQUEST` stream only for that stream's lifetime and is not a resident debug relay (INV-CON-38); the debugger also stops when the attach stream ends, including on channel loss. |
| 0.2 | 1 November 2026 | (D25-D29 sweep, lane nv-stx as doc owner; editorial, version unchanged, no contract change): §3.26 OS row and the §9 fsp01 description name the D26 pin (Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39, BSP 4.16.0, DOCA 3.5.0098, 4 KiB pages); the §3.26 Thermal row (flagged on #22), the §3.23 Guards row, the §9 M0 row and CT-DEP-51 follow D25 (throttle-signal pull-back only, `card-guard` heartbeat timeout, non-thermal aborts give `NO DATA`, `throttled` runs excluded from statistics, no run-length cap, 24 h drift in scope); the boot-SSD rule (§3.9), the §3.26 TiKV/PD note and OD-DEP-20 add the development KMS state at `/var/lib/nv-stx/dev/kms` (D28 (a)); §9 notes GDB via the console channel (D29). Builder facts (Ubuntu 22.04/glibc 2.35) unchanged. |
| 0.3 | 1 November 2026 | dependent change for SEAM-18 0.2 (OD-TEL-11, lane nv-stx3), on top of the 0.2 above. §3.9 adds the `producers/<account>/boot-seq` layout row and a rule (the producer epoch counter is never authority, and loss gives a recorded reset); the nv-stx-lb and nv-stx-storage unit texts add their `producers/` directory to `ReadWritePaths`; and the §3.3 account table lists the directory for `nvstx-lb`, `nvstx-storage` and telemetry-producing providers. No ID added, renumbered or retired. `seam-catalogue.toml` and the `SEAM_VERSION` constants of `nv-stx-config`, `nv-stx-runtime` and `nv-stx-package` (and its `SEAM_VERSIONS` entry) move to 0.3. |
| 0.4 | 1 November 2026 | WP-M0-08 task 2, artifact-container part (E-03), drafted by lane nv-stx4 for nv-stx review, on top of the 0.3 above (drafted as 0.3 and renumbered when #29 took 0.3; content unchanged by the renumbering). §3.14: the `.nvx` v1 byte rules are made exact and normative in `schemas/formats/artifact-container.v1.md` (ustar with checksums, pax `x` only with `path`/`size`, directory entries now rejected, zero-only tail, `nvx-layout` exactly `nvx 1\n`, numbered signature entries, at most one envelope per type, zstd single frame and bounded decode, `total_size_bytes` = stored sizes); `manifest.json` must be I-JSON in its JCS bytes, so the digest is the SHA-256 of the entry. Manifest core: the `extensions` map (critical flag) resolves the conflict between `deny_unknown_fields` and "unknown optional field accepted" (§5, CT-DEP-12); `build.records[]` replaces `build_record_path`; the `provenance` field is retired before first use (provenance is the in-toto envelope); entrypoints must be AArch64 ELF. §3.15: envelope encoding, PAE, statement payloads, signature and key encodings, key IDs, the reserved `fixture-` prefix and `TrustPolicy.policy_class` (F83), the build-record binding, step 10 outcome rules, step 11 dirty-record rule and the step 12 time window. New INV-DEP-51, INV-DEP-52 and CT-DEP-60..62; CT-DEP-11 and CT-DEP-12 reworded. OD-DEP-07, -08 and -09 closed in draft (recommended defaults, made exact); OD-DEP-30 opened and, after nv-stx's review of #55, closed in draft as a sibling SEAM-01 upstream-build record with its own schema ID (not a wider `build-record.v1`). nv-stx's review also confirmed: directory entries rejected, a non-canonical manifest is a step 2 layout error, and development rejects a bad signature by a listed key. Added after the approval, found while building the Rust verifier: a zstd window cap of 8 MiB (bounded card memory) and a build record must conform to the whole SEAM-01 `build-record.v1` schema and be at most 64 KiB, each with golden cases. Added with the 0.4 renumbering: nv-stx's re-ack condition, a single-segment zstd frame whose content size (its window, RFC 8878 §3.1.1.1.2) is above 8 MiB is rejected, with the at-cap twin accepted; and the XO decision of 1 November 2026 that `DEP_DEPENDENCY_MISSING` is retry class `after_change` (§6; nv-stx registers it in `schemas/errors/dep.v1.toml`, which is not yet on main). Schemas `artifact-container.v1.md`, `artifact-manifest.v1.schema.json`, `dsse-artifact-statement.v1.schema.json`, `trust-policy.v1.schema.json`, `verification-record.v1.schema.json`; 47 golden cases in `schemas/formats/fixtures/artifact/` from `tools/fixture-ref/nvx.py` (F24). No Rust verifier in this change: it needs `ArtifactDigest` in `nv-stx-types` (WP-M0-07). Requests, not edits: SEAM-01 (the sibling upstream-build record schema of OD-DEP-30; `xtask dist` refuses a `fixture-` key, CT-WS-06) and SEAM-16 (OD-EXT-08 pointer follows these closures after PR #44). |
| 0.5 | 1 November 2026 | zero entry padding in `.nvx` v1, an XO decision of 1 November 2026, drafted by lane nv-stx4 for nv-stx review.<br>- Why: CT-EXT-07's falsification (#79) flipped a byte in the zero padding after `nvx-layout`, and both verifiers accepted the changed file under the same digest.<br>- §3.14 "Outer format" and `schemas/formats/artifact-container.v1.md` §1 rule 5 now require every entry's padding, a pax header's included, to be zero; a non-zero byte is `DEP_ARTIFACT_LAYOUT_INVALID` at step 2 (§1's existing code for archive rules; no new code).<br>- New INV-DEP-53, CT-DEP-63 (golden `nonzero-entry-padding` next to its positive `valid-unsigned-development`; the byte-flip falsification gains an entry-padding point) and OD-DEP-31 (open: byte-canonical headers for the fields §1 still ignores).<br>- The format stays `nvx 1`. This is a 0.x draft before the M0 freeze, no `.nvx` exists outside the repository, and both writers (`tools/fixture-ref/nvx.py`, `nv-stx-package`) already pad with zeros; the 47 earlier golden fixtures keep their bytes.<br>- Moving together: the Rust verifier (`tar.rs`) and the reference, `seam-catalogue.toml`, the `SEAM_VERSION` constants of `nv-stx-config`, `nv-stx-runtime` and `nv-stx-package` (and its `SEAM_VERSIONS`), the five schema headers and the 48 golden cases.<br>- Folded in (XO relay of #93 finding 2): the D25 `BomLimits` amendment.<br>- §3.27's sketch shows `BomLimits { published, abort: None }` as information only, as #93's BOM records it.<br>- A new §3.27 rule replaces any thermal abort or start bar with the §3.23 throttle-only rule. It states D25's pull-back signals, the `card-guard` heartbeat timeout, the non-thermal aborts and that there is no run-length cap.<br>- The never-defined `limits.thermal_abort_c` and `limits.nvme_abort_c` that M0 §9.2.10 task 1 expected here are retired before first use.<br>- New INV-DEP-54 and CT-DEP-64. No open decision changes. |
| 0.6 | 1 November 2026 | D-9, the SEAM-19 half of who switches a worker's uid. Drafted by lane nv-stx4 under the XO's GO; the SEAM-16 half is nv-stx6's #125 (§12.2 there).<br>- **Why:** W.3 (`evidence/runs/wp-m0-03-window-3-20261101/tierp-run.txt`) showed that OD-DEP-06 (a), a storage spawner holding only CAP_SETUID/SETGID, cannot switch the child's uid on the card: setresuid gets EPERM. The AppArmor userns restriction is the hypothesis.<br>- **New recommended default, OD-DEP-06 (d):**<br>- a root-owned template `nvstx-worker@<uid>.service` (§3.5) that systemd starts as the slot uid, in the new `nvstx-data-workers.slice`;<br>- a polkit rule allowing `nvstx-storage` only start, stop and kill of in-range instances;<br>- the §3.4 slot map with three independent range checks;<br>- the broker socket directory `/run/nv-stx/workers/`.<br>- **Storage:** `nv-stx-storage` loses `CAP_SETUID`, `CAP_SETGID` and `Delegate=`, so it holds no capability. The lb OD-EXT-04 (a) branch becomes a second template and gains no capability either.<br>- **Sign-off:** nv-stx (SEAM-01) signed off. Rejected: a helper verb, CAP_SYS_ADMIN, and an AppArmor `userns` profile for storage. The comparison is recorded in OD-DEP-06.<br>- **OD-DEP-06 stays open** until the next card window's kernel log (CT-DEP-68) proves the EPERM cause. The transient-unit refusal this route relies on is qualified there too (CT-DEP-65).<br>- **New IDs:** INV-DEP-55 and CT-DEP-65..68 (real-card, planned for that window; `NOT_AVAILABLE` until it is granted).<br>- **Other sections:** §3.2's worker row, §3.8's worker pool budget, §3.23's footprint paragraph (no worker unit at idle; polkitd as platform baseline, its presence to qualify), §9 DEV-2 and §11 (SEAM-16, SEAM-01) follow.<br>- **Moving together:** `seam-catalogue.toml`, the `SEAM_VERSION` constants of `nv-stx-config`, `nv-stx-runtime` and `nv-stx-package` (and its `SEAM_VERSIONS`), the six schema headers, `generated/dep.rs` (codegen) and the guarding skill. The registry README's OD-DEP-06 line and the open-decision schedule row change; no count changes, because OD-DEP-06 is still open. |
| 0.7 | 1 November 2026 | step 4 follows SEAM-01 0.6's `artifact_kind`, plus the D-9 follow-ups. Drafted by lane nv-stx4 for nv-stx review.<br>- **Why:** #146's test found that the Rust step-4 verifier's typed record (`verify.rs` `BuildRecord`) predated SEAM-01 0.6, so it refused every record with `artifact_kind`, `"bin"` included. That broke §3.15's "conforming to that whole schema" and CT-DEP-60's accepted positive. The F24 reference validates against the live schema and accepted both `bin` and `example`, so the two verifiers disagreed, and no golden case covered it.<br>- **§3.15 build-record binding and container spec §5:** the record conforms to the current SEAM-01 schema; `"example"` is refused at step 4 with `DEP_ARTIFACT_DIGEST_MISMATCH` in both modes (SEAM-01 INV-WS-50); `pack` refuses to produce one (#146).<br>- **New IDs:** INV-DEP-56 and CT-DEP-69, with goldens `build-record-kind-bin` (accepted), `build-record-kind-example` (refused) and `build-record-kind-null` (refused: a plain Rust `Option` would have read `null` as absent and accepted what the schema refuses; found in self-review) from `tools/fixture-ref/nvx.py`.<br>- **The reference** moves to `REFERENCE_VERSION 2` and `SEAM_VERSION 0.7`. Its `SEAM_VERSION` had stayed at 0.5 through 0.6. All 48 earlier `.nvx` fixtures keep their bytes; their expect files change only in `seam_version` and `reference`, with every verdict unchanged.<br>- **D-9 follow-ups (nv-stx's non-blocking notes on #129):**<br>- CT-DEP-68 gains the in-worker `setuid(0)`/`setresuid(0,0,0)` ⇒ EPERM deny line;<br>- CT-DEP-65's `StartTransientUnit` deny becomes a precondition, in the row and in the §3.5 worker-template rules;<br>- §11 SEAM-01 and §13 note that settling the launcher's artifact form (SEAM-16 R-30) brings its SEAM-01 §3.2/§3.6 row.<br>- **Editorial:** CT-DEP-65..68 were written in 0.6 with multi-line table cells, which break the §10 table in GFM. They are now single-line rows with the same content (plus the notes above), and CT-DEP-67 cites SEAM-16 T-04.<br>- **§13:** a SEAM-01 build-record schema change is followed at step 4 and in `pack` in the same change.<br>- **Moving together:** `seam-catalogue.toml`, the `SEAM_VERSION` constants and `SEAM_VERSIONS`, the six schema headers, `generated/dep.rs` (codegen) and the guarding skill. No open decision changes. |
| 0.8 | 1 November 2026 | (lane nv-stx2, WP-M0-03 part B; operator decision, 1 November 2026 (D32), correcting D25):<br>- **§3.27 thermal rule:** the boot NVMe's warning composite temperature time is a temperature counter, not a throttle signal. card-guard records it in every result (`nvme_warning`) and it never pulls a run back. The operator's words D25 claims to record: "keep a check on the thermal throttling. If it starts to throttle pull back, otherwise keep going. Don't arbitrarily throttle yourself based on the temperature."<br>- **Critical-temperature time** is drive protection: any growth aborts the run in every `on_throttle` mode, `stop` and `label` alike (XO, 1 November 2026). T2 time follows D31 (above the pre-window idle rate plus the margin).<br>- **CT-DEP-64** says the same: warning time alone never pulls back; critical time aborts in both modes.<br>- **Moving together:** `seam-catalogue.toml`, the `SEAM_VERSION` constants and `SEAM_VERSIONS`, the six schema headers, `generated/dep.rs` (codegen) and the guarding skill. No ID added; no open decision changes. |
| 0.9 | 1 November 2026 | CT-DEP-48 placement, drafted by lane nv-stx4 and approved item by item by nv-stx (SEAM-19 owner), on top of 0.8 above.<br>- **Why:** CT-DEP-48 named six package classes, but §3.15 did not say where each is refused, and two were refused nowhere: an ELF interpreter (or an entrypoint embedding one) and a cron entry.<br>- **Step 3:** the timer refusal (the existing `units[]` name rule) is now cited.<br>- **Step 8:** a `.path` trigger unit is within only the `core` kind's ceiling.<br>- **Step 9:** reads the entrypoint's own bytes within a bounded one-pass capture (256 KiB prefix plus `PT_DYNAMIC` ≤ 64 KiB; `crates/nv-stx-package/src/elf.rs`, matched in `tools/fixture-ref/nvx.py`). The verdict is decided when each file ends and the capture is dropped, so one capture exists at a time, within §3.23's 4 MiB of verification buffers. It refuses a foreign `PT_INTERP`, a `DT_NEEDED` interpreter runtime, and a malformed or uncaptured dynamic section. This binds every kind: a `third-party-runtime` is built without an embedded interpreter. The owner confirmed this with no per-kind exemption, and the §3.2 HAProxy row now says "no `USE_LUA`"; a future Lua need comes back as an OD-DEP row. A unit test shows 64 maximal entrypoints retain only 64-byte heads.<br>- **CT-DEP-48 row:**<br>- golden here: timer, script entrypoint, interpreter, plus the `.path` trigger;<br>- SEAM-16 V8/V9: the worker and listener classes;<br>- inert but not yet refused: cron (the payload-layout rule P3 waits on SEAM-16 §3.5);<br>- limits stated.<br>- **Goldens (7 new, 58 cases):** `systemd-timer-unit`, `path-unit-in-core`, `path-unit-in-data-service`, `dynamic-entrypoint`, `interpreter-needed`, `interp-custom-loader`, `dynamic-strtab-unmapped`.<br>- The reference moves to `REFERENCE_VERSION 3` and `SEAM_VERSION 0.9`. No existing `.nvx` changed; 51 expect files change only in `seam_version` and `reference`.<br>- **The interim step-8 refusal** of plugin/provider artifacts carries `// SEAM-16 INV-EXT-08`.<br>- **No open decision changes.** The `.socket` question for provider packages is left unchanged and separate.<br>- **§3.6 pointer row (requested by nv-stx):** the fs-UUID source is a pointer to SEAM-04 OD-PF-22 (recorded in SEAM-04 0.6, nv-stx5). Discovery reads udev `ID_FS_UUID`, the authoritative superblock read stays in the helper's provision, adopt and `MountPool` verbs (SEAM-04 INV-PF-22), and no new helper verb is added. |
| 0.10 | 1 November 2026 | (lane nv-stx2; XO decision from standing orders (D33), after card window 6 found the boot NVMe's root file system returning I/O errors and window 5's record showed the drive's `critical_warning` = 2 (bit 1, over-temperature) in every sample of the TiKV/PD fit while card-guard read no rule from that field):<br>- **§3.27 thermal rule:** every `critical_warning` bit other than bit 1 (bits 0, 2, 3, 4, 5 and any reserved bit, the last as `nvme-critical-warning-unknown-bit`; the inversion is the SEAM-19 owner's review ruling on #175) aborts the run in every `on_throttle` mode, checked on every smart-log sample before every other rule and at the baseline sample (a drive already degraded is not run on). Bit 1 is a temperature reading: recorded in every result (`nvme_critical_warning`: baseline, end, every bit seen, bit-1 samples) and never a pull-back, applying the operator's "Don't arbitrarily throttle yourself based on the temperature." T1/T2 thermal-management time stays the throttle signal.<br>- **CT-DEP-64** says the same: a bit-1-only series passes and is recorded; every other bit aborts in both modes (goldens for bits 0, 2, 3, 4 and a reserved bit).<br>- **card-guard** also ends its kernel-log reader on every early return (found while testing the baseline abort).<br>- **Moving together:** `seam-catalogue.toml`, the `SEAM_VERSION` constants and `SEAM_VERSIONS`, the six schema headers, `generated/dep.rs` (codegen), `tools/fixture-ref/nvx.py` `SEAM_VERSION` and the artifact expect files' `seam_version` (regenerated, `check` clean, `ct_dep_11`), and the guarding skill. No ID added; no open decision changes. nv-stx4's next SEAM-19 change takes 0.11 (CT-DEP-70, INV-DEP-57 claimed). |
| 0.11 | 1 November 2026 | the `debug-tool` package (WP-D1-05 task 5), drafted by lane nv-stx4 and ruled on by nv-stx (SEAM-19 owner), on top of 0.10.<br>- **Why:** the `gdbserver` `debug-tool` (operator answer, 1 November 2026, OQ-D1-05) could not be packed. The `build` block's three strings were defined only for first-party Rust, and SEAM-01's sibling upstream-build record (OD-DEP-30 (a)) does not exist yet.<br>- **§3.14 `build` row:** for `artifact_kind` `debug-tool` only, `records = []`, no `toolchain_rustc`, and the three strings are the recipe's commit on `main`, the upstream archive's SHA-256 and the recipe's SHA-256. Every other kind keeps today's meaning. No field, pattern or code is added, and the schema descriptions say the same. `third-party-runtime` and `native-dependency` wait for the sibling record.<br>- **§3.14 content rule:** the package carries the recipe and a projection of the build note, so the mapping is checkable from the artifact's own bytes. The builder refuses an upstream archive whose digest or signer differs. `version` is padded to SemVer.<br>- **Step 14 and INV-DEP-57 close a gap:** §3.14 called `development_only = true` mandatory for a `debug-tool`, but no step enforced it, so a signed `debug-tool` with `development_only = false` passed every step in production under a policy allowing the kind. Step 14 now refuses it in every mode with `DEP_DEV_ONLY_ARTIFACT`. This is a property of the kind, independent of the trust policy, and adds no code (owner ruling, 1 November 2026; step 3 was rejected as the placement).<br>- **CT-DEP-70** and goldens `debug-tool-development` and `debug-tool-not-dev-only`.<br>- **Superseded when SEAM-01's sibling upstream-build record lands:** that change migrates `debug-tool` to the record, and OD-DEP-30 now carries the pointer. No open decision is opened or closed.<br>- **Moving together:** `seam-catalogue.toml`, the `SEAM_VERSION` constants and `SEAM_VERSIONS`, the schema headers, `generated/dep.rs`, the F24 reference (`REFERENCE_VERSION 4`) and its fixtures, and the guarding skill. |
| 0.12 | 1 November 2026 | (lane nv-stx2; operator decision, 1 November 2026 (D34), relayed by the XO: "Yes, boot SSD only", after window 5's 47 bit-1 samples and window 6's root-file-system I/O errors on the same drive; XO ruling: the existing pull-back, resumed at run granularity, no SIGSTOP):<br>- **§3.27 thermal rule:** the boot SSD's `critical_warning` bit 1 is a throttle signal (`nvme-critical-warning-over-temperature`): `stop` pulls back, `label` labels; checked after D33's drive-failure abort; a run never starts while it is set (`StartFailed`, both modes). Every other temperature reading stays record-only.<br>- **Resume at run granularity:** `run-set` waits read-only (10 s samples, 600 s bound) for bit 1 to clear after a bit-1 pull-back or refusal, retries that item once, and stops as before if it does not clear or the retry ends on bit 1 again; the waits, their samples and the retry are in the set's `run-set.json`; a retry's files are written beside the first attempt (`<run_id>.retry`). Every other stop reason is unchanged.<br>- **CT-DEP-64** says the same.<br>- **Moving together:** `seam-catalogue.toml`, the `SEAM_VERSION` constants and `SEAM_VERSIONS`, the schema headers, `generated/dep.rs` (codegen), `tools/fixture-ref/nvx.py` `SEAM_VERSION` and the artifact expect files' `seam_version` (regenerated, only that field changes), and the guarding skill. No ID added; no open decision changes. |
| 0.13 | 1 November 2026 | (lane nv-stx2; XO, after the retro DEV gates of #137, #158 and #175 found a fail-open):<br>- **Why:** with the boot-NVMe smart-log unreadable at the start, card-guard recorded the source as `unreadable` and ran the workload with no NVMe rule (no T1/T2, D32, D33 or D34 rule), and the runner could still report `Pass`. The kernel-log and pressure sources already aborted; D25 lists "a guard source unsampled > 2 s = NoData" among the aborts.<br>- **§3.27:** one sentence states the fail-closed rule: an unreadable kernel log, pressure source or boot-NVMe smart-log at the start aborts before the workload (`source-unreadable`), a source going stale mid-run aborts (`source-stale`), and the runner gives no `Pass` unless `kernel-log`, `nvme-smart-log`, `pressure`, `devlink` and `units` all read `ok` (cooling, cpufreq and temperatures may be `not-exposed`).<br>- **CT-DEP-64** says the same.<br>- **Moving together:** the 0.13 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `generated/dep.rs`, `tools/fixture-ref/nvx.py` and the artifact expect files' `seam_version`, regenerated) and the guarding skill. No ID added; no open decision changes. |
| 0.14 | 1 November 2026 | the WP-M0-08 Gate A pass for SEAM-19, the core-bootstrap half. Lane nv-stx3 drafted it under lane nv-stx's rulings as SEAM-19 owner, following the M0 stage plan Gate A table (D20); it comes after 0.13 (#217). Sixteen ODs are closed, and each row keeps its recorded default text:<br>- **As recommended:**<br>- OD-DEP-02 (a): the updater installs the verified `.deb` with the OS package manager.<br>- OD-DEP-03 (b): no automatic revert; an explicit reinstall is refused below the anti-rollback floor.<br>- OD-DEP-04 (a): an unprivileged agent and a path-activated typed root helper/updater.<br>- OD-DEP-05 (a): agent-started role units, never enabled at boot.<br>- OD-DEP-10: deterministic CBOR.<br>- OD-DEP-11: TOML.<br>- OD-DEP-12: `development_epoch`, the same answer as SEAM-23 OD-CON-24 (#211).<br>- OD-DEP-13 (a): a root-only `admin.sock`; fail closed.<br>- OD-DEP-17: the storage extension host or the CP-023 process, never the agent; the SEAM-16 pointer OD-EXT-19 closes in SEAM-16's pass.<br>- OD-DEP-19: top-level `packaging/`, which SEAM-01 confirms.<br>- **Pointers to owning closures:**<br>- OD-DEP-24: SEAM-17 OD-MGT-05 (a) (#196).<br>- OD-DEP-25: SEAM-12 OD-NET-05 (a) (#206).<br>- **The default only, with the obligation flagged in the row:**<br>- OD-DEP-01 (a'): the per-OS apt signing and OS-image qualification stays an M0 obligation.<br>- OD-DEP-23: unified cgroup v2. fsp01 shows `cgroup2fs` (`evidence/runs/bf3-b3220-fsp01-bom-raw-20261101/`); per-OS qualification stays an M0 obligation.<br>- **Interim:** OD-DEP-21 at `WatchdogSec=60` with one ping per 30 s. DEV-0 code tags OD-DEP-21, and WP-M0-20 measures it against the wakeup target and revises it through the change protocol. This follows the pattern of SEAM-23 OD-CON-17.<br>- **By operator decision:** OD-DEP-16, decided by operator decision, 1 November 2026 (D29 (4), DEV-4 Q12). The production `nv-stx-console` targets x86_64 Linux on the off-card `mgmt-host`, which differs from the recorded aarch64 default; workstation targets stay for the PDK, and HA follows SEAM-23 OD-CON-01 (a). SEAM-23 0.3 corrects OD-CON-07 to the same decision; SEAM-01 OD-WS-09's console half is recorded in SEAM-01's own pass, and the verifier stays on admitted BlueField (OD-DEP-15). MVP §22 L1592 is not edited here.<br>- **Not closed:** OD-DEP-06 stays open for its card window.<br>- **Moving together:**<br>- `seam-catalogue.toml`;<br>- the `SEAM_VERSION` constants and `SEAM_VERSIONS`;<br>- the schema headers;<br>- `generated/dep.rs`, through codegen;<br>- `tools/fixture-ref/nvx.py` `SEAM_VERSION` and the artifact expect files' `seam_version` (regenerated; only that field changes);<br>- the guarding skill.<br>- No INV, CT or OD added, renumbered or retired; no journal record or ID kind touched. |
| 0.15 | 2 November 2026 | (lane nv-stx, D35 contract PR (a); operator directive D35 with XO decisions D35.1, D35.3, D35.4 and D35.5; D35.2 pending):<br>- **Why:** the operator added a second deployment profile, `generic-host` (MVP §24 L1766-L1781). This seam owns processes, placement and artifacts, so it holds the one definition every other seam cites.<br>- **§3.28 (new):**<br>- the profiles and host classes;<br>- the "BlueField exists" definition (a NIC with or without DOCA on a plain host is not one);<br>- one profile per node and per cluster;<br>- the generic-host roles, with the verifier and KMS development-only until D35.2;<br>- the install-time host-class match in both directions;<br>- the step 9 ELF checks keyed by the triple in both verifiers (`e_machine` 62 and `/lib64/ld-linux-x86-64.so.2` for x86_64);<br>- no NVIDIA code in generic artifacts;<br>- the separate `host` guard profile, with the card profile unchanged;<br>- the EC2 mapping and evidence protocol (Ubuntu 22.04, non-burstable types, instance store only and fail-closed device classification, EBS never a pool, evidence off before any stop, crash-consistency only, no power-loss claim);<br>- the evidence and stage rows (rows added, card rows kept). The status rule says nothing generic is deployable before D35 item 2.<br>- **Profile markers (each edit on its own line):** §3.1's forbidden-location sentence and its architecture-decision clause; INV-DEP-39, -45 and -47; the §3.23 Evidence row.<br>- **§9:** a generic-host rows paragraph.<br>- **Added:**<br>- INV-DEP-58 to -61;<br>- CT-DEP-71 to -74, all D35 item 2;<br>- OD-DEP-32 (the host match in presets and BOMs; recommended (a)).<br>- **Moving together:** the 0.15 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `generated/dep.rs`, `tools/fixture-ref/nvx.py` and the artifact expect files' `seam_version`, regenerated), the guarding skill, the registry's section 9 row for OD-DEP-32 and the schedule row.<br>- **Not done here:** the code rules tagged D35 item 2 are not implemented, and their CTs are not yet runnable. No BlueField rule is relaxed. |
| 0.16 | 2 November 2026 | (lane nv-stx2, host-guard PR #266; D35 item 2, R7/R-J):<br>- **§3.28.4:** the Data devices row names the EC2 mapping file `schemas/config/presets/ec2-generic-host.v1.toml` (new, SEAM-19 header; `instance_store_model_strings`, empty until EC2 phase 0, and an empty list makes no device eligible). The runner fills the host guard's list from that file only, and the EBS model is refused even when listed. The model is read through the namespace's own block device, `/sys/block/<ns>/device/model`, never from a controller named after the namespace index: native NVMe multipath breaks that mapping (nv-stx review of #266).<br>- **Implemented:** the separate `host` guard profile (§3.28.3) and the fail-closed classification (§3.28.4) in `nv-stx-testkit` (`card-guard` and the runner), with CT-DEP-73 and CT-DEP-74 as unit tests, both halves and falsified. The card profile is unchanged.<br>- **Moving together:** the 0.16 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `tools/fixture-ref/nvx.py` and the artifact expect files' `seam_version`, regenerated). No contract rule changes beyond §3.28.4's mapping-file sentence. |
| 0.17 | 2 November 2026 | (lane nv-stx3, #269, D35 item 2, the package couplings C1, C2 and C9; rulings of the SEAM-19 owner nv-stx, 2 November 2026; drafted as 0.16 and renumbered after #266 took 0.16, XO's order):<br>- **Why:** the verifier half of §3.28.2. Both verifiers (`nv-stx-package` and the F24 reference) must refuse a card artifact on a generic host and a generic artifact on a card, and still install an artifact of the node's own profile and triple.<br>- **§3.14 `target`:** gains the optional `deployment_profile` (`bluefield` \| `generic-host`, absent = `bluefield`); `triple` is a closed list of `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`; a `generic-host` target carries no `cards` and no `doca`. The content rule's `e_machine` follows the triple. The `artifact-manifest.v1` schema follows (`triple` enum, `deployment_profile` enum).<br>- **§3.28.2:** the `PlatformFacts` fields `deployment_profile` and `host_class` with their fail-closed consistency rule; the step 5 order; `platform_match` gains `deployment_profile` (always) and `host_class` (generic nodes), so the `verification-record.v1` enum gains both values and every card record now also lists `deployment_profile`; the step 4 build-record `deployment_profile` binding (`DEP_ARTIFACT_DIGEST_MISMATCH`); `e_machine` at step 5 and `PT_INTERP` at step 9, both keyed by the triple. The status paragraph records what 0.17 implements and what is still owed.<br>- **Recorded, not implemented:** §3.28.2 step 7 rule not yet implemented (D35 item 2).<br>- **Code and fixtures:** `manifest.rs` (`TargetTriple`, `DeploymentProfile`), `verify.rs`, `elf.rs`, every `PlatformFacts` constructor, `tools/fixture-ref/nvx.py` (reference v7) with two generated generic platform fixtures and a per-run `platform` key, new goldens for CT-DEP-71 and CT-DEP-72 and the build-record binding, the whole artifact set regenerated and stamped 0.17, and `ct_dep_11`.<br>- **Moving together:** the 0.17 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `generated/dep.rs`, `nvx.py`), the guarding skill.<br>- No INV, CT or OD added, renumbered or retired; no journal record, ID kind or error code touched. No BlueField rule is relaxed: every existing golden keeps its verdict. |
| 0.18 | 2 November 2026 | (lane nv-stx6, with SEAM-16 0.10; slot agreed with nv-stx after #269's 0.17, reviewed by nv-stx3). Step 3 (§3.15 row 3) now runs SEAM-16's half for `plugin`/`provider` artifacts in both verifiers. No SEAM-19 rule changes; the rows already named this check.<br>- **Step 3:** `privileges` against `$defs/privileges` and a present `extension` against `schemas/records/ext-package-manifest.v1.schema.json`; then any `required_features` entry and any critical `extensions` entry refused, since v1 defines none. Other kinds keep `privileges = {}`, refused at step 8 as before.<br>- **Step 8:** SEAM-16 0.9's V10 cross-field rules and V12 author-text rule join V10's class consistency and V12's `errors[]` checks. Step 8 still ends `EXT_CHECKS_NOT_IMPLEMENTED` while V8, V9 and V11 are not implemented.<br>- **F24 (a codec and its fixtures changed together, so the version moves):** the Rust verifier (`verify.rs`, through SEAM-16's typed `ExtensionManifest`) and the reference `tools/fixture-ref/nvx.py` (reference v8, written by its owner lane nv-stx4 from the rule text, independently of the Rust) change together. The `plugin-*` goldens are rebuilt on a complete `extension` object; the cases whose first failing check is now the schema move to step 3 (`DEP_MANIFEST_UNKNOWN_REQUIRED`); new goldens cover the step-3 checks and the new V10 and V12 rules. The whole set is regenerated and stamped 0.18.<br>- **Moving together:** the 0.18 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `generated/dep.rs`, `nvx.py`), the guarding skill.<br>- No INV, CT or OD added, renumbered or retired; no error code touched. Every non-extension golden keeps its verdict. |
| 0.19 | 2 November 2026 | (lane nv-stx6, with SEAM-16 0.11; slot agreed with nv-stx after 0.18, reviewed by nv-stx and nv-stx3). Step 8 (§3.15 row 8) now runs V8's extension part, SEAM-16 §3.6.1, in both verifiers.<br>- **Step 8:** for plugins and process providers, every entrypoint bound to a build record, no undeclared C++ runtime, every other `DT_NEEDED` in the glibc base set or declared by `soname`, no ELF or `#!` file outside `bin/` and `lib/`. Reads only row 9's capture and each file's first four decoded bytes; no new bound. Step 8 still ends `EXT_CHECKS_NOT_IMPLEMENTED` while V9 and V11 are not implemented.<br>- **§3.14 `config`:** the meaning of `schema_sha256` for extension artifacts (the packed `ReleaseDescriptor`'s `schema_digest` as bare hex, checked by SEAM-16 V9) and for other kinds (the schema file's SHA-256), nv-stx's ruling D2. No new check.<br>- **§3.14 `ArtifactKind` home:** declared and encoded in SEAM-02 §3.7c and re-exported by `nv-stx-package`, as `ArtifactDigest` is (§3.7b); SEAM-19 keeps the meaning, the set of kinds and OD-DEP-09 (nv-stx's ruling for nv-stx4's WP-D1-03 task 2 slice 3a, so that change needs no SEAM-19 bump or golden restamp). No rename, no wire change.<br>- **F24:** the Rust verifier and the reference `tools/fixture-ref/nvx.py` (reference v9, by its owner lane nv-stx4, from the rule text) change together. `plugin-*` goldens bind a build record to their entrypoint so they keep their verdicts; new goldens cover each V8 rule. The whole set is regenerated and stamped 0.19.<br>- **Moving together:** the 0.19 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `generated/dep.rs`, `nvx.py`), the guarding skill.<br>- No INV, CT or OD added, renumbered or retired; no error code touched. Every non-extension golden keeps its verdict. |
| 0.20 | 2 November 2026 | (lane nv-stx, SEAM-19 owner; XO order; agreed with nv-stx2, WP-M0-20 G2a owner):<br>- **Why:** nv-stx2's G2a A/A re-run, scored strictly per its pre-registration, found RULE 3, a method finding. The relative ±1 % criterion cannot resolve near-zero idle CPU (predicted 30-min relative half-width 114 %) or context switches (14.9 %) with 10 pairs. The [ARCH] idle budgets are absolute (MVP §3 L196-L199), and the ±1 % is an [ARCH] rule only for workload throughput and tail latency (MVP §3 L202).<br>- **§3.23 measurement protocol:** the Statistic row splits into "existing workload" (unchanged, [ARCH]) and "core counters" (OD-DEP-33 (a): slice-attributed absolute budgets, a one-sample, one-sided 95 % upper bound with the Student-t quantile t(0.95; n − 1) (1.833 at n = 10), inconclusive when the margin exceeds 50 % of the budget, `not demonstrated` reported apart from `not met`, host-wide deltas as context with an unattributed-load finding rule). The background rule's busy CPU excludes idle, iowait and steal, and the addendum is cited by the branch it is reachable from (`PR/wp-m0-20-g2a-prereg-original`); both are fixes from nv-stx2's review. A new "Noise" row adds the pre-registered per-window background rule with nv-stx2's first thresholds.<br>- **Added:** OD-DEP-33 (open, default (a), pre-registered as addendum 78857e1 before any further G2a run) and CT-DEP-75 (the core-counter statistic in the footprint scorer, both halves and a falsification).<br>- **Moving together:** the 0.20 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `generated/dep.rs`, `nvx.py` and the regenerated artifact goldens' `seam_version`); the README §9 and schedule OD-DEP-33 rows; the guarding skill.<br>- No budget value changes: the CPU, wakeup, memory and network targets keep their [ARCH] values. No INV changes and no error code is touched. Every golden keeps its verdict. |
| 0.23 | 3 November 2026 | (lane nv-stx4; XO GO "CoreUpgrade codec (0x8041)"; nv-stx owner rulings D1-D4 and (a)-(g), 2 November 2026, (f) confirmed 3 November; home agreed with nv-stx3; numbered after #437's 0.21 and nv-stx3's NodeMode 0.22, renumbered at merge in merge order):<br>- **Why:** the core-upgrade journal record `0x8041` had a Rust sketch and no bytes. nv-stx-agent's journal store needs one codec it can call, and a payload owner must publish its CDDL (§3.20).<br>- **§3.18.1 (new):** the version-1 payload. It is an `nvstx-dcbor-v1` map with uint keys 1-11, and the state code table (1-12, append-only, with the derived "Boundary passed" column) is owned here. Check name codes come from SEAM-17's partition order. `loaded_digest_after_restart` is required in `committing` and `completed` and optional in the three after-boundary failure states; in `activation_uncertain` a present digest is evidence, never a resolved outcome. `unsafe_boundary_passed` is dropped from storage, because it derives from `state`.<br>- **Other sections:** the §3.18 sketch and cancel rule now read the boundary from the state table. §3.20 cites `schemas/records/dep/host-journal-dep.v1.cddl` and the `nvstx-dcbor-v1` rule, and its registry row names the codec.<br>- **Added:** INV-DEP-62, a §5 note on `0x8041`'s `payload_version`, and CT-DEP-76.<br>- **Code:** `nv_stx_config::upgrade_record`, with the edge `nv-stx-config` → `nv-stx-dcbor` (SEAM-01, same PR). `upgrade_id` decodes through SEAM-02 `OperationId::from_bytes` (L1 → L0), so an all-zero ID is refused. That was nv-stx's #459 review, which cited INV-DM-24.<br>- **Fixtures:** the vectors and `tools/fixture-ref/core_upgrade_ref.py`.<br>- **Moving together:** the 0.23 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `generated/dep.rs`, `nvx.py` and the regenerated artifact goldens' `seam_version`) and the guarding skill.<br>- Every artifact golden keeps its verdict. No error code changes. |
| 0.24 | 3 November 2026 | (lane nv-stx, SEAM-19 owner; WP-D0-02 slice A, the core-only package; drafted as 0.21 and renumbered in merge order after 0.22 and #459's 0.23):<br>- **Why:** building the core-only package exposed a circular payload. §3.9 and §3.16 placed `share/release.json` and `share/release.dsse.json` in the dpkg-owned core tree, but the `.deb` is the `.nvx` payload whose manifest and DSSE name the `.deb`'s digest. The section also named only an `arm64` package, while §3.28.2 allows a `generic-host` x86_64 core.<br>- **§3.9 and §3.16:** the release manifest and its DSSE live in `/var/lib/nv-stx/core/<artifact-digest>/`, kept by the bootstrap tool or the updater, never in the `.deb`. The core tree carries one SBOM and one build record per binary (`share/sbom/<bin>.cdx.json`, `share/build-records/<bin>.v1.json`). The budget row is reworded to match.<br>- **§3.16 package details** [PROPOSED]: the Debian architecture follows the manifest triple (`arm64`, `amd64`); the `.deb` dialect (three uncompressed members, a `control.tar` with only `control`, root-owned sorted ustar entries at `SOURCE_DATE_EPOCH`, §3.9 modes, no debug files); installed bytes are the sum of `data.tar` regular-file sizes against the §3.16 budget rows, refused off card above them (CT-DEP-41 build half).<br>- **§3.4:** the core-only `sysusers.d` fragment declares `nvstx-agent` and the groups the agent joins; every other account and group comes with the release that uses it.<br>- **Added: OD-DEP-34** (open, default (a)): how the core `.nvx` exposes the core executables to step 9 while its payload is the `.deb`. Slice A builds no core `.nvx` until it is decided.<br>- **#437 review (nv-stx6), INV-DEP-01:** a dormant package must not act at boot. The core `sysusers.d` and `tmpfiles.d` fragments therefore ship under `/usr/lib/nv-stx/core/share/` for `prepare` at first enable, not in `/usr/lib/sysusers.d/` or `/usr/lib/tmpfiles.d/`, which the boot units scan; a dry run there created the directories and failed on the account. A `disable nv-stx-*` preset keeps preset policy from enabling a unit (§3.4, §3.9, §3.16). `package-core` binds `packaging/core` and `SOURCE_DATE_EPOCH` to the records' revision (HEAD equals it, the tree is clean, the epoch is its commit time).<br>- **Code:** `packaging/core/` (units, slices, `sysusers.d`, `tmpfiles.d`, supervision profile, example config), `nv-stx-build::deb` and `cargo xtask package-core` (SEAM-01 tooling). The §3.5 unit sketches carry trailing comments; systemd reads `#` only at the start of a line, so the shipped units put each comment on its own line.<br>- **Moving together:** the 0.24 stamps (catalogue, schema headers, `SEAM_VERSION` constants and `SEAM_VERSIONS`, `generated/dep.rs`, `nvx.py` and the regenerated artifact goldens' `seam_version`); the README §9 and schedule OD-DEP-34 rows; the guarding skill.<br>- No INV or CT added, renumbered or retired; no error code touched. Every golden keeps its verdict. |
| 0.25 | 3 November 2026 | (lane nv-stx4, WP-D1-03 task 4; XO GO; nv-stx owner ruling of 3 November 2026 on the R1-R7 table, with R1 and R4/R5 amended; numbered after #437's 0.24, renumbered at merge in merge order):<br>- **Why:** §3.18 and SEAM-17 §3.15 said that an interrupted core upgrade "reconciles by the digests actually loaded", but gave no rule.<br>- **§3.18.2 (new):** reconciliation by the loaded digest, a first-match table between `reconcile-table` markers.<br>- R1: a restart before the boundary fails the operation at once.<br>- R2: an active updater defers.<br>- R3: L == `to` goes to `committing`.<br>- R4: L known and not `to` fails after the boundary, with the DEP code taken from the updater journal.<br>- R5: L unknown is `activation_uncertain`.<br>- R6: in `committing`, the gate decides `completed`, `activation_uncertain` or defer.<br>- R7: settled states are left alone.<br>- It never reverts.<br>- **Added:** INV-DEP-63; CT-DEP-77 (run as SEAM-17's CT-MGT-74); and the §6 rows `DEP_UPGRADE_INTERRUPTED`, `DEP_LOADED_DIGEST_MISMATCH` and `DEP_INSTALL_INCOMPLETE`. These are free-text rows, like `DEP_ACTIVATION_UNCERTAIN`; `dep.v1.toml` registers only the codes SEAM-20 §3.6 classifies.<br>- **Code:** `nv_stx_mgmt_api::upgrade::reconcile` (SEAM-17 0.13, same PR), next to the §3.15 transition function it drives.<br>- **Moving together:** the 0.25 stamps and the guarding skill.<br>- No artifact golden changes its verdict. No registered error code changes. |
| 0.26 | 3 November 2026 | (lane nv-stx4, WP-D1-03 task 5; the follow-up of nv-stx's #492 review, choice (b); stacked on 0.25, renumbered at merge in merge order):<br>- **Why:** the gate's start had to survive a second agent restart. Otherwise a crash-looping new core resets its own gate.<br>- **§3.18.2 "Inputs":** the gate rule, of the two options the review allowed. It takes no persisted start: a process that finds `committing` has no start, and its gate is expired, never pending. Persisting the start would need `0x8041` `payload_version` 2 and a clock that survives a reboot.<br>- **Added:** INV-DEP-64 and CT-DEP-78 (run as SEAM-17's CT-MGT-75).<br>- **Code:** `nv_stx_mgmt_api::upgrade::committing_gate` (SEAM-17 0.14, same PR).<br>- **Moving together:** the 0.26 stamps and the guarding skill. No golden changes its verdict, and no error code changes. |
| 0.27 | 3 November 2026 | (lane nv-stx4, WP-D1-03 task 3a; nv-stx owner rulings U1-U5 of 3 November 2026; renumbered at merge in merge order):<br>- **Why:** the updater step journal was named in four places (§3.9, the §3.18 sequence, §3.18.2's `reached_installed`, §6), but it had no format, and `core/` is root 0700, so the agent could not read it.<br>- **§3.18.3 (new):** the updater step journal.<br>- U1: `core-updater/updater.journal`, root:`nvstx-agent` 0750/0640, read-only with `O_NOFOLLOW` and an `fstat` trust check.<br>- U2: record `0x8042 UpdaterStep` payload v1, under INV-DEP-62's strict rules.<br>- U3: the step table, between `updater-steps` markers, with `installing` durable before the package manager starts.<br>- U4: the fold.<br>- U5: the failpoint names.<br>- Compaction: only by the updater, and never while an upgrade is unsettled.<br>- **Other sections:** §3.9's layout gains `core-updater/`. §3.20's registry gains `0x8042`. §6's crash-recovery summary points to the new directory.<br>- **Added:** INV-DEP-65 and CT-DEP-79.<br>- **Code:** `nv_stx_config::updater_journal`, with no new crate edge. The core `tmpfiles.d` gains the directory.<br>- **Fixtures:** `tools/fixture-ref/updater_step_ref.py` and its vectors.<br>- **Moving together:** the 0.27 stamps and the guarding skill. No golden changes its verdict, and no error code changes. |
| 0.28 | 4 November 2026 | (drafted by lane nv-stx3 for WP-D0-05 S4b, HELD for nv-stx, the owner; nv-stx ruling of 4 November 2026; provisional, renumbered at merge in merge order):<br>- **Why:** a failed `write()` or `fdatasync()` may already have made a batch durable, so "nothing applied" is false for it.<br>- **§3.20 (mutation batch row), §3.15 step 15, the §6 intro and the §6 `MGT_LOCAL_PERSIST_FAILED` row:** all narrowed (step 15 and the §6 intro after nv-stx's #613 review; the §6 row also names a journal that cannot be opened, and §3.20 notes that a failed segment roll is conservatively unknown). The code covers only a batch refused before its first write. A failed `write()` or `fdatasync()` is SEAM-20 `ERR_OUTCOME_UNKNOWN` with a `ReconcileRef::Operation`; the journal turns `ReadOnly` (`AfterIoError`) and the restart replay decides.<br>- **Unchanged:** no ID, record type, owner cell or frame rule. SEAM-17 0.15 defines the `0x8023` payload bytes, and SEAM-20 0.22 makes the same narrowing.<br>- **Moving together:** the 0.28 stamps and the guarding skill. |
| 0.29 | 5 November 2026 | (drafted by lane nv-stx3 for WP-D0-04 tasks 1-2, the agent service main, HELD for nv-stx, the owner; nv-stx rulings Q1-Q6, P1, P2 and P3.5 of 4 November 2026; provisional, renumbered at merge in merge order):<br>- **§3.9:** the layout gains `share/presets/<name>@<revision>.json` and `share/bom/<bom_digest>.json`, dpkg-owned 0444, never under `/etc` and never named by a config layer. **§3.16:** the units row counts them inside its 2 MiB budget. No preset or BOM ships yet, so the production outcome of this version is exit 78 "preset … not found".<br>- **§3.12:** the agent's argv (`--config` or `--version`, else 64), the preflight's place (after step 2, before step 3 and `READY=1`), and the test-only `bed-probe-root` flags `--probe-root` and `--preset-dir`.<br>- **§3.27:** four rows: the preset → BOM binding (three preset members; four-way digest equality with `bom_digest` recomputed by `nv_stx_config::bom::digest_of`, never the file SHA-256); the probe sources; the `PlatformFacts.os` form with its one validator; the test-only card-facts file.<br>- **Code:** `nv_stx_runtime::exit` (the six statuses, one definition), `nv_stx_config::bom::digest_of`, `nv_stx_package::manifest::valid_target_os`, and the agent's `lifecycle::{serve, preset, probe}`. Full `ResourcePreset` validation and `check_fit` are owed to the §3.8 slice; `cpu_features` and the seven card facts have no source yet; the SEAM-18 tracing subscriber is owed; the systemd-start check is owed to WP-D0-04 task 4.<br>- **Unchanged:** no ID, record type, exit code, `DEP_*` code or unit. CT-DEP-28's exit-78 half and CT-DEP-43's process half gain off-card process tests (`services/nv-stx-agent/tests/`), never card evidence.<br>- **Moving together:** the guarding skill (the derived stamps follow from this fragment, SEAM-01 §3.21); SEAM-01 0.58 (the `bed-probe-root` seal, the agent's `tracing` edge). |
| 0.31 | 4 November 2026 | (drafted by lane nv-stx7 for WP-D0-05 S1b, HELD for nv-stx, the owner; nv-stx rulings of 4 November 2026 on the three S1b questions; 0.31 and CT-DEP-82 assigned by the XO; CT-DEP-80/81 are nv-stx4's):<br>- **Why:** SEAM-13's identity floors (record `0x8013`) carry the mode and `development_epoch` at the last floor advance, and they need SEAM-19's `NodeMode` in an L1 crate (SEAM-13 §3.3 request, OD-DEP-29).<br>- **§3.21 `NodeMode` in code:** `nv_stx_config::devmode::NodeMode` holds the states and tags only, with `from_code(u64) -> Option`. It is never written to SEAM-13 decision key 20 and is never a configuration key. It has no transitions. `DevelopmentModeRecord` and the `0x8050` payload stay this seam's own work package.<br>- **§3.21 floor reading of `0x8050`:** a journal without `0x8050` reads as `(Production, 1)` only with the SEAM-13 cross-check. Every `0x8050` batch carries the `0x8013` advance of mode and epoch. Whole-journal rollback is caught remotely.<br>- **§3.21 interim rule:** a `0x8050` payload no reader can decode latches the floor reader management-only damaged, and the journal stays writable. The DEP codec PR replaces this rule.<br>- **New ID:** CT-DEP-82, unit. It is the oracle between the new `node-mode` markers, cross-checked against SEAM-17 and SEAM-23.<br>- **Unchanged:** no INV, OD, record type, owner cell or frame rule.<br>- **Moving together:** the guarding skill. The 0.31 stamps (`nv-stx-config`, `nv-stx-runtime`, `nv-stx-package` and its `SEAM_VERSIONS`, the catalogue, every SEAM-19 schema header) come from the post-merge stamp PR (SEAM-01 0.57); the `.nvx` fixtures stay at 0.28 (XO ruling). |
| 0.32 | 4 November 2026 | (lane nv-stx, owner; XO order of 4 November 2026; the number 0.32 is final, confirmed by the XO in the MASTER_PLAN §2 register on 5 November 2026; it may land before 0.29-0.31, other lanes' numbers, under the consistent-prefix model):<br>- **Why:** step 5 read every version part with `parse().unwrap_or(u64::MAX)`. A node kernel or glibc fact that was empty or non-numeric in a compared part (`""`, `6.x`, `2.39ubuntu`, or `6.8-rc1` against a `6.9` minimum) passed every `kernel_min` and `glibc_max`, a fail-open target check (INV-DEP-12). The reference verifier raised on the same input. Both were proven red on the new goldens before the fix. The BOM kernel form `6.8.0-1030-bluefield` was not affected, because step 3 allows a two-part `kernel_min` only.<br>- **§3.15:** step 5's row, the new "Version facts" paragraph (release versions, the kernel release suffix, the glibc form, zero-padded comparison, exact OS/BSP/card/DOCA), and the `PlatformFacts` sketch comment.<br>- **Added:** OD-DEP-35 (the `target.bsp` form; default (a), exact match). There is no new INV or CT: the rule enforces INV-DEP-12, and CT-DEP-11's row gains the four goldens and the unit tests.<br>- **Code:** `verify.rs` step 5 (`release_version`, `node_kernel_version`, `node_glibc_version`, `version_le`). `nvx.py` reference v10 has the same parsers, eight platform files with one fact changed each, four goldens and a selftest table.<br>- **Stamps:** derived by `seam-stamp` from this fragment (SEAM-01 0.57, INV-WS-63); the `.nvx` fixtures' `seam_version` and `nvx.py`'s `SEAM_VERSION` stay at the stamped version (never derived; SEAM-01 §3.21's enablement gate decouples them). The guarding skill and its checklist move with this change. No existing golden changes its verdict, and no error code or ID is renumbered. |
| 0.33 | 5 November 2026 | §3.14: each `.nvx` golden fixture's `*.expect.json` `seam_version` is the SEAM-19 version of the tree, a SEAM-01 0.61 derived region: the stamp PR moves it with the catalogue, `tools/fixture-ref/nvx.py` writes the catalogue's value, and it is metadata beside the fixture, never in the `.nvx` bytes or their digest (lane nv-stx5; XO order of 5 November 2026; owner lane nv-stx). The fixtures and their digests are unchanged; F24 still holds: a fixture rewritten with its codec needs a SEAM-19 changelog fragment in the same change |
| 0.34 | 5 November 2026 | Q8, storage's C2 META host on the bed (lane nv-stx5; HELD; [PROPOSED]; the number is the XO's; placement accepted by lane nv-stx, owner, 5 November 2026, and by lane nv-stx7 as SEAM-13 owner, option (b)). **§3.10** adds one rules row for nv-stx-storage's two bed-only keys. (1) **`[metadata] bed_source`**, in storage's existing `[metadata]` table: the path of CP-019's `nv-stx.bed-metadata-source.v1` file (SEAM-03 0.26 §3.16 item (e)). It is accepted only in a `bed-config-source` build. Every other build refuses it as an unknown key, exit 78, under INV-DEP-41, and never ignores it: that covers `default`, `generic` and `bed-file-identity` alone. It is not an identity file, so it is not under `identity.files`. (2) **`identity.files.metadata_trust_bundle`**: a PEM path to the PD/TiKV server anchors, required whenever `metadata_cert_chain` is present, in `bed-file-identity` builds only. The trust rule itself is SEAM-03 0.26 §3.1's. SEAM-13 0.27 §3.15a is cited as the authoritative list of storage's `identity.files`, with no duplicate list here. The tests cover both halves. DENY: the default, generic and `bed-file-identity`-only builds each refuse `bed_source` with 78, and a `metadata_cert_chain` without the bundle is refused. PRESERVE: a `bed-config-source` build loads the key and CP-019 reads the file. The SEAM-19 skill's storage bullet is updated with this. No INV, CT, OD, unit, path, account, journal record or `DEP_*` code is added, and no [ARCH] statement changed |
| 0.35 | 4 November 2026 | IP accounting on every nv-stx unit (lane nv-stx4, WP-D0-04 task 11; the XO's allocations and rulings Q1-Q6 of 4 November 2026; HELD for nv-stx, the owner).<br>- **Why:** EX-D0-02 and WP-D0-10 step 7 measure dormant and unenrolled traffic as the `IPEgressPackets` delta of `nvstx.slice` after a positive control, and no unit set `IPAccounting=` yet.<br>- **§3.5:** a supervision rule "IP accounting": every nv-stx `.service`, `.socket` and `.slice` unit sets `IPAccounting=yes` in its type section, and `.path`/`.timer` units never do. A socket unit's traffic is its own (systemd.resource-control). The counters see IP sockets only, never RDMA. The core, storage, worker, helper and provider-socket sketches gain the line, the role sketches inherit it, and the slice tree note says every slice carries it.<br>- **packaging/core:** the agent, helper and updater services and all nine slices (`[Slice]`) set it.<br>- **§3.23 "Idle network":** every window reads the four counters of `nvstx.slice` and each nv-stx unit at its start and end, paired with the `InvocationID`, and reports the delta within one invocation. Anything else is `Unavailable`, never 0, and a zero claim needs a positive control first.<br>- **FootprintReport sketch:** `network_bytes` (SEAM-18 §3.30's field) gets its method, and the sketch gains `ip_egress_packets` and `ip_ingress_packets`. No SEAM-18 change (Q2, nv-stx3 to confirm).<br>- **New IDs:** INV-DEP-67, CT-DEP-83 (unit: the shipped core units) and CT-DEP-84 (real-card: positive control and a `PrivateNetwork=yes` negative, in a later window under its own go).<br>- **Owed:** the FootprintReport code (task 9), CT-DEP-84's card run, and the per-packet BPF cost on data-plane units.<br>- **Unchanged:** every other unit line, account, path and record type. |
| 0.36 | 5 November 2026 | (lane nv-stx4, WP-D0-04 task 9; XO allocation and rulings Q1-Q6 of 5 November 2026; merges after #653's 0.35): the §3.23 `FootprintReport` gets code, and the sketch follows it.<br>- **Code home:** `services/nv-stx-agent/src/footprint/`, a pure builder over a `FootprintSources` trait plus `HostSources` (`std::fs`, `/usr/bin/systemctl show` with a cleared environment and a fixed argv; no shell, no new dependency). The record is the agent's measurement; SEAM-17's `Footprint` view and SEAM-18 §3.30 render from it. When lb and storage answer `StatusQuery`, the pure builder moves to a shared crate as a refactor. There is no on-demand surface yet (no listener or supervisor socket), so 0.36 delivers the library and its tests; serving lands with the first surface, and the agent's argv is unchanged (0.29).<br>- **`FootprintState`** (§3.12 readiness sketch) has the five MVP §18 L1358 states (`absent`, `dormant`, `enabled_empty`, `active_management`, `enrolled_maintenance`), as SEAM-17 §3.11.1 writes them. A new `RunningState` holds the three a running agent can be in, and the report's `state` is built only from it (`From<RunningState>`), so the agent never reports `absent` or `dormant`. Both live in `nv_stx_config::readiness` (OD-DEP-29).<br>- **Sources** (all `nvstx-core.slice`, whose cgroup comes from its `ControlGroup` property joined to the cgroup2 mount in `/proc/self/mountinfo`): `memory.current`; `memory.peak`, the high-water mark since the slice started, not a per-interval peak (its `method` says so; missing on kernels before 5.19 means `Unavailable`); `cpu.stat` `usage_usec` and `io.stat` `wbytes` deltas, only within one `InvocationID` (parsed on its own, so `IPAccounting=no` blanks only the network fields); `/proc/self/smaps_rollup` for `rss_bytes`/`pss_bytes`; the apparent size of `/var/lib/nv-stx/agent` and its `log/`, walked without following links, any unreadable entry `Unavailable`; the network fields through 0.35's window rule. `wakeups` is `Unavailable` (`method-not-qualified`) until the M0 `perf` method; `installed_delta_bytes` and `package_cache_bytes` are `Unavailable` (`no-install-record`).<br>- **Never 0:** checked arithmetic only; a missing, unparsable or decreasing source is `Unavailable { reason }`; `io.stat` with no device line is a true 0 (the kernel lists a device only after its first I/O).<br>- **`interval`:** monotonic start and end in ms, wall start and end as `Rfc3339Millis`, and `wall_quality` `synchronized` (systemd-timesyncd's `/run/systemd/timesync/synchronized` exists) or `unknown`; `timedatectl` is not used. It is a report label only, never a SEAM-26 §3.22 clock-quality observation.<br>- **Sampling:** the cgroup files are read before each end's one `systemctl show` call (the child's cost lands after the end read); a `locate` call before the window reads `LoadState` and `ControlGroup`, each end re-reads `ControlGroup`, and a change is `cgroup-moved`. A report needs both clocks at both ends and a forward interval: otherwise there is no report, never an invented time. Monotonic times count from a process-local origin and compare only within one agent process; JSON carries them as decimal strings (SEAM-17's `u64` rule).<br>- **`platform`** is `PlatformFacts` serialized with its own field names (a `Serialize` derive in `nv-stx-package`; no decode path).<br>- **`core_artifact`** becomes `Known { digest } \| Unavailable { reason }`: no core install record exists yet. **`limits` and `active_peaks`** leave report v1 and return with role units and a preset in force, as `footprint-report.v2`.<br>- **Schema:** `schemas/telemetry/footprint-report.v1.schema.json` (with SEAM-18), checked against the serialized type by a test. `Measured<T>` is SEAM-17 0.17's JSON form.<br>- **Unchanged:** every INV, CT and OD. The builder's unit tests are not a CT; CT-DEP-06 is real-card and stays NoData. |
| 0.37 | 5 November 2026 | D9 EXEC slice E2a, the readiness bridge B (lane nv-stx5; [PROPOSED]; the number is the XO's; the code sets ruled by lane nv-stx, owner, 5 November 2026). **§3.11** fills in what the sketch's `DataReady` leaves open. Its rules table gains six rows: (1) `NotReady { reasons }` is the role's own preconditions and `Unavailable { dependency }` a failing external dependency, one shape per fact; (2) a configured role is never `Unconfigured`, so a storage role with pools not open is `NotReady { [PoolsNotOpen] }`; (3) only `Ready` is ready, and an unknown code is kept and never reads as ready; (4) nv-stx-storage's mapping from engine `Health` (`EngineStageNoWorker`, `EngineStageCapped`; a gone health source is not ready); (5) the **interim**: `DataReady` stays in the role's process, with `STATUS=` as display text only, until WP-M0-08 task 5 builds the supervisor channel; (6) the relation to SEAM-12's listener `ReasonCode` (same name where the meaning is the same, separate enums). A new "Readiness codes" block gives `ReasonCode` 1-5 (`engine_stage_no_worker`, `engine_stage_capped`, `pools_not_open`, `admission_not_current`, `clock_untrusted`) and `DependencyRef` 1-3 (`metadata`, `pools`, `kms`): `u16`, append-only, 0 invalid, snake_case wire names. Code: `crates/nv-stx-config/src/readiness.rs` (`DataReady`, `ReasonCode`, `DependencyRef`; the rest of the §3.11 sketch arrives with the supervisor channel). SEAM-11 is told of the set (OD-TOP-25 (a)); SEAM-12 and SEAM-17 are unchanged (no wire form yet). No INV, CT, OD, unit, path, journal record or `DEP_*` code is added, and no [ARCH] statement changed |
| 0.39 | 5 November 2026 | D9 E2b, lane nv-stx5. Version assigned by the XO; owner lane nv-stx reviews. All [PROPOSED], applying lane nv-stx's Q7 and Q8 rulings of 5 November 2026.<br>Q7 (§3.11): `UnknownCode` applies to both `ReasonCode` and `DependencyRef`. Their `Unknown` variant carries a private non-zero code that only `from_code` builds. "`from_code` maps every known code to its named variant, so `Unknown` never holds a known code, and an unknown code reads as not ready." `nv_stx_config::readiness` pins the first unassigned code of each set (6 and 4) as unknown and proves the newtype cannot be built outside the crate with a `compile_fail` doctest. No code or name is added or renumbered.<br>Q8 (§3.12 storage start): storage start writes nothing to a pool. A pool root is created only by adoption (SEAM-04 OD-PF-06; on the bed, its init tool), and "pools verified" is SEAM-04 0.13's `PoolLifecycle::open`. A missing `<mount>/nv-stx/` means the pool is not open (`NotReady { reasons: [PoolsNotOpen] }`): the start is not refused and the unit stays up. A configured mount that is not a real directory, or an `nv-stx` that exists but is not one, is still refused. The D9-1a plan's step 5 changes with it. No INV, CT, OD, code or unit changes |
| 0.41 | 5 November 2026 | WP-D0-04 task 3 slice t3b, the host journal's audit events outside a mutation (lane nv-stx3; HELD for nv-stx, the owner; [PROPOSED]; the number is the XO's, fragment only; nv-stx rulings Q6 (a), Q10-Q16 and the widened A4 (b), 5 November 2026; XO rulings X1 (no SEAM-18 text) and X2 (CT-DEP-85)):<br>- **Why:** SEAM-18 §3.7's interim J1 admission covers only events inside a mutation's batch, while `mgt.local_only.refused` records (S4c-2d) are not tied to any mutation, and the `audit-` segments that §3.20's layout gives them need compaction and a second seq space (t3c).<br>- **§3.20 interim (t3c closes):** an audit event not tied to a state mutation is its own one-frame batch (both batch flags and bit1) in the current `log-` segment with the next seq, `AuditRef` `Journal { node, seq }`. It uses the audit share only, never the reserve, is admitted at `normal`, `warn` and `mutation-floor` and refused at `recovery-floor` with `TEL_AUDIT_RESERVE_FULL`. The writer takes only a codec-checked J1 event scoped to `Node(<this node>)` and stores its exact bytes; any other event, and every event before the node has a `NodeId` (SEAM-18 defines no pre-claim J1 scope), is refused before any write. Compaction later moves the frame to `audit-` keeping its seq. The Batches paragraph and the `0x0100` registry row say so.<br>- **§3.20 Recovery row:** bit1 is set on exactly the `0x0100` frames; a CRC-valid frame that disagrees makes the journal `ReadOnly` wherever it is, inside an unfinished tail batch too (never truncated as torn), while a flag-consistent torn tail is still truncated.<br>- **§3.20 budgets row:** a recovery-class batch carries at least one `0x0100` record and at least one state record, or it is refused before any write with `MGT_LOCAL_PERSIST_FAILED` at every tier, so the only audit-only write admitted at a floor is the interim one-frame batch.<br>- **§10:** CT-DEP-08 gains the bit1 cases; new CT-DEP-85 (unit; CT-DEP-83 and CT-DEP-84 are claimed by lane nv-stx4).<br>- **Code:** `nv-stx-journal` (`frame::AUDIT_RECORD`, `recover::ReadOnly::AuditFlagMismatch`) and `services/nv-stx-agent/src/journal/store.rs` (`Store::append_audit_event`, `BatchClass::AuditOnly`, the recovery-batch shape check).<br>- **Unchanged:** no INV, OD, record type, frame field, flag bit, error code or [ARCH] statement; no SEAM-18 text (XO X1). The guarding skill gets a 0.41 note. The 0.41 stamps come from the train's stamp PR. |
| 0.42 | 5 November 2026 | WP-D0-04 task 3 slice t3c-0, the host journal's tier-change door and reserve cap (lane nv-stx3; HELD for nv-stx, the owner; [PROPOSED]; the number is the XO's (X3), fragment only; nv-stx rulings (b), T1, T2, Q-C1, Q-C2, Q-C3 and Q-C4 (a), and the MED-4 ruling on #680, 5 November 2026):<br>- **Why:** SEAM-18 §3.9 writes `tel.audit.reserve_tier_changed` "from the recovery floor", while the 0.41 interim refuses every audit-only event at `recovery-floor` and said the tier-changed event "gets its own path, never this one"; nv-stx's ruling (b) routes it through the journal's own writer behind a door the journal controls. The MED-4 reserve cap for `LocalOnly` batches was owed since #680.<br>- **§3.20 door paragraph (new):** the journal decides a crossing is pending from its own tier of the audit share against the tier it last announced, derived by one function over the committed frames (J1, `Node(<this node>)`, kind `0x000C0001`, `reserve` `HostJournalShare`) at open and after every commit and never persisted; several crossings collapse into one pair, and a crossing back to the announced tier leaves nothing pending. The event, built by the agent's audit writer, is admitted under the batch class `TierChange` (chosen by the journal from the decoded event) only when a crossing is pending and its from/to and reserve match, at every tier, the reserve under the cap; otherwise it is refused before any write, nothing pending included. A tier-changed event enters the journal only through the door. The 0.41 interim's "gets its own path, never this one" now points at the door.<br>- **§3.20 budgets row:** the only audit-only writes admitted at a floor are the interim one-frame batch plus the door; MED-4 and Q-C1: a `LocalOnly` or `TierChange` batch may use the reserve only while the reserve's own tier after the batch stays above its `mutation-floor`, so at least 10 % is left for recovery-class batches, which keep the whole reserve.<br>- **§3.20 `0x0100` registry row:** a tier-changed event only as the door's one-frame batch.<br>- **§10:** CT-DEP-85 (unit) gains the door, Q-C2, Q-C4 and MED-4 cases and their falsification; no new CT (the XO named none).<br>- **Code:** `services/nv-stx-agent/src/journal/store.rs` (`BatchClass::TierChange`, the door in `Store::append_audit_event`, the door-only check in `append_class`, `announced_after`, `Store::pending_crossing`, the cap in `admit_bytes`, and the Q9 `Store::audit_status` with its one reason constant, owed to the readiness surface of SEAM-19 with SEAM-11, OD-TOP-25, with no reason code registered, Q-C3).<br>- **Unchanged:** no INV, OD, record type, frame field, flag bit, error code or [ARCH] statement; no SEAM-18 text. The guarding skill gets a 0.42 note. The 0.42 stamps come from the train's stamp PR. |
| 0.43 | 5 November 2026 | WP-D0-04 task 3 slice t3c-1, the host journal's reserve-cap rule (lane nv-stx3; HELD for nv-stx, the owner; [PROPOSED]; fragment only, stacked on t3c-0's 0.42; nv-stx's #691 review MED-1, LOW-1 and LOW-2, its §7.8 `LocalOnly` shape ruling and its t3c-1 plan review, 5 November 2026):<br>- **Why:** under 0.42 the cap refused a `LocalOnly` or `TierChange` batch whenever the reserve's own tier after it was `mutation-floor` or worse, so a batch adding no reserve bytes (the door event fitting the audit share) was refused once earlier recovery batches had left the reserve at its floor (#691 MED-1). An event beside other frames of its batch could move the announced tier (#691 LOW-2). A `LocalOnly` batch of `0x0100` records alone was a side door for audit: audit-only bytes follow the audit class's own tier rules, yet such a batch could put them into the reserve and, with the MED-1 rule, write audit at `mutation-floor`.<br>- **§3.20 budgets row:** a `LocalOnly` or `TierChange` batch that takes reserve bytes (the reserve held after it exceeds the reserve held before; a roll's `JournalHeader` charged into a full journal share counts) is refused if the reserve's own tier after it would be `mutation-floor` or worse or if it would overrun the reserve; one that takes none passes the cap. A `LocalOnly` batch carries at least one state record, else it is refused before any write with `MGT_LOCAL_PERSIST_FAILED`.<br>- **§3.20 door paragraph:** the journal counts only a tier-changed event alone in its batch (both batch flags, as the door writes it); one sharing its batch never moves the announced tier.<br>- **§10:** CT-DEP-85 (unit) gains the t3c-1 cases (the zero-add door event, the roll-header edge, the torn door frame pending again, the event not alone in its batch at three positions, the `LocalOnly` shape at `normal` and at both floors, checked before the tier) and their falsification; no new CT.<br>- **Code:** `services/nv-stx-agent/src/journal/store.rs` (`spill_of`, the one formula of the reserve held, used by `admit_bytes` before and after a batch and by `Store::usage`; the cap `spill > held && (spill > reserve \|\| !above_mutation_floor(tier_of(spill, reserve)))`; the alone-in-batch filter in `announced_after`; the `LocalOnly` shape check in `append_class`, beside the recovery-batch shape check).<br>- **Unchanged:** no INV, CT, OD, record type, frame field, flag bit, error code or [ARCH] statement; no SEAM-18 text. The guarding skill's Q9 note now says that compaction frees only journal-share `JournalHeader`s, so the Q9 exit needs audit export (CP-006) and trimming. The 0.43 stamps come from the train's stamp PR. |
| 0.44 | 5 November 2026 | WP-D0-04 task 3 slice t3c-2, host-journal compaction with folding (lane nv-stx3; HELD for nv-stx, the owner; [PROPOSED]; fragment only, stacked on t3c-1's 0.43; nv-stx approved the plan rev 8 on 5 November 2026; nv-stx's ruling on Q-E1 (b) with constraints 1-3, accepted by the operator the same day; nv-stx's rulings on the `log-` marker, the `0x8060` rehash bound and the open rules; nv-stx's rulings (1)-(3) on the implemented slice (the compaction trigger and the state after a `Budget` refusal, rule 4's clause (iii), K4); SEAM-17 consent for the kind-4-only `0x8023` fold from nv-stx; SEAM-23 non-author consent from lane nv-stx7, sole-owner stand-in, with its three conditions; operator ruling q10 recorded; the XO's names: CT-DEP-86 new, CT-DEP-10 extended, this fragment; the XO's note that CT-DEP-85's surface changes):<br>- **Why:** §3.20 named compaction, snapshots and `audit-` segments, but nothing built them, so the journal share grew with every mutation and the 0.41 interim's out-of-mutation audit events stayed in `log-`. The [ARCH] Compaction row (MVP §3 L206) said security records "and their history floors are never dropped" without saying whether an older same-key copy is one; nv-stx's Q-E1 (b) ruling reads it as "keep the current security state and its rollback floors, plus every security event; older same-key copies may fold". A compacted directory must also never look empty to a 0.43 agent, which lists only `log-` files and would come up unclaimed.<br>- **§3.20 layout:** `snapshot-` (header at S, kept frames, tombstone runs; at most two at any crash point), the marker segment `log-<S+1>`, `.tmp-marker-<S+1>`, and `audit-` as built (written only by compaction, headerless, the exact `log-` bytes of the `0x0100` frames in (S_prev, S], read under the newest snapshot's header format, never deleted by compaction). The 0.41 interim paragraph's opening no longer says "until compaction exists"; compaction moves such a frame to `audit-` keeping its seq, bytes and flags, and the event is still written to `log-` first.<br>- **§3.20 audit-share status (new paragraph; XO ruling Q9 (a), nv-stx Q-C3 and Q-E4):** the status follows the tier and is never `Ok` at `mutation-floor` or `recovery-floor`: `FullNoExporter` with no exporter, `FullExportPending` with one (unreachable until CP-006); an exporter changes only the reason and the way out; text reasons only, logged once on entry and exit; compaction changes neither tier nor status.<br>- **§3.20 frame table, batches and rows:** bit2 only on a snapshot `0x8002`; the seq rule holds across the live run (snapshot header, tombstone seqs, `audit-` seqs and leftover gaps stated); the marker sets no batch flag; the `0x8001` row (header placement, `audit-` has none); the `0x0100` row (moved to `audit-` as built, never dropped or folded); the Recovery row points at the open rules and states nv-stx's ruling on the plan's Q-D5: a corrupt `audit-` file opens `ReadOnly`, while a file that cannot be read (an I/O error on a `log-`, `snapshot-` or `audit-` file or a journal directory) fails the open with `MGT_LOCAL_PERSIST_FAILED`, nothing changed and nothing latched, so the next start retries it; the open's Phase A reads (the two directory listings and the whole-file reads) log the file's name and errno class (`tracing::error!`, `f.file`, `f.errno_class`), while the open's remaining I/O errors (Phase B's directory listings, `load`'s stat, existence probe and append-open) fail closed without that log line until WP-D0-05 S4c-2d, which logs every open-time I/O error and makes readiness report a failed open; the Compaction row points at the new paragraph and keeps its [ARCH] tag; the budgets row names compaction as the reserve-relief action and charges its transient.<br>- **§3.20 Compaction (0.44), new:** the fold reading and its three constraints; `FOLD_ELIGIBLE` = `0x8013` (one key), `0x8023` kind 4 keyed (kind, `claim_id`), `0x8060` keyed `credential_id` and dropped only below the kept generation; an undecodable `0x8023` kind or `claim_id` is refused by `key` and by `check`'s refold (`key`'s refusal is defence in depth, ruling (3)); every other type Keep, `0x0061` included (q10), `0x8020` and `0x8021` Keep; `0x0100` moved, never dropped; owners are pure values (`key`, `may_drop`, `check`), refused outside the allowlist or twice for one type; the store-side post-condition before any write; kept frames verbatim (F4) and kept-frame and `audit-` equality; the `0x8002` payload v1 CDDL (also in `schemas/records/dep/host-journal-dep.v1.cddl`), snapshot runs at seq `last_seq`, coverage (0, S] with Σ`dropped`, the `log-` marker at seq S+2 with the same codec; the live-path order, steps 0-8, with the in-session orphan pass and the no-replace `hard_link`; the open's Phase A (two separate scans, damage scope), rules 0-5 and Phase B (truncate, tmp cleanup, action, orphan pass at threshold T); the fail-closed preconditions the rules add as built; rule 4's clause (iii) implied by (iv), the live run's scan and the marker's shape (no mutant, like (i)), with the check that catches each missing-frame class (ruling (2)); the 0.43-reader guarantee (complete from seq 1 or `ReadOnly`, never a silent reset); the trigger (compaction runs when `compaction_due()` turns true after a commit, at the latest before the next accepted ordinary mutation; the store does not enforce it; product caller WP-D0-05 S4c-2d, ruling (1) (a)); a deferred compaction over a full audit share is refused by the transient bound with `Budget`; the state after a `Budget` refusal (nothing written, valid, readable and writable, an identical reopen; the store keeps no memory of the refusal, so batches follow the budgets row alone: at the audit floor ordinary and `LocalOnly` batches are `TEL_AUDIT_RESERVE_FULL` by the tier gate, recovery and audit-only writes follow their tiers, below the floor ordinary batches stay admitted while they fit; nothing past a share, the cap or the total; ruling (1) (b)); the growth bounds: J ≤ 333,174 + T + P·k′·f + N_sessions·(f_entry + f_revocation) with T ≤ 271 B (four runs of ≤ 55 B and the marker of ≤ 51 B, from the codec), the transient ceiling S0 ≤ 2,411,546 B, about 4,415 (f = 273 B) or 2,053 (f = 587 B) sessions to the ceiling, ≤ HASH_PERMITS `0x8060` frames per (generation, policy change), frame sizes and counts ASSUMED.<br>- **§3.20 registry:** `0x8002` `CompactionTombstone` (DEP, critical), the next free type after `0x8001`; a pre-0.44 reader meets it as an unknown critical type and opens `ReadOnly`.<br>- **§10:** CT-DEP-86 (new, unit): folding, its DENY classes (a lowered monotone field, each event and Keep type claimed, a consumed claim to absence, unexported audit, a `0x8060` not strictly below, the mixed-kind and undecodable `0x8023` cases) and same-key PRESERVE, with the owners' checkers and reader folds as oracle and one mutant per DENY, its tests named. CT-DEP-10 extended: the compaction half (failpoints at every step, the W6 matrix for first and second compactions, the open rules 0-5, recovery across `log-`, snapshot and `audit-`, the refused deferred compaction, the frozen 0.43 oracle pinned at 12bfd9671 with the real 0.43 open's outcomes over 43 crash states and the real-0.43 golden file's path and text format), its tests named, and the falsification results that stay green (clause (iii), and (ii)'s "only marker segment" clause, caught by (iii)'s checks). CT-DEP-85 gains a (0.44) clause: a moved door frame keeps its flags and still announces, and the audit status is never `Ok` at a floor.<br>- **§12:** OD-DEP-37 (number assigned by the XO): the bounded way out of a refused compaction, which 0.44 lacks; default (a) chunked compaction with the caller cadence kept; decide before WP-D0-05 S4c-2d lands.<br>- **Code:** `services/nv-stx-agent/src/journal/store.rs` (`Store::compact`, `Store::compaction_due`, the three-kind open, `audit_frames()`, `Store::audit_status`), `services/nv-stx-agent/src/journal/fold.rs` (`FOLD_ELIGIBLE`, `FoldOwner`), `services/nv-stx-agent/src/journal/layout.rs` (the open's classification; every Phase A read of the open logged through `read_failed`, the open's other I/O errors failing closed unlogged until S4c-2d; the open reads each file whole, today's peak the three shares' file bytes, `AUDIT_BUDGET` + `JOURNAL_BUDGET` + `RESERVE_BUDGET` = 11,534,336 B; the streaming open (phase A frame by frame, peak buffer ≤ `HEADER_LEN` + `MAX_PAYLOAD`) and T11 (`ct_dep_08_open_streams_audit_in_bounded_memory`) green are preconditions of WP-D0-05 S4c-2d; S4c-2d does not merge without them (nv-stx ruling, 5 Nov 2026); S4c-2d's other merge conditions (nv-stx's review of t3c-2): every open-time I/O error logged, through one error mapping at the open's return, with a test per site; `load`'s `exists()` becomes `try_exists()?`; the S4c-2d plan lists F7/T11, OD-DEP-37, the compaction-caller rule and readiness reporting of a failed open), the owners in `identity_floors.rs` and `bootstrap_store.rs`, `crates/nv-stx-journal` (snapshot and `audit-` scans, the `0x8002` codec, `KNOWN_TYPES`), `schemas/records/dep/host-journal-dep.v1.cddl` (the `0x8002` payload). No product caller compacts yet (owed to WP-D0-05 S4c-2d).<br>- **Unchanged:** no INV; no frame field or flag bit; no error code; the [ARCH] statements keep their text; no SEAM-13, SEAM-14, SEAM-18 or SEAM-23 text. CT-DEP-08's row is untouched. The guarding skill gets a 0.44 note and its Q9 note is corrected. The 0.44 stamps come from the train's stamp PR. |
| 0.45 | 5 November 2026 | card-guard's critical-temperature watch (lane nv-stx2; HELD for nv-stx, the owner; [PROPOSED]; the number is the XO's, fragment only; operator decision, 5 November 2026 (D40): "keep an active watch on BF3 heat and terminate the test if temperature becomes critical", amending D25, D32 and D34 for the critical case; XO rulings of 5 November 2026 on the reading of D40, the fsp01 sensors and the nvme1 exclusion; the operator's 2 °C margin, "Operator answers, terminal /blockers, 2026-11-05 18:33", q5, relayed by the XO, replacing the XO's interim 5):<br>- **Why:** D25 made thermal run control throttle-only with temperatures "recorded, never judged". D40 adds a stop at the device's own critical threshold for every fsp01 BF3 run; the card's thresholds were read read-only on 5 November 2026 (mlx5 ASIC crit 91 °C, modules 70 °C, boot NVMe Composite CCTEMP 85.85 °C, ACPI zones 115 °C and 105 °C; nvme1 is the NVMe-oF controller at 0 K).<br>- **§3.27 critical rule (card profile):** every hwmon sensor and thermal zone is read once per second, keyed by name, device and label (never the hwmon index); the run definition carries the required `thermal_margin_c` (missing, negative or not finite is refused; 2 on fsp01, so the cuts are ASIC 89 °C, modules 68 °C, boot NVMe Composite 83.85 °C, zones 113 °C and 103 °C) and `thermal_rules` (`watch`, `exclude`, `covered-by`, each with its reason; first match wins; an unnamed sensor is watched; absent rules mean none). A watched sensor without a plausible crit, an uncovered `covered-by` sensor, two sensors under one key, no sensor or a reading already at its cut refuses the start. A reading at crit − margin, or a crit alarm, ends the run in every `on_throttle` mode: the workload's group is killed with no SIGTERM grace, the end is `Aborted` `thermal-abort` (source `temperatures`, `NO DATA`; no new label, so no SEAM-01 vocabulary change), the trip is recorded and a re-entry marker is written. D32's critical-composite-time growth keeps its trigger and also writes the marker. A watched sensor unread for more than 2 s aborts `source-stale`. NVMe `temp1_alarm` stays D34's bit 1. Re-entry: no run starts while the marker exists, or while the state directory cannot be read or take a write probe; `card-guard thermal-clear` removes it only after every watched sensor stayed below its warning point (exposed and plausible below the cut, else the cut) for `thermal_reentry_s` (600 s). Results record each sensor's rule, the margin, the hottest reading and the smallest headroom; samples record the hottest and the headroom. `temperatures` joins the required card sources; the runner's plan check refuses a card plan without the margin.<br>- **#703 review (nv-stx, CHANGES REQUESTED at 83214f12, comment 6654268649; XO conditions of 5 November 2026), folded into 0.45 before merge:** the sensors are read off the control loop by a reader thread, each reading stamped with the start of its read, and a watched sensor whose last value came from a read started more than 2 s ago (outstanding, never returning or late) or reading at or below 0 aborts `source-stale`; a loop pass not completed in 5 s ends `guard-stalled` (dead man: workload group killed, `result.json` written; armed for the loop only); the runner cuts a guarded stream at max duration + grace + 60 s + 30 s per stop unit; the required `thermal_required` classes (fsp01: ASIC, modules, boot NVMe Composite, ACPI zones) and the empty-watch refusal (`thermal-no-watched-sensor`, `thermal-required-unwatched:<pattern>`); a crit lowered during the run moves the cut; the marker's directory is synced after the rename; the `acpitz:*` rule's reason is the XO's ruling, conditional on the pairwise capture in `evidence/runs/seam19-acpitz-pairwise-fsp01-20261105/` (met: 16 pairs, 1:1, equal). The #703 DEV gates added: a card definition may add a class but never drop or widen the card's; the watch goes on through the SIGTERM grace (a trip there kills at once and ends `thermal-abort`); the dead man also stops the run's units (bounded) and writes the re-entry marker, the marker first, and a wedged pass that comes back waits for it before the run ends; results record the longest sweep (`thermal.max_sweep_s`), the dead man's too. nv-stx's re-review at dcc110a30 (comment 6657011824) added: the `devlink` and `systemctl show` captures run off the loop, one thread per kind, stamped at the start of each read and stale after 2 s (a capture over about 1 s fails closed; `capture_max_s` records each kind's longest); the temperatures are judged every loop pass; the post-loop unit stops are bounded (25 s) and still watched, and a sensor stale in the SIGTERM grace, the unit stops or a blind stretch the reader saw after the loop (the SIGKILL wait, the IP readings) turns a `Completed` end into `source-stale` and is recorded as `temperatures: stale-after-loop` for every end; the parent of every state directory card-guard creates is synced. Owed: the marker under the run account's home; a sensor hotplugged mid-run is not watched; the excluded `nvme1` input is still read.<br>- **Amended, not removed:** §3.23 Guards, §3.26 Thermal (the October idle range kept as history, the 5 November readings and cuts added), §3.27 (the required-source list), §3.28.3 (card list; the host profile has no critical rule), §9 fsp01 note and M0 row, INV-DEP-54 (devices' own thresholds only), CT-DEP-51 and CT-DEP-64 (no stop for a temperature below the cut).<br>- **New:** INV-DEP-68 and CT-DEP-88 (16 mutants; drafted as CT-DEP-86, renumbered at the merge with 0.44, which took 86 first). No OD, error code, record type or [ARCH] statement changes.<br>- **Code:** `nv-stx-testkit` `guard` (`RunDefinition::{thermal_margin_c, thermal_rules, thermal_reentry_s}`, `ThermalRule`, `resolve_thermal`, `thermal_trip`, `GuardResult::thermal`, sample fields), `runner` (`REQUIRED_GUARD_SOURCES` gains `temperatures`; `validate_plan`), the `card-guard` example (`sys::thermal_readings`, the watch, `thermal-clear`); the 34 committed card definitions and their three generators read `tests/benchmarks/m0/card-guard-thermal.v1.json`.<br>- **Owed elsewhere (numbers from the XO):** SEAM-01 §3.20 (L1829, L1903), SEAM-10 (L1215, L1433) and SEAM-26 (L1560-1561) still restate D25's throttle-only rule. The 0.45 stamps come from the train's stamp PR. |
| 0.46 | 5 November 2026 | X10a, the node audit spool (lane nv-stx6; XO assignment and IDs of 5 November 2026; nv-stx approves as SEAM-19 owner, nv-stx3 as co-owner, nv-stx4 for the updater journal header; plan `PLANS/implementation/notes/X10-seam18-0.15-audit-admission-plan.md` §6 and §12 item 8; HELD; [PROPOSED]), with SEAM-18 0.15.<br>- **The spool moves off the boot SSD (§3.9).** The storage S1 spool moves from `/var/lib/nv-stx/spool/storage/` to `nv-stx-spool/storage/` on the data NVMe, beside the SEAM-04 pool root and never under it (D24). The spool pool is chosen deterministically: the pool whose mount the new storage key `audit_spool_pool` names (§3.10; a mount path equal to one of `pools`), else the only pool; several pools and no key refuse the configuration; never by list order. An unavailable spool mount fails closed: work needing S1 audit is refused and readiness reports it.<br>- **Revision 2 (the #708 reviews of nv-stx3 and nv-stx):** the placement is nv-stx's ruling as made: the first text's "metadata device first" clause, which no ruling made, and "the recorded filesystem" are removed. Before creating anything storage runs SEAM-04 §3.4's pre-write checks (XFS, mount ID, fs UUID, `POOL.desc`), so an unmounted mountpoint gets no spool, and resolves `nv-stx-spool/` and `nv-stx-spool/storage/` with `openat2` (`RESOLVE_BENEATH`, `NO_XDEV`, `NO_SYMLINKS`) from the verified mount; storage creates both, `nvstx-storage` 0700. The 256 MiB budget is reserved at open; its mechanism (`fallocate`, or pool capacity admission) is owed against SEAM-04 and SEAM-21, neither edited here. An unavailable spool refuses with `ERR_DEPENDENCY_UNAVAILABLE` until SEAM-18 registers its §6 `TEL_AUDIT_UNAVAILABLE` (owed), never `TEL_AUDIT_RESERVE_FULL`, and readiness names the absent mount. The `ReadWritePaths` claim is corrected: `/srv/nv-stx/pools` already covers the spool, and the confinement is the resolution rule. A spool segment is linked without replacement (`RENAME_NOREPLACE` or `link`); its names, boot and seq rule are SEAM-18 §3.8's. §3.20: "Older readers" is corrected (no pre-X10b reader decodes the `0x8001` payload, `recover.rs` L122 and `updater.rs` L200 check the type only, so the three-reader separation starts at X10b); each segment's header is judged alone and mixed format 1/format 2 host-journal directories are normal; `audit-` files are kind 1; `created_seq` equals its header frame's seq; the host journal's format 1 drop rule (nv-stx's ruling): release N rotates a format 1 active segment at agent start and compacts, N+1 may refuse format 1, and a release that refuses it fails closed with a typed DEP code naming the file (owed to nv-stx's SEAM-19 follow-up beside `DEP_CONFIG_INVALID`), with an owed DENY/PRESERVE CT pair. §3.18.3's compaction states its temporary file (same directory, opened with `O_CREAT`, `O_EXCL`, `O_NOFOLLOW` and `O_CLOEXEC`, root:`nvstx-agent` 0640), leftover cleanup, `accepted` only after the directory `fsync`, and the compacted file's seqs (header 1, records renumbered). `journal_header_ref.py` gains format 1 refusals (an extra key, a 15-byte `node_id`). Carried to X10b: a CDDL validator for the header vectors, and renaming the `.v1` vectors file that holds format 2 headers. The storage-config doc comment and this seam's skill name the spool as storage's second subtree.<br>- **The lb spool waits for OD-DEP-36 (new).** `spool/lb/` stays as an unused row, the lb unit loses its spool path, and SEAM-08 §7 names the lb-side rejections that are not yet audited. CT-DEP-57 and the §11 SEAM-18 row follow.<br>- **§3.20: the node spool is a second NVJ1 family.** It uses only the frame, both CRCs, the Append rule with the directory `fsync`, torn-tail truncation and `ReadOnly` on mid-file corruption, with `0x8001` and one-frame `0x0100` batches. It has none of the host journal's budgets, batch classes or compaction.<br>- **`JournalHeader` format 2 adds key 4 `kind`:** 1 host journal, 2 node spool, 3 updater step journal. The host reader accepts format 1 or kind 1, the spool reader only kind 2, and the updater reader format 1 or kind 3; every cross-read is refused. nv-stx4's conditions are written in: a resumed format 1 updater journal stays format 1, and format 1 is dropped only after a release that writes format 2. Per nv-stx4's #708 review (F1, F2): §3.18.3's updater compaction writes the compacted file as a format 2 kind 3 step journal (temporary file, `fdatasync`, rename, directory `fsync`; the one sanctioned re-header), and an updater compacts an all-settled format 1 journal before the next `accepted`. So the release that drops format 1, installed by such an updater, strands no journal. The `0x8001` frame keeps `payload_version` 1 for both formats. The text states what format 1 cannot prove.<br>- **CDDL, vectors and test.** The CDDL adds `journal-header`. The golden vectors come from the new independent reference `tools/fixture-ref/journal_header_ref.py`, written to `schemas/formats/fixtures/host-journal/journal-header.v1.vectors.txt`. **CT-DEP-87** is new. The codec and readers are X10b.<br>- **Revision 3 (nv-stx's #708 re-review):** the node spool bullet cites SEAM-18 §3.8 for the segment temporary file, the fail-closed listing and the `boot-seq` write-back (MED-2 (a) to (c)). §3.18.3 (LOW-8): the updater compaction holds the one-appender `flock` (INV-DEP-65) from before the leftover step to after the directory `fsync`; `EEXIST` on its temporary stops the compaction and leaves the journal as it was, and if that compaction was the format 1 re-header owed before `accepted`, the new upgrade is refused before `accepted` (its typed code owed with the format 1 drop code); an appender that waited on the lock re-checks `st_dev` and `st_ino` against the path and reopens after a compaction's rename. Per nv-stx4's #708 LOW, any failure of the required format 1 re-header (`EEXIST` or an I/O error) refuses the new upgrade before `accepted`, with a DENY/PRESERVE pair in CT-DEP-79. Per nv-stx4's observation and nv-stx's LOW-6, §3.20 states that whether release N forces compaction of sealed format 1 segments or refuses the upgrade to N+1 while one remains is owed with the drop code, and that N+1 is never installed over a format 1 segment it would refuse. CT-DEP-79's revision 3 cases ship with the compaction code, and CT-TEL-62's with the spool code (X10b). Per nv-stx3's #708 re-review (N4), §3.9's spool rule states that `RESOLVE_NO_SYMLINKS` implies `RESOLVE_NO_MAGICLINKS`, so its three resolve flags are the same rule as SEAM-04 §3.4's four (SEAM-04 and SEAM-21 are not edited). §3.9's `boot-seq` row names the spool's write-back of its chosen boot (SEAM-18 §3.8 "Boot"), and the INV-DEP-65 row names the exclusive `flock` on `updater.journal` that every append and the compaction hold (text added to the row, no ID change). After the revision 3 gates: a compaction that waited on the lock makes the appender's `st_dev`/`st_ino` check too, and §3.12's 0.39 rule "storage start writes nothing to a pool" is reconciled with the spool rule (it concerns the pool root and its contents; the spool subtree beside it is created at the spool's open after the pre-write checks, never at start). No new ID |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 8 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | §3.27 "Probe sources": the seven card facts get their unprivileged sources (psid, firmware, generation, bsp, execution_mode, part_number in the DMI product_sku form, doca from `/opt/mellanox/doca/VERSION`), as the agent probes them since #995 and #1008 (f41c2f5f9); a missing fact is Absent and fails closed, no fact needs root (XO ruling of 7 November 2026; owner text nv-stx3); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.10: the `node.toml` default preset becomes `empty-core@2`, empty-core@1's values bound to the fsp01 platform BOM r3 (DMI product_sku part number); its preset file has shipped since #1008 (f41c2f5f9), while main's compiled default and packaged `node.toml.example` still resolve empty-core@1 until lane nv-stx3's default flip (#1023) merges; empty-core@1 stays unchanged, bound to r2, and is still shipped (XO ruling (a) of 7 November 2026; owner text nv-stx3); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.21 replaces "No `0x8050` codec exists yet" with the `0x8050` payload v1 (map keys 1 mode, 2 development_epoch, 3 actor_uid, 4 optional actor_tty; an unknown key or payload_version is a typed refusal; CDDL `devmode-transition-v1`; one LocalOnly batch with the `0x8013` floor advance and the audit record); §6 `DEP_MODE_EPOCH_STALE` is DEP ordinal 27 (`0x1300001b`, `fenced`, no retry); INV-DEP-14 (`allow_unsigned` only from the persisted mode at the current epoch) and INV-DEP-15 (uid from `SO_PEERCRED` at accept, before the body) name their enforcement, as #1027 built it (lane nv-stx3, S1.7/S1.8); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | OD-DEP-20's pointer names its outcome record, at 1.0 in SEAM-04 OD-PF-20 (WP-M0-12 task 6; lane nv-stx5); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.21 retires the 0.31 "Interim (until the DEP `0x8050` codec)" block: the codec is `nv_stx_config::devmode_record` (on main since #1027) and the payload v1 paragraph is the rule; `actor_tty` is 1..64 bytes, as the codec takes (owner text lane nv-stx3); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.15 step 5 reads each ELF entrypoint's `DT_VERNEED` table (bounded: inside the 256 KiB prefix, at most 64 needs entries and 1,024 versions); its highest `GLIBC_` version must be at most the node's glibc and the manifest's and build record's `glibc_max`, else `DEP_TARGET_MISMATCH`; a malformed table is refused at step 5 (#1087, XO ruling (c)); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.15: the core package ships the pre-release anchors at `/usr/lib/nv-stx/core/share/trust/policy.json`. The agent reads them only when `/etc/nv-stx/trust/policy.json` is absent: an operator file that exists but is unusable fails closed, and INV-DEP-52 filters both (#1078). §3.16 OD-DEP-34: the pilot interim follows (a), `package-core --nvx` with the three entrypoints and the `.deb` as payload, signed on the signing host (#1068); the OD stays open until the bootstrap byte-identity check lands; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.21 disable reaches ProductionIneligible: equal-epoch rule R1, ordered disable steps with resume at start, derived dev-artifact ineligibility (R2), sessions bound to (mode, epoch) (R3) (lane nv-stx3, #1056); `revoke_development_capabilities` destroys the dev root (#1060); §3.9 dev root store at `/var/lib/nv-stx/agent/dev-identity/` (XO ruling (a)), with a start-time sweep outside Development (#1070); clarified in place at 1.0 |
| 1.0 | 8 November 2026 | §3.10: the empty-core@2 default is on main since lane nv-stx3's #1023 (9c78d80f8): the compiled default and the packaged `node.toml.example` resolve `empty-core@2`, and a node.toml naming `empty-core@1` still resolves it; the "until #1023 merges ... example still shows empty-core@1" sentences of 1.0-03 are retired; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1132/#1135 (lane nv-stx5): §3.10 adds storage's `metadata.tikv_connections_per_store` (1-16, default 4) and `metadata.tikv_link` (`mtls` default \| `loopback-plaintext` with every PD endpoint on loopback; refusals exit 78 by field name). No INV, CT, OD, path or `DEP_*` code is added; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1126 and #1183: §3.14 (abi row notes), §3.15 (verification row 6 and the ABI basis paragraph) and §3.20 (one 0x8021 per renewal, no audit event). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Lane nv-stx7's deployment row (XO order, 8 November 2026) from merged #1314 (with record #1349): §3.28.4 gains "x86 storage/lb hosts: CPU idle profile", disable C6 (keep POLL, C1, C1E) on x86 hosts serving small-object latency-sensitive traffic, the method the operator's (root), with the c7i.16xlarge evidence (64 KiB GET c1 25.4 → 144.7 MiB/s, ratio to MinIO 0.34 → 1.14) and its limits (x86 only, card and idle power not measured, not a product fix). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | WP-M0-07 task 8 Gate A confirmation (XO ruling: "closed in draft" does not count for the gate; lane nv-stx as SEAM-19 owner gives the review the 0.4 drafts awaited): §12 OD-DEP-07 (a), OD-DEP-08 (a) and OD-DEP-09 (the ten kinds) move from closed in draft to Closed. The frozen §3.14 and §3.15 texts settle them, and main builds them that way. Clarified in place at 1.0. No section, ID, code or default changed |
| 1.0 | 9 November 2026 | Quiet placement keys (lane nv-stx6; the XO's ruling (b) of 9 November 2026; nv-stx's answers as SEAM-19 owner to the placement question). §3.10 gains table `placement` in the nv-stx-lb and nv-stx-storage effective config: `quiet_cpus`, a CPU list (absent means off), plus `quiet_threshold_count` (default 1) and `quiet_settle_ms` (default 200), accepted only beside it. Apply is `service_restart`; set from an L2 preset or an L4 desired generation; default off. The mechanism is service-internal per-thread affinity inside the unit's `AllowedCPUs`, with no wire field, unit line or helper verb. §3.8 rule 3 states that lb and storage `allowed_cpus` may overlap each other: the rule separates them only from metadata, compression, administration and repair cores (MVP §18 L1230), and `Σ cpu` counts each unit's own quota. Why: on x86-2, 64 KiB GET at c1 with C6 on, a narrowed lb/storage pair is +26.2 % over separate cores (1.153x MinIO), with c32 flat and load edges settling in under 8 ms (A/B ab20). Turning it on in a preset waits for that card class's own measurement. The code PR that reads the keys merges after this one; no INV, CT, OD or error code changed. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Owed row from merged #1365 (S1.18-1, nv-stx3), written by lane nv-stx (docs PR). §3.10's bootstrap example gains the interim `[providers] hosted` table. It is the closed list `HOSTABLE_PROVIDERS = ["cp-023"]`, matching the node-bootstrap schema's `enum`. An unknown, repeated or malformed entry is refused at parse (INV-DEP-41), and absent or empty hosts nothing. The agent supervises a hosted `cp-023` over `nvpv/1` (it measures the executable, checks the peer uid and the HELLO digest, and reconnects with a 1-30 s backoff), and `/services` reports it. It is replaced by the system installation record. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Operator ruling q78 (lane nv-stx docs row for merged #1627): debugger support removed completely; the helper verbs `LaunchDebugger`/`StopDebugger` and their rules, the `debug-tool` artifact kind and `execution_class`, its content rule, step 14's `debug-tool` clause, `dev/tools/<digest>/`, INV-DEP-50, INV-DEP-57, CT-DEP-59, CT-DEP-70 and the on-card GDB rows are retired in place (`stop_debug_attachments` stays as a no-op step name, `PlatformBom.debugger` stays as a field); a helper request with verb `launch_debugger` is refused `ERR_UNSUPPORTED` (exit 78) and `debug-tool` is a retired kind the parser refuses as unsupported (agent upload reserve: 501 `ERR_UNSUPPORTED`); each item retired in place and never reused. Leftovers removed (XO, adversary panel M0, 10 November 2026): the `LaunchDebugger`/`StopDebugger` refusal, execution and lifetime rules, the on-card GDB rows of §2 and the §3.2 process catalogue, the §3.14 `debug-tool` content rule and `build` meanings, the §3.22 debugger grant rule, the OD-DEP-30 `gdbserver` example, the §3.21 disable-sequence debugger stop, the §7 GDB transport bullet, the DEV-1 on-demand debugger clause and the GDB source-trace row are deleted; the names stay only as one-line retired markers matching code: `launch_debugger` (refused `ERR_UNSUPPORTED`, `RETIRED_VERBS`), `debug-tool` (retired kind and `execution_class`, refused at staging, `RETIRED_EXECUTION_CLASSES`), `stop_debug_attachments` (no-op step), `PlatformBom.debugger` (field kept), and INV-DEP-50, INV-DEP-57, CT-DEP-59, CT-DEP-70 read "Retired (q78)". Clarified in place at 1.0 |
| 1.0 | 9 November 2026 | Merged #1473 (WP-D1-03, lane nv-stx): §3.18.1 key 3 `from_digest` all-zero is the "bootstrap core, digest unknown" sentinel, after the first completed upgrade the previous completed `0x8041`'s `to_digest`, and it never matches or satisfies a digest comparison (owner ruling (a), 8 November 2026, XO approved); §3.18 the agent's start `PackageHost::start_core_update` (served, eligible, kind core; one unsettled `0x8041`; any Fail check journalled `failed_before_boundary` with nothing queued; all-pass `started` with the request naming its seq; checks with no source yet fail `DEP_NOT_READY`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1666 (q81, lane nv-stx6; row by owner lane nv-stx): §3.5 nv-stx-lb exits 75 only when no storage session forms at start; a session lost after READY is re-established with backoff (1 s to 8 s, each attempt cut at 10 s) and never ends the lb; after 30 s down it keeps READY and `lb.s3` open, logs one ERROR and sends `STATUS=degraded...`, then `STATUS=serving` (display text, not a readiness signal, per the 0.37 interim row). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1652 (WP-D1-14 combined, lane nv-stx4; co-owner nv-stx3 asked for APPROVED at the chunk head): §3.15 "Console precheck (target-independent)": `nv_stx_package::verify_target_independent` runs the §3.15 steps over a streamed artifact with no target under a `PrecheckPolicy` (mode, trust policy required in production, trusted time, expected digest, `max_bytes` bound, one more byte `DEP_ARTIFACT_LAYOUT_INVALID`); steps 5-8 are `NotEvaluated`, never a pass; every step that runs keeps its order and DEP code (the card's `evaluate` with `target = false`); the console runs it at upload completion (SEAM-23 §3.16.3); it is never authority (SEAM-23 INV-CON-20) and every card runs the full §3.15. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1323 (WP-D0-02 (B) 2b, lane nv-stx) and #1383 (S1.18 slice 2a, lane nv-stx3; text agreed by the SEAM-19 co-owners): §3.6 "Queue protocol as built": the helper's exact argv; consume-first drain (every entry but `*.json.tmp` unlinked and the directory `fsync`ed before acting, so the path units cannot loop; `nv-stx-updater.path` `PathExistsGlob=…/*.json`); results file and done ring (refusals recorded); `helper-request.v1` builds only `unit_control`, whose `instance_token` is any 1..=256 graphic ASCII until the role-unit slice narrows it to the 64-hex `InstanceToken`, refused for provider sockets; the core updater's `core_update` request `{upgrade_id, artifact, manifest}`; `launch_debugger` retired (q78); `UnitControl`'s interim CP-023 authority (`Stop` by exact unit and a valid request only; `Start` also hosted, admitted release, persisted epoch, compiled-table account) with the production `EpochSource` refusing until a host-journal reader exists; the core updater's one-run-per-upgrade guard, checked bytes in `core-updater/install/` and `dpkg`; owed: the updater's results and done ring and the `journal_seq` + epoch half of §3.18's re-verify. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | §3.9 layout and rules as main builds them: `core-updater/install/` root:root 0700 (merged #1323); `admin.sock` also serves `/local/v1/core/update` (#1473) and `/local/v1/trust/reprovision` (#1249); `mdbroker/` created by a `bed-config-source` storage with a META host when absent (#1390, the product group owed); and two rules from merged #1383 (lane nv-stx3, R-D of the SEAM-19 and SEAM-16 owners): the admitted release `releases/<d>` of a hosted provider (the `installations/<instance>/active` symlink rule, 64-hex `<d>`, `O_NOFOLLOW` root-owned walk, no executable hashing, production unavailable until `InstallRelease` or the installation record) and CP-023's drop-ins from a compiled per-instance table (socket `SocketUser`/`SocketGroup`; service `User=`/`Group=`, `NVSTX_PROVIDER_RELEASE_DIGEST`, `NVSTX_PROVIDER_HOST_UID`; entrypoint from the same constants until the installation record names it). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | XO-confirmed ruling of 8 November 2026 (lane nv-stx; EX-D0-01 step 07, register row 197): §3.16 records that the core `.deb`, having no maintainer scripts, never restarts `nv-stx-agent` (the updater owns the restart, OD-DEP-02), and that a manual `dpkg -i` (bootstrap or recovery) is followed by an explicit agent restart and a check of the running binary (`/proc/<MainPID>/exe` not `(deleted)`, SHA-256 equal to the file), never `--version` of the file. The queued text named a postinst; main ships none. Skill `nv-stx-dev-core` carries the same step. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1574 (WP-D3-14 task 0, lane nv-stx7; numbered by owner lane nv-stx): §10 registers CT-DEP-90, the KMS release's role unit, account and directories, proved by `crates/nv-stx-config/tests/ct_dep_kms_role_unit.rs` against the three shipped `packaging/kms/` files. The test names carry no CT number yet. CT-DEP-89 stays allocated to the held `0x8082` `ProviderDesiredState` row (tests `ct_dep_89_*`), and this file's slug predates the renumbering. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1652 (WP-D1-14 combined, lane nv-stx4): §3.15 "Console precheck (target-independent)", steps 12-13 (revocation and freshness, anti-rollback) are also `NotEvaluated` when `policy.trust` is `None` (a development console with no `TrustPolicy`), since their checks read the trust policy and never ran (`crates/nv-stx-package/src/verify.rs`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | OD-DEP-06 evidence, with no contract change (nv-stx4's rows of 10 November 2026; tier-P kit `wp-m0-15-tierp2`, windows r2 and r3 on the development card, systemd 255; kit not on main). §3.4 "Tier-P window evidence" and the OD-DEP-06 row record five things. A numeric `User=` with no NSS entry exits `217/USER` (r2). `/run/userdb` drop-in records resolve through nss-systemd with systemd-userdbd inactive (r3), and the card's nsswitch has `files systemd`. The record cost at the 65 536-slot range is computed (262 144 entries, about 13.5 MB of content, about 512 MiB of `/run` at one 4 KiB tmpfs page per file, scaled from od06-r1). polkit refused `StartTransientUnit` with `User=root`, so systemd's fragment refusal is still unqualified. `/sys/fs/cgroup` is reachable from a worker (open, LOW). The §3.4 Worker UIDs contract wording, the §3.5 polkit-guard CT DENY row and the SEAM-26 baseline row wait for the OD-DEP-06 product PR. Merged #1479 (a187f97d8, lane nv-stx7): the §3.9 layout's `kms/` holds `state/` (`kms-state.redb`, created only by a genesis, never by `nv-stx-kms serve`, which refuses an absent or empty store with `KMS_STATE_CORRUPT`, exit 78) and `unseal/` (`manifest.v1`), both 0700. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Merged #1755 (a7c164ebd, lane nv-stx6, OD-DEP-06 code; nv-stx4's rows of 10 November 2026, worded to the merged code). §3.4: the worker range is 1 024 slots, [1 000 000, 1 001 023] (`nv_stx_config::worker_slots`), with no `/etc/passwd` entry; each slot resolves through a static `/run/userdb` record pair read in-process by nss-systemd, written at boot for the whole range by the storage release's root generator `nv-stx-worker-slots-userdb`, run only by the root oneshot `nv-stx-worker-slots.service` (no capability, `multi-user.target`, before nv-stx-storage); no nv-stx process writes a record at run time and releasing a slot removes none. The slot map gains why the records are needed (`217/USER`, r2), who writes them, their cost (4 096 entries, about 211 KB, 8 192 KiB of `/run`; 3 577 ms on the BF3) with window od06-r1's ALLOW and DENY results, the owners' open question on shrinking the range further, and the nsswitch/libnss-systemd baseline dependency. §3.5: the polkit sketch is the shipped rule (range [1000000, 1001023]; every other `nvstx-storage` action, `StartTransientUnit` included, is NO), the template's `User=` comment names the records, and two rows are added: the root refusal guard (r2, r3 `REFUSED_POLKIT`; systemd's fragment refusal not relied on) and the open LOW on `/sys/fs/cgroup`. CT-DEP-65, -66 and -68 take the new range and the as-built checks; new CT-DEP-91 (`worker_slot_records.rs`) and CT-DEP-92 (`worker_slot_polkit.rs`), whose files say the number is assigned here. The OD-DEP-06 row records the code; the decision is not closed here (the owners' call). The `nvstx-worker@` template, the launcher and storage's use of the slot map are not on main. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Merged #1591 (3e66f52d5, WP-D3-21 slice 3, lane nv-stx3's rows of 9 November 2026, worded to the merged code): §3.10 `HOSTABLE_PROVIDERS` is `["cp-023", "cp-020"]`. For `cp-020`, "hosted" means only that nv-stx-agent supervises CP-020's management session on `provider-mgmt/cp-020/mgmt.sock` (`HELLO` limited to `nv-stx.mgmt-handler.v1`); nv-stx-lb stays the data host and the agent is refused on `nvpv.sock`; the admitted release uses the one `installations/<instance>/active` rule; `/services` reports `nv-stx-provider@cp-020` from that supervisor. The CP-020 process reads `NVSTX_PROVIDER_HOST_UID` and `NVSTX_PROVIDER_AGENT_UID` from its environment; no unit text on main sets them for CP-020 yet. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Daily docs 20261110. §3.5: the `nv-stx-provider@.socket` sketch heading names its shipped path `/usr/lib/systemd/system/` (core `.deb` since #1383, installed by dpkg, not the helper's InstallUnit; `package_core.rs`). §3.15: "Migration, provider socket (#1383)": a helper older than #1770 refuses every core containing #1383 (`DEP_ARTIFACT_LAYOUT_INVALID`, a strong hypothesis from the card's T9 `status=78`); such a node upgrades once by `dpkg -i` + `systemctl daemon-reload` (c4e17be96); no migration is built (XO ruling, nv-stx3 text). §3.14: a profile's pins are its `dependencies[]`, and the trust timestamp envelope has no card route of its own (#1613). fsp01 profile: the 9-10 November 2026 network move (management bind 192.168.98.2:7443 on the SF, SEAM-12 OD-NET-14 collapse); the §3.10 generic `node.toml` example is unchanged (pinned by `ct_dep_33`). Clarified in place at 1.0 [PROPOSED] |
| 1.0 | 11 November 2026 | §3.2 rules: a metadata catalog change is applied to nv-stx-storage by a storage restart; product storage loads the signed catalog once at start and ignores `SIGHUP` (`product_meta.rs`, `serve.rs`), serving the loaded generation until then (SEAM-03/SEAM-19 owner decision (b), lane nv-stx, 11 November 2026; SEAM-03 §3.18). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | Merged #1696 (lane nv-stx3; numbers allocated by owner lane nv-stx): §3.2 a provider instance name matches `^[a-z0-9][a-z0-9-]{0,31}$` (`is_instance_name`), the account-name limit checked separately at installation; §3.20 registry row `0x8082` `ProviderDesiredState` payload v1 (keys 1-5, the one codec `nv_stx_config::provider_desired`, its reader `fold`; not compaction-eligible, no writer on main yet); INV-DEP-69 and CT-DEP-89. Merged #1693 and #1700 (WP-D1-03, lane nv-stx4): §3.18.1 the card's plan-check sources as built (`CardSources`: `cpu_bsp_abi` through `check_target`, `generations`, `resources` against the packages-store filesystem, `drain` failing closed on a running role, L from `/proc/self/exe`, `updater_active`, the revisit of a deferred record once the updater settles). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | Merged #1879 (S1.23 P6, lane nv-stx6): §3.2 the `nv-stx-storage` argv as built. The service form stays `--config <path>` only; `first-tenant` builds add the one-shot `check-front` (`front: ok` 0, `refused NotLatched` 3, `OtherTenant` 4, `OtherNamespace` 5, `unchecked` 1) and `read-latch` (`latch: <tn> <ns>` 0, `none` 3, `unchecked` 1) forms, argv[1] only, one stdout line, no ring and no record written. The service start runs the first-tenant claim in `product_prestart` after the META build and before READY (78 for a decision a restart cannot change, including `MD_CONFLICT` and a statement without a meta-plane credential; 70 otherwise). `identity.store.bootstrap_statement` is owed a §3.10 row. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | SEAM-16 OD-EXT-04 (a) closed; the lb gate-worker route as built by #1889 (lane nv-stx6; SEAM-19 owner rulings, 10 November 2026): §3.2 `nvstx-lb` owns the uid range [1 065 536, 1 069 631]; §3.4 its slot records come from the lb release's own `nv-stx-lbworker-slots.service` (same generator, `storage\|lb [DIR]`, names `nvstx-lw-<uid>`), storage's oneshot narrowed to storage's range; the slice tree gains `nvstx-data-workers-lb.slice` (256 MiB, 64 MiB per worker); §3.5 the `nvstx-lbworker@.service` template, the 51-nv-stx-lbworker polkit rule and the lb unit's `Requires=` on its slot oneshot and `/run/nv-stx/lbworkers` in `ReadWritePaths`; INV-DEP-55 extended to the lb's workers; §11 SEAM-16 row. The §3.8 "storage admits against aggregate − 256 MiB" row is not written: main's code does not enforce it. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 12 November 2026 | Rows for merged code (S2.2, lanes nv-stx4 and nv-stx6; SEAM-19 owner rulings of 10-11 November 2026). §3.20 `0x8032` row: the `InstallationRecord` payload as built, keys 1-8 and 20-25 over four payload versions (v2 desired disabled and v3 removal, #1908 103face8e; v4 revoked with its reason, #1909 4259febd2), the exact-shape refusals `UnknownKey`, `DesiredShape`, `RemovalShape` and `RevokedShape`, and the downgrade limit (an older reader refuses a later version before reading a byte; on main a refused frame fails the installation routes and the run fold closed; compaction keeps every frame). §3.20 `0x8030` row: payload version 2, the staged-artifact removal record (keys 20 and 21, `RemovalShape`; #1908). §3.6: `UnitControl` reads the host journal itself and binds a request to the instance's deciding `0x8032` record when one exists, node.toml only for an instance never recorded; new bullet "The run set and the stop set" (`nv_stx_config::provider_run`, #1931 27f38ecd3): deciding record, run and stop rules, fail closed on an undecodable frame, the `ProviderSet` and `unit_requests::route` producers; a revoked installation never starts at boot. The stale "no `UnitControl` passes the epoch check on a card yet" sentence is removed. Text only. [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs rows for merged code (lane nv-stx, SEAM-19 owner). §3.28.2 "Step 7 vendor-pins rule, as built" replaces 0.17's "not yet implemented" note: #2040, #2042 and #2044 (lane nv-stx3; owner rulings with the XO, 12 November 2026). The rule covers core-kind artifacts on `generic-host` only (`core`, `data-service`, `kms-service`, `management-service`), against the compiled 52-name `VENDOR_PINNED_NAMES` (libnuma, libnl-3 and libnl-route-3 excluded). It refuses (a) pinned dependency names, (b) vendor-linked or unknown dependency digests (transitive, fail closed) and (c) pinned or unreadable file names, `DT_SONAME` or `DT_NEEDED`, each as `DEP_PRIVILEGE_EXCEEDED` reported at step 7; `Verified::vendor_linked` is reported for every artifact, and the helper re-checks the installed tree at bind (D4). The §3.15 step 7 row and the §6 `DEP_PRIVILEGE_EXCEEDED` row now name it. §3.15 "Console precheck": a production console takes its stored `S/trust` policy only while fresh, so stale or absent trust is `CON_UNSIGNED_REJECTED` at step 10 and an unreadable store is `ERR_DEPENDENCY_UNAVAILABLE` (#2124). §3.20 gains the "In-place rebuild" row for a `ReadOnly(AfterIoError)` journal: S2.18, #2062, owner rulings Q1 and Q2 (a)-(f). [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs rows for merged code. Header: `schemas/config/resource-preset.v1.schema.json` exists (#2103) and leaves the planned list; `schemas/config/presets/*.toml` is the EC2 mapping file. §3.8 "As built" (#2103, owner rulings 13 November 2026): the strict `ResourcePreset` (budget block whole or absent, card totals, `registered`, `worker_pool`, slice-level budgets, `cpu_separation`, `evidence`), `check_fit` rules 1-7 with every failure reported, unbudgeted only for `empty-core` and never a pass, floors (reserves > 0 with a data role; agent `memory_max_bytes` ≥ 128 MiB, `tasks_max` ≥ 64), the 512 MiB registered cap as a code constant pending the SEAM-09 owner, the memlock source, and exit 78 at the agent as interim. The §3.10 config-kinds row and the §3.27 BOM row follow; CT-DEP-26's unit half is done. §3.15: freshness only from a trust-root-signed timestamp on both trust routes (#2158, #2166; INV-DEP-11), the operator's M1 trust model (rotation is node-admin authorised; the timestamp guards replay and rollback, not a hostile admin), cross-signed rotation recorded as future hardening with no code, and the card route's header noted in the offline-bundle paragraph. No ID or code changed; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116b: SEAM-19 co-owner rulings of 16 November 2026 (nv-stx3, S4.22 slice 1b), recorded as rulings; section text follows the code. (R11) `/run/nv-stx/supervisor/lb` becomes `2750 nvstx-lb:nvstx-agent` (setgid, as storage's); `ct_dep_lb_role_unit` asserts 2750. (R14) A running lb survives an agent restart, under the text as written (the per-launch token, and §3 step 8 "adopt running role units ... must not restart running roles"): the agent keeps a 0600 `nvstx-agent` copy of the lb's launch token at `<agent runtime dir>/launch/lb.token` (tmpfs; a reboot means a fresh launch), written before the launch request is queued and removed on a failed or unknown launch; on start it reads the copy, checks read-only that the unit is active, dials Hello and adopts on a HelloAck match; it launches (restarts) only on first launch, upgrade, or a mismatch or failed Hello. The helper's root 0600 env file and drop-in are unchanged. Finding recorded with it: storage and kms launches restart running roles on every agent start, against step 8 (separate fix). No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119, recorded as built: (1) §3.9 (#2576): on cp-020's Start the helper writes `NVSTX_CP020_FAST_ADDR=<first [management] bind IP>:7446` into its `50-nv-stx.conf` service drop-in from the trusted node.toml; an invalid or untrusted node.toml writes no line and never refuses the Start (`crates/nv-stx-config/src/bootstrap.rs:622`). (2) §3.5 storage sketch gains `MemorySwapMax=0`; INV-DEP-46 and §3.5 as built under SEAM-15 OD-KEY-23 (a) (#2700, XO 15 November 2026): own secrets in the locked `DONTDUMP` arena, aws-lc's heap key state behind `PR_SET_DUMPABLE` = 0 (`kms::hold`), `LimitCORE=0` and no swap, no `mlockall` (`packaging/storage/systemd/nv-stx-storage.service:61`). (3) §3.14/§3.15 step 11 (#2742, R37): build type `.../build/native-cmake/v1`, admitted only for a `native-dependency` (else `DEP_PROVENANCE_INVALID`); `records` empty, `lockfile_sha256` = the vendor-pins SHA-256 (`crates/nv-stx-package/src/verify.rs:1999`). (4) §3.22 profile (#2756, XO 16 November 2026): `core.readiness` is `GET /local/v1/readiness`, `run_as: "root"` required, uid 0 only (`packaging/core/share/supervision-profile.json:7`). (5) §3.6 (#2815, XO q134): storage is activated, helper row `Required` with `adopts_link`; an unjournalled `roles/storage/active` naming a verified release is journalled `active` at agent start (generation from the file, else 1), accepted by the helper only with no generation file after `role_eligible`; never kms (`services/nv-stx-agent/src/bin/nv-stx-helper/unit_control.rs:1322`). (6) §3.19 interim (#2815 and its PR2): service-upgrades activates a data-service only as a first admission, `ERR_FAILED_PREREQUISITE` before any write if the unit is active; no live Drain/Resume (`services/nv-stx-agent/src/mgmt/package/service_upgrades.rs:51`). (7) §3.6 (#2932, co-owner nv-stx (a)-(e), 17 November 2026): the lb is activated (`nv-stx-lb.service`, `Required`, `adopts_link`, `nvstx-lb`); a data-service goes to the one role its `units[]` names, neither or both refused; namespace metrics dial only an lb whose `HelloAck` returns its launch token (`crates/nv-stx-config/src/role_activation.rs:52`). (8) §3.10 (#2965): `[membership] release_after_ms` in every data-path build, default 600 000, minimum 60 000 (`services/nv-stx-storage/src/config.rs:442`). (9) §3.9 (#3048, R43, nv-stx3, 18 November 2026): `uploads/<upload-id>/progress`, 0600, ≤ 4138 B, durable ranges only, written via `progress.tmp`, fdatasync, rename, dir fsync before a growing chunk's 200 (`services/nv-stx-agent/src/mgmt/package.rs:154`). (10) §3.11 (#3071, XO 18 November 2026; stacked): advisory `audit_spool_unavailable` for an S1 audit spool that did not open, folded by `role_status` into `data.advisories`, never a reason (`crates/nv-stx-config/src/advisory.rs:24`, #3071 head cd53cf731e). No ID or code changed. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slice 1 (#3336), recorded as built. (1) §3.19: a `third-party-runtime` plan on `/v1/system/service-upgrades` runs step (2)'s quorum gate (`services/nv-stx-agent/src/mgmt/package/service_upgrades.rs:278`). The member comes from the kept manifest: exactly one of `nv-stx-pd.service` and `nv-stx-tikv.service`, else 422 `MGT_FIELD_INVALID`. PD's view comes from the CP-019 broker's scope-free meta-health read (SEAM-03 §3.11); the agent holds no meta-plane credential (SEAM-13 INV-ID-25). The local member is matched by IP literal against this node's addresses. SEAM-11's pure verdict (`crates/nv-stx-topology/src/meta_quorum.rs:91`): PD is safe only if the healthy others are ≥ n/2+1; TiKV is safe only if PD has a healthy majority, `max-replicas` ≥ 3, every other store is Up and no region has a down or missing peer; no view or no single local member is `Unknown`. `Unsafe`/`Unknown` give 409 `DEP_ROLL_QUORUM_UNSAFE` and `Safe` gives 501 `unsupported_feature`, because the roll is not on main; nothing is journalled or started. Why a 1 PD + 1 TiKV node refuses every plan: 0 of 1 healthy other PD members < 1 needed, and `max-replicas` 1 < 3 leaves no Up replica. (2) §6 row `DEP_ROLL_QUORUM_UNSAFE` (DEP 29, `insufficient_capacity`, `after_change`, effect `none`). No ID changed. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slices 2-4 (#3345, #3375, slice 4), recorded as built. (1) §3.19: the "not on main" and 501 text for a quorum-safe `third-party-runtime` plan goes. A safe plan is journalled `queued` (201), and the verdict also counts other rolls (`other_rolls` > 0 is `Unsafe`). (2) The release (slice 2): `cargo xtask package-runtime` packs one pinned TiKV/PD v8.5.8 binary offline with the interim OD-DEP-30 upstream build record. The units `nv-stx-tikv.service` and `nv-stx-pd.service` (`nvstx-tikv`, `nvstx-meta.slice`, no budget, no `[Install]`) come with their sysusers and tmpfiles fragments. The helper gains the `metadata-tikv`/`metadata-pd` `ROLE_UNITS` rows and `ACTIVATED_ROLES` entries. `InstallRelease` rules: one unit, its one entrypoint, the record bound to the binary, else `DEP_ARTIFACT_DIGEST_MISMATCH`/`DEP_HELPER_REFUSED`. A member's `Stop` needs the current `activating` record, and its `Start`/`Restart` the rendered preset drop-in. (3) The start refuses `ERR_FAILED_PREREQUISITE` before any write for no single member, or for another `third-party-runtime` upgrade `running` or `awaiting_reconciliation` on the node. (4) The roll goes through the CP-019 `MetaRoll` broker call: `InstallRelease`, the gate, the drain (evict-leader scheduler or PD leadership transfer, 120 s), the `activating` boundary, `ActivateGeneration`, `active`/`failed`, the gate again, the budget drop-in, the restart, readiness (300 s; for a store a new PD `start_ts`, then every store `up` with a heartbeat since its start, no down/miss peers) and the resume. (5) The gate runs before the drain and before every restart. It holds the cluster roll lease (SEAM-03 infra `0x25` MetaRollLease, schema `0x034E`, PD TSO expiry, 600 s TTL) and reads `other_rolls`. A refusal resumes and fails `DEP_ROLL_QUORUM_UNSAFE`. (6) The ends are `succeeded` (view `activated`), `failed` (`DEP_ROLL_QUORUM_UNSAFE`, `DEP_NOT_READY`, `DEP_HELPER_REFUSED`, `ERR_INTERNAL`, `ERR_FAILED_PREREQUISITE` or the helper's code) and `awaiting_reconciliation`. Every abort inside the roll resumes and nothing is rolled back; the agent's refusals before the roll runs (no single member, a phase not this upgrade's, no broker, addresses or local member) return without a resume. An agent restart resumes from the role's `RoleActivation` records. §6 `DEP_ROLL_QUORUM_UNSAFE` also names the roll's gate refusal. |
| 1.0 | 21 November 2026 | Docs for the plugin release withdraw (#3432, #3452) and the failed-roll reconcile (#3430), recorded as built. (1) §3.6: the helper verb `WithdrawRelease { artifact }`. (2) §3.17 "Plugin release withdraw" [PROPOSED] (nv-stx3's ruling of 20 November 2026, (i)-(iv) with A-C): removing the last live plugin installation of an artifact journals a `WithdrawRelease` bound to the `removed` `0x8032` record; the helper accepts it only for that record's artifact, writes `releases-withdrawn/<hex>` beside `releases/` and leaves the tree (A), answers `Superseded` when a later installed record of the artifact exists (B), and a reinstall's verified `InstallRelease` unlinks the marker (C); storage refuses a withdrawn release at tenant-installation create and binding. (3) §3.17 (β) [PROPOSED] (ruling of 21 November 2026): a plugin installation's `DELETE` is refused `ERR_FAILED_PREREQUISITE` (retry `after_change`), journalling and queueing nothing, while another installation of the same digest is install-pending (`installed` with its create `running` or `awaiting_reconciliation`, the latter pending after a restart until the reconcile settles it), so "live" at removal is installed with a settled `succeeded` create; it supersedes the 20 November amendment "live = installed only", and (α) (a fresh installed record on `InstallRelease` success) was rejected. (4) §3.19 the ends: a failed roll's leftover PD evict-leader scheduler is removed by the agent's reconcile, every 60 s, while no roll of the agent runs and no `third-party-runtime` upgrade is unsettled, for the newest failed TiKV roll, resumed as that roll (its lease released). (5) Citations corrected to main: `installations.rs:2060`/`:2211`, `withdraw.rs:76`, the meta-roll resume called at `lifecycle/serve.rs:792`. |
| 1.0 | 22 November 2026 | Daily docs 20261122. (1) Recorded as a ruling: SEAM-19 co-owner nv-stx3's ruling of 21 November 2026, accepted by the XO, on the EX-D0-08 role-account gap. The code is owed by lane nv-stx4, with nv-stx3 reviewing. §3.4/§3.16: a role release's sysusers, tmpfiles and unit fragments are applied by `nv-stx-helper` at InstallRelease, at admission after DSSE/TrustPolicy verification. This is the same verb and caller as #1931's provider fragments. They are never applied at boot, and never by the `prepare` ExecStartPre. systemd-sysusers runs on the installed release file path only. No fragment is ever placed in a `sysusers.d` directory, where the boot service would read it. A re-install is a no-op. The account comes from the compiled §3.4 role row that the verified manifest names, never from the fragment. Accounts and data are never deleted on deactivate or remove. The helper validates every line first; any bad line refuses the whole release with `DEP_HELPER_REFUSED`, with no partial apply. The line rules: (a) sysusers: only `u`/`g`/`m` lines, with names from the §3.4 table for that role; no uid or gid 0 and no explicit low id; a nologin shell; no root, wheel, sudo, adm or other group outside the table. (b) tmpfiles: only `d`/`D`/`f`/`z` lines under `/run/nv-stx/` or `/var/lib/nv-stx/`, owned by the role's own account; no `+`, `!`, `L`, `C`, `r`, `R` or `x` types; no world-writable mode; no `..`. (c) units: only the role's base units (`nv-stx-storage`, `-lb`, `-tikv`, `-pd` and `-kms` `.service`, and the `worker@` template); `User=` is the role account and never root; no `+` or `!` ExecStart prefix except `ExecStartPre=+…nv-stx-helper prepare`; an nvstx slice; `DynamicUser=no`. (d) polkit: only the fixed core-owned worker-ctl rule, never one from a release. Rejected options: the core `.deb` carrying data-service accounts, and the helper hard-coding roles. The kms and tikv home directories (exactly `/var/lib/nv-stx/<role dir>`) follow in a later change. (2) Recorded as built (S4.32 S6r, #3727 2be56bdd87): the readiness advisory `protection_rows_lost` (`crates/nv-stx-config/src/advisory.rs`, `AdvisoryCode::ProtectionRowsLost`). nv-stx-storage sets it while the lost-rows census owner has counted at least one lost row in any namespace. It carries no payload, is never a not-ready reason, and nothing acts on it. |
| 1.0 | 22 November 2026 | Daily docs 20261122c, recorded as built by #3684 (7e1d05ee51; S5.6 slice 3a-R1, XO ruling): §3.8/§3.9 the core package ships a new immutable preset revision `dev-combined-bf3-b3220@3` (`packaging/core/share/presets/dev-combined-bf3-b3220@3.json`; `tools/xtask/src/package_core.rs:39`, `:53`, installed as `/usr/lib/nv-stx/core/share/presets/dev-combined-bf3-b3220@3.json`). It is `dev-combined-bf3-b3220@2` with two fields changed: its `id`, and `nv-stx-storage.service`'s `nofile_max` raised from 65,536 to 69,632, so storage's rendered drop-in carries `LimitNOFILE=69632`. Everything else is `@2`'s: status `proposed`, profile `dev-combined`, bound to the same fsp01 BOM r3 (digest `c2bd9cec…626a`), every other unit's limits and drop-in unchanged (nv-stx-lb stays at 65,536). The new cap fits storage's derived open-file need `NEED` = 66,688: 65,536 for the request path + 112 for the lb pool at its largest (56 × 2) + 16 for the C4 peer budget at its cap (16 × 1) + a 1,024 reserve (`services/nv-stx-storage/src/nofile.rs:29-37`). At start storage raises its soft `RLIMIT_NOFILE` to the hard limit and logs one ERROR when the limit is below `NEED`; it never refuses the start (`nofile.rs:41-71`). `@2` keeps shipping byte-identical and stays selectable, so a card whose `node.toml` `resources.preset` names `@2` logs that ERROR at every storage start (65,536 < 66,688). Like `@2`, `@3` is opt-in through `node.toml` `resources.preset`; the default stays `empty-core@2`. Tests: `crates/nv-stx-config/src/preset/dropin.rs:249` (`@3` renders `@2`'s drop-ins except its name and storage's `LimitNOFILE`), `crates/nv-stx-config/src/preset.rs:180` (`@3` binds r3), `crates/nv-stx-config/tests/ct_dep_26_preset_fit.rs:290` (the mirror of `NEED`, 66,688; `@2` exempt by name, `:293-295`), `services/nv-stx-storage/src/nofile.rs:125` and `:179` (every shipped budgeted preset passes storage's own start check; 65,536 fails it). |
| 1.0 | 22 November 2026 | Daily docs 20261122d, carried from #3055 (nv-stx7, 18 Nov) whose slot 1.0-38 was reused on main, recorded as built (SEAM-17 owner rulings R40 and R43, nv-stx3, 18 November 2026; code #3044, #3048): (1) §3.9 (R40): the agent's state directory `/var/lib/nv-stx/agent` holds `clock-high-water` (0600), one line `nvstx-clock-high-water v1 <unix-ms>\n`, the highest wall time the agent has seen. It is written through `clock-high-water.tmp` (created new, 0600), `fsync` and rename, at the first observation that finds no mark and then whenever the mark has grown by at least 10 minutes since the last write; the mark only grows. An absent file, or one that is not exactly that one well-formed line, is no mark (SEAM-17 readiness `sync_state` `unknown`), never an error; a failed write is logged once and the agent goes on. The file is advisory input to SEAM-17 readiness `management.clock` only, never a trusted time source (SEAM-06) (`services/nv-stx-agent/src/mgmt/clock_watch.rs:28-34`, `:128-145`, `:198-220`; `services/nv-stx-agent/src/mgmt/identity.rs:50`; `services/nv-stx-agent/src/lifecycle/serve.rs:400`). (2) §3.9 (R43), the byte form of `uploads/<upload-id>/progress` beyond 1.0-38 item (9): the magic `NVSTXUP1` (8 B), a little-endian `u16` count, at most 256 ranges (`nv_stx_config::upload_progress::MAX_RANGES`) of two little-endian `u64`s (start, end), then a SHA-256 over the upload ID's 16 bytes followed by everything before it, so a file is bound to its upload; a reader refuses an empty range, a range not strictly after the previous one's end (so ranges are ascending and non-adjacent), and a count that does not match the length (`services/nv-stx-agent/src/mgmt/package.rs:148-155`, `:4541-4559`, `:4587-4641`; `crates/nv-stx-config/src/upload_progress.rs:43`). The file is created empty at reserve, rewritten whole through `progress.tmp` (0600) and removed with the upload directory (`package.rs:3569`, `:4563-4577`). The staging budget stays the artifact bytes (R43 condition 4, option (b)): `MAX_SESSIONS` (32) × 4138 B fits inside `STAGING_FREE_FLOOR` (1 GiB), by compile-time assertion (`package.rs:126`, `:137`, `:156`). No ID or code changed. [PROPOSED] |
| 1.0 | 23 November 2026 | Daily docs 20261123b. (1) §3.20 registry row `0x0044` `CoreUpgradeFromFingerprint` (#3919 be2a3c49f4; XO ruling on #3905's MAJOR, option 2): non-critical, DEP, payload v1 `{1 upgrade_id, 2 from_exe_sha256}` (codec `nv_stx_config::upgrade_from_fingerprint`), written only in the batch of a `started` `0x8041` record whose `from_digest` is the all-zero bootstrap sentinel; a Compaction fold-table row (`FOLD_ELIGIBLE` and `WHOLE_GROUP_ELIGIBLE`, owner `FromFingerprintFold`: the group is kept whole while its upgrade is unsettled and dropped whole once it `is_settled()`); the `host-journal-dep.v1.cddl` entry `core-upgrade-from-fingerprint-v1`. (2) §3.18.2 "As built" under R8, recorded from #3905 (a06fd7ccd4) and #3919: `StateCode::is_settled()` is the one meaning of settled, read by the start pass, the staged removal, the self-revert, the `0x0044` fold and SEAM-17's `is_terminal`; one self-revert per upgrade, then the `superseded_by_loaded` fallback; the `from` and `to` artifacts of an unsettled upgrade stay `Referenced`; every self-settle journals `dep.upgrade.settled` (action 160) in its batch; the R8 (c) extension for the bootstrap core (`from` zero, L `unknown`, one recorded fingerprint equal to this executable's SHA-256 ⇒ `reverted_uncommitted` with key 11 absent). §3.18.1 key 7 reads 1..13 and key 11 is required in `superseded_by_loaded` too (`upgrade_record.rs:192-200`). OD-DEP-03, the two DEP code rows and the §6 crash summary note q134's supersession for `activation_uncertain` and `failed_after_boundary`; INV-DEP-48 and the cited [ARCH] lines are unchanged (operator's decision). (3) §3.5 (#3941 3bda878b50, S4.23 T2 P3; OD-DEP-06): the storage data-service release carries seven `role-files/` (role unit, worker template, worker-ctl socket and service, slots service, polkit rule, slots userdb generator) and `bin/nv-stx-worker-ctl`; `nv-stx-helper` installs them at `InstallRelease`, not `InstallUnit`: its own compiled bytes after byte equality, `root:root 0444` (generator 0755), one `daemon-reload`, nothing enabled or started. |
| 1.0 | 24 November 2026 | Daily docs 20261124. Recorded as built. (1) §3.20 registry row `0x0045` `WebhookFileDelivery` (#3953, a1d9343c9c; CP-001 / S4.23 T2 (b) P1; XO grant of 23 November 2026): non-critical, DEP, payload v1 `{1 name, 2 kind, 3 sha256, 4 bytes}` (codec `nv_stx_config::webhook_file`; not SEAM-02 ID kind `0x0045`), written with its SEAM-18 `0x000A000E` audit record by SEAM-17's webhook-files route; a fold-table row (owner `WebhookFileFold`, the last record per (name, kind)); no CDDL entry yet. (2) §3.6 `HelperAction::InstallWebhookFile {service, name, kind, sha256}` and its helper rule: bound to the `0x0045` record at `journal_seq`, the staged copy read with `O_NOFOLLOW` and checked against the record, written `<name>.key` or `<name>-ca.pem` 0600 for the storage account in `/var/lib/nv-stx/services/storage/webhook` (storage release tmpfiles line, 0700), idempotent. (3) §3.15 the owner's ruling (A) as built by #4027 (a786966553): a `cdylib` build record is admitted only as the one record of a native-dependency, naming the artifact, bound to its one ELF `lib/*.so` (ELF64 LE `ET_DYN` of the manifest triple), with no entrypoint, executable or `bin/` entry, and only with `xtask-dist` provenance; producer `xtask package-native-dep --nvx --name cp-012-ec --dist`. (4) §3.5 the storage release's pinned EC library (CP-012 PR 3: #4033, #4036, #4039; rulings P1-P3, conditions 1-5): `package-service --pin-native` pins `cp-012-ec` by its artifact digest (storage only); the helper's `activate_role` verifies storage's pin as an installation's step 4 and binds nothing, every other role still refusing a pin; the agent renders `ec_provider {library, sha256}` with provenance `agent` from the active release's pin (the library's file digest), refuses the launch on an unresolved pin or a lost kept manifest (`DEP_DEPENDENCY_MISSING`), and keeps the pinned native-dependency and the storage release the role's activation names from `DELETE staged`. No new INV, CT or OD. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
