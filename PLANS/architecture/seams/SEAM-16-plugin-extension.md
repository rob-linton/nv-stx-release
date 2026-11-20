# SEAM-16 Extension host, hooks, providers and packages

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-16 / plugin-extension / EXT |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-plugin-extension/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-storage** (main host: links the full `nv-stx-extension` runtime; runs the `BindingResolver`, `ProcessingBroker`, `JobCoordinator`, outbox consumers, receipt and lineage enforcement, the worker supervisor for body/candidate/read hooks and jobs, and the in-process trusted providers: data-path CP-009..CP-012, CP-014, CP-015 and product-service planners/metadata CP-013, CP-016, CP-017, CP-019 (class split per MKT §3 L79-L80)). **nv-stx-lb** (links `nv-stx-extension` with the `gate` feature only, OD-EXT-04: resolves the cached pipeline plan, dispatches the bounded metadata gates `put.admit`, `head.admit`, `list.admit`, `mutation.admit` and optionally `get.admit` to confined workers on its own card; hosts the in-process trusted providers CP-021, CP-018, CP-013, CP-015 and the CP-020 rack telemetry publisher as a product-service process). **nv-stx-kms** (hosts only CP-022 adapters admitted through a signed manifest; never loads tenant code; CP-011 reaches it through SEAM-15). **nv-stx-agent and its built-in management host** (owns package verification, the local package inventory and crash-safe installation journal, node-local installation lifecycle, configuration-descriptor serving and validation through SEAM-17's PCFG engine, teardown that never depends on plugin callbacks, lifecycle control of provider-process units (systemd supervises them, SEAM-19), and bounded typed dispatch to CP-023, authentication providers and other process providers; never loads provider or tenant code into its own process and never links the extension runtime). **nv-stx-console** (downloads, verifies, caches and fans out signed packages to registered cards and is the PDK console backend; holds no installation, tenant or bucket authority and cannot mint publisher signatures). **nv-stx-verifier** (admits the device and service identities of every service that hosts a broker or provider; its own evidence-validation logic may arrive as a signed bootstrap provider package, whose installation confers no admission). **Extension host and isolated plugin workers** (confined native ARM64 Rust worker processes per active binding, speaking the worker RPC of §3.12 through the safe SDK). **Provider processes** (CP-023, CP-005, CP-006, CP-020 and other `process`-hosted product-service plugins and authentication providers). **nv-stxctl** (plugin/provider lifecycle, binding, job, disposition and configuration commands through SEAM-17; `development enable/disable` on the card). **nv-stx-plugin** and the **PDK MCP adapter** (`tools/pdk-mcp/`) (scaffold/build/test/dev/pack, manifest and descriptor generation, local form preview, conformance and evidence bundles; never a direct database or broker client). Third parties: TiKV/PD (all cluster/tenant extension records through CP-019 only), NVIDIA DOCA/NIXL/cuObject (reached only by trusted providers and broker-owned native operations, SEAM-10), OCI-compatible registries and the marketplace (distribution only), external destinations and services (reached only through broker-mediated Rust connectors), HAProxy (not a party: carries no plugin traffic) |
| Owning crates | `crates/nv-stx-extension-api/` (contracts: IDs, hook catalogue, pipeline plan, `HookDispatcher`, `PublicationSink`, `ProcessingAuthority`, `nvpv/1` provider-channel codec, receipts, lineage guard, capability registry, provider descriptors, `TransformProvider`/`CodecProvider`/`CryptoProvider`, `ObjectReader`/`OutputWriter`/`MutationProposal`, FP-01..FP-04 reserved); `crates/nv-stx-extension/` (host runtime: `ExtensionHost`, `BindingResolver`, `ProcessingBroker`, `JobCoordinator`, sandbox, worker RPC server, provider registry); `crates/nv-stx-package/` (co-owned with SEAM-19 per SEAM-01 §3.4: SEAM-16 owns the manifest `extension` object (`ExtensionManifest`), the schema of the core `privileges` field, the `PackageVerifier` trait and the extension checks V8-V12; SEAM-19 owns the artifact container, the manifest core `ArtifactManifest`, signature envelope, trust policy, verification steps 1-15 with their `DEP_*` codes and the verification-policy types `VerificationPolicy<'a>`/`AdmissionMode`; the PCFG descriptor profile and validation/apply engine are SEAM-17's `nv-stx-mgmt-api::pcfg`, §3.22); `crates/nv-stx-provider-sdk/`; `crates/nv-stx-plugin-sdk/`, `crates/nv-stx-plugin-sdk-rt/`, `crates/nv-stx-plugin-sdk-macros/`. Kernel modules tagged SEAM-16: `nv-stx-kernel::authority::providers` (trusted-provider admission), `nv-stx-kernel::publication::release` (required-receipt aggregation, with SEAM-05), `nv-stx-kernel::resources::lineage` (output-lineage enforcement). Shared enums in `nv-stx-types::processing` (OD-EXT-02). Provisional since 0.19, the CT-EXT-46 prototype while OD-EXT-03 is open: `crates/nv-stx-provider-abi/` (the C ABI export shim) and `nv-stx-extension::providers::cabi` (the `CAbiModule` loader, under the non-default `cabi-prototype` feature) |
| Consuming crates/services | `services/nv-stx-storage/`, `services/nv-stx-lb/`, `services/nv-stx-agent/`, `services/nv-stx-kms/`, `services/nv-stx-console/`, `services/nv-stx-verifier/`, `crates/nv-stx-kernel/`, `crates/nv-stx-object-io/`, `crates/nv-stx-metadata/` (record bytes), `crates/nv-stx-s3/`, `crates/nv-stx-rpc/` (`HookCorrelation`), `crates/nv-stx-transport/` (leases for native profiles), `crates/nv-stx-auth/`, `crates/nv-stx-admission/`, `crates/nv-stx-telemetry/`, `crates/nv-stx-mgmt-api/`, `crates/nv-stx-backup/`, `crates/nv-stx-billing/`, `crates/nv-stx-platform/`, `crates/nv-stx-console-proto/`, every crate under `providers/` and `plugins/`, `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/`, `tests/scenarios/` |
| Machine-readable schemas | `schemas/records/ext-package-manifest.v1.schema.json` (the `extension` object and the core `privileges` field; the manifest core `schemas/formats/artifact-manifest.v1.schema.json` is SEAM-19's), `schemas/records/ext-hook-catalogue.v1.json`, `schemas/rpc/ext-worker/v1/*.proto` (worker RPC `nvwk/1`), `schemas/rpc/ext-provider/v1/*.proto` (provider-process channel `nvpv/1`), `schemas/errors/ext.v1.toml` (SEAM-20 §3.4 fragment, domain `0x10`), golden fixtures under `schemas/records/fixtures/ext/` and `schemas/rpc/fixtures/ext-worker/` |
| Planned schemas (created with the code that first needs them) | `schemas/records/ext-installation.v1.schema.json`, `schemas/records/ext-binding.v1.schema.json`, `schemas/records/ext-provider-profile.v1.schema.json`, `schemas/records/ext-processing-state.v1.schema.json`, `schemas/records/ext-receipt.v1.schema.json`, `schemas/records/ext-job.v1.schema.json`, `schemas/records/ext-derived-artifact.v1.schema.json`, `schemas/records/ext-capability-registry.v1.json`, `schemas/records/ext-contract-families.v1.json`, `schemas/records/ext-state-machines.v1.json`, `schemas/ffi/ext-provider-abi.v1.h` and `ext-provider-abi.v1.layout.json` (C-ABI providers; SEAM-01 §3.18 naming) (all to be created) |
| Architecture sources | MVP §1 (L12-L30), §3 (L164-L189, L230-L250, L274), §4 (L298-L349), §6 (L387, L405, L420-L428, L442, L483-L490), §7 (L504, L516-L530), §9 (L590-L613), §10 (L617-L659), §11 (L756), §12 (L818), §14 (L997-L1001), §15 (L1027-L1081), §16 (L1085-L1087), §17 (L1199), §18 (L1250-L1362), §20 (L1410-L1552), §21 (L1556-L1584), §22 (L1652-L1673), §23 (L1688-L1760); MKT §1-§17; CPD intro, §1-§7; ADMIN §1.1-§1.3, §2, §3, §3.1, §5, §5.1, §5.2, §6, §7, §9.2-§9.7; PCFG §1-§7; DIST §1-§6; PDE §1-§8; COV §2-§6; CONF §1.3, §14; FPC §1-§8; NVI §1-§6; CHECK (preamble, amendments, reviewed areas, local anchor table, execution-target maintenance); additionally MVP §2 (L70-L76), §5 (L353-L359), §11 (L756-L812), §12 (L818-L973), §13 (L977-L989), §19 (L1406); FUTURE-FEATURES.md (intro, §FF-004, §FF-012, shared requirements); FUTURE-AI-DATA-CENTER-PLAN.md §11; AI-DATA-FACTORY-FEATURE-GAPS.md §3.4, §5 |

## 1 Purpose and boundary

nv-stx is "a small shared Rust kernel and versioned extension contracts from the first implementation"
[ARCH] (MVP §1 L12). The kernel keeps authority, scoped capabilities, publication coordination, protection
guards, fencing and buffer/resource lifetimes; protocol adapters, policy evaluation, storage/metadata
backends, data-processing providers and operational orchestration are separately testable, signed
modules [ARCH] (MVP §1 L12; §20 L1432-L1440). This seam is the contract between that kernel and every
module that extends it: how a package is described, verified, installed, bound, hosted, invoked, fenced,
audited and removed, and what each kind of module may and may not do.

The subsystem is mandatory from M1, not a future extension; its kernel contracts begin in M0 [ARCH]
(MVP §20 L1412). The five shared subsystem contracts `ExtensionHost`, `PackageVerifier`,
`BindingResolver`, `ProcessingBroker` and `JobCoordinator` are named by the architecture and are part of
M0/M1 [ARCH] (MVP §4 L300), with `ProcessingAuthority` paired with `ExtensionHost` as a §4 contract [ARCH]
(MVP §4 L330; §3.15.1); they are proposed greenfield contracts with no existing implementation [ARCH]
(CHECK L140-L144).

What crosses this seam:

| Crossing | From → to | Owned here |
|---|---|---|
| Package manifest, component digests, declared hooks/capabilities/egress/resources, configuration descriptor | Author/builder (`nv-stx-plugin pack`) → console → card `PackageVerifier` | Schema of the manifest `extension` object (core: SEAM-19 §3.14), required-feature rule, extension admission checks V8-V12 inside SEAM-19's verification steps (§3.4-§3.6) |
| Installation and binding records (system, tenant, namespace provider selection, bucket binding) | Management API (SEAM-17) → `ExtensionHost` → CP-019 or host journal | Record semantics, lifecycle state machines, desired/effective state, revocation inheritance (§3.7-§3.8) |
| Pipeline plan | `BindingResolver` → kernel, `nv-stx-object-io`, nv-stx-lb gate | Plan shape, ordering, bundles, empty-plan fast path (§3.10) |
| Hook invocation | Kernel/object engine → `HookDispatcher` → broker → worker | Hook catalogue, descriptors, modes, deadlines, failure policies, outcomes (§3.9-§3.11) |
| Worker RPC and SDK host calls | Plugin worker ⇄ `ProcessingBroker` | `nvwk/1` frames, messages, handles, method allowlists (§3.12-§3.14) |
| Receipts, release state, dispositions | Hooks → broker → kernel release decision | Receipt schema, evidence and release state machine (§3.16) |
| Derived output proposals and lineage | `OutputWriter` → broker → `PublicationSink` (object-io) | Proposal shape, lineage record, dependency policy, the `LineageGuard` every read path calls (§3.15, §3.17) |
| Durable jobs, schedules, outbox delivery to plugin consumers | Outbox (MD) → `JobCoordinator` → workers | Job record semantics, state machine, idempotency key, leases, replay, fan-out and cycle bounds (§3.18) |
| Trusted provider admission and hosting | Signed provider package → kernel admission → data service or provider process | Provider descriptor, contract-family registry, hosting modes, `link-mode`, provider C ABI, replacement (§3.19-§3.20) |
| Worker confinement | `nv-stx-extension::sandbox` → Linux kernel | Isolation controls, limits, reuse rule (§3.21) |
| Configuration descriptors | Package → host broker → management API | Carrying the descriptor in the manifest, admission lint as a `PackageVerifier` check, sandboxed callback execution (§3.22); the descriptor profile, engine, limits and routes are SEAM-17's (§3.16 there) |
| Plugin-change warning | Host → API/CLI/console | When the warning is emitted and its `change`/`subject` values (§3.23); wire shape SEAM-17 §3.9 |
| Egress and credential references for connectors | Worker → broker → external destination | Broker enforcement of SEAM-12 egress grants, the connector egress policy and secret references (§3.24) |

Explicit non-goals (owned by the neighbour named):

| Topic | Owner |
|---|---|
| ID base type `Id128`, typed-ID text form, generation types, `RequestContext`, `ProviderRef`, `Selection<T>` | SEAM-02 DM (this seam registers ID kinds 0x0040-0x005F and owns the semantics of `BindingGeneration`, `BindingSetGeneration`, `ProviderProfileGeneration` and the EXT side of `LeaseGeneration`; it reads `PipelineGeneration`, whose semantics are SEAM-05's, OD-EXT-18) |
| TiKV key bytes and value encodings of extension records (families `0x09`, `0x0A`, `0x0E`, `0x17`, `0x80`-`0x85`; admin `0x07`, `0x08`), outbox envelope, `ScopedCatalog` trait | SEAM-03 MD |
| `EncodedStore`, `ProtectionProvider`, record framing | SEAM-04 PF |
| Hook positions inside the PUT/GET sequence, guard set G1..G13, publication transaction, `ReleaseDecision` effects | SEAM-05 IO (this seam owns what a hook may do and what a receipt means) |
| Writer locks, retention, fencing counters, epochs | SEAM-06 LK |
| S3 wire semantics, `ProtocolAdapter` S3 shape, CP-021 | SEAM-07 S3 |
| LB⇄storage envelope that carries `HookCorrelation` | SEAM-08 RPC |
| `RegisteredBufferLease`, `TransferBroker`, typed buffers, DMA fencing mechanics | SEAM-09 TR |
| NVIDIA shim C ABI (`nvstx_hdr_t` conventions are reused here, OD-EXT-07) | SEAM-10 FFI |
| `PlacementPolicy`, `MaintenancePlanner`, worker eligibility scoring | SEAM-11 TOP |
| Listener registry; the no-wildcard rule for any provider listener; the egress registry and `EgressGrant` records (SEAM-12 §3.5) | SEAM-12 NET (the `EgressGrantId` kind is EXT 0x0049 `xg`, shared, per SEAM-02 §3.2) |
| Service/device identity, mTLS, `AttestationProvider`, `AdmissionPolicy` | SEAM-13 ID |
| `AuthenticationProvider`, `LocalAccountAuthenticator`, `AuthorizationEvaluator` semantics, capability issuance keys, policy generations, `InvocationGrant` and the derived-output `DestinationGrant`/`DestinationGrantId` (0x00D8 `gt`, SEAM-14 §3.2, §3.16) | SEAM-14 AUZ (this seam owns their packaging, admission and out-of-process dispatch, and enforces destination grants in the broker) |
| `KeyProvider` and KMS wire protocol | SEAM-15 KEY |
| Management routes, OpenAPI, `/dev/v1`, `nv-stxctl` verbs; the PCFG descriptor profile, `ReleaseDescriptor`/`FieldDescriptor`, validation/apply engine `nv-stx-mgmt-api::pcfg`, its limits and callback message shapes and budgets; the `Warning` wire shape | SEAM-17 MGT (§3.9, §3.16; OD-MGT-06) |
| Log/audit/metric/trace formats, CP-006/CP-020 stream semantics, `TelemetrySource`/`ExportSink` | SEAM-18 TEL |
| Process model, systemd units, artifact container and signature envelope, the manifest core `ArtifactManifest` (§3.14 there), verification steps 1-15 and their `DEP_*` codes (§3.15 there), process placement of preview workers (OD-DEP-17), development-mode state machine, on-card paths | SEAM-19 DEP |
| Error taxonomy and S3/HTTP/problem mappings | SEAM-20 ERR (EXT registers its codes, §6) |
| Quota reservations, admission, fairness | SEAM-21 ADM |
| CP-022 semantics, `ProviderOperation` | SEAM-22 KMS |
| Console registry, enrollment channel, fan-out and resumable transfer | SEAM-23 CON |
| `RecoveryProvider`/`CheckpointProposal`, backup manifest | SEAM-24 BAK |
| Meters, usage ledger, CP-023 billing, `MeterCounterSet` and sealed `CounterCheckpoint`s (this seam feeds the `plugin.*` meters, §3.25) | SEAM-25 BIL |
| `SoftwareIntegrationDescriptor`, NVIDIA adapter traits, resource-ownership registry | SEAM-26 NVP (this seam owns only the package mechanics: §3.19) |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| nv-stx-storage (kernel + full `nv-stx-extension`) | Primary extension host, broker, job coordinator, hook dispatcher for body/candidate/read hooks, receipt and release enforcement, in-process trusted providers | Derive and check namespace context for every broker operation [ARCH] (MKT §3 L116); finish required `object.validate`/`object.pre-publish` outside the commit transaction [ARCH] (MVP §9 L596); enforce enabled plugin gates at the data-serving worker [ARCH] (MVP §9 L613); persist installations, bindings, jobs, receipts, lineage and grants through CP-019 [ARCH] (MKT §16 L712) | Load arbitrary tenant native code [ARCH] (MVP §4 L302); run any plugin callback while a publication transaction is open [ARCH] (MVP §9 L596; MVP §20 L1503); keep plugin/job authority only in memory [ARCH] (MVP §17 L1199) |
| nv-stx-lb (kernel + `nv-stx-extension` feature `gate`) | Bounded metadata gates at ingress; in-process CP-021/CP-018/CP-013/CP-015; host of the CP-020 publisher process | Run enabled bounded `put.admit` before receiving expensive content [ARCH] (MVP §9 L592); select eligible workers using required hook/provider capabilities [ARCH] (MVP §9 L593; §12 L818); refresh or reject when its policy generation cannot authorize an action [ARCH] (MKT §16 L716) | Act as the only gate for a direct data path [ARCH] (MVP §9 L613); hold plugin or job state that an LB restart would erase [ARCH] (MVP §17 L1199); relay payload solely to invoke a byte hook [ARCH] (MKT §6 L243) |
| nv-stx-kms | Host of CP-022 adapters only | Load providers only through a signed compatibility manifest and admission policy [ARCH] (MVP §20 L1448) | Load tenant code or bucket plugins [ARCH] (MVP §4 L302); be required when no selected feature uses keys [ARCH] (MVP §20 L1483) |
| nv-stx-agent and built-in management host | Package verification, local inventory, crash-safe installation journal, node-local lifecycle, descriptor serving and structural validation, provider-process supervision, typed dispatch to CP-023 | Boot and stay manageable with zero plugins [ARCH] (MVP §20 L1416-L1418); keep disable/revoke/remove independent of plugin callbacks [ARCH] (ADMIN §1.1 L40; PCFG §3 L79); remain a separate process from native providers [ARCH] (ADMIN §1.1 L44) | Count linked TLS/crypto/schema libraries as plugins or create dummy providers [ARCH] (MVP §20 L1418); let plugin listeners replace its auth/package/recovery routes [ARCH] (ADMIN §1.1 L40); load tenant or provider code in-process [ARCH] (MKT §5 L184; CPD §1 L45) |
| nv-stx-console (headless; also the PDK backend; service name [PROPOSED] decision "named by product owner 31 Oct 2026", the architecture says "console backend") | Download, verify, cache and fan out signed artifacts; PDK registered controller | Stream immutable artifacts by digest over the authenticated card channel [ARCH] (ADMIN §1.3 L72; DIST §4 L113-L117) | Mint publisher signatures or override card checks [ARCH] (ADMIN §1.3 L72); activate a bucket or widen authority by distribution [ARCH] (MVP §15 L1035; DIST §5 L133); store installation authority [ARCH] (DIST §6 L151) |
| nv-stx-verifier (service name [PROPOSED] decision "named by product owner 31 Oct 2026"; the architecture says "device verifier and admission workers", MVP §3 L169) | Admission of the service/device identities that host brokers and providers | Admit service instances independently of any package installation [ARCH] (MVP §3 L274) | Treat installation of a verifier or bootstrap provider as admission [ARCH] (MVP §3 L274; ADMIN §1.1 L46) |
| Plugin workers (bucket plugins, authentication providers, callbacks) | Untrusted native ARM64 Rust processes | Use the safe SDK and versioned RPC only [ARCH] (MVP §4 L304); author crates `#![forbid(unsafe_code)]` [ARCH] (MKT §5 L178) | Receive raw XFS paths, TiKV sessions, root keys, devices, shell or unfiltered egress [ARCH] (MKT §14 L675); mint authority or choose a namespace by parameter [ARCH] (MKT §4 L155) |
| Provider processes (CP-023, CP-005, CP-006, CP-020, reference auth provider) | Trusted product-service code outside the management host failure boundary | Use bounded typed dispatch with the host [ARCH] (CPD §1 L45); keep an explicit service identity [ARCH] (MVP §20 L1445) | Become a bucket toggle [ARCH] (MVP §20 L1445); bootstrap their own installer [ARCH] (MVP §23 L1728) |
| Trusted in-process providers: data-path CP-009..CP-012, CP-014, CP-015; product-service CP-013, CP-016..CP-019, CP-021 sharing a data-service process; CP-022 in nv-stx-kms only | In-process typed providers | Use direct/batched typed calls under broker-owned lifetimes [ARCH] (MVP §20 L1446; MKT §3 L80); share a data-service process only where trust and performance permit, inside that service's admitted trust boundary [ARCH] (MVP §20 L1448; MKT §3 L82) | Add a per-chunk RPC or copy [ARCH] (MVP §4 L302; MKT §5 L176); redefine durable acknowledgement [ARCH] (MVP §20 L1496) |
| nv-stxctl | Operator CLI over SEAM-17 | Expose the same structured change warning [ARCH] (MVP §20 L1454); run `development enable/disable` only as a local privileged action [ARCH] (DIST §2.1 L51) | Hold private CLI-only state or undocumented calls [ARCH] (MKT §9 L298) |
| nv-stx-plugin and pdk-mcp | Author tooling | Generate manifest, digests, descriptors, empty schemas, fixtures [ARCH] (MKT §9 L491; PCFG §7 L193); use the same SDK and channel as production [ARCH] (CPD intro L11) | Provide private first-party paths or database edits [ARCH] (PDE §7 L153); claim host-only results as integration evidence [ARCH] (MVP §20 L1532) |
| Third party: TiKV/PD | Storage of cluster/tenant extension records via CP-019 | - | Be reachable by any plugin [ARCH] (MVP §6 L387) |
| Third party: NVIDIA libraries | Accelerated operations behind providers | - | Be reachable from a bucket worker except through broker-owned operations [ARCH] (MVP §20 L1500) |
| Third party: OCI registry / marketplace | Distribution of signed releases | - | Receive live S3 requests or plaintext [ARCH] (MKT §3 L109) |
| Third party: external destinations/services | Endpoints of Rust connectors | - | Be shipped as alternate-language plugin code [ARCH] (MKT §5 L174; CPD intro L19) |

## 3 Contract

### 3.1 Crate layout, dependency direction and seam tags

SEAM-01 fixes the crate homes and layers (SEAM-01 §3.1-§3.4); this section lists the modules [PROPOSED].

```text
crates/nv-stx-extension-api/   L2, #![forbid(unsafe_code)], portable
  Cargo.toml   [package.metadata.nv-stx] seams-owned = ["SEAM-16"]
               seams-consumed = ["SEAM-02","SEAM-04","SEAM-09","SEAM-11","SEAM-14","SEAM-18","SEAM-20"]  # SEAM-18: TraceContext (L1);
                                                                  # SEAM-11: topology trait re-export (SEAM-01 §3.3 L2 edge)
  src/lib.rs           pub const SEAM_VERSION: &str = "0.3";
  src/ids.rs           PackageId, ReleaseId, InstallationId, BindingId, InvocationId, JobId, ReceiptId,
                       DerivedArtifactId, ScheduleId, EgressGrantId (0x0049 `xg`, shared with SEAM-12),
                       WorkerInstanceId, ProviderSelectionId, CorrelationId, RepresentationId, PackageUploadId (§3.3);
                       derived-output grants use SEAM-14's nv_stx_auth::grant::DestinationGrantId (0x00D8 `gt`)
  src/provider_channel.rs  nvpv/1 frame and message codec (pure, no I/O), so nv-stx-agent can drive provider
                       processes without linking nv-stx-extension (§3.19.5)
  src/nvwk.rs          the nvwk version (RPC_VERSION), the one source (#1126)
  src/class.rs         ExtensionClass, HostingMode, ExecutionProfile, ProcessingProfile
  src/hooks.rs         HookId registry, HookDescriptor, HookMode, FailurePolicy, GateOutcome
  src/plan.rs          PipelinePlan, PlanStep, PlanOperation, PlanRef (0.14; the empty plan is PlanRef::Empty)
  src/dispatch.rs      HookDispatcher (implemented by nv-stx-extension; called by object-io and lb)
  src/publication.rs   PublicationSink (implemented by nv-stx-object-io; called by the broker)
  src/authority.rs     ProcessingAuthority (implemented by nv-stx-extension; called by kernel guards, §3.15.1)
  src/receipts.rs      ProcessingReceipt, ReceiptRef, ReceiptBinding, reuse predicate
  src/lineage.rs       DerivedArtifact, DependencyPolicy, LineageGuard (called by every read path)
  src/capability.rs    CapabilityName registry, CapabilitySet, intersect()
  src/proposals.rs     ObjectReader, OutputWriter, MutationProposal
  src/providers/       descriptor.rs, family.rs (ContractFamilyId registry), transform.rs, codec.rs, crypto.rs,
                       topology.rs  pub use nv_stx_topology::{PlacementPolicy, MaintenancePlanner, RequestScorer}
                                    (SEAM-11 OD-TOP-05 (a); traits stay SEAM-11's)
  src/future.rs        FP-01..FP-04 reserved traits (every method returns EXT_UNSUPPORTED)
  src/correlation.rs   HookCorrelation (carried by SEAM-08)
  src/errors.rs        ExtErrorCode registrations (SEAM-20)
crates/nv-stx-package/         L2, forbid; SEAM_VERSIONS = [("SEAM-16","0.3"),("SEAM-19","0.1")]
  src/manifest.rs      ArtifactManifest core (19)             src/container.rs  artifact layout (SEAM-19)
  src/extension.rs     ExtensionManifest: the `extension` object and the `privileges` schema (16, §3.4.2)
  src/verify.rs        PackageVerifier trait and extension checks V8-V12 (16); steps 1-15, VerificationPolicy<'a>/
                       AdmissionMode, VerificationRecord (19)   src/signature.rs  envelope, signer policy (19)
crates/nv-stx-provider-sdk/    L2, forbid: facade re-exporting provider traits (including the SEAM-11 topology traits
                               re-exported by extension-api) for L5 providers; `doubles` feature (dev-only)
crates/nv-stx-provider-abi/    L2, native(`generated`), provisional (0.19; SEAM-01 0.47): the provider C ABI export
                               shim (`CAbiProvider`, `export_provider!`) of the CT-EXT-46 prototype; removed if
                               OD-EXT-03 selects static
crates/nv-stx-extension/       L4, restricted(`sandbox::spawn`; `providers::cabi` only under `cabi-prototype`, 0.19), card
  Cargo.toml   [package.metadata.nv-stx] seams-owned = ["SEAM-16"]
               seams-consumed includes "SEAM-25" (depends on nv-stx-billing for MeterCounterSet, §3.25)
  src/host.rs          ExtensionHost (installation/binding lifecycle, provider registry)
  src/resolver.rs      BindingResolver (plan cache keyed by bucket + BindingSetGeneration + PipelineGeneration)
  src/broker/          ProcessingBroker, session handle tables, output validation, egress broker
  src/jobs/            JobCoordinator, outbox consumers, scheduler, replay
  src/sandbox/         spawn.rs (the only unsafe module by default; `providers::cabi` also, under `cabi-prototype`),
                       policy.rs, supervisor.rs, warm.rs
  src/rpc/             nvwk/1 server, version negotiation, method allowlists
  src/providers/       admission.rs, cabi.rs (the provisional `CAbiModule` loader over `libc::dlopen`, compiled only
                       under the non-default `cabi-prototype`, 0.19 §3.19.4; kept or removed by OD-EXT-03), process.rs (nvpv/1
                       host side for data-service-hosted provider processes; codec from extension-api)
  src/release.rs       evidence and release transitions (calls kernel::publication::release)
  features: gate (lb), full (storage) — OD-EXT-04
crates/nv-stx-plugin-sdk/      L5p, forbid: contexts, Decision, host API, stream readers, output writers
crates/nv-stx-plugin-sdk-rt/   L5p, native (generated shims only): nvwk/1 client, worker main, abort-on-panic hook
crates/nv-stx-plugin-sdk-macros/ proc-macro: #[hook("...")], #[config], #[callback("...")]
crates/nv-stx-types/src/processing.rs   EvidenceState, ReleaseState, PublicationProfile (semantics SEAM-16, OD-EXT-02)
```

[PROPOSED] Dependency direction follows SEAM-01's rule that L4 engines have no same-layer edges: the object
engine reaches the extension host only through `HookDispatcher`, and the broker reaches the object engine
only through `PublicationSink`; both traits live in `nv-stx-extension-api` and `nv-stx-storage` wires the
implementations at start-up. This replaces the `HookGate`/`PublicationApi` placement in SEAM-05 §3.3
(OD-EXT-01). [PROPOSED] `nv-stx-agent` links `nv-stx-package` and `nv-stx-extension-api` (L2) and never
`nv-stx-extension`; this linkage rule is itself [PROPOSED] in SEAM-01 (§3.3 forbidden-edge table) and
implements the [ARCH] rule that the zero-plugin host needs no CP provider, TiKV, RDMA or DOCA and never hosts
provider code (MVP §20 L1416-L1418; CPD intro L31). Because the agent drives CP-023 and authentication
providers over `nvpv/1`, that codec lives in `nv-stx-extension-api::provider_channel` [PROPOSED]; if linking
`nv-stx-extension-api` would pull `nv-stx-transport` RDMA/NVIDIA features into the agent binary (SEAM-01 INV-WS-09
allows only glibc runtime libraries in its ELF `NEEDED`), the module moves to `nv-stx-package` instead, which the
agent already links. Plugins depend
only on `nv-stx-plugin-sdk` and `-macros` [ARCH] same public SDK, no private first-party path (MKT §1 L25; PDE §7
L153); the crate-edge form of that rule is [PROPOSED]. Every enforcement point carries
`// SEAM-16 INV-EXT-NN: reason`.

### 3.2 Extension classes, hosting modes and processing profiles

Three extension classes [ARCH] (MVP §20 L1442-L1446; MKT §3 L76-L80); authentication providers and NVIDIA
integration adapters are product-service plugins with their own admission scope [ARCH] (MKT §3 L79;
MVP §20 L1426, L1542).

| Class | Installed by | Activated by | Typical members | Execution | Source |
|---|---|---|---|---|---|
| Bucket processing plugin | Tenant administrator installs a pinned package | Bucket owner enables/configures/disables a binding | CP-001..CP-004, CP-007, CP-008, later OCR/vector/models | Sandboxed native ARM64 Rust worker through public capability APIs | [ARCH] (MVP §20 L1444; CPD §1 L51) |
| Required product-service plugin | Superadmin through a signed product/namespace profile | Authorised change with safe drain/cancel; never a bucket toggle | CP-005, CP-006, CP-013 (placement/pool), CP-016/CP-017 (repair and GC planners), CP-018, CP-019, CP-020, CP-021, CP-022 (inside nv-stx-kms only), CP-023, `AuthenticationProvider`s, NVIDIA adapters | Provider process, or in-process where trust/performance permit | [ARCH] (MVP §20 L1445, L1448; MKT §3 L79; CPD §1 L53); CP-022 placement [PROPOSED] |
| Trusted data-path provider | Superadmin (system profile) | Namespace policy admits; bucket selects optional transforms or `none` | CP-009, CP-010, CP-011 (chunking/dedup, codecs, data AEAD), CP-012 (EC), CP-014 (XFS I/O), CP-015 (DOCA/NIXL/cuObject transport) | Direct/batched typed calls in the admitted data service | [ARCH] (MVP §20 L1446; MKT §3 L80; ADMIN §5 L176) |

```rust
// crates/nv-stx-extension-api/src/class.rs   [PROPOSED shapes; class names ARCH]
#[repr(u8)]
pub enum ExtensionClass { BucketPlugin = 1, ProductService = 2, DataPathProvider = 3 }

#[repr(u8)]
pub enum ProductServiceKind { General = 0, AuthenticationProvider = 1, IntegrationAdapter = 2, ManagementHandler = 3 }

pub enum HostingMode {
    StaticLinked { service: DataService },  // matching-build Rust, linked into the release
    CAbiModule   { service: DataService },  // independently loaded behind the provider C ABI (§3.20.4)
    ProviderProcess,                        // own supervised trusted process, typed dispatch (nvpv/1)
    SandboxedWorker,                        // confined native worker (nvwk/1)
    RemoteWorker,                           // admitted worker on another host, nvwk/1 over mTLS (M2+)
}
#[repr(u8)] pub enum DataService { Lb = 1, Storage = 2, Kms = 3 }
```

| Class \ hosting | StaticLinked | CAbiModule | ProviderProcess | SandboxedWorker | RemoteWorker |
|---|---|---|---|---|---|
| BucketPlugin | never [ARCH] (MVP §4 L302) | never [ARCH] (MKT §17 L773) | never | yes | M2+, qualified profile [ARCH] (MVP §20 L1522) |
| ProductService | permitted where trust/performance permit [ARCH] (MVP §20 L1448) | permitted | default [PROPOSED], including every `AuthenticationProvider` (out of the management host process [ARCH] ADMIN §3.1 L114; MKT §9 L438), confined by the §3.21 controls applied through its SEAM-19 unit | never in v1 [PROPOSED]: the agent links no spawner (INV-EXT-02) | no in v1 |
| DataPathProvider | default for the mandatory foundation | default for optional CP-009..CP-012 (OD-EXT-03) | only when measured batched dispatch is acceptable | never | never |

[ARCH] A tenant package cannot gain in-process privilege by declaring itself fast (MVP §20 L1448); install
or configuration can never turn an ordinary tenant package into an in-process provider (CPD §6 L257).
[ARCH] No provider is ever hosted inside the management host (CPD intro L31; MKT §5 L184).

Processing profiles for bucket plugins [ARCH] (MVP §20 L1517-L1522; MVP §18 L1333):

| `ProcessingProfile` | Byte access | Transport | Stage | Notes |
|---|---|---|---|---|
| `metadata-only` | none | none | M1 | Preserves the eligible direct payload path ("RDMA-transparent logic") [ARCH] (MVP §20 L1519) |
| `streaming` | bounded windows over worker RPC | `nvwk/1` `DATA` frames | M1 for the CP-007 reference's bounded inspection and bounded `read_range` reads in async jobs (CP-008 initial materialized-output slice) [ARCH] (MVP §21 L1571; CPD §3 L133; MKT §16 L725, L731); M2 for full streaming inspection and final gates (`put.inspect`/`get.inspect` gates) and their composition [ARCH] (MVP §21 L1572, L1584; MKT §16 L730) | Default SDK reader; native buffer access is optional for authors [ARCH] (MVP §20 L1526) |
| `brokered-native` | opaque handles; trusted helper performs the operation | `request_native_operation` | M2 [ARCH] (MVP §21 L1572; COV §5 L135) | Copies reported [ARCH] (MVP §20 L1520) |
| `native-mapped` | fixed range-limited mapping from a `RegisteredBufferLease` | `map_window` (SEAM-09) | M2 [ARCH] (MVP §21 L1572; COV §5 L135) | Qualified profile only [ARCH] (MVP §20 L1521) |
| `remote` | large payloads through negotiated cuObject/NIXL/native helper | SEAM-09 | M2 [ARCH] (MVP §21 L1572; COV §5 L135) | Exact endpoint/namespace/range/transport admission [ARCH] (MVP §20 L1522) |

#### 3.2.1 Scoped-provider trust model: privilege tiers

The tiers below view the classes and hosting modes above by privilege. They add no rule: each row restates an
architecture statement or an invariant of this seam, cited in its last column (WP-M0-15 task 3; reviewed at
WP-M0-23). `link-mode` is SEAM-01 §3.6's value for the provider crate.

| Tier | Who | Hosting (§3.2) | Address space | Admitted by | `link-mode` | Reaches | Never reaches | Failure blast radius | Source |
|---|---|---|---|---|---|---|---|---|---|
| T0 kernel | nv-stx-storage, nv-stx-lb and nv-stx-kms core | - | its service | release build and node admission (SEAM-13) | - | Authority, scoped capabilities, publication, guards, fencing, buffers | - | its service | [ARCH] (MVP §1 L12; MVP §20 L1432-L1440) |
| T1 static trusted provider | foundation providers linked into a data service (CP-013..CP-019, CP-021; CP-022 in nv-stx-kms only) | `StaticLinked` | the data service (or nv-stx-kms) | signed system profile; matching-build release | `static` | Direct typed calls, broker-owned buffers, its admitted service identity | Tenant choice of hosting; per-chunk RPC (INV-EXT-41) | its service; fail-stop makes the affected operations unavailable | [ARCH] (MVP §20 L1446, L1448; MKT §3 L80) |
| T2 C-ABI trusted provider | optional data-path providers CP-009..CP-012 | `CAbiModule` | the data service | signed system profile; provider C ABI v1; the digest re-hashed on the fd before `dlopen` | `cdylib` | As T1, through `nvstx_provider_api_v1_t`; buffers borrowed between `submit_batch` and completion | Rust trait objects across builds, unwinding across the ABI, `dlclose` | As T1. A panic returns `NVSTX_E_PANIC`, the provider is fail-stopped, and borrowed buffers stay pinned until completion or fence | [ARCH] (MVP §4 L292, L304; MVP §20 L1448); membership [PROPOSED] (OD-EXT-03 (b), D20) |
| T3 provider process | CP-023, CP-005, CP-006, CP-020, authentication providers, NVIDIA integration adapters | `ProviderProcess` | its own unit and account (SEAM-19) | signed system or namespace profile through the management API | `process` | `nvpv/1` with its host; other services only with its own admitted service identity and their existing APIs | TiKV credentials, root keys, management-host credentials, a TCP listener for `nvpv/1` | its unit; host login and package management are unaffected | [ARCH] (CPD §1 L45, L53; MVP §6 L387; ADMIN §1.1 L44); the product-service default [PROPOSED] (table above) |
| T4 sandboxed worker | bucket plugins (CP-001..CP-004, CP-007, CP-008, tenant packages); configuration-callback preview workers (§3.22) | `SandboxedWorker` (`RemoteWorker` M2+) | a confined process serving one `(binding, generation)` (INV-EXT-29) | tenant installation, then owner activation (§3.7) | none: a package, never linked | `nvwk/1` host calls on its allowlist; session handles (§3.14) | Paths, TiKV sessions, keys, devices, shell, network interfaces, other namespaces (INV-EXT-31, INV-EXT-28) | that worker; required gates fail closed (INV-EXT-18, §3.10.4) | [ARCH] (MVP §4 L302, L312; MKT §5 L186; MKT §14 L675) |

The rules that join the tiers:
- A package never moves up a tier by declaring itself fast, nor through installation or configuration (the [ARCH]
  rules of §3.2 above: MVP §20 L1448; CPD §6 L257).
- No provider of any tier is hosted in the management host (§3.2 above: CPD intro L31; MKT §5 L184).
- **The scoped-provider rule.** "Trusted" (T1-T3) means the code's integrity has been admitted. It never means a
  wider data scope.
  - Every call into a provider carries its scoped context, for example `TransformContext { scope: NamespaceScope,
    security_domain, .. }` (§3.20).
  - The kernel rechecks reuse, protection, retention and fencing on whatever a provider proposes [ARCH] (MVP §10
    L633; INV-EXT-26).

#### 3.2.2 What a bucket binding can and cannot grant

A binding only selects and narrows. The effective rights are the intersection of the manifest, platform, tenant
ceiling, namespace policy, binding and hook mask [ARCH] (INV-EXT-14; MKT §4 L155; MKT §9 L493). §3.14 defines that
algebra and §3.10.4 the failure policies; this table only lists their consequences for a binding, with the invariant
and its conformance tests.

| A bucket binding can | A bucket binding can never | Invariant (CTs) |
|---|---|---|
| Activate a tenant-installed, pinned release on this one bucket (owner or delegate) | Activate any other bucket, or let distribution or S3 bucket configuration activate one | INV-EXT-04, INV-EXT-73 (CT-EXT-10, CT-EXT-76) |
| Choose which of the package's declared hooks run, and their order within the bundle rules (§3.10) | Subscribe a hook the package does not declare [ARCH] (MKT §6 L218) | §3.9 rule (CT-EXT-11 covers bundles; no CT yet refuses an undeclared hook: a gap for the WP-M0-23 review) |
| Set configuration within the release's descriptor (§3.22) | Set a key outside the descriptor (`additionalProperties: false`) | INV-EXT-45 (CT-EXT-50) |
| Mark a gate required or optional within the package's declared `failure_modes` | Make a required gate fail open or `skip-on-timeout` | INV-EXT-18 (CT-EXT-23) |
| Narrow capabilities, resources and egress below the tenant ceiling | Add a capability, raise a resource ceiling, or add a destination outside the tenant-approved egress grants | INV-EXT-14 (CT-EXT-16) |
| Name derived-output destinations it holds SEAM-14 destination grants for | Write outside those grants, or into another namespace | INV-EXT-28 (CT-EXT-33) |
| Select the bucket's optional transforms from the namespace's admitted providers, or explicit `none` | Change a provider's class, hosting mode or `link-mode`; admit a provider; select a digest outside the namespace or service-role provider profile [ARCH] (MKT §9 L418) | INV-EXT-42 (CT-EXT-47) |
| - | Grant `native.map-window`, `transfer.remote` or any qualified native or remote profile; these come from system qualification only [ARCH] (MKT §14 L675) | INV-EXT-14 (CT-EXT-16) |
| - | Give a worker keys, TiKV access, paths, devices or a listener | INV-EXT-31, INV-EXT-50 (CT-EXT-36, CT-EXT-54) |
| - | Switch off required backup, audit, authorization or retention | INV-EXT-53 (CT-EXT-57) |
| - | Turn `Continue` into an allow, or enable unsigned code (that comes only from the card-local `development_epoch`) | INV-EXT-16, INV-EXT-06 (CT-EXT-18, CT-EXT-04, CT-EXT-58) |

### 3.3 Identities, generations and kind codes

ID kinds registered in the EXT range 0x0040-0x005F that SEAM-02 §3.2 allocates to this seam [PROPOSED].
All are `Id128` random values with SEAM-02's canonical text form `<prefix>_<26 base32>`.

| Kind | Prefix | Type | Minted by | Scope binding |
|---|---|---|---|---|
| 0x0040 | `pk` | `PackageId` | Host at first registration of `(publisher, name)` | Cluster (system) or tenant (private package) |
| 0x0041 | `rl` | `ReleaseId` | Host at release registration | Bound 1:1 to an `ArtifactDigest` (the release digest; non-ID identities below) |
| 0x0042 | `in` | `InstallationId` | Host | System, tenant or node-local |
| 0x0043 | `bd` | `BindingId` | Host | `(tenant, namespace, bucket)` |
| 0x0044 | `iv` | `InvocationId` | Broker per hook call or job attempt | Binding generation |
| 0x0045 | `jb` | `JobId` | `JobCoordinator` | Namespace + binding |
| 0x0046 | `rp` | `ReceiptId` | Broker (never the worker) | Binding generation + candidate |
| 0x0047 | `da` | `DerivedArtifactId` | Broker at output staging | Namespace |
| 0x0048 | `sh` | `ScheduleId` | Host | Namespace + binding |
| 0x0049 | `xg` | `EgressGrantId` | Host | Namespace (egress destination); the record is SEAM-12 §3.5 `EgressGrant`, one kind shared by NET and EXT (SEAM-02 §3.2 reassignment; was `dg` `DestinationGrantId` in the first draft) |
| 0x004A | `wk` | `WorkerInstanceId` | Supervisor per spawned process | One process lifetime; never reused |
| 0x004B | `ps` | `ProviderSelectionId` | Host | Namespace provider selection |
| 0x004C | `co` | `CorrelationId` | Broker at plan execution | One request or upload |
| 0x004D | `rv` | `RepresentationId` | Broker | Source version + view definition |
| 0x004E | `pu` | `PackageUploadId` | Host upload session | Authority scope + target (ADMIN §5.2 L200) |
| 0x004F-0x005F | - | reserved for EXT | - | - |

Two different grants appear in this document and must not be confused [PROPOSED split; ARCH basis as cited]:

| Name | Kind | Owner | Meaning | Used at |
|---|---|---|---|---|
| `DestinationGrant` / `DestinationGrantId` | AUZ 0x00D8 `gt` | SEAM-14 §3.2, §3.16 (`nv_stx_auth::grant`, `destination-grant.v1.json`: destination bucket, folder prefix, actions, `granted_by`, generation, state) | The bounded grant to write derived output into another bucket of the same namespace, issued by that destination's owner/policy authority [ARCH] (MKT §4 L151; MKT §8 L269) | §3.8 `output.destination_grant`, §3.12.4 `begin_output`, §3.13 `Host::begin_output`, §3.15 `OutputWriter::begin` and `DerivedOutputProposal.destination` |
| `EgressGrant` / `EgressGrantId` | EXT 0x0049 `xg` (shared with NET) | SEAM-12 §3.5 (`nv_stx_net::egress::EgressGrant`); EXT adds the per-connector operation policy `ConnectorEgressPolicy` (§3.24) | Approval of one outbound network destination (host/port/plane, redirects, budget) | §3.12.4 `egress_request`, §3.14.1 `egress:<profile>`, §3.24 |

EXT registers no destination-grant kind of its own.

Non-ID identities [PROPOSED]:

| Name | Type | Definition |
|---|---|---|
| `ArtifactDigest` (the release digest) | `[u8; 32]`, text `sha256:` + 64 lowercase hex; declared in `nv-stx-types` (SEAM-02 §3.7b) and re-exported by `nv-stx-package`; EXT declares no digest type of its own | SEAM-19 §3.14 `artifact_digest`: SHA-256 of the RFC 8785 (JCS) canonical JSON of `manifest.json`; the manifest binds every file digest, so this digest identifies the whole release; an OCI digest is only a transport handle (SEAM-19 §3.14; SEAM-23 OD-CON-26) |
| `SchemaDigest` | `[u8; 32]` | SHA-256 of the canonical configuration descriptor (PCFG §2 L23) |
| `ContractFamilyId` | ASCII `nv-stx.<family>.v<major>`, ≤ 64 bytes | Registry in `schemas/records/ext-contract-families.v1.json` (§3.19.2) |
| `HookId` | `u16` + canonical name | Registry §3.9 |
| `CapabilityName` | ASCII `[a-z0-9.:-]{1,96}` | Registry §3.14 |
| `ProcessingRevision` | `u64` | Increments whenever release digest, configuration generation or model/signature-feed pins of a binding change; "updating a plugin creates a new processing revision" [ARCH] (MKT §10 L503) |
| `IdempotencyKey` | `[u8; 32]` | §3.18.3 |

Generation semantics owned here (types in SEAM-02 §3.8):

| Generation | Advances when | Fences |
|---|---|---|
| `BindingGeneration` | Disable and re-enable commit a new generation [ARCH] (MVP §20 L1511; MKT §4 L161); [PROPOSED] every other binding change also advances it: release pin, configuration, subscriptions, selectors, order, suspend, revoke | New dispatch, output commits under drain/cancel rules, receipts |
| `BindingSetGeneration` | Any change to the bucket's enabled binding set or its ordering (enable, disable, suspend, revoke, re-order, subscription or selector change) [PROPOSED]; it is SEAM-03's `ObjectVersion.binding_set_generation` and the "pipeline generation" the release decision records [ARCH] (MKT §6 L226); type in SEAM-02 §3.8, as SEAM-05 OD-IO-22 (a) adopted (OD-EXT-18) | Plan cache, required-receipt set, `HookCorrelation`, receipts |
| `PipelineGeneration` (read only here) | IO's transform-selection changes (SEAM-02 §3.8; SEAM-03 `BucketTransformConfig` `0xC2`); EXT does not advance it [PROPOSED] (OD-EXT-18) | Plan cache (the plan's worker and provider requirements depend on it), `TransformContext` |
| `ProviderProfileGeneration` | Change of required provider digests, compatibility/security floor, resource limits or protection/transport profile for a namespace/service role [ARCH] (MVP §6 L486) | Provider-dependent operations, receipts naming the provider |
| `InstallationGeneration` [PROPOSED name; `ConfigGeneration` type] | Installation pin, configuration, desired state, ceilings, revocation | Bindings under the installation |
| `LeaseGeneration` (EXT part) | Job lease grant or takeover | Stale worker output and checkpoints [ARCH] (MKT §16 L716) |
| `RevocationFloor` [PROPOSED] `u64`, node scope: per package on the node (#1909 4259febd2) | Every revoke (SEAM-17 §3.12's `POST /v1/system/plugin-installations/{installation_id}/revoke`, `system.plugin_installations.revoke`, of an `active` installation): the revoked release's manifest `security_version` + 1, raised to the highest floor already held in its scope and never lowered (a kept manifest with no readable `u32` `security_version` refuses the revoke `DEP_MANIFEST_UNKNOWN_REQUIRED`, nothing written), kept in the revoked `0x8032` `InstallationRecord` as key 7 (SEAM-19 §3.20's `0x8032` row) and copied into that installation's removal record, so the floor survives removal. The scope is a fail-closed union: a floor-carrying record (state `revoked`, or a removal whose prior state is `revoked`) counts when its instance is the new installation's, or when its artifact is still staged under the new release's package name (`services/nv-stx-agent/src/mgmt/installations.rs` `floor_carrying`, `scope_floor` L790-815, the revoke L1941) [PROPOSED] | An installation create of a release in the scope with `security_version` below the floor, or with none readable, is refused (`DEP_ROLLBACK_REFUSED`); equal to the floor is admitted; the revoked digest itself stays refused on every instance (`DEP_ARTIFACT_REVOKED`) (installations.rs L551-564, L529). A revoked current installation never starts at boot and is stopped (`nv_stx_config::provider_run` `runs`/`stops`, L45, L67). Restore and re-enable cannot revive older releases [ARCH] (MVP §14 L999; CONF §14 L567) |

### 3.4 Package manifest

The published manifest covers identity, ABI and hooks, execution class, CPU/OS/BSP/device requirements,
component and dependency digests, the mandatory configuration descriptor, output schemas, requested
capabilities and egress, limits, determinism/range/streaming properties, state-schema IDs, failure modes,
compatible profiles, license/support policy and evidence [ARCH] (MKT §9 L491; DIST §2 L31-L35; ADMIN §5.2
L196). The release signature binds the configuration artifacts and any callback code [ARCH] (MKT §9 L491).
Manifest requests are not permissions; unknown required fields or capabilities cause rejection [ARCH]
(MKT §9 L493). `manifest.json` is one document: SEAM-19 §3.14 owns its core (`ArtifactManifest`: identity,
kind, execution class, target, ABI, files, dependencies, core resources, configuration reference, build,
SBOM/provenance, license, anti-rollback) and this seam owns the `extension` object and the schema of the core
`privileges` field (§3.4.2) [PROPOSED split, SEAM-01 §3.4; SEAM-19 §3.14].

#### 3.4.1 Handwritten author manifest

The minimal handwritten manifest needs only name/version, SDK ABI, entry point, selected hooks and
requested capabilities [ARCH] (MKT §11 L533). File `nv-stx-plugin.toml` [PROPOSED]:

```toml
[package]
name     = "metadata-check"          # [a-z0-9-]{1,64} (SEAM-19 §3.14 core `name`)
version  = "0.3.1"                   # SemVer 2.0
publisher = "example-co"             # registered publisher handle, or "dev-local" in development (SEAM-19 §3.14)
class    = "bucket-plugin"           # bucket-plugin | product-service | data-path-provider
sdk-abi  = "1"                       # worker RPC major (nvwk/1)
entry    = "bin/metadata-check"      # path inside the package

[hooks]                               # every subscribable hook the package implements
"put.admit"        = { bundle = "core", required = true }
"object.pre-publish" = { bundle = "core", required = true }
"object.committed" = { bundle = "describe", required = false }

[capabilities]
request = ["metadata.read", "state.private", "metric.emit"]
```

Optional keys (0.9) [PROPOSED]. The minimal form above stays valid; the keys below let an author state what `pack`
would otherwise fill with a default, and the SDK template writes them all with explicit values:

```toml
[hooks]
"object.validate" = { bundle = "scan", required = true, mode = "job", failure_mode = "queue" }

[capabilities."source.read"]          # long form: one table per capability
version = "1"
reason  = "read the candidate being validated"

[properties]
deterministic     = true
range_independent = false
streaming         = true

[[errors]]
code    = "dataset.missing"
kind    = "validation_failed"
retry   = "no"
message = "dataset-id is required"

[compatible_profiles]
security  = [{ id = "trusted-infrastructure", version = 1 }]
transport = ["accelerated-strict"]
```

| Key | Default when absent | Rule |
|---|---|---|
| `[hooks."<hook>"].mode` | the one mode the §3.9.1 catalogue offers for the hook | Required when the catalogue offers more than one; must be an offered mode |
| `[hooks."<hook>"].failure_mode` | the default of the hook's class (§3.10.4) for its `required` flag | One policy applied to timeout, error and crash; accepted only inside the class's allowed set, so a required gate can never be given `skip-on-timeout` or `best-effort` |
| `[capabilities] request = [...]` | - | Short form: each name means `version = "1"`, `reason = ""` |
| `[capabilities."<name>"]` | - | Long form: `version` (decimal string) and `reason` (plain text, §3.4.2); a name given in both forms is refused |
| `[properties]` | all three `false` | `false` claims the least: a range-dependent transform is materialized (§3.17) |
| `[[errors]]` | none | Each entry becomes an `extension.errors[]` entry (checked by V12) |
| `[compatible_profiles]` | both lists empty | Same meaning as the `extension.compatible_profiles` row (§3.4.2) |
| `[bundles."<id>"] required, valid_with` (0.10) | `required` = true exactly when one of the bundle's declared hooks is `required`; `valid_with` = `[]` | A bundle the hooks name but `[bundles]` does not list takes the defaults; a listed bundle no hook names is refused (V10: each bundle's `hooks` equals the declarations naming it). Over-requiring fails closed: the owner must enable the bundle |
| `[worker_resources] pids, fds, scratch_bytes, output_ratio` (0.10) | The §3.30 defaults: `pids` 32, `fds` 64, `scratch_bytes` 67108864, `output_ratio` 8000 (permille; §3.30's ratio 8) when `derived.create` is requested and 0 otherwise | Bucket plugins only (V10). A ratio of 0 claims no derived output, so a plugin that writes outputs must request `derived.create` or state the ratio |
| `processing_profiles = [...]` (0.10) | `["metadata-only"]` when every declared hook's §3.9.1 byte access is `none`, otherwise `["streaming"]` | Bucket plugins need at least one (V10); `brokered-native`, `native-mapped` and `remote` are never defaulted |

`nv-stx-plugin.toml` is authoritative for the package `name` and `version`: `pack` refuses a project whose
`Cargo.toml` package name or version differs (SEAM-16 owner ruling on #275 Q4, 2 November 2026) [PROPOSED].

`nv-stx-plugin pack` generates the full `manifest.json` (the SEAM-19 §3.14 core plus the `extension` object of
§3.4.2), the configuration descriptor (empty object schema when there are no settings), digests, SBOM and
unsafe/dependency inventory [ARCH] (MKT §9 L491; PCFG §7 L193; MVP §4 L314). Every `extension` array is written,
empty when it has no entries, so a manifest has one canonical form; the `failure_modes[]` entry of each declared hook
is written from its `failure_mode` (§3.4.2) [PROPOSED].

#### 3.4.2 The `extension` object of `manifest.json`

`manifest.json` is SEAM-19's artifact manifest (`schema = "nv-stx.artifact.v1"`, `ArtifactManifest`,
`schemas/formats/artifact-manifest.v1.schema.json`, SEAM-19 §3.14). This seam owns only its `extension` object
(`ExtensionManifest`, schema `schemas/records/ext-package-manifest.v1.schema.json`) and the schema of the core
`privileges` field; every other field is taken from SEAM-19 unchanged [PROPOSED split; SEAM-01 §3.4; SEAM-19 §3.14].
Earlier drafts of this section defined a complete top-level `PackageManifest`; that type is withdrawn.

Core fields this seam relies on (definitions and checks are SEAM-19's):

| Core field (SEAM-19 §3.14) | Replaces the earlier EXT field | What this seam relies on | Source |
|---|---|---|---|
| `name`, `version` (`[a-z0-9-]{1,64}`, SemVer 2.0), `release_id`, `publisher` (`id = "dev-local"` for unsigned development builds) | `package.name`, `package.version`, `package.publisher` (`local`) | `(publisher, name, version)` unique per artifact digest; production requires the expected signer/issuer policy [ARCH] (DIST §2 L31, L37); `dev-local` admissible only under a current `development_epoch` (SEAM-19 step 10) | as cited; `dev-local` [PROPOSED] (SEAM-19) |
| `artifact_kind`, `execution_class` | - (derived from `class`) | Must agree with `extension.class` (mapping below; checked in V10) | [PROPOSED] (SEAM-19 OD-DEP-09) |
| `target` (`triple`, `cpu_features[]`, `glibc_max`, `kernel_min`, `os[]`, `bsp[]`, `doca?`, `cards[]`) | `target.triple`, `target.cpu_features`, `target.glibc_min`, `target.kernel`/`bsp`/`doca` ranges | Checked against the card by SEAM-19 step 5 (`DEP_TARGET_MISMATCH`); this seam additionally requires `doca` when any file or native dependency links a DOCA library, `kernel_min` when a file needs a kernel interface beyond the glibc/POSIX baseline, and non-empty `bsp[]` for every `native-mapped`, `remote` or `brokered-native` package [PROPOSED] | [ARCH] single target and CPU/Linux/BSP/ABI checks (DIST §1 L17; CPD intro L19; ADMIN §1.3 L72) |
| `abi` (`sdk?`, `worker_rpc?`, `provider_abi?`, `mgmt_api?`, `supervisor?`) | `abi.worker_rpc`, `abi.provider_c_abi`, `abi.rust_link` | `worker_rpc` = the `nvwk` `{min, max}` range negotiated in `HELLO` (§3.12.3). While `nvwk` has one version, the manifest carries it as SEAM-19's single `abi_version` string `"<rpc_version>.0"` (min = max; `nvwk/1` ⇒ `"1.0"`, the author's `sdk-abi = "1"` plus `".0"`), which step 6 matches exactly; a range form is a SEAM-19 manifest-schema change, made when a second `nvwk` version exists (0.11, nv-stx4's D4) [PROPOSED]. (#1126, lane nv-stx3) The `nvwk` version has one source, `nv-stx-extension-api::nvwk::RPC_VERSION` (manifest form `nvwk::MANIFEST_ABI_VERSION`, key `nvwk::MANIFEST_ABI_KEY`); the broker re-exports it (`nv-stx-extension::rpc::RPC_VERSION`) and nv-stx-agent reads it for the platform release's host ABIs (SEAM-19 §3.15 "ABI basis"). `nv-stx-plugin-sdk-rt::RPC_VERSION` (L5p, no first-party edge) and `nv-stx-plugin pack`/`check` (no linkage edge) keep their own value and are held to it by tests (`nvwk_version_agrees`, `pack` `worker_rpc_is_the_one_nvwk_version`, `check` `the_admitted_sdk_abi_is_the_one_nvwk_version`) [PROPOSED]; `provider_abi` = `{major, min_minor}` of §3.19.4 for `CAbiModule`; checked by SEAM-19 step 6 (`DEP_ABI_INCOMPATIBLE`). `StaticLinked` providers ship inside the data-service release, so their Rust link identity is that release's `build` record | [ARCH] versioned RPC/C ABI, matching-build Rust (MVP §4 L304) |
| `entrypoints[]`, `files[]` (`path`, `size`, `sha256`, `mode` `0444`/`0555`, `encoding`) | `components[]` | Payload and dependency digests listed [ARCH] (DIST §2 L32); bounded package layout enforced [ARCH] (ADMIN §1.3 L72); no unlisted file is executable or loaded [PROPOSED] | as tagged |
| `dependencies[]` (exact digests) | - | SEAM-19 step 7 (`DEP_DEPENDENCY_MISSING`); models and signature feeds are pinned here | [ARCH] (DIST §4 L119; MKT §9 L493) |
| `resources` (`memory_bytes`, `memlock_bytes`, `cpu_milli`, `hugepages_2m`, `disk_bytes`, `workers?`) | `resources.{memory_bytes, cpu_millis, pinned_bytes}` | Requests capped by ceilings; worker-only extras are `extension.worker_resources` | [ARCH] (MKT §5 L188; DIST §2 L32) |
| `config` (`descriptor_path`, `schema_sha256`) | `config_descriptor` | Points at the SEAM-17 §3.16.2 `ReleaseDescriptor` (whose `descriptor_version`, `schema_version` and schema digest it carries, PCFG §6 L115); mandatory, configless ⇒ empty object schema with `additionalProperties: false`; pinned by the artifact digest (§3.22) | [ARCH] (PCFG §1 L11, L13; MKT intro L9) |
| `build`, `sbom`, `vex?`, `provenance?`, `qualification_refs[]`, `license` | `package.source`, `evidence[]`, `license` | Source revision and build-input digests, SBOM, provenance and conformance references; entitlement checks stay installation-owned (§3.25) | [ARCH] (DIST §2 L31-L34; MKT §13 L661, L669) |
| `development_only`, `security_version`, `total_size_bytes` | - | SEAM-19 steps 13-14 | as SEAM-19 |
| `privileges` (schema owned here) | - | `{class, capabilities: [CapabilityName], egress_profiles: [string], native_operations: [string], unsafe_exception: bool}`: a projection of the `extension` object, checked inside SEAM-19 step 8 by V10 (class admissible by the installing authority; equal to the values derived from `extension`) and V11 (capabilities and resources within the current ceilings); `DEP_PRIVILEGE_EXCEEDED` does not apply to it (§3.6) | [ARCH] requests are not permissions (MKT §9 L493); shape [PROPOSED] |

The `privileges` projection [PROPOSED, 0.4]. The core `privileges` object is computed from `extension` field by field.
V10 refuses a manifest whose `privileges` differs from it (`manifest_inconsistent`):

| `privileges` key | Projection of `extension` |
|---|---|
| `class` | `extension.class` |
| `capabilities` | the `name` of each `capabilities[]` entry |
| `egress_profiles` | the `destination_profile` of each `egress[]` entry |
| `native_operations` | the `<operation>` of each capability named `native.op:<operation>` (§3.14) |
| `unsafe_exception` | `true` exactly when `unsafe_inventory.forbid_unsafe` is `false` |

- **Missing sources.** An absent array projects to `[]`; that direction is safe, because it grants nothing. An absent
  `unsafe_inventory`, or one without a boolean `forbid_unsafe`, is refused (`manifest_inconsistent`). The field is
  required, and reading its absence as "no exception" would fail open.
- **Canonical lists.** Every list is sorted in ascending Unicode code-point order (the same as UTF-8 byte order) with
  no duplicates. Whether duplicate entries in the source arrays are themselves refused is OD-EXT-30.
- **Exact equality.** `privileges` has exactly these five keys and equals the projection. A malformed source also
  fails V10: a capability name or destination profile that is not a string, or a `forbid_unsafe` that is not a
  boolean.

Artifact identity: `artifact_digest = sha256(JCS(manifest.json))` (SEAM-19 §3.14) is this seam's release digest,
typed `ArtifactDigest` (SEAM-02 §3.7b; §3.3).

`extension.class` and the core classification [PROPOSED] (SEAM-19 §3.14 enums):

| `extension.class` / `product_service_kind` | `artifact_kind` | `execution_class` |
|---|---|---|
| `bucket-plugin` | `plugin` | `processing-worker` |
| `product-service` / `general`, `management-handler` | `provider` | `product-service-provider` |
| `product-service` / `authentication-provider` | `provider` | `auth-provider` |
| `product-service` / `integration-adapter` | `provider` | `integration-adapter` |
| `data-path-provider` | `provider` | `data-path-provider` |

```rust
// crates/nv-stx-package/src/extension.rs   [PROPOSED]; ArtifactManifest (src/manifest.rs) is SEAM-19's
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {                    // ArtifactManifest.extension
    pub extension_version: u16,                   // 1
    pub required_features: BTreeSet<FeatureName>, // unknown => reject (INV-EXT-05)
    pub class: ExtensionClass,                    // must match artifact_kind / execution_class (mapping above)
    pub product_service_kind: Option<ProductServiceKind>,
    pub hosting: HostingDecl,                     // allowed modes + entrypoint name / exported symbol
    pub native_dependencies: Vec<NativeDependency>,
    pub hooks: Vec<HookDeclaration>,              // bucket plugins
    pub bundles: Vec<BundleDecl>,
    pub provides: Vec<ProvidedContract>,          // providers: contract families implemented
    pub capabilities: Vec<CapabilityRequest>,
    pub egress: Vec<EgressRequest>,
    pub callbacks: Vec<CallbackDecl>,             // config.validate / config.options resolvers
    pub output_schemas: Vec<SchemaRef>,
    pub worker_resources: WorkerResourceDecl,     // pids, fds, scratch_bytes, output_ratio (core `resources` beside)
    pub properties: ProcessingProperties,
    pub processing_profiles: Vec<ProcessingProfile>,
    pub state_schemas: Vec<StateSchemaId>,
    pub failure_modes: Vec<FailureModeDecl>,
    pub errors: Vec<PluginErrorDecl>,             // package-local error codes (SEAM-20 §3.24)
    pub compatible_profiles: CompatibleProfiles,
    pub unsafe_inventory: UnsafeInventory,
    pub integration: Option<SchemaRef>,           // SoftwareIntegrationDescriptor (SEAM-26)
    pub upgrade_guidance: Option<String>,         // author-supplied, informational only
    pub extensions: BTreeMap<String, ManifestExtension>, // { critical: bool, value }
}
```

| Field | Type / size | Required | Rule | Source |
|---|---|---|---|---|
| `extension_version` | u16 | yes | `1`; other values rejected unless supported | [PROPOSED] |
| `required_features` | set of `[a-z0-9.-]{1,64}` | yes (may be empty) | Unknown entry ⇒ rejected at SEAM-19 step 3, which validates the `extension` object against this seam's schema (`DEP_MANIFEST_UNKNOWN_REQUIRED`; §3.6 V3) | [ARCH] (MKT §9 L493; PCFG §2 L23) |
| `class` | enum | yes | Must be admissible by the installing authority (§3.7) and match the core `artifact_kind`/`execution_class` (V10) | [ARCH] (MVP §20 L1442) |
| `product_service_kind` | enum | product services | Selects the core `execution_class` (mapping above) | [PROPOSED] |
| `hosting.modes` | set of `HostingMode` kinds (`static-linked`, `c-abi-module`, `provider-process`, `sandboxed-worker`, `remote-worker`), at least one | yes | Bucket plugins: `sandboxed-worker` and optionally `remote-worker` only; every other class: never those two (the §3.2 class × hosting table, checked by V10 from 0.9) | [ARCH] (MVP §4 L312) |
| `hosting.service` | `lb` \| `storage` \| `kms` | exactly when `static-linked` or `c-abi-module` is listed | The data service that links or loads the provider (`HostingMode::{StaticLinked, CAbiModule}{service}`, §3.2); V10 | [PROPOSED, 0.9] |
| `hosting.entry` | entrypoint name or C symbol | yes | Names a core `entrypoints[]` entry (a `0555` ELF64 aarch64 executable in `files[]`) or, for `CAbiModule`, the exported symbol of a `0555` ELF64 aarch64 shared object in `files[]` | [PROPOSED] |
| `native_dependencies[]` | `{name, soname, version, sha256, qualification_ref}` | when used | Only separately qualified dependencies; never a C/C++ plugin-owned worker. `soname` (0.11, OD-EXT-33) is the `DT_NEEDED` name an entrypoint uses for it (V8, §3.6.1) | [ARCH] (MVP §18 L1362; MVP §20 L1521); `soname` [PROPOSED, 0.11] |
| `hooks[]` | `HookDeclaration` `{hook, bundle, required, mode}` (below) | bucket plugins | Each hook declared once, under one bundle, in a mode the §3.9.1 catalogue offers; byte access is the catalogue's, never declared; `required` makes the hook a required gate of the binding (§3.10.2) | [ARCH] (MVP §20 L1507-L1509); shape [PROPOSED, 0.9] |
| `bundles[]` | `{id, required, hooks, valid_with}` | bucket plugins | Required bundles activate atomically; `hooks` lists exactly the declared hooks that name the bundle (V10) | [ARCH] (MKT §6 L218) |
| `provides[]` | `{family: ContractFamilyId, versions: [{major, minor}], descriptor: SchemaRef}` | providers | §3.19; each `versions` entry is a family major and the highest minor implemented | [ARCH] (MVP §20 L1487-L1501); shape [PROPOSED, 0.9] |
| `capabilities[]` | `{name, version, reason}`: `version` a decimal string (`"1"`); `reason` plain text as for `errors[].message` (at most 256 UTF-8 bytes, no Cc or Cf character) [PROPOSED, 0.9] | yes | Request only; effective set = intersection (§3.14). `reason` is author text shown to approving administrators, so it is held to the plain-text rule; checked with V12 (§3.6) | [ARCH] (MKT §9 L493) |
| `egress[]` | `{destination_profile, operations, max_bytes_per_invocation}` | when used | Broker-enforced (§3.24) | [ARCH] (MKT §9 L491; MKT §14 L673) |
| `callbacks[]` | `{name, kind: validate\|options, input_schema, output_schema, budget}` | optional | Bound callbacks only (§3.22.5) | [ARCH] (PCFG §2 L23) |
| `worker_resources` | `{pids, fds, scratch_bytes, output_ratio}`; `output_ratio` is an integer in permille (output bytes per 1000 input bytes; I-JSON has no floats) [PROPOSED, 0.9] | exactly for `bucket-plugin` (V10) | Worker-only extras beside the core `resources`; requests capped by ceilings (SEAM-21 `WorkerPoolSpec`) | [ARCH] (MKT §5 L188) |
| `properties` | `{deterministic: bool, range_independent: bool, streaming: bool}` | yes | Range-dependent transforms need materialization (§3.17) | [ARCH] (MKT §8 L273) |
| `state_schemas[]` | `StateSchemaId` (name + version) | when state used | Recorded with checkpoints; no compatibility promised | [ARCH] (MKT §9 L491; MVP §20 L1458) |
| `failure_modes[]` | `{hook, on_timeout, on_error, on_crash}`, each a `FailurePolicy` (§3.10.4) | yes for each hook | Exactly one entry per declared hook and none for another; each policy within the allowed set of the hook's class (§3.9.1) for the declaration's `required` flag, so a required gate never fails open; `pack` writes the class default unless the author overrides it (§3.4.1); V10 | [ARCH] (MKT §9 L491; MKT §6 L226); allowed sets [PROPOSED, 0.9] |
| `errors[]` | `{code: ^[a-z][a-z0-9_.-]{1,63}$, kind, retry, message ≤ 256}`; `message` is plain text: at most 256 UTF-8 bytes, with no character of Unicode general category Cc (control) or Cf (format: bidi overrides and isolates, zero-width and other invisible characters) and no `{` or `}` (so no `{param}` placeholder) [PROPOSED, 0.5] | optional | `kind` limited to SEAM-20 §3.24's set (`invalid_argument`, `validation_failed`, `limit_exceeded`, `not_found`, `state_conflict`, `dependency_unavailable`, `overloaded`, `deadline_exceeded`, `internal`); `retry` a SEAM-20 §3.10 class; codes unique per package; checked by V12; the extension host registers them as domain `0x7F` package-local codes at installation and renders the declared string as param `plugin_code`; a code a worker raises without a declaration becomes `ERR_PLUGIN_CODE_UNDECLARED` | [ARCH] manifests declare errors (FPC §3 L48); shape [PROPOSED] (SEAM-20 §3.24, OD-ERR-14) |
| `compatible_profiles` | `{security: [ProfileRef {id, version}], transport: [TransportProfileId]}` (SEAM-02 §3.12 `ProfileRef`; SEAM-09 `TransportProfileId`) [PROPOSED, 0.9] | yes | The profiles under which a binding of the package may activate; an empty list places no restriction. A listed profile this node does not implement rejects the package (V3), never dropped. Processing-profile compatibility is `processing_profiles` | [ARCH] (MVP §4 L333) |
| `processing_profiles[]` | set of `ProcessingProfile` (§3.2: `metadata-only`, `streaming`, `brokered-native`, `native-mapped`, `remote`) | bucket plugins (at least one); empty for other classes (V10) | The profiles the worker can run under; binding admission picks one (§3.2) | [ARCH] (MVP §20 L1517-L1522); field rule [PROPOSED, 0.9] |
| `unsafe_inventory` | `{forbid_unsafe: bool, unsafe_crates: [{name, version}], ffi: [{library, reason}]}` | yes | Undeclared unsafe/FFI rejected in production | [ARCH] (MKT §17 L741; MVP §4 L314); item shapes [PROPOSED, 0.9] |
| `integration` | `SchemaRef` | NVIDIA adapters | Content owned by SEAM-26 | [ARCH] (MVP §20 L1540; CPD §4 L173) |
| `upgrade_guidance` | string, at most 4096 UTF-8 bytes, plain text as for `errors[].message` except that LF (U+000A) is allowed | optional | Informational only; never a migration or confirmation step (§3.23); checked with V12 | [PROPOSED, 0.9] |
| `extensions` | map name → `{critical: bool, value}` | optional | Unknown critical entry ⇒ rejected (V3); unknown non-critical entry ignored | [PROPOSED] (INV-EXT-75) |

Schema and shared shapes [PROPOSED, 0.9]. `schemas/records/ext-package-manifest.v1.schema.json` is the normative form
of the `extension` object (its root) and of the core `privileges` field (`$defs/privileges`); SEAM-19 step 3
validates both against it (V3). In the table, "Required" says when a field carries entries: every array field is
always present, empty when unused (§3.4.1), and the schema requires it. The schema holds shape only (types, enums,
patterns, bounds, required and unknown keys) and uses only the keywords of the reference validator
(`tools/fixture-ref/nvx.py`): every rule that relates two fields is a V10 consistency check at step 8, as the class
rules already are. Shapes the struct above names:

```rust
// crates/nv-stx-package/src/extension.rs   [PROPOSED, 0.9]
pub struct HookDeclaration {        // ExtensionManifest.hooks[]
    pub hook: HookName,             // a subscribable §3.9 hook (`object.commit-check` and unknown names: V3)
    pub bundle: BundleId,           // [a-z0-9][a-z0-9-]{0,63}; listed in that bundle's `hooks` (V10)
    pub required: bool,             // a required gate of the binding (§3.10.2)
    pub mode: HookModeDecl,         // sync | streaming | async | job | best-effort; offered by §3.9.1 for `hook` (V10)
}
pub struct SchemaRef { pub path: PackagePath, pub sha256: Sha256Hex }   // a `files[]` entry (SEAM-19 path rule)
pub struct StateSchemaId { pub name: String, pub version: u16 }        // name [a-z0-9][a-z0-9._-]{0,63}, version ≥ 1
```

| Shape | Fields |
|---|---|
| `HookDeclaration` | as above |
| `SchemaRef` (`output_schemas[]`, `provides[].descriptor`, `callbacks[].input_schema`/`output_schema`, `integration`) | `path`: a package path under the SEAM-19 §3.14 path rule, listed in core `files[]`; `sha256`: 64 lowercase hex, equal to that entry's digest |
| `NativeDependency` | `name` `[a-z0-9][a-z0-9._+-]{0,63}`, `version` (≤ 64), `sha256` (64 hex), `qualification_ref` (≤ 256) |
| `CallbackDecl.budget` | `{cpu_ms, wall_ms, memory_bytes, output_bytes}`, each capped by SEAM-17 §3.16.7 |
| `EgressRequest` | `destination_profile` `[a-z0-9][a-z0-9.-]{0,63}`, `operations` (set of `[a-z][a-z0-9-]{0,31}`), `max_bytes_per_invocation` ≥ 1 |

[ARCH] A Cargo `.crate`, a checkout, an `.rlib`, install scripts or a mutable build command are never a
package (ADMIN §5.2 L196; PDE §5 L105; DIST §1 L9, L23); the card runs no Cargo or compiler (PDE §5 L105).

### 3.5 Package payload layout

SEAM-19 owns the container (`.nvx` v1 with its OCI projection, SEAM-19 §3.14; OD-EXT-08 is tracked by SEAM-19
OD-DEP-07/OD-DEP-08). The container entries `nvx-layout` and `signatures/*.dsse.json` are SEAM-19's; EXT constrains
the payload tree that the verifier and hosts read [PROPOSED]:

```text
manifest.json                         SEAM-19 §3.14 manifest; release digest = artifact_digest = sha256(JCS(manifest.json))
bin/<entry>                           ELF64 aarch64 executable (workers, provider processes)
lib/<name>.so                         ELF64 aarch64 shared object (CAbiModule only)
config/descriptor.json                PCFG release descriptor (§3.22)
config/schemas/<scope>.schema.json    one JSON Schema 2020-12 document per supported scope
config/fixtures/{valid,invalid}/*.json generated by the SDK
schemas/output/*.json                 declared output schemas
schemas/state/*.json                  declared state schemas (informational)
data/**                               non-executable data (rules, model weights), mode 0444
sbom/*.spdx.json | *.cdx.json         SBOM
provenance/*                          build provenance (SEAM-19 envelope)
```

| Rule | Tag |
|---|---|
| Regular files and directories only; no symlinks, hard links, device nodes, setuid/setgid bits or absolute/`..` paths (enforced by SEAM-19 step 2) | [ARCH] archive traversal and links escaping the staging root are resisted (DIST §4 L117) |
| Total uncompressed size, file count and per-file size bounded by the staging budget (defaults §3.30; SEAM-19 §3.14 limits) | [ARCH] bounded package layout (ADMIN §1.3 L72; ADMIN §5.2 L202) |
| Only files under `bin/` and `lib/` may be mapped executable, and only if listed in the core `files[]` with mode `0555` (SEAM-19 §3.14) | [PROPOSED] |
| `data/**` is never executed or interpreted as code by the host; packaged interpreters or scripts are rejected | [ARCH] (MKT §5 L178; DIST §1 L11) |
| Every file's SHA-256 must match its core `files[]` entry (SEAM-19 step 4) | [ARCH] (DIST §2 L32) |

### 3.6 PackageVerifier

[ARCH] Every card independently verifies digest, signer/builder, provenance, runtime/hardware
compatibility, resource admission and current trust before staging (MVP §15 L1033). Production requires
the final digest, signature chain, publisher policy/revocation evidence and provenance; development may
accept unsigned artifacts only under the locally established mode epoch; both modes enforce CPU, OS/BSP,
ABI and dependency profile, bounded layout, capability ceilings and quotas (ADMIN §1.3 L72). The same
verifier serves both modes with an `allow_unsigned` policy derived only from local mode, never from a
package flag (ADMIN §9.5 L344).

```rust
// crates/nv-stx-package/src/verify.rs   [PROPOSED]
// SEAM-19 §3.15 owns the steps 1-15, their DEP_* codes, `VerificationPolicy<'a>` (mode, trust, platform facts,
// installed ABIs, staging budgets), `AdmissionMode::{Production, Development { epoch }}`, `TrustPolicy`
// (revocation age `freshness_max_age_s`) and `VerificationRecord`; this seam owns the trait and checks V8-V12.
pub struct VerificationTarget {
    pub node: NodeId,                          // platform facts come from VerificationPolicy.platform (SEAM-19)
    pub authority: InstallAuthority,           // node | system | tenant(TenantId)
    pub ceilings: CapabilityCeilings,
}
pub trait PackageVerifier {
    /// Pure with respect to the payload: reads only the staged bytes and local trust state. Runs SEAM-19 steps
    /// 1-15 in order and the extension checks V8-V12 inside step 8. `PackageRejection` carries the SEAM-19
    /// `DEP_*` code of the failing step or `EXT_PACKAGE_REJECTED` with a V8-V12 subcode.
    fn verify(&self, staged: &StagedArtifact, policy: &VerificationPolicy<'_>, target: &VerificationTarget)
        -> Result<VerifiedRelease, PackageRejection>;
}
pub struct VerifiedRelease {
    pub release_digest: ArtifactDigest,         // = SEAM-19 artifact_digest (nv-stx-types, SEAM-02 §3.7b)
    pub manifest: Arc<ArtifactManifest>,        // SEAM-19 §3.14 core
    pub extension: Arc<ExtensionManifest>,      // the typed `extension` object (§3.4.2)
    pub record: VerificationRecord,             // SEAM-19 §3.15: signature_status (Verified | NotRequiredDevelopment),
                                                // provenance_status (Verified | Unverified), signers, builder,
                                                // development_epoch (SEAM-19 OD-DEP-12 name; no `mode_epoch` alias)
    pub admitted_artifacts: Vec<AdmittedArtifact>, // SEAM-10 type; only route to a loadable path
}
```

Verification runs SEAM-19 §3.15 steps 1-15 in their order, and the first failure rejects and leaves the staged
bytes unexecutable [ARCH] for the checks (ADMIN §1.3 L72; DIST §2.1 L53; DIST §4 L117-L123; PDE §3 L62), order and
codes [PROPOSED] (SEAM-19). The labels V1-V7 and the source-only part of V8 are kept so earlier references stay
valid, but those checks are SEAM-19 steps that raise SEAM-19 codes. The extension checks V8 (extension part), V9,
V10, V11 and V12 run inside SEAM-19 step 8 (privilege ceiling for the class), in that order and before SEAM-19's
own preset-fit check, and raise `EXT_PACKAGE_REJECTED` with the listed subcode. For an artifact carrying `extension`
(`artifact_kind` `plugin` or `provider`, §3.4.2) these checks are step 8's privilege-ceiling check, so SEAM-19 raises
`DEP_PRIVILEGE_EXCEEDED` only for artifact kinds without an `extension` object and each failure has one code
[PROPOSED]:

| # | Check | Performed by; code on failure | Source |
|---|---|---|---|
| V1 | Upload bound and complete; whole-artifact SHA-256 equals the expected digest; no partial package considered | SEAM-19 steps 1 and 4: `DEP_UPLOAD_UNBOUND`, `DEP_ARTIFACT_DIGEST_MISMATCH` | [ARCH] (ADMIN §5.2 L202) |
| V2 | Container layout rules (§3.5); bounded sizes | SEAM-19 step 2: `DEP_ARTIFACT_LAYOUT_INVALID` | [ARCH] (DIST §4 L117) |
| V3 | Manifest parses: core schema, and the `extension` object and `privileges` field against this seam's schema; `extension_version` supported; no unknown `required_features`, critical `extensions`, hook, capability or profile. Both verifiers, from 0.10 [PROPOSED]: for a `plugin` or `provider` artifact, `privileges` against the schema's `$defs/privileges` (other kinds keep `privileges = {}`, SEAM-19 step 8), a present `extension` against the schema root (an absent one is V10's), then any `required_features` entry and any critical `extensions` entry refused, since v1 defines none; the capability-name and profile registries are not machine-readable yet, so those two V3 checks are not implemented (step 8 still refuses every `plugin`/`provider`) | SEAM-19 step 3: `DEP_MANIFEST_UNKNOWN_REQUIRED` | [ARCH] (MKT §9 L493) |
| V4 | Every file digest matches `files[]` | SEAM-19 step 4: `DEP_ARTIFACT_DIGEST_MISMATCH` | [ARCH] (DIST §2 L32) |
| V5 | Production: expected signer/issuer and builder identity, provenance policy, revocation freshness, anti-rollback, no development-only artifact; Development: record `signature_status=not_required_development`, `provenance_status=unverified` | SEAM-19 steps 10-14: `DEP_SIGNATURE_REQUIRED`, `DEP_SIGNER_NOT_TRUSTED`, `DEP_PROVENANCE_INVALID`, `DEP_REVOCATION_STALE`, `DEP_ARTIFACT_REVOKED`, `DEP_ROLLBACK_REFUSED`, `DEP_DEV_ONLY_ARTIFACT` | [ARCH] (DIST §2 L37; DIST §2.1 L53; PDE §3 L62; ADMIN §9.5 L344) |
| V6 | Target triple, ELF class/machine, CPU features, glibc symbol versions, kernel/OS/BSP/SKU/DOCA against the card | SEAM-19 step 5: `DEP_TARGET_MISMATCH` | [ARCH] (ADMIN §1.3 L72) |
| V7 | ABI versions supported by this node's runtime (`nvwk`, provider C ABI, management/supervisor ABI) | SEAM-19 step 6: `DEP_ABI_INCOMPATIBLE` | [ARCH] (ADMIN §3 L102 "incompatible runtime ABI") |
| V8 | Source-only content (`.crate`, source tree), build hooks and install scripts: SEAM-19 step 9. Extension part (step 8): packaged interpreters or scripting engines, C/C++ plugin-owned workers, native dependencies not declared in `extension.native_dependencies[]`. The extension part's byte rules are §3.6.1 (0.11) | SEAM-19 step 9: `DEP_SOURCE_ARTIFACT_REJECTED`; extension part: `EXT_PACKAGE_REJECTED` (`foreign_language_worker`, `undeclared_native_dependency`) | [ARCH] (PDE §3 L62; MVP §18 L1362; MKT §5 L178); byte rules [PROPOSED, 0.11] |
| V9 | Configuration descriptor lint: SEAM-17's descriptor lint (profile and limits of SEAM-17 §3.16.3-§3.16.8) run as a `PackageVerifier` admission check (§3.22.6): supported keywords, bounds, regex/recursion limits, no executable content, schema digest matches the core `config.schema_sha256` | `EXT_PACKAGE_REJECTED` (`descriptor_invalid`, `schema_digest_mismatch`) | [ARCH] (PCFG §5 L111) |
| V10 | Class admissible by the installing authority; tenant authority cannot admit privileged classes, an unsafe exception or a native dependency that is not already system-qualified (it may install a package whose declared native dependencies are system-qualified). An **unsafe exception** is a package whose `extension.unsafe_inventory.forbid_unsafe` is `false`; it is recorded as `privileges.unsafe_exception = true` (§3.4.2) [PROPOSED, 0.4]. `extension.class` agrees with the core `artifact_kind`/`execution_class`, and `privileges` equals its projection of `extension` (§3.4.2). Cross-field consistency of `extension` [PROPOSED, 0.9]: `product_service_kind` present exactly for `product-service`; `worker_resources` exactly for `bucket-plugin`; `hosting.modes` within the §3.2 class × hosting table and `hosting.service` present exactly when `static-linked` or `c-abi-module` is listed; `hooks`, `bundles` and `processing_profiles` empty for every class except `bucket-plugin`, `processing_profiles` non-empty and `provides` empty for it; each hook declared once, in a mode the §3.9.1 catalogue offers for it; each bundle's `hooks` exactly the declared hooks that name it; exactly one `failure_modes[]` entry per declared hook, each policy within the allowed set of the hook's class for its `required` flag (§3.10.4) | `EXT_PACKAGE_REJECTED` (`class_not_permitted`, `manifest_inconsistent`) | [ARCH] (ADMIN §2 L85; ADMIN §5 L176; MKT §5 L180; MVP §18 L1362; a required gate never fails open, MKT §6 L226); consistency rules and the unsafe-exception definition [PROPOSED] |
| V11 | Requested capabilities and resources within current ceilings (installation step re-checks). Where the verifier gets the ceilings at staging is OD-EXT-34 (0.11); until it is decided V11 is not implemented and step 8 keeps ending at `EXT_CHECKS_NOT_IMPLEMENTED` | `EXT_PACKAGE_REJECTED` (`capability_ceiling`, `resource_ceiling`) | [ARCH] (ADMIN §1.3 L72) |
| V12 | Declared `errors[]`: code syntax and uniqueness, `kind` within the SEAM-20 §3.24 set, `retry` a SEAM-20 §3.10 class, `message` ≤ 256 bytes of plain text with no `{param}` placeholders. Plain text: no Unicode Cc or Cf character and no `{` or `}` (§3.4.2 `errors[]` row) [PROPOSED, 0.5]. Other declared author text [PROPOSED, 0.9]: each `capabilities[].reason` (≤ 256 UTF-8 bytes) and `upgrade_guidance` (≤ 4096 UTF-8 bytes, LF allowed) has no Cc or Cf character, because administrators read it when they approve the package. Order with V3 [PROPOSED, 0.10]: a declaration or text that breaks the schema shape (code syntax, a `kind` or `retry` outside its set, more than 256 characters) is refused first, by V3 at step 3 with `DEP_MANIFEST_UNKNOWN_REQUIRED`; what V12 refuses at step 8 is what the schema cannot express: a duplicate code, more than 256 (or 4096) UTF-8 bytes, a Cc or Cf character, a `{` or `}`. V12's own syntax, kind and retry checks stay as defence in depth | `EXT_PACKAGE_REJECTED` (`error_declaration_invalid`; `declared_text_invalid` for the other author text) | [ARCH] manifests declare errors (FPC §3 L48); check [PROPOSED] (SEAM-20 §3.24) |

[ARCH] Upload completion means verified staging only; execution needs a separately authorized installation
and current activation checks (ADMIN §5.2 L200; DIST §6 L149). [ARCH] Production rejects unsigned and
development-only artifacts (ADMIN §9.5 L344). [ARCH] Development never fabricates publisher or production
qualification evidence (ADMIN §5.2 L196); a development success never promotes a build's trust (PDE §5
L107). [PROPOSED] The node-scope result is SEAM-19's `VerificationRecord` (host-journal record `0x8030`, step 15);
for cluster scope the release record (§3.8) references it, keyed by `(release_digest, node, policy,
development_epoch)`; a development-epoch change invalidates every `NotRequiredDevelopment` result (DIST §2.1 L55;
SEAM-19 `DEP_MODE_EPOCH_STALE`).

#### 3.6.1 V8 byte rules (0.11)

V8's extension part runs first in SEAM-19 step 8, for `plugin` artifacts and for `provider` artifacts hosted as a
`process`. It reads only what step 9's bounded capture already holds (each entrypoint's `DT_NEEDED` names, SEAM-19
§3.15 row 9) and the first four decoded bytes of every file, so it adds no new bound [PROPOSED, 0.11]. The anchors are
INV-EXT-09/10, the §3.5 rule that `data/**` is never executed, the sandbox's runtime-library set (§3.21 Filesystem
row) and SEAM-19 §3.14's "Python/C/C++ worker implementations ... are rejected as a way around the Rust-only rule".
The rules run in this order, entrypoints in `entrypoints[]` order and files in `files[]` order; the first failure
decides:

| # | Rule | Subcode |
|---|---|---|
| a | Every entrypoint is bound by the manifest `build.records[]` to a SEAM-01 build record (the binding SEAM-19 step 4 verifies, INV-DEP-51). An entrypoint without one is not first-party Rust | `foreign_language_worker` |
| b | An entrypoint's `DT_NEEDED` names a C++ runtime (`libstdc++.so.*`, `libc++.so.*`, `libc++abi.so.*`) that no declared `native_dependencies[]` entry names by its exact `soname`. A package whose declared C++ library needs the runtime declares the runtime itself, qualified like any other library (SEAM-01 INV-WS-02/-44: declared third-party native code behind a reviewed Rust interface) | `foreign_language_worker` |
| c | Every other `DT_NEEDED` name is in the base set or equals the `soname` of a declared `native_dependencies[]` entry (OD-EXT-33). The base set is what a glibc Rust binary needs: the target triple's loader (`ld-linux-aarch64.so.1` for `aarch64-unknown-linux-gnu`, `ld-linux-x86-64.so.2` for `x86_64-unknown-linux-gnu`), `libc.so.6`, `libm.so.6`, `libgcc_s.so.1`, `libpthread.so.0`, `libdl.so.2`, `librt.so.1` and `libutil.so.1` (the last four are merged into `libc` from glibc 2.34; an older link still names them) | `undeclared_native_dependency` |
| d | No file outside `bin/` and `lib/` starts with the ELF magic (`7F 45 4C 46`) or `#!`: a packaged interpreter, scripting engine or script | `foreign_language_worker` |

With no `extension` object (V10 refuses that next) the declared set is empty. Limits, stated as in SEAM-19 CT-DEP-48:
a statically linked interpreter, C or C++ code linked into a Rust binary, and `lib/*.so` of a `c-abi-module` (trusted
providers only; not captured) are out of scope. Rule d also refuses an ELF carried as data (an eBPF object, a firmware
blob); that is deliberate and fails closed. CT-EXT-83 covers every rule with a refusal and a paired acceptance.

### 3.7 Lifecycle: availability, staging, installation, activation

Registration, staging, installation and enabling bucket bindings are separate steps [ARCH] (MVP §23 L1744;
FPC intro L9; DIST §5 L127-L133). Physical availability, system-provider installation, tenant installation
and bucket-owner activation are distinct states; distribution cannot activate a bucket or widen authority
[ARCH] (MVP §15 L1035). A supplied offline bundle is available content until explicitly installed; a
zero-plugin boot reports zero installations [ARCH] (MVP §20 L1418).

#### 3.7.1 Package availability (per node)

```mermaid
stateDiagram-v2
    [*] --> Available: in offline bundle or catalogue (not installed)
    Available --> Uploading: upload session reserved
    Uploading --> Uploading: verified chunk ranges
    Uploading --> Rejected: SEAM-19 step 1-15 failure (extension checks V8-V12 in step 8)
    Uploading --> Staged: complete + verified (inactive)
    Staged --> Installed: authorized installation references release
    Installed --> Staged: last installation removed (artifact kept per cache policy)
    Staged --> Evicted: cache policy, never while mapped or in transfer
    Rejected --> [*]
    Evicted --> [*]
```

[ARCH] Cache eviction cannot free an active executable mapping or an in-flight transfer (DIST §4 L119).

[PROPOSED] As built (S2.2 task 5c, #1908 103face8e): `Staged -> [*]` is SEAM-17's `DELETE
/v1/system/plugin-packages/staged/{artifact_digest}`. It removes a staged artifact only when nothing references it:
an installation whose latest `0x8032` record is in any state but `removed` pins the digest (`failed` and `revoked`
count), an upload of it is `open` or `completing`, a provider session is up from its release (a hosted provider's
supervisor admitted it, even after its installation is gone), or, for a `core` artifact, it is the running core or
named by an unsettled core upgrade. Any of these is `409` `EXT_PACKAGE_REFERENCED`, nothing journalled and the tree
kept. Otherwise one batch journals the `0x8030` payload-version-2 `removed` record and `ext.package.staged_removed`,
and the tree is removed after it (`services/nv-stx-agent/src/mgmt/package/staged_remove.rs` L18-30, L252).

#### 3.7.2 Installation (system, tenant, node-local)

Installation status distinguishes staged, waiting-for-dependencies, active, failed and removed [ARCH]
(ADMIN §1.1 L36). Configuration resources report desired state separately from effective state, observed
generation and failure reason [ARCH] (ADMIN §3 L103).

```rust
// crates/nv-stx-extension-api/src/lifecycle.rs   [PROPOSED; state names ARCH (ADMIN §1.1 L36)]
pub enum DesiredInstallState { Enabled, Disabled, Removed }
pub enum EffectiveInstallState {
    Staged,                       // installed record exists, not started
    WaitingForDependencies { missing: Vec<DependencyRef> },
    Active { generation: u64, executors: u32 },
    Failed { reason: StateReason },
    Revoked { floor: u64, reason: StateReason },
    Removed,
}
```

```mermaid
stateDiagram-v2
    [*] --> Staged: POST installation (pinned release, ceilings)
    Staged --> WaitingForDependencies: enable; dependency or executor not ready
    WaitingForDependencies --> Active: dependencies ready on eligible executors
    Staged --> Active: enable; ready
    Active --> Staged: disable (drain or cancel completes)
    Active --> Failed: crash loop, admission loss, provider failure
    Failed --> Active: explicit retry / new generation
    Active --> Revoked: revoke (immediate fence)
    Staged --> Revoked: revoke
    Revoked --> Staged: higher authority re-admits through a new generation
    Staged --> Removed: DELETE (drain/cancel parameters)
    Failed --> Removed: DELETE
    Revoked --> Removed: DELETE
```

| Rule | Tag |
|---|---|
| Before activating a binding or routing work, the required provider/runtime is available on eligible executors; otherwise the binding stays pending and unready nodes are excluded | [ARCH] (DIST §5 L136) |
| Only eligible ready executors receive work; partial rollout never reports cluster readiness | [ARCH] (MVP §15 L1035; DIST §5 L134) |
| Activation is an atomic local generation transition after valid staging and safety checks | [ARCH] (DIST §5 L138) |
| Revocation is distinct from disable: it fences the identity promptly, prevents new grants, keeps desired state and reason; replaying an old enable cannot restart revoked code | [ARCH] (ADMIN §5 L172) |
| A system revoke is inherited by affected tenant installations and bindings; a child cannot re-enable a revoked parent; re-admission is an explicit new generation | [ARCH] (ADMIN §5 L172; MVP §15 L1053) |
| A compromised package can be suspended centrally without erasing the owner's desired configuration | [ARCH] (MKT §13 L665) |
| Disable, revoke, remove and drain/cancel are core-authorized and independent of validators, choice callbacks, worker health, stored-settings validity or a present release | [ARCH] (PCFG §3 L79; MKT §9 L324; CPD §4 L169) |
| Core artifacts never use the plugin-installation routes; core upgrade is its own privileged operation | [ARCH] (ADMIN §1.1 L30; MVP §3 L242) |
| Package removal/reinstallation retains enrollment and security floors, runtime fencing and the warning-only policy | [ARCH] (MVP §20 L1420) |

[PROPOSED] **As built for system provider installations on the node** (S2.2: tasks 5b, 5c and 5d-a in #1908
103face8e, 5d-b-1/5d-b in #1931 27f38ecd3, the revoke in #1909 4259febd2, M3 in #1940 9341ef8a0, 5d-b-3 in #1969
e9839f185; `services/nv-stx-agent/src/mgmt/installations.rs` module doc L1-108). The record's `state` is the
effective state and the desired state is kept beside it (SEAM-19 §3.20 `0x8032`):

- **Desired vs effective.** `PATCH …/{installation_id}` records the desired state only (`enabled` or `disabled`),
  in one batch with its audit record. The provider unit follows the journal: an instance runs iff its deciding
  record (its current installation's latest) is `active` with desired `enabled`, and is stopped when that record is
  `active` with desired `disabled`, `failed`, `removed` or `revoked` (`crates/nv-stx-config/src/provider_run.rs`
  L7-20, `runs` L45, `stops` L67). So a disable stops the provider and an enable starts it at the provider set's next
  reconcile. An enable of a `revoked` installation is `DEP_ARTIFACT_REVOKED`; of a `failed` one `ERR_UNSUPPORTED`
  (the retry edge is not built) (installations.rs L905-930).
- **Revoke** (`POST …/{installation_id}/revoke`, body `reason` required, `mode` `drain` (default) or `cancel`): only
  an `active` installation (desired enabled or disabled) with nothing pending; anything else is `409`
  `EXT_INSTALLATION_ACTIVE`, nothing journalled. One batch: the `0x8032` version-4 `revoked` record (key 7 the §3.3
  `RevocationFloor`, key 25 the reason), the operation (`succeeded`) and `ext.installation.revoked`. The mode is held
  in process only, never on the record, and appears only in the audit details: `drain` sends `nvpv/1` `SHUTDOWN` and
  waits up to 10 s (`REVOKE_DRAIN_GRACE`, `mgmt/providers.rs` L633) for the session to close, then the helper's
  Stop; `cancel`, or no mode in process (after a restart), stops at once (providers.rs L11-13).
- **Removal** (`DELETE …/{installation_id}[?teardown=drain|cancel]`, default `drain`): removable are `failed` or
  `revoked` with no provider session up from its release, and `active`, desired enabled or disabled, with nothing
  pending; anything else (`activating`, an install pending, a failed or revoked installation's live provider) is
  `409` `EXT_INSTALLATION_ACTIVE`, nothing journalled (installations.rs L1570-1600). One batch: the `0x8032`
  version-3 `removed` record, for a `drain` of a running provider its `plugin_installation` operation (`running`),
  and `ext.installation.removed`, the request-time event; the `200` follows its `fdatasync`. Then `drain` sends
  `SHUTDOWN` and waits up to the same 10 s before the Stop, and the operation's terminal rev is `succeeded`, or
  `failed` with `EXT_PROVIDER_STOP_FORCED` when the provider was stopped without closing its session in time (the
  grace passed, the send failed, or a re-install cut the drain short); `cancel` stops at once with no operation. The
  removal record and its audit are never rewritten: the forced stop is recorded in the operation only
  (`finish_removal`, L1330-1341; XO ruling R1 on #1969, 12 November 2026). The release directory and active link
  are kept (`state_reason` `release_kept_reclaim_pending`).
- **A re-install preempts a pending drain.** Before a create journals anything, a revoke or removal drain pending on
  the instance skips the rest of its grace and its Stop is queued at once, bound to that record's seq; the create
  waits at most 5 s (`PREEMPT_WAIT`, providers.rs L636) for the Stop to execute, and if it was refused or did not
  finish it is refused `EXT_REVOKE_STOP_PENDING`, nothing journalled (installations.rs L369-383, INV-EXT-13).

#### 3.7.3 Bucket binding

Each binding records `desired_state` separately from `effective_state`; an enabled binding can be suspended
because its package was revoked or its execution profile is unavailable; both and the reason are displayed
[ARCH] (MKT §4 L159).

```mermaid
stateDiagram-v2
    [*] --> Pending: create (desired=enabled)
    [*] --> Disabled: create (desired=disabled)
    Pending --> Active: bundle validated atomically, runtime ready on eligible executors
    Pending --> Suspended: runtime/profile unavailable
    Active --> Draining: desired=disabled, mode=drain (new generation, no new dispatch)
    Active --> Cancelling: desired=disabled, mode=cancel (new generation, output commits fenced)
    Draining --> Disabled: recorded old-generation work finished
    Cancelling --> Disabled: leases fenced, DMA drained
    Active --> Suspended: parent revoked, profile unavailable, feed gap
    Suspended --> Pending: cause cleared by a new generation
    Disabled --> Pending: re-enable (new generation; future-events-only or authorised catch-up)
    Active --> Pending: update / reconfigure (new generation)
    Disabled --> [*]: remove
```

| Rule | Tag |
|---|---|
| Installation never runs a plugin or activates it on existing or future buckets | [ARCH] (MKT §4 L138; MVP §15 L1053) |
| Disabling commits a new generation, stops new dispatch and explicitly drains or cancels | [ARCH] (MVP §20 L1511) |
| Drain permits only recorded old-generation work authorised by the transition; cancel/revoke prohibits new output commits | [ARCH] (MKT §4 L161) |
| An in-flight upload whose required validation is cancelled cannot silently bypass validation | [ARCH] (MKT §4 L161) |
| Re-enabling creates a new generation with an explicit choice of future-events-only or authorised catch-up/reprocessing | [ARCH] (MKT §4 L161) |
| Disabling never erases retained output, audit, malware findings, quarantine state or Object Lock | [ARCH] (MKT §4 L165; MVP §20 L1511) |
| New operations use the new binding generation; earlier candidates keep their recorded release obligations until authorised disposition | [ARCH] (MVP §15 L1079; MKT §4 L163) |
| An update needing additional rights must be approved by the tenant administrator and explicitly selected by the bucket owner; no silent `latest` | [ARCH] (MKT §4 L165; MVP §15 L1079) |
| An authorised S3 bucket-configuration request may activate an already tenant-installed handler; it cannot install code or activate other buckets | [ARCH] (MVP §7 L530; CPD §1 L51) |
| Configuration requiring an unavailable selected handler never succeeds | [ARCH] (ADMIN §9.2 L283; MVP §7 L530) |

### 3.8 Records (semantics; bytes in SEAM-03)

Cluster/tenant installation approvals, binding generations, jobs/checkpoints, receipts, output lineage and
destination grants persist through CP-019 on shared TiKV/PD [ARCH] (MKT §16 L712). Node-local installation
state lives only in the host journal on the OS state volume and is never imported as cluster authority
[ARCH] (MVP §20 L1418; MKT §16 L712; ADMIN §1.1 L36). Tenant installation records hold approved software
identities and capability ceilings, never a tenant-wide object catalog or processing identity [ARCH]
(MVP §6 L490).

| Record (architecture name) | Store | MD family | Key tuple (MD) | Source |
|---|---|---|---|---|
| `PluginPackage` (release) | Host journal (node) and admin domain (cluster) | administrative family `0x0D` (SEAM-03 §3.4.6) | `package_id`, `release_digest` | [ARCH] record name (MKT §3 L125) |
| `TenantInstallation` | CP-019 admin domain | `0x07` | tenant, `install_id` | [ARCH] (MVP §6 L490) |
| System installation | CP-019 admin domain; node-local copy in host journal | `0x08` | `install_id` | [ARCH] (MKT §16 L712) |
| Product-provider profile / provider selection | CP-019 namespace domain | `0x09` | `service_role:u16`, generation | [ARCH] (MVP §6 L486) |
| `PluginBinding` | CP-019 namespace domain | `0x80` | scope, `binding_id`, generation | [ARCH] (MVP §6 L483) |
| Processing state and `ProcessingReceipt` | CP-019 namespace domain | `0x81` | binding, generation, bucket, key, gen | [ARCH] (MVP §6 L484) |
| Durable job / schedule | CP-019 namespace domain | `0x82`, `0x83`, `0x84` | `job_id`; queue index; `schedule_id` | [ARCH] (MVP §6 L485) |
| Binding-private state | CP-019 namespace domain | `0x85` | `binding_id`, `binding_key` | [ARCH] (MKT §9 L406) |
| `DerivedArtifact` | CP-019 namespace domain | `0x17` | bucket, key, gen, `artifact_id` | [ARCH] (MKT §3 L125; MKT §8 L269) |
| `Destination` (outbound connector destination: SEAM-12 `EgressGrant` reference plus this seam's `ConnectorEgressPolicy`, §3.24) | CP-019 namespace domain | `0x0E` | `dest_id` | [ARCH] (ADMIN §9.2 L285) |
| `DestinationGrant` (derived-output grant into another bucket of the namespace; record shape SEAM-14 §3.16 `destination-grant.v1.json`, ID `DestinationGrantId` AUZ 0x00D8 `gt`) | CP-019 namespace domain | `0x44` (SEAM-03 §3.4.4; logical schema SEAM-14) | `grant_id` | [ARCH] destination grants persist through CP-019 (MKT §16 L712; MKT §4 L151) |
| `Invocation` | Not persisted per hook call; job attempts persist in the job record; audit carries invocation IDs | - | - | [ARCH] record name (MKT §3 L125); persistence choice [PROPOSED] |

Value fields [PROPOSED unless tagged; field lists ARCH as cited]:

`PluginBinding` (MVP §6 L483; MKT §9 L363-L384; MKT §4 L159):

| Field | Type | Notes |
|---|---|---|
| `binding_id`, `generation` | `BindingId`, u64 | Generation ≥ 1, strictly increasing |
| `scope` | `{tenant, namespace, bucket}` IDs | Broker-derived; immutable for the binding |
| `installation_id`, `installation_generation` | ID, u64 | Tenant installation pinned |
| `release_digest`, `schema_digest` | 32 B each | Pinned release and configuration schema [ARCH] (MKT §9 L316) |
| `desired_state` | `enabled` \| `disabled` | Set only by owner/delegate [ARCH] (MKT §9 L384) |
| `effective_state`, `reason` | enum §3.7.3, `StateReason` | Reported, not written by callers |
| `disable_mode` | `drain` \| `cancel` | Required with `desired_state=disabled` [ARCH] (MKT §9 L384) |
| `subscriptions[]` | `{hook, mode, required, deadline_ms, budget, failure_policy, feature?}` | Per-hook [ARCH] (MVP §20 L1509) |
| `order` | u32 | Position in the owner-selected order [ARCH] (MKT §6 L226) |
| `selectors` | `{prefixes[], exclude_prefixes[], event_classes[], content_rules[]}` | Untrusted content-type/tags cannot exempt an object from a security gate [ARCH] (MKT §9 L384) |
| `input_policy` | `released-versions-only` \| `any-committed` | `any-committed` needs an inspection grant for quarantined content [ARCH] (MKT §10 L501) |
| `output` | `{destination_grant: nv_stx_auth::grant::DestinationGrantId, prefix}` | Required for `derived.create`; SEAM-14 §3.16 grant (AUZ 0x00D8 `gt`) |
| `config_generation`, `config_ref` | u64, opaque | PCFG desired generation |
| `limits` | `{max_concurrency: u16, max_output_ratio: u16, max_fanout: u16, max_inflight_bytes: u64, max_backlog_jobs: u32, max_backlog_age_s: u32, backlog_policy: report-lag \| throttle-source}` [PROPOSED fields beyond the MKT example] | Capped by system/tenant/user/namespace ceilings [ARCH] (MKT §9 L379, L384); backlog bounds per binding [ARCH] (MKT §12 L622) |
| `replay_policy` | `future-events-only` \| `catch-up{from}` | [ARCH] (MKT §9 L380; MKT §4 L161) |
| `capabilities_effective` | `CapabilitySet` | Computed intersection, stored for audit |
| `processing_revision` | u64 | §3.3 |
| `revocation_floor` | u64 | Copied from parent at each generation |

[PROPOSED] (WP-D1-07 task 3) Bytes v1: SEAM-03 §3.6.11 R22 (`schemas/records/md/plugin-binding.v1.proto`, `schema_id`
`0x0318`).
- **Fields in v1.** v1 carries `binding_id`, `generation`, the bucket of `scope`, the installation pin, both digests,
  the three state fields with `disable_mode`, `subscriptions[]` as `{hook, mode, required, deadline_ms}`, and `order`.
- **Fields still to come.** Every other row above has a reserved field number and arrives append-only.
- **What a v1 binding cannot carry.** It cannot carry `selectors`, an `output`, `limits` or a `replay_policy`. The
  resolver therefore reads a v1 binding as no selectors (every object of the scope), no derived output,
  platform-default limits and `future-events-only`.
- **Codes.** The `effective_state` codes are this section's §3.7.3 states in diagram order: `Pending`, `Active`,
  `Draining`, `Cancelling`, `Suspended`, `Disabled`. The binding `StateReason` codes are `ParentRevoked`,
  `ProfileUnavailable`, `RuntimeUnavailable`, `FeedGap` and `Restored` (INV-EXT-52's `Suspended(restored)`), a reason
  being present exactly when the state is `Suspended`. The mode codes are §3.9.1's modes in table order: `sync`,
  `streaming`, `async`, `job`, `best-effort`.
- **Bucket scope only in v1** (XO ruling of 8 November 2026). A namespace-level binding is refused (SEAM-03 R22),
  because the plan cache key, the W1 pin and G5 each carry the bucket's one generation.
- **The bucket's `BindingSetGeneration`** (OD-EXT-18) is the R23 head row of its scope. That row is PluginBinding with
  an all-zero `binding_id` and generation 0. A PUT is guarded by OD-EXT-35's `BindingSetPin` in BucketRecord `0x03`,
  which carries the same value, and never by the head key itself (XO ruling (b)). A scope that has never been bound has no head row and generation 0. Every
  binding change of the scope advances the row in the same transaction, from a locking read. The plan cache keys on
  it, and a scope with bindings but no head row fails closed (INV-EXT-18).

`TenantInstallation` (MKT §4 L136; ADMIN §5 L165; MKT §9 L350-L358): `install_id`, `generation`,
`release_digest`, `allowed_hooks[]`, `capability_ceiling[]`, `allowed_execution_profiles[]`,
`allowed_destination_profiles[]`, `resource_ceiling`, `egress_ceiling`, `namespace_coverage[]`,
`automatic_bucket_activation = false` (constant; any other value rejected), `entitlement_ref`,
`desired_state`, `effective_state`, `revocation_floor`, `template_config_ref` (scope-neutral, §3.22.4).

Provider selection / profile (MVP §6 L486): `service_role: u16`, `generation`, `required_provider_digests[]`,
`compatibility_floor`, `security_floor`, `resource_limits`, `protection_profile`, `transport_profile`,
`permitted_bucket_crypto_selections[]` (beneath namespace policy).

Processing state (MVP §6 L484): `binding_id`, `binding_generation`, `candidate_or_version`
(`InternalGenerationId`), `checkpoints[]` (`{hook, confirmed_offset: u64, processing_revision, state_schema,
blob ≤ 64 KiB}`), `required_receipt_set` (from the plan), `receipts[]` (§3.16.1), `evidence_state`,
`release_state`, `lineage_refs[]`.

### 3.9 Hook catalogue

A package may subscribe to any supported subset [ARCH] (MVP §20 L1507). Hook names are proposed nv-stx
interfaces, not AWS API names [ARCH] (MKT §6 L192). Positions inside the PUT/GET protocol are SEAM-05's;
this table owns what each hook receives, may do and returns. Codes are [PROPOSED].

| Code | Hook | Position (SEAM-05 step) | Input | Permitted result | Mode | Byte access | Default deadline [PROPOSED] | Dispatcher | Source |
|---|---|---|---|---|---|---|---|---|---|
| 0x0001 | `put.admit` | W1, after authn/authz, before body | Request metadata, selected bucket policy | Continue / Deny / RequireProfile | sync bounded | none | 50 ms | lb (or storage) | [ARCH] (MKT §6 L196) |
| 0x0002 | `put.inspect` | W2, per granted logical window after transport validation | Window stream | Observations; no final clean verdict without coverage | streaming | granted windows | 100 ms per 1 MiB window | storage | [ARCH] (MKT §6 L197; MVP §9 L593) |
| 0x0003 | `multipart.initiated` | Create | Upload ID | Initialise private state | sync or async | none | 50 ms | storage | [ARCH] (MKT §6 L198) |
| 0x0004 | `multipart.part-ready` | After part staged | Upload ID, part number, part generation, attempt | Checkpoint state; inspect authorised part | per declaration | part windows | 30 s | storage | [ARCH] (MKT §6 L198; MVP §9 L599) |
| 0x0005 | `object.validate` | W5, exact complete candidate | Candidate (ordered multipart, COPY destination) | Allow / Deny / Indeterminate receipt with coverage | sync (validate-before-publication) or job (quarantine) | full candidate | 30 s sync | storage | [ARCH] (MKT §6 L199) |
| 0x0006 | `object.pre-publish` | W5, before the commit transaction | Candidate + validation receipts | Bounded check; proposed custom metadata | sync | none by default | 2 s | storage | [ARCH] (MKT §6 L200) |
| 0x0007 | `object.commit-check` | W6, inside the transaction | - | - | core only; never subscribable | - | - | kernel | [ARCH] (MKT §6 L201) |
| 0x0008 | `object.committed` | Outbox, after W6 | Committed version reference | Schedule jobs, publish authorised derived outputs | async, at least once | via `source.read` | job lease | storage (jobs) | [ARCH] (MKT §6 L202) |
| 0x0009 | `get.admit` | R2, after authn, version resolution, ACL | Version, release state | Continue / restrict | sync | none | 50 ms | storage (lb may pre-run) | [ARCH] (MKT §6 L203) |
| 0x000A | `get.prepare` | R2 | Version, range, representation | Advisory hints, private state | sync | none | 50 ms | storage | [ARCH] (MKT §6 L204) |
| 0x000B | `get.represent` | Explicit derived view only | Source version, view definition | Resolve/materialize separately identified output | sync or job | `source.read` | view budget | storage | [ARCH] (MKT §6 L205) |
| 0x000C | `get.inspect` | R6, after integrity checks, before emission | Response windows | Observation or qualified stream decision | streaming | granted windows | 100 ms per window | storage | [ARCH] (MKT §6 L206) |
| 0x000D | `get.completed` | R7 | Observed outcome, byte count | Audit/workflow event | async, or declared best-effort | none | - | storage | [ARCH] (MKT §6 L207); best-effort declaration (MKT §12 L622; §3.10.4) |
| 0x000E | `object.metadata-changed` | Outbox | Committed metadata or tag change (§3.18.4 mapping) | Reindex, invalidate derived grants | async | none | job lease | storage | [ARCH] (MKT §6 L208) |
| 0x000F | `object.acl-changed` | Outbox | Committed change | Same | async | none | job lease | storage | [ARCH] (MKT §6 L208) |
| 0x0010 | `object.deleted` | Outbox | Committed delete marker or permanent version deletion (§3.18.4 mapping) | Scoped cleanup | async | none | job lease | storage | [ARCH] (MKT §6 L209) |
| 0x0011 | `object.retention-changed` | Outbox | Committed retention or legal-hold change (§3.18.4 mapping) | Propagation | async | none | job lease | storage | [ARCH] (MKT §6 L209) |
| 0x0012 | `mutation.admit` | Before DELETE, tag/metadata mutation, COPY | Authorised intent | Continue / add restriction | sync, opt-in | none | 50 ms | lb (or storage) | [ARCH] (MKT §6 L210) |
| 0x0013 | `upload.aborted` | After abort/expiry | Upload ID | Release plugin state | declared durable or best-effort | none | job lease | storage | [ARCH] (MKT §6 L211) |
| 0x0014 | `request.failed` | After failure | Outcome | Diagnostics | best-effort | none | - | storage | [ARCH] (MKT §6 L211) |
| 0x0015 | `job.cancelled` | After cancel | Job ID | Release state | durable | none | job lease | storage | [ARCH] (MKT §6 L211) |
| 0x0016 | `job.requested` | Authorised explicit job | Job spec, pinned inputs | Backfill, rescan, rebuild | async | per capability | job lease | storage | [ARCH] (MKT §6 L212) |
| 0x0017 | `schedule.tick` | Schedule fires | Schedule ID, tick time | Same | async | per capability | job lease | storage | [ARCH] (MKT §6 L212) |
| 0x0018 | `head.admit` | Before HEAD | Version metadata | Continue / restrict | sync bounded | none | 20 ms | lb | [ARCH] (MKT §6 L214) |
| 0x0019 | `list.admit` | Before LIST (once per request, never per key) | Bucket, prefix, delimiter | Continue / restrict | sync bounded | none | 20 ms | lb | [ARCH] (MKT §6 L214; MVP §20 L1507) |
| 0x001A | `head.completed` | After HEAD | Observed outcome | Observation | async | none | - | lb | [ARCH] completion observations (MKT §6 L214); name [PROPOSED] |
| 0x001B | `list.completed` | After LIST | Observed outcome (page count, not names) | Observation | async | none | - | lb | as above |
| 0x0100-0x01FF | Callbacks (`config.validate`, `config.options`) | Management plane only (§3.22.5) | - | - | sync bounded | none | §3.22.5 | storage preview worker, or the CP-023 process when the card has no data service; never the agent (SEAM-19 OD-DEP-17, OD-EXT-19) | [ARCH] (PCFG §1 L15) |

```rust
// crates/nv-stx-extension-api/src/hooks.rs   [PROPOSED]
pub struct HookDescriptor {                     // fields ARCH (MVP §20 L1507; MKT §6 L218)
    pub id: HookId,
    pub position: HookPosition,                 // SEAM-05 step + phase
    pub context: ContextKind,                   // Metadata | Stream | Candidate | Committed | Job | View
    pub byte_access: ByteAccess,                // None | Windows | FullCandidate | SourceRead
    pub allowed_effects: EffectSet,             // Continue, Deny, Restrict, RequireProfile, ProposeMetadata,
                                                // EmitReceipt, StageOutput, ProposeMutation, ScheduleJob
    pub delivery: Delivery,                     // Synchronous | AtLeastOnce | BestEffort
    pub ordering: Ordering,                     // OwnerOrder | Unordered | PerKeyCommitOrder
    pub retry: RetryClass,
    pub default_deadline: Duration,
    pub max_deadline: Duration,
    pub execution_classes: ExecSet,             // SandboxedWorker, RemoteWorker
    pub subscribable: bool,                     // false for object.commit-check
}
pub enum HookMode { Synchronous, Asynchronous, Observe }
pub enum GateOutcome {
    Continue,                                   // "no additional plugin veto"; never an ACL grant
    Deny { reason: BoundedReason },
    Restrict { restriction: Restriction },      // narrows only
    RequireProfile { profile: ProcessingProfileId },
    Indeterminate { reason: BoundedReason },
}
```

| Rule | Tag |
|---|---|
| A returned `Continue` means no additional plugin veto; it is never an ACL grant | [ARCH] (MKT §9 L412; MVP §20 L1492) |
| Hooks dispatch only to declared subscriptions; no callback runs because a similarly named function exists | [ARCH] (MKT §6 L218) |
| `put.admit` and `mutation.admit` cannot rewrite signed identity, add an S3 permission or weaken Object Lock; COPY also passes destination PUT gates | [ARCH] (MKT §6 L196, L210) |
| Asynchronous hooks cannot deny a completed operation; after-commit jobs cannot veto an acknowledged PUT; emitted GET bytes cannot be recalled | [ARCH] (MKT §6 L220; MVP §9 L597) |
| `get.admit` completes before plaintext release or direct RDMA authorisation | [ARCH] (MKT §6 L203) |
| A whole-object GET gate needs a prior valid receipt or full staging; no success header is emitted before a failing full-object scan | [ARCH] (MKT §6 L206; MKT §8 L275) |
| `get.completed` never runs on an RDMA/DOCA completion thread; completion handling stays bounded | [ARCH] (MKT §6 L207; MKT §12 L610; MVP §20 L1524) |
| HEAD/LIST gates never call per-object scripts on million-object listings | [ARCH] (MVP §20 L1507) |
| Cleanup hooks are advisory; core resource reclamation never depends on a plugin callback | [ARCH] (MVP §9 L599; MKT §6 L211) |
| TLS early data cannot run any hook before handshake completion | [ARCH] (MVP §18 L1305) |
| Unselected future services add no ordinary S3 callback | [ARCH] (MVP §20 L1552) |

#### 3.9.1 Declarable modes, hook classes and the machine-readable catalogue

[PROPOSED, 0.9] A package declares each hook in one mode (`HookDeclaration.mode`, §3.4.2). The modes a hook offers
are those of its §3.9 Mode cell, and each (hook, mode) pair has a class that fixes the failure policies the
declaration may choose (§3.10.4). `schemas/records/ext-hook-catalogue.v1.json` is the machine-readable form of this
table and of the §3.9 codes, names and byte access; `nv-stx-plugin pack` and V10 read it, and CT-EXT-81 holds it equal
to this section. Callbacks (0x0100-0x01FF) are declared in `callbacks[]`, not as hooks, and are not in the catalogue.

| Class | Meaning |
|---|---|
| `gate` | Synchronous or streaming hook whose failure can fail the request or stream |
| `quarantine` | Validation run as a job in the `store-then-quarantine` profile: its verdict moves release state, never the acknowledged PUT (§3.10.3) |
| `async` | After-commit, outbox, job and durable cleanup delivery, at least once; never vetoes (INV-EXT-24) |
| `best-effort` | Declared best-effort observer; dropped after bounded attempts and counted |

| Hook | Mode → class | Byte access |
|---|---|---|
| `put.admit`, `object.pre-publish`, `get.admit`, `get.prepare`, `mutation.admit`, `head.admit`, `list.admit` | `sync` → `gate` | none |
| `put.inspect`, `get.inspect` | `streaming` → `gate` | windows |
| `multipart.initiated` | `sync` → `gate`; `async` → `async` | none |
| `multipart.part-ready` | `sync` → `gate`; `async` → `async` | part windows |
| `object.validate` | `sync` → `gate`; `job` → `quarantine` | full candidate |
| `object.committed` | `async` → `async` | `source.read` |
| `get.represent` | `sync` → `gate`; `job` → `async` | `source.read` |
| `get.completed` | `async` → `async`; `best-effort` → `best-effort` | none |
| `object.metadata-changed`, `object.acl-changed`, `object.deleted`, `object.retention-changed`, `job.cancelled`, `head.completed`, `list.completed` | `async` → `async` | none |
| `upload.aborted` | `async` → `async` (declared durable); `best-effort` → `best-effort` | none |
| `request.failed` | `best-effort` → `best-effort` | none |
| `job.requested`, `schedule.tick` | `async` → `async` | per capability |
| `object.commit-check` | none: core only, never subscribable | - |

A `job`-mode `object.validate` declaration is bindable only under the `store-then-quarantine` publication profile;
the binding resolver checks that at bind time (§3.10.3), the package cannot.

### 3.10 Subscriptions, bundles, ordering and the pipeline plan

#### 3.10.1 Plan resolution

[ARCH] The bucket's immutable pipeline plan is resolved after core authentication and endpoint/namespace
binding and runs identically for direct endpoints, load-balanced, ordinary HTTPS and accelerated requests
(MKT §6 L192). The resolver uses existing namespace authority and bounded local caches and produces an
immutable ordered plan for the bucket generation and selected operation (MKT §3 L115). With no enabled
binding the request uses a cached empty plan: no worker RPC, no body copy, no marketplace lookup (MKT §12
L600; MKT §16 L716).

```rust
// crates/nv-stx-extension-api/src/plan.rs   [PROPOSED]
pub enum PlanOperation { Put, CreateMultipart, UploadPart, Complete, Copy, Get, Head, List,
                         Delete, MutateMetadata, DeriveOutput, Restore, Import }
pub struct PipelinePlan {
    pub bucket: BucketId,
    pub binding_set_generation: BindingSetGeneration, // hook plan (OD-EXT-18; SEAM-05 OD-IO-22 (a))
    pub pipeline_generation: PipelineGeneration,      // transform selection (SEAM-05), read only
    pub operation: PlanOperation,
    pub steps: Box<[PlanStep]>,                     // owner order, then hook order within a phase
    pub required_gates: Box<[RequiredGate]>,        // (binding, binding_generation, hook) that must Allow
    pub byte_hooks: bool,                           // false => eligible direct payload path preserved
    pub worker_requirements: WorkerRequirements,    // profiles/providers an execution worker must have
}
pub struct PlanStep {
    pub binding: BindingId, pub binding_generation: BindingGeneration,
    pub release_digest: ArtifactDigest, pub hook: HookId,
    pub mode: HookMode, pub required: bool, pub deadline: Duration,
    pub failure: FailurePolicy, pub budget: InvocationBudget,
    pub capabilities: CapabilitySet,                // already intersected, §3.14
    pub selectors: Arc<Selectors>,
}
// What `HookDispatcher::plan()` returns (0.14, §3.20.2). The empty plan is a value: no plan object, no `Arc`, so
// resolving it writes no counter shared between requests (INV-EXT-77). A bound plan's refcount is shared only by
// requests to that bucket.
pub enum PlanRef { Empty, Bound(Arc<PipelinePlan>) }
```

[PROPOSED] Staging (0.15): `PlanOperation` and `PlanRef` are complete in `nv-stx-extension-api::plan`. `PipelinePlan`
and `PlanStep` carry only the fields the resolver prototype builds (`steps`; `binding`, `hook`, `required`, `failure`),
with the binding identifier a type parameter that defaults to `BindingId`. The other fields above arrive with the
resolver-backed dispatcher (WP-D1-07).

`BindingResolver` cache [PROPOSED]: key `(namespace, bucket, BindingSetGeneration, PipelineGeneration,
PlanOperation)`, so a change of either generation invalidates the plan (OD-EXT-18); value `PlanRef`.
- **Per request thread (0.14):** a bounded LRU of 4,096 entries per request thread. The hit path takes no exclusive
  lock and writes no memory shared between request threads: it reads the thread's own map and a shared invalidation
  epoch that only invalidation writes (INV-EXT-77). A miss builds the plan on the calling thread.
- **Scope and ceiling (0.15):** one cache per extension host, that is per nv-stx-lb or nv-stx-storage process.
  `plan()` runs on the runtime's request worker threads, never on a blocking pool, so the cache holds at most
  `capacity × request worker threads` plans (§3.30). An invalidation costs at most one rebuild per request thread and
  cached key that is used afterwards.
- **Invalidation:** by `binding.changed` (emitted by this seam's binding lifecycle transactions, §3.18.4),
  `bucket.config-changed` outbox events (SEAM-03 §3.6.6 event classes) and any generation mismatch observed at a
  guard. Invalidation is coarse: it advances the epoch, and every thread drops its whole map at its next lookup. A
  plan whose build spans an invalidation serves only the request that built it and is not cached, so a newly bound
  gate is in the next lookup's plan; that request's writes still meet G5 at W6.
- **Why:** under 0.13, a shared map behind a lock was over the §8 1 µs from 4 concurrent threads, and an `Arc` of one
  shared empty plan from 16 (WP-M0-15 design note OP-5).
- **A lookup-free path is OD-EXT-35:** (a′), ruled by the SEAM-02/05 owner, is a `BindingSetPin { generation,
  empty }` in `BucketContext`.

 [ARCH] A stale nv-stx-lb or nv-stx-storage cache refreshes or rejects when its policy generation
cannot authorize the action and never bypasses a newly enabled gate (MKT §16 L716); [PROPOSED] the
plan's `BindingSetGeneration` is pinned at W1 (SEAM-05 `WriteContext.binding_set_generation`) and re-checked at W6
(guard G5), and its `PipelineGeneration` is pinned at W1 as SEAM-05 `WriteContext.transform_plan.plan_generation`
(SEAM-02 `GenerationPins.pipeline`).

#### 3.10.2 Bundles and composition

| Rule | Tag |
|---|---|
| Authors declare required bundles and optional features; owners select valid configurations; each subscription has its own mode, limits and failure policy | [ARCH] (MVP §20 L1509) |
| Enabling validates the complete required hook bundle atomically; optional features only in author-declared valid combinations | [ARCH] (MKT §6 L218) |
| The owner selects an explicit order between installed plugins; author-declared dependencies and compatibility constraints are validated as a DAG; cycles rejected | [ARCH] (MKT §6 L226) |
| Multiple bindings of one package may have separate configurations, selectors, identities and state | [ARCH] (MKT §6 L226) |
| Every required restriction must succeed; the release decision records the required-receipt set and pipeline generation (that generation is the bucket's `BindingSetGeneration`, as in SEAM-05 §3.13; OD-EXT-18) | [ARCH] (MKT §6 L226) |
| Custom metadata from plugins merges through namespaced fields (`x-nvstx-plugin-<binding>-*` [PROPOSED]) and declared conflict rules, never accidental last-writer-wins | [ARCH] rule (MKT §6 L226); prefix [PROPOSED] |
| Only one terminal representation producer owns a selected view unless an explicit typed transform chain is configured | [ARCH] (MKT §6 L226) |
| Independent observers may run in parallel within quota | [ARCH] (MKT §6 L226) |
| Framing, ciphertext handling, keys, EC writes and TiKV commits remain product providers, never tenant callbacks | [ARCH] (MKT §6 L226) |
| An unsupported combination fails with actionable diagnostics at bind time (`EXT_HOOK_COMBINATION_UNSUPPORTED`, §6.1) | [ARCH] (MKT §17 L742) |

#### 3.10.3 Publication profiles

| `PublicationProfile` | Successful PUT means | Ordinary reads allowed | Source |
|---|---|---|---|
| `validate-before-publication` | Durable, required validation succeeded, version published | After publication | [ARCH] (MKT §7 L255) |
| `store-then-quarantine` | Durable in a committed version with explicit pending/denied release state | Only after an authorised satisfactory verdict and release transition | [ARCH] (MKT §7 L256; MVP §9 L597) |
| `observe-asynchronously` | Normal publication; processing follows | Immediately under ordinary ACLs; never advertised as malware prevention | [ARCH] (MKT §7 L257) |

The bucket owner selects and sees the profile when enabling a security plugin and the product shows the
execution path, measured costs, limits and failure behaviour before activation [ARCH] (MKT §7 L251; MKT §1
L52). Multipart uploads pin the profile at initiation; final publication rechecks current security
requirements and revocations [ARCH] (MKT §6 L237).

#### 3.10.4 Failure policies

| `FailurePolicy` | Allowed for (0.9: by §3.9.1 class and the declaration's `required` flag) | On timeout / error / worker crash | Source |
|---|---|---|---|
| `deny` | required declarations of class `gate` (the default there) | Request fails with `EXT_HOOK_*`; nothing published | [ARCH] a required gate never silently fails open (MKT §6 L226) |
| `queue` | required declarations of class `quarantine` (the default there), which bind only in `store-then-quarantine` | Version committed with release `Pending`; job retries | [ARCH] reject or queue per declared policy (CONF §14 L557) |
| `skip-on-timeout` | optional declarations of class `gate` (the default there) | Skips; grants no security permission | [ARCH] optional observers only (MKT §6 L226) |
| `retry-then-dead-letter` | every declaration of class `async`, and optional declarations of class `quarantine` (the default in both) | Retries with backoff (SEAM-20 §3.12 profile `ext.job`), then dead letter | [ARCH] example (MKT §9 L372); retry semantics (MKT §10 L503) |
| `best-effort` | optional declarations of class `best-effort` (`get.completed`, `upload.aborted` or `request.failed` declared best-effort; the default there) | Dropped after bounded attempts; counted | [ARCH] (MKT §6 L211; MKT §12 L622) |

[PROPOSED, 0.9] Each class's allowed set is exactly the rows above, with no other policy: a required `gate` allows
only `deny`, an optional `gate` only `skip-on-timeout`, a required `quarantine` only `queue`. A `required`
declaration in mode `best-effort` is refused (V10), because only optional observation may be lossy and committed
required work is never dropped [ARCH] (MKT §12 L622). `upload.aborted` joins `best-effort` because §3.9 lets it be
declared so and cleanup hooks are advisory [ARCH] (MKT §6 L211). The catalogue
(`schemas/records/ext-hook-catalogue.v1.json`, §3.9.1) carries these sets.

[ARCH] An enabled required hook with no admitted runtime rejects or queues under its declared policy and
never disappears from the pipeline (CONF §14 L557). [ARCH] Commit-hook or read-hook failure never yields an
unauthorized acknowledgment or a read bypass (MVP §18 L1325).

### 3.11 Invocation context, correlation and state

An invocation contains immutable IDs for tenant, namespace, bucket, binding/generation, invocation/job,
source version and pipeline revision; hook/operation; current policy/profile references; deadline; granted
source/output handles; and a sanitised metadata projection; it never contains SigV4 secrets, root KMS
credentials, raw database connections or unrestricted object URLs [ARCH] (MKT §9 L392).

```rust
// crates/nv-stx-extension-api/src/invocation.rs   [PROPOSED; field set ARCH (MKT §9 L392)]
pub struct InvocationContext {
    pub invocation: InvocationId,
    pub tenant: TenantId, pub namespace: NamespaceId, pub bucket: Option<BucketId>,
    pub binding: BindingId, pub binding_generation: BindingGeneration,
    pub release_digest: ArtifactDigest,
    pub job: Option<JobRef>,                       // (JobId, LeaseGeneration, attempt)
    pub source: Option<SourceRef>,                 // (bucket, ObjectKey, InternalGenerationId) when granted
    pub binding_set_generation: BindingSetGeneration, // the MKT "pipeline generation" (OD-EXT-18)
    pub processing_revision: u64,
    pub hook: HookId, pub operation: OperationCode,
    pub policy_generation: PolicyGeneration,
    pub profile: NamespaceProfileRef,
    pub config_generation: u64,
    pub correlation: CorrelationId,
    pub attempt: u32,
    pub deadline_ms: u32,                          // remaining budget at dispatch
    pub handles: GrantedHandles,                   // session-local handle numbers, §3.14.3
    pub metadata: MetadataProjection,              // sanitised; only fields the capability permits
    pub development_epoch: Option<DevelopmentEpoch>, // development cards only; SEAM-19 OD-DEP-12 name
    pub trace: TraceContext,                       // SEAM-18 §3.13; parent_untrusted for plugin-created spans
}
```

| Field | Wire type | Size bound | Notes |
|---|---|---|---|
| IDs | 16-byte bytes | fixed | SEAM-02 binary form |
| `source.key` | bytes | ≤ 1,024 | Present only with `metadata.read` or `source.read`; exact bytes, never normalized (SEAM-02) |
| `metadata` | map<string, bytes> | ≤ 8 KiB total, ≤ 64 entries [PROPOSED] | Excludes ACLs, credentials, encryption context, internal placement |
| `deadline_ms` | u32 | - | Remaining; SEAM-20 propagation |
| `handles` | repeated `{slot: u32, gen: u32, kind: u8}` | ≤ 8 | Meaningful only inside this worker session |
| `trace` | bytes (SEAM-18 `TraceContext` v1) | 32 | The broker's invocation span is the parent; spans the worker creates are untrusted, length-bounded and namespace-private, and services that receive them mark the parent `parent_untrusted` [ARCH] untrusted plugin traces (PDE §5 L123); propagation [PROPOSED] (SEAM-18 §3.13) |

Correlation and state [ARCH] (MKT §6 L222-L224; MVP §20 L1509):

| Kind | Keyed by | Lifetime | Storage |
|---|---|---|---|
| Invocation-local ephemeral | invocation | One call | Worker memory only |
| Typed request context shared by ordered hooks on one request | `CorrelationId` | One request | Broker; carried LB→storage in `HookCorrelation` |
| Durable checkpoint | `(binding, generation, request/upload ID or immutable version or job ID)` | Until candidate disposition or job end | Processing state `0x81` or job record `0x82` |
| Binding-private state | `(binding, binding_key)` | Binding lifetime | `0x85`, versioned CAS, ≤ 64 KiB value |

[ARCH] Workers and LB nodes may change between callbacks; nothing assumes sticky sessions, the same
process, window boundaries, part ordering, exactly-once invocation or retained memory (MKT §6 L222).
Durable events carry a safe correlation ID and committed references, never live handles (MKT §6 L222).

`HookCorrelation`, carried in the SEAM-08 envelope `hooks` field [PROPOSED]:

```rust
pub struct HookCorrelation {
    pub correlation: CorrelationId,
    pub binding_set_generation: BindingSetGeneration, // OD-EXT-18; storage re-checks it (INV-EXT-22)
    pub admitted: Vec<AdmissionReceipt>,          // results of gates already run by nv-stx-lb
}
pub struct AdmissionReceipt {
    pub binding: BindingId, pub binding_generation: BindingGeneration,
    pub hook: HookId,                              // put.admit | get.admit | mutation.admit | head.admit
    pub outcome: GateOutcomeKind,                  // Continue | Restrict
    pub bound_to: AdmissionBinding,                // request_id, commit_id or (version, range)
    pub issued_by: ServiceInstanceRef, pub issued_at_ms: u64,
}
```

The storage execution worker accepts an `AdmissionReceipt` only if the bound request matches, the issuing
LB instance is the authenticated SEAM-13 peer, and every `binding_generation` is still current; otherwise
it runs the gate itself or rejects [PROPOSED] (implements [ARCH] MVP §9 L613: an LB-only check is
insufficient). OD-EXT-11.

Stream envelope for `put.inspect`/`get.inspect`/`multipart.part-ready` [ARCH] (MKT §6 L224):

| Field | Type | Meaning |
|---|---|---|
| `stream` | `{candidate: InternalGenerationId or upload/part, part_generation: u64, attempt: u32, lease_generation: u64}` | Identity of the logical stream |
| `offset` | u64 | Logical byte offset; strictly increasing within one attempt |
| `len` | u32 | Window length ≤ granted window size |
| `eos` | bool | Explicit end of stream |

Checkpoints record confirmed offsets and processing revision; a retried or replaced part resets or recovers
state through SDK helpers; final ordered assembly is a distinct candidate [ARCH] (MKT §6 L224). Offsets are
u64 so worker address space never becomes an object-size limit [ARCH] (MKT §6 L224).

### 3.12 Worker RPC (`nvwk/1`)

[ARCH] Ordinary workers use one versioned Rust SDK and generated bounded RPC schemas over authenticated
Unix sockets or another qualified IPC mechanism; remote workers use the admitted authenticated transport
(MKT §5 L184). JSON and RPC carry metadata and handles, never multi-gigabyte payloads; gRPC is at most an
optional bounded control adapter (MKT §9 L388). The typed SDK surface is "to be formalised in a versioned RPC
specification" (MKT §9 L394); this section is that specification for v1 [PROPOSED].

#### 3.12.1 Transport

| Item | Rule | Tag |
|---|---|---|
| Local channel | The supervisor creates a `socketpair(AF_UNIX, SOCK_SEQPACKET \| SOCK_CLOEXEC)` and passes one end to the worker as fd 3; no filesystem socket path or listener exists | [PROPOSED] |
| Peer check | Three checks, in order. (1) **Identity by construction**: only the spawned child ever holds the worker end; the broker's end is `SOCK_CLOEXEC`, and every other fd is closed before exec (§3.21). (2) **Kernel-attached credentials**: the broker sets `SO_PASSCRED` on its end before spawning, so the kernel attaches the sender's `SCM_CREDENTIALS` to the `HELLO` datagram; the pid, translated into the broker's pid namespace, must equal the pid of the `CLONE_PIDFD` pidfd that `clone3` returned for this worker, and the uid must equal the worker's slot uid as seen from the broker's user namespace. (3) The `HELLO.spawn_nonce`: 32 random bytes the supervisor sends in the `LAUNCH` frame (§3.12.2) on its own end of the pair before it executes the worker, so `LAUNCH` is the first message the worker reads. The nonce is never in `argv`, the environment or a file. A `HELLO` that does not echo it is refused. Any mismatch kills the worker's cgroup. `SO_PEERCRED` is not used: on a `socketpair` it reports the credentials in effect when `socketpair()` was called, which are the broker's own, so it proves nothing about the worker | [PROPOSED] (implements the [ARCH] "authenticated Unix sockets", MKT §5 L184) |
| Remote channel (M2+) | TLS 1.3 mutual authentication with SEAM-13 identities, no 0-RTT; same frames on a byte stream | [ARCH] no-0-RTT for worker control endpoints (MKT §9 L432) |
| Encoding | 24-byte frame header (same layout as SEAM-08 `nvrpc/1`, magic `4E 56 57 4B` "NVWK") + protobuf body; `DATA` frames carry raw bytes | [PROPOSED] (OD-EXT-06, aligned with OD-RPC-01) |
| Code generation | `prost` from `schemas/rpc/ext-worker/v1/*.proto` into `nv-stx-plugin-sdk-rt` (worker side) and `nv-stx-extension::rpc` (broker side); the SDK depends on no internal crate. The broker reads the bodies a worker sends (`HELLO`, `INVOKE_RESULT`, `PING`/`PONG`, `SESSION_ERROR`) with an allocation-free reader, `nv-stx-extension::rpc::recv`, instead of prost: every field borrows the receive buffer and the `extensions` map is never materialized (INV-EXT-76). It follows prost's decoding rules and is held to them by the golden fixtures and a differential fuzz oracle against prost (CT-EXT-84); prost stays for every encode and for the worker side | [ARCH] generated shims in a separately reviewed boundary (MKT §5 L178); [PROPOSED] tooling; reader [PROPOSED] (0.13) |

#### 3.12.2 Frame types

Header fields as SEAM-08 §3.3 (`magic`, `frame_version = 1`, `frame_type`, `flags`, `stream_id`, `body_len`,
`reserved`). Broker-initiated streams use odd IDs, worker-initiated even IDs [PROPOSED].

| Rule | Tag |
|---|---|
| Flags: `0x0001 END_STREAM` marks the last `DATA` frame of a stream (as `nvpv/1`, §3.19.5). It is defined only on `DATA`. Every other bit, and `END_STREAM` on any other frame type, is a protocol violation | [PROPOSED] (0.3) |
| Direction: a frame type is accepted only from the sender the table names ("either" from both). `LAUNCH`, `HELLO`, `HELLO_ACK`, `PING`, `PONG`, `GOAWAY` and `SESSION_ERROR` travel on stream 0. `INVOKE` and `HOST_CALL` open a new stream of the sender's parity, which no earlier frame of the session used. Every other frame uses the stream of the frame it answers or continues. Any violation, a second `LAUNCH` or `HELLO`, or a `HELLO` before `LAUNCH` is answered with `SESSION_ERROR`, and the session closes | [PROPOSED] (0.3) |
| Each message on the socket carries exactly one frame. A receiver sizes its buffer to `24 + max_body + 1` and rejects a message whose length is not `24 + body_len`, because a message-oriented socket truncates an oversized message without error | [PROPOSED] (0.3) |
| A worker message carries at most **16** `extensions` entries (field 100), counted on the wire, duplicate keys included. The broker counts them as it reads the body and refuses the message at its 17th entry, before that entry or any later field is read and with nothing allocated for any of them: a protocol violation (`SESSION_ERROR` `protocol_violation`, the session closes), like an unknown critical entry (INV-EXT-75). The cap applies to every worker-sent message with a protobuf body; a later feature bit may raise it. The broker's own messages are not capped | [PROPOSED] (0.13; INV-EXT-76) |

| `frame_type` | Name | Direction | Body |
|---|---|---|---|
| `0x03` | `LAUNCH` | broker → worker (the first message, written by the supervisor before exec) | `Launch { spawn_nonce: bytes(32), release_digest: bytes(32) }`: the nonce of §3.12.1 check 3, and the supervisor's measured digest of the release it launched, which the worker echoes in `HELLO` (a worker cannot embed its own artifact digest) |
| `0x01` | `HELLO` | worker → broker | `Hello { sdk_version, rpc_min: u16, rpc_max: u16, release_digest, entry, features: u64, features_required: u64, spawn_nonce }`; `features_required` ⊆ `features` |
| `0x02` | `HELLO_ACK` | broker → worker | `HelloAck { rpc_version, features, limits: SessionLimits, worker_instance, allowlist_digest }` |
| `0x10` | `INVOKE` | broker → worker (new stream) | `Invoke { context: InvocationContext, input: HookInput }`; `context.trace: TraceContext` (SEAM-18 §3.13 v1) is the trace field the `Invoke` protobuf carries |
| `0x11` | `INVOKE_RESULT` | worker → broker (terminal) | `InvokeResult { outcome: HookResult }` |
| `0x12` | `INVOKE_EVENT` | broker → worker | `StreamWindow` header for inspection; followed by `DATA` |
| `0x13` | `DATA` | either | Raw bytes for the referenced stream, ≤ `max_data_frame` |
| `0x18` | `HOST_CALL` | worker → broker (new stream, references an invocation) | `HostCall { invocation, method: u16, args }` |
| `0x19` | `HOST_RESULT` | broker → worker (terminal) | `HostResult { status: ExtStatus, value }` |
| `0x20` | `CANCEL` | broker → worker | `Cancel { stream, reason, grace_ms: u32 }` |
| `0x21` | `CREDIT` | either | `Credit { stream, bytes: u32 }` (window flow control) |
| `0x30`/`0x31` | `PING`/`PONG` | either | `Ping { nonce: u64 }` |
| `0x40` | `GOAWAY` | broker → worker | `GoAway { reason, drain_ms: u32 }` |
| `0x41` | `SESSION_ERROR` | either | `SessionError { status, detail ≤ 256 }`; sender closes |

#### 3.12.3 Version negotiation and limits

| Step | Rule | Tag |
|---|---|---|
| 1 | Worker sends `HELLO` within 2 s of exec; broker kills the process otherwise | [PROPOSED] |
| 2 | Broker selects the highest `rpc_version` in both ranges; none ⇒ `SESSION_ERROR(EXT_RPC_VERSION_UNSUPPORTED)` | [ARCH] version negotiation owned by the plugin plan (MVP §4 L300) |
| 3 | `features` bits: unknown bits marked required by either side ⇒ reject; optional bits ignored. The worker marks its required bits in `Hello.features_required` (0.3); the broker's required bits missing from `Hello.features` ⇒ reject | [ARCH] reject unknown required capabilities (MVP §4 L333) |
| 4 | `release_digest` must equal the binding's pinned digest and the digest of the executable the supervisor launched. The worker echoes `LAUNCH.release_digest` (0.3), so the comparison that protects the binding is the supervisor's measurement against the pin. The echo also binds the session to that launch | [PROPOSED] |
| 5 | `HELLO_ACK.limits`: `max_control_body` (default 64 KiB), `max_data_frame` (default 1 MiB), `max_inflight_invocations` (default 1 per worker), `max_inflight_host_calls` (default 16) | [PROPOSED] |

#### 3.12.4 Host-call method registry

The conceptual surface of MKT §9 L397-L409 maps to method IDs [PROPOSED IDs; methods ARCH]:

| Method ID | Method | Capability required | Bounds [PROPOSED] | Source |
|---|---|---|---|---|
| 0x0001 | `read_range(source_handle, offset: u64, len: u32) -> DATA` | `source.read` (+ `source.range` for non-sequential offsets) | `len ≤ max_data_frame` | [ARCH] (MKT §9 L401; MKT §6 L224) |
| 0x0002 | `describe(source_handle) -> PermittedMetadata` | `metadata.read` | ≤ 8 KiB | [ARCH] (MKT §9 L402) |
| 0x0003 | `begin_output(destination_grant: DestinationGrantId /* SEAM-14 §3.16, 0x00D8 gt */, idempotency_key: [u8;32], schema) -> output_handle` | `derived.create` | ≤ `max_fanout` open outputs per invocation | [ARCH] (MKT §9 L403) |
| 0x0004 | `write_output(output_handle, DATA) -> ChunkReceipt` | `derived.create` | chunk ≤ `max_data_frame`; total ≤ `max_output_ratio` × input | [ARCH] (MKT §9 L404; MKT §5 L188) |
| 0x0005 | `finish_output(output_handle, checksum, lineage) -> StagedResult` | `derived.create` | proposal only (§3.15) | [ARCH] (MKT §9 L405, L412) |
| 0x0006 | `state_get(binding_key) -> (version, value)` | `state.private` | key ≤ 256 B, value ≤ 64 KiB | [ARCH] (MKT §9 L406) |
| 0x0007 | `state_compare_exchange(binding_key, expected_version, value) -> version` | `state.private` | same | [ARCH] (MKT §9 L406) |
| 0x0008 | `checkpoint(job_handle, progress) ` | job context | progress ≤ 4 KiB | [ARCH] (MKT §9 L407) |
| 0x0009 | `heartbeat(job_handle)` | job context | ≥ every lease/4 | [ARCH] (MKT §9 L407) |
| 0x000A | `emit_metric(approved_metric, value)` | `metric.emit` | names from the manifest's approved set; ≤ 64 series per binding | [ARCH] (MKT §9 L408) |
| 0x000B | `log(redacted_record)` | `log.emit` | record ≤ 4 KiB; rate-limited | [ARCH] (MKT §9 L408) |
| 0x000C | `request_native_operation(approved_operation, opaque_handles) -> task_handle` | `native.op:<op>` | §3.14 | [ARCH] (MKT §9 L409) |
| 0x000D | `await_task(task_handle, timeout_ms)` | same | bounded | [PROPOSED] |
| 0x000E | `propose_mutation(MutationProposal) -> ProposalResult` | `mutation.propose:<kind>` | canonical copy/tag/delete only | [ARCH] (MVP §20 L1494) |
| 0x000F | `catalog_list(query) -> page` | `catalog.list` | ≤ 1,000 entries/page, authz-filtered (SEAM-03 §3.17) | [ARCH] (MVP §20 L1493) |
| 0x0010 | `catalog_snapshot_open/scan/close` | `catalog.snapshot` | lease ≤ job lease | [ARCH] (MVP §7 L520; MVP §6 L405) |
| 0x0011 | `egress_request(egress_grant: EgressGrantId /* 0x0049 xg, SEAM-12 §3.5 */, request) -> response` | `egress:<profile>` | §3.24 (`ConnectorEgressPolicy` of that grant) | [ARCH] (MKT §14 L673) |
| 0x0040 | `map_window(registered_handle, range, access)` | `native.map-window` (qualified native profile) | SEAM-09 | [ARCH] (MKT §9 L440) |
| 0x0041 | `submit_transfer(source_handle, destination_handle, range)` | `transfer.remote` (qualified profile) | SEAM-09 | [ARCH] (MKT §9 L440) |
| 0x0042 | `await_completion(task)` | same | bounded | [ARCH] (MKT §9 L440) |

[ARCH] Method allowlists are generated for each admitted RPC profile (MKT §9 L412). [PROPOSED] The broker
computes the allowlist per `(binding generation, hook)` from the effective capability set; a call outside
it returns `EXT_CAPABILITY_DENIED`, is audited, and three such calls in one session terminate the worker.

#### 3.12.5 Hook results

```protobuf
// schemas/rpc/ext-worker/v1/hook.proto   [PROPOSED]
message HookResult {
  oneof result {
    Decision decision = 1;            // metadata gates: CONTINUE | DENY | RESTRICT | REQUIRE_PROFILE | INDETERMINATE
    CoverageReport coverage = 2;      // put.inspect / get.inspect / object.validate
    PrePublish prepublish = 3;        // bounded checks + proposed custom metadata (namespaced)
    ProposedResult proposed = 4;      // job/derived output: staged result references
    Ack ack = 5;                      // observers and notifications
    nvstx.mgmt.v1.ConfigCallbackResponse config_callback = 6;  // config.validate / config.options (§3.22.5; #1933)
    WorkerError error = 15;           // typed author error; never success
  }
}
message CoverageReport {
  Verdict verdict = 1;                // ALLOW | DENY | INDETERMINATE | ERROR
  uint64 inspected_bytes = 2;
  repeated string formats = 3;        // author-declared format coverage
  repeated EngineVersion engines = 4; // scanner/model/signature database versions
  string reason = 5;                  // ≤ 256 bytes, no content excerpts
}
```

The worker never creates a receipt: the broker converts a `CoverageReport` into a `ProcessingReceipt`
(§3.16.1) and records authorship from the session it arrived on [PROPOSED] (implements [ARCH] core services
validate receipt authorship and scope, MKT §7 L263).

`object.pre-publish` as built (WP-D2-02 slice 1, #1585) [PROPOSED]:

- **Result.** `hook.proto` carries `PrePublish { repeated MetadataProposal metadata = 1 }` and `MetadataProposal { string
  name = 1; string value = 2 }`. The name is the author's suffix, never a full header name. The kernel prefix
  `x-nvstx-plugin-<binding>-` and the kernel's recheck before the commit are owed by WP-D2-03 and are not on main:
  today the broker reads every `PrePublish` answer as `Indeterminate` (`nv-stx-extension` `rpc/session.rs`), so no
  proposed metadata is applied. WP-D2-03 must add the kernel recheck before it applies any; the SDK bounds below are
  the author side only, never the enforcement. Entries are repeated, not a map, so
  the broker sees a duplicate name, and a second `prepublish` merges by appending its entries. The hook's DENY and
  INDETERMINATE answers are a `Decision`.
- **SDK bounds.** The SDK refuses, as a `WorkerError`, a proposal outside its bounds: at most 16 entries; distinct
  names of 1-64 bytes matching `[a-z0-9][a-z0-9-]*` and not starting `x-amz-` or `x-nvstx-`; values of at most 256
  printable ASCII bytes; at most 2,048 bytes in all (SEAM-07 INV-S3-36).
- **Input.** `worker.proto` `HookInput.candidate = 3` is `CandidateInput { bucket = 1, key = 2, size = 3, content_type
  = 4, user_metadata = 5 }`. There is no body handle (byte access none, INV-EXT-32). The candidate's validation
  receipts arrive with WP-D2-03 as a later field.

#### 3.12.6 Remote and external workers

[ARCH] External SDKs add claim/heartbeat/checkpoint/complete with idempotency and lease generations; large
inputs/outputs use short-lived object capabilities through S3 or an approved transfer broker (MKT §9 L414).
Worker claim/heartbeat/checkpoint/result RPC is service-authorized and separate from owner job control (MKT
§10 L507). [PROPOSED] v1 adds methods `0x0080 claim(job_kinds, max) -> leases`, `0x0081 complete(job_handle,
result)` over the remote transport; they are absent from the local profile's allowlist. Remote workers are
M2+ (OD-EXT-16).

### 3.13 Author SDK surface

[ARCH] Authors select hooks while generated code handles contexts, streaming, leases, retries and packaging
(MVP §4 L306; MKT §1 L44). Author crates use the safe SDK and `#![forbid(unsafe_code)]`; generated
low-level shims live in a separately reviewed SDK crate (MKT §5 L178). The handler shape follows the
proposed syntax of MKT §11 L555-L573.

```rust
// Author crate (plugins/cp-007-validator/src/lib.rs) — proposed SDK, not an existing crate
#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[config]                                   // generates the PCFG descriptor from the type
pub struct Settings {
    #[field(min = 1, max = 64, step = 1, unit = "count")] pub max_tags: u32,
    #[field(enum_values = ["strict", "lenient"])]            pub mode: String,
}

#[hook("put.admit")]
fn check_metadata(ctx: MetadataContext<Settings>) -> Decision {
    if ctx.user_metadata().contains_key("dataset-id") { Decision::Continue }
    else { Decision::Deny("dataset-id metadata is required") }
}

#[hook("object.pre-publish")]
async fn final_gate(ctx: CandidateContext<Settings>) -> Result<PrePublish> {
    let state = ctx.state().get::<Correlation>(ctx.correlation_key()).await?;  // correlated checkpoint
    Ok(PrePublish::metadata([("schema-version", state.schema_version.to_string())]))
}

#[hook("object.committed")]
async fn describe_object(ctx: JobContext<Settings>) -> Result<()> {
    ctx.emit_metric("objects_seen", 1)?;
    Ok(())
}
```

```rust
// crates/nv-stx-plugin-sdk/src/host.rs   [PROPOSED] — typed facade over §3.12.4
pub trait Host {
    async fn read_range(&self, src: &SourceHandle, offset: u64, len: u32) -> Result<Bytes>;
    async fn describe(&self, src: &SourceHandle) -> Result<PermittedMetadata>;
    // grant: SDK wire form of SEAM-14 §3.16 `DestinationGrantId` (AUZ 0x00D8 `gt`); the SDK links no internal crate
    async fn begin_output(&self, grant: &DestinationGrantId, key: IdempotencyKey, schema: &SchemaRef) -> Result<OutputHandle>;
    async fn write_output(&self, out: &OutputHandle, chunk: Bytes) -> Result<ChunkReceipt>;
    async fn finish_output(&self, out: OutputHandle, checksum: Checksum, lineage: LineageDecl) -> Result<StagedResult>;
    async fn state_get(&self, key: &BindingKey) -> Result<Option<(u64, Bytes)>>;
    async fn state_compare_exchange(&self, key: &BindingKey, expected: Option<u64>, value: Bytes) -> Result<u64>;
    async fn checkpoint(&self, job: &JobHandle, progress: Progress) -> Result<()>;
    async fn heartbeat(&self, job: &JobHandle) -> Result<()>;
    fn emit_metric(&self, name: &'static str, value: i64) -> Result<()>;
    fn log(&self, record: RedactedRecord) -> Result<()>;
    async fn request_native_operation(&self, op: ApprovedOperation, handles: &[OpaqueHandle]) -> Result<TaskHandle>;
}
```

Handler shape as built (#1585) [PROPOSED]: `nv_stx_plugin_sdk::CandidateFn` is `fn(&CandidateContext) ->
Result<PrePublish, Reason>`. It is synchronous, takes the context by reference and has no `Settings` parameter yet.
`CandidateContext` holds bucket, key, size, content type and user metadata. The sketch's `CandidateContext<Settings>`
by value, with binding state (`state_get`, §3.12.4 0x0006) and the candidate's validation receipts, arrives with the
host-call runtime and WP-D2-03.

| SDK element | Rule | Tag |
|---|---|---|
| Templates `rust-multi-hook` and async processing worker | Generated by `nv-stx-plugin new` | [ARCH] (MKT §11 L536, L575) |
| Unit fixtures | Call handlers with typed synthetic contexts; never integration evidence | [ARCH] (MKT §11 L581; MKT §11 L553) |
| Panic in a handler | Worker aborts (abort hook from `-rt`); broker fences and reports `EXT_WORKER_CRASHED` | [PROPOSED] (SEAM-01 §3.12 `Policy::Worker`) |
| Retries, leases, heartbeats, token exchange, windowing | Hidden behind SDK helpers | [ARCH] (MKT §11 L575; MKT §12 L614) |
| First-party packages | Same public SDK; no undocumented host functions | [ARCH] (MKT §9 L390; MKT §15 L708) |

### 3.14 Capabilities, ceilings and handles

#### 3.14.1 Capability registry

[ARCH] Package declarations request access; signed tenant approval, current bucket binding, actual ACLs and
destination grants authorize it; the broker is the enforcement point (MKT §14 L673). Names below extend the
MKT §9 example (`source.read`, `derived.create`, `state.private`) [ARCH names (MKT §9 L354); others
PROPOSED].

| Capability | Grants | Requires additionally | Body class (0.3) |
|---|---|---|---|
| `metadata.read` | Sanitised metadata projection, `describe` | Current object ACL for the principal on whose behalf the hook runs | non-body |
| `source.read` | Sequential `read_range` on granted source versions | Current ACL; release state allows (quarantine blocks) | body |
| `source.range` | Random-offset reads | `source.read` [ARCH] separately requested (MKT §6 L224) | body |
| `source.inspect-quarantined` | Read of pending/denied versions | Separate inspection grant [ARCH] (MKT §10 L501; MKT §7 L259) | body |
| `derived.create` | `begin/write/finish_output` | SEAM-14 destination grant [ARCH] (MKT §4 L151) | non-body |
| `metadata.propose` | Namespaced custom metadata in `object.pre-publish` | Kernel recheck | non-body |
| `mutation.propose:{copy,tag,delete}` | `propose_mutation` | Kernel recheck of authority, locks, retention [ARCH] (MVP §20 L1494) | non-body |
| `state.private` | Binding-private state | - | non-body |
| `catalog.list`, `catalog.snapshot` | `ScopedCatalog` facade | Job lease for snapshots | non-body |
| `job.submit` | Create child jobs within the binding | Fan-out bound | non-body |
| `egress:<destination-profile>` | `egress_request` | SEAM-12 egress grant + `ConnectorEgressPolicy` + secret reference (§3.24) | non-body |
| `native.op:<operation>` | `request_native_operation` for one approved operation | Qualified profile | body |
| `native.map-window`, `transfer.remote` | Qualified native/remote profiles | System qualification; never via tenant approval [ARCH] (MKT §14 L675) | body |
| `metric.emit`, `log.emit` | Telemetry host calls | Approved metric names | non-body |

[PROPOSED] (0.3) The body class drives the hook mask of §3.14.2. A hook whose byte access is `none` (§3.9) keeps
only `non-body` capabilities. A `body` capability reads, maps or moves object bytes or the buffers that hold them,
and a capability this table does not list is treated as `body`. The mask is therefore an allow list, and a
capability added later reaches a metadata hook only after it is classified here (INV-EXT-32).

#### 3.14.2 Effective rights

[ARCH] Effective bucket-processing rights are the intersection of tenant package approval, namespace
security profile, bucket binding, invoking or delegated service principal, current object ACLs, destination
grants, retention rules and resource budgets (MKT §4 L155). The tenant ceiling and bucket binding may only
narrow the manifest (MKT §9 L493). No administrator can widen a tenant plugin's capability beyond admitted
permissions and delegable parent authority (MVP §15 L1045).

```rust
// crates/nv-stx-extension-api/src/capability.rs   [PROPOSED]
pub fn effective(manifest: &CapabilitySet, platform: &CapabilitySet, tenant_ceiling: &CapabilitySet,
                 namespace_policy: &CapabilitySet, binding: &CapabilitySet, hook: HookId) -> CapabilitySet {
    // SEAM-16 INV-EXT-14: intersection only; no input can add a capability absent from any other
    manifest.intersect(platform).intersect(tenant_ceiling).intersect(namespace_policy)
            .intersect(binding).intersect(&HookDescriptor::of(hook).capability_mask())
}
```

[ARCH] Capabilities are scoped per invocation: a metadata hook receives no body handle even if the same
worker reads bytes for another hook (MKT §9 L412). [ARCH] Capabilities are revalidated at each trust
boundary (MVP §4 L333); current effective permission is rechecked on every request and before a deferred
mutation commits (ADMIN §2 L89).

#### 3.14.3 Handles

[PROPOSED] Handles are entries in a per-worker-session handle table held by the broker, like file
descriptors: `Handle { slot: u32, gen: u32, kind: HandleKind }`. A handle is meaningful only on the session
that received it; there is nothing to forge across sessions. Each entry stores the exact immutable version,
range, operation, invocation, expiry and the `OwnershipGeneration` of any buffer behind it. Each invocation's
handles are derived from one SEAM-14 §3.16 `InvocationGrant` (`CapKind::PluginInvocation`, value form, held by
the broker, SEAM-14 §3.15); a handle never outlives that capability's TTL or its SEAM-14 §3.18 revalidation
deadline and dies when the capability is revoked; the worker never receives the capability bytes [PROPOSED]
(SEAM-14 §3.16).

| Rule | Tag |
|---|---|
| An opaque handle grants only its specified operation, scope and lifetime | [ARCH] (MKT §5 L184) |
| Handles are narrowed to exact immutable versions/ranges and operation lifetimes | [ARCH] (MKT §14 L673) |
| Handles never reveal native addresses and do not by themselves authorize commands or device APIs | [ARCH] (MKT §9 L412) |
| Generic bucket APIs never return unrestricted RDMA maps/rkeys | [ARCH] (MKT §9 L414; CPD §4 L165) |
| An invocation's handles are revoked when it ends, its deadline passes, its binding generation changes or the worker is terminated; slot generation increments on reuse | [PROPOSED] |

### 3.15 ProcessingBroker, proposals and publication

[ARCH] The plugin broker enforces capabilities in Rust inside an admitted trusted service, derives and
checks namespace context for every operation, and owns request handles, output validation, leases and
cancellation (MKT §3 L116). Only the broker constructs database requests (MVP §6 L387).

```rust
// crates/nv-stx-extension/src/broker/mod.rs   [PROPOSED]
pub trait ProcessingBroker: Send + Sync {
    /// Builds the invocation from the kernel-minted RequestContext or a durable job; never from worker input.
    fn open_invocation(&self, plan: &PlanStep, origin: InvocationOrigin) -> Result<Invocation, ExtError>;
    fn grant(&self, inv: &Invocation, req: HandleRequest) -> Result<Handle, ExtError>;
    async fn host_call(&self, session: &WorkerSession, call: HostCall) -> Result<HostResult, ExtError>;
    fn record_result(&self, inv: Invocation, r: HookResult) -> Result<RecordedOutcome, ExtError>;
    fn cancel(&self, scope: CancelScope, reason: CancelReason) -> CancelTicket; // fences grants, then DMA
}

// crates/nv-stx-extension-api/src/proposals.rs   [names ARCH (MVP §20 L1494); shapes PROPOSED]
pub trait ObjectReader { async fn read(&self, h: &SourceHandle, off: u64, len: u32) -> Result<Bytes, ExtError>; }
pub trait OutputWriter {
    // grant: nv_stx_auth::grant::DestinationGrantId (SEAM-14 §3.16; record nv_stx_auth::grant::DestinationGrant)
    async fn begin(&self, grant: nv_stx_auth::grant::DestinationGrantId, key: IdempotencyKey, schema: SchemaRef) -> Result<OutputId, ExtError>;
    async fn write(&self, out: OutputId, chunk: Bytes) -> Result<u64, ExtError>;
    async fn finish(&self, out: OutputId, checksum: Checksum, lineage: LineageDecl) -> Result<DerivedOutputProposal, ExtError>;
}
pub enum MutationProposal {
    Copy { source: VersionRef, destination: DestinationKey, metadata: MetadataDirective },
    Tag  { target: VersionRef, set: TagSet, expected_generation: InternalGenerationId },
    Delete { target: VersionRef, expected_generation: InternalGenerationId },
}
pub struct DerivedOutputProposal {
    pub artifact: DerivedArtifactId, pub staged: StagedCandidateRef,  // SEAM-05 staged candidate
    pub destination: nv_stx_auth::grant::DestinationGrantId, pub key: ObjectKeyBytes,  // SEAM-14 §3.16
    pub length: u64, pub checksum: Checksum, pub lineage: LineageRecord,
    pub idempotency: IdempotencyKey, pub job: Option<JobRef>,
}

// Implemented by nv-stx-object-io; the only way the broker publishes anything.
pub trait PublicationSink: Send + Sync {
    async fn publish_derived(&self, ctx: &RequestContext, p: DerivedOutputProposal) -> Result<PublishedVersion, ExtError>;
    async fn apply_mutation(&self, ctx: &RequestContext, m: MutationProposal, fence: JobFence) -> Result<MutationOutcome, ExtError>;
}
```

| Rule | Tag |
|---|---|
| `finish_output` stages a proposal; only the core commits it after rechecking authority, policy, quotas, fencing, content validation and durability | [ARCH] (MKT §9 L412) |
| Before any `MutationProposal`/`OutputWriter` effect the kernel rechecks current source/destination authority, locks and retention | [ARCH] (MVP §20 L1494) |
| Derived output enters the destination bucket's final gates like a PUT | [PROPOSED], extending [ARCH] COPY, restore and import enter the same final gates (MKT §6 L237) and only the core commits a staged output after rechecking authority, policy, quotas, fencing, content validation and durability (MKT §9 L412) |
| Writing to another bucket needs a separate bounded destination grant; source ownership is insufficient | [ARCH] (MKT §4 L151; MKT §8 L269) |
| A durable recorded result permits retry without republishing the same output | [ARCH] (MKT §10 L499) |
| No API exposes arbitrary database transactions, filesystem paths, keys or unsafe DMA to tenant code | [ARCH] (MVP §20 L1503) |
| Inputs, documents and model responses are untrusted data; they cannot change grants or make a workflow acquire credentials | [ARCH] (MKT §14 L675) |

#### 3.15.1 ProcessingAuthority

`ExtensionHost` and `ProcessingAuthority` are the §4 contract pair for verified packages/providers, scoped
bindings, hook receipts, output lineage and current-generation enforcement; the confidential phase adds
owner-approved runtime/package/model/configuration and protected-recipient admission without changing hook or
object semantics [ARCH] (MVP §4 L330); both are proposed greenfield contracts [ARCH] (CHECK L140, L153).
`ProcessingAuthority` is the single question-answering surface the kernel publication guards (SEAM-05 G5/G6),
`LineageGuard` and the broker use; it decides nothing a plugin asked for, it only validates current state.

```rust
// crates/nv-stx-extension-api/src/authority.rs   [PROPOSED shape; name and duties ARCH (MVP §4 L330)]
pub trait ProcessingAuthority: Send + Sync {
    /// Binding, installation and provider-profile generations named by the plan are still current, admitted
    /// and above every revocation floor (guard G5). Called at W6 on every write, the empty plan included (0.15:
    /// `&PlanRef`, because the empty plan is a value with no `PipelinePlan`, §3.10.1).
    fn check_pipeline(&self, ctx: &RequestContext, plan: &PlanRef) -> Result<(), ExtError>;
    /// Every required gate of the plan has a valid receipt for this exact candidate (guard G6, INV-EXT-18).
    fn check_required_receipts(&self, ctx: &RequestContext, plan: &PipelinePlan,
                               candidate: &CandidateIdentity, receipts: &[ReceiptRef]) -> Result<ReleaseDecisionInput, ExtError>;
    /// Source-dependency and destination authorization of a derived output (feeds LineageGuard).
    fn check_lineage(&self, ctx: &RequestContext, lineage: &LineageRecord, use_: LineageUse) -> Result<(), ExtError>;
    /// A provider release is admitted for this host, role and profile generation (§3.19.1).
    fn check_provider(&self, node: &NodeAdmission, provider: &ProviderRef) -> Result<(), ExtError>;
    /// Reserved for the confidential phase: protected runtime/recipient admission. Returns EXT_UNSUPPORTED in the
    /// baseline and is never consulted unless the namespace profile requires it.
    fn check_protected_admission(&self, ctx: &RequestContext, plan: &PipelinePlan) -> Result<(), ExtError>;
}
```

[PROPOSED] The trait lives in `nv-stx-extension-api` so `nv-stx-kernel` and `nv-stx-object-io` can call it without
depending on the host runtime; `nv-stx-extension` implements it on top of the kernel modules
`authority::providers`, `publication::release` and `resources::lineage`. SEAM-01 §3.4 currently lists its home as
`nv-stx-extension`; OD-EXT-28 records the move.

[PROPOSED] Staging and the zero-plugin host (0.15; D36, consumed by the WP-D0-13 write engine at W1 and W6):
- **Staged methods:** the code has `check_pipeline` (G5) only. `check_required_receipts` (G6) arrives with the receipts
  (WP-D1-07), `check_lineage` with derived output (DEV-2), `check_provider` with §3.19.1 admission and
  `check_protected_admission` in the confidential phase.
- **Fail closed until G6 (INV-EXT-78):** while no implementation has `check_required_receipts`, `check_pipeline`
  refuses every `PlanRef::Bound` with `EXT_UNSUPPORTED` and passes `PlanRef::Empty` with no lookup. A plan that needs
  receipts therefore never publishes without the receipt check. The kernel reports the refusal as G5's
  `IO_PIPELINE_REVOKED` (SEAM-05 §3.14). Under the zero-plugin host it cannot occur, because every plan is empty.
- **The zero-plugin host (INV-EXT-79):** `nv-stx-extension::zero_plugin::ZeroPluginHost` implements `HookDispatcher`
  and `ProcessingAuthority`. `plan()` returns `PlanRef::Empty` for every bucket without a lookup, which is sound only
  while no installation or binding can exist on the node. A service wires it only in that state. The change that
  makes a binding creatable replaces it with the resolver-backed implementation in that same change; until OD-EXT-35's
  `BindingSetPin` is in the context, nothing else would notice a binding it ignores. Once the pin exists, the
  zero-plugin `plan()` refuses a bucket whose pin is not empty.

### 3.16 Receipts, evidence and release state

#### 3.16.1 ProcessingReceipt

A receipt records internal object version, content digest, inspected byte/format coverage,
plugin/package/configuration digest, scanner/model/signature database versions, relevant metadata, policy
generation, time and expiry; core services validate authorship and scope; reuse happens only inside the
permitted private binding/domain [ARCH] (MKT §7 L263). Receipts are bound to content and relevant metadata,
plugin/config/model/signature versions and policy generations [ARCH] (MKT §6 L233). A provider receipt is
bound to operation, scope and generation but cannot prove correct ACL evaluation or physical flush [ARCH]
(MVP §20 L1440).

```rust
// crates/nv-stx-extension-api/src/receipts.rs   [PROPOSED; field list ARCH as cited]
pub struct ProcessingReceipt {
    pub receipt: ReceiptId,                         // minted by the broker
    pub namespace: NamespaceId, pub bucket: BucketId,
    pub candidate: InternalGenerationId,            // exact candidate or committed version
    pub content_digest: [u8; 32],                   // SHA-256 of logical bytes (SEAM-05 permit digest)
    pub metadata_digest: [u8; 32],                  // digest of the metadata fields the gate declared relevant
    pub binding: BindingId, pub binding_generation: BindingGeneration,
    pub hook: HookId, pub binding_set_generation: BindingSetGeneration, // OD-EXT-18
    pub release_digest: ArtifactDigest, pub config_digest: [u8; 32],
    pub engines: Vec<EngineVersion>,                // ≤ 16 entries
    pub coverage: Coverage,                         // inspected_bytes, total_bytes, formats
    pub verdict: Verdict,                           // Allow | Deny | Indeterminate | Error
    pub evidence: EvidenceState,
    pub policy_generation: PolicyGeneration,
    pub issued_by: ServiceInstanceRef,              // broker instance (authorship)
    pub worker: WorkerInstanceId,
    pub issued_at_ms: u64, pub expires_at_ms: Option<u64>,
}
```

Reuse predicate [ARCH] (MKT §6 L237): a receipt satisfies a gate for a new candidate only if `content_digest`,
`metadata_digest`, `coverage`, `namespace`, `binding`/`binding_generation`, `release_digest`, `config_digest`,
`engines` and `policy_generation` all match, it has not expired, and it was issued in the same namespace and
binding domain; there is no cross-customer verdict cache (MKT §7 L263). Per-part results never establish
whole-file coverage (MKT §6 L237).

#### 3.16.2 Evidence state (per gate, per candidate)

Evidence states are `pending`, `clean`, `malicious`, `indeterminate`, `error` and `expired`, with a separate
access/release decision [ARCH] (MKT §7 L259). The platform supplies generic success/reject/indeterminate/
error semantics; scanner formats and engine limits belong to authors [ARCH] (MVP §20 L1511; MKT §7 L265).
[PROPOSED] `clean` is the generic success and `malicious` the generic reject (wire names kept for API
stability, OD-EXT-09).

```mermaid
stateDiagram-v2
    [*] --> pending: gate required by plan
    pending --> clean: receipt verdict Allow with required coverage
    pending --> malicious: receipt verdict Deny
    pending --> indeterminate: receipt verdict Indeterminate
    pending --> error: receipt verdict Error, timeout, worker crash
    clean --> expired: receipt expiry passes
    indeterminate --> pending: authorised revalidation job
    error --> pending: authorised revalidation job
    expired --> pending: authorised revalidation job
    malicious --> pending: authorised revalidation (new evidence only)
```

#### 3.16.3 Release state (per version; kernel-owned decision)

The version-level `ReleaseState` reuses SEAM-05's enum (`Released`, `Pending`, `Denied`, `Indeterminate`,
`Error`, `Expired`) [PROPOSED alignment, OD-EXT-02]. Quarantine is a core-enforced access state, not a
mutable user tag; only a validated receipt plus an authorised policy transition changes release status
[ARCH] (MKT §7 L259).

| From | Event | To | Condition | Tag |
|---|---|---|---|---|
| (candidate) | Commit under `validate-before-publication` | `Released` | Every required gate `clean` for the exact candidate | [ARCH] (MVP §20 L1509) |
| (candidate) | Commit under `store-then-quarantine` | `Pending` | Any required gate not yet `clean` | [ARCH] (MVP §9 L597) |
| `Pending` | All required gates `clean` | `Released` | Kernel transition in a CP-019 transaction with current binding generations | [ARCH] (MKT §7 L259) |
| `Pending` | Any required gate `malicious` | `Denied` | Owner's selected policy | [ARCH] (MKT §7 L265) |
| `Pending` | Any gate `indeterminate`/`error` and none `malicious` | `Indeterminate`/`Error` | Per declared failure policy | [ARCH] (MVP §20 L1511) |
| `Released` | Receipt expiry with `revalidate-on-expiry` policy | `Expired` | Declared in binding | [PROPOSED] |
| any | Authorised disposition (`POST .../processing/dispositions`) | per disposition | Runs the kernel state machine, retention and all-required-receipts rules; cannot forge a verdict or undo a legal hold | [ARCH] (MKT §9 L334, L342) |
| any | Binding disabled, scanner removed | unchanged | Disabling never marks historical pending/malicious versions clean | [ARCH] (MKT §7 L261) |

[ARCH] While policy requires validation, ordinary GET, ranges, COPY source reads, accelerated reads,
embeddings and content exports stay blocked; privileged scanners get a narrow inspection capability (MKT §7
L259). Rejected or unreadable data still respects holds, retention, quotas and backup (MKT §7 L261).
HEAD/LIST disclosure of quarantined objects is SEAM-07's (MKT §7 L261).

### 3.17 Derived artifacts, lineage and dependency policy

[ARCH] Default transformations create ordinary derived objects in a granted output prefix/bucket of the same
namespace; the original is unchanged; the record holds source immutable version, plugin/config/model
digests, parameters, output format, access policy, lineage and retention requirements; materialized
outputs carry a core-enforced dependency policy: GET, COPY, search, accelerated access and downstream
processing need current source-dependency and output authorization, including source release/quarantine
(MKT §8 L269).

```rust
// crates/nv-stx-extension-api/src/lineage.rs   [PROPOSED]
pub struct LineageRecord {
    pub artifact: DerivedArtifactId,
    pub sources: Vec<SourceDependency>,            // ≤ 64 [PROPOSED]; each (bucket, key, InternalGenerationId)
    pub binding: BindingId, pub binding_generation: BindingGeneration,
    pub release_digest: ArtifactDigest, pub config_digest: [u8; 32], pub model_digests: Vec<[u8; 32]>,
    pub parameters_digest: [u8; 32], pub output_format: SchemaRef,
    pub processing_revision: u64, pub hop_count: u8,
    pub policy: DependencyPolicy,
}
pub enum DependencyPolicy {
    Dependent,                                     // default: source rights + output rights on every use
    IndependentlyReleased { release: ReleaseAuditId }, // separate audited release by source authority + destination owner
}
/// Called by EVERY read path of a derived object (S3 GET/HEAD/COPY source in nv-stx-s3/object-io,
/// nv-stx-lb accelerated authorization, cuObject control, search results, downstream jobs).
pub trait LineageGuard: Send + Sync {
    fn check(&self, ctx: &RequestContext, version: &ObjectVersionIdentity, use_: LineageUse)
        -> Result<(), ExtError>;          // EXT_LINEAGE_DENIED
}
```

| Rule | Tag |
|---|---|
| Intentional independent publication requires a separate audited release by the source authority and destination owner | [ARCH] (MKT §8 L269; MKT §14 L677) |
| A source ACL change invalidates access through derived caches/indexes before cleanup finishes | [ARCH] (MKT §14 L677) |
| A non-range-independent transform needs a qualified offset index or full materialization before random access; unsupported range modes fail visibly | [ARCH] (MKT §8 L273; MKT §9 L335) |
| Byte-changing processing produces materialized objects or explicitly addressed representations with their own length, checksum, ETag, HEAD and range semantics | [ARCH] (MVP §9 L607) |
| Non-deterministic processing materializes an immutable result | [ARCH] (MKT §8 L271) |
| Cross-namespace data sharing is prohibited; lineage never references another namespace | [ARCH] (MVP §20 L1511) |
| [PROPOSED] The version record of a derived object carries `lineage_ref: DerivedArtifactId`; `LineageGuard::check` is a no-op (one branch) for versions without it, so ordinary objects pay nothing | [PROPOSED] |

### 3.18 JobCoordinator, outbox delivery and workflows

#### 3.18.1 Job record and states

Job states: queued, leased, running, staged-output, succeeded, retryable, indeterminate, dead-letter,
cancelled [ARCH] (MKT §10 L499). The job record holds lease/fence, idempotency identity, dependencies,
progress, retry/dead-letter and cancellation state [ARCH] (MVP §6 L485).

```rust
// crates/nv-stx-extension-api/src/jobs.rs   [PROPOSED]
pub struct JobRecord {
    pub job: JobId, pub namespace: NamespaceId, pub binding: Option<(BindingId, BindingGeneration)>,
    pub kind: JobKind,                       // HookDelivery{hook} | Backfill | Reprocess | Rescan | Materialize
                                             // | Schedule{schedule} | ProductService{family}
    pub idempotency: IdempotencyKey,
    pub input: JobInput,                     // pinned: event ref, version refs, snapshot lease, manifest ref
    pub depends_on: Vec<JobId>,              // DAG edges, ≤ 16
    pub state: JobState,
    pub lease: Option<JobLease>,             // { holder: ServiceInstanceRef, worker, generation: LeaseGeneration, expires_ms }
    pub fence: u64,                          // increments on every lease grant, cancel and binding change
    pub attempts: u32, pub max_attempts: u32, pub next_due_ms: u64,
    pub progress: Option<Bytes>,             // ≤ 4 KiB checkpoint
    pub outputs: Vec<DerivedArtifactId>,
    pub outcome: Option<JobOutcome>,
    pub cancel: Option<CancelRequest>,       // durable; an LB restart cannot revive the job
    pub processing_revision: u64,
    pub hop_count: u8,
    pub origin_trace_id: [u8; 16],           // SEAM-18 §3.13: trace_id of the originating request or event;
                                             // each attempt starts a new span linked to it (also after restart)
}
```

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> leased: claim (CP-019 conditional update, fence+1)
    leased --> running: worker accepted invocation
    running --> staged_output: finish_output proposals recorded
    staged_output --> succeeded: kernel published every output (fenced by job fence)
    running --> succeeded: no output, ack
    running --> retryable: retryable error, lease expiry, worker death
    leased --> retryable: lease expiry
    retryable --> queued: backoff elapsed and attempts < max
    retryable --> dead_letter: attempts exhausted
    running --> indeterminate: external side effect outcome unknown
    indeterminate --> queued: authorised reconcile/replay
    queued --> cancelled: cancel
    leased --> cancelled: cancel (fence+1)
    running --> cancelled: cancel (fence+1, outputs no longer publishable)
    staged_output --> cancelled: cancel before publication
    dead_letter --> queued: authorised replay (current grants rechecked)
```

| Rule | Tag |
|---|---|
| Worker death causes lease expiry and idempotent retry; quorum fencing prevents a stale worker publishing after cancellation, ownership change or replacement | [ARCH] (MKT §16 L716) |
| Resumed jobs validate their durable snapshot lease and fail explicitly if expired | [ARCH] (MVP §6 L405) |
| Plugin/job state never lives only in nv-stx-lb; cancellation is durable | [ARCH] (MVP §17 L1199) |
| Replays recheck current grants and use recorded idempotency/fencing; no historical event restores revoked permission or releases quarantined content | [ARCH] (MKT §9 L333) |
| Sinks lacking idempotency need reconciliation and an explicit indeterminate outcome (`EXT_SINK_INDETERMINATE`); local publication is never atomic with remote webhooks or vector databases | [ARCH] (MKT §10 L499) |
| A job that exhausts its attempts enters `dead_letter` and is reported as `EXT_JOB_DEAD_LETTER` until an authorised replay | [ARCH] dead-letter state and inspection (MKT §10 L499, L503); code [PROPOSED] |
| Every job attempt, including one resumed after a restart, opens a new span linked to the job's `origin_trace_id` | [PROPOSED] (SEAM-18 §3.13) |
| Schedules use durable job records and current owner grants; packages get no OS cron, shell, filesystem or admin permissions | [ARCH] (CPD §5 L238) |
| Shared queue infrastructure preserves scoped job identity, grants and fairness; no tenant-visible global queue or new mandatory database | [ARCH] (MKT §3 L118) |
| Job APIs (`N/jobs`, `N/schedules`) operate on these same records; no plugin-only queue authority | [ARCH] (MKT §9 L346) |

#### 3.18.2 Claiming

[PROPOSED] No coordinator leader: any eligible storage instance claims due jobs from the JobQueueIndex
(`0x83`, ordered by `state`, `due_ns`) with a CP-019 conditional transaction that sets `lease`, increments
`fence` and moves the index entry. Fair share across namespaces and bindings comes from SEAM-21 budgets.
Lease default 60 s, heartbeat every 15 s, takeover after expiry plus 5 s skew allowance (OD-EXT-13,
OD-EXT-14). Output publication presents `JobFence { job, fence }` to `PublicationSink`, which the kernel
checks in the same transaction as the publication (SEAM-05 guard set).

Implemented subset (WP-D2-04 task 2 slice 1, #1632) [PROPOSED]. nv-stx-storage's job coordinator
(`exec::jobs::Jobs`) keeps each job as a Job `0x82` record and one JobQueueIndex `0x83` entry (SEAM-03 §3.6.11),
written in one CP-019 transaction; every step is its own transaction that locks the job row and writes it under its
revision. `enqueue` makes a `queued` job (a fresh `JobId`, fence 0). `claim` is the leaderless conditional claim
(OD-EXT-13 default (a)): a `queued` job, a due `retryable` one, or a leased one whose lease ended more than the 5 s
skew ago becomes `leased` with `fence + 1`, one more attempt and a 60 s lease; a live lease refuses the claim.
`heartbeat` (`leased` to `running`), `checkpoint` (progress ≤ 4 KiB) and `finish` act only under the lease they name
(same holder, same fence, unexpired); anything else is refused explicitly with nothing written. The lease refusal is
coded `MD_LEASE_FENCED` (kind `fenced`) until `EXT_LEASE_FENCED` is registered (interim). §3.18.4 as built in the bed:
the storage `object.committed` consumer delivers each event as a HookDelivery job. Not yet: the idempotency key,
binding, dependencies, outputs, authorised replay and a user-facing cancel route.

Slices 2-4 (#1642) [PROPOSED]:
- **Restart resume (§3.18.2).** A restarted coordinator pages the JobQueueIndex state by state (SEAM-03
  `GuardedTxn::job_queue_after`) and resumes the namespace's unfinished HookDelivery jobs (queued, leased, running,
  retryable) instead of enqueuing their events again; a job whose record no longer holds the indexed state is skipped.
- **Retry (§3.18).** A retryable `finish` sets `next_due_ms` = now + the SEAM-20 §3.12 `ext.job` delay
  (`nv_stx_errors::backoff::EXT_JOB`), and the index entry follows.
- **Dead letter and cancel (§3.18.1).** A job ends `dead-letter` after `EXT_JOB.max_attempts` or at once on a
  definitive refusal (under one-sync, a gate's refusal after the PUT's ack), with the code recorded as its `outcome`
  (SEAM-03 Job field 15). Cancel is durable and needs no lease: `queued` → `cancelled` with no fence change (as the
  diagram), `leased`, `running` or `retryable` → `cancelled` with `fence + 1`, so the old holder's checkpoint or finish
  is refused; an ended job's cancel is refused with nothing written. The feed's `Settled::Recorded` moves the consumer's
  cursor past an event whose job ended `dead-letter` or `cancelled`: the event is accounted for by that durable job.
  `EXT_JOB_DEAD_LETTER` and `EXT_LEASE_FENCED` are still to register when first raised.

#### 3.18.3 Idempotency key

[ARCH] Key idempotence by namespace, binding generation, source immutable version, processing revision and
intended output action (MKT §10 L499). [PROPOSED] encoding:

```text
IdempotencyKey = SHA-256( "nvstx-ext-idem-v1" || namespace_id[16] || binding_id[16] || binding_generation u64be
                          || source_generation_id[16] (zeros if none) || processing_revision u64be
                          || action_len u16be || action_utf8 )
```

`action` is the author-declared output action name (≤ 128 bytes). The job record and every derived output
carry the key; a second staged output with the same key resolves to the first [PROPOSED].

As built (#1655 d39f07bc1, WP-D2-04 task 2 slice 5, lane nv-stx6) [PROPOSED]:
- **Key.** nv-stx-storage's `exec::jobs::idempotency_key` encodes the key above.
  - On the development-gate `object.committed` feed, which has no PluginBinding record yet, `binding_id` is 16 zero bytes and `binding_generation` is 0.
  - `source_generation_id` is the event's version generation, `processing_revision` is 0 and `action` is the hook name.
  - The key never holds an outbox event ID or commit order, so a one-sync crash replay that re-drives the same version under a new event resolves to the first job.
- **Index.** `Jobs::enqueue` reads SEAM-03 JobIdempotencyIndex `0x86`.
  - A held key resolves to its job, whatever its state, and nothing is written.
  - Otherwise the Job `0x82`, its `0x83` entry and the `0x86` entry are written expected-absent in one transaction. Of two racing enqueues, one commit fails and its retry resolves to the other's job.
  - The entry is never removed, so after a restart a succeeded or refused event resolves to its ended job and is never delivered again.
- **Automatic dead-letter replay (§3.18.1).**
  - A dead-letter job keeps its JobQueueIndex `0x83` entry under state 8, which claiming never reads. Job field 17 `exhausted` marks spent attempts, never a refusal.
  - A job is replayed automatically when it was dead-lettered with spent attempts and its `outcome` is an availability code (`EXT_PROVIDER_UNAVAILABLE`, `EXT_PROVIDER_MISSING`, `EXT_HOOK_TIMEOUT`, `EXT_WORKER_CRASHED`).
  - The replay comes 60 s × 2^`replays` after its `next_due_ms`, with the factor capped at 64 (about an hour), at most 24 times (Job field 18 `replays`). After that it stays dead-letter; an authorised replay has no route yet.
  - To replay, the feed moves the partition's cursor back to just before the earliest replayed event, then requeues each job (`queued`, attempts 0, `replays` + 1). Settled events in between resolve by their key, with no second delivery.
  - A refusal (`EXT_HOOK_DENIED` as a provider status, `EXT_BINDING_SUSPENDED`, `EXT_BINDING_REVOKED`, `EXT_CAPABILITY_DENIED`) dead-letters at once, not exhausted, and is never replayed automatically.
  - This automatic, system-started `dead_letter → queued` step is in addition to the authorised replay of the state diagram.

#### 3.18.4 Outbox delivery to plugin and provider consumers

[ARCH] Dispatch is built on the existing transactional outbox with a CloudEvents-compatible envelope,
private source identifiers and stable IDs; `source` + `id` gives duplicate recognition, not exactly-once
side effects (MKT §10 L497). Post-commit events are durable and at least once (MVP §20 L1509). EXT owns the
delivery of outbox events to consumers; MD owns the envelope and record families (gap assignment).

[PROPOSED] Each enabled binding with async subscriptions has one outbox consumer per partition
(`consumer_id = "bd/<binding_id>/<generation>"`). The coordinator loop:

1. Read events after `acked_order` in partition order through MD (`read_outbox`), with the MD `class_filter` the
   consumer registered from its subscriptions through the mapping below (SEAM-03 §3.12).
2. Filter by the binding's subscriptions, selectors, `input_policy` and the generated-prefix exclusion.
3. In one CP-019 transaction: insert `JobRecord`s (skipping existing idempotency keys) and advance the
   consumer's `acked_order` with its `consumer_fence` as a guard.
4. A new binding generation creates a new consumer at the current frontier (`future-events-only`) or at the
   recorded catch-up frontier (`catch-up`), never silently.

Outbox-fed hooks and the SEAM-03 §3.6.6 event classes that feed them [PROPOSED; hook names ARCH (MKT §6 L202-L211)].
The delivered event carries its MD `event_class`, so a handler can tell the sources of one hook apart:

| Hook | MD event classes delivered |
|---|---|
| `object.committed` | `object.committed` |
| `object.deleted` | `object.delete-marker`, `object.version-deleted` |
| `object.metadata-changed` | `object.metadata-changed`, `object.tags-changed` (tags are object metadata for this hook) |
| `object.acl-changed` | `object.acl-changed` |
| `object.retention-changed` | `object.retention-changed`, `object.legal-hold-changed` (both are SEAM-06 `ProtectionChangeEvent`s) |
| `upload.aborted` | `upload.aborted` |

Every binding lifecycle transaction (create, update, enable, disable, suspend, revoke, remove) emits `binding.changed`
in the same transaction as its PluginBinding `0x80` write (SEAM-03 §3.6.6 emitter table) [PROPOSED].

`binding.changed` payload v1 (the event's `data`) [PROPOSED] (code: `nv-stx-metadata`
`records::plugin_binding::BindingChanged`, one encoder and decoder for every emitter and consumer). It is exactly 51 bytes,
big-endian, in this order: `version` 0x01 (1 B); `bucket` (16 B, the `BucketId`); `binding` (16 B, the `BindingId`);
`binding_generation` (u64, the binding's generation after the change, ≥ 1); `binding_set_generation` (u64, the bucket's
`BindingSetGeneration` after the change, ≥ 1); `desired_state` (u8: 1 `Enabled`, 2 `Disabled`); `disable_mode` (u8: 0
with `Enabled`; 1 `Drain` or 2 `Cancel` with `Disabled`). Anything else is refused on encode and on decode: another
length or version, an all-zero ID, a generation of 0, an unlisted code, or a desired state and disable mode that do not
pair. The event is bucket-level, so it goes to outbox partition 0 (SEAM-03 §3.12 "namespace-level events use partition
0"), with no `commit_id`. Its `policy_generation` is the namespace's at the read. The payload carries no package digest,
subscription or capability. A consumer treats the event as an invalidation only: it re-reads the bucket's bindings at
or after `binding_set_generation`, and never resolves a plan from the payload. A later version adds fields only under a
new `version` byte; v1 bytes are never reinterpreted.

The `mandatory` consumers in MD are SEAM-03 §3.12's: active backup policies (CP-005), `audit-sealer` (SEAM-18) and
CP-023 metering (`cp023.metering`); CP-006 export reads sealed audit batches, not the outbox; bucket bindings are
not mandatory consumers. If a bucket binding falls behind retained outbox history, MD returns `MD_FEED_GAP`; the
binding becomes `Suspended(feed-gap)` with explicit reprocess/rebuild required [PROPOSED], implementing
[ARCH] committed required jobs are never silently dropped (MKT §12 L622) and a feed gap beyond retained history
yields an explicit incomplete/rebuild state (FPC §4.1 L64). [ARCH] Outbox event delivery is at least once and
consumers use stable scoped IDs and idempotent application (MVP §14 L1005); the outbox record family carries
private backup, audit and integration events, and outbox-fed outputs (integration events, notifications, vector
outputs) stay namespace-scoped (MVP §6 L482, L422, L450). Delivery to plugin and provider consumers is owned
here; MD keeps the record family and envelope.

#### 3.18.5 Workflows, fan-out and loops

[ARCH] Workflows are a bounded DAG of approved processors; generated prefixes are excluded by default;
lineage and hop count are recorded; cycles are rejected; fan-out and output amplification are bounded; output
events cannot self-trigger without limit (MKT §10 L501; MVP §20 L1509). [PROPOSED] defaults: `max_hop_count
= 4`, `max_fanout = 16` outputs per source per binding, `max_output_ratio = 8`, DAG depth ≤ 8; an output
whose `hop_count` would exceed the bound is rejected with `EXT_FANOUT_EXCEEDED`.

#### 3.18.6 Backpressure

[ARCH] Queues, scratch, outstanding input bytes, registered memory and outbox growth are bounded per binding
and namespace; when processing falls behind the declared backpressure/rejection policy applies before more
required work is accepted; committed required jobs are never silently dropped (MKT §12 L622). [PROPOSED]
`backlog_policy` per binding: `report-lag` (default: backlog age and count exposed; feed gap ⇒ suspended) or
`throttle-source` (allowed only for bindings with a required gate: new writes to the bucket get SEAM-21
`SlowDown` while the backlog exceeds its bound).

### 3.19 Trusted provider admission and hosting

#### 3.19.1 Admission

[ARCH] Provider loading is through a signed compatibility manifest and admission policy, never arbitrary
tenant `dlopen`; runtime API/ABI compatibility and security admission govern provider changes (MVP §20
L1448). Privileged provider admission is a superadmin-controlled signed deployment/profile operation
through the management API, not authority granted by a tenant binding (MKT §9 L418). Validate runtime
API/ABI compatibility, signing/security policy floors and execution readiness before activating a provider
generation (MKT §9 L418). Default providers are qualified before replacement is allowed (MVP §23 L1690).

```rust
// crates/nv-stx-extension-api/src/providers/descriptor.rs   [PROPOSED]
pub struct ProviderDescriptor {
    pub family: ContractFamilyId,              // e.g. "nv-stx.transform.codec.v1"
    pub family_version: (u16, u16),            // major, minor implemented
    pub release_digest: ArtifactDigest,
    pub hosting: HostingMode,
    pub service_role: ServiceRoleId,           // product-service identity (MVP §20 L1445)
    pub capabilities: ProviderCapabilities,    // family-specific: algorithms, directions, limits
    pub thread_safety: ThreadSafety,           // Send+Sync | PerWorker | SingleThreaded
    pub cancellation: CancellationContract,    // Cooperative{deadline} | CallerFenced
    pub failure_policy: ProviderFailurePolicy, // Unavailable | QualifiedAlternate{family, digest}
    pub qualification: Vec<EvidenceRef>,
}
// crates/nv-stx-kernel/src/authority/providers.rs   (SEAM-16 tagged)
pub fn admit_provider(d: &ProviderDescriptor, v: &VerifiedRelease, profile: &ProviderProfile,
                      node: &NodeAdmission) -> Result<AdmittedProvider, ExtError>;
```

| Check at activation | Rule | Tag |
|---|---|---|
| Release verified for this node under the current policy | §3.6 | [ARCH] (MVP §15 L1033) |
| Family major supported by the hosting service; minor ≥ required | Unknown required ⇒ reject; never select a weaker implementation | [ARCH] (MVP §4 L333) |
| Digest listed in the namespace/service-role provider profile and above its compatibility/security floor | Profile record | [ARCH] (MVP §6 L486) |
| Host service instance currently admitted by nv-stx-verifier for the role | SEAM-13 | [ARCH] (MVP §3 L268) |
| Resources within the service's admitted budget | SEAM-21 | [ARCH] (MKT §3 L123) |
| Hosting mode allowed for the class (§3.2) | - | [ARCH] (MVP §20 L1448) |

[ARCH] Every provider method specifies cancellation/error ownership, re-entry and thread-safety; opaque
handles do not excuse unsafe native lifetimes (MKT §9 L432). [ARCH] Rust native providers inherit Section 4's
qualified unsafe invariants, declared vendor-FFI error translation, explicit panic policy and DMA-safe
fail-stop (MKT §9 L432; CPD §6 L242). [ARCH] Required provider failure makes affected operations unavailable
or invokes an explicitly qualified alternate with the same guarantees; protection is never skipped (MVP §20
L1448). Missing required configured providers block the affected operation/readiness; unconfigured optional
providers do not (MKT §9 L418).

#### 3.19.2 Contract-family registry

`schemas/records/ext-contract-families.v1.json` [PROPOSED IDs; family names ARCH (MVP §20 L1491-L1501; MVP §4
L320-L331; FPC §1 L21-L24)]:

| Family ID | Architecture contract | Trait home (SEAM-01 §3.4) | Semantics owner | Hosting |
|---|---|---|---|---|
| `nv-stx.authn.v1` | `AuthenticationProvider` | `nv-stx-auth` | SEAM-14 | Confined provider process outside the management host (§3.2) |
| `nv-stx.protocol.s3.v1` | `S3ProtocolAdapter` (family `ProtocolAdapter`) (CP-021) | `nv-stx-s3` | SEAM-07 | Static in nv-stx-lb |
| `nv-stx.authz.v1` | `AuthorizationEvaluator` (CP-018) | `nv-stx-auth` | SEAM-14 | Static |
| `nv-stx.metadata.v1` | `MetadataBackend`/`MetadataAuthority` (CP-019) | `nv-stx-metadata` | SEAM-03 | Static in nv-stx-storage |
| `nv-stx.encoded-store.v1`, `nv-stx.protection.v1` | `EncodedStore`, `ProtectionProvider` (CP-014, CP-012) | `nv-stx-encoded-store` | SEAM-04 | Static (CP-014), OD-EXT-03 (CP-012) |
| `nv-stx.transform.dedup.v1`, `.codec.v1`, `.crypto.v1` | `TransformProvider`, `CodecProvider`, `CryptoProvider` (CP-009/010/011) | `nv-stx-extension-api` | **SEAM-16** | OD-EXT-03 |
| `nv-stx.placement.v1`, `nv-stx.maintenance.v1` | `PlacementPolicy`, `MaintenancePlanner` (CP-013/016/017) | `nv-stx-topology`, re-exported by `nv-stx-extension-api::providers::topology` and `nv-stx-provider-sdk` (SEAM-11 OD-TOP-05 (a)) | SEAM-11 (plan/apply protocol SEAM-05) | Static |
| `nv-stx.transfer.v1` | `TransferBroker` device provider (CP-015) | `nv-stx-transport` | SEAM-09 | Static |
| `nv-stx.key.v1` | `KeyProvider` | `nv-stx-kms-client` | SEAM-15 | Static |
| `nv-stx.kms-adapter.v1` | `ProviderOperation` (CP-022; trait `CustodyProvider`, SEAM-22 §3.17) | `nv-stx-kms-core::custody` (CP-022's only kms-core module, SEAM-01 §3.3 `[kms-providers]`) | SEAM-22 | Static in nv-stx-kms only |
| `nv-stx.recovery.v1` | `RecoveryProvider`/`CheckpointProposal` (CP-005) | `nv-stx-backup` | SEAM-24 | Provider process |
| `nv-stx.telemetry.v1` | `TelemetrySource`/`Publisher`/`ExportSink` (CP-006/CP-020) | `nv-stx-telemetry` | SEAM-18 | Provider process |
| `nv-stx.mgmt-handler.v1` | Product management handlers (CP-023) | `nv-stx-mgmt-api` | SEAM-17 / SEAM-25 | Provider process over `nvpv/1` (typed dispatch) [ARCH] (CPD §1 L45). The same `dispatch.proto` bodies reach CP-018/CP-019 in nv-stx-storage and CP-021 in nv-stx-lb over the SEAM-17 SCC pair `ProductDispatch`/`ProductDispatchResult`, not `nvpv/1` (SEAM-17 §3.2.1) [PROPOSED] |
| `nv-stx.platform.*.v1` | `PlatformLifecycleAdapter`, `SecuritySignalSource`, `RuntimePolicyAdvisor`/`EnforcementProposal`, `ClockQualitySource` | `nv-stx-platform` | SEAM-26 | Provider process |
| `nv-stx.attest.v1` (0.18) | `EvidenceSource`, the node-side evidence collector (SEAM-13 §3.8) | `nv-stx-identity` (SEAM-13 §3.8; the trait lands in code with the attestation move) | SEAM-13 | Provider process hosted by nv-stx-agent over `nvpv/1` (§3.19.6) [PROPOSED] |
| `nv-stx.attest-verify.v1` (0.18) | `AttestationProvider`'s per-format halves `EvidenceParser` and `ChainVerifier` (SEAM-13 §3.8) | `nv-stx-identity::attest` (feature `verifier`) | SEAM-13 | Static in nv-stx-verifier only, called only in its `verifier-worker` (§3.19.6; SEAM-13 INV-ID-32) [PROPOSED] |
| `nv-stx.version-lifecycle.v1` (#1586) | `VersionLifecycleProvider`: S3-visible versioning, never core (operator directive of 3 November 2026, "object versioning and lifecycle are plugins"; MVP §7 L509). `available()`; `admit_change(from, to)`, run inside the metadata transaction against the `BucketRecord` read for update, nothing written unless it returns `Ok`. The publication coupling (SEAM-05 `destructive_gate`: keep the noncurrent version, write a delete marker) is the next slice | `nv-stx-extension-api::version_lifecycle` | SEAM-16 (wire SEAM-07 §3.8 rows 6-7 and §3.12; record SEAM-03 `BucketRecord.versioning`; publication SEAM-05) | Static in nv-stx-storage, at most one per node. None installed is `ERR_FEATURE_NOT_INSTALLED` (501), an unavailable one `ERR_PROVIDER_UNAVAILABLE` (503), never a default decision; no default or dist build installs one until the SEAM-05 coupling lands [PROPOSED] |
| `nv-stx.service-operation.v1` | FP-01 `ServiceOperationProvider` (reserved) | `nv-stx-extension-api` | SEAM-16 | Reserved |
| `nv-stx.derived-index.v1`, `nv-stx.retrieval.v1` | FP-02 (reserved) | `nv-stx-extension-api` | SEAM-16 | Reserved |
| `nv-stx.context-cache.v1` | FP-03 (reserved) | `nv-stx-extension-api` | SEAM-16 | Reserved |
| `nv-stx.dataset-preparation.v1` | FP-04 (reserved) | `nv-stx-extension-api` | SEAM-16 | Reserved |

[PROPOSED] For every family hosted as a provider process, the registry entry also declares the `nvpv/1` facts the
channel needs (§3.19.5): `body_encoding` (`protobuf` | `cbor-deterministic`), `body_schema` (path owned by the
semantics owner), `methods[]` (u16 method numbers, each marked unary or stream), `host_methods[]` (methods the
provider may call on its host with `REQUEST`; empty by default), `session_secret` (bool, default false) and
`body_bound` (largest request and response body in bytes, default `max_body`, above which bodies travel as `DATA`
frames, §3.19.5). Known entries:

| Family | `body_encoding` | `body_schema` | `host_methods[]` | `session_secret` | `body_bound` (request / response) |
|---|---|---|---|---|---|
| `nv-stx.recovery.v1` | `protobuf` | `schemas/rpc/bak/recovery.v1.proto` (SEAM-24 §3.6) | the `RecoveryHost`, `RestoreHost` and `ImportHost` methods (SEAM-24 OD-BAK-20) | `true` (SEAM-24 §3.9.3 receipt keys) | `max_body` unless SEAM-24 declares more |
| `nv-stx.platform.*.v1` | `cbor-deterministic` | `schemas/rpc/nvp/platform-families.v1.cddl` (SEAM-26 §3.15) | none | `false` | `max_body` |
| `nv-stx.mgmt-handler.v1` | `protobuf` | `schemas/rpc/mgmt/v1/dispatch.proto` (SEAM-17 §3.2.1) | `0x0101` `metadata.dispatch`, on the agent's CP-023 session only (1.0, KMS 2e (ii); §3.19.5 "Host method `metadata.dispatch`") | `false` (the binding is the admitted session and the open `DISPATCH`, §3.19.5) | `DISPATCH` 1 MiB / 4 MiB (SEAM-17 §3.3 route bound, §3.2.1 response cap); `REQUEST` `0x0101` `max_body` / `max_body` |
| `nv-stx.attest.v1` (0.18; family version 1.0 in `HELLO`) | `cbor-deterministic` (SEAM-02 §3.16b) | `schemas/rpc/id/attest-collect.v1.cddl` (SEAM-13, created with the attestation move); method 1 `Collect`, unary; methods 2 and up reserved (OD-EXT-38) | none | `false` | `max_body` |
| others (`authn`, `telemetry`) | declared by their semantics owner before M0 freeze | - | none | `false` | `max_body` |

#### 3.19.3 Hosting decision (resolves OD-WS-04, see OD-EXT-03)

| Provider | `link-mode` | Reason |
|---|---|---|
| CP-013, CP-014, CP-015, CP-016, CP-017, CP-018, CP-019, CP-021 | `static` | Mandatory DEV-0 foundation, matching-build Rust, direct typed calls [ARCH] (MVP §4 L304; PDE §7 L145). CP-015 is `static` but optional, and it is absent from every `generic-host` artifact, so "mandatory" applies to the other listed providers (MVP §24 L1775; SEAM-19 INV-DEP-58; §3.32). (0.18) CP-018 is `static` and swappable but optional too. With no authorization provider selected, the core's owner-only evaluator decides and fails closed (operator directive, 3 November 2026; SEAM-14 0.14 §3.11.1, pending in #539). Its absence never blocks startup or readiness |
| CP-022 | `static` into nv-stx-kms only | KMS boundary (SEAM-22) |
| CP-009, CP-010, CP-011 | `cdylib` behind the provider C ABI, loaded only when selected by an installation | "Unselected packages physically absent" for the eight-combination matrix [ARCH] (MVP §18 L1342); qualified C ABI adapters are an architecture-sanctioned form for trusted high-frequency providers [ARCH] (MVP §4 L302) [PROPOSED choice] |
| CP-012 | `cdylib`, loaded only when an EC protection profile is selected | Not part of the eight-combination matrix; replica-only (M1) deployments then carry no EC code; EC is qualified in M2 [ARCH] (COV §2 L49; MVP §21 L1572) [PROPOSED choice] |
| CP-023 | `process` | Typed dispatch across the management-host process boundary [ARCH] (CPD §1 L45) |
| CP-005, CP-006, CP-020, reference `AuthenticationProvider`, NVIDIA adapters | `process` | Outside data-path and host failure boundaries [PROPOSED] |
| `nv-stx-attest-tpm`, `nv-stx-attest-bf3` (0.18; no CP number, OD-EXT-37) | verifier half: `static` into nv-stx-verifier only, behind the provider's feature; collector: `process` (`nv-stx-provider@attest-<vendor>`, hosted by nv-stx-agent) | Hardware attestation is provider code, never core (§3.19.6, INV-EXT-82). The two halves never share a binary. The BF3 collector is absent until SEAM-13's BMC probe gate (CT-ID-04) [PROPOSED] |

[PROPOSED] M0 measures the per-batch overhead of `cdylib` dispatch against static linking on the BF3 for
CP-010 LZ4 and CP-011 AES-GCM batches; if the overhead exceeds 2 % of the static path at 1 MiB records,
OD-EXT-03 falls back to profile-specific data-service releases built with and without each transform.
Benchmark inputs [ARCH]: BF3 DOCA Compress lists DEFLATE and LZ4 decompression only, with no BF3 hardware
compression, so the initial write path budgets Arm CPU time for LZ4 compression and compression starts with
LZ4 plus compatible DOCA decompression (MVP §2 L70; MVP §10 L635; NVI §2 NVI-13 L99). DOCA AES-GCM status is
inconsistent between the library matrix and guide (NVI §2 NVI-13 L99), so [PROPOSED] the M0 CP-011 baseline is
software AES-GCM on the Arm cores (`aws-lc-rs`, SEAM-01 §3.14) and any DOCA AES-GCM path is "qualify in M0" on
the fsp01 DOCA 3.5.0098 stack (D26) and separately on BF4 (OD-EXT-25). Capability discovery reports per-direction and
per-algorithm support [ARCH] (NVI §2 NVI-13 L101). The cdylib side of that measurement is the provisional prototype of
§3.19.4 (0.19; it lends the caller's buffers since 0.20), which settles nothing about OD-EXT-03 by existing.

#### 3.19.4 Provider C ABI v1 (CAbiModule)

[ARCH] Independently loaded native modules use an explicitly versioned C ABI and ownership schema; Rust trait
objects never cross unmatched builds (MVP §4 L304; DIST §1 L23). [PROPOSED] The provider ABI adopts SEAM-10's
conventions (§3.3 of SEAM-10: `nvstx_hdr_t {struct_size, struct_version, required_flags}`, fixed-width fields,
status 0 only success, unknown `required_flags` ⇒ reject, no native-to-Rust callbacks, completion by poll),
answering OD-FFI-11 "yes" (OD-EXT-07 closed in draft, 0.16).

The normative text is the header `schemas/ffi/ext-provider-abi.v1.h` (0.16), not a sketch in this document. It
includes SEAM-10's shared header by name, `#include "nvstx_common.h"`, never by a path relative to this repository
(0.22), so a provider author can copy `schemas/ffi/` into another tree. The build supplies the directory: in this
repository `native/include`, and in an installed SDK its include directory. It declares the following [PROPOSED]:

- `NVSTX_PROVIDER_ABI_MAJOR 1` and `NVSTX_PROVIDER_ABI_MINOR 0`.
- `nvstx_provider_ctx_t {uint64_t hi, lo}` (16 bytes): an opaque context, owned by the host.
- `nvstx_provider_buf_t {uint64_t ptr, len; uint32_t class_tag, flags}` (24 bytes): a borrowed buffer.
- The table `nvstx_provider_api_v1_t` (168 bytes):

  | Offset | Fields |
  |---|---|
  | 0 | `nvstx_hdr_t hdr` |
  | 16 | `char family[64]` |
  | 80 | `uint16_t family_major`, `family_minor` |
  | 84 | `uint32_t reserved0` |
  | 88 | `uint8_t reserved1[32]` (zero) |
  | 120-160 | the function pointers `describe`, `init`, `submit_batch`, `poll`, `cancel`, `fini` |

- One exported symbol: `nvstx_provider_query_v1(uint32_t major, uint32_t minor, nvstx_provider_api_v1_t *out,
  uint64_t out_size)`.

Every function returns `nvstx_status_t`, and every length and count is fixed-width. 0.16 corrects the earlier sketch
in four places:

| Defect in the sketch | Why it was wrong | 0.16 |
|---|---|---|
| `uint32_t` returns | Cannot carry the negative SEAM-10 codes, -63 among them | `nvstx_status_t` |
| `nvstx_handle_t` | Collided with the shim's type of that name in a shared translation unit | `nvstx_provider_` names throughout |
| `size_t` parameters | SEAM-10 §3.3 requires fixed-width integers | `uint64_t` lengths and `uint32_t` counts |
| Refusals left unstated | — | Stated in the rules below |

Static asserts in the header pin the sizes and offsets. The T5-08 C11 and C++17 units compile it together with the
shim header (SEAM-10 §3.3).

| Rule | Tag |
|---|---|
| `nvstx_provider_query_v1` with a wrong major, or a minor newer than the provider's, returns `NVSTX_E_ABI_MISMATCH` and zeroes `*out`. An `out_size` smaller than the v1 table returns `NVSTX_E_INVALID_ARGUMENT`. An unknown bit in `hdr.required_flags` makes the host refuse the table | [PROPOSED] (SEAM-10 §3.3, adopted) |
| The table carries no release identity. `reserved0` and `reserved1` are zero in v1.0, and the host refuses any other value. The release is identified only by what the host verified (INV-EXT-42): the library's bytes, re-hashed on the opened file descriptor, match the `files[]` digest of an admitted release's manifest (SEAM-19 §3.15). The sketch's provider-written `release_digest` was dropped: a provider cannot know the digest of the release that contains it, because that digest covers the manifest, which lists the library's own file hash. A self-reported value would be unverifiable | [PROPOSED] |
| The host owns every buffer; the provider borrows `nvstx_provider_buf_t` only between `submit_batch` and its completion and never retains pointers after completion | [ARCH] broker-owned lifetimes (MVP §20 L1446) |
| Loading: verify digest on the opened file descriptor, `dlopen("/proc/self/fd/<n>", RTLD_NOW\|RTLD_LOCAL)`, resolve only `nvstx_provider_query_v1`, never `dlclose` while the process lives (as SEAM-10 §3.2) | [PROPOSED] |
| (0.19) The descriptor named in `/proc/self/fd/<n>` stays open for the life of the process once the library is loaded. After `dlsym`, the mapping that holds the resolved query symbol (`/proc/self/maps`) must be backed by the hashed descriptor's device and inode, else the load is refused. dlopen first reuses an already-loaded object whose name matches, and descriptor numbers are reused after a close, so without both rules a later load can run an earlier library's code after hashing new bytes (found by CT-EXT-93 in parallel runs; the same rule is owed by SEAM-10's two shim loaders, lane nv-stx8) | [PROPOSED] (INV-EXT-42) |
| (0.19) A completion record is family-defined. Every family's record carries the lifetime rules: exactly one completion per accepted `submit_batch`, cancel included; buffers stay lent until that completion; cancel, timeout, provider death and `fini` never authorise reuse before the completion or a qualified fence. A host that sees no completion fail-stops the module and keeps the lent buffers pinned (leaked), never freed | [PROPOSED] (MVP §20 L1446, L1448; SEAM-10 lifetime rules; nv-stx8's #501 advisory 1) |
| (0.19) Because the record is family-defined and `poll` carries no record size, a loader binds the admitted family before `init`: a table whose family is not the admitted one, or whose family's completion record the loader cannot receive, is refused and the provider's `init`, `submit_batch` and `poll` never run (its ELF constructors and the query symbol have already run, as for any admitted library). A `poll` count above the array the host passed is a provider defect and fail-stops the module | [PROPOSED] (INV-EXT-42 family ABI at activation; nv-stx3's #564 review R1) |
| (0.19) Within one batch, no output buffer overlaps an input buffer or another output buffer. The host guarantees it, and a provider may rely on it: an in-place transform passes a separate output, never the input's own memory | [PROPOSED] (a Rust provider's safe code holds `&[u8]` inputs and `&mut [u8]` outputs at once) |
| (0.19) Precondition of hash-then-`dlopen`, as for the NVIDIA shim (SEAM-10 §3.2): the release store is read-only to the service account (SEAM-19), so no writer can change the hashed inode before it is mapped. The loader is not a defence against a writer of the store | [PROPOSED] |
| A Rust provider exports this ABI through a generated shim crate (`nv-stx-provider-abi`, native, OD-EXT-03); every export wraps `catch_unwind`; a panic returns `NVSTX_E_PANIC` and marks the provider fail-stopped | [ARCH] no unwind across the ABI (MVP §4 L292); shim crate [PROPOSED] |
| A fail-stopped provider makes dependent operations unavailable; its outstanding buffers stay pinned until completion or qualified fencing | [ARCH] (MVP §20 L1448; MKT §5 L188) |
| Per-chunk RPC and per-byte virtual dispatch are avoided: one call per batch of windows; dispatch resolved once at plan construction | [ARCH] (MVP §4 L343; MKT §9 L432) |
| (0.20) A data-path provider (compression, encryption, EC) is dispatched by **lending** the caller's buffers. The loader passes their addresses to `submit_batch` with no module-owned staging copy and no allocation per batch on either side of the ABI (the export shim builds its slice tables on the stack). Ownership moves to the loader for the batch and comes back with the completion, or with any refusal that leaves the provider holding nothing. On a fail-stop the lent buffers are leaked, never freed, and each leak is logged as an event with its bytes and the family's totals. The leaks are capped: once a family's fail-stops have leaked 4 batches or 64 MiB in the process, the loader refuses that family until restart (`EXT_PROVIDER_UNAVAILABLE`): new loads, and further batches of its already-loaded modules, whose batch comes back unsubmitted. One batch is not size-capped, so the bound is one batch per module loaded before the cap. (0.21) The data path (compression, encryption, EC) dispatches only through the lending call (`run_batch_lent`). The copying call (`run_batch`), with its module-owned staging copy, is kept only for callers that cannot move their buffers in (borrowed or non-owned buffers, off the data path) and for the measurement prototype; CT-EXT-97 refuses any product caller of it outside an allowlist that review fills, never with a data-path dispatch site (the allowlist is empty). This replaces 0.20's two copying cases (the XO's ruling of 4 November 2026). A provider that must own the data copies it itself, inside a lent batch; the loader never stages for it | [PROPOSED]; accepted as the design (XO, 4 November 2026), [PROPOSED] until OD-EXT-03 closes on the EC2 T1 run (XO ruling D36, 4 November 2026: a copying loader cannot meet the 2 % threshold, and leaked memory needs a cap and an event; the XO's `run_batch` ruling of 4 November 2026; CT-EXT-46 builder evidence; INV-EXT-30, INV-EXT-41) |

**Provisional prototype (0.19)** [PROPOSED]. It exists for CT-EXT-46's cdylib-vs-static measurement (WP-M0-15 F46)
while OD-EXT-03 stays open, and it presumes nothing about the decision.

- **The shim:** `nv-stx-provider-abi` (SEAM-01 0.47, provisional, `native` with `generated` its only unsafe module).
  - A provider implements the safe trait `CAbiProvider` and calls `export_provider!` once. The macro exports the one
    query symbol and six trampolines.
  - Each trampoline runs inside `catch_unwind`. A panic latches a library-wide fail-stop: `NVSTX_E_PANIC`, and on
    every later call.
  - The shim's model is synchronous. A provider processes a batch inside `submit_batch` (`Completed`), or leaves its
    completion owed (`Pending`).
  - Families that adopt the model use the 16-byte completion record `{op_id, status, out_len}`; the test family
    `nv-stx.test.xor.v1` is one. The loader names them in `BASIC_RECORD_FAMILIES` (today only the prototype's test
    families) and refuses any other family, or a family other than the admitted one, before `init`.
  - The macro's expansion holds `#[unsafe(no_mangle)]` and one `unsafe` block, so the calling crate must allow
    `unsafe_code`; the macro never grants it (SEAM-01 INV-WS-05). How a production provider crate, which SEAM-01 keeps
    `#![forbid(unsafe_code)]`, carries the export is part of OD-EXT-03. The options are an allowlisted export module
    per provider, or a generated provider crate. Today only the test fixtures invoke it.
- **The loader:** `nv-stx-extension::providers::cabi::CAbiModule`, compiled only under the non-default feature
  `cabi-prototype`. One artifact feature enables it, for one family (S4.12; the XO's ruling of 12 November 2026 under
  OD-EXT-03 interim (b)): nv-stx-storage's `data-path`, whose start loads the family `nv-stx.ec.v1` (CP-012's
  `cabi-export` library) only through the family-pinned `nv-stx-extension::providers::ec`, from the library path and
  sha256 of `[ec_provider]`, and only when `ec_layout` is set. Every other artifact, feature and family is refused
  (SEAM-01 `check-layers`, CT-EXT-95's allow-list), and no core crate has a Cargo edge to CP-012.
  - It applies every loading rule above, and validates the table: header size and version, required flags, a
    NUL-terminated family, zero `reserved0` and `reserved1`, all six functions present.
  - `run_batch_lent` (0.20, `&mut self`, one batch in flight) is the data path. The caller moves a `LentBatch` of
    owned buffers in. The provider reads and writes them in place: no copy, and no host allocation once the module's
    reused descriptor arrays have grown. The batch comes back with the completion.
    - A completion whose `out_len` exceeds the outputs' total length is refused as `NVSTX_E_INTERNAL`, with the batch
      returned. So is any refusal that leaves the provider holding nothing.
    - At the deadline it cancels, waits a grace, and then fail-stops; the batch is leaked (`returned: None`). Each leak
      is logged (`tracing::error!`) and counted per family (`leaked(family)`); at `LEAK_CAP_BATCHES` (4) or
      `LEAK_CAP_BYTES` (64 MiB), `load` and every later `run_batch_lent` of that family refuse with `CAbiError::LeakCap`
      until the process restarts (one atomic load per batch until any family is capped). The event carries SEAM-18's
      `err` object: `EXT_PROVIDER_UNAVAILABLE`, its registered kind, `retry` `backoff` below the cap and `after_change`
      once the fail-stop caps the family, and `effect` `none` (0.21).
    - `LentBatch`'s `Debug` shows buffer counts and byte totals, never a payload byte, so a `LentError` formatted for a
      log stays short (0.21; SEAM-18 INV-TEL-07).
  - `run_batch` copies borrowed slices into a `LentBatch`, runs it, and copies the outputs back only after a
    successful completion. It is kept only for callers that cannot move their buffers in (borrowed or non-owned
    buffers, off the data path) and for the measurement prototype, never for the data path (the XO's ruling of
    4 November 2026; CT-EXT-97). A provider that must own the data copies it itself inside a lent batch.

#### 3.19.5 Provider processes (`nvpv/1`)

[ARCH] Product management handlers, including CP-023, extend the host router through bounded typed dispatch
across a process boundary (CPD §1 L45); the management supervisor runs separately from native provider
processes (ADMIN §1.1 L44). [PROPOSED] Provider processes run as systemd units (`nv-stx-provider@<cp>`, SEAM-19 §3.5)
whose lifecycle `nv-stx-agent` controls; systemd, not the agent, restarts them. Each provider's host (the agent
for CP-023 and authentication providers; the hosting data service for data-service-hosted providers such as CP-020
on an nv-stx-lb card) connects to the provider's systemd socket `/run/nv-stx/providers/<cp>/nvpv.sock` (OD-EXT-27
(a); SEAM-19 §3.5; SEAM-12 listener 0x0062, whose `SO_PEERCRED` check admits only the host account); the provider
then sends `HELLO`. A provider hosted by nv-stx-lb or nv-stx-storage whose manifest declares `nv-stx.mgmt-handler.v1`
(today CP-005 and CP-020, SEAM-17 §3.20) also listens, through a second socket unit
`nv-stx-provider-mgmt@<cp>.socket`, on `/run/nv-stx/provider-mgmt/<cp>/mgmt.sock` (OD-EXT-27 (a); SEAM-19 §3.5,
§3.9; SEAM-12 listener 0x0063 `ext.provider.mgmt.local`, whose `SO_PEERCRED` check admits only `nvstx-agent`); the
local nv-stx-agent connects there and the provider sends `HELLO` on that session as well. nv-stx-agent never connects
to the `nvpv.sock` of a provider hosted by a data service. The provider never opens a TCP listener. The channel uses
the `nvwk/1` frame layout with magic `4E 56 50 56` ("NVPV"); the codec is `nv-stx-extension-api::provider_channel`. Frame types, control messages and the dispatch header below are
defined in `schemas/rpc/ext-provider/v1/` (`channel.proto`) with golden fixtures; host-initiated streams use odd
stream IDs and provider-initiated streams even IDs, as in `nvwk/1` [PROPOSED]:

| `frame_type` | Message | Direction | Content |
|---|---|---|---|
| `0x01` | `HELLO` | provider → host | release digest, ordered family list (`ContractFamilyId` + version; the list index is the `family` number used in every header), service-role identity reference, ABI ranges, feature bits |
| `0x02` | `HELLO_ACK` | host → provider | accepted family indices, session limits (`max_body`, default 256 KiB; `credit_window`, default 4 frames); `session_secret` (32 random bytes, held only in the memory of both ends, never persisted, new on every reconnect) present only when an accepted family declares `session_secret = true` in the registry (§3.19.2) |
| `0x08` | `CONFIG_APPLY` | host → provider | validated typed configuration pinned to a generation (§3.22) |
| `0x10` | `DISPATCH` | host → provider (new stream) | dispatch header (below) + family body |
| `0x11` | `DISPATCH_RESULT` | provider → host (terminal) | status (SEAM-20 code) + family body |
| `0x12` | `DISPATCH_ITEM` | provider → host | items of a stream method, ≤ 256 items per frame; sent only while the host has granted credit |
| `0x13` | `DATA` | sender of the body | raw body bytes of the stream's open `DISPATCH`, `DISPATCH_RESULT`, `REQUEST` or `RESPONSE` whose frame set `BODY_FOLLOWS`; each frame ≤ `max_body`; sent only under `CREDIT`; the last carries `END_STREAM` (mirrors `nvwk/1` `0x13` and SEAM-23 `nvcc/1` `DATA`) |
| `0x14` | `REQUEST` | provider → host (new stream) | dispatch header + family body; allowed only for a method listed in that family's `host_methods[]` (OD-EXT-29); anything else ⇒ `EXT_UNSUPPORTED` and audit |
| `0x15` | `RESPONSE` | host → provider (terminal) | status + family body |
| `0x20` | `CANCEL` | stream opener → peer | `{stream, reason, grace_ms: u32}`; stops a stream method or abandons a request |
| `0x21` | `CREDIT` | stream receiver → sender | `{stream, frames: u16}`; initial window = `credit_window` (default 4 frames); the host applies backpressure by withholding credit |
| `0x30` / `0x31` | `HEALTH` / `HEALTH_RESULT` | host → provider / back | liveness and readiness probe |
| `0x40` | `DRAIN` | host → provider | stop stream methods, accept no new `DISPATCH`, finish or report in-flight work within the deadline |
| `0x41` | `SESSION_ERROR` | either | `{status, detail ≤ 256}`; sender closes (as `nvwk/1`) |
| `0x42` | `SHUTDOWN` | host → provider | exit after drain |

Flags [PROPOSED] (as SEAM-23 `nvcc/1`): `0x0001 END_STREAM` (sender's half closed; on the last `DATA` frame of a
body), `0x0002 BODY_FOLLOWS` (on `DISPATCH`, `DISPATCH_RESULT`, `REQUEST` or `RESPONSE`: the frame's `body` is empty
and the body follows as `DATA` frames). All other bits reserved; a set reserved bit is `protocol_violation`.

Dispatch header, carried by `DISPATCH` and `REQUEST` [PROPOSED; field set aligned with SEAM-26 §3.15]:

| Field | Type | Rule |
|---|---|---|
| `family` | u16 | Index into the `HELLO`-negotiated family list; unknown ⇒ `SESSION_ERROR` (`protocol_violation`) |
| `method` | u16 | Method number from the family registry (§3.19.2); unknown ⇒ `EXT_UNSUPPORTED` |
| `request_id` | u64 | Unique per connection |
| `deadline_ms` | u32 | Relative budget; the receiver stops work and reports at expiry (SEAM-20 deadline propagation) |
| `correlation` | 16 bytes | Request, maintenance job, proposal or ticket ID for audit and trace |
| `trace` | SEAM-18 `TraceContext` v1 (32 bytes) | Propagated as SEAM-18 §3.13 specifies for admitted services |
| `body_total` | u64 | Total body length in bytes; equals the length of `body` unless `BODY_FOLLOWS` is set; above the family's `body_bound` (§3.19.2) the receiver answers kind `limit_exceeded` (`ERR_LIMIT_EXCEEDED`) and `CANCEL`s the stream without granting credit. `DISPATCH_RESULT` and `RESPONSE` carry the same field |
| `body` | bytes ≤ `max_body` | Encoded per the family's `body_encoding` in `ext-contract-families.v1.json` (`protobuf` \| `cbor-deterministic`): SEAM-24 `nv-stx.recovery.v1` uses protobuf, SEAM-26 `nv-stx.platform.*.v1` deterministic CBOR; empty when `BODY_FOLLOWS` is set. Control messages and this header are protobuf (as `nvwk/1`, §3.12.1); bulk object bytes move in SEAM-09 typed buffers, never in bodies or `DATA` frames. **One named exception** (1.0, WP-D2-03 task 3; XO ruling (A) of 9 November 2026, owner nv-stx6's conditions): the development gate family `nv-stx.dev-gate.v1` minor 3, method `0x0002` (`put.inspect`, M1 bounded inspection), carries exactly one window in its `DISPATCH` body (`dev-gate.proto` `InspectRequest`): a whole PUT's first window at offset 0, or a 0-byte PUT's one empty window at its `StreamEnd`. Its length is ≤ min(granted window, `max_body`, 65 536) and is checked on both sides, with the window's `len` and SHA-256 travelling with it; anything over the bound is refused, never truncated, and the receiver refuses a digest that is not the window's. Every other method of the family refuses a body carrying a field it does not define, and a dispatcher without `put.inspect` fails closed, so window bytes ride no other method or family. Local development only (storage's bed feature `dev-gate`), never isolation or performance evidence; the worker leg stays §3.12 `nvwk/1` `INVOKE` + `StreamWindow` + `DATA` (≤ 64 KiB, `END_STREAM` last). No other family or method may carry object bytes |

[PROPOSED] `nv-stx.dev-gate.v1` minor 5 (WP-D2-05, #1763 2833d3c07; development only, storage's bed feature
`dev-gate`): the acknowledging `object.committed` reply may carry one derived output, which storage publishes
through its `PublicationSink`. The request's tag 6 `output_allowed` is decoded only at minor ≥ 5; below it tag 6 is an
unknown field and refused, as older minors refuse later fields. The minor that bounds the channel is the provider's
offered one, because `HELLO_ACK` names no host minor, so a provider offering minor 4 or lower is never asked for an
output, and an output it sends anyway, an output the request did not allow, or one out of bounds is
`EXT_PROVIDER_UNAVAILABLE`, with nothing published (`nv-stx-extension-api` `provider_channel/dev_gate.rs` L24-32,
L417-422, `decode_committed_reply`; `providers/dev-gate/src/lib.rs` L202).

**Host method `metadata.dispatch`** [PROPOSED] (1.0, KMS 2e (ii); the SEAM-17 owners' ruling (nv-stx, nv-stx3) that
CP-023 owns `PATCH /v1/namespaces/{id}/security-profile` end to end, with its authorization, `If-Match`, the KMS
`0x0201` call and the metadata write; XO, 13 November 2026; OD-EXT-29 (a)). CP-023 reaches CP-019 in nv-stx-storage
through one host method of `nv-stx.mgmt-handler.v1`, `0x0101` `metadata.dispatch`, which nv-stx-agent relays as the
SEAM-17 §3.21.1 supervisor-channel `ProductDispatch` to the storage role's metadata handler. Host-method numbers of this
family start at `0x0100`, so a number never names both a `DISPATCH` method and a host method. The rules:

1. **Who.** Only the agent's session with `nv-stx-provider@cp-023` lists `0x0101` in its `host_methods`, and only
   after that session's `HELLO` passed INV-EXT-80: the account, the admitted release digest and the negotiated
   `nv-stx.mgmt-handler.v1`. No other session lists it, including CP-005's or CP-020's `mgmt.sock` session and any
   authentication provider. There it is answered `ERR_UNSUPPORTED` as the `REQUEST` row below says, audited, and
   never forwarded.
2. **Binding** (instead of a `session_secret`). A `metadata.dispatch` `REQUEST` is accepted only while an agent →
   CP-023 `DISPATCH` of the same family is open on that session (sent, with no `DISPATCH_RESULT` yet), and its
   `correlation` must equal that `DISPATCH`'s `correlation`. The agent caps its `deadline_ms` at the open
   `DISPATCH`'s remaining budget. A `REQUEST` with no open `DISPATCH`, or under another `correlation`, is
   `ERR_UNSUPPORTED`, audited and not forwarded. `session_secret` stays `false`. The session is authenticated at
   `HELLO`, and the binding ties every call to a route request the agent itself dispatched. No third party verifies a
   receipt, which is what `session_secret` exists for (SEAM-24 §3.9.3).
3. **Credit.** At most one `metadata.dispatch` is outstanding per open `DISPATCH`, and so per session, since a session
   carries one `DISPATCH` at a time (0.17). A second `REQUEST` before the first one's `RESPONSE` is `SESSION_ERROR`
   (`protocol_violation`) and the session closes; the open `DISPATCH` then fails with effect `unknown` (0.23). The
   method uses no `CREDIT` frames and no `BODY_FOLLOWS`/`DATA`.
4. **Body bound.** The request body is the SEAM-17 §3.2.1 dispatch body for the metadata handler, and it is at most
   `max_body` (default 256 KiB) in both directions. A larger `body_total` is answered `ERR_LIMIT_EXCEEDED` and not
   forwarded. The route's 1 MiB bound applies to the client's `PATCH`, not to this forward. A larger forward waits for
   the `DATA` path and a new row here.
5. **What the agent checks and adds.** It checks rules 1-4 and that the target is the storage role's metadata
   handler, and nothing else. It forwards the body byte for byte with the same `correlation` and `trace`. It adds no
   authority, assertion, principal or capability, and it never rewrites the body. Its only read of the body is field
   1 (`request_id`) of the forwarded `DispatchRequest`: a partial decode with no interpretation, which the agent
   copies to the SCC `ProductDispatch.request_id`. CP-019 checks that this equals the `request_id` it decodes from the
   body and refuses on a mismatch.
   The body is a SEAM-17 `DispatchRequest` written by CP-023, including its `operation` and `principal`. CP-023 owns
   the route's authorization (the owners' ruling), so the principal is CP-023's to state. The body alone would let
   CP-023 name any Metadata-role operation, so the agent marks every forward's **origin**: host method `0x0101`,
   instance `cp-023`, outside the body, in the SCC `ProductDispatch` carrier that SEAM-17 §3.21.1 defines with KMS
   2e (ii-a1) as `ProductDispatch.origin` (field 6, `DispatchOrigin`, a `oneof from`; the SEAM-17 owners' shape,
   FINAL 13 November 2026). The agent sets `provider` (`ProviderOrigin {provider_code: 0x0101, provider: "cp-023",
   release_digest}`) only from the admission of the `nvpv/1` session that sent the `REQUEST`, with that session's
   32-byte admitted release digest. It sets `host` (`HostOrigin`) only on its own dispatches. `DispatchRequest`
   carries no origin. An absent origin or an unset `from` is `protocol_violation`, refused before any handler runs,
   so a relayed dispatch never travels unmarked and is never taken for a router-authorised one. CP-019 accepts from
   a `provider` origin only the operations on its allowlist, keyed by (`provider_code`, `provider`) and never by the
   digest, which goes to the log or audit record. Today the allowlist holds only
   `metadata.namespace_security_profile.update` (the `PATCH /v1/namespaces/{id}/security-profile` metadata write).
   Every other operation is refused before anything is read or written. The mark narrows what the forward may do and grants nothing, so a provider cannot widen its
   authority through the method (the `REQUEST` row below).
6. **Failure.** Every failure of the forward is the `RESPONSE` status (a SEAM-20 code) to CP-023, never a silent
   success: the role is not connected, the supervisor channel fails, the deadline passes, or storage refuses. CP-023
   treats any non-success `RESPONSE` as a failed route and commits nothing. A session that closes while the `REQUEST`
   is outstanding is effect `unknown`, reconciled by `correlation` (SEAM-20).
7. **State on main.** No session lists `0x0101` yet. The agent's CP-023 session serves no host method, so until the
   KMS 2e (ii-a2) code lands, `0x0101` is answered `ERR_UNSUPPORTED`. CT-EXT-101 is the test that code lands with.

| Rule | Tag |
|---|---|
| Stream methods send `DISPATCH_ITEM` frames of ≤ 256 items under the credit window, end with `DISPATCH_RESULT`, and stop on `CANCEL` or `DRAIN` | [PROPOSED] (SEAM-26 §3.15) |
| `REQUEST` is accepted only for the family's declared `host_methods[]`, only on the session that negotiated that family, and with the capabilities bound to that admitted provider session (and to the open ticket where the family says so); a provider cannot widen its authority through it | [PROPOSED] (SEAM-24 OD-BAK-20 option (a); OD-EXT-29) |
| The `session_secret` is generated by the host at `HELLO_ACK`, never logged, persisted or sent again; a reconnect creates a new secret and work opened under the old session is renewed only as the family specifies | [PROPOSED] (SEAM-24 §3.9.3) |
| A provider process holds one session with its hosting service on `providers/<cp>/nvpv.sock` and, if its host is nv-stx-lb or nv-stx-storage and its manifest declares `nv-stx.mgmt-handler.v1`, a second session with the local nv-stx-agent on `provider-mgmt/<cp>/mgmt.sock` (SEAM-12 0x0063), which carries management dispatch (SEAM-17 §3.20). On that second session the provider's `HELLO` lists only `nv-stx.mgmt-handler.v1`; a `HELLO` listing any other family is answered with `SESSION_ERROR` (`protocol_violation`) and the session closes; the hosting data service does not accept `nv-stx.mgmt-handler.v1` on `nvpv.sock`. When the hosting service is the agent itself (CP-023, authentication providers), one session on `nvpv.sock` carries both and no `mgmt.sock` exists | [PROPOSED]; the router dispatching directly to product management handlers across the process boundary is [ARCH] (CPD §1 L45) |
| SEAM-17 §3.2.1 carries `nv-stx.mgmt-handler.v1` to provider processes as `nvpv/1` `DISPATCH`/`DISPATCH_RESULT`, with bodies in `schemas/rpc/mgmt/v1/dispatch.proto`. Handlers statically linked into nv-stx-storage (CP-018, CP-019) and nv-stx-lb (CP-021) receive the same bodies over the SEAM-17 SCC pair `ProductDispatch`/`ProductDispatchResult` (SEAM-17 §3.21.1), never over `nvpv/1`. `nvrpc/1` is not used (SEAM-17 OD-MGT-02) | [PROPOSED] |
| A body larger than `max_body` (up to the family's `body_bound`, for `nv-stx.mgmt-handler.v1` 1 MiB requests and 4 MiB responses) is sent as `BODY_FOLLOWS` plus `DATA` frames of ≤ `max_body` bytes, each consuming one frame of the stream's `CREDIT` window; the last carries `END_STREAM`; a received byte count different from `body_total` at `END_STREAM` is `SESSION_ERROR` (`protocol_violation`); this is the large-body mechanism SEAM-17 OD-MGT-29 (d) relies on | [PROPOSED] |

**Implemented subset (0.17)** [PROPOSED]. The first `nvpv/1` code carries one unary request/response family per
session, which is what a collector such as SEAM-13's `nv-stx.attest.v1` needs. The host side is
`nv-stx-extension-api::provider_channel` (`frame`, `proto`, `host::HostSession`); the provider side is
`nv-stx-provider-sdk::nvpv::serve`, which takes an already connected stream. The control messages are
`schemas/rpc/ext-provider/v1/channel.proto`, with golden fixtures in `schemas/rpc/fixtures/ext-provider/` produced by
the independent encoder `tools/fixture-ref/nvpv_ref.py` (CT-EXT-89). Until a family needs more, the subset is:

- **Live frame types.** Only `HELLO`, `HELLO_ACK`, `DISPATCH`, `DISPATCH_RESULT`, `SESSION_ERROR` and `SHUTDOWN` are
  live. Every other type in the table above is decoded as known and refused as `protocol_violation`. So `BODY_FOLLOWS`
  is refused, a body is at most `max_body` (default 256 KiB), and there is no `CREDIT`, stream method, `REQUEST`,
  `CONFIG_APPLY`, `HEALTH`, `DRAIN` or `CANCEL`. No family declares `session_secret`, so `HELLO_ACK` carries none.
- **Reading.** The reader checks the 24-byte header before it allocates or reads a body byte (INV-EXT-81): magic,
  version, reserved flag bits, a known type and `length` against the session's cap. The cap is 64 KiB for `HELLO`
  (before any limit is negotiated), then `max_body`, and never more than 1 MiB.
- **Admission of a session (INV-EXT-80).** The host checks, in order:
  - the provider's account, when the host expects one (1.0; the XO's ruling (a) of 8 November 2026 on nv-stx3's
    finding). The account is the uid of the `SCM_CREDENTIALS` the kernel delivers with the `HELLO`'s first byte,
    never `SO_PEERCRED`: that is fixed at `listen()`, and a provider's socket unit (OD-EXT-27 (a), SEAM-19 §3.5) has
    systemd call `listen()`, so it names systemd.
    - `HostSession::connect` is `HostSession::dial` (a socket with `SO_PASSCRED` set before `connect`, returned as
      the opaque `Dialled`) followed by `HostSession::handshake_dialled`. With `SO_PASSCRED` set from the start the
      kernel attaches every message's sender credentials, and checks them when the sender attaches its own; the
      provider SDK attaches its pid, euid and egid to the `HELLO`.
    - Credentials are read only on a `Dialled` stream, and only once a data byte is queued (INV-EXT-85: a received
      credentials message naming pid 0 cannot be decoded). The host first peeks one byte with no ancillary buffer:
      at end of file the kernel still hands a `SO_PASSCRED` receiver a credentials message naming pid 0 (measured on
      Linux 7.0), so end of file is refused before the credential read. `handshake` on a caller's own stream refuses
      an account check before reading anything, because a stream given `SO_PASSCRED` after the provider wrote
      delivers that byte's credentials as pid 0 and the overflow ids.
    - The peek and the `HELLO` frame read share the one `HELLO` deadline.
    - Exactly one credentials message, no other ancillary data (descriptors included), nothing truncated, a
      non-zero pid and the expected uid pass, and the pid is reported as `peer_pid()`. A failure of these
      credential checks sends `SESSION_ERROR permission_denied`; a stream refused before its credentials are read
      (no `SO_PASSCRED`, end of file, timeout) is closed with nothing sent.
    - [PROPOSED] What it proves (Linux `scm_check_creds`, read from source): a sender may name a uid other than its
      real, effective or saved uid only with `CAP_SETUID` in its user namespace, and a pid other than its own only
      with `CAP_SYS_ADMIN` in the user namespace owning its pid namespace. So the uid proves the account for a
      provider without `CAP_SETUID`. `peer_pid()` names the serving process only if the provider can also not
      create a user namespace (which gives it `CAP_SYS_ADMIN` over a new pid namespace), so it is diagnostic, never
      an authorization input. Owed to SEAM-19 §3.5 (a request to its owner, not recorded there yet): provider units
      grant neither capability and restrict user namespaces;
  - the `HELLO` release digest, which must equal the admitted release's digest;
  - the ABI range, which must include 1;
  - required feature bits (none is known, so any set bit fails) and critical extensions (any fails);
  - the family list: at most 64 families, and at least one family the host expects, matched by ID and major.

  Any failure closes with `EXT_PROVIDER_UNAVAILABLE` and no `DISPATCH`; a `HELLO` that was read and refused is
  answered with `SESSION_ERROR` first. Success sends
  `HELLO_ACK` with the accepted indices, `max_body` and ABI 1.
- **Fail closed (INV-EXT-39, INV-EXT-80).** An absent socket (`ENOENT`) is `EXT_PROVIDER_MISSING`. A refused
  connection, a `HELLO` timeout (default 5 s), a refused `HELLO` or a broken session is `EXT_PROVIDER_UNAVAILABLE`. The
  host never substitutes another provider, a default or an in-process path.
  - An all-zero expected release digest means no admitted release. `HostSession::connect` and `handshake` refuse it
    as `EXT_PROVIDER_MISSING` before any connection or byte (INV-EXT-42: a session belongs to an admitted release; a
    zero digest would admit a provider that sends zeros). A host with no admitted release reports the provider
    missing, never dials it. [PROPOSED] (1.0; #1360)
- **Dispatch.** The host has one request in flight per session, on odd stream IDs, and waits at most `deadline_ms`.
  - Every host wait (the `HELLO`, a `DISPATCH_RESULT`, the close after `SHUTDOWN`) is one deadline for the whole frame,
    not a timeout per read, so a provider sending a byte at a time cannot stretch it.
  - At expiry the result is `ERR_DEADLINE_EXCEEDED`, and the host closes the session, because a late answer could not
    be told apart from the next one. A failed or timed-out session is never reused; the next call connects again and
    sends a new `HELLO`.
  - A failure after the `DISPATCH` was written (expiry, a closed or broken session, a `SESSION_ERROR`, a malformed
    result) may follow work the provider has done. Such a failure (`Interrupted`, `DeadlineExceeded`) carries the
    `DispatchIds` the `DISPATCH` was sent with, and `ChannelError::to_error()` always raises it with effect `unknown`
    and their reconcile identity, never `none` (SEAM-20 INV-ERR-13; the SEAM-20 owner's ruling of 5 November 2026).
    The code stays `EXT_PROVIDER_UNAVAILABLE` (retry `no`; its registry entry allows effect `unknown`) or
    `ERR_DEADLINE_EXCEEDED` (retry `reconcile`). Every refusal before sending has effect `none`, carries no ids and is
    retried per its code's class.
  - A provider's `DISPATCH_RESULT` status is read only through the registry (`DispatchReply::status_code`). A status
    that names no registered code fails closed as `EXT_PROVIDER_UNAVAILABLE`.
  - Provider text (a `SESSION_ERROR` status or detail) enters a host message only bounded (64 and 256 characters)
    and with control and bidirectional-format characters replaced.
  - A family the provider did not accept is `ERR_UNSUPPORTED`, and a body over `max_body` is `ERR_LIMIT_EXCEEDED`.
    Both are refused at the host and never sent, and the session stays usable.
  - A provider whose answer exceeds `max_body` reports `ERR_LIMIT_EXCEEDED` as its status.
  - Identity (0.22; derived since 0.23). The caller passes a `DispatchIds` with every `dispatch`, and the host sends
    its `correlation` and `trace` in the `Dispatch` header. `trace` is SEAM-18's `TraceContext` v1, and all zeros (no
    trace context) is allowed.
    - The only constructor is `DispatchIds::new(reconcile, trace)`. The `correlation` is derived from the call's
      SEAM-20 `ReconcileRef`, so an effect-`unknown` error after the send is reconciled against the provider's own
      record of the very ID the dispatch carried. The variant table, fail closed (a later change may widen it, never
      narrow it):

      | `ReconcileRef` variant | `correlation` |
      |---|---|
      | `Operation { operation_id }` | `operation_id`, 16 bytes big-endian |
      | `Commit { commit_id }` | `commit_id`, 16 bytes big-endian |
      | `Upload { upload_id, part }` | `upload_id`, 16 bytes big-endian; `part` stays in the `ReconcileRef` only |
      | `Idempotency`, `ChannelOperation` | refused: an 8-byte fingerprint is no 16-byte identity |
      | `Job`, `KeyLease`, `Checkpoint`, `VendorTask` | refused: no rule yet for the `attempt` or `owner` that would be lost |

    - A refused variant, and an all-zero ID of an accepted one, is a caller bug: `ChannelError::InvalidRequest`
      (`ERR_INTERNAL`, retry `no`, effect `none`, no reconcile identity), raised before any `DispatchIds` exists, so
      nothing is sent. The two cases carry different details ("reconcile variant `<name>` has no …" against "reconcile
      ID is all zeros"), so a relay bug reads as that bug.
    - `correlation` is a reconcile key, not unique per dispatch: the parts of one upload share it. A provider never
      uses it as a deduplication key.
    - The error carries the ids it was sent with: `ChannelError::Interrupted { detail, ids }` and
      `DeadlineExceeded { ids }` hold the `DispatchIds` of the `DISPATCH` that failed (`sent_ids()`), and
      `to_error()` takes no argument, so the error and the dispatch always name the same operation. A pre-send
      refusal (`Missing`, `Unavailable`, `UnknownFamily`, `TooLarge`, `InvalidRequest`) carries none.
    - Not representable yet: a SEAM-26 `nv-stx.platform.*.v1` dispatch whose `correlation` is an
      `EnforcementProposalId` (SEAM-26 §3.15) has no `ReconcileRef` variant, so it needs a later change, either a
      SEAM-20 variant or a widening of this table.
  - The SDK does not interpret method numbers. A provider reports what its handler returns, and for an unknown method
    that is `ERR_UNSUPPORTED` until `EXT_UNSUPPORTED` is registered (§6.1: registered when code first raises it).
- **Peer credentials and pid namespaces (0.23, INV-EXT-85).** `SO_PEERCRED` reports pid 0 for a peer that is not
  visible in the receiver's pid namespace (Linux documentation; not reproduced here), and rustix 1.1.5 reads the
  answer into `UCred { pid: Pid(NonZeroI32), .. }` with no zero check (`socket_peercred`; `SCM_CREDENTIALS` builds
  the same type). A zero there would be undefined behaviour, so this is a hypothesis from source and documentation.
  The rule:
  - A process that may run in a non-initial pid namespace calls neither credential getter unless it has established
    that it is in the initial one: the nsfs inode of `/proc/self/ns/pid` (the namespace's own identity, whatever
    procfs instance is mounted) equals `PID_NS_INIT_INO` (`0xEFFFFFFC`). `NSpid` is no test: under systemd
    `PrivatePIDs=yes` the unit's own procfs shows one field.
  - Today that process is a provider: its unit may gain `PrivatePIDs`. `nv-stx-provider-sdk::nvpv::serve` reads the
    inode before `socket_peercred` whenever `host_uid` is set. Any other inode, or an inode it cannot read, is
    `ServeError::PidNamespace`, fail closed: nothing is sent, and the host sees end of file
    (`EXT_PROVIDER_UNAVAILABLE`). `host_uid: None` keeps the path without the credential read.
  - Limit: the check compares the inode only, not the nsfs `st_dev`. A bind mount over `/proc/self/ns/pid` is out of
    scope, since it needs privilege in the provider's mount namespace.
  - The other sites receive in the initial namespace, where a peer in a child namespace is still visible with a
    non-zero pid: the agent's `HostSession` account check (`nv-stx-extension-api` `provider_channel/host.rs`; since
    1.0 a received `SCM_CREDENTIALS` on a `Dialled` stream only),
    `nv-stx-transport` `local_ipc/seqpacket.rs` (lb and storage, through `peer_cred()`), its `examples/ipc-probe.rs`
    (test tooling), CP-020's `examples/rack_publisher_proto.rs` (two sites), the broker's `SCM_CREDENTIALS` receive
    in `nv-stx-extension` `sandbox/peer.rs` `recv_with_creds`, and nv-stx3's `nv-stx-net` `bind/unix.rs` (S4c-2a, not
    yet on main). Sandboxed workers (`CLONE_NEWPID`, §3.12.1) call neither getter.
- **Shutdown.** `SHUTDOWN {grace_ms}`: the provider finishes the current dispatch and closes, and the host waits for
  end of file up to the grace period.
- **Socket activation (OD-EXT-36 closed (a), 1.0).** A provider process adopts its socket unit's listener with
  `nv-stx-provider-sdk::activation::listener(name)` and serves each accepted stream with `serve`. The SDK stays
  `forbid(unsafe_code)`: the vetted crate `listenfd` (1.0.2, `[first-party.confined]` to the SDK, SEAM-01
  `dependency-policy.toml`) owns the one `from_raw_fd`. Every check runs in safe code, and a failure adopts nothing:
  - before adoption: `LISTEN_PID` equals the process's own pid (variables inherited by a child are not its
    descriptors), `LISTEN_FDS` is exactly `1`, and `LISTEN_FDNAMES` is exactly the requested name (the unit's
    `FileDescriptorName=`, `nvpv` for the provider socket; no list, no empty name);
  - after adoption: the descriptor is a listening `AF_UNIX` `SOCK_STREAM` socket (`SO_TYPE`, `getsockname`,
    `SO_ACCEPTCONN`), and it is then made close-on-exec.

  Every refusal is `EXT_PROVIDER_UNAVAILABLE` for the host: the provider serves nothing (INV-EXT-39). `listenfd`
  removes `LISTEN_PID` and `LISTEN_FDS` from the environment when it reads them, so `listener` is called once, first
  in `main`, before any other thread starts; a second call finds no activation. Tests: CT-EXT-99. [PROPOSED] (1.0; XO
  ruling (i) of 8 November 2026; #1364)
- **Two named descriptors (#1591, WP-D3-21 slice 3; OD-EXT-36 stays (a), per name).** A data-service-hosted provider
  that declares `nv-stx.mgmt-handler.v1` is passed two sockets (OD-EXT-27). It adopts both at once with
  `activation::listeners(&["nvpv", "mgmt"])`, under the same rules, rule 2 read as: `LISTEN_FDS` equals the number of
  requested names and `LISTEN_FDNAMES` holds each requested name exactly once, in any order (systemd orders the
  descriptors by socket unit). CP-020 adopts exactly these two names first in `main`; a failure adopts nothing and the
  process exits `EX_UNAVAILABLE`, never restarted.
- **The agent's management session is exclusive (#1591).** On `provider-mgmt/<cp>/mgmt.sock`, nv-stx-agent runs
  `HostSession::handshake_exclusive` (`handshake_exclusive_dialled` with the account check): a `HELLO` that lists a
  family other than `nv-stx.mgmt-handler.v1`, lists no family, or lacks it is answered with `SESSION_ERROR`
  (`protocol_violation`) and the session closes before any `HELLO_ACK`; the session is never narrowed to the
  expected family. Every other check is the ordinary handshake's (INV-EXT-80).

  The CP-023 provider's `main` (#1387) runs in a fixed order:
  1. It adopts the `nvpv` listener first. A refusal exits 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr.
  2. It reads its environment (`ProviderConfig::from_env`). A bad value exits 78, naming the variable and never the
     value.
  3. It serves `nvpv/1` on the listener.

  Exit 69 here means that activation was refused (`EXT_PROVIDER_UNAVAILABLE`), not SEAM-19 §3.5's "platform
  unsupported". The provider takes only that status's never-restarted class from SEAM-19 INV-DEP-30
  (`nv_stx_runtime::exit::UNAVAILABLE`, in `NEVER_RESTARTED`).

A provider process reaches other services only with its own admitted service identity through their
existing APIs (for example the CP-019 broker endpoint of SEAM-03); it never receives TiKV credentials,
root keys or the management host's credentials [ARCH] (MVP §6 L387; CPD §1 L53).

#### 3.19.6 Attestation providers (0.18)

[PROPOSED] (0.18; operator directive of 3 November 2026, "Make sure any TPM integration is via a plugin", and the XO
rulings of the same day that apply it to all hardware-specific attestation). Every hardware device-attestation
format is implemented by an attestation provider, never by core (INV-EXT-82). That covers TPM 2.0 and AWS NitroTPM
(`Tpm20QuoteV1`), BlueField SPDM through the BMC (`Bf3SpdmRedfishV1`) and any later BF4 or vendor format. Core keeps:
- the vendor-neutral contracts of SEAM-13 §3.8: `EvidenceSource`, and `AttestationProvider` with its `EvidenceParser`
  and `ChainVerifier` halves;
- `Challenge` and `EvidenceBundle`, and the challenge and decision wire forms;
- SEAM-13's static table, which maps each evidence-format code to its owning provider and its deployment profile.

SEAM-13 owns the formats, their codes and what verification proves. This subsection owns how the providers are
packaged, hosted and reached.

1. **Two families** (§3.19.2).
   - `nv-stx.attest.v1` is the collector (`EvidenceSource`). It runs as the provider process
     `nv-stx-provider@attest-<vendor>`, hosted by nv-stx-agent over `nvpv/1` on its `nvpv.sock` (§3.19.5), like
     CP-023 and the authentication providers (the agent hosts no provider in-process, INV-EXT-02). When the agent
     answers a challenge it dispatches `Collect` and wraps the returned bytes in the `EvidenceBundle`. It never
     parses them.
   - `nv-stx.attest-verify.v1` is the verifier half (`EvidenceParser` and `ChainVerifier` for one format). It is
     statically linked into nv-stx-verifier behind the provider's feature, and is called only inside
     `verifier-worker` (SEAM-13 INV-ID-32). No other binary links it.
2. **Packages.** There is one package per vendor under `providers/`: `providers/attest-tpm` (`nv-stx-attest-tpm`)
   and `providers/attest-bf3` (`nv-stx-attest-bf3`).
   - They have no CP number (OD-EXT-37 default (a); precedent `providers/fabric-transport`).
   - The verifier half is a library feature of the package. The collector is the package's own binary, built and
     packaged only as the collector artifact. The verifier never links collector code, and the collector never links
     the verifier half.
   - SEAM-01 fixes the layer class and the allowed edges: only nv-stx-verifier may depend on a verifier half, and no
     core crate names a vendor format (CT-EXT-92).
3. **`Collect`** (method 1, unary).
   - Request and answer are deterministic CBOR (SEAM-02 §3.16b), defined by SEAM-13 in
     `schemas/rpc/id/attest-collect.v1.cddl`, which is created with the attestation move.
   - The request is `{format_code, selector ≤ 256 bytes, nonce 32 bytes}`, copied by the agent from the verifier's
     challenge.
   - The answer is the `vendor_evidence` container and the vendor certificate chain, within SEAM-13's
     `EvidenceBundle` bounds and the session's `max_body`.
   - The handler status is a SEAM-20 registered code name, or empty for success (§3.19.5). The provider answers only
     with:
     - `ERR_MALFORMED_MESSAGE`: the request does not decode;
     - `ERR_LIMIT_EXCEEDED`: a selector over 256 bytes, or an answer that would exceed `max_body`;
     - `ID_UNSUPPORTED_EVIDENCE_FORMAT`: a format code this provider does not collect;
     - `ERR_DEPENDENCY_UNAVAILABLE`: the device is absent or failing;
     - `ERR_DEADLINE_EXCEEDED`: the dispatch deadline expired at the provider. This is a completed read-only answer,
       effect `none`. The host's own expiry is different: `ChannelError::DeadlineExceeded`, effect `unknown`
       (§3.19.5).
   - An unknown method is answered `ERR_UNSUPPORTED`, as §3.19.5's implemented subset requires until
     `EXT_UNSUPPORTED` is registered. Methods 2 and up are reserved for node-key custody. OD-EXT-38 is
     closed (a): the TPM provider will implement `MkPublic` (2) and `MkSign` (3), never core. They answer the same
     until a change defines their bodies.
   - The collector makes no retries beyond the challenge's attempt budget (SEAM-13 §3.8 `EvidenceSource`).
   - On the agent, a provider status is read with `DispatchReply::status_code()`, and an unregistered status fails
     closed as `EXT_PROVIDER_UNAVAILABLE` (§3.19.5). A failure after the request was sent raises through
     `ChannelError::to_error()`, with effect `unknown` and the request's own `DispatchIds`, which the error carries. For `Collect` that is harmless: collection changes no nv-stx
     state and consumes no challenge, so the agent asks again within the challenge's budget or reports the failure.
4. **The collector is an untrusted requester** (INV-EXT-84), as SEAM-13 §3.8 rates `EvidenceSource`.
   - Its answer is opaque evidence. Only the verifier worker parses it, and verifies it against the challenge nonce,
     the pinned roots and the reference set.
   - It holds no admission, signing or decision authority.
   - It holds no service identity, because it reaches no service: only its host connects to it. This is narrower
     than §3.19.5's provider rule.
   - It holds no TiKV/PD credential, and no key except device-resident keys it uses through the device.
   - So a faulty or hostile collector can only make admission fail.
   - On a generic host, the collector's unit is the only nv-stx unit given the TPM resource-manager device. The agent
     gets none (a SEAM-19 process-model item, recorded for the collector's change).
5. **No provider means fail closed** (INV-EXT-83).
   - **Agent.**
     - A challenge whose format has no admitted collector answers `EXT_PROVIDER_MISSING`. A failing or unhealthy
       collector answers `EXT_PROVIDER_UNAVAILABLE` (INV-EXT-39).
     - The agent never substitutes another format and never collects in-process.
     - It never answers with `DevelopmentNone` outside the development trust domain (SEAM-13 INV-ID-45).
   - **Verifier.** A format with no linked provider is not admitted: the verifier issues no challenge for it and
     refuses its evidence with `ID_UNSUPPORTED_EVIDENCE_FORMAT`.
   - **Registration.**
     - At verifier start, each linked provider registers its format codes.
     - The verifier stops before serving if a code is absent from SEAM-13's table, is registered under a deployment
       profile other than the table's, or is already held by another linked provider.
     - Providers parse. They never widen which profile admits a format (SEAM-13 INV-ID-52).
   - **Zero-provider build.** A verifier with no attestation provider linked builds, starts and refuses every hardware
     format. Only `DevelopmentNone` remains, in the development trust domain.
   - **Error codes.** `EXT_PROVIDER_MISSING` and `EXT_PROVIDER_UNAVAILABLE` are registered in
     `schemas/errors/ext.v1.toml` by 0.17 (`nvpv/1`). This text adds no code.
6. **Profiles** (§3.32).
   - `bluefield`: `nv-stx-attest-bf3`. Its verifier half exists now. Its collector comes after SEAM-13's BMC probe
     gate (CT-ID-04).
   - `generic-host`: `nv-stx-attest-tpm`, both halves.
     - Its collector speaks a minimal TPM 2.0 command set in pure Rust, with `aws-lc-rs` for cryptography and no TSS
       library (XO ruling of 3 November 2026: `tss-esapi` links OpenSSL).
     - Every TPM and NitroTPM fact is qualify in M0 (SEAM-13 §3.27.1).
   - A provider of one profile is absent from every artifact of the other profile (the SEAM-19 INV-DEP-58 pattern;
     enforced by SEAM-01).

### 3.20 Provider trait families owned by this seam

#### 3.20.1 Transform, codec and crypto providers

[ARCH] Encryption, compression and deduplication are optional capabilities selected through installed and
configured providers; none is a mandatory kernel transformation; an empty pipeline is valid and needs no
dummy plugin; CP-014 supplies ordinary framing (MVP §1 L24; §4 L323; §20 L1495). Fixed order: logical bytes →
framing/chunking → dedup → compression → encryption → replication/EC (MVP §10 L624-L628). A configured
provider that fails or is removed fails affected operations explicitly; there is never a fallback to raw
bytes or another algorithm (MVP §10 L619; MKT §1 L48).

```rust
// crates/nv-stx-extension-api/src/providers/transform.rs   [PROPOSED shapes; names ARCH]
pub trait TransformProvider: Send + Sync + 'static {            // CP-009 (dedup/chunking)
    fn describe(&self) -> TransformCapabilities;
    /// Bounded chunk boundaries and keyed fingerprints for one window batch.
    fn chunk(&self, ctx: &TransformContext, input: &[TypedBufRef<'_, Raw>], out: &mut ChunkPlan) -> Result<(), ExtError>;
    /// Proposes same-domain reuse candidates; the kernel checks domain, pinned representation and protection.
    fn propose_reuse(&self, ctx: &TransformContext, fp: &[Fingerprint]) -> Result<Vec<ReuseCandidate>, ExtError>;
}
pub trait CodecProvider: Send + Sync + 'static {                // CP-010
    fn describe(&self) -> CodecCapabilities;                    // algorithm codes, directions, accelerators
    fn encode(&self, ctx: &TransformContext, b: Batch<Raw>) -> Result<Batch<Compressed>, ExtError>;
    fn decode(&self, ctx: &TransformContext, b: Batch<Compressed>) -> Result<Batch<Raw>, ExtError>;
}
pub trait CryptoProvider: Send + Sync + 'static {               // CP-011
    fn describe(&self) -> CryptoCapabilities;
    fn seal(&self, ctx: &TransformContext, key: &LeasedKey, b: Batch<Plain>) -> Result<Batch<Encrypted>, ExtError>;
    fn open(&self, ctx: &TransformContext, key: &LeasedKey, b: Batch<Encrypted>) -> Result<Batch<Plain>, ExtError>;
}
pub struct TransformContext {
    pub scope: NamespaceScope, pub security_domain: SecurityDomainId,
    pub pipeline_generation: PipelineGeneration, pub record: RecordContext, // representation tags (PF)
    pub deadline: Deadline,
}
```

| Rule | Tag |
|---|---|
| Buffer class changes only through these calls, which consume the input typed buffer (SEAM-09 classes) | [ARCH] typed raw/compressed/encrypted buffers (MVP §4 L337) |
| Reuse only within one namespace, the same encryption profile/domain (including `none`) and a compatible retention domain; the candidate's representation must match the destination's pinned pipeline | [ARCH] (MVP §10 L633) |
| Fingerprints use a private per-namespace secret plus length and algorithm version; candidates are verified before reuse | [ARCH] (MVP §10 L633) |
| `none` performs no provider invocation and no KMS call | [ARCH] (MVP §10 L659; COV §4 L110-L111) |
| Qualified native implementations may borrow approved buffers | [ARCH] (MVP §20 L1495) |
| Same-profile rewrapping belongs to the key provider; the framework does no cross-provider rewrapping or algorithm migration | [ARCH] (MVP §10 L742) |

#### 3.20.2 Hook dispatch and reserved future families

```rust
// crates/nv-stx-extension-api/src/dispatch.rs   [PROPOSED]
pub trait HookDispatcher: Send + Sync {
    fn plan(&self, ctx: &RequestContext, op: PlanOperation) -> Result<PlanRef, ExtError>; // 0.14: §3.10.1, INV-EXT-77
    async fn metadata_gate(&self, plan: &PipelinePlan, hook: HookId, input: GateInput<'_>)
        -> Result<GateDecision, ExtError>;               // aggregate over steps; first required Deny wins
    fn open_stream(&self, plan: &PipelinePlan, hook: HookId, s: StreamIdentity)
        -> Result<Option<Box<dyn InspectionSession>>, ExtError>;   // None when no subscriber
    async fn validate_candidate(&self, plan: &PipelinePlan, c: CandidateView<'_>)
        -> Result<ValidationOutcome, ExtError>;          // object.validate receipts
    async fn pre_publish(&self, plan: &PipelinePlan, c: CandidateView<'_>, r: &[ReceiptRef])
        -> Result<PrePublishOutcome, ExtError>;
    fn verify_admission(&self, plan: &PipelinePlan, h: &HookCorrelation) -> Result<(), ExtError>;
}

// crates/nv-stx-extension-api/src/future.rs   reserved; every method returns EXT_UNSUPPORTED until its stage
pub trait ServiceOperationProvider { fn describe(&self) -> ServiceOperationManifest; /* FP-01 */ }
pub trait DerivedIndexProvider     { fn describe(&self) -> IndexCapabilities; /* FP-02 */ }
pub trait RetrievalPipeline        { fn describe(&self) -> RetrievalCapabilities; /* FP-02 */ }
pub trait ContextCacheProvider     { fn describe(&self) -> CacheCompatibility; /* FP-03 */ }
pub trait DatasetPreparationProvider { fn describe(&self) -> DatasetCapabilities; /* FP-04 */ }
```

[PROPOSED] Staging (0.15): the code has `plan()` only, which the WP-D0-13 write engine calls at W1 on every request
and holds as `Arc<dyn HookDispatcher>`. The other five methods arrive with their types and the receipts (WP-D1-07).
The block above gives their logical signatures. When they land, the `async` ones return boxed futures rather than
using `async fn`, so the trait stays dyn-compatible.

[ARCH] FP-01..FP-04 are reserved during M0/M1, extend existing broker/catalog/job/resource/transfer
interfaces, add no mandatory kernel services or CP identifiers, and their reserved methods report unsupported
until their stage (MVP §20 L1546, L1552; FPC §1 L17; CPD §7 L294). Tenant installation never registers routes
or listeners (MKT §9 L464; ADMIN §9.6 L350). Their routes are SEAM-17's.

### 3.21 Sandboxed worker executor

[ARCH] Ordinary tenant plugins run in confined native worker processes separated from the management host
and trusted data services, with scoped broker access, restricted filesystem/network/device access, syscall
and OS policy, CPU/memory/process/output limits and bounded cancellation; Rust safety and signatures do not
replace these controls (MVP §4 L312; MKT §5 L186-L188; CPD intro L31). Workers are allocated lazily from
shared capacity with no idle process per tenant or namespace (MKT §3 L117; CPD §1 L63).

| Control | Mechanism [PROPOSED; qualify on BF3 kernel 6.8.0-1030-bluefield (D26) in M0] | Default [PROPOSED] |
|---|---|---|
| Identity | Unique ephemeral uid/gid per worker instance from a reserved range via a user namespace map; never root; no supplementary groups | one uid per `WorkerInstanceId` |
| Namespaces | user, mount, pid, ipc, uts, cgroup, network (loopback only) | all |
| Filesystem | Private mount namespace: a read-only bind of the verified package tree; read-only binds of the release's runtime-library set: the dynamic loader and the glibc and `libgcc_s` libraries that an `aarch64-unknown-linux-gnu` Rust binary needs, plus any native dependency the release declares and the system has qualified (INV-EXT-10). A library outside that set is refused at verification as an undeclared native dependency (V8); a private tmpfs scratch; `/proc` restricted. Landlock (ABI v1 on 5.15) is a second layer: read and execute beneath the package tree and the runtime-library set, read and write beneath scratch, nothing else | scratch 64 MiB |
| Privileges | `PR_SET_NO_NEW_PRIVS`; all capabilities dropped; no setuid binaries visible | - |
| Syscalls | seccomp-bpf allowlist generated with `nv-stx-plugin-sdk-rt`; violation kills the process. The policy also denies regaining capabilities in a nested user namespace: it kills `unshare`, `setns` and any `clone` whose flags carry a `CLONE_NEW*` bit, plus the mount API (`mount`, `umount2`, `pivot_root`, `open_tree`, `move_mount`, `fsopen`, `fsmount`, `fsconfig`). It answers `clone3` with `ENOSYS`, because seccomp cannot inspect flags behind a pointer, so threads are created through `clone` | `SECCOMP_RET_KILL_PROCESS` |
| Memory | cgroup v2 `memory.max`, `memory.swap.max = 0` | 256 MiB, max 2 GiB |
| CPU | cgroup v2 `cpu.max`; `cpu.weight` from SEAM-21 fairness | 1 CPU |
| Processes/threads | `pids.max` | 32 |
| File descriptors | `RLIMIT_NOFILE` | 64 |
| Pinned memory | `RLIMIT_MEMLOCK = 0` except qualified native profiles | 0 |
| Core dumps | disabled in production; development sessions only, recorded | off |
| Network | no interfaces besides loopback; egress only through `egress_request` | default deny [ARCH] (MKT §5 L186) |
| Device access | none; native operations go through the broker | [ARCH] (MKT §14 L675) |
| Wall time | hook deadline; job lease | §3.9 |
| Output | `max_output_ratio`, `max_fanout` | 8, 16 |
| Cancellation | `CANCEL` frame, cooperative deadline, then `SIGKILL` of the whole cgroup | 2 s grace |
| Warm pool | per card per release digest; idle instance reused only for the same `(binding, binding_generation)` | per SEAM-21 §3.18 `WorkerPoolSpec`: ≤ `max_warm_per_release` (default 2) warm per release digest and ≤ `warm_workers` pool-wide (2 in the SEAM-19 §3.8 dev preset, whose pool has `max_workers` 8), idle TTL `warm_idle_ttl_s` 60 s |

| Rule | Tag |
|---|---|
| Before a worker's tenant/namespace authority changes, the old worker is terminated and a fresh process started; outstanding grants and DMA are fenced before buffers are reclaimed | [ARCH] (MVP §4 L312; PDE §5 L109) |
| [PROPOSED] A worker instance is bound to exactly one `(binding, binding_generation)` for its lifetime; a new generation means a new process | [PROPOSED] stricter than ARCH |
| Process death is not DMA completion; the broker drains/fences device operations and keeps buffers/pins until safe | [ARCH] (MKT §5 L188; MKT §12 L612) |
| Live mutable worker state is never reused across bindings; unloading fences outstanding work, terminates the worker and clears buffers | [ARCH] (MKT §16 L714) |
| The host never relies on an untrusted plugin to clear its own state | [ARCH] (DIST §1 L19) |
| Tenant libraries are never loaded into nv-stx-lb, nv-stx-storage, nv-stx-kms or nv-stx-agent | [ARCH] (MKT §5 L173; DIST §1 L19; MKT §17 L773) |
| Supervision keeps management responsive under worker CPU loops and exhaustion | [ARCH] (CPD §6 L257; MKT §17 L773) |
| Isolation tests cover native memory inspection, inherited file descriptors and worker reuse | [ARCH] (DIST §1 L19) |
| A rebuilt worker or provider is deployed by drain/restart or a qualified reload, never arbitrary native hot-swap | [ARCH] (MKT §11 L543) |
| Deliberate debugger relaxations are session-scoped, recorded and excluded from production isolation claims | [ARCH] (PDE §5 L109) |
| Containers are optional packaging for the same binary; the core needs no container or Kubernetes runtime | [ARCH] (MKT §5 L169; DIST §2 L39) |

Spawn sequence [PROPOSED]:
1. The broker selects or creates a cgroup leaf under the data service's delegated subtree, and sets `SO_PASSCRED`
   on its end of the worker socketpair.
2. `sandbox::spawn` (the only `unsafe` module) performs `clone3` with the namespace flags and `CLONE_PIDFD`. The
   pidfd is the broker's only handle on the worker: signals, waits and `/proc` access go through it, so a recycled
   pid is never targeted.
3. The child, after the broker writes its uid/gid maps:
   - mounts the package tree and the runtime-library set read-only, and scratch;
   - applies Landlock and seccomp;
   - closes every fd but 0-2 (to `/dev/null`) and 3 (the socketpair);
   - calls `execveat` on the verified executable fd.
4. The worker must send `HELLO` within 2 s. The broker checks it as §3.12.1 "Peer check" says.

Delegation of the cgroup subtree and the uid range is a SEAM-19 deployment setting (OD-EXT-05).

Local development launch [PROPOSED] (WP-D1-07 slice 1). Deliberate debugger relaxations are session-scoped,
recorded and excluded from production isolation claims [ARCH] (PDE §5 L109); this is one, for the author's own
machine:
- `SpawnPlan::local_dev` is labelled exactly "local development, never isolation evidence"
  (`sandbox::plan::LOCAL_DEV_LABEL`). It is the plan of the validated production policy with only the controls the
  spawner implements (seccomp with the production program, Landlock, rlimits, no-new-privs, fd hygiene, parent
  death) and no namespace flag: no namespace, private mount, uid map or cgroup.
- `sandbox::local_dev::launch(exe, scratch)` grants read and execute beneath the executable's directory and the
  directories of the shared objects mapped into the launching process, read and write beneath `scratch`, runs
  `exe` through the descriptor whose bytes it hashed (pinned and launched digest both that SHA-256, a fresh random
  spawn nonce) and completes `HELLO` under the §3.12.1 peer check; a failed `HELLO` kills the worker.
- Its one caller is `nv-stx-plugin dev --invoke <hook>` (SEAM-01 §3.6), which builds the project for the host and
  calls one metadata gate. Nothing is installed, bound, admitted or sent to a card, and no result of it is host,
  integration, isolation or card evidence (INV-EXT-68).
- Both are compiled only under the `nv-stx-extension` feature `local-launch`, which only nv-stx-plugin enables;
  check-layers refuses it on every other package, so no service can build a local-development plan (INV-EXT-01).
  [PROPOSED] (#1889, S2.7, lane nv-stx6; on main at 98bbc8c0b) As built, check-layers also lets two services forward
  it from a bed feature only, each through its own feature `dev-worker`: nv-stx-storage from `bed-config-source`
  and nv-stx-lb from `bed-file-identity` (`tools/xtask/src/layers.rs` `LOCAL_LAUNCH_BED_HOLDERS`). Neither forwards it
  from `default` or `generic`.

[PROPOSED] (#1889, S2.7 slices A+B, lane nv-stx6; OD-EXT-04 (a)) **`put.admit` at nv-stx-lb as built**
(`services/nv-stx-lb/src/pipeline/put_admit.rs`, called from `pipeline/relay.rs`). The lb runs a PutObject's
`put.admit` on its `Content-Type` and `x-amz-meta-*` only, never the body (INV-EXT-32), before the PUT's Dispatch,
its `100 Continue` and its first body byte, so a refused PUT costs no storage work [ARCH] (MVP §9 L592). With no gate
(the zero-plugin host) no hook runs (INV-EXT-38). A veto, or an outcome the lb cannot apply (`Restrict`,
`RequireProfile`), is `EXT_HOOK_DENIED` (403); a missing or failed gate provider keeps its own registered `EXT_*`
code; a gate task that did not complete is `ERR_INTERNAL`; none is ever a pass (INV-EXT-18, INV-EXT-39). Storage
still enforces its own gate (INV-EXT-22). On main the lb's gate exists only on a bed built with `dev-worker` and a
`[dev_worker]` table, where the lb's worker supervisor starts the plugin worker itself under the local-development
launch above (never isolation evidence); the product worker route is SEAM-19's `nvstx-lbworker@` units.

### 3.22 Configuration descriptors (PCFG): carriage, admission and callbacks

PLUGIN-CONFIGURATION-API is normative for every plugin class; a configless plugin ships an empty object
schema with `additionalProperties: false` [ARCH] (PCFG §1 L11; ADMIN §5.1 L184). The descriptor is part of
the immutable package artifact, pinned with the package digest, loaded by the host broker from verified local
artifacts without a running plugin or remote marketplace [ARCH] (PCFG §1 L13). Routes (`/config-schema`,
`/config`, `/config-options/{field_id}/queries`, `/validate`, `/config-preview`) are SEAM-17's.

#### 3.22.1 Ownership (resolves OD-EXT-15)

SEAM-17 §3.16 owns the descriptor profile (`schemas/config/pcfg/`), the `ReleaseDescriptor`/`FieldDescriptor`
types, the exact-numeric rules, the validation/apply engine (`nv-stx-mgmt-api::pcfg`), the limits of §3.16.8,
the callback message shapes and the callback budgets of §3.16.7 (CPU 200 ms, wall 2 s, 64 MiB, 256 KiB output,
page_size ≤ 200, 4 concurrent per card). This seam: (a) relies on the core `config` reference of `manifest.json`
(SEAM-19 §3.14) to carry the descriptor and pins it with the release digest; (b) runs SEAM-17's descriptor lint as
the `PackageVerifier` extension check V9 inside SEAM-19 step 8;
(c) executes `config.validate`/`config.options` callbacks in the sandboxed preview worker (§3.21) under those
budgets. [PROPOSED] (SEAM-17 §3.16.1; OD-MGT-06)

The [ARCH] descriptor rules (pinned JSON Schema 2020-12 dialect plus the nv-stx profile, PCFG §2 L21; no silent
coercion, PCFG §2 L27-L28; `x-nv-stx-step` and exact decimal arithmetic, PCFG §2 L46-L50; wire values and
brokered resolvers, PCFG §2 L30-L31; unknown required descriptor features rejected, PCFG §2 L23) are specified
in SEAM-17 §3.16.2-§3.16.4. EXT code consumes that engine and defines no descriptor type of its own; the SDK
`#[config]` macro and `nv-stx-plugin pack` emit a descriptor in that profile (§3.4.1). `nv-stx-agent` serves and
validates descriptors with zero plugins by linking `nv-stx-mgmt-api` (SEAM-17 §3.16.1; CPD §4 L167).

#### 3.22.2 Apply engine (owned by SEAM-17)

Partial-change semantics, template resolution, the validation order, durable desired generations and
convergence reporting are SEAM-17 §3.16.6's. What this seam enforces: a worker or provider process receives
only validated typed configuration pinned to a generation (worker start, §3.12; `CONFIG_APPLY`, §3.19.5), and
requests and jobs pin the effective generation so no in-flight operation mixes two [ARCH] (MVP §15 L1061;
PCFG §4 L93).

#### 3.22.3 Secrets in configuration

Secret settings are scoped references with write-only/redacted semantics; schemas never embed credentials or
customer-specific defaults; secret contents never appear in defaults, GET values, previews, options, audit
diffs or diagnostics [ARCH] (MKT §9 L316; ADMIN §5.1 L188; PCFG §5 L107). Resolution rules: §3.24.

#### 3.22.4 Templates

Tenant installation defaults are scope-neutral and cannot capture or distribute a namespace-owned secret
handle, destination, object reference or customer resource across namespaces; such references resolve only
in an authorised namespace selection or bucket binding [ARCH] (MKT §9 L320; PCFG §5 L103). Parent template
changes never silently rewrite materialized child settings or creation-time encryption profiles [ARCH]
(PCFG §4 L89; ADMIN §5 L178).

#### 3.22.5 Callbacks

[ARCH] Validation/choice callbacks have CPU/memory/time/output budgets and approved read capabilities, cannot
mutate configuration, grant permissions, fetch arbitrary network resources or execute code through a schema
reference (MKT §9 L318). They run only from a verified, system-admitted Rust release in a separate native
preview worker under the prospective scope and sandbox, never compiling source or activating a binding as a
side effect (PCFG §3 L81). A missing resolver returns an explicit unavailable result (PCFG §4 L93). Static
inspection never invokes callbacks (PCFG §1 L15).

The preview worker exchanges SEAM-17's `ConfigCallbackRequest`/`ConfigCallbackResponse`
(`schemas/rpc/mgmt/v1/config-callback.proto`) over `nvwk/1` under SEAM-17's budgets:

| Budget (SEAM-17 §3.16.7) [PROPOSED there] | Default |
|---|---|
| CPU time / wall time | 200 ms / 2 s |
| Memory | 64 MiB |
| Output | 256 KiB; `page_size` ≤ 200 options per page |
| Concurrent callbacks per card | 4 |
| Read capabilities (this seam's sandbox grant) [PROPOSED] | `catalog.list` within the target scope only; no `source.read`, no egress |

[PROPOSED] Validation results returned by a callback are SEAM-17 results (field errors in
`ConfigCallbackResponse`, surfaced as `validation_failed` with SEAM-20 `MGT_FIELD_INVALID`). This seam raises
`EXT_CONFIG_CALLBACK_UNAVAILABLE` only for a broker-side failure of the preview worker (no admitted release on
the card, spawn failure, crash, budget kill or deadline); the route surfaces it as kind `dependency_unavailable`
with `detail_code = MGT_VALIDATION_UNAVAILABLE` (SEAM-17 §3.8), never as an accepted value. The preview worker runs
in the storage extension host, or in the CP-023 process when the card has no data service, never in the agent; with
neither present the route reports pending validation (SEAM-19 OD-DEP-17; ADMIN §1.1 L40).

[PROPOSED] **As built** (WP-D2-02 task 3, #1933 73fb8b65f): the worker and broker halves only.
- **Codes and wire.** Callback codes `config.validate` `0x0100` and `config.options` `0x0101`
  (`nv-stx-extension-api` `hooks::callbacks`, `hooks.rs` L328-334), outside the hook catalogue. The broker sends
  SEAM-17 §3.16.7's `ConfigCallbackRequest` in `INVOKE` as `HookInput.config_callback` (field 6,
  `schemas/rpc/ext-worker/v1/worker.proto` L160) with `InvocationContext.hook` = the callback code, and the worker
  answers `HookResult.config_callback` (field 6, `hook.proto` L24), never a decision, grant or receipt. No new frame
  type.
- **SDK.** `#[callback("config.options")] fn f(q: &OptionsQuery) -> Result<OptionsPage, Reason>` (`Choice`
  value/label, optional unavailable reason) and `#[callback("config.validate")] fn f(q: &ValidateQuery) ->
  Result<ValidateVerdict, Reason>` (`Valid`, or `Invalid` with findings), collected by `plugin!` like hooks; any other
  name is a compile error. The callback gets the query alone, no host handle (INV-EXT-47)
  (`nv-stx-plugin-sdk-macros` `lib.rs` L139-146).
- **Interim bounds** [DESIGN], checked by the SDK before sending and again by the broker
  (`nv-stx-plugin-sdk` `options.rs` L37-48, `validate.rs` L35-41; `nv-stx-extension` `rpc/callback.rs`): a page holds at
  most `page_size` ≤ 200 choices; value and label 1-256 bytes, unavailable reason ≤ 256 bytes, all without control
  characters; cursor ≤ 512 bytes of printable ASCII; the page's strings plus 16 bytes per choice ≤ 60 KiB. An
  invalid verdict names 1-64 findings: field ID 1-128 bytes, code 1-64 bytes of `[A-Za-z0-9_.-]`, message 1-256
  bytes, `(field_id, code)` distinct. The broker's wall time per callback is at most 2 s (`CALLBACK_WALL_TIME`,
  `rpc/callback.rs` L45).
- **Fail closed.** The broker accepts only a page within the bounds, or `VERDICT_VALID` with no finding, or
  `VERDICT_INVALID` with in-bounds findings; anything else (no or unknown verdict, valid with findings, an author
  error, another result kind, a timeout, a crash) is `EXT_HOOK_ERROR` (`ExtError::HookError`), never an empty list
  or "valid". `EXT_CONFIG_CALLBACK_UNAVAILABLE` is not registered, and no management route calls a callback on main
  yet; `nv-stx-plugin dev --callback config.options|config.validate` drives one locally (development only).

#### 3.22.6 Descriptor admission lint (SEAM-17 lint run as V9)

[ARCH] Schemas and descriptions are untrusted even after signature verification; admission checks bounds,
supported keywords, required extensions, default/example validity, recursion/reference limits, bounded
patterns and safe presentation; `$ref` resolves only within the bundle or pinned platform schemas; no plugin
JavaScript, HTML or executable expressions (PCFG §5 L111; MKT §9 L322). [PROPOSED] `PackageVerifier` step V9
(§3.6) calls SEAM-17's descriptor lint in `nv-stx-mgmt-api::pcfg` (L1, which `nv-stx-package` may depend on,
SEAM-01 §3.3) with the limits of SEAM-17 §3.16.8 and the numeric-token cap of OD-MGT-25; this seam defines no
descriptor limits of its own.

### 3.23 Plugin-change warning

[ARCH] One rule applies to every plugin and provider: on update, replacement, reconfiguration, disable or
removal nv-stx displays a warning; the actor owns the consequences; there is no compatibility guarantee
(MVP §20 L1452). The console shows it and API/CLI clients receive the same structured warning; it adds no
confirmation step (MVP §20 L1454). Exact text [ARCH] (MVP §20 L1456):

> Changing, disabling or removing this plugin may make existing data, backups or plugin state unusable and may interrupt services. You are responsible for compatibility, migration and recovery. nv-stx does not preserve compatibility with the previous plugin or configuration.

Wire shape: SEAM-17 §3.9 `Warning` with `code = plugin_change_compatibility`, `change` and `subject` (schema
`schemas/openapi/components/warning.v1.json`); this seam decides when the warning is emitted [PROPOSED]. The
values this seam supplies: `change` ∈ `update | replace | reconfigure | disable | remove`; `subject` = the changed
system installation, tenant installation, provider selection or binding (its ID and release digest). SEAM-17's
current sketch carries `refs: Vec<ResourceRef>`; adding `change`/`subject` and the component schema there is the
paired SEAM-17 change.

[ARCH] Do not implement historical dependency scans, automatic data/state conversion, checkpoint migration,
legacy-reader or old-package retention, automatic rollback or history-based change/removal blockers (MVP §20
L1458; MKT §9 L479; ADMIN §5 L180). Authority, isolation, runtime API/ABI admission, cancellation/fencing and
buffer lifetimes still apply and missing/incompatible implementations are reported explicitly (MVP §20 L1460).
[ARCH] Plugin changes return the existing informational warning without another confirmation step; operators own
compatibility and availability consequences with no automatic migration or rollback and no promise that previous
data or state stays usable; every CP package follows this one policy; the user instruction making every plugin
change warning-only supersedes earlier compatibility machinery, while current authority, isolation, runtime
admission and safe resource lifetimes remain requirements (ADMIN §3 L104; MVP §15 L1081; CPD §1 L57; CHECK
§Preamble L25). [ARCH] Relocation reuses the existing repair/drain machinery; there is no plugin migration
framework (MVP §6 L442).

### 3.24 Egress, destinations and secret references (broker enforcement)

[ARCH] Credential references resolve through the broker to a specific approved destination/account; broad
tenant secrets never reach plugin code; network policy restricts destination and operation (MKT §14 L673).
Secret values are write-only, bound to scope, purpose and approved destination/provider, honoured with
generation/expiry/revocation in cached consumers (ADMIN §9.2 L284). Destinations are validated against grants,
egress policy and secret references (ADMIN §9.2 L285). CP-001 restricts actual destinations including
redirects (CPD §3 L97). EXT owns the enforcement; MGT owns the routes, MD the records (gap assignment).
[PROPOSED] The same per-grant allowlist, redirect and credential rules govern every outbound connection made by a
plugin worker or a product provider process: CP-001 HTTPS notification destinations, CP-006 OTLP export sinks
(destination authentication, batching and retries outside request handlers [ARCH] CPD §3 L127), CP-005 backup
destinations and approved Rust connectors to external AI/scanning services; SEAM-12 and SEAM-19 provide the
mechanism (worker network namespace with loopback only, provider-unit firewall rules), EXT decides what is
allowed. [PROPOSED] The destination itself is a SEAM-12 §3.5 `EgressGrant` (kind `EgressGrantId`, EXT 0x0049
`xg`, shared with NET per SEAM-02 §3.2) that names the destination, plane, server identity, redirect policy,
budget and expiry; EXT adds, per grant, the operation-level policy the broker enforces on each request. For a
plugin connector the referenced grant has owner `Binding(BindingId)` and purpose E-13; product services use
their own SEAM-12 purposes (E-10 CP-006 export, E-11 CP-005 backup, E-12 CP-001 notifications). A CP-005 backup
destination is an `EgressGrant` with `owner = Provider("cp-005")`, purpose E-11, plus a `ConnectorEgressPolicy`
(`namespace` = the source namespace, `path_prefix` = the repository root, `credential_mode = Injected`), both kept
in the MD `0x0E` Destination record (§3.8; SEAM-24 §3.5.1, §3.9.2).

```rust
// crates/nv-stx-extension/src/broker/egress.rs   [PROPOSED]
pub struct ConnectorEgressPolicy {
    pub egress_grant: EgressGrantId,                // SEAM-12 §3.5; destination, plane, redirects, budget and
                                                    // expiry come from that EgressGrant
    pub namespace: NamespaceId,                     // scope the credential and policy are bound to
    pub methods: MethodSet,                         // allowed HTTP methods
    pub path_prefix: String,
    pub account: Option<String>,                    // destination account/tenant identity in the request
    pub credential: Option<SecretRef>,              // (scope, ref_id, version)
    pub credential_mode: CredentialMode,            // Injected (default) | ScopedTokenToWorker
    pub max_request_bytes: u64, pub max_response_bytes: u64, pub timeout_ms: u32,
    pub generation: u64,                            // advances on every change; cached consumers honour it
}
```

| Rule | Tag |
|---|---|
| Workers have no network interface; every outbound call is `egress_request` through the broker | [PROPOSED] (implements default-deny egress, MKT §5 L186) |
| Connector egress is HTTPS only in v1, verified against the egress grant's `server_identity` | [PROPOSED] |
| The broker resolves DNS itself, checks the resolved address with SEAM-12 `EgressPolicy::authorize`, and refuses loopback, link-local, metadata-service, management-plane and cluster-internal addresses unless the egress grant names them | [PROPOSED] (SSRF tests MKT §13 L663) |
| Redirects are followed only when the target matches the same egress grant (its SEAM-12 `RedirectPolicy`) and the same `ConnectorEgressPolicy` | [ARCH] (CPD §3 L97) |
| `Injected` mode: the broker adds the credential header; the worker never sees the secret | [PROPOSED] |
| `ScopedTokenToWorker` only for references whose declared kind is a destination-scoped short-lived token; never root/KMS material | [PROPOSED] (OD-EXT-10) |
| Namespace secrets cannot be promoted to system credentials; tenant-level callbacks cannot enumerate namespace resources | [ARCH] (ADMIN §9.2 L284; MKT §9 L320) |
| Connector egress to external AI/scanning services is a disclosure to an admitted destination; object-read permission alone does not authorize egress | [ARCH] (FPC §4.2 L76; MKT §1 L21) |

### 3.25 Entitlement and metering of plugin work

[ARCH] Tenant installation owns entitlement; license expiry may stop new plugin work under an explicit
contract but cannot revoke object keys, delete retained outputs or put a licensing dependency into core
storage (MKT §13 L669). Plugin self-reported usage is advisory until corroborated by trusted broker/scheduler
counters; tenant code cannot submit billable usage for another account (ADMIN §7 L233). [PROPOSED] The broker
accounts each admitted invocation in an `nv-stx-billing::MeterCounterSet` keyed by `(namespace, bucket, binding
principal, binding, binding_generation)` and increments meters `plugin.invocations` (0x0030), `plugin.cpu_ms`
(0x0031), `plugin.output_bytes` (0x0032) and `plugin.egress_bytes` (0x0033). Sealed checkpoints are appended
through the in-process CP-019 broker as `metering.evidence` (SEAM-25 §3.9-§3.10). The broker additionally exports
the SEAM-18 §3.12 `nvstx_ext_*` metrics (`nvstx_ext_hook_duration_seconds`, `nvstx_ext_worker_rss_bytes`,
`nvstx_ext_worker_pinned_bytes`, `nvstx_ext_copies_total`, `nvstx_ext_backlog_age_seconds`,
`nvstx_ext_retries_total`, `nvstx_ext_cancellations_total`, `nvstx_ext_output_expansion_bytes_total`), and
`emit_metric(approved_metric, value)` exports as `nvstx_plugin_<approved_name>{binding}`; both are observability
only and never billing evidence (SEAM-18 §3.1, INV-TEL-25). [ARCH] Telemetry counts local
worker/adaptor traffic that bypasses S3 ingress (MVP §18 L1315), and plugin administrator actions are audited
events (MVP §16 L1091; formats SEAM-18).

### 3.26 Development mode interactions

[ARCH] Only the card-local privileged `nv-stxctl development enable` enables unsigned admission; the console
API, tenant settings, plugin manifests, packages and `/dev/v1` cannot (MVP §3 L250; ADMIN §9.5 L332; DIST
§2.1 L51). Development admission records `signature_status=not_required_development` and
`provenance_status=unverified` with actual source/build identifiers and digests (PDE §3 L62). Configuration
previews, callbacks and deferred applies bind the current mode epoch (PCFG §3 L58). On disable, unsigned
executable states lose eligibility (PDE §3 L68). [PROPOSED] Every `VerifiedRelease`, installation generation
and worker session created under development records the `development_epoch` (SEAM-19 OD-DEP-12 name; the
architecture's "mode epoch"); an epoch change terminates those workers,
marks those installations `Failed(mode-epoch-stale)` and requires production re-verification.

### 3.27 Backup and restore of extension state

[ARCH] Backups include private bindings, package/provider references, checkpoints, processing receipts,
source lineage and stored schema identifiers; restore preserves owner-disabled state and applies current
revocation/security floors before execution; unavailable or revoked processing stays suspended and is never
replaced by unverified code; the operator supplies plugin artifacts; the framework does not archive obsolete
plugins (MVP §14 L999; CPD §6 L265; MKT §16 L718). Restoring an old installation approval or receipt must not
revive revoked execution, cancelled output authority or obsolete source access (CONF §14 L567). The backup
manifest format is SEAM-24's; [PROPOSED] EXT supplies the list of families (§3.8) and the restore rule
"bindings restore with `effective_state = Suspended(restored)` until current admission, revocation floors and
artifact availability pass; desired state is preserved".

### 3.28 Zero-plugin host behaviour

[ARCH] With zero plugins the host authenticates a node administrator, serves its API, verifies packages under
the active policy and configures/starts admitted providers; it needs no CP-018/019/021/022/023, TiKV,
data XFS, RDMA, marketplace or customer disks (ADMIN §1.1 L21; MVP §20 L1418). An empty node is healthy for
management and S3/storage readiness is false; known uninstalled functions return `feature_not_installed`,
configured functions with missing dependencies `provider_unavailable` or `dependency_unavailable` (ADMIN §1.1
L42). Static schema inspection and structural validation work before provider activation; dynamic options
needing absent providers report unavailable (ADMIN §1.1 L40). [PROPOSED] In the empty host the extension
runtime is not linked (agent) and no worker, broker or job coordinator exists; `GET /v1/capabilities`
reports the package lifecycle (`plugin-lifecycle`: list, upload, verify, install, configure, remove) as
available and plugin execution (`plugin-execution`) as `unavailable` with reason `no data service`, using the
COV feature states (COV §3 L75), rather than ready. [ARCH] Removing CP-023 or any other plugin never removes the
management API, node authentication, generic system-package configuration or plugin lifecycle needed to
reinstall it (MVP §1 L14, L28; ADMIN §1 L17). [ARCH] Build order: first prove the real zero-plugin host,
authenticated API and package installation/restart loop, then install a minimal real storage foundation
(persistence, TiKV/PD, S3, authorization, placement, product administration) before relying on object-plugin
results; first-party plugins receive no hidden database or filesystem privileges (MVP §20 L1530). [ARCH] Tests
cover a physically empty plugin directory, signed installation through the running host API, installation-journal
restart recovery, removal of the last provider and metadata-provider failure while host management stays usable;
no test injects hidden default providers, and no hidden default plugin or remote marketplace boot dependency
exists (COV §3 L91; COV §2 L61).

### 3.29 Sequences

PUT with a metadata gate at the LB, streaming inspection and a final gate at storage, then an async job:

```mermaid
sequenceDiagram
    autonumber
    participant C as S3 client
    participant L as nv-stx-lb (gate)
    participant WL as worker (lb card)
    participant S as nv-stx-storage (kernel + broker)
    participant W as worker (storage card)
    participant M as CP-019
    C->>L: PUT headers (TLS, SigV4 verified by CP-021)
    L->>L: plan(bucket, BindingSetGeneration, PipelineGeneration) — empty plan => skip all hooks
    L->>WL: INVOKE put.admit (metadata only, 50 ms)
    WL-->>L: Decision CONTINUE
    L->>S: SEAM-08 request + HookCorrelation{put.admit AdmissionReceipt}
    S->>S: verify_admission (generation current, bound to commit_id)
    C->>L: body windows
    L->>S: windows (SEAM-09)
    S->>W: INVOKE_EVENT/DATA put.inspect windows (granted only)
    S->>S: transform + protect + stage (SEAM-05 W3-W4)
    S->>W: INVOKE object.validate (exact candidate)
    W-->>S: CoverageReport ALLOW
    S->>S: broker mints ProcessingReceipt (authorship = session)
    S->>W: INVOKE object.pre-publish
    W-->>S: PrePublish (namespaced metadata proposal)
    S->>M: publication txn: G1..G13 incl. G5 pipeline valid, G6 receipts (no plugin call inside)
    M-->>S: committed + outbox object.committed
    S-->>L: success (profile validate-before-publication)
    L-->>C: 200
    S->>M: JobCoordinator: read outbox, insert Job + advance consumer (one txn)
    S->>W: INVOKE object.committed (job lease, fence)
```

Install, bind, activate, disable with drain:

```mermaid
sequenceDiagram
    autonumber
    participant SA as Superadmin / tenant admin
    participant A as nv-stx-agent (host)
    participant H as ExtensionHost (storage)
    participant O as Bucket owner
    participant M as CP-019
    SA->>A: upload package (resumable) -> SEAM-19 steps 1-15 (V8-V12 in step 8) -> Staged
    SA->>H: POST tenant installation (pinned digest, ceilings) + warning
    H->>M: TenantInstallation gen 1 (no bucket activated)
    O->>H: POST binding (installation, digest, subscriptions, selectors, output grant)
    H->>H: validate bundle atomically, DAG, ceilings, config (SEAM-17 PCFG engine)
    H->>M: PluginBinding gen 1 desired=enabled; bucket BindingSetGeneration+1
    H-->>O: effective Pending -> Active when executors ready
    O->>H: PATCH desired=disabled, disable_mode=drain, If-Match gen 1
    H->>M: PluginBinding gen 2 (Draining); BindingSetGeneration+1; no new dispatch
    H->>H: drain recorded gen-1 jobs; fence remaining; leases expire
    H->>M: effective Disabled; retained outputs, receipts, quarantine state unchanged
```

### 3.30 Defaults and limits

All numbers are proposed engineering defaults to be measured in M0 on the BF3 (OD-EXT-14); none is an
achieved benchmark [ARCH framing] (MVP §1).

| Item | Default | Bound | Tag |
|---|---|---|---|
| Plan cache entries per request thread (one cache per extension host, §3.10.1; 0.14) | 4,096 | at most 4,096 × the runtime's request worker threads per host; `plan()` never runs on a blocking pool (0.15) | [PROPOSED] |
| `put.admit`/`get.admit`/`get.prepare`/`mutation.admit` deadline | 50 ms | ≤ 1 s | [PROPOSED] |
| `head.admit`/`list.admit` deadline | 20 ms | ≤ 200 ms | [PROPOSED] |
| `put.inspect`/`get.inspect` window | 1 MiB | 64 KiB..8 MiB | [PROPOSED] |
| `object.validate` synchronous deadline | 30 s | larger work uses quarantine/jobs [ARCH] (MKT §6 L199) | [PROPOSED] |
| `object.pre-publish` deadline | 2 s | ≤ 10 s | [PROPOSED] |
| Worker RPC control body / data frame | 64 KiB / 1 MiB | hard 1 MiB | [PROPOSED] |
| Worker memory / CPU / pids / fds / scratch | 256 MiB / 1 CPU / 32 / 64 / 64 MiB | ceilings from SEAM-21 | [PROPOSED] |
| Warm workers / idle TTL | ≤ 2 warm per release digest (`max_warm_per_release`) and ≤ `warm_workers` pool-wide (dev preset: 2 warm, `max_workers` 8, 256 MiB each) / 60 s (`warm_idle_ttl_s`) | owned by SEAM-21 §3.18 `WorkerPoolSpec` and SEAM-19 §3.8 `WorkerPoolBudget` (not this seam) | as owned there |
| Cancellation grace | 2 s | ≤ 10 s | [PROPOSED] |
| Job lease / heartbeat / takeover skew | 60 s / 15 s / 5 s | lease ≤ 15 min | [PROPOSED] |
| Job retries / backoff | SEAM-20 §3.12 profile `ext.job` (initial 1 s, cap 15 min, 8 attempts, full jitter, then dead letter); per-binding overrides within SEAM-19 bounds | changes go through SEAM-20's change protocol | owned by SEAM-20 §3.12 (not this seam) |
| Hop count / fan-out / output ratio / DAG depth | 4 / 16 / 8 / 8 | - | [PROPOSED]; example ratio 8 and concurrency 4 [ARCH] (MKT §9 L379) |
| Binding state value / checkpoint progress / log record | 64 KiB / 4 KiB / 4 KiB | - | [PROPOSED] (value bound shared with SEAM-03) |
| Metadata projection | 8 KiB, 64 entries | - | [PROPOSED] |
| Package size / files / single file | 2 GiB / 4,096 / 1 GiB | staging budget (SEAM-19) | [PROPOSED] |
| Descriptor size / fields / depth | 256 KiB / 512 / 16 | `$ref` resolutions 1,024; string `maxLength` 65,536; numeric token 64 characters | owned by SEAM-17 §3.16.8 and OD-MGT-25 (not this seam) |
| Callback CPU / wall / memory / output | 200 ms / 2 s / 64 MiB / 256 KiB | `page_size` ≤ 200; 4 concurrent per card | owned by SEAM-17 §3.16.7 (not this seam) |
| Lineage sources per artifact | 64 | - | [PROPOSED] |
| Bindings per bucket / subscriptions per binding | 32 / 32 | - | [PROPOSED] |

### 3.31 Further architecture rules bound to this seam (coverage register)

This section collects architecture statements that constrain the extension contract but are not restated in
§3.1-§3.30. Each row is normative for EXT code; where a neighbour owns the mechanism it is named. Rows marked
[ARCH] quote the cited line; [PROPOSED] rows are this seam's engineering choice.

#### 3.31.1 Kernel boundary, zero-plugin host and build order

| Rule | Tag |
|---|---|
| The kernel owns namespace/service authority, scoped capabilities, transaction/publication coordination, mandatory protection guards, fencing and buffer/resource lifetimes; protocol adapters, policy evaluation, storage/metadata backends, data-processing providers and operational orchestration are separately testable, signed product plugins; tenant processing plugins use a restricted broker while qualified product plugins form part of the trusted implementation | [ARCH] (MVP §1 L12) |
| Product behaviour of MVP §§5-19 is implemented by the plugins/providers of the §20 ownership table; the kernel keeps no duplicate implementation. Algorithm implementations stay in packages/providers; the kernel retains current authority, publication, protection, reachability and buffer/resource lifetime enforcement | [ARCH] (MVP §20 L1412; CPD §7 L296) |
| Internal safety-critical algorithms expose scoped proposals and inspected outcomes, never public raw database, filesystem or DMA authority; internal storage, crypto and transfer algorithms have typed provider APIs plus public configuration/status, never arbitrary memory, disk or database operations for tenants; internal health, scheduling, compaction and repair loops run through versioned provider contracts observable through resources, without a public action per internal step | [ARCH] (MVP §4 L318; ADMIN §9 L265; ADMIN §9.4 L324) |
| An internal algorithm is covered by a typed interface plus a public operation/status resource and is never made callable with raw privileged arguments; there is no public arbitrary publish or receipt-creation API; read/write placement, durable publication, required receipt creation, current epochs, private keys, filesystem paths and RDMA memory authority stay behind kernel/provider contracts | [ARCH] (COV §3 L73; COV §2 L42; COV §1 L25) |
| Providers propose operations through the §20 APIs; a shared pool never authorizes access to another namespace's allocation; the trusted persistence provider confines operations to namespace allocation handles and tenant workers get neither raw block access nor pool-root authority | [ARCH] (MVP §5 L353, L359) |
| With zero plugins the built-in host starts securely, supplies API/CLI discovery and node administration, lists/uploads/verifies/installs/configures plugins and exposes status/logs/recovery without any CP provider; it owns transport, restricted node authentication, discovery and system-package lifecycle even with no providers installed | [ARCH] (MVP §1 L14; ADMIN §1 L17) |
| A core authentication broker dispatches additional mechanisms to admitted `AuthenticationProvider` plugins; the kernel keeps built-in local users and credential verification, node recovery, the authentication broker and session issuance, immutable identity mapping and current scope/generation guards; external identity verification, federation and factors are `AuthenticationProvider` plugins | [ARCH] (MVP §1 L18; MVP §20 L1467; MKT §1 L33; CPD §1 L41); M1 foundation is the built-in `LocalAccountAuthenticator`, the provider interface with a reference provider, host-owned brokerage and approved realm configuration, with no new CP identifier [ARCH] (FPC §2 L32) |
| The empty host has physically no installed package: no dummy modules and no automatic provider installation; runtime libraries are not hidden plugins | [ARCH] (MKT §1 L27; COV §3 L77) |
| Native providers execute outside the built-in host management process so their failure does not remove its API | [ARCH] (COV §3 L83) |
| Framework prerequisites, not additional plugins: versioned hook contexts and one generated Rust SDK; tenant installation, immutable binding generations, capability grants, pooled resource admission and isolated executor contexts; transactional outbox, durable jobs, leases, cancellation fencing, checkpoints, bounded retries and replay; scoped readers, staged writers, stable cursors and mutation APIs that recheck authority; core receipts, release state, lineage, destination authorization, audit and plugin metrics; versioned public developer interfaces that the CLI and thin MCP adapter call | [ARCH] (CPD §2 L69-L76) |
| Data flow: S3 HTTPS or cuObject control → core authentication and object engine → scoped broker and sandboxed validator; payloads move through trusted buffers and DOCA/NIXL/cuObject adapters into raw or transformed records with durable publication → namespace-private transactional outbox → durable job coordinator → broker → CPU/GPU workers → validated derived output published back through the engine | [ARCH] (MKT §3 L101) |
| Independent and first-party authors use the same source, SDK, documented developer API, CLI and thin MCP adapter; PDE is normative for the PDK | [ARCH] (MKT intro L11) |
| Internal algorithms use versioned provider contracts and qualification artifacts rather than management CRUD | [ARCH] (COV §11 L251; CONF preamble L11) |
| Enrollment, external integrations and provider activation remain explicit actions | [ARCH] (MVP §3 L185) |
| Recovery can reinstall an operator-supplied admitted management provider (`/v1/recovery`), without duplicating tenant/business state or overriding quorum; operator responsibility for data/state compatibility still applies | [ARCH] (ADMIN §9.4 L322; MVP §15 L1029) |
| Plugin delivery and configuration use the normal recovered core channel, never an alternative SSH installer | [ARCH] (ADMIN §9.5 L342) |
| Core S3 operations and mandatory safety checks continue without optional bucket bindings; hardened retention and full CP-018 integration are production additions whose kernel enforcement is independent of bucket plugin activation | [ARCH] (MVP §7 L530, L517) |
| Package boundaries are not process boundaries; the scoped broker and isolated workers interact with storage services only through proposals and scoped object operations | [ARCH] (MVP §4 L302; MVP §3 L103) |
| The object engine is a small Rust kernel plus qualified protocol, policy, metadata and data-path providers; it owns final S3 publication and mandatory guards and has no tenant `dlopen` hooks. The kernel validates product providers' scoped results and enforces the final state transition; packaging alone does not make their answers trustworthy | [ARCH] (MKT §3 L114; MKT §1 L35) |
| Tenant bucket plugins may request permitted work or further restrict an operation, never replace kernel/provider authorities or grant access the product denied; a "core check" is a kernel-controlled decision that may use qualified providers, not a requirement to put all algorithms in one executable | [ARCH] (MKT §1 L35; MKT §3 L72) |

#### 3.31.2 Provider responsibilities by CP workstream

CP-001..CP-023 are 23 stable identifiers for required first-party deliverables, one package/provider crate
each; they are not a requirement to build every marketplace package before release [ARCH] (CPD intro L5).
CP-005, CP-006 and CP-009..CP-023 are privileged product-provider modules [ARCH] (CPD §1 L53); CP-001..CP-022
are the original required definitions and CP-023 was added by the administrative API decision [ARCH] (CHECK
§Local Anchor Table L196). Product providers are replaced only by compiled, signed, vetted releases admitted for
the selected profile; tenant administrators and bucket owners select permitted configuration without code-admission
authority; a module need not be a separate process, and a qualified trusted process may serve several namespaces
through enforced request contexts [ARCH] (CPD §4 L145). In nv-stx-storage the small object kernel coordinates
publication, protection and scoped capabilities while qualified product plugins implement transforms, XFS,
metadata access, placement and repair [ARCH] (MVP §3 L163).

| Provider | Implements | Kernel retains | Source |
|---|---|---|---|
| CP-001..CP-004 (bucket plugins) | Notifications, snapshot inventory, large jobs, lifecycle evaluation; delivered M1/M2 through the core framework with the same advertised S3/product contracts; lifecycle rules, notification delivery and inventory/bulk-job orchestration live here, not in the S3 adapter or kernel | Canonical bucket configuration, stable scoped cursors, job fences, guarded object mutations | [ARCH] (MVP §20 L1479; MVP §7 L516, L530) |
| CP-001 | Event delivery from committed outbox records, bucket-selected event classes and prefix filters, CloudEvents serialization, retries, checkpoints, dead letters; internal contract: scoped outbox enumeration, delivery lease/checkpoint, bounded send and acknowledgement; external API via `N/destinations`, `N/delivery-policies`, replay through `N/jobs`; M1 initial connector, M2 complete | Outbox records, consumer fence | [ARCH] (CPD §3 L97; COV §4 L101) |
| CP-002 | Bounded-lifetime snapshot inventory job over a core-issued scoped cursor and CP-019 snapshot semantics; JSON Lines output to a granted same-namespace bucket/prefix; internal contract: snapshot/read-timestamp lease, stable cursor, scoped output writer, checkpoint and release | Snapshot lease, safe point | [ARCH] (MVP §7 L520; CPD §3 L103; COV §4 L102) |
| CP-003 | Resumable job API for millions of operations over shared job/lease primitives and canonical per-object mutations (not AWS Batch Operations); bounded parallelism, per-object outcomes with retry/indeterminate results; reprocessing needs an installed, enabled target binding and a recorded processing revision. Standard `DeleteObjects` works without any job binding | Per-object guards, conditional generation, fenced result publication | [ARCH] (MVP §7 L522; CPD §3 L109; COV §4 L103) |
| CP-004 | Rule evaluation and bounded candidate proposals; initial actions object/noncurrent-version expiry and incomplete-multipart cleanup, only those in the S3 compatibility manifest | Current eligibility, trusted time, retention and legal-hold checks; guarded canonical mutation; every deletion path checks current protection through the retention concurrency protocol and every entry point, bulk jobs included, obeys lock/fence checks | [ARCH] (CPD §3 L115; COV §4 L104; MVP §7 L550, L568) |
| CP-005 (product-service, process) | Backup scheduling, snapshot/change traversal, destination transfer/format adapters, restore planning; constructs evidence for the ordered recovery barrier | Source pins, accepted protection/checkpoint state, RPO behaviour, restoration authority, recovery fencing; a notification or arbitrary worker receipt is never proof of recoverability; required protection and audit obligations persist independently of bucket plugins and checkpoint advancement needs kernel acceptance. Destination, stream, RPO target (≤ 5 s asynchronous, optional synchronous profile), third-party S3 qualification and restore exercises are SEAM-24 content | [ARCH] (MVP §14 L997, L1001-L1011; MVP §20 L1475; COV §4 L105; MKT §9 L430) |
| CP-006, CP-020 (product-service, process) | Export, formatting, reports, alert delivery; rack aggregation, baseline snapshots, producer assignment and reliable/UDP publication. CP-020 runs on each nv-stx-lb node, collects its rack's producers, publishes 30 Hz UDP traffic directly to console/CLI clients and takes over shards on failure, with an isolated budget alongside S3 roles. Neither is a bucket-owner toggle | Mandatory audit creation and the protected audit spool; a best-effort metrics transport cannot acknowledge audit retention; export outages cannot disable evidence collection; source callbacks and queue admission stay bounded and no tenant code runs in I/O completion threads | [ARCH] (MVP §16 L1085; MVP §3 L172; CPD §3 L127, L129) |
| CP-007, CP-008 (bucket plugins) | Multi-hook validation reference (`put.admit`, bounded inspection, `object.pre-publish`, committed handler; config fixtures with enum, bounds, increments and scoped choices) and derived-output reference (deterministic JSON summary into an explicitly granted prefix, excluding its own outputs, bounded fan-out) | Generic receipt/release/lineage contracts; no mandatory customer content rule; CP-008 duplicate events converge, cancellation fences publication and source permission changes cannot be bypassed through the derived object (prototype M1, qualified M2) | [ARCH] (MVP §20 L1480; CPD §3 L133, L139, L141; COV §4 L107-L108) |
| CP-009, CP-010, CP-011 | §3.20.1; CP-009 streams bounded chunks and proposes same-domain reuse with versioned algorithms, checked during ordinary admission, otherwise a fresh record, with no historical scan or migration | Namespace/domain, protection and key-use constraints; receipts cannot replace these guards; the kernel decides who may receive data and keys, and CP-011 is a privileged implementation, never a tenant worker crypto hook | [ARCH] (MVP §9 L594; CPD §4 L149, L151) |
| CP-014 | XFS persistence and baseline record framing through `EncodedStore`; raw records need no transform provider | Qualified XFS filesystems, journals and allocators may be shared, but raw paths and devices are never delegated to tenant code | [ARCH] (CPD §4 L154) |
| CP-012 | EC encode/decode | The meaning of an acknowledged protected write, protection count/domain constraints, topology generations and durability receipts at publication and replacement; provider failure never falls back to a weaker protection profile | [ARCH] (MVP §11 L756) |
| CP-013 | Placement/pool/tiering and request scoring from locality, rack and load hints, through a qualified in-process policy interface with no tenant-worker RPC per routing decision | Restricts candidates to authorised healthy workers with the required bindings/provider versions and transport capabilities, then validates the plan; plugin latency/backlog may influence cost but never overrides eligibility or forces sticky sessions; allocation, replica creation, EC encoding, compaction migration, rebalance and repair use topology tags and verify the protection policy before committing authoritative placement, and a tag correction triggers re-evaluation and protected migration | [ARCH] (MVP §12 L818; MVP §11 L808, L810) |
| CP-015 | The transport selected by the routing decision; trusted device contexts and CP-011/CP-012 accelerators without per-chunk RPC | Registered-buffer lifetimes (SEAM-09) | [ARCH] (MVP §12 L818; CPD §4 L165) |
| CP-016 | Scrub, repair and rebalance planning through the same scoped placement/persistence interfaces as normal operation; bounded work discovery and proposals; cancel only where the state machine allows | Current protection and source pins, guarded replacement/publication; API cancellation never drops the last valid copy or reclaims a live buffer early. Scrub repairs before redundancy is exhausted, prioritising under-protected metadata and widely shared dedup chunks; rebuild runs as resumable tasks; existing objects keep recorded locations while bounded rebalance stays inside approved failure domains; maintenance policies/jobs (API-B23) offer plan/start/progress/pause/resume/cancel | [ARCH] (MVP §17 L1199, L1204; MVP §11 L812; MVP §12 L973; COV §4 L116; COV §2 L55; ADMIN §9.3 L299) |
| CP-017 | Traversal, compaction and reclamation planning; proposals name exact generations and grant no deletion authority | Reachability, retention, pins; removing a bucket lifecycle binding never disables safe abandoned-staging recovery | [ARCH] (MVP §10 L746) |
| CP-018 | Windows descriptor interpretation, inheritance evaluation, SID/identity mapping; large inherited changes through descriptor generations and durable propagation jobs (on the §3.18 job records) | Validates the typed decision's bindings (principal, action, namespace/object, source-dependency set, policy generation) and revocation/fencing at use; tenant plugins can never substitute an allow | [ARCH] (MVP §13 L977, L989) |
| CP-019 | Trusted metadata broker: transactions, indexes, scans, jobs, backup/restore; owns MVCC safe points and shared read leases; the metadata-provider contract includes snapshot/read-timestamp leases and TiKV safe-point coordination | No tenant or bucket plugin receives raw database authority | [ARCH] (MKT §3 L86; CHECK §Amendments Applied L93-L94) |
| CP-021 | S3 HTTP/XML/SigV4 and compatibility adapter translating only verified requests into canonical operations; parsing and response formatting are replaceable product code; retains SigV4 | Authorization, operation identity, mutation guards, durability acknowledgements; authentication providers cannot issue roles/grants or override host routes | [ARCH] (MVP §7 L504; COV §2 L35) |
| CP-022 | KMS crypto, external-service and hardware adapters, deployed only for selected key-using features | Key-release policy; adapters never create release policy or expose root material to storage plugins | [ARCH] (MVP §20 L1483, L1501) |
| CP-023 (product-service, process) | Product/tenant administration and billing/metering (effective-dated plans and rate versions, usage reconciliation, invoices, credits, payment references, exports) through existing authority and metadata contracts | Management transport, node authentication, generic system-package configuration and plugin lifecycle, which stay in the built-in host | [ARCH] (MVP §1 L28; MVP §15 L1065) |
| OCR, vector/text indexing, model processing (later packages, same SDK) | Processing algorithms | Private source access, destination grants, current authorization, immutable output publication | [ARCH] (MVP §20 L1481) |
| Required MVP indexes vs plugin indexes | Required indexes update transactionally with visibility; optional extraction/text/vector plugin indexes are eventually consistent and expose an indexing watermark | Asynchronous indexes never authorize access | [ARCH] (MVP §7 L524; MKT §6 L208) |

#### 3.31.3 Roles, lifecycle resources and management semantics (routes owned by SEAM-17)

| Rule | Tag |
|---|---|
| Superadmin scope: register/admit/install/configure/update/revoke/remove system packages and providers; tenant administrator: install/pin/update/configure/revoke/remove approved tenant packages, users, roles, memberships and budgets; user/bucket owner: bucket policies and installed plugin bindings, enable/disable/reorder hooks, select admitted optional transforms or `none`, bucket limits within owner/tenant ceilings | [ARCH] (ADMIN §2 L80-L82; MVP §15 L1042-L1043) |
| Package availability, installations and activation are separate resources: a package can be available but uninstalled, installed but inactive, selected with `none`, or configured but failing; listing never activates anything | [ARCH] (ADMIN §5 L158) |
| Catalogue `GET /v1/plugin-catalog`, `/{package_id}`, `/{package_id}/releases`, `/releases/{release_id}` show approved packages within entitlement; private details stay scoped. `POST /v1/system/plugin-packages` (superadmin: register, verify signed digests, declare allowed scopes, admit privileged native providers; on the console authority also import an exact release/digest from a configured registry); tenant administrators upload/register private restricted packages under `/v1/tenants/{tenant_id}/plugin-packages` within platform admission policy | [ARCH] (ADMIN §5 L162-L163; ADMIN §5.2 L198) |
| System installations `/v1/system/plugin-installations[/{installation_id}]`; tenant installations `/v1/tenants/{tenant_id}/plugin-installations[/{installation_id}]` with capability/resource/egress ceilings and namespace coverage; namespace `/plugin-policy` and `/provider-selections` narrow installations and select admitted configurable providers without loading privileged code; bucket bindings `/v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings[/{binding_id}]` select pinned releases, hooks, desired state, order and budgets within parent ceilings | [ARCH] (ADMIN §5 L164-L167; MKT §9 L290-L293) |
| Schema routes per catalogue release (`/config-schema`, `/capabilities`, `/hooks`) and per item (`/config-schema`, GET/PATCH `/config`, `POST /config-options/{field_id}/queries`, `/validate`); installations and bindings expose `/status`, `/health`, `/metrics`, `/events`, `/jobs` (desired/effective versions, generation, admission, hook inventory, actual placement/transport, bounded diagnostics, no secrets) and `/jobs`, `/revoke` actions with explicit drain/cancel and an operation ID for long work | [ARCH] (ADMIN §5 L168-L170) |
| Inventory entries carry package/release IDs and digest, publisher, trust/execution class, scope, API/ABI versions, signature/admission result, configuration schema, capabilities/hooks, licence/entitlement, installation scope, desired/effective version, status/reason, caller-visible bindings, limits, resource use and permitted actions; installed catalogue metadata stays separate from runtime state and never becomes a historical dependency scan | [ARCH] (ADMIN §5 L174; MVP §15 L1051) |
| The common list/detail projection carries resource/scope IDs, package and installation/binding IDs, selected version/digest and permitted releases, extension class, approved/requested/effective permissions and hooks, schemas and redacted configuration, capabilities, desired/effective state with reason and observed generation, health, limits/usage, job summaries, trust/revocation status, timestamps, ETag and permitted actions | [ARCH] (MKT §9 L300) |
| Tenant code cannot call the system installation surface through a binding; upload or registration creates no installation or activation by itself | [ARCH] (MKT §9 L290, L296) |
| The validation preview resolves current dependencies, destinations, placement, limits, security profile and changed rights without historical compatibility scans or customer-data reads unless explicitly authorised; it is not an approval step and carries the existing warning | [ARCH] (MKT §9 L304) |
| Management shows installed providers separately from active bucket pipelines, including explicit `none`, source-record decoding requirements and actual encryption coverage; an unused transform or data-KMS service is not unhealthy; a missing selected provider is an error; installed-but-unselected optional transforms are reported distinctly from failed selected providers using feature states `planned`, `implemented-unqualified`, `qualified`, `disabled`, `unavailable`, `failed` | [ARCH] (MVP §15 L1027; COV §3 L75) |
| Authorised reapplication of earlier settings cannot weaken active retention or revive fenced ownership; it is a new change, not a rollback | [ARCH] (MVP §15 L1027) |
| `GET /v1/capabilities` returns caller-visible features, admitted provider types and feature states and is not permission to invoke them | [ARCH] (ADMIN §3 L95) |
| `N/jobs` (detail, progress, checkpoints, results, cancel/retry/replay) and `N/schedules` (timezone, trigger state) apply current authority, idempotency and parent limits before effects and list partial failures and resumable position; processing routes `GET N/objects/{object_ref}/processing`, `POST .../processing/dispositions`, `/representations` and `/lineage` cannot fabricate a successful scan or remove retention; `GET/POST N/objects/{object_ref}/representations` and `GET .../representations/{representation_id}` return authorised state, lineage, freshness, output metadata and an access descriptor, rechecking object and source-lineage authority on every request | [ARCH] (ADMIN §9.2 L286-L287; MKT §9 L344) |
| A deployment job freezes the exact artifact digest, target device IDs, allowed action/configuration and desired generation; the local package API accepts the same offline signed bundle over authenticated CLI/API without fabricating a console registration or bypassing trust | [ARCH] (ADMIN §1.3 L66, L74) |
| Card deployment (console to nv-stx-agent), tenant installation and bucket activation are distinct operations; with console registration and physical artifact placement they are four separate steps; unregistering removes only the management relationship and console loss or plugin removal never resets a card to unclaimed | [ARCH] (MKT intro L17; CPD intro L17; FPC intro L9; DIST §3 L96) |
| Plugin artifacts use the package/installation APIs, never the core-upgrade operation; the default pipeline is crate/workspace → build/test (production signs) → registry → console download, verification and bounded cache → authenticated per-card transfer through built-in core APIs → independent card verification and staging → authorised installation/activation → tenant installation and bucket bindings | [ARCH] (DIST §2.2 L71; DIST §4 L107) |
| A registered publisher's submission is a candidate public release with no customer access; local/private development needs no public registration; tenant approval yields a pinned release with a capability ceiling; a bucket owner's enable yields a versioned desired state and a narrowed grant; an admitted plugin identity executes only its current capability; revoking a compromised package suspends it with an explicit reason and never widens access | [ARCH] (MKT §4 L143-L153) |
| Package lifecycle order: author build → admitted builder compiles and signs → distribution → card registration → console download/verify/deploy → card verify and stage → enterprise admission → tenant installs a pinned release, inactive → bucket owner enables → scoped execution → update/drain/disable/revoke/uninstall; public publication never admits privileged providers or installs code; privileged providers and confidential profiles need separate qualification; published catalogue entries grant no runtime privileges | [ARCH] (MKT §13 L640, L648, L659; COV §7 L195) |
| Concurrent gateways, uploads and jobs cannot spend the same capacity twice; claim, complete, abort, timeout and recovery are idempotent accounting transitions; a stale worker cannot spend a grant after it is revoked or reassigned | [ARCH] (ADMIN §6 L214) |
| Billing plan entitlements are separate from resource authorization; a plan change reconciles grants explicitly and never broadens plugin privileges | [ARCH] (ADMIN §7 L235) |
| Namespace `/jobs`, `/backups`, `/restores` and `/writer-locks` follow their state machines; no cancellation invents successful durability or releases retained protection | [ARCH] (ADMIN §4 L151) |

#### 3.31.4 Hook-path rules (positions in SEAM-05)

| Rule | Tag |
|---|---|
| The four execution paths (metadata decisions without the body; admission validation before publication or by quarantine; asynchronous processing after commit; derived representations as separately identified views or materialized objects) compose and are not exclusive plugin categories | [ARCH] (MKT §1 L39-L44) |
| PUT: authenticate, bind namespace/bucket, enforce base ACL/lock rules and select the binding generation; receive into core-owned bounded buffers where inspectors see only granted windows and unverified bytes stay non-public; the core rechecks binding authority, receipt validity, namespace security, writer fencing, the conditional request and durability receipts, then atomically publishes version/head, processing state and outbox records; S3 success follows only the selected profile and plugin success is never a durability acknowledgement | [ARCH] (MKT §6 L230-L235) |
| Every write resolves the destination's configured optional transforms and creation-time encryption profile, including `none`; only installed and selected transforms run | [ARCH] (MVP §9 L590, L594) |
| Read: authenticate and authorize, resolve version/manifest and processing-release state, finish enabled `get.admit` and `get.prepare` before usable transfer authority; GET follows manifests without CP-009; a missing decoder/provider for an existing record fails explicitly, never as raw data | [ARCH] (MVP §9 L605) |
| Readiness guards apply before usable transfer authority; lock, namespace, integrity and selected-pipeline checks stay mandatory with every bucket plugin disabled | [ARCH] (MKT §6 L247) |
| Only trusted services and isolated workers currently authorized for the selected namespace inspect its requests, query its metadata, transform its bytes or own its active RDMA capabilities | [ARCH] (MVP §12 L872) |
| A transformed output range generally cannot map to the source range; event delivery is at least once and unordered; cuObject separates the HTTP control path from the RDMA payload path, so policy runs before payload transfer is authorised and large bodies stay out of plugin control RPCs; NIXL backend plugins are privileged transport code, never a tenant-extension interface | [ARCH] (MKT §2 L59-L64) |
| Asynchronous observers never enter PUT durability; an explicitly enabled synchronous validator has its declared deadline and failure policy; arbitrary customer functions never execute in the storage workers and pipeline availability is never part of PUT durability | [ARCH] (FUTURE-FEATURES.md §FF-004 L78; AI-DATA-FACTORY-FEATURE-GAPS.md §3.4 L91) |
| Typical hook sets: validators and scanners use `put.inspect`, `object.validate`, `job.requested` and optionally `get.admit`; other candidate packages use `put.admit`, `object.pre-publish`, `object.committed`, `object.deleted`, `get.represent`, ACL/delete/retention events and schedules | [ARCH] (MKT §15 L694) |
| Product ACL/delete/retention events keep the versioned nv-stx event schema where standard S3 notifications cannot represent them | [ARCH] (COV §6 L166) |

#### 3.31.5 Transform, codec and key-provider rules (supplements §3.20.1)

| Rule | Tag |
|---|---|
| Encryption, compression and deduplication are each independently selectable, including all three absent; deduplication stays inside its authorised domain; compression benefit is measured | [ARCH] (MVP §1 L47) |
| CP-009..CP-011 act only when installed and selected by authorised configuration and may all be absent; explicit `none` bypasses them; installation never selects them for all buckets | [ARCH] (CPD §1 L55; MKT §9 L427) |
| CP-009 is write-only chunking, fingerprint lookup and compatible-reuse proposal; GET resolves records without CP-009; candidate reuse cannot introduce an unselected decoder dependency; all CP-009/010/011 combinations, including physically absent packages, keep documented API/configuration states; a missing selected provider errors and an unselected optional provider never blocks readiness | [ARCH] (COV §4 L109, L125) |
| Compression starts with LZ4 plus compatible DOCA decompression; codec changes get no automatic conversion or legacy-reader retention; changing the encryption provider or algorithm, including enabling or disabling encryption, means a new bucket plus ordinary copy with no historical decryptor retention or in-place re-encryption | [ARCH] (MVP §10 L635, L643, L655; MVP §4 L339) |
| Installed/selected-provider discovery and bucket transform profiles including `none`, typed Transform/Codec/Crypto APIs, recorded-representation inspection and new-bucket/copy transitions are API-B13; M1 covers all eight combinations, M2 adds advanced algorithms | [ARCH] (COV §2 L45) |
| Chunk identifiers are never unkeyed plaintext content hashes; random opaque identifiers and private keyed fingerprints are used; deduplication across mutually distrustful principals in one namespace needs an existence-oracle assessment (OD-EXT-24) | [ARCH] (CONF §5.2 L202) |
| The architecture supports explicit `none`, raw persistence, no unused data-KMS dependency and conditional crypto envelopes | [ARCH] (CHECK §Preamble L11) |
| Baseline `TransformProvider` supports a no-transform configuration; confidential admission requires qualified encryption and typed private-plaintext/transferable-ciphertext buffers; in a confidential PUT, compression and private dedup fingerprints run inside protected memory only when selected, and without dedup records stay independent; a confidential namespace never deduplicates, reflinks or shares record references with any other namespace, including a same-tenant baseline namespace | [ARCH] (CONF §1.3 L65; CONF §5.2 L193; CONF §1.2 L50) |
| Sensitive catalog queries, transforms and policy checks sit behind `MetadataAuthority`, `TransformProvider`, `KeyProvider` and export-admission contracts; new consumers declare plaintext exposure and destination authorization | [ARCH] (AI-DATA-FACTORY-FEATURE-GAPS.md §5 L282) |

#### 3.31.6 Isolation, sharing and Rust-only execution (supplements §3.21 and §7)

| Rule | Tag |
|---|---|
| Boxes may share trusted service processes, database deployments and filesystems while customer operations keep namespace-bound authority and tenant execution stays isolated; trusted services may share DPU hardware and processes but no content, decision or active buffer authority is reused across namespaces; trusted pools enforce immutable request context and there is no cross-namespace content or authentication-result reuse | [ARCH] (MVP §3 L155, L234; MVP §6 L420) |
| After revoke/fence and completion, reassigned memory and resources cannot let old capabilities observe new data; changing a namespace label never transfers live data, mutable worker state or active registration authority | [ARCH] (MVP §18 L1295; MKT §3 L88) |
| Namespaces never share customer data: private logical data/metadata/key/recovery domains, isolated tenant execution, qualified infrastructure pooling | [ARCH] (MVP §22 L1626; CONF §2 L100) |
| The separate KMS role, baseline/confidential execution classes and isolated untrusted job sandboxes are trust boundaries, not per-namespace infrastructure options; shared-only namespace qualification must prove broker/worker isolation, safe reuse, scoped restore, shared GC and fair capacity admission | [ARCH] (MVP §23 L1700) |
| Rust core and Rust-only plugin implementations, with separately qualified narrow native NVIDIA/OS/crypto dependencies; one deployment target (native ARM64 Linux Rust), one signed-artifact/SDK workflow; production signing and explicit unsigned development are admission policies on one package/delivery contract; there is no second execution engine, component format or build variant; the C/C++ worker exception is removed and MVP §18 test 44 needs paired Rust-admission/non-Rust-rejection evidence (D35: one deployment target per (profile, architecture), §3.32) | [ARCH] (MVP §22 L1620, L1673; MVP §23 L1748, L1760; CHECK §Execution-target reference maintenance L259; MVP §24 L1775) |
| Rust is the exclusive plugin language and one compiled-artifact/console framework is used, while isolation, authority, warning-only change and confidential-owner rules remain in force; plugin authors cannot ship another-language engine, and later optional packages add no hidden object limits and are not M1-M3 prerequisites | [ARCH] (DIST preamble L5; CPD §7 L281) |
| An external processor is either qualified in the confidential profile or an owner-authorised disclosure destination reached by a Rust connector; generic BF/GPU attestation alone is not end-to-end protection; revocation stops new grants and fences future outputs but cannot retract disclosed plaintext; an optional external processor is an authorised CPU/GPU client and heavy AI libraries never become host dependencies | [ARCH] (MKT §14 L683, L685; MKT §3 L119) |
| Marketplace installation records hold release and approval references only; product-service and fast data-path modules are qualified and upgraded through the product release process, never as tenant bucket bindings; marketplace bucket plugins initially produce ordinary objects so originals never need an enrichment plugin, and separately configured gates keep their declared policy until authorised reconfiguration | [ARCH] (MKT §3 L120-L121, L127) |
| CP-001..CP-004, CP-007 and CP-008 use the ordinary public SDK, tenant installation and bucket-owner activation; CP-005 and CP-006 have product-service identities; CP-009 onward extract the trusted implementations; authentication providers use the realm-scoped contract and a bucket binding never controls login | [ARCH] (MKT §3 L129; MKT §4 L133) |
| Broker-derived context enforces namespace ownership on every operation; untrusted workers and sandbox/device contexts are allocated lazily with active isolation, never a process, VF or protection domain per idle namespace; resources are revoked, fenced and drained, then cleared before reuse | [ARCH] (CPD §1 L61, L63; FUTURE-FEATURES.md §Shared requirements L206) |
| Core stop or restart is not DMA fencing; registered/DMA resources are retained until completion or qualified fencing | [ARCH] (CPD intro L27) |
| The baseline plugin scope (small authority kernel, bucket plugin SDK/broker, signed product-service plugins, typed fast data-path providers, versioned binding/job/receipt schemas) is what the confidential layer extends; workers, registrations and buffers stay lazy, in-flight device authority is fenced and sensitive state cleared before reassignment, active tenant-native jobs keep an admitted sandbox and pooling never widens grants or creates namespace-dedicated daemons; tenants and ordinary workers receive no raw database credentials or caller-selected namespace prefixes | [ARCH] (CONF §1.1 L36; CONF §1.2 L54; CONF §5.3 L206) |
| Each artifact binds executable/schema/dependency digests, source/build provenance, ABI, ARM64 Linux target/CPU features and capabilities; compilation and unit tests run off card, integration on the physical card | [ARCH] (CPD intro L21) |

#### 3.31.7 Configuration contract details (supplements §3.22)

| Rule | Tag |
|---|---|
| PCFG ships as an M0 contract plus the M1 management API, SDK and local form preview; the production console consumes it later. ADMIN owns roles and route conventions, MKT execution and warning-only changes, DIST signed packaging and the development exception, PCFG the configuration contract | [ARCH] (PCFG header L7; PCFG §1 L17) |
| Every plugin and provider exposes PCFG; the signed release descriptor declares setting types, allowed values, bounds, integer/decimal increments and origins, units, defaults, required/nullable fields, nested/conditional settings, field permissions and hot-reload/restart behaviour; the shared management API forwards schemas, values, dynamic choices, validation and apply/status to the console, which generates forms; authors build no HTTP service or console code; configless plugins publish an empty schema | [ARCH] (MVP §15 L1057; MVP §22 L1664; MVP §23 L1716) |
| System installations, tenant installations, namespace provider/product settings and bucket bindings share one engine and existing authority; partial edits preserve inaccessible fields, secrets stay write-only references and exact decimal/large-integer handling prevents client rounding; disable/revoke/remove stay available with a broken plugin or callback | [ARCH] (MVP §15 L1059) |
| `integer` means whole numbers and `number` decimals; `minimum`/`maximum` include endpoints and exclusive variants exclude them; `multipleOf` is a lattice based at zero, not an increment from the minimum | [ARCH] (PCFG §2 L44) |
| Package admission decides which configuration scopes a plugin supports; a namespace provider selection is configuration for a shared provider, never a dedicated per-namespace instance | [ARCH] (PCFG §3 L54) |
| `GET /v1/plugin-catalog/{package_id}/releases/{release_id}/config-schema` returns the immutable descriptor with digest and ETag and no tenant-specific values; `POST P/config-options/{field_id}/queries` is a read-only paginated search returning stable value/label pairs, availability/reason, cursor and options revision; `GET P/status` reports per-worker observed generation, restart/drain state, effective configuration and bounded failure reason | [ARCH] (PCFG §3 L68, L72, L75) |
| Parent PATCH may change release, configuration and desired activation atomically and validates against the proposed pinned release; no settings form needs direct console-to-plugin connectivity | [ARCH] (PCFG §3 L77) |
| Validation checks current configuration, runtime ABI, safety and authority, not historical readability; changes carry only the informational warning | [ARCH] (PCFG §4 L97) |
| Dynamic resolvers may supply permitted models, workflow targets, codecs, admitted hardware profiles or scoped secret-reference IDs, receiving broker-authenticated context and only declared, authorised dependency fields; they cannot choose their tenant/namespace, enumerate another scope, acquire credentials, read objects or start S3 processing; the settings API exposes no direct TiKV access, raw RDMA capability or unbounded network call; choice-list membership is not authorization and apply rechecks live policy | [ARCH] (PCFG §5 L101, L105) |
| `schema_version` and the schema digest live in the release descriptor outside the JSON Schema body | [ARCH] (PCFG §6 L115) |
| Static descriptors and callbacks share one immutable package identity; verification policy is independent of semantic validation and of the warning rule; the PDK acts as the single registered console controller using the production package, configuration and operation APIs; SDK conformance names the field, the constraint and the fix | [ARCH] (PCFG §7 L195, L197, L201) |
| Configuration authority: node administrator for built-in local installation settings; superadmin for installed-system settings; tenant administrator for tenant installations; namespace provider/product settings under namespace authority; bucket owner for bindings within field and parent authority. API-P11 routes add collection `POST /config-preview` before creation; no per-plugin HTTP server or per-namespace deployment | [ARCH] (COV §5 L141) |
| Without CP-023 the built-in host serves verified package `/config-schema` descriptors and generic node-local installation validation; CP-023 extends the same engine for product, tenant, namespace and bucket projections | [ARCH] (CPD §4 L167) |
| Every CP package/provider supplies a release-bound descriptor and bounded validation/choice callbacks through the shared API, with no per-plugin server; typed configuration conformance applies to CP-001..CP-023 and bounds callback resources, forbidding callback mutation, permission grants and executable UI/schema content | [ARCH] (CPD intro L9; CPD §6 L271) |

#### 3.31.8 Development environment and distribution (supplements §3.26 and §9)

| Rule | Tag |
|---|---|
| The PDK requires an actual qualified BF3/BF4 card (owned or exclusively assigned) running native ARM64 Linux nv-stx services, shared XFS, TiKV/PD, plugin runtime and S3/management APIs; a laptop runtime, VM, emulated card, in-memory database or alternate engine is never an integration target; the PDK is a workstation/build-side console implementation plus the real core, providers, fixtures and instrumentation on that card; editors, Claude Code, CLI/MCP clients and cross-build tools may run on the workstation (D35: card integration evidence unchanged; a PDK run on a generic host is generic-host evidence, §3.32) | [ARCH] (MVP §1 L22; MVP §3 L240; PDE §1 L11-L13; MVP §24 L1777) |
| The kit supplies core installation/update, the headless console, one Rust SDK and common deployment machinery; the SDK/test runner is built against actual production implementations on a physical card | [ARCH] (MVP §4 L306) |
| After local development enablement the PDK installs actual provider slices through the same console/package channel; native providers stay outside the management host boundary; the stack runs actual supervised LB/storage/agent roles, shared XFS and TiKV pools and the native worker broker; external HSM, AI/model and destination services stay declared integrations | [ARCH] (PDE §2 L33, L35) |
| Workstation cloud profiles, SSH agents, production credentials and customer datasets are not inherited by builds or plugins; development policy is evaluated on the card, never asserted by a CLI flag; `D/faults` create/list/detail/remove with named failpoint, target, trigger, lifetime, seed and cleanup; transfer success is never installation, activation or a passing test; configuration callbacks run as bounded qualified Rust workers on the selected card | [ARCH] (PDE §4 L76, L84, L88, L91) |
| One native ARM64 Linux Rust SDK with scaffolds/examples for hooks, callbacks, jobs, service operations and platform providers; C/C++ vendor dependencies are not an authoring option | [ARCH] (PDE §5 L103) |
| Trace explanations connect authentication/scope, authorization/configuration generations, quota reservation, hook order/digests, inputs/results, persistence, receipts, publication, outbox/jobs/leases and the final S3 response; causal traces correlate request/job IDs, plugin digest, mode/configuration generation, hook invocation, metadata transactions, persistence and publication | [ARCH] (PDE §5 L121; CPD §6 L267) |
| Scenarios cover real PUT/GET/HEAD/LIST/DELETE, multipart/COPY/range, Object Lock, static/dynamic configuration, optional transforms absent/selected, failed/removed/disabled plugins, retries/duplicates/cancellation/stale generations, quotas, shared-backend namespaces, source/output authorization and channel interruption; named faults (delay hooks, kill workers, interrupt channels, exhaust budgets, withhold destinations, reorder events, crash at publication phases) touch only owned resources; future FP packages use the same loop, and GPU/model claims need the actual compute target | [ARCH] (PDE §6 L129, L131, L137) |
| The same immutable package format serves unsigned local iteration and signed production; plugin changes keep the warning with no historical inspection, migration, old implementations or rollback; M0 freezes source/artifact/ABI and enrollment trust contracts | [ARCH] (DIST §2 L27; DIST §5 L140; DIST §6 L153) |
| Production upgrades use signed release/provider manifests and rolling-drain rules; explicit local development mode permits unsigned core debug upgrades under its epoch | [ARCH] (ADMIN §9.3 L305) |
| ADC-008 distribution uses `nv-stx-plugin new/test/dev/pack`, selected registry/OCI APIs, qualification manifests, `/v1/system/upgrades` and operations | [ARCH] (COV §8 L211) |
| Internal step order: deploy the foundation slice to the registered card while building the developer API, CLI, thin MCP adapter, instrumentation and the first CP-007 handler, with disposable data and the normal console channel; then run CP-007 and CP-008 through real S3, configuration, bindings, outbox/jobs, leases, receipts and publication with the independent-author SDK; dependency DAG: zero-plugin host → authority kernel and provider contracts → CP-014/019/021/013/018/023 foundation → physical PDK | [ARCH] (CPD §5 L195-L196, L206) |
| First-party packages receive no private service entry points unavailable to independent authors; privileged providers still need separate qualification and admission | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN.md §11 L176) |

#### 3.31.9 NVIDIA adapter packaging (content owned by SEAM-26)

| Rule | Tag |
|---|---|
| Provider boundaries are reserved now for optional NVIDIA software (Sentry/Tower/OpenShell, Argus/App Shield, DPF, DTS, SNAP, DMS, BMC/Redfish, device attestation, UROM); exact vendor versions and profiles are qualified before an adapter ships; Sentry is not an existing dependency | [ARCH] (MVP §2 L76) |
| Adapters connect existing NVIDIA services through admitted plugin/provider contracts; the core never installs or starts those services; zero-plugin management needs no NVIDIA integration and no privileged adapter grants tenant hardware authority | [ARCH] (MVP §3 L212, L214) |
| Support is through optional versioned adapters on this framework; vendor libraries run bounded operations only inside admitted native providers; an NVIDIA container is not automatically a tenant plugin and the core embeds no whole security, networking or orchestration stack; each integration declares one of three placements (BlueField-resident, attached CPU/GPU application, external controller) | [ARCH] (NVI §1 L9, L11) |
| Before shipping, pin an actual artifact and API schema and qualify the card, firmware, BSP, deployment mode and co-resident services; nv-stx interface names (`SoftwareIntegrationDescriptor`, `SecuritySignalSource`, `RuntimePolicyAdvisor`, `EnforcementProposal`, `PlatformLifecycleAdapter`, `ClockQualitySource`) are nv-stx designs, not vendor API names; Sentry/Tower and Memos endpoints are not invented (OD-EXT-26) | [ARCH] (NVI §1 L13; MVP §20 L1540; NVI §2 NVI-01 L19; NVI §2 NVI-14 L107) |
| Adapters are optional admitted packages on the existing SDK/provider host, configuration descriptors, jobs and scope enforcement, with no extra mandatory CP identifier, integration daemon or namespace database; each exposes the signed configuration description; adapter changes keep the warning-only policy; no adapter adds cross-namespace dedupe, shared customer cache entries or unscoped database access | [ARCH] (MVP §20 L1542; NVI §3 L123, L136; NVI §4 L148; NVI §5 L158) |
| Profiles require explicit resource ownership, truthful TLS/RDMA/telemetry coverage and compatibility with the confidential layer before enablement; `EnforcementProposal` is never a generic shell/OPA bridge, object deletion, retention reduction or key export; integration admission is a system operation and configuration uses the common schema and scoped secret rules | [ARCH] (MVP §23 L1740; NVI §3 L130; MKT §9 L454) |
| Custom App Shield native code needs system admission and host-memory DMA privileges are never granted to a bucket plugin; UROM is an optional backend only for system-admitted native workers and tenant bindings cannot load libraries into it; PCC belongs to an admitted system/fabric profile only; a cache hit or NIXL descriptor never grants access | [ARCH] (NVI §2 NVI-03 L35; NVI §2 NVI-15 L113; NVI §2 NVI-13 L101; NVI §2 NVI-14 L107) |
| DTS/Telemetry Exporter, Flow Inspector and fabric adapters feed CP-006/CP-020 through versioned integration profiles (`TelemetrySource`/`ExportSink` with source timestamps, cadence, resets, gaps and provenance) | [ARCH] (MVP §16 L1107; NVI §2 NVI-06 L55) |
| `SoftwareIntegrationDescriptor` declares exact vendor artifact/API versions, licence, supported SKU/BSP/kernel/firmware/DOCA, placement, standalone/DPF profile, dependencies, privileges, owned resources, incompatibilities, measured budget, actual TLS/RDMA/inspection coverage, source cadence and evidence, and tracks installed, running, admitted, qualified, healthy and effective as separate states; a `SecuritySignalSource` record carries authenticated source, device/workload binding, event/schema ID, timestamp/expiry, sequence/gaps, policy generation and mapping confidence; `RuntimePolicyAdvisor`/`EnforcementProposal` give additional-denial advice or bounded containment proposals only, one admitted owner executes device/flow changes and an advisor never becomes a parallel policy authority; Sentry/Tower appear only as planned `SecuritySignalSource` and bounded `RuntimePolicyAdvisor` adapters outside the mandatory DPU storage stack; one authority owns each steering domain and no nv-stx provider replaces the root forwarding configuration | [ARCH] (NVI §3 L127-L128; MKT §9 L444, L449; NVI §2 NVI-01 L23; NVI §2 NVI-05 L49) |
| Implementation order: inventory/compatibility and ownership contracts; DTS plus device-admission observations; one lifecycle/network profile; accelerator coexistence and scoped containment; then security and future AI adapters. Profile acceptance needs exact artifact/licence/API and platform manifests, genuine availability, allowed operations and recorded controller ownership, and unsupported combinations fail explicitly | [ARCH] (NVI §6 L166, L170) |
| Descriptors and boundaries are reserved in M0/M1; adapters ship only as selected optional profiles with a usable vendor contract; first-party adapter authors use the real ARM64 environment and public SDK; the zero-plugin host stays usable without NVIDIA/Kubernetes polling and an unavailable optional controller cannot take another owner's authority | [ARCH] (NVI §6 L164; COV §5 L146) |

#### 3.31.10 Future families FP-01..FP-04 and confidential extension points (supplements §3.20.2)

| Rule | Tag |
|---|---|
| FP-01..FP-04 extend existing provider/broker contracts, add no mandatory CP-024+ packages, kernel services or ordinary-S3 dependencies; M0/M1 reserves their boundaries and documents extension points, authority/lifetime types, failure semantics and readiness fixtures against implemented primitives only; services ship at their FF/A1-A3 gates with no mandatory core AI engine | [ARCH] (CPD intro L13; FPC §1 L17; MKT intro L13; COV §5 L142; FUTURE-FEATURES.md intro L21) |
| Interactive retrieval, RAG and inference KV-cache use their own typed service contracts, never artificial PUT/GET callbacks or privileged web servers; FP-01..FP-04 are broker facades and provider algorithms, not new core databases, vector or inference engines or schedulers; rebuild/reindex is an explicit operation, never automatic on plugin change | [ARCH] (MKT §9 L460, L473; FPC §1 L15; FPC §2 L44) |
| FP-01 manifests declare operation ID/version, request/result/stream schemas, scopes, configuration schema, execution class, limits, deadlines, cancellation, retry/idempotency and errors; a shared authenticated gateway dispatches only published operations; tenant installation never registers URLs, sockets or listeners, overrides S3 or `/v1/auth`, or treats a namespace header as authority; the broker-derived context carries principal, namespace, resource references, profile, installation/binding/configuration generations, action, operation ID, deadline, budget, grants and cancellation token; each step gets only the capabilities it needs; streams stop releasing at their documented boundary after revocation | [ARCH] (FPC §3 L48, L50, L52; MKT §9 L464) |
| FP-02 ingestion uses `object.committed`, metadata/ACL/delete/retention events, `job.requested` and `schedule.tick`; each derived record names namespace, immutable source version and range, event revision, extraction/model configuration, embedding space, index generation and binding generation; an event ID is an idempotency key, never a grant; `DerivedIndexProvider` offers plan/build, inspect, pause/resume/cancel, checkpoint, catch up, reconcile, publish, query, retire; late workers are fenced with generations and tombstones; readiness states are building, catching up, ready, degraded, incomplete, failed; candidate IDs are untrusted until the authority resolves version, ACL, deletion state, binding and output grant; cached results keep full restrictive lineage | [ARCH] (FPC §4.1 L60-L66; FPC §4.2 L70-L74) |
| FP-03 `ContextCacheProvider` offers bounded lookup, reserve/stage, write, publish, batch/range read, pin/renew/release, invalidate/evict, transfer completion and status; uncommitted entries are invisible; the compatibility descriptor (model weights/adapter, tokenizer/prefix, positions, attention/RoPE, KV layout/dtype/quantization, parallelism/sharding, runtime version) must match or the lookup misses; platform-derived entries carry broker-verified provenance; a cache acknowledgement is never an S3 durability receipt; the NVIDIA cache adapter boundary is reserved only, with no CMX/DOCA Memos claim; S3 compatibility does not establish CMX compatibility | [ARCH] (FPC §5 L86-L98; MVP §19 L1406) |
| FP-04 `DatasetPreparationProvider` wraps scoped catalog, snapshot, pin, job, placement and reservation primitives; large revisions use manifests and bounded transactions; it cannot publish incomplete revisions, grant stale access or hold reservations in adapter or nv-stx-lb memory | [ARCH] (FPC §6 L104; MKT §9 L467) |
| A namespace query/cache profile cannot activate ingestion, bypass a disabled bucket binding or read every tenant bucket; installation does not make a bucket queryable; asynchronous ACL/delete propagation is reconciliation, never permission to serve stale entries; current source/version/binding rights filter candidates before snippets, scores, rerankers, models or results; optional services impose no invocation on ordinary S3 requests when unselected | [ARCH] (FPC §2 L30, L42; MKT §9 L471; COV §6 L174) |
| Only the three existing extension classes exist for future services; every profile uses the signed configuration descriptor API (types, enums, bounds, increments, defaults, secrets, scoped choices, validation, field permissions, desired/effective generations); connector manifests declare actual operations (enumerate, snapshot, incremental changes, upsert, delete, query, conditional publication, reconciliation) and destination version/idempotency/consistency limits, reusing destination grants, secret references, delivery jobs and checkpoints | [ARCH] (FPC §2 L28, L36; FPC §3 L54) |
| FP-01 builds on the built-in router/schema engine, CP-023 configuration/discovery and the broker/provider ABI (CP-021 owns S3-specific mapping); FP-02 uses CP-019 catalog/snapshot/changefeed facades and core outbox/jobs/pins with routes `N/vector-indexes`, `N/vector-queries`, `N/rag-queries`; FP-03 (`N/context-caches`) uses scoped buffer/transfer leases, CP-013, CP-014 and CP-015 with no cross-namespace cache sharing or automatic inference-engine dependency; FP-04 uses CP-002 inventory, CP-019 snapshot/catalog, pins, CP-013 placement and job/resource leases with separate membership, readiness and capacity contracts; query/RAG and inference-cache services use admitted typed operations, and every source stays subject to its enabled binding, current ACL/release state and grants | [ARCH] (CPD §7 L287-L292) |
| PDK templates generate contracts, configuration descriptors, scenario drivers and capability declarations, and each service template demonstrates build, install, configure, invoke, trace, debug and rerun; FP acceptance 1: two namespaces with identical inputs share no customer entries, references, hit disclosure or usable transfer handles | [ARCH] (FPC §8 L158, L164) |
| Cache/index packages declare supported representations and cannot silently require an unselected transform or data KMS; generic `job.requested` or `state.private` never permits arbitrary metadata publication, identity grants, eviction of retained data or raw disk/SQL/RDMA operations | [ARCH] (FPC §2 L40; FPC §7 L152) |
| Reserved routes `N/vector-indexes`, `N/vector-queries`, `N/rag-queries`, `N/context-caches`, `N/datasets`, `N/dataset-preparations`, `N/resource-reservations` go live only with the qualified feature and create no M1 dependency, namespace database or service instance | [ARCH] (ADMIN §9.6 L352-L354; FUTURE-FEATURES.md §FF-012 L124) |
| FF-015 S3 Select is a CP-021 adapter plus an FP-01 query provider; FF-018 CORS/browser POST is a CP-021 extension with no content callback; FF-021 OIDC/SAML/MFA adapters extend the `AuthenticationProvider` family; ADC-004 KV cache ships at A3 after runtime/vendor/hardware qualification; future vector-DB export relies on stable events, version IDs, secure extraction and delete/ACL propagation | [ARCH] (FPC §7 L130, L133, L146; COV §6 L183; MVP §22 L1622) |
| The confidential layer reuses this broker, hooks, binding/job/receipt schemas and trusted provider interfaces and adds admission and protected execution; its policy/admission/export extensions are stage-bound COV entries, not M1 requirements; baseline M1 delivers the seams and C0 may run alongside M0; confidential hardware qualification is a separate phase gate | [ARCH] (CONF preamble L9, L11; CONF §1.4 L80; MVP §1 L30) |
| Baseline transforms remain optional (raw records allowed); the confidential profile requires qualified encryption before data leaves protected execution, with compression and dedup still optional; unavailable required confidential processing fails without plaintext fallback; baseline adapters stay in process on the fast path with no extra network hop inside one trust boundary; confidential adapters never bypass isolation, locking, retention or durability checks | [ARCH] (CONF §1 L17-L21; CONF §1.3 L60, L74) |
| The three extension classes persist in the confidential layer; required product-service and data-path providers never become owner-disableable bucket features; ciphertext-only providers keep bounded opaque interfaces; signatures and receipts never prove authorization, durability or confidentiality | [ARCH] (CONF §1.3 L76; CONF §14 C3 L557) |
| C1 entry needs the qualified M0-M3 baseline and its M1 seams; the C1 handoff includes the broker/hook contract, package/provider identities, installation approval, binding generations, jobs, receipts, output lineage and encryption-profile references, and authors keep the same SDK; a changed encryption provider means a new bucket and copy, a changed trust class a new namespace; the same install/enable API carries confidential-admission status and unavailable-artifact errors never widen grants or replay disabled bindings; C8 lists exact confidential-qualified packages and providers | [ARCH] (CONF §14 C1 L533-L537; CONF §14 C6 L585-L587; CONF §14 C8 L605) |
| Before plaintext or key release, admission covers runtime, package/provider/dependency/model digests, configuration policy, recipient and transfer path; tenant installation and bucket-owner activation never override confidential namespace-owner policy; export grants (versions, purpose, destination, recipient, lifetime) cannot be bypassed by installation or activation; scoped restore cannot revive revoked software or bindings | [ARCH] (CONF §14 C2 L547; COV §9 L226-L228) |
| Derived records carry namespace identity, version lineage, ACL and retention constraints; plain S3 clients are never shown as confidential destinations; the import path reads raw records directly when no source transforms exist and otherwise decodes with the source's providers; provider changes warn and failures surface as ordinary read/write/import errors | [ARCH] (CONF §5.8 L286-L290; CONF §15.3 L635-L637) |
| The M3-to-C1 handoff records baseline API/format versions, conformance fixtures, measured performance, hardware inventory, namespace ownership model and extension interfaces; C1 freezes versioned `EncodedStore`, `TransformProvider`, `MetadataAuthority`, `KeyProvider`, `AttestationProvider`, `AdmissionPolicy`, `EndpointIdentity`, `FreshnessProvider`, broker and record schemas | [ARCH] (CONF §15.4 L641; COV §10 L240) |

#### 3.31.11 API coverage obligations

| Rule | Tag |
|---|---|
| Every capability ships discovery, configuration, use, status and lifecycle APIs in the same release; administrative HTTPS, S3, typed RPC/provider contracts, scoped streams and the local developer machine API stay distinct surfaces | [ARCH] (MKT intro L7; CPD intro L7) |
| MKT defines execution and packaging contracts and CPD assigns the CP workstreams; MKT owns hooks, sandboxing, distribution and tooling, ADMIN the roles, resource APIs, limits and billing | [ARCH] (COV §1 L13; CPD intro L5) |
| Internal/provider APIs are versioned typed Rust/RPC contracts with declared vendor C ABI/FFI boundaries and tested capabilities, ownership, lifetime and failure semantics; register rows link to actual OpenAPI operation IDs, wire compatibility entries, event schemas or provider/SDK symbols and tests; the coverage manifest maps stable feature IDs to them; internal typed APIs are tested for ownership, cancellation and failure without exposing unsafe primitives | [ARCH] (COV §1 L22; COV §3 L73; ADMIN §10 L374, L376) |
| Every CP row inherits list/detail/discovery, schema/configuration, health/status, audit/events and lifecycle operations from the installation and binding APIs; algorithms stay typed internal calls, not per-chunk REST; shared-only infrastructure, unchanged namespace ownership, safe worker/device grants and warning-only changes apply to every row | [ARCH] (COV §4 L97, L125) |
| API-P01 binding detail exposes order, modes, budgets, required receipts and the resolved pipeline over published Rust/RPC hook contracts (M1 initial hooks, M2 streaming/final composition); API-P02 `POST N/objects/resolve` returns a scope-bound non-authorizing `object_ref` and dispositions never bypass required receipts or retention (M1 initial state, M2 full quarantine); API-P03 representations; API-P04 common `N/jobs`, `N/schedules`, `N/destinations`, `N/delivery-policies` with worker claim/heartbeat/checkpoint/completion as typed service RPC; API-P05 typed registered-window lease/map/submit/complete/fence contracts, never unrestricted rkeys/MRs/pointers; long work returns `/v1/operations/{operation_id}` or `N/jobs/{job_id}` | [ARCH] (COV §5 L131-L135; COV §6 L157) |
| Common package APIs accept unsigned native Rust builds only under the development epoch; precompiled ARM64 payloads carry manifest/schema/SBOM/provenance, production signatures and exact CPU/OS/BSP/ABI/dependency requirements; final upload verification only stages | [ARCH] (COV §5 L136-L137; COV §3 L81) |
| Every CP owner maintains its API-COVERAGE row and executable contract fixtures; quarantine, workflow replay, derived representations/lineage, publisher vetting and local developer operations need callable contracts even when not CP packages; API completeness is a release gate verified against OpenAPI, RPC/provider schemas and the local tooling contract | [ARCH] (CPD §5 L202; CPD §6 L244) |
| Plugin framework stages in the register: M0 empty-host/install seam, M1 framework, M2 advanced execution, M3 scale; API-B31 versioned persisted schemas, typed provider manifest, capability negotiation and unknown-requirement rejection are frozen at M0 and maintained through M1-M3 and C1 | [ARCH] (COV §2 L61, L63) |
| `AuthenticationProvider` modules return issuer, stable subject, realm, assurance and expiry evidence; superadmins admit provider code and tenant administrators configure approved providers only for their realm, never through bucket bindings | [ARCH] (COV §3 L89) |
| Hook selection and invocation, execution workers and native transfers, and developer tooling are separate API surfaces: owners configure only permitted installed hooks while the broker derives scope and the kernel owns release; worker RPC is service-authenticated; the developer machine API backs `nv-stx-plugin`, and host unit results never satisfy physical-card integration | [ARCH] (MKT §9 L332, L336-L337) |

### 3.32 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). SEAM-19 §3.28 defines the profiles, the host classes and when "a BlueField
exists"; this subsection does not redefine them. It lists how each BlueField-only statement of this seam reads in
`generic-host`, and it adds the CP-015 and CP-010..CP-012 rules the profile needs. Every `bluefield` rule stays as
written: the generic profile adds rules and never relaxes one.

- **Status** [ARCH] (MVP §24 L1780). A `generic-host` node is not deployable, and records no generic-host evidence,
  until D35 item 2 lands (SEAM-19 §3.28). Until the operator decides D35.2, `generic-host` is for development and
  test only (MVP §24 L1776).
- **"Card" means "node".** In `generic-host`, this seam's "card" (card-local `development enable`, per-card warm
  pools and callback limits, card verification) means the generic host, as SEAM-19 §3.28.1 reads its own §3.
- **No NVIDIA code** [ARCH] (MVP §24 L1775; SEAM-19 INV-DEP-58). A `generic-host` artifact contains no
  `nv-stx-nvidia*` crate, no CP-015, no NVIDIA shim and no DOCA library, on either architecture. CP-010..CP-012
  appear only as their portable software providers, built without the DOCA engine feature (OD-EXT-31 (a)). A generic host gets no
  SEAM-26 NVIDIA adapter (SEAM-19 §3.28.1).

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §2 "native ARM64 Rust processes"; §3.4 manifest `target` (`bsp[]`, `doca?`, `cards[]`); §3.5 "ELF64 aarch64" layout; V6 (SEAM-19 step 5); CT-EXT-08 | As written | Native Rust processes of the artifact's triple, x86_64 or aarch64. The manifest names its profile and triple, the ELF checks are keyed by the triple, and installation refuses an artifact of the other profile (SEAM-19 §3.28.2, INV-DEP-58; CT-DEP-71, CT-DEP-72) [PROPOSED, D35 item 2]. BSP, DOCA and card constraints have no subject on a generic host |
| §3.19.3 link-mode row: CP-015 among the `static` "Mandatory DEV-0 foundation" providers | As written (marked): CP-015 is `static` and optional | CP-015 is absent (rule below). No RDMA, DOCA or cuObject provider is registered (SEAM-09 §3.19) |
| §3.19.3 CP-010, CP-011 and CP-012 `cdylib` rows | As written | Absent until D35 item 3, because all three depend on `nv-stx-nvidia` today (rule below). CP-009 has no NVIDIA dependency |
| §3.19.3 benchmark inputs (BF3 DOCA Compress, DOCA AES-GCM on the fsp01 stack); OD-EXT-25 | As written | No DOCA path exists. LZ4 and AES-GCM run in the software providers (rule below), measured per architecture |
| §3.19.3 "M0 measures ... `cdylib` dispatch ... on the BF3"; OD-EXT-03 | As written (marked) | The BF3 measurement is NOT_AVAILABLE and is re-scoped to generic hosts, on x86_64 and aarch64. A generic figure is generic-host evidence and never a BF3 result (MVP §24 L1777) |
| §3.21 sandbox, "qualify on BF3 kernel 6.8.0-1030-bluefield" | As written | Qualified on each generic host's own kernel and architecture: the sandbox CTs run on real x86_64 and arm64 kernels, and the AppArmor restriction on unprivileged user namespaces is checked where the OS has it (XO ruling R-I) [PROPOSED] |
| §3.30 defaults "measured on the BF3" (OD-EXT-14); §8 empty-plan target on BF3 Arm cores, BF3/BF4 benchmark profiles, fsp01 envelope | As written | Measured per host class (SEAM-19 §3.28.1). A generic figure never stands in for a BlueField figure |
| §3.31 "one deployment target (native ARM64 Linux Rust)" and the ARM64 target, SDK and payload rows | As written (marked) | One deployment target per (profile, architecture): `bluefield` aarch64; `generic-host` x86_64 or aarch64 [ARCH] (MVP §24 L1775). Still one Rust SDK, one signed-artifact workflow and one package contract, with no second engine or component format |
| §3.31 "The PDK requires an actual qualified BF3/BF4 card"; INV-EXT-68; CT-EXT-72 | As written (marked); card integration evidence unchanged | A PDK run on a generic host is generic-host evidence only. It is never card evidence, nor plugin integration evidence for BlueField [ARCH] (MVP §24 L1777). A virtual EC2 instance carries `virtualized-host` (SEAM-19 §3.28.4) |
| §3.31 NVIDIA adapter, `SoftwareIntegrationDescriptor` and vendor-library rows; INV-EXT-66 | As written | None on a generic host. INV-EXT-66 holds: no core path needs them |
| §3.19.6 attestation providers (0.18) | `nv-stx-attest-bf3`: the verifier half; the collector after SEAM-13's BMC probe gate (CT-ID-04). No TPM provider | `nv-stx-attest-tpm`, both halves (pure-Rust TPM 2.0 collector, NitroTPM included; qualify in M0). No BF3 provider [PROPOSED] |
| §9 stage table and fsp01 limits | As written; card rows unchanged | A re-targeted work package adds a generic-host row and keeps its card row, and BlueField `NOT_AVAILABLE` rows stay open [ARCH] (MVP §24 L1777, L1779; SEAM-19 §3.28.5) |

**CP-015 in generic artifacts** [ARCH] (MVP §24 L1775; SEAM-19 INV-DEP-58). CP-015 stays `static` and optional. It
is in no `generic-host` artifact, on either architecture, and its absence never blocks a generic node's startup or
readiness. "Mandatory DEV-0 foundation" in §3.19.3 applies to the other providers of that row.

**CP-010, CP-011 and CP-012 split** [PROPOSED, D35 item 3]:
- **Today.** All three depend on `nv-stx-nvidia` unconditionally and are `targets = ["card"]` (their
  `Cargo.toml`). So until item 3 lands, a generic host has no compression, no encryption at rest and no erasure
  coding.
- **The split.** Each becomes a portable software provider with no `nv-stx-nvidia` dependency, plus an optional
  DOCA engine. The mechanism is OD-EXT-31.
- **Interchangeable records** [ARCH] (MVP §24 L1775). Each engine reads the other's records to the identical
  plaintext, under the same record format and representation tag. Byte-identical output is required only where
  the transform is deterministic for the same inputs [PROPOSED]:
  - CP-011 AES-GCM, for the same key, nonce and AAD;
  - CP-012 Reed-Solomon, for the same parameters.

  It is not required for CP-010 compression, whose encoder output is not unique (an LZ4 stream may differ between
  encoders and still decode the same).
- **On a BlueField, the DOCA engine is pinned and fails closed** (XO ruling R-J). The engine is selected explicitly
  in the provider profile. If the pinned engine is unavailable, the provider fails (`EXT_PROVIDER_UNAVAILABLE`)
  and never switches engine silently (INV-EXT-39). Golden vectors prove interchangeability in both directions:
  each engine decodes the other's records, and for CP-011 and CP-012 the outputs are byte-identical for the same
  inputs.
- **Generic artifacts carry no engine** [ARCH] (MVP §24 L1775).
- **Software CP-011 comes first** [ARCH] (MVP §24 L1780; XO ruling R-B). No DEV-0 exit row that involves data at
  rest is graded on a generic host before the software CP-011 provider exists. Until then a generic host runs host
  facts and the toolchain only, on synthetic data labelled `no-encryption-at-rest`.

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-EXT-01 | Tenant or bucket-plugin code is never loaded into the address space of nv-stx-lb, nv-stx-storage, nv-stx-kms or nv-stx-agent; bucket plugins run only as `SandboxedWorker` or `RemoteWorker` | [ARCH] (MVP §4 L302; MKT §5 L184; MKT §17 L773) | CT-EXT-20 |
| INV-EXT-02 | No provider of any class is hosted inside nv-stx-agent [ARCH] (CPD intro L31; ADMIN §1.1 L44); the agent never links `nv-stx-extension` and reaches provider processes only through the `nvpv/1` codec in `nv-stx-extension-api` [PROPOSED] (SEAM-01 §3.3, INV-WS-09) | [ARCH] + [PROPOSED] as marked | CT-EXT-01, CT-EXT-20 |
| INV-EXT-03 | A zero-plugin host boots and stays manageable, reports zero installations, creates no dummy provider and needs no CP provider, TiKV/PD, data disk, RDMA or marketplace | [ARCH] (MVP §20 L1416-L1418; CPD §1 L35) | CT-EXT-01 |
| INV-EXT-04 | Installation, staging or distribution never activates a bucket binding; `automatic_bucket_activation` is always `false` | [ARCH] (MKT §4 L138; MVP §15 L1035, L1053; DIST §5 L133) | CT-EXT-10 |
| INV-EXT-05 | Unknown required manifest features, capabilities, profiles, descriptor features, RPC/ABI feature bits or critical extensions cause rejection; nothing is stripped and no weaker implementation is selected | [ARCH] (MKT §9 L493; MVP §4 L333; PCFG §2 L23) | CT-EXT-03, CT-EXT-21 |
| INV-EXT-06 | Production admission rejects unsigned and development-only artifacts; unsigned acceptance happens only under the local mode epoch, taken from the host's local mode record, never from a package, request or console flag | [ARCH] (ADMIN §9.5 L344; ADMIN §1.3 L72; DIST §2.1 L51) | CT-EXT-04, CT-EXT-58 |
| INV-EXT-07 | In both modes digest, layout, target/CPU/OS/BSP/ABI/dependency, capability-ceiling and quota checks run | [ARCH] (ADMIN §9.5 L344; PDE §3 L62; CPD intro L23) | CT-EXT-04, CT-EXT-08 |
| INV-EXT-08 | A partial or unverified package is never executed; verification covers the complete manifest and payload | [ARCH] (ADMIN §5.2 L202) | CT-EXT-05 |
| INV-EXT-09 | The card runs no Cargo, compiler, build hook or install script; `.crate`, `.rlib`, checkouts and mutable build commands are rejected | [ARCH] (PDE §5 L105; PDE §3 L62; ADMIN §5.2 L196; DIST §1 L23) | CT-EXT-05 |
| INV-EXT-10 | C/C++ plugin-owned worker packages are rejected; native dependencies are admitted only when declared and separately qualified | [ARCH] (MVP §18 L1362; MVP §20 L1521) | CT-EXT-06 |
| INV-EXT-11 | Author crates use `#![forbid(unsafe_code)]`; an unsafe exception exists only through explicit system qualification, never through tenant installation or bucket binding | [ARCH] (MKT §5 L178-L180; CPD intro L19) | CT-EXT-06 |
| INV-EXT-12 | Disable, revoke, remove and drain/cancel never depend on plugin callbacks, worker health, valid stored settings or a present release | [ARCH] (PCFG §3 L79; MKT §9 L324; ADMIN §1.1 L40) | CT-EXT-12 |
| INV-EXT-13 | A revoke fences promptly, is inherited by every child installation and binding, cannot be undone by a child, and cannot be bypassed by replaying an earlier enable; re-admission is a new generation | [ARCH] (ADMIN §5 L172; MVP §15 L1053) | CT-EXT-13 |
| INV-EXT-14 | Effective capabilities are the intersection of manifest, platform, tenant ceiling, namespace policy, binding and hook mask; no input can add a capability | [ARCH] (MKT §4 L155; MKT §9 L493; MVP §15 L1045) | CT-EXT-16 |
| INV-EXT-15 | Every broker operation derives its namespace context from kernel authority; a plugin cannot select or widen tenant, namespace, bucket or binding | [ARCH] (MKT §3 L84, L116; MKT §4 L155) | CT-EXT-17, CT-EXT-33 |
| INV-EXT-16 | A plugin `Continue` is never a permission grant, and no plugin success overrides a denied core operation | [ARCH] (MKT §9 L412; MVP §20 L1492; CPD §3 L135) | CT-EXT-18 |
| INV-EXT-17 | No plugin callback, worker RPC or remote policy RPC runs while a metadata commit transaction is open | [ARCH] (MVP §9 L596; CPD §2 L79; MKT §9 L432) | CT-EXT-22 |
| INV-EXT-18 | Every required gate must succeed for the exact candidate before release; one success cannot release a candidate with another required gate pending, denied or revoked; a required gate never fails open | [ARCH] (MVP §20 L1509; MKT §14 L679; MKT §6 L226) | CT-EXT-23 |
| INV-EXT-19 | An enabled required hook with no admitted runtime rejects or queues under its declared policy and never disappears from the plan | [ARCH] (CONF §14 L557) | CT-EXT-24 |
| INV-EXT-20 | Receipts are minted only by the broker with authorship from the worker session; reuse requires exact match of content, relevant metadata, coverage, namespace, binding, policy and engine versions; there is no cross-customer verdict cache | [ARCH] (MKT §6 L237; MKT §7 L263) | CT-EXT-25 |
| INV-EXT-21 | Release state changes only through a validated receipt plus an authorised policy transition; disabling or removing a scanner never marks pending or malicious versions clean; a disposition cannot forge a verdict or undo a legal hold | [ARCH] (MKT §7 L259-L261; MKT §9 L334, L342) | CT-EXT-26 |
| INV-EXT-22 | The data-serving execution worker enforces enabled gates for the current binding generation before issuing usable transfer authority; an nv-stx-lb check alone never suffices | [ARCH] (MVP §9 L613; MKT §12 L610) | CT-EXT-27 |
| INV-EXT-23 | `get.admit` completes before plaintext release or direct RDMA authorisation; no success header is emitted ahead of a failing whole-object gate | [ARCH] (MKT §6 L203, L206; MKT §8 L275) | CT-EXT-28 |
| INV-EXT-24 | Asynchronous hooks and after-commit jobs never veto or reverse an acknowledged operation | [ARCH] (MVP §9 L597; MKT §6 L220) | CT-EXT-29 |
| INV-EXT-25 | No plugin code runs on an RDMA/DOCA progress or completion thread | [ARCH] (MVP §20 L1524; MKT §6 L207; MKT §12 L610) | CT-EXT-30 |
| INV-EXT-26 | Derived outputs and mutations are proposals; the kernel rechecks authority, policy, quotas, fencing, locks, retention and durability before any effect | [ARCH] (MKT §9 L412; MVP §20 L1494) | CT-EXT-31 |
| INV-EXT-27 | Every read path of a derived object (S3 GET/HEAD/COPY source, accelerated and cuObject authorization, search, downstream jobs) calls `LineageGuard`; independent publication needs a separate audited release | [ARCH] (MKT §8 L269; MKT §6 L242; MKT §14 L677) | CT-EXT-32 |
| INV-EXT-28 | No binding state, receipt, lineage, cache entry, checkpoint or job ever references or is reused by another namespace | [ARCH] (MVP §20 L1511; MKT §4 L157; MVP §6 L490) | CT-EXT-33 |
| INV-EXT-29 | A worker process never changes tenant/namespace authority: the old process is terminated and a fresh one started, with grants and DMA fenced before buffers are reclaimed | [ARCH] (MVP §4 L312; PDE §5 L109) | CT-EXT-34 |
| INV-EXT-30 | Worker death, cancellation, timeout, debugger pause or binding revocation never authorizes freeing or reusing memory still reachable by an outstanding device operation | [ARCH] (MKT §5 L188; MKT §12 L612; PCFG §7 L213) | CT-EXT-35 |
| INV-EXT-31 | Workers receive no raw XFS path, TiKV session or credential, root key, unrestricted device, shell, Docker socket, metadata service or unfiltered egress | [ARCH] (MKT §14 L675; MVP §6 L387) | CT-EXT-36 |
| INV-EXT-32 | A handle grants only its operation, scope and lifetime, is meaningful only in its session, reveals no native address, MR or rkey, and a metadata hook never receives a body handle | [ARCH] (MKT §5 L184; MKT §9 L412, L414) | CT-EXT-37 |
| INV-EXT-33 | A stale, cancelled or replaced worker cannot publish: the job fence is checked inside the publication transaction | [ARCH] (MKT §16 L716) | CT-EXT-38 |
| INV-EXT-34 | Post-commit events are delivered at least once; duplicate and out-of-order events converge without extra logical outputs through the idempotency key | [ARCH] (MVP §20 L1509; MKT §10 L499; MKT §17 L748) | CT-EXT-39 |
| INV-EXT-35 | Output events have bounded fan-out and hop count, cycles are rejected and generated prefixes are excluded by default | [ARCH] (MVP §20 L1509; MKT §10 L501) | CT-EXT-40 |
| INV-EXT-36 | Committed required jobs are never silently dropped; a consumer behind retained history becomes explicitly suspended or incomplete | [ARCH] (MKT §12 L622; FPC §4.1 L64) | CT-EXT-41 |
| INV-EXT-37 | Plugin and job authority never lives only in nv-stx-lb; cancellation is durable and an LB restart neither erases state nor revives a cancelled job | [ARCH] (MVP §17 L1199) | CT-EXT-42 |
| INV-EXT-38 | With no enabled binding the request takes the cached empty plan: no worker RPC, body copy, allocation of a worker or marketplace lookup; core S3 operations and safety functions never depend on an unrelated bucket package | [ARCH] (MKT §12 L600; MKT §16 L716; MVP §20 L1483) | CT-EXT-43 |
| INV-EXT-39 | A selected but missing or failed provider yields an explicit error (`EXT_PROVIDER_MISSING` when absent, `EXT_PROVIDER_UNAVAILABLE` when failed), never a silent `none`, raw fallback, weaker algorithm or weaker protection | [ARCH] (MKT §1 L48; MVP §10 L619; MVP §11 L756; ADMIN §5 L180) | CT-EXT-44 |
| INV-EXT-40 | Unselected optional providers need not be installed and never block readiness; `none` invokes no provider and makes no KMS call | [ARCH] (MKT §9 L418; MVP §10 L659; CPD §1 L47) | CT-EXT-45 |
| INV-EXT-41 | Trusted data-path providers are called directly or in batches, with no per-chunk RPC, cross-process copy or per-byte virtual dispatch | [ARCH] (MVP §4 L302, L343; MKT §3 L80) | CT-EXT-46 |
| INV-EXT-42 | Provider activation requires a verified release, supported family ABI, digest within the provider profile and above its security floor, and an admitted host; tenant approval never confers trusted-provider status | [ARCH] (MVP §20 L1448; MKT §3 L82; MKT §9 L418) | CT-EXT-47 |
| INV-EXT-43 | A provider signature or success receipt never substitutes for durability, isolation or authorization qualification | [ARCH] (MVP §20 L1440; MKT §17 L755; MKT §16 L728) | CT-EXT-48 |
| INV-EXT-44 | Every plugin change returns the exact warning text through console, API and CLI without a confirmation step, and adds no historical scan, migration, rollback, old-version retention or history-based blocker | [ARCH] (MVP §20 L1452-L1458; MKT §9 L477-L479) | CT-EXT-49 |
| INV-EXT-45 | Every plugin and provider exposes a configuration descriptor; a configless one exposes an empty object schema with `additionalProperties: false` | [ARCH] (PCFG §1 L11; MKT intro L9) | CT-EXT-50 |
| INV-EXT-46 | Configuration validation (SEAM-17 engine, consumed here) uses exact decimal/rational arithmetic, never binary floating point, never rounds onto a step, preserves hidden fields and returns no secret value anywhere | [ARCH] (PCFG §2 L46-L50; ADMIN §5.1 L188; MKT §9 L316) | CT-EXT-50 |
| INV-EXT-47 | Configuration callbacks are bounded and side-effect free, cannot mutate configuration, grant permissions or fetch arbitrary network resources, and an unavailable callback reports unavailable | [ARCH] (MKT §9 L318; PCFG §4 L91, L93) | CT-EXT-51 |
| INV-EXT-48 | Immutable descriptors stay inspectable from the admitted artifact while workers are stopped or unhealthy | [ARCH] (MKT §9 L312; CPD §4 L169) | CT-EXT-52 |
| INV-EXT-49 | Tenant templates are scope-neutral and cannot carry a namespace's secret, destination or resource reference to another namespace | [ARCH] (MKT §9 L320; PCFG §5 L103) | CT-EXT-53 |
| INV-EXT-50 | No plugin supplies console code (JavaScript, HTML, executable widgets) or runs its own HTTP server, listener or route | [ARCH] (MKT §9 L322; PCFG §1 L13; ADMIN §9.6 L350; CPD §2 L77) | CT-EXT-54 |
| INV-EXT-51 | Authentication providers run outside the management host process, are never bucket hooks, cannot replace reserved login/recovery routes, and their output never changes broker-owned session scope or grants | [ARCH] (ADMIN §3.1 L112-L114; MKT §9 L438; MVP §20 L1426) | CT-EXT-55 |
| INV-EXT-52 | Restore applies current revocation and security floors, preserves owner-disabled state, keeps unavailable processing suspended and never substitutes unverified code or revives revoked execution | [ARCH] (MVP §14 L999; CPD §6 L265; CONF §14 L567) | CT-EXT-56 |
| INV-EXT-53 | No bucket-plugin toggle can disable required backup, audit, authorization, storage, retention or isolation; there is no tenant-installed plugin that its bucket owner cannot disable | [ARCH] (MVP §1 L24; MKT §4 L165; CPD §1 L53) | CT-EXT-57 |
| INV-EXT-54 | Development mode cannot be enabled by the console API, a package, plugin configuration, a tenant or bucket binding or `/dev/v1`; an epoch change invalidates development-verified state | [ARCH] (ADMIN §9.5 L332; DIST §2.1 L51, L55) | CT-EXT-58 |
| INV-EXT-55 | No hook, mutation or application effect runs on TLS early data before handshake completion | [ARCH] (MVP §18 L1305) | CT-EXT-59 |
| INV-EXT-56 | NVIDIA integration adapters are admitted only by system authority; no adapter infers hardware authority from a bucket binding or tenant installation; there is no generic vendor-command proxy | [ARCH] (ADMIN §9.7 L362; ADMIN §9.3 L307) | CT-EXT-60 |
| INV-EXT-57 | Reserved FP-01..FP-04 methods and routes report unsupported until their stage ships; nothing returns placeholder success | [ARCH] (CPD §7 L294; COV §5 L150) | CT-EXT-61 |
| INV-EXT-58 | First-party packages use the same public SDK, tools and runtime API as independent authors; there are no undocumented host functions | [ARCH] (MKT §9 L390; MKT §15 L708; PDE §7 L153) | CT-EXT-62 |
| INV-EXT-59 | A worker session is bound to one `(binding, binding_generation)` and to the release digest of the executable the supervisor launched | [PROPOSED] | CT-EXT-34 |
| INV-EXT-60 | Worker egress happens only through the broker's `egress_request`; redirects are followed only within the same egress grant (SEAM-12 `EgressGrant`, §3.24) | [PROPOSED]; redirect rule [ARCH] (CPD §3 L97) | CT-EXT-63 |
| INV-EXT-61 | Plugin self-reported usage is advisory; billable plugin usage comes from trusted broker/scheduler counters | [ARCH] (ADMIN §7 L233) | CT-EXT-64 |
| INV-EXT-62 | Plugin logs, traces, outputs and model responses are untrusted data; they cannot change grants or instruct the host to acquire credentials | [ARCH] (MKT §14 L675; PDE §5 L123) | CT-EXT-36 |
| INV-EXT-63 | Removing any plugin, CP-023 included, never removes the built-in management API, node authentication, generic system-package configuration or plugin lifecycle needed to reinstall it | [ARCH] (MVP §1 L14, L28; ADMIN §1 L17) | CT-EXT-01 |
| INV-EXT-64 | Planner, policy and backup providers (CP-005, CP-013, CP-016, CP-017, CP-018) return scoped proposals or typed decisions only; none receives deletion, publication or grant authority, and the kernel validates their bindings and generations at use | [ARCH] (MVP §4 L318; MVP §5 L353; MVP §10 L746; MVP §13 L977; MVP §14 L997) | CT-EXT-68 |
| INV-EXT-65 | Plugin-supplied latency or backlog inputs influence routing cost only; they never override eligibility, force sticky sessions or route work to an executor lacking the required binding generation or provider version | [ARCH] (MVP §12 L818; DIST §5 L136) | CT-EXT-69 |
| INV-EXT-66 | NVIDIA adapters are optional: the core never installs or starts vendor services, zero-plugin management needs none, no adapter grants tenant hardware authority, and no adapter adds cross-namespace dedupe, shared customer cache entries or unscoped database access | [ARCH] (MVP §3 L212-L214; NVI §5 L158) | CT-EXT-60, CT-EXT-70 |
| INV-EXT-67 | A cache hit, event ID, candidate ID or NIXL descriptor is never a grant; current source, version, binding and destination rights are rechecked before any content or context is released | [ARCH] (FPC §4.1 L60; FPC §4.2 L72; NVI §2 NVI-14 L107; COV §6 L174) | CT-EXT-71 |
| INV-EXT-68 | No VM, emulated card, laptop runtime, in-memory database, mock or host-only unit result is reported as plugin integration evidence, and no single-card result is reported as multi-card RDMA or failure-domain evidence (unchanged for `bluefield`; a generic-host result is generic-host evidence only, never card or plugin integration evidence for BlueField, §3.32) | [ARCH] (MVP §1 L22; MVP §3 L240; PDE §1 L11-L13; MKT §11 L553; MVP §24 L1777) | CT-EXT-72 |
| INV-EXT-69 | No public API creates receipts, publishes objects or accepts raw privileged arguments for an internal algorithm; internal algorithms are reached only through typed versioned provider contracts and public status/configuration resources | [ARCH] (COV §2 L42; COV §3 L73; ADMIN §9 L265; ADMIN §9.4 L324) | CT-EXT-73 |
| INV-EXT-70 | Every EXT capability ships discovery, configuration, use, status and lifecycle APIs and an API-COVERAGE row in the same release; there are no UI-only features or placeholder-success APIs | [ARCH] (MKT intro L7; CPD §6 L244; COV §5 L150) | CT-EXT-74 |
| INV-EXT-71 | A codec, encryption-provider or encryption on/off change never triggers automatic conversion, re-encryption or legacy-reader retention; an encryption change uses a new bucket and ordinary copy | [ARCH] (MVP §4 L339; MVP §10 L635, L643, L655) | CT-EXT-45 |
| INV-EXT-72 | Required indexes update transactionally with object visibility; plugin-produced indexes are eventually consistent, expose a watermark and never authorize access | [ARCH] (MVP §7 L524; MKT §6 L208) | CT-EXT-75 |
| INV-EXT-73 | Card registration, console association, artifact staging, system or tenant installation and bucket activation are separate authorities; console loss or plugin removal never resets a card to unclaimed | [ARCH] (DIST §3 L96; CPD §2 L74; ADMIN §1.3 L72; FPC intro L9) | CT-EXT-10, CT-EXT-76 |
| INV-EXT-74 | Chunk identifiers and dedup fingerprints exposed outside CP-009 are never unkeyed plaintext content hashes | [ARCH] (CONF §5.2 L202; MVP §10 L633) | CT-EXT-77 |
| INV-EXT-75 | The confidential layer reuses the baseline broker, hooks and binding/job/receipt schemas; every EXT record and message reserves a critical-flagged `extensions` map so those additions need no second framework | [ARCH] reuse (CONF preamble L9; MVP §4 L330); extension map [PROPOSED] | CT-EXT-03 |
| INV-EXT-76 | Receiving and reading one worker frame allocates at most `24 + max_control_body` bytes beyond the session's receive buffer (allocated once per session): the broker reads worker bodies in place, never materializes their `extensions` map, and refuses a message over the 16-entry cap (§3.12.2). Tenant code cannot make the broker allocate in proportion to what it sends | [PROPOSED] (0.13; WP-M0-15 T1-03 OP-4: under prost decoding a 64 KiB `extensions` flood allocated 19.81 × the limit, one entry beside a body-filling string 1.009 ×, a body-filling `bytes` field 1.999 ×) | CT-EXT-84 |
| INV-EXT-77 | The empty-plan path takes no exclusive lock and writes no memory shared between request threads, so its cost does not grow with request concurrency: `plan()` returns `PlanRef::Empty` as a value, and the resolver's hit path reads only the calling thread's map and a shared invalidation epoch. A bound bucket's plan is outside this rule: its `Arc` refcount is shared by requests to that bucket | [PROPOSED] (0.14; WP-M0-15 OP-5: under 0.13 a locked shared map was over 1 µs p99 from 4 threads and an `Arc` of one shared empty plan from 16, on a 64-thread x86_64 builder) | CT-EXT-43 |
| INV-EXT-78 | Until an implementation of `ProcessingAuthority::check_required_receipts` (guard G6) exists, `check_pipeline` (guard G5) refuses every non-empty plan with `EXT_UNSUPPORTED` and passes the empty plan with no lookup, so a plan that needs receipts never publishes without the receipt check (§3.15.1) | [PROPOSED] (0.15; fail closed; implements [ARCH] INV-EXT-18 and SEAM-05 G6 (MVP §9 L596) while G6 is staged) | CT-EXT-85 |
| INV-EXT-79 | The zero-plugin host, whose `plan()` returns the empty plan for every bucket without a lookup, is wired only while no installation or binding can exist on the node; the change that makes a binding creatable replaces it in that same change, and once OD-EXT-35's pin exists its `plan()` refuses a bucket whose pin is not empty (§3.15.1) | [PROPOSED] (0.15; keeps [ARCH] INV-EXT-19: a required gate never vanishes because its runtime is missing) | CT-EXT-85 |
| INV-EXT-80 | An `nvpv/1` host sends no `DISPATCH` on a session until the provider's `HELLO` has passed every check of §3.19.5: the peer account, a release digest equal to the admitted release's, the ABI, no unknown required feature or critical extension, and an expected family. Any failure closes the session with `EXT_PROVIDER_UNAVAILABLE`. A session that timed out or failed is never reused, and an absent or unreachable provider is never replaced by another provider, a default or an in-process path. A failure after a `DISPATCH` was written is reported with effect `unknown`, never `none` | [ARCH] (MVP §4 L292 and §20 L1420: absent or failed functionality is an explicit error; MKT §5 L184: authenticated Unix sockets); the check set [PROPOSED] (0.17) | CT-EXT-87, CT-EXT-88 |
| INV-EXT-81 | An `nvpv/1` reader checks a frame's 24-byte header (magic, version, flags, type, and `length` against the session cap: 64 KiB for `HELLO`, then `max_body`, never above 1 MiB) before it allocates or reads any body byte | [PROPOSED] (0.17; the `nvpv/1` counterpart of INV-EXT-76) | CT-EXT-89 |
| INV-EXT-82 | (0.18) No core crate, core-only artifact or service implements or names a hardware device-attestation format. A format is implemented only by an attestation provider: its verifier half (`nv-stx.attest-verify.v1`, linked only into nv-stx-verifier) and its collector (`nv-stx.attest.v1`, a provider process hosted by nv-stx-agent). Core keeps the vendor-neutral SEAM-13 §3.8 contracts, the challenge and decision wire forms, and SEAM-13's static table from format code to provider and deployment profile (§3.19.6) | [PROPOSED] (operator directive, 3 November 2026: "Make sure any TPM integration is via a plugin"; XO rulings of the same day) | CT-EXT-90, CT-EXT-92 |
| INV-EXT-83 | (0.18) With no attestation provider, admission fails closed. A challenge whose format has no admitted collector answers `EXT_PROVIDER_MISSING`, and a failed collector `EXT_PROVIDER_UNAVAILABLE`. The agent never substitutes another format or collects in-process. The verifier issues no challenge for a format with no linked provider and refuses its evidence (`ID_UNSUPPORTED_EVIDENCE_FORMAT`). A provider that registers a code absent from SEAM-13's table, under another deployment profile, or already held by another provider stops the verifier at start (§3.19.6 item 5) | [ARCH] required provider failure makes affected operations unavailable (MVP §20 L1448); the registration rule is [PROPOSED] | CT-EXT-90 |
| INV-EXT-84 | (0.18) An attestation collector is an untrusted requester. Its answer is opaque evidence that only the verifier worker parses and verifies. It holds no admission, signing or decision authority, no service identity, no TiKV/PD credential and no key except device-resident keys used through the device. On a generic host, its unit alone among nv-stx units reaches the TPM device (§3.19.6 item 4) | [PROPOSED] (SEAM-13 §3.8: `EvidenceSource` is an untrusted requester and cannot decide) | CT-EXT-91 |
| INV-EXT-85 | (0.23) A process that may run in a non-initial pid namespace reads no peer credentials that build rustix's `UCred` (`socket_peercred`, that is `SO_PEERCRED`, or a received `SCM_CREDENTIALS`) unless it has established that it is in the initial pid namespace: the nsfs inode of `/proc/self/ns/pid` equals `PID_NS_INIT_INO` (`0xEFFFFFFC`). Any other inode, or one it cannot read, refuses fail closed before the read: the provider SDK's `serve` returns `ServeError::PidNamespace` and sends nothing (§3.19.5) | [PROPOSED] (0.23; rustix 1.1.5 reads the answer into `Pid(NonZeroI32)` with no zero check, read from source, and Linux reports pid 0 for a peer outside the receiver's namespace, from documentation: the undefined behaviour is a hypothesis, not reproduced) | CT-EXT-98 |
## 5 Versioning and compatibility

| Item | Version carrier | Evolution rule | Tag |
|---|---|---|---|
| This seam | `SEAM_VERSION = "0.3"` in `nv-stx-extension-api`, `nv-stx-extension`, the SDK crates; `SEAM_VERSIONS` in `nv-stx-package` | Bumped with every normative change of this document | [PROPOSED] (brief §4) |
| Manifest `extension` object | `extension.extension_version: u16` + `required_features` + critical `extensions`; the core `schema` tag (`nv-stx.artifact.v1`) is SEAM-19's (§3.14 there) | Because the `extension` object is `deny_unknown_fields`, a new optional field first ships as a non-critical `extensions` entry and is promoted to a field only with the next `extension_version`; a field a host must understand is introduced behind a `required_features` entry or a critical extension; removal or semantic change is a new `extension_version` | [ARCH] unknown required ⇒ reject (MKT §9 L493) |
| Worker RPC | `nvwk/<major>`, negotiated `rpc_version`, feature bits | Protobuf fields additive; new required behaviour via required feature bit; a receiver never re-encodes and forwards a message (as SEAM-08) | [ARCH] versioned RPC and negotiation (MVP §4 L300, L304) |
| Provider C ABI | `NVSTX_PROVIDER_ABI_MAJOR/MINOR`, `nvstx_hdr_t.required_flags`, prefix-size rule | As SEAM-10 §3.3 | [ARCH] versioned C ABI (MVP §4 L304) |
| Contract families | `nv-stx.<family>.v<major>` + minor in descriptor | Minor additive; major is a new family ID that a host supports alongside or instead of the old one | [PROPOSED] |
| Hook catalogue | `HookId` codes | Append-only; a semantic change is a new hook; retired hooks keep their code and are rejected at bind | [PROPOSED] |
| Capability registry | name + version suffix where needed | Append-only | [PROPOSED] |
| Configuration descriptor | `descriptor_version`, `schema_version`, `schema_digest`; pinned JSON Schema 2020-12 | Bindings pin the schema digest; altered or mismatched descriptors rejected | [ARCH] (MKT §9 L316; PCFG §2 L21-L23) |
| Extension records | SEAM-03 record-version protocol | Unknown required ⇒ reject; plugin-owned state carries no compatibility guarantee across plugin changes | [ARCH] (MVP §20 L1458; SEAM-03) |
| Plugin state, checkpoints, outputs across plugin changes | none | No migration, conversion, rollback or legacy retention; the operator owns compatibility | [ARCH] (MVP §20 L1452-L1460) |
| SDK crates | Independent SemVer (SEAM-01 §3) | Breaking change = major and a new `nvwk` or ABI major | [ARCH] SDK version policy exists (MKT §11 L592) |
| Formats, provider ABI, hook semantics, package-state schemas | versioned from the first prototype | - | [ARCH] (MVP §21 L1584) |

Mixed-version rollout [ARCH]: a binding or provider generation is activated only on executors that support
its required ABI, family and features; unready nodes are excluded rather than given a weaker plan (DIST §5
L136; MVP §15 L1035). Older nodes reject unknown required profiles or capabilities (MVP §4 L333). The
confidential layer extends these schemas without changing hook or object semantics (MVP §4 L330; CONF §1.3
L72); [PROPOSED] every record and message here therefore reserves an `extensions` map with critical flags
(SEAM-02 `ExtensionContext` rules). Later changes to the §4 contract decisions update the architecture plan
and affected companion contracts in the same change [ARCH] (MVP §4 L349). The future-layer contract axis
qualifies shared object/metadata semantics across adapters, typed plain/ciphertext ownership, versioned
namespace/profile context, format round trips, unknown-profile rejection and baseline fast-path overhead [ARCH]
(MVP §18 L1259); Section 4 extension contracts are exercised through the shared object engine with local and
remote test adapters, without confidential hardware, proving extension readiness only, not TEE isolation
[ARCH] (MVP §18 L1325).

## 6 Failure semantics

### 6.1 Error codes (registered with SEAM-20)

Codes live in the SEAM-20 fragment `schemas/errors/ext.v1.toml` (domain `0x10`, SEAM-20 §3.4). The kind column
uses the closed SEAM-20 §3.3 `ErrorKind` vocabulary, whose public `code` is the management problem code
(`feature_not_installed`, `provider_unavailable` and `dependency_unavailable` are fixed names [ARCH] (ADMIN §1.1
L42)); kinds and retry classes are [PROPOSED] and final at the M0 freeze with SEAM-20. A Retry class value in `code`
style is the code's default SEAM-20 §3.10 `RetryClass` (the fragment's `retry`), and a class name in parentheses is
also allowed at raise sites (`retry_allowed`); other parenthetical text only says what clears the condition. The rows
still in prose (`EXT_HOOK_TIMEOUT`/`EXT_HOOK_ERROR`/
`EXT_HOOK_INDETERMINATE`, `EXT_WORKER_CRASHED`/`EXT_WORKER_RESOURCE_EXCEEDED`, `EXT_LEASE_FENCED`,
`EXT_OUTPUT_REJECTED`) take a class at the M0 freeze. Where SEAM-20 §3.6 lists a row for a code, that row's kind and
retry win and this table follows it (SEAM-20 §3.4 registry rules).

| Code | Raised when | Retry class | Kind (SEAM-20) | S3 surface (SEAM-07 maps) |
|---|---|---|---|---|
| `EXT_FEATURE_NOT_INSTALLED` | Function needs a package that is not installed | `after_change` (retry only after the package is installed; ADMIN §1.1 L42) | `feature_not_installed` | `501 NotImplemented` |
| `EXT_PROVIDER_MISSING` | A selected or required provider, plugin or package is absent; never a silent `none` | `after_change` | `plugin_missing` | `503 ServiceUnavailable` |
| `EXT_PROVIDER_UNAVAILABLE` | Selected or required provider failed or fail-stopped | `backoff` (`after_change`) | `provider_unavailable` | `503 ServiceUnavailable` |
| `EXT_DEPENDENCY_UNAVAILABLE` | Installation waiting for dependencies | `backoff` | `dependency_unavailable` | `503` |
| `EXT_PACKAGE_REJECTED` | An extension check V8 (extension part), V9, V10, V11 or V12 failed inside SEAM-19 step 8 (§3.6); the subcode (`foreign_language_worker`, `undeclared_native_dependency`, `descriptor_invalid`, `schema_digest_mismatch`, `class_not_permitted`, `manifest_inconsistent`, `capability_ceiling`, `resource_ceiling`, `error_declaration_invalid`, `declared_text_invalid` (0.9)) is a detail param only | `no` | `validation_failed` | - |
| `EXT_CHECKS_NOT_IMPLEMENTED` | A `plugin` or `provider` artifact passed every extension check the verifier implements, but the verifier does not implement all of V8 (extension part), V9, V10 and V11 (§3.6); SEAM-19 step 8 refuses it, so the staged bytes stay unexecutable (INV-EXT-08) and nothing is admitted on a partial check. Interim [PROPOSED, 0.7]: retired once the verifier implements the full set | `no` | `unsupported_feature` | - |
| `EXT_ABI_INCOMPATIBLE` | Runtime/family ABI unsupported at activation (provider family major/minor, §3.19.1); verification-time ABI failures are SEAM-19 `DEP_ABI_INCOMPATIBLE` | `after_change` (retry only after a compatible provider or host release is installed; never an on-card rebuild, MKT §5 L182) | `runtime_abi_incompatible` | - |
| `EXT_UNSUPPORTED` | Reserved or unsupported feature/method | `no` | `unsupported_feature` | `501` |
| `EXT_BINDING_INVALID` | Bundle/DAG/ceiling/config validation failed at bind | `no` | `validation_failed` | - |
| `EXT_BINDING_SUSPENDED` / `EXT_BINDING_REVOKED` | Gate or delivery required by a suspended/revoked binding. Registered as `ext.v1.toml` ordinals 9 and 10 (#1655 d39f07bc1). When a provider answers either status, the code is kept: `put.admit` refuses the PUT with it (S3: the kind default, `400 InvalidRequest`; before #1655, `503` as `EXT_PROVIDER_UNAVAILABLE`), and an `object.committed` delivery is dead-lettered at once and never replayed automatically (§3.18.3) | `after_change` (retry only after the binding changes) | `state_conflict` | per SEAM-20 §3.20 (`state_conflict` → `400 InvalidRequest`); another status needs a per-code `s3` override approved by SEAM-20 in `ext.v1.toml` |
| `EXT_GENERATION_STALE` | Pinned binding/pipeline/provider/config generation no longer current | `refresh` | `stale_generation` | internal retry, then `503` |
| `EXT_CAPABILITY_DENIED` | Host call outside the allowlist or effective capability set; also a provider's refusal status. Registered as `ext.v1.toml` ordinal 11 (#1655 d39f07bc1): at `put.admit` it refuses the PUT (before #1655, `503` as `EXT_PROVIDER_UNAVAILABLE`), and an `object.committed` delivery is dead-lettered at once and never replayed automatically | `no` | `permission_denied` | worker-side: -; through `put.admit`, the kind default `403 AccessDenied` |
| `EXT_HANDLE_INVALID` | Unknown, foreign, expired or revoked handle | `no` | `invalid_argument` | - |
| `EXT_HOOK_DENIED` | A gate returned Deny | `no` | `gate_rejected` | `403 AccessDenied` (SEAM-07 decides exact code) |
| `EXT_HOOK_TIMEOUT` / `EXT_HOOK_ERROR` / `EXT_HOOK_INDETERMINATE` | Gate failed per its failure policy | per policy | `gate_indeterminate` | `403 AccessDenied` + product extension (SEAM-20 §3.20; SEAM-07 §3.23), or a committed `Pending` acknowledgement under `store-then-quarantine` |
| `EXT_HOOK_COMBINATION_UNSUPPORTED` | Unsupported hook combination in one package; the diagnostic names the hooks and the supported combinations (§3.10.2) | `no` | `unsupported_feature` | - |
| `EXT_WORKER_CRASHED` / `EXT_WORKER_RESOURCE_EXCEEDED` | Worker died or hit a limit | job: retryable; sync gate: per policy | `gate_indeterminate` (worker death on a gate, SEAM-20 §3.24) | as hook failure |
| `EXT_WORKER_UNAUTHENTICATED` | The worker's `HELLO` failed peer authentication (§3.12.1): the nonce differs from the `LAUNCH` nonce, the release digest differs from the pin or the launched executable, or the kernel-attached credentials do not match the spawn. The worker's cgroup is killed and the event audited (0.3) | `no` (a fresh spawn is a new attempt) | `permission_denied` | as hook failure (the gate fails closed) |
| `EXT_LEASE_FENCED` | Job lease expired or fence advanced | not retryable for this attempt | `fenced` | - |
| `EXT_JOB_CANCELLED` | Operation under a cancelled job | `no` | `cancelled` | - |
| `EXT_JOB_DEAD_LETTER` | Job reached dead-letter after exhausting its attempts (§3.18.1) | `after_change` (authorised replay) | `state_conflict` | - |
| `EXT_SINK_INDETERMINATE` | External side effect outcome unknown (job `indeterminate`) | `reconcile` | `outcome_unknown` | - |
| `EXT_OUTPUT_REJECTED` | Proposal failed a kernel recheck (wraps the SEAM-05 code) | per wrapped code | kind of the wrapped SEAM-05 code, which is the surfaced code | - |
| `EXT_LINEAGE_DENIED` | Source-dependency or destination authorization fails | `no` | `permission_denied` | `403 AccessDenied` |
| `EXT_FANOUT_EXCEEDED` / `EXT_CYCLE_REJECTED` | Workflow bounds | `no` | `limit_exceeded` / `validation_failed` | - |
| `EXT_CONFIG_INVALID` | Stored configuration fails re-validation against the pinned descriptor when the host starts a worker or prepares `CONFIG_APPLY` (for example after restore); field-level results on management routes use SEAM-17 codes (`validation_failed`, `MGT_FIELD_INVALID`, `MGT_PATCH_PATH_INVALID`) | `no` | `validation_failed` | - |
| `EXT_CONFIG_CALLBACK_UNAVAILABLE` | Broker-side failure of the callback preview worker (no admitted release, spawn failure, crash, budget kill, deadline) (§3.22.5) | `backoff` | `dependency_unavailable` (surfaced on the route as `dependency_unavailable` with `detail_code = MGT_VALIDATION_UNAVAILABLE`, SEAM-17 §3.8) | - |
| `EXT_SCHEMA_DIGEST_MISMATCH` | Request pinned a different schema digest | `refresh` | `stale_generation` | - |
| `EXT_BACKPRESSURE` | Binding backlog over bound under `throttle-source` | `backoff` | `overloaded` | `503 SlowDown` (SEAM-21) |
| `EXT_RPC_VERSION_UNSUPPORTED` | No common worker RPC version | `no` | `runtime_abi_incompatible` | - |
| `EXT_MODE_EPOCH_STALE` / `EXT_DEV_MODE_REQUIRED` | Development artifact or session from an old `development_epoch` / outside development mode | `no` | `fenced` / `state_conflict` | - |
| `EXT_PACKAGE_REFERENCED` | A staged-artifact DELETE while an installation, an open upload, a provider session or (core) the running core or an unsettled upgrade references the digest (§3.7.1); `ext.v1.toml` ordinal 12 (`0x1000000c`), effect `none`, HTTP 409 (#1908 103face8e) [PROPOSED] | `no` | `state_conflict` | - |
| `EXT_INSTALLATION_ACTIVE` | An installation DELETE or revoke of an installation not in a removable or revocable state (§3.7.2 "As built": `activating`, an install pending, a failed or revoked installation's live provider; for the revoke anything but `active`); ordinal 13 (`0x1000000d`), effect `none`, HTTP 409 (#1908; narrowed by #1969, which made an `active` installation removable) [PROPOSED] | `after_change` | `state_conflict` | - |
| `EXT_REVOKE_STOP_PENDING` | An installation create for an instance whose pending revoke or removal drain could not first get its provider stopped within 5 s (§3.7.2 "As built"); nothing journalled; ordinal 16 (`0x10000010`), effect `none`, HTTP 409 (#1940 9341ef8a0) [PROPOSED] | `backoff` | `state_conflict` | - |
| `EXT_PROVIDER_STOP_FORCED` | The terminal result of a removal `drain` operation whose provider did not close its session within the grace and was stopped (§3.7.2 "As built"); carried in the operation's terminal rev, never in the removal record; ordinal 17 (`0x10000011`), effect `committed` (#1969 e9839f185) [PROPOSED] | `no` | `deadline_exceeded` | - |

Generic artifact verification failures (layout, manifest schema, digests, target, ABI, dependencies, signature,
provenance, revocation, anti-rollback, development-only, source-only content) are reported with SEAM-19's `DEP_*`
codes (`schemas/errors/dep.v1.toml`, SEAM-19 §3.15, §6); this seam registers no duplicate for them.

[ARCH] Missing or incompatible plugins produce explicit operation failures, never an unauthorised substitute
or skipped protection (MVP §20 L1460). Errors never echo credentials, foreign IDs or sensitive values (PCFG §4
L93) and never leak foreign names or counts (MKT §17 L762).

### 6.2 Failure handling

| Failure | Behaviour | Tag |
|---|---|---|
| Worker crash during a sync gate | Request fails or queues per failure policy; candidate not released; broker fences the worker's grants and waits for DMA quiescence before buffer reuse | [ARCH] (MKT §6 L226; MKT §5 L188) |
| Worker crash during a job | Lease expires; job → `retryable`; idempotent retry; stale outputs fenced | [ARCH] (MKT §16 L716) |
| Unresponsive worker | `CANCEL`, grace, then `SIGKILL` of its cgroup; management stays responsive | [ARCH] (MKT §5 L188; CPD §6 L257) |
| Provider fail-stop (in-process or C ABI) | Affected operations unavailable or qualified alternate; buffers pinned until completion or fencing; data service may stop; management host stays available to diagnose and replace | [ARCH] (MVP §20 L1448; ADMIN §1.1 L44) |
| Provider process crash | Host login and package management unaffected [ARCH] (CPD §6 L263; MKT §3 L74); routes served by the provider return `provider_unavailable` [ARCH] (ADMIN §1.1 L42); systemd restarts the unit under its SEAM-19 restart policy [PROPOSED] | as cited |
| nv-stx-storage restart | Fenced jobs resume only on eligible workers [ARCH] (MVP §17 L1199); in-flight sync gates fail with their request, durable jobs resume by lease expiry on any eligible node and plan caches rebuild from CP-019 [PROPOSED] | as cited |
| nv-stx-lb restart | No plugin state lost and no cancelled job revived [ARCH] (MVP §17 L1199); in-flight admission receipts are discarded with their requests [PROPOSED] | as cited |
| CP-019 unavailable | No installation/binding change can commit; resolvers that cannot validate the pinned generation reject instead of using a stale plan; node-local package management still works | [ARCH] (MKT §16 L716; CPD §1 L49) |
| Host journal write failure | The mutation fails explicitly; reads remain | [ARCH] (MVP §20 L1418; ADMIN §1.1 L36) |
| Interrupted upload or installation | Resumes from verified ranges or reports an explicit failed/incomplete outcome; nothing partial executes | [ARCH] (ADMIN §5.2 L202; CPD §6 L253) |
| Console disconnect | New distribution pauses; admitted workloads continue; no per-request console dependency | [ARCH] (DIST §4 L123) |
| Destination outage | Retries with backoff then dead letter (`EXT_JOB_DEAD_LETTER`); foreground S3 is not exhausted | [ARCH] (CPD §3 L99) |
| External side effect unknown | Job `indeterminate` (`EXT_SINK_INDETERMINATE`); explicit reconciliation | [ARCH] (MKT §10 L499) |
| Feed gap | Binding `Suspended(feed-gap)`; explicit reprocess or rebuild | [ARCH] (FPC §4.1 L64) |
| Development mode disable | Unsigned/development states ineligible; workers terminated; production re-verification required | [ARCH] (PDE §3 L68; DIST §2.1 L65) |

## 7 Security and isolation

| Threat | Control | Tag |
|---|---|---|
| Malicious tenant worker reads another namespace | Broker-derived context; session-local handles; namespace in every key/cursor; separate process per binding generation | [ARCH] (MKT §4 L157; MVP §18 L1299) |
| Worker escapes to raw storage, database or devices | No paths, credentials, devices; seccomp, namespaces, Landlock; CP-019 is the only database client | [ARCH] (MKT §14 L675; MVP §6 L387) |
| Worker forges broker handles or RPC messages | Session-local handle tables; method allowlists; protocol violations kill the session | [ARCH] (CPD §6 L257) |
| Stale worker publishes after revoke/cancel | Job fence and binding generation checked in the publication transaction | [ARCH] (MKT §16 L716) |
| DMA into reassigned memory | Fence, drain or prove completion, clear, relabel, new ownership generation | [ARCH] (MVP §6 L428) |
| Plugin widens authority via manifest or config | Requests are not permissions; intersection; bucket controls cannot edit process arguments, paths, destinations or privileges without a typed constrained capability | [ARCH] (MKT §9 L493; PCFG §5 L109) |
| Derived output launders access | Lineage dependency policy on every read; audited independent release | [ARCH] (MKT §14 L677) |
| Plugin replaces core enforcement | Authentication, metadata isolation and retention/durability enforcement stay kernel/product-provider owned | [ARCH] (ADMIN §5 L176; MKT §6 L226) |
| SSRF or exfiltration through connectors | No interfaces; broker egress with destination + operation grants, address filtering, redirect restriction, credential injection | [ARCH] (MKT §14 L673; CPD §3 L97) |
| Malicious descriptors or schemas | Admission lint, no remote `$ref`, linear-time regex, no executable UI, private scoped caches | [ARCH] (PCFG §5 L111; MKT §9 L322) |
| Tampered or replayed package | Digest, signer/builder identity, provenance, revocation freshness; upload bound to authority, target and generation | [ARCH] (DIST §2 L37; ADMIN §5.2 L202; ADMIN §8 L259) |
| Console compromise | Card verifies independently; console cannot mint signatures, activate buckets or read objects | [ARCH] (ADMIN §1.3 L72; DIST §4 L121) |
| Full-card debugger in development | No production or key-secrecy claim; relaxations recorded and excluded from isolation claims | [ARCH] (DIST §2.1 L57; PDE §5 L109) |

What never crosses this seam: SigV4 secrets, root KMS credentials, raw database connections, unrestricted
object URLs (MKT §9 L392); native addresses, MRs, rkeys (MKT §9 L414); secret values (ADMIN §5.1 L188);
customer content into shared code caches (MVP §6 L490); plaintext or live S3 requests to the marketplace or
console (MKT §3 L109). Native process confinement protects other tenants only within the qualified OS/device
threat boundary and does not hide plaintext from a provider controlling the OS [ARCH] (MKT §14 L681).
Trusted providers in shared processes are part of the baseline TCB [ARCH] (MVP §6 L428; MVP §20 L1440).

## 8 Performance and resource budgets

| Item | Requirement | Tag |
|---|---|---|
| Empty and metadata-hook overhead | Measured in M0 and part of its exit evidence | [ARCH] (MVP §21 L1570) |
| No-binding fast path | Cached empty plan; no worker RPC, body copy or lookup; measured | [ARCH] (MKT §12 L600; MVP §18 L1257) |
| Target for the empty plan | One cache lookup and no heap allocation per request; ≤ 1 µs p99 added on BF3 Arm cores, and not growing with concurrency: ≤ 1 µs p99 added at 16 concurrent request threads, the BF3's core count (0.14). The p99 is taken over per-call means of batches of K calls (`hook_overhead`: K = 1 000); K = 1 is the stricter per-call form, and every measurement states its K (0.15) | [PROPOSED], M0 measurement |
| Metadata gates | Small bounded invocation; bulk payload keeps its accelerated route | [ARCH] (MKT §12 L601) |
| Body inspection | Bounded streaming buffers or qualified mapped windows; copies, memory bandwidth, isolation and compute accounted | [ARCH] (MKT §12 L603) |
| Trusted providers | Direct/batched, no mandatory per-chunk RPC or cross-process copy; benchmark against the direct path | [ARCH] (MKT §12 L606; MVP §4 L343) |
| Idle footprint | No plugin workers or compiler processes resident in an idle empty host; native workers, schema helpers and installation workers only on demand under separate budgets | [ARCH] (CPD §1 L37; MVP §3 L187) |
| Per-idle-namespace cost | No process, VF or protection domain per idle namespace; lazy allocation | [ARCH] (CPD §1 L63; MKT §17 L758) |
| Whole-stack fit | Active workers, warm instances, artifact verification, queues and pinned buffers included in admission budgets; whole-stack plugin resource fit is M0 exit evidence | [ARCH] (MKT §3 L123; MVP §21 L1570) |
| Combined development profile | Includes enabled representative bundled packages; an empty plugin host is insufficient evidence | [ARCH] (MVP §3 L230; CPD §6 L277) |
| Benchmark profiles | Disabled, metadata-only, streaming, full validation, async OCR/vector, derived GET, separately on BF3/BF4 up to 64 storage nodes | [ARCH] (MKT §12 L624) |
| Throughput arithmetic | 400 Gbit/s ≈ 50 GB/s; a 2 GB/s full-content processor needs ≥ 25 workers to match it; arithmetic, not a benchmark | [ARCH] (MKT §12 L620) |
| fsp01 envelope | 16 Arm cores, 32 GB, ≈ 2 GB used by resident platform services; worker defaults (§3.30) must fit with TiKV/PD, nv-stx-lb, nv-stx-storage and the agent; memlock ≈ 4 GB caps registered memory for native profiles | brief §6 facts; budget split [PROPOSED] |

## 9 Stage applicability

Stage definitions per MVP §21 L1556-L1584 and PDE §7 L141-L153. The single development card is fsp01's
BlueField-3 B3220 (16 Cortex-A78AE, 32 GB, DOCA 3.5.0098, BSP 4.16.0, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield,
glibc 2.39, 4 KiB pages since 1 November 2026, operator decision D26; data disk host-exported over NVMe-oF and
therefore development-only, no time sync after reboot).
A single card qualifies only its supported local scenarios; multi-card, rack-loss and production-scale
claims need their own hardware [ARCH] (MKT §11 L513; MKT §17 L767). A VM or hardware-free run cannot qualify
plugin integration, and single-card success cannot qualify multi-card RDMA or independent failure domains
[ARCH] (MVP §1 L22; MVP §3 L240; PDE §1 L11-L13); off-card unit tests, schema linting and static analysis are
reported separately and never count as integration evidence [ARCH] (MVP §20 L1526, L1532; MKT §9 L337).

Honest limits of fsp01 for this seam [PROPOSED labelling rules, from brief §6 facts]: (1) the B3220 is one card,
BF3 only; no BF4 and no second card exist, so every BF4, multi-card, remote-RDMA, LB-failover and rack claim is
"needs more hardware"; (2) `/mnt/kingston1tb` is the fsp01 host's NVMe exported over NVMe-oF/RDMA, which fails
MVP §1 constraint 3 (DPU-owned or DPU-accessed disks without a host storage service), so every storage-backed
EXT result (receipts, publication, jobs, lineage, restore) is labelled `data-disk-nvme-of-host-exported` (the SEAM-01 §3.20 `dev_limitations` value) and cannot satisfy
the M0 stop/go criterion "access local disks without host services" [ARCH] (MVP §21 L1582); (3) the B3220 SKU,
DOCA 3.5.0098 and kernel 6.8.0-1030-bluefield (D26) are not yet a qualified BF3 profile, so DEV-0..DEV-3 evidence on
fsp01 is development evidence until M0 records the SKU/OS/BSP matrix [ARCH] (MVP §21 L1566, L1570); (4) resident
kubelet, OVS, DMS and XLIO (≈ 2 GB) count against the whole-stack plugin resource fit; (5) the card clock is
unsynchronised after reboot (set it from the host before any signature, lease or expiry test); (6) the card runs
hot and its SSD has dropped off the bus once, so worker-confinement soak, fan-out and backlog tests carry a
`card-guard` heartbeat timeout and pull back only on a throttle signal, with temperatures recorded and no run-length
cap (operator decision, 1 November 2026 (D25)); (7) no gdb/lldb is installed on the card, and DEV-1 debugging evidence is
trace/dump based.

| Stage | Frozen / built / qualified for this seam | Provable on the single fsp01 BF3 | Needs more hardware |
|---|---|---|---|
| **M0** | Freeze [ARCH]: Section 4 extension contracts and initial versioned record/RPC/profile schemas; Section 20 kernel/provider and multi-hook API contracts; native Rust artifact/signature/ABI contract (MVP §21 L1566, L1570); hook/provider contracts, single target, pinned toolchain/SDK, native ABI/loading policy, signing roots (MVP §23 L1690); descriptor profile, keywords/formats, numerics, field action mapping, callback limits, route/error schemas (PCFG §7 L203). Concretely: the manifest `extension` object v1 and `privileges` schema (core: SEAM-19 §3.14), extension checks V8-V12 inside SEAM-19's verification steps, hook codes, `HookDescriptor`, capability registry, `nvwk/1`, `nvpv/1` frame types (including `DATA` and `BODY_FOLLOWS`) and dispatch header, provider C ABI v1 header, contract-family registry (with `body_encoding`, `host_methods[]`, `session_secret`), §3.8 record semantics with SEAM-03, §3.7/§3.16/§3.18 state machines, error codes in `ext.v1.toml`; decide OD-EXT-01..09, 12, 17, 18, 19, 22, 25, 27, 28, 29 (OD-EXT-15 is resolved: SEAM-17 owns the PCFG engine; OD-EXT-08 and OD-EXT-19 are decided with their SEAM-19 owners OD-DEP-07/08 and OD-DEP-17) and record BF3 values for OD-EXT-14 (OD-EXT-10, 11, 13, 21, 23, 24 are M1; 16, 20 are M2). [ARCH] M0 also pins required-capability negotiation, namespace/profile identity rules, record/envelope extension strategy and commit/read hook semantics (MVP §23 L1688), freezes the action/resource matrix and API schemas with the kernel/provider interfaces (ADMIN §8 L245) and the source/artifact/ABI and enrollment trust contracts (DIST §6 L153); its first deliverable is the feasibility report, versioned plugin/provider interface prototypes and a reproducible hardware benchmark harness (MVP §23 L1692). Zero-plugin host proving package verify/install/configure/restart (CPD §6 L248; MKT §16 L724): built by DEV-0 (WP-D0-04..-12); M0 proves it on the DEV-0 increment (WP-M0-20 task 1) before the typed provider/SDK/hook freeze (Gate B2: OD-EXT-01, -02, -18, -28 and the measured OD-EXT-03), so the M0 exit may rely on that increment: operator decision, 31 October 2026 (D17). Built in M0: local SDK prototype and first sample, sandbox prototype. Exit evidence [ARCH]: scoped-provider trust model, local authoring demo, whole-stack plugin resource fit, measured empty/metadata-hook overhead (MVP §21 L1570) | Zero-plugin host on BF3 with no TiKV/disk/RDMA (the DEV-0 increment: WP-D0-12 run records consumed by WP-M0-20 task 1, D17); sandbox controls on kernel 6.8 (D26; user/mount/pid/net namespaces, seccomp, Landlock ABI v1, cgroup v2 delegation: qualify, do not assume); spawn and `HELLO` latency; empty-plan and metadata-gate overhead; `cdylib` vs static dispatch for CP-010 LZ4 (CPU compress, DOCA 3.5 decompress) and CP-011 AES-GCM batches (software baseline; whether DOCA AES-GCM on DOCA 3.5.0098 is usable: qualify in M0, OD-EXT-25) (OD-EXT-03); golden manifest/RPC fixtures byte-identical on aarch64 and x86_64; resource fit with resident kubelet/OVS/DMS baseline (≈ 2 GB). Set the card clock from the host before any signature-validity test | BF4 SKU feasibility and whole-stack plugin fit on BF4; DPU-owned (or DPU-accessed, no host storage service) data disks for every storage-backed result, because fsp01's NVMe-oF disk cannot meet MVP §1 constraint 3; M0 is stop/go if the database, data path, product providers and representative processing packages do not fit or local disks cannot be accessed without host services [ARCH] (MVP §21 L1582) |
| **DEV-0** | [ARCH] Actual core with zero plugins; management verified; development enabled locally; PDK registered; transfer an unsigned valid development plugin through the same package API and reject it outside the mode; install real CP-014/019/021/013/018/023 slices through the framework; instrumentation from the empty host (MVP §21 L1560; PDE §7 L145). EXT: both verifier modes, host installation journal, static foundation providers, CP-023 as a `process` provider over `nvpv/1` | All of it on fsp01 as development evidence (the card is not yet a qualified BF3 profile), with storage results labelled `data-disk-nvme-of-host-exported` (the SEAM-01 §3.20 `dev_limitations` value) | DPU-owned media for any qualification label (SEAM-04); a qualified BF3/BF4 SKU [ARCH] (MVP §21 L1560) |
| **DEV-1** | [ARCH] Physical-card PDK, off-card builds, unsigned iterative deployment, console/CLI/MCP, real S3 scenarios, causal traces, core/plugin debugging, SSH/OS recovery; a small plugin exercises the tools (MVP §21 L1561; PDE §7 L146). EXT: `nv-stx-plugin new/test/dev/pack`, manifest and descriptor generation, local form preview, sandboxed executor, `nvwk/1`, `put.admit`/`object.committed` dispatch, hook-level trace spans | All of it on fsp01; storage-backed S3 scenarios labelled `data-disk-nvme-of-host-exported` (the SEAM-01 §3.20 `dev_limitations` value) | - |
| **DEV-2** | [ARCH] CP-007 validator and CP-008 derived-output prototype through the public SDK with real receipts, jobs and grants; an agent builds, deploys, configures, runs, diagnoses an injected failure, fixes and reruns without signing or database edits (MVP §21 L1562; PDE §7 L147). EXT: receipts and required pre-publication receipt aggregation, release decision, outbox consumers, `JobCoordinator`, idempotency key, job fencing, `OutputWriter` → `PublicationSink`, `LineageGuard` on GET/HEAD/COPY, no-binding fast path, correlated private checkpoints | All of it on fsp01 with explicitly configured single-member TiKV/PD groups [ARCH] (MVP §3 L230), labelled `data-disk-nvme-of-host-exported` (the SEAM-01 §3.20 `dev_limitations` value) | Job lease takeover and LB-to-storage `HookCorrelation` across cards (DEV-4) |
| **DEV-3** | [ARCH] Remaining first-party providers/packages on the same environment at their M1/M2 scope; contract changes rerun real consumers and isolation checks (MVP §21 L1563; PDE §7 L148). EXT: CP-001..CP-004 bucket plugins, CP-005/CP-006/CP-020 process providers, CP-009..CP-012 `cdylib` providers, CP-022 in nv-stx-kms, reference `AuthenticationProvider`, egress broker, eight-combination matrix with absent packages | Most: combined single-DPU profile including a separate nv-stx-kms process [ARCH] (MVP §3 L230); local CP-020 publisher; CP-001 to a destination on the lab network | CP-005 reference destination is another nv-stx cluster [ARCH] (CPD §3 L121): second card or cluster; CP-020 takeover needs a second LB member |
| **DEV-4** | [ARCH] Real multi-card failure tests and BF3/BF4/DOCA/RDMA/resource/attestation/durability qualification through M1-M3 (MVP §21 L1564; PDE §7 L149). EXT: job lease takeover across nodes, LB failover with `HookCorrelation`, direct-endpoint gates on other nodes, remote and native-mapped processing profiles, signed production admission with debug removed | Only local profile pieces (brokered native operations on DOCA engines of the same card, labelled local) | ≥ 2 cards with a qualified fabric (same-card loopback is not remote RDMA [ARCH] PDE §8 L169); BF4 |
| **M1** | [ARCH] Mandatory ExtensionHost/broker/bindings, signed private-package verification, isolated native ARM64 Rust execution, durable jobs, local SDK/runner; full OpenAPI/CLI administration, complete plugin inventories/lifecycle; initial CP-001..CP-007, CP-008 prototype; optional CP-009..CP-011; exit: shared-contract substitution, format compatibility, unknown-security-profile rejection, tenant install vs owner activation, correlated multi-hook execution, disabled-path behaviour, stale/cancelled job fencing, required pre-publication receipts, package/provider admission, real enabled-package combined-DPU tests (MVP §21 L1571); configuration APIs, CLI, reliable rollout events, local preview (PCFG §7 L203); minimum PUT/GET metadata and committed-event hooks (MKT §16 L720); M1 delivers the framework, local developer tools, signed private-package installation and initial bundled implementations, with full declared behaviour continuing through M2/M3 (MVP §1 L20; MKT intro L5); plugin list/detail/lifecycle at all three administrative levels (ADMIN §8 L245); M1 integration acceptance exercises the real card, core, actual providers and hardware paths, never a VM (ADMIN §9.5 L328); core plugin/provider admission must pass before an MVP stores customer data (MVP §18 L1364); the first MVP proves the mandatory plugin framework and bundled M1 packages (MVP §1 L42) | Combined single-node development profile on BF3 with enabled representative packages; zero-plugin acceptance (MVP §18 test 40); configuration suite (test 37); developer acceptance (test 38); install/activation (test 26); eight combinations (test 34, development-labelled) | Combined single-node BF4; 3-4-node BF4 replicated storage for multi-node routing, job failover and direct-endpoint gate tests [ARCH] (MVP §21 L1571) |
| **M2** | [ARCH] Complete supported CP-001..CP-008 behaviour; streaming/final gates, quarantine/composition, qualified RDMA-compatible plugins; exit: all-required-validator aggregation, multipart/COPY/direct-path parity, source-dependent output ACLs, native buffer-lifetime tests, qualified backup/telemetry providers, bounded backlog under failed destinations (MVP §21 L1572). EXT: `store-then-quarantine`, dispositions, `brokered-native`/`native-mapped`/`remote` profiles, remote workers, `get.represent` materialization | Local brokered-native and native-mapped profiles as development evidence; quarantine and composition on one card | Two or more cards and fabric for remote processing, cross-namespace RDMA and direct-worker failure tests [ARCH] (MVP §18 L1333; MVP §21 L1572) |
| **M3** | [ARCH] All supported plugin/provider profiles under 8-64-node load, signed offline updates, operator-supplied plugin restore, rack/load scheduling, execution-resource isolation; exit: crash and resource-abuse tests, revocation/upgrade/restore, measured copy/latency/throughput, independent-author onboarding, supported provider compatibility matrix (MVP §21 L1573) | BF3 development results reported separately only [ARCH] (MVP §21 L1573) | 8-64 BF4 nodes across racks |

## 10 Conformance tests

Every package/provider release also passes MVP §18's existing-consumer, pre/post harness-health and
paired-positive/falsification gates [ARCH] (CPD §6 L242); MVP §18 and the CP-019/CP-021/provider specifications
carry the corresponding verification [ARCH] (CHECK §Follow-up L29).

| ID | What | Level | First stage |
|---|---|---|---|
| CT-EXT-01 | Zero-plugin boot: empty inventory, management ready, S3 unavailable, no dummy providers, no worker/broker running; authenticate, inspect, upload/install/configure a package, restart mid-journal-update, remove every plugin including CP-023 (MVP §18 test 40; MKT §17 item 29); removing the final plugin neither reinstalls it nor erases console identity (PDE §8 L164) | real-card | M0 |
| CT-EXT-02 | Resumable upload: chunk replay, conflicting chunk, interrupted session, abort reclaims, restart resumes verified ranges | real-card | DEV-0 |
| CT-EXT-03 | Unknown required feature/capability/profile/critical extension rejected (SEAM-19 step 3, `DEP_MANIFEST_UNKNOWN_REQUIRED`); unknown field in the `extension` object rejected (`deny_unknown_fields`); non-critical unknown `extensions` entry ignored | golden-fixture | M0 |
| CT-EXT-04 | Production rejects unsigned and development artifacts; development accepts unsigned only under the current epoch with explicit statuses; digest/target/ABI/quota checks active in both; no Cargo, compiler or build hook runs on the card in either mode (PDE §7 L145; PDE §8 L163) | real-card | DEV-0 |
| CT-EXT-05 | Partial package, archive traversal, symlinks, oversize, `.crate`, install script, wrong ELF machine all rejected; nothing executes | unit + real-card | DEV-0 |
| CT-EXT-06 | Paired: C/C++ plugin-owned worker rejected; Rust worker with a declared qualified native dependency admitted under the qualified profile; undeclared unsafe/FFI rejected in production (MVP §18 test 44; shared with CT-FFI-24) | real-card | M1 |
| CT-EXT-07 | Manifest canonical JSON and release digest are byte-identical across aarch64 and x86_64 builds of `nv-stx-package` | golden-fixture | M0 |
| CT-EXT-08 | Wrong CPU feature, newer glibc symbol, unsupported BSP/DOCA range each rejected with SEAM-19 `DEP_TARGET_MISMATCH` (step 5) | real-card | DEV-0 |
| CT-EXT-09 | Installation, binding, job, evidence and release state machines match `ext-state-machines.v1.json` (property tests over random transition sequences) | unit | M0 |
| CT-EXT-10 | Tenant installation executes on no bucket; only an owner/delegate activates; distribution and S3 bucket configuration cannot activate other buckets (MKT §17 item 3) | real-card | DEV-2 |
| CT-EXT-11 | Required bundle validated atomically; invalid optional combinations, DAG cycles and unsupported combinations rejected with actionable diagnostics | unit + real-card | DEV-2 |
| CT-EXT-12 | Disable/revoke/remove/drain succeed with crashed worker, missing release, invalid stored settings and failing callbacks | real-card | DEV-2 |
| CT-EXT-13 | System revoke inherited by tenant installations and bindings; child re-enable rejected; replayed enable rejected; re-admission creates a new generation | real-card | M1 |
| CT-EXT-14 | Desired vs effective state and reasons displayed for suspended (revoked parent, missing profile, feed gap) bindings | real-card | M1 |
| CT-EXT-15 | Retired (never assigned; kept so IDs stay append-only) | - | - |
| CT-EXT-16 | Capability intersection: property test that no combination of inputs yields a capability absent from any input | unit | M0 |
| CT-EXT-17 | Same-name tenants/namespaces/buckets/bindings on shared services: foreign handles, cursors, state keys, jobs and receipts fail without leaking names or counts (MKT §17 item 16) | real-card | M1 |
| CT-EXT-18 | Plugin `Continue` on a request CP-018 denied still fails; plugin success cannot override any denied core operation (CPD §3 L135) | real-card | DEV-2 |
| CT-EXT-19 | `nvwk/1` frame and body fuzzing: oversize, unknown types, reserved bits, truncated bodies, out-of-order streams; bounded allocation | unit (fuzz) | M0 |
| CT-EXT-20 | Static ELF/link checks: no tenant library mapped into lb/storage/kms/agent; agent binary contains no extension runtime; runtime check of `/proc/<pid>/maps` | unit + real-card | DEV-1 |
| CT-EXT-21 | RPC version negotiation and required feature bits; `release_digest` mismatch in `HELLO` kills the worker; peer check (§3.12.1): a `HELLO` whose kernel-attached `SCM_CREDENTIALS` pid differs from the spawn pidfd's pid (for example, sent by a process the worker forked) or whose uid differs from the slot uid is rejected and the worker's cgroup killed, paired with the spawned worker's own `HELLO` being accepted in the same run. From 0.3: a `HELLO` with no preceding `LAUNCH`, or whose `spawn_nonce` differs from the `LAUNCH` nonce, is refused with `EXT_WORKER_UNAUTHENTICATED`; each §3.12.2 direction, stream and parity violation and each message whose length is not `24 + body_len` gets `SESSION_ERROR`; `END_STREAM` on a frame other than `DATA`, and any other flag bit, are rejected by the codec. Each is paired with the normal `LAUNCH`, `HELLO`, `HELLO_ACK`, `INVOKE` sequence being accepted | golden-fixture + real-card | DEV-1 |
| CT-EXT-22 | Failpoint inside the publication transaction proves no plugin call occurs while it is open | real-card | DEV-2 |
| CT-EXT-23 | All-required-receipts: one Allow with another required gate pending/denied/revoked cannot release; exact-candidate binding (M1 initial, M2 complete) | real-card | DEV-2 |
| CT-EXT-24 | Required hook whose package was removed: requests reject or queue per policy; gate never vanishes | real-card | M1 |
| CT-EXT-25 | Receipts minted only by the broker; reuse succeeds only on exact match; cross-binding and cross-namespace reuse rejected | unit + real-card | DEV-2 |
| CT-EXT-26 | Release transitions, dispositions with expected generation, legal hold preserved, scanner removal leaves pending/malicious unchanged | unit + real-card | M2 |
| CT-EXT-27 | Gate enforced at the data-serving worker: forged/stale `HookCorrelation`, request reaching storage directly, binding generation changed between LB and storage | real-card (local), multi-card (direct remote) | M1 |
| CT-EXT-28 | `get.admit` deny before any transfer authority; whole-object `get.inspect` gate without prior receipt is rejected rather than streaming then failing | real-card | M1 |
| CT-EXT-29 | `object.committed` job failure or deny never alters the acknowledged PUT | real-card | DEV-2 |
| CT-EXT-30 | Completion threads never call plugin code (code inspection + instrumentation that asserts thread role) | unit + real-card | M2 |
| CT-EXT-31 | Derived outputs and mutation proposals rechecked: lock held, retention active, ACL revoked, quota exhausted each block the effect (shared with CT-LK-32) | real-card | DEV-2 |
| CT-EXT-32 | `LineageGuard` on GET, HEAD, range, COPY source, accelerated authorization and downstream jobs; source ACL revocation blocks derived access before cleanup; audited independent release | real-card | DEV-2 (S3 paths), M2 (accelerated) |
| CT-EXT-33 | Two-namespace isolation fixture on real shared XFS and TiKV/PD with a compromised worker: multiple tenants and namespaces per tenant, repeated names, private records/keys/allocations, scoped buffers; denial of foreign reads, scans, state and stale handles (MVP §18 test 3, L1250; MKT §11 L586) | real-card | M1 |
| CT-EXT-34 | Worker reuse: authority change always starts a fresh process; a worker never serves two binding generations; late completions after reuse are rejected | real-card | M1 |
| CT-EXT-35 | DMA fencing before buffer reuse after worker kill, cancel, timeout and debugger pause (MKT §17 item 8; PDE §8 L166) | real-card | M2 |
| CT-EXT-36 | Sandbox negative/positive pairs: forbidden syscalls, privilege escalation (including an attempt to regain capabilities through a nested user namespace via `unshare`, `clone` with `CLONE_NEW*` or `setns`), filesystem and network escape (including writes into the read-only runtime-library set), foreign memory, CPU loop, memory/pid/fd exhaustion, inherited fds; a dynamically linked worker starts and sends `HELLO` with only the runtime-library set visible; management stays responsive; terminated workers are replaced and debug relaxations are recorded, not counted as isolation evidence (MKT §17 item 33; CPD §6 L257; PDE §8 L166) | real-card | DEV-1 |
| CT-EXT-37 | Forged, foreign, expired and revoked handles fail; metadata hooks get no body handle; no address/rkey visible | real-card | DEV-1 |
| CT-EXT-38 | Stale worker after cancel, lease expiry and binding change cannot publish (fence in transaction) | real-card | DEV-2 |
| CT-EXT-39 | Duplicate and out-of-order events converge to one logical output per idempotency key | real-card | DEV-2 |
| CT-EXT-40 | Fan-out, hop count and cycle bounds; generated prefixes excluded by default; no self-trigger loop | real-card | M1 |
| CT-EXT-41 | Consumer behind retained outbox history becomes `Suspended(feed-gap)`; no silent skip | real-card | M1 |
| CT-EXT-42 | LB restart and LB member failover neither erase plugin state nor revive cancelled jobs | real-card (restart), multi-card (failover) | M1 |
| CT-EXT-43 | No-binding fast path overhead measured; standard DELETE/LIST/GET continue with unrelated packages disabled. Since 0.14 (INV-EXT-77) also under concurrency: ≤ 1 µs p99 added at 16 concurrent request threads (the BF3's cores). Off card, `hook_overhead m3c` checks the same arm at 1-32 threads on a builder; that is builder evidence and never satisfies the real-card row. The p99 is over per-call means of batches of K calls, and each run states its K (§8, 0.15) | real-card | M0 (measure), M1 |
| CT-EXT-44 | Selected but missing provider returns `EXT_PROVIDER_MISSING` (`plugin_missing`) and a failed one `EXT_PROVIDER_UNAVAILABLE` (`provider_unavailable`); no `none`, raw or weaker fallback | real-card | DEV-3 |
| CT-EXT-45 | Eight dedup/compression/encryption combinations with unselected packages physically absent; no KMS call on `none` (MVP §18 test 34) | real-card | M1 |
| CT-EXT-46 | Trusted providers: measured dispatch per batch; no per-chunk RPC/copy; `cdylib` vs static comparison | real-card | M0 |
| CT-EXT-47 | Provider admission: ABI mismatch, digest outside profile, below security floor, unadmitted host each rejected; replacement with safe drain (MVP §18 test 28) | real-card | DEV-3 |
| CT-EXT-48 | Provider panic/fail-stop and native exception injection: affected operations unavailable, buffers retained, management host available | real-card | DEV-3 |
| CT-EXT-49 | Exact warning text on every change through API, CLI and preview; API/CLI validation and the local form preview agree without a new compatibility approval step; no historical scan or removal blocker (ADMIN §8 L257) | golden-fixture + real-card | M1 |
| CT-EXT-50 | Descriptor conformance: configless empty schema; enums, bounds, exclusive bounds, `x-nv-stx-step` (0.3 accepted with base 0.1 step 0.2; 0.85 accepted with 0.05 quantum), large integers and exact decimals preserved across SDK, CLI, API and preview (PCFG §7 L208); hidden fields preserved; secrets redacted | unit + golden-fixture | M0 |
| CT-EXT-51 | Callback budgets enforced; mutating or network-fetching callbacks rejected; unavailable resolver reports unavailable; static, nested, enum, conditional and configless descriptors produce usable forms and typed SDK/API/CLI operations, and pre-creation previews resolve dynamic settings without storing drafts or creating an installation/binding (PCFG §7 L207) | real-card | M1 |
| CT-EXT-52 | Descriptor inspection with stopped and crashed workers | real-card | DEV-1 |
| CT-EXT-53 | Tenant templates cannot capture or fan out namespace secrets/destinations/resources; stale schema/ETag conflicts, idempotent retries, failover, partial worker application, safe drain/restart, create-only settings and desired/observed generation reporting behave identically through create and parent PATCH; identity-provider configuration cannot cross realms or grant roles, and schema/choice work stays out of the per-object/RDMA path (PCFG §7 L211-L212) | real-card | M1 |
| CT-EXT-54 | Descriptor lint rejects HTML/JS/executable content, remote `$ref`, catastrophic regex and unknown required extensions within the management budget; secret contents never reach descriptors, reads, previews, options, errors, audit, logs or fixtures; no plugin can open a listener or register a route (PCFG §7 L210). Status (0.17): the extension half ("no plugin can open a listener") is implemented by the worker seccomp allowlist tests in `nv-stx-extension` (#525). The descriptor clauses wait on SEAM-17's PCFG engine | unit + real-card | M0 |
| CT-EXT-55 | Reference `AuthenticationProvider`: out-of-process, cannot override `/v1/auth` or recovery routes, removal fences pending exchanges and sessions, local recovery still works (MKT §17 item 30) | real-card | M1 |
| CT-EXT-56 | Restore of bindings/jobs under current revocation floors with operator-supplied artifacts; disabled bindings stay disabled; revoked execution not revived (MVP §18 test 28) | real-card | M1 initial, M2 |
| CT-EXT-57 | Bucket owner cannot disable CP-005/CP-006 obligations, authorization or retention through any binding | real-card | M1 |
| CT-EXT-58 | Development mode: remote enable refused; epoch change invalidates development verifications, workers and previews | real-card | DEV-0 |
| CT-EXT-59 | TLS 0-RTT offered and replayed through different ingress members: no hook runs (MVP §18 test 9) | real-card (single ingress), multi-card | M1 |
| CT-EXT-60 | Integration adapter admission only by system authority; tenant/bucket paths rejected | real-card | when an adapter ships |
| CT-EXT-61 | Reserved FP-01..FP-04 methods return `EXT_UNSUPPORTED` | unit | M0 |
| CT-EXT-62 | `plugins/*` depend only on the public SDK; first-party packages use no undocumented host method (allowlist diff) | unit (static) | DEV-2 |
| CT-EXT-63 | Egress broker: SSRF targets, metadata service, redirects to other hosts/accounts, oversized responses rejected; credentials injected, never visible to the worker | real-card | DEV-3 |
| CT-EXT-64 | Plugin-reported usage differs from broker counters; billing evidence follows broker counters | real-card | M1 |
| CT-EXT-65 | DEV-2 agent loop: fresh checkout, CP-007/CP-008 build, unsigned deploy, injected failure, trace, fix, rerun, repeatable bundle (PDE §7 L153; MKT §17 item 28) | real-card | DEV-2 |
| CT-EXT-66 | Job lease takeover on another node; remote worker claim/heartbeat/complete with fencing | multi-card | DEV-4 / M2 |
| CT-EXT-67 | Scale: many dormant and active namespaces, warm-pool bounds, no per-idle-namespace process, 8-64-node plugin load (MKT §17 item 18) | multi-card | M3 |
| CT-EXT-68 | Planner/policy/backup provider fixtures return proposals naming stale generations, foreign allocations or a delete of the last valid copy; the kernel rejects each, and a CP-018 decision bound to another principal, object or policy generation is refused at use | real-card | DEV-3 |
| CT-EXT-69 | Routing with a plugin reporting zero latency on an executor that lacks the binding generation or provider version: the executor is never selected; no sticky session results | real-card (local), multi-card | M1 |
| CT-EXT-70 | Zero-plugin host on fsp01 with DMS, DTS and OVS running: no NVIDIA adapter installed, no vendor service started or polled by nv-stx, management fully usable; an installed adapter fixture cannot be reached through a bucket binding or tenant installation | real-card | DEV-0 |
| CT-EXT-71 | Replayed event IDs, forged candidate IDs and stale cache handles each fail authorization; ACL revocation blocks release before asynchronous index cleanup (MKT §17 item 9) | real-card | M2 (FP stages when they ship) |
| CT-EXT-72 | Evidence-bundle linter: every result records hardware identity and label (`real-card`, `multi-card`, `unit`), and every storage-backed fsp01 result carries the SEAM-01 §3.20 `dev_limitations` value `data-disk-nvme-of-host-exported` (one spelling, `nv-stx-testkit::evidence::DEV_LIMITATIONS`; 0.12); a bundle that claims integration from a mock, VM or host-only run, or multi-card evidence from one card, is rejected | unit | DEV-1 |
| CT-EXT-73 | OpenAPI and RPC allowlist scan: no route or method creates receipts, publishes objects or takes raw paths, keys, rkeys or transaction handles | unit (static) | M1 |
| CT-EXT-74 | API-COVERAGE register diff against the release's OpenAPI operation IDs, RPC/provider schemas and EXT tests (MVP §18 test 36) | unit (static) + golden-fixture | M1 |
| CT-EXT-75 | Required index visible in the same transaction as the object; plugin index lag exposed as a watermark; a query through a lagging plugin index never returns a revoked object | real-card | M2 |
| CT-EXT-76 | Unregister the PDK console and remove every plugin: the card stays claimed with its identity, revocation floors and journal; no bucket activation results from any distribution step | real-card | DEV-1 |
| CT-EXT-77 | Two namespaces and two principals with identical content: no shared chunk ID, fingerprint or reuse; exported identifiers carry no unkeyed content hash; datasets include unique incompressible, compressible, duplicate, partially duplicate and already-encrypted content (MVP §18 L1246) | real-card | M1 |
| CT-EXT-78 | `nvpv/1` large bodies: a 1 MiB `nv-stx.mgmt-handler.v1` request and a 4 MiB response cross as `BODY_FOLLOWS` + `DATA` under `CREDIT`; `body_total` above `body_bound` is refused before credit; byte count ≠ `body_total`, `DATA` without `BODY_FOLLOWS` and reserved flag bits are `protocol_violation`; golden fixtures for every frame type; fuzzing as CT-EXT-19 | unit (fuzz) + golden-fixture | M0 |
| CT-EXT-79 | Manifest `errors[]` (0.10): invalid syntax, a kernel-only kind, an unknown retry class or more than 256 characters rejected at step 3 by the schema (V3, `DEP_MANIFEST_UNKNOWN_REQUIRED`); a duplicate code, more than 256 bytes, a Cc or Cf character or a `{`/`}` rejected by V12 at step 8 (`error_declaration_invalid`); valid declarations pass both and the artifact still ends at step 8 while V8, V9 and V11 are not implemented; declared codes registered as domain `0x7F` at installation and rendered as `plugin_code`; an undeclared worker code becomes `ERR_PLUGIN_CODE_UNDECLARED` | unit + real-card | DEV-2 |
| CT-EXT-80 | Agent session to a data-service-hosted management handler: with `nv-stx-provider@cp-020` hosted by nv-stx-lb and declaring `nv-stx.mgmt-handler.v1`, nv-stx-agent is refused on `providers/cp-020/nvpv.sock` and accepted on `provider-mgmt/cp-020/mgmt.sock`; nv-stx-lb is refused on `mgmt.sock`; a `HELLO` on `mgmt.sock` that lists any family other than `nv-stx.mgmt-handler.v1` gets `SESSION_ERROR` (`protocol_violation`); the lb host refuses `nv-stx.mgmt-handler.v1` on `nvpv.sock`; a CP-020 management route dispatches over the agent session; `nv-stx-provider@cp-023` (agent-hosted) and a data-service-hosted provider that does not declare the family have no `mgmt.sock`. Status (#1591): the off-card half is done (`provider_channel/host.rs` `ct_ext_80_*`, the agent's `mgmt/providers/tests.rs` CP-020 cases, CP-020's `main_activation.rs`); owed are the real-card half and the lb host refusing `nv-stx.mgmt-handler.v1` on `nvpv.sock`. The code cites INV-EXT-80 for the exclusive-family rule until an invariant of its own is numbered | real-card | DEV-3 |
| CT-EXT-81 | Hook catalogue (0.9): `schemas/records/ext-hook-catalogue.v1.json` equals §3.9 (codes, names, subscribability, byte access), §3.9.1 (modes and classes) and §3.10.4 (each class's default and allowed policies for required and optional declarations); every default is in its allowed set, no required declaration allows `skip-on-timeout` or `best-effort`, and `object.commit-check` offers no mode. The Rust loader reads the same file | golden-fixture | M0 |
| CT-EXT-82 | Package-manifest schema (0.9): valid `extension` and `privileges` fixtures pass `schemas/records/ext-package-manifest.v1.schema.json` under an independent JSON Schema 2020-12 validator and the existing V10/V12 checks; each invalid fixture fails at its recorded instance path and keyword; the schema uses only the reference subset's keywords | golden-fixture | M0 |
| CT-EXT-83 | V8 byte rules (0.11, §3.6.1), each a refusal paired with an acceptance through the real verifier: (a) an entrypoint without a build record ⇒ `foreign_language_worker`, with a bound record ⇒ passes V8; (b) `libstdc++.so.6` needed and not declared ⇒ `foreign_language_worker`, declared with that `soname` ⇒ passes; (c) `libfoo.so.1` needed and not declared ⇒ `undeclared_native_dependency`, declared ⇒ passes, a name-prefix near miss (`libfoo.so.1` vs a declared `libfoo.so.2`) ⇒ refused, the other triple's loader ⇒ refused; (d) a `data/` file starting `#!` or with the ELF magic ⇒ `foreign_language_worker`, a `data/` file of other bytes ⇒ passes. Both verifiers (SEAM-19 F24 goldens) | golden-fixture, unit | M0 |
| CT-EXT-84 | Worker-message `extensions` cap and allocation bound (0.13, §3.12.2, INV-EXT-76). (a) DENY: a `HELLO`, `INVOKE_RESULT` or `PING` with 17 entries, duplicate keys included, is refused as a protocol violation and closes the session, and the reader allocates nothing for it. (b) PRESERVE: the same messages with 16 entries are read (the session opens, the decision comes back, the `PING` is answered), and a critical entry among 16 is still refused (INV-EXT-75). (c) For every worst-case body at `max_control_body` (a flood, 16 entries beside a body-filling string or reason, a body-filling `bytes` field, growing duplicate strings), receiving the frame allocates at most `24 + max_control_body` bytes beyond the receive buffer. (d) The reader agrees with prost field by field: on the golden fixtures, including `hello-16-extensions.hex` and `hello-17-extensions.hex`, on a table of decoding-rule cases, and in the `ext-worker-session` fuzz target (oracle O5) | golden-fixture, unit, fuzz | M0 |
| CT-EXT-85 | Zero-plugin host and the staged G5 (0.15, §3.15.1, INV-EXT-78, INV-EXT-79). (a) PRESERVE: `plan()` returns the empty plan for every `PlanOperation`, and G5 passes it. (b) DENY: G5 refuses a non-empty plan, with a required gate or without one, with `EXT_UNSUPPORTED`. (c) The W1 plan plus G5 allocate nothing over 10 000 writes, with the counting-allocator controls of CT-EXT-43. (d) The host is usable as `Arc<dyn HookDispatcher>` and `Arc<dyn ProcessingAuthority>`. The trait-level call with a minted `RequestContext` is the kernel's engine test | unit | DEV-0 |
| CT-EXT-86 | Provider C ABI layout (0.16, §3.19.4; OD-EXT-07). The normative header `schemas/ffi/ext-provider-abi.v1.h` compiles with SEAM-10's `nvstx_common.h` and the shim header in one strict C11 and one C++17 unit (the T5-08 units; no name collides). Every `<struct>.sizeof` and `<struct>.<field>` value both compilers report equals the hand-written golden `schemas/ffi/ext-provider-abi.v1.layout.json`, with the same key set on all three sides. The C++17 unit checks that every function returns `nvstx_status_t`. An empty table is NO DATA. Falsified by a changed golden offset, a field reorder at equal size, and a redeclared `nvstx_handle_t`. Since 0.22 the header names every quoted include without a `/` (§3.19.4), and the test refuses one that has a `/`; the paired positive is the layout check itself, which compiles the header through the include directory. Its home is interim: the units are built by `nv-stx-nvidia-sys`'s `build.rs` and checked in its `tests/ct_ext_86_provider_abi_layout.rs`, a SEAM-10 crate, because no SEAM-16 crate has a C build yet and SEAM-10's crate must not depend on the provider ABI. The permanent home is a C test unit in `nv-stx-provider-abi` once it has one | unit | M0 |
| CT-EXT-87 | `nvpv/1` session (0.17, §3.19.5 implemented subset; INV-EXT-80; `crates/nv-stx-provider-sdk/tests/ct_ext_87_nvpv_session.rs`). (a) PRESERVE: `HELLO`, `HELLO_ACK`, an echo `DISPATCH` round trip and `SHUTDOWN` (the provider ends with `ServeEnd::Shutdown`), both in process and across a real process boundary (the test binary re-executed as the provider). (b) DENY, each with `EXT_PROVIDER_UNAVAILABLE` and no `DISPATCH` sent: a wrong release digest; no common family; an unknown required feature bit; a first frame that is not `HELLO`; a `HELLO` header over 64 KiB. The digest and family cases pair with (a), which uses the same provider and expectation helpers with the right values. The raw-provider cases have their own positive: the same raw provider with no required feature completes the handshake. (c) A family the provider did not accept is `ERR_UNSUPPORTED`, and a 300 KiB body is `ERR_LIMIT_EXCEEDED`; both are refused at the host, and the session still answers afterwards. (d) A provider under the wrong peer account is refused. The right account passes on the same harness. (1.0) The account comes from the `HELLO`'s `SCM_CREDENTIALS`: DENY a caller's stream without `SO_PASSCRED` and one given `SO_PASSCRED` after the provider wrote (both refused before any read; the provider's byte stays unread), a dialled provider closing before `HELLO` (refused before any credential read), and no credentials, two credentials messages, a truncated control buffer and pid 0 (`check_credentials`); a first byte late in the `HELLO` deadline ends the handshake at that deadline, not one deadline later (`host.rs` unit tests); PRESERVE a socket-activated provider whose listener the host process created passes with the host's uid and `peer_pid()` equal to the serving child's pid, which `SO_PEERCRED` would not give (`ct_ext_87_socket_activation.rs`). A missed deadline is `ERR_DEADLINE_EXCEEDED`, effect unknown, and closes the session. (e) A provider that takes the `DISPATCH` and closes is `Interrupted` (effect unknown); the next call is refused before sending (effect `none`). (f) A provider trickling a valid `HELLO` one byte every 50 ms fails at the 400 ms `HELLO` deadline, well before its 4 s trickle ends. (g) (0.23) DENY: `Interrupted` and `DeadlineExceeded` carry the `DispatchIds` they were sent with, and `to_error()` maps them to effect `unknown`, never `none`, with those ids' `ReconcileRef` (for operation, commit and upload ids alike; not clamped in release). PRESERVE: every pre-send refusal is effect `none`, with no ids and no reconcile identity, retried per its code's class. A session broken after its `DISPATCH` for `Operation { 7 }` is `Interrupted` with exactly those ids and maps to an error reconciled by operation 7, and a missed deadline is `DeadlineExceeded` with the dispatched ids; a provider status naming no registered code decodes as `EXT_PROVIDER_UNAVAILABLE`; provider text is bounded and sanitized. (h) (0.22, 0.23) PRESERVE: a raw provider reads the `DISPATCH` and decodes the `correlation` derived from the caller's `ReconcileRef::Operation` (the ID's 16 big-endian bytes, computed by the test) and the exact `trace`; the session's first dispatch is stream 1, `request_id` 1. `Commit` and `Upload` derive from their IDs, and an upload's parts share one correlation. DENY: `DispatchIds::new` refuses an all-zero ID and every variant of the §3.19.5 table marked refused, as `InvalidRequest` (`ERR_INTERNAL`, effect `none`, no reconcile), so no dispatch exists to send; a refused variant and an all-zero ID carry different details, each naming its own case. The fuzz half is the cargo-fuzz target `nvpv-frame` (`fuzz/fuzz_targets/nvpv_frame.rs`): arbitrary provider bytes against `HostSession::handshake` and up to three dispatches; no panic, every call after a session-closing error refused, every host frame a valid host frame with the derived correlation, every post-send failure carrying the sent ids and mapping to effect `unknown` with their `ReconcileRef`, `DispatchIds::new` refusing an all-zero ID on every input, and `frame::decode_header` agreeing with a header decoder written from §3.19.5's table | unit (two processes), fuzz | DEV-0 |
| CT-EXT-88 | `nvpv/1` fails closed when the provider is absent (0.17; INV-EXT-39, INV-EXT-80). No socket file is `EXT_PROVIDER_MISSING`. A socket file with no listener (a stopped unit) is `EXT_PROVIDER_UNAVAILABLE`. Neither returns a session. The paired positive is CT-EXT-87 (a) on the same harness. The real-card half is CT-EXT-44 | unit | DEV-0 |
| CT-EXT-89 | `nvpv/1` framing and golden bytes (0.17; INV-EXT-81). The prost encodings of `Hello`, `HelloAck`, `Dispatch` and `DispatchResult` equal the fixtures in `schemas/rpc/fixtures/ext-provider/messages.v1/`, which come only from the independent encoder `tools/fixture-ref/nvpv_ref.py` (`--check`). The header fixtures in `frame-header.v1/` are accepted or refused as named: a good `DISPATCH` header; `NVWK` magic; a `HELLO` over 64 KiB; an undefined flag bit. A body length over the cap is refused after exactly 24 bytes have been read | unit | M0 |
| CT-EXT-90 | Attestation providers fail closed (0.18, §3.19.6, INV-EXT-82, INV-EXT-83). **DENY:**<br>- a verifier with no attestation provider linked issues no `Tpm20QuoteV1` or `Bf3SpdmRedfishV1` challenge and refuses that evidence with `ID_UNSUPPORTED_EVIDENCE_FORMAT`;<br>- the agent with no collector answers `EXT_PROVIDER_MISSING`, and never falls back to another format or to `DevelopmentNone` in production;<br>- verifier start is refused for a provider registering an unknown code, code 4 under `bluefield`, or a code already held.<br>**PRESERVE:** with `nv-stx-attest-tpm` linked, the CT-ID-58 vectors verify byte-identically through the provider, and `DevelopmentNone` still works in the development trust domain. Written with the attestation move | unit | DEV-0 |
| CT-EXT-91 | `Collect` over `nvpv/1` (0.18, §3.19.6 items 3-4, INV-EXT-84), against a fixture TPM. **PRESERVE:** a quote container that the verifier half accepts. **DENY:**<br>- an undecodable request is `ERR_MALFORMED_MESSAGE`;<br>- a 257-byte selector is `ERR_LIMIT_EXCEEDED`;<br>- a foreign format code is `ID_UNSUPPORTED_EVIDENCE_FORMAT`;<br>- an absent device is `ERR_DEPENDENCY_UNAVAILABLE`;<br>- method 2 is `ERR_UNSUPPORTED` (§3.19.5 implemented subset);<br>- a tampered answer is refused by the verifier, never admitted.<br>Then on the NitroTPM test instance (generic-host evidence, `virtualized-host`). Written with the collector | unit + generic-host | M0 |
| CT-EXT-92 | No hardware attestation in core (0.18, INV-EXT-82). The dependency half is already SEAM-01 INV-WS-60 (R1, #520): no `tss-esapi*`, `tpm2-*` or `tss2-*` crate in a core crate or core-only artifact, transitively. The new SEAM-01 check covers the rest: it fails on a planted vendor identifier or feature in a core crate, and on an edge to a verifier half from anything but nv-stx-verifier. It passes on the provider packages and on comments. The real workspace is green after the move. Its SEAM-01 CT-WS number is assigned by the SEAM-01 change | static | M0 |
| CT-EXT-93 | Provisional `CAbiModule` loading and dispatch (0.19, §3.19.4 prototype; INV-EXT-42; `crates/nv-stx-extension/tests/ct_ext_93_cabi_module.rs`, `providers::cabi` unit tests, `nv-stx-provider-abi/tests/ct_ext_93_rust_layout.rs`). Each test loads its own copy of the fixture library, and a fixture older than any source in cargo's dep-info beside it is NO DATA. **PRESERVE:** the admitted fixture loads (family `nv-stx.test.xor.v1` 1.0), round-trips batches, and stays mapped after the module drops. **DENY:** a wrong digest is refused before `dlopen` (the copy is never mapped), with the same file and its true digest as the paired positive; a library whose query refuses (a family that does not fit) is refused; a library loaded through a closed descriptor is never handed back for the next library opened on the same number; each broken table rule (size, version, required flag, reserved fields, family NUL, missing function) is refused beside the valid table; a library admitted as another family, and one whose family has no completion record the loader can receive (its `init` panics, so a `Family` refusal proves `init` never ran), are refused before `init`, the same xor library admitted as its own family loading as the paired positive; a completion whose `out_len` exceeds the outputs is refused as `NVSTX_E_INTERNAL` with the caller's outputs untouched, the same module's next batch round-tripping as the paired positive. The Rust mirrors equal the CT-EXT-86 golden, the third source after C11 and C++17 | unit | M0 |
| CT-EXT-94 | Panic and hang containment (0.19, §3.19.4 prototype). A panic inside `submit_batch` is caught by the shim: the batch fails fail-stopped, every later call is refused, the same library answers `NVSTX_E_PANIC` from then on, and the host process survives. The paired positive is the same module answering before the panic. A batch whose completion never comes is cancelled at the deadline and waited for through the grace; the module then fail-stops, and the caller's output is untouched | unit | M0 |
| CT-EXT-95 | The provisional loader is in no release graph but the allow-listed one (0.19; SEAM-01 0.47 `check-layers`, `ct_ext_95_no_artifact_enables_the_cabi_prototype`; S4.12, the XO's ruling of 12 November 2026 under OD-EXT-03 interim (b): an explicit allow-list of exactly one (artifact, family) pair, nv-stx-storage's `data-path` × `nv-stx.ec.v1`, `ct_ext_95_only_storage_data_path_enables_the_loader_and_no_core_crate_links_cp012`, `ct_ext_95_the_allowed_artifact_loads_only_the_pinned_family`). **DENY:** an `[artifacts]` package enabling `nv-stx-extension/cabi-prototype` on its edge, or through a plain, weak or renamed feature forward of any (artifact, feature) outside the allow-list; any other feature of `nv-stx-extension` itself (such as `full`) chaining to `cabi-prototype`; a core crate (L0..L4, L7) with an edge of any kind to the allowed family's provider (CP-012); an allowed artifact's source naming `providers::cabi` or `CAbiModule` (it loads only through the family-pinned `providers::ec`); a pinned module that pins another family or names a second one. **PRESERVE:** the real lb, storage, kms and nv-stx-extension manifests, the services' real feature sets (storage's `data-path` included), a test crate enabling it, and the real storage sources and pinned module | static | M0 |
| CT-EXT-96 | The lending data-path dispatch (0.20, §3.19.4; `crates/nv-stx-extension/tests/ct_ext_96_lent_batch.rs`, run with the counting allocator as the binary's global allocator). **PRESERVE:** a lent batch round-trips and comes back as the caller's own allocations (the same addresses: the provider wrote in place, nothing was staged or swapped), and after one warm-up batch, 100 lent batches allocate nothing in the host. The counter's positive controls run before and after, and the copying `run_batch` over the same bytes does count allocations. **DENY:** an `out_len` above the outputs, a provider refusal at submit, and an overflowing deadline each return the batch (the same addresses) with the module still usable; a panic during a lent batch fail-stops with nothing returned, a safe allocator-reuse probe with its own positive control shows the leaked buffers are never freed, and a later lent batch on the fail-stopped module is refused before the provider is called and comes back untouched. **Leak cap** (`tests/ct_ext_96_leak_cap.rs`, its own binary): the tally grows by one batch per fail-stop, every load below the cap succeeds and answers (PRESERVE), and the load after the cap-th fail-stop is refused with `LeakCap` before anything is read, as is the next batch of a module loaded before the cap, its batch returned untouched (DENY); the cap is per family on both paths: a module of a second runnable family (`cabi_fixture_second`) loaded before the cap still runs a batch after it, and a fresh load of that family succeeds (PRESERVE). **In place, by an independent oracle** (0.21): the fixture's `ADDR` op reports the addresses it was handed, which equal the caller's own buffers on two successive lent batches; through the copying `run_batch` they differ (positive control). **Leak bytes** (0.21, `tests/ct_ext_96_leak_bytes.rs`, its own binary): a fail-stop leaking a 1 MiB output and a 64-byte input adds at least those bytes and under 4 KiB more to the tally; its event, captured by a thread-scoped recording subscriber, reports the same `leaked_bytes` and the `err` fields of the registered `EXT_PROVIDER_UNAVAILABLE` row with `retry` `backoff`; a second fail-stop leaking 64 MiB trips the cap's byte half at 2 batches (`retry` `after_change`), and the next load is refused with `LeakCap`. **Debug** (0.21): a 2 × 1 MiB batch and a `LentError` carrying it format in under 256 bytes with no payload byte, naming counts and byte totals. The provider side's absence of allocation is by construction (the export shim's stack slice tables) and is measured, not counted, by the CT-EXT-46 harness | unit | M0 |
| CT-EXT-97 | No data-path dispatch site uses the copying `run_batch` (0.21, §3.19.4; `crates/nv-stx-extension/tests/ct_ext_97_no_copying_dispatch.rs`, with or without `cabi-prototype`). Every product source (`crates/*/src`, `services/*/src`, `providers/*/src`, `plugins/*/src`, `tools/*/src`), comments removed, uses the identifier `run_batch` only in its definition or in a file the check's allowlist names, which review fills only for callers off the data path (empty at 0.21). **Can fail:** the scanner's own controls find a call, a method path and a spaced call, and ignore `run_batch_lent`, longer identifiers and comments. **NO DATA:** a root with no source, fewer than 300 product sources, or the definition not found exactly once | static | M0 |
| CT-EXT-98 | The provider's peer-credential read happens only in the initial pid namespace (0.23, §3.19.5; INV-EXT-85; the tests of `crates/nv-stx-provider-sdk/src/nvpv.rs`). (a) `pid_ns_is_initial`: PRESERVE `0xEFFFFFFC` (= 4026531836); DENY `0xEFFFFFFB`, `0xEFFFFFFD`, 0, a child-namespace inode (4026532500) and `u64::MAX`. (b) DENY, injected probe: a child-namespace inode and a failing probe each return `ServeError::PidNamespace` and write nothing. The expected uid is wrong on purpose, so a credential read placed before the guard would show as `WrongHost`; paired, the initial inode with the same uid is `WrongHost`. (c) PRESERVE, injected: the initial inode and the right euid complete the handshake to `ServeEnd::Shutdown`, and `host_uid: None` never runs the probe. (d) The real probe: `serve` in the test's own namespace. In the initial namespace the right euid completes the handshake. In a child namespace (a containerised builder) that half is **NO DATA**, never a pass, and the test checks that the real probe refuses instead | unit | DEV-0 |
| CT-EXT-99 | Socket activation adopts only this process's one named listening `AF_UNIX` stream socket (1.0, §3.19.5; OD-EXT-36 (a); INV-EXT-39; `crates/nv-stx-provider-sdk/src/activation.rs` and `tests/ct_ext_87_socket_activation.rs`). (a) DENY, one per rule, each with its exact refusal: no `LISTEN_PID`/`LISTEN_FDS`, a foreign or non-numeric `LISTEN_PID`, `LISTEN_FDS` of 0 or 2, a wrong, listed or absent `LISTEN_FDNAMES`; a connected socket, a `SOCK_DGRAM` socket, an `AF_INET` stream listener and an `AF_INET` datagram socket; PRESERVE: the right variables and a listening `UnixListener`. (b) Across a process boundary (the test binary re-executed with the listener on fd 3 and `LISTEN_PID` set to its own pid): PRESERVE, the provider adopts fd 3, which is close-on-exec, with the variables consumed and a second call finding nothing, and serves a `HELLO`, a dispatch and a `SHUTDOWN` to a `HostSession`; DENY, a `LISTEN_PID` naming another process adopts nothing | unit | DEV-0 |
| CT-EXT-100 | `binding.changed` payload v1 and its emission (1.0, §3.18.4; `crates/nv-stx-metadata/src/records/plugin_binding.rs` `binding_changed_tests`, `providers/cp-019-tikv-metadata/tests/bed_seed_binding_tool.rs`). (a) PRESERVE: a payload round-trips with every field at its fixed offset, both `Enabled` and `Disabled`/`Cancel`; DENY, each refused on decode: one byte short or long, version 2, an all-zero bucket or binding, either generation 0, `desired_state` 0 or 3, `disable_mode` 3, `Disabled` without a mode, `Enabled` with one; and on encode: `Unspecified` desired, an unpaired mode, generation 0. (b) Every binding write (create, then disable, a disable of another mode, enable) commits exactly one event in its own transaction, read back at its (partition 0, order, event ID) key with type `nvstx.binding.changed.v1`, the namespace's policy generation and the payload of the state it wrote; the partition head names the last event at `next_order` = events + 1. A run that changes nothing writes no event | unit | DEV-1 |
| CT-EXT-101 | Host method `metadata.dispatch` (1.0, §3.19.5 "Host method `metadata.dispatch`"; OD-EXT-29 (a); lands with the KMS 2e (ii-a2) code). PRESERVE: inside an open `DISPATCH` on the admitted CP-023 session, one `REQUEST` `0x0101` with the same `correlation` reaches the metadata role as a byte-identical body with the same `request_id` and `origin.provider` = (`0x0101`, `"cp-023"`, the session's admitted release digest), and its `RESPONSE` carries storage's status. DENY at CP-019, each before any read or write: a `provider`-origin dispatch whose `operation` is not on that (`provider_code`, `provider`) allowlist (another Metadata-role mutation); an absent origin or an unset `from` (`protocol_violation`); an SCC `request_id` that differs from the body's field 1. DENY, each never forwarded: the method on another provider's session; with no open `DISPATCH`; under another `correlation`; a second `REQUEST` before the first one's `RESPONSE` (`SESSION_ERROR`); `body_total` above `max_body` (`ERR_LIMIT_EXCEEDED`); and a forward that fails, which reaches CP-023 as a failed `RESPONSE` while CP-023 commits nothing | unit + integration | DEV-2 |

## 11 Related seams

| Seam | Relationship | Shared types and rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Crate homes, layers, `link-mode` (this seam decides OD-WS-04 via OD-EXT-03), unsafe allowlist for `sandbox::spawn` and `-rt`; `ProcessingAuthority` home (OD-EXT-28); agent linkage of `nv-stx-extension-api` for `nvpv/1` | `nv-stx-extension-api`, `nv-stx-package`, SDK crates; INV-WS-03/06/09/17 |
| SEAM-02 domain-model (DM) | ID kinds 0x0040-0x005F (0x0049 is `EgressGrantId` `xg`, shared with NET; `DestinationGrantId` is AUZ 0x00D8 `gt`; SEAM-02 §3.2), generation types, `RequestContext`, `ExtensionContext`, `ProviderRef`, `DevelopmentEpoch` | `BindingGeneration`, `PipelineGeneration`, `ProviderProfileGeneration`, `LeaseGeneration`, `ArtifactDigest` (the release digest; declared in `nv-stx-types`, SEAM-02 §3.7b; semantics SEAM-19 §3.14) |
| SEAM-03 metadata-store (MD) | Bytes of every extension record (including `PluginPackage`, administrative family `0x0D`, SEAM-03 §3.4.6), outbox envelope and consumers (event classes and the hook mapping of §3.18.4; `binding.changed` emitted here; mandatory consumers per SEAM-03 §3.12), `ScopedCatalog`; DestinationGrant family `0x44` | Families `0x09`, `0x0A`, `0x0E`, `0x17`, `0x80`-`0x85`, admin `0x07`/`0x08`; `binding_set_generation` (OD-EXT-18) |
| SEAM-04 persistence-format (PF) | Representation tags written by transform providers; CP-014/CP-012 packaging | `PackageDigest` in receipts |
| SEAM-05 object-io-protocol (IO) | Hook positions W1-W7/R1-R7, guard set (G5, G6), `ReleaseDecision`, staged candidates for derived output | `HookDispatcher`, `PublicationSink` (OD-EXT-01), `ReleaseState` (OD-EXT-02) |
| SEAM-06 locking-fencing (LK) | Proposals rechecked against locks/retention; job fences | INV-LK-44, CT-LK-32 |
| SEAM-07 s3-api (S3) | CP-021, quarantine HEAD/LIST disclosure, `head.admit`/`list.admit`/`get.admit` error mapping | `ProtocolAdapter` (S3 shape there) |
| SEAM-08 lb-storage-rpc (RPC) | Carries `HookCorrelation`; worker eligibility includes required bindings/providers | `HookCorrelation`, `AdmissionReceipt` |
| SEAM-09 data-transport (TR) | Native processing profiles, `RegisteredBufferLease`, buffer classes, DMA fencing | `map_window`, `submit_transfer`, `request_native_operation` |
| SEAM-10 native-ffi (FFI) | Provider C ABI reuses its conventions; `AdmittedArtifact` produced by the verifier | OD-FFI-11, INV-FFI-21, INV-FFI-30 |
| SEAM-11 cluster-topology (TOP) | Worker selection with plugin/runtime capabilities; `PlacementPolicy`/`MaintenancePlanner` families; `nv-stx-extension-api` re-exports `PlacementPolicy`/`MaintenancePlanner`/`RequestScorer` from `nv-stx-topology` (OD-TOP-05 (a); SEAM-01 §3.3 L2 edge) | `WorkerRequirements` |
| SEAM-12 network-topology (NET) | Workers have no network interfaces; provider processes bind no wildcard listener and no TCP listener for `nvpv/1`; their `nvpv/1` sockets are listeners `ext.provider.local` (0x0062, to the host) and `ext.provider.mgmt.local` (0x0063, nv-stx-agent's session to a data-service-hosted management handler); egress planes and the netns/firewall mechanism behind broker egress; the `EgressGrant` record (§3.5 there) that every `ConnectorEgressPolicy` references (§3.24) | OD-EXT-27; listeners 0x0062, 0x0063 |
| SEAM-13 service-identity (ID) | Admission of broker-hosting services; mTLS for remote workers and provider processes; verifier packages; (0.18) the attestation formats, their codes, the format-to-provider table and the `Collect` bodies that the attestation providers of §3.19.6 implement | `ServiceInstanceRef` authorship of receipts; (0.18) the `nv-stx.attest.v1` and `nv-stx.attest-verify.v1` packaging, hosting and fail-closed rules |
| SEAM-14 authn-authz (AUZ) | `AuthenticationProvider` semantics; CP-018 decisions; capability issuance; `InvocationGrant` (`CapKind::PluginInvocation`, §3.15-§3.16 there) from which the broker derives every handle of an invocation (§3.14.3), with revalidation per §3.18 there; the derived-output `DestinationGrant`/`DestinationGrantId` (0x00D8 `gt`, §3.16 there) used by `output.destination_grant`, `begin_output` and `OutputWriter::begin` | Effective-rights intersection inputs |
| SEAM-15 key-provider (KEY) | CP-011 key use; secret-reference value protection (OD-EXT-10) | `LeasedKey` |
| SEAM-17 management-api (MGT) | All plugin, binding, config, job, processing and representation routes; warning delivery (`Warning`, §3.9 there); `/dev/v1`; the PCFG descriptor profile, engine, limits and callback messages/budgets (§3.16 there, OD-MGT-06; consumed by §3.22); management dispatch to providers over the agent `nvpv/1` session (`nv-stx.mgmt-handler.v1`, §3.2.1 and §3.20 there; for a handler hosted by nv-stx-lb or nv-stx-storage on `provider-mgmt/<cp>/mgmt.sock`, SEAM-12 0x0063, §3.19.5 here), with bodies above `max_body` as `nvpv/1` `DATA` frames (OD-MGT-29 (d), §3.19.5 here); callback failures surface as `MGT_VALIDATION_UNAVAILABLE` | Error classes of §6.1, warning JSON |
| SEAM-18 telemetry-audit (TEL) | Hook spans, plugin metrics, audit of package/binding/hook/lease outcomes (MVP §16 L1087); `TraceContext` in `nvwk/1` `Invoke` (`InvocationContext.trace`) and the `nvpv/1` dispatch header; `origin_trace_id` in the job record (§3.13 there) | `TraceContext` v1; metric names `nvstx_ext_*` and `nvstx_plugin_<approved_name>` (§3.12 there; observability only, never billing evidence); audit kinds `ext.*` (§3.6 there) |
| SEAM-19 deployment-runtime (DEP) | Artifact container and signatures, manifest core `ArtifactManifest` around this seam's `extension` object (§3.14 there), verification steps 1-15 and `DEP_*` codes into which V8-V12 plug at step 8 (§3.15 there), preview-worker placement (OD-DEP-17 = OD-EXT-19), worker pool budget (§3.8 there), process model, cgroup delegation (including a worker subtree for nv-stx-lb if OD-EXT-04 (a) stands), `nv-stx-provider@<cp>` units and their `nvpv/1` sockets (`nv-stx-provider@<cp>.socket`; `nv-stx-provider-mgmt@<cp>.socket` for a data-service-hosted management handler), development-mode state; verification-policy types `VerificationPolicy<'a>`/`AdmissionMode` and `TrustPolicy.freshness_max_age_s` used by `PackageVerifier` (§3.6) | OD-EXT-04, OD-EXT-05 (with OD-DEP-06), OD-EXT-08 (= OD-DEP-07/OD-DEP-08), OD-EXT-19 (= OD-DEP-17), OD-EXT-27; `development_epoch` (OD-DEP-12) |
| SEAM-20 errors-retries (ERR) | Registration of `EXT_*` codes, kinds and retry classes in `schemas/errors/ext.v1.toml` (domain `0x10`); backoff profile `ext.job` for job retries; package-local plugin codes (domain `0x7F`) from manifest `errors[]` | §6.1; SEAM-20 §3.3, §3.4, §3.6, §3.12, §3.20, §3.24 |
| SEAM-21 admission-quotas (ADM) | Worker and job budgets (`WorkerPoolSpec`, including the warm pool, §3.18 there), fairness, `SlowDown` under `throttle-source` | plugin quota dimensions (ADMIN §6 L210) |
| SEAM-22 kms-service (KMS) | CP-022 hosting inside nv-stx-kms only | `nv-stx.kms-adapter.v1` |
| SEAM-23 console-distribution (CON) | Package download, fan-out, rollout records; PDK controller | release digest, upload sessions |
| SEAM-24 backup-recovery (BAK) | Extension state in backups; restore rule (§3.27); CP-005 hosting; `nvpv/1` `REQUEST`/`RESPONSE` for `RecoveryHost`/`RestoreHost`/`ImportHost` (OD-EXT-29 = OD-BAK-20 (a)) and the `HELLO_ACK` `session_secret`; backup destinations as a SEAM-12 `EgressGrant` (owner `Provider("cp-005")`, purpose E-11) plus `ConnectorEgressPolicy` (SEAM-24 §3.9.2) | `nv-stx.recovery.v1` (protobuf bodies) |
| SEAM-25 billing-metering (BIL) | Trusted plugin meters through `MeterCounterSet` checkpoints appended as `metering.evidence` (§3.25); CP-023 process provider | `plugin.invocations`/`plugin.cpu_ms`/`plugin.output_bytes`/`plugin.egress_bytes` (0x0030-0x0033), `MeterEvidenceSource::BrokerCounter` (SEAM-25 §3.6) |
| SEAM-26 nvidia-platform (NVP) | `SoftwareIntegrationDescriptor` content; adapter families; package mechanics here (§3.31.9); `nvpv/1` dispatch header, `DISPATCH_ITEM`/`CREDIT` streaming and deterministic-CBOR bodies (§3.15 there, §3.19.5 here) | `manifest.integration`, OD-EXT-26 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-EXT-01 | SEAM-05 places `HookGate`/`PublicationApi` in `nv-stx-object-io` with `nv-stx-extension` depending on it; SEAM-01 forbids same-layer L4 edges | (a) `HookDispatcher` and `PublicationSink` in `nv-stx-extension-api`, wired by nv-stx-storage; (b) keep SEAM-05 placement and move extension to L5 | Interim (M0 freeze, 6 November 2026): (a); update SEAM-05 §3.3 in the same change | M0 freeze with SEAM-01/SEAM-05 |
| OD-EXT-02 | Home of `EvidenceState`, `ReleaseState`, `PublicationProfile`, `ReceiptRef` needed by MD (L2), IO (L4) and EXT | (a) `nv-stx-types::processing` (DM hosts, EXT semantics); (b) `nv-stx-extension-api` with an MD→extension-api edge | Interim (M0 freeze, 6 November 2026): (a), adopting SEAM-05's six `ReleaseState` values plus the separate per-gate `EvidenceState` of MKT §7 L259 | M0 with SEAM-02/03/05 |
| OD-EXT-03 | Provider artifact form (resolves OD-WS-04) given "unselected packages physically absent" (MVP §18 L1342) | (a) all static, profile-specific release builds; (b) `cdylib` behind the provider C ABI for CP-009..CP-012; (c) process providers with batched shared-memory IPC | Interim (M0 freeze, 6 November 2026): Foundation static; CP-009..CP-012 (b) with a generated native shim crate `nv-stx-provider-abi` added to SEAM-01; CP-023/005/006/020 process; fall back to (a) if (b) costs > 2 % at 1 MiB records on BF3 (D35: this BF3 measurement is NOT_AVAILABLE and is re-scoped to generic hosts, §3.32). **Direction (0.20; XO ruling D36, 4 November 2026; still open):** (b) only as a **lending** cdylib (§3.19.4 0.20); a copying loader is not acceptable on the data path. Builder evidence, not card evidence (CT-EXT-46 harness):<br>- the copying prototype's ABI call costs 30–180 ns per batch, and its staging copies add 5–90 % over static at ≤ 1 MiB records (`evidence/runs/seam16-ct-ext-46-builder-20261104/`);<br>- the lending dispatch costs about 110–135 ns per batch at one buffer, 135–160 ns at 16 and 770–930 ns at 256 (null provider), flat in the bytes;<br>- lent against static at 1 MiB records has every p50 between −0.95 % and +0.86 % (AES-GCM and LZ4, batches 1, 16 and 256, three runs); 3 of the 18 CIs exclude zero, all positive and at most +0.8 %, and 3 reach above 2 % (`evidence/runs/seam16-ct-ext-96-lent-builder-20261104/`);<br>- the copying loader's residual at ≥ 1 MiB per batch is a hypothesis.<br>Closes on a lending-loader run on the EC2 target hardware of the generic profile (the T1 bed class; D35 replaced the BF3 measurement, XO correction of 4 November 2026); until then the shared-builder figures stay builder evidence and the residual a hypothesis | M0 measurement |
| OD-EXT-04 | How nv-stx-lb runs metadata gates (SEAM-01 linkage omits the extension runtime from lb) | (a) link `nv-stx-extension` feature `gate` into lb; (b) lb calls the storage-side broker over local IPC; (c) all gates only at storage | **Closed (1.0): (a)** (SEAM-19 owner's ruling and XO pilot ruling, 10 November 2026; built by #1889, S2.7 slices A+B). nv-stx-lb links `nv-stx-extension` feature `gate` and runs metadata gates on confined workers on its own card: `nvstx-lbworker@<uid>` units in `nvstx-data-workers-lb.slice` (`MemoryMax=256M`, each worker 64 MiB), uid range [1 065 536, 1 069 631], with nv-stx-lb's own polkit clause (SEAM-19 §3.4, §3.5). `put.admit` runs at the lb before the body (§3.21 "`put.admit` at nv-stx-lb as built"), and storage still re-verifies (INV-EXT-22, OD-EXT-11). Ingress-only LB cards have no storage service, and `put.admit` must run before expensive content [ARCH] (MVP §9 L592). The (b)/(c) fallback is retired | M0 with SEAM-01/SEAM-08/SEAM-19 |
| OD-EXT-05 | Worker spawn and confinement mechanism | (a) in-service `clone3` + seccomp + Landlock under a systemd-delegated cgroup subtree; (b) systemd transient units requested from the agent; (c) external helper (bubblewrap-like) | Interim (M0 freeze, 6 November 2026): (a), qualified on kernel 6.8 (the D26 pin), for plugin and preview workers alike (paired with SEAM-19 OD-DEP-06 (a)); the agent requests no worker (OD-EXT-19 = SEAM-19 OD-DEP-17). Proposed replacement, still open pending card evidence: the systemd worker-template route of §12.2 (W.3 showed that a `CAP_SETUID`/`CAP_SETGID`-only spawner cannot switch to the slot uid) | M0 with SEAM-19 |
| OD-EXT-06 | Worker RPC encoding | (a) protobuf in `NVWK` frames; (b) postcard/bincode; (c) FlatBuffers | Interim (M0 freeze, 6 November 2026): (a), same toolchain as OD-RPC-01; raw `DATA` frames avoid payload re-encoding | M0 |
| OD-EXT-07 | Provider C ABI conventions | adopt SEAM-10 `nvstx_hdr_t`/`required_flags`/status; define separately | Closed in draft (0.16): adopt. `schemas/ffi/ext-provider-abi.v1.h` includes SEAM-10's shared header `nvstx_common.h` (in `native/include/`; by name since 0.22, §3.19.4), so one status set (including `NVSTX_E_PANIC`, -63), one struct header and one error-detail record serve both boundaries. Paired with SEAM-10 OD-FFI-11 (closed in draft, 0.7) | M0 with SEAM-10 |
| OD-EXT-08 | Package container, signature and provenance envelope: DIST fixes the bound fields and one immutable format for unsigned development and signed production, but chooses no container, manifest schema or envelope (DIST §2 L27-L35; DIST §6 L153 says M0 freezes them). Tracked by its owner SEAM-19 OD-DEP-07 (container) and OD-DEP-08 (signature envelope); this row only mirrors their default | (a) `.nvx` v1 tar with embedded DSSE signatures (`signatures/*.dsse.json`) and an OCI projection as a transport form; (b) OCI image layout directory as the native form; (c) Cosign bundle only | **Closed (8 November 2026, WP-M0-07 task 8 Gate A confirmation), following its owner**: SEAM-19 OD-DEP-07 and OD-DEP-08 are closed at (a) on the frozen 1.0 text (SEAM-19 §3.14, §3.15), so this mirror row closes with them (closed in draft with them at SEAM-19 0.4, WP-M0-08 task 2). If the owner reopens either, this row reopens too. (a), SEAM-19's default: `.nvx` v1 with embedded DSSE and an OCI projection; release digest = `artifact_digest` = SHA-256 of RFC 8785 canonical `manifest.json`; the OCI digest is only a transport handle. Mapping an OCI reference (`name@sha256:<d>` names the OCI manifest digest; MKT §9 L352 writes `@sha256:<release-digest>`) to the release digest is SEAM-23 OD-CON-26 | M0 with SEAM-19 (owner, OD-DEP-07/OD-DEP-08) and SEAM-23 |
| OD-EXT-09 | Evidence state wire name `malicious` for non-scanner rejects | keep MKT names; rename to `rejected` | Interim (M0 freeze, 6 November 2026): Keep MKT names; add closed enum `reject_kind` = `content-policy` \| `malware` \| `schema` \| `format-unsupported` \| `other`, extended only by a new descriptor version | M0 |
| OD-EXT-10 | Ownership of the secret-reference store and whether scoped tokens may reach workers | (a) EXT owns resolution/binding and broker enforcement, MGT routes, MD records, value protection per metadata encryption profile (KEY/MD); (b) a new seam | (a); `Injected` default, `ScopedTokenToWorker` only for destination-scoped short-lived tokens | M1 with SEAM-03/15/17 |
| OD-EXT-11 | Who runs `get.admit` | (a) storage always; lb may pre-run for early rejection, storage verifies; (b) lb only | (a) [ARCH basis MVP §9 L613] | M1 |
| OD-EXT-12 | Authenticating receipts between services | (a) persisted receipt IDs + session-authenticated ephemeral admission receipts; (b) MAC'd portable receipts | Interim (M0 freeze, 6 November 2026): (a) | M0 with SEAM-08/SEAM-13 |
| OD-EXT-13 | Job claiming | (a) leaderless conditional claim on the queue index; (b) per-namespace coordinator lease | (a); revisit if CP-019 contention measured in M1 | M1 |
| OD-EXT-14 | Default limits (§3.30) | as listed | Interim (M0 freeze, 6 November 2026): Measure on BF3 in M0 and BF4 in M1; publish in the compatibility manifest | M0/M1 |
| OD-EXT-15 | Home of the PCFG engine | `nv-stx-package::config`; `nv-stx-extension-api::config`; new crate; SEAM-17 `nv-stx-mgmt-api::pcfg` | Resolved: SEAM-17 owns the engine (OD-MGT-06); this seam carries, lints and runs callbacks (§3.22.1) | Resolved 31 October 2026 (cross-seam audit) |
| OD-EXT-16 | Remote worker transport and stage | `nvwk/1` over mTLS; gRPC adapter | `nvwk/1` over TLS 1.3, no 0-RTT; M2 | M2 |
| OD-EXT-17 | Names of HEAD/LIST completion observations | `head.completed`/`list.completed`; one `request.completed` | Interim (M0 freeze, 6 November 2026): `head.completed`, `list.completed` | M0 |
| OD-EXT-18 | `PipelineGeneration` vs SEAM-03 `binding_set_generation` | one value; two values | Interim (M0 freeze, 6 November 2026): Two values (changed in 0.2 to align with SEAM-05 OD-IO-22 (a), closed in draft, and SEAM-02 §3.8). `BindingSetGeneration` (SEAM-02 type, EXT semantics, §3.3) advances on binding-set and ordering changes, and is the value recorded in the release decision, `HookCorrelation`, receipts and SEAM-03 `ObjectVersion.binding_set_generation`. `PipelineGeneration` (IO semantics) advances on transform selection, and EXT only reads it. The plan cache is keyed by both. Recorded at Gate B2 (WP-M0-18 task 3), together with the OD-IO-22 confirmation | M0 with SEAM-03 |
| OD-EXT-19 | Where configuration callback preview workers run, including on a host with no data service. Tracked by its owner SEAM-19 OD-DEP-17 (process placement); this row mirrors its default | storage extension host; CP-023 process; agent-requested transient sandbox unit; report unavailable | Interim (M0 freeze, 6 November 2026): SEAM-19's default: the storage extension host, or the CP-023 process when the card has no data service; never the agent and never agent-requested; with neither present the route reports pending validation (ADMIN §1.1 L40) | M0 with SEAM-19 (owner, OD-DEP-17) and SEAM-17 |
| OD-EXT-20 | Effect of receipt expiry on already released versions | none; opt-in `revalidate-on-expiry` | Opt-in per binding; default none | M2 |
| OD-EXT-21 | `throttle-source` backlog policy | allowed for required-gate bindings only; never | Required-gate bindings only | M1 with SEAM-21 |
| OD-EXT-22 | CP-001 HTTPS destination protocol/security profile (CPD §3 L97 says decide in M0) | signed webhook (HMAC over body + timestamp) with mTLS optional; OAuth bearer injection | Interim (M0 freeze, 6 November 2026): Egress profile `https-webhook-v1`: TLS 1.3, broker-injected HMAC-SHA256 signature header, no redirects across hosts | M0 with CP-001 |
| OD-EXT-23 | Licence/entitlement expiry contract (MKT §13 L669 requires an explicit contract) | suspend new work; ignore | Binding `Suspended(entitlement)` for new work; required gates follow their failure policy (reject/queue), never fail open; keys, outputs and reads unaffected | M1 |
| OD-EXT-24 | Deduplication across mutually distrustful principals inside one namespace creates an existence oracle (CONF §5.2 L202 asks for an assessment; MVP §10 L633 bounds reuse only by namespace, encryption profile/domain and retention domain) | (a) namespace-wide reduction domain as MVP §10 L633 allows; (b) add an optional finer `reduction_domain` selector (bucket or principal group) to `TransformContext`; (c) forbid cross-principal reuse by default | (b): baseline keeps (a) semantics, CP-009 accepts a `reduction_domain` narrowing that bucket owners may select; confidential profiles require the CONF assessment before (a) is offered | M1 with SEAM-04/SEAM-15 |
| OD-EXT-25 | CP-011 implementation used for M0 measurements and the first BF3 profile, given that DOCA AES-GCM status is inconsistent (GA vs alpha) between the DOCA library matrix and guide (NVI §2 NVI-13 L99) | (a) software AES-GCM on Arm (`aws-lc-rs`); (b) DOCA AES-GCM offload; (c) both behind per-direction capability discovery | Interim (M0 freeze, 6 November 2026): (a) as the baseline; add (b) only after it is qualified in M0 on DOCA 3.5.0098 (fsp01, D26) and separately on BF4, never inferred from BF3 or a generic label | M0 |
| OD-EXT-26 | NVIDIA adapters whose vendor contracts do not exist yet (Sentry/Tower: announced, no public versioned SDK/wire schema; DOCA Memos: no public versioned API found) (MVP §20 L1542; NVI §2 NVI-01 L19; NVI §2 NVI-14 L107) | (a) reserve `nv-stx.platform.*` and FP-03 adapter families with no methods; (b) speculative method sets | (a): families and manifest `integration` slot reserved, every method `EXT_UNSUPPORTED`, no endpoint invented; methods defined in SEAM-26 when a pinned artifact and schema exist | each adapter's profile gate |
| OD-EXT-27 | Channel between a systemd provider unit and its host (agent or data service) for `nvpv/1`, and between nv-stx-agent and a provider hosted by a data service that declares `nv-stx.mgmt-handler.v1` | (a) a systemd socket unit per provider instance (`nv-stx-provider@<cp>.socket`, Unix stream at `/run/nv-stx/providers/<cp>/nvpv.sock`, owned by the host's group, mode 0660): the provider's unit listens and the host connects, with a peer-credential check of the connecting host account; for a provider hosted by nv-stx-lb or nv-stx-storage that declares `nv-stx.mgmt-handler.v1`, a second socket unit `nv-stx-provider-mgmt@<cp>.socket` (Unix stream at `/run/nv-stx/provider-mgmt/<cp>/mgmt.sock`, group `nvstx-agent`, mode 0660; SEAM-12 0x0063) to which only nv-stx-agent connects and on which only `nv-stx.mgmt-handler.v1` is negotiated; (b) the host creates a socketpair and passes one end through a transient unit; (c) loopback TCP; (d) the hosting data service relays the agent's management dispatch over its own `nvpv.sock` session | **Closed (1 November 2026, WP-M0-15 tasks 1-2, Gate A input): (a)**, including the second socket unit. The neighbours already implement it: SEAM-12 listeners 0x0062 `ext.provider.local` and 0x0063 `ext.provider.mgmt.local`, SEAM-19 §3.5's `nv-stx-provider@.socket` and `nv-stx-provider-mgmt@.socket` units, and SEAM-17 §3.20's dispatch from the agent across the provider's process boundary (§12.1 S-08). The recorded default: (a), including the second socket unit; (c) is rejected because provider processes open no TCP listener (SEAM-12 no-wildcard rule); (d) is rejected because it routes management dispatch through the data service instead of from the router across the provider's process boundary (CPD §1 L45; SEAM-17 §3.20) | M0 with SEAM-19/SEAM-12 |
| OD-EXT-28 | Home of the `ProcessingAuthority` trait (SEAM-01 §3.4 places it in `nv-stx-extension`, but the kernel publication guards and `nv-stx-object-io` must call it and may not depend on the host runtime) | (a) trait in `nv-stx-extension-api`, implementation in `nv-stx-extension`; (b) trait in `nv-stx-kernel`; (c) keep SEAM-01 placement and route calls through `HookDispatcher` | Interim (M0 freeze, 6 November 2026): (a), consistent with OD-EXT-01; update SEAM-01 §3.4 in the same change | M0 with SEAM-01/SEAM-05 |
| OD-EXT-29 | Provider-initiated requests on `nvpv/1`: CP-005 must call the kernel (`RecoveryHost`, `RestoreHost`, `ImportHost`) while `nvpv/1` v1 had only host → provider `DISPATCH` (SEAM-24 OD-BAK-20) | (a) a provider-initiated `REQUEST`/`RESPONSE` pair scoped to the family's declared `host_methods[]` (§3.19.5); (b) CP-005 calls a separate kernel endpoint on nv-stx-storage with its own service identity; (c) invert the design so every kernel read is pushed inside `DISPATCH` results | Interim (M0 freeze, 6 November 2026): (a), as SEAM-24 OD-BAK-20 recommends: one authenticated channel, capabilities stay bound to the admitted provider session and ticket; a family with an empty `host_methods[]` can never issue `REQUEST` | M0 with SEAM-24 |
| OD-EXT-30 | Duplicate entries in one `extension` (§3.4.2): two `capabilities[]` entries with the same `name`, or two `egress[]` entries with the same `destination_profile`. Each entry carries its own parameters (`version`; `operations`, `max_bytes_per_invocation`), and the `privileges` projection keeps each name once, so which entry applies is undefined (nv-stx3's review of #187) | (a) accept and fold: the projection keeps one name, and the entries' parameters are merged or one is picked; (b) refuse at V10 as `manifest_inconsistent`: names unique within `capabilities[]` and destination profiles unique within `egress[]`; (c) accept exact duplicate entries only and refuse duplicates whose parameters differ | Interim (M0 freeze, 6 November 2026): (b): a folded duplicate silently picks one entry's parameters, and refusing is fail-closed and simple to state. The projection itself is the same under every option. Interim, not the default: the verifier folds (`nv-stx-package` `extension::canonical`), with no exposure while SEAM-19 step 8 still refuses every `plugin`/`provider` artifact (V8, V9, V11 not implemented). The decision is implemented as a V10 check after WP-M0-23 | M0 (WP-M0-23) |
| OD-EXT-31 | How CP-010, CP-011 and CP-012 split into a portable software provider and an optional DOCA engine (§3.32, D35 item 3) | (a) one crate per provider with a `doca` Cargo feature that adds the `nv-stx-nvidia` dependency and the engine, left off in `generic-host` builds; (b) a portable provider crate plus a separate engine `cdylib` that the provider loads only on a BlueField | (a): one crate keeps one record encoder and one set of golden vectors per provider. The named `generic` feature set and the per-class graph audit (SEAM-19 §3.28.2; XO ruling R-H) prove that no generic artifact contains the engine. The crate stays in SEAM-01's `[native-providers]` list, because its optional engine depends on `nv-stx-nvidia` | D35 item 3 |
| OD-EXT-32 | Is a third-party dependency-policy (cargo-deny) gate required to admit a plugin artifact, and against which policy (0.10; nv-stx4's question on #294, slice 2b of WP-D1-06 task 4)? A plugin project has no workspace `deny.toml`, so today a plugin build record cannot claim the gate | (a) required in Production and optional in Development (recorded as not run), against the SEAM-01 plugin floor `schemas/workspace/plugin-deny.v1.toml` (SEAM-01 OD-WS-22: the workspace's advisory, ban, licence and source rules at least as strictly, shipped byte for byte by the template, its digest in the build record's `dependency_policy`); (b) required in both modes; (c) not an admission requirement | Interim (M0 freeze, 6 November 2026): (a): the third-party graph is part of what an installing authority admits (V8 native dependencies, the unsafe inventory, INV-EXT-58), and a policy the author can edit proves nothing to the verifier. Development keeps the PDK loop usable, and the record says the gate did not run instead of claiming it. Decided with SEAM-01 (OD-WS-22, nv-stx, 2 Nov 2026) | M0, with SEAM-01 OD-WS-22 |
| OD-EXT-33 | How does V8 match an entrypoint's `DT_NEEDED` name to a declared `native_dependencies[]` entry (0.11, §3.6.1)? | (a) `native_dependency` gains a required `soname`, matched exactly; (b) match `lib<name>.so[.N]` from `name`; (c) match against the dependency file's own `DT_SONAME` | Interim (M0 freeze, 6 November 2026): (a): exact and decidable from the manifest alone; (b) guesses a naming convention a library need not follow; (c) needs the dependency bytes, which a package does not carry. Adding a required field inside v1 is safe before the freeze because no package declares a native dependency yet (pack writes `[]`). Slot agreed with nv-stx, 2 Nov 2026 | M0 |
| OD-EXT-34 | Where does the verifier get V11's "current ceilings" at staging (0.11)? `VerificationPolicy` carries none, `CapabilityCeilings`/`InstallAuthority` exist only in the §3.6 sketch, and no capability registry is machine-readable | (a) SEAM-19 `VerificationPolicy` gains the ceilings (install authority, admissible capabilities per class, worker-resource maxima) supplied by nv-stx-agent from node and system policy, against a machine-readable SEAM-16 capability registry; absent ceilings refuse; (b) the verifier checks only the platform registry and the §3.30 sandbox maxima, and tenant ceilings only at installation; (c) V11 moves wholly to installation | Interim (M0 freeze, 6 November 2026): (a): the row says ceilings are checked at verification and again at installation, and only (a) gives the verifier something to check; a missing input refuses instead of passing. Needs SEAM-19 (policy type) and SEAM-21 (resource ceilings). Until decided, V11 is not implemented and step 8 refuses every plugin and provider | M0 |
| OD-EXT-35 | Can the zero-plugin path skip the plan lookup (0.14)? SEAM-02 `BucketContext` carries no `BindingSetGeneration`, while SEAM-05 `WriteContext` pins one at W1 (SEAM-05 §3.6) and guard G5 re-checks it at W6, so "this bucket has no binding" is learnt only from the resolver's cache | (a) `BucketContext` carries `binding_set_generation` with 0 reserved for "never bound"; (a′) `BucketContext` carries `binding_set: BindingSetPin { generation: BindingSetGeneration, empty: bool }` (DM-CBE): the generation starts at 1 at bucket creation and every bind or unbind advances it, `empty` is derived from the same pinned set at mint, the request path takes `PlanRef::Empty` without a lookup when `empty`, and G5 re-checks the generation at W6 as today, so a bind landing between mint and commit is refused; (b) a separate `has_bindings` flag beside the generation; (c) keep the lookup (INV-EXT-77 already keeps it flat) | Interim (M0 freeze, 6 November 2026): **(a′)**, ruled by lane nv-stx as SEAM-02/SEAM-05 owner (3 November 2026): (a)'s single source of truth without a sentinel, because SEAM-02 INV-DM-22 makes every generation a `NonZeroU64` starting at 1. SEAM-02 (the field, DM-CBE, a CT with both halves) and SEAM-05 (the W1 pin names `binding_set`) are nv-stx's to write, after its D36 S2b-2 skeleton PRs; this OD closes against that text. 0.14 does not wait for it | M0 |
| OD-EXT-36 | How does a provider process adopt the listening socket that its systemd socket unit passes (0.17)? `nv-stx-provider-sdk::nvpv::serve` takes a connected stream. Taking fd 3 from `LISTEN_FDS` as an owned listener needs `unsafe` (`OwnedFd::from_raw_fd`), and the SDK is `forbid(unsafe_code)` | (a) a vetted third-party crate (for example `listenfd`) in `nv-stx-provider-sdk`, classified in `dependency-policy.toml`, with the SDK checking `LISTEN_PID` equals its own pid, that there is exactly one descriptor, and that it is a listening `AF_UNIX` `SOCK_STREAM` socket; (b) a first-party allowlisted unsafe module `nv-stx-provider-sdk::activation` (a SEAM-01 INV-WS-02 allowlist change); (c) the provider binds its own socket (no socket unit; against OD-EXT-27 (a) and the SEAM-12 0x0062 peer check) | **Closed (1.0): (a)**, XO ruling (i) of 8 November 2026: `nv-stx-provider-sdk::activation::listener` over `listenfd` 1.0.2, confined to the SDK, whose `cfg(windows)` `winapi` crates are lockfile-only (`[library]`, `[build-scripts]`; SEAM-01 owner lane nv-stx approved the rows on #1364). The checks of §3.19.5 "Socket activation" (`LISTEN_PID`, exactly one fd named by `LISTEN_FDNAMES`, a listening `AF_UNIX` `SOCK_STREAM` socket, close-on-exec) run in safe code; CT-EXT-99. A two-socket unit (the `nvpv` socket and the `nv-stx.mgmt-handler.v1` `mgmt` socket, named by `LISTEN_FDNAMES`) is adopted through `nv-stx-provider-sdk::activation::listeners`, all of the named listeners or none, returned in the order named (#1591, §3.19.5; `crates/nv-stx-provider-sdk/src/activation.rs`); any other socket set is refused | DEV-0 |
| OD-EXT-37 | Do attestation providers get CP numbers (0.18, §3.19.6)? | (a) none: packages `nv-stx-attest-<vendor>` under `providers/attest-<vendor>`, like `providers/fabric-transport`; (b) allocate CP-024 (TPM) and CP-025 (BF3) | Interim (M0 freeze, 6 November 2026): (a): attestation providers are per vendor and grow with hardware support, while CP numbers name product workstreams (CPD) | M0 freeze |
| OD-EXT-38 | Where do operations on a TPM-resident node key run (0.18)? SEAM-13 OD-ID-27's default (a) keeps generic production `MK` non-exportable inside the TPM, through a pure-Rust TPM command layer. Under INV-EXT-82 that layer cannot live in nv-stx-agent | (a) in the TPM attestation provider process, as `nv-stx.attest.v1` methods 2 (`MkPublic`) and 3 (`MkSign`, over a digest the agent supplies); (b) a separate custody family `nv-stx.node-key.v1` in its own provider process; (c) the agent links the TPM command layer (refused by INV-EXT-82) | **Closed (0.18): (a)**, XO ruling of 2026-11-03 14:2x (item 3) under the operator's 12:1x directive "Make sure any TPM integration is via a plugin". TPM-resident node-key operations live in the TPM provider, never in core. All TPM command code stays in one provider with one device grant. The agent's `MK` signatures (CSR, `forwarder_sig`) depend on that provider, and a missing provider fails closed (INV-EXT-83). SEAM-13 OD-ID-27 reads (a) through this ruling | M0 (with SEAM-13 OD-ID-27) |
| OD-EXT-39 | What does dropping an in-flight `DirectClientWriter::write` future mean while the RDMA_WRITE is still posted (lane nv-stx4, RDMA R1/R2, 7 November 2026)? | (a) drop is a fence: the provider keeps the source buffer and the QP or DCI alive until the completion is polled (or the QP is moved to error and flushed); the core treats a dropped write as `Failed`, never reports success, and never falls back to TCP after a partial RDMA (SEAM-07 §3.20); (b) drop is forbidden: the core always awaits the future to completion and puts no timeout over a posted write | Recommended default (a): GetOut's `BODY_IDLE` timeout can drop the future. Exit: R2's `providers/cuobject-rdma` implements (a), with a test that drops a posted write and checks the buffer outlives the completion | R2 |
### 12.1 M0 resolution proposals for WP-M0-18 (Gate B) and the other M0 rows

[PROPOSED] Lane nv-stx6 (SEAM-16 owner) drafted these on 1 November 2026 for nv-stx's review. They are **proposals
only**:
- no row above changes state, and the counts in the registry and in OPEN-DECISION-SCHEDULE.md are unchanged;
- the closure itself is WP-M0-18's (WP-M0-15's or WP-M0-08's where table 12.1.2 says so), done with the schedule's
  "How to close an OD" recipe, including the version bump;
- a closure that adds normative text says so in its row.

Line numbers refer to this document at version 0.3 and to the other seam documents on `main` on 1 November 2026.

#### 12.1.1 The ten EXT rows WP-M0-18 closes

These are the rows listed under "ODs closed" in the WP-M0-18 entry of the M0 plan: 01, 02, 04, 09, 12, 17, 18, 22, 28,
29. Of these, 01, 02, 18 and 28 close at Gate B2.

| Proposal | OD | Proposed resolution and reason | Evidence | Ready? |
|---|---|---|---|---|
| P-01 | OD-EXT-01 | (a). It removes the same-layer L4 edge without moving the extension host: option (b) would put the host in L5 beside the providers. The neighbours already use (a) | SEAM-01 L104-L105 and L427 place `HookDispatcher` and `PublicationSink` in `nv-stx-extension-api`; SEAM-05 header L12 and L150 consume them from there. No trait is on `main` yet | **Open until Gate B2**: closes after WP-M0-20 task 1 records the zero-plugin proof on the card |
| P-02 | OD-EXT-02 | (a), with SEAM-05's six `ReleaseState` values and the per-gate `EvidenceState`. MD (L2) and IO (L4) can reach `nv-stx-types` without a new edge | SEAM-02 has no `processing` module, `EvidenceState` or `ReleaseState` text yet. On `main`, `crates/nv-stx-types/src/` holds only `artifact.rs`, `error.rs` and `lib.rs` | **Open until Gate B2**. The SEAM-02 owner adds the module row in the same change |
| P-03 | OD-EXT-04 | (a). `put.admit` must run on the LB before expensive content [ARCH] (MVP §9 L592), and storage still re-verifies (INV-EXT-22) | SEAM-01 L48, L505 and L529 already link `nv-stx-extension` feature `gate` into `nv-stx-lb`. SEAM-19 L399 carries the unit text "If SEAM-16 OD-EXT-04 (a) stands", but its §3.2 process catalogue still gives a worker subtree only to storage | Done: SEAM-19 made the lb worker subtree firm (#1889; see OD-EXT-04) |
| P-04 | OD-EXT-09 | Keep the MKT names, and add the closed enum `reject_kind` (`content-policy`, `malware`, `schema`, `format-unsupported`, `other`), extended only by a new descriptor version. Renaming would break the MKT wire names, while the enum gives non-scanner rejects a typed reason | Today `reject_kind` appears only in this row (§3 has none) | Ready to decide. The closure **adds normative text** (a §3.16 field and the receipt schema), so it bumps the version |
| P-05 | OD-EXT-12 | (a). Receipts stay broker-minted and persisted. An LB admission receipt is trusted only within an authenticated session, so no portable MAC key has to be distributed | §3.3 L239 (`ReceiptId`, kind `rp`, minted by the broker); §3.16 L1311; §3.11 L922-L931 (`AdmissionReceipt` is accepted only when the bound request matches and the issuing LB is the authenticated peer); INV-EXT-22 (L2495); SEAM-08 L533 (`hooks: Option<HookCorrelation>`). SEAM-13 has no receipt text: it supplies the peer identity | Ready on this text and SEAM-08's. The SEAM-13 owner confirms that the mTLS peer identity is enough |
| P-06 | OD-EXT-17 | `head.completed` and `list.completed`. These are the names the §3.9 catalogue and the merged code already use, one hook code per operation | §3.9 L727 (rows `0x001A`, `0x001B`); `main` `crates/nv-stx-extension-api/src/hooks.rs:168-169` (merged in #41) | Ready |
| P-07 | OD-EXT-18 | Two values, as the 0.2 cell says. `BindingSetGeneration` has EXT semantics and is recorded in the release decision, `HookCorrelation`, receipts and `ObjectVersion`; EXT only reads `PipelineGeneration` | SEAM-05 OD-IO-22 is closed (cross-seam audit) at `BindingSetGeneration`; SEAM-02 §3.8; §3.11 L919 | **Open until Gate B2**: closes with the OD-IO-22 confirmation (WP-M0-18 task 3) |
| P-08 | OD-EXT-22 | Egress profile `https-webhook-v1`: TLS 1.3, a broker-injected HMAC-SHA256 signature header, no redirects across hosts. The broker injects the signature, so the worker never sees the key (INV-EXT-31, INV-EXT-60). Whether optional mTLS joins v1 is left to the closure | `main` `crates/nv-stx-extension-api/src/capability.rs:183` already registers `egress:https-webhook-v1`; the profile itself exists only in this row | Ready to decide. The closure (WP-M0-18 task 6) **adds normative text** to §3.24 (header names, signed-string layout, timestamp window). This proposal does not fix those |
| P-09 | OD-EXT-28 | (a), consistent with P-01: the kernel publication guards and `nv-stx-object-io` call the trait without depending on the host runtime | SEAM-01 L104-L105, L425 and L427 already put the trait in `nv-stx-extension-api` and the implementation in `nv-stx-extension` | **Open until Gate B2** |
| P-10 | OD-EXT-29 | (a). One authenticated channel, and capabilities stay bound to the admitted provider session; a family with an empty `host_methods[]` never sends `REQUEST` | §3.19.5 L1749 defines `0x14 REQUEST`. SEAM-24 OD-BAK-20 (SEAM-24 L1415) recommends (a) and names this row as its owner | Ready. In the same change, the closure moves the SEAM-24 OD-BAK-20 pointer under the SEAM-24 skill |

#### 12.1.2 The other open M0 rows (not WP-M0-18's)

| Status | OD | Closing WP (schedule) | State and what is still missing |
|---|---|---|---|
| S-01 | OD-EXT-03 | WP-M0-15 task 5 | Needs a **card** measurement (`cdylib` against static). Gate A runs on the interim default |
| S-02 | OD-EXT-05 | WP-M0-15 | **Card.** The W.2b card fact (`kernel.apparmor_restrict_unprivileged_userns = 1`, uid-map write `EPERM`) rules out an unprivileged spawner.<br>The qualification route is **tier P**: a root transient unit with `Delegate=yes` and the reserved UID range. The operator's standing approval covers it (operator decision, 1 November 2026 (D28 (b)); approval-register row R15). Each use still logs its own row with the undo first. The AppArmor-profile route is not chosen.<br>Still missing:<br>(1) the tier P card qualification (WP-M0-15 slice 4, design note §3.5);<br>(2) a qualified answer to whether the default spawner can map uids under the restriction. That spawner is OD-DEP-06 (a): `CAP_SETUID`/`CAP_SETGID` only. If it cannot, SEAM-16 and SEAM-19 must name the production route (design note delta D-9).<br>**W.3 (window 3, 1 November 2026; `evidence/runs/wp-m0-03-window-3-20261101/`)** answers (2): a root parent maps the slot uid, but a `CAP_SETUID`/`CAP_SETGID`-only parent writes the map and its child then gets `EPERM` switching to it (cause: a hypothesis). The design note recommends a privileged switch, through a root helper verb or the tier P root unit; the route is for the SEAM-16/SEAM-19 owners. The Landlock ABI on the card is 4.<br>**Route agreed on 1 November 2026** (SEAM-01 and SEAM-19 owners): the systemd worker-template route. Its SEAM-16 half is drafted in §12.2, and the OD stays open until the next card window (T-01 to T-05 there) |
| S-03 | OD-EXT-06 | WP-M0-15 | (a). §3.12 L964 already specifies protobuf in `NVWK` frames, and WP-M0-15 slice 2 implements it (`schemas/rpc/ext-worker/v1/worker.proto` and its golden fixtures, held in #54). Ready once that lands |
| S-04 | OD-EXT-07 | WP-M0-15, with SEAM-10 OD-FFI-11 | Waits for the shared header conventions (`nvstx_common.h`, `NVSTX_E_PANIC`), owned by SEAM-10 and SEAM-20 |
| S-05 | OD-EXT-14 | WP-M0-15 [H1] | The BF3 values need a **card** measurement (task 5); the BF4 half is M1 |
| S-06 | OD-EXT-19 | WP-M0-08 (owner SEAM-19 OD-DEP-17) | Follows its owner, which is still open |
| S-07 | OD-EXT-25 | WP-M0-09 | (a) is the baseline. (b) needs DOCA AES-GCM qualified on the **card** (lane nv-stx8) |
| S-08 | OD-EXT-27 | WP-M0-15 → WP-M0-08 | (a). SEAM-12 0x0062 and 0x0063 and SEAM-19's provider-mgmt socket unit already use it. Ready to close at WP-M0-08. **Closed in 0.6** (the SEAM-16 owner, at the XO's direction, as a WP-M0-15 tasks 1-2 Gate A input; WP-M0-08 need not wait for it) |

### 12.2 Drafted resolution of OD-EXT-05 (proposed; not in force)

[PROPOSED] Lane nv-stx6 (SEAM-16 owner) drafted this half on 1 November 2026, after the D-9 discussion. The SEAM-01
owner (lane nv-stx) and the SEAM-19 owner (lane nv-stx4) agreed the route; lane nv-stx4 drafts the SEAM-19 half
(OD-DEP-06). The orchestrator gave the GO to draft.

**OD-EXT-05 stays open:**
- the cause of the W.3 `EPERM` is a hypothesis until a card window captures the kernel log (WP-M0-15 design note
  §3.4-§3.5);
- §3.21 and §3.12.1 above remain the contract in force until the closing change, which moves this text into them,
  bumps the version and moves `SEAM_VERSION` with the SEAM-01 and SEAM-19 changes;
- rows here are keyed `R-NN` and `T-NN`, so neither the open-decision recount nor `check-seams --od-report` reads them.

**Evidence that drives it** (W.3, window 3; `evidence/runs/wp-m0-03-window-3-20261101/tierp-run.txt`):
- a root parent maps the reserved slot uid, and the child switches to it;
- a parent holding only `CAP_SETUID`/`CAP_SETGID` writes the map, but its child gets `EPERM` switching to the mapped
  uid.

So SEAM-19 OD-DEP-06 (a), a spawner in nv-stx-storage holding those two capabilities, does not produce a worker on its
slot uid on the D26 card. The AppArmor `userns` profile alternative was considered and rejected by the seam owners.

#### 12.2.1 Route

| Row | Drafted text |
|---|---|
| R-01 | Each worker instance runs as a systemd **template instance** `nvstx-worker@<uid>.service`, from a root-owned template installed with the release (SEAM-19 owns the unit text, the slice, the slot map and packaging). The instance name carries only the slot, as the slot's **uid in decimal** (for example `nvstx-worker@1000042.service`), because systemd specifiers do no arithmetic. Slot n has uid = gid = 1 000 000 + n (the SEAM-19 §3.4 slot map; no passwd entries; numeric `User=` qualified by SEAM-19 CT-DEP-68). The unit text sets `User=%i`, `Group=%i`, the slice and every control below. systemd performs the uid switch; no nv-stx process runs as root |
| R-02 | nv-stx-storage holds **no capabilities**: empty bounding and ambient sets, `NoNewPrivileges=yes`. It starts, stops and kills worker instances through systemd over D-Bus. A polkit rule (SEAM-19) allows the storage account exactly `start`, `stop` and `kill` on units matching `nvstx-worker@*.service`, and nothing else. *To qualify on the card:* polkit's view of the unit name and verb for this action |
| R-03 | The instance is refused by three independent checks:<br>(a) storage's validator, before the D-Bus call: a decimal in [1 000 000, 1 065 535], with no sign and no leading zero;<br>(b) the polkit rule's own unit-name pattern, which admits exactly the 65 536 in-range names (SEAM-19 §3.5);<br>(c) the launcher's **first action** (R-20): `getuid() == getgid() ==` its `--slot-uid` argument, and in range, or it exits 78 and is never restarted.<br>A path-like or out-of-range instance never starts a worker |
| R-04 | Cancellation and cleanup act on the unit: `KillUnit`, then `StopUnit`, which ends the whole unit cgroup (the §3.21 "SIGKILL of the whole cgroup"). Process death is still not DMA completion (§3.21 rules unchanged) |
| R-05 | Workers stay lazy (no idle process per tenant or namespace), and an instance stays bound to one `(binding, binding_generation)`. A new generation stops the old instance and starts a fresh one. The §3.21 rules table is unchanged |

#### 12.2.2 Who applies each §3.21 control under this route

| Row | Control | Applied by | To qualify on the D26 card |
|---|---|---|---|
| R-10 | Identity | systemd `User=`/`Group=` from the slot map; no supplementary groups | uid, gid and groups of the running worker |
| R-11 | Namespaces | Unit sandboxing directives for network (loopback only), IPC and PID isolation, as far as the D26 systemd version supports them. A namespace the unit cannot create is a recorded gap, never assumed | each namespace actually present |
| R-12 | Filesystem | An empty root (`TemporaryFileSystem=/`) plus read-only binds of the runtime-library set. The package tree is reached **only through a directory fd** passed by the broker (R-21), not through a path | that `/proc`, `/var/lib/nv-stx`, the pools and other workers' scratch are unreachable |
| R-13 | Privileges | `NoNewPrivileges=yes`, an empty `CapabilityBoundingSet=`, no ambient capabilities | `CapEff`/`CapPrm`/`CapBnd`/`CapAmb` = 0 and `NoNewPrivs` = 1 (T-05) |
| R-14 | Memory, CPU, processes | Unit cgroup limits (`MemoryMax`, `MemorySwapMax=0`, `CPUQuota`/`CPUWeight`, `TasksMax`), values from SEAM-21 | the limits read back from the unit's cgroup |
| R-15 | rlimits | `LimitNOFILE`, `LimitMEMLOCK=0`, `LimitCORE=0`, rendered per worker from SEAM-19 §3.8 into a template drop-in. The memlock exception for qualified native workers (SEAM-19 §3.8 allows 64 MiB) is open question R-34 | read back |
| R-16 | Landlock and seccomp | The **trusted launcher** (R-20), before it executes the package entry point. systemd has no Landlock control, and the seccomp allowlist is generated with `nv-stx-plugin-sdk-rt` (§3.21) | as in WP-M0-15 slice 3, on the card |
| R-17 | Device access, network egress | The same as §3.21: none, and egress only through `egress_request` | - |

#### 12.2.3 Channel and peer check under this route (replaces the socketpair of §3.12.1 when in force)

| Row | Drafted text |
|---|---|
| R-20 | The unit's `ExecStart` is a **trusted launcher**: a first-party release binary, root-owned and read-only, running as the slot uid (never root), started with `--slot-uid %i` (the binary name, for example `nv-stx-worker-launch`, is [PROPOSED]). **Its first action** checks `getuid() == getgid() == --slot-uid` and that the uid is in the reserved range; otherwise it exits 78 and is never restarted (R-03 (c)). It then connects to the broker, receives the launch material, applies Landlock and seccomp, and executes the verified entry point. Whether it needs its own SEAM-01 artifact row, and whether its `unsafe` stays inside the `sandbox::spawn` allowlist entry by linking `nv-stx-extension`, is open question Q1 (SEAM-01 condition 2) |
| R-21 | The broker listens on a per-slot `SOCK_SEQPACKET` socket at `/run/nv-stx/workers/<uid>.sock`, per SEAM-19 §3.9/§3.5:<br>- storage creates it before `StartUnit` and removes it on stop;<br>- the directory is `nvstx-storage:nvstx-storage 0711` (traversal only);<br>- the socket is 0666, because storage has no `CAP_CHOWN`;<br>- each worker sees only its own socket, bound into its empty root with `BindPaths=`.<br>**The boundary is the peer check, not the mode.** On accept the broker checks `SO_PEERCRED`: the uid must equal the slot uid, and the pid's cgroup must be the unit `nvstx-worker@<uid>.service`. Only then does it send `LAUNCH` (`spawn_nonce`, `release_digest`), with the **verified executable fd and the package directory fd attached by `SCM_RIGHTS`**. No path crosses. The broker re-hashed the executable fd before sending it (§3.12.1, the SEAM-10 §3.2 rule) |
| R-22 | The launcher keeps the connection as fd 3 for the worker. It applies Landlock beneath the package directory fd, the runtime-library set and scratch (paths resolved beneath a passed fd stay subject to Landlock; *to qualify*), then seccomp, then `execveat` on the executable fd with an empty environment |
| R-23 | `HELLO` is checked as §3.12.1 says: `spawn_nonce`, `release_digest` and `features_required`. Kernel-attached credentials on `HELLO` must still name the slot uid and a pid inside the unit's cgroup. An impostor connecting to the slot socket fails the cgroup check before `LAUNCH` |

#### 12.2.4 Open questions for the closing change

| Row | Question | Owner |
|---|---|---|
| R-30 | Q1: the trusted launcher's artifact form (R-20): its own SEAM-01 §3.2/§3.6 row, linking `nv-stx-extension` for the `sandbox::spawn` code only, with no kernel object, provider or KMS edge | SEAM-01 with SEAM-16 |
| R-31 | Q2: polkit's matching on unit name and verb for `org.freedesktop.systemd1.manage-units` (R-02), shown on the card | SEAM-19 |
| R-32 | Q3: which namespace directives the D26 systemd honours (R-11) | SEAM-19 with SEAM-16 |
| R-33 | Q4: the cause of the W.3 `EPERM` (kernel log around a rerun of probe B). The route does not depend on it, but the OD closure records it | SEAM-16 |
| R-34 | Q5: where the memlock exception for qualified native workers sits (SEAM-19 §3.8 allows 64 MiB; R-15's default is 0): a separate template drop-in or a separate template. Proposed default (lane nv-stx4, 1 November 2026): a per-binding drop-in on that instance, rendered by the agent only for a qualified native worker; it is settled when the native-worker case first arrives | SEAM-16 with SEAM-19 |
| R-35 | Q6: polkit authorizes `StartTransientUnit` under the same `manage-units` action and verb `start`, so polkit alone cannot stop a compromised storage process from creating a transient `nvstx-worker@<uid>.service` with `User=0` and its own `ExecStart`. The route relies on systemd refusing a transient unit whose name has a fragment file, which every in-range name has through the template. To qualify on the card (T-02; SEAM-19 CT-DEP-65). If it does not hold, the route is unsafe as written | SEAM-19 with SEAM-16 |

#### 12.2.5 Card test plan for the next window (development evidence only; becomes CT rows at the closure)

| Row | Test | Pass condition |
|---|---|---|
| T-01 | Refused path-like or out-of-range instance: as storage, start `nvstx-worker@../x`, `@0`, `@999999`, `@1065536`, `@01000042`, `@+1000042` and an escaped-separator instance; then, as the launcher, run with a `--slot-uid` that differs from its real uid | Every one is refused (polkit pattern, storage validator, or launcher exit 78), and no worker process starts. The paired positive is T-03. SEAM-19 CT-DEP-66 |
| T-02 | polkit and systemd refuse another unit or action. As storage:<br>- `start` `ssh.service`;<br>- `reload`, `enable` and a property change on `nvstx-worker@<uid>`;<br>- `start` a non-worker nv-stx unit;<br>- **`StartTransientUnit` of an in-range `nvstx-worker@<uid>.service` with `User=0` and its own `ExecStart`** (R-35) | Each is denied, and the system state is unchanged. The transient-unit case must fail because the name already has a fragment file (the template). If it does not, the route is unsafe as written and the closure is blocked (SEAM-19 CT-DEP-65) |
| T-03 | Worker start, stop and kill work: as storage, start, kill and stop `nvstx-worker@<uid>` | The worker runs with the slot uid and gid, completes `HELLO`, serves one hook, and is gone after `KillUnit`/`StopUnit` with its cgroup empty. SEAM-19 CT-DEP-65 and CT-DEP-68 |
| T-04 | Storage holds no capabilities | `/proc/<storage pid>/status`: `CapEff`, `CapPrm`, `CapBnd` and `CapAmb` all 0, and `NoNewPrivs` = 1. SEAM-19 CT-DEP-67 (INV-DEP-55) |
| T-05 | The worker's dropped privilege, in both halves (SEAM-01 condition 3) | Deny: the worker's four capability sets are 0, `NoNewPrivs` = 1, and `setuid(0)` fails. Preserve: the same worker completes `HELLO` and serves a hook. SEAM-19 CT-DEP-68 |

## 13 Change protocol

Use the router skill `nv-stx-seams` and this seam's skill `.claude/skills/nv-stx-seam-plugin-extension/SKILL.md`.
A change to this seam updates, in one change:

1. This document (version, affected sections, invariants, CTs, ODs, changelog).
2. `SEAM_VERSION` in `crates/nv-stx-extension-api`, `crates/nv-stx-extension`, `crates/nv-stx-provider-sdk`,
   `crates/nv-stx-plugin-sdk*`, and `SEAM_VERSIONS` in `crates/nv-stx-package`.
3. The schemas listed in the header and their golden fixtures (`schemas/records/ext-*`, `schemas/rpc/ext-worker/`,
   `schemas/rpc/ext-provider/`, `schemas/ffi/ext-provider-abi.v1.*`, `schemas/errors/ext.v1.toml`); a change to the
   manifest `config` reference, descriptor lint or callback execution is checked against SEAM-17's
   `schemas/config/pcfg/` and `schemas/rpc/mgmt/v1/config-callback.proto`, which SEAM-17 owns.
4. Every enforcement site found by `grep -rn "SEAM-16" crates providers plugins services tools` that the
   change affects, including kernel modules `authority::providers`, `publication::release`, `resources::lineage`.
5. Neighbour documents when a shared item changes: SEAM-02 (ID kinds, generation semantics), SEAM-03 (record
   fields, outbox consumers), SEAM-05 (hook positions, `HookDispatcher`/`PublicationSink`, `ReleaseDecision`),
   SEAM-08 (`HookCorrelation`), SEAM-01 (crates, linkage, unsafe allowlist), SEAM-10 (provider C ABI conventions),
   SEAM-12 (`EgressGrant`, egress purposes), SEAM-14 (`DestinationGrant`, `InvocationGrant`), SEAM-17 (routes,
   `Warning`, PCFG engine and callback budgets, management dispatch), SEAM-18 (`TraceContext` fields, `nvstx_ext_*`
   and `nvstx_plugin_*` metric names), SEAM-19 (container, manifest core around the `extension` object, verification steps and `DEP_*` codes,
   process model and preview-worker placement, verification-policy types, `development_epoch`), SEAM-20
   (codes and kinds in `ext.v1.toml`, backoff profile `ext.job`, plugin-declared codes), SEAM-21 (worker pool), SEAM-24 (backup families, `nvpv/1` host methods and session secret, backup
   egress), SEAM-25 (`plugin.*` meters, `MeterCounterSet`), SEAM-26 (integration descriptor, `nvpv/1` envelope and
   CBOR bodies).
6. The real consumers CP-007 and CP-008 are rerun on the development card after any SDK, RPC, hook or receipt
   change [ARCH] (MVP §21 L1563; PDE §7 L148), and the conformance CTs touching the change.
7. When the change alters a Section 4 contract decision, the architecture plan and affected companion contracts
   change in the same change [ARCH] (MVP §4 L349).
8. CP-007/CP-008 and the ordinary S3, metadata, protection and native-adapter conformance suites are explicit
   regression consumers once they exist [ARCH] (MVP §18 L1270); the API-COVERAGE row of every affected capability
   is updated in the same change [ARCH] (CPD §5 L202).

Append-only rules: `INV-EXT-NN`, `CT-EXT-NN`, `OD-EXT-NN`, hook codes, capability names, contract-family IDs and
ID kind codes are never renumbered or reused; retired entries are marked "Retired".

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Kernel plus versioned extension contracts from the first implementation; kernel functions | MVP §1 L12; MVP §20 L1432-L1438 |
| The worker-message `extensions` cap and the in-place reader (§3.12.1, §3.12.2, INV-EXT-76, CT-EXT-84) | WP-M0-15 design note OP-4 (T1-03, #434); XO GO, 3 November 2026; allocation measured with `nv-stx-alloc-count` (SEAM-01 CT-WS-56) |
| The zero-plugin dispatch and authority surface, staged traits and fail-closed G5 (§3.1, §3.10.1, §3.15.1, §3.20.2, §3.30, INV-EXT-78, INV-EXT-79, CT-EXT-85) | `PLANS/implementation/notes/D36-WP-D0-13-engine-plan.md` §1 (consumer); lane nv-stx's answers, 3 November 2026 (G6 staged; refuse a non-empty plan at G5 until it exists); MVP §9 L596 (G5, G6); nv-stx7's #456 review (p99 definition, cache scope) |
| The normative provider C ABI header, OD-EXT-07 closed in draft (§3.19.4, CT-EXT-86) | MVP §4 L304 (versioned C ABI; no trait objects across unmatched builds); MVP §4 L292 (no unwind across the ABI); MASTER_PLAN §9.2.20 task 5 F47 (the shared header and the two-header unit); SEAM-10 0.7 §3.3 and OD-FFI-11 (the shared conventions, `NVSTX_E_PANIC`) |
| Attestation providers: families `nv-stx.attest.v1` and `nv-stx.attest-verify.v1`, hosting, `Collect`, fail-closed and untrusted-collector rules (§3.19.2, §3.19.3, §3.19.6, §3.32, INV-EXT-82..84, CT-EXT-90..92, OD-EXT-37, OD-EXT-38) | Operator directive, 3 November 2026 ("Make sure any TPM integration is via a plugin"; no plugin code in core); XO rulings of 3 November 2026 (all hardware-specific attestation; collection and parsing both in providers; `nvpv/1` transport (a); pure-Rust TPM 2.0 command set, no TSS (b); BF3 parser-only until the BMC probe gate; format-to-profile table kept in core); MVP §20 L1448 (required provider failure makes operations unavailable); SEAM-13 §3.8 (`EvidenceSource` untrusted, `AttestationProvider` in the verifier worker), INV-ID-32, INV-ID-45, INV-ID-52, OD-ID-27 |
| `PlanRef`, the per-thread plan cache and the concurrency criterion (§3.10.1, §3.20.2, §8, INV-EXT-77, CT-EXT-43, OD-EXT-35) | WP-M0-15 design note OP-5 (M3c, #452); XO GO, 3 November 2026 ("D36 hot-path work"); `hook_overhead m3c` builder runs `evidence/runs/wp-m0-15-m3c-builder-20261103/` and `evidence/runs/seam16-0.14-m3c-builder-20261103/` (builder evidence, not card evidence) |
| Five subsystem contracts are part of M0/M1 | MVP §4 L300 |
| Contracts are proposed greenfield | CHECK L140-L144, L153 |
| Plugin authority, mandatory providers, tenant installation, bucket ownership and optional RDMA-compatible execution are consistent across MVP, MKT and CPD | CHECK §Reviewed Areas L103 |
| Mandatory from M1; MKT normative for hooks/SDK/distribution/isolation | MVP §20 L1412 |
| Zero-plugin host owns HTTPS, node auth, package verification, inventory, journal; separate from providers | MVP §20 L1416-L1418; ADMIN §1.1 L21-L46 |
| Extension classes and hosting | MVP §20 L1442-L1448; MKT §3 L76-L82; MKT §5 L171-L176 |
| Extension host is shared code, not a fourth authority | MVP §3 L164, L177 |
| Package/process boundary separation; C ABI for independently loaded modules | MVP §4 L302-L304 |
| Rust-only, native ARM64 only, forbid unsafe, no C/C++ workers | MVP §4 L300, L310-L314; MKT §5 L178; DIST §1 L11-L23; MVP §18 L1362 |
| Confined workers, lazy allocation, terminate before authority change | MVP §4 L312; MKT §5 L186-L188; MVP §6 L428 |
| Manifest contents; requests are not permissions | MKT §9 L491-L493; DIST §2 L31-L35; ADMIN §5.2 L196 |
| Verification in both modes; development statuses | MVP §15 L1033; ADMIN §1.3 L72; ADMIN §9.5 L344; PDE §3 L62; DIST §2.1 L53 |
| Upload staging, no partial execution | ADMIN §5.2 L200-L202; DIST §6 L149 |
| Separate registration, staging, installation, activation | MVP §23 L1744; DIST §5 L127-L138; MVP §15 L1035 |
| Installation states | ADMIN §1.1 L36 |
| Revocation semantics and inheritance | ADMIN §5 L172; MVP §15 L1053 |
| Binding desired/effective, disable drain/cancel, re-enable | MKT §4 L159-L165; MVP §20 L1511 |
| Records and key layout rows | MVP §6 L483-L486, L490; MKT §3 L125; MKT §16 L712 |
| Hook catalogue and semantics | MVP §20 L1507-L1511; MKT §6 L192-L226 |
| Plan resolution and empty plan | MKT §3 L115; MKT §6 L192; MKT §12 L600; MKT §16 L716 |
| Publication profiles and quarantine | MKT §7 L251-L265; MVP §9 L597 |
| Invocation context content and exclusions | MKT §9 L392 |
| Conceptual SDK and host calls; finish_output is a proposal | MKT §9 L394-L414 |
| Effective rights intersection | MKT §4 L155; MKT §14 L673 |
| Receipt fields, authorship, reuse | MKT §7 L263; MKT §6 L233, L237; MVP §20 L1440 |
| Derived outputs and lineage | MKT §8 L269-L275; MKT §14 L677; MVP §9 L607 |
| Job states, idempotency, outbox envelope, DAG bounds | MKT §10 L497-L507; MVP §6 L485 |
| Worker death, fencing, stale caches | MKT §16 L714-L716; MVP §17 L1199 |
| Provider admission and failure policy | MVP §20 L1448; MKT §9 L418, L432 |
| Contract families | MVP §20 L1487-L1501; MVP §4 L320-L331 |
| Optional transforms, explicit `none`, no fallback | MVP §1 L24; MVP §10 L617-L659; MKT §1 L46-L48 |
| RDMA processing profiles | MVP §20 L1515-L1526 |
| Configuration descriptor contract | PCFG §1-§7; ADMIN §5.1 L184-L192; MKT §9 L310-L324 |
| Exact warning text and no compatibility machinery | MVP §20 L1452-L1460 |
| Egress and credential references | MKT §14 L673-L675; ADMIN §9.2 L284-L285; CPD §3 L97 |
| Entitlement and metering | MKT §13 L669; ADMIN §7 L233 |
| Development mode | MVP §3 L250; ADMIN §9.5 L332; DIST §2.1 L51-L65; PDE §3 L62-L68; PCFG §3 L58 |
| Backup and restore of plugin state | MVP §14 L999; CPD §6 L265; CONF §14 L567, L577 |
| Authentication providers | MVP §20 L1426-L1428; ADMIN §3.1 L112-L123; CPD §2 L83-L89 |
| NVIDIA adapters as optional packages | MVP §20 L1540-L1542; ADMIN §9.7 L358-L368; NVI §3 L123 |
| Future families reserved | MVP §20 L1546-L1552; FPC §1 L17-L24; CPD §7 L294 |
| Stage gates | MVP §21 L1560-L1584; PDE §7 L145-L153; MKT §16 L720-L731; CPD §6 L248-L251 |
| Acceptance tests referenced | MVP §18 L1299, L1305, L1325-L1362; MKT §17 L741-L774 |
| Same SDK for first-party packages | MKT §1 L25; MKT §15 L708; PDE §7 L153 |
| Kernel boundary, provider proposals, zero-plugin reinstall path | MVP §1 L12-L18, L28; MVP §4 L318; MVP §5 L353-L359; ADMIN §1 L17; ADMIN §9 L265; ADMIN §9.4 L322-L324; COV §2 L42; COV §3 L73-L91 |
| Provider responsibilities per CP | MVP §7 L504-L530; MVP §10 L746; MVP §11 L756; MVP §12 L818; MVP §13 L977-L989; MVP §14 L997; MVP §15 L1065; MVP §16 L1085; MVP §20 L1475-L1481; CPD §3 L97-L139; COV §4 L101-L125 |
| Roles, lifecycle resources and inventories | ADMIN §2 L80-L82; ADMIN §5 L158-L174; ADMIN §1.3 L66-L74; MKT §4 L143-L153; MKT §9 L290-L304; MKT §13 L640-L659; MVP §15 L1027, L1042-L1051 |
| Hook-path rules and execution paths | MKT §1 L39-L44; MKT §2 L59-L64; MKT §6 L230-L247; MVP §9 L590-L605; MVP §12 L872 |
| Isolation, sharing and Rust-only execution | MVP §3 L155, L234; MVP §6 L420; MVP §22 L1620-L1673; MVP §23 L1700, L1748, L1760; CPD §1 L61-L63; DIST preamble L5 |
| NVIDIA adapter packaging | MVP §2 L76; MVP §3 L212-L214; MVP §16 L1107; MVP §23 L1740; NVI §1-§6; COV §5 L143-L146 |
| Future families and confidential extension points | MKT §9 L460-L473; FPC §1-§7; ADMIN §9.6 L352-L354; CONF preamble, §1, §5, §14, §15; COV §9-§10; MVP §1 L30; MVP §19 L1406 |
| Outbox consumers, egress and secret references (catalogue gap assignments) | MVP §6 L422, L450, L482; MVP §14 L1005; ADMIN §9.2 L284-L285; MKT §14 L673; CPD §3 L97, L127 |
| fsp01 limits in stage applicability | brief §6; MVP §1 L22; MVP §21 L1566-L1582 |
| Worker channel peer authentication: identity by construction, `SCM_CREDENTIALS` against the spawn pidfd, `spawn_nonce` (§3.12.1, 0.2) | MKT §5 L184 (authenticated Unix sockets) |
| Worker confinement: runtime-library set, no capabilities regained through a nested user namespace (§3.21, 0.2) | MVP §4 L312; MKT §5 L186-L188; INV-EXT-10 (declared, separately qualified native dependencies only) |
| Hook-plan generation recorded in the release decision is `BindingSetGeneration`; transform selection is `PipelineGeneration` (§3.3, OD-EXT-18, 0.2) | MKT §6 L226; MVP §9 L592; SEAM-05 OD-IO-22 |
| `nvwk/1` `LAUNCH` delivers the spawn nonce; frame direction, stream and length rules; `END_STREAM`; `features_required` (§3.12.2, §3.12.3, 0.3) | MKT §5 L184 (authenticated Unix sockets); MVP §4 L333 (reject unknown required capabilities) |
| Capability body class and allow-list hook mask (§3.14.1, 0.3) | MKT §9 L412 (a metadata hook receives no body handle) |
| `EXT_WORKER_UNAUTHENTICATED` (§6.1, 0.3) | MKT §5 L184; MVP §20 L1460 (explicit failure, never an unauthorised substitute) |
| `nvpv/1` implemented subset: `HELLO` admission checks, one unary dispatch per session, no reuse after a failure, a header checked before any body byte, `EXT_PROVIDER_MISSING`/`EXT_PROVIDER_UNAVAILABLE` registered (§3.19.5, INV-EXT-80, INV-EXT-81, 0.17) | CPD §1 L45 (bounded typed dispatch across a process boundary); MKT §5 L184 (authenticated Unix sockets); MVP §4 L292, MVP §20 L1420 (absent or failed functionality is an explicit error) |
| Lending data-path dispatch: `run_batch_lent`, no staging copy and no per-batch allocation on either side of the ABI; the copying `run_batch` only for callers that cannot move their buffers in (borrowed or non-owned buffers, off the data path) and for the measurement prototype, never the data path; a provider that must own the data copies it itself inside a lent batch (§3.19.4, CT-EXT-96, CT-EXT-97; 0.20, narrowed in 0.21). Accepted as the design (XO, 4 November 2026); [PROPOSED] until OD-EXT-03 closes on the EC2 T1 run | XO ruling D36, 4 November 2026 (performance is the prime directive, MASTER_PLAN §2); the XO's `run_batch` ruling, 4 November 2026; MVP §20 L1446, L1448 (buffer lifetimes); MVP §4 L343 (no per-chunk copy or dispatch) |
| Provisional provider C ABI prototype: export shim, `CAbiModule` loader under `cabi-prototype`, descriptor kept open and backing-inode check, family-defined completion records with lifetime rules (§3.19.4, CT-EXT-93/94/95, 0.19) | MVP §4 L292, L304 (versioned C ABI, no unwind across it); MVP §20 L1446, L1448 (broker-owned buffer lifetimes; a failed provider makes operations unavailable); WP-M0-15 F46 (the CT-EXT-46 prototype) |
| Dispatch identity and the by-name provider header: `DispatchIds { correlation, trace }` carried unchanged, an all-zero `correlation` refused before sending as `ERR_INTERNAL` with effect `none` (§3.19.5, INV-EXT-80, CT-EXT-87 (h) and its fuzz half `nvpv-frame`); `nvstx_common.h` included by name, the build supplying the directory (§3.19.4, CT-EXT-86); 0.22. [PROPOSED] | The §3.19.5 `Dispatch` field table (`correlation`, SEAM-18 `TraceContext` v1 `trace`); SEAM-20 INV-ERR-13 (an effect-`unknown` outcome carries its reconcile identity); the #540 review follow-ups; nv-stx8's #501 advisories 2 and 3 |
| The derived dispatch identity and the provider's pid-namespace guard: `DispatchIds::new(ReconcileRef, trace)` derives `correlation` by the §3.19.5 variant table and refuses the rest, fail closed, with distinct details for a refused variant and an all-zero ID; `correlation` is a reconcile key, never a deduplication key; post-send errors carry the ids they were sent with and `to_error()` maps them to effect `unknown`, never `none`; a SEAM-26 §3.15 proposal dispatch not representable yet (§3.19.5, CT-EXT-87 (g), (h) and `nvpv-frame`). `serve` reads `SO_PEERCRED` only when `/proc/self/ns/pid` is the initial namespace's inode, else `ServeError::PidNamespace`, with the site list as its baseline (§3.19.5, INV-EXT-85, CT-EXT-98). `ExpectedPeer::this_process` is test code only. The recv.rs recursion-order comment was already on main before 0.23; 0.23. [PROPOSED] | SEAM-20 §3.17 `ReconcileRef` and INV-ERR-13; nv-stx3's #636 advisory and its answers of 5 November 2026; the SEAM-20 owner's ruling (b) of 5 November 2026 on nv-stx3's #677 MEDIUM (a post-send failure is never effect `none`); rustix 1.1.5 `socket_peercred` and `Pid(NonZeroI32)` (source), `man 5 proc_pid_status` (`NSpid`), `man 5 systemd.exec` (`PrivatePIDs`), UAPI `linux/nsfs.h` `PID_NS_INIT_INO`; nv-stx4's #444 LOW |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-16/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze: crate/module layout aligned with SEAM-01, extension classes and hosting modes, ID kinds 0x0040-0x004E, manifest v1, payload layout, `PackageVerifier` V1..V11, lifecycle state machines, record semantics, hook catalogue and descriptors, pipeline plan and failure policies, invocation context and `HookCorrelation`, worker RPC `nvwk/1`, SDK surface, capability registry and handles, broker/proposals/`PublicationSink`, receipts and release state, lineage and `LineageGuard`, `JobCoordinator` and outbox delivery, provider admission/families/C ABI/process channel, transform/codec/crypto traits, sandbox controls, PCFG engine, warning, egress broker, metering, development mode, restore, defaults; INV-EXT-01..62, CT-EXT-01..67, OD-EXT-01..23 |
| 0.1 | 31 October 2026 | Adversarial verification pass (same version, pre-freeze): fixed the CP class split (CP-013/016/017/019/021 are product-service, not data-path), retagged composite [ARCH] claims (agent linkage, binding generation triggers, publisher `local`, derived-output gates, feed-gap state, restart behaviour), moved the `nvpv/1` codec to `nv-stx-extension-api` so the agent never links the extension runtime, made authentication providers provider processes, split CP-012 from the eight-combination rationale, corrected the M0 OD list and added fsp01 limits to §9, added the `ProcessingAuthority` contract (§3.15.1), §3.31 coverage register, INV-EXT-63..75, CT-EXT-68..77, OD-EXT-24..28; marked CT-EXT-15 retired |
| 0.1 | 31 October 2026 | Cross-seam audit fixes: 0x0049 is `EgressGrantId` `xg` shared with SEAM-12 (SEAM-02 §3.2) and derived-output grants use SEAM-14 `DestinationGrant`/`DestinationGrantId` (0x00D8 `gt`); the broker egress struct became `ConnectorEgressPolicy` referencing SEAM-12 `EgressGrant` and `egress_request` takes an egress grant; PCFG descriptor profile, engine, limits and callback budgets moved to SEAM-17 §3.16 (OD-EXT-15 resolved; manifest field `config_descriptor`); plugin-change warning uses SEAM-17 §3.9 `Warning`; `nvpv/1` gained frame codes, the dispatch header with `trace`, per-family body encoding, `DISPATCH_ITEM`/`CREDIT`/`CANCEL`, provider-initiated `REQUEST`/`RESPONSE`, `session_secret` and the agent management session (OD-EXT-29); `TraceContext` in `InvocationContext` and `origin_trace_id` in jobs; `mode_epoch` renamed `development_epoch`; `VerificationPolicy` types are SEAM-19's; plugin metering through `MeterCounterSet` `plugin.*` meters with `ext.*` as observability-only metrics; `PluginPackage` is admin family `0x0D`; §6.1 uses SEAM-20 kinds and adds `EXT_JOB_DEAD_LETTER`, `EXT_SINK_INDETERMINATE`, `EXT_HOOK_COMBINATION_UNSUPPORTED`; schema files renamed `schemas/errors/ext.v1.toml` and `schemas/ffi/ext-provider-abi.v1.h` |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: §3.4.2 now defines only the manifest `extension` object (`ExtensionManifest`) and the core `privileges` schema around SEAM-19's `ArtifactManifest` core (`dev-local` publisher, `[a-z0-9-]{1,64}` names, `glibc_max`, `files[]`, core `resources`, `config`, `sbom`/`provenance`, artifact digest = sha256(JCS(manifest.json))), with a class to `artifact_kind`/`execution_class` mapping and a `worker_resources` and `errors[]` field; §3.6 adopts SEAM-19 §3.15 steps 1-15 and `DEP_*` codes for generic checks, keeping V1-V7 as labels and the extension checks V8 (extension part), V9, V10, V11 and new V12 (`errors[]`) inside SEAM-19 step 8; §6.1 adds `EXT_PROVIDER_MISSING` (`plugin_missing`), narrows `EXT_PROVIDER_UNAVAILABLE` and `EXT_PACKAGE_REJECTED` (one kind, `validation_failed`), takes the S3 surfaces of `gate_indeterminate` and `state_conflict` from SEAM-20 §3.20, drops the stale `EXT_GATE_*` note and `validation_unavailable` name; job retries use SEAM-20 profile `ext.job`; warm pool per SEAM-21 `WorkerPoolSpec`/SEAM-19 preset; `nvpv/1` gains `DATA` (0x13), flags `END_STREAM`/`BODY_FOLLOWS`, `body_total` and per-family `body_bound` (SEAM-17 OD-MGT-29 (d)); the host connects to the provider's socket; mgmt-handler dispatch no longer described on `nvrpc/1`; handles derive from SEAM-14 `InvocationGrant`; hook-to-MD event class mapping, `binding.changed` emitter and SEAM-03 mandatory consumers in §3.18.4; DestinationGrant family `0x44`; `nv-stx-extension-api` consumes SEAM-11 and re-exports the topology traits; metrics named `nvstx_ext_*`/`nvstx_plugin_*`; `MeterEvidenceSource::BrokerCounter`; CP-005 destination stated as `EgressGrant` (E-11) plus `ConnectorEgressPolicy`; `streaming` profile staged M1 (bounded) / M2 (full streaming and final gates) and M2 cells cited; CHECK citations L140-L144; OD-EXT-05, OD-EXT-08, OD-EXT-19 (now M0) and OD-EXT-27 changed to follow SEAM-19 OD-DEP-06/07/08/17; CT-EXT-03, -08, -44 updated, CT-EXT-78..79 appended |
| 0.1 | 31 October 2026 | Step 8 code split stated: for `plugin`/`provider` artifacts, V8 (extension part) to V12 are SEAM-19 step 8's privilege-ceiling check and SEAM-19 raises `DEP_PRIVILEGE_EXCEEDED` only for other kinds (§3.6, §3.4.2 `privileges` row); mirrored by SEAM-19 §3.15, SEAM-20 §3.6 and SEAM-17 §3.2.1/§3.8 (OD-MGT-29 closed (d) on §3.19.5) |
| 0.1 | 31 October 2026 | Retry classes aligned with SEAM-20 §3.6 and §3.3: `EXT_FEATURE_NOT_INSTALLED` and `EXT_ABI_INCOMPATIBLE` are `after_change` (were "not retryable"; retry only after the package or a compatible release is installed, never an on-card rebuild, MKT §5 L182); §6.1 Retry class cells that were plain prose now give SEAM-20 §3.10 class names (`no`, `backoff`, `refresh`; `EXT_PROVIDER_UNAVAILABLE` `backoff` (`after_change`)); the §6.1 intro states that a SEAM-20 §3.6 row wins and names the rows still in prose |
| 0.1 | 31 October 2026 | The release digest type is SEAM-02's `ArtifactDigest` (declared in `nv-stx-types` §3.7b, re-exported by `nv-stx-package`, SEAM-19 semantics); EXT declares no digest type of its own; §3.3 (kind 0x0041 and the non-ID identity row), §3.4, and the sketches in §3.6 and `nv-stx-extension-api` (plan, invocation, receipts, lineage, provider descriptor) updated; field names unchanged |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: package-verification step 8 code split (§3.6, §3.4.2); nv-stx-agent reaches a `nv-stx.mgmt-handler.v1` provider hosted by nv-stx-lb or nv-stx-storage on its own socket unit `nv-stx-provider-mgmt@<cp>.socket` (`provider-mgmt/<cp>/mgmt.sock`, SEAM-12 listener 0x0063; §3.19.5 intro and session rule, OD-EXT-27 (a) extended and new rejected option (d), CT-EXT-80 appended, §11 SEAM-12/SEAM-17/SEAM-19 rows, guarding skill Parties row); handlers statically linked into nv-stx-storage (CP-018, CP-019) and nv-stx-lb (CP-021) get the `dispatch.proto` bodies over the SEAM-17 SCC pair `ProductDispatch`/`ProductDispatchResult`, never `nvpv/1` (§3.19.2 `nv-stx.mgmt-handler.v1` row, §3.19.5 rule row); §6.1 retry classes aligned with SEAM-20; release digest typed `ArtifactDigest`; cross-seam adjudication: `nv-stx.kms-adapter.v1` trait home is `nv-stx-kms-core::custody` (trait `CustodyProvider`, SEAM-22 §3.17), reached by CP-022 through SEAM-01's `[kms-providers]` edge (§3.19.2); no ID changed by that item |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; §9 M0 row amended to the M0 plan's reading: the zero-plugin host proving package verify/install/configure/restart is built by DEV-0 (WP-D0-04..-12) and M0 proves it on the DEV-0 increment (WP-M0-20 task 1, consuming the WP-D0-12 run records) before the typed provider/SDK/hook freeze (Gate B2), so the M0 exit may rely on that increment (operator decision, 31 October 2026 (D17)); "Provable on the single fsp01 BF3" cell names the DEV-0 increment; guarding skill's plan rule updated to match. Version stays 0.1 (pre-freeze draft); no OD closed or changed; no M0 §11 recommendation is routed to this seam; no ID added, renumbered or removed |
| 0.2 | 1 November 2026 | WP-M0-15 design deltas D-8 and D-7 (`PLANS/implementation/notes/WP-M0-15-sdk-prototype-design.md` §9). (1) §3.12.1 "Peer check": `SO_PEERCRED` on a `socketpair` reports the broker's own credentials, so the worker is now identified by construction plus kernel-attached `SCM_CREDENTIALS` (`SO_PASSCRED`). The pid is checked against the `CLONE_PIDFD` pidfd and the uid against the slot uid, then the `spawn_nonce`. (2) §3.21 corrections: the private mount namespace binds the runtime-library set read-only (a dynamically linked worker cannot start otherwise), and seccomp denies regaining capabilities through a nested user namespace (`unshare`, `setns`, `clone` with `CLONE_NEW*`, the mount API; `clone3` gets `ENOSYS`). The spawn sequence adds `CLONE_PIDFD` and `SO_PASSCRED`. CT-EXT-21 and CT-EXT-36 gain the matching pairs. (3) OD-EXT-18 default changed to two typed generations, aligning with SEAM-05 OD-IO-22 (a) and SEAM-02 §3.8. `BindingSetGeneration` carries EXT semantics: the hook plan, release decision, `HookCorrelation`, `InvocationContext` and receipts. `PipelineGeneration` carries IO semantics: transform selection, read only here. The plan cache is keyed by both. Edited: §1 non-goals, §3.1, §3.3, §3.10.1, §3.11, §3.16, §3.29, §12. OD-EXT-18 stays open for Gate B2. (4) `SEAM_VERSION` sketches set to "0.2" (§3.1, §5). No ID added, renumbered or retired; OD counts unchanged. Dependent seams: SEAM-02, -03, -05 and -08 already use the two-generation reading, so no edit is needed. Known drift left to the owners: SEAM-19 §5 (the `SEAM_VERSIONS` row) and the SEAM-01 §3.8 example still quote SEAM-16 "0.1". Deferred deltas: D-1 (launch-descriptor wire form, Gate B2 SDK freeze), D-2/D-3 (F47, WP-M0-18 with SEAM-10/-20), D-4 (after the task 2 qualification), D-5 (trust model, WP-M0-23), D-6 (measured values) |
| 0.2 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): fsp01 facts in §3, §9 and OD-EXT-05/-25 name the D26 pin (DOCA 3.5.0098, BSP 4.16.0, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39, 4 KiB pages); §9 limit (6) follows D25 (`card-guard` heartbeat, throttle-signal pull-back, no run cap) and limit (7) the D29 debugger answer (GDB via the console channel, `gdbserver` as a `debug-tool` artifact); OD defaults otherwise unchanged; version unchanged (editorial, no contract change) |
| 0.3 | 1 November 2026 | WP-M0-15 slice 2 (worker RPC) and the #34 review. (1) §3.12.1 and §3.12.2: frame `0x03 LAUNCH` (broker → worker, stream 0, written by the supervisor before exec) carries the `spawn_nonce`, which resolves delta D-1 (the launch descriptor had no wire form); the nonce is never in `argv`, the environment or a file. (2) §3.12.2 rule table: flag `0x0001 END_STREAM` on the last `DATA` frame (as `nvpv/1`); every other bit, and `END_STREAM` on any other type, is a violation. The sender direction, stream-0 frames, new-stream parity and one-frame-per-message length rules are stated, each answered with `SESSION_ERROR`. (3) `Hello.features_required` (⊆ `features`) gives the §3.12.3 step 3 "required" marking a wire form. (4) §3.14.1 "Body class" column. The hook mask of a byte-access-`none` hook keeps only `non-body` capabilities, and an unlisted capability counts as `body` (allow list; INV-EXT-32). `native.op:*`, `native.map-window` and `transfer.remote` are `body`. (5) §6.1 `EXT_WORKER_UNAUTHENTICATED` (`permission_denied`, retry `no`) for a `HELLO` that fails peer authentication, which was `EXT_WORKER_CRASHED` in the 0.2 prototype. SEAM-20 §3.6 lists no row for it, so the §6.1 row is the registration. (6) CT-EXT-21 gains the matching pairs. (7) `SEAM_VERSION` sketches set to "0.3". No INV, CT or OD ID added, renumbered or retired; OD counts unchanged. Dependent seams: none changes. SEAM-08 §3.3 owns the shared header layout, and `nvwk/1` flag and frame codes are this seam's (§3.12.1 "Encoding"). |
| 0.3 | 1 November 2026 | WP-M0-15 slice 2 (worker RPC) and the #34 review. (1) §3.12.1 and §3.12.2: frame `0x03 LAUNCH` (broker → worker, stream 0, written by the supervisor before exec) carries the `spawn_nonce`, which resolves delta D-1 (the launch descriptor had no wire form); the nonce is never in `argv`, the environment or a file. It also carries the supervisor's measured `release_digest`, which the worker echoes in `HELLO` (§3.12.3 step 4). (2) §3.12.2 rule table: flag `0x0001 END_STREAM` on the last `DATA` frame (as `nvpv/1`); every other bit, and `END_STREAM` on any other type, is a violation. The sender direction, stream-0 frames, new-stream parity and one-frame-per-message length rules are stated, each answered with `SESSION_ERROR`. (3) `Hello.features_required` (⊆ `features`) gives the §3.12.3 step 3 "required" marking a wire form. (4) §3.14.1 "Body class" column. The hook mask of a byte-access-`none` hook keeps only `non-body` capabilities, and an unlisted capability counts as `body` (allow list; INV-EXT-32). `native.op:*`, `native.map-window` and `transfer.remote` are `body`. (5) §6.1 `EXT_WORKER_UNAUTHENTICATED` (`permission_denied`, retry `no`) for a `HELLO` that fails peer authentication, which was `EXT_WORKER_CRASHED` in the 0.2 prototype. SEAM-20 §3.6 lists no row for it, so the §6.1 row is the registration. (6) CT-EXT-21 gains the matching pairs. (7) `SEAM_VERSION` sketches set to "0.3". No INV, CT or OD ID added, renumbered or retired; OD counts unchanged. Dependent seams: none changes. SEAM-08 §3.3 owns the shared header layout, and `nvwk/1` flag and frame codes are this seam's (§3.12.1 "Encoding"). The new error code has no SEAM-20 §3.6 row. Golden fixtures `schemas/rpc/fixtures/ext-worker/frame-header.v1/` change with the codec in this version (F24) |
| 0.3 | 1 November 2026 | OD-EXT-08 (package container and signature envelope) is closed in draft. It only mirrors its owner, and SEAM-19 0.4 closed OD-DEP-07 and OD-DEP-08 in draft (WP-M0-08 task 2), so the §12 row now states that, keeping the (a) default text. Version unchanged: an owner-mirror row changes no SEAM-16 contract (the D25-D29 sweep precedent), so `SEAM_VERSION` and the catalogue stay at 0.3. OD counts: SEAM-16 29 rows, 27 open (18 by M0, 9 later), 2 closed in draft. No ID added, renumbered or retired |
| 0.3 | 1 November 2026 | New §12.1 holds the M0 resolution proposals that lane nv-stx6 drafted for nv-stx's review. Table 12.1.1 covers the ten rows WP-M0-18 closes: P-01 to P-10, each with a proposed resolution, its reason, evidence and readiness; 01, 02, 18 and 28 stay open until Gate B2. Table 12.1.2 covers the other eight open M0 rows, naming who decides and what is missing (card, operator or another seam owner). Editorial only: no OD changes state, and no contract text changes. So the version, `SEAM_VERSION`, the catalogue and the OD counts in the registry and the schedule are unchanged. The rows of §12.1 start with `P-NN` or `S-NN`, never with an OD ID, so neither the router recount nor `cargo xtask check-seams --od-report` counts them |
| 0.3 | 1 November 2026 | New §12.2: the SEAM-16 half of the drafted OD-EXT-05 resolution (D-9). The route is a systemd worker-template instance `nvstx-worker@<uid>.service` (the slot's uid in decimal), storage holding no capabilities, and a polkit rule for start, stop and kill only (R-01 to R-05). It adds a control-by-control mapping (R-10 to R-17), a per-slot broker socket with `SO_PEERCRED` and cgroup checks and the executable and package fds passed by `SCM_RIGHTS` to a trusted launcher (R-20 to R-23), the open questions Q1-Q6 (R-30 to R-35) and the card test plan T-01 to T-05. The OD-EXT-05 recommended-default cell and §12.1 S-02 point to it. **Proposed, not in force:** OD-EXT-05 stays open until card evidence, and §3.21 and §3.12.1 are unchanged. The SEAM-19 half (OD-DEP-06) is lane nv-stx4's. This draft is aligned with SEAM-19's 0.6 draft:<br>- the instance is the slot uid;<br>- the instance is refused three ways (the storage validator, the polkit pattern and the launcher's first-action self-check);<br>- the socket is `/run/nv-stx/workers/<uid>.sock`, with the peer check as the boundary;<br>- the open memlock exception is R-34;<br>- the transient-unit deny is R-35/T-02;<br>- the T rows map to SEAM-19's draft CT-DEP-65/66/68.<br>Version, `SEAM_VERSION` and the catalogue are unchanged; the registry changes only its own §9 OD-EXT-05 row (INV-WS-47) |
| 0.3 | 1 November 2026 | §12.2 citations resolved after SEAM-19 0.6 (#129) merged: the "draft" CT-DEP-65/66/68 citations now name the merged rows, T-04 maps to CT-DEP-67 (INV-DEP-55), and R-34 records lane nv-stx4's proposed default for the native-worker memlock exception (a per-binding drop-in, settled when the case arrives). Editorial: OD-EXT-05 stays open; version, `SEAM_VERSION`, the catalogue and the registry are unchanged |
| 0.3 | 1 November 2026 | WP-M0-15 task 3, the scoped-provider trust model, written for the WP-M0-23 review. New §3.2.1 gives privilege tiers T0-T4 (kernel, static provider, C-ABI provider, provider process, sandboxed worker): hosting, `link-mode` (SEAM-01 §3.6), admission, what each reaches and never reaches, and the failure blast radius. It also states the scoped-provider rule: trust admits integrity, never a wider data scope, and the kernel rechecks proposals (INV-EXT-26). New §3.2.2 lists what a bucket binding can and can never grant, each row with its invariant and conformance tests. No new rule: every row restates an [ARCH] statement or an existing invariant of this seam, cited in place. The [PROPOSED] cells are T2 membership (OD-EXT-03 (b), D20) and the product-service default hosting. One gap is recorded for the review: no CT yet refuses an undeclared hook (§3.2.2). No ID added, renumbered or retired. Version, `SEAM_VERSION`, the catalogue and the registry are unchanged (the precedent of the rows above). The PR asks the XO whether a 0.4 bump is wanted instead |
| 0.4 | 1 November 2026 | §3.4.2 defines the core `privileges` object as a field-by-field projection of `extension` [PROPOSED]. The projection is `class`; the `capabilities[]` names; the `egress[]` destination profiles; the operations of the `native.op:<op>` capabilities; and `unsafe_exception` = not `unsafe_inventory.forbid_unsafe`. Lists are in canonical form (sorted by code point, no duplicates), and `privileges` must equal the projection exactly. Before this, only `class` was specified, so V10's "`privileges` equals its projection" could not be checked. `nv-stx-package` V10 now checks it in full (WP-M0-15 step 7). No INV, CT or OD added, renumbered or retired; the OD counts are unchanged. `SEAM_VERSION` 0.4 in the six owning crates and in `nv-stx-package::SEAM_VERSIONS`; the catalogue and the `ext-worker` schema headers are 0.4 too. Dependent seams: SEAM-19 references the `privileges` schema as SEAM-16's (§3.14) and needs no change. The XO ruled (1 November 2026) that the `unsafe_exception` reading is acceptable once SEAM-16 states it, so §3.6 V10 now defines an unsafe exception as a package whose `extension.unsafe_inventory.forbid_unsafe` is `false`, recorded as `privileges.unsafe_exception = true`. nv-stx's seam ruling (1 November 2026): an absent `unsafe_inventory` is refused (`manifest_inconsistent`), not projected to "no exception", because the field is required and that reading would fail open |
| 0.4 | 1 November 2026 | OD-EXT-30 opened (decide by M0, WP-M0-23), at the XO's direction, from nv-stx3's review of #187: are duplicate `capabilities[]` names or `egress[]` destination profiles in one `extension` refused (recommended (b), at V10) or folded? The verifier folds in the interim, which is not the recommended default; nothing is decided in code. §3.4.2 "Canonical lists" points at it. One OD added; no INV or CT added, no ID renumbered or retired. Version, `SEAM_VERSION`, the catalogue and the schema headers are unchanged (the 0.3 precedent); the registry §9 list and the open-decision schedule each gain the OD's own row only (INV-WS-47) |
| 0.5 | 1 November 2026 | V12's "plain text" defined [PROPOSED]: the §3.4.2 `errors[]` row and the §3.6 V12 row now say a declared `message` has no Unicode general-category Cc or Cf character and no `{` or `}`. Before this, the term was undefined in every seam, and `nv-stx-package` V12 (`extension::message_ok`) enforced that reading from code alone, so the F24 reference (`tools/fixture-ref/nvx.py`) could not implement V12 from the contract. Found while giving V10 and V12 an independent oracle (WP-M0-15 step 7): the reference now implements both from this document, with plugin golden fixtures that `ct_dep_11` checks the Rust verifier against. No INV, CT or OD added, renumbered or retired. `SEAM_VERSION` 0.5 in the six owning crates and `nv-stx-package::SEAM_VERSIONS`; the catalogue and the `ext-worker` schema headers are 0.5 (nv-stx ruled on #194 that the next SEAM-16 change takes 0.5). The interim fold of duplicate entries is tagged `// SEAM-16 OD-EXT-30` in `extension::canonical` (nv-stx's #194 follow-up) |
| 0.6 | 1 November 2026 | OD-EXT-27 (the `nvpv/1` channel between a provider unit and its host) closed at its recommended default (a), including the second socket unit, the row keeping its default text; §12.1 S-08 marked closed. A WP-M0-15 tasks 1-2 Gate A input (M0 plan Gate A inputs), closed by this seam's owner at the XO's direction rather than at WP-M0-08 as S-08 proposed. No neighbour text changes: SEAM-12 0x0062/0x0063, SEAM-19 §3.5's two socket units and SEAM-17 §3.20 already state (a). No code site is tagged OD-EXT-27 (`check-seams --od-report`). No INV, CT or OD added, renumbered or retired. `SEAM_VERSION` 0.6 in the six owning crates and `nv-stx-package::SEAM_VERSIONS`; the catalogue and the `ext-worker` schema headers are 0.6 |
| 0.7 | 1 November 2026 | SEAM-16's error fragment `schemas/errors/ext.v1.toml` (domain `0x10`) is created with two codes, scoped by nv-stx for nv-stx4's plugin exit-code mapping: `EXT_PACKAGE_REJECTED` (`validation_failed`, `no`; its §6.1 row unchanged) and the new §6.1 row `EXT_CHECKS_NOT_IMPLEMENTED` (`unsupported_feature`, `no`), the interim step-8 refusal `nv-stx-package` already raises when an artifact passes the implemented extension checks but V8 (extension part), V9, V11 or V10's authority half is not implemented. It fails closed (INV-EXT-08) and is distinct from `EXT_UNSUPPORTED`. The other §6.1 codes are registered when code first raises them (ordinals in registration order). With SEAM-20 0.6 (§3.6 row; 0.5 is #233). `EXT_PACKAGE_REJECTED`'s subcode stays a message field until SEAM-20's `detail-keys.v1.toml` exists. No INV, CT or OD added, renumbered or retired. `SEAM_VERSION` 0.7 in the six owning crates and `nv-stx-package::SEAM_VERSIONS`; the catalogue, the `ext-worker` schema headers and the fragment header are 0.7 |
| 0.8 | 2 November 2026 | D35 contract PR (a), lane nv-stx (numbered after #251's 0.7). Operator directive D35 adds the `generic-host` deployment profile beside `bluefield`. This version applies the XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026 (MVP §24). D35.2 is still pending, so `generic-host` is for development and test only. The new §3.32 lists how each BlueField-only statement of this seam reads in `generic-host`. It states that CP-015 stays `static` but optional and is absent from every generic artifact. It adds the CP-010/011/012 split rule [PROPOSED, D35 item 3]: a portable software provider plus an optional DOCA engine, whose records are interchangeable (each decodes the other's; byte-identical only for the deterministic CP-011 and CP-012 transforms, never required of CP-010 compression), with the engine pinned and failing closed on a BlueField and proven by golden vectors, and no engine in generic artifacts. Software CP-011 comes first, and no data-at-rest DEV-0 exit row is graded on a generic host before it. Same-line markers are added to the §3.19.3 CP-015 link-mode row, the §3.31 single-deployment-target and PDK rows, INV-EXT-68 and OD-EXT-03 (whose BF3 measurement is NOT_AVAILABLE and is re-scoped to generic hosts). One ID is added: OD-EXT-31, on the split mechanism. No INV or CT is added, and no ID is renumbered or retired. No `bluefield` rule is relaxed. The rules tagged D35 item 2 and item 3 are not implemented yet; the `SEAM_VERSION` constants and the catalogue are stamped by the lead. Open PR #251 also takes 0.7, so whichever lands second renumbers |
| 0.9 | 2 November 2026 | Package-manifest schema and hook catalogue, lane nv-stx6 (numbered after #260's 0.8), unblocking nv-stx4's `pack` (#275 B3, B4, Q1, Q4) at the XO's priority call. §3.4.1: optional author-manifest keys (`[hooks."<hook>"] mode`/`failure_mode`, `[capabilities."<name>"] version`/`reason` beside the `request = [...]` short form, `[properties]`, `[[errors]]`, `[compatible_profiles]`) with their defaults, and `nv-stx-plugin.toml` authoritative over `Cargo.toml` for name and version. §3.4.2: `HookDeclaration {hook, bundle, required, mode}`, `SchemaRef`, `StateSchemaId` and the other item shapes defined; new rows `hosting.service`, `processing_profiles[]`, `upgrade_guidance`; `compatible_profiles` is `{security: [ProfileRef], transport: [TransportProfileId]}`; `output_ratio` in permille; capability `reason` is plain text. The new schema `schemas/records/ext-package-manifest.v1.schema.json` (shape only, reference-subset keywords) and catalogue `schemas/records/ext-hook-catalogue.v1.json` are created. New §3.9.1 (declarable modes, four hook classes); §3.9's `get.completed` mode cell adds "declared best-effort"; §3.10.4's "Allowed for" stated by class and `required` flag, `upload.aborted` added to `best-effort`, and a required declaration in mode `best-effort` refused (MKT §12 L622). §3.6: V10 gains the cross-field consistency rules, V12 the plain-text rule for `capabilities[].reason` and `upgrade_guidance` (subcode `declared_text_invalid`, also in §6.1). CT-EXT-81 and CT-EXT-82 added. The rules are contract text before code: the typed `ExtensionManifest`, step-3 schema validation and the new V10/V12 rules land in the WP-M0-15 follow-up, and step 8 still refuses every `plugin`/`provider` artifact meanwhile (`EXT_CHECKS_NOT_IMPLEMENTED`), so nothing is admitted unchecked |
| 0.10 | 2 November 2026 | Verifier wiring of 0.9, lane nv-stx6, with SEAM-19 0.18 (slots agreed with nv-stx). Both verifiers now run V3's schema half at SEAM-19 step 3 for `plugin`/`provider` artifacts (`privileges` and `extension` against `ext-package-manifest.v1.schema.json`; any `required_features` entry or critical `extensions` entry refused, since v1 defines none) and the 0.9 V10 cross-field and V12 author-text rules at step 8 (§3.6 V3 row). Contract fix found by that wiring: the schema's `error_decl` shape refuses code syntax, kind, retry and length before V12 runs, so the V12 row and CT-EXT-79 now say which defects step 3 refuses (`DEP_MANIFEST_UNKNOWN_REQUIRED`) and which V12 still refuses (duplicates, bytes, Cc/Cf, `{`/`}`); one code per failure is unchanged and SEAM-20 needs no change (nv-stx). §3.4.1 gains author keys for the defaults nv-stx4's `pack` needs (`[bundles."<id>"]`, `[worker_resources]`, `processing_profiles`). OD-EXT-32 opened (plugin dependency-policy gate at admission; with SEAM-01 OD-WS-22). The capability-name and profile registry checks of V3 stay unimplemented |
| 0.11 | 2 November 2026 | V8's extension part made checkable, lane nv-stx6, with SEAM-19 0.19 (slots agreed with nv-stx). New §3.6.1 gives four byte rules run first in step 8 for plugins and process providers: (a) every entrypoint bound to a SEAM-01 build record, (b) a C++ runtime `DT_NEEDED` only when declared as a native dependency (nv-stx ruling), (c) every other `DT_NEEDED` in the glibc base set or declared, (d) no ELF or `#!` file outside `bin/` and `lib/`. `native_dependencies[]` gains a required `soname` (OD-EXT-33, default (a)). OD-EXT-34 opened for V11's ceiling source at staging; V11 stays unimplemented until it is decided, so step 8 still refuses every plugin and provider. CT-EXT-83 added. §3.4.2 `abi`: while `nvwk` has one version, `abi.worker_rpc` is the single string `"<rpc_version>.0"` (`"1.0"`), reconciling the `{min, max}` wording with SEAM-19's one-string `abi_version` (nv-stx4's D4 on pack slice 3) |
| 0.12 | 2 November 2026 | One spelling for the development data-disk qualifier (OQ-D1-10, SEAM-16 half; owed to nv-stx4's WP-D2-11 evidence-bundle linter). §9 and CT-EXT-72 used the label `dev-only:host-nvmeof`, while run records carry SEAM-01 §3.20's registered `dev_limitations` value `data-disk-nvme-of-host-exported` (`nv-stx-testkit::evidence::DEV_LIMITATIONS`); two spellings let a linter and a reader disagree on whether a storage-backed fsp01 result is labelled. §9 (preamble and the DEV-0..DEV-2 rows) and CT-EXT-72 now cite the SEAM-01 value only; CT-EXT-72's labels are `real-card`, `multi-card` and `unit`, plus that limitation for storage-backed results. No INV, CT or OD ID added or retired; CT-EXT-72's level and stage unchanged. OQ-D1-10 stays open for SEAM-17's spelling. The same PR adds DCR-12 (the WP-M0-15 seccomp allowlist card re-run, glibc 2.39) to `PLANS/implementation/DEFERRED-CARD-RERUNS.md` (XO, operator ruling A) |
| 0.13 | 3 November 2026 | A worker message's `extensions` cap and an allocation bound for worker frames, lane nv-stx6, on the XO's GO for the WP-M0-15 design note's OP-4 (HELD). T1-03 (#434) measured that a 64 KiB worker body made of `extensions` entries made the broker allocate 19.81 × `24 + max_control_body` under prost decoding. The probes for this change showed that no entry cap alone fixes that: one entry beside a body-filling string already allocates 1.009 ×, and a body-filling `bytes` field 1.999 ×. §3.12.2 gains the rule "at most 16 `extensions` entries per worker message, refused at the 17th, as a protocol violation". §3.12.1's code-generation row now says the broker reads worker bodies with an allocation-free reader (`rpc::recv`), held to prost by the golden fixtures and a differential fuzz oracle. New INV-EXT-76 (receiving one worker frame allocates at most `24 + max_control_body` beyond the receive buffer) and CT-EXT-84; new golden fixtures `hello-16-extensions.hex` and `hello-17-extensions.hex` (meta key `cap: over`). Measured after the change: at most 140 bytes more than a golden HELLO, and 337 bytes for an `INVOKE_RESULT` at the cap. No OD, error code or route added; no ID renumbered or retired. The skill checklist's CT-EXT-72 row also reads "a limitation recorded with the result" instead of "beside the label" (nv-stx's LOW on #408) |
| 0.14 | 3 November 2026 | A concurrent empty-plan path, lane nv-stx6, on the XO's GO for the WP-M0-15 design note's OP-5 ("D36 hot-path work", HELD). M3c (#452) measured that on a zero-plugin cluster every request resolves to one shared empty plan. A shared map behind a lock was over the §8 1 µs p99 from 4 concurrent threads, and 0.13's `plan() -> Arc<PipelinePlan>` was over from 16 (the shared refcount), on a 64-thread x86_64 builder. Changes: §3.10.1 gives `PlanRef` (`Empty` as a value, `Bound(Arc<PipelinePlan>)`) and a per-request-thread LRU whose hit path takes no exclusive lock and writes nothing shared (invalidation by a shared epoch, coarse); §3.20.2 `plan()` returns `PlanRef`; §8 and CT-EXT-43 gain the concurrency criterion at 16 threads; new INV-EXT-77; new OD-EXT-35 (a lookup-free zero-plugin path; lane nv-stx, SEAM-02/05 owner, ruled (a′): a `BindingSetPin { generation, empty }` in SEAM-02 `BucketContext`, with no sentinel because of INV-DM-22; its SEAM-02/05 text follows; not blocking). Measured after the change (`hook_overhead m3c`, two release runs, builder evidence): the `plan_cache` arm's p99 is 23-40 ns at every thread count from 1 to 64. `rpc::recv` gains the comment nv-stx4 asked for on #444. No error code or route added; no ID renumbered or retired |
| 0.15 | 3 November 2026 | The D36 zero-plugin dispatch and authority surface, lane nv-stx6 (XO: "D36 request-path items first"; consumer lane nv-stx's WP-D0-13 write engine, whose plan §1 listed `ProcessingAuthority` as missing from `nv-stx-extension-api`). (1) §3.1 and §3.10.1: `PlanOperation`, `PlanStep`, `PipelinePlan` and `PlanRef` move to their §3.1 home `nv-stx-extension-api::plan`, so the kernel and object-io can name them; `PipelinePlan`/`PlanStep` are staged to the resolver prototype's fields until WP-D1-07. (2) §3.20.2: `HookDispatcher` with `plan()` only; the other methods arrive with WP-D1-07 as boxed futures, so the trait stays dyn-compatible. (3) §3.15.1: `ProcessingAuthority::check_pipeline` (G5) takes `&PlanRef` (the empty plan is a value); the other methods are staged (nv-stx's ruling: G6 and its types arrive with the receipts). New INV-EXT-78 (G5 refuses every non-empty plan until G6 exists; fail closed) and INV-EXT-79 (the zero-plugin host only while no binding can exist), CT-EXT-85. (4) nv-stx7's #456 advisories: CT-EXT-43 and §8 define the p99 over per-call means of batches of K calls; §3.10.1 and §3.30 name one cache per extension host and its ceiling (`plan()` never on a blocking pool); the §3.30 row no longer says "per service instance". No error code, route or OD added; no ID renumbered or retired |
| 0.16 | 3 November 2026 | The provider C ABI header, lane nv-stx6 (WP-M0-15 C-ABI arm, F47 part 2; HELD; stacked on SEAM-10 0.7 #487, which adds `native/include/nvstx_common.h`, and admitted by SEAM-01 0.40 INV-WS-02's `schemas/ffi/*.h`). Draft #472 also holds 0.16, so whichever lands second takes main's next free number. (1) §3.19.4: the normative text is now `schemas/ffi/ext-provider-abi.v1.h`, which includes SEAM-10's shared header. It fixes four defects in the old sketch: `nvstx_status_t` returns (the sketch's `uint32_t` could not carry -63), `nvstx_provider_` names (the sketch's `nvstx_handle_t` collided with the shim's), fixed-width lengths and counts (the sketch used `size_t`), and stated `query_v1` refusals. New rules: the query refusals. The sketch's `release_digest` becomes `reserved1` (zero in v1.0, refused otherwise), because a provider cannot know the digest of the release that contains it; the release is identified only by the fd the host verified against the admitted manifest (INV-EXT-42). (2) OD-EXT-07 closed in draft, adopt, paired with SEAM-10 OD-FFI-11 (0.7). Version lockstep 0.16: the five crates, `nv-stx-plugin-sdk-macros`, `nv-stx-package` `SEAM_VERSIONS`, the catalogue and the five SEAM-16 schema headers. (3) New CT-EXT-86 and the layout golden `schemas/ffi/ext-provider-abi.v1.layout.json`. The SEAM-10 T5-08 units (`native/nvidia-shim/tests/common_header_{c11.c,cxx17.cpp}`, nv-stx8 reviews) now compile the provider header beside the shim header and export their layout tables. `nv-stx-nvidia-sys`'s test compares those tables with the golden, using a `serde_json` dev-dependency and consuming SEAM-16. §14 row. No INV added, no ID renumbered or retired |
| 0.17 | 3 November 2026 | The minimal `nvpv/1` provider transport, lane nv-stx6 (XO: the plugin path for the operator's "TPM via a plugin" order; nv-stx7 builds the SEAM-13 TPM collector on it, and nv-stx reviews it for the kernel; HELD; stacked on 0.16 #501). The ID split with nv-stx7's 0.18 was agreed on 3 November 2026: this change takes INV-EXT-80..81, CT-EXT-87..89 and OD-EXT-36. (1) §3.19.5 "Implemented subset (0.17)". The live frames are `HELLO`, `HELLO_ACK`, `DISPATCH`, `DISPATCH_RESULT`, `SESSION_ERROR` and `SHUTDOWN`, and every other type is refused as `protocol_violation`. The text also fixes the `HELLO` admission checks, one unary dispatch per session, close-on-timeout with no reuse, local refusals (`ERR_UNSUPPORTED`, `ERR_LIMIT_EXCEEDED`), shutdown and fail-closed codes. Code: `nv-stx-extension-api::provider_channel` (`frame`, `proto`, `host`; new dependencies `prost` and `rustix` with `net`) and `nv-stx-provider-sdk::nvpv` (`serve`; through the [same-layer] facade row). (2) `schemas/rpc/ext-provider/v1/channel.proto` (new). Golden fixtures in `schemas/rpc/fixtures/ext-provider/` come from the independent `tools/fixture-ref/nvpv_ref.py`. (3) `schemas/errors/ext.v1.toml` registers `EXT_PROVIDER_MISSING` (ordinal 3, `plugin_missing`, `after_change`) and `EXT_PROVIDER_UNAVAILABLE` (ordinal 4, `provider_unavailable`, `backoff`), per §6.1 and SEAM-20 §3.6, and `generated/ext.rs` is regenerated. (4) New INV-EXT-80 (session admission, no reuse, no substitute) and INV-EXT-81 (header before body). New CT-EXT-87 (session), CT-EXT-88 (fail closed when absent) and CT-EXT-89 (framing and golden bytes). New OD-EXT-36 (socket-activation adoption, default (a), a vetted crate; DEV-0), with README §9 and schedule rows. (5) CT-EXT-54 gains a status note: its extension half is implemented (#525), and its descriptor clauses wait on SEAM-17's PCFG engine. (6) Version lockstep: the six SEAM-16 crates, `nv-stx-package` `SEAM_VERSIONS`, the catalogue and the SEAM-16 schema headers. §14 row. No ID renumbered or retired |
| 0.18 | 3 November 2026 | Attestation providers, lane nv-stx7 (HELD; reviewer nv-stx6). Stacked on 0.17 (`nvpv/1`, nv-stx6), so whichever lands second takes main's next free number at rebase. This change applies the operator directive of 3 November 2026 ("Make sure any TPM integration is via a plugin"; no plugin code in core), with the XO rulings of the same day: all hardware-specific attestation; collection and parsing both in providers. Changes:<br>(1) §3.19.2: families `nv-stx.attest.v1` (the `EvidenceSource` collector, a provider process hosted by nv-stx-agent over `nvpv/1`, version 1.0, method 1 `Collect`) and `nv-stx.attest-verify.v1` (`EvidenceParser` and `ChainVerifier`, static in nv-stx-verifier only), and the `nvpv/1` facts row.<br>(2) §3.19.3 link-mode row for `nv-stx-attest-tpm` and `nv-stx-attest-bf3`.<br>(3) New §3.19.6: packages, `Collect` statuses (registered codes only), the untrusted collector, fail-closed with no provider, registration against SEAM-13's table, and profiles.<br>(4) §3.32 row.<br>(5) INV-EXT-82..84, CT-EXT-90..92, OD-EXT-37 (no CP numbers) and OD-EXT-38 (TPM-resident `MK` operations in the provider, with SEAM-13 OD-ID-27).<br>(6) §11 SEAM-13 row and §14 row.<br>(7) §3.19.3: CP-018 is optional (operator directive of 3 November 2026: object and bucket policies are swappable plugins, and core runs with zero plugins). With none selected, SEAM-14 0.14's owner-only evaluator decides.<br>The text adds no error code: `EXT_PROVIDER_MISSING` and `EXT_PROVIDER_UNAVAILABLE` are registered by 0.17. It adds no schema file; `attest-collect.v1.cddl` is SEAM-13's and comes with the attestation move. SEAM-13 (formats and table), SEAM-01 (layer class and core check, numbered after SEAM-01 0.44) and SEAM-19 (the collector unit's device grant) follow in their own changes.<br>(8) Rebased onto #540 at 32a38fad (main c8a93d02).<br>- OD-EXT-38 is closed (a) by the XO's ruling of 2026-11-03 14:2x under the operator's 12:1x directive: TPM-resident node-key operations live in the TPM provider (methods 2-3), never in core. Updated: §3.19.6 item 3, and the README and schedule rows.<br>- A schedule row that an earlier conflict resolution had joined onto OD-MGT-01 is split back onto its own line.<br>No ID renumbered or retired |
| 0.19 | 3 November 2026 | The provisional provider C ABI prototype, lane nv-stx6 (WP-M0-15 F46, task 5's CT-EXT-46 cdylib-vs-static measurement; HELD; with SEAM-01 0.47). Drafted after nv-stx7's 0.18 (#541, attestation providers), so whichever lands second takes main's next free number. OD-EXT-03 stays open.<br>(1) §3.19.4 gains five rules: the loaded library's descriptor stays open for the process's life, with a backing-inode check after `dlsym` (a by-name dlopen reuse found by CT-EXT-93 in parallel runs); completion records are family-defined, with SEAM-10's lifetime rules (nv-stx8's #501 advisory 1); no output overlaps an input or another output within a batch; the hash-then-`dlopen` precondition (a release store read-only to the service account); and the loader binds the admitted family before `init`, refusing a family whose completion record it cannot receive, with a `poll` count above the host's array a fail-stop (nv-stx3's #564 review R1).<br>(2) A "Provisional prototype (0.19)" paragraph: the shim `nv-stx-provider-abi` (`CAbiProvider`, `export_provider!`, panic fail-stop latch), and the loader `nv-stx-extension::providers::cabi::CAbiModule` under the non-default `cabi-prototype` feature (table validation, synchronous `run_batch` over module-owned staging, leak on fail-stop).<br>(3) CT-EXT-93 (load and dispatch), CT-EXT-94 (panic and hang containment) and CT-EXT-95 (in no release graph), with the cdylib fixtures `cabi_fixture`, `cabi_fixture_bad` and `cabi_fixture_other` as `cabi-prototype` examples.<br>(4) Version lockstep 0.19: the six SEAM-16 crates, the new crate, `nv-stx-package` `SEAM_VERSIONS`, the catalogue and the SEAM-16 schema headers. §14 row. No INV or OD added, no ID renumbered or retired |
| 0.20 | 4 November 2026 | The lending data-path loader, lane nv-stx6 (S0.15 PR-4; HELD), by the XO's D36 ruling of 4 November 2026 (performance is the prime directive): a copying loader cannot meet the 2 % threshold. Takes 0.20 ahead of #472 (CT-EXT-09), which moves to 0.21.<br>(1) §3.19.4 gains the lending rule: a data-path provider gets the caller's buffers, with no staging copy and no per-batch allocation on either side of the ABI; ownership comes back with the completion or a refusal and is leaked on a fail-stop, with an event per leaked batch and a per-family cap (4 batches or 64 MiB per process) past which the family is refused; a copying dispatch only where the provider must own the data (the ruling's case) or the caller's buffers are borrowed (the loader's reading, put to the XO).<br>(2) The prototype paragraph names `run_batch_lent` / `LentBatch` and narrows `run_batch` to borrowed-slice callers. The export shim's `tr_submit` builds its slice tables in stack `MaybeUninit` arrays (initializing all 1024 slots cost about 1 µs per batch in the harness).<br>(3) CT-EXT-96 (zero host allocation, buffers returned in place, leak on fail-stop).<br>(4) OD-EXT-03 records the direction (lending cdylib) and the builder evidence, and stays open until a lending-loader run on the EC2 target hardware of the generic profile (the T1 bed class; D35).<br>(5) Version lockstep 0.20: the six SEAM-16 crates, `nv-stx-provider-abi`, `nv-stx-package` `SEAM_VERSIONS`, the catalogue, the eight SEAM-16 schema headers and `generated/ext.rs`'s source digest. §14 row. No INV or OD added, no ID renumbered or retired |
| 0.21 | 4 November 2026 | The lending loader's review follow-ups and the XO's `run_batch` ruling, lane nv-stx6 (S0.15 PR-5; HELD; reviewer nv-stx3's three MEDs on #582 and the cheap LOWs). Drafted after #472 (CT-EXT-09) was moved to 0.21, so whichever lands second takes main's next free number.<br>(1) §3.19.4: the data path (compression, encryption, EC) dispatches only through `run_batch_lent`; the copying `run_batch` is kept only for callers that cannot move their buffers in (borrowed or non-owned buffers, off the data path) and for the measurement prototype (the XO's ruling of 4 November 2026). This replaces 0.20's two copying cases; a provider that must own the data copies it itself inside a lent batch. The row is accepted as the design and stays [PROPOSED] until OD-EXT-03 closes on the EC2 T1 run. The prototype paragraph says the same, and adds the leak event's SEAM-18 `err` object and a payload-free `Debug` of `LentBatch`.<br>(2) CT-EXT-96 gains: an independent in-place oracle (the fixture's `ADDR` op), the leak tally's bytes and the byte half of the cap with the event's fields (`ct_ext_96_leak_bytes.rs`), the per-family cap on the batch path (a second runnable fixture family, `cabi_fixture_second`), and the `Debug` rule.<br>(3) CT-EXT-97 (static, new): no product source uses the copying `run_batch` outside its definition and a review-filled allowlist (empty).<br>(4) Version lockstep 0.21: the six SEAM-16 crates, `nv-stx-provider-abi`, `nv-stx-package` `SEAM_VERSIONS`, the catalogue, the eight SEAM-16 schema headers and `generated/ext.rs`'s source digest. §14 row; skill. No INV or OD added, no ID renumbered or retired |
| 0.22 | 4 November 2026 | The review follow-ups owed after 0.18, lane nv-stx6 (XO assignment of 4 November 2026; plan `PLANS/implementation/notes/SEAM-16-0.22-owed-followups-plan.md`).<br>(1) §3.19.4: `schemas/ffi/ext-provider-abi.v1.h` includes `nvstx_common.h` by name, and the build supplies the directory (nv-stx8's #501 advisory 2). `nv-stx-nvidia-sys`'s two T5-08 builds gain `native/include` as an include path; SEAM-10's own relative includes are unchanged. CT-EXT-86 refuses a quoted include with a `/` and records that its home in `nv-stx-nvidia-sys` is interim (#501 advisory 3).<br>(2) §3.19.5 implemented subset: `HostSession::dispatch` takes `DispatchIds { correlation, trace }` and sends them, where it sent zeros before (#540 follow-up). An all-zero `correlation` is refused before sending as the new `ChannelError::InvalidRequest` (`ERR_INTERNAL`, effect `none`); the session stays open. CT-EXT-87 gains case (h).<br>(3) CT-EXT-87's fuzz half: the cargo-fuzz target `nvpv-frame` (#540 follow-up).<br>(4) Test-only: `probes_do_not_allocate_after_clone` reads the clone3-child code of `tests.rs` and `spawn.rs` as a computed closure, from `child_main`, the probes and every column-0 fn, static, const or macro they reach (methods and closures are not followed), and refuses more allocating, panicking, printing and copying forms (nv-stx's #557 advisory, then the gates' findings); the `seccomp_worker` staleness check reads cargo's dep-info, shared with `hook_overhead_selftest.rs` (#525 follow-up).<br>Derived stamps (Version row, catalogue, `SEAM_VERSION`, schema headers, `generated/ext.rs`) are the stamp PR's (SEAM-01 0.57); §14 row; skill. No INV, CT or OD added, no ID renumbered or retired |
| 0.23 | 5 November 2026 | The follow-ups owed after 0.22, lane nv-stx6 (XO scope of 5 November 2026; plan `PLANS/implementation/notes/SEAM-16-0.23-followups-plan.md`).<br>(1) §3.19.5 implemented subset: `DispatchIds` has private fields and one constructor, `DispatchIds::new(ReconcileRef, trace)`. The `correlation` is derived from the call's SEAM-20 `ReconcileRef` by a variant table (`Operation`, `Commit` and `Upload` give their ID's 16 big-endian bytes; `Idempotency`, `ChannelOperation`, `Job`, `KeyLease`, `Checkpoint` and `VendorTask` are refused), and an all-zero ID is refused, both as `ChannelError::InvalidRequest` with distinct details (nv-stx3's #636 advisory). `correlation` is a reconcile key, not unique per dispatch, never a deduplication key. The error carries the ids it was sent with: `ChannelError::Interrupted { detail, ids }` and `DeadlineExceeded { ids }` hold the `DispatchIds` of the failed `DISPATCH`, and `to_error()` takes no argument and always maps them to effect `unknown` with that `ReconcileRef`, never `none` (SEAM-20 INV-ERR-13; the SEAM-20 owner's ruling (b) of 5 November 2026 on nv-stx3's #677 MEDIUM). A pre-send refusal stays effect `none`, carries no ids and is retried per its code's class. A SEAM-26 §3.15 dispatch keyed by an `EnforcementProposalId` is not representable yet. `ReconcileRef` is re-exported by `provider_channel::host`. CT-EXT-87 (g) and (h) and its fuzz half `nvpv-frame` follow.<br>(2) §3.19.5: new INV-EXT-85. A process that may run in a non-initial pid namespace reads `SO_PEERCRED` or `SCM_CREDENTIALS` only after the nsfs inode of `/proc/self/ns/pid` proves the initial namespace (`PID_NS_INIT_INO`); the provider SDK's `serve` otherwise returns the new `ServeError::PidNamespace`, fail closed. The site list is recorded. New CT-EXT-98.<br>Limit: the pid-namespace check compares the inode only, not the nsfs `st_dev`, and a bind mount over `/proc/self/ns/pid` is out of scope, since it needs privilege in the provider's mount namespace.<br>(3) `ExpectedPeer::this_process` leaves the library: the tests build their own (nv-stx6's note on #571).<br>(4) The recv.rs recursion-order comment (nv-stx4's #444 LOW) was already on main before 0.23; no change.<br>Derived stamps (Version row, catalogue, `SEAM_VERSION`, schema headers, `generated/ext.rs`) are the stamp PR's (SEAM-01 0.57); §14 row; skill. INV-EXT-85 and CT-EXT-98 added; no ID renumbered or retired |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 22 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | §12 adds OD-EXT-39: what dropping an in-flight `DirectClientWriter::write` future means while the RDMA_WRITE is posted; the recommended default is (a), drop is a fence (lane nv-stx4, RDMA R1/R2); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.21 "Local development launch" (WP-D1-07 slice 1): `SpawnPlan::local_dev`, labelled "local development, never isolation evidence", is the production policy's plan with only the implemented controls and no namespace flag; `sandbox::local_dev::launch` starts one host-built worker under it with a checked `HELLO`, for `nv-stx-plugin dev --invoke` only, never evidence (INV-EXT-68); both are compiled only under the feature `local-launch`, which check-layers allows to nv-stx-plugin alone [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1126: §3.1 (src/nvwk.rs in the nv-stx-extension-api layout) and §3.4.2 (the single source of the nvwk version for the abi row). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | §3.8 points PluginBinding at its v1 bytes (SEAM-03 §3.6.11 R22, `plugin-binding.v1.proto`) and states which fields v1 carries and how the resolver reads a v1 binding: no selectors, no output, platform-default limits, `future-events-only`. It gives codes to the §3.7.3 binding states, to the binding `StateReason` values (`ParentRevoked`, `ProfileUnavailable`, `RuntimeUnavailable`, `FeedGap`, `Restored`) and to the §3.9.1 modes. A scope's `BindingSetGeneration` (OD-EXT-18) is its SEAM-03 R23 head row: each binding change advances it in the same transaction, and a scope with bindings but no head row fails closed (INV-EXT-18). v1 has bucket scope only, and a PUT is guarded by OD-EXT-35's `BindingSetPin` in `0x03`, never by the head key (XO rulings of 8 November 2026). WP-D1-07 task 3; lane nv-stx6. |
| 1.0 | 9 November 2026 | 1.0 clarifications (pilot, row from #1586; written by nv-stx8 as the SEAM-07 routing owner): §3.19.2 family `nv-stx.version-lifecycle.v1` (`VersionLifecycleProvider` in `nv-stx-extension-api::version_lifecycle`), static in nv-stx-storage, at most one per node, none installed in any build until the SEAM-05 coupling lands (operator directive of 3 November 2026); clarified in place at 1.0 |
| 1.0 | 8 November 2026 | §3.18.4 defines the `binding.changed` payload v1: 51 bytes, big-endian, in the order `version`, `bucket`, `binding`, `binding_generation`, `binding_set_generation`, `desired_state` and `disable_mode`, with its refusals. The event goes to outbox partition 0 with no `commit_id`, and is an invalidation only: consumers re-read the bindings and never resolve a plan from it. Code: `nv-stx-metadata` `BindingChanged`, emitted by the bed binding writers (#1384), consumed by the binding resolver (#1359). CT-EXT-100 added. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1632 (WP-D2-04 task 2 slice 1, lane nv-stx6; row by lane nv-stx): §3.18.2 "Implemented subset": nv-stx-storage's job coordinator keeps a Job `0x82` record and a JobQueueIndex `0x83` entry in one transaction; leaderless conditional claim (OD-EXT-13 (a)) with a 60 s lease, 5 s takeover skew and `fence + 1`; heartbeat, checkpoint (≤ 4 KiB) and finish only under the named lease; lease refusals coded `MD_LEASE_FENCED` until `EXT_LEASE_FENCED` is registered; the bed `object.committed` consumer (§3.18.4) delivers through jobs. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | §3.19.5 admission: the `nvpv/1` provider account comes from the `HELLO`'s `SCM_CREDENTIALS`, never `SO_PEERCRED`, which names systemd for a socket-unit provider (the XO's ruling (a) of 8 November 2026 on nv-stx3's finding; code #1388). `connect` = `dial` (`SO_PASSCRED` before `connect`, opaque `Dialled`) + `handshake_dialled`. Credentials are read only on a `Dialled` stream and only after a data byte is peeked without ancillary data: at end of file the kernel hands over a pid-0 credentials message (INV-EXT-85). One `HELLO` deadline covers the peek. Exactly one credentials message, nothing else, a non-zero pid and the expected uid pass. The uid proves the account for a provider without `CAP_SETUID`. `peer_pid()` is diagnostic only. Owed to SEAM-19 §3.5: provider units grant neither `CAP_SETUID` nor `CAP_SYS_ADMIN` and restrict user namespaces. CT-EXT-87 (d) gains the deny and allow cases. Lane nv-stx6. |
| 1.0 | 9 November 2026 | Merged #1585 (WP-D2-02 slice 1; owner lane nv-stx6): §3.12.5 records `object.pre-publish` as built: `hook.proto` `PrePublish { repeated MetadataProposal metadata = 1 }` and `MetadataProposal { name = 1, value = 2 }`, with the SDK bounds (16 entries; names of 1-64 bytes `[a-z0-9][a-z0-9-]*`, not `x-amz-` or `x-nvstx-`; values of at most 256 printable ASCII bytes; at most 2,048 bytes in all), and `worker.proto` `HookInput.candidate = 3` `CandidateInput { bucket, key, size, content_type, user_metadata }`. §3.13 records the handler shape as implemented: `fn(&CandidateContext) -> Result<PrePublish, Reason>` (synchronous, by reference, no `Settings` yet). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Merged #1655 (d39f07bc1, WP-D2-04 task 2 slice 5, lane nv-stx6). §3.18.3 "As built" covers four rules. The development-gate feed keys a delivery with binding zeros and generation 0, resolved through SEAM-03 `0x86` JobIdempotencyIndex, which is never removed. Exhausted availability dead-letters are replayed automatically: 60 s × 2^replays, capped at 64×, at most 24 times, by cursor rewind. The dead-letter keeps a state-8 `0x83` entry. Refusals dead-letter at once and are never replayed automatically. §6.1: `EXT_BINDING_SUSPENDED` (9) and `EXT_BINDING_REVOKED` (10) are `state_conflict`/`after_change`, and `EXT_CAPABILITY_DENIED` (11) is `permission_denied`/`no`, as registered in `ext.v1.toml`. At `put.admit` they now refuse with their own code (S3 kind defaults `400 InvalidRequest` / `403 AccessDenied`; before, `503` as `EXT_PROVIDER_UNAVAILABLE`). `EXT_HOOK_ERROR`/`EXT_HOOK_INDETERMINATE` are untouched (#1592). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Merged #1591 (3e66f52d5, WP-D3-21 slice 3; lane nv-stx3's rows of 9 November 2026, approved by the SEAM-16 owner nv-stx6): §3.19.5 drops the socket-activation "Limit" sentence. A data-service-hosted `nv-stx.mgmt-handler.v1` provider adopts its two named descriptors `nvpv` and `mgmt` at once with `activation::listeners` (OD-EXT-36 stays (a), per name). nv-stx-agent's session on `provider-mgmt/<cp>/mgmt.sock` is exclusive (`HostSession::handshake_exclusive`): a `HELLO` with another family, no family or without `nv-stx.mgmt-handler.v1` is refused `protocol_violation` before `HELLO_ACK`, never narrowed. CT-EXT-80 records its off-card half as done; the real-card half and the lb refusal of the family on `nvpv.sock` are owed, and the exclusive-family rule cites INV-EXT-80 until it gets an invariant of its own. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Operator ruling q78 (9 November 2026: debugger support removed completely), leftovers removed (XO, adversary panel M0, 10 November 2026). §9 fsp01 limit (7) no longer promises GDB through the console channel with a `gdbserver` `debug-tool` artifact (SEAM-19 `LaunchDebugger`): it reads that no gdb/lldb is installed and DEV-1 debugging evidence is trace/dump based. The DEV-1 row drops "except native source debugging until an on-demand debugger is delivered". No ID, hook, capability or family changes. Clarified in place at 1.0 |
| 1.0 | 9 November 2026 | §3.19.5 `body` row: the one named exception to "bulk object bytes never in bodies or `DATA` frames" (WP-D2-03 task 3, put.inspect at W2; XO ruling (A) of 9 November 2026 under owner nv-stx6's four conditions). `nv-stx.dev-gate.v1` minor 3, method `0x0002`, carries exactly one window in its `DISPATCH` body (`InspectRequest`): a whole PUT's first window at offset 0, or a 0-byte PUT's one empty window at `StreamEnd` (the XO's HIGH on review M1). Its length is ≤ min(granted window, `max_body`, 65 536), checked on both sides, and its `len` and SHA-256 travel with it; over the bound it is refused, never truncated, and a digest that is not the window's is refused. Every other method of the family refuses a body carrying a field it does not define, and a dispatcher without `put.inspect` fails closed. Local development only, never isolation or performance evidence; the worker leg stays `nvwk/1` `INVOKE` + `StreamWindow` + `DATA`. Lane nv-stx's code: the Complete branch at 79823ba28 and 2a88c6300. Two seam-owned hunks there were written with python, not Edit (disclosed; XO ruling: no redo, named for the owner's approval): `crates/nv-stx-plugin-sdk/src/lib.rs` (`InspectFn`, `__private::dispatch_inspect`, the `InspectInput`/`StreamWindow` re-exports, `WindowContext` in the prelude) and `crates/nv-stx-extension-api/src/provider_channel/dev_gate.rs` (removal of a just-added test). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1642 (WP-D2-04 task 2 slices 2-4, lane nv-stx6; row by lane nv-stx): §3.18.2 restart resume through SEAM-03 `job_queue_after`; §3.18 a retryable job's `next_due_ms` = now + the SEAM-20 `ext.job` delay, the index entry following; §3.18.1 dead-letter after `EXT_JOB.max_attempts` or a definitive refusal (outcome recorded), durable cancel (queued with no fence change; leased, running or retryable with `fence + 1`), and the feed's `Settled::Recorded` moving the cursor past an ended job. `EXT_JOB_DEAD_LETTER` and `EXT_LEASE_FENCED` are still to register. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | OD-EXT-36 closed (a) (XO ruling (i), 8 November 2026): §3.19.5 "Socket activation" states `nv-stx-provider-sdk::activation::listener` over `listenfd` 1.0.2, with `LISTEN_PID`, exactly one fd named by `LISTEN_FDNAMES` and a listening `AF_UNIX` `SOCK_STREAM` socket checked in safe code, close-on-exec, called first in `main`, and two-socket units refused for now (#1364); CT-EXT-99 added. §3.19.5 "Fail closed" adds that an all-zero expected release digest is refused before any connection as `EXT_PROVIDER_MISSING` (INV-EXT-42; #1360). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | WP-M0-07 task 8 Gate A confirmation: §12 OD-EXT-08, the mirror of SEAM-19 OD-DEP-07/-08, closes at (a) with its owner's rows (SEAM-19 1.0-14). Clarified in place at 1.0. No section, ID, code or default changed |
| 1.0 | 8 November 2026 | #1387 (S1.18-1 follow-ups, lane nv-stx3): §3.19.5 "Socket activation" states OD-EXT-36 (a) as built (`nv-stx-provider-sdk::activation::listener`, #1364). The CP-023 provider's `main` adopts the `nvpv` listener first and exits 69 with `EXT_PROVIDER_UNAVAILABLE` when activation is refused, then exits 78 on a bad environment value (the variable named, never the value). Exit 69 here means a refused activation, not SEAM-19 §3.5's "platform unsupported"; the provider takes only its never-restarted class (INV-DEP-30). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | OD-EXT-04 closed (a) with the SEAM-19 lb worker route (`nvstx-lbworker@` template, `nvstx-data-workers-lb.slice`, uid range [1 065 536, 1 069 631], nv-stx-lb's polkit clause), built by #1889 (S2.7 slices A+B, lane nv-stx6; SEAM-19 owner's and XO pilot rulings, 10 November 2026); P-03 done; README §9 and the schedule follow. §3.21: `put.admit` at nv-stx-lb as built (before Dispatch, `100 Continue` and the first body byte; veto or an unappliable outcome `EXT_HOOK_DENIED`, provider failures keep their code, an incomplete gate `ERR_INTERNAL`; storage still re-verifies; on main only on a `dev-worker` bed), and the bed holders that may forward `local-launch` (`LOCAL_LAUNCH_BED_HOLDERS`). OD-EXT-36: the two-socket form (`nvpv` + `mgmt`) is adopted by `activation::listeners` (#1591). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 12 November 2026 | Daily docs 20261112, rows for merged code (as built, [PROPOSED]). §3.3 `RevocationFloor` is the floor as built by #1909 (4259febd2): node scope per package; the revoked release's manifest `security_version` + 1, raised to the highest floor in scope and never lowered, kept in the revoked `0x8032` record's key 7 and in its removal record; the scope is the fail-closed union of the same instance and the same staged package name; a create below the floor is `DEP_ROLLBACK_REFUSED` (equal admitted), the revoked digest stays `DEP_ARTIFACT_REVOKED`, and a revoked current installation never starts at boot. §3.7.1: the staged-artifact DELETE and its references (#1908, 5c). §3.7.2 "As built for system provider installations": PATCH records the desired state and the provider unit follows the journal (#1908 5b, #1931); revoke and its `drain`/`cancel` mode, held in process and in the audit details only (#1909, #1940); removal of `failed`/`revoked` without a live provider and of `active` installations, whose `drain` (`SHUTDOWN`, at most 10 s, then Stop) ends the operation `failed` `EXT_PROVIDER_STOP_FORCED` when forced, recorded in the operation only while `ext.installation.removed` stays the request-time event (#1908 5d-a, #1969; XO ruling R1); a re-install preempts a pending drain, waiting at most 5 s, else `EXT_REVOKE_STOP_PENDING`. §6.1 rows `EXT_PACKAGE_REFERENCED` (ordinal 12), `EXT_INSTALLATION_ACTIVE` (13), `EXT_REVOKE_STOP_PENDING` (16), `EXT_PROVIDER_STOP_FORCED` (17). §3.12.5 and §3.22.5: configuration callbacks as built by #1933 (73fb8b65f): codes `0x0100`/`0x0101`, `HookInput.config_callback` and `HookResult.config_callback` field 6, the `#[callback]` signatures, the interim SDK and broker bounds, fail closed as `EXT_HOOK_ERROR`; no management route calls them yet. §3.19.5: `nv-stx.dev-gate.v1` minor 5, one derived output on a committed reply, request tag 6 `output_allowed` decoded only at minor ≥ 5 (#1763, 2833d3c07). |
| 1.0 | 13 November 2026 | KMS 2e (ii), XO order of 13 November 2026 on the SEAM-17 owners' ruling (nv-stx, nv-stx3) that CP-023 owns `PATCH /v1/namespaces/{id}/security-profile` end to end. §3.19.2: `nv-stx.mgmt-handler.v1` declares host method `0x0101` `metadata.dispatch`, on the agent's CP-023 session only, with `session_secret` `false` and a `REQUEST` body bound of `max_body` both ways. §3.19.5 "Host method `metadata.dispatch`" [PROPOSED; OD-EXT-29 (a)]: accepted only from the admitted CP-023 session inside an open `DISPATCH` with the same `correlation`, its deadline capped at that `DISPATCH`'s remaining budget; one outstanding per `DISPATCH` (a second is `protocol_violation`); no `CREDIT`, `BODY_FOLLOWS` or `DATA`; the agent checks those rules and the metadata target only, forwards the body byte for byte as SEAM-17 §3.21.1 `ProductDispatch` with the same `correlation` and `trace`, reads only the body's field 1 (`request_id`, copied to the SCC `request_id`, which CP-019 checks against the body), and adds no authority, but marks the forward's origin outside the body as `ProductDispatch.origin` (field 6, `DispatchOrigin` `oneof from`: `ProviderOrigin {provider_code 0x0101, provider "cp-023", release_digest}` set only from the sending session's admission, `HostOrigin` only on the agent's own dispatches; absent or unset is `protocol_violation`; the SEAM-17 owners' shape), and CP-019 accepts from a provider origin only its allowlist keyed by (`provider_code`, `provider`) (today `metadata.namespace_security_profile.update`; the digest is logged) and refuses the rest before any read or write; every failed forward is a non-success `RESPONSE` and CP-023 commits nothing. Not served on main yet (`0x0101` is answered `ERR_UNSUPPORTED` until the KMS 2e (ii-a2) code). CT-EXT-101 (deny and allow halves) lands with that code. |
| 1.0 | 19 November 2026 | Daily docs 20261119, recorded as built: (1) SEAM-16's failpoints, #2582 (S3.7 part 1, XO-accepted design 15 November 2026) and #3033 (S3.7 task 3), each a `schemas/records/mgmt/failpoints.v1.json` row (process nv-stx-storage, `armed_by: bed-env`, seam SEAM-16): `ext.hook.timeout` and `ext.worker.kill` sit at `WorkerSupervisor::serve`, the supervisor call site, on the supervised `[dev_worker]` route only (the `nvpv/1` development gate is not covered), compiled only with nv-stx-extension's `dev-failpoints`, which storage's `dev-failpoints` forwards; armed `<name>=<prefix>` or `<name>@<hook>=<prefix>`. Timeout runs the call with its deadline spent (`EXT_HOOK_TIMEOUT`, worker replaced); kill stops the worker, sends the INVOKE and kills it while the call waits (`EXT_WORKER_CRASHED`, fresh worker next). `ext.outbox.duplicate` sits at the object.committed feed's `CommittedFeed::drain_page`: each settled event under the armed prefix is delivered once more at the end of its page, before the cursor moves (CT-ERR-30), and never stops the partition (`schemas/records/mgmt/failpoints.v1.json:23`). (2) #2844 (EX-D0-04 inspect schema): nv-stx-agent serves a staged artifact's verified configuration descriptor read-only at `GET /v1/system/plugin-packages/staged/{artifact_digest}`. Under the store lock it re-checks the kept manifest against the digest, the descriptor bytes against their `files[]` entry and `schema_sha256` (for a plugin or provider SHA-256(JCS(`scopes`)), the V9 check); any mismatch is a 500 with nothing served, and the read installs or writes nothing (`services/nv-stx-agent/src/mgmt/package/staged_get.rs:1`). (3) #2747 (q143 = B, ruling of 16 November 2026; owner nv-stx6): the whole-body SHA-256 on PUT is opt-in, but a configured `object.pre-publish` gate forces it on, because its receipt binds that digest; a gated PUT without it is refused at publish, never run as an ungated candidate (`services/nv-stx-storage/src/exec/put.rs:1081`). |
<!-- nv-stx:seam-changelog end -->
