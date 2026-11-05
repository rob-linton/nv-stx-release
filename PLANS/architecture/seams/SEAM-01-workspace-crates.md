# SEAM-01 Rust workspace and crate boundaries

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-01 / workspace-crates / WS |
| Version | 0.57 (draft for M0 freeze) |
| Status | Draft: [ARCH] items are architecture decisions; [PROPOSED] items need M0 review |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-workspace-crates/SKILL.md` |
| nv-stx services and tools involved | Every nv-stx component is a party, because every first-party crate is built in this workspace under these rules: `nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`, `nv-stx-agent` (with its built-in management host, plus `nv-stx-helper`, the privileged oneshot helper and core updater built as a second bin target of `services/nv-stx-agent`, SEAM-19 §3.2), `nv-stx-console` (headless console and PDK console backend), `nv-stx-verifier` (device verifier and service-admission workers; both service names are a [PROPOSED] decision, named by product owner 31 Oct 2026, because the architecture describes the components without naming them), the extension host (`nv-stx-extension`) and its isolated plugin workers (`plugins/*`), trusted providers (`providers/cp-*`, including provider processes such as CP-023), `nv-stxctl`, `nv-stx-plugin` and the PDK MCP adapter `nv-stx-pdk-mcp` (`tools/pdk-mcp/`). Enforcers: `cargo xtask` checks, clippy, cargo-deny and the off-card builder. Consumers of WS outputs: SEAM-19 packaging (build records), the PDK `D/builds` flow, and every seam's conformance tests (evidence contract) |
| Owning crates | Workspace root files (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config.toml`, `deny.toml`, `clippy.toml`, `rustfmt.toml`); `tools/xtask/` (package `xtask`); `tools/nv-stx-build/` (package `nv-stx-build`, 0.15: the one build pipeline of `xtask dist` and `nv-stx-plugin pack`, and the build-record types); `crates/nv-stx-testkit/` (evidence, health-gate and golden-fixture conventions only; it owns no runtime seam); `tests/scenarios/` (package `nv-stx-scenarios`, layout and driver conventions only); `fuzz/` and `plugins/` nested-workspace roots (layout only) |
| Consuming crates/services | All workspace members (each declares `[package.metadata.nv-stx]` and inherits workspace lints, profiles and dependency policy); `services/*`; `tools/*`; nested workspaces `plugins/` and `fuzz/` |
| Machine-readable schemas | `schemas/workspace/seam-catalogue.toml`, `schemas/workspace/layers.toml`, `schemas/workspace/crate-metadata.v1.schema.json`, `schemas/workspace/unsafe-allowlist.toml`, `schemas/workspace/dependency-policy.toml`, `schemas/workspace/vendored.toml`, `schemas/workspace/build-record.v1.schema.json`, `schemas/evidence/run-record.v1.schema.json`, `schemas/evidence/verification-manifest.v1.schema.json`, `schemas/evidence/scenario.v1.schema.json`, `schemas/evidence/benchmark.v1.schema.json`, `schemas/evidence/bundle.v1.schema.json`, `schemas/evidence/fixtures/` (all to be created) |
| Architecture sources | MVP §1 (L10-L22, L48-L50), §3 (L159-L177, L183-L201, L206, L218, L230, L240, L254), §4 (L286-L349), §5 (L353), §6 (L395), §10 (L676, L691, L720-L734), §15 (L1035), §16 (L1085), §18 (L1268-L1291, L1325, L1333, L1342, L1354-L1366), §20 (L1412-L1552), §21 (L1556-L1584), §22 (L1592, L1620, L1646, L1671-L1673), §23 (L1682-L1692, L1708, L1736-L1748); CPD intro (L5-L31), §1 (L35-L55), §2 (L69-L91), §3 (L129), §4 (L155-L159), §5 (L187-L234), §6 (L242-L275), §7 (L281, L296); MKT §1 (L21-L35), §3 (L123-L129), §5 (L169-L188), §9 (L304, L337, L388-L432, L491-L493), §11 (L511-L592), §12 (L620-L624), §13 (L661), §17 (L741, L771, L776); PDE §1 (L13), §2 (L23-L45), §4 (L72-L97), §5 (L103-L111), §6 (L133), §7 (L139-L153); DIST §1 (L5, L9-L23), §2 (L27-L39), §2.1 (L53, L61); PCFG §1 (L13), §2 (L21), §7 (L193-L203); ADMIN §1 (L17), §1.1 (L21), §1.3 (L72), §3 (L95), §5.2 (L196), §8 (L245), §10 (L374); COV §2 (L63, L66), §3 (L77, L85), §5 (L137); CHECK (L35, L74-L78, L87-L88, L248-L259); CONF preamble (L7), §1 (L15, L42, L60, L74, L80), §5.2 (L187), §7 (L314-L320), §14-§15 (L533, L641); NVI §1 (L9-L13), §2 (L107), §3 (L138), §6 (L164); FPC (L9, L17, L82, L158); FUTURE-AI-DATA-CENTER-PLAN §3 (L46) |

## 1 Purpose and boundary

SEAM-01 is the contract every first-party Rust crate obeys so that more than twenty seams, nine CP workstreams
and the physical-card developer loop can be built in parallel without the dependency graph turning into a
monolith. It fixes **where code lives, what it may depend on, how it is built and how its tests produce
evidence**.

What crosses this seam:

| Crossing item | Producer | Consumer |
|---|---|---|
| Crate manifests, `[package.metadata.nv-stx]` seam tags, `SEAM_VERSION` constants | Every crate owner | `cargo xtask` checks, seam skills, the router skill `nv-stx-seams` |
| Dependency edges (the layering DAG) | Every crate owner | `cargo xtask check-layers`, cargo-deny |
| Trait and type homes (which crate owns which contract) | Seam documents | Every implementer |
| Toolchain, target triple, CPU baseline, profiles, lints | This seam | Every crate, the off-card builder, `nv-stx-plugin` templates |
| Build record per artifact (digests, toolchain, lockfile, target, features, glibc floor, build-id) | `cargo xtask dist` on the builder | SEAM-19 packaging and signing, PDK `D/builds` and `D/artifacts`, `nv-stx-agent` build-info reporting |
| `schemas/` layout, naming and golden-fixture convention | This seam | Every seam that publishes a machine-readable contract |
| Test levels, evidence records, outcome taxonomy, verification manifests | This seam (`nv-stx-testkit`) | Every seam's CT-* tests, the PDK `D/runs` and `D/bundles` |

Non-goals (owned elsewhere): runtime packaging, artifact/signature format, systemd units and on-card
layout (SEAM-19 DEP); the C ABI content of `native/nvidia-shim` (SEAM-10 FFI); the choice between linked
Rust and C ABI provider loading (SEAM-16 EXT, constrained by §3.6 here); every wire, record and on-disk
format (their owning seams); error codes (SEAM-20 ERR); the process model (SEAM-19 DEP).

The repository is greenfield: no Rust/native source, Cargo manifest or service tests exist, and every
name below describes work to create [ARCH] (CHECK L35; MVP §18 L1270).

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-agent` (built-in management host + node agent) and `nv-stx-helper` | Core-only artifacts built from `services/nv-stx-agent` (bin targets `nv-stx-agent` and `nv-stx-helper`, §3.6) | Build from the zero-plugin subset of crates (§3.6); embed its build record; stay pure safe Rust in first-party code [PROPOSED]. Link the built-in TLS, local-authentication (`LocalAccountAuthenticator`, session broker) and signature-verification substrate as compiled dependencies so it works with no optional runtime download [ARCH] (MVP §3 L187; MVP §20 L1418, L1424) | Link or load any `providers/*` crate, a TiKV client, any NVIDIA/DOCA library, an SDK/developer asset, or an external-identity, Windows ACL or second tenant-database implementation [ARCH] (MVP §20 L1416-L1418, L1424; MVP §3 L183; MVP §23 L1736; CPD L31; PDE §2 L29; COV §3 L77). Link the object engine or the extension host runtime [PROPOSED] |
| `nv-stx-lb` | Data-service binary with its own entry point | Share libraries and versioned schemas with storage; link only its declared providers [ARCH] (MVP §3 L218; MVP §4 L288). Link `nv-stx-extension` with feature `gate` only, for the metadata gates (SEAM-16 OD-EXT-04) [PROPOSED] | Share a process requirement with storage; link KMS server code [ARCH] (MVP §3 L218; MVP §4 L290) |
| `nv-stx-storage` | Data-service binary with its own entry point | Build the object engine and extension host from the shared kernel [ARCH] (MVP §1 L12) | Link KMS server code or `cryptoki` [ARCH] (MVP §4 L290) |
| `nv-stx-kms` | KMS service binary for dedicated cards | Link `nv-stx-kms-core` and CP-022 only inside its own binary [ARCH] (MVP §1 L10; MVP §20 L1477) | Be linked into, or link, lb/storage data-path crates [PROPOSED] |
| `nv-stx-console` | Headless console and PDK console backend | Build for the card architecture and workstation tiers (§3.15) [PROPOSED]; enable `nv-stx-types/mint-ids` only for the kinds it issues: 0x0016 `RequestId`, 0x0017 `OperationId`, 0x001D `DevSessionId` (PDK role), the CON kinds 0x00C0-0x00CF and 0x00E8 `EnrollmentGrantId` (§3.5; SEAM-02 §3.2, OD-DM-17) [PROPOSED] | Depend on the kernel, engines or providers [PROPOSED] |
| `nv-stx-verifier` | Device verifier and admission workers | Build only from the identity/attestation crate (including the `nvid/1` verifier RPC codec), management-API, network, telemetry, config, runtime and base crates and the verifier journal consensus library listed in §3.6 [PROPOSED]; (0.50) link the attestation providers `nv-stx-attest-bf3` (`bluefield`) and `nv-stx-attest-tpm` (`generic-host`) only as their optional, profile-selected edges, the one package that links them (§3.6, INV-WS-60 R1); enable `nv-stx-types/mint-ids` only for `AdmissionId` (0x0019) and the SEAM-13 ID kinds 0x00E0-0x00E7 (0x00E8 `EnrollmentGrantId` is the console's) (§3.5; SEAM-02 §3.2) [PROPOSED] | Link key custody code (`nv-stx-kms-core`, CP-022) [ARCH] (MVP §3 L169: separate credentials/state from key custody) |
| Extension host (`nv-stx-extension`) | Host-side runtime inside the data services | Depend on the kernel and `nv-stx-extension-api`; confine its sandbox-spawn `unsafe` to one allowlisted module [PROPOSED] | Become a fourth service or a resident daemon per package [ARCH] (MVP §3 L177) |
| Plugin workers (`plugins/*`) | Bucket/tenant packages, e.g. CP-001..004, CP-007, CP-008 | Depend only on the public SDK [ARCH] (MKT §1 L25; PDE §7 L153). Default to `#![forbid(unsafe_code)]`; any unsafe exception is explicit, bounded and system-qualified, and tenant installation or bucket binding cannot grant it [ARCH] (MVP §4 L300; MKT §5 L178-L180; CPD L19; CPD §6 L242). First-party plugins in `plugins/` take no exception [PROPOSED] | Use a private SDK, undocumented host functions or C/C++ code [ARCH] (PDE §7 L153; MKT §9 L390; MVP §20 L1521); use internal crates [PROPOSED] |
| Trusted providers (`providers/cp-*`) | Product-provider crates, one per CP | Implement contract traits from contract crates (the one exception: CP-022 implements SEAM-22's `CustodyProvider`/`ProviderOperation` from `nv-stx-kms-core::custody` through the `layers.toml` `[kms-providers]` edge, §3.3); declare `link-mode` [PROPOSED]. First-party NVIDIA adapter providers use the same public SDK and tools as independent developers [ARCH] (NVI §6 L164) | Depend on services or other providers [PROPOSED]; load tenant code [ARCH] (MKT §5 L184) |
| `nv-stxctl` | CLI on the card (core-only package) and on workstations | Use the generated management client only [ARCH] (ADMIN §3 L95) | Link kernel, engine or provider crates [PROPOSED]; enable `nv-stx-identity/verifier` in the card build (§3.6) [PROPOSED] |
| `nv-stx-plugin` | PDK CLI `new/test/dev/pack` | Build plugins off card with the pinned toolchain and lockfile; scaffold `#![forbid(unsafe_code)]` crates [ARCH] (PDE §5 L103-L105; PCFG §7 L193-L195) | Run Cargo, rustc or any build on a card [ARCH] (PCFG §7 L195) |
| `nv-stx-pdk-mcp` (`tools/pdk-mcp/`) | Thin MCP adapter over the PDK API | Call the same versioned PDK APIs as the CLI [ARCH] (PDE §4 L72; MVP §20 L1534); depend only on generated `/dev/v1` client types [PROPOSED] | Contain product logic, an alternate installer or a second control plane [ARCH] (PDE §4 L72-L74, L97) |
| `xtask` (`tools/xtask/`) | Workspace checks, codegen, per-artifact `dist` | Enforce §3 rules and emit build records [PROPOSED] | Ship in any package [PROPOSED] |
| Off-card builder (warm-build box, Ubuntu 22.04/glibc 2.35) | Produces card artifacts | Build from the locked graph without production credentials and with constrained dependency fetching [ARCH] (PDE §5 L105; DIST §2 L27); fetch once from a vendored mirror, then build with the network off [PROPOSED] | Receive signing keys, SSH agents, PDK/channel credentials or the user's home [ARCH] (PDE §5 L105) |
| Claude Code seam skills | Guard edits | Load this seam's skill for any file in §13 [PROPOSED] | Treat skills as a runtime or control plane [ARCH] (PDE §4 L97) |
| Third party: Rust toolchain and crates.io | Compiler and dependency source | Pinned exact toolchain; crates.io only; no minimum publication age, cargo-deny advisories, bans, licences and sources on every graph [PROPOSED] (operator decision, 1 November 2026 (D30)) | Git or unknown registries in release graphs [PROPOSED] |
| Third party: AWS-LC (`aws-lc-rs`) and `rustls` | Crypto provider and TLS | Default provider and TLS layer of the Rust KMS [ARCH] (MVP §10 L720-L722; MVP §22 L1646; CONF §7 L320), used as the single provider workspace-wide [PROPOSED] (INV-WS-11, OD-WS-15); linked as ordinary core dependencies [ARCH] (MVP §20 L1418); `aws-lc-rs` reaches native AWS-LC through FFI, so that native code is declared in the dependency policy and unsafe/FFI inventory [ARCH] Rust-owned integration with a native build dependency (MVP §10 L722; CONF §7 L320), [PROPOSED] inventory | Be treated as plugins [ARCH] (CPD §1 L35) |
| Third party: TiKV Rust client (TiKV/PD servers are separate pinned releases, not built here) | Metadata client | Exact pin at M0 and qualification through M0-M3 [ARCH] (MVP §6 L395; CPD §4 L159; CHECK L87, L250: the upstream 0.4 README warns against assuming production readiness); crate name and version confirmed at the M0 pin (SEAM-03 OD-MD-02); confined to CP-019 [PROPOSED] | Appear in the kernel [ARCH] (MVP §20 L1440) |
| Third party: NVIDIA DOCA/NIXL/cuObject SDKs | Native libraries and headers | Reached only through the small isolated C/C++ adapter compiled against pinned vendor headers [ARCH] (MVP §1 L10; MVP §4 L292); that adapter is `native/nvidia-shim`, built by its own CMake build and loaded at run time through `nv-stx-nvidia-sys` → `nv-stx-nvidia` [PROPOSED] (brief §4 layout; SEAM-10 OD-FFI-01, OD-FFI-18; OD-WS-18). Vendor API details are qualified in M0 against the dev-card versions (DOCA 3.5.0098 since 1 November 2026, operator decision D26) | Appear in the core-only package [ARCH] (MVP §3 L183) |
| Third party: HSM PKCS#11 (`cryptoki`) | KMS HSM adapter | `>= 0.12.1` on the 0.12 line, with fresh advisory review at release, vendor code behind bounded namespace-private execution [ARCH] (MVP §10 L734; CHECK L248); confined to CP-022 [PROPOSED] | Be linked outside the KMS [PROPOSED] |
| Third party: HAProxy | Frontend tier | Nothing: no crate links or builds HAProxy [PROPOSED]; its integration is SEAM-12 | - |

## 3 Contract

### 3.1 Repository layout

This elaborates brief section 4. Every path in the brief is kept unchanged. Additions are marked (proposed
here) with a rationale; nothing is renamed.

```
Cargo.toml  Cargo.lock  rust-toolchain.toml  .cargo/config.toml  deny.toml  clippy.toml  rustfmt.toml
crates/
  nv-stx-errors/            SEAM-20  taxonomy, mappings (L0)
  nv-stx-types/             SEAM-02  identities, RequestContext, profiles, generations, representation tags (L0)
  nv-stx-mint-seal/         SEAM-02  the MintToken seal of the kernel-only constructors; named only by types and
                                     the kernel (L0) (0.46; SEAM-02 §3.13)
  nv-stx-format/            SEAM-04  on-disk record/segment/manifest codecs, pure, no I/O (L1)
  nv-stx-rpc/               SEAM-08  lb<->storage and storage<->storage message schemas/codecs (L1)
  nv-stx-kms-proto/         SEAM-15  client<->KMS wire messages (L1)
  nv-stx-console-proto/     SEAM-23  card<->console channel, registration, distribution messages (L1)
  nv-stx-mgmt-api/          SEAM-17  management and /dev/v1 API types, OpenAPI generation, generated client (L1)
  nv-stx-telemetry/         SEAM-18  log/audit/metric/trace types, TelemetrySource/Publisher/ExportSink (L1)
  nv-stx-config/            SEAM-19  config schema, paths, resource presets (L1)
  nv-stx-billing/           SEAM-25  meter definitions, metering-evidence records, ledger/rating identities (L1) (proposed here)
  nv-stx-dcbor/             SEAM-02  deterministic CBOR nvstx-dcbor-v1 and its COSE_Sign1 subset; the only first-party
                                     user of ciborium/coset (L1) (0.17; SEAM-02 §3.16b)
  nv-stx-secret-mem/        SEAM-15  locked, zeroised secret arena shared by kms-client and kms-core; exists only if
                                     SEAM-15 OD-KEY-07 (b) is confirmed (L1) (proposed by SEAM-15 OD-KEY-07)
  nv-stx-metadata/          SEAM-03  MetadataAuthority, MetadataBackend, ScopedCatalog, key codec, record schemas (L2)
  nv-stx-encoded-store/     SEAM-04  EncodedStore, ProtectionProvider (L2)
  nv-stx-locks/             SEAM-06  writer locks, retention, fencing, FreshnessProvider (L2)
  nv-stx-s3/                SEAM-07  normalized S3 operation model, ProtocolAdapter, error codes, headers (L2)
  nv-stx-transport/         SEAM-09  local IPC, TCP/TLS, typed buffers, RegisteredBufferLease, TransferBroker (L2)
  nv-stx-topology/          SEAM-11  inventory, rack tags, membership, PlacementPolicy, MaintenancePlanner (L2)
  nv-stx-net/               SEAM-12  listener binding, port registry, endpoint resolution (L2)
  nv-stx-identity/          SEAM-13  service identity, mTLS, AttestationProvider, AdmissionPolicy, EndpointIdentity (L2)
  nv-stx-auth/              SEAM-14  broker, principals, LocalAccountAuthenticator, AuthenticationProvider,
                                     AuthorizationEvaluator, scoped capabilities (L2)
  nv-stx-kms-client/        SEAM-15  KeyProvider trait and nv-stx-kms client (L2)
  nv-stx-admission/         SEAM-21  quotas, admission, backpressure (L2)
  nv-stx-extension-api/     SEAM-16  provider descriptors, hook catalogue, TransformProvider/CodecProvider/CryptoProvider,
                                     ObjectReader/OutputWriter/MutationProposal, HookDispatcher, PublicationSink,
                                     ProcessingAuthority (trait), FP-01..FP-04 (L2) (proposed here)
  nv-stx-package/           SEAM-19 + SEAM-16  artifact container, digests, signature envelope, manifest types,
                                     PackageVerifier (L2) (proposed here)
  nv-stx-journal/           (none)   the NVJ1 framing codec, recovery scan and the core updater's step-journal reader
                                     and writer (bytes SEAM-19 §3.20 defines); linked only by nv-stx-agent and
                                     nv-stx-helper (L2) (0.48; nv-stx ruling, 3 November 2026)
  nv-stx-backup/            SEAM-24  RecoveryProvider, CheckpointProposal, backup manifest schema (L2) (proposed here)
  nv-stx-platform/          SEAM-26  SoftwareIntegrationDescriptor, ownership registry, NVIDIA adapter traits (L2) (proposed here)
  nv-stx-provider-sdk/      SEAM-16  published facade for privileged providers + deterministic doubles (L2) (proposed here)
  nv-stx-provider-abi/      SEAM-16  generated C ABI export shim for `cdylib` providers (L2; proposed by SEAM-16
                                     OD-EXT-03); provisional since 0.47 for the CT-EXT-46 prototype, removed if OD-WS-04 /
                                     OD-EXT-03 selects static
  nv-stx-nvidia-sys/        SEAM-10  checked-in raw bindings and runtime loader for native/nvidia-shim (L2n)
  nv-stx-nvidia/            SEAM-10  safe wrappers, capability discovery (L2n)
  nv-stx-fabric-sys/        SEAM-10  checked-in raw bindings and runtime loader for native/fabric-shim (L2n) (0.16)
  nv-stx-fabric/            SEAM-10  safe wrapper of the fabric shim: load, probe (L2n) (0.16)
  nv-stx-kernel/            (none)   authority, scoped capabilities, publication guards, protection guards, fencing,
                                     buffer/resource lifetimes (L3)
  nv-stx-object-io/         SEAM-05  write/read/publication protocol engine (L4)
  nv-stx-extension/         SEAM-16  ExtensionHost, BindingResolver, ProcessingBroker, JobCoordinator, sandbox (L4)
  nv-stx-runtime/           SEAM-19  shared service main: runtime builder, panic policy, signals, readiness (L4) (proposed here)
  nv-stx-kms-core/          SEAM-22  key hierarchy, state store, policy, recovery, ProviderOperation (L4)
  nv-stx-plugin-sdk/        SEAM-16  author-facing safe SDK, #![forbid(unsafe_code)] (L5p)
  nv-stx-plugin-sdk-rt/     SEAM-16  generated RPC/ABI shims, the separately reviewed boundary (L5p) (proposed here)
  nv-stx-plugin-sdk-macros/ SEAM-16  #[hook(...)] and registration proc macros (L5p) (proposed here)
  nv-stx-testkit/           SEAM-01  evidence records, health gates, pairing helpers, golden loaders (T)
  nv-stx-alloc-count/       SEAM-01  test-only counting allocator, the measurement of per-record allocations (T; 0.18)
services/  nv-stx-agent/ (bins nv-stx-agent, nv-stx-helper)  nv-stx-lb/  nv-stx-storage/  nv-stx-kms/
           nv-stx-console/  nv-stx-verifier/                                                             (L7)
providers/ cp-005-backup/  cp-006-telemetry-export/  cp-009-dedup/  cp-010-compression/  cp-011-crypto-at-rest/
           cp-012-ec/  cp-013-placement/  cp-014-xfs-store/  cp-015-nvidia-transport/  cp-016-repair/  cp-017-gc/
           cp-018-authz/  cp-019-tikv-metadata/  cp-020-rack-telemetry/  cp-021-s3/  cp-022-kms-adapters/
           cp-023-admin/  authn-reference/                                                               (L5)
plugins/   Cargo.toml (nested workspace, OD-WS-05)  cp-001-notifications/  cp-002-inventory/  cp-003-bulk-jobs/
           cp-004-lifecycle/  cp-007-validator/  cp-008-derived-output/                                  (L6)
native/nvidia-shim/         C/C++ noexcept wrappers + C header (SEAM-10)
native/include/             header-only shared FFI declarations, *.h only (SEAM-10; INV-WS-02, 0.40)
packaging/  systemd units, sysusers.d/tmpfiles.d, core-only .deb recipe (SEAM-19) (proposed here)
tools/     nv-stxctl/  nv-stx-plugin/ (templates/ inside)  pdk-mcp/ (package nv-stx-pdk-mcp)            (L8)
           nv-stx-build/ (lib: the build pipeline and build record of dist and pack, 0.15)               (L8)
           xtask/ (package xtask, never shipped) (proposed here)                                          (T)
schemas/   rpc/ records/ formats/ openapi/ config/ telemetry/ errors/  workspace/ evidence/ (last two proposed here)
tests/     scenarios/ (package nv-stx-scenarios)  benchmarks/ (hardware benchmark definitions)
fuzz/      Cargo.toml (nested workspace, pinned nightly for cargo-fuzz) (proposed here)
evidence/  verification/  runs/  benchmarks/  advisories/ (committed evidence, §3.20) (proposed here)
vendor/    rust/<upstream>-<short-rev>/ vendored third-party Rust source, never a member (§3.14, INV-WS-51);
           nvidia/ captured NVIDIA docs and packages (WP-M0-09, Git LFS)
```

Rationale for the additions [PROPOSED]:

| Addition | Why it is needed |
|---|---|
| `nv-stx-extension-api` | Provider crates must implement EXT-owned traits without linking the host runtime, and the kernel needs provider-admission types; putting both in `nv-stx-extension` would create a kernel ⇄ extension cycle |
| `nv-stx-package` | The zero-plugin host must verify, stage and install packages (MVP §20 L1416) without linking the extension host, broker or object engine; the console and `nv-stx-plugin pack` need the same code |
| `nv-stx-plugin-sdk-rt` | The architecture requires generated low-level RPC/ABI shims in a separately reviewed SDK crate boundary qualified once per profile (MKT §5 L178; CPD L19; DIST §1 L11) |
| `nv-stx-plugin-sdk-macros` | Rust requires proc macros in their own crate; `#[hook("put.admit")]` is the documented authoring shape (MKT §11 L555-L570) |
| `nv-stx-provider-sdk` | The architecture requires a companion provider SDK with typed interfaces, default implementations and deterministic doubles (MKT §9 L418) |
| `nv-stx-secret-mem` (conditional) | SEAM-15 OD-KEY-07 (b): the `nv-stx-kms-client` locked key arena needs `mlock`/`madvise`, and one reviewed implementation should serve both `nv-stx-kms-client` and `nv-stx-kms-core`, so the client stays `forbid` and `nv-stx-kms-core::secret_memory` moves into this crate. Created only if OD-KEY-07 (b) is confirmed |
| `nv-stx-provider-abi` (provisional, 0.47) | Independently loaded providers need an explicitly versioned C ABI with no unwind across it (MVP §4 L292, L304; MKT §5 L184); SEAM-16 OD-EXT-03 proposes a generated export shim so provider authors write no `unsafe`. Since 0.47 it exists provisionally for the CT-EXT-46 cdylib-vs-static prototype (WP-M0-15 F46; D20), with `nv-stx-extension::providers::cabi` compiled only under that crate's non-default `cabi-prototype` feature, which no artifact enables (`check-layers`, SEAM-16 CT-EXT-95). Both are removed if OD-WS-04 / OD-EXT-03 selects static |
| `nv-stx-runtime` | Six service binaries need one panic policy, runtime builder, signal and readiness handling (§3.12); divergence would break the fail-stop rules |
| `nv-stx-journal` | [PROPOSED] (0.48; nv-stx ruling, 3 November 2026): NVJ1 files have two writers in two artifacts, the agent (the host journal) and the root core updater `nv-stx-helper core-update` (the step journal, SEAM-19 §3.18.3). Each `[[bin]]` is its own crate root, so the helper cannot use the agent bin's modules, and a `#[path]` module compiled into both would evade `check-layers`. Putting the codec in `nv-stx-runtime` was rejected: every service and five providers link it, so the host-journal code and a `rustix` `fs` edge would enter graphs that never touch the host journal. One small crate keeps one codec for both writers and is linked by those two artifacts only (INV-WS-61) |
| `nv-stx-backup`, `nv-stx-billing`, `nv-stx-platform` | Homes for the contracts of SEAM-24, SEAM-25 and SEAM-26, which were added to the catalogue after brief section 4 (OD-WS-08) |
| `providers/authn-reference/` | M1 requires one real developer reference `AuthenticationProvider` integration (CPD §2 L91), and the provider family needs no new mandatory CP identifier (CPD §2 L83) |
| `tools/xtask/`, `fuzz/`, `evidence/`, `schemas/workspace/`, `schemas/evidence/` | Enforcement, fuzzing (MVP §4 L294) and committed evidence (MVP §18 L1270, L1366) |
| `packaging/` | Unit files and the .deb recipe are not Rust crates; SEAM-19 OD-DEP-19 recommends a top-level directory (this row confirms it for WS); SEAM-19 owns its content |

### 3.2 Crate catalogue

`unsafe` column: `forbid` = `#![forbid(unsafe_code)]` at the crate root; `restricted(m)` = unsafe allowed
only in the named modules; `native` = native boundary crate (§3.10). Runs-on: `card` = only shipped to
`aarch64-unknown-linux-gnu` cards; `portable` = must also build and pass unit tests on workstation tiers;
`ws` = workstation or builder only. Workstreams are the CPD §5 parallel streams [ARCH] (CPD §5 L234). Since 0.14 (D35), `card` means "a node" in either deployment profile, `bluefield` or `generic-host`; the 23 manifests keep `targets = ["card"]` (§3.22).
Every row (layer, unsafe class, platform, workstream) is [PROPOSED]; the rules those columns implement
carry their own [ARCH] citations in §3.3, §3.10 and §3.15.

| Package | Kind | Layer | Seams owned | unsafe | Runs on | Workstream |
|---|---|---|---|---|---|---|
| nv-stx-errors | lib | L0 | SEAM-20 | forbid | portable | framework |
| nv-stx-types | lib | L0 | SEAM-02 | forbid | portable | framework |
| nv-stx-mint-seal | lib | L0 (`no_std`, no dependencies; one zero-sized type and one `const fn`; confined to `nv-stx-types` and `nv-stx-kernel`, INV-WS-57, 0.46) | SEAM-02 (§3.13 mint seal; owns no `SEAM_VERSION`) | forbid | portable | framework |
| nv-stx-format | lib | L1 | SEAM-04 | forbid | portable | storage-transport |
| nv-stx-rpc | lib | L1 | SEAM-08 | forbid | portable | framework |
| nv-stx-kms-proto | lib | L1 | SEAM-15 | forbid | portable | protocol-key |
| nv-stx-console-proto | lib | L1 | SEAM-23 | forbid | portable | framework |
| nv-stx-mgmt-api | lib | L1 (feature `client` is an I/O exception) | SEAM-17 | forbid | portable | framework |
| nv-stx-telemetry | lib | L1 | SEAM-18 | forbid | portable | observability |
| nv-stx-config | lib | L1 (sync file loading is an I/O exception) | SEAM-19 | forbid | portable | framework |
| nv-stx-billing | lib | L1 | SEAM-25 | forbid | portable | admin-billing |
| nv-stx-dcbor | lib | L1 (pure: no I/O, clock or crypto; depends only on `ciborium-io`, `ciborium-ll` and `coset`, reaching `ciborium`'s value model through `coset::cbor`) | SEAM-02 (§3.16b only) | forbid | portable | framework |
| nv-stx-secret-mem (conditional, SEAM-15 OD-KEY-07 (b)) | lib | L1 (exception: memory-locking syscalls `mlock`/`madvise`; no file or socket I/O, no async runtime) | SEAM-15 | restricted(`arena`) | portable (Linux-only calls cfg-gated) | protocol-key |
| nv-stx-metadata | lib | L2 | SEAM-03 | forbid | portable | identity-metadata |
| nv-stx-encoded-store | lib | L2 | SEAM-04 | forbid | portable | storage-transport |
| nv-stx-locks | lib | L2 | SEAM-06 | forbid | portable | framework |
| nv-stx-s3 | lib | L2 | SEAM-07 | forbid | portable | protocol-key |
| nv-stx-transport | lib | L2 | SEAM-09 | restricted(`buffer::raw`) | portable (Linux-only modules cfg-gated) | storage-transport |
| nv-stx-topology | lib | L2 | SEAM-11 | forbid | portable | storage-transport |
| nv-stx-net | lib | L2 | SEAM-12 | forbid | portable | framework |
| nv-stx-identity | lib | L2 | SEAM-13 | forbid | portable | identity-metadata |
| nv-stx-auth | lib | L2 | SEAM-14 | forbid | portable | identity-metadata |
| nv-stx-kms-client | lib | L2 | SEAM-15 | forbid (stays `forbid`: the locked arena it needs lives in `nv-stx-secret-mem` under SEAM-15 OD-KEY-07 (b)) | portable | protocol-key |
| nv-stx-admission | lib | L2 | SEAM-21 | forbid | portable | framework |
| nv-stx-extension-api | lib | L2 | SEAM-16 | forbid | portable | framework |
| nv-stx-package | lib | L2 | SEAM-19, SEAM-16 | forbid | portable | framework |
| nv-stx-journal (0.48; [PROPOSED], nv-stx ruling, 3 November 2026) | lib (no async, no sockets; its only `rustix` use is `fs`, §3.14; implements SEAM-19 §3.20's bytes and consumes SEAM-19, so it has no `SEAM_VERSION`) | L2 (depends on L1 `nv-stx-config` for `updater_journal` and on L0 `nv-stx-types`) | none (consumes SEAM-19) | forbid | card | framework |
| nv-stx-backup | lib | L2 | SEAM-24 | forbid | portable | backup |
| nv-stx-platform | lib | L2 | SEAM-26 | forbid | portable | framework |
| nv-stx-provider-sdk | lib (facade) | L2 | SEAM-16 | forbid | portable | framework |
| nv-stx-provider-abi (provisional since 0.47, OD-WS-04) | lib (generated export shim) | L2 | SEAM-16 | native (generated shims only) | portable | framework |
| nv-stx-nvidia-sys | lib (checked-in bindgen output and loader; no `links`, no vendor headers needed to build, SEAM-10 OD-FFI-18) | L2n | SEAM-10 | native | portable build; loads the shim only on a card, reports unavailable elsewhere | storage-transport |
| nv-stx-nvidia | lib | L2n | SEAM-10 | restricted(`ffi`) | portable build; capabilities unavailable off card | storage-transport |
| nv-stx-fabric-sys | lib (checked-in bindings and loader for `native/fabric-shim`; no `build.rs`, no `links`; SEAM-10 §3.24) | L2n | SEAM-10 | native | portable build; loads the fabric shim only when its provider activates | storage-transport |
| nv-stx-fabric | lib | L2n | SEAM-10 | restricted(`ffi`) | portable build; reports no device without EFA | storage-transport |
| nv-stx-kernel | lib | L3 | none (see §3.5) | forbid | portable | framework |
| nv-stx-object-io | lib | L4 | SEAM-05 | forbid | portable | framework |
| nv-stx-extension | lib | L4 | SEAM-16 | restricted(`sandbox::spawn`; `providers::cabi` only under `cabi-prototype`, provisional since 0.47) | card (Linux-only modules cfg-gated) | framework |
| nv-stx-runtime | lib | L4 | SEAM-19 | forbid | portable | framework |
| nv-stx-kms-core | lib | L4 | SEAM-22 | restricted(`secret_memory`); `forbid` once SEAM-15 OD-KEY-07 (b) moves the module into `nv-stx-secret-mem` | card | protocol-key |
| nv-stx-plugin-sdk | lib | L5p | SEAM-16 | forbid | portable | framework |
| nv-stx-plugin-sdk-rt | lib | L5p | SEAM-16 | native (generated shims only) | portable | framework |
| nv-stx-plugin-sdk-macros | proc-macro | L5p | SEAM-16 | forbid | ws | framework |
| nv-stx-testkit | lib (dev-dependency only) | T | SEAM-01 (evidence module) | forbid | portable | framework |
| nv-stx-alloc-count | lib (dev-dependency only; 0.18) | T | SEAM-01 (consumed; owns none) | restricted(`counting`) | portable | framework |
| nv-stx-agent (bin targets `nv-stx-agent` and `nv-stx-helper`), nv-stx-lb, nv-stx-storage, nv-stx-kms, nv-stx-verifier | bin | L7 | none | forbid | card | framework (lb/storage/agent/verifier), protocol-key (kms) |
| nv-stx-console | bin | L7 | none | forbid | card + ws (PDK backend) | framework |
| nv-stx-cp-NNN-* (providers) | lib, plus bin when `link-mode = "process"` | L5 | none (they implement) | forbid (exceptions via allowlist only; the one M0 exception is `nv-stx-cp-015-nvidia-transport` = restricted(`native_mem`), §3.10) | card | per CP (CPD §5 L234) |
| nv-stx-authn-reference | lib/bin | L5 | none | forbid | card | identity-metadata |
| nv-stx-fabric-transport (`providers/fabric-transport`; no CP number) | lib, `link-mode = "static"`, behind the services' `provider-fabric` feature (in no default and no `generic` set) | L5 | none | forbid | portable | storage-transport |
| nv-stx-attest-tpm (`providers/attest-tpm`; no CP number, SEAM-16 OD-EXT-37 (a)) (0.50) | lib, `link-mode = "static"`; its verifier half is the library feature `verify`, linked only by nv-stx-verifier through the optional feature `provider-attest-tpm` (in its `generic` set); SEAM-13 evidence format 4 (SEAM-16 §3.19.6). The collector binary is a later change | L5 | none | forbid | portable | identity-metadata |
| nv-stx-attest-bf3 (`providers/attest-bf3`; no CP number, SEAM-16 OD-EXT-37 (a)) (0.50) | lib, `link-mode = "static"`; its verifier half is the library feature `verify`, linked only by nv-stx-verifier through the optional feature `provider-attest-bf3` (in its default set, the `bluefield` build); SEAM-13 evidence format 1 | L5 | none | forbid | portable | identity-metadata |
| nv-stx-cp-NNN-* (plugins, nested workspace) | bin (worker) | L6 | none | forbid (no exception for first-party plugins; the architecture's default-forbid rule is in §3.10) | card | processing (CP-001..004), framework (CP-007, CP-008) |
| nv-stxctl | bin | L8 | none | forbid | card + ws | framework |
| nv-stx-plugin, nv-stx-pdk-mcp | bin | L8 | none | forbid | ws | framework |
| nv-stx-build | lib (metadata `layer = "tool"`, `role = "library"`) | L8 | SEAM-01 (build pipeline, build record; 0.15; the SEAM-19 §3.16 `.deb` writer `deb`, 0.38) | forbid | portable (`nv-stx-testkit` links it, and `xtask dist` runs it on the native aarch64 builder) | framework |
| xtask, nv-stx-scenarios | bin | T | SEAM-01 (layout) | forbid | ws (scenario driver may also run on a driver host) | framework |

Package naming [PROPOSED]: crates under `crates/`, `services/` and `tools/` use the directory name;
crates under `providers/` and `plugins/` use `nv-stx-` + directory name (for example `nv-stx-cp-014-xfs-store`).

Workstream values (the `owner` metadata key, §3.8) are the nine parallel streams of CPD §5 L234 [ARCH], with
these slugs [PROPOSED]: `framework` (framework and developer tooling), `processing` (CP-001..CP-004), `backup`
(CP-005), `observability` (CP-006, CP-020), `codecs` (CP-009..CP-012), `storage-transport` (CP-013..CP-017),
`identity-metadata` (CP-018, CP-019), `protocol-key` (CP-021, CP-022) and `admin-billing` (CP-023). The 23 CP
identifiers are required first-party deliverables, one package/provider crate each [ARCH] (CPD L5); CP-005,
CP-006 and CP-009..CP-023 are privileged product providers under `providers/`, CP-001..CP-004, CP-007 and
CP-008 are bucket plugins under `plugins/` [ARCH] (CPD §1 L53; MKT §3 L129).

### 3.3 Layering DAG

Arrows mean "depends on". A crate may depend only on crates in a lower layer, plus the same-layer edges
listed in `schemas/workspace/layers.toml` [PROPOSED]. Cargo already rejects cycles. The layering implements
the architecture's rule to package shared domain logic, schemas and codec/crypto selection separately from
Linux/device, runtime, evidence and provider adapters [ARCH] (MVP §4 L343).

This compile-time DAG is not the delivery order. Delivery follows CPD §5 L206-L231 [ARCH]: zero-plugin host and
management API first, then the authority kernel and versioned provider contracts, then the real
CP-014/019/021/013/018/023 foundation, then the physical PDK/SDK/CLI/MCP, with the remaining providers joining
as the foundation supplies each executable contract (CPD §5 L234). Crates join the root `members` list in that
order (§3.7) [PROPOSED].

```mermaid
flowchart TB
  T8["L8 tools: nv-stxctl, nv-stx-plugin, nv-stx-pdk-mcp, nv-stx-build"]
  S7["L7 services: agent, lb, storage, kms, console, verifier"]
  P6["L6 plugins (nested workspace)"]
  P5["L5 providers/cp-*, authn-reference"]
  SDK["L5p plugin SDK: plugin-sdk, -rt, -macros"]
  E4["L4 engines/hosts: object-io, extension, runtime, kms-core"]
  K3["L3 nv-stx-kernel"]
  C2["L2 contracts: metadata, encoded-store, locks, s3, transport, topology, net, identity, auth, kms-client, admission, extension-api, package, backup, platform, provider-sdk, provider-abi (provisional, 0.47; was conditional)"]
  N2["L2n native: nvidia-sys, nvidia"]
  C1["L1 codecs/schemas: format, rpc, kms-proto, console-proto, mgmt-api, telemetry, config, billing, secret-mem (conditional)"]
  B0["L0 base: errors, types"]
  T8 --> C2
  T8 --> C1
  S7 --> E4
  S7 --> K3
  S7 --> P5
  P6 --> SDK
  P5 --> C2
  P5 --> N2
  P5 -.->|"CP-022 only: kms-core::custody"| E4
  E4 --> K3
  K3 --> C2
  C2 --> C1
  N2 --> B0
  C1 --> B0
```

| Layer | May depend on (first-party) | External dependencies allowed | I/O and runtime | Tag |
|---|---|---|---|---|
| L0 base | `nv-stx-types` → `nv-stx-errors` and `nv-stx-mint-seal` only (the latter since 0.46); `nv-stx-errors` and `nv-stx-mint-seal` depend on nothing first-party | `serde`, `thiserror`, `bytes`, plus crates listed in `dependency-policy.toml` `[pure]` (no build script, no `unsafe`, no I/O) | No I/O, no async runtime | [PROPOSED] |
| L1 codecs/schemas | L0; same-layer edges, complete list (mirrored in `layers.toml`): `nv-stx-mgmt-api` → `nv-stx-telemetry`; `nv-stx-console-proto` → `nv-stx-mgmt-api`; `nv-stx-console-proto` → `nv-stx-telemetry` (SEAM-23 OD-CON-20); `nv-stx-billing` → `nv-stx-telemetry` (re-export of SEAM-18 `ProducerId`/`ProducerKind`, SEAM-25 §3.2, §3.9; SEAM-18 §3.3); `nv-stx-mgmt-api` → `nv-stx-config` (`DevelopmentModeView.mode` uses SEAM-19 `NodeMode` from `nv_stx_config::devmode`, SEAM-17 §3.18.3, SEAM-13 §3.3; readiness projections under SEAM-11 OD-TOP-25 (a)); `nv-stx-config` → `nv-stx-dcbor` (0.37: the `0x8041 CoreUpgrade` journal payload codec `upgrade_record`, SEAM-19 §3.18.1); `nv-stx-mgmt-api` → `nv-stx-dcbor` (0.63, nv-stx ruling P7: the `0x0040`/`0x0042` host-journal payload codecs of SEAM-17 §3.10.5, which WP-D0-05 S4c-2 adds). These stay acyclic because `nv-stx-telemetry` depends only on L0, `nv-stx-config`'s one same-layer edge goes to `nv-stx-dcbor`, and `nv-stx-dcbor` has none; `nv-stx-config` must never depend on `nv-stx-mgmt-api`. `nv-stx-dcbor` (0.17) has no first-party dependency at all; an L1 consumer of SEAM-02 §3.16b adds its `<consumer>` → `nv-stx-dcbor` edge here when it adopts the profile, and that stays acyclic for the same reason | Pure encoders, checksums, `serde_json`, `tracing` facade; `libc` and `zeroize` for the conditional `nv-stx-secret-mem` only | No I/O, no async runtime; exceptions: `nv-stx-config` sync file loading, `nv-stx-mgmt-api` feature `client`, `nv-stx-secret-mem` memory-locking syscalls (SEAM-15 OD-KEY-07 (b)) | [PROPOSED]; "pure, no I/O" for `nv-stx-format` is brief §4 |
| L2 contracts | L0-L1; same-layer edges, complete list (mirrored in `layers.toml`): `nv-stx-locks` → `nv-stx-metadata`; `nv-stx-kms-client` → `nv-stx-identity`; `nv-stx-s3` → `nv-stx-locks` (`ProtocolAdapter::verify` takes `&dyn TrustedTime`, SEAM-07 §3.6.3, §3.9; SEAM-06 §3.15.4) and `nv-stx-kms-client` → `nv-stx-locks` (lease deadlines from SEAM-06 `MonotonicClock`, SEAM-15 §3.11.1), both acyclic because `nv-stx-locks` depends at L2 only on `nv-stx-metadata`, which has no same-layer edge; `nv-stx-identity` → `nv-stx-net` (SEAM-13 implements SEAM-12's `CertResolver` and uses `ListenerId`, SEAM-12 §3.19); `nv-stx-topology` → `nv-stx-identity` and `nv-stx-topology` → `nv-stx-net` (SEAM-11 OD-TOP-05); `nv-stx-admission` → `nv-stx-topology` (SEAM-21 OD-ADM-12); `nv-stx-extension-api` → {`nv-stx-encoded-store`, `nv-stx-transport`, `nv-stx-auth`, `nv-stx-topology`} (topology for the re-export of `PlacementPolicy`/`MaintenancePlanner`/`RequestScorer`, SEAM-11 OD-TOP-05); `nv-stx-backup` → {`nv-stx-metadata`, `nv-stx-locks`, `nv-stx-extension-api`} (SEAM-24 §3.1); `nv-stx-platform` → `nv-stx-auth` (SEAM-26 OD-NVP-19); the facades `nv-stx-provider-sdk` and (if created) `nv-stx-provider-abi` → any other L2 contract crate (nothing at L2 depends on them). Edges deliberately not listed are below the forbidden-edge table | `tokio` (sync and net), `rustls`, `aws-lc-rs` per §3.14 | Async allowed; trait definitions plus shared implementations (local IPC, TCP/TLS, KMS client) | [PROPOSED] |
| L2n native | `nv-stx-nvidia` → `nv-stx-nvidia-sys`; `nv-stx-fabric` → `nv-stx-fabric-sys` (0.16; the fabric pair has no `build.rs`); all → L0 | `cc` as a build-dependency of `-sys` for the layout probe only; `bindgen` runs in `xtask codegen`, never at build time; `libc` and the loader crate (§3.14) | FFI | [ARCH] small isolated native adapter (MVP §1 L10; MVP §4 L292; CPD L19), [PROPOSED] crate chain and layer |
| L3 kernel | L0-L2 except L2n | `tokio` sync primitives | Async allowed | [PROPOSED]; no product algorithms [ARCH] (MVP §20 L1440) |
| L4 engines/hosts | L0-L3; no same-layer edges (object-io reaches the extension host through `HookDispatcher` in `nv-stx-extension-api`) | `tokio`, Linux sandbox crates (`nv-stx-extension` only) | Async | [PROPOSED] |
| L5 providers | L0-L2, `nv-stx-provider-sdk`; `nv-stx-runtime` only for the `bin` target of a `process`-mode provider; L2n `nv-stx-nvidia` (never `nv-stx-nvidia-sys`) only for the providers allowlisted in `layers.toml` `[native-providers]`: CP-015 (device contexts, transport and the single `unsafe impl RegistrableMemory` in `native_mem`, SEAM-10 §3.1, §3.15) and CP-010, CP-011, CP-012 (engine access lent by CP-015, SEAM-10 OD-FFI-17); a future SEAM-26 NVIDIA adapter provider is added by name in the change that creates it; L2n `nv-stx-fabric` (never `nv-stx-fabric-sys`) only for the providers allowlisted in `layers.toml` `[fabric-providers]`: `nv-stx-fabric-transport` (0.16; SEAM-10 §3.24) (CT-WS-54); L4 `nv-stx-kms-core`, module `custody` only (`CustodyProvider`, `ProviderOperation`, `CustodyCapabilities` and the types `custody` re-exports, SEAM-22 §3.1, §3.17), and only for the one package listed in `layers.toml` `[kms-providers]`, `nv-stx-cp-022-kms-adapters`, which like `nv-stx-kms-core` is linked only into `nv-stx-kms` (INV-WS-19); the edge is acyclic because the L4 row admits no L5 dependency, and `check-layers` rejects any other `nv_stx_kms_core::` path in that package (CT-WS-37) | Confined dependencies per §3.14 | Async | [PROPOSED]; the `[kms-providers]` module limit keeps CP-022 inside the KMS boundary and away from retained key-release authority [ARCH] (MVP §20 L1477, L1501) |
| L5p plugin SDK | `-rt` and `-macros` only (OD-WS-06) | `serde`, `tokio`, `syn`/`quote` (macros) | Async | [PROPOSED] |
| L6 plugins | L5p only | Author's choice within `deny.toml` | Worker process | [ARCH] same public SDK (MKT §1 L25; PDE §7 L153) |
| L7 services | L0-L4, L5 providers per the linkage plan (§3.6); each artifact's allowed first-party edges are listed in `layers.toml` `[artifacts]` | HTTP server, supervision and signal-handling crates listed in `dependency-policy.toml` `[service]` | Process entry points | [PROPOSED] |
| L8 tools | L0-L1, `nv-stx-package`, `nv-stx-identity` (TLS client); same-layer edge, complete list (mirrored in `layers.toml`): `nv-stx-plugin` → `nv-stx-build` (0.15: `pack` builds through the one pipeline, §3.16). `nv-stx-build` itself has no first-party edge | Argument-parsing and MCP stdio crates listed in `dependency-policy.toml` `[tool]` | Workstation/card CLI | [PROPOSED] |
| T test/build | Anything, as dev-dependency only; `xtask` depends only on `nv-stx-testkit` and `nv-stx-build` (0.15). A T crate may link the L8 library `nv-stx-build`: `nv-stx-testkit` does, to re-export its `record` as `build_record` (0.15) | `cargo_metadata`, `toml`, `jsonschema` | Never shipped | [PROPOSED] |

Forbidden edges (checked by `cargo xtask check-layers` and cargo-deny `wrappers`, §3.14):

| From | Must never depend on | Tag and source |
|---|---|---|
| `nv-stx-kernel` | `providers/*`, `tikv-client`, HTTP/XML parser crates, `nv-stx-nvidia*`, `nv-stx-fabric*` (0.16), `nv-stx-object-io`, `nv-stx-extension` | [ARCH] kernel consumes a metadata provider and evaluator and duplicates no TiKV or ACE logic (MVP §20 L1440, L1466-L1469) |
| `nv-stx-agent`, `nv-stx-helper`, `nv-stxctl` | `providers/*` (including CP-018 and every `AuthenticationProvider`), `nv-stx-nvidia*`, `nv-stx-fabric*` (0.16), `nv-stx-kms-core`, `tikv-client` [ARCH]; `nv-stx-object-io`, `nv-stx-extension` and kernel features `object`/`buffers` [PROPOSED] (trait-only contract crates such as `nv-stx-metadata` are allowed if SEAM-14/SEAM-17 need their types; the binary checks of INV-WS-09 still apply) | [ARCH] zero-plugin host needs no CP provider, TiKV, RDMA or DOCA, never hosts provider code, and embeds no external identity integration, Windows ACL interpretation or second tenant database (MVP §20 L1416-L1418, L1424; MVP §3 L183; CPD L31; COV §3 L77) |
| `nv-stx-lb`, `nv-stx-storage` | `nv-stx-kms-core`, `nv-stx-cp-022-kms-adapters`, `cryptoki` | [ARCH] LB/storage carry no root-provider credentials (MVP §4 L290) |
| `nv-stx-verifier` | `nv-stx-kms-core`, `nv-stx-cp-022-kms-adapters` | [ARCH] separate from key custody (MVP §3 L169) |
| `nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`, `nv-stx-console`, `nv-stx-verifier`, every provider (`@L5`: the CP providers, `nv-stx-authn-reference`, `nv-stx-fabric-transport`) | `nv-stx-journal`, directly or through their first-party closure (0.48, INV-WS-61) | [PROPOSED] (nv-stx ruling, 3 November 2026): the host-journal and updater-journal code and its `rustix` `fs` edge stay in the two artifacts that write NVJ1 files, `nv-stx-agent` and `nv-stx-helper`. The `[artifacts]` allowlists alone do not hold it, because a provider is not an `[artifacts]` row |
| `nv-stx-auth` | `nv-stx-identity`, `nv-stx-net`, `nv-stx-transport`, `nv-stx-locks`; auth takes `AdmissionRef`/`ServiceInstanceRef` from `nv-stx-types` (SEAM-02) | [PROPOSED]: with `nv-stx-identity` → `nv-stx-net`, `nv-stx-platform` → `nv-stx-auth` and `nv-stx-extension-api` → `nv-stx-auth` listed, any of these edges could close a cycle (for example identity → net → platform → auth → identity under SEAM-26 OD-NVP-19 (a)) |
| any `services/*` | any other `services/*` | [ARCH] independent entry points (MVP §4 L288) |
| any `providers/*` | other `providers/*`, `services/*`, `nv-stx-kernel`, `nv-stx-extension`, `nv-stx-object-io`, `nv-stx-kms-core` (except the `layers.toml` `[kms-providers]` entry: `nv-stx-cp-022-kms-adapters`, module `custody` only) | [PROPOSED]: providers implement contracts and never become a second coordinator; CP-022 never reaches KMS policy, state, seal, admin or revocation code, because adapters create no release policy and key-release authority stays retained [ARCH] (MVP §20 L1477, L1501) |
| any `plugins/*` | any first-party crate other than `nv-stx-plugin-sdk` and `nv-stx-plugin-sdk-macros` | [ARCH] (MKT §1 L25; PDE §7 L153) |
| L0-L1 crates | `tokio`, `hyper`, sockets, `std::fs` (except listed exceptions) | [PROPOSED]; pure codecs must be identical on Arm64 and x86_64 (CONF §7 L316) |
| any crate | vector database, ANN, embedding/LLM, inference engine, inference scheduler, CUDA model runtime or GPU scheduler crates as non-optional dependencies of a core artifact; any crate that embeds a whole NVIDIA security, networking or orchestration stack in the core | [ARCH] (MVP §20 L1546; FPC L82; NVI §1 L9; NVI §2 L107) |
| any baseline (M0-M3) artifact | a CPU TEE, GPU, confidential-runtime, customer-verifier or freshness-witness crate as a mandatory dependency | [ARCH] (CONF §1.1 L42; CONF §1.3 L74) |
| any crate | a second object engine, a second S3 semantics crate or a confidential fork of `nv-stx-object-io`/`nv-stx-s3` | [ARCH] one engine extended, not forked; no temporary monolith or second execution engine (MVP §4 L318; MVP §21 L1584; MVP §23 L1748; CONF §1.3 L74; CONF §5.2 L187) |
| any package other than `nv-stx-verifier`, and `nv-stx-verifier` except by an optional normal edge | the `layers.toml` `[attestation-providers]` members (`nv-stx-attest-tpm`, `nv-stx-attest-bf3`), in any edge kind (0.51; INV-WS-62 rule (a)) | [PROPOSED] (SEAM-16 INV-EXT-82, §3.19.6 item 5) |

The attestation boundary [PROPOSED] (0.51; INV-WS-62, CT-WS-63; SEAM-16 INV-EXT-82, CT-EXT-92). Beside the
`[native-providers]`, `[fabric-providers]` and `[kms-providers]` classes, `layers.toml` `[attestation-providers]` lists
the L5 packages that implement a hardware device-attestation format (SEAM-16 §3.19.6): `nv-stx-attest-tpm` (format 4)
and `nv-stx-attest-bf3` (format 1). Every package named `nv-stx-attest-*` must be listed. `[attestation-boundary]`
names the one `linker` (`nv-stx-verifier`, whose `[artifacts]` row lists every member), the `scope-layers` (L0, L1, L2,
L2n, L3, L4, L5p and L7, plus the `[core-only]` packages), the `banned-words` and `banned-prefixes` of the shared
tokenizer, and the `allowed-literals`, each `{ literal, packages, reason }`. `check-layers` refuses an edge to a member
from anything but the linker's optional normal edge, a core feature, identifier or product string literal that carries
a banned token (the linker's `provider-attest-<x>` features and `nv_stx_attest_<x>` crate paths and the exact
allowed literals of each package excepted), and a member whose `default` set enables its verifier half `verify`.
`xtask` bakes a floor of the words, prefixes and scope layers, the linker, and a ceiling of the allowed literals, so the
table can only tighten without an xtask edit (INV-WS-62).

Acyclicity [PROPOSED]: Cargo rejects a cycle only once two manifests form it; `cargo xtask check-layers`
additionally rejects any cycle in the first-party graph and in the same-layer allowlist of `layers.toml`
itself, and reports the full cycle path, so an edge that would close a cycle is refused when it is proposed,
not when a manifest first uses it (INV-WS-07, CT-WS-35). An edge not listed above is rejected until it is
added to this section and to `layers.toml` in the same change (§13); a type-only need is first met through
`nv-stx-types` or a plain input struct.

Edges deliberately not listed [PROPOSED]:

| Requested edge | Why it is not listed | Record |
|---|---|---|
| `nv-stx-net` → `nv-stx-platform`, `nv-stx-transport` → `nv-stx-platform`, `nv-stx-locks` → `nv-stx-platform` (for `ResourceOwnerRef` and `ClockQualityObservation`; SEAM-26 §3.1, OD-NVP-19 (a), OD-NVP-14) | WS default is SEAM-26 OD-NVP-19 option (b): `ResourceOwnerRef` and `ClockQualityObservation` move into `nv-stx-types` (SEAM-02); `nv-stx-platform` and `nv-stx-locks` re-export them from there, so no net/transport/locks → platform edge exists. If M0 selects (a), the three edges are added together; they stay acyclic only because of the `nv-stx-auth` row above | OD-WS-20 |
| `nv-stx-net` → `nv-stx-admission` (pre-authentication budget types, SEAM-21 §3.16) | With `nv-stx-admission` → `nv-stx-topology` → `nv-stx-net` and `nv-stx-topology` → `nv-stx-identity` → `nv-stx-net` listed, it closes the cycles net → admission → topology → net and net → admission → topology → identity → net | OD-WS-19 |
| `nv-stx-metadata` → `nv-stx-s3`, `nv-stx-auth`, `nv-stx-locks` or `nv-stx-admission`, and `nv-stx-auth` → `nv-stx-s3` (SigV4 date/region/grant, guard-key, time-record and limit-term types on the CP-019 LB adapter, the SEAM-03 §3.8 guard and SEAM-14 `CredentialAuthority::derive`) | metadata → locks reverses the listed locks → metadata; metadata → s3 closes metadata → s3 → locks → metadata; any same-layer edge out of `nv-stx-metadata` voids the acyclicity argument for s3 → locks and kms-client → locks above. SEAM-03 §3.16 carries these values as `nv-stx-types` types, as plain values with the owner's bounds, or as SEAM-03 §3.5 record bytes, and nv-stx-lb (L7) converts them; SEAM-14 §3.8 passes SigV4 values to `derive` as plain values (SEAM-07 §3.6.4); `PolicyGuardKey`/`PolicyGuardSet` reach `nv-stx-metadata` through `nv-stx-types` | SEAM-03 OD-MD-25 |

`schemas/workspace/layers.toml` (sketch) [PROPOSED]; an unversioned append-only registry (§3.18 case (c)):

```toml
[layers]                  # every first-party package and its layer (§3.2)
L0 = ["nv-stx-errors", "nv-stx-types", "nv-stx-mint-seal"]
L1 = ["nv-stx-format", "nv-stx-rpc", "nv-stx-kms-proto", "nv-stx-console-proto", "nv-stx-mgmt-api",
      "nv-stx-telemetry", "nv-stx-config", "nv-stx-billing", "nv-stx-dcbor",
      "nv-stx-secret-mem"]   # conditional: only if SEAM-15 OD-KEY-07 (b) is confirmed
# ... L2, L2n, L3, L4, L5, L5p, L6, L7, L8, T as in §3.2

[same-layer]              # complete allowlist [from, to]; check-layers rejects any other edge and any cycle
L0 = [["nv-stx-types", "nv-stx-errors"],
      ["nv-stx-types", "nv-stx-mint-seal"]]   # 0.46: the MintToken type only (SEAM-02 §3.13)
L1 = [["nv-stx-mgmt-api", "nv-stx-telemetry"],
      ["nv-stx-console-proto", "nv-stx-mgmt-api"], ["nv-stx-console-proto", "nv-stx-telemetry"],
      ["nv-stx-billing", "nv-stx-telemetry"],     # ProducerId/ProducerKind re-export (SEAM-25 §3.9)
      ["nv-stx-mgmt-api", "nv-stx-config"]]       # NodeMode, readiness projections (SEAM-17 §3.18.3)
L2 = [["nv-stx-locks", "nv-stx-metadata"], ["nv-stx-kms-client", "nv-stx-identity"],
      ["nv-stx-s3", "nv-stx-locks"], ["nv-stx-kms-client", "nv-stx-locks"],   # TrustedTime, MonotonicClock
      ["nv-stx-identity", "nv-stx-net"],
      ["nv-stx-topology", "nv-stx-identity"], ["nv-stx-topology", "nv-stx-net"],
      ["nv-stx-admission", "nv-stx-topology"],
      ["nv-stx-extension-api", "nv-stx-encoded-store"], ["nv-stx-extension-api", "nv-stx-transport"],
      ["nv-stx-extension-api", "nv-stx-auth"], ["nv-stx-extension-api", "nv-stx-topology"],
      ["nv-stx-backup", "nv-stx-metadata"], ["nv-stx-backup", "nv-stx-locks"],
      ["nv-stx-backup", "nv-stx-extension-api"],
      ["nv-stx-platform", "nv-stx-auth"],
      ["nv-stx-provider-sdk", "*"], ["nv-stx-provider-abi", "*"]]   # facades: any other L2 contract crate

[native-providers]        # L5 packages that may depend on L2n nv-stx-nvidia (never on nv-stx-nvidia-sys)
"nv-stx-cp-015-nvidia-transport" = "device contexts, transport, RegistrableMemory in native_mem (SEAM-10 §3.1)"
"nv-stx-cp-010-compression"      = "engine access lent by CP-015 (SEAM-10 OD-FFI-17)"
"nv-stx-cp-011-crypto-at-rest"   = "engine access lent by CP-015 (SEAM-10 OD-FFI-17)"
"nv-stx-cp-012-ec"               = "engine access lent by CP-015 (SEAM-10 OD-FFI-17)"
# a future SEAM-26 NVIDIA adapter provider is added by name, one entry each

[fabric-providers]        # L5 packages that may depend on L2n nv-stx-fabric (never on nv-stx-fabric-sys) (0.16)
"nv-stx-fabric-transport" = "non-NVIDIA RDMA provider over the fabric shim (SEAM-10 §3.24; D35 item 4)"

[kms-providers]           # L5 packages that may depend on L4 nv-stx-kms-core, and only through the listed modules
"nv-stx-cp-022-kms-adapters" = { modules = ["custody"], reason = "implements CustodyProvider/ProviderOperation (SEAM-22 §3.17); linked only into nv-stx-kms (INV-WS-19)" }

[attestation-providers]   # 0.51: L5 packages that implement a hardware attestation format (SEAM-16 §3.19.6); only the
                          # [attestation-boundary] linker depends on them, by an optional normal edge (INV-WS-62 (a))
"nv-stx-attest-tpm" = "format 4 verifier half, TPM 2.0 and NitroTPM quotes (SEAM-16 §3.19.6; SEAM-13 §3.8, §3.27.1)"
"nv-stx-attest-bf3" = "format 1 verifier half, BlueField-3 SPDM evidence (SEAM-16 §3.19.6; SEAM-13 §3.8)"

[attestation-boundary]    # 0.51: INV-WS-62; xtask bakes a floor of words, prefixes and scope layers and a ceiling of
                          # allowed literals, so this table may only tighten
linker          = "nv-stx-verifier"
scope-layers    = ["L0", "L1", "L2", "L2n", "L3", "L4", "L5p", "L7"]   # plus the [core-only] packages
banned-words    = ["tpm", "tss", "pcr", "pcrs", "spdm", "redfish", "nitro", "nitrotpm", "esys", "tcti", "fapi"]
banned-prefixes = ["tpm"]
allowed-literals = [      # exact (byte) equality, only in the listed packages; an unused entry is stale (an error)
  { literal = "tpm-vendor", packages = ["nv-stx-identity"], reason = "TrustRoot::as_str (SEAM-13 §3.27.1 item 8)" },
  { literal = "nv-stx-attest-tpm", packages = ["nv-stx-identity"], reason = "SEAM-13's format table owner column" },
  { literal = "kms-custody-tpm-bootstrap", packages = ["nv-stx-kms-core", "nv-stx-kms-proto"], reason = "SEAM-22 custody profile id" },
  { literal = "provider-attest-tpm", packages = ["nv-stx-verifier"], reason = "the verifier's cfg(feature) link" },
]

[mint]                    # §3.5, INV-WS-40: the only dependency edges that may enable a mint feature
"nv-stx-types/mint-context" = ["nv-stx-kernel"]
"nv-stx-types/mint-ids"     = ["nv-stx-kernel", "nv-stx-verifier", "nv-stx-console", "nv-stx-agent"]
                              # never nv-stx-metadata, CP-019 or a provider
"*/mint"                    = ["nv-stx-kernel"]   # capabilities, buffer leases, fencing tokens
[mint.dev-only]           # 0.30: sealed test features, enabled only by the [dev-dependencies] of the listed packages
"nv-stx-metadata/test-doubles" = ["nv-stx-cp-019-tikv-metadata"]   # MetadataScope::for_test (SEAM-03 §3.7a)
"nv-stx-kernel/test-doubles"   = ["nv-stx-storage", "nv-stx-object-io"]   # 0.39: AuthenticatedNamespaceAuthority::for_test
                                                                          # 0.49: and AuthenticatedPeer::for_test
"nv-stx-cp-019-tikv-metadata/test-doubles" = ["nv-stx-storage"]   # 0.42: LbAdapterFixture::for_test (SEAM-03 OD-MD-29)
"nv-stx-identity/bed-test-pki" = ["nv-stx-storage", "nv-stx-lb"]   # 0.49: BedCa::new, the bed's scratch CA (SEAM-13 §3.15a)
"nv-stx-agent/bed-probe-root"  = []   # 0.58: PlatformProber::bed_probe_root; no grantee, command-line only (SEAM-19 §3.27)
[mint.kinds]              # call-site restriction for non-kernel minters of mint-ids: TypedId::generate only for
                          # these SEAM-02 §3.2 kind codes; never a ResolvedVersion/ObjectVersionIdentity constructor
"nv-stx-verifier" = ["0x0019", "0x00E0-0x00E7"]   # AdmissionId; SEAM-13 ChallengeId..TrustBundleId (OD-ID-12); 0x00E8 is the console's
"nv-stx-console"  = ["0x0016", "0x0017", "0x001D", "0x00C0-0x00CF", "0x00E8"]
                  # RequestId (console /v1 and /dev/v1 requests, each ChannelRequest it originates); OperationId
                  # (console-side operations); DevSessionId (PDK role, POST /dev/v1/sessions); ConsoleId and the CON
                  # kinds 0x00C1-0x00C6 (SEAM-23 §3.3); EnrollmentGrantId (console-issued, SEAM-13 §3.6 rule 7)
"nv-stx-agent"    = ["0x000F", "0x0010", "0x0018", "0x001B", "0x00A3", "0x00D0"]   # its SEAM-02 §3.2 issuer kinds (0.29; 0.52; 0.63)
[mint.kernel-kinds]       # 0.53, §3.5: the kernel-issued kinds (SEAM-02 §3.2 "Issued by") each kernel-linked package
                          # draws, only as nv-stx-kernel::ids::mint::<its marker, kind>; "*": every kind, marker
                          # Storage (kernel `object`); otherwise the marker is the package suffix, capitalised
"nv-stx-storage" = ["*"]
"nv-stx-lb"      = ["0x0016", "0x00D6"]   # RequestId; ScopedCapabilityId (SEAM-14 §3.15)
"nv-stx-agent"   = ["0x0016"]             # the management requests it receives
"nv-stx-kms"     = ["0x0016"]

[artifacts]               # first-party edges allowed per L7/L8 artifact: the §3.6 linkage plan
"nv-stx-agent"  = ["nv-stx-runtime", "nv-stx-kernel", "nv-stx-auth", "nv-stx-identity", "nv-stx-package",
                   "nv-stx-mgmt-api", "nv-stx-console-proto", "nv-stx-extension-api",  # provider_channel only
                   "nv-stx-kms-proto",                  # module admin only: SCC KmsAdmin relay (SEAM-22 OD-KMS-01)
                   "nv-stx-metadata", "nv-stx-platform", "nv-stx-config", "nv-stx-telemetry",
                   "nv-stx-topology", "nv-stx-net", "nv-stx-admission", "nv-stx-types", "nv-stx-errors",
                   "nv-stx-journal"]                    # 0.48: NVJ1 codec, host and updater journals (INV-WS-61)
"nv-stx-helper" = ["nv-stx-runtime", "nv-stx-config", "nv-stx-package", "nv-stx-types", "nv-stx-errors",
                   "nv-stx-journal"]                    # 0.48: the core updater's step-journal writer (INV-WS-61)
                  # a bin target of the nv-stx-agent package: checked by xtask dist on the linked artifact
# ... one entry per artifact row of §3.6

[[forbidden]]             # the forbidden-edge table above, in machine form, one row per rule; for example (0.48):
rule = "INV-WS-61"
from = ["nv-stx-lb", "nv-stx-storage", "nv-stx-kms", "nv-stx-console", "nv-stx-verifier", "@L5"]
to = ["nv-stx-journal"]
transitive = true
```

A `from` entry is a package name or `@<layer>` for every package of a layer; INV-WS-61 names the providers as `@L5`,
so the two without a CP number (`nv-stx-authn-reference`, `nv-stx-fabric-transport`) are covered too (nv-stx ruling on
#568, 3 November 2026) [PROPOSED].

### 3.4 Contract-to-crate ownership map

Principle [PROPOSED]: a contract trait lives in the contract crate of the seam that defines its semantics;
`nv-stx-extension-api` holds only the generic provider machinery and the EXT-owned families; providers
depend on contract crates, never on the host runtime. The one exception is CP-022, which reaches SEAM-22's KMS-internal custody contract in `nv-stx-kms-core::custody` through the `layers.toml` `[kms-providers]` edge (§3.3): both are linked only into `nv-stx-kms` (INV-WS-19), and the contract has no consumer outside it. Contract names are [ARCH] (MVP §4 L320-L333;
MVP §20 L1491-L1501, L1540, L1546; MKT §3 L125), except `HookDispatcher` (and SEAM-16's `PublicationSink`,
OD-EXT-01) and the type name `RequestContext` for the trusted context of MVP §4 L333, which are [PROPOSED]
names; every crate home is [PROPOSED].

Rules that bind the homes [ARCH]: each contract family is a versioned logical contract defined in M0, not a
requirement for another service or network protocol (MVP §20 L1487; MVP §4 L318); baseline adapters stay in
process on the fast path, with no extra network hop where both ends share a trust boundary (CONF §1.3 L60);
there is one S3/object engine with replaceable execution, persistence and trust implementations, and the
confidential phase adds implementations of these same traits rather than a fork (MVP §4 L318; CONF §5.2
L187); FP-01..FP-04 extend existing provider interfaces and add no mandatory kernel service, CP identifier or
ordinary-S3 dependency (FPC L17).

| Contract (architecture name) | Crate::module | Owning seam |
|---|---|---|
| `NamespaceSecurityProfile`, `BucketEncryptionProfile`, trusted `RequestContext`, generation and fencing-token types | `nv-stx-types` | SEAM-02 |
| `ResourceOwnerRef`, `ClockQualityObservation` (re-exported by `nv-stx-platform`; `ClockQualityObservation` also by `nv-stx-locks`) | `nv-stx-types` under the WS default of OD-WS-20 (SEAM-26 OD-NVP-19 (b)) | SEAM-26 semantics, SEAM-02 encoding |
| `ArtifactDigest` (SEAM-19 `artifact_digest`; also SEAM-16's release digest; carried by L1 `nv-stx-config` and `nv-stx-console-proto` and by L2 `nv-stx-extension-api`, `nv-stx-backup`, `nv-stx-platform` and `nv-stx-identity`; re-exported by `nv-stx-package`) | `nv-stx-types::artifact` | SEAM-19 semantics and text form (§3.14 there), SEAM-02 declaration and encoding (§3.7b there) |
| Error taxonomy, retryability, mappings | `nv-stx-errors` | SEAM-20 |
| `MetadataAuthority`, `MetadataBackend`, `ScopedCatalog`, key codec | `nv-stx-metadata` | SEAM-03 |
| `EncodedStore`, `ProtectionProvider` | `nv-stx-encoded-store` | SEAM-04 (protection semantics SEAM-05) |
| Record/segment/manifest codecs | `nv-stx-format` | SEAM-04 |
| Write/read/publication engine | `nv-stx-object-io` | SEAM-05 |
| `FreshnessProvider`, writer locks, retention guards, `TrustedTime`/`QualifiedNow`/`MonotonicClock` and the trusted-time evaluator | `nv-stx-locks` | SEAM-06 |
| `ProtocolAdapter`, normalized S3 operations | `nv-stx-s3` | SEAM-07 |
| LB⇄storage messages | `nv-stx-rpc` | SEAM-08 |
| `RegisteredBufferLease`, `TransferBroker`, typed buffers | `nv-stx-transport` | SEAM-09 |
| Native shim bindings and safe wrappers | `nv-stx-nvidia-sys`, `nv-stx-nvidia` | SEAM-10 |
| `PlacementPolicy`, `MaintenancePlanner`, inventory | `nv-stx-topology` | SEAM-11 |
| Listener and port registry | `nv-stx-net` | SEAM-12 |
| Endpoint registry `EndpointRecord`, `project()` and the per-alias projection `EndpointAliasBinding` it returns | `nv-stx-net::endpoint` (CP-021 and nv-stx-lb consume it there; no `nv-stx-s3` ↔ `nv-stx-net` edge, §3.3) | SEAM-12 (record, producer); SEAM-07 (projection name, field list and semantics, SEAM-07 §3.5) |
| `AttestationProvider`, `AdmissionPolicy`, `EndpointIdentity` | `nv-stx-identity` | SEAM-13 |
| Verifier RPC (`nvid/1`, `schemas/rpc/id/v1/`) messages and client/server codec, linked by the verifier and its callers (agent, lb, storage, kms) | `nv-stx-identity` (recommended module `verifier_rpc`; never `nv-stx-rpc`, which carries only SEAM-08 `nvrpc/1`) | SEAM-13 |
| `AuthenticationProvider`, `LocalAccountAuthenticator`, `AuthorizationEvaluator`, scoped capabilities | `nv-stx-auth` | SEAM-14 |
| `KeyProvider` | `nv-stx-kms-client::provider` | SEAM-15 |
| KMS wire messages | `nv-stx-kms-proto` (module `admin`: `KmsAdmin` types, SEAM-22 OD-KMS-01) | SEAM-15 (`admin` module SEAM-22) |
| Locked, zeroised secret arena | `nv-stx-secret-mem::arena` if SEAM-15 OD-KEY-07 (b) is confirmed; until then `nv-stx-kms-core::secret_memory` | SEAM-15 (shared with SEAM-22) |
| `CustodyProvider`, `ProviderOperation` (KMS adapter operations), `CustodyCapabilities` | `nv-stx-kms-core::custody` (implemented by CP-022 through the `[kms-providers]` edge, §3.3) | SEAM-22 |
| `ExtensionHost`, `BindingResolver`, `ProcessingBroker`, `JobCoordinator`; the `ProcessingAuthority` implementation | `nv-stx-extension` | SEAM-16 |
| `PackageVerifier`, package manifest types (except `ArtifactDigest`, which is declared in `nv-stx-types` and re-exported here, see the `ArtifactDigest` row above) | `nv-stx-package` | SEAM-19: artifact container, manifest core, signature envelope, trust policy, verification steps (SEAM-19 §3.14); SEAM-16: the `extension` section of the manifest, the `PackageVerifier` trait and the extension-specific checks |
| `TransformProvider`, `CodecProvider`, `CryptoProvider`, `ObjectReader`, `OutputWriter`, `MutationProposal`, `HookDispatcher`, `PublicationSink` (implemented by `nv-stx-object-io`, SEAM-16 OD-EXT-01 (a)), the `ProcessingAuthority` trait (implemented by `nv-stx-extension`, called by kernel publication guards and `nv-stx-object-io`, SEAM-16 OD-EXT-28 (a)), provider descriptors, FP-01 `ServiceOperationProvider`, FP-02 `DerivedIndexProvider`/`RetrievalPipeline`, FP-03 `ContextCacheProvider`, FP-04 `DatasetPreparationProvider` (reserved) | `nv-stx-extension-api` | SEAM-16 |
| Management API, `/dev/v1` types, OpenAPI | `nv-stx-mgmt-api` (`dev` module for `/dev/v1`) | SEAM-17 |
| `TelemetrySource`, `Publisher`, `ExportSink`, trace context | `nv-stx-telemetry` | SEAM-18 |
| Config schema, paths, presets; `devmode::NodeMode` (requested by SEAM-13 §3.3, used by SEAM-17 §3.18.3) | `nv-stx-config` | SEAM-19 |
| Per-role readiness record: `RoleReadiness`, `RoleDesired`, `ProcessState`, `DataReady`, `AdmissionView` (used by L2 `nv-stx-topology`, SEAM-11 §3.5, §3.9) | `nv-stx-config` (L1), re-exported by `nv-stx-runtime`, under SEAM-11 OD-TOP-25 (a) (open; SEAM-19 §3.11 still sketches them in `nv-stx-runtime::readiness`, which L2 cannot reach) | SEAM-19 |
| Quota, admission, backpressure types | `nv-stx-admission` | SEAM-21 |
| Console channel and registration messages | `nv-stx-console-proto` | SEAM-23 |
| `RecoveryProvider`, `CheckpointProposal`, backup manifest | `nv-stx-backup` | SEAM-24 |
| Meter definitions, metering evidence, ledger/rating identities | `nv-stx-billing` | SEAM-25 |
| Deterministic CBOR `nvstx-dcbor-v1` encoder and strict decoder, COSE_Sign1 subset (SEAM-02 §3.16b; 0.17) | `nv-stx-dcbor` | SEAM-02 |
| `MintToken`, the seal of the kernel-only `nv-stx-types` constructors (SEAM-02 §3.13; 0.46) | `nv-stx-mint-seal` (type re-exported by `nv-stx-types`; the value held only in `nv-stx-kernel::authority`) | SEAM-02 |
| `SoftwareIntegrationDescriptor`, `PlatformLifecycleAdapter`, `SecuritySignalSource`, `RuntimePolicyAdvisor`, `EnforcementProposal`, `ClockQualitySource`, ownership registry | `nv-stx-platform` | SEAM-26 |
| Evidence records, outcomes, health gates, verification manifest | `nv-stx-testkit::evidence` | SEAM-01 |
| Build pipeline (`build`, the `Gates` trait) and build record (`nv-stx.workspace.build-record.v1`) | `nv-stx-build` (`::pipeline`, `::record`; testkit re-exports `record` as `nv-stx-testkit::build_record`, 0.15) | SEAM-01 |

### 3.5 Kernel boundary and feature partition

The kernel keeps exactly the five functions of MVP §20 [ARCH] (MVP §20 L1434-L1438). The same set is restated,
with the extra items folded into the rows below, by ADMIN §1 L17, MVP §5 L353, MVP §16 L1085, MKT §1 L35,
MKT §3 L129, CPD §2 L79, CPD §3 L129, CPD §5 L218-L220 and CPD §7 L296 [ARCH]. The module split and features
are [PROPOSED]:

| Module | Kernel function (MVP §20 and restatements) | Contract owners | Cargo feature |
|---|---|---|---|
| `kernel::authority` | Namespace/service identity binding, scoped capability minting, admission of configured trusted providers, capability ceilings, generation checks (MVP §20 L1434; ADMIN §1 L17); exclusive logical namespace ownership and scoped allocation capabilities (MVP §5 L353); durable administrative transitions (ADMIN §1 L17); authority-issued IDs (`kernel::ids`, 0.53: one minter `ids::mint::<Issuer, Kind>` per kernel-linked service, below) | SEAM-13, SEAM-14, SEAM-16, SEAM-02 | always on (`ids` too since 0.53; its all-kinds issuer `Storage` only under `object`); the capability issuer `authority::capability` under `capabilities` (0.64) |
| `kernel::publication` | Canonical operation/publication coordination, policy-generation guards, conditional writes, writer fencing, validation/release decisions (MVP §20 L1435); validates provider results and enforces the final state transition (MKT §1 L35) | SEAM-05, SEAM-06, SEAM-16 | `object` |
| `kernel::protection` | Retention/protection/reachability guards, source/read/upload/backup pins, accepted recovery checkpoints and epochs (MVP §20 L1436); final retention/deletion rules and destructive-operation guards (MKT §1 L35; MKT §3 L129); core backup barriers and protection protocol consumed by CP-005 (CPD §5 L218) | SEAM-06, SEAM-24, SEAM-05 | `object` |
| `kernel::keys` | Key-release authority through the KMS when selected; security/transport profile enforcement (MVP §20 L1437) | SEAM-15, SEAM-02 | `keys` |
| `kernel::resources` | Buffer/operation lifetimes, resource admission, bounded task/lease primitives, transactional event/audit capture, output lineage (MVP §20 L1438); no buffer reuse while DMA is live (CPD §4 L155); budget reservations and audit/outbox ordering (ADMIN §1 L17); scoped event/counter emission, mandatory audit creation/admission/ordering and protected spool ownership, consumed by CP-006, CP-020 and CP-023 (MVP §16 L1085; CPD §3 L129; CPD §5 L220) | SEAM-09, SEAM-21, SEAM-18, SEAM-16 | `buffers` (buffer broker); audit/admission always on |

Kernel growth rules [ARCH]: product behaviour of MVP §§5-19 is implemented by providers and the kernel keeps no
duplicate implementation (MVP §20 L1412; CPD §7 L296); a feature that does not fit extends the appropriate
typed capability/proposal API in its contract crate, with tests, rather than hardwiring the feature into
`nv-stx-kernel` (MVP §20 L1503); a core contract is extended only for a missing invariant, never to add a
second metadata database, authorization authority or job engine (FUTURE-AI-DATA-CENTER-PLAN §3 L46). A PR that
adds a product algorithm to `nv-stx-kernel` fails review under INV-WS-08 [PROPOSED].

The kernel crate owns no seam of its own: each function's contract belongs to the listed seams, while
SEAM-01 owns the crate's boundary rules (what may not enter it, §3.3) [PROPOSED] (OD-WS-03). Feature use
per binary [PROPOSED]: `nv-stx-agent` and `nv-stx-kms` use the default (authority, audit, admission);
`nv-stx-lb` adds `keys`, `buffers` and (0.64) `capabilities`; `nv-stx-storage` enables all but `capabilities`
(`layers.toml` `[kernel-features]`, INV-WS-09).
(0.64; K-CAP, SEAM-14 0.18 §3.15 "Issuer") [PROPOSED] The feature `capabilities` compiles `kernel::authority::capability`,
the lb kernel's token issuer. It carries the kernel's only normal edge to `nv-stx-auth` (L3 → L2, optional), and that
edge enables `nv-stx-auth/mint`, which `[mint]` `"*/mint"` grants to the kernel alone (INV-WS-40). It also carries an
optional `tracing` edge (`[library]`) for the one warning per refused issuance. A build without the feature (the kms,
agent and verifier graphs, and storage until it issues attenuated per-hop tokens) links no minting code of
nv-stx-auth. The `nv-stx-auth` dev-dependency with `mint` stays for CT-AUZ-62, and a dev-dependency on `nv-stx-s3` (L2)
is CT-AUZ-68's oracle of the SEAM-07 operation codes; the kernel itself never names `nv-stx-s3`. nv-stx-lb's manifest
enables the feature when it wires the issuer (WP-D0-16 P5-3d-3); `[kernel-features]` grants it first.
The sealed kernel feature `test-doubles` (0.39) is not a product feature and is not listed there: `[mint.dev-only]`
governs it instead, and its rule is stricter. `nv-stx-object-io` is the object
engine that sequences staging, protection and commit and calls `kernel::publication` for every
authoritative decision; it can never publish without a kernel guard [PROPOSED] (MVP §20 L1435).

Authority types that only an authority may create (the trusted `RequestContext`, authority-issued IDs,
capabilities, buffer leases, fencing tokens) are **mint-sealed** [PROPOSED]: the owning contract crate exposes
the constructor only behind a `mint*` feature, and `cargo xtask check-layers` fails if a dependency edge (read
from `cargo metadata`) enables a mint feature that the per-feature allowlist `[mint]` in
`schemas/workspace/layers.toml` (§3.3) does not grant to the depending crate:

| Feature | May be enabled by | Tag |
|---|---|---|
| `nv-stx-types/mint-context` (`RequestContext` constructors) | `nv-stx-kernel` only | [PROPOSED], matches SEAM-02 INV-DM-32 |
| `nv-stx-types/mint-ids` (`TypedId::generate`, `ResolvedVersion`, `ObjectVersionIdentity`) | `nv-stx-kernel` (every kind and the `ResolvedVersion`/`ObjectVersionIdentity` constructors); `services/nv-stx-verifier` for `AdmissionId` (0x0019) and the SEAM-13 kinds 0x00E0-0x00E7 only; `services/nv-stx-console` for 0x0016 `RequestId`, 0x0017 `OperationId`, 0x001D `DevSessionId`, the CON kinds 0x00C0-0x00CF and 0x00E8 `EnrollmentGrantId` only; `services/nv-stx-agent` (since 0.29; 0.52; 0.63) for 0x000F `PrincipalId`, 0x0010 `NodeId`, 0x0018 `CredentialId` (node realm), 0x001B `EnrollmentClaimId`, 0x00A3 `AuditEventId` (its J1 writer) and 0x00D0 `RealmId` only (issuer column of the SEAM-02 §3.2 ID registry). The three services call only `TypedId::generate`, enforced by `check-layers` against `[mint.kinds]` at its call sites. Never `nv-stx-metadata`, CP-019 or any provider (SEAM-02 INV-DM-32; SEAM-03 INV-MD-59). Since 0.53, the kernel enables this feature for every graph that holds it, so kernel-linked services draw kernel-issued kinds only through `nv-stx-kernel::ids::mint::<Issuer, Kind>` within their `[mint.kernel-kinds]` row, and `check-layers` reads `TypedId::generate` in every package (below) | [PROPOSED], matches SEAM-02 INV-DM-32 |
| Every other `mint` feature (capabilities, buffer leases, fencing tokens) | `nv-stx-kernel` only | [PROPOSED] |
| `nv-stx-transport/mint`'s entry points (0.56; SEAM-09 0.12 §3.4): the record verifier `verify::seal_record`, the broker constructor `mint::mint` and the write count `TypedBuf::set_written` | Named only in `nv-stx-transport` and in the kernel's `resources::buffers` module (`src/resources/buffers/`); not in the rest of the kernel, nor in any other package, in any target. The kernel's `buffers` feature turns `mint` on, so feature unification compiles these into lb, storage and object-io: the edge seal is not enough, and `check-layers` `buffer_seal_violations` (`BUFFER_SEALED_SITES`) is the seal. It matches each entry point by name, so an import, a re-export, a raw identifier, a crate rename and an `include!`/`#[path]` target from outside the buffers module are all refused. The module `mint` is matched on any path segment after it and on a rename, but not on a turbofish (`mint::<K>`, the kernel's SEAM-02 ID minter). The comment and literal stripper reads `b`/`c`-prefixed raw strings (`br"\"`) as raw strings, so they cannot hide code (fixed in 0.56). Known limits, review findings rather than scan results: doctests are blanked with their comments and not scanned; an entry point whose name is assembled by an identifier-concatenating macro (a `paste!`-style crate; none is in `Cargo.lock`) never appears literally; the buffers module must not re-export the three entry points under another name or through a `#[macro_export]`; and a kernel file outside the module must not `#[path]`-include a file under `src/resources/buffers/`. CT-WS-66 | [PROPOSED] (owner ruling nv-stx, SEAM-01, and nv-stx8, SEAM-09, 4 November 2026) |
| `[mint.dev-only]` (0.30): `nv-stx-metadata/test-doubles` (`MetadataScope::for_test`, a scope no kernel minted, SEAM-03 §3.7a) | The `[dev-dependencies]` of `nv-stx-cp-019-tikv-metadata` only, for its real-TiKV test (a provider cannot reach the kernel's `mint_request_context`, §3.3). `check-layers` refuses a normal or build edge enabling it in any package, a dev edge of an unlisted package, a `[features]` entry naming it (plain or `?`), and any other feature of the owner whose closure contains it, because Cargo unifies features. `xtask dist` independently refuses `test-doubles` in any artifact graph (INV-WS-15, CT-WS-06) | [PROPOSED] (owner ruling, nv-stx, 3 November 2026) |
| `[mint.dev-only]` (0.39): `nv-stx-kernel/test-doubles` (`AuthenticatedNamespaceAuthority::for_test`, an authority no credential verified; since 0.49 also `AuthenticatedPeer::for_test`, an `nvrpc/1` session peer no HELLO verified, D36 D9-0) | The `[dev-dependencies]` of `nv-stx-storage` and `nv-stx-object-io` only, for the walking skeleton's tests (D36 S2b-2), until the credential-binding path builds the authority (SEAM-14, WP-D0-17) and the session-verification path builds the peer (D36 D9-4). It builds only the authority or the peer: `mint_request_context`, `revalidate` and every one of their checks still apply (INV-DM-09, SEAM-14 INV-AUZ-13). The same `check-layers` routes are refused as for the row above. **Call sites (both rows, 0.39):** the edge seal is not enough, because once a grantee's dev edge enables the feature, Cargo unifies it into every crate of a build that also compiles that grantee's tests (`cargo test --workspace`), and product code naming the constructor would compile there. So `check-layers` also scans every target of every package. A `[mint.dev-only]` feature's sealed constructor (`MetadataScope::for_test`, `AuthenticatedNamespaceAuthority::for_test`, `AuthenticatedPeer::for_test`, `BedCa::new`; the xtask table `DEV_ONLY_CONSTRUCTORS` must name every sealed feature, and since 0.49 each row names the feature, the type and the constructor, so a constructor not called `for_test` is scanned under its own name) may be named by its owner, and by a grantee only in dev-only code: `tests/`, `benches/`, `examples/`, a `src/` file reached only through `#[cfg(test)] mod` declarations, or an inline `#[cfg(test)]` item. No other package may name it, and no package other than the owner may rename the type (`as`, `type X =`). "Name" covers every route, not only a call (#463 review F2/F3): `Type::ctor` with or without `(` (a function pointer), a qualified path `<path::Type as Tr>::ctor`, an `impl … for Type` (whose `Self::ctor` names no type), `$t::ctor` or `<$t>::ctor` on a macro metavariable, and `Type::$c` or `<Type>::$c` with the constructor's name supplied as a macro token (#463 review F4). Raw identifiers are read as plain ones (`Type::r#ctor`, F5). A metavariable hides the type, so it counts against every seal and passes only where all of them would, which today is nowhere outside the owners. The same routes are refused for the SEAM-02 kernel-only constructors (INV-DM-32, CT-DM-12) outside `nv-stx-kernel` and `nv-stx-types`, with `::new` on a metavariable refused too, because `ResolvedVersion::new` and `ObjectVersionIdentity::new` are kernel-only and no first-party macro uses one. `[kernel-features]` (INV-WS-09) does not apply to a sealed kernel feature, because the dev-only rule is stricter, but every unsealed kernel feature stays bound by it on every edge kind. **Included files (0.43):** the compiler also compiles every file reached through `include!` or `#[path]` (including a `path` inside `cfg_attr`), whatever its extension. So the call-site scans read each such file too, recursively, under the rules of the file that includes it. A target is dev-only only when its includer is, and a `tests/`, `benches/` or `examples/` file that product code pulls in through `#[path]` is read again under the product rules. These are refused (INV-WS-40): an `include!` or `#[path]` whose argument is not a plain string literal (computed, raw, byte or escaped), a target outside the package directory reached from product code, and a target that does not exist. Two forms escape a follow by name, so product code may not use them either (#509 review): a `use` that renames the `include` macro (`use std::include as x;`, plain or grouped), and a `#[path]` inside an inline module block (`mod m { #[path = "f"] mod f; }`), which rustc resolves below the inline module's directory. Since 0.53 test code may not use them either: `mint_scan` and the kernel-only scan read dev code too (/check-security MED-2 x5a/x5b on #614). `include_str!` and `include_bytes!` are data, not code, and are not followed | [PROPOSED] (owner ruling, nv-stx, 3 November 2026) |
| `[mint.dev-only]` (0.42): `nv-stx-cp-019-tikv-metadata/test-doubles` (`LbAdapterFixture::for_test`, the LB adapter's skeleton stand-ins for the endpoint directory, service assignments, credential records and ring key; SEAM-03 §3.16 (c), OD-MD-29) | The `[dev-dependencies]` of `nv-stx-storage` only: the skeleton harness and the D9 exec-server tests. object-io never links a provider. Its constructor follows the call-site rule of the row above (`DEV_ONLY_CONSTRUCTORS` names `LbAdapterFixture`). Storage's tests name the type directly, never through a macro, because a metavariable counts against every seal. The fixture is compiled only under `cfg(test)` or this feature, and a release build of CP-019 contains none of it | [PROPOSED] (owner ruling, nv-stx, 3 November 2026; XO ruling on B2-B5) |
| `[mint.dev-only]` (0.49): `nv-stx-identity/bed-test-pki` (`cert::bed_pki::BedCa::new`, the bed tests' in-memory scratch CA, which issues leaves and exports their private keys as PKCS#8; SEAM-13 §3.15a) | The `[dev-dependencies]` of `nv-stx-storage` and `nv-stx-lb` only: storage's bed acceptor tests (`tests/support/{bed,lb}.rs`, `tests/storage_acceptor.rs`) and, since #584 (P5-3c-2), the lb's bed session and admission tests (`src/session/tests.rs`, `src/admission/fixtures.rs`, both `#[cfg(test)]`). The same `check-layers` routes are refused as for the rows above, and its constructor follows their call-site rule under its own name: `DEV_ONLY_CONSTRUCTORS` names (`nv-stx-identity/bed-test-pki`, `BedCa`, `new`). `BedCa` has no other constructor and no trait constructor; the free `pem` helper and `BedLeaf`/`LeafUsage` issue nothing and stay unsealed. `bed-files` and storage's `bed-file-identity` are product features of a bed build, not test tooling, and are not sealed here (nothing chains from them to `bed-test-pki`). `xtask dist` refuses `bed-test-pki` in any artifact graph, by name (`nv_stx_build::graph::forbidden_feature`) and, since 0.49, for every `[mint.dev-only]` key (`audit_graph` refuses any resolved `<package>/<feature>` that `[mint.dev-only]` seals, so a future seal needs no second hand-kept list) (INV-WS-15) | [PROPOSED] (owner ruling, nv-stx; XO ruling of 4 November 2026: in the D9-1 PR) |
| `[mint.dev-only]` (0.58): `nv-stx-agent/bed-probe-root` (`lifecycle::probe::PlatformProber::bed_probe_root`, the prober that reads the platform under an injected root and the test-only card-facts file; with it the agent's argv admits `--probe-root` and `--preset-dir`, SEAM-19 §3.12, §3.27) | **No grantee** (`= []`): the agent is a binary, so no package depends on it, and the feature is enabled only from the cargo command line (`cargo test -p nv-stx-agent --features bed-probe-root` or `--all-features`), which `check-layers` cannot see. The `DEV_ONLY_CONSTRUCTORS` row (`nv-stx-agent/bed-probe-root`, `PlatformProber`, `bed_probe_root`) bites only on an `include!` or `#[path]` of `probe.rs` from another package. The real seals are: the constructor and the argv parsing are compiled only under `cfg(any(test, feature = "bed-probe-root"))` (the argv flags under the feature alone); `xtask dist` refuses the feature in every artifact graph (`audit_graph` for every `[mint.dev-only]` key, and `nv_stx_build::graph::forbidden_feature` by name); and the agent's `main.rs` refuses it in a build without `debug_assertions` (`compile_error!`), the one seal independent of `layers.toml` | [PROPOSED] (owner rulings P1 and P2, nv-stx, 4 November 2026) |

**Kernel-issued IDs (0.53, the kernel ID-minting split; XO ruling of 4 November 2026)** [PROPOSED].
`nv-stx-kernel::ids` is always compiled. Its one minter is `ids::mint::<I, K>(entropy)`: `I` is a sealed issuer
marker and `K: IssuedBy<I>` a kind of the sealed `KernelIssued` set (the SEAM-02 §3.2 rows whose "Issued by" cell
names the kernel) that the cell gives that issuer. The markers `Lb`, `Agent` and `Kms` are always compiled. `Storage`
admits every kernel-issued kind and exists only under the kernel feature `object`, so a lone lb, agent or kms build
(`xtask dist` builds one `-p` at a time, INV-WS-09) cannot name it. The type ties a kind to an issuer, never an issuer
to the package that names it, and Cargo unifies `object` into workspace builds, so `check-layers` ties the two:
`[mint.kernel-kinds]` (§3.3) lists the kinds each kernel-linked package may draw (`"*"`: every kind, marker `Storage`;
otherwise the marker is the package name after `nv-stx-`, capitalised), and outside the kernel every call must be
spelled `ids::mint::<OwnMarker, Kind>`, `Kind` a DM registry kind marker in the row (any kind under `"*"`). Refused: an
inferred `ids::mint(e)`, an import of `mint` (`ids::mint`, `ids::{…mint…}`, `ids::*`), a rename of `ids` or of a marker
(`use … as`, `type X = Lb`), `_`, a type parameter or a macro metavariable as the issuer (or as the kind under a
restricted row), an associated type as either (`ids::mint::<T::Agent, T::RequestKind>`), the minter's name as a macro
token, and every call in a package with no row. A type parameter cannot pass by taking a marker's or a kind's name
(`fn draw<Agent: Issuer, RequestKind: IssuedBy<Agent>>`): such a declaration is refused where it stands ("Names that
shadow", below; nv-stx7's MED-1 on #614). The rows today:
`nv-stx-storage` every kernel-issued kind; `nv-stx-lb` 0x0004 `InternalGenerationId` (a PUT's, when it authorizes
the PUT; SEAM-02 0.28, X7), 0x0016 `RequestId` and 0x00D6 `ScopedCapabilityId` (SEAM-14 §3.15); `nv-stx-agent` 0x0016, for
the management requests it receives (the kinds it issues itself are not kernel-issued and come from its `[mint.kinds]`
row, 0.29 and 0.52: `PrincipalId` 0x000F and `CredentialId` 0x0018 for the first node administrator, `NodeId` 0x0010
at activation, before any kernel runs, `EnrollmentClaimId` 0x001B for the activation claim, `RealmId` 0x00D0 for the
node realm, and since 0.63 `AuditEventId` 0x00A3 for the `0x0100` records its J1 writer admits (SEAM-02 0.31; SEAM-18
OD-TEL-23 (a), until the kernel `AuditAdmission` replaces the writer); its other §3.2 kinds, among them `ConsoleBindingId` 0x001A and `DebugGrantId` 0x001E, are deferred until a
slice needs them, each then granted on the same principle); `nv-stx-kms` 0x0016. **Not yet:** nv-stx-kms's own KEY (0x0060-0x0064) and KMS (0x0070-0x0076) kinds.
Their SEAM-02 rows are range rows naming `nv-stx-kms` only, so they are not kernel-issued, and a kms draw needs
single-kind SEAM-02 rows naming the kernel first (an open item for the XO); the agent's `OperationId` (0x0017) is not
kernel-issued either, since its cell names no kernel. `nv-stx-helper`, a bin of the agent package, draws nothing:
`check-layers` reads its files (`src/bin/` of the agent) as a package with no row. **The kernel funnels:** in its
product code (`src/` minus test-only files and `#[cfg(test)]` items) `TypedId::generate` is reached only in
`src/ids.rs`, and every other `ids::mint` site names `Storage`, so no public kernel function draws a fixed kind (or
any kind for a generic issuer) for an unnamed caller. A generic issuer named `Storage` (`fn probe<Storage: Issuer, K:
IssuedBy<Storage>>`) is refused at its declaration, in every kernel file. `src/ids.rs`, which the funnel's other scans
skip, is held to its shape instead (nv-stx7's L1 on #614): its product code declares exactly one function, `pub fn
mint`, reaches `TypedId::generate` exactly once, inside `mint`'s body, and names `mint` only in that declaration, so
a second public function, a second draw, a re-export (`pub use self::mint as draw;`) or an exported macro calling the
minter with a fixed issuer there is refused (the macro compiled in nv-stx-agent and passed before; /check-your-work
on #614). Each drawing service supplies its own production `IdEntropy`.

**`TypedId::generate` in every package (0.53, G1-G8)** [PROPOSED]. The kernel enables `nv-stx-types/mint-ids`
unconditionally, and Cargo unifies it into every crate of a graph that holds the kernel (lb, storage, agent, kms and
every crate of their graphs, tests included), so the edge seal of the table above cannot confine the call. Before
0.53 `check-layers` read only the packages with a `[mint.kinds]` row (G7, a fail-open), and only three spellings
(G1-G6, G8). Now it reads every package except `nv-stx-kernel` and `nv-stx-types`: every target and every
`include!`/`#[path]` target. "Every target" is every target `cargo metadata` lists: the `.rs` files under `src/`,
`tests/`, `benches/` and `examples/`, and, since /check-security's LOW-1 on #614, each target root outside them
(`[[example]] path = "probe/t1.rs"`, a build script, an example borrowed from another tree) with the files its
`mod x;` declarations reach, read under its target's kind (a test, bench or example target is dev code, any other is
product). A walked file that a `#[path]` pulls in under another identity (the helper bin's `#[path = "../x.rs"]` into
an agent `src/` file) or from product code into a dev file is read again as its includer (nv-stx7's L3). A package with no `[mint.kinds]` row reaches `TypedId::generate` by no route, and a
listed package only as `Alias::generate(` (`RequestId::generate(`) or `TypedId::<KindMarker>::generate(`, with a
concrete DM registry name of a kind in its row. Every other route that the source spells is refused in every
package: an inferred `TypedId::generate`, `_`, a type parameter or an associated type (`TypedId::<T::NodeKind>`) as
the kind, a function value, a qualified path
(`<CommitId>::generate`), `Self::generate`, `<Self>::generate` and `<Self as Tr>::generate` (0.62) inside an `impl … for`
(also `for (T)` and `for(T)`) `TypedId`, a registry type (any segment of the implementing type's path; since 0.62
also behind `&`, a lifetime or `mut`, so `impl Tr for &CommitId` counts) or a macro metavariable (a segment of the
path, `$crate` included), the header read with its brackets since 0.62 (/check-security MED-1 on #614: a `;` or `{`
inside `(…)`, `[…]`, `<…>` or a const block belongs to the bracket, so `impl Tr<[u8; 2]> for CommitId`,
`impl Tr<{ 1 }> for CommitId` and a `where [(); 1]: Sized` clause are read; an HRTB `for<'a>` is skipped, and any other
header-level `for` after the first makes the header ambiguous, "Names bound out of sight" below), a `use … as` rename whose source is `TypedId` or a registry alias or whose target is a registry name
(a kind marker renamed to an unknown name opens nothing, since `TypedId::<Unknown>` is refused, so SEAM-03's
`CredentialKind as StoredKind` passes), a type alias of `TypedId` or a registry name (read with its brackets since
0.62, /check-security MED-2 on #614: generics with a nested `>`, a leading `where` clause and redundant parentheses
hide nothing, so `type Q<T: Into<u8>> = CommitId;`, `type Q<T> where T: Copy = CommitId;` and `type Q = (CommitId);`
are each refused), `X::generate` on a local type alias whose right-hand side the scan cannot read as a path (a tuple,
an array, a `fn(…)` type; 0.62, fail closed), a macro metavariable
(`$t::generate`, `$t::<K>::generate`) or the function name as a macro token, a `::generate` after no identifier or
after an unbalanced `>`, and an unknown `…Id::generate` (not in the registry). Raw identifiers read as plain ones.
Names resolve through the DM registry `schemas/records/dm/id-kinds.v1.json` (a retired kind emits no type and is
refused; a missing or invalid registry fails `check-layers`), which retires the `[mint.kind-codes]` excerpt.

**Token-pasted paths and rustc's whitespace (0.53, /check-security MED-1; #599's review B1, B2)** [PROPOSED]. The
seal scans read names, so a name a macro or the lexer hides is a route. MED-1 compiled four in nv-stx-agent (P1
`$m::mint` with `p1!(ids, e)`; P2 `$a::$b($e)` with `p2!(CommitId, generate, e)`; P3 `$($p)::*::<Lb, K>($e)` with
`p3!(nv_stx_kernel ids mint; e)`; P4 U+200E between path segments), and the probe of this change compiled seven more
(a `tt` reorder, `$c $s generate`, an impl for `$t` with `Self::generate`, `$t::<K>::generate`, `<CommitId>::$f`, an
unbalanced `$a $t>::generate`). One rule serves every seal that reads `scan_code`: `TypedId::generate` and
`ids::mint` (CT-WS-65), the kernel-only constructors (CT-DM-12), the `[mint.dev-only]` constructors and the buffer
broker's entry points (CT-WS-66). It applies in every package but `nv-stx-types` (the kernel: every file but
`src/ids.rs`, tests included, since the nv-stx-metadata dev-only seal binds them), because Cargo unifies `mint-ids`
into every crate of a kernel graph and a macro defined anywhere can be invoked from one that does:
- **Whitespace.** Before the comment and literal strip, `scan_code` maps U+000B, U+0085, U+200E, U+200F, U+2028 and
  U+2029 (the Pattern_White_Space characters rustc's lexer accepts that `\s` or `is_ascii_whitespace` miss) to one
  ASCII space per byte. Every seal scan, the include walk and the test-only walk read that text.
- **Refused whatever the names:** a repetition joined by `::` in a transcriber (`$($p)::*`; a matcher, which holds
  `$p:frag`, is not one), and a pasted last segment after a pasted qualifier (`$a::$b`).
- **Refused by the names around them:** a pasted last segment after `Self` in an impl for `TypedId`, a registry type
  or `$t`, after `ids`, `mint`, `verify` or `TypedBuf` (`mint::$f`), after a turbofish on a metavariable
  (`$t::<K>::$f`) or after a qualified path holding a metavariable, `TypedId` or a registry name (`<CommitId>::$f`);
  `::mint`, `::seal_record` or `::set_written` after a metavariable or repetition (`$m::mint`); a metavariable or
  repetition right before `generate`, `mint`, `with_resolved`, `new`, `for_test`, `seal_record` or `set_written`, or
  right after a sealed type, `TypedId`, a registry name, `ids`, `mint`, `verify` or `TypedBuf` (`$c $s generate`,
  `ResolvedVersion $s $f`: the `::` can come from `$s`); and `Self::ctor` inside `impl … for $t`.
- **Macro arguments.** A `tt` matcher can rearrange its arguments into a path the scan never reads, so a sealed
  function name other than `new` (`generate`, `mint`, `with_resolved`, `for_test`, `seal_record`, `set_written`) or a
  sealed type name among the arguments of any macro is refused, except a bare or `std::`/`core::`/`alloc::` std
  expression macro (`assert*`, `debug_assert*`, `matches`, `vec`, `format*`, `print*`, `write*`, `panic`, `dbg`,
  `todo`, `unimplemented`, `unreachable`), whose arguments reach the compiler as written; a `macro_rules!` or `use …
  as` taking one of those names is refused. `new` stays allowed (`json!` and `thread_local!` take `Foo::new()` in the
  real tree): a reordered `Ty :: new` needs the sealed type among the arguments or next to a pasted token, both
  refused.
- **Literals.** An escaped char literal closes after its escaped character (`'\''`, `'\\'`, `'\x7F'`, `'\u{..}'`),
  so `['\'','"']` opens no phantom string that hides the code after it (#599 review B1).
- **Names bound out of sight** (/check-your-work on 1ed504ac; seven shapes compiled in nv-stx-agent and passed): a
  glob inside a group after `ids::` (`ids::{*}`, like `ids::*`); a pasted token in a `use` declaration other than
  `$crate` (`use nv_stx_kernel::$k as zz;`, `use …::$k::*;` with `g!(ids)`); a free type alias (outside an `impl` or
  `trait` block) of a pasted type or of a qualified path (`type Q<K> = $t<K>;`, `type Z = <X as Tr>::Key;`); a
  turbofish naming `TypedId`, a registry alias or a kind marker on any base but `TypedId` (`Q::<CommitKind>::generate`);
  and `::generate` after an associated type, a segment that follows a type (`<X as Tr>::Key::generate`,
  `T::Key::generate`, `Self::Key::generate`), whose value (`type Key = $key;`, a bound `Key = TypedId<…>`) the scan
  cannot read. A module path (`pki::RunPki::generate`) and an associated `type Key = $key;` inside an impl are not refused.
  Since 0.62 the sealed-constructor and issuer-marker rename checks read impl headers and type aliases the same
  way as the `generate` routes above: brackets, `&`, redundant parentheses, generics with a nested `>` and a
  leading `where` clause hide neither a sealed type nor a rename (`renames`, `renames_by_use_or_type`,
  `sealed_ctor_sites`). A qualified-path implementing type or alias right-hand side, `<T as Tr>::X` or `<T>::X`, is
  read through its qualifier, so `impl Tr for <super::CommitId as Id>::It` is an impl for `CommitId`; only `for<'a>`
  or `for<>` is a higher-ranked binder (/check-security MED-C on #614's follow-up). Its value is an associated type,
  which may come from the qualifier's generic arguments (`impl<T> Id for Wrap<T> { type It = T; }`), so the scans
  treat it as unseen: `Self::generate` and a sealed `Self::<ctor>` inside an impl for a qualified-path type are refused
  like those of a pasted type, and `X::generate` on a local alias whose right-hand side is a qualified path is refused,
  fail closed (MED-E and MED-D). Only an associated type, an item at the top level of an `impl … for` body (on stable
  Rust only a trait impl gives an associated type a value), is exempt from the free-alias rule: an alias anywhere
  else, in a function body inside an impl or not, in an `impl Trait` return or argument position or in a const
  generic argument, is a free alias, so `type Q = <W as Tr>::It;` there is refused where it is defined, whatever
  spelling of the call follows (`<Q>::generate`, `Q::<>::generate`, `type R2 = Q;`, `use Q as Y;`, `impl Tr for Q`),
  and a free alias's right-hand side is read through redundant parentheses, `&` and lifetimes (`type Z = (<X as
  Tr>::Key);`; /check-security MED-1, MED-2 on e69e8766 and MED-5 on 4ccbe9a8). The header has no `where` stop (XO
  ruling (A) on d355c151): every header-level `for` up to the body is recorded, a `where` clause is read as part of the
  implementing type's text (its path is only the leading one), and a raw `r#for`/`r#where` that the readers take for
  a keyword (`impl r#for::r#where for CommitId`, DENY 20; earlier shapes `impl r#where for CommitId`, `äwhere`, `$where`,
  `r#where::X`, `whereä::X`, nv-stx7's B1 on 4ccbe9a8 and /check-your-work on 7fde162f) leaves either the right `for`
  or an ambiguous header, never a lost type. The implementing type's path reads non-ASCII identifiers (`impl Tr for
  ä::CommitId`); since the other word readers are ASCII-only, a non-ASCII implementing type is also read as unseen,
  like a qualified one (N1). A header with more than one header-level `for`, or one after `$` or a non-ASCII byte, is
  ambiguous (`impl Tr for CommitId where ::std::primitive::u8: r#for`, `äfor`, `$for`): every candidate's path counts
  as the implementing type and the type is also read as unseen (nv-stx7's R1 on 7fde162f). **Known limits (0.62, recorded,
  not refused):** the readers need the literal tokens, so a macro that supplies the `impl`, the header-level `for` or an
  alias's `=` (`macro_rules! e { ($f:tt) => { impl Tr $f CommitId { … } } } e!(for);`), and a type macro in
  type position (`<cid!()>::generate`, `type Q = cid!();`, `impl Tr for cid!()`), are not read as naming the type
  they expand to (/check-security MED-A and MED-B on #614's follow-up). An associated-type projection written inside
  a qualified path (`<Self::Z>::generate` where `type Z = <Wrap<CommitId> as Id>::It;`, `<T::It>::generate` with `T:
  Id<It = CommitId>`, `<<WC as Id>::It>::generate`) is not refused: the bare `T::Key::generate` form is, the
  bracketed one is not (MED-3 on e69e8766). Generic arguments of an alias or an implementing type are not read, so a
  registry name passed through an identity alias (`type V<T> = T; type Y = V<CommitId>; Y::generate(e)`, `impl Tr for
  V<CommitId> { … Self::generate … }`) is not seen (MED-4 on e69e8766). Outside the implementing type's path, the word
  readers take ASCII identifiers only and do not follow `r#` (nv-stx7's N2 on 4ccbe9a8), and [`scan_code`] erases
  `r#`, so a raw identifier reads as the keyword it spells (`r#where`, `r#for`); the readers guard the shapes found so
  far and fail closed on an ambiguous header, but the class stays open. For every shape tested, these are limits
  of the 0.62 readers, not shapes 0.62 newly lets through: the 0.62 regression differential (every CT-WS-65 input
  and every escape found in review, among them the `r#for`/`r#where` family, `check-layers` on the base and on the
  head: de1639b6, then c28f4e57 after the rebase, with the same result) lists no shape the base
  refuses that 0.62 allows, except one over-refusal of the base that MED-1 fixed. Adding shapes cannot close them as a
  class; a structural seal on `TypedId::generate` (a `&MintToken` parameter, as the kernel-only constructors carry,
  CT-WS-62) would, and it is the SEAM-01 follow-up (0.66, not yet merged).
- **Rename bindings the scans cannot read (0.62; nv-stx5's CHANGES REQUESTED on #644 at 0a82c5c0)** [PROPOSED].
  - **The regression it fixes.** The 0.62 alias reader gave an alias that never closes (a macro body,
    `item! { type X = nv_stx_metadata::MetadataScope }`) no target, and the three rename checks counted only a
    target ending in the sealed name. So the `[mint.dev-only]` scan, the kernel-only constructor scan and the
    issuer-marker scan each lost their rename finding for that shape. `check-layers` still refused it through the
    macro-argument rule.
  - **The fix fails closed on the class: an alias whose target the scan cannot read is a rename.**
    - An alias counts as a rename of a sealed name or issuer marker when that name occurs as a word anywhere in
      its item after its own name. That covers its generics, bounds and right-hand side, read up to where the
      reader stopped: the `;`, the closer of the enclosing macro body, or the end of the text.
      - Covered shapes: an unclosed alias, a non-path right-hand side (`[Ty; 1]`), a generic default
        (`type X<T = Ty> = T;`), an associated type's qualified value
        (`type O = <Option<Ty> as IntoIterator>::Item;`) and an identity alias's argument (`type Y = V<Ty>;`).
    - A token-pasted piece (`[<…>]`) anywhere in the item renames every name.
    - A metavariable or pasted alias name (`type $n`, `type [<X>]`) is read like any other.
    - A chain (`type A = …Ty; type B = A;`) is refused at its first link, in the file that names the type.
  - **A name a macro supplies is judged where it is written.**
    - The macro-argument rule above already refuses it among an invocation's arguments (`m!(MetadataScope)` with
      `type X = nv_stx_metadata::$t;`, from any file).
    - Inside the body of a `macro_rules!` definition, a sealed type name (a kernel-only or `[mint.dev-only]` type) is
      refused in every scanned package except that type's `[mint.dev-only]` owner (nv-stx-metadata names
      `MetadataScope` in `authority.rs`). That covers a type macro (`macro_rules! m { () => { path::Ty } }` with
      `type X = m!();` or `<m!()>::for_test`) and a pasted keyword (`$kw X = path::Ty;` with `k!(type)`).
    - Issuer markers need no body rule:
      - `ids::mint` accepts only the package's own marker, written literally;
      - a `type` named after the own marker, or with a pasted name, is refused ("Names that shadow").
  - **Call spellings and names (plan §8.2; /check-your-plan HIGH-1, MED-1 and LOW-3 and /check-security MED-1 on
    543cdfe1).**
    - The constructor patterns read a turbofish on the type (`Ty::<>::ctor`), and a qualified path with parentheses or a
      leading `::` (`<(path::Ty)>::ctor`, `<::path::Ty>::ctor`). Kernel-only types get this too.
    - A distinctive `[mint.dev-only]` constructor name (every one but `new`: today `for_test` and `bed_probe_root`) is
      refused on any receiver in product code. Product code means a file that is not a dev target or a test-only file,
      and code outside `#[cfg(test)]`. Generic arguments on the type, with or without `::` (`<Ty<>>::ctor`,
      `<Ty::<>>::ctor`), are read by the typed patterns.
      - The only receiver read is a row owner's own: one of its row types, named by where its path starts, never by
        what surrounds it (plan §8.8, the two-strike reframe after the gates on 64fd380a). Two forms pass:
        - the bare name: `LbAdapterFixture::for_test`;
        - a root-anchored module path: `crate::…`, `self::…`, `super::…` (`super` may follow `self` or `super`) or
          a leading `::krate::…`, every segment after the root a lower-case-led ASCII identifier
          (`crate::test_doubles::LbAdapterFixture::for_test`, `super::probe::PlatformProber::bed_probe_root`).
          - Rust never resolves a generic parameter, `Self` or an associated type through such a root: E0433 for
            `crate::m::p::…` or `self::p::…` with a generic `p`, and for `self::Self::…`; E0223 or E0658 for a type
            segment. So the scan needs no reader for parameter lists or impl headers.
          - A `::krate::…` path reaches only another crate (the N3 limit below).
        - The path's leftmost segment (the root, or the bare name) starts like a bare name: not after a `$`, a non-ASCII
          byte, or a `>` closing generic arguments or a qualified path (`=>` and `->` are no closer), with white space
          skipped. `$super::…` and `$self::…` are macro metavariables named like a root, which the invocation can bind
          to a generic parameter, so they are refused, also as `$ super`, `$/* c */super` and `$`+newline+`self`.
        - Nor may the leftmost segment, or a leading `::`, follow a token that a macro can supply in front of it (plan
          §8.9, the gates on ccee27b4). In `macro_rules!` output, the tokens before a path are written out in the body,
          or they come from a metavariable, from a repetition (which ends in its operator) or from a proc macro's group.
          So the root is refused after any of:
          - a repetition operator, `*`, `+` or `?` (`$($s::)?LbAdapterFixture::for_test`, `$($s)*::…`);
          - a group close, `)` or `]`. No written path follows one, and paste's `[<$s>]` ends in `]`;
          - an identifier with `$` before it, which is a metavariable (`$s $c LbAdapterFixture::for_test`, where the
            invocation binds `$c` to `::`).
        - A leading `::` needs at least one segment before the own name, so a bare `::LbAdapterFixture::for_test` is
          refused.
        - The root is anchored where the path is expanded. `macro_rules!` hygiene is mixed-site, so a literal
          `crate::`, `self::` or `super::` in a macro body resolves at the call site. That is still a module path,
          through which no generic parameter is reachable.
      - Every other receiver is refused, the owner's included:
        - `Self::for_test` and `<Self>::for_test`, in any impl. An owner names its own type instead.
        - An unrooted module path (`test_doubles::LbAdapterFixture::for_test`). That also covers a generic parameter
          (`P::…`, `_P::…`, `p::…`, with or without attributes) and a type segment (`T::…`).
        - An associated-type route (`<<Option<Ty> as IntoIterator>::Item>::for_test`, `<T::Item>::for_test`).
        - A path after a `>` closing a qualified path (`<W<Ty> as Pick>::LbAdapterFixture::for_test`), a `$` or a
          non-ASCII byte.
        - A method call.
      - Recorded, fail closed: a leading `::` after a keyword (`return ::krate::…`) reads the keyword as a segment and
        is refused. No real-tree site has it.
      - Also recorded, fail closed (§8.9), in the owner's product code: `$crate::…::Own::ctor` in the owner's own macro
        (the root follows `$`); `a * Own::ctor()`, `a + Own::ctor()` and `*Own::ctor()`; and an attribute on an
        expression statement, `#[allow(x)] Own::ctor(..);`. No real-tree site has any of them. The one owner
        product-code call, the agent's serve.rs, follows `=>`.
      - In test code the type-named routes still decide. So a package's test code can still reach a dev-only
        constructor through an associated-type route, whether or not the package holds a grant. That is a stated
        limit: test code never enters a release build, because the feature seal keeps the constructor out of every
        artifact.
      - Kernel-only constructors (`mint`, `with_resolved`, `new`) have no such rule. Their associated-type routes are a
        stated limit there, which the `&MintToken` parameter (CT-WS-62) closes structurally.
      - The test-PKI constructor `BedCa::new` is named `new`, so the name rule skips it. Its associated-type routes in
        a grantee's product code (lb, storage) are a stated limit that predates 0.62 (/check-your-plan MED-2 on
        6002f7fc). What closes them is the feature seal: `bed-test-pki` only on the grantees' dev edges, and
        `xtask dist` refusing it in every artifact (INV-WS-15), so no release build compiles such a call.
    - `use …::Ty::{self as X}` is a rename, also after an inner group (`{{}, self as X}`).
    - In a grantee's dev-target or test-only file, where the constructor is allowed on every route, a dev-only type
      named only inside the generic arguments of an alias's readable path is no rename
      (`type FxHost = MetaHost<&'static LbAdapterFixture>;`). A `use … as`, an alias whose path, own generics or
      qualified-path right-hand side names the type, and an unreadable alias are still renames there.
    - Alias, `macro_rules!` and macro-invocation names may be non-ASCII (`type Ä = …;`), as rustc accepts.
  - **Recorded, and closed elsewhere.** The `TypedId::generate` routes' `use … as` rename check reads ASCII names
    only, so `use …::CommitId as ÄStore;` followed by `ÄStore::generate(e)` passes it. That is on main before 0.62
    (/check-security MED-1 on 251c0683). The `&MintToken` parameter of 0.66 closes it structurally, with no name
    involved.
  - **What the scans still cannot read: no source text names the type.**
    - The output of a procedural macro or a build script.
    - An identifier assembled from pieces by the `paste` crate when the pieces never meet in an alias. `paste` is not in
      `Cargo.lock`, and adding it is a dependency-policy change.
    - The registry kinds of `TypedId::generate` are not in the body rule. The type-macro limit above stays for them,
      and the `&MintToken` seal (0.66) closes it structurally.
    - An owner's own type name bound, in the owner itself, to a projection that no scanned text names
      (`type LbAdapterFixture = <X as T>::Scope;` in CP-019). None exists in the tree. The feature seal keeps any such
      call out of every artifact.
    - Another owner crate re-exporting a sealed type under this owner's row name (`pub use
      authority::MetadataScope as LbAdapterFixture;` in nv-stx-metadata, then `use nv_stx_metadata::LbAdapterFixture;`
      and a bare `LbAdapterFixture::for_test`, or `::nv_stx_metadata::LbAdapterFixture::for_test`, in CP-019). Owners
      are exempt from the rename rule, and the own receiver is matched by name (/check-security N3 on da4ef141). It
      needs an edit in a second owner crate, and the feature seal keeps it out of every artifact. (The §8.7 limit "a
      parameter declared in the file that `include!`s the call" is gone with the parameter set in §8.8.)
    - A bare own name is matched by its spelling, so the owner can shadow it (/check-security N5 and /check-your-work
      advisory 4 on ccee27b4). The shadowing name can be:
      - a generic parameter (`fn f<LbAdapterFixture: Mk>()`);
      - a `use other::Mk as LbAdapterFixture;`;
      - an `extern crate x as LbAdapterFixture;`.

      Each needs a trait or crate-root function named like the constructor that reaches a sealed type. None exists,
      and writing one is an edit in the sealed type's owner crate, the same precondition as N3. The feature seal
      keeps it out of every artifact.
    - A function-like proc macro that re-parses its input is outside any text scan (though a sealed name in its
      arguments still meets the macro-argument rule, see "The limit, stated" below). It can join a `:` written in a
      macro body to a `:` the invocation supplies, giving `::`. An attribute macro can do the same through its own
      arguments: rustc parses the annotated item first, never the attribute's arguments. `tracing::instrument`'s
      `fields(x = <expr>)` is one such argument (/check-your-work HIGH-1 on 43188b85). The feature seal covers both.
  - **The limit, stated (XO ruling, 5 November 2026; the two-strike rule on #644).** The owner-receiver rule is a text
    scan, and a text scan cannot see a path that macro expansion builds. Gate round after gate round found a new way to
    make text look like the owner's receiver:
    - `Self` and generic parameters (plan §8.3-§8.7);
    - repetitions and metavariables (§8.9);
    - a function-like proc macro that joins a written `:` to a supplied one. `futures::join!(async { $s
      $c:LbAdapterFixture::for_test(4) })`, invoked as `k4!(P :=)`, compiles as `P::LbAdapterFixture::for_test`, and
      the owner-receiver rule accepts it (plan check MED-1 on 9bce625a). `check-layers` still refuses that exact
      shape, because the sealed name passes through `join!`'s arguments, which the macro-argument rule reads
      (/check-your-work advisory on 43188b85);
    - an attribute macro's arguments, which the macro-argument rule does not read (it matches `name!` invocations
      only). There the owner-receiver rule accepts `$c:Own::ctor` as in the function-like case. In CP-019,
      `#[tracing::instrument(fields(x = P $c:LbAdapterFixture::for_test(4)))]` in a `macro_rules!` body invoked with
      `:=` compiles, and `check-layers` reports nothing (/check-your-work HIGH-1 on 43188b85). CP-019 reaches
      `tracing-attributes` through tikv-client and tonic. The route is open to the owner's own row type only: the
      dev-only name rule still reads attribute arguments, so a non-owner's, and the owner's without the `:` join, are
      refused (/check-your-work M-1 on 009874281).

    Further gaps the scan does not close:
    - **An own name in a macro invocation's arguments** (`k!(P, LbAdapterFixture::for_test(x))` with the body `$p ::
      $($r)*`). The owner-receiver rule never sees the prefix there. The separate macro-argument rule refuses a sealed
      name passed to a non-std macro (/check-your-work advisory on 9bce625a).
    - **Test regions found by attribute position.** The scans' test regions come from `cfg_test_spans`, which accepts
      `#[cfg(test)]` in any position. So a `#[cfg(test)]` on a struct field, an enum variant or a match arm makes the
      next `{` read as test code, and a product function that opens there escapes every name rule. This is older than
      0.62 (/check-security MED-1 on 9bce625a) and is fixed in a separate PR (SEAM-01 0.73).
    - **N3 and N5**, above.

    **The guarantee is the `test-doubles` feature seal:** `[mint.dev-only]` dev-dependency edges, with `xtask dist`
    refusing the feature in every artifact (INV-WS-15). The owners' dependency sets are not part of it: CP-019 already
    reaches a re-parsing attribute macro. `check-layers`' name and receiver rules are defence in depth. A
    compiler-enforced boundary for owner test constructors in product code is being researched (XO, after #644).
    Until it lands, no further token rule is added to this scan.
    - Older than 0.62: a `#[path]` spelled with `./` (`#[path = "./x.rs"]`) beside a `#[cfg(test)]` `#[path]` to the
      same file makes the scans read that file as test-only, because include paths are compared unnormalised
      (/check-security LOW-B on 13291be7). It is recorded for a follow-up, and the feature seal keeps it out of
      release builds.
  - **Evidence.** The `check-layers` probe matrix (base 7a887ea1, head 6403e16c, fixed) is in the 0.62 manifest.
    - Every shape tested now has at least one finding.
    - The generic default, the type macro, the pasted keyword, the qualified associated value and the pasted name
      escaped at both base and head.
- **Names that shadow** (nv-stx7's MED-1 on #614: `fn draw<Agent: Issuer, RequestKind: IssuedBy<Agent>>(e) {
  ids::mint::<Agent, RequestKind>(e) }` called as `draw::<Lb, ScopedCapabilityKind>`, `fn gen_any<NodeKind:
  IdKind>` called with `CommitKind`, and a kernel `pub fn probe<Storage: Issuer, K: IssuedBy<Storage>>` all compiled
  and passed, since the scans compare names). Refused in every package but `nv-stx-types` and in every kernel file,
  `src/ids.rs` included: a generic parameter of a `fn`, `struct`, `enum`, `union`, `trait`, `type` (a generic
  associated type too), `impl<…>` or `for<…>` named `TypedId`, a DM registry alias or kind marker, or an issuer marker
  (`Lb`, `Agent`, `Kms`, `Storage`), and one whose name a macro pastes (`fn f<$g: IdKind>`); a `type` (free alias, or
  associated type in a trait or impl) named `TypedId`, a kind marker or the package's own marker, or whose name a
  macro pastes; and a free alias named a registry alias. A where-clause declares no name, so these cover it. The
  list is read with its brackets (`X: Into<[u8; 1]>`, `C<{ 1 }>`, `F: Fn(A, B)` are one parameter each) and with a
  parameter's attributes stripped (`#[cfg(all())] Agent` names `Agent`); a list or a parameter the scan cannot read
  (`impl<$($k: IdKind),*>`, an unclosed attribute) is refused, fail closed (/check-security MED-1a/b on #614). An
  associated type may take a registry alias's name (SEAM-13's `IdentityTypes::NodeId`), because `T::NodeId::generate`
  is refused as an associated type and a bare alias never names one; another service's marker as a type name opens
  nothing, since an `ids::mint` site must name its own marker (nv-stx-lb's test `type Storage = …` passes).
- **The nested-macro dollar escape** (/check-security's MED-1 on #614: `macro_rules! outer { ($d:tt) => {
  macro_rules! inner { ($d a:ident; $d e:expr) => { $d a :: generate($d e) } } } } outer!($);` reads `$d a` where
  rustc emits `$a`). Refused: a `macro_rules!` defined inside another's body, a `$` outside every `macro_rules!` body
  (a token passed into a macro, `outer!($)`), and a `$` inside one that starts no metavariable or repetition.

Not refused, because the expansion names another item: `$x::` before a literal last segment (`$t::default()`), a
literal qualifier other than those above before a pasted one (`EventClass::$v`, `BufferClassTag::$tag`), `Self::$v`
in an inherent `impl $name` (rustc admits one only for a type of the defining crate), and `$crate::`.

**Limits, stated** [PROPOSED]. The scans read first-party source text: (a) a procedural macro's output is never read,
and a proc macro can build any identifier from strings. The one first-party proc-macro crate is
`nv-stx-plugin-sdk-macros`; third-party proc macros are listed in `dependency-policy.toml` `[proc-macros]`, and
adding one is a reviewed dependency change. (b) A third-party `macro_rules!` body is not read either: a dependency
macro that emits `$t::generate` would pass when invoked as `call!(CommitId)`, and no rule refuses registry names among
macro arguments, because the real tree passes them (`test_id!` in nv-stx-metadata, openraft's `declare_raft_types!`).
No crate in today's graph has been audited for such a macro. (c) Text heuristics are not rustc's lexer: a form that
neither the strip nor these rules model can still hide a name. Each fix is a new rule with a two-sided test, never a
proof of completeness. (d) The INV-WS-40 scans walk the `.rs` files under `src/`, `tests/`, `benches/` and `examples/`;
each other target root with its `mod x;` tree; and every `include!`/`#[path]` target with its own `mod x;` tree,
recursively. A `mod x;` resolves as rustc resolves it: beside a target root, a `mod.rs`, a `#[path]` target or an
`include!`d file (rustc treats the last two as mod-rs files), under `<stem>/` beside any other file, and below the name
of each enclosing inline module (/check-security MED-2 x6p and x7 on #614; the probe tree's `cargo check` compiled
exactly the files this rule names). Only a plain `#[path = …]` moves a child; under `cfg_attr(…, path = …)` both the
default file and the path target are read, since the predicate picks one, and another attribute (a lint name such as
`clippy::path_buf_push_overwrite`) moves nothing. A `mod $n;` whose name a macro pastes, in a reached file or a target
tree outside the walked directories, is refused, fail closed (/check-your-work on #614: rustc compiled all three
probes). A declared module with no file is skipped (cfg-stripped, or a rustc error). Inside
the walked directories a file's kind comes from its directory and from `#[cfg(test)] mod x;` declarations, not from the
module tree (nv-stx7's report); a `mod x;` child of a reached file is read under its includer's kind. (e) The seals are a provenance rule, not a type
boundary: `TypedId::from_bytes`, `parse_text`, `FromStr` and serde build a value of any kind in every crate, and a
local type named after a kind marker with its own `IdKind` impl makes a distinct `TypedId<Local>`. An ID is never
proof of ownership (SEAM-02 §3.2, INV-DM-03, INV-DM-20): authority checks resolve it under its owner, so a decoded or
forged-kind ID gains nothing a client-supplied one would not. (f) `src/ids.rs` is exempt from the funnel's own scans
and the token-paste rule as a whole file; only its shape (one `pub fn mint`, one draw, the name `mint` once) and the shadowing rule read it.
(g) The `[mint.kernel-kinds]` rows and the kernel's `issued_by!` sets agree only transitively: each is compared with
SEAM-02 §3.2 by the same substring reading of the "Issued by" cell (`kernel`, the package name), in unit tests, while
`check-layers` checks the rows' shape at run time; a cell such as "never nv-stx-lb" would read as a grant (nv-stx7's
L4 on #614, a recorded follow-up).

`nv-stx-console`, which links no kernel, draws the IDs it issues itself through its `[mint.kinds]` entry: shared kinds (`RequestId` 0x0016 for its own requests and channel requests, `OperationId` 0x0017 for console-side operations, `DevSessionId` 0x001D in its PDK role) and SEAM-13's `EnrollmentGrantId` 0x00E8, besides the CON range. Providers named as issuers in the SEAM-02
registry (for example CP-012, CP-013, CP-014, CP-023) cannot depend on the kernel (§3.3), so they receive IDs
only through a kernel allocation capability and never enable a mint feature; `nv-stx-metadata` and CP-019 store
kernel-minted IDs and never draw one (SEAM-03 INV-MD-59) [PROPOSED]. This allowlist applies the mint-feature
part of SEAM-02 OD-DM-17 at its recommended default (c), the per-kind allowlist: `nv-stx-kernel` for every
kind, and `nv-stx-verifier` and `nv-stx-console`, which link no kernel (§3.6), only for the kinds the SEAM-02
registry names them as issuer of. In every OD-DM-17 option SEAM-03 returns an unminted `VersionRecordView`
that the kernel mints after the ownership check. Mint sealing is defence in depth inside the trusted computing
base, not a substitute for process isolation of untrusted plugins [ARCH] (MVP §4 L312).

### 3.6 Artifacts and linkage plan

`link-mode` values [PROPOSED]: `static` (linked into the matching-build service binary), `cdylib` (an
independently loaded module behind the versioned C ABI) and `process` (its own supervised binary using
typed dispatch). Static linking of trusted Rust providers is permitted only into a release built with the
matching toolchain and lockfile [ARCH] (MVP §4 L304; MKT §5 L184; DIST §1 L23). Independently loaded native
modules require the explicitly versioned C ABI [ARCH] (MVP §4 L304). The per-provider choice is SEAM-16's
decision (OD-WS-04); the defaults below are this seam's proposal.

| Artifact (binary) | Built from | First-party crates linked | Default linked providers | Ships in (SEAM-19) |
|---|---|---|---|---|
| `nv-stx-agent` | `services/nv-stx-agent` | runtime, kernel (default), auth, identity, package, mgmt-api, console-proto, extension-api (module `provider_channel` only: the `nvpv/1` codec for provider processes such as CP-023, authentication providers and SEAM-26 adapters; SEAM-16 §3.1; the binary-content checks of INV-WS-09 still apply), metadata (`InfraCatalog`/`AdminDomain` client types only, SEAM-03 §3.2; no `tikv-client`), kms-proto (module `admin` types only, for the SCC `KmsAdmin` relay on a KMS card; SEAM-22 §3.1, OD-KMS-01; never `nv-stx-kms-core`), platform (SEAM-26 §3.1), config, telemetry, topology, net, admission, types (since 0.29 feature `mint-ids`, `TypedId::generate` for its SEAM-02 §3.2 issuer kinds only: `NodeId` 0x0010 at activation, since 0.63 `AuditEventId` 0x00A3 for its J1 audit records and, since 0.52, `PrincipalId` 0x000F, `CredentialId` 0x0018, `EnrollmentClaimId` 0x001B and `RealmId` 0x00D0 for the node activation claim and the first node administrator; the feature adds no crate), errors, journal (since 0.48: the NVJ1 codec and recovery scan of the host journal, and the reader of the core updater's step journal, SEAM-19 §3.18.3, §3.20; [PROPOSED], nv-stx ruling, 3 November 2026) | none, ever [ARCH] (MVP §20 L1416; CPD L31; CPD §1 L45; DIST §1 L23) | Core-only package [ARCH] (MVP §3 L183) |
| `nv-stx-helper` | bin target of `services/nv-stx-agent` (`src/bin/nv-stx-helper.rs`, SEAM-19 §3.2) | runtime, config, package, types, errors, journal (since 0.48: the core updater's step-journal writer `append_step`, SEAM-19 §3.18.3; [PROPOSED], nv-stx ruling, 3 November 2026) | none, ever [ARCH] (MVP §20 L1416) | Core-only package; lazily launched trusted host updater [ARCH] (ADMIN §1.1 L38), binary and units [PROPOSED] (SEAM-19 OD-DEP-04) |
| `nv-stxctl` | `tools/nv-stxctl` | mgmt-api (`client`), identity (TLS client), config, types, errors | none | Core-only package and workstation PDK [ARCH] small CLI in the core-only package, local console and remote CLI (MVP §3 L183; MVP §3 L173) |
| `nv-stx-lb` | `services/nv-stx-lb` | runtime, kernel (`keys`, `buffers`), extension (feature `gate` only, SEAM-16 OD-EXT-04), extension-api, rpc, mgmt-api (SCC message types and the `nv-stx.mgmt-handler.v1` `dispatch` bodies, to answer SEAM-17 §3.2.1 `ProductDispatch(S3Adapter)` for the linked CP-021), s3, auth, identity, net, transport, topology, metadata (read-only adapter trait, SEAM-03), locks (trusted-time evaluator and `TrustedTime` for SigV4 skew and presigned expiry, SEAM-06 OD-LK-08, SEAM-07 OD-S3-23), admission, kms-client, billing (request counting and counter checkpoints through kernel `resources` and CP-021 classification, SEAM-25), telemetry, config, types, errors | `static`: CP-021, CP-018, CP-013, CP-015; `nv-stx-fabric-transport` only under the off-by-default feature `provider-fabric` (0.16; SEAM-10 §3.24) | Data-service release |
| `nv-stx-storage` | `services/nv-stx-storage` | runtime, kernel (all), object-io, extension, extension-api, rpc, mgmt-api (SCC message types and `dispatch` bodies, to answer SEAM-17 §3.2.1 `ProductDispatch(Authorization)`/`(Metadata)`, including SEAM-14 `internal.auz.evaluate`, for the linked CP-018 and CP-019), transport, metadata, encoded-store, locks, topology, admission, kms-client, backup, billing (lifecycle evidence capture in kernel `resources` and broker `MeterCounterSet` in `nv-stx-extension`, SEAM-25; SEAM-16 §3.25), telemetry, config, auth, identity, net, types, errors | `static`: CP-014, CP-019, CP-013, CP-015, CP-016, CP-017, CP-018 (authorization re-evaluated at publication, SEAM-14 §3.8, §3.11; `static` per SEAM-16 §3.19.3); CP-009..CP-012 per OD-WS-04 (SEAM-16 OD-EXT-03 recommends `cdylib`, loaded only when selected); `nv-stx-fabric-transport` only under the off-by-default feature `provider-fabric` (0.16; SEAM-10 §3.24) | Data-service release |
| `nv-stx-kms` | `services/nv-stx-kms` | runtime, kms-core, kms-proto, identity, net, admission, telemetry, config, kernel (default), types, errors | `static`: CP-022 | KMS release |
| `nv-stx-console` | `services/nv-stx-console` | runtime, console-proto, package, mgmt-api (incl. `dev`), auth (the console runs its own broker instance for console administrators, SEAM-14), identity, net, telemetry, config, types (feature `mint-ids` for 0x0016, 0x0017, 0x001D, the CON kinds 0x00C0-0x00CF and 0x00E8 only, §3.5), errors | none | Console release and PDK |
| `nv-stx-verifier` | `services/nv-stx-verifier` | runtime, identity (feature `verifier`, SEAM-13 §3.2, and the `nvid/1` verifier RPC codec, §3.4), mgmt-api, net, telemetry, config, types (feature `mint-ids` for 0x0019 and 0x00E0-0x00E7 only, §3.5), errors; the verifier journal consensus library (SEAM-13 OD-ID-03, §3.14); no `nv-stx-rpc` (SEAM-08 `nvrpc/1` only); (0.50) the attestation providers `nv-stx-attest-tpm` and `nv-stx-attest-bf3`, each only as an optional edge under the feature `provider-attest-tpm` (in `generic`) or `provider-attest-bf3` (in `default`), with the provider's `verify` feature (R2, INV-WS-60; SEAM-16 §3.19.6; `layers.toml` `[artifacts]`); `--no-default-features` is the zero-provider verifier | `static`: `nv-stx-attest-bf3` (default, the `bluefield` build); `nv-stx-attest-tpm` only under `generic` (the `generic-host` build); none with `--no-default-features` (0.50) | Verifier release |
| Provider processes | `providers/cp-023-admin` (`process`, [ARCH] typed dispatch across the host process boundary, CPD §1 L45), `cp-005`, `cp-006`, `cp-020`, `authn-reference` and future NVIDIA adapter providers (`process`, [PROPOSED], aligned with SEAM-16 §3.19.3) | the provider crate, runtime, provider-sdk | - | Provider packages |
| Plugin workers | `plugins/*` | `nv-stx-plugin-sdk` (+ `-rt`, `-macros`) | - | Plugin packages [ARCH] (MKT §5 L169) |
| `nv-stx-plugin`, `nv-stx-pdk-mcp` | `tools/*` | mgmt-api (`client`, `dev`), package, errors and build (`nv-stx-plugin` only), config | - | Workstation PDK [ARCH] (PDE §4 L72); `errors` for the SEAM-20 §3.26 exit codes and the registered kinds of DEP codes [PROPOSED]; `build` (0.15) so that `pack` runs the §3.16 pipeline itself, never a second one [PROPOSED] |

Release builds of each artifact are separate Cargo invocations (`cargo build --locked --release -p <pkg>
--target aarch64-unknown-linux-gnu`, with `--bin nv-stx-helper` for the helper), never `--workspace`, because
Cargo unifies features across all packages built in one invocation and would otherwise compile kernel
`object`/`buffers` code into the core-only binaries [PROPOSED]. The helper shares the `nv-stx-agent` package
manifest, so its own linked artifact, not the manifest, is what INV-WS-09 and CT-WS-07 check [PROPOSED].

Since 0.21, `check-unsafe` checks the core-only rule of §3.10 on the artifact's resolved graph as `xtask dist` builds
it, never on the manifest closure [PROPOSED] (owner ruling, nv-stx, 2 November 2026):
- **One resolution per build.** Each `[core-only]` package is resolved separately for every build dist accepts for
  it (`dist::build_matrix`): one package per resolution, both server triples, each deployment profile, with the
  features dist passes (the `generic` set for `generic-host`). The `cargo tree` arguments are dist's own
  (`nv_stx_build::pipeline::tree_args`).
- **Optional edges.** An optional first-party edge counts only when the resolved features enable it. The manifest
  closure counted every optional edge, so a kernel feature the agent never enables made the agent fail.
- **Features added at build time.** A binary build with extra `--features` is checked on its real graph by dist's
  graph gate, which applies the same predicate. An example build is not, because it is never packaged (INV-WS-50).
- **Fail-closed.** A resolution failure, or a graph without the package, is a finding.
- **The guard.** The check is only as true as "one package per Cargo invocation", so a test guards dist's argument
  lists (exactly one `-p`, no `--workspace`, `--all` or `--exclude`).
- **Assumption.** No first-party manifest has a `[target.*]` dependency table. A workstation-only triple therefore
  adds no first-party edge that the two server triples miss. A change that adds such a table extends the matrix in
  the same change.

Core-only binaries and provider channels [PROPOSED]:

- The card build of `nv-stxctl` never enables `nv-stx-identity/verifier`; the bootstrap-verification CLI is a
  separate workstation artifact. `xtask dist` refuses a core-only-package build of `nv-stxctl` whose resolved
  features include `nv-stx-identity/verifier` (CT-WS-36).
- The agent's `nv-stx-extension-api` edge exists for the `provider_channel` module only. If the agent artifact's
  unsafe/FFI inventory then lists first-party unsafe (for example `nv-stx-transport::buffer::raw` reached through
  `nv-stx-extension-api` → `nv-stx-transport`), which §3.10 does not permit in core-only artifacts, the module
  moves to `nv-stx-package`, as SEAM-16 §3.1 already provides.
- `nv-stx-lb` links `nv-stx-extension` with feature `gate` only; `nv-stx-storage` links feature `full`. Both
  artifacts therefore carry the `sandbox::spawn` allowlisted module (§3.10).

Packaging inputs [ARCH]: `xtask dist` hands SEAM-19 only compiled executables, schemas and declared
dependencies by digest; it never packages a checkout, a Cargo `.crate`, an `.rlib`, a mutable build command or
a runtime package-manager fetch (PDE §5 L105; ADMIN §5.2 L196; DIST §1 L9, L23; MVP §4 L310). Console
delivery requires no new core registry client, source compiler or permanent deployment worker on the card, and
cards need no marketplace access, Cargo, build scripts or registry credentials (MVP §15 L1035; ADMIN §1.3 L72);
therefore no card artifact links a registry client or compiler [PROPOSED].

Test tooling [PROPOSED; SEAM-01 0.6]. A card tool used only by tests and benchmarks (for example the `card-guard`
wrapper, an example of `nv-stx-testkit`) is built by `xtask dist --example` with the same gates, ELF checks, debug
split and build record as an artifact, marked `artifact_kind = "example"`. It is not an artifact of the table above:
it has no `[artifacts]` row, SEAM-19 never packages it, and it reaches a card only as a run-plan artifact copied into
a scratch directory (INV-WS-50).

### 3.7 Root workspace manifest

Every setting in this sketch is [PROPOSED] unless its comment cites the architecture.

```toml
# Cargo.toml (workspace root) - sketch; exact third-party versions are pinned at M0 (OD-WS-01, §3.14)
[workspace]
resolver = "3"
members = [            # explicit list: adding a crate is a reviewed root change (§13)
  "crates/nv-stx-errors", "crates/nv-stx-types", "crates/nv-stx-mint-seal", "crates/nv-stx-format", "crates/nv-stx-rpc",
  "crates/nv-stx-kms-proto", "crates/nv-stx-console-proto", "crates/nv-stx-mgmt-api",
  "crates/nv-stx-telemetry", "crates/nv-stx-config", "crates/nv-stx-billing", "crates/nv-stx-dcbor",
  "crates/nv-stx-metadata", "crates/nv-stx-encoded-store", "crates/nv-stx-locks", "crates/nv-stx-s3",
  "crates/nv-stx-transport", "crates/nv-stx-topology", "crates/nv-stx-net", "crates/nv-stx-identity",
  "crates/nv-stx-auth", "crates/nv-stx-kms-client", "crates/nv-stx-admission",
  "crates/nv-stx-extension-api", "crates/nv-stx-package", "crates/nv-stx-backup", "crates/nv-stx-platform",
  "crates/nv-stx-provider-sdk", "crates/nv-stx-journal", "crates/nv-stx-nvidia-sys", "crates/nv-stx-nvidia", "crates/nv-stx-kernel",
  "crates/nv-stx-object-io", "crates/nv-stx-extension", "crates/nv-stx-runtime", "crates/nv-stx-kms-core",
  "crates/nv-stx-plugin-sdk", "crates/nv-stx-plugin-sdk-rt", "crates/nv-stx-plugin-sdk-macros",
  "crates/nv-stx-testkit", "crates/nv-stx-alloc-count",
  "services/nv-stx-agent", "services/nv-stx-lb", "services/nv-stx-storage", "services/nv-stx-kms",
  "services/nv-stx-console", "services/nv-stx-verifier",
  # providers are added as their workstreams start (DEV-0: 013, 014, 018, 019, 021, 023)
  "tools/nv-stxctl", "tools/nv-stx-plugin", "tools/pdk-mcp", "tools/xtask", "tools/nv-stx-build",
  "tests/scenarios",
]
exclude = ["plugins", "fuzz"]          # nested workspaces (OD-WS-05; cargo-fuzz needs nightly)

[workspace.package]
version      = "0.1.0"                 # internal crates share one version; SDK crates override (§5)
edition      = "2024"
rust-version = "1.98"                  # equal to rust-toolchain.toml 1.98.1 (OD-WS-01, closed 1 Nov 2026)
publish      = false

[workspace.dependencies]
nv-stx-errors = { path = "crates/nv-stx-errors", version = "=0.1.0" }
nv-stx-types  = { path = "crates/nv-stx-types",  version = "=0.1.0" }
# ... one line per first-party crate ...
# security-critical third-party crates use exact "=" pins so `cargo update` cannot move them silently:
aws-lc-rs    = { version = "=1.18.2", default-features = false, features = ["aws-lc-sys", "alloc"] }  # MVP §10 L720
rustls       = { version = "=0.23.46", default-features = false, features = ["std", "aws_lc_rs"] }   # aws-lc-rs provider only (§3.14)
# pins and feature sets: WP-M0-10 notes §1-§1.1 (PLANS/implementation/notes/WP-M0-10-crypto-tls-pins-and-test-plan.md)
tikv-client  = { version = "=<M0>" }                              # MVP §6 L395; CP-019 only
cryptoki     = { version = "=<M0, >= 0.12.1>" }                   # MVP §10 L734; CP-022 only
tokio        = { version = "1", default-features = false }
serde        = { version = "1", features = ["derive"] }
thiserror    = "2"
tracing      = "0.1"

[workspace.lints.rust]
unsafe_code            = "deny"        # crate roots add #![forbid(unsafe_code)] unless allowlisted (§3.10)
unsafe_op_in_unsafe_fn = "deny"
rust_2018_idioms       = { level = "deny", priority = -1 }
unreachable_pub        = "warn"
unused_must_use        = "deny"
unexpected_cfgs        = { level = "deny", check-cfg = ["cfg(fuzzing)"] }   # set by cargo-fuzz for fuzz/ targets

[workspace.lints.clippy]
undocumented_unsafe_blocks    = "deny"   # every unsafe block has // SAFETY: (MVP §4 L292)
multiple_unsafe_ops_per_block = "deny"
missing_safety_doc            = "deny"
unwrap_used                   = "deny"   # allowed in tests via clippy.toml
expect_used                   = "deny"
panic                         = "deny"
todo                          = "deny"
unimplemented                 = "deny"
dbg_macro                     = "deny"
print_stdout                  = "deny"   # libraries log through nv-stx-telemetry; tools allow locally
print_stderr                  = "deny"
await_holding_lock            = "deny"
mem_forget                    = "deny"
large_futures                 = "warn"

[profile.dev]
opt-level = 0
debug     = "full"
panic     = "unwind"
[profile.dev.package."*"]
opt-level = 2                          # third-party crates (crypto, codecs) stay usable in card debug builds

[profile.release]
opt-level        = 3
lto              = "thin"
codegen-units    = 1                   # determinism and size; measured in M0
debug            = "full"              # extracted to .debug files by xtask dist (§3.16)
strip            = "none"
panic            = "unwind"            # policy in §3.12 (OD-WS-07)
overflow-checks  = true                # untrusted lengths; cost measured in M0 (OD-WS-13)
incremental      = false

[profile.bench]
inherits = "release"
```

Every member manifest uses `version.workspace = true` (except SDK crates, §5), `edition.workspace = true`,
`rust-version.workspace = true`, `[lints] workspace = true` and `[package.metadata.nv-stx]` [PROPOSED].
`[patch]` sections, git dependencies and path dependencies outside the repository are forbidden in the root
and nested workspaces [PROPOSED]. A path dependency into `vendor/rust/` is third-party, not first-party, and is
allowed only for a crate registered in `schemas/workspace/vendored.toml` (§3.14 "Vendored third-party source",
INV-WS-51); the root `exclude` lists `vendor` so no vendored crate becomes a member [PROPOSED].

### 3.8 Crate metadata and seam tags

Every crate declares (brief section 4 convention, extended here) [PROPOSED]:

```toml
# crates/nv-stx-metadata/Cargo.toml
[package.metadata.nv-stx]
seams-owned    = ["SEAM-03"]                  # must be [] for services, providers, plugins, tools and nv-stx-kernel (§3.2); they list the seams they implement in seams-consumed
seams-consumed = ["SEAM-02", "SEAM-20"]
layer          = "contract"                   # base|codec|contract|native|kernel|engine|provider|plugin-sdk|plugin|service|tool|test
role           = "library"                    # library|service|provider|plugin|tool|proc-macro|test-harness|build-tool
unsafe-policy  = "forbid"                     # forbid|restricted|native
unsafe-modules = []                           # required and non-empty when restricted; must match unsafe-allowlist.toml
targets        = ["portable"]                 # card|portable|ws
owner          = "identity-metadata"          # CPD §5 workstream
# providers and plugins only:
# cp        = "CP-019"
# link-mode = "static"                        # static|cdylib|process (OD-WS-04)
```

```rust
// tools/xtask/src/metadata.rs - deserialised from `cargo metadata`; unknown keys are rejected
#[derive(serde::Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NvStxCrateMetadata {
    pub seams_owned: Vec<SeamId>,          // "SEAM-NN", must exist in schemas/workspace/seam-catalogue.toml
    pub seams_consumed: Vec<SeamId>,
    pub layer: Layer,
    pub role: Role,
    pub unsafe_policy: UnsafePolicy,
    #[serde(default)] pub unsafe_modules: Vec<String>,
    pub targets: Vec<TargetClass>,
    pub owner: Workstream,                 // framework|processing|backup|observability|codecs|
                                           // storage-transport|identity-metadata|protocol-key|admin-billing (§3.2)
    #[serde(default)] pub cp: Option<CpId>,          // "CP-001".."CP-023"
    #[serde(default)] pub link_mode: Option<LinkMode>,
}
pub enum Layer { Base, Codec, Contract, Native, Kernel, Engine, Provider, PluginSdk, Plugin, Service, Tool, Test }
pub enum UnsafePolicy { Forbid, Restricted, Native }
pub enum TargetClass { Card, Portable, Ws }
pub enum LinkMode { Static, Cdylib, Process }
```

Version constant in every owning crate [PROPOSED, brief §4]:

```rust
/// Version of the seam document this crate implements (PLANS/architecture/seams/SEAM-03-metadata-store.md).
pub const SEAM_VERSION: &str = "0.1";
// A crate owning two seams (nv-stx-package) keeps the brief §4 constant for the first seam in its
// `seams-owned` list and additionally lists every owned seam:
pub const SEAM_VERSIONS: &[(&str, &str)] = &[("SEAM-16", "0.2"), ("SEAM-19", "0.1")];
```

Enforcement-point comment, one line, grep-able [PROPOSED, brief §4]. A site whose code embodies the recommended
default of an open decision also names that OD, after the invariant, or names the OD alone when no invariant
covers the site yet [PROPOSED; implements operator decision, 31 October 2026 (D20): code embodying an M0
recommended default is tagged with the OD ID, and the defaults are confirmed at the M0 freeze]:

```rust
// SEAM-03 INV-MD-04: namespace prefix derived from authenticated context, never from the request
// SEAM-01 INV-WS-26 OD-WS-17: HarnessFailure stays a separate class with NO DATA weight (default (a))
// SEAM-01 OD-WS-07: unwind with fail-stop scopes and aborting workers (default (a), §3.12)
```

Grammar `// SEAM-NN [INV-<CODE>-NN ][OD-<CODE>-NN]: text`: at least one ID, the INV ID first. Regex checked by
`cargo xtask check-seams`:
`//\s*SEAM-(\d{2})\s+(?:(INV-[A-Z0-9]+-\d{2})(?:\s+(OD-[A-Z0-9]+-\d{2}))?|(OD-[A-Z0-9]+-\d{2})):\s+\S` (the
code class admits digits because SEAM-07's code is `S3`; CT-WS-34). The seam number and the code of every ID in
the tag must agree with the catalogue; a site that also embodies another seam's decision carries a second tag
line under that seam's number. The invariant ID must exist in the seam document's §4 and the OD ID in its §12
rows, and neither may be "Retired" (CT-WS-38). A tag may name a closed OD: `cargo xtask check-seams --od-report`
lists every OD-tagged site with its OD's state (§3.21), and the change that closes an OD changes or retags the
listed sites (§13) [PROPOSED]. `check-seams` also
rejects a non-empty `seams-owned` on a crate whose `role` is `service`, `provider`, `plugin` or `tool`, or on
`nv-stx-kernel`; the `build-tool` and `test-harness` packages (`xtask`, `nv-stx-scenarios`,
`nv-stx-testkit`) carry SEAM-01 as §3.2 lists [PROPOSED]. Conformance tests are named `ct_<code>_<nn>_<slug>` (for example
`ct_ws_07_core_binaries_exclude_providers`) and their evidence records carry the CT ID [PROPOSED].

`schemas/workspace/seam-catalogue.toml` [PROPOSED]:

```toml
[[seam]]
id      = "SEAM-01"
slug    = "workspace-crates"
code    = "WS"
version = "0.1"
doc     = "PLANS/architecture/seams/SEAM-01-workspace-crates.md"
skill   = ".claude/skills/nv-stx-seam-workspace-crates/SKILL.md"
# ... SEAM-02 .. SEAM-26, append-only
```

### 3.9 Feature flag policy

| Rule | Tag |
|---|---|
| Features are additive; enabling a feature never removes a check or changes a security outcome | [PROPOSED] |
| Feature-gated code and dependencies are checked like default ones (SEAM-01 0.9, CT-WS-47): `check-deps` reads the all-features `cargo metadata`, so classes, `[build-scripts]`, `[proc-macros]`, `[native]` and vendored-crate checks cover crates only a feature pulls in; `deny.toml` (and `fuzz/deny.toml`) set `[graph] all-features = true`, so cargo-deny's advisories, bans, licences and sources cover them; and `xtask ci` lints every first-party package that declares `[features]` with `--all-features`, and (0.26) runs their tests with `--all-features` too, over the same list. Before 0.26 a test behind a feature no workspace member enables (`nv-stx-identity`'s `verify-tpm` and `verify-bf3`: CT-ID-58, the `tpm2` and `bf3` unit tests) was linted but never run by ci. Before 0.9 the 71 third-party packages reachable only through features (CP-020 `quic`'s QUIC/WebTransport stack among them) escaped all three | [PROPOSED] |
| Development mode is a runtime, card-local state of one artifact format, never a Cargo feature; signature status is an admission policy | [ARCH] (DIST §1 L17; PDE §5 L107; MVP §23 L1748) |
| Forbidden feature names anywhere: `insecure*`, `no-verify*`, `skip-*`, `allow-unsigned*`, `dev-mode`, `disable-auth*`, `fake-*` | [PROPOSED] |
| `test-doubles`: deterministic doubles and test adapters, only reachable through `[dev-dependencies]`; never in a release artifact's resolved feature set; a test adapter is never named or labelled a TEE and claims no confidential assurance | [ARCH] doubles confined to unit fixtures (MKT §11 L553; MKT §9 L418; CPD §5 L187), test adapters not labelled TEEs (MVP §4 L349), [PROPOSED] mechanism |
| A feature that changes the source of facts a check reads (the agent's `bed-probe-root`, which reads the SEAM-19 §3.27 preflight facts under an injected root, 0.58) is allowed only as a sealed test feature, like `test-doubles`: a `[mint.dev-only]` row (§3.5), refused by `xtask dist` in every artifact graph, and never in `default` or a named profile feature set | [PROPOSED] (owner ruling P1, nv-stx, 4 November 2026) |
| `hazmat`, `deterministic-rng` and test-vector modes of crypto crates are never enabled in release graphs; zeroisation features are enabled and verified; randomness is OS-backed | [ARCH] (MVP §10 L724) |
| `rustcrypto-pqc` (RustCrypto `ml-kem`/`ml-dsa` behind the optional provider interface) is default off and is not a prerequisite of the default `aws-lc-rs` path; it may enter a release graph only after production admission evidence for the exact release: conformance vectors, side-channel/constant-time evaluation and independent security review | [ARCH] (MVP §10 L724); KMS crypto/PQ protocol is a CP-022 responsibility within the KMS boundary, while root custody policy and key-release authority stay on the kernel side [ARCH] (MVP §20 L1477), so the feature lives in `nv-stx-cp-022-kms-adapters` only [PROPOSED] (SEAM-22 OD-KMS-19 (b)) |
| No confidential-runtime, TEE, GPU or freshness-witness feature is enabled by default, or required, in a baseline artifact | [ARCH] (CONF §1.1 L42; CONF §1.3 L74) |
| `mint*` features are enabled only on the dependency edges that the per-feature allowlist `layers.toml` `[mint]` grants (§3.5): `nv-stx-types/mint-context` by `nv-stx-kernel` only; `nv-stx-types/mint-ids` by `nv-stx-kernel`, `services/nv-stx-verifier` (0x0019 and 0x00E0-0x00E7 only), `services/nv-stx-console` (0x0016, 0x0017, 0x001D, 0x00C0-0x00CF and 0x00E8 only) and `services/nv-stx-agent` (0x000F, 0x0010, 0x0018, 0x001B, 0x00A3 and 0x00D0 only; 0.29, 0.52, 0.63), never by `nv-stx-metadata`, CP-019 or a provider; every other `mint` feature (capabilities, buffer leases, fencing tokens) by `nv-stx-kernel` only | [PROPOSED]; matches SEAM-02 INV-DM-32 and applies SEAM-02 OD-DM-17 default (c), the per-kind allowlist |
| `nv-stx-identity` feature `verifier` (evidence parsing, reference evaluation) is enabled only by `services/nv-stx-verifier` and the workstation bootstrap-verification artifact, never by the card build of `nv-stxctl` or by a data service | [PROPOSED] (SEAM-13 §3.2; §3.6) |
| `nv-stx-extension` features `gate` (nv-stx-lb) and `full` (nv-stx-storage) | [PROPOSED] (SEAM-16 OD-EXT-04) |
| Kernel features `object`, `keys`, `buffers` (§3.5) | [PROPOSED] |
| Service features `provider-cp-NNN` enable statically linked providers (optional dependencies) | [PROPOSED] |
| `nv-stx-nvidia-sys` has no vendor feature: it carries checked-in bindgen output and a loader, never compiles the shim and needs no vendor headers. The shim `.so` is built by its own CMake build and loaded at run time from an admitted, digest-verified artifact (SEAM-10 OD-FFI-01, OD-FFI-18; OD-WS-18). When the shim is absent or rejected, every capability reports unavailable, never success, and lb/storage still start for raw storage | [PROPOSED]; never fake success [ARCH] (PDE §2 L45); core package carries no DOCA runtime [ARCH] (MVP §3 L183); signed-manifest loading, never tenant `dlopen` [ARCH] (MVP §20 L1448) |
| `nv-stx-mgmt-api` feature `client` adds the HTTP client; feature `dev` adds `/dev/v1` types | [PROPOSED] |

### 3.10 `unsafe` policy

Ordinary plugin author code uses `#![forbid(unsafe_code)]` by default [ARCH] (MVP §4 L300; MKT §5 L178;
CPD L19; PDE §5 L103; PCFG §7 L193); ordinary first-party library crates do too [PROPOSED]. Every `unsafe`
block carries a reviewed `// SAFETY:` comment recording ownership, bounds, aliasing and lifetime [ARCH]
(MVP §4 L292). Unsafe and FFI live only in system-qualified platform/native adapters and audited SDK ABI shims
[ARCH] (MKT §5 L180; PCFG §7 L193; DIST §1 L13). Any other exception is explicit, bounded and independently
system-qualified with dependency, ownership/lifetime and fault evidence, and no tenant installation, bucket
binding or bucket setting can grant it [ARCH] (MKT §5 L180; CPD L19; CPD §6 L242). The crate-level lint does
not cover transitive dependencies, so the dependency/build graph, proc macros, build scripts, native
dependencies and generated code are audited through the per-artifact inventory [ARCH] (DIST §1 L13; MKT §5
L180).

Third-party native-boundary exception, test tier only (0.33) [PROPOSED]: the DEV-0 S3 test driver's
`aws-smithy-checksums` turns on `crc-fast`'s default `ffi` feature (`#[no_mangle] extern "C"` exports and the
crate's own `unsafe` pointer handling around them; no C source and no native library, so not `[native]`) and its
`panic-handler` (compiled out under `std`). Cargo cannot turn off a feature another crate enables, and
`aws-smithy-checksums` 0.65.0 has no feature that does, so the exception holds in every build whose graph contains
the driver (`nv-stx-scenarios` test and example targets, and a workspace-wide build unified with them). It never
reaches an artifact: release builds are per package (INV-WS-09), and `check-deps` and `xtask dist` refuse `crc-fast`
with either feature in a release graph (INV-WS-59). Recorded in `dependency-policy.toml` beside the `crc-fast`
`[library]` entry and in the §3.14 AWS SDK row.

`schemas/workspace/unsafe-allowlist.toml` [PROPOSED]:

```toml
# qualification names the evidence the owning seam requires (sanitizers, fuzzing, panic/exception
# boundary tests for native code, MVP §4 L294); reviewer is a role, never a person
crate = [
  { name = "nv-stx-nvidia-sys",    policy = "native",     modules = ["*"],              owner-seam = "SEAM-10", qualification = "CT-FFI-*" },
  { name = "nv-stx-nvidia",        policy = "restricted", modules = ["ffi"],            owner-seam = "SEAM-10", qualification = "CT-FFI-*" },
  { name = "nv-stx-fabric-sys",    policy = "native",     modules = ["*"],              owner-seam = "SEAM-10", qualification = "CT-FFI-37" },
  { name = "nv-stx-fabric",        policy = "restricted", modules = ["ffi"],            owner-seam = "SEAM-10", qualification = "CT-FFI-37" },
  { name = "nv-stx-transport",     policy = "restricted", modules = ["buffer::raw"],    owner-seam = "SEAM-09", qualification = "CT-TR-*" },
  # linked into nv-stx-storage (feature full) and nv-stx-lb (feature gate, SEAM-16 OD-EXT-04); `providers::cabi` is
  # provisional (0.47) and compiled only under the non-default feature `cabi-prototype`, which no artifact enables:
  { name = "nv-stx-extension",     policy = "restricted", modules = ["sandbox::spawn", "providers::cabi"], owner-seam = "SEAM-16", qualification = "CT-EXT-*" },
  # removed when SEAM-15 OD-KEY-07 (b) moves secret_memory into nv-stx-secret-mem:
  { name = "nv-stx-kms-core",      policy = "restricted", modules = ["secret_memory"],  owner-seam = "SEAM-22", qualification = "CT-KMS-*" },
  # only if SEAM-15 OD-KEY-07 (b) is confirmed; nv-stx-kms-client itself stays forbid:
  { name = "nv-stx-secret-mem",    policy = "restricted", modules = ["arena"],          owner-seam = "SEAM-15", qualification = "CT-KEY-*, CT-KMS-*" },
  { name = "nv-stx-plugin-sdk-rt", policy = "native",     modules = ["generated"],      owner-seam = "SEAM-16", qualification = "CT-EXT-*" },
  # the single `unsafe impl RegistrableMemory` (SEAM-10 §3.1, §3.15):
  { name = "nv-stx-cp-015-nvidia-transport", policy = "restricted", modules = ["native_mem"], owner-seam = "SEAM-10", qualification = "CT-FFI-*" },
  # provisional since 0.47 (the CT-EXT-46 prototype); removed if OD-WS-04 / OD-EXT-03 selects static:
  { name = "nv-stx-provider-abi",  policy = "native",     modules = ["generated"],      owner-seam = "SEAM-16", qualification = "CT-EXT-93" },
  # (0.18) the test-only counting allocator, a single-purpose crate: T layer, dev-dependency only, never in a
  # release graph (CT-WS-56):
  { name = "nv-stx-alloc-count",   policy = "restricted", modules = ["counting"],       owner-seam = "SEAM-01", qualification = "CT-WS-56" },
]
```

Rules [PROPOSED]: a `restricted` crate sets
`#![deny(unsafe_code)]` at the root and `#[allow(unsafe_code)]` only on the listed modules; providers are
`forbid` at M0 and an exception needs an allowlist entry, the owning seam's review and qualification
evidence; the one provider exception at M0 is CP-015's `native_mem` module, which holds the single
`unsafe impl RegistrableMemory` that SEAM-10 requires (the orphan rule forbids implementing SEAM-10's
`unsafe trait` directly on the SEAM-09 allocation type, SEAM-10 §3.1, §3.15); `unsafe` in first-party code of
the core-only artifacts (`nv-stx-agent`, `nv-stx-helper`, `nv-stxctl`) is not permitted, checked on each artifact's
resolved graph as `xtask dist` builds it (§3.6, 0.21). `xtask dist` emits an unsafe/FFI inventory per artifact (first-party allowlisted modules plus
third-party crates containing `unsafe` or `links`, naming each native library they build or load, for example
AWS-LC under `aws-lc-rs` and the vendor PKCS#11 module under `cryptoki`), feeding the dependency/unsafe
inventories required by MVP §4 L314 and MKT §13 L661; production rejects undeclared unsafe/FFI (MKT §17 L741).

Mint seal and `unsafe` (0.46) [PROPOSED]: `nv-stx-mint-seal::MintToken` (SEAM-02 §3.13) is a zero-sized type with a
private field, so safe Rust outside the seal crate cannot construct one; `unsafe` could (`mem::zeroed`,
`transmute` of `()`). No allowlisted `unsafe` module names `MintToken`: `check-layers` refuses the name in the source
of every package except `nv-stx-types` (which may only re-export the type) and `nv-stx-kernel` (which holds the one
`pub(crate)` value), whatever that package's unsafe class (CT-WS-62). A forgery by type inference names no type
(`RequestContext::mint(unsafe { core::mem::zeroed() }, p)`), but it must still call a kernel-only constructor, which
the CT-WS-23 call-site scan refuses outside the kernel, so the two rules are kept together. The seal is therefore as
strong as the `forbid`/allowlist rule above, never stronger, and it is not a cryptographic boundary.

### 3.11 Lints and formatting

| File | Content | Tag |
|---|---|---|
| `[workspace.lints]` | §3.7 | [PROPOSED] |
| `clippy.toml` | `allow-unwrap-in-tests = true`, `allow-expect-in-tests = true`, `allow-panic-in-tests = true`; `disallowed-methods`: `std::time::SystemTime::now` ("SEAM-06: use the trusted time source"), `std::process::exit` ("services exit through nv-stx-runtime"), `rand::thread_rng` and its rand 0.9+ name `rand::rng` ("use OS-backed CSPRNG via aws-lc-rs", MVP §10 L724); both rand entries carry `allow-invalid = true`, because each resolves only in some rand versions and the workspace graph holds rand 0.8 and 0.10 (0.9: the 0.10 copy arrives only through cp-020's `quic` feature, and the all-features clippy step first exposed that the old entry did not resolve there); and (0.10, INV-WS-52) the six rustls 0.23 entry points that build on the process-default provider, `rustls::ClientConfig::builder`, `rustls::ClientConfig::builder_with_protocol_versions`, `rustls::ServerConfig::builder`, `rustls::ServerConfig::builder_with_protocol_versions`, `rustls::client::WebPkiServerVerifier::builder` and `rustls::server::WebPkiClientVerifier::builder` ("use `builder_with_provider(aws-lc-rs)`"); a test that exercises the process-default path on purpose lifts the ban for that one statement with `#[allow(clippy::disallowed_methods)]` and a reason (CP-019's two crypto-provider tests); and (0.11, INV-WS-53) the five calls that trust the operating system's certificate store or disable verification, `web_transport_quinn::ClientBuilder::with_system_roots`, `web_transport_quinn::ClientBuilder::dangerous`, `web_transport_quinn::DangerousClientBuilder::with_no_certificate_verification` (web-transport-quinn 0.13.2), and `quinn::ClientConfig::with_platform_verifier` and `try_with_platform_verifier` (quinn 0.11.12, which exist only with quinn's `platform-verifier` feature, so they carry `allow-invalid = true`). `impl Default for web_transport_quinn::Client` calls `with_system_roots`, but clippy cannot name a trait-impl method (measured with 1.98.1: "does not refer to a reachable function"), so `check-deps` bans it through `[first-party] banned-calls`; and (0.33, INV-WS-53) the test-only S3 driver's OS-store entry points, each `allow-invalid = true` because it resolves only where the crate is in the graph: `aws_smithy_http_client::tls::TrustStore::with_native_roots`, `aws_smithy_http_client::Builder::build_https`, `aws_smithy_http_client::ConnectorBuilder::build`, `aws_smithy_http_client::default_connector`, `hyper_rustls::HttpsConnectorBuilder::with_native_roots`, `hyper_rustls::ConfigBuilderExt::with_native_roots` and both `with_platform_verifier` (feature off). Measured on the driver: a scratch `TrustStore::empty().with_native_roots(false)` and a scratch `build_https()` each give a `disallowed_methods` error; the hyper-rustls paths are not measured (no first-party crate can name hyper-rustls without declaring it) | [PROPOSED] |
| `rustfmt.toml` | `edition = "2024"`, `max_width = 100`, `newline_style = "Unix"` | [PROPOSED] |
| Codec crates (L1, `nv-stx-s3`) crate root | `#![deny(clippy::indexing_slicing, clippy::cast_possible_truncation, clippy::arithmetic_side_effects)]`: parsers of untrusted bytes must not panic | [PROPOSED] |
| Tools and xtask | may `#![allow(clippy::print_stdout, clippy::print_stderr)]` | [PROPOSED] |

The repository's existing `/test` command already runs `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets -- -D warnings` and `cargo test --workspace --lib`; this seam keeps those commands valid [PROPOSED].

### 3.12 Panic policy

No Rust panic may unwind into native code, and no C++ exception may cross the ABI; `catch_unwind` is used
only where unwinding and safe recovery are supported, otherwise qualified fail-stop applies; error
translation never publishes success or reclaims device-owned buffers [ARCH] (MVP §4 L292). Native providers
and helpers inherit these unsafe invariants, declared vendor-FFI error/exception translation, an explicit Rust
panic policy and the DMA-safe fail-stop contract, tested with boundary failure injection [ARCH] (MKT §9 L432;
CPD §6 L242; CHECK L88). Workspace mechanism [PROPOSED] (OD-WS-07):

- One profile (`panic = "unwind"`) for every artifact. `nv-stx-runtime::install_panic_policy(Policy)` is
  the only panic hook installer in service and provider binaries; plugin workers receive the equivalent
  aborting hook from `nv-stx-plugin-sdk-rt`, because the SDK depends on no internal crate (OD-WS-06).
- `Policy::Service`: a panic inside a request task is contained by the runtime and becomes a SEAM-20
  internal error with no success response; a panic while a thread-local **fail-stop scope** is active
  (`kernel::publication` decisions, buffer broker and DMA bookkeeping, FFI callback trampolines) calls
  `std::process::abort()` from the hook before any unwinding.
- `Policy::Worker` (provider worker processes; plugin workers get the same behaviour from `nv-stx-plugin-sdk-rt`): every panic aborts;
  the supervisor restarts the process and the broker still fences outstanding grants and DMA [ARCH]
  (MKT §5 L188).

```rust
// crates/nv-stx-runtime/src/panic.rs (sketch)
pub enum Policy { Service, Worker }
pub fn install_panic_policy(policy: Policy);
/// Marks the current thread as fail-stop until the guard drops.
pub fn fail_stop_scope(reason: &'static str) -> FailStopGuard;
```

### 3.13 Async and trait style

| Rule | Tag |
|---|---|
| Contract traits declare `fn op(&self, ...) -> impl Future<Output = Result<T, E>> + Send` so futures are `Send` | [PROPOSED] |
| Runtime selection at service initialisation uses one boxed adapter per trait (`Dyn<Trait>` with `BoxFuture`) per operation; data-path byte loops use generics or batch methods, never per-byte or per-chunk dynamic dispatch | [ARCH] choose at initialisation, avoid per-byte virtual dispatch (MVP §4 L343), [PROPOSED] mechanism |
| Rust trait objects never cross an unmatched binary build | [ARCH] (MVP §4 L304) |
| `tokio` is the only async runtime in shipped artifacts; L0-L1 crates are runtime-agnostic | [PROPOSED] (OD-WS-11) |
| Library crates return typed errors (`thiserror`) convertible to `nv_stx_errors::Error`; `anyhow` only in tools, xtask and tests | [PROPOSED] |
| Libraries never install a global tracing subscriber; only `nv-stx-runtime` does | [PROPOSED] |

### 3.14 Third-party dependency policy

| Dependency | Allowed in (direct dependents) | Tag and source |
|---|---|---|
| `aws-lc-rs` | `nv-stx-identity`, `nv-stx-package`, `nv-stx-transport`, `nv-stx-kms-core`, `nv-stx-kms-client`, `nv-stx-auth` (HMAC-SHA256 of the SEAM-14 §3.8 SigV4 signing-key derivation and the AES-256-GCM `sealed_secret` AEAD, 0.19), CP-011, CP-019 (HKDF-SHA-256 and AES-256-GCM of the SEAM-03 §3.10 sealed token envelope, a normal dependency since 0.45; before, only its `test-doubles` fixture sealed with it), CP-021, CP-022; `nv-stx-dcbor` as a dev-dependency only (its tests sign and verify; the crate itself does no cryptography, 0.17); `nv-stx-lb` and `nv-stx-storage` for the OS-CSPRNG `IdEntropy` each supplies to `nv-stx-kernel::ids::mint` (0.53; listed ahead of the edge, which lands with the draw's code) | [ARCH] default provider (MVP §10 L720; MVP §22 L1646), [PROPOSED] list |
| `aws-lc-rs` native build (AWS-LC through FFI, its `-sys` crate's build script) | Wherever `aws-lc-rs` is allowed; listed in `dependency-policy.toml` `[build-scripts]` and in each artifact's unsafe/FFI inventory; the C toolchain it needs on both builders is qualified in M0 | [ARCH] Rust-owned integration with a native build dependency (MVP §10 L722; CONF §7 L320), [PROPOSED] handling |
| `rustls` (aws-lc-rs provider only) | `nv-stx-identity`, `nv-stx-transport`, `nv-stx-net`, `nv-stx-kms-client`, `nv-stx-kms-core`, `nv-stx-mgmt-api` (`client`), CP-019 (`client::install_crypto_provider` only); first-party code builds every rustls configuration and certificate verifier with an explicit aws-lc-rs provider (`builder_with_provider`), never through the process-default entry points (`clippy.toml` §3.11); an artifact whose resolved rustls also has the `ring` provider (a third-party feature: tonic 0.12.3 hard-codes `tokio-rustls/ring`, so nv-stx-storage and CP-019's `tikv-pd-fit` example through CP-019's TiKV client since 1 November 2026) installs aws-lc-rs as the process default at startup in its own target sources, even when it builds no TLS client today, which `xtask dist` checks (INV-WS-52, CT-WS-48) | [ARCH] `rustls` with the `aws-lc-rs` provider for the KMS (MVP §10 L720-L722; CONF §7 L320), [PROPOSED] list and the provider discipline (0.10) |
| `openssl`, `openssl-sys`, `native-tls` | nowhere | [PROPOSED] single crypto provider |
| `ring` | Never a direct dependency of a first-party crate, never enabled through a first-party feature (`rustls/ring`, ...) and never called from first-party code; allowed only as a transitive dependency of third-party crates, confined by the `deny.toml` `wrappers` list of those parents (today `rustls` and `rustls-webpki`, the direct parents in the CP-019 TiKV client stack per the WP-M0-11 notes; a new parent is added by the PR that brings it, from `cargo tree -i ring`); checked by `cargo xtask check-deps` (`dependency-policy.toml` `[first-party] banned-direct`) | Operator ruling, 1 November 2026: "only allow ring in third party packages, dont use it yourself" (refining the same day's "the ring library is not banned for this project, this is not a FIPS certified project"); OD-WS-15 closed |
| `rustls-platform-verifier` | Never named by a first-party manifest, feature or source (`dependency-policy.toml` `[first-party] banned-direct`, checked by `cargo xtask check-deps`, which matches the underscored source spelling `rustls_platform_verifier::`); it verifies against the operating system's public trust store, while nv-stx TLS trusts only its own private CAs (SEAM-13 trust bundles, kms-mtls-v1). It arrives only transitively, through `web-transport-quinn`'s quinn `platform-verifier` feature behind CP-020 `quic`. Since 0.11 no first-party manifest enables that feature either (`[first-party] banned-features`: `platform-verifier` on `quinn` and `quinn-proto`, as a dependency's `features` or a forward `"quinn/platform-verifier"`), and `clippy.toml` bans the quinn calls that use it (INV-WS-53) | [PROPOSED] (SEAM-01 0.9; #85 review; 0.11, #143 retro gate) |
| `rustls-native-certs` | Never named by a first-party manifest, feature or source (`[first-party] banned-direct`, 0.11): it loads the operating system's certificate store, which nv-stx TLS never trusts (INV-WS-53). It arrives only transitively, through `web-transport-quinn` (`ClientBuilder::with_system_roots`, banned in `clippy.toml`) and, since 0.33, through the test-only DEV-0 S3 driver's `aws-smithy-http-client` 1.5.2 and `hyper-rustls` 0.27.10 (feature `native-tokio`, forced by `aws-smithy-http-client`'s `default-client`). INV-WS-53 audit (0.33), from the crate sources: `impl Default for TrustStore` sets `enable_native_roots: true` (`src/client/tls.rs` L147-L153) and `impl Default for TlsContext` builds on it (L41-L45, through `TlsContextBuilder::new` L55-L60), so both reach `rustls_native_certs::load_native_certs` (`src/client/tls/rustls_provider.rs` L117-L118, added to the roots at L158-L163); `Builder::tls_provider` starts from `TlsContext::default()` (`src/client.rs` L1136) until `tls_context(..)` replaces it; `TrustStore::empty()` (L109-L114) sets the flag false. The two trait-impl calls are `check-deps` `[first-party] banned-calls`; `clippy.toml` bans `TrustStore::with_native_roots`, `Builder::build_https`, `ConnectorBuilder::build`, `default_connector` and hyper-rustls's `with_native_roots`/`with_platform_verifier` (both the connector builder and `ConfigBuilderExt`). The driver uses `TrustStore::empty()` with the given CA only, and its test reads the built context back (`enable_native_roots: false`). Neither crate has a public entry point that disables verification (searched for `dangerous`, `danger`, `no_verif`, `insecure`): `aws-smithy-http-client`'s one internal `dangerous()` (`rustls_provider.rs` L220) installs a verifier that still runs WebPKI against the configured roots, for `TlsContextBuilder::with_additional_server_names`, which widens the accepted names of a verified chain and which the driver does not use | [PROPOSED] (SEAM-01 0.11, #143 retro gate; 0.33 audit, XO ruling of 3 November 2026) |
| `ciborium`, `ciborium-io`, `ciborium-ll` `=0.2.2`, `coset` `=0.4.2` (`default-features = false`, `std`) | `nv-stx-dcbor` only (INV-WS-57). The root manifest pins them; no other first-party manifest (the nested `plugins/` and `fuzz/` roots included) or source may name them, checked by `cargo xtask check-deps` from `dependency-policy.toml` `[first-party] confined`, which maps a crate to the only packages allowed to name it. The manifest check carries the rule (a crate cannot use a library it does not declare); the source scan for `<crate>::` is defence in depth and misses a rename such as `use coset as c;`, which the manifest check still refuses. `deny.toml` and `fuzz/deny.toml` `wrappers` check the same on the built graph (their other wrappers are the crates' own third-party parents). `banned-direct` cannot express this, because it refuses every first-party manifest, the root pin and the owning crate included. `half` (through `ciborium-ll`) has `unsafe` f16 paths that only float input reaches, which `nvstx-dcbor-v1` refuses (nv-stx #80 review R7). A RustSec advisory against any of them, an "unmaintained" notice included, triggers fallback B, a first-party codec that the independent goldens prove byte-identical (R5, R6) | [PROPOSED] (SEAM-01 0.17; nv-stx review of #80, R1-R7; SEAM-02 §3.16b) |
| `argon2` `=0.6.0` (`default-features = false`, `alloc`, `password-hash`, `zeroize`) and its chain (`password-hash`, `blake2`, `base64ct`, `phc`, `ctutils`, `cmov`) | `[library]` since 0.29 (was `[tool]`, test-only), for `nv-stx-auth`'s `LocalAccountAuthenticator` (Argon2id, SEAM-14 OD-AUZ-03; a WP-M0-10 sanctioned pin, reclassified, not a new crypto library). `argon2` and `password-hash` are confined (INV-WS-57): a normal dependency only of `nv-stx-auth`, a dev-dependency also of `nv-stx-identity` (crypto-bench). `deny.toml` and `fuzz/deny.toml` `wrappers`: `argon2` ← `nv-stx-auth`, `nv-stx-identity`; `password-hash` ← `argon2` | [PROPOSED] (nv-stx ruling, 3 November 2026; WP-D0-05 S3) |
| `nv-stx-mint-seal` (first-party, L0; 0.46) | `nv-stx-types` and `nv-stx-kernel` only (`[first-party] confined`, INV-WS-57; the root manifest pins it). Any other manifest edge (normal, dev or build, in the root, `plugins/` or `fuzz/` workspaces) is refused by `check-deps`, and its name or `MintToken` in any other package's source by `check-layers` (CT-WS-62). The kernel's text scan for the five kernel-only constructors (CT-WS-23, SEAM-02 INV-DM-32) stays as defence in depth and is not removed as redundant | [PROPOSED] (XO routing of 3 November 2026: the #463 review's structural seal; SEAM-02 0.27 §3.13) |
| `httparse` (`[library]`; 0.63) | `nv-stx-agent`, `nv-stx-mgmt-api` and `nv-stxctl` only (`[first-party] confined`, INV-WS-57). The confinement covers the bounded HTTP/1.1 head reader of `agent.mgmt.local` and its client (SEAM-17 §3.10.5: `Content-Length` only, no chunked, a 64 KiB head and a 16 KiB body, one request per connection, 10 s), which WP-D0-05 S4c-2 adds. Every other first-party manifest or source naming it is refused by `check-deps`; it still arrives transitively (CP-019's `hyper`) | [PROPOSED] (nv-stx ruling P1, 4 November 2026) |
| `rcgen` `=0.14.10` (`default-features = false`, `aws_lc_rs` only) with `yasna` and `time` (and `time-core`, `deranged`, `num-conv`, `powerfmt`) | `[library]` since 0.29 (was `[tool]`, test-only), for `nv-stx-identity`'s management certificate (SEAM-13 §3.5 step 4). `MK` signs only through an rcgen `SigningKey` adapter over `ServiceKeyStore::sign`; key bytes never reach rcgen. rcgen's default features pull `ring`, which stays banned for first-party code (OD-WS-15): `cargo tree -p nv-stx-identity -e normal,dev,features -i ring` prints nothing on both Linux triples. `rcgen` is confined (INV-WS-57) to `nv-stx-identity` as a normal dependency, and to CP-019, CP-020 and `nv-stx-scenarios` as a dev-dependency (in-memory test certificates). `yasna` and `time` are confined on the built graph only, by `wrappers` naming their third-party parents (`yasna` ← `rcgen`; `time` ← `rcgen`, `yasna`, `asn1-rs`, `x509-parser`, and since 0.33 `aws-smithy-types` and `aws-sigv4`, which depend on `time` unconditionally in the test-only S3 driver's graph), because first-party crates have local `time` modules. The optional x509-parser and asn1 parts of the chain stay `[tool]` (resolved, never built) | [PROPOSED] (nv-stx ruling, 3 November 2026, option (a); a first-party DER encoder stays rejected unless rcgen fails on a concrete point; WP-D0-05 S2; 0.33 wrappers, XO ruling of 3 November 2026) |
| `toml` `1.1.8` (product crates: `default-features = false`, `std`, `parse`, `serde`) | `[library]` since 0.41 (was `[tool]`), for SEAM-19's `node.toml` and configuration layers, parsed in `nv-stx-config` (L1: it parses bytes the runtime has read and does no I/O; WP-D0-04 task 2). The root pin is unchanged, and the tools and tests that already use it (xtask, `nv-stx-build`, `nv-stx-plugin`, testkit, scenarios, `nv-stx-metadata`'s tests) keep it. Pure Rust: no build script, no `links`, no native code. Not confined, as `serde_json` is not: a general-purpose parser. Its chain (`toml_parser`, `toml_datetime`, `serde_spanned`, `winnow`, `toml_writer`) stays `[tool]`, because `check-deps` classifies direct dependencies only. A product crate leaves the `display` writer off | [PROPOSED] (XO ruling, 3 November 2026: a SEAM-01 dependency-policy change, queued behind #475) |
| `rustix` `=1.1.5` in `nv-stx-identity` and `nv-stx-journal` | Allowed since 0.29 for the keystore (SEAM-13 §3.5): features `fs` and `process` (`geteuid`, `openat` with `OFlags::NOFOLLOW` and `CLOEXEC`, `fstat`), never `libc`, which would need `unsafe` in a `forbid(unsafe_code)` crate. `rustix` was already `[library]`; the edge itself lands with the keystore-hardening change. Since 0.48, `nv-stx-journal` too, feature `fs` only, for the core updater's step journal (SEAM-19 §3.18.3): `openat2` with `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_MAGICLINKS`, `openat`, `fstat`, `fchown`, `fchmod`, `flock`, `ftruncate`, `fdatasync` and `fsync`; never `libc`, `process` or `net` | [PROPOSED] (nv-stx ruling, 3 November 2026; nv-stx7's #433 review advisories (a), (b)); the `nv-stx-journal` half [PROPOSED] (nv-stx ruling, 3 November 2026, option (B)) |
| AWS SDK for Rust: `aws-sdk-s3` `=1.157.0` (`rt-tokio` only), `aws-smithy-http-client` `=1.5.2` (`rustls-aws-lc`, `rt-tokio`), `aws-smithy-runtime-api` `=1.19.2` (`client`), all `default-features = false`, and their chain (the other `aws-smithy-*` crates, `aws-sigv4`, `aws-runtime`, `aws-types`, `aws-credential-types`, `hyper-rustls`, `arc-swap`, `base64-simd`, `bytes-utils`, `fastrand`, `hex`, `hmac`, `ipnet`, `lru`, `outref`, `regex-lite`, `ryu`, `sha1`, `uuid`, `vsimd`, `xmlparser`) | `[dev-dependencies]` of `nv-stx-scenarios` only, used by its example target `s3drv` (the DEV-0 S3 test driver, WP-D0-03 task 4; OQ-D0-11 working default: per-process resolver, AWS SDK test driver). `[tool]` class, test-only; `aws-types` is in `[build-scripts]` (it writes the rustc version to `OUT_DIR`), `aws-smithy-runtime-api-macros` in `[proc-macros]`. Never in a release graph (INV-WS-59). The test-tier set is a **name list**, not a property of the graph (`nv_stx_build::graph::test_tier_crate`: the `aws-sdk-*` and `aws-smithy-*` prefixes and `aws-sigv4`, `aws-runtime`, `aws-types`, `aws-credential-types`, `aws-config`). A future test-tier crate is added there and to this row in the same change; until then INV-WS-59 does not cover it (nv-stx's review of #466). rustls on aws-lc-rs only: `cargo tree -p nv-stx-scenarios -e normal,dev -i ring --target all` prints nothing, and no `openssl-sys` is in the lockfile. Licences Apache-2.0 and MIT (`ryu`: Apache-2.0 OR BSL-1.0). `aws-smithy-types` and `aws-sigv4` are `time` wrappers (row above); `rustls-native-certs` arrives through it (audit in its row). **crc-fast exception:** `aws-smithy-checksums` 0.65.0 depends on `crc-fast` with its default features and offers no feature to turn them off, so `crc-fast`'s `ffi` (Rust `extern "C"` exports and crc-fast's own `unsafe` around them; no C code, no native library) and `panic-handler` (compiled out under `std`) are on in any build that holds the driver: `nv-stx-scenarios`' test and example targets, and a workspace-wide build that unifies their features. Release builds are per package (INV-WS-09) and never hold it: `check-deps` and `xtask dist` refuse `crc-fast` with either feature in a release graph (INV-WS-59, §3.10). **Accepted as a test-tier native-boundary exception** (XO ruling of 3 November 2026), because INV-WS-59 refuses it in every release graph and both halves are tested. **Re-check trigger:** any bump of an SDK crate (`aws-sdk-s3`, `aws-smithy-*`, `aws-sigv4`, or `crc-fast` itself) re-evaluates whether a feature now turns `ffi` off, in the same change as the bump | [PROPOSED] (SEAM-01 0.33; XO ruling of 3 November 2026: the AWS SDK as the independent client oracle, test tier only) |
| BlueField PKA libraries | No crate depends on PKA for ML-KEM/ML-DSA; PQC is qualified on the Arm CPUs | [ARCH] (MVP §10 L691) |
| `tikv-client` (exact pin) | CP-019 only | [ARCH] pin in M0 and qualification through M0-M3 (MVP §6 L395; CPD §4 L159; MKT §9 L432), [PROPOSED] confinement |
| KMS consensus/state-store library (selected at M0) | `nv-stx-kms-core` and `services/nv-stx-verifier` only, as separate store instances with separate keys (SEAM-13 OD-ID-03) | [ARCH] maintained implementation selected at M0, no bespoke consensus (MVP §10 L676; MVP §23 L1682), [PROPOSED] confinement; sharing the library never shares state or key custody, which stay separate from admission [ARCH] (MVP §3 L169) |
| `cryptoki` (`>= 0.12.1`) | CP-022 only | [ARCH] version floor and fresh advisory review at release (MVP §10 L734; CHECK L248), [PROPOSED] confinement |
| `ml-kem`, `ml-dsa` | `nv-stx-cp-022-kms-adapters` behind its `rustcrypto-pqc` feature (default off) | [ARCH] optional provider interface, admission evidence (MVP §10 L724); KMS crypto/PQ protocol in CP-022 (MVP §20 L1477); [PROPOSED] placement (SEAM-22 OD-KMS-19 (b)) |
| `nv-stx-nvidia-sys` | `nv-stx-nvidia` only | [ARCH] small isolated adapter (MVP §1 L10; MVP §4 L292), [PROPOSED] crate chain |
| `nv-stx-fabric-sys` | `nv-stx-fabric` only (0.16) | [PROPOSED]; the same small isolated adapter rule (MVP §4 L292) |
| `nv-stx-fabric` | `nv-stx-fabric-transport` only, exactly the `layers.toml` `[fabric-providers]` list (0.16; §3.3) | [PROPOSED] |
| `nv-stx-nvidia` | CP-010, CP-011, CP-012, CP-015 (and future NVI adapter providers, each added by name), exactly the `layers.toml` `[native-providers]` list (§3.3); device contexts owned by CP-015 per SEAM-10 OD-FFI-17 | [PROPOSED] |
| `nv-stx-kms-core` | `nv-stx-kms`; and `nv-stx-cp-022-kms-adapters`, module `custody` only, exactly the `layers.toml` `[kms-providers]` list (§3.3) | [ARCH] KMS server and adapter code only inside the KMS boundary (MVP §4 L290; MVP §20 L1477), [PROPOSED] confinement |
| `libloading` (or `libc::dlopen`) | `nv-stx-nvidia-sys` loader (SEAM-10 OD-FFI-01), the `nv-stx-fabric-sys` loader (0.16, SEAM-10 §3.24) and `nv-stx-extension`, the latter only if OD-WS-04 selects `cdylib` (since 0.47 its provisional `providers::cabi` calls `libc::dlopen` under the non-default `cabi-prototype`, which no artifact enables, CT-EXT-95) | [PROPOSED]; load only an admitted, digest-verified artifact through a signed compatibility manifest, never arbitrary tenant `dlopen` [ARCH] (MVP §20 L1448) |
| `nv-stx-testkit`, `nv-stx-provider-sdk/test-doubles` | `[dev-dependencies]` only | [PROPOSED] |
| `nv-stx-metadata/test-doubles` (0.30) | `[dev-dependencies]` of `nv-stx-cp-019-tikv-metadata` only, sealed by `layers.toml` `[mint.dev-only]` (§3.5) | [PROPOSED] |
| `nv-stx-kernel/test-doubles` (0.39; since 0.49 its seal also covers `AuthenticatedPeer::for_test`) | `[dev-dependencies]` of `nv-stx-storage` and `nv-stx-object-io` only, sealed by `layers.toml` `[mint.dev-only]` (§3.5) | [PROPOSED] |
| `nv-stx-identity/bed-test-pki` (0.49) | `[dev-dependencies]` of `nv-stx-storage` and `nv-stx-lb` only, sealed by `layers.toml` `[mint.dev-only]` (§3.5); `xtask dist` refuses it in every artifact graph (INV-WS-15) | [PROPOSED] |
| `nv-stx-agent/bed-probe-root` (0.58) | No grantee: enabled only from the cargo command line for the agent's own tests (`--features bed-probe-root`, the `bluefield` half; `--all-features`, the `generic-host` half). Its scope is `--probe-root`, `--preset-dir` and the `<probe-root>/nv-stx-test/card-facts` file (SEAM-19 §3.12, §3.27). Sealed by `layers.toml` `[mint.dev-only]` (§3.5); `xtask dist` refuses it in every artifact graph (`audit_graph`, `forbidden_feature`); the agent refuses it without `debug_assertions` (INV-WS-15). It adds no dependency | [PROPOSED] |
| `nv-stx-cp-019-tikv-metadata/test-doubles` (0.42) | `[dev-dependencies]` of `nv-stx-storage` only, sealed by `layers.toml` `[mint.dev-only]` (§3.5). Since 0.45 it adds no dependency: `aws-lc-rs`, which the fixture uses to seal its secrets, is a normal CP-019 dependency (the token envelope, SEAM-03 §3.10) | [PROPOSED] |

`deny.toml` sketch [PROPOSED]:

```toml
[graph]
targets = ["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]

[advisories]
version = 2
yanked  = "deny"
ignore  = []        # each entry needs evidence/advisories/<RUSTSEC-ID>.md with disposition and expiry

[licenses]
version = 2
allow   = ["Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unicode-3.0", "Zlib"]  # M0 legal review
# exceptions = [{ crate = "aws-lc-sys", allow = ["OpenSSL"] }]   # confirm the exact SPDX expression at M0

[bans]
wildcards          = "deny"
multiple-versions  = "warn"
deny = [
  { crate = "openssl" }, { crate = "openssl-sys" }, { crate = "native-tls" },
  { crate = "ring", wrappers = ["rustls", "rustls-webpki"] },   # third-party parents only (OD-WS-15, closed)
  { crate = "tikv-client", wrappers = ["nv-stx-cp-019-tikv-metadata"] },
  { crate = "cryptoki",    wrappers = ["nv-stx-cp-022-kms-adapters"] },
  { crate = "ml-kem",      wrappers = ["nv-stx-cp-022-kms-adapters"] },   # feature rustcrypto-pqc only
  { crate = "ml-dsa",      wrappers = ["nv-stx-cp-022-kms-adapters"] },
  { crate = "nv-stx-nvidia-sys", wrappers = ["nv-stx-nvidia"] },
  { crate = "nv-stx-kms-core",   wrappers = ["nv-stx-kms", "nv-stx-cp-022-kms-adapters"] },   # CP-022: [kms-providers], module custody only
]

[sources]
unknown-registry = "deny"
unknown-git      = "deny"
```

Supply-chain rules [PROPOSED unless tagged]:

- No minimum publication age applies to a third-party crate version (operator decision, 1 November 2026 (D30), on the
  14-day quarantine: "Remove from product gate (Recommended)"; SEAM-01 0.4 retired the 14-day rule that 0.2 had
  adopted from the repository's quarantine convention). A release published yesterday is adopted like any other:
  it is pinned exactly in the manifest that adopts it and resolved `--locked` (INV-WS-12, CT-WS-14), classified in
  `dependency-policy.toml` (INV-WS-38, CT-WS-28), and passes cargo-deny advisories, bans, licences and sources on every
  graph (CT-WS-05). The advisory check is proven by a canary in `xtask ci`: the root `deny.toml` must refuse a graph
  holding a RUSTSEC-flagged release (smallvec 1.6.0, RUSTSEC-2021-0003) and accept its patched release (1.6.1); a
  failing patched run is a harness failure, never a pass.
- Dependencies and native libraries are pinned with an SBOM and advisory checks [ARCH] (MVP §10 L724);
  `xtask dist` emits a CycloneDX SBOM per artifact (SPDX/CycloneDX named in MKT §13 L661).
- `schemas/workspace/dependency-policy.toml` classifies every crates.io package of `Cargo.lock` (root and `plugins/`) in
  exactly one usage class, `[pure]` (L0-eligible), `[library]` (product crates L1-L7 and their transitive
  dependencies), `[service]` or `[tool]` (L8 and T only), and additionally lists `[build-scripts]`, `[proc-macros]`,
  `[native]` (every `links` or bundled native library, with its source, INV-WS-44) and `[first-party] banned-direct`
  (crates no first-party manifest, feature or source may name: `ring`, OD-WS-15) [PROPOSED; WP-M0-02].
- Build scripts and proc macros are allowlisted in `schemas/workspace/dependency-policy.toml`
  (`[build-scripts]`, `[proc-macros]`); among first-party crates only `nv-stx-nvidia-sys` has a `build.rs`,
  and it only compiles the SEAM-10 layout probe used by tests (no vendor headers, no shim build).
  A new build-script or proc-macro dependency needs review [PROPOSED]; build scripts run isolated, budgeted,
  with explicit mounts and no credentials [ARCH] (PDE §5 L105).
- A signature or SBOM alone is not provenance; the admitted builder's source, locked-dependency and
  toolchain evidence is required [ARCH] (MKT §13 L661); the build record (§3.16) carries it.
- Release records for vendor and native dependencies (NVIDIA headers and libraries, AWS-LC, PKCS#11 modules)
  reference immutable versions or commits; moving branches are discovery references only [ARCH] (NVI §1 L13).
  `deny.toml` `unknown-git = "deny"` enforces this for Rust crates; the shim's vendor pins (SEAM-10) do for
  native code [PROPOSED].

**Vendored third-party source** [PROPOSED; requested for SEAM-03 OD-MD-02 (a), the pinned `tikv/client-rust`
commit; WP-M0-02 follow-up]. Git dependencies and `[patch]` are forbidden (§3.7), so an unreleased upstream commit is
used by vendoring its source under `vendor/rust/<upstream>-<short-rev>/`, unmodified except for a patch series
recorded in that tree's `.nv-stx/patches/`. Vendored crates are third-party code in the repository:

- They are never workspace members (root `exclude = [..., "vendor"]`), so first-party lints, `cargo fmt` and tests
  do not run on them, and `cargo xtask` does not treat them as first-party: no layer row, no
  `[package.metadata.nv-stx]` or `SEAM_VERSION`, no `#![forbid(unsafe_code)]` demand, no banned-direct source scan,
  no CT-WS-26 C/C++ location rule and no CT-WS-14 pin on a `rust-toolchain.toml` inside the tree (vendored crates
  build with the workspace toolchain).
- Each tree is registered in `schemas/workspace/vendored.toml` (unversioned append-only registry, §3.18 case (c)) with
  its upstream URL, full commit SHA (the exact pin), upstream commit date, licence, tree digest (sha256 over sorted
  `relpath\0sha256(file)\n` lines of every file except `.nv-stx/`), crate names, the first-party crates allowed to
  depend on them directly, whether it has native code, the reason (OD or WP) and reviewed advisory dispositions.
- `cargo xtask check-deps` checks (CT-WS-46): the digest matches (no unrecorded edit); every vendored package in the
  graph is registered; only registered consumers depend on it; the upstream commit date is recorded as `YYYY-MM-DD`
  (provenance only: no minimum age applies, operator decision, 1 November 2026 (D30)); a tree with a build script or C/C++/assembly source says `native = true`; and
  no vendored crate is affected by a RustSec advisory without a recorded disposition.
- cargo-deny still covers what it can see: the vendored crates' crates.io dependencies (classified in
  `dependency-policy.toml` like any other, INV-WS-38), licences, sources and `bans`, whose `wrappers` confine path
  crates too (qualified 1 November 2026, cargo-deny 0.20.2: a second consumer of a wrapped path crate is
  `error[banned]`). cargo-deny does **not** check advisories of path packages (same qualification: a path crate with
  the name and version of an affected crates.io release reports `advisories ok`), so `check-deps` matches each
  vendored crate's name and version against the advisory database cargo-deny fetched (`$CARGO_HOME/advisory-dbs/`,
  or `NV_STX_ADVISORY_DB`); with a vendored crate and no database it fails closed. CI runs `cargo deny fetch` before
  `check-deps` once a vendored tree exists, so both use the same database.
- `xtask dist` labels vendored crates `vendored` in the dependency closure, gives their SBOM component the upstream
  repository and commit (`externalReferences` `vcs`) and the tree digest, and lists them in the unsafe/FFI inventory
  (`third_party_vendored`; native trees also under `third_party_native`, INV-WS-44).
- The consumer's own rules still apply: a vendored `tikv-client` is still CP-019 only (INV-WS-13, `deny.toml`
  wrappers), and "pinned exactly" means the registered commit SHA and tree digest.

### 3.15 Toolchain, target and platforms

```toml
# rust-toolchain.toml (root, plugins/ and nv-stx-plugin templates carry the same pin)
[toolchain]
channel    = "1.98.1"              # exact stable release chosen at M0 (OD-WS-01, closed 1 Nov 2026)
profile    = "minimal"
components = ["rustfmt", "clippy", "rust-src", "llvm-tools"]
targets    = ["aarch64-unknown-linux-gnu"]
```

| Item | Value | Tag |
|---|---|---|
| Card target triple | `aarch64-unknown-linux-gnu` for every service, provider and plugin executable | [ARCH] single native ARM64 Linux target (MVP §3 L240; CPD L19; MKT §5 L169), triple from brief §3 |
| glibc floor | Binaries require at most GLIBC 2.35, the off-card builders' glibc (Ubuntu 22.04), which is backward compatible with the dev card's glibc 2.39 (Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield since 1 November 2026, operator decision D26) | [PROPOSED]; BF4 and production OS floor qualified in M0 (OD-WS-02) |
| CPU baseline | The target's default feature set, no `-C target-cpu`; extra features only after both BF3 (16 × Cortex-A78AE on the dev card) and the selected BF4 SKU qualify them; verify with `rustc --print cfg --target aarch64-unknown-linux-gnu`. Crypto instructions are not assumed in the baseline: the dev card is a crypto-enabled SKU, but any library that uses them must detect them at run time, which is qualified in M0 | [ARCH] pin target CPU features; device capability differences are qualification metadata, not alternative targets; packages declare and cards enforce exact CPU features (DIST §1 L17; ADMIN §1.3 L72; MVP §3 L254), [PROPOSED] values |
| Toolchain observed on the authoring workstation | `rustc 1.95.0 (2026-04-14)` on 31 October 2026; informational only, not the pin | fact |
| Edition | 2024 for every crate | [PROPOSED] |
| On-card toolchain | None; the card never runs Cargo, rustc or a build hook | [ARCH] (MVP §4 L310; PCFG §7 L195; ADMIN §1.3 L72) |
| Workstation tier 1 (check, clippy, unit tests, tools) | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`; Linux-only modules are `#[cfg(target_os = "linux")]` and report unsupported elsewhere | [PROPOSED]; workstations may be any supported architecture, and host-side helpers and tests are not another service deployment platform [ARCH] (MVP §3 L240; PDE §1 L13; MKT §11 L551) |
| Console and verifier production platform | Verifier: `aarch64-unknown-linux-gnu` (`bluefield` profile; server targets of the `generic-host` profile: §3.22). Console: `x86_64-unknown-linux-gnu` on the off-card `mgmt-host` (0.11) | Verifier: [PROPOSED] (OD-WS-09, closed at the default); "all server services on Arm" (MVP §22 L1592). Console: operator decision, 1 November 2026 (D29 (4)), closing OD-WS-09's console half against the default |
| Portable codecs | `nv-stx-types`, `-format`, `-metadata` key codec, `-rpc`, `-kms-proto`, `-console-proto`, `-backup` manifest produce identical bytes on aarch64 and x86_64 | [ARCH] formats preserved across Arm64 and x86_64 (CONF §7 L316) |

### 3.16 Off-card build pipeline

Compilation happens off card on a supported workstation or build host (x86 cross build or ARM64 machine);
both produce the same declared ARM64 payload; builds pin toolchain, `Cargo.lock`, CPU baseline, Linux/BSP
ABI, SDK/protocol and native dependencies [ARCH] (PDE §1 L13; PDE §5 L105; DIST §2 L27).

Builders [PROPOSED]: `builder-jammy-aarch64` (native Ubuntu 22.04 arm64) and `builder-jammy-x86_64-cross`
(Ubuntu 22.04 with `gcc-aarch64-linux-gnu` and the jammy arm64 cross libc, glibc 2.35). Rust builds on either
need no NVIDIA headers or libraries (§3.9). The separate CMake build of `native/nvidia-shim` (SEAM-10) runs on
the native aarch64 builder with the pinned vendor headers matching the card (DOCA 3.5.0098 on the dev card, D26);
its exact vendor packages and their availability on the builder are qualified in M0, and it emits its own
build record with the `native_sdk` field filled. The C toolchain that `aws-lc-rs` needs for AWS-LC is
qualified on both builders in M0.

```toml
# .cargo/config.toml
[alias]
xtask = "run --locked --package xtask --"

[target.aarch64-unknown-linux-gnu]
linker    = "aarch64-linux-gnu-gcc"          # triplet name expected on both builder images; verify in M0
rustflags = [
  "-C", "force-frame-pointers=yes",           # perf is present on the card; cost measured in M0
  "-C", "link-arg=-Wl,--build-id=sha1",       # symbol matching by build-id
  "-C", "link-arg=-Wl,-z,relro,-z,now",
]
```

(`RUSTFLAGS` in the environment overrides these; `xtask dist` passes `--config` overrides instead and
never sets `RUSTFLAGS` [PROPOSED].)

```mermaid
sequenceDiagram
  participant Dev as Workstation (edit, unit tests)
  participant B as Off-card builder
  participant X as cargo xtask dist
  participant P as SEAM-19 packaging / PDK D/builds
  participant C as Card (nv-stx-agent)
  Dev->>B: source revision (clean tree)
  B->>B: cargo fetch --locked (vendored mirror), then network off
  B->>X: dist -p nv-stx-agent --target aarch64-unknown-linux-gnu
  X->>X: check-layers, check-seams, check-unsafe, cargo deny, release-feature audit
  X->>X: cargo build --locked --offline --release -p <pkg>
  X->>X: ELF checks (AArch64, GLIBC <= 2.35, NEEDED allowlist, build-id)
  X->>X: objcopy --only-keep-debug -> .build-id/xx/yyyy.debug; strip; SBOM; unsafe inventory
  X-->>P: binary + debug file + build-record.v1.json
  P->>C: signed (production) or unsigned (dev mode) package via console channel
  C-->>Dev: /v1 build info equals build record (CT-WS-09)
```

Build record `schemas/workspace/build-record.v1.schema.json` [PROPOSED]; SEAM-19 binds it into the bundle
fields of DIST §2 L29-L35:

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `nv-stx.workspace.build-record.v1` |
| `artifact`, `package`, `version` | string | Binary name, Cargo package, package version |
| `profile` | `"release"` \| `"dev"` | Debug and optimized builds are reported separately [ARCH] (PDE §5 L111) |
| `target` | string | `aarch64-unknown-linux-gnu` |
| `cpu_baseline` | string | Feature set string from `rustc --print cfg` |
| `features` | string[] | Resolved features of the artifact package |
| `source.revision`, `source.dirty` | string, bool | Git commit; `dirty = true` is rejected for release. `dirty` is `git status --porcelain --untracked-files=no` non-empty when `.git` exists; a `git status` that cannot run counts as dirty, and `dist` prints each reported path as `dist: dirty tree: <line>` (0.38) |
| `source.tree_sha256` | hex | Digest of the tracked source tree |
| `lockfile_sha256` | hex | Digest of `Cargo.lock` |
| `toolchain.rustc`, `toolchain.cargo`, `toolchain.host`, `toolchain.linker` | string | Full `rustc -vV` output; `cargo -V` output; host triple; first line of the linker's `--version` |
| `builder.image`, `builder.network`, `builder.kind` | string | Builder image identity: for the EC2 builders (no container images) the AMI ID, the OS release and the SHA-256 of the `dpkg-query` package list; `offline` (network namespace without interfaces, `unshare -rn`, plus `cargo --offline`, after the locked fetch) is required for release, `cargo-offline` (cargo only) is accepted for dev builds; `native-aarch64`, `x86_64-cross` or `x86_64-native` (workstation `ws` artifacts) |
| `artifact_class` | `"card"` \| `"ws"` | The §3.2 runs-on class the artifact was built for; `dist` refuses a `card` build of `nv-stxctl` that resolves `nv-stx-identity/verifier` (CT-WS-36) [PROPOSED; WP-M0-02]. `card` means a node in either deployment profile; the profile is the optional `deployment_profile` (§3.22, 0.14) |
| `artifact_kind` | `"bin"` \| `"example"` | `bin` (the default when absent) for a package binary; `example` for test tooling built with `dist --example` (for example `card-guard`): never a product artifact, never packaged, never compared with a `bin` record (INV-WS-50) [PROPOSED; SEAM-01 0.6] |
| `dependency_closure_sha256` | hex | SHA-256 of the sorted `name version source` lines of the artifact's resolved dependency closure; with target, CPU baseline, glibc maximum, `NEEDED` and features it is the declared payload `dist-compare` checks across builders (CT-WS-29, INV-WS-46) [PROPOSED; WP-M0-02] |
| `native_sdk` | object \| null | Shim artifacts only (SEAM-10): e.g. `{ "doca": "3.5.0098", "headers_sha256": "..." }`; `null` for Rust artifacts |
| `binary.sha256`, `binary.size_bytes`, `binary.build_id` | hex, u64, hex | Stripped executable identity |
| `binary.elf_machine`, `binary.glibc_max`, `binary.needed` | string, string, string[] | ELF checks |
| `debug.path`, `debug.sha256` | string, hex | `.build-id/<2>/<38>.debug` layout used by GDB/LLDB |
| `sbom.sha256`, `unsafe_inventory.sha256` | hex | Inventories (§3.10, §3.14) |
| `checks` | map string → `pass`/`fail` | Results of every xtask gate |

Binaries embed `NV_STX_SOURCE_REVISION`, `NV_STX_BUILD_PROFILE`, `NV_STX_LOCK_SHA256` and
`NV_STX_TOOLCHAIN` through `option_env!` set by `xtask dist` (no `build.rs`); `nv-stx-agent` reports them
with the core version/build that the node status, `/v1/health` and `/v1/readiness` APIs already expose
[ARCH] exposure (COV §3 L85), [PROPOSED] mechanism.

Scope of provenance [ARCH]: every card artifact, including qualified native/RDMA providers and remote plugin
workers, carries Rust source/build provenance (MVP §18 L1362). Cross-compilation and the ARM64 builder must
produce the same declared ARM64 payload (PDE §5 L105): same target, CPU baseline, glibc maximum, `NEEDED` set,
features and dependency closure; byte-identical binaries across builder kinds are not required [PROPOSED]
(CT-WS-29). `nv-stx-plugin pack` reuses this logic, so the SDK generates release digests, defaults and
evidence wherever possible [ARCH] (MKT §9 L491; MKT §11 L543), [PROPOSED] reuse.

One pipeline [PROPOSED; 0.15, SEAM-01 owner ruling of 2 November 2026 on WP-D1-06 task 4 Q2] (INV-WS-56):
- The library `nv-stx-build` (L8, §3.2) holds the policy-free half of the build: the resolved graph, `rustc -V`
  run in the project root (handed to the caller's toolchain-pin gate, because which pin applies is caller policy;
  CT-WS-14), one locked fetch, the scrubbed offline
  `unshare -rn` build, the ELF checks (CT-WS-08), the debug split (INV-WS-32), the SBOM, the record and its atomic
  write. It also holds the build-record types (`nv-stx-build::record`, which `nv-stx-testkit::build_record`
  re-exports, so every reader is unchanged).
- The caller supplies the policy through the `Gates` trait. `xtask dist` implements it with the workspace gates:
  check-layers, check-seams, check-unsafe, cargo-deny, the graph, profile and default-provider audits, the
  toolchain pin against the root `rust-toolchain.toml`, the linked-code check, and the first-party unsafe
  inventory from crate metadata.
- `nv-stx-build` is an L8 library, `portable` because `nv-stx-testkit` links it for a card-built example (§3.2,
  §3.3). It needs no `layers.toml` `[artifacts]` row: it is linked into artifacts and is never one itself.
  `check-layers` exempts only a `role = "library"` package with no bin target.
- `nv-stx-plugin pack` builds a plugin project through the same function with its own gates, so a plugin's record
  comes from the same code as a core artifact's. CT-WS-08, -17, -18, -19 and the offline build apply unchanged.
- No other first-party crate runs `cargo build` to produce an artifact.
- The caller declares its full gate set (`Gates::declared`), and the record's `checks` must name exactly that set:
  a declared gate that never reported, or an undeclared one, stops the build before any record exists, so a
  missing gate is never read as `pass` (SEAM-01 owner ruling, 2 November 2026). A gate a plugin policy
  deliberately does not run is a later, explicit record value and field (slice 2b, with SEAM-19's step-4 mirror).
- `nv-stx-package` keeps its own typed mirror of the record for step 4 on purpose: the verifier shares no code with
  the producer (an independent oracle). CT-WS-53 round-trips the golden record through both types.

### 3.17 Generated code

Clients and CLI bindings are generated from the OpenAPI specification [ARCH] (ADMIN §3 L95); SDK interfaces
are generated [ARCH] (MVP §4 L300; MKT §11 L592). Workspace rule [PROPOSED] (OD-WS-12): generated Rust is
committed under `src/generated/` with a header naming generator, generator version and source-schema
SHA-256; `cargo xtask codegen` regenerates and `cargo xtask codegen --check` fails on drift; schema-derived
code is not generated in `build.rs`. SEAM-10 runs a pinned `bindgen` over the shim header and commits its
output in `nv-stx-nvidia-sys` under the same `--check` rule.

Generated outputs the architecture requires [ARCH], with their generator owner:

| Output | Requirement | Owner seam |
|---|---|---|
| Management clients and `nv-stxctl` bindings from the OpenAPI document; CLI parity and generated management SDKs published in M1 | ADMIN §3 L95; MKT §9 L304 | SEAM-17 |
| CLI and generated-client coverage as part of acceptance; API-COVERAGE verified against OpenAPI, RPC/provider schemas and the local tooling machine contract, with generated SDK/CLI/UI consumers using those same interfaces | ADMIN §8 L245; ADMIN §10 L374; CPD §6 L244 | SEAM-17 (`xtask coverage-check`) |
| SDK interfaces for `ExtensionHost`/broker/jobs; generated RPC/ABI bindings; method allowlists per admitted worker RPC profile | MVP §4 L300; MKT §9 L412; MKT §11 L592 | SEAM-16 |
| Scaffold output of `nv-stx-plugin new`: minimal descriptor, schema, typed Rust configuration structure, valid/invalid fixtures, scenario drivers and capability declarations; scaffolds pin the toolchain and `Cargo.lock` | PCFG §7 L193-L195; FPC L158; MKT §11 L533 | SEAM-16 (templates), SEAM-01 (pins) |

### 3.18 `schemas/` layout

| Rule | Tag |
|---|---|
| Directories: `rpc/`, `records/`, `formats/`, `openapi/`, `config/`, `telemetry/`, `errors/` (brief) plus `workspace/`, `evidence/` (this seam); a seam may add a subdirectory and must name it in its header | [PROPOSED] |
| File naming, three cases: (a) every schema, layout and fixture file is `<name>.v<major>.<ext>`; (b) protobuf/CDDL packages may version by directory instead, `schemas/rpc/<area>/v<major>/<name>.<ext>`, because the package name carries the major (as SEAM-13, -15, -16, -17, -19, -22 and -23 use); one exception: `schemas/rpc/v<major>/` with no `<area>` directory is the area root of SEAM-08's `nvrpc/1` package, kept because SEAM-02, -05 and -09 already cite `schemas/rpc/v1/exec.proto`, and no other package may use the bare root; (c) append-only registries with no wire shape of their own are unversioned: `schemas/workspace/*.toml`, `schemas/rpc/**/features.toml`, `frame-types.toml`, `peer-features.toml`. In cases (a) and (b) a breaking change creates a new major file or directory; old majors stay until their seam retires them | [PROPOSED] |
| Each file declares owning seam and seam version (`x-nv-stx-seam`, `x-nv-stx-seam-version` in JSON Schema; header comment otherwise, in the file's own comment syntax: `#`, `//`, `<!-- -->`, `*`, `--`, or `;` for CDDL (0.37)) | [PROPOSED] |
| `x-nv-stx-seam-version` is the owning seam document's current Version, the value in `seam-catalogue.toml` that the owning crates' `SEAM_VERSION` also equals; it is not the version at which the file last changed. Since 0.57 the headers are derived regions (INV-WS-63, `schemas/workspace/seam-derived.toml`): a seam change adds a changelog fragment and never edits them, and `cargo xtask seam-stamp` rewrites every schema header of the seam in the stamp PR, together with the codegen hash lines those headers feed, because committed generated code names its source-schema SHA-256 (§3.17; §3.21; §5; §13). A new schema file carries the seam's current stamped version. `check-schemas` compares each header with the catalogue, and fails when a `schemas/` path named in a seam document's header "Machine-readable schemas" row is missing once that document is at Version 1.0 or later; for a 0.x draft, whose rows name files still to be created, a missing path is reported as a warning (CT-WS-39) | [PROPOSED] |
| Every format that carries an in-band version (a `schema` ID, a format or payload version field, a frame, protocol or ABI major/minor, a versioned magic or protocol name) has a rule in its owning seam's §5 and at least one negative golden fixture carrying an unknown version, which the decoder rejects and never reads as a known version; SEAM-01's own records follow it (§5, CT-WS-40) | [PROPOSED]; implements the §5 `schemas/` rejection rule [ARCH] (MVP §4 L333, L339) |
| JSON payloads use JSON Schema 2020-12; plugin configuration descriptors use the pinned 2020-12 dialect with the nv-stx descriptor profile | [ARCH] for configuration (PCFG §2 L21), [PROPOSED] elsewhere |
| Golden fixtures live in a `fixtures/` directory in one of two accepted placements: under the area, `schemas/<area>/fixtures/<seam-code or name>/...` (for example `schemas/records/fixtures/io/`, `schemas/formats/fixtures/pf/`, `schemas/rpc/fixtures/ext-worker/`), or beside the schemas they exercise, `<schema-dir>/fixtures/...` (for example `schemas/records/bil/fixtures/`, `schemas/rpc/kms/v1/fixtures/`, `schemas/rpc/v1/fixtures/`). The major is named by a `v<major>` directory or by the file name of the schema they exercise; each case is `<case>.<ext>` (`.bin`, `.json`, `.hex`, ...) plus `<case>.expect.json` where an expected result is needed; binary fixtures are byte-exact and shared by Rust and C tests; `check-schemas` rejects any other placement | [PROPOSED] |
| Formats, provider ABI, hook semantics and package-state schemas are versioned from the first prototype | [ARCH] (MVP §21 L1584) |
| Every CP owner maintains its executable contract fixtures (external operations, internal typed methods, actor/scope, schema/version, phase, error/state semantics) next to the schema they exercise | [ARCH] fixtures (CPD §5 L202), [PROPOSED] location |

### 3.19 Test layout and levels

The locations below are [PROPOSED]; the levels are the brief §5 levels.

| Location | Level (brief §5) | Runs where | Counts as |
|---|---|---|---|
| `#[cfg(test)]` modules in `src/` | unit | Workstation tier 1 and builder | Host unit evidence only |
| `crates/<c>/tests/*.rs` | unit or golden-fixture | Workstation tier 1 and builder (both architectures for portable codecs) | Contract evidence for pure code |
| `schemas/<area>/fixtures/` | golden-fixture | Loaded through `nv-stx-testkit::golden` | Byte-level contract evidence |
| `tests/scenarios/<seam-code>/<scenario>/scenario.toml` + driver steps in `tests/scenarios/src/` | real-card or multi-card | Driven through the PDK `D/runs` against a registered physical card | Integration evidence |
| `tests/benchmarks/<profile>/` | real-card or multi-card | Physical cards only | Benchmark evidence (§3.20) |
| `fuzz/fuzz_targets/` | unit (fuzz) | Builder, nightly toolchain pinned in `fuzz/rust-toolchain.toml` | Robustness evidence [ARCH] fuzzing (MVP §4 L294) |
| `native/nvidia-shim/tests/` | unit (sanitizers) | Builder | SEAM-10 evidence [ARCH] sanitizers on native components (MVP §4 L294) |
| `crates/<c>/tests/concurrency_*.rs` | unit (concurrency) | Builder | Cancellation and timeout paths under a model checker or stress driver chosen by the owning seam [ARCH] concurrency testing of cancellation/timeout paths (MVP §4 L294), [PROPOSED] location |

Rules: host unit results never satisfy physical-card integration, and a VM, emulator or hardware-free run
cannot satisfy integration acceptance [ARCH] (MVP §4 L306; MKT §9 L337; MKT §11 L511). The SDK/test runner is
built against the actual production implementations deployed on a physical card, and synthetic workloads
exercise real XFS/TiKV, S3, authorization, configuration, registered-buffer and publication paths [ARCH]
(MVP §4 L306). `cargo test` covers host-side unit fixtures; `nv-stx-plugin test` builds off card and reports
unit and physical-target suites as separate results [ARCH] (MKT §11 L533, L543). A single card or colocated
processes never prove independent failure domains, remote RDMA, multi-node quorum or rack-failure claims
[ARCH] (CPD §6 L267; MVP §3 L254). SDK conformance failures name the field, the constraint and the fix [ARCH]
(PCFG §7 L201). Real-card scenarios are not `#[test]` functions, so `cargo test --workspace` never reports a
vacuous pass for a missing card [PROPOSED]. Every CT ID in every seam document maps to exactly one test or
scenario [PROPOSED].

### 3.20 Evidence contract

All M0-M3 exit evidence and every package/provider release inherit the MVP §18 gates [ARCH] (MVP §18 L1291;
CPD §6 L242; CHECK L76): consumer re-runs, pre/post harness health, paired positives and falsification. The
three hardened checks of MVP §18 L1274-L1287 apply verbatim to every implementation verification plan [ARCH]
(MVP §18 L1272), and every seam skill quotes them unchanged [PROPOSED]. Outcomes are reported separately as
`PASS`, product assertion failure, harness/environment failure, unsupported capability and `NO DATA`
[ARCH] (PDE §6 L133). WS owns this shared evidence schema (`schemas/evidence/`), the `nv-stx-testkit`
conventions and the result taxonomy that every CT-* in every seam, the PDK `D/runs` results, `nv-stx-plugin`,
`tools/pdk-mcp` and the `/nv-dev-*` skills use [PROPOSED].

The record definition below is implemented by `crates/nv-stx-testkit/src/evidence.rs` and serialised to
`schemas/evidence/run-record.v1.schema.json` (schema ID `nv-stx.evidence.run.v1`); `cargo xtask evidence validate`
is the normative checker, and the JSON Schema documents the same shape for other tools [PROPOSED; WP-M0-03 task 1,
SEAM-01 0.3]. Every object rejects unknown fields; `Option` fields may be absent or `null`; enums serialise by
variant name except `Level` (`unit`, `golden-fixture`, `real-card`, `multi-card`) and `Polarity` (`positive`,
`negative`).

```rust
// crates/nv-stx-testkit/src/evidence.rs (serialised to schemas/evidence/run-record.v1.schema.json)
pub enum Outcome {
    Pass,
    ProductFailure,   // the system under test violated its contract, including its specified recovery or
                      // availability contract during a fault test; never relabelled (MVP §18 L1289)
    HarnessFailure,   // the test driver, fixture or harness environment failed or was unavailable (PDE §6
                      // L133). MVP §18 L1289 classes this as NO DATA: it is never product evidence, it is
                      // published with the NoData runs and rerun only after repair (OD-WS-17)
    Unsupported,      // the capability or hardware is not present; never a pass (PDE §2 L45; MKT §11 L553)
    NoData,           // a pre/post health gate failed, or the intended guard was not reached (MVP §18
                      // L1283-L1284, L1291)
}
pub enum Level { Unit, GoldenFixture, RealCard, MultiCard }
pub enum Purpose { Ct, Qualification }        // serialised "ct", "qualification" [PROPOSED; SEAM-01 0.6]

pub struct RunRecord {
    pub schema: &'static str,                  // "nv-stx.evidence.run.v1"
    pub run_id: String,
    pub ct_ids: Vec<String>,                   // e.g. ["CT-WS-09"]; empty exactly when purpose = Qualification
    pub purpose: Purpose,                      // Ct (default when absent) | Qualification [PROPOSED; SEAM-01 0.6]
    pub qualifies: Vec<String>,                // Qualification only: what is qualified, e.g. ["WP-M0-03", "M0-F08"];
                                               // optional, absent = empty [PROPOSED; SEAM-01 0.6]
    pub level: Level,
    pub outcome: Outcome,
    pub source_revision: String,
    pub artifacts: Vec<ArtifactRef>,           // name, sha256, build_id from the build record
    pub target: Option<TargetProfile>,         // card model/part, firmware, BSP, DOCA, kernel, glibc,
                                               // node_id, mode, mode_epoch
    pub dev_limitations: Vec<String>,          // registered vocabulary below, exact strings, e.g.
                                               // "data-disk-nvme-of-host-exported", "single-card"
    pub labels: Vec<String>,                   // run labels, registered vocabulary below ("throttled"); optional,
                                               // absent = empty [PROPOSED; SEAM-01 0.3]
    pub topology: Vec<NodeRef>,                // cards, roles and fabric actually used (CPD §6 L267)
    pub health_pre: Vec<ProbeRecord>,          // driver, control channel, authenticated readiness, required
    pub health_post: Vec<ProbeRecord>,         // quorum/key/transport dependencies (MVP §18 L1289)
    pub fixtures: Vec<FixtureRef>,             // fixture identities and seeds (MVP §18 L1289; PDE §4 L85)
    pub fault_injection: Option<FaultRecord>,  // when Some, `positive_precheck` must name a passing assertion
                                               // that reached the intended path first (MVP §18 L1289)
    pub assertions: Vec<AssertionRecord>,
    pub raw_results: Vec<BlobRef>,             // repository path (Git LFS when over 1 MiB, OD-WS-10)
    pub secrets_removed: bool,                 // exported bundles carry no secrets (CPD §6 L267)
    pub driver_clock: Timestamps,              // taken on the driver host
    pub card_clock: Option<CardClock>,         // recorded with its sync state; never trusted for ordering
    pub harness_failure: Option<String>,       // the driver or fixture failure behind a HarnessFailure outcome;
                                               // set only on HarnessFailure records [PROPOSED; SEAM-01 0.3]
}

pub struct FaultRecord { pub fault: String, pub positive_precheck: String }

pub struct AssertionRecord {
    pub id: String,
    pub polarity: Polarity,                    // Positive | Negative
    pub pairing: Option<Pairing>,              // required when Negative (MVP §18 L1286, L1291):
                                               // DeniedVsPermittedSameFixture | ExpiredOrRevokedVsValid |
                                               // InjectedFailureVsIntactRoundTrip
    pub paired_positive: Option<String>,       // id of the positive assertion; required when Negative
    pub expected_guard: Option<String>,        // the guard that must reject; taken from the SEAM-20 error detail
    pub observed_guard: Option<String>,        // the guard that actually rejected, from the response; None for
                                               // an empty response [PROPOSED; SEAM-01 0.3]
    pub falsified_by: Option<Falsification>,   // BrokenDouble | DeliberateOmission | KnownInvalid; never by
                                               // disabling production security (MVP §18 L1291)
    pub passed: bool,
}

// Helper types [PROPOSED; SEAM-01 0.3]
pub struct ArtifactRef { pub name: String, pub sha256: String, pub build_id: Option<String> }
pub struct TargetProfile {                     // every field optional: record only what was observed
    pub card_model: Option<String>, pub part: Option<String>, pub firmware: Option<String>,
    pub bsp: Option<String>, pub doca: Option<String>, pub kernel: Option<String>, pub glibc: Option<String>,
    pub page_size: Option<u32>, pub node_id: Option<String>, pub mode: Option<String>,
    pub mode_epoch: Option<u64>,
}
pub struct NodeRef { pub card: String, pub role: String, pub fabric: Option<String> }
pub struct ProbeRecord { pub name: String, pub result: ProbeResult }
pub struct FixtureRef { pub id: String, pub seed: Option<String> }
pub struct BlobRef { pub path: String, pub sha256: String, pub bytes: u64 }   // repository path
pub struct Timestamps { pub started_utc: String, pub ended_utc: String }     // RFC 3339 UTC, driver clock
pub struct CardClock { pub offset_s: f64, pub sync: String }                 // offset card minus driver

pub trait HealthProbe: Send + Sync {
    fn name(&self) -> &'static str;
    fn probe(&self) -> impl std::future::Future<Output = ProbeResult> + Send;
}
pub enum ProbeResult { Healthy, Unhealthy { reason: String }, Unreachable { transport: String } }
```

Registered vocabularies, exact strings, append-only (a string is retired by marking it, never reused) [PROPOSED;
SEAM-01 0.3, the M0 plan's shared list]:

| Field | Strings |
|---|---|
| `dev_limitations` | `single-card`, `no-bf4`, `data-disk-nvme-of-host-exported`, `port-to-port-loopback`, `clock-set-from-host`, `thermal-guarded`, `colocated-processes`, `unsigned-development`, `debug-build`, `doca-3.0.0058-dev-only` (records of runs before 1 November 2026), `doca-3.5.0098-dev-only` (the development pin since 1 November 2026, operator decision D26), `host-attached-unqualified-client`, `emmc-dev-flush-smoke`, `development-mode`, `bf3-profile-unqualified`, `kms-custody-colocated-dev`, `single-member-tikv` |
| `labels` | `throttled`: a throttle signal was observed during the run (thermal run control is throttle-only, operator decision, 1 November 2026 (D25)); the run is excluded from fit, footprint and performance statistics (M0 F90), whatever its outcome. The label is not a NoData reason: a throttled functional run keeps its outcome (D25, "otherwise keep going"), and a throttled `Pass` still satisfies its CT. `nv_stx_testkit::evidence::statistics_eligible` (a valid `Pass` without `throttled`) is the one filter every statistic uses. A run that a pull-back stopped is `NoData` through its post-run guard probe, not through the label |

Classification rules enforced by `cargo xtask evidence validate` [PROPOSED]:

| Condition | Outcome |
|---|---|
| Any pre-run or post-run probe not `Healthy` | `NoData` (whatever the assertions say) [ARCH] (MVP §18 L1282-L1284) |
| Unavailable test driver or missing fixture | `HarnessFailure`, with the `NoData` evidence weight [ARCH] NO DATA (MVP §18 L1289), [PROPOSED] class name (OD-WS-17) |
| A negative assertion without `pairing`/`paired_positive`, or whose paired positive did not pass | Record invalid (rejected) [ARCH] paired positive required (MVP §18 L1286, L1291), [PROPOSED] rejection |
| A negative assertion whose rejection did not come from `expected_guard`, or an empty response | `NoData` for that assertion [ARCH] cannot prove the guard (MVP §18 L1291), [PROPOSED] class |
| A negative assertion whose forbidden request **succeeded with real content**: `observed_guard = "ACCEPTED"` (the reserved token `evidence::OBSERVED_ACCEPTED`; no SEAM-20 name can take it, because every registered name carries its domain prefix) and `passed = false` | A failed assertion: on an otherwise healthy run the outcome is `ProductFailure`, never `NoData`. `ACCEPTED` with `passed = true` is rejected [ARCH] a product failure is never relabelled (MVP §18 L1289), [PROPOSED; SEAM-01 0.32] class (WP-D0-03: before 0.32 an accepted request could only be recorded as an empty response, so a security failure read as NoData) |
| A fault-injection run without a passing `positive_precheck` on the intended path | `NoData` [ARCH] positive first (MVP §18 L1289), [PROPOSED] class |
| A negative assertion with no `falsified_by` | Record invalid (rejected) [ARCH] falsification step (MVP §18 L1285, L1291), [PROPOSED] rejection |
| A `real-card` CT with a record of level `unit` or `golden-fixture` | Does not satisfy the CT [ARCH] (MVP §4 L306) |
| A `multi-card` CT, or any independent-failure-domain, remote-RDMA or quorum claim, with a single-card record | Does not satisfy the CT [ARCH] (MVP §3 L254; CPD §6 L267) |
| The system under test fails its recovery or availability contract during a fault test | `ProductFailure` [ARCH] (MVP §18 L1289) |
| A product failure reproduced on rerun | Stays `ProductFailure`; cannot be reclassified `HarnessFailure` [ARCH] (MVP §18 L1289; CHECK L78) |
| `NoData` and `HarnessFailure` runs | Published separately; rerun only after harness repair [ARCH] (MVP §18 L1291) |
| An empty `health_pre` or `health_post` | `NoData`: a missing probe is not a healthy one [ARCH] (MVP §18 L1282-L1284), [PROPOSED] class |
| A recorded outcome the rows above do not permit (for example `Pass` with an unhealthy probe; `Pass` with no assertion or with a failed one; `ProductFailure` with no failed assertion and no fault injection) | Record invalid (rejected); the harness records the outcome the rules require [PROPOSED; SEAM-01 0.3] |
| A run with no NoData reason (healthy probes, every expected guard reached, any fault precheck passed) and a failed assertion, recorded as anything but `ProductFailure` | Record invalid (rejected): a product failure is never relabelled `HarnessFailure`, `Unsupported` or `NoData` [ARCH] (MVP §18 L1289; CHECK L78), [PROPOSED] rejection |
| `NoData` with no NoData reason; `HarnessFailure` with neither a NoData reason nor a non-empty `harness_failure`; `harness_failure` set on another outcome; `Unsupported` with a failed assertion | Record invalid (rejected) [PROPOSED; SEAM-01 0.3] |
| A `dev_limitations` or `labels` string outside the registered vocabulary, `secrets_removed = false`, or a malformed ID, digest, revision or time | Record invalid (rejected) [PROPOSED; SEAM-01 0.3] |
| `purpose = ct` with an empty `ct_ids` or a non-empty `qualifies`; `purpose = qualification` with a non-empty `ct_ids`, an empty `qualifies`, or a `qualifies` entry that is not a `WP-…`, `M0-F…`, `OD-…` or `EX-…` reference | Record invalid (rejected) (INV-WS-48) [PROPOSED; SEAM-01 0.6] |
| A valid `purpose = qualification` record | Never satisfies any CT at any level and never enters a statistic; the outcome rules above apply to it unchanged (INV-WS-48) [PROPOSED; SEAM-01 0.6] |

Run purpose [PROPOSED; SEAM-01 0.6]. A CT run produces evidence for the CTs it names. A qualification run qualifies
the harness, a tool or a platform fact (for example `card-guard` itself, M0 F08, or a card's user-namespace policy)
and claims no CT: it carries `purpose = qualification`, no CT ID and a `qualifies` list. Before 0.6 such runs carried
the placeholder `CT-WS-15` because a record needed a CT ID; 0.6 retires the placeholder use of CT-WS-15 (CT-WS-15 itself stays a live CT). Both purposes are run and
published the same way and keep the five outcomes; only `evidence::satisfies` and `evidence::statistics_eligible`
treat a qualification record as counting for nothing.

The DEV-0 runner [PROPOSED; SEAM-01 0.32] (WP-D0-03 tasks 1-3; `nv-stx-testkit::runner`). Three plan fields,
each defaulting to absent, so older plans are unchanged:
- **`pin`** (`TargetPin`: `observe`, `node_id`, `mode`, `mode_epoch`, `loaded`, `fixtures`). Before anything is
  copied, the runner runs `observe` on the target. It prints one JSON object, at most 64 KiB, and unknown fields are
  ignored. A pinned field that differs or is absent, unreadable output or a non-zero exit is the pre probe
  `target-pin` Unhealthy, so the workload never starts and the run is `NoData` (PDE §6 L133). The runner observes
  again after the workload: a node, mode or epoch that changed is the post probe `target-pin` Unhealthy. The record's
  `target.node_id`, `mode` and `mode_epoch` are the observed values, and its `fixtures` are the pin's, with their
  seeds.
- **`probes`** (`ProbeSpec`, named from a closed vocabulary: `management-readiness`, `channel-state`,
  `tikv-pd-health`, `clock-preflight`). Each runs on the target before and after the workload. Exit 0 is Healthy, any
  other exit Unhealthy, a transport error Unreachable. An unhealthy pre probe means no workload. A name may appear
  once.
- **`AssertionSpec::Refused`** (`paired_positive`, `pairing`, `expected_guard`, `falsified_by`): a negative assertion.
  - The workload reports `nvstx-guard <id> <CODE>`, where CODE is the SEAM-20 name read from the response (for S3
    the `x-nv-stx-error-code` header, SEAM-07 §3.22), or `nvstx-accepted <id>`. No report is an empty response.
  - The plan is refused when `paired_positive` is not a positive assertion of the same plan, when `expected_guard`
    is not an `Active` code in the SEAM-20 registry (`nv_stx_errors::registry`), or when the pairing is
    `InjectedFailureVsIntactRoundTrip` (this runner records no fault injection).

Every command argument in `observe` and `probes` is a safe token (`[A-Za-z0-9/._=:,@+-]`, the program never an
option) and is single-quoted in the target script.

Build-record binding for card runs [PROPOSED; SEAM-01 0.6]. A run plan's artifact may name the `xtask dist` build
record it was built by (`build_record`). Before any card command the runner validates that record and refuses the
plan unless the local binary's SHA-256 equals the record's `binary.sha256`, the record's `artifact` is the artifact's
name, its `target` is `aarch64-unknown-linux-gnu`, its `profile` is `release` and its `source.revision` equals the
plan's `source_revision`; the run record lists each build record in `raw_results` (INV-WS-49). A plan whose
artifacts name no build record keeps the hand-written interim provenance block (status `interim-pre-0.5`, the XO's
rule for the first card windows), for either purpose, until this seam defines a record for third-party artifacts
(TiKV/PD, HAProxy, vendor binaries) that no `xtask dist` run produces; when CT plans must give a record for every
artifact is OD-WS-21. A card plan carries provenance in one of the two forms (the runner's `Target::Card` rule).

Standard probes for the fsp01 development card [PROPOSED; the probe categories are ARCH (MVP §18 L1289)]:
driver host health, console control-channel health, authenticated agent readiness (an authenticated request,
not only a TCP connect), required quorum/key/transport dependencies of the scenario (TiKV/PD members, KMS when a
key-using feature is selected, the transport the scenario claims), data-disk presence when the scenario needs
XFS (`/mnt/kingston1tb`, host-exported NVMe-oF, labelled development-only because it does not meet MVP §1
constraint 3, MVP §1 L48), the `card-guard` heartbeat timeout covering the whole run, card temperature
(recorded, not an abort limit: thermal run control is throttle-only, operator decision, 1 November 2026 (D25)),
and clock offset (recorded, because the card clock can be more than a year behind after reboot). A run pulls back
on a throttle signal; a non-thermal guard abort (heartbeat, NVMe loss, mlx5 fatal, card unreachable, memory or
free-space floors) or a missing data disk yields `NoData`.

Regression consumers [ARCH] (MVP §18 L1270): CP-007/CP-008 and the ordinary S3, metadata, protection and
native-adapter conformance suites become explicit consumers in every verification manifest once they exist;
`xtask consumers` lists them for any change to a contract they import.

Verification manifest `schemas/evidence/verification-manifest.v1.schema.json`, committed under
`evidence/verification/<yyyy>/<change-id>.json` [ARCH] record modified files, tests and dependent consumers
(MVP §18 L1270, L1276), [PROPOSED] format:

```json
{
  "schema": "nv-stx.evidence.verification-manifest.v1",
  "change_id": "<commit or PR>",
  "seams_touched": ["SEAM-01"],
  "modified_files": ["Cargo.toml", "crates/nv-stx-kernel/src/authority.rs"],
  "new_tests": ["ct_ws_07_core_binaries_exclude_providers"],
  "existing_consumers": [
    { "symbol": "CapabilityToken", "command": "grep -rl CapabilityToken crates/*/tests tests/scenarios",
      "files": ["crates/nv-stx-extension/tests/broker.rs"] }
  ],
  "consumer_runs": [ { "test": "nv-stx-extension::broker", "run_id": "r-0192", "outcome": "Pass" } ],
  "harness_health": { "pre": "Healthy", "post": "Healthy" },
  "falsification": [ { "assertion": "a-17", "method": "BrokenDouble", "detected": true } ]
}
```

Benchmark evidence: raw benchmark inputs, software versions and results are kept in the repository [ARCH]
(MVP §18 L1366); M0 delivers a reproducible hardware benchmark harness [ARCH] (MVP §23 L1692). Layout
[PROPOSED]: definitions in `tests/benchmarks/<profile>/benchmark.toml`, results in
`evidence/benchmarks/<date>-<run-id>/` with the run record, build records and raw files (files over 1 MiB
through Git LFS in this repository, OD-WS-10). Criterion micro-benchmarks in crate `benches/` are host-only and
never qualify a hardware claim [PROPOSED]; host unit timing does not qualify core-only footprint claims [ARCH]
(MKT §17 L771).

Benchmark definition `benchmark.toml` = `nv-stx.evidence.benchmark.v1` (`schemas/evidence/benchmark.v1.schema.json`
documents its JSON form; `cargo xtask evidence validate` reads the TOML and dispatches on `schema`, and the `xtask ci`
step "evidence validate (benchmarks)" checks every `benchmark.toml` under `tests/benchmarks/`; implemented by
`tools/xtask` `benchmark`, which already links `toml`, so `nv-stx-testkit` gains no dependency) [PROPOSED; SEAM-01 0.6]. A benchmark is a named set of run plans
(`nv-stx.m0.runner.plan.v1`) plus its methodology fields:

| Field | Content |
|---|---|
| `schema`, `id` | `"nv-stx.evidence.benchmark.v1"`; `[A-Za-z0-9._-]+` |
| `purpose`, `ct_ids`, `qualifies` | As in the run record: a `ct` benchmark names its CTs, a `qualification` benchmark names what it qualifies |
| `profile` | A methodology profile of the table below, or `m0-lab` for M0 lab and qualification runs |
| `level`, `cards`, `nodes` | `real-card` or `multi-card`; card SKUs (`bf3`, `bf4`, reported separately); node count. Generic-host qualification uses `generic-host` or `multi-host` and host classes, never card SKUs (§3.22, 0.14) |
| `metrics` | Metric names; counting rules are SEAM-18's |
| `thresholds` | `{ metric, bound, unit, state, record }`: `metric` one of `metrics`; `bound` a comparison such as `"<= 2.0"`; `unit` optional (SEAM-01 0.7); `state` `proposed` or `achieved`; `record` the repository path of the run record that measured it, required for `achieved` (§3.20 "Thresholds": architecture numbers are proposed criteria, not results) |
| `runs` | Repository paths of the run plans the benchmark consists of; the workload, its arguments and each run's own duration limit are in the plan (`guard.workload`, `guard.max_duration_s`) |
| `seed` | The workload seed, or `"none"` for a deterministic workload [PROPOSED; SEAM-01 0.7] |
| `warmup_runs`, `repetitions` | Warm-up runs discarded before measurement (default 0) and measured repetitions (default 1, at least 1) [PROPOSED; SEAM-01 0.7] |
| `max_duration_s` | The duration cap: every listed run plan's `guard.max_duration_s` is at most this [PROPOSED; SEAM-01 0.7] |
| `required_dev_limitations` | `dev_limitations` (the registered vocabulary above) that every listed run plan must carry, so a run cannot drop a limitation the benchmark is labelled with [PROPOSED; SEAM-01 0.7] |
| `bom` | `{ path, sha256 }`: `path` a committed `evidence/bom/**/bom.json.raw` (SEAM-19 `platform-bom.v1`, WP-M0-05), `sha256` the SHA-256 of that file's committed bytes, which the validator computes from the file; it binds the benchmark to the hardware and software it ran on [PROPOSED; SEAM-01 0.7] |

`evidence validate` rejects a benchmark whose `id` is not `[A-Za-z0-9._-]+`, whose run plan is missing or fails
`validate_plan`, whose run's `purpose`, CT IDs or `qualifies` differ from the benchmark's, whose `multi-card` level is
backed by a run with a one-card topology, or that marks a threshold `achieved` without a run record. Since 0.7 it also
rejects `repetitions = 0`, a run whose `guard.max_duration_s` exceeds `max_duration_s`, a required limitation that is
unregistered or missing from a run, and a `bom` whose file is missing, outside `evidence/bom/` or whose bytes do not
hash to `bom.sha256`; and a `purpose = ct` benchmark must name `seed`, `repetitions`, `max_duration_s` and `bom`,
because it produces counted evidence (MVP §18 L1366: software versions kept with the results). A qualification
benchmark may omit them [PROPOSED; SEAM-01 0.7].

Benchmark methodology owned here (definition fields and acceptance rules) [ARCH] unless marked:

| Field or rule | Content | Source |
|---|---|---|
| `profile` | `disabled`, `metadata-only`, `streaming`, `full-validation`, `async-ocr-vector`, `derived-get` for plugin profiles; the eight dedup/compression/encryption combinations with unselected packages physically absent for transform profiles; `core-only` states absent/dormant/enabled-empty/active-management/enrolled-maintenance | MKT §12 L624; MVP §18 L1342, L1358; CPD §6 L275 |
| `cards`, `nodes` | Card SKUs (BF3 and BF4 reported separately), 1 node up to 64 storage nodes across representative multi-rack configurations; combined LB/storage development mode as its own profile | MKT §12 L624; MVP §21 L1573 |
| Metrics | Throughput, p50/p95/p99 latency, CPU/RSS, memory copies, pinned bytes, cache-cold behaviour, small-object/list rates, cross-rack traffic, impact on repair and foreground S3 | MKT §12 L624 |
| Speedup claims | Must include frontend capacity, rack uplinks, connection skew, TLS termination and relay traffic; owner locality alone earns no claim | MVP §23 L1684 |
| Line-rate claims | Never from a laptop or host-only run | MKT §12 L624 |
| Adapter overhead | The ordinary adapter path is measured against its direct path, with added copies, allocations and remote calls accounted | MVP §4 L343; MVP §18 L1325 |
| Thresholds | Release thresholds are set from the measured baseline after M0; numbers in the architecture are proposed acceptance criteria, not achieved results | MKT §12 L624; MVP §1 L50 |

Counting rules for each metric are SEAM-18's; resource-fit numbers and size budgets are SEAM-19's [PROPOSED].

Evidence bundles: a repeatable bundle exports source, build records, card profile, topology, seeds and results
with secrets removed [ARCH] (CPD §6 L267); its manifest is `schemas/evidence/bundle.v1.schema.json` [PROPOSED].

### 3.21 `cargo xtask` command surface

All commands are [PROPOSED]; they implement the invariants of §4.

| Command | Purpose | Gate |
|---|---|---|
| `check-layers` | Layer table, forbidden edges, same-layer allowlist, acyclicity of the graph and of the allowlist, `[native-providers]`, `[fabric-providers]` and the fabric provider's absence from every `default` and `generic` feature closure (0.16), `[kms-providers]` (the edge and its permitted module paths), per-artifact `[artifacts]` edges, per-feature `[mint]` allowlist and `[mint.kinds]` call sites, `[mint.dev-only]` sealed test features (0.30), plugin purity. Since 0.44, the core/plugin boundary (INV-WS-60): R1, no hardware or vendor library in L0-L4, the plugin SDK or the core-only artifacts (a transitive `[[forbidden]]` row), nor as a direct edge of the data services (a second, direct-only row); R2, every normal provider edge of an `[artifacts]` package is optional; R3, no package links a plugin (`check_core_plugin_boundary`). R4, the zero-provider build, is the `ci` step "zero-provider build". Since 0.47, no `[artifacts]` package enables `nv-stx-extension/cabi-prototype`, on its dependency edge or through a feature forward (`check_cabi_prototype_absent`; SEAM-16 CT-EXT-95), so the provisional C ABI loader stays out of every release graph while OD-WS-04 is open. Since 0.48, `nv-stx-journal` stays in the agent and the helper (INV-WS-61, a transitive `[[forbidden]]` row from lb, storage, kms, console, verifier and `@L5`). Since 0.51, the attestation boundary (INV-WS-62, `check_attestation_boundary`): (a) an edge to an `[attestation-providers]` member only as the `[attestation-boundary]` linker's optional normal edge; (b) no core feature with a banned token (the linker's `provider-attest-<x>` enabling `dep:nv-stx-attest-<x>` excepted) and no member `default` set enabling `verify`; (c) no core identifier with a banned token (the linker's `nv_stx_attest_<x>` crate paths excepted), in every file a target root, an `include!`, a `#[path]` or an out-of-line `mod x;` reaches; (d) no core product string literal with a banned token unless it equals an `allowed-literals` entry of its package; plus the table checks (members in L5 and in the linker's `[artifacts]` row, every `nv-stx-attest-*` package a member, xtask's floors and ceiling) and stale allowed literals. Since 0.53 (§3.5), the `TypedId::generate` routes of every package except the kernel and `nv-stx-types` (G1-G8, every target and every `include!`/`#[path]` target, names through the DM registry), the `nv-stx-kernel::ids::mint` call sites of every kernel-linked package against `[mint.kernel-kinds]`, the kernel's own funnel, and the `[mint.kernel-kinds]` table itself (kernel-linked `[artifacts]` packages, active registry codes, the retired `[mint.kind-codes]` refused) | CI, every PR |
| `check-seams` | Metadata schema, catalogue IDs, `SEAM_VERSION` vs document version, `// SEAM-NN [INV-<CODE>-NN ][OD-<CODE>-NN]:` tags resolve (§3.8: INV IDs against the seam document's §4, OD IDs against its §12 rows, neither "Retired"; code class `[A-Z0-9]+`), empty `seams-owned` where §3.8 requires it; since 0.5 the shared registry files carry no per-seam version or open-decision count (INV-WS-47: the registry README header "Seams" and "Open decisions" rows, a section 3 Version, Status or Open decisions column, the section 9 per-seam summary table, a bold count in the open-decision schedule's "Total" row) | CI, every PR |
| `seam-status` | Generated registry view (0.5, INV-WS-47): per seam, the catalogue version, the document's Version row and the §12 OD counts (total, open, closed in draft, retired, open by M0, open later, by the router skill's rule), with totals; exits non-zero when a document is missing or its Version row differs from the catalogue. Replaces the hand-kept README counts | On demand (XO, schedule sync) |
| `seam-stamp [--seam SEAM-NN]... [--check [--porcelain]] [--patch PATH] [--derived-edits BASE-REV]` | 0.57 (INV-WS-63): applies each seam's pending changelog fragments (`PLANS/architecture/seams/changelog/SEAM-NN/<version>-<slug>.md`, one table row each) to the regions `schemas/workspace/seam-derived.toml` lists with a closed kind set (`version-row`, `changelog-block`, `catalogue`, `version-const`, `seam-version-const`, `schema-header`, `codegen-hash`): the generated Changelog block, the Version row, the catalogue version and `[[version-const]]`s, `SEAM_VERSION`/`SEAM_VERSIONS`, the SEAM-19 `.nvx` expect files' `seam_version` (0.61), the `x-nv-stx-seam-version` headers and the codegen hash lines; never a wire or format version. No flag: writes the tree (`seam-stamp: wrote <path>`), idempotent. `--check`: writes nothing, exit 1 with `seam-stamp: stamp <path>:<line> want <x> have <y>` lines (a stamp the pending fragments would apply), `seam-stamp: drift <path>:<line> want <x> have <y>` lines (real drift: the committed stamps disagree with the block, or the block is out of order or duplicated) and `seam-stamp: pending <fragment>` lines (`--porcelain`: the sorted paths only). `--patch PATH`: writes nothing to the tree and writes a deterministic `git apply -p1` patch of the stamped view (`git diff --no-index --no-color --no-ext-diff --no-textconv --no-renames --diff-algorithm=myers -U3 --src-prefix= --dst-prefix=` under `GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1`; headers `a/<path> b/<path>`, files sorted, LF only). `--derived-edits BASE-REV`: prints each forbidden edit since BASE-REV (a changed version value on a derived line present in both trees, or any change inside a block) and exits 1 if there is one. From when SEAM-01 0.57's train half (lane nv-stx4) is live, the build train's drop rule calls this command, and only this command, as `cargo xtask seam-stamp --derived-edits <merge-base>` on each member and drops one that edits a derived region (CT-WS-71). Its exemption is decided from the PR's content alone: a pure stamp (`seam_stamp::pure_stamp_change`, token level) or the single named 0.57 migration PR, never a branch name, label or other convention a lane could set. Until the train half is live, the seam owner enforces the rule at review. `cargo xtask ci` does not run it, because the migration and stamp PRs change derived values legitimately. Exits: 0 ok, 1 drift or edits, 2 usage or internal error (nothing written), 3 bad input (malformed or duplicate fragment, conflict markers in a derived file, uncatalogued fragment directory, bad block marker). **Enablement gate:** the build train's stamp step (SEAM-01 0.57's train half, lane nv-stx4) stays off until the SEAM-10 shim ABI version is decoupled from its document version (since 0.61 the SEAM-19 `.nvx` expect files' `seam_version` is a derived region, the fixture form of `schema-header`, so it no longer blocks) and a dry-run `seam-stamp --patch` over all seams passes the full `ci` | The build train's post-merge stamp PR (one open at a time, train-authored, derived regions only, equal to the in-memory stamped view); `--check` is its strict gate |
| `seam-changelog [--seam SEAM-NN]... [--check] [--migrate [--patch PATH] [--verify SHA [--allow-extra FRAGMENT]...]]` | 0.57: regenerates the Changelog blocks only (`seam-stamp` includes it). `--migrate` (one-time; refuses a migrated document) turns the hand-written Changelog sections into fragments, one per entry, with a two-digit ordinal slug prefix so same-version entries keep their order; `--verify SHA` checks against the pinned pre-migration commit that every old entry's whitespace- and escape-normalized text equals exactly one fragment's (none missing, merged or duplicated) and that the block regenerates byte-identically (exit 4: the commit cannot be read, NO DATA, never a pass); `--allow-extra FRAGMENT` (repeatable, a repository path) lets a named post-migration fragment, such as the migration PR's own SEAM-01 0.57 fragment, exist without an old entry and lists it as an allowed extra; an unnamed extra fragment, or a name that is no fragment of the tree, is still an error | Once, in the 0.57 migration PR (and its re-verify against a later base) |
| `check-seams --od-report` | Lists every OD-tagged site (path and line, seam, OD ID) with its OD's state read from the seam document's §12 row by the rule the router skill's registry count uses (closed when the Recommended default cell starts with Closed, Resolved or Decided, with that cell's decision text; otherwise open). This is how the tagged working assumptions of operator decision, 31 October 2026 (D20) are tracked | Every change that closes an OD (§13), and the M0 freeze review |
| `check-unsafe` | `#![forbid(unsafe_code)]` present where required; allowlist matches `unsafe-modules` | CI, every PR |
| `codegen [--check]` | Regenerate or verify committed generated code | CI, every PR |
| `consumers <symbol>` | Lists dependent tests and reverse dependencies for a verification manifest | Developer, PR template |
| `check-deps` | No publication-age check (removed in 0.4; the retired `--today`/`--dates` flags are refused). `dependency-policy.toml` classes (`[pure]`, `[library]`, `[service]`, `[tool]`, `[build-scripts]`, `[proc-macros]`, `[native]`), no first-party manifest, feature or source naming a `[first-party] banned-direct` crate (`ring`, OD-WS-15; `rustls-platform-verifier`, 0.9; `rustls-native-certs`, 0.11), no first-party manifest enabling a `[first-party] banned-features` feature (0.11), no manifest or source naming a `[first-party] confined` crate outside its listed packages (the root manifest's pin excepted; 0.17, INV-WS-57; since 0.29 a `{ normal, dev }` entry checks normal and build dependency tables against `normal` and dev tables against `normal` and `dev`, CT-WS-58) and no first-party source making a `[first-party] banned-calls` call, matched outside comments and strings in a file that names the crate (0.11; INV-WS-53), no test-tier crate (`nv_stx_build::graph::test_tier_crate`: `aws-sdk-*`, `aws-smithy-*`, `aws-sigv4`, `aws-runtime`, `aws-types`, `aws-credential-types`, `aws-config`) and no `crc-fast` `ffi`/`panic-handler` in the graph of any `[artifacts]` package, resolved per build `xtask dist` accepts (`dist::build_matrix`, `nv_stx_build::pipeline::tree_args`, normal edges), fail-closed on a missing build, a resolution error or a graph without the package (0.33; INV-WS-59, CT-WS-59; `xtask dist`'s graph gate applies the same predicate to every built binary), no C/C++ source outside `native/nvidia-shim`, `native/fabric-shim` and the header-only interface files of INV-WS-02 (0.40), the fuzz-deny scope, and a lockfile changed against the base ref without a manifest change (CT-WS-14; the base must resolve). Since 0.9 every check reads the all-features graph (CT-WS-47) | CI, every PR |
| `evidence validate <path>` | Validates run records, benchmark definitions (`benchmark.toml`, `nv-stx.evidence.benchmark.v1`, SEAM-01 0.6) and manifests (§3.20), dispatched on the in-band `schema` ID (a missing or unknown ID is rejected, CT-WS-40); build records and verification manifests from WP-M0-02, run records (`nv-stx.evidence.run.v1`) from WP-M0-03 task 1 by the `nv-stx-testkit::evidence` classification rules (§3.20). A record that cannot be validated yet is exempt only by a named entry in `schemas/workspace/evidence-exemptions.toml` (exact path, exact `schema` ID, reason, removing WP), which every run reports [PROPOSED; WP-M0-02, M0 F76] | CI on `evidence/` changes |
| `check-secrets [path]` | The §6.2 deny-pattern scan (PEM private keys, kubeconfig `*-data:`/`token:` fields, `password=`, `Authorization`, AWS keys, `device_code`/`user_code`, officer shares) over smudged Git LFS content under `evidence/`; reports file and line, never the match [PROPOSED; WP-M0-02 task 3, M0 F40]. **Since 0.22, the identifier scan (INV-WS-58).** It runs `nv-stx-testkit::secrets::IDENTIFIER_PATTERNS` (today only `ec2-instance-id`, `\bi-[0-9a-f]{8,17}\b`) over the text files of `git ls-files -c -o --exclude-standard` under `evidence/` (or under `[path]`). Binary means a NUL in the first 8000 bytes. Committed records and manifests are in scope; operational tools that start a builder by ID and PLANS notes are not (XO ruling, 3 November 2026). It reports path, line and pattern name, never the match. Rules: (1) An unlisted match is an error. (2) A file listed in `schemas/workspace/identifier-exemptions.toml` (path, sha256, count, reason) whose content still has that digest is reported as grandfathered, a warning, with its count checked. (3) A listed file whose digest changed must be clean; if it is clean, or deleted, the entry is stale and must be deleted. (4) Every entry must equal a row of xtask's baked `INITIAL_IDENTIFIER_EXEMPTIONS` (path and sha256), so the list can only shrink without a reviewed xtask change. A listing that lacks `Cargo.toml` or the exemption file, or a failed `git` call, is an error, never an empty pass. [PROPOSED; XO ruling and nv-stx owner ruling, 3 November 2026] **Since 0.36, a tree without `.git`.** The off-card runner's trees are `git archive` extractions with no `.git` (`offcard_build.py` `test` and `dist`). There the listing is the root file `.nv-stx-tracked-files` (`nv_stx_build::pipeline::TRACKED_FILES_MANIFEST`), which `source_archive` adds to every archive: the header `nv-stx-tracked-files/1` NUL, then every path of `git ls-tree -r -z --name-only <rev>`, each NUL-terminated. The paths come from git's tree object, not from the archive's members, so an archive that lost a file (an `export-ignore`, a filter) fails the scan instead of passing it. Rules: (a) when `.git` exists (a directory or a worktree file), git lists the tree, and a failed `git` is an error with no fall-back to a manifest; (b) without `.git`, a missing manifest, a wrong header or non-UTF-8 content is an error; (c) the floor above applies to the manifest too; (d) a listed path under the scope that is missing from the tree is an error (the tree is not the archive the manifest describes); (e) without git, untracked files are not scanned (the runner's trees have no work-tree edits). The manifest is not a tracked file: `.gitignore` lists it (so the `ci` leg's one-commit repository leaves it out), `source_archive` refuses a revision that commits a file of that name, and `tree_digest` skips it, so `source.tree_sha256` is unchanged. [PROPOSED; XO ruling, 3 November 2026] | Part of `ci` |
| `dist-compare <a> <b>` | Compares two build records of one revision: artifact, target, CPU baseline, glibc maximum, `NEEDED`, features, dependency closure, lockfile, source tree and profile must match; binary digests may differ (CT-WS-29, INV-WS-46) [PROPOSED; WP-M0-02] | Builder pair, per release |
| `check-schemas` | Every file under `schemas/` declares owning seam and version and follows one of the three naming cases of §3.18; every binary format has golden fixtures; each header's seam exists in `seam-catalogue.toml` and its `x-nv-stx-seam-version` equals that seam's catalogue version; every `schemas/` path named in a seam document's header "Machine-readable schemas" row exists (a failure from that document's Version 1.0, a warning before it; §3.18, CT-WS-39) | CI, every PR |
| `coverage-check` | API coverage manifest drift check (rules owned by SEAM-17) | CI, every PR |
| `package-core --agent <dir> --helper <dir> --ctl <dir> --out <dir> --source-date-epoch <n> [--version <v>]` | The SEAM-19 §3.16 core-only `.deb` from the three `dist` outputs of one clean release revision, target and deployment profile (each record binding its binary and SBOM), laid out per SEAM-19 §3.9, written by `nv-stx-build::deb` (the §3.16 dialect); refuses a budget row over SEAM-19 §3.16 before writing; no core `.nvx` until SEAM-19 OD-DEP-34 (0.38) [PROPOSED; WP-D0-02]; since 0.57 it refuses a tree with pending changelog fragments or seam-stamp drift (`seam_stamp::strict_check`, INV-WS-63): a release record built from a pending tree (which `dist` allows) is refused here, where it is consumed [PROPOSED; owner ruling on plan-check A5, option (a)] | Per release, after `dist` |
| `dist -p <pkg> [--bin <name> \| --example <name>] [--profile release\|dev]` | Per-artifact build, ELF checks, debug split, SBOM, unsafe inventory, build record; `--example` builds test tooling with the same pipeline and `artifact_kind = "example"` (§3.6, INV-WS-50); the release feature audit also fails an artifact whose resolved rustls has the `ring` provider unless the built target's own sources (its root file and the modules its `mod` declarations reach, never another target or the library) call an aws-lc-rs installer (`install_crypto_provider()` or `.install_default()`), which proves the call is present but not that it runs first (INV-WS-52, CT-WS-48) [PROPOSED; SEAM-01 0.6 for `--example`, 0.10 for the provider audit]; since 0.57 it refuses seam-stamp drift at every profile and only reports pending changelog fragments (`dist: stamps pending: <n>`; `seam_stamp::dist_gate`, INV-WS-63), so a release build of a pending tree succeeds and `package-core` refuses its record [PROPOSED; owner ruling on plan-check A5, option (a)] | Builder only (a `dev` build also runs on a workstation) |
| `ci` | fmt, clippy, clippy with `--all-features` over every first-party package that declares `[features]` (0.9, CT-WS-47), unit tests (`test --workspace`, default features; since 0.54 with `--no-fail-fast`, CT-WS-67), and (0.26, CT-WS-47) the tests of the same feature packages with `--all-features` in one invocation, the package list taken from the same `feature_packages` call as the lint (one invocation unifies features across those packages, so a package whose own `--all-features` set fails only in isolation could be masked; per-package runs are the remedy if that ever happens), all checks, `check-secrets`, the verification-manifest rule (a change touching Rust, schemas, native code, manifests or seam documents adds `evidence/verification/*.json`, CT-WS-16), `cargo deny`, nested workspaces `plugins/` and `fuzz/` (build only; `fuzz/` once a target exists). **Since 0.54, step selection (CT-WS-67)** [PROPOSED; XO order of 4 November 2026, the build train's static pre-flight]. The steps are the 23 names of `ci::STEPS`, in run order, each printed as `== ci: <step>: pass\|FAIL`. With no selection `ci` runs every step in that order, as before. `--only <step>` (repeatable, one exact name per flag, since a name may hold a comma) runs only the named steps, still in run order. `--preflight` runs exactly `ci::PREFLIGHT_STEPS`, the static pre-flight set: fmt, check-seams, check-schemas, evidence validate, check-secrets, verification manifest, `cargo deny`, `cargo deny (plugins)` and `cargo deny (fuzz)`, none of which compiles anything beyond xtask. The two flags are mutually exclusive, and an unknown name exits 2 with the valid names. A step is run only when it is selected, and `cargo metadata`'s feature-package list loads only for a selected feature step. A selection prints `ci-select: <n> of 23 step(s): [...]` first. Every run prints `ci-time: <step>: <seconds> s` after each step line; it never starts with `== ci:`, so the train's step parsers ignore it. A step name `run` uses that is missing from `STEPS` is an error. **Both test steps run every test binary** (`--no-fail-fast`, 0.54): a red test step has then run every binary and names every failing target, so the build train can re-run exactly those targets once to tell a flake from a failure (XO order of 4 November 2026; `PLANS/implementation/notes/OPS-train-speedup-2.md` §2.2, option (a)). A green run is unchanged. **A selected run is never a ci result** (the SEAM-01 owner's review of #604): a run with `--only` or `--preflight` checks only the steps it names, so it is never reported as a ci pass in a train verdict, a receipt claim, an `AARCH64 VERDICT` line or a CT-WS-16 consumer run | CI; the build train's static pre-flight (`--preflight`, `--only`) |

### 3.22 Deployment profiles (D35)

[ARCH] D35 adds a second deployment profile, `generic-host`: a plain x86_64 or aarch64 Linux host with
direct-attached NVMe, no BlueField and no DOCA. It sits beside `bluefield` and never replaces it (MVP §24 L1766-L1781).
SEAM-19 §3.28 defines the profiles and host classes. This subsection holds the workspace, build and evidence rules
[PROPOSED], and every BlueField rule above is unchanged.

| Item | `bluefield` | `generic-host` |
|---|---|---|
| Runs-on class (§3.2) | `card` | `card`, meaning "a node". The manifests keep `targets = ["card"]` |
| Server product targets (§3.15) | `aarch64-unknown-linux-gnu` | `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu` [ARCH] (MVP L1690, §24 L1775) |
| NVIDIA code | `[native-providers]` crates per the artifact's feature set | None, on either architecture: no `nv-stx-nvidia*` crate, no CP-015, no shim; CP-010..CP-012 only as their portable software providers, built without the DOCA engine feature (SEAM-16 OD-EXT-31 (a)) [ARCH] (MVP §24 L1775) |
| Non-NVIDIA RDMA (fabric) code (0.16) | Only with the services' `provider-fabric` feature, in no default set (`check-layers`, CT-WS-54) | Only with `provider-fabric`, which no `generic` set includes (`check-layers`, CT-WS-54); `nv-stx-fabric*` and `nv-stx-fabric-transport` are not NVIDIA code, so the row above does not cover them [PROPOSED] (SEAM-10 §3.24) |
| Build record | `deployment_profile` absent or `bluefield`; target aarch64 | `deployment_profile = "generic-host"`; target x86_64 or aarch64 |
| Evidence `level` (§3.20) | `real-card`, `multi-card` | `generic-host`, `multi-host` [ARCH] (MVP §24 L1777) |

**Build rules [PROPOSED, D35 item 2]:**
- **Named feature set.** Each service declares a named `generic` feature set (for example
  `nv-stx-storage/generic`), never a hand-kept `--no-default-features` list. `xtask dist --deployment-profile
  generic-host` builds it.
- **Graph audit, both ways.** `dist` runs a per-profile graph audit and refuses a mismatch. A `bluefield` server
  artifact that should carry CP-015 must contain it. A `generic-host` artifact's resolved graph must contain no
  `nv-stx-nvidia*` crate and no CP-015. A CP-010..CP-012 crate may appear only with its DOCA engine feature off,
  which the `nv-stx-nvidia*` check then proves (XO ruling R-H; SEAM-16 OD-EXT-31 (a)). A test proves both directions.
  Since 0.51 the audit also holds each card build to its profile's attestation provider (INV-WS-62; SEAM-16 §3.19.6
  item 6; `dist::audit_attestation_profile`): a `generic-host` graph contains no `nv-stx-attest-bf3`, a `bluefield`
  graph no `nv-stx-attest-tpm`, and a package declaring a profile's `provider-attest-*` feature contains that
  profile's provider.
- **Class, profile, triple and features.** `dist` refuses any mismatch between artifact class, profile, triple and
  features: `ws` names no profile, `bluefield` is aarch64 only, and `generic-host` builds use the generic feature set.
  The default class no longer follows the triple: a server build states `--artifact-class card --deployment-profile`
  explicitly.
- **x86_64 server artifacts** meet every rule that card artifacts meet:
  - INV-WS-32: a GNU build-id, a separate debug file, and full RELRO. `.cargo/config.toml` gains the same
    `[target.x86_64-unknown-linux-gnu]` section as aarch64, checked with `readelf -n`;
  - GLIBC ≤ 2.35;
  - the default target CPU features.

  `rust-toolchain.toml` lists the x86_64 target. Release builds run on a named, isolated x86_64 release builder,
  never the shared box, with provenance and an SBOM per architecture (XO ruling R-I).
- **x86_64 artifacts are native builds only** [PROPOSED; 0.15, measured 1 November 2026]. The aarch64 builder
  installs the x86_64 rust-std on first use and checks x86_64 code offline. It cannot build an x86_64 artifact:
  `aws-lc-sys` needs an x86_64 C compiler (`x86_64-linux-gnu-gcc`), which the builder image does not carry, and
  every nv-stx binary links aws-lc-rs. A cross build would need that compiler and a linker override, which is a
  builder-image change for the operator. The aarch64 card artifacts keep both builders (§3.16).
- **The sandbox CTs** (SEAM-16 seccomp and namespaces) run on real x86_64 and aarch64 kernels, not only the BPF
  interpreter. They record the Ubuntu 24.04 AppArmor setting that restricts unprivileged user namespaces.
- **`dist` writes `deployment_profile = "generic-host"` for generic builds and nothing for `bluefield` builds,**
  so every `bluefield` record keeps its bytes (D35 item 2).
  - A `card` build without `--deployment-profile` is `bluefield`, and `dist` refuses it for x86_64.
  - Until both SEAM-19 step-4 verifiers (`nv-stx-package` `verify.rs` and `tools/fixture-ref/nvx.py`) accept the
    field, which comes with SEAM-19 §3.28.2's C1/C2/C9 change, a generic build record is refused at packaging as an
    unknown field. A generic artifact can be built but not packaged: the gap fails closed, never open.

**Evidence rules (implemented in 0.14):**
- **Levels.** The run-record `level` gains `generic-host` (one host) and `multi-host` (≥ 2 distinct hosts). Under them,
  `topology[].card` names the host.
- **`satisfies()`.** A `real-card` or `multi-card` CT is never satisfied by a generic level. A `generic-host` CT is
  satisfied only by `generic-host` or `multi-host`. A `multi-host` CT needs `multi-host` over two hosts. Each work
  package row ticks only on its own class (XO ruling R-A; INV-WS-54).
- **Host facts.** `target` gains `host_class` (`generic-x86_64-nvme` | `generic-aarch64-nvme`), `instance_type`,
  `virtualization` (`metal` | `virtual`) and `write_cache` (`enabled` | `disabled` | `not-exposed`). `evidence
  validate` applies these rules:
  - a generic-host record must state `host_class`, `virtualization` and `write_cache`;
  - a card, unit or fixture record must carry none of the four;
  - a generic-host record names no `card_model`;
  - `virtual` needs the limitation `virtualized-host`;
  - any record with an `instance_type` needs `crash-consistency-only`, because power-loss durability is never proven
    on a cloud instance (MVP §24 L1778).
- **Limitations.** `dev_limitations` gains `ephemeral-instance-store`, `no-encryption-at-rest` (EC2 phase 0 before
  software CP-011, XO ruling R-B), `crash-consistency-only` and `virtualized-host`.
- **Build record.** It gains the optional `deployment_profile` (`bluefield` | `generic-host`):
  - absent means `bluefield`, so every record written before 0.14 keeps its bytes;
  - a `card` record's (profile, triple) pair must be one SEAM-19 §3.28.2 allows;
  - a `ws` record names no profile (INV-WS-55).

## 4 Invariants

| ID | Invariant | Tag |
|---|---|---|
| INV-WS-01 | Every service, provider and plugin executable deployed to a card is built for `aarch64-unknown-linux-gnu`, off card; no card ever runs Cargo, rustc or a build hook | [ARCH] (MVP §3 L240; MVP §4 L310; CPD L19-L21; PCFG §7 L195) |
| INV-WS-02 | All plugin-owned and provider executable code is Rust [ARCH] (MVP §20 L1521; DIST §1 L11; MKT §5 L178; NVI §3 L138). First-party C/C++ exists only under `native/nvidia-shim` and `native/fabric-shim` (0.16) and reaches Rust only through `nv-stx-nvidia-sys` and `nv-stx-fabric-sys` respectively [PROPOSED] (implements MVP §1 L10). Since 0.40 two header-only interface locations are admitted besides: `native/include/*.h` (shared FFI declarations, owned by SEAM-10) and `schemas/ffi/*.h` (normative interface headers, owned by the seam that names them, carrying the schema header stamps). Each is a direct-child `.h` holding declarations only: no function body, no `inline` function, no `#define` whose replacement contains `{` (a body hidden in a macro; constant and expression macros stay allowed), no other file type and no build rule (CMake, `build.rs`, `cc`) beside them. They reach Rust only through an existing `-sys` crate or generated bindings [PROPOSED] (owner ruling, lane nv-stx, 3 November 2026, for the provider C ABI of SEAM-16 §3.19.4). Third-party native code (AWS-LC under `aws-lc-rs`, the vendor PKCS#11 module under `cryptoki`, the C runtime) is allowed only as declared, versioned dependencies behind reviewed Rust interfaces (INV-WS-44) [ARCH] (MVP §10 L722; DIST §1 L13; MKT §5 L180) | mixed, as marked |
| INV-WS-03 | Every plugin author crate defaults to `#![forbid(unsafe_code)]` and every `nv-stx-plugin` template generates it; an unsafe exception exists only when explicit, bounded and system-qualified, and no tenant installation, bucket binding or bucket setting can grant one; first-party plugins in `plugins/` take no exception | [ARCH] (MVP §4 L300; MKT §5 L178-L180; CPD L19; CPD §6 L242; PDE §5 L103), [PROPOSED] for the first-party no-exception rule |
| INV-WS-04 | Every `unsafe` block carries a `// SAFETY:` comment covering ownership, bounds, aliasing and lifetime | [ARCH] (MVP §4 L292) |
| INV-WS-05 | `unsafe` appears only in crates and modules listed in `unsafe-allowlist.toml`; every other crate root has `#![forbid(unsafe_code)]` | [PROPOSED] (implements MKT §5 L180) |
| INV-WS-06 | Generated low-level RPC/ABI shims live only in separately reviewed SDK crates qualified once per profile: `nv-stx-plugin-sdk-rt` for plugin workers and, if `cdylib` is selected, `nv-stx-provider-abi` for providers | [ARCH] separate reviewed boundary (MKT §5 L178; DIST §1 L11; CPD L19), [PROPOSED] crate names |
| INV-WS-07 | The dependency graph satisfies `schemas/workspace/layers.toml` and the forbidden-edge table of §3.3; the graph and the same-layer allowlist itself contain no cycle | [PROPOSED] |
| INV-WS-08 | `nv-stx-kernel` depends on no provider, TiKV client, S3/XML parser or NVIDIA crate | [ARCH] (MVP §20 L1440, L1466-L1469) |
| INV-WS-09 | The core-only binaries (`nv-stx-agent`, `nv-stx-helper`, `nv-stxctl`) contain no provider crate, TiKV client, NVIDIA library or SDK/developer asset [ARCH] (MVP §20 L1416-L1418; MVP §3 L183; MVP §23 L1736; PDE §2 L29); they contain no object engine or extension host runtime, and their ELF `NEEDED` entries are limited to an allowlist of glibc libraries plus the GCC unwinder runtime (`libgcc_s`) that Rust's `-gnu` targets use, the exact list recorded from the real artifacts at M0 [PROPOSED]. Every part of this invariant, and §3.10's no first-party `unsafe`, is judged on the artifact's resolved graph as `xtask dist` builds it (one package per invocation, per target and deployment profile, with dist's features), so an optional edge counts only when enabled (§3.6, 0.21) [PROPOSED] | mixed, as marked |
| INV-WS-10 | TLS, crypto and schema libraries are ordinary compiled dependencies of the binaries that use them, never provider packages | [ARCH] (MVP §20 L1418; CPD §1 L35; MKT §1 L27; ADMIN §1.1 L21) |
| INV-WS-11 | `aws-lc-rs` is the only crypto provider and the only crypto API that first-party code uses, and `rustls` uses it; `openssl` and `native-tls` are absent from release graphs; `ring` is never a direct dependency of, enabled by, or called from a first-party crate and appears only as a transitive dependency of third-party crates listed as `deny.toml` `wrappers` (amended 1 November 2026, OD-WS-15) | [ARCH] `aws-lc-rs` default provider and `rustls` TLS for the Rust KMS (MVP §10 L720-L722; MVP §22 L1646; CONF §7 L320), [PROPOSED] extension to every release graph and the `openssl`/`native-tls` bans; the `ring` rule is the operator ruling of 1 November 2026 ("only allow ring in third party packages, dont use it yourself"; not a FIPS-certified project) |
| INV-WS-12 | The Rust toolchain is pinned and `Cargo.lock` is committed [ARCH] (PDE §5 L105; DIST §2 L27; PCFG §7 L195; MVP §23 L1690); the pin lives in `rust-toolchain.toml` and every build uses `--locked` [PROPOSED] | mixed, as marked |
| INV-WS-13 | `tikv-client` is pinned exactly and is a direct dependency only of CP-019 | [ARCH] pin (MVP §6 L395), [PROPOSED] confinement |
| INV-WS-14 | `cryptoki`, when present, is `>= 0.12.1` and a direct dependency only of CP-022 | [ARCH] (MVP §10 L734), [PROPOSED] confinement |
| INV-WS-15 | Release artifacts' resolved features contain no `test-doubles`, `hazmat`, `deterministic-rng` or forbidden feature names; zeroisation features are on | [ARCH] (MVP §10 L724), [PROPOSED] check |
| INV-WS-16 | No Cargo feature or build variant implements development mode [ARCH] (DIST §1 L17; MVP §23 L1748; PDE §5 L107); no feature bypasses signature, TLS or authentication checks [PROPOSED] (implements DIST L5 and MVP §3 L206) | mixed, as marked |
| INV-WS-17 | `plugins/*` depend on no first-party crate other than `nv-stx-plugin-sdk` and `nv-stx-plugin-sdk-macros` | [ARCH] (MKT §1 L25; PDE §7 L153; MVP §20 L1530) |
| INV-WS-18 | `nv-stx-lb`, `nv-stx-storage` and `nv-stx-kms` are separate binaries with independent entry points; no service depends on another service | [ARCH] (MVP §1 L10; MVP §3 L218; MVP §4 L288) |
| INV-WS-19 | `nv-stx-kms-core` and CP-022 are linked only into `nv-stx-kms`; lb and storage link only the client and protocol crates | [ARCH] (MVP §1 L10; MVP §4 L290) |
| INV-WS-20 | Every file under `schemas/` names its owning seam and version (the seam document's current Version, §3.18), and every binary format has golden fixtures | [ARCH] versioned from the first prototype (MVP §21 L1584; MVP §4 L339), [PROPOSED] mechanism |
| INV-WS-21 | Portable codec crates produce byte-identical golden fixtures on aarch64 and x86_64 | [ARCH] (CONF §7 L316) |
| INV-WS-22 | NVIDIA libraries are reached only through the small isolated C/C++ adapter built against pinned vendor headers [ARCH] (MVP §1 L10; MVP §4 L292; CPD L19); that adapter is `native/nvidia-shim`, loaded at run time through `nv-stx-nvidia-sys` → `nv-stx-nvidia` [PROPOSED] (brief §4; SEAM-10 OD-FFI-01) | mixed, as marked |
| INV-WS-23 | Deterministic doubles and mocks are confined to unit/fault fixtures and no unit or golden-fixture record satisfies a real-card CT [ARCH] (MKT §11 L553; MVP §4 L306; CPD §5 L187); they are reachable only through dev-dependencies [PROPOSED] | mixed, as marked |
| INV-WS-24 | Every trusted run records pre-run and post-run health; any unhealthy probe makes the run `NoData` | [ARCH] (MVP §18 L1280-L1284, L1289) |
| INV-WS-25 | Every negative assertion has a passing paired positive, an expected guard and a falsification step | [ARCH] (MVP §18 L1286, L1291) |
| INV-WS-26 | Outcomes are reported as five separate classes and a reproducible product fault is never relabelled a harness failure | [ARCH] (PDE §6 L133; MVP §18 L1289) |
| INV-WS-27 | Each change records modified files, tests and dependent consumers in a versioned verification manifest, and the consumers are re-run | [ARCH] (MVP §18 L1270, L1276) |
| INV-WS-28 | Every release artifact has an SBOM, a dependency/unsafe inventory and a passing advisory check (or a recorded disposition) | [ARCH] (MVP §4 L314; MVP §10 L724; MKT §13 L661) |
| INV-WS-29 | Builds use the locked graph with constrained dependency fetching, in isolated budgeted workspaces with explicit mounts, without production credentials, signing keys, SSH agents, PDK/channel credentials or the user's home [ARCH] (PDE §5 L105; DIST §2 L27); the build itself runs offline after one locked fetch, and only allowlisted build scripts and proc macros run [PROPOSED] | mixed, as marked |
| INV-WS-30 | Every crate has valid `[package.metadata.nv-stx]`; every `SEAM_VERSION` equals its document's version; every `// SEAM-NN` enforcement tag resolves (its INV ID in the seam document's §4, its OD ID in its §12, §3.8) | [PROPOSED] (brief §4); OD tags implement operator decision, 31 October 2026 (D20) |
| INV-WS-31 | One CPU baseline serves BF3 and BF4; there are no per-SKU binaries | [PROPOSED] (OD-WS-02); consistent with [ARCH] pinned target CPU features and device differences as qualification metadata, not alternative targets (DIST §1 L17; ADMIN §1.3 L72) |
| INV-WS-32 | Each artifact has a GNU build-id and a separate debug file matched to the executable digest; debug and release builds are reported separately (every server target, x86_64 included, §3.22) | [ARCH] (PDE §5 L111; DIST §2.1 L61), [PROPOSED] mechanism |
| INV-WS-33 | No provider code runs in, or is loaded by, the `nv-stx-agent` process | [ARCH] (MVP §20 L1416; CPD L31; CPD §1 L45; DIST §1 L23) |
| INV-WS-34 | No `.rlib` or Rust trait object is distributed as a runtime plugin ABI; statically linked providers come from the same build invocation, toolchain and lockfile as their service | [ARCH] (DIST §1 L23; MVP §4 L304) |
| INV-WS-35 | No vector database, ANN, embedding model/LLM, inference engine or scheduler, CUDA model runtime, GPU scheduler or tenant-specific service is a mandatory dependency of a core artifact | [ARCH] (MVP §20 L1546; FPC L82; NVI §2 L107) |
| INV-WS-36 | Release artifacts are built one package per Cargo invocation, never with `--workspace` | [PROPOSED] |
| INV-WS-37 | Extension points add no per-byte or per-chunk dynamic dispatch on the data path | [ARCH] (MVP §4 L343), [PROPOSED] style rule §3.13 |
| INV-WS-38 | Every third-party crate version in a shipped lockfile comes from crates.io and is classified in `dependency-policy.toml` (one usage class; `[build-scripts]`, `[proc-macros]` and `[native]` complete); no minimum publication age applies. Rewritten in 0.4: until 0.3 it read "Third-party crate versions adopted are at least 14 days old" | [PROPOSED]; the age rule removed by operator decision, 1 November 2026 (D30) |
| INV-WS-39 | Raw benchmark inputs, software versions and results are kept in the repository (large files through Git LFS in the same repository, OD-WS-10) | [ARCH] (MVP §18 L1366), [PROPOSED] LFS mechanism |
| INV-WS-40 | A `mint*` feature is enabled only on a dependency edge that `layers.toml` `[mint]` grants: `nv-stx-types/mint-context` by `nv-stx-kernel`; `nv-stx-types/mint-ids` by `nv-stx-kernel`, `services/nv-stx-verifier` (`TypedId::generate` for `AdmissionId` 0x0019 and the SEAM-13 kinds 0x00E0-0x00E7 only) and `services/nv-stx-console` (`TypedId::generate` for `RequestId` 0x0016, `OperationId` 0x0017, `DevSessionId` 0x001D, the CON kinds 0x00C0-0x00CF and `EnrollmentGrantId` 0x00E8 only) and, since 0.29, `services/nv-stx-agent` (`TypedId::generate` for its SEAM-02 §3.2 issuer kinds only: `NodeId` 0x0010 at activation, SEAM-13 §3.5, since 0.52 `PrincipalId` 0x000F, `CredentialId` 0x0018, `EnrollmentClaimId` 0x001B and `RealmId` 0x00D0, and since 0.63 `AuditEventId` 0x00A3 (its J1 writer); never `nv-stx-helper` or `nv-stxctl`), never by `nv-stx-metadata`, CP-019 or a provider; only the kernel calls the `ResolvedVersion`/`ObjectVersionIdentity` constructors; every other `mint` feature by `nv-stx-kernel`. A `[mint.dev-only]` feature (0.30: `nv-stx-metadata/test-doubles`; 0.39: `nv-stx-kernel/test-doubles`; 0.42: `nv-stx-cp-019-tikv-metadata/test-doubles`; 0.49: `nv-stx-identity/bed-test-pki`) is enabled only by the `[dev-dependencies]` edge of a listed package, never by a normal or build edge, a `[features]` entry or another feature of its owner; since 0.39, its constructor is named only by the owner and in the dev-only code of a listed package, and its type is renamed by no other package (§3.5). Since 0.53, kernel-linked packages draw kernel-issued kinds only through `nv-stx-kernel::ids::mint::<own marker, kind in their [mint.kernel-kinds] row>`, no package without a `[mint.kinds]` row reaches `TypedId::generate` by any route, and a listed package reaches it only as `Alias::generate(` or `TypedId::<KindMarker>::generate(` for a kind in its row (§3.5); since 0.56, `nv-stx-transport/mint`'s entry points (`verify::seal_record`, `mint::mint`, `TypedBuf::set_written`) are named only in `nv-stx-transport` and the kernel's `resources::buffers` module (§3.5, SEAM-09 INV-TR-45) | [PROPOSED] (matches SEAM-02 INV-DM-32; applies SEAM-02 OD-DM-17 default (c), the per-kind allowlist; dev-only part: owner ruling, nv-stx, 3 November 2026) |
| INV-WS-41 | The workspace has one object engine (`nv-stx-object-io`) and one S3 semantics crate (`nv-stx-s3` with CP-021); no temporary monolithic engine, second execution engine or confidential fork crate exists; confidential adapters implement the same contract traits | [ARCH] (MVP §4 L318; MVP §21 L1584; MVP §23 L1748; CONF §1.3 L74; CONF §5.2 L187) |
| INV-WS-42 | No baseline (M0-M3) artifact has a CPU TEE, GPU, confidential-runtime, customer-verifier or freshness-witness crate as a mandatory dependency | [ARCH] (CONF §1 L15; CONF §1.1 L42; CONF §1.3 L74) |
| INV-WS-43 | A fault-injection run records a passing authorised positive operation on the intended path before the fault; each negative assertion uses the matching pairing (denied ↔ permitted on the same fixture; expired/revoked ↔ valid credential or lease; injected corruption/failure ↔ intact round trip); falsification never disables production security | [ARCH] (MVP §18 L1289, L1291) |
| INV-WS-44 | Every third-party native library in a release graph (AWS-LC, PKCS#11 modules, the NVIDIA shim and vendor libraries) is declared and versioned in `dependency-policy.toml`, appears in that artifact's unsafe/FFI inventory, and its release record names an immutable version or commit | [ARCH] (MVP §10 L722; DIST §1 L13; NVI §1 L13; MKT §13 L661), [PROPOSED] files |
| INV-WS-45 | Native components are fuzzed and run under sanitizers, and cancellation and timeout paths have concurrency tests | [ARCH] (MVP §4 L294) |
| INV-WS-46 | The x86 cross builder and the native ARM64 builder produce the same declared ARM64 payload for one source revision (target, CPU baseline, glibc maximum, `NEEDED` set, features, dependency closure) | [ARCH] (PDE §5 L105), [PROPOSED] comparison fields |
| INV-WS-47 | A seam change edits only its own lines in the shared registry files: the registry README (`PLANS/architecture/seams/README.md`) and the open-decision schedule (`PLANS/implementation/OPEN-DECISION-SCHEDULE.md`) carry no per-seam version and no open-decision count, and their Changelogs record only changes to their own structure. Versions live in each seam document and `seam-catalogue.toml`; counts are generated by `cargo xtask seam-status`. Two seam changes on different seams therefore merge in either order. Since 0.57 versions are derived from changelog fragments (INV-WS-63), so two changes on the same seam merge in either order too: a seam change adds a fragment and edits no shared version line | [PROPOSED] (0.5; super-tick order of 1 November 2026 after build trains 1 and 2 dropped 8 of 9 contract PRs on the README; 0.57 extension, owner ruling of 4 November 2026) |
| INV-WS-48 | A run record and a run plan have one purpose: a `ct` run names at least one CT and nothing it qualifies; a `qualification` run names no CT and at least one `WP-`/`M0-F`/`OD-`/`EX-` reference; a qualification record never satisfies a CT at any level and never enters a statistic | [PROPOSED; SEAM-01 0.6]; product evidence only from the run that proves it [ARCH] (MVP §18 L1289) |
| INV-WS-49 | A run-plan artifact that names an `xtask dist` build record is bound to it: the runner refuses the plan, before any card command, unless the binary's SHA-256, the artifact name, the `aarch64-unknown-linux-gnu` target, the `release` profile and the source revision all match; a plan with no build records keeps the interim provenance block for either purpose until OD-WS-21 is decided | [PROPOSED; SEAM-01 0.6]; every card artifact carries Rust source/build provenance [ARCH] (MVP §18 L1362) |
| INV-WS-50 | Test tooling built with `xtask dist --example` carries `artifact_kind = "example"`, passes the same gates and ELF checks as an artifact, is never packaged by SEAM-19, has no `[artifacts]` row and is never compared with a `bin` record | [PROPOSED; SEAM-01 0.6] |
| INV-WS-51 | Vendored third-party Rust source lives only under `vendor/rust/`, is never a workspace member or first-party crate, and is registered in `schemas/workspace/vendored.toml` with an exact pin (upstream commit SHA and tree digest) that matches the committed tree; only its registered consumers depend on it; its native code is declared; and it carries no RustSec advisory without a recorded disposition (checked by `check-deps`, since cargo-deny does not check advisories of path packages). No minimum age applies to the upstream commit (operator decision, 1 November 2026 (D30)); its date is recorded as provenance | [ARCH] immutable pins and advisory checks for every dependency (MVP §10 L724; NVI §1 L13; MKT §13 L661), [PROPOSED] mechanism (§3.14; SEAM-01 0.8) |
| INV-WS-52 | rustls runs on aws-lc-rs everywhere: first-party code builds rustls configurations and verifiers only with an explicit aws-lc-rs provider (`builder_with_provider`), never through rustls's process-default entry points; and an artifact whose resolved rustls also has another provider (only through a third-party feature, since INV-WS-11 bars first-party code from naming `ring`) installs aws-lc-rs as the process default at startup, in its own target sources, whether or not it builds a TLS client today, because rustls cannot choose a default when two providers are compiled in and third-party code (tonic 0.12) builds on the default. The build checks that the installer call is present; that it runs before the first TLS client is the service's own startup test | [ARCH] aws-lc-rs as the provider and rustls as the TLS layer (MVP §10 L720-L722; CONF §7 L320; INV-WS-11), [PROPOSED] mechanism (§3.11, §3.14, §3.21; SEAM-01 0.10, from the SEAM-01 review of #142) |
| INV-WS-53 | First-party code never trusts the operating system's certificate store and never disables certificate verification: its TLS verifies against nv-stx's own trust (SEAM-13 trust bundles, explicit roots under `builder_with_provider(aws-lc-rs)`, or pinned certificate hashes). The OS-store crates (`rustls-platform-verifier`, `rustls-native-certs`) are never named, the quinn `platform-verifier` feature is never enabled by a first-party manifest, and the third-party calls that reach the OS store or switch verification off are banned in `clippy.toml`, or in `check-deps` `[first-party] banned-calls` where clippy cannot name them. Those crates and features may still arrive transitively | [PROPOSED] (§3.11, §3.14, §3.21; SEAM-01 0.11, from the #143 retro gate; the private-CA trust model is SEAM-13's) |
| INV-WS-54 | Generic-host evidence (`level` `generic-host` or `multi-host`) states its host class, virtualization and write cache, never names a card, and never satisfies a card CT; a card CT never takes it and a generic-host CT never takes a card record; a cloud-instance record carries `crash-consistency-only` (§3.22) | [ARCH] (MVP §24 L1777, L1778); rules [PROPOSED] |
| INV-WS-55 | A `card` build record's (deployment profile, target triple) is an allowed pair (an absent profile is `bluefield`, aarch64 only), and a `ws` record names no profile; a `generic-host` artifact's resolved graph contains no `nv-stx-nvidia*` crate and no CP-015 on either architecture, CP-010..CP-012 appearing only without their DOCA engine feature (§3.22) | [ARCH] (MVP §24 L1775); record rule [PROPOSED]; graph audit [PROPOSED, D35 item 2] |
| INV-WS-56 | One build pipeline: every first-party artifact (`xtask dist`) and every plugin artifact (`nv-stx-plugin pack`) is built and recorded by `nv-stx-build::pipeline::build`, with the caller's policy only in its `Gates`; no other first-party crate runs `cargo build` to produce an artifact, and the build-record types have one home, `nv-stx-build::record` (§3.16, 0.15) | [ARCH] the SDK reuses the release logic (MKT §9 L491; MKT §11 L543); [PROPOSED] the crate (SEAM-01 owner ruling, 2 November 2026) |
| INV-WS-57 | A `[first-party] confined` crate is named only by its listed first-party packages: the root manifest may pin it, and every other first-party manifest (the nested `plugins/` and `fuzz/` roots included) and every other package's source is refused. Today `ciborium`, `ciborium-io`, `ciborium-ll` and `coset` are confined to `nv-stx-dcbor`, so SEAM-02 §3.16b has one implementation and nobody bypasses its strict layer (§3.14, 0.17). Since 0.29 an entry may be `{ normal = [...], dev = [...] }`: a normal or build dependency only for `normal`, a dev-dependency for `normal` or `dev`, and the source scan allows both (cargo keeps dev-dependencies out of library and binary code). `argon2` and `password-hash` are confined to `nv-stx-auth` (dev: `nv-stx-identity`), and `rcgen` to `nv-stx-identity` (dev: CP-019, CP-020, `nv-stx-scenarios`). `yasna` and `time` are confined on the built graph only, by `deny.toml` `wrappers` naming their third-party parents (`yasna` ← `rcgen`; `time` ← `rcgen`, `yasna`, `asn1-rs`, `x509-parser`, `aws-smithy-types`, `aws-sigv4`; the last two since 0.33, from the test-only S3 driver's graph), because first-party crates have local `time` modules that a `time::` source scan cannot tell apart | [PROPOSED] (nv-stx review of #80, R1 and R3; nv-stx ruling of 3 November 2026 for 0.29; XO ruling of 3 November 2026 for the 0.33 wrappers) |
| INV-WS-58 | No committed file under `evidence/` and no published run or bundle names a cloud resource identifier that `nv-stx-testkit::secrets::IDENTIFIER_PATTERNS` lists (today the EC2 instance ID). Records name machines by role (`x86-builder`, `aarch64-builder`) and instance type. Evidence files that already did before 0.22 are grandfathered by exact digest in `schemas/workspace/identifier-exemptions.toml`, bounded by xtask's baked `INITIAL_IDENTIFIER_EXEMPTIONS`, so the list can only shrink, and an edited grandfathered file must be clean (§3.21, 0.22). The publisher refuses a match outright: a new run has no grandfathering | [PROPOSED] (XO ruling, 3 November 2026, on the #405 review; nv-stx owner ruling) |
| INV-WS-59 | Test-tier client crates never enter a release graph. The AWS SDK for Rust (`aws-sdk-*`, `aws-smithy-*`, `aws-sigv4`, `aws-runtime`, `aws-types`, `aws-credential-types`, `aws-config`; `nv_stx_build::graph::test_tier_crate`) is a dev-dependency of `nv-stx-scenarios` only, used by its example `s3drv`, the DEV-0 S3 test driver; no `[artifacts]` package's dist graph holds it, nor `crc-fast` with `ffi` or `panic-handler`, which only that chain enables (`cargo xtask check-deps` over every build `xtask dist` accepts, and `xtask dist`'s graph gate on every built binary; an example is test tooling, INV-WS-50). The driver resolves endpoint aliases only through its per-process map, a miss being an error with no system-DNS fallback, and trusts only the CA it is given (INV-WS-53) (OQ-D0-11 working default: per-process resolver, AWS SDK test driver) | [PROPOSED] (SEAM-01 0.33; XO ruling, 3 November 2026; DEV-0 WP-D0-03 task 4) |
| INV-WS-60 | Hardware and vendor integration stays out of the core. The core is the L0-L4 kernel, contract and engine crates, the plugin SDK (L5p) and the core-only artifacts. Four rules hold:<br>**R1:** none of them depends, directly or through its first-party closure, on a hardware or vendor library family (TPM: `tss-esapi*`, `tpm2-*`, `tss2-*`; RDMA: `ibverbs*`, `rdma-*`, `rdmacm*`, `libfabric*`, `ofi-*`; NVIDIA and CUDA: `nvml-*`, `cudarc`, `cuda-*`, `cust`, `doca-*`, `nixl*`, `cuobj*`, `nvidia-*`; erasure coding and Galois fields, since erasure coding is a provider (CP-012 behind SEAM-04's `ProtectionProvider`; operator, 3 November 2026: "erasure coding is a plugin"): `reed-solomon*`, `reed_solomon*`, `isa-l*`, `isal*`, `gf-*`, `gf256*`, `galois*`, `leopard-*`, `erasure-*`) or on the native adapters (`nv-stx-nvidia*`, `nv-stx-fabric*`) or providers. That integration lives in providers (L5) and the L2n adapters they alone may reach. The data services (nv-stx-lb, nv-stx-storage, nv-stx-kms) name no such family or adapter themselves; this half checks direct edges only, because their optional provider edges (R2) reach vendor code through the provider.<br>**R2:** every normal dependency of an `[artifacts]` package on a provider is optional (a dev or build edge links nothing into the artifact), behind a feature, so the selected profile decides what is linked and an unselected provider is physically absent.<br>**R3:** no package links a plugin (L6).<br>**R4:** each data service (nv-stx-lb, nv-stx-storage, nv-stx-kms) and, since 0.50, nv-stx-verifier (whose attestation providers are optional edges, SEAM-16 §3.19.6 item 5) builds with no provider (`--no-default-features`): every `[artifacts]` package that may link a provider; the core-only artifacts link none at all (INV-WS-09).<br>Data services may still host trusted providers in process when their profile selects them | [ARCH] (MVP §20 L1416: "Hot-path providers may still share qualified data-service processes"; MVP §20 L1418: no provider required to run the host; MVP §18 L1342: unselected packages physically absent); the rule set and the family list [PROPOSED] (SEAM-01 0.44; operator standing order, 3 November 2026: "Make sure you don't drift and move code that should be in a plugin into the core") |
| INV-WS-61 | `nv-stx-journal` (the NVJ1 framing codec, the recovery and torn-tail scan, and the core updater's step-journal reader and writer, SEAM-19 §3.18.3, §3.20) is linked only by the two artifacts that write NVJ1 files, `nv-stx-agent` and `nv-stx-helper`; the agent's journal re-uses it and keeps no copy of the codec. `nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`, `nv-stx-console`, `nv-stx-verifier` and every provider (`@L5`, including `nv-stx-authn-reference` and `nv-stx-fabric-transport`) never depend on it, directly or through their first-party closure. The crate is `forbid(unsafe_code)`, has no async runtime and no sockets, and uses `rustix` with the `fs` feature only (§3.14) | [PROPOSED] (SEAM-01 0.48; nv-stx ruling, 3 November 2026, option (B)) |
| INV-WS-62 | Hardware device-attestation formats stay out of the core: SEAM-16 INV-EXT-82 states the rule, and this is its workspace enforcement. The core neither links an attestation provider nor carries attestation vocabulary. `cargo xtask check-layers` reads `layers.toml` `[attestation-providers]` (the members) and `[attestation-boundary]` (§3.3) and enforces four rules:<br>**(a) Edges:** a dependency on a member, of any kind and from any package, is refused unless it is the linker's (`nv-stx-verifier`) normal edge with `optional = true`. So members never depend on one another. Every package named `nv-stx-attest-*` must be a member, every member is in L5, and the linker's `[artifacts]` row lists every member.<br>**(b) Features:** no core package declares a feature whose name carries a banned token, except the linker's `provider-attest-<x>` that enables `dep:nv-stx-attest-<x>`. No member's `default` feature set enables `verify`, its verifier half (SEAM-16 §3.19.6 item 2).<br>**(c) Identifiers:** no identifier in a core package's sources carries a banned token. The sources are `src/`, `tests/`, `examples/`, `benches/`, `build.rs`, every declared target root (each `Pkg::targets` `src_path`: a `[lib]` or `[[bin]]` `path`, a custom `build = "…"` script, a root outside the package) with the files of its directory, and every file an `include!`, a `#[path]` or an out-of-line `mod x;` reaches from any scanned file, recursively, with comments and literals blanked. A `mod x;` resolves by the Rust Reference's module rules: from a target root (a build script included), a `lib.rs`, `main.rs` or `mod.rs`, or a `#[path]` file, to `x.rs` or `x/mod.rs` beside it; from any other file `f.rs`, to `f/x.rs` or `f/x/mod.rs`; inside inline `mod a { … }` blocks, below `a/`; from an `include!`d file, under both readings and its includer's. So a module file beside a package-root `[lib] path = "lib.rs"` or `build.rs` is read (#592 review B1). A module declared under `#[cfg(test)]` (on the declaration or an enclosing item) is test code for rule (d). A target root the scan cannot read, an include the follow refuses (computed, missing, or leaving the package from product code), a `mod x;` that resolves to no file or to a file outside the package (a `cfg_attr(…, path = …)` module excepted, whose path is followed as an include), and a renamed `include` macro or a `#[path]` inside an inline module in any scanned file, test code included, are refused (fail closed). The linker's `nv_stx_attest_<x>` crate paths are exempt.<br>**(d) Literals:** no string literal in core product code carries a banned token unless it equals an `allowed-literals` entry exactly (byte equality, after escape decoding) and the package is one the entry lists. Product code excludes the dev targets (`tests/`, `benches/`, `examples/`, and a test, bench or example root elsewhere with its directory), the test-only `src/` files and `#[cfg(test)]` items, and includes `build.rs` and the root and directory of every product target (lib, bin, proc-macro, build script) wherever it lives. A `#[cfg(test)]` excludes code only when it is attached to an item (`mod`, `fn`, `impl`, `const`, `static`, `struct`, `enum` or `trait`, after any visibility and qualifiers); on a struct field, an enum variant, a match arm or a statement it excludes nothing, since the next brace can open the next item. An entry that no product site of its packages uses is stale, and stale is an error.<br>**Tokens:** one tokenizer serves (b)-(d). It splits the text on every non-alphanumeric character, then into letter runs at a lower→Upper boundary, at the end of an upper-case acronym and at every letter↔digit boundary. At an acronym end the run that keeps the acronym's last capital is a token too, because that capital may close the acronym rather than open a word (`TPMv2Quote` → `tp`, `tpm`, `mv`, `quote`; `SPDMs` → `spd`, `spdm`, `ms`; `PCRs` → `pc`, `pcr`, `rs`; #592 review MED-1). Digit runs are dropped and the runs are case-folded. A run is banned if it equals a `banned-words` entry (`tpm`, `tss`, `pcr`, `pcrs`, `spdm`, `redfish`, `nitro`, `nitrotpm`, `esys`, `tcti`, `fapi`) or starts with a `banned-prefixes` entry (`tpm`, which covers TSS's `TPMA`, `TPMI`, `TPML`, `TPMS`, `TPMT`, `TPMU` and `TPM2B`). `bf3` is hardware-class vocabulary in the core (`bf3-b3220`, `DpuClass::Bf3Dpu`) and is not banned; BF3 attestation vocabulary is `spdm` and `redfish`. Known limits (the check is a heuristic, a review aid beside R1, never the only guard): (1) the acronym-end run can over-match where a word starts with the capital that would complete a banned word (`TSSigner` yields `tss`); such an identifier is renamed, and no in-scope identifier needs it today; (2) text assembled at compile time or at run time is not scanned: `concat!("tp", "m-quote")`, `format!("{}{}", "TP", "M")`, string concatenation (`+`, `push_str`), char and byte arrays, `include_str!`/`include_bytes!` data, identifiers made by a macro (`paste!`), and a module declared by a macro expansion (`mod $m;`); (3) scope follows `layers.toml` membership, so a one-line edit moving a package into a layer outside `scope-layers`, or shrinking `[core-only]`, takes it out of scope; `ct_ws_63_real_tree_is_green_and_not_vacuous` pins a named set of in-scope packages as the second source, and such an edit is a SEAM-01 change reviewed by the owner; (4) providers are recognised by name: rule (a) and the table check cover `nv-stx-attest-*`, and `dist`'s per-profile list (`ATTESTATION_PROFILES`) is a second list, maintained by hand when a member is added (§13).<br>**Scope (the core):** every package of L0, L1, L2, L2n, L3, L4, L5p and L7 (`scope-layers`), plus the `[core-only]` packages. L2n is in scope by INV-EXT-82's second sentence ("A format is implemented only by an attestation provider"). Providers (the members included), plugins, the T layer and the tools other than `nv-stxctl` are out of scope. Comments and doc comments are out of scope too. Doc-test code lives in doc comments and runs only in test binaries, so it stays out, like `tests/` in rule (d).<br>**Reach:** the vocabulary is banned in the core for any purpose, KMS custody included. The only exceptions are the four registered wire strings of `allowed-literals`: `"tpm-vendor"` and `"nv-stx-attest-tpm"` in nv-stx-identity (SEAM-13 `TrustRoot::as_str` and the format table's owner column), `"kms-custody-tpm-bootstrap"` in nv-stx-kms-core and nv-stx-kms-proto (SEAM-22's custody profile id), and `"provider-attest-tpm"` in nv-stx-verifier (its `cfg(feature)` link).<br>**Second source:** xtask bakes `BANNED_WORDS_FLOOR`, `BANNED_PREFIXES_FLOOR`, `SCOPE_LAYERS_FLOOR`, `ATTESTATION_LINKER` and `ALLOWED_LITERALS_CEILING` (the INV-WS-58 `INITIAL_IDENTIFIER_EXEMPTIONS` precedent). One `layers.toml` edit can therefore only tighten the check.<br>**Profiles:** `xtask dist`'s graph audit holds each card build to its profile's provider (§3.22). A `generic-host` graph contains no `nv-stx-attest-bf3`, a `bluefield` graph no `nv-stx-attest-tpm`, and a package declaring a profile's `provider-attest-*` feature contains that profile's provider | [PROPOSED] (SEAM-01 0.51; operator directive, 3 November 2026: "Make sure any TPM integration is via a plugin"; XO rulings of 3 and 4 November 2026) |
| INV-WS-63 | A seam document's Version row, its generated Changelog block, its catalogue version and `[[version-const]]`s, the `SEAM_VERSION`/`SEAM_VERSIONS` constants, the `x-nv-stx-seam-version` schema headers (since 0.61 also the `seam_version` value of the SEAM-19 `.nvx` expect files, whose line names the seam) and the codegen hash lines are derived from changelog fragments (`PLANS/architecture/seams/changelog/SEAM-NN/<version>-<slug>.md`, exactly one row `| <version> | <date> | <text> |`, the version equal to the file name's). `schemas/workspace/seam-derived.toml` lists these regions with a closed kind set; a wire or format version is never derived. A PR adds fragments and never changes a derived value on an existing line. From when SEAM-01 0.57's train half (lane nv-stx4) is live, the build train's drop rule enforces this with one oracle, `cargo xtask seam-stamp --derived-edits <merge-base>` on each member (CT-WS-71), its exemption decided from the PR's content alone (a pure stamp, `seam_stamp::pure_stamp_change`, token level; or the single named 0.57 migration PR), never from a branch name or label a lane could set; until then the seam owner enforces it at review. `ci` does not, since the migration and stamp PRs change derived values legitimately. The stamps land in the train's own post-merge stamp PR, and `cargo xtask seam-stamp` is the one writer. `check-seams` enforces a consistent prefix: every block row is byte-equal to one fragment row, in canonical order (numeric version, then slug), with no duplicate `(version, slug)`; every stamp equals the highest version in the block; a fragment not yet in the block is pending (a warning, and a failure of `seam-stamp --check`). It also checks the stamped view (pending fragments applied) and refuses a test or source literal that pins a seam's document version outside the derived regions. `package-core` refuses pending fragments and drift; `xtask dist` always refuses drift and, at every profile, only reports pending fragments (`dist: stamps pending: <n>`), so a release record built from a pending tree is refused where it is consumed, by `package-core`. A change counts as a pure stamp (no verification manifest, CT-WS-16) only when every changed line differs from its base line solely in a captured version or digest value: no line inserted, deleted or extended outside the block | [PROPOSED] (SEAM-01 0.57; owner rulings of lane nv-stx, 4 November 2026; XO endorsement of the consistent-prefix model) |
## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| This document | 0.x while drafting; 1.0 at the M0 freeze; IDs (INV/OD/CT) are append-only, retired IDs are marked "Retired" | [PROPOSED] (brief §3) |
| `SEAM_VERSION` constants | Equal to the owning seam document's version. Since 0.57 they are derived regions (INV-WS-63): a seam change adds a changelog fragment and never edits them, and `cargo xtask seam-stamp` writes the Version row, the constant, the seam's `seam-catalogue.toml` entry, every schema header (`x-nv-stx-seam-version`) and the codegen hash lines together in the stamp PR (§3.17, §3.18, §3.21) | [PROPOSED] |
| SEAM-01 records with an in-band schema ID (`nv-stx.workspace.build-record.v1`, `nv-stx.evidence.run.v1`, `nv-stx.evidence.verification-manifest.v1`, and every other `schemas/evidence/` record that carries a `schema` field) | The `schema` value names the major; a breaking change is a new major file (§3.18). `xtask evidence validate` and every other reader (SEAM-19 packaging, the PDK `D/builds` and `D/runs`) reject a record whose `schema` is missing or unknown and never read it as another major; each record type has a negative golden fixture with an unknown `schema` value (CT-WS-40) | [PROPOSED]; never read unknown format metadata as a known version [ARCH] (MVP §4 L339) |
| Additive fields of 0.6 (`run.v1` `purpose`, `qualifies`; build-record `artifact_kind`; run-plan `purpose`, `qualifies`, `artifacts[].build_record`) | Optional with a default that keeps the pre-0.6 meaning (`ct`, empty, `bin`, none), so every record and plan written before 0.6 stays valid and means what it meant; the schema files keep their names (a compatible addition in a 0.x draft) | [PROPOSED; SEAM-01 0.6] |
| Internal crates | Share `workspace.package.version`; they are never consumed outside a matching build | [PROPOSED]; matching-build linking (MVP §4 L304) |
| SDK crates (`nv-stx-plugin-sdk`, `-rt`, `-macros`, `nv-stx-provider-sdk`, generated management client) | Independent semver under the SDK version policy; published to the PDK's registry, not crates.io; a breaking change is a major bump and is negotiated through the ABI/RPC versions owned by SEAM-16/SEAM-17 | [ARCH] SDK version policy exists (MKT §11 L592), [PROPOSED] mechanism |
| Toolchain bump | Changes `rust-toolchain.toml`, `rust-version`, the `plugins/` pin and the templates together; every artifact is rebuilt; statically linked providers are rebuilt with their service; the PDK compatibility BOM records it | [ARCH] BOM includes toolchain and lockfile (PDE §2 L23), [PROPOSED] procedure |
| Edition | 2024; an edition change is a toolchain-class change | [PROPOSED] |
| `schemas/` | Major in the file name, or in the directory for protobuf/CDDL packages; append-only registries are unversioned (§3.18); unknown required fields or capabilities are rejected by the owning seam's decoder, never stripped or read as `none` | [ARCH] (MVP §4 L333, L339; MKT §9 L493) |
| Layer table, allowlists, catalogue | Changes require a WS document change in the same commit | [PROPOSED] |
| Crate splits and renames | Append-only: a renamed crate is listed as retired in this document's changelog | [PROPOSED] |
| Provider/service compatibility | No compatibility guarantee across plugin changes; operators own consequences | [ARCH] (MVP §20 L1452-L1460) |

## 6 Failure semantics

| Failure | Behaviour | Tag |
|---|---|---|
| Layer, metadata, unsafe, codegen, deny or feature check fails | CI fails with the rule ID (INV-WS-NN) and the offending edge or file; no artifact is produced | [PROPOSED] |
| ELF check fails (wrong machine, GLIBC above the floor, `NEEDED` outside the allowlist, missing build-id) | `xtask dist` fails; nothing reaches packaging | [PROPOSED] |
| A changed CPU/BSP/ABI requirement | An off-card rebuild and a new artifact; never a card-side compile fallback | [ARCH] (DIST §2 L39; MKT §5 L182) |
| NVIDIA shim artifact absent, digest-mismatched or rejected at run time | `nv-stx-nvidia` capability discovery reports unavailable (SEAM-20 class "unsupported"); lb/storage still start for raw storage; any operation that requires the capability fails explicitly | [PROPOSED] (SEAM-10 OD-FFI-01); never fake success [ARCH] (PDE §2 L45; MVP §3 L254) |
| Shim build (CMake, SEAM-10) cannot find its pinned vendor headers | The shim artifact is not produced; Rust artifacts are unaffected | [PROPOSED] |
| Selected optional provider missing at run time | Explicit operation failure, never a silent `none` | [ARCH] (CPD §1 L55; MKT §9 L418; MVP §20 L1460) |
| Panic in a request task | Contained; SEAM-20 internal error; no success published | [ARCH] (MVP §4 L292), [PROPOSED] mechanism §3.12 |
| Panic inside a fail-stop scope or a worker | Process aborts; supervisor restarts; buffers stay fenced until completion or qualified fencing | [ARCH] (MVP §4 L292; MKT §5 L188) |
| Harness unhealthy before or after a run | `NoData`, published separately, rerun after repair | [ARCH] (MVP §18 L1284, L1291) |
| Test driver unavailable or fixture missing | `HarnessFailure` with NO DATA weight; published separately; rerun after repair | [ARCH] NO DATA (MVP §18 L1289), [PROPOSED] class (OD-WS-17) |
| System under test fails its recovery/availability contract during a fault test | `ProductFailure`; never relabelled as harness breakage | [ARCH] (MVP §18 L1289) |
| Advisory against a pinned dependency | Release blocked until upgraded (to the patched release as soon as it is published) or a disposition with expiry is recorded in `evidence/advisories/` | [PROPOSED]; vulnerability disposition [ARCH] (MKT §13 L661) |
| Interrupted `xtask dist` | Partial outputs are deleted; the build record is written last, so its presence implies all outputs exist | [PROPOSED] |

## 7 Security and isolation

| Topic | Rule | Tag |
|---|---|---|
| Build isolation | Off-card builds run in isolated, budgeted workspaces with explicit mounts and constrained dependency fetching; build scripts and proc macros receive no PDK/channel credentials, signing keys, SSH agents, host home or unrestricted target mounts; workstation cloud profiles and customer datasets are not inherited; compiler output and provenance are untrusted data [ARCH] (PDE §5 L105; PDE §4 L76; DIST §2 L27). Concretely: one locked fetch from a vendored, digest-pinned mirror, then the build runs with the network off [PROPOSED] | mixed, as marked |
| Signing separation | Signing is a separate step on finalized digests after checks (SEAM-19); nothing in this workspace holds signing keys | [ARCH] (DIST §2 L27) |
| Provenance | Build records bind source revision, lockfile digest, toolchain and builder identity; a signature or SBOM alone is not provenance | [ARCH] (MKT §13 L661; DIST §2 L37) |
| Plugin reach | Plugins see only the public SDK, so no internal kernel, metadata or transport type is constructible from plugin code; process isolation remains the real boundary | [ARCH] SDK only and sandbox (MKT §5 L184-L186; PDE §5 L109) |
| Authority minting | `mint`-sealed constructors for `RequestContext`, authority-issued IDs, capabilities, buffer leases and fencing tokens; only the edges in `layers.toml` `[mint]` enable them (kernel for all; `nv-stx-verifier` and `nv-stx-console` for `mint-ids` `TypedId::generate` of the kinds the SEAM-02 registry names them as issuer of (their `[mint.kinds]` entries) only; never `nv-stx-metadata` or a provider, §3.5). Since 0.53 the kernel-linked services draw kernel-issued kinds only through `ids::mint::<Issuer, Kind>` within `[mint.kernel-kinds]`, enforced by the issuer type (the all-kinds `Storage` only under `object`) and by `check-layers` (marker = package, kind in row), and `TypedId::generate` is read in every package (G7, G8) | [PROPOSED] |
| KMS separation | Key custody code is linked only into `nv-stx-kms`; the verifier never links it | [ARCH] (MVP §4 L290; MVP §3 L169) |
| Core-only surface | The zero-plugin host is pure safe Rust in first-party code and links no NVIDIA, TiKV or provider code | [ARCH] for the dependency set (MVP §20 L1418), [PROPOSED] for "no first-party unsafe" |
| Crypto hygiene | OS-backed randomness, zeroisation verified, no hazmat/deterministic test modes in production, dependencies and native libraries pinned with an SBOM and advisory checks; a crate `fips` feature or FIPS-specified algorithm does not change the declared software trust boundary, and only tested conformance is claimed [ARCH] (MVP §10 L724). `aws-lc-rs` is the KMS default provider [ARCH] (MVP §10 L720); making it the single provider workspace-wide is [PROPOSED] (INV-WS-11) | mixed, as marked |
| Secrets in the repository | Secret scanning in CI; `.gitignore` already excludes keys and `NOTTRACKED/`; secrets live in AWS SSM | [ARCH] secret scanning in the SDK CI recipe (MKT §13 L661), [PROPOSED] for this repository |
| Development artifacts | Development and production use one artifact format; development status (`signature_status=not_required_development`) is recorded by the card's admission policy, not by a build flag | [ARCH] (DIST §2.1 L53; CPD L21) |
| What must never cross | Signing keys into builds; test doubles into release artifacts; provider code into the agent; tenant code into lb/storage/kms/agent processes | [ARCH] (MKT §5 L184; MVP §4 L302), [PROPOSED] for doubles |

## 8 Performance and resource budgets

| Item | Statement | Tag |
|---|---|---|
| Data-path dispatch | No mandatory copies, remote calls or per-byte virtual dispatch to provide an extension point; benchmark the ordinary implementation against its direct path | [ARCH] (MVP §4 L343) |
| Core-only installed size | At most 64 MiB uncompressed incremental bytes for the core runtime (target owned by SEAM-19, unmeasured) | [ARCH] (MVP §3 L195) |
| WS contribution | `xtask dist` reports stripped size, debug-file size and `NEEDED` list per artifact and enforces SEAM-19 §3.16's per-binary budgets: `nv-stx-agent` ≤ 36 MiB, `nv-stxctl` ≤ 14 MiB, `nv-stx-helper` ≤ 8 MiB (58 MiB combined), inside the 64 MiB total that also counts ≤ 2 MiB of units, manifests and records and ≤ 4 MiB of newly required shared libraries (core-owned mutable state has its own 16 MiB budget, MVP §3 L197, owned by SEAM-19). SEAM-19 owns the numbers; WS adopts any change it makes; measured in M0 | [PROPOSED] |
| Debug symbols | Never part of the core-only runtime bytes; separate explicitly selected download | [ARCH] (MVP §3 L195) |
| Release profile costs | `overflow-checks = true`, frame pointers and `codegen-units = 1` costs are measured on the BF3 in M0 against the alternatives; the decision is recorded in OD-WS-13 | [PROPOSED] |
| On-card build cost | Zero: no compiler on the card | [ARCH] (MVP §4 L310) |
| Benchmark evidence | Numbers are proposed acceptance criteria, not achieved results, until measured on physical cards | [ARCH] (MVP §1 L50) |

## 9 Stage applicability

Stages are defined in MVP §21 (L1556-L1584) and PDE §7 (L139-L153); DEV-0..DEV-4 are internal M0/M1 dependency
milestones, not replacements for the public release criteria (PDE §7 L141), and M0 is a stop/go milestone
(MVP §21 L1582). The single development card is the fsp01 BF3 B3220 (16 × Cortex-A78AE, 32 GB, DOCA 3.5.0098,
BSP 4.16.0, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39, 4 KiB pages since 1 November 2026, operator
decision D26; no toolchain or debugger on the card, unsynchronised clock; runs pull back only on a throttle signal
and carry a `card-guard` heartbeat timeout, D25). Its data disk `/mnt/kingston1tb` is the host's NVMe exported over NVMe-oF/RDMA: it does not meet MVP
§1 constraint 3 ("A BlueField must actually own or access the disks without a host storage service", MVP §1
L48), so it is usable for development only and every run record that touches it carries
`dev_limitations = ["data-disk-nvme-of-host-exported"]`. One card proves only its supported local path: remote
RDMA, multi-node quorum, independent failure domains and rack-failure claims need more cards and fabric (MVP §3
L254; CPD §6 L267), and there is no BF4. The "Provable on fsp01" column below is limited to what this card can
show for SEAM-01.

| Stage | Frozen, built or qualified for SEAM-01 | Provable on fsp01 (single BF3) | Cannot be proven on fsp01 / needs more hardware |
|---|---|---|---|
| M0 | [ARCH] M0 delivers the Section 4 extension contracts, initial versioned record/RPC/profile schemas, mandatory Section 20 kernel/provider and multi-hook API contracts, a local SDK prototype and parallel CP-001..CP-023 workstream setup, with reviewed interface/schema ownership as exit evidence; it freezes the native Rust artifact/signature/ABI and console-enrollment contracts (MVP §21 L1566, L1570). M0 first proves the zero-plugin host/API, then freezes typed provider and SDK/hook contracts (CPD §6 L248). It pins the Section 20 hook/provider contracts, the single native ARM64 Linux target, the Rust toolchain/SDK versions and the native ABI/loading policy (MVP §23 L1690), the AWS Rust crypto releases (MVP §23 L1682), the CP-019 client/TiKV/PD releases (MVP §6 L395), the KMS consensus/state library (MVP §10 L676) and `cryptoki >= 0.12.1` (MVP §10 L734); `aws-lc-rs` is qualified for ML-KEM-768 and ML-DSA-65 on the selected Arm64 build (MVP §10 L720; algorithm qualification itself is SEAM-22). First deliverable: feasibility report, versioned interface prototypes and a reproducible hardware benchmark harness (MVP §23 L1692). WS supplies the toolchain/lockfile/native-dependency rows of the compatibility BOM (PDE §2 L23). [PROPOSED] for WS: freeze this document at 1.0 (layout, crate list, layering, contract homes, unsafe allowlist, feature policy, toolchain pin, target, CPU baseline, lints, `deny.toml`, seam tags, `schemas/` and evidence schemas); a skeleton workspace where every crate compiles with metadata and `SEAM_VERSION`; every xtask check in CI; both builders; verification manifests blocking from the first Rust commit | aarch64 artifacts from both builders start on the card; GLIBC 2.35 floor; `NEEDED` sets; no compiler needed on the card; zero-plugin `nv-stx-agent` boots on the DEV-0 increment (WP-D0-12), proven by WP-M0-20 task 1 (operator decision, 31 October 2026 (D17)); build-id symbolization of an on-card backtrace off card; M0 cost measurements of release-profile options on BF3 | BF4 CPU baseline and BF4 OS/glibc floor (OD-WS-02); the "selected BF3 and BF4 SKUs" stack of MVP §21 L1570; any DPU-owned-disk evidence for the M0 stop/go (MVP §21 L1582) because the fsp01 disk is host-exported; cross-architecture byte parity of codecs runs on builders, not cards |
| DEV-0 | [ARCH] Actual core on a physical card with zero plugins, management verified, development enabled locally, PDK registered; an unsigned valid development plugin is transferred through the same package API and rejected outside the mode; real CP-014/019/021/013/018/023 slices for raw object operations and restart recovery; instrumentation from the empty host; full-stack resource fit measured (MVP §21 L1560; PDE §7 L145). [PROPOSED] for WS: `nv-stx-agent`, `nv-stx-helper` and `nv-stxctl` built by per-artifact `dist`; zero-plugin dependency checks enforced; DEV-0 provider crates added under the layering rules; first real-card run records use the five-outcome taxonomy and probes of §3.20 | CT-WS-09 and CT-WS-10 on the card (CT-WS-07/08 run on the builder); the agent maps no DOCA library although DOCA is installed on the card; raw storage starts with no NVIDIA shim present | XFS on a DPU-owned disk (fsp01 runs XFS on the host-exported NVMe-oF disk, development-only); full-stack fit is measured with fsp01's resident software (kubelet, OVS, DMS, XLIO) charged to the budget, which is a different baseline from a production card |
| DEV-1 | [ARCH] Off-card Rust builds, pack/deploy without required signing, console/CLI/MCP sessions, real S3 scenarios, traces, plugin/provider source debugging, core trace/dump/SSH restart recovery; no custom debug relay, alternate card installer/listener or workstation product runtime (MVP §21 L1561; PDE §7 L146). [PROPOSED] for WS: `nv-stx-plugin` builds and packs from the pinned toolchain and lockfile; templates carry the pin and `#![forbid(unsafe_code)]`; PDK `D/builds` uses `xtask dist` logic; debug files published by build-id | Off-card build to card deploy of an unsigned debug artifact; symbol matching with a debugger launched on demand over SSH (the card has none installed, DIST §2.1 L61) | Nothing for WS |
| DEV-2 | [ARCH] CP-007 validator and CP-008 derived-output prototype through the public SDK; an agent builds, deploys, diagnoses an injected failure, fixes and emits repeatable evidence (MVP §21 L1562; PDE §7 L147, L153). [PROPOSED] for WS: `plugins/` nested workspace with CP-007 and CP-008 depending only on the public SDK; evidence bundles validate under `xtask evidence validate` | The full DEV-2 loop on the card, labelled with the fsp01 `dev_limitations` | Nothing for WS |
| DEV-3 | [ARCH] Remaining first-party providers/packages on the same environment at their M1/M2 scope; contract changes rerun real consumers (MVP §21 L1563; PDE §7 L148). [PROPOSED] for WS: providers join under the same rules; consumer reruns are already blocking from M0 | Single-card provider integration | Multi-card scenarios of the providers' own seams; unavailable capabilities need suitable hardware (PDE §7 L148) |
| DEV-4 | [ARCH] Multi-card failure tests and BF3/BF4/DOCA/RDMA/resource/attestation/durability qualification, restored production state, debug access disabled, signed admission (MVP §21 L1564; PDE §7 L149). [PROPOSED] for WS: `multi-card` evidence level in use; BF4 baseline qualification; production-profile builds of the same artifacts, signed by SEAM-19 | Nothing new | At least two cards and fabric; a BF4 SKU |
| M1 | [ARCH] Plugin/extension subsystem mandatory from M1 (MVP §20 L1412); baseline Section 4 contract implementations and the interface seams the confidential layer needs (MVP §21 L1571; CONF §1.4 L80); local SDK/runner; full OpenAPI/CLI administration and coverage manifest; CLI parity and generated management SDKs (MKT §9 L304); production rejects unsigned/development-only builds, undeclared unsafe/FFI and artifacts without Rust build provenance (MKT §17 L741); completed DEV-1/DEV-2 tooling evidence (MVP §21 L1566). [PROPOSED] for WS: all M1 crates at seam version 1.x; SDK crates published with semver; SBOM and unsafe/FFI inventory per artifact feeding the production check | M1 single-node development profile builds on BF3, labelled development-only | The M1 combined single-node profile on BF4 and the 3-4-node BF4 profile (MVP §21 L1571, L1580) |
| M2 | [ARCH] Qualified RDMA-compatible plugins and native buffer-lifetime tests (MVP §21 L1572); unsafe-block invariants of exercised adapters reviewed (MVP §18 L1333). [PROPOSED] for WS: review driven from `unsafe-allowlist.toml`; fuzz and sanitizer jobs for native components | Native adapters on BF3, local path only | Multi-card RDMA; BF4 |
| M3 | [ARCH] Rolling upgrades, supported compatibility manifest and provider compatibility matrix, BF3 development results reported separately (MVP §21 L1573); the M3-to-C1 handoff records baseline API/format versions and conformance fixtures (CONF §15.4 L641). [PROPOSED] for WS: toolchain-upgrade procedure exercised under rolling upgrades; provider compatibility matrix built from build records; `schemas/` majors and golden fixtures handed to C1 | - | 8-64-node profiles |

## 10 Conformance tests

| ID | What | Level | Paired positive / falsification | Stage |
|---|---|---|---|---|
| CT-WS-01 | `check-layers` passes on the workspace | unit (static) | A fixture crate with a forbidden edge (provider → kernel) is rejected | M0 |
| CT-WS-02 | `check-seams`: metadata valid, IDs exist, `SEAM_VERSION` matches, tags resolve | unit (static) | A fixture with `SEAM-99` or a retired INV ID is rejected | M0 |
| CT-WS-03 | `check-unsafe`: forbid present; allowlisted modules only; clippy SAFETY lint active | unit (static) | Fixture `unsafe` in a forbid crate fails to compile; allowlisted module with `// SAFETY:` passes | M0 |
| CT-WS-04 | `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --check` | unit (static) | A fixture `unwrap()` in library code fails | M0 |
| CT-WS-05 | Dependency confinement via `cargo deny check bans` (`tikv-client`, `cryptoki >= 0.12.1`, NVIDIA chain, KMS core, no openssl); since 0.4 also the advisory canary: the root `deny.toml` refuses a RUSTSEC-flagged release | unit (static); `xtask ci` step "cargo deny (advisory canary)" | Fixture adds `tikv-client` to a non-CP-019 crate and is rejected; the canary graph at smallvec 1.6.0 fails `cargo deny check advisories` naming RUSTSEC-2021-0003 while the same graph at 1.6.1 passes (a failing 1.6.1 run is a harness failure) | M0 |
| CT-WS-06 | Release feature audit: no `test-doubles`, `hazmat`, forbidden names in any `dist` artifact | unit (static) | `dist` with `test-doubles` forced on refuses to emit a build record | M0 |
| CT-WS-07 | Core-only binaries (`nv-stx-agent`, `nv-stx-helper`, `nv-stxctl`) exclude providers, engines, TiKV, NVIDIA (dependency tree and `NEEDED`); since 0.21, `check-unsafe` finds no first-party non-`forbid` crate in any resolved graph of a core-only package over `dist::build_matrix` (§3.6), and dist's own argument lists build one package per invocation | unit (artifact) | `nv-stx-storage` artifact does include CP-014 (positive control). 0.21: DENY, an agent graph whose kernel resolves `buffers` and so links `nv-stx-transport` is refused; PRESERVE, today's core-only graphs pass through real `cargo tree`; CP-012's optional `nv-stx-nvidia` edge is absent from its default graph and present (and refused as core-only) under `doca`; a resolution failure or empty graph is a finding; the matrix equals a hand-written list of what dist accepts; the argument guard refuses `--workspace`, `--all`, `--exclude` and a second `-p` | M0/DEV-0 |
| CT-WS-08 | ELF checks: AArch64, GLIBC ≤ 2.35, build-id present, debug file matches | unit (artifact) | A deliberately host-built (x86_64) binary is rejected | M0 |
| CT-WS-09 | After sanctioned bootstrap, the agent's reported build info equals the build record | real-card (fsp01) | Pre/post agent readiness; a mismatching record is detected | DEV-0 |
| CT-WS-10 | No compiler invoked during install, configure or worker restart (process-exec audit on the card) | real-card (fsp01) | Install succeeds in the same run; a fixture package with an install script is rejected | DEV-0 |
| CT-WS-11 | Portable codecs: golden fixtures byte-identical on aarch64 and x86_64 builders | golden-fixture | A fixture with a deliberately host-endian field fails on one architecture | M0 |
| CT-WS-12 | Plugin purity: `plugins/*` depend only on SDK crates | unit (static) | Fixture plugin with a path dependency on `nv-stx-kernel` is rejected | DEV-2 |
| CT-WS-13 | `codegen --check` reports no drift | unit (static) | A hand edit to `src/generated/` is detected | M0 |
| CT-WS-14 | Pins: `--locked` builds succeed; toolchain in the build record equals `rust-toolchain.toml`; templates and `plugins/` carry the same pin | unit (static) | A modified lockfile without manifest change, or a template with another pin, is rejected | M0/DEV-1 |
| CT-WS-15 | Evidence validator classifications (§3.20) | unit | Records without post-health become `NoData`; a negative without paired positive is rejected; a rejection by the wrong guard becomes `NoData`; a negative observed `ACCEPTED` is valid only as `ProductFailure` (never `NoData`, `Pass` or `HarnessFailure`, 0.32); a fully healthy, correctly paired record is accepted as `Pass` (positive control). The DEV-0 runner (0.32): a pin mismatch or an unhealthy target probe is `NoData` with no workload started; a seeded broken double (wrong guard, no report, accepted) never records `Pass`; a negative without a positive of the same plan, or expecting an unregistered SEAM-20 code, is refused before any card command | M0 |
| CT-WS-16 | Verification manifest present and consumers rerun for every change that touches Rust, native code, schemas or contracts | unit (static) | A PR touching a public contract without a manifest fails; a PR with a manifest whose consumer runs all pass is accepted. Blocking from the first Rust commit, because MVP §18 L1270 applies to each change. Since 0.57 a pure stamp change needs no manifest (`seam_stamp::pure_stamp_change`, token level): no file appears or goes; outside a Changelog block the same lines stay in the same order and a changed line differs from its base line only in the values `seam-derived.toml` captures; inside the block the markers, table head and rule stay and every line is a table row. The same diff plus one line outside a region still does | M0 |
| CT-WS-17 | Build isolation: offline build with scrubbed environment; non-allowlisted build script fails | unit (builder) | Fixture build script that reads `SSH_AUTH_SOCK`/`HOME` sees nothing; allowlisted `nv-stx-nvidia-sys` build succeeds | M0 |
| CT-WS-18 | Reproducibility: two builds on the same builder image give identical binary digests (or documented differences) | unit (builder) | A build with a different lockfile digest is flagged | M0 |
| CT-WS-19 | Symbol matching: an on-card backtrace or core dump symbolizes off card through the build-id debug file | real-card (fsp01) | A debug file from another build is rejected by build-id | DEV-1 |
| CT-WS-20 | The same artifact runs on BF3 and BF4 (CPU baseline, glibc floor) | multi-card | BF3 run as positive control | DEV-4 |
| CT-WS-21 | SBOM and advisory check per artifact | unit (artifact) | An injected advisory fixture blocks release unless a disposition exists | M1 |
| CT-WS-22 | Panic policy: request-task panic yields an internal error without success; fail-stop scope panic aborts; worker panic aborts | unit | Same request without the injected panic succeeds | M0 |
| CT-WS-23 | (Continued by CT-WS-65 since 0.53: the kernel issuer split, `[mint.kernel-kinds]` and `TypedId::generate` in every package.) `check-layers` enforces the per-feature `[mint]` allowlist (§3.5): kernel may enable every mint feature; `nv-stx-verifier` and `nv-stx-console` only `nv-stx-types/mint-ids`, with `TypedId::generate` call sites only for their `[mint.kinds]` and no `ResolvedVersion`/`ObjectVersionIdentity` constructor call; no other crate (including `nv-stx-metadata` and CP-019) enables any mint feature | unit (static) | Fixture provider enabling `nv-stx-auth/mint` is rejected; fixture `nv-stx-metadata` enabling `mint-ids` is rejected; fixture verifier generating a `BucketId` is rejected; fixture verifier generating an `EnrollmentGrantId` is rejected; fixture console generating an `AdmissionId` is rejected; the verifier generating an `AdmissionId`, and the console generating a `DeploymentJobId`, an `EnrollmentGrantId`, a `RequestId`, an `OperationId` and a `DevSessionId`, pass (positive controls). Since 0.29, renamed in 0.52 (`ct_ws_23_agent_mints_its_issuer_kinds_only`): nv-stx-agent enabling `mint-ids` and generating a `PrincipalId`, `NodeId`, `CredentialId`, `EnrollmentClaimId` or `RealmId` pass, in both spellings 0.53 admits (`X::generate` and `TypedId::<XKind>::generate`), while `generate::<X>` is refused even for a granted kind; the agent generating a `TenantId`, `BucketId`, `AdmissionId`, `RequestId`, `OperationId`, `ConsoleBindingId` or `DebugGrantId` is rejected as outside its `[mint.kinds]` (never as an unknown kind code), and `nv-stx-helper` or `nv-stxctl` enabling `mint-ids` is rejected; the grant is exactly those five kinds. Since 0.42 (`ct_ws_23_cp019_test_doubles_are_sealed_to_storage`): `nv-stx-cp-019-tikv-metadata/test-doubles` on nv-stx-storage's dev edge passes. Its normal edge, the dev edges of nv-stx-object-io and nv-stx-lb, and a `[features]` entry naming it are rejected. `LbAdapterFixture::for_test` passes in CP-019 and in storage's `tests/`, and is rejected in storage's `src/` and in lb's tests. Since 0.30 (`ct_ws_23_dev_only_features_are_sealed`): `nv-stx-metadata/test-doubles` enabled by a normal or build edge (CP-019's or nv-stx-storage's), by another package's dev edge, by a `[features]` entry (plain or `?`), or by an owner feature (`default`, any other) is rejected, as is a sealed feature the owner does not declare; CP-019's dev edge beside its normal edge passes (positive control). Since 0.39 (`ct_ws_23_kernel_test_doubles_are_sealed_and_exempt_from_kernel_features`): `nv-stx-kernel/test-doubles` on the dev edges of nv-stx-storage (beside its `object,keys,buffers` normal edge) and nv-stx-object-io passes both `[mint.dev-only]` and `[kernel-features]` (positive control); storage's normal edge, the dev edges of nv-stx-lb and nv-stx-agent, and an object-io `[features]` entry naming it are rejected (INV-WS-40); an unsealed kernel feature outside storage's `[kernel-features]` list is still rejected on a dev edge and on a normal edge (INV-WS-09). Also since 0.39, call sites. `ct_ws_23_every_dev_only_seal_has_a_call_site_rule`: `DEV_ONLY_CONSTRUCTORS` names exactly the `[mint.dev-only]` features. `ct_ws_23_dev_only_constructors_stay_in_dev_only_code`: the owner anywhere, and a grantee's tests, benches, examples, test-only files and `#[cfg(test)]` items, pass (PRESERVE). Rejected: nv-stx-lb `src/main.rs` and lb `tests/` naming `AuthenticatedNamespaceAuthority::for_test`, a grantee's product code (also after a `#[cfg(test)]` item ends, and as `<T>::for_test`), a grantee of the other seal, and a rename (`as`, `type X =`); a mention in a comment or string passes. The routes that name no `Type::for_test` call (`Self::for_test` in an impl for the type, a metavariable, a function pointer) are rejected in nv-stx-lb and in a grantee's product code; an impl for the type in a grantee's `tests/` passes; a metavariable is rejected even in a grantee's test-only file (fail closed). `ct_dm_12_every_route_to_a_kernel_only_constructor_is_refused` (SEAM-02 CT-DM-12's routes): `impl … for RequestContext` with `Self::mint`, `RequestContext::mint` and `ResolvedVersion::new` as function pointers, qualified paths, renames, `<$t>::new` and `$t::mint` are rejected outside the kernel and nv-stx-types; using the types, a trait impl for a wrapper, and a macro with no metavariable constructor pass. `ct_ws_23_test_only_src_files_follow_cfg_test_declarations`: `#[cfg(test)] mod x;`, with or without `#[path]`, marks its file and the files below it; a commented-out declaration, `cfg(not(test))`, and a file that a product declaration also reaches do not. Since 0.43 (follow-up G): `ct_ws_23_include_and_path_targets_are_scanned` rejects a `.txt` that calls `RequestContext::mint` reached through `include!`, through `#[path]` and through `cfg_attr(…, path = …)`; a two-level `include!` chain; a computed and an escaped `include!`; an out-of-package `#[path]` from product code; a missing target; a renamed `include` macro, plain and grouped; and a `#[path]` inside an inline module whose real target (`src/inl/forge.txt`) calls `RequestContext::mint` while the decoy `src/forge.txt` is clean (#509 review F1, F2). `ct_ws_23_clean_includes_pass` (PRESERVE): a clean included file, `include_str!` of text naming the constructor, a site inside a comment or string, and an out-of-package `#[path]` from `tests/` pass, while the same `#[path]` from product code is rejected. So do a file-level `#[path]` after an inline module, a cast of a local named `include`, a rename of `include_helpers`, and (since 0.53 a DENY case, /check-security MED-2 x5b on #614) an inline-module `#[path]` in `tests/` is rejected as test code and as product code. Since 0.49 (D36 D9-1): `ct_ws_23_kernel_peer_for_test_is_sealed` passes `AuthenticatedPeer::for_test` in the kernel, in storage `tests/` and in a storage `#[cfg(test)]` item, and rejects it in storage `src/` product code, in nv-stx-lb `tests/` and through a rename. `ct_ws_23_bed_test_pki_is_sealed_to_storage`: `nv-stx-identity/bed-test-pki` on the dev edges of nv-stx-storage and nv-stx-lb beside their normal edges passes; storage's and lb's normal edges, nv-stx-object-io's dev edge and a `[features]` entry naming it are rejected; `BedCa::new` passes in nv-stx-identity `src/` (owner), in storage `tests/support/bed.rs`, in lb `tests/` and an lb `#[cfg(test)]` module, and in a comment, and is rejected in storage `src/main.rs`, as `<BedCa>::new`, through an `impl … for BedCa`, after a `#[cfg(test)]` item ends, in lb product `src/` and in nv-stx-object-io `tests/`. `ct_ws_23_every_dev_only_seal_has_a_call_site_rule` also requires that each row's constructor be the one its seal exposes (a row scanning a constructor the type does not have is a vacuous seal) | M0 |
| CT-WS-24 | L0-L1 crates have no async runtime or socket dependencies (except listed exceptions) | unit (static) | Fixture adds `tokio` to `nv-stx-format` and is rejected | M0 |
| CT-WS-25 | Provider `link-mode` metadata matches service dependencies, and no provider is linked into `nv-stx-agent` | unit (static) | Fixture `link-mode = "process"` provider listed as a service dependency is rejected | DEV-0 |
| CT-WS-26 | Language purity: no C/C++ source outside `native/nvidia-shim` and `native/fabric-shim` except the header-only interface files of INV-WS-02 (0.40); no first-party crate other than `nv-stx-nvidia-sys` loads the shim | unit (static) | A fixture `.c` file under `providers/` is rejected; the same file under `native/nvidia-shim/` passes. Since 0.40: refused are a `.c` file, a build file (`CMakeLists.txt`, `*.cmake`, `build.rs`), a subdirectory header, a header with a function body, a header with an `inline` function and a header with a `#define` whose replacement contains `{` (one line or across continuations) in `native/include/` or `schemas/ffi/`, and C/C++ elsewhere under `native/`; admitted are declarations-only headers in both (typedefs, structs, enums, unions, function-pointer members, prototypes, constant and expression macros, one line or multi-line), the non-C schema files beside them, and the real tree. The card-side pairing (C/C++ plugin-owned worker package rejected, valid Rust worker with declared native dependencies admitted, MVP §18 L1362) is SEAM-16/SEAM-19's | M0 |
| CT-WS-27 | `check-schemas`: every `schemas/` file names owning seam and version; every binary format has golden fixtures | unit (static) | A fixture schema without `x-nv-stx-seam` is rejected; a compliant one passes | M0 |
| CT-WS-28 | `check-deps`: every third-party version in a shipped lockfile is classified in `dependency-policy.toml`, with no publication-age rule (rewritten in 0.4) | unit (static) | A classified fixture entry published the day before passes; an unclassified entry is rejected | M0 |
| CT-WS-29 | Native ARM64 builder and x86 cross builder give the same declared payload for one revision (target, CPU baseline, glibc maximum, `NEEDED`, features, dependency closure) | unit (builder) | A cross build with an extra `-C target-feature` is flagged; identical declarations pass | M0 |
| CT-WS-30 | Fault-injection and pairing rules of §3.20: a fault run without a passing positive precheck is `NoData`; each negative carries the matching pairing kind | unit | A fixture fault run with a passing precheck and paired intact round trip is accepted; the same run without the precheck becomes `NoData` | M0 |
| CT-WS-31 | Baseline artifact graphs contain no confidential-runtime, TEE, GPU, inference or vector-database crate and exactly one object engine | unit (static) | A fixture adding a TEE crate as a non-optional dependency of `nv-stx-storage` is rejected; the unmodified graph passes | M0 |
| CT-WS-32 | Unsafe/FFI inventory names every third-party native library in each artifact (AWS-LC via `aws-lc-rs`; `cryptoki` for `nv-stx-kms`) | unit (artifact) | Removing `aws-lc-sys` from the inventory fixture of `nv-stx-agent` fails; the generated inventory passes | M0 |
| CT-WS-33 | Concurrency tests exist and run for cancellation and timeout paths of every crate that owns one (`nv-stx-transport`, `nv-stx-extension`, `nv-stx-object-io`, `nv-stx-kms-client`) | unit (concurrency) | A fixture that drops a buffer lease before its completion is reported by the test; the correct ordering passes | M1 |
| CT-WS-34 | `check-seams` accepts `// SEAM-07 INV-S3-01: x` (digit-bearing code); rejects a non-empty `seams-owned` on a service, provider, plugin or tool crate | unit (static) | The S3 tag passes against a fixture SEAM-07 document; `// SEAM-06 INV-S3-01: x` (seam/code mismatch) and `seams-owned = ["SEAM-07"]` on a fixture provider are rejected | M0 |
| CT-WS-35 | `check-layers` rejects any cycle in the first-party graph or in the same-layer allowlist, and the `nv-stx-auth` forbidden edges (§3.3) | unit (static) | A fixture allowlist adding `nv-stx-net` → `nv-stx-admission` is rejected with the path net → admission → topology → net; a fixture `nv-stx-auth` → `nv-stx-identity` edge is rejected; the committed allowlist passes | M0 |
| CT-WS-36 | The core-only-package build of `nv-stxctl` has no `nv-stx-identity/verifier` in its resolved features; CP-015 is the only provider with an unsafe allowlist entry and only `[native-providers]` depend on `nv-stx-nvidia` | unit (artifact) | A fixture card build of `nv-stxctl` with `verifier` forced on is refused by `xtask dist`; the workstation bootstrap-verification artifact with the feature builds; a fixture CP-013 → `nv-stx-nvidia` edge is rejected while CP-015 → `nv-stx-nvidia` passes | M0 |
| CT-WS-37 | `check-layers` and cargo-deny admit a provider → `nv-stx-kms-core` edge only for the `[kms-providers]` entry and only through its listed modules | unit (static) | A fixture `nv-stx-cp-022-kms-adapters` → `nv-stx-kms-core` edge that uses only `nv_stx_kms_core::custody` passes; the same package importing `nv_stx_kms_core::policy` is rejected; a fixture CP-019 → `nv-stx-kms-core` edge is rejected by `check-layers` and by the `deny.toml` `wrappers` entry | M0 |
| CT-WS-38 | `check-seams` accepts the §3.8 tag grammar `// SEAM-NN [INV-<CODE>-NN ][OD-<CODE>-NN]: text` and resolves OD IDs against the seam document's §12 rows; `check-seams --od-report` lists every OD-tagged site with its OD's state | unit (static) | Against a fixture SEAM-01 document, `// SEAM-01 OD-WS-07: x` and `// SEAM-01 INV-WS-26 OD-WS-17: x` pass; `// SEAM-01 OD-WS-99: x` (no §12 row), a tag naming a fixture OD marked Retired, `// SEAM-01 OD-DM-17: x` (seam/code mismatch), `// SEAM-01 OD-WS-17 INV-WS-26: x` (wrong order) and `// SEAM-01: x` (no ID) are rejected. With one fixture OD open and one closed, `--od-report` lists both tagged sites with states `open` and `closed`, and a file with no OD tag does not appear | M0 |
| CT-WS-39 | `check-schemas` compares every schema header with `seam-catalogue.toml` (seam exists, `x-nv-stx-seam-version` equals the catalogue version) and checks that every `schemas/` path in a seam document's header "Machine-readable schemas" row exists, failing from that document's Version 1.0 and warning before it (§3.18) | unit (static) | A fixture schema whose `x-nv-stx-seam-version` is `0.2` against a `0.1` catalogue entry, one naming `SEAM-99`, and a fixture 1.0 seam document whose header row names a missing file are rejected; the same schema at `0.1`, and the 1.0 document with the file present, pass; the missing file under a fixture 0.1 document gives a warning and no failure | M0 |
| CT-WS-40 | Every SEAM-01 record with an in-band `schema` ID (build record, run record, verification manifest and every other `schemas/evidence/` record carrying `schema`) is rejected when the ID is missing or unknown (§5) | golden-fixture | The negative fixture for each record type (for example a run record with `schema = "nv-stx.evidence.run.v9"`) is rejected by `xtask evidence validate` or the build-record reader, never read as v1; the matching valid v1 fixture is accepted (positive control) | M0 |
| CT-WS-41 | Merge-safe registry (INV-WS-47) | unit (static; `git` in a temporary repository) | (a) `check-seams` refuses each forbidden block (a seam version in the README header, a count in its "Open decisions" row, a section 3 Version, Status or Open decisions column, the section 9 summary table, a bold count in the schedule's "Total" row) and accepts the committed files; (b) with the real README, catalogue and schedule, two seam changes made by the INV-WS-47 recipe (the seam document's Version row and Changelog, its catalogue version, its section 9 list row, its schedule row) on SEAM-01/SEAM-02 and on SEAM-07/SEAM-08 merge with no conflict in both orders, and the same changes with the old shared edits (the README header version line, a README changelog row at the end) conflict (falsification). Since 0.57 the same-seam case is CT-WS-70 | M0 |
| CT-WS-42 | INV-WS-48 run purpose | unit, golden-fixture | A qualification record with a CT ID, a qualification record with no `qualifies`, a CT record with an empty `ct_ids` and a CT record with `qualifies` are rejected; a valid qualification `Pass` satisfies no level and is not statistics-eligible; a valid CT `Pass` still satisfies its level (positive control); a record without `purpose` reads as `ct` (pre-0.6 records unchanged) | M0 |
| CT-WS-43 | INV-WS-49 build-record binding | unit | A plan whose build record's `binary.sha256`, `artifact`, `target`, `profile` or `source.revision` differs is refused with no card command; a matching record runs to `Pass` and the record lists the build record in `raw_results` (positive control); a CT plan and a qualification plan with interim provenance and no build record are both accepted (PRESERVE until OD-WS-21) | M0 |
| CT-WS-44 | INV-WS-50 `dist --example` | unit, plus a builder run | `--example` with `--bin` is refused; an example builds from `target/<t>/<profile>/examples/<name>` and its record says `artifact_kind = "example"`; `dist-compare` of a `bin` and an `example` record reports a finding; the build-record schema accepts a record without `artifact_kind` and each enum value and rejects others; `xtask dist -p nv-stx-testkit --example card-guard --target aarch64-unknown-linux-gnu` on the native aarch64 builder (or the x86 cross builder) produces a record `evidence validate` accepts. A workstation build is not that half: its GLIBC (2.39 on the development workstation) exceeds the 2.35 floor, so `dist` refuses the record there and the half is NoData until the builder record lands, which it must before the first card plan binds an example build record (the binding fails closed meanwhile) | M0 |
| CT-WS-45 | `benchmark.v1` validation | unit, golden-fixture | A benchmark with a missing run plan, a run with another purpose or other CT IDs, a `multi-card` level over a one-card topology, or an `achieved` threshold without a run record is rejected; the committed `tests/benchmarks/m0/cg-qual/benchmark.toml` is accepted (positive control); an unknown `schema` is rejected (CT-WS-40). Since 0.7: an `id` outside `[A-Za-z0-9._-]+`, `repetitions = 0`, a run over the `max_duration_s` cap, an unregistered or missing required limitation, a `ct` benchmark without `seed`, `repetitions`, `max_duration_s` or `bom`, and a `bom` whose file is outside `evidence/bom/` or whose bytes differ by one byte from `bom.sha256` are each rejected, while the matching file passes; and for INV-WS-39 a committed file over 1 MiB under `evidence/` outside an `lfs/` directory is rejected while the same file under `lfs/` is accepted | M0 |
| CT-WS-46 | `check-deps` enforces INV-WS-51 on vendored trees | unit (static) | Against a toy tree under `vendor/rust/` consumed by one provider: an edited vendored byte (digest mismatch), an unregistered vendored crate, a non-registered consumer, a `commit-date` that is not `YYYY-MM-DD`, a build script with `native = false`, and an affected RustSec advisory without a disposition are each rejected; the registered tree with its consumer, a patched version, a recorded disposition and a note under `.nv-stx/` pass; with a vendored crate and no advisory database the check fails closed; a `rust-toolchain.toml` inside the tree is not compared with the workspace pin; first-party crates outside `vendor/rust/` are still checked as first-party | M0 |
| CT-WS-47 | Feature-gated graphs are checked (§3.9, 0.9) | unit (static), plus an end-to-end check run | `check-deps` reads `cargo metadata --all-features` (`METADATA_ARGS`): removing a crate that only a feature pulls in and that has a build script (`quinn-udp`, CP-020 `quic`) from `[build-scripts]` is reported, while the same removal is invisible to a default-feature graph (falsification); `deny.toml` and `fuzz/deny.toml` set `all-features = true` and cargo-deny passes on the real tree; `feature_packages` lists exactly the root-workspace packages that declare `[features]` (a package without features and a `plugins/` package are excluded), and `xtask ci` lints them with `--all-features`; (0.26) `xtask ci` also tests them with `--all-features`: both steps' arguments come from `ci::feature_step_args` over the one `feature_packages` list (`ct_ws_47_ci_tests_the_feature_packages_it_lints`), and the default `test --workspace --locked` step keeps its selection (`ct_ws_47_default_test_step_is_unchanged`; since 0.54 it also carries `--no-fail-fast`, CT-WS-67). Both halves by name: a test injected behind `verify-tpm` fails the new step's command and is absent from the default-feature run of the same crates (falsification); dropping `--all-features` from the test step fails the unit test; a first-party manifest or source naming `rustls-platform-verifier` (source spelling `rustls_platform_verifier::`) is rejected, while a comment, a string and its transitive presence pass | M0 |
| CT-WS-48 | INV-WS-52 rustls provider discipline (§3.11, §3.14, 0.10) | unit (static), plus a clippy check of a scratch crate and of the real tree | `clippy.toml` refuses each of the six rustls process-default entry points (a scratch crate on rustls =0.23.46: six `disallowed_methods` findings, none for the four `builder_with_provider` calls; main's `clippy.toml` before 0.10 reports none), and the real tree is clean, with CP-019's two crypto-provider tests carrying a one-statement allow; the `dist` audit fails a graph whose `rustls` has feature `ring` when the target's sources hold no installer call, passes it with the call, and passes an aws-lc-rs-only graph (DENY and PRESERVE); a definition, a comment or a string is not a call; a target's sources are its root file and the modules it declares, so a sibling binary's or the library's call does not count; on the real tree nv-stx-storage is reported until its main installs the provider (WP-M0-11 task 3), CP-019's `tikv-pd-fit` example (no TLS client, but the same rustls graph) passes because its main installs it at startup, and nv-stx-agent, nv-stx-lb and nv-stx-kms pass | M0 |
| CT-WS-49 | INV-WS-53 no OS trust store and no disabled verification (§3.11, §3.14, §3.21, 0.11) | unit (static), plus a clippy check of a scratch crate and of the real tree | `clippy.toml` refuses each of the five calls: a scratch crate on quinn =0.11.12 and web-transport-quinn =0.13.2 gives five `disallowed_methods` findings and none for `with_server_certificate_hashes`, and main's `clippy.toml` before 0.11 gives none; CP-020 is clippy-clean with and without `--all-features` (no first-party call, no unresolved-path warning); `check-deps` refuses `rustls-native-certs` named in a manifest or source, the `platform-verifier` feature on `quinn` or `quinn-proto` as a dependency's `features` (by key, by `package` rename and under `[target.*]`) or as a forward (`"quinn/…"`, `"quinn?/…"`), and `Client::default()` in a file that names `web_transport_quinn`; it passes the committed quinn feature set, the same feature name on another crate, `Client::default()` in a file that never names the crate, a mention in a comment or string, and the real tree; a malformed `banned-calls` pattern is a policy error | M0 |
| CT-WS-50 | Generic-host run records (INV-WS-54; `ct_ws_50_generic_host_records`). **PRESERVE:** the card fixture is unchanged and valid; a metal x86_64 generic-host record and a virtual EC2 record with `virtualized-host` and `crash-consistency-only` are valid. **DENY:** a generic-host record missing `host_class`, `virtualization` or `write_cache`; an unregistered host class; a virtual record without `virtualized-host`; an instance record without `crash-consistency-only`; a generic-host record naming a card; a card record carrying `host_class`. The schema's `level`, `dev_limitations` and target enums equal the code's vocabularies (`schema_file_matches_types`) | M0 (D35) |
| CT-WS-51 | Evidence classes never cross (INV-WS-54; `ct_ws_51_generic_levels_never_satisfy_card_rows`). **PRESERVE:** a generic-host record satisfies a generic-host CT; a two-host `multi-host` record satisfies `multi-host` and `generic-host`; the card fixture still satisfies `real-card`. **DENY:** a generic record never satisfies `real-card` or `multi-card`; a card record never satisfies `generic-host`; `multi-host` on one host fails | M0 (D35) |
| CT-WS-52 | Build record profile and triple (INV-WS-55; `ct_ws_52_deployment_profile_and_triple`). **PRESERVE:** the existing card fixture (no profile) and each allowed (profile, triple) pair; an absent profile is not serialised. **DENY:** a `bluefield` (explicit or absent) card record for x86_64; an unknown profile; a profile on a `ws` record. The dist graph audit both ways is D35 item 2 | M0 (D35) |
| CT-WS-53 | One build pipeline (INV-WS-56) | unit and golden-fixture, plus an artifact comparison | **PRESERVE:** a native `xtask dist` of the same package and revision through `nv-stx-build` gives the same binary, debug, SBOM and inventory digests and the same `checks` as before the move (WP-D1-06 slice 2a, verification manifest); `xtask` → `nv-stx-testkit`/`nv-stx-build` and `nv-stx-plugin` → `nv-stx-build` pass `check-layers` (`ct_ws_53_build_pipeline_edges`); the golden record round-trips through `nv-stx-build::record` and `nv-stx-package`'s independent step-4 mirror (`ct_ws_53_golden_record_round_trips_through_both_types`). **DENY:** `check-layers` refuses `xtask` → any other first-party crate, another tool → `nv-stx-build`, and `nv-stx-plugin` → `nv-stx-build` once the `[same-layer] L8` row is removed; both record types refuse an unknown field, a check value outside `pass`/`fail` and a wrong schema ID; the pipeline writes no record whose `checks` differ from the caller's declared gates (`ct_ws_53_checks_name_exactly_the_declared_gates`). A static scan for artifact `cargo build` calls outside `nv-stx-build`, and the plugin caller's half, arrive with slice 2b | M0 (DEV-1 PDK) |
| CT-WS-54 | Only `[fabric-providers]` packages depend on `nv-stx-fabric`, and only `nv-stx-fabric` depends on `nv-stx-fabric-sys`. Neither the kernel nor the core-only artifacts (the `nv-stx-agent` package with its `nv-stx-helper` bin, and `nv-stxctl`) reach any `nv-stx-fabric*` crate. No `[artifacts]` package depends on `nv-stx-fabric-transport` unconditionally, and none's `default` or `generic` feature closure enables it (§3.22) (0.16) | unit (static) | `check-layers` refuses each fixture: a provider outside `[fabric-providers]` naming `nv-stx-fabric`, a `default` or a chained `generic` closure that enables `nv-stx-fabric-transport`, and an unconditional edge. The listed provider passes, and so do the real nv-stx-lb and nv-stx-storage manifests, whose `provider-fabric` feature is shown to enable the provider | M0 (D35) |
| CT-WS-55 | Confined crates (INV-WS-57; `ct_ws_55_cbor_confined_to_dcbor`) | unit (static), plus `check-deps` and `cargo deny` on the real tree | **PRESERVE:** the root `[workspace.dependencies]` pin, `nv-stx-dcbor`'s manifest and its `coset::`/`ciborium_ll::` source pass; a comment naming `coset::` and a lookalike identifier in another package pass; the committed policy confines all four crates to `nv-stx-dcbor`; `cargo xtask check-deps` and `cargo deny check bans` pass on the real tree (root and `fuzz/`). **DENY:** another package's manifest naming `ciborium` (by key) or `coset` (by `package` rename), the `fuzz/` root naming `ciborium-ll`, and another package's source calling `ciborium::`. **Falsification:** a scratch edit adding `ciborium` to `nv-stx-types` fails both `check-deps` and `cargo deny check bans` | M0 |
| CT-WS-56 | Test-only counting allocator (0.18; INV-WS-05; crate `nv-stx-alloc-count`, module `counting`, `tests/ct_ws_56_alloc_count.rs`) | unit, plus `check-unsafe` and `check-layers` on the real tree | **PRESERVE:** with `CountingAlloc` as the test binary's `#[global_allocator]`, `count` around a 4096-byte `Vec` reports at least one allocation and 4096 bytes, and a growing `Vec` reports a reallocation. **DENY:** a closure that does not allocate reports 0; another thread allocating during `count` adds nothing; an inner `count` reports only its own allocations; a panic inside `count`'s closure (caught with `catch_unwind`) leaves counting off and keeps the outer scope's totals (drop guard). The `counting` module is the crate's only `unsafe` (allowlist row, four-clause `// SAFETY:`); the crate is T layer and dev-dependency only, so it never enters a release graph, and every other crate, `nv-stx-testkit` included, keeps `#![forbid(unsafe_code)]`. Counts are per thread: a multi-threaded async runtime that moves a task between threads undercounts, so measurements use a synchronous closure or a `current_thread` runtime. **Falsification:** in a scratch copy, removing the counter increment fails the PRESERVE test, and removing the `// SAFETY:` comment fails `check-unsafe` | DEV-0 (D36) |
| CT-WS-57 | Cloud resource identifiers (0.22; INV-WS-58; `tools/xtask/src/identifiers.rs` tests `ct_ws_57_*`, `nv-stx-testkit` `secrets` and `publish` tests) | unit (static), plus `check-secrets` on the real tree | **DENY:** a new evidence file with an instance ID; an unlisted old one; a listed file edited with the ID still in it; a toml entry the baked list lacks, or whose sha256 differs from it (the list grew); a duplicate entry; a listed unchanged file whose recorded count is wrong; a stale entry (the listed file scrubbed, or deleted); a tree without a git listing, which is an error, not a pass; since 0.36, a tree with no `.git` and no `.nv-stx-tracked-files`, a manifest with a wrong header, empty, without the exemption file, naming a file the tree lacks, or not UTF-8, and a `.git` git cannot read beside a valid manifest (no fall-back), each an error; a revision that commits the manifest name (the runner refuses it); and `publish_bundle` or `publish` with an ID in a blob, which writes nothing. **PRESERVE:** a listed file with its digest unchanged passes with a grandfathered warning; a tool outside `evidence/` that names an ID is out of the default scope; role labels; near-misses `ami-`, `eni-` and `vol-` IDs, `multi-0123abcd`, `api-deadbeef`, a sha256 hex string, `i-` with 7 hex digits, a trailing non-hex character and upper case; binary content; the same publication with role labels is written; the scrubbed file with its entry deleted passes; `check-secrets` passes on the real tree, every committed entry lies under `evidence/` and inside the ceiling, and each is reported as grandfathered; since 0.36, a tree with no `.git` listed by its manifest is scanned (a listed dirty evidence file still fails, a clean one passes), the real tree passes on the aarch64 builder's archive extraction, the runner's manifest equals both `git ls-tree` and the archive's own members (`test_offcard_build.py` `TrackedFilesManifest`), and adding the manifest leaves `tree_digest` unchanged (`ct_ws_57_the_tracked_files_manifest_is_not_part_of_the_tree_digest`). **Falsification:** in a scratch copy, an empty `IDENTIFIER_PATTERNS`, skipping the digest comparison, or skipping the baked-ceiling check each fails a DENY test | M0 |
| CT-WS-58 | Confined crates, normal and dev (0.29; INV-WS-57; `tools/xtask/src/deps.rs` `ct_ws_58_confined_normal_and_dev`) | unit (static), plus `check-deps` and `cargo deny` on the real tree | **PRESERVE:** the root pins; `nv-stx-identity` naming `rcgen` as a normal dependency and `argon2` as a dev-dependency; `nv-stx-auth` naming and calling `argon2`; CP-019 (`[dev-dependencies]`) and `nv-stx-scenarios` (`[target.*.dev-dependencies]`) naming `rcgen`; a CP-020 test calling `rcgen::`; the committed policy holds the entries, the chains are `[library]` and no longer `[tool]`, and `yasna` and `time` have `deny.toml` `wrappers` entries (since 0.33 `time`'s also name `aws-smithy-types` and `aws-sigv4`, and `cargo deny check bans` passes on the real tree with the S3 driver's graph). **DENY:** `nv-stx-storage` naming `rcgen` as a normal dependency; CP-020 naming `rcgen` in `[dependencies]` (it may only as dev); `nv-stx-identity` naming `argon2` in `[dependencies]`; a target-specific build dependency on `password-hash` (by `package` rename); `nv-stx-lb` naming `argon2` as a dev-dependency; source calls to `argon2::` and `rcgen::` from packages on neither list. The CT-WS-55 array form is unchanged. **Falsification:** treating every table as normal fails the CP-019 PRESERVE, and treating every table as dev fails the DENYs of CP-020 naming `rcgen` and `nv-stx-identity` naming `argon2` as normal dependencies | M0 |
| CT-WS-59 | Test-tier crates never in a release graph (0.33; INV-WS-59; `tools/nv-stx-build/src/graph.rs` `ct_ws_59_test_tier_predicate`, `tools/xtask/src/deps.rs` `ct_ws_59_test_tier_crates_never_in_a_release_graph` and `ct_ws_59_real_release_graphs_hold_no_test_tier_crate`; the driver's own tests in `tests/scenarios/examples/s3drv/tests.rs`) | unit (static), plus `check-deps` and `cargo deny` on the real tree | **DENY:** synthetic graphs over the real workspace metadata in which `nv-stx-lb` holds `aws-sdk-s3` and `nv-stx-storage` holds `aws-smithy-types` and `crc-fast/ffi` are refused, naming the package, build and crate; a resolution error and a graph without the package are findings; the predicate matches every SDK crate name and `crc-fast` `ffi`/`panic-handler`. **PRESERVE:** the same graphs without them pass and every `[artifacts]` workspace package is resolved; `aws-lc-rs`/`aws-lc-sys` never match; today's release packages pass through the real resolver, the storage graph holds `crc-fast` without `ffi`, and `nv-stx-scenarios`' `normal,dev` graph does hold `aws-sdk-s3` (non-vacuous). Driver: an alias missing from the resolver map fails with no TCP connection, and the same responder answers once it is mapped; an alias mapped to 127.0.0.1 completes TLS with SNI and Host = the alias against a certificate for that alias only; a certificate for another name, and one for the alias from another CA, are refused before any request; the built TLS context has `enable_native_roots: false`; a 403 with `x-nv-stx-error-code` (or `<NvStxDetail>`) gives `nvstx-guard <id> <CODE>`, a header-less 403 gives no line, a 200 gives `nvstx-accepted <id>`. **Falsification:** `test_tier_crate` returning false fails the predicate and synthetic DENY tests; `aws-sdk-s3` as a scratch normal dependency of `nv-stx-lb` fails `check-deps` (INV-WS-59 and INV-WS-38); a resolver miss falling back to 127.0.0.1 fails both resolver DENY tests; mapping the S3 code `AccessDenied` to `AUZ_ACCESS_DENIED` fails the header-less 403 test; `TrustStore::default()` fails the trust test and `check-deps` banned-calls (verification manifest `evidence/verification/2026/wp-d0-03-s3drv.json`) | DEV-0 (WP-D0-03) |
| CT-WS-60 | The core/plugin boundary (0.44; INV-WS-60; `tools/xtask/src/layers.rs` `ct_ws_60_r1_no_hardware_or_vendor_library_in_the_core`, `ct_ws_60_r2_r3_optional_provider_edges_and_no_plugin_links`; the `ci` step "zero-provider build") | unit (static), plus `check-layers` and the zero-provider build on the real tree | **DENY:** `nv-stx-identity` → `tss-esapi`; `nv-stx-object-io` → `nv-stx-transport` → `ibverbs` (named "via"); `nv-stx-agent` → `nv-stx-nvidia`; `nv-stx-plugin-sdk` → `nvml-wrapper`; the data services directly: `nv-stx-storage` → `ibverbs`, `nv-stx-kms` → `tss-esapi`, `nv-stx-lb` → `nv-stx-nvidia`; erasure coding (`ct_ws_60_r1_erasure_coding_stays_in_its_provider`): `nv-stx-object-io` → `reed-solomon-erasure`, `nv-stx-agent` → `isa-l`, `nv-stx-object-io` → `nv-stx-format` → `galois_2p8` (via), `nv-stx-storage` → `reed-solomon-simd`, `nv-stx-kms` → `gf256`; `nv-stx-lb` → `nv-stx-cp-021-s3` without `optional`; `nv-stx-storage` and `nv-stx-scenarios` → a plugin; (0.50) the attestation providers outside their one linker: `nv-stx-identity` → `nv-stx-attest-tpm`, `nv-stx-agent` → `nv-stx-attest-bf3` (core row), `nv-stx-lb` → `nv-stx-attest-bf3` (data-services row). **PRESERVE:** (0.50) `nv-stx-verifier` → both attestation providers passes R1; CP-015 → `nv-stx-nvidia` and `nv-stx-nvidia` → its -sys crate pass; storage's and lb's optional CP-015 edge, whose closure reaches `nv-stx-nvidia`, passes both R1 rows and R2; CP-012 → `reed-solomon-erasure`, reached through storage's optional CP-012 edge, passes; a core crate naming `custom_derive` passes (no prefix false positive); the same lb edge as optional passes; the real lb, storage and kms manifests pass R2, and each names a provider (non-vacuous); the real tree passes `check-layers`; each data service and (0.50) nv-stx-verifier builds with `--no-default-features`, and the zero-provider list is exactly the `[artifacts]` packages with an L5 edge (`tools/xtask/src/ci.rs` `ct_ws_60_zero_provider_build_covers_every_artifact_that_may_link_a_provider`). **Falsification** on the real tree (scratch worktree): `tss-esapi` added to `nv-stx-identity`, a required CP-021 edge in `nv-stx-lb`, and an unconditional provider use in `nv-stx-lb`'s code each fail | M0 |
| CT-WS-61 | `nv-stx-journal` stays in the agent and the helper (0.48; INV-WS-61; `tools/xtask/src/layers.rs` `ct_ws_61_journal_only_in_agent_and_helper`) | unit (static), plus `check-layers` on the real tree | **DENY:** `nv-stx-lb` → `nv-stx-journal`; `nv-stx-storage` → `nv-stx-journal`; providers (`nv-stx-cp-014-xfs-store`, and the two without a CP number, `nv-stx-authn-reference` and `nv-stx-fabric-transport`) → `nv-stx-journal`, and the real row names `@L5`, whose members include all three; `nv-stx-storage` → `nv-stx-encoded-store` → `nv-stx-journal` (named "via"). **PRESERVE:** the agent's edge passes the layer table, its `[artifacts]` row and every `[[forbidden]]` row; the helper's linked crates (`nv-stx-journal`, `nv-stx-config`) pass `xtask dist`'s `check_linked`; the real tree passes `check-layers`. **Falsification** (scratch copy): the INV-WS-61 row removed, the DENY cases go red | M0 |
| CT-WS-62 | The mint seal is confined (0.46; INV-WS-57, INV-WS-40, SEAM-02 INV-DM-32; `tools/xtask/src/layers.rs` `ct_ws_62_mint_seal_source_rules`; the `[first-party] confined` row `nv-stx-mint-seal = ["nv-stx-types", "nv-stx-kernel"]` checked by `check-deps` as CT-WS-55/58 check every confined row) | unit (static), plus `check-deps` and `check-layers` on the real tree | **DENY:** `MintToken` or `nv_stx_mint_seal` named in any other package's source (a `mem::zeroed` or `transmute` forgery in an unsafe-allowlisted crate, a `use`, a type position); `nv-stx-types` calling `token()` or exposing more than the one type re-export; `nv-stx-kernel` exposing a token publicly (a `pub` const, static or fn returning `MintToken`, or a `pub use` of the seal); a manifest edge to `nv-stx-mint-seal` from a third package. **PRESERVE:** types' `pub use nv_stx_mint_seal::MintToken;`, the kernel's `pub(crate) const SEAL` and its calls with `&SEAL`, and the kernel's and types' own tests calling `nv_stx_mint_seal::token()` pass; the real tree passes `check-layers` and `check-deps`. **Falsification:** a scratch edge from a third crate fails `check-deps`; deriving `Default` on `MintToken` fails the seal crate's compile_fail doctest; a `pub` kernel token fails the source rule (verification manifest `evidence/verification/2026/seam02-0.25-mint-token.json`) | M0 |
| CT-WS-63 | The attestation boundary (0.51; INV-WS-62). This is SEAM-16 CT-EXT-92's identifier half, the CT-WS number CT-EXT-92 says the SEAM-01 change assigns. Tests: `tools/xtask/src/layers.rs` `ct_ws_63_*` (13 tests) and `tools/xtask/src/dist.rs` `ct_ws_63_dist_attestation_audit_both_ways` and `ct_ws_63_real_verifier_graphs_hold_only_their_profile_provider` | unit (static), plus `check-layers` on the real tree and `cargo tree` on the real verifier | Every DENY asserts its INV-WS-62 finding (the rule letter, the package, and the identifier, literal, feature or edge), never only a failed gate. **DENY, identifiers (c):** `Tpm20QuoteV1`, `tpm2` (`use x::tpm2;`), `PcrSelection`, `spdm_request`, `TPM2B_DIGEST`, `TPMQuote`, `SPDMResponse`, `TPMI_ALG_HASH`, `Esys_Quote`, `TSSContext` and `tss2Esys` in nv-stx-identity, and the acronym-before-lower-case forms `TPMv2Quote`, `SPDMv1Session`, `TPMs`, `SPDMs` and `PCRs` (#592 MED-1); others in a core package's `tests/`, `build.rs` and an `include!`-reached file. **DENY, modules** (`ct_ws_63_out_of_line_modules_are_followed`, #592 B1): the review's two probes, a package-root `[lib] path = "lib.rs"` with `mod quote;` (`quote.rs` holding `Tpm20Quote` and `"tpm-quote"`, refused under (c) and (d)) and a `build.rs` with `mod gen;` (`gen.rs` holding `spdm_gen` and `"tpm-gen"`); a nested `quote/inner.rs`, an `outer/deep.rs` declared inside an inline `mod outer { }`, a `viadir/mod.rs` and its `viadir/leaf.rs`; a `mod` that resolves to no file; one whose file (a symlink) leaves the package; a renamed include macro and an inline-module `#[path]` in a `tests/` file. **DENY, literals (d):** `"tpm2-quote"`, `"TPM"` and an escaped `b"\x54PM-quote"`; `"tpm-vendor-2"` in nv-stx-identity and `"x-provider-attest-tpm"` in nv-stx-verifier, each containing an entry allowed in its package without equalling it; `"tpm-vendor"` and `"provider-attest-tpm"` in nv-stx-agent (each entry is confined to its packages); one in `build.rs`; one in a `tests/` file that product code reaches by `#[path]`; product literals after a `#[cfg(test)]` on a struct field, an enum variant and a match arm (`ct_ws_63_cfg_test_on_a_field_variant_or_arm_hides_no_product_literal`). **DENY, target roots and includes** (`ct_ws_63_target_roots_and_unfollowable_includes_are_read`): a `[[bin]]` rooted in `tools/` and its `mod` file, a `[[bin]]` rooted in `tests/`, a custom `build = "gen/build_script.rs"`, an unreadable target root, an `include!` of a missing file and a computed `include!` in `build.rs`. **DENY, features (b):** `verify-tpm` on nv-stx-identity, `collect-spdm` on nv-stx-agent, the linker's `provider-attest-tpm` without its `dep:` and a `provider-attest-tpm2`; a member whose `default` enables `verify`, directly or through a chain. **DENY, edges (a):** nv-stx-identity → attest-tpm (dev), nv-stx-agent → attest-bf3, the verifier → attest-tpm not optional, the verifier's build and dev edges, `nv-stx-scenarios` → attest-tpm (layer T, which no older rule refuses), an lb build edge, member → member. **DENY, tables:** a banned word, the prefix or a scope layer dropped; an allowed literal added, or allowed in another package; an entry without a banned token; another linker; a member outside L5 or the linker's `[artifacts]` row; a word with a digit; an unregistered `nv-stx-attest-*` package; a stale allowed literal (its only site in `#[cfg(test)]`, or in another package). **DENY, dist:** a generic-host graph holding attest-bf3, a bluefield graph holding attest-tpm, a declaring package's graph without its profile's provider. **PRESERVE:** the members' own TPM identifiers and literals; core comments and doc comments naming TPM, SPDM and PCR; each allowed literal in its own package; `"generic tpm"` in `#[cfg(test)]`, a literal in an out-of-line `#[cfg(test)] mod` file, and `tests/` literals; a `#[cfg(test)]` on a `mod`, a `pub(crate) unsafe fn` behind a further attribute, an `impl` and a `pub async fn`, with the same spans as `cfg_test_spans`; a `[[test]]` rooted in `harness/` and its `mod` file (paired: the same root as a `[[bin]]` is refused) and a followable `include!`; topology's `DpuClass::Bf3Dpu`, `"bf3_dpu"` and `"bf3-b3220"`; the verifier's `cfg(feature = "provider-attest-tpm")`, `nv_stx_attest_tpm::PROVIDER` and its real manifest's optional edges and features; the near misses `PcreRegex`, `nitrogen`, `Severity`, `stpm`, `pcrc` and a core `pcre-regex` feature, and the acronym ends `HTTPServer`, `PCIe`, `TLSv13` and `DPUs`; the module shapes with clean names, a plain `#[path]` module (its default file never required), a `cfg_attr(…, path = …)` module without a default file, and a literal in a `#[cfg(test)] mod` file beside a package-root `lib.rs` (paired: the same file without `#[cfg(test)]` is refused, and is the only finding); out-of-scope packages (xtask, nv-stx-plugin, CP-019, the testkit) naming TPM. Each PRESERVE is paired: the same source moved into scope, out of `#[cfg(test)]` or out of the linker is refused. **Real tree:** `check-layers` is green; the scope holds the named core packages, the services lb, storage, kms, console, agent and verifier among them; every `allowed-literals` entry matched a product site of its own packages; the linker's crate-path exemption was used for both providers; the module follow resolved at least 250 module files (290 on 4 November 2026), nv-stx-identity's and nv-stx-agent's among them. That proves consistency with the scanner, not completeness: the independent inventory `python3 -I tools/fixture-ref/attestation_inventory.py <root>` (token mode, and `--pattern` for a broad superset; it reads every tracked `.rs` file of each package, wherever it sits) is the second source, with its result in the verification manifest. The real verifier's `cargo tree` graphs hold only their profile's provider. **Falsification** (scratch tree, the verification manifest): dropping rule (c); dropping the `optional` requirement of (a); dropping rule (a); dropping rule (b); widening allowed-literal matching from equality to `contains`; reverting the tokenizer to lower→Upper splits with trailing digits stripped (`SPDMResponse`, `TSSContext` and `tss2Esys` are then missed; the `tpm` prefix still catches `TPM2B_DIGEST`, `TPMQuote` and `TPMI_ALG_HASH`); dropping the dist audit's other-profile half; and, for the /check-security fixes, rule (d) back on `cfg_test_spans` with the target roots skipped and the include refusals discarded (3 and 8 findings missed); for the #592 review, the module follow disabled (both probe shapes' findings missed) and the acronym-end token removed (the five MED-1 identifiers missed). Each turns a named DENY red on its INV-WS-62 assertion, and each DENY test lists every finding it missed | M0 |
| CT-WS-65 | The kernel ID-minting split and `TypedId::generate` in every package (0.53; INV-WS-40; SEAM-02 INV-DM-32; continues CT-WS-23). Kernel `crates/nv-stx-kernel/src/ids.rs`: `each_issuer_set_is_exactly_its_seam_02_rows`, `the_lb_kernel_draws_a_scoped_capability_id_and_a_request_id` (no cfg) and three `compile_fail,E0277` doctests, each with a compiling twin; xtask `tools/xtask/src/layers.rs`: `ct_ws_65_kernel_kinds_rows_match_seam_02`, `ct_ws_65_registry_replaces_kind_codes`, `ct_ws_65_kernel_mint_call_sites`, `ct_ws_65_generate_routes_g1_g8`, `ct_ws_65_generate_scanned_in_every_package`, `ct_ws_65_include_targets_are_scanned`, `ct_ws_65_the_kernel_funnels_its_draws`; MED-1: `ct_ws_65_token_pasted_paths_are_refused`, `ct_ws_65_token_pasted_paths_cover_the_constructor_seals`, `ct_ws_65_med1_probes_refused_in_check`, `ct_ws_65_pattern_white_space_in_the_constructor_scans`, `ct_ws_65_renames_read_source_and_target`, `ct_ws_65_names_bound_out_of_sight_are_refused`, `ct_ws_66_char_literals_and_pasted_mint_paths_are_refused`, and in `util.rs` `ct_ws_65_pattern_white_space_reads_as_ascii_space`, `ct_ws_66_escaped_char_literals_hide_no_code` | unit (static and compile), doctests at the kernel's three feature sets (none, `keys,buffers`, `object,keys,buffers`), plus `check-layers` on the real tree | **Oracles** read SEAM-02 §3.2 with `include_str!`, never the table they check: each always-compiled issuer's set and each `[mint.kernel-kinds]` row equal the kernel-issued single-kind rows whose cell names the package or says "kernel-linked services"; storage is `"*"`; every row's marker is a `pub enum` of `ids.rs` and back. **PRESERVE:** the lb draws 0x00D6 and 0x0016 (unit test in the lb's own feature set, doctest twins, scan); storage `ids::mint::<Storage, CommitKind>` and a generic kind; agent and kms `::<Agent, RequestKind>`, `::<Kms, RequestKind>`; the agent's `NodeId::generate` and the console's `RequestId::generate` and `TypedId::<RequestKind>::generate`; the kernel's `src/ids.rs` and its `#[cfg(test)]` code. **DENY:** the lb refused 0x0006 by type (`E0277`) and by the scan; `::<Storage, …>` in the lb; an inferred, imported, glob-imported, renamed, `_`, generic or metavariable issuer or kind; a package with no row (console, object-io, the helper bin); G1-G8 shapes for the lb and for the console even with a kind in its row (inferred `TypedId::generate`, `TypedId::<_>`, a type parameter, a function value, `<CommitId>::generate`, `Self::generate` in an `impl … for` a registry type, a rename of `TypedId`, `r#generate`, metavariables, an unknown or retired name); the verifier's `CommitId as AdmissionId`; the kernel's public lb-kind draw, generic `TypedId::generate` outside `src/ids.rs` and generic-issuer wrapper. **The XO's two-sided tree test:** one `check()` run over lb, object-io, agent (with its helper bin), console and storage reports exactly four findings (lb `src/main.rs` `CommitId::generate`, lb `src/infer.rs` inferred `TypedId::generate`, object-io `tests/t.rs`, the helper), each naming its package and file. **MED-1 (two-sided):** one `check()` over nv-stx-agent files P1-P4 reports exactly nine findings, with the real tree's pasting macros (`EventClass::$v`, `Self::$var` in `impl $name`, `BufferClassTag::$tag`) and `assert!`/`matches!`/`vec!`/`json!`/`thread_local!` arguments in PRESERVE; rustc compiles all eleven probed shapes and `check-layers` refuses each. **#614's review (nv-stx7 MED-1, L1, L3; /check-security MED-1, LOW-1):** `ct_ws_65_generic_and_type_names_cannot_shadow_markers_or_kinds` refuses nv-stx7's probes as written (the agent's `draw<Agent, RequestKind>` and `gen_any<NodeKind>`, the kernel's `probe614_draw<Storage, K>`), each declaration form (fn, struct, enum, union, trait, type, GAT, `impl<…>`, const, a where-clause list, a pasted name), `type NodeKind = K;` with `TypedId::<T::NodeKind>`, free aliases and `ids::mint::<Agent, T::RequestKind>`, and passes `K: IssuedBy<Lb>`, `T`, lifetimes, `for<'a>`, SEAM-13's associated `type NodeId`, lb's test `type Storage` and the lb draw; `ct_ws_65_nested_macro_dollar_escape_is_refused` refuses the `outer!($)` probe twice, a lone `$` and `$$`, in a package and in the kernel, and passes metavariables, repetitions, `$crate` and nv-stx-metadata's `type Key = $key;`; `ct_ws_65_the_funnel_file_holds_only_mint` passes the committed `src/ids.rs` and refuses a second public function, a draw outside `mint` and a private `mint`; `ct_ws_65_every_target_root_is_scanned` refuses an `[[example]] path = "probe/t1.rs"` whose `mod helper;` draws `CommitId` and is silent without the target; `ct_ws_65_path_into_another_identity_is_read_as_the_includer` refuses the helper's `#[path]` into an agent file drawing `NodeId` and passes that file alone; `ct_ws_65_token_pasted_paths_cover_the_constructor_seals` also refuses #583's `BedCa` (0.49) and fails when a constructor-table row names a constructor or type the paste rule does not guard. rustc compiles all sixteen #614 probes in nv-stx-agent (the seven /check-your-work shapes, nv-stx7's five, two `$d` escapes, the probe example target, the helper `#[path]`): the pre-fix xtask refuses only the seven, the fixed one every probe (the kernel declaration for `probe614_draw`). **With X7 (lb 0x0004):** `the_lb_kernel_draws_a_scoped_capability_id_and_a_request_id` also draws two distinct non-zero `gn_` generations through `ids::mint::<Lb, InternalGenerationKind>` (PRESERVE), the `ids.rs` doctests compile the lb's draw and refuse the agent's and the kms's (`compile_fail`), and `each_issuer_set_is_exactly_its_seam_02_rows` and `ct_ws_65_kernel_kinds_rows_match_seam_02` hold 0x0004 in the lb set and row and out of the agent's and kms's. Falsification M19-M26 in the same manifest. The /check-security findings at a1089989 (each DENY and PRESERVE): `ct_ws_65_bracketed_generic_arguments_are_read` (MED-1a), `ct_ws_65_attributed_generic_parameters_are_read` (MED-1b), `ct_ws_65_parenthesized_impl_type_is_read` (LOW-1), `ct_ws_65_unreadable_alias_bindings_are_renames` (0.62, plan §8: nv-stx5's CHANGES REQUESTED on #644; unreadable rename bindings, macro bodies, call spellings, the dev-only name rule, non-ASCII names; DENY on the dev-only, kernel-only and issuer-marker scans, PRESERVE for owners, test code and local types), `ct_ws_65_owner_receiver_is_bare_or_rooted` (0.62, plan §8.8-§8.9: an owner's receiver passes only bare or root-anchored; DENY for `Self`, unrooted and generic-parameter paths, `$`-rooted look-alikes, and every token a macro can supply before the leftmost segment (a repetition operator, a group close, a metavariable) or a leading `::` with no segment; PRESERVE for the bare form, each root and the agent's `super::probe::…` spelling), `ct_ws_65_bracketed_impl_headers_and_aliases_are_read` (0.62: #614's /check-security MED-1 and MED-2, DENY 1-20 and PRESERVE P1-P8; DENY 20, from /check-security and /check-your-work on d355c151, is a raw `r#for` before a raw `r#where` path segment (`impl r#for::r#where for CommitId`, five spellings, and over `RequestContext`), read since the header has no `where` stop; DENY 19, from nv-stx7's review of 7fde162f, is an ambiguous impl header (a `for` word in a where-clause bound after `where ::path:`, over `CommitId` and over `RequestContext`); DENY 17, from /check-security on 4ccbe9a8, is an alias in an `impl Trait` return or argument position or in a const generic argument; DENY 18, from nv-stx7's review of 4ccbe9a8, is an identifier `where` (`r#where`, `äwhere`, `whereä`, `$where`) in an impl header and a non-ASCII implementing type; DENY 14 and 15, from /check-security on ac050f6f, are a qualified-path implementing type and a local alias of a qualified path inside an impl's method; DENY 16, from /check-security on e69e8766, is an alias of a qualified path in a function body or behind redundant parentheses, refused where it is defined; DENY 12, from /check-your-work on 0923192a, is a free alias of a pasted type with a nested `>` or a leading `where`, `type Q<T: Into<u8>> = $t<T>;`; DENY 13, from /check-security on 50c46ee5, is a qualified-path implementing type, `impl Tr for <super::CommitId as Id>::It`), `ct_ws_65_path_module_children_are_followed` (MED-2 x6p, depth 1 and 2, the `include!`d `mod d;`, a symlinked child), `ct_ws_65_inline_module_nesting_in_target_trees` (x7) and `ct_ws_65_dev_code_hides_no_include` (x5a/x5b); falsification M30-M38, and a rustc oracle (12 probes planted in nv-stx-agent compile; the fixed xtask refuses all 12, the a1089989 xtask 1). /check-your-work on #614: `ct_ws_65_mod_children_path_lookalikes_and_pasted_names` (a `mod b;` under a lint name holding `path` or a false `cfg_attr(…, path = …)` is read; a pasted `mod $n;` outside the walked directories is refused; a plain `#[path]` still reads only its target), two mutants killed, and a rustc oracle (all three forms compile the file) | M0 |
| CT-WS-68 | `check-seams` enforces INV-WS-63's consistent prefix (0.57; `tools/xtask/src/seams.rs`, `seam_stamp.rs`) | unit (static), plus `check-seams` on the real tree | **DENY:** a fragment with a bad file name, a version unequal to its file name's, two lines, an empty file, a slug with `_` or an upper-case letter, or an uncatalogued directory; a duplicate `(version, slug)`; a hand-edited, invented, reordered or duplicated block row; a missing or moved block marker; a Version row unequal to the highest version in the block; a `seam-derived.toml` entry of an unknown kind; a stamp edit no entry covers; a test or source literal pinning a seam's document version (outside the allow-listed SEAM-10 ABI sites, which the owner decouples). **PRESERVE:** a well-formed fragment; two fragments of one version with distinct slugs; a consistent tree (zero warnings); a pending fragment (a warning, exit 0); a test comparing with `SEAM_VERSION`. **Falsification:** each DENY case above is a mutant of a passing fixture | M0 |
| CT-WS-69 | `seam-stamp` (0.57; `tools/xtask/src/seam_stamp.rs`) | unit (static; `git` in a temporary repository) | Exits 0/1/2/3; idempotence (a second run writes nothing); `--seam`; `--patch` byte-identical over two runs, and `git apply -p1 --check` then `git apply` of it on a scratch copy leaves `--check` at exit 0 and no pending fragment (the round trip; falsification: default prefixes do not apply); derived-spec coverage (every line a stamp run changes on a fixture tree matches `seam-derived.toml` for its path); wire and format versions never derived (a corpus read from the tree; since 0.61 the `.nvx` expect files are checked at token level: exactly one hit per line, at the `seam_version` value found by `str::find`, the rest of the line in the corpus, every expect file counted); the fixture form (0.61, `ct_ws_69_nvx_fixture_form`): DENY a hand bump of `seam_version` as a derived edit and as drift, another version key, another directory and line 2; PRESERVE a new and a regenerated expect file at the stamped version; `derived_edits` DENY (a Version-row bump, a schema-header bump, a hand-edited block row) and PRESERVE (an errors-fragment body change with its regenerated hash line, a new schema file at the base version, a new owning crate); the pure-stamp CT-WS-16 exemption both ways, token level: only the captured version or hash values change, line for line; no line added, removed or extended (DENY: a derived line extended with code, a derived-shaped line inserted or deleted, trailing text after a schema header, a path missing from both trees; PRESERVE: a non-ASCII path read raw); `--check` labels a pending-only change `stamp` and real drift `drift` (both halves); `dist` and `package-core` refusing drift, `package-core` refusing pending fragments and `dist` only reporting them, both halves; the stamped-view check | M0 |
| CT-WS-70 | Same-seam changes merge in either order (0.57; INV-WS-47, INV-WS-63; `tools/xtask/src/seams.rs` `ct_ws_70_same_seam_fragments_merge_in_every_order`, beside CT-WS-41's harness) | unit (static; `git` in a temporary repository) | PRs A and B adding fragments of one version to one seam, plus C on another seam, merge with no conflict in all six orders, and `seam-stamp` then yields byte-identical trees. **Falsification:** the same change on A and B made the pre-0.57 way (each editing the Version row, appending a Changelog row and bumping the catalogue) conflicts in both orders | M0 |
| CT-WS-71 | The build train's drop rule (0.57; INV-WS-63; train half, lane nv-stx4; runs from when the drop rule is live) | integration (the train's pre-flight on a temporary repository) | The train calls only `cargo xtask seam-stamp --derived-edits <merge-base>` per member and decides the exemption from content alone (`seam_stamp::pure_stamp_change`, or the single named 0.57 migration PR; never a branch name or label). **DENY:** a seam PR that hand-edits one derived value (for example a `SEAM_VERSION` constant) is dropped. **PRESERVE:** a pure stamp PR and a fragment-only PR pass. **Falsification:** the DENY member with its derived edit reverted passes | M0 |
| CT-WS-66 | The buffer broker's sealed entry points (0.56; INV-WS-40; SEAM-09 INV-TR-45; `tools/xtask/src/layers.rs` `ct_ws_66_buffer_seals_reach_only_the_kernel_buffers_module`) | unit (static), plus `check-layers` on the real tree | **DENY:** in object-io, `nv_stx_transport::verify::seal_record` by path, by `use` then a bare name, and in `tests/`; in storage, `.set_written(..)`; in lb, `use nv_stx_transport::mint::mint`, a crate rename (`t::mint::mint::<R>`), `{mint as m}`, `mint::*`, `mint::{mint as g}` and a raw identifier `r#seal_record`; in the kernel outside `src/resources/buffers/` (`src/authority.rs`). **PRESERVE:** `nv-stx-transport` itself; the kernel's `src/resources/buffers/mod.rs` and `tests.rs`; comments and string literals naming all three; the kernel's `ids::mint::<K>` turbofish; object-io calling `HostLease::into_verified` through the kernel's re-exports; the real tree passes `check-layers`. **Falsification** on the real tree (scratch worktree): a `seal_record` call added to object-io fails `check-layers` | M0 |
| CT-WS-67 | `ci` step selection (0.54; §3.21; `tools/xtask/src/ci.rs` tests `ct_ws_67_*`) | unit (static), plus `cargo xtask ci --preflight` and `--only <step>` on the real tree | **PRESERVE:** `ci` with no selection runs every step in order: `STEPS` equals the 23 `== ci:` names, in order, of a real train run's recorded output (`tools/build-train/fixtures/train-speedup/ci-002842Z-steps.txt`, an oracle independent of the table), and every step is selected. **DENY:** `--preflight` runs exactly `PREFLIGHT_STEPS` and no compile step (the clippy, test, zero-provider, `plugins (build)` and `fuzz (build)` steps, named in the test independently of the table); an unknown `--only` name is refused with the valid names; `--only` with `--preflight` is refused; an unselected step's command never runs; an unregistered step name is an error. Both test steps carry `--no-fail-fast` (`ct_ws_67_both_test_steps_run_every_binary`; the lint steps never do). A source scan of `run` finds every step name it uses in `STEPS`, each exactly once. The train's parsers (`merge_queue.ci_failure`, `offcard_build.parse_ci_log`) give the same result with and without `ci-time:` lines. **Falsification:** `test` added to `PREFLIGHT_STEPS` fails the DENY test | M0 |

## 11 Related seams

| Seam | Relationship | Shared types and rules |
|---|---|---|
| SEAM-02 domain-model (DM) | Owns `nv-stx-types` (L0), `nv-stx-dcbor` (L1, §3.16b there; 0.17) and `nv-stx-mint-seal` (L0, §3.13 there; 0.46, confined to types and the kernel, CT-WS-62) | Portable codec rule, mint-sealed fencing tokens; `mint-context`/`mint-ids` per-feature allowlist (§3.5): SEAM-02 OD-DM-17, mint-feature part, is applied by §3.5/§3.9/INV-WS-40 as SEAM-02 records it (recommended default (c), the per-kind allowlist: `nv-stx-kernel` every kind; `nv-stx-verifier` 0x0019 and 0x00E0-0x00E7; `nv-stx-console` 0x0016, 0x0017, 0x001D, 0x00C0-0x00CF and 0x00E8; never `nv-stx-metadata`, CP-019 or a provider; in every option MD returns an unminted `VersionRecordView` that the kernel mints; matching INV-DM-32 and CT-DM-12); since 0.53 (with SEAM-02 0.29) the kernel-issuer rows `[mint.kernel-kinds]` follow the SEAM-02 §3.2 "Issued by" cells of the kernel-issued kinds (CT-WS-65), and the mint call-site scans resolve names through the SEAM-02 registry `id-kinds.v1.json`; the L0 edge direction part stays with SEAM-20 OD-ERR-01 and the SDK re-export part with OD-WS-06; homes `ResourceOwnerRef`/`ClockQualityObservation` under OD-WS-20 (b); homes `ArtifactDigest` (SEAM-19 semantics) in `nv-stx-types` (§3.4; SEAM-02 §3.7b) |
| SEAM-03 metadata-store (MD) | Owns `nv-stx-metadata`; CP-019 sole TiKV dependent | `tikv-client` pin and confinement; `nv-stx-metadata` and CP-019 enable no mint feature and store kernel-minted IDs (INV-MD-59, CT-MD-58) |
| SEAM-04 persistence-format (PF) | Owns `nv-stx-format` (L1, no I/O) and `nv-stx-encoded-store` | Golden fixtures, cross-arch parity |
| SEAM-05 object-io-protocol (IO) | Owns `nv-stx-object-io` (L4) | Kernel/object-io split (OD-WS-03), `HookDispatcher` |
| SEAM-06 locking-fencing (LK) | Owns `nv-stx-locks` | `SystemTime::now` disallowed outside trusted time; `mint` for fencing tokens; `nv-stx-locks` → `nv-stx-metadata` edge; `ClockQualityObservation` re-exported from `nv-stx-types` with no locks → platform edge (OD-WS-20); `TrustedTime`/`MonotonicClock` consumers reach them through the L2 edges s3 → locks and kms-client → locks; `nv-stx-lb` links `nv-stx-locks` for its trusted-time evaluator (OD-LK-08) |
| SEAM-07 s3-api (S3) | Owns `nv-stx-s3`; CP-021 parser | Kernel never depends on parsers; s3 → locks edge for `TrustedTime` in `ProtocolAdapter::verify` (§3.9 there; OD-S3-23) |
| SEAM-08 lb-storage-rpc (RPC) | Owns `nv-stx-rpc` | Separate lb/storage binaries share schemas; `nv-stx-rpc` carries only `nvrpc/1` (the verifier's `nvid/1` codec is in `nv-stx-identity`); `schemas/rpc/v1/` is the `nvrpc/1` area root, the one exception to §3.18 case (b) |
| SEAM-09 data-transport (TR) | Owns `nv-stx-transport` (restricted unsafe) | Buffer leases mint-sealed; no NVIDIA dependency in `nv-stx-transport` (CP-015 holds it) |
| SEAM-10 native-ffi (FFI) | Owns `native/nvidia-shim`, `nv-stx-nvidia-sys`, `nv-stx-nvidia` | Shim built by CMake and loaded at run time; `-sys` holds checked-in bindings, loader and layout probe (its `build.rs` compiles only the probe); panic policy at callbacks; device contexts owned by CP-015 (OD-FFI-01, OD-FFI-17, OD-FFI-18; OD-WS-18); CP-015 `native_mem` unsafe allowlist entry (single `unsafe impl RegistrableMemory`, SEAM-10 §3.1, §3.15); `[native-providers]` CP-010/011/012/015 → `nv-stx-nvidia` |
| SEAM-11 cluster-topology (TOP) | Owns `nv-stx-topology` | Agent links topology for inventory; same-layer edges topology → identity, topology → net, and extension-api → topology for the trait re-export (OD-TOP-05); per-role readiness types homed in L1 `nv-stx-config` so L2 topology can use them (OD-TOP-25 (a), §3.4) |
| SEAM-12 network-topology (NET) | Owns `nv-stx-net` | HAProxy is not built or linked; identity → net edge (`CertResolver`, `ListenerId`, SEAM-12 §3.19); no net → admission edge (OD-WS-19) |
| SEAM-13 service-identity (ID) | Owns `nv-stx-identity` | `rustls`/`aws-lc-rs` confinement; verifier dependency set (the `nvid/1` verifier RPC codec in `nv-stx-identity`, recommended module `verifier_rpc`, never `nv-stx-rpc`; journal consensus library shared with the KMS as separate stores, OD-ID-03); verifier `mint-ids` for `AdmissionId` (0x0019) and SEAM-13 kinds 0x00E0-0x00E7 (0x00E8 `EnrollmentGrantId` is minted by `nv-stx-console`); feature `verifier` never in the card build of `nv-stxctl`; kms-client → identity edge; the attestation providers `nv-stx-attest-tpm` and `nv-stx-attest-bf3` (L5, `[attestation-providers]`) implement SEAM-13's evidence formats 4 and 1 and `nv-stx-identity` keeps the format table, whose owner column and `TrustRoot::as_str` are the allowed literals `"nv-stx-attest-tpm"` and `"tpm-vendor"` (INV-WS-62, 0.51) |
| SEAM-14 authn-authz (AUZ) | Owns `nv-stx-auth` | Capability `mint` feature; `LocalAccountAuthenticator` linked into the agent; console links `nv-stx-auth` for its own broker; storage links CP-018 statically; auth must not depend on identity, net, transport or locks (§3.3) |
| SEAM-15 key-provider (KEY) | Owns `nv-stx-kms-client`, `nv-stx-kms-proto`; conditional `nv-stx-secret-mem` (OD-KEY-07 (b)) | lb/storage link only client and proto; kms-client stays `forbid` and its locked arena goes to `nv-stx-secret-mem` (shared with `nv-stx-kms-core`) if OD-KEY-07 (b) is confirmed; kms-client → identity and kms-client → locks (`MonotonicClock`, §3.11.1 there) edges |
| SEAM-16 plugin-extension (EXT) | Owns `nv-stx-extension`, `-extension-api`, `-provider-sdk`, `-plugin-sdk*`, the provisional `nv-stx-provider-abi` (since 0.47, OD-WS-04 open); in `nv-stx-package` the `extension` section of the manifest, the `PackageVerifier` trait and the extension-specific checks | Decides `link-mode` (OD-WS-04 via OD-EXT-03); `HookDispatcher`/`PublicationSink` placement (OD-EXT-01 (a)); `ProcessingAuthority` trait in `nv-stx-extension-api`, implemented by `nv-stx-extension` (OD-EXT-28 (a)); SDK semver; `-rt` and `-abi` boundaries; lb links `nv-stx-extension` feature `gate` (OD-EXT-04); agent links `nv-stx-extension-api::provider_channel` (`nvpv/1`, SEAM-16 §3.1); INV-WS-62 is the workspace enforcement of INV-EXT-82, and CT-WS-63 is CT-EXT-92's identifier half, the CT-WS number CT-EXT-92 leaves to this seam (0.51); `[attestation-providers]` and the linker `nv-stx-verifier` follow §3.19.6 |
| SEAM-17 management-api (MGT) | Owns `nv-stx-mgmt-api` | Generated client for `nv-stxctl`, `nv-stx-plugin`, `nv-stx-pdk-mcp`; build info exposure; `xtask coverage-check`; the agent drives provider processes over `nv-stx-extension-api::provider_channel` (SEAM-16 §3.1), not an `nv-stx-rpc` edge, so SEAM-17 OD-MGT-02 and its §3.2.1 dispatch framing align with SEAM-16; L1 edge mgmt-api → config for `NodeMode` in `DevelopmentModeView` (§3.18.3 there) and readiness projections |
| SEAM-18 telemetry-audit (TEL) | Owns `nv-stx-telemetry` | Libraries never install subscribers; owns metric counting rules used by WS benchmark evidence; L1 same-layer consumers mgmt-api, console-proto and billing (§3.3 there) |
| SEAM-19 deployment-runtime (DEP) | Owns `nv-stx-config`, `nv-stx-runtime`; in `nv-stx-package` the artifact container, manifest core, signature envelope, trust policy and verification steps (§3.14 there) | Consumes the build record; owns size budgets (§3.16 there: agent ≤ 36 MiB, `nv-stxctl` ≤ 14 MiB, helper ≤ 8 MiB, total ≤ 64 MiB, enforced by `xtask dist`, §8) and resource-fit budgets and packaging; `devmode::NodeMode` (SEAM-13 §3.3) and the per-role readiness types (SEAM-11 OD-TOP-25 (a)) homed in `nv-stx-config`; `nv-stx-helper` is a core-only artifact (§3.6, INV-WS-09); top-level `packaging/` confirmed (OD-DEP-19); `ArtifactDigest` is declared in `nv-stx-types` (SEAM-02 §3.7b) and re-exported by `nv-stx-package`, so L1 `nv-stx-config` and `nv-stx-console-proto` need no L2 edge (§3.4); since 0.48 the NVJ1 framing codec, recovery scan and the core updater's step-journal reader and writer (SEAM-19 §3.18.3, §3.20) live in `nv-stx-journal`, linked only by the agent and the helper (INV-WS-61); SEAM-19 §3.20's naming of the owning crate is SEAM-19's own change |
| SEAM-20 errors-retries (ERR) | Owns `nv-stx-errors` (L0, no internal deps) | Errors must carry the rejecting guard ID so negative tests can prove the intended guard fired |
| SEAM-21 admission-quotas (ADM) | Owns `nv-stx-admission` | Kernel `resources` module consumes it; admission → topology edge (OD-ADM-12 (a)); pre-auth budget types and the rejected net → admission edge (OD-WS-19) |
| SEAM-22 kms-service (KMS) | Owns `nv-stx-kms-core` (restricted unsafe), module `nv-stx-kms-proto::admin` | KMS state-store library confinement (shared with the verifier as separate stores and keys, SEAM-13 OD-ID-03); `rustcrypto-pqc` feature and `ml-kem`/`ml-dsa` confined to `nv-stx-cp-022-kms-adapters`, default off (MVP §20 L1477; OD-KMS-19 (b)); `nv-stx-agent` links `nv-stx-kms-proto` (`admin` types) for the SCC `KmsAdmin` relay (OD-KMS-01, closed); `secret_memory` moves to `nv-stx-secret-mem` if SEAM-15 OD-KEY-07 (b) is confirmed; `[kms-providers]`: CP-022 → `nv-stx-kms-core`, module `custody` only, to implement `CustodyProvider`/`ProviderOperation` (SEAM-22 §3.1, §3.17; CT-WS-37); INV-WS-62 bans TPM vocabulary in nv-stx-kms-core and nv-stx-kms-proto too, so the custody profile id `"kms-custody-tpm-bootstrap"` is an allowed literal of those two packages (0.51) |
| SEAM-23 console-distribution (CON) | Owns `nv-stx-console-proto`; `nv-stx-console` builds for x86_64 Linux `mgmt-host` in production (D29 (4)) and for workstations in the PDK | Console targets (OD-WS-09, closed 0.11); L1 edges console-proto → mgmt-api and console-proto → telemetry (OD-CON-20); `nv-stx-console` enables `mint-ids` only for the CON kinds 0x00C0-0x00CF and the kinds it issues outside that range: 0x0016 `RequestId`, 0x0017 `OperationId`, 0x001D `DevSessionId` and 0x00E8 `EnrollmentGrantId` (OD-CON-19; SEAM-02 OD-DM-17; §3.5) |
| SEAM-24 backup-recovery (BAK) | Owns `nv-stx-backup` (proposed here, OD-WS-08) | Portable backup manifest codec; backup → metadata, locks, extension-api edges (SEAM-24 §3.1) |
| SEAM-25 billing-metering (BIL) | Owns `nv-stx-billing` (proposed here, OD-WS-08) | CP-023 runs as a `process` provider; L1 edge billing → telemetry for the `ProducerId`/`ProducerKind` re-export (§3.2, §3.9 there); `nv-stx-lb` and `nv-stx-storage` link `nv-stx-billing` through kernel `resources`, CP-021 request classification and the `nv-stx-extension` broker counters (SEAM-16 §3.25) |
| SEAM-26 nvidia-platform (NVP) | Owns `nv-stx-platform` (proposed here, OD-WS-08) | NVI adapter providers may depend on `nv-stx-nvidia` once listed in `[native-providers]`; agent → platform; platform → auth; OD-NVP-19 (b) is the WS default (OD-WS-20), so no net/transport/locks → platform edge |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-WS-01 | Exact Rust toolchain pin (the architecture leaves precise Rust SDK/ABI and OS dependency versions to M0, MKT §17 L776; MVP §23 L1690) | (a) newest stable at freeze; (b) newest stable that is at least 6 weeks old; (c) an older release matching a dependency's MSRV | **Closed (1 November 2026, WP-M0-02): (b), Rust 1.98.1.** It is the newest stable released at least 6 weeks before the pin date (released 2026-09-03 per `static.rust-lang.org/dist/channel-rust-1.98.1.toml`; 1.99.0 of 2026-10-01 and 1.99.1 of 2026-10-15 were under 6 weeks old) and it passes the 14-day quarantine. It is pinned in `rust-toolchain.toml` and `plugins/rust-toolchain.toml` with `rust-version = "1.98"`, and recorded in every build record (`toolchain.rustc`). `cargo-fuzz` uses `nightly-2026-09-03` in `fuzz/rust-toolchain.toml`. Hand-off: WP-M0-05 copies the pin into the compatibility BOM | M0 freeze |
| OD-WS-02 | CPU feature baseline and glibc floor for BF3 and BF4 | (a) target defaults only; (b) add features common to both SKUs (for example LSE, CRC) after measurement | (a) until the BF4 SKU is selected and measured; keep GLIBC ≤ 2.35 unless the qualified BF4 OS forces a change. **BF3 half measured (WP-M0-05 task 1, `evidence/bom/bf3-b3220-fsp01-dev/`, 1 November 2026):** the development BF3 B3220 (16 × Cortex-A78AE, glibc 2.39) runs target-default (`cpu_baseline = "neon"`) binaries with GLIBC ≤ 2.34 built on the glibc 2.35 builders; its cores also expose `atomics` (LSE), `crc32`, `aes`/`pmull`, `sha2`, `asimddp`. **Proposed:** close the BF3 half with (a), recorded by WP-M0-02 (owner review); (b) waits for the same features measured on the selected BF4. **BF4 half open, `NOT_AVAILABLE` until a BF4 is selected** (operator decision, 31 October 2026 (D8)) | M0 (BF4 SKU selection) |
| OD-WS-03 | Kernel versus object engine split; should the kernel get its own seam | (a) as §3.5 (kernel = guards and authority, object-io = sequencing); (b) object engine inside the kernel; (c) a dedicated kernel seam | **Closed (1 November 2026, WP-M0-02): (a)**, no separate seam: `crates/nv-stx-kernel` (L3, `seams-owned = []`, features `object`, `keys`, `buffers`) and `crates/nv-stx-object-io` (L4, SEAM-05) are separate crates; each kernel module cites its owning seam | M0 |
| OD-WS-04 | Provider artifact form, given the requirement that unselected transform packages be "physically absent" (MVP §18 L1342). Tension: option (a) builds data-service variants per transform set, while MVP §23 L1748 says to "remove ... build variants" (in the context of plugin execution targets); whether L1748 forbids profile-specific service builds is ambiguous | (a) static link into profile-specific data-service releases; (b) `cdylib` modules behind the versioned C ABI (adds `nv-stx-provider-abi`); (c) separate provider processes with batched IPC | Mandatory DEV-0 slice (CP-013/014/015/018/019/021) static; optional CP-009..CP-012 as (b), as SEAM-16 OD-EXT-03 recommends, so one service build serves every profile; (a) only as SEAM-16's measured fallback and only after the L1748 reading is confirmed by the architecture owner; CP-023 `process` [ARCH] (CPD §1 L45); final choice belongs to SEAM-16 | M0 (SEAM-16 measurement) |
| OD-WS-05 | Where first-party plugins live | (a) nested workspace `plugins/` with its own lockfile; (b) root workspace members; (c) one standalone workspace per plugin | (a): same shape as an independent author's workspace, no feature unification with internal crates | DEV-2 |
| OD-WS-06 | May `nv-stx-plugin-sdk` depend on internal crates (`nv-stx-types`, `nv-stx-errors`) | (a) no, generated types only; (b) yes, publishing those crates as SDK surface | **Closed (1 November 2026, WP-M0-02): (a)**: SDK semver must not follow internal type churn; `nv-stx-plugin-sdk` depends only on `-rt` and `-macros` (`layers.toml` L5p same-layer list), and `check-layers` enforces it | M0 |
| OD-WS-07 | Panic strategy | (a) unwind + panic hook with fail-stop scopes and aborting workers (§3.12); (b) `panic = "abort"` everywhere | **Closed (1 November 2026, WP-M0-02): (a).** `panic = "unwind"` in every profile; `nv-stx-runtime::{install_panic_policy, fail_stop_scope, contain_request}` implemented, CT-WS-22 passing (`crates/nv-stx-runtime/tests/ct_ws_22_panic_policy.rs`: contained request panic → error, fail-stop and worker panics → SIGABRT, paired positives) | M0 |
| OD-WS-08 | Crate homes for SEAM-24/25/26 contracts | Names in §3.1 or names chosen by those seam documents | **Closed (1 November 2026, WP-M0-02): §3.1 names** `nv-stx-backup`, `nv-stx-billing`, `nv-stx-platform`, which the SEAM-24, SEAM-25 and SEAM-26 "Owning crates" rows already use; the crates exist in the workspace | M0 |
| OD-WS-09 | Production platform of `nv-stx-console` and `nv-stx-verifier` | (a) aarch64 Linux only; (b) aarch64 and x86_64 Linux | **Closed (1 November 2026, WP-M0-02 Gate A): the console by operator decision, the verifier at the default.** The production `nv-stx-console` targets x86_64 Linux on the off-card `mgmt-host` (operator decision, 1 November 2026 (D29 (4)), which differs from the default and is recorded by SEAM-19 OD-DEP-16 and SEAM-23 OD-CON-07); `nv-stx-verifier` stays aarch64 Linux on admitted BlueField cards (the default, with SEAM-19 OD-DEP-15); the PDK console backend keeps its workstation targets. The x86_64 console artifact is a SEAM-19 packaging item, not a change to the card target (INV-WS-01). The recorded default: (a) per "all server services on Arm" (MVP §22 L1592), with workstation targets for the PDK console backend | M0 (SEAM-19, SEAM-23) |
| OD-WS-10 | Evidence storage, given "keep raw benchmark inputs, software versions and results in the repository" (MVP §18 L1366) | (a) everything in plain git; (b) small files in git, large by SHA-256 in the PDK artifact store; (c) small files in git, files over 1 MiB in Git LFS of the same repository | **Closed in draft (1 November 2026, WP-M0-03, SEAM-01 0.7): (c).** `nv-stx-testkit::publish` writes every published file over 1 MiB (`LFS_THRESHOLD_BYTES`) under `evidence/runs/<run_id>/lfs/`, `.gitattributes` routes `evidence/**/lfs/**` to Git LFS, and `cargo xtask evidence validate` refuses a committed file over 1 MiB under `evidence/` outside an `lfs/` directory (INV-WS-39, CT-WS-45). Why (c): it keeps raw results in the repository as MVP §18 L1366 requires; (b) would keep results outside the repository and needs an architecture change first (the PDK keeps builds and diagnostic artifacts, PDE §4 L72, but is not named as the evidence store). XO: decided by standing order (LFS capture), operator notified 13:3x 1 Nov 2026 (recorded at SEAM-01 0.12) | DEV-0 |
| OD-WS-11 | Async runtime | (a) tokio everywhere; (b) runtime-agnostic contracts with tokio in services | **Closed (1 November 2026, WP-M0-02): (b)**: L0-L1 are runtime-agnostic, which `check-layers` enforces (`layers.toml` `[[forbidden]]` L0/L1 → `tokio`, `hyper`, `mio`, ...; CT-WS-24), and `tokio` is pinned for shipped artifacts when the first service adopts it | M0 |
| OD-WS-12 | Code generation mechanism | (a) committed output via `cargo xtask codegen`; (b) `build.rs` generation | **Closed (1 November 2026, WP-M0-02): (a).** `cargo xtask codegen [--check]` exists; each generated file starts with `// @generated by <generator> <version>; source: <path> sha256:<hex>; output sha256:<hex>`, and `--check` fails on a changed source or a hand edit (CT-WS-13). Generators register in `tools/xtask/src/codegen.rs`; none exists yet | M0 |
| OD-WS-13 | Release `overflow-checks`, frame pointers, `codegen-units = 1` | Keep or drop each after BF3 measurement | Keep all three unless the M0 measurement shows a cost the performance owners reject | M0 |
| OD-WS-14 | Keep `nv-stx-runtime` as a separate crate | (a) separate (SEAM-19); (b) fold into `nv-stx-config` | **Closed (1 November 2026, WP-M0-02): (a).** `crates/nv-stx-runtime` is L4, owned by SEAM-19, and is the only panic-hook installer; SEAM-19's own text already assumes it (§11 SEAM-01 row) | M0 (SEAM-19) |
| OD-WS-15 | Ban `ring` (and `openssl`) in release graphs | (a) ban with no exceptions; (b) ban with recorded exceptions where a required crate cannot use aws-lc-rs, for example if the pinned TiKV client or the QUIC stack brings its own TLS/crypto backend | **Closed: operator ruling, 1 November 2026** ("the ring library is not banned for this project, this is not a FIPS certified project", refined the same day to "only allow ring in third party packages, dont use it yourself"; relayed by the XO, to be recorded as D27 in OPERATOR-DECISIONS.md): `ring` is allowed **only as a transitive dependency of third-party crates**. No first-party manifest, feature or source names it (`cargo xtask check-deps`, `dependency-policy.toml` `[first-party] banned-direct`); `deny.toml` bans it with a `wrappers` list of the third-party parents (`rustls`, `rustls-webpki`, the direct parents in the CP-019 TiKV client stack, WP-M0-11 notes); `aws-lc-rs` stays the only crypto API first-party code uses (MVP §10 L720); `openssl` and `native-tls` stay banned. INV-WS-11 amended | M0 (with the MVP §6 L395 client pin) |
| OD-WS-16 | Release builder | (a) native aarch64 builder only; (b) native or x86 cross, both producing the same declared payload | **Closed (1 November 2026, WP-M0-02): (b)**, with native preferred for production releases. The two builders are `builder-jammy-aarch64` = `securedrop3-warm-build` (operator decision, 31 October 2026 (D12)) and `builder-jammy-x86_64-cross` = `nv-stx-x86-cross-build` (operator, 31 October 2026). Both are Ubuntu 22.04.5 with glibc 2.35, Rust 1.98.1, gcc 11.4, cmake 3.22 and clang 14. Each built `nv-stx-agent`, `nv-stx-helper`, `nv-stxctl` and `nv-stx-storage` for `aarch64-unknown-linux-gnu` with network isolation (`builder.network = offline`). `cargo xtask dist-compare` found the same declared payload (CT-WS-29). A repeat build on each builder gave the same binary digest (CT-WS-18). Records are in `evidence/builds/wp-m0-02/` | M0 |
| OD-WS-17 | Harness failure versus NO DATA. MVP §18 L1289 classes an unavailable test driver or missing fixture as NO DATA; PDE §6 L133 lists "harness/environment failure" and `NO DATA` as separate reported classes | (a) keep five classes; `HarnessFailure` (driver/fixture/environment broken) and `NoData` (health gate failed or intended guard not reached) are reported separately but carry identical evidence weight and publication rules; (b) merge `HarnessFailure` into `NoData` with a `cause` field; (c) treat `HarnessFailure` as a failure | **Closed in draft (1 November 2026, WP-M0-03, SEAM-01 0.12): (a).** It satisfies PDE §6 L133's separate reporting and MVP §18 L1289's NO DATA weight; (c) contradicts MVP §18 L1284/L1289. Already enforced: `nv-stx-testkit::evidence::Outcome` has the five classes and `is_no_data_weight()` is true for exactly `HarnessFailure` and `NoData`; the run-record schema's `outcome` enum lists the five; `evidence validate` permits only those two when a NoData reason exists, requires `harness_failure` for `HarnessFailure`, and never lets a failed assertion on a healthy run be relabelled `HarnessFailure`; `publish` and `publish_bundle` apply one set of rules to every outcome. Test `od_ws_17_harness_failure_is_reported_separately_with_no_data_weight`. The co-decider SEAM-17 (`D/runs`) is corrected in SEAM-17 0.5: §3.18.5 maps `HarnessFailure` to COV's NO DATA, never to *failed* | M0 (with SEAM-17 `D/runs`) |
| OD-WS-18 | Build model of `nv-stx-nvidia-sys` (raised by SEAM-10 OD-FFI-18) | (a) SEAM-10 model: CMake builds the shim separately; `-sys` holds checked-in bindings, a runtime loader and a layout probe; Rust builders need no vendor headers; (b) earlier WS model: `-sys` compiles the shim in `build.rs` behind a `native` feature with `links` and vendor headers on both Rust builders | (a), adopted in this revision: lb/storage start for raw storage with no NVIDIA library present (PDE §7 L151; MVP §3 L183), and the x86 cross builder needs no aarch64 vendor headers. Final ABI/loading policy is pinned at M0 (MVP §23 L1690) | M0 ABI freeze (with SEAM-10) |
| OD-WS-19 | Pre-authentication budget types and an `nv-stx-net` → `nv-stx-admission` edge. SEAM-21 §3.16 homes `PreAuthBudgets`/`SourceKey` in `nv-stx-admission`; SEAM-12 §3.19 gives `nv-stx-net` its own `preauth.rs` gate. With the listed edges admission → topology (SEAM-21 OD-ADM-12), topology → net and topology → identity (SEAM-11 OD-TOP-05) and identity → net (SEAM-12 §3.19), a net → admission edge closes two cycles | (a) no net → admission edge: `nv-stx-net` keeps gate-side plain limit types, the service binaries map SEAM-21's budget values into them at configuration time (the plain-input pattern SEAM-11 uses), and SEAM-12 and SEAM-21 share one `SourceKey` encoding (SEAM-21 OD-ADM-16) checked by a common golden fixture; (b) SEAM-21 OD-ADM-12 (b): move `CapacityVector`/`AdmittedDemand` into `nv-stx-types`, drop admission → topology, then list net → admission; (c) `nv-stx-net` defines the gate trait and `SourceKey`, and `nv-stx-admission` implements it through an `nv-stx-admission` → `nv-stx-net` edge (acyclic, the `CertResolver` pattern) | (a): it matches SEAM-11, SEAM-12 §3.19 and SEAM-21 OD-ADM-12 (a) as written and adds no edge; SEAM-21 keeps ownership of the budget model and values. (b) is the fallback if SEAM-12 must import SEAM-21's types directly | M0 with SEAM-11, SEAM-12, SEAM-21 |
| OD-WS-20 | Home of `ResourceOwnerRef` and `ClockQualityObservation` (SEAM-26 OD-NVP-19 and OD-NVP-14; SEAM-06 §3.15.4 sketches the observation inside `nv-stx-locks`) | (a) SEAM-26's sketch: types in `nv-stx-platform`, edges net/transport/locks → platform, `nv-stx-locks` re-exports the observation; (b) SEAM-26 OD-NVP-19 option (b): types in `nv-stx-types` (SEAM-02 encoding, SEAM-26 semantics), re-exported by `nv-stx-platform` and `nv-stx-locks`, no net/transport/locks → platform edge | (b), recorded as the WS default in §3.3: fewer same-layer edges and no path through `nv-stx-platform` → `nv-stx-auth` that a later auth edge could close into a cycle. (a) is acceptable only with the `nv-stx-auth` forbidden edges of §3.3 in force; the three edges are then added together | M0 with SEAM-02, SEAM-06, SEAM-14, SEAM-26 |
| OD-WS-21 | When must a `ct` run plan bind every artifact to a build record, and what records a third-party artifact (TiKV/PD, HAProxy, vendor binaries) that no `xtask dist` run produces? (SEAM-01 0.6; raised by nv-stx5's review of the WP-M0-11/12 plans, whose `pd-server`/`tikv-server` have no build record) | (a) a sibling upstream-artifact record (release, upstream URL, SHA-256, checksum or signature source, verifier), per SEAM-19 OD-DEP-30, required for `ct` plans once it exists; (b) keep the interim provenance block for third-party artifacts permanently | (a); until it exists, the interim block stays valid for both purposes (INV-WS-49). Co-owner SEAM-19 (OD-DEP-30); consumer SEAM-03 (TiKV/PD) | M0, before the first CT evidence counted for Gate B |

## 13 Change protocol

Load `.claude/skills/nv-stx-seam-workspace-crates/SKILL.md` (and the router skill `nv-stx-seams`) before
editing any file below. The seam document and the referenced code change in the same commit, with a
verification manifest (§3.20). Every rule in this section is [PROPOSED]; the verification manifest itself is
[ARCH] (MVP §18 L1270).

| Change | Files that must change together |
|---|---|
| Add, split or retire a crate | Root `Cargo.toml` members and `[workspace.dependencies]`; the crate's `[package.metadata.nv-stx]`; `schemas/workspace/layers.toml`; §3.1-§3.2 here; the owning seam document's "Owning crates" row; `SEAM_VERSION` constant |
| Add a dependency edge between first-party crates | The crate manifest; `layers.toml` if same-layer; §3.3 if a new allowed or forbidden edge |
| Add `unsafe` or FFI | `schemas/workspace/unsafe-allowlist.toml`; the crate's `unsafe-modules`; §3.10 here; the owning seam's review (SEAM-10 for FFI) and qualification evidence |
| Let a provider depend on `nv-stx-nvidia` | `layers.toml` `[native-providers]`; the §3.3 L5 row; §3.14 `nv-stx-nvidia` row; SEAM-10 (and SEAM-26 for an NVIDIA adapter provider) |
| Add an attestation provider, or change the attestation boundary's linker, scope, vocabulary or allowed literals (0.51) | `layers.toml` `[attestation-providers]` and `[attestation-boundary]`; for a new member also its §3.2 row and the linker's `[artifacts]` row; for a ceiling, linker or floor change also `tools/xtask/src/layers.rs` (`ALLOWED_LITERALS_CEILING`, `ATTESTATION_LINKER`, `BANNED_*_FLOOR`, `SCOPE_LAYERS_FLOOR`), and for a new profile's provider `dist::ATTESTATION_PROFILES`; the §3.3 attestation paragraph, INV-WS-62 and CT-WS-63 here; SEAM-16 §3.19.6 and SEAM-13's format table |
| Let a provider depend on `nv-stx-kms-core`, or widen its modules | `layers.toml` `[kms-providers]` (package and `modules`); the §3.3 L5 row and `providers/*` forbidden-edge row; §3.4 custody row; §3.14 `nv-stx-kms-core` row and `deny.toml` wrappers; CT-WS-37; SEAM-22 §3.1 and §3.17 |
| Change who may enable a `mint*` feature or mint an ID kind, or a `[mint.dev-only]` sealed test feature | `layers.toml` `[mint]`, `[mint.kinds]`, `[mint.kernel-kinds]` (0.53) and `[mint.dev-only]`; the issuer markers and `issued_by!` sets of `crates/nv-stx-kernel/src/ids.rs` (0.53); §3.5, §3.9, INV-WS-40, CT-WS-23 and CT-WS-65 here; SEAM-02 INV-DM-32 and its ID registry issuer column |
| Add or upgrade a third-party dependency | `[workspace.dependencies]`; `Cargo.lock`; `dependency-policy.toml` class (`[pure]`, `[service]`, `[tool]`, `[build-scripts]`, `[proc-macros]`); `deny.toml` if it brings a licence or confinement; native libraries it builds or loads in the unsafe/FFI inventory; exact pin in the adopting manifest; cargo-deny clean (no publication-age check since 0.4); SBOM diff |
| Select `cdylib` for providers (OD-WS-04) | Add `crates/nv-stx-provider-abi` to members, `layers.toml`, `unsafe-allowlist.toml` and §3.1-§3.2 here, together with SEAM-16 |
| Change the NVIDIA shim build or loading model | `crates/nv-stx-nvidia-sys`, §3.9, §3.14, §3.16 here and SEAM-10 together (OD-WS-18) |
| Change benchmark methodology or evidence bundle format | `schemas/evidence/*`, `tests/benchmarks/*`, §3.20 here; SEAM-18 if a counting rule changes |
| Change toolchain, edition or target settings | `rust-toolchain.toml`, `rust-version`, `plugins/rust-toolchain.toml`, `tools/nv-stx-plugin/templates/*/rust-toolchain.toml`, `.cargo/config.toml`, §3.15-§3.16 here; rebuild every artifact; PDK compatibility BOM |
| Change lints, profiles or features policy | Root `Cargo.toml`, `clippy.toml`, `rustfmt.toml`, §3.7-§3.12 here |
| Change evidence schemas or outcome rules | `schemas/evidence/*`, `nv-stx-testkit::evidence`, `xtask evidence validate`, §3.20 here, and every seam skill that quotes the outcome taxonomy |
| Change a seam's version | Since 0.57 (INV-WS-63): one new fragment `PLANS/architecture/seams/changelog/SEAM-NN/<version>-<slug>.md` holding the change's one Changelog row, and nothing else of the version: the Version row, the generated Changelog block, `SEAM_VERSION`, `seam-catalogue.toml`, the schema headers (`x-nv-stx-seam-version`, §3.18) and the codegen hash lines are derived regions that the build train's stamp PR writes with `cargo xtask seam-stamp`. Not the registry README or the open-decision schedule (INV-WS-47). Until the train's stamp step is enabled (§3.21 enablement gate), the stamp PR is opened by hand at the XO's call (`seam-stamp` on main, the same strict gate), and seam PRs stay fragment-only; pending fragments only warn, except in `package-core` |
| Close an open decision that code may be tagged with (§3.8) | The seam document's §12 row and a changelog fragment (0.57); run `cargo xtask check-seams --od-report` in the same change; change every listed site whose code embodies an option the decision did not select, and retag every listed site whose tag no longer fits (for example to the INV ID that now states the rule); the OD's own row in the registry README's section 9 list and in the open-decision schedule, and no count (INV-WS-47; `cargo xtask seam-status` generates them). This tracks the tagged working assumptions of operator decision, 31 October 2026 (D20) |
| Change the run purpose, the build-record binding or the run-plan format | `nv-stx-testkit::evidence` and `::runner`, `schemas/evidence/run-record.v1.schema.json`, the committed plans under `tests/benchmarks/**/runs/` (checked by `nv-stx-scenarios` `committed_qualification_plans_validate`), §3.20, INV-WS-48/49, CT-WS-42/43 here |
| Change the build-record format, `dist --example` or the benchmark definition | `nv-stx-build::record` (re-exported as `nv-stx-testkit::build_record`, 0.15) and `::pipeline`, `schemas/workspace/build-record.v1.schema.json`, `tools/xtask` `dist`, `dist-compare` and `evidence validate`; `tools/xtask` `benchmark`, `schemas/evidence/benchmark.v1.schema.json`, `tests/benchmarks/**/benchmark.toml`; §3.6, §3.16, §3.20, §3.21, INV-WS-50, CT-WS-44/45 here; SEAM-19 if packaging reads the field |
| Change the tag grammar or what `check-seams` or `check-schemas` checks | §3.8, §3.18, §3.21, INV-WS-20, INV-WS-30 and CT-WS-02, CT-WS-27, CT-WS-34, CT-WS-38 or CT-WS-39 here; `tools/xtask` and its fixtures; the router skill's tagging rule and grep commands |
| Change what `check-secrets` scans: a deny pattern, an identifier pattern, the grandfather rules, `identifier-exemptions.toml` or the baked lists, or how a tree is listed (git, the tracked-file manifest) | `nv-stx-testkit::secrets` (shared with `publish`), `tools/xtask` `secrets` and `identifiers`, §3.21, INV-WS-58 and CT-WS-57 here; for the listing also `nv_stx_build::pipeline` (`TRACKED_FILES_MANIFEST`, `tree_digest`), `offcard_build.py` `source_archive` with `test_offcard_build.py`, and `.gitignore`. A new identifier pattern grandfathers its existing matches in the same change, both in the toml and in the baked `INITIAL_IDENTIFIER_EXEMPTIONS`, under review, or scrubs them. Deleting an entry needs no xtask change |
| Guard the files above with the skill gate | Proposed entries for `.claude/hooks/skillgate-map.json` (`Cargo.toml`, `*/Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/*`, `deny.toml`, `clippy.toml`, `rustfmt.toml`, `schemas/workspace/*`, `schemas/evidence/*`, `tools/xtask/*`, `crates/nv-stx-testkit/*`, `tests/benchmarks/*`, `evidence/*`) are added by the skill-writing workflow, not by this document |

## 14 Source trace

| Requirement or statement | Citation |
|---|---|
| Three independently managed Rust components; small isolated C/C++ adapter for NVIDIA; KMS client library stays in other services | MVP §1 L10 |
| Services built around a small shared Rust kernel and versioned extension contracts; kernel responsibilities; product plugins | MVP §1 L12 |
| Workstations supply editing, off-card builds, PDK console/API/CLI/MCP | MVP §1 L22 |
| Extension host is shared code, not a fourth authority or a daemon per package | MVP §3 L177 |
| One signed ARM64 core-only package; no DOCA, TiKV, compiler, SDK in installation | MVP §3 L183 |
| Built-in TLS/local-auth/signature substrate always available | MVP §3 L187 |
| 64 MiB incremental installed core runtime target; symbols are separate downloads | MVP §3 L195 |
| lb and storage separate supervised services sharing libraries and schemas | MVP §3 L218 |
| Source compilation stays off card; every executable is native ARM64 Linux on the card | MVP §3 L230, L240 |
| Rust primary language; common libraries, independent entry points | MVP §4 L286-L288 |
| Shared Rust KMS client through versioned `KeyProvider`; LB/storage carry no root-provider credentials | MVP §4 L290 |
| Pinned vendor headers, no unwind across FFI, `// SAFETY:` comments, fail-stop | MVP §4 L292 |
| Fuzzing, sanitizers, concurrency testing | MVP §4 L294 |
| Extension subsystem contracts; single native ARM64 Linux Rust target; safe author crates forbid unsafe | MVP §4 L300 |
| Logical package versus process boundaries; no tenant native library in LB/storage/KMS | MVP §4 L302 |
| Matching-build linking; versioned C ABI for independently loaded modules; no trait objects across unmatched builds | MVP §4 L304 |
| SDK built against real implementations on a physical card; VM/hardware-free runs cannot qualify | MVP §4 L306 |
| Dependency/unsafe inventories retained | MVP §4 L314 |
| Shared domain logic separate from adapters; no per-byte virtual dispatch | MVP §4 L343 |
| Trusted context; reject unknown required profiles; versioned formats from the first object | MVP §4 L333, L339 |
| Pin CP-019 Rust client, TiKV, PD in M0 | MVP §6 L395 |
| `aws-lc-rs` default provider, `rustls` TLS, ML-KEM/ML-DSA qualification, zeroisation, SBOM, advisory checks | MVP §10 L720-L724 |
| Vendored third-party source pinned by immutable commit with SBOM and advisory checks (INV-WS-51) | MVP §10 L724; NVI §1 L13 |
| `cryptoki` ≥ 0.12.1 (RUSTSEC-2026-0286) | MVP §10 L734; CHECK L248 |
| Greenfield; versioned verification manifest; consumers re-run | MVP §18 L1270 |
| Hardened checks: consumers, harness health before and after, NO DATA, paired positives | MVP §18 L1272-L1291 |
| Review unsafe-block invariants of exercised adapters | MVP §18 L1333 |
| Unselected transform packages physically absent in the eight-profile matrix | MVP §18 L1342 |
| Rust package and console enrollment contract; provenance checks; C/C++ worker rejection | MVP §18 L1362 |
| Raw benchmark inputs, versions and results kept in the repository | MVP §18 L1366 |
| Plugin subsystem mandatory from M1; no duplicate kernel implementations | MVP §20 L1412 |
| Management host built in, separate from loadable native provider processes | MVP §20 L1416 |
| Linked TLS/crypto/schema libraries are built-in dependencies | MVP §20 L1418 |
| Five kernel functions | MVP §20 L1434-L1438 |
| Kernel consumes evaluator and metadata provider; no TiKV/ACE duplication | MVP §20 L1440 |
| No arbitrary tenant `dlopen`; signed compatibility manifest | MVP §20 L1448 |
| Extraction table (CP-021, CP-019, CP-014, CP-022 ...) | MVP §20 L1466-L1481 |
| KMS crypto/PQ protocol and external/hardware integration belong to CP-022 within the KMS boundary; the kernel keeps root custody policy and key-release authority | MVP §20 L1477 |
| Do not weaken TLS/evidence/signature validation; authenticated remote debug through the existing core channel | MVP §3 L206; DIST L5 |
| Contract families defined in M0 | MVP §20 L1487-L1501 |
| Native dependencies never permit a C/C++ plugin-owned worker | MVP §20 L1521 |
| No vector DB, inference engine, GPU scheduler as core dependency | MVP §20 L1546 |
| DEV-0..DEV-4 and M0-M3 definitions | MVP §21 L1560-L1573; PDE §7 L145-L149 |
| Formats, provider ABI, hook semantics, package-state schemas versioned; no temporary monolith | MVP §21 L1584 |
| All server services on Arm | MVP §22 L1592 |
| Pin Rust toolchain/SDK versions, native ABI/loading policy, signing roots | MVP §23 L1690 |
| First deliverable: M0 feasibility report, interface prototypes, hardware benchmark harness | MVP §23 L1692 |
| Compiled signed bundles from Cargo workspaces; one deployment target; no build variants | MVP §23 L1744-L1748 |
| Kernel identity binding, capability ceilings, generation checks, budgets, audit ordering | ADMIN §1 L17 |
| Cards need no Cargo, compilation, build scripts | ADMIN §1.3 L72 |
| Clients and CLI bindings generated from OpenAPI | ADMIN §3 L95 |
| Rust-only precompiled packages; `.crate` is source; C ABI binds vendor libraries only | ADMIN §5.2 L196 |
| One target, safe SDK, forbid unsafe, SDK shim boundary, declared FFI, no card toolchain | CPD L19-L21 |
| Native providers outside the host failure boundary; CP-023 typed dispatch across the process boundary | CPD §1 L45 |
| Host TLS/crypto/schema libraries are compiled dependencies | CPD §1 L35 |
| Parallel workstreams | CPD §5 L234 |
| Release gates inherit §18; native providers follow §4 unsafe rules | CPD §6 L242 |
| First-party package set uses the public SDK | MKT §1 L25 |
| Native ARM64 Linux Rust only; roles are authority boundaries | MKT §5 L169 |
| Rust exclusive; `#![forbid(unsafe_code)]`; generated shims in a separate SDK crate | MKT §5 L178 |
| Declared FFI only in qualified adapters; unsafe exceptions qualified; audit unsafe | MKT §5 L180 |
| Crate is build unit; pipeline binds provenance, digests, target/CPU, ABI | MKT §5 L182 |
| Versioned ABI for loaded providers; matching-build Rust crates link directly | MKT §5 L184 |
| Companion provider SDK with doubles | MKT §9 L418 |
| Native providers inherit §4 unsafe, FFI, panic and DMA rules | MKT §9 L432 |
| `cargo test` for host fixtures; PDK reports card evidence separately; doubles never satisfy integration | MKT §11 L533, L553 |
| SDK version policy, generated RPC/ABI bindings | MKT §11 L592 |
| SDK CI recipe: dependency policy, unsafe/FFI checks, SBOM, secret scanning; provenance needs builder evidence | MKT §13 L661 |
| Production rejects unsigned builds, undeclared unsafe/FFI, missing provenance | MKT §17 L741 |
| Off-card compilation on any workstation architecture; unit results separate | PDE §1 L13 |
| Compatibility BOM includes Rust toolchain and lockfile | PDE §2 L23 |
| Core-only artifact contents | PDE §2 L29 |
| Pinned toolchain, lockfile, CPU baseline; isolated build scripts without credentials | PDE §5 L105 |
| Debug and optimized builds reported separately; matched symbols | PDE §5 L111 |
| PASS / product failure / harness failure / unsupported / NO DATA | PDE §6 L133 |
| Same SDK for first-party teams | PDE §7 L153 |
| Dependency/build graph audit; crate lint does not cover transitive deps | DIST §1 L13 |
| Sole target; capability differences are qualification metadata | DIST §1 L17 |
| No `.rlib`/trait object runtime ABI; native failure outside the host | DIST §1 L23 |
| Builds pin toolchain, lockfile, features, CPU/OS; no credentials in builds | DIST §2 L27 |
| No card-side compilation fallback | DIST §2 L39 |
| Symbols matched to executable digest | DIST §2.1 L61 |
| JSON Schema 2020-12 dialect for configuration | PCFG §2 L21 |
| Scaffold, forbid unsafe, pinned toolchain and lockfile, no card build | PCFG §7 L193-L195 |
| Versioned persisted schemas and capability negotiation frozen at M0 | COV §2 L63 |
| Zero-plugin host requires no CP-018/019/021/022/023, TiKV, RDMA | COV §3 L77 |
| Formats identical across Arm64 and x86_64 | CONF §7 L316 |
| Native C/C++ behind reviewed Rust boundaries; adapters in Rust | NVI §3 L138 |
| Greenfield: no Rust source or Cargo manifest exists | CHECK L35 |
| BlueField must own or access the disks without a host storage service (fsp01 data disk does not) | MVP §1 L48 |
| Empty-core startup creates no DMA/RDMA/device state | MVP §3 L189 |
| Single-card testing proves only its local path; qualify SKU, CPU features and symbols | MVP §3 L254 |
| One S3/object engine; internal Rust/API boundaries, no extra daemons | MVP §4 L318 |
| Kernel retains exclusive namespace ownership, scoped allocation capabilities, generation checks, guards | MVP §5 L353 |
| No ML-KEM/ML-DSA PKA acceleration; qualify Rust PQC on Arm CPUs | MVP §10 L691 |
| `aws-lc-rs` calls native AWS-LC through FFI | MVP §10 L722 |
| No core registry client, source compiler or permanent deployment worker for console delivery | MVP §15 L1035 |
| Kernel keeps event/counter emission, audit admission/ordering, protected spool | MVP §16 L1085 |
| Hardened checks verbatim; pre/post health record contents; positive before fault; pairing rules | MVP §18 L1272-L1291 |
| Regression consumers CP-007/CP-008 and conformance suites | MVP §18 L1270 |
| Core-only footprint states compared | MVP §18 L1358 |
| Extend typed capability APIs rather than hardwire features into the kernel | MVP §20 L1503 |
| Contract families are logical contracts, not services | MVP §20 L1487 |
| M0 deliverables and exit evidence; M0 stop/go | MVP §21 L1566-L1570, L1582 |
| Speedup claims must include frontend, uplinks, skew, TLS and relay | MVP §23 L1684 |
| AWS Rust crypto releases and KMS consensus/state selected | MVP §23 L1682 |
| Optional runtimes, SDK/developer assets outside the empty core | MVP §23 L1736 |
| Kernel: durable admin transitions, budget reservations, audit/outbox ordering | ADMIN §1 L17 |
| CLI and generated-client coverage in acceptance; coverage manifest drift check | ADMIN §8 L245; ADMIN §10 L374 |
| Ordinary tenant plugins in confined workers; no provider code in the recovery host | CPD L31 |
| CP-005, CP-006, CP-009..CP-023 privileged providers | CPD §1 L53 |
| Reference AuthenticationProvider, no new CP identifier | CPD §2 L83, L91 |
| Mandatory audit creation, spool admission, security decisions kernel-controlled | CPD §3 L129 |
| Kernel lifetime ownership prevents reuse while DMA is live; TiKV client pinned and qualified | CPD §4 L155, L159 |
| CP owners maintain executable contract fixtures | CPD §5 L202 |
| Delivery DAG: host, kernel contracts, foundation, PDK, providers | CPD §5 L206-L231 |
| API completeness gate; generated consumers use the same interfaces | CPD §6 L244 |
| M0: zero-plugin host first, then frozen provider/SDK/hook contracts | CPD §6 L248 |
| Repeatable evidence export; single card does not prove failure domains | CPD §6 L267 |
| Eight transform combinations with unselected packages absent | CPD §6 L275 |
| Kernel is small; algorithms in providers | CPD §7 L296; MKT §1 L35; MKT §3 L129 |
| Generated management SDKs and CLI parity in M1 | MKT §9 L304 |
| Undocumented host functions cannot substitute the runtime API | MKT §9 L390 |
| Method allowlists per RPC profile | MKT §9 L412 |
| SDK generates release digests, defaults and evidence | MKT §9 L491 |
| `nv-stx-plugin test` reports unit and physical suites separately | MKT §11 L543 |
| Workstation host helpers are not a deployment platform | MKT §11 L551 |
| Benchmark profiles, scale, metrics, thresholds; no laptop line-rate claim | MKT §12 L624 |
| Core-only footprint measured on cards; host timing does not qualify | MKT §17 L771 |
| Precise Rust SDK/ABI and OS dependency versions chosen in P0/M0 | MKT §17 L776 |
| Empty host performs no vendor SDK initialization | NVI §3 L138 |
| Configuration never compiles or fetches a crate on a card | PCFG §1 L13; PCFG §7 L195 |
| SDK conformance names field, constraint and fix | PCFG §7 L201 |
| Core version/build exposed by node status and health APIs | COV §3 L85 |
| Confidential layer optional for baseline; no implicit M0-M3 TEE/GPU dependency | CONF §1 L15; CONF §1.1 L42 |
| Baseline adapters in process; no second S3 semantics or mandatory TEE runtime | CONF §1.3 L60, L74 |
| Shared object-engine code retained for the confidential layer | CONF §5.2 L187 |
| M3-to-C1 handoff of formats and fixtures | CONF §15.4 L641 |
| No whole NVIDIA stack in the core; release records use immutable commits | NVI §1 L9, L13 |
| No inference scheduler or CUDA runtime in the host | NVI §2 L107 |
| FP families add no mandatory kernel services; no AI dependency in the kernel | FPC L17, L82 |
| Extend a core contract only for a missing invariant | FUTURE-AI-DATA-CENTER-PLAN §3 L46 |
| Never interpret missing or unknown format metadata; formats carry versions from the first stored object (negative unknown-version fixtures, §3.18, §5, CT-WS-40) | MVP §4 L339 |
| The M0 exit may rely on the DEV-0 increment: the zero-plugin `nv-stx-agent` boot of the §9 M0 row is built in DEV-0 (WP-D0-12) and proven by WP-M0-20 task 1 | Operator decision, 31 October 2026 (D17); CPD §6 L248 |
| For every open decision due by M0, the recommended default is the working assumption, code embodying it is tagged with the OD ID, and the defaults are confirmed at the M0 freeze (§3.8 tag grammar, `check-seams --od-report`, §13) | Operator decision, 31 October 2026 (D20) |
| The DEV-0 S3 test driver is the AWS SDK for Rust with a per-process resolver for the development endpoint alias, so the target host's `/etc/hosts` stays untouched; test tier only (INV-WS-59, CT-WS-59, §3.14) | DEV-0 WP-D0-03 task 4 and OQ-D0-11 (`PLANS/implementation/DEV-0-REAL-FOUNDATION.md` L274, L1063); XO ruling, 3 November 2026 (option 1: the SDK as the independent oracle, test tier only, in a HELD SEAM-01 change) |
| `nv-stx-journal`, the one NVJ1 codec of the agent and the root core updater, linked only by `nv-stx-agent` and `nv-stx-helper` (§3.1, §3.2, §3.6, §3.14, INV-WS-61, CT-WS-61, 0.48) | nv-stx ruling, 3 November 2026 (option (B); `PLANS/implementation/notes/WP-D1-03-task3c-updater-journal-writer.md` §5), [PROPOSED], no OD |
| Header-only interface files at `native/include/*.h` and `schemas/ffi/*.h` (INV-WS-02, CT-WS-26, 0.40) | Owner ruling, lane nv-stx, 3 November 2026 (option (i), [PROPOSED], no OD), for WP-M0-15 F47 (`PLANS/implementation/notes/WP-M0-15-sdk-prototype-design.md` §5.6; SEAM-16 §3.19.4, SEAM-10 OD-FFI-11); SEAM-10's agreement for `native/include/` (lane nv-stx8, 3 November 2026) |
| `ci` step selection, `--only <step>` and `--preflight`, with `ci-select:` and `ci-time:` lines (§3.21, CT-WS-67, 0.54) | XO order of 4 November 2026 (the build train's static pre-flight; `PLANS/implementation/notes/OPS-train-speedup.md` §3-§4.2, version 0.54 and CT-WS-67 by XO ruling of the same day) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-01/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Verification pass (IDs unchanged, new IDs appended): corrected [ARCH] tags that overstated the architecture (workspace-wide `aws-lc-rs`, offline builds, one CPU baseline, mandatory plugin `forbid`, C/C++ location, crate chain names, `HookDispatcher`/`RequestContext` names); fixed citations (CPD §2 L83, COV §3 L85, CPD §4 L159, MKT §11 L555-L570); aligned `nv-stx-nvidia-sys` with SEAM-10 (OD-WS-18), added conditional `nv-stx-provider-abi` (SEAM-16 OD-EXT-03) and the agent's `nv-stx-rpc` edge (SEAM-17 OD-MGT-02); made verification manifests blocking from M0 (CT-WS-16); resolved the HarnessFailure/NO DATA wording (OD-WS-17) and the evidence-storage conflict with MVP §18 L1366 (OD-WS-10); allowed `libgcc_s` in the `NEEDED` allowlist; added kernel restatements, benchmark methodology, evidence pairing and fault prechecks; rewrote the stage table against MVP §21 / PDE §7 with fsp01 limits; added INV-WS-41..46, CT-WS-26..33, OD-WS-17..18 |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (IDs unchanged, new IDs appended): CP-015 `native_mem` unsafe allowlist entry and the `[native-providers]` L2n allowlist (CP-010/011/012/015; SEAM-10 §3.1, §3.15, OD-FFI-17); complete L1/L2 same-layer allowlist with a `layers.toml` sketch, `nv-stx-auth` forbidden edges, acyclicity check (CT-WS-35) and SEAM-26 OD-NVP-19 (b) as WS default (OD-WS-20); not listed: net/transport/locks → platform (OD-WS-20) and net → admission, which would close net → admission → topology → net (OD-WS-19); linkage plan: CP-018 static in storage, lb links `nv-stx-extension` (`gate`) and `extension-api`, agent links `metadata` client types, `platform` and `extension-api::provider_channel` instead of `nv-stx-rpc` (SEAM-16 §3.1), console links `auth`, verifier links `errors`, `rpc` and the journal consensus library (§3.14 shared with `nv-stx-kms-core` as separate stores, SEAM-13 OD-ID-03); new core-only artifact `nv-stx-helper` in INV-WS-09, CT-WS-07 and the 32 MiB ceiling; card `nv-stxctl` never enables `nv-stx-identity/verifier` (CT-WS-36); per-feature mint allowlist replacing kernel-only minting (INV-WS-40, CT-WS-23; resolves the mint part of SEAM-02 OD-DM-17); `check-seams` regex admits digit-bearing codes such as `S3` (CT-WS-34); `seams-owned` must be empty for services, providers, plugins, tools and the kernel; top-level `packaging/` (SEAM-19 OD-DEP-19); three-case `schemas/` naming rule (§3.18) |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `mint-ids` allowlist aligned with SEAM-02 OD-DM-17 (a) and INV-DM-32 (kernel; verifier 0x0019 and 0x00E0-0x00EF; console 0x00C0-0x00CF; never `nv-stx-metadata`) in `[mint]`/`[mint.kinds]`, §2, §3.5, §3.6, §3.9, §7, INV-WS-40, CT-WS-23 and §11; L1 edges billing → telemetry and mgmt-api → config, L2 edges s3 → locks and kms-client → locks; `ProcessingAuthority` trait and `PublicationSink` homed in `nv-stx-extension-api` (SEAM-16 OD-EXT-28 (a), OD-EXT-01 (a)); `rustcrypto-pqc` and `ml-kem`/`ml-dsa` moved to CP-022 (MVP §20 L1477; SEAM-22 OD-KMS-19 (b)); conditional `nv-stx-secret-mem` (SEAM-15 OD-KEY-07 (b)); linkage plan: agent links `kms-proto` (`admin`, OD-KMS-01), lb links `locks` and `billing`, storage links `billing`, console enables `mint-ids`, verifier drops `nv-stx-rpc` for the `nvid/1` codec in `nv-stx-identity`; `nv-stx-package` split SEAM-19 manifest core / SEAM-16 `extension` section; per-role readiness types and `NodeMode` homed in `nv-stx-config` (SEAM-11 OD-TOP-25 (a)); size budgets taken from SEAM-19 §3.16 (36/14/8 MiB) instead of the 32 MiB ceiling; `schemas/rpc/v1/` exception and accepted fixture placements (§3.18); INV-WS-16 and INV-WS-23 retagged mixed; console/verifier names marked as product-owner decision |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: (1) §3.3 edges deliberately not listed: no same-layer edge out of `nv-stx-metadata` (to s3, auth, locks or admission) and no auth → s3 edge for the CP-019 LB adapter, SEAM-03 §3.8 guard and `CredentialAuthority::derive` types, which travel as `nv-stx-types` types, plain values or record bytes (SEAM-03 §3.16, OD-MD-25); (2) Cross-seam adjudication (IDs unchanged, CT-WS-37 appended): named provider → L4 exception `layers.toml` `[kms-providers]` lets `nv-stx-cp-022-kms-adapters` depend on `nv-stx-kms-core`, module `custody` only, to implement SEAM-22's `CustodyProvider`/`ProviderOperation` (§2 trusted-providers row, §3.3 diagram, L5 row, `providers/*` forbidden-edge row and sketch, §3.4 principle and custody row, §3.14 row and `deny.toml` wrappers, §3.21, §11, §13; SEAM-22 §3.1, §3.17; SEAM-16 §3.19.2); (3) `ArtifactDigest` home: `nv-stx-types::artifact` (SEAM-02 §3.7b), re-exported by `nv-stx-package`; SEAM-19 semantics, SEAM-02 encoding; new §3.4 row, `PackageVerifier` row amended, §11 SEAM-02 and SEAM-19 rows updated; no new crate edge; (4) Cross-seam adjudication (no edge added, no ID renumbered): §3.4 records `EndpointRecord`, `project()` and SEAM-07's per-alias projection `EndpointAliasBinding` in `nv-stx-net::endpoint` (SEAM-12 §3.8.6; SEAM-07 §3.5); (5) §3.6 linkage: `nv-stx-lb` and `nv-stx-storage` link `nv-stx-mgmt-api` (SCC message types and the `nv-stx.mgmt-handler.v1` `dispatch` bodies) to answer SEAM-17 §3.2.1 `ProductDispatch` for the statically linked CP-021, and CP-018 and CP-019 (including SEAM-14 `internal.auz.evaluate`); (6) Cross-seam adjudication (IDs unchanged): `[mint.kinds]` follows the SEAM-02 issuer column (OD-DM-17 (c)). The console now has 0x0016, 0x0017, 0x001D, 0x00C0-0x00CF and 0x00E8; the verifier has 0x0019 and 0x00E0-0x00E7. Edits in §2, §3.3, §3.5, §3.6, §3.9, INV-WS-40, §7, CT-WS-23 (new positive and negative fixtures) and §11 |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2: (1) IDs unchanged: SEAM-02 OD-DM-17 is now cited at its recommended default (c), the per-kind allowlist, in §3.5, the §3.9 `mint*` row, the INV-WS-40 tag and the §11 SEAM-02 row. These were formerly cited as option (a), kernel-only minting, which would forbid the verifier and console grants this seam lists. `[mint]`, `[mint.kinds]`, INV-WS-40 and CT-WS-23 are unchanged; (2) Cross-seam adjudication (no edge added, no ID renumbered): the §3.8 `nv-stx-metadata` manifest sketch now lists `seams-consumed = ["SEAM-02", "SEAM-20"]`, as SEAM-03 §3.2 does. The CP-019 LB adapter carries SEAM-18 `ProducerKind` as a `u8` code (SEAM-03 §3.16), so `nv-stx-metadata` has no `nv-stx-telemetry` dependency |
| 0.1 | 31 October 2026 | Citation correction (no contract change): the INV-WS-16 and §13 citations of DIST line 5 no longer name §1, because that line is the document preamble and §1 starts at L7 |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; (1) §9 M0 row, fsp01 column: "zero-plugin `nv-stx-agent` boots" now reads "boots on the DEV-0 increment (WP-D0-12), proven by WP-M0-20 task 1" (operator decision, 31 October 2026 (D17)); (2) M0 §11 F73 applied (operator decision, 31 October 2026 (D20, D22)): §3.8 tag grammar `// SEAM-NN [INV-<CODE>-NN ][OD-<CODE>-NN]: text` with a new regex, OD IDs resolved against §12 rows (retired ones rejected), new `cargo xtask check-seams --od-report` listing every OD-tagged site with its OD's state (§3.21), new §13 row: a change that closes an OD runs the report and changes or retags every listed site; INV-WS-30 amended; CT-WS-38 added; (3) M0 §11 F74 applied (D22): `x-nv-stx-seam-version` defined as the seam document's current Version (§3.18, INV-WS-20), so a version bump rewrites every schema header of that seam and then runs `cargo xtask codegen` (§5 `SEAM_VERSION` row, §13 version row); `check-schemas` compares each header with `seam-catalogue.toml` and fails on a missing header-row schema path from the seam's 1.0 (a warning before it, because 0.x rows name files still to be created) (§3.21, CT-WS-39); every in-band-versioned format needs a §5 rule and a negative unknown-version golden fixture (§3.18), with SEAM-01's own build, run and verification-manifest records covered by a new §5 row and CT-WS-40; new §13 row for changes to the tag grammar or the `check-seams`/`check-schemas` rules; §14 rows for D17, D20 and MVP §4 L339; guarding skill updated to match. No OD of this seam closed or changed; no ID renumbered or removed; version stays 0.1 (pre-freeze draft) |
| 0.2 | 1 November 2026 | WP-M0-02 (workspace, toolchain pin, builders, xtask gates). The workspace exists: the root manifest, the nested `plugins/` and `fuzz/` roots, a skeleton of every §3.1 crate (the conditional `nv-stx-secret-mem` and `nv-stx-provider-abi` are not created), `schemas/workspace/*` (`seam-catalogue`, `layers`, `unsafe-allowlist`, `dependency-policy`, `crate-metadata.v1`, `build-record.v1`, `evidence-exemptions`), `schemas/evidence/verification-manifest.v1` with its CT-WS-40 fixtures, and every §3.21 `cargo xtask` command. Closed: OD-WS-01 (Rust 1.98.1), -03, -06, -07 (CT-WS-22 passing), -08, -11, -12, -14, -16 (both builders, CT-WS-29) and -15 (operator ruling, 1 November 2026). The ruling: `ring` is allowed only as a transitive dependency of third-party crates and is never named by first-party code; INV-WS-11 is amended accordingly; §3.14 has a new `ring` row and the `deny.toml` sketch now uses `wrappers`. Additions [PROPOSED]: the §3.6 lb, storage and kms rows list the `types` and `errors` edges the binaries use; §3.7 records the WP-M0-10 crypto pins and feature sets; §3.14 describes the `dependency-policy.toml` classes (`[library]`, `[native]` and `[first-party] banned-direct` are new); §3.16 adds the build-record fields `artifact_class` and `dependency_closure_sha256` and defines the builder-image identity and the network modes `offline`/`cargo-offline`; §3.21 adds `check-secrets`, `dist-compare`, the verification-manifest rule of `ci` and named `evidence validate` exemptions. The tagged working assumptions of operator decision, 31 October 2026 (D20) stay open for their co-owners: OD-WS-09 (WP-M0-08), OD-WS-13 (WP-M0-03 task 7), OD-WS-18 (WP-M0-09), OD-WS-19 (SEAM-11/12/21), OD-WS-20 (SEAM-02/06/14/26). OD-WS-02, OD-WS-10 and OD-WS-17 are recorded when WP-M0-05 and WP-M0-03 report. No ID renumbered or removed |
| 0.2 | 1 November 2026 | Review follow-ups on #26 (nv-stx6). No contract change, so the version stays 0.2. Editorial: the §3.8 `SEAM_VERSIONS` sketch shows SEAM-16 at 0.2. Implementation now matches the existing CT-WS-14 and §3.15/§3.14 text: `check-seams` compares the whole `[toolchain]` table (channel, profile, components, targets) of every stable `rust-toolchain.toml` with the root and reports unknown keys; `check-deps` rejects a `Cargo.lock` change without a manifest change of its workspace (so a lock-only `--precise` downgrade is pinned in a manifest); `dist` refuses a build whose `rustc -V` differs from the pin (gate `toolchain-pin`); `ci` runs `cargo deny` over `plugins/` (and `fuzz/` once it has a target) with the root `deny.toml` |
| 0.3 | 1 November 2026 | WP-M0-03 task 1 (evidence contract). §3.20 now defines the run record (`nv-stx.evidence.run.v1`, `schemas/evidence/run-record.v1.schema.json`), implemented by `nv-stx-testkit::evidence` and checked by `cargo xtask evidence validate`, which validates run records instead of rejecting them (§3.21 row). Additions: the helper types the sketch named without fields (`ArtifactRef`, `TargetProfile` with `page_size`, `NodeRef`, `FixtureRef`, `BlobRef`, `Timestamps`, `CardClock`); `ProbeRecord` (probe name with its result) in `health_pre`/`health_post`; `AssertionRecord.observed_guard`, so "rejection did not come from `expected_guard`" is checkable; an optional `labels` list with `throttled` (operator decision, 1 November 2026 (D25); M0 F90); the shared `dev_limitations` vocabulary of the M0 plan, registered with `doca-3.5.0098-dev-only` (D26) added and `doca-3.0.0058-dev-only` kept for older records. Five classification rows: an empty health list is `NoData`; a recorded outcome the rules do not permit is rejected; a healthy run with every guard reached and a failed assertion may only be `ProductFailure` (never relabelled `HarnessFailure`, `Unsupported` or `NoData`; SEAM-01 owner review of #47); `NoData` needs a NoData reason, `HarnessFailure` a reason or the new optional `harness_failure` cause, `Unsupported` no failed assertion; an unregistered string, `secrets_removed = false` or a malformed field is rejected. `throttled` is not a NoData reason: a throttled run keeps its functional outcome and is only excluded from statistics through `statistics_eligible` (M0 F90; SEAM-01 owner re-review of #47). No INV, CT or OD ID added, renumbered or retired; OD-WS-17 stays open, with its default (a) implemented |
| 0.3 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): fsp01 facts now the D26 pin (DOCA 3.5.0098, BSP 4.16.0, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39, 4 KiB pages) in the §2 vendor row, §3.15 glibc floor (the 2.35 floor is the builders' glibc, backward compatible with the card's 2.39), §3.16 shim headers, the build-record `native_sdk` example and §9; §3.19 run guards follow D25 (throttle-signal pull-back, `card-guard` heartbeat, temperature recorded, non-thermal aborts give `NoData`); builder facts unchanged; version unchanged (editorial, no contract change) |
| 0.3 | 1 November 2026 | WP-M0-05 task 1 (lane nv-stx2): §12 OD-WS-02 records the measured BF3 half from the development BOM (`evidence/bom/bf3-b3220-fsp01-dev/`) and proposes closing the BF3 half with (a), to be recorded by WP-M0-02 after owner review; the recommended default and the OD's open state are unchanged (BF4 half `NOT_AVAILABLE`, D8), so the registry counts do not move; version unchanged (OD evidence and proposal, no contract change) |
| 0.4 | 1 November 2026 | 14-day quarantine removed (operator decision, 1 November 2026 (D30), /blockers 09:30: "Remove from product gate (Recommended)"; recorded in `PLANS/implementation/OPERATOR-DECISIONS.md` 1.2 in this change; it unblocks the rustls-webpki 0.103.16 fix for RUSTSEC-2026-0382 and ends the quarantine downgrades). INV-WS-38 rewritten (not retired, because the class findings cite it): every third-party version is from crates.io and classified, with no minimum publication age. CT-WS-28 rewritten (a classified release published the day before passes; an unclassified one fails). Kept unchanged: cargo-deny advisories, bans, licences and sources, the exact pin in the adopting manifest, `--locked` and CT-WS-14. CT-WS-05 gains the advisory canary (`xtask ci` "cargo deny (advisory canary)": the root `deny.toml` refuses smallvec 1.6.0, RUSTSEC-2021-0003, and accepts 1.6.1; a failing 1.6.1 run is a harness failure), so the advisory gate is proven on every run now that no age rule backs it up. `cargo xtask check-deps` no longer reads crates.io publish dates (`--today`/`--dates` are refused); its base-ref finding is tagged INV-WS-12. Edited: §2 third-party row, §3.14 supply-chain rules, §3.21 `check-deps` row, §4 INV-WS-38, §6 advisory row, §10 CT-WS-05 and CT-WS-28, §13 dependency row. No OD change |
| 0.5 | 1 November 2026 | Merge-safe registry (super-tick order of 1 November 2026; adversary panel wf_c02e741a-da5: build trains 1 and 2 dropped 8 of 9 contract PRs on `PLANS/architecture/seams/README.md`, because every seam change edited its version header, section 3 cells, section 9 counts and changelog end). New INV-WS-47: the registry README and the open-decision schedule carry no per-seam version or open-decision count, and a seam change records itself only in its own document's Changelog. New CT-WS-41: the `check-seams` guard (deny/preserve) and a merge-order test (two seam changes on SEAM-01/SEAM-02 and on SEAM-07/SEAM-08 merge cleanly in both orders; the old shared edits conflict). New `cargo xtask seam-status` generates the versions and counts (its totals equal the removed README table and the router skill's Python recount: 622, 550 open, 71 closed in draft, 1 retired, 432 open by M0, 118 later, after nv-stx6's stack closed OD-EXT-08 in draft). `seam-catalogue.toml` needs no change: each seam's version line sits in its own block and two seams' edits are never adjacent (measured by CT-WS-41). Edited: §3.21 `check-seams` and `seam-status` rows, §4 INV-WS-47, §10 CT-WS-41, §13 version and OD rows. No OD change |
| 0.6 | 1 November 2026 | WP-M0-03 follow-up (lane nv-stx2; after 0.5, #115, which took INV-WS-47 and CT-WS-41). (1) Run purpose: the run record and run plan gain `purpose` (`ct` default, `qualification`) and `qualifies`; a qualification run names no CT and never satisfies one or enters a statistic (INV-WS-48, CT-WS-42); this retires the placeholder use of `CT-WS-15` (a live CT) in the first card windows' plans. (2) Build-record binding: a run-plan artifact may name its `xtask dist` build record, which the runner checks before any card command; a plan without build records keeps the interim provenance block (status `interim-pre-0.5`) for either purpose, and OD-WS-21 (opened) decides when `ct` plans must bind every artifact and what records third-party artifacts (INV-WS-49, CT-WS-43). (3) `xtask dist --example` builds test tooling through the artifact pipeline, recorded with the new build-record field `artifact_kind = "example"`; §3.6 states that test tooling is not an artifact (INV-WS-50, CT-WS-44). (4) `benchmark.v1`: `tests/benchmarks/<profile>/benchmark.toml`, `schemas/evidence/benchmark.v1.schema.json`, validated by `evidence validate` (CT-WS-45). §3.6, §3.16, §3.20, §3.21, §4, §5, §10, §12 and §13 updated; all additions are optional fields with pre-0.6 defaults (§5). §12 opens OD-WS-21. No [ARCH] statement changed |
| 0.7 | 1 November 2026 | WP-M0-03 task 4 (lane nv-stx2; owner input from nv-stx). (1) `benchmark.v1` methodology fields, additive: `seed`, `warmup_runs`, `repetitions`, `max_duration_s` (the cap over every run's `guard.max_duration_s`), `required_dev_limitations` (every run carries them) and `bom = { path, sha256 }` bound to the SHA-256 of a committed `evidence/bom/**/bom.json.raw` computed from the file; a `ct` benchmark must name `seed`, `repetitions`, `max_duration_s` and `bom` (a tightening for `ct` benchmarks; none was committed, and qualification definitions such as `cg-qual` stay valid). (2) Doc correction of 0.6: the §3.20 `thresholds` row now states the shipped form `{ metric, bound, state, record }` (0.6 said `{ metric, value, unit, state }`) plus an optional `unit`, and the stated `id` charset is enforced. (3) OD-WS-10 closed in draft as (c), with the evidence in its §12 row; `evidence validate` refuses a committed file over 1 MiB under `evidence/` outside `lfs/` (INV-WS-39); the `publish.rs` sites are retagged to INV-WS-39. CT-WS-45 extended; §3.20 and §12 edited. No ID added, no [ARCH] statement changed |
| 0.8 | 1 November 2026 | Vendored third-party Rust source (lane nv-stx; requested by the XO for SEAM-03 OD-MD-02 (a), the pinned `tikv/client-rust`; rebased onto 0.7, #133). §3.1 adds `vendor/rust/<upstream>-<short-rev>/`, never a workspace member (root `exclude` gains `vendor`); §3.7 allows a path dependency into `vendor/rust/` only for a crate registered in the new `schemas/workspace/vendored.toml`; §3.14 "Vendored third-party source" defines the registry (upstream URL, full commit SHA, commit date as provenance, licence, tree digest, crates, consumers, `native`, reason, advisory dispositions) and what `check-deps` checks instead of the first-party layer, metadata, `forbid(unsafe_code)` and lint checks: the digest, registered crates, registered consumers only, declared native code, and RustSec advisories against the advisory database cargo-deny fetched, because cargo-deny does not check advisories of path packages (qualified 1 November 2026, cargo-deny 0.20.2). New INV-WS-51 and CT-WS-46 (first drafted as INV-WS-47 and CT-WS-41, renumbered because 0.5 and 0.6 took those IDs). The draft's 14-day minimum age for the upstream commit is dropped under operator decision, 1 November 2026 (D30): `commit-date` is provenance only. `dist` labels vendored crates in the closure and the SBOM. The registry is empty: no tree is vendored yet. No [ARCH] statement changed |
| 0.9 | 1 November 2026 | Feature-gated graphs are checked (lane nv-stx; the SEAM-01 queue item the XO approved after the #85 review). Measured on main 096b447: default-feature `cargo metadata` held 227 third-party packages and the all-features graph 298, so 71 packages reachable only through features (CP-020 `quic`'s QUIC/WebTransport stack, `rustls-platform-verifier`, `openssl-probe`, the `jni` family, ICU data) escaped `check-deps`' build-script, proc-macro, native and vendored checks and cargo-deny's advisories, bans, licences and sources, and feature-gated code was never linted in ci. Now: `check-deps` reads `--all-features` metadata; `deny.toml` and `fuzz/deny.toml` set `all-features = true` (cargo-deny passes on the real tree); `xtask ci` gains "clippy (feature packages, all features)". `rustls-platform-verifier` joins `[first-party] banned-direct` (OS trust store; nv-stx trusts private CAs only); `check_banned_direct` now matches a hyphenated crate's underscored source spelling, which the pattern had missed. All twelve feature-only crates with a build script or proc macro were already listed, so nothing fails today. The first all-features clippy run showed that `clippy.toml`'s `rand::thread_rng` ban did not resolve in rand 0.10 (reached through quinn): `clippy.toml` now also bans `rand::rng`, the rand 0.9+ name, and both entries carry `allow-invalid = true` (a scratch crate on rand 0.10 calling `rand::rng()` passed clippy under main's `clippy.toml` and fails under this one). §3.9 row, §3.11 `clippy.toml` row, §3.14 `rustls-platform-verifier` row, §3.21 `check-deps` and `ci` rows, new CT-WS-47. No [ARCH] statement changed |
| 0.10 | 1 November 2026 | rustls provider discipline (lane nv-stx; owed from the SEAM-01 review of #142, nv-stx5's vendored TiKV client). Measured on main e35bf9b: nv-stx-storage's resolved rustls has features `aws_lc_rs` and `ring` (tonic 0.12.3 hard-codes `tokio-rustls/ring`; `cargo tree -p nv-stx-storage -e features -i rustls`), so rustls's six process-default entry points panic in it until a default is installed (CP-019's `crypto_provider_missing` test), and nothing required storage to install one; first-party code already used only `builder_with_provider`, but nothing stopped the next crate. New INV-WS-52 and CT-WS-48: `clippy.toml` bans the six entry points (CP-019's two hazard tests allow them for one statement each); `xtask dist`'s release feature audit fails an artifact whose rustls has `ring` unless the built target's own sources call an aws-lc-rs installer, which proves presence, not ordering. The obligation is unconditional (at startup, even for a binary that builds no TLS client today): CP-019's `tikv-pd-fit` example, a TiKV/PD supervisor with plain-HTTP health probes that the window-4 builder script builds with `dist --example`, links the same rustls graph, so its main now calls `install_crypto_provider()` first. Consequence: `xtask dist -p nv-stx-storage` fails until its main calls `install_crypto_provider()` (WP-M0-11 task 3, nv-stx5). §3.11 `clippy.toml` row, §3.14 `rustls` row, §3.21 `dist` row, INV-WS-52, CT-WS-48. No [ARCH] statement changed |
| 0.11 | 1 November 2026 | No OS trust store and no disabled verification (lane nv-stx, WP-M0-02; the #143 retro-gate finding, security MED and LOW, XO audit wf_3d547d43-17b). 0.9 banned `rustls-platform-verifier` by name, but the pinned web-transport-quinn 0.13.2 and quinn 0.11.12 reach the OS store, or switch verification off, without naming it: `ClientBuilder::with_system_roots` (`rustls_native_certs::load_native_certs`), `impl Default for Client` (which calls it), `ClientBuilder::dangerous().with_no_certificate_verification()` (found in this pass), and quinn's `ClientConfig::with_platform_verifier`/`try_with_platform_verifier`; and `check-deps` missed a first-party `quinn` `platform-verifier` feature. New INV-WS-53 and CT-WS-49 [PROPOSED]: five `clippy.toml` bans (measured on a scratch crate: five findings, none for `with_server_certificate_hashes`, none with the 0.10 file); `rustls-native-certs` banned-direct; `[first-party] banned-features` (quinn and quinn-proto `platform-verifier`); `[first-party] banned-calls` for `Client::default()`, because clippy cannot name a trait-impl method (measured: "does not refer to a reachable function"). No first-party caller exists, and CP-020 is clippy-clean with and without its features. Also OD-WS-09 closed: the production console on x86_64 Linux `mgmt-host` by operator decision, 1 November 2026 (D29 (4)), against the default; the verifier at the default (aarch64 on admitted BlueField); §3.15 platform row, §11 SEAM-23 row. §3.11 `clippy.toml` row, §3.14 `rustls-platform-verifier` row and new `rustls-native-certs` row, §3.21 `check-deps` row. No [ARCH] statement changed; MVP §22 L1592 ("all server services on Arm") is the architecture text D29 (4) overrides for the console, and editing it is the operator's call |
| 0.12 | 1 November 2026 | WP-M0-03 Gate A inputs (lane nv-stx2; nv-stx owner review). **OD-WS-17 closed in draft at (a)**: five classes, `HarnessFailure` and `NoData` reported separately with the same NO DATA weight and publication rules; the code already enforced (a) (the `Outcome` enum and `is_no_data_weight()`, the run-record schema, `evidence validate`, `publish`), and a test now pins it (`od_ws_17_harness_failure_is_reported_separately_with_no_data_weight`, falsified by dropping `HarnessFailure` from the weight). The co-decider SEAM-17 is corrected in the same change (SEAM-17 0.5, §3.18.5 counted `HarnessFailure` as COV *failed*, OD-WS-17's rejected option (c)). **OD-WS-10** (closed in draft at 0.7) records the XO's standing-order note. No ID added; no [ARCH] statement changed |
| 0.13 | 1 November 2026 | `nv-stx-plugin` may link `nv-stx-errors` (lane nv-stx4, WP-D1-06 task 8; XO ruling (a); owner review lane nv-stx; follows 0.11 #224 and 0.12 #236). The §3.6 linkage row of the workstation PDK tools gives `nv-stx-plugin` the `errors` edge, as `nv-stxctl` already has, so its non-run commands exit through `nv_stx_errors::map::cli::exit_code` (SEAM-20 §3.26) and a self-verify refusal takes its DEP code's registered kind from the SEAM-20 registry rather than a hand-picked exit. `schemas/workspace/layers.toml` `[artifacts]` follows. `nv-stx-pdk-mcp` is unchanged; no INV, CT or OD changed; no [ARCH] statement changed |
| 0.14 | 2 November 2026 | D35 contract PR (a) (lane nv-stx; operator directive D35, XO decisions D35.1, D35.3, D35.4, D35.5; D35.2 pending). **Why:** a second deployment profile, `generic-host` (MVP §24 L1766-L1781, SEAM-19 §3.28), makes x86_64 a server product target and needs its own evidence class. **New §3.22:** `card` means a node in either profile; server targets per profile; no NVIDIA code in generic artifacts; the D35 item 2 build rules (named `generic` feature set, per-profile dist graph audit both ways, class/profile/triple/feature agreement, x86_64 build-id/RELRO/glibc/toolchain/builder/SBOM, sandbox CTs on both kernels, `deployment_profile` written for generic builds only, failing closed at packaging until both step-4 verifiers accept it); the evidence rules, **implemented here**: run-record `level` `generic-host`/`multi-host`, `target.host_class`/`instance_type`/`virtualization`/`write_cache`, four limitations, the `evidence validate` rules and `satisfies()` keeping the classes apart (R-A), and the build record's optional `deployment_profile` with its (profile, triple) rule. Markers on §3.2, §3.15, §3.16 `artifact_class`, the §3.20 qualification `level` row and INV-WS-32. **Added:** INV-WS-54, INV-WS-55, CT-WS-50, CT-WS-51, CT-WS-52. **Code and schemas:** `nv-stx-testkit` `evidence.rs` and `build_record.rs`, `run-record.v1` and `build-record.v1` (additive, v1), and the `xtask dist` record literal (writes no profile). No existing record changes meaning, and no BlueField rule is relaxed. The D35 item 2 build rules are not implemented yet |
| 0.15 | 2 November 2026 | One build pipeline (lane nv-stx4, WP-D1-06 task 4 slice 2a; SEAM-01 owner ruling of 2 November 2026 on Q2: "pack builds through one library extracted from `xtask dist`; no second build path"; HELD for the XO's GO, stacked on #272). **Why:** `xtask` is never shipped and `nv-stx-testkit` is dev-dependency only (§3.2, §3.3), so the shipped `nv-stx-plugin` could link neither the dist logic nor the build-record types. **Changes:** new L8 library `tools/nv-stx-build` (owns SEAM-01; metadata `layer = "tool"`, `role = "library"`); `nv-stx-testkit::build_record` moves to `nv-stx-build::record`, re-exported unchanged; the policy-free half of `xtask dist` moves to `nv-stx-build::pipeline` behind a `Gates` trait (§3.16); new edges: L8 same-layer `nv-stx-plugin` → `nv-stx-build`, and the T row "`xtask` depends only on `nv-stx-testkit` and `nv-stx-build`" (§3.3, `layers.toml`, `check-layers`); new INV-WS-56 and CT-WS-53; new §3.4 home row; the record's `checks` must name exactly the caller's declared gates; a golden record round-trips through the producer type and `nv-stx-package`'s independent mirror; §3.22 records that x86_64 artifacts are native builds only (the aarch64 builder lacks an x86_64 C compiler for `aws-lc-sys`, measured 1 November 2026). **Behaviour:** `xtask dist` is unchanged, and the oracle is a byte comparison of a real artifact before and after the move; the record format, its schema ID and every record rule are unchanged |
| 0.16 | 2 November 2026 | D35 item 4 scaffolding (lane nv-stx8; held for review; follows 0.15 #286, renumbered from 0.15 because #286 landed first). The non-NVIDIA RDMA plugin's native boundary (SEAM-10 0.5 §3.24): INV-WS-02's [PROPOSED] clause admits `native/fabric-shim` beside `native/nvidia-shim`, reaching Rust only through `nv-stx-fabric-sys` (the [ARCH] Rust-only rule for plugin and provider code is unchanged). §3.1 layout, §3.2 catalogue rows (`nv-stx-fabric-sys`, `nv-stx-fabric`, `nv-stx-fabric-transport`, the last with no CP number), §3.3 L2n pair, the `[fabric-providers]` table and the kernel and core-only forbidden edges, the §3.6 nv-stx-lb and nv-stx-storage linkage rows (`nv-stx-fabric-transport` under the off-by-default feature `provider-fabric`), §3.10 allowlist rows, §3.14 confinement rows, the §3.21 `check-layers` row, the D35 artifact table's fabric row. CT-WS-54 added. `check-layers` also refuses an `[artifacts]` package whose `default` or `generic` feature closure enables `nv-stx-fabric-transport`, or that depends on it unconditionally (nv-stx review R1). `layers.toml`, `unsafe-allowlist.toml` and `check-layers` changed with it. No ID is renumbered or retired |
| 0.17 | 2 November 2026 | Deterministic CBOR adoption (lane nv-stx7, WP-M0-17 follow-up; XO order of 2 November 2026), with SEAM-02 0.13 §3.16b (renumbered from 0.16 after #297 landed first; CT-WS-54 is #297's), under nv-stx's review of #80 (option A, R1-R7). **Crate:** new L1 library `crates/nv-stx-dcbor` (owns SEAM-02 §3.16b; `forbid(unsafe_code)`, portable, no first-party dependency) in §3.1, §3.2, §3.3 (no same-layer edge; consumers add theirs when they adopt), §3.4, §3.7, `layers.toml` and the root `members`; `ciborium-io` and `ciborium-ll` join the root `[workspace.dependencies]` at `=0.2.2` beside the existing `ciborium`/`coset` pins (their policy classes were already recorded). **R3 enforcement:** new `[first-party] confined` table in `dependency-policy.toml` and `check_confined` in `check-deps` (INV-WS-57, CT-WS-55): a confined crate is named only by its listed packages, and the root manifest may pin it. R3 asked for `banned-direct`; that list refuses every first-party manifest, the root pin and the owning crate included, so it cannot say "only this crate", and `confined` gives R3's effect with check-deps enforcing it as R3 requires. `deny.toml` and `fuzz/deny.toml` gain matching `wrappers` as a second, graph-level check. §3.14 row for the four crates (with R5's fallback trigger and R7's `half` note); the `aws-lc-rs` row lists `nv-stx-dcbor` as a dev-dependency only; §3.21 `check-deps` row. **Fuzz:** `fuzz/Cargo.toml` adds `nv-stx-dcbor` and the targets `dcbor-decode` and `cose-sign1-parse`. No [ARCH] statement changed |
| 0.18 | 2 November 2026 | D36 WP-D0-13 slice S0 (lane nv-stx, owner; asked for by nv-stx6 for provider-cost allocation rows): a test-only counting allocator in a new single-purpose crate, `nv-stx-alloc-count` (§3.1 layout, §3.2 row `restricted(counting)`, T layer in `layers.toml`, §3.10 allowlist row), so that no crate gives up `#![forbid(unsafe_code)]`: `nv-stx-testkit` stays `forbid`. API `CountingAlloc`, `count`, `AllocStats`: a `GlobalAlloc` delegating to `std::alloc::System`, with per-thread counters a test or benchmark binary installs as its own `#[global_allocator]`, panic-safe through a drop guard. No Cargo feature: the crate is T layer and dev-dependency only, with normal edges only from T crates (`check-layers`), so it never reaches a release graph and its tests run in `cargo xtask ci`. New CT-WS-56. No INV, OD or [ARCH] statement changed |
| 0.19 | 2 November 2026 | WP-D0-17 slice 1 (lane nv-stx7; D36; HELD for review by nv-stx, the SEAM-01 owner). Follows 0.18 (#341, merged first). **§3.14:** the `aws-lc-rs` row adds `nv-stx-auth`, for HMAC-SHA256 in the SEAM-14 §3.8 SigV4 signing-key derivation and AES-256-GCM in the `sealed_secret` AEAD (SEAM-14 0.8). SEAM-14 §3.1 already requires these primitives from the workspace-pinned crypto crates. `zeroize` is a `[library]` crate with no confinement row, so it needs no change. The edge adds no crate to any artifact graph: all four services that link `nv-stx-auth` (agent, lb, storage, console) already reach aws-lc-rs through `nv-stx-identity`, and the agent stays core-only, with AWS-LC statically linked as before. Stamps move to 0.19: `SEAM_VERSION` in xtask, nv-stx-testkit, nv-stx-build and nv-stx-scenarios, the catalogue, and the eleven SEAM-01 schema headers. No [ARCH] statement changed |
| 0.21 | 2 November 2026 | Owner ruling (nv-stx, option (a), 2 November 2026), drafted by nv-stx6. HELD for review by nv-stx. Takes 0.21 because nv-stx4's evidence-bundle change holds 0.20; whichever lands second renumbers. **Problem:** `check-unsafe` applied §3.10's "no first-party `unsafe` in core-only artifacts" to the manifest closure (`Workspace::fp_closure`). That closure follows every optional edge, so the WP-D0-13 kernel feature `buffers = ["dep:nv-stx-transport", …]`, which the agent never enables, made the agent fail INV-WS-09. **Change (§3.6, §3.10, INV-WS-09, CT-WS-07):** the check runs on each core-only package's resolved graph over every build `xtask dist` accepts for it (`dist::build_matrix`: declared classes × aarch64 and x86_64 × bluefield and generic-host, kept where `resolve_class`/`resolve_profile` accept it, with the features `run` derives through the new shared `profile_features`). It resolves with dist's own `cargo tree` arguments (`nv_stx_build::pipeline::tree_args`, extracted unchanged with `build_args` from the pipeline). An optional edge counts only when enabled. The check fails closed on a resolution error or an empty graph. dist's graph gate applies the same predicate (`unsafe_check::audit_core_only_unsafe`) to the graph it builds, covering extra `--features`. **Tests (CT-WS-07):** synthetic DENY, PRESERVE and fail-closed; real `cargo tree` for CP-012's optional `nv-stx-nvidia` edge (counted statically, absent by default, present and refused under `doca`) and for today's core-only packages (PRESERVE); a matrix oracle; an argument guard (one `-p`, no `--workspace`, `--all` or `--exclude`) with a source scan. Falsified by three scratch mutations (no-op audit, generic-host dropped from the matrix, `--all` added), each red. The ruling named "CT-WS-09", but that row is the real-card build-info test, so CT-WS-07 (the core-only dependency tree) carries this. `layers.rs` `check_forbidden` and `consumers` keep the manifest closure, which is stricter (false positives only). No `layers.toml` change. No [ARCH] statement changed |
| 0.22 | 3 November 2026 | Cloud resource identifiers (lane nv-stx3; XO ruling of 3 November 2026 on nv-stx2's review of #405, which found EC2 instance IDs in committed run records; design by nv-stx, the SEAM-01 owner; HELD for nv-stx's review). Measured on main f3645cdd: `\bi-[0-9a-f]{8,17}\b` matched 85 times in 57 tracked files, every match a 17-hex instance ID, with no false positives. 44 of the files are evidence, 6 PLANS notes, 4 m0 run plans, 1 skill doc, and 2 operational tools that start a builder by ID. #414 scrubbed 3 of the evidence files; the other 41 (57 matching lines, unchanged at main 78bb5fe1) are grandfathered. History is not rewritten. **New:** `nv-stx-testkit::secrets::IDENTIFIER_PATTERNS` and `scan_identifiers` (the deny-only `PATTERNS` and `scan` are unchanged); `publish` and `publish_bundle` refuse a match; `check-secrets` adds the §3.21 identifier scan over the tracked text files under `evidence/`, with the grandfather list `schemas/workspace/identifier-exemptions.toml` (§3.18 case (c), unversioned, shrink-only) bounded by xtask's baked `INITIAL_IDENTIFIER_EXEMPTIONS`. Scope `evidence/` only, by XO ruling of 3 November 2026: operational tools that start a builder by ID and PLANS notes are not records, and no other owner's document is edited. New INV-WS-58, CT-WS-57 and a §13 row. No [ARCH] statement changed |
| 0.26 | 3 November 2026 | `xtask ci` runs the tests of feature-gated code (drafted by lane nv-stx7 for nv-stx, the SEAM-01 owner; XO GO of 3 November 2026: "a full-surface defect … every verification builds every feature-gated component"; numbered after 0.23 #423, 0.24 #437 and 0.29 nv-stx3's mint grant, renumbered at merge if needed). Found on #439: ci's `test --workspace --locked` uses the features members enable on one another, and no member enables `nv-stx-identity`'s `verify-tpm` or `verify-bf3`, so CT-ID-58, the `tpm2` and `bf3` unit tests (and #439's CT-ID-60) were linted by the 0.9 step but never run. **New step** `test (feature packages, all features)`: `cargo test --locked --all-features --no-fail-fast -p <feature_packages>`, after the unchanged default test step, with the same list as the lint from the same call (`ci::feature_step_args`); one invocation, with the masking trade-off recorded in §3.21. §3.9 and CT-WS-47 extended; no new INV or CT. **First run** at main 5a617d82: 84 result lines, 611 passed, 0 failed, 2 ignored (the existing `child_entry` process entry points), 69 s on a warm lane; it ran, by name, all eight `ct_id_58_*`, `ct_id_55_tpm_and_nvidia_never_cross`, `tpm2::tests::*` and `bf3::tests::bf3_parser_not_qualified`. No [ARCH] statement changed |
| 0.29 | 3 November 2026 | nv-stx rulings of 3 November 2026 for WP-D0-05 (lane nv-stx3 drafting; HELD for nv-stx, the owner; takes 0.29: main is at 0.26 (#443), and #423 and #437, ahead in the merge queue, renumber to 0.27 and 0.28; renumbered again if they land in another order). **(1) Agent mint grant:** `[mint]` `nv-stx-types/mint-ids` gains `nv-stx-agent`, `[mint.kinds]` = `NodeId` 0x0010 only, matching SEAM-02 §3.2's issuer column (SEAM-02 0.19; SEAM-13 §3.5 activation); INV-WS-40, §3.5 sketch, §3.6 agent row, CT-WS-23 (`ct_ws_23_agent_mints_node_id_only`). The feature is empty (`mint-ids = []`): `cargo tree -p nv-stx-agent -e normal` lists the same 55 packages with and without it, and `check-unsafe` passes. **(2) argon2 chain** to `[library]` for `nv-stx-auth` (OD-AUZ-03), confined. **(3) rcgen chain** (`aws_lc_rs` only) to `[library]` for `nv-stx-identity`, `MK` signing through a `SigningKey` adapter over `ServiceKeyStore::sign`; `ring` absent from nv-stx-identity's graph on both Linux triples; confined. **(4) rustix** allowed for `nv-stx-identity` (`fs`, `process`), never `libc`. INV-WS-57 widened to `{ normal, dev }` entries (check-deps `confined`, CT-WS-58); `yasna` and `time` confined by `deny.toml` and `fuzz/deny.toml` `wrappers` only, because first-party crates have local `time` modules. §3.14 rows, CT-WS-58. No [ARCH] statement changed |
| 0.30 | 3 November 2026 | D36 WP-D0-14 S2-min-a (#423), drafted by lane nv-stx5 after the owner's conditions (nv-stx, 3 November 2026). HELD for review by nv-stx. Drafted as 0.23 and renumbered to 0.27, then to 0.30: the next free number on main after 0.29 (#448, merged first), because numbers follow merge order (XO, 3 November 2026). **Problem:** CP-019's real-TiKV test needs a `MetadataScope`. The only product constructor takes a kernel-minted `RequestContext`; providers may not depend on the kernel (§3.3), and the kernel's `AuthenticatedNamespaceAuthority` has only a `#[cfg(test)] pub(crate)` constructor. A `test-doubles` constructor is acceptable only if it is sealed like the mint features, because Cargo feature unification would let one normal edge put a scope-from-anything constructor into a product binary. **Change (§3.5, §3.9, §3.21 `check-layers` row, §13 row, INV-WS-40, CT-WS-23):** `layers.toml` gains `[mint.dev-only]`, with `"nv-stx-metadata/test-doubles" = ["nv-stx-cp-019-tikv-metadata"]`. `check-layers` (`check_dev_only_features`) refuses a normal or build edge enabling a sealed feature in any package, a dev edge of an unlisted package, a `[features]` entry naming it (plain or `?`), any other feature of the owner whose closure contains it, and a sealed feature the owner does not declare. The §3.9 dev-only table gains the row. `xtask dist`'s release audit (INV-WS-15, CT-WS-06) already refuses `test-doubles` in any artifact graph and is the independent second check. **Tests:** `ct_ws_23_dev_only_features_are_sealed`, DENY for each route and PRESERVE for CP-019's dev edge beside its normal edge, plus `check-layers` on the real workspace (PRESERVE). Falsified by a scratch mutation that drops the edge-kind test (red), then reverted. No [ARCH] statement changed |
| 0.32 | 3 November 2026 | The DEV-0 runner (WP-D0-03 tasks 1-3; lane nv-stx2, on the XO's WP-D0-03 order; HELD for nv-stx, the SEAM-01 owner). Takes 0.32: main is at 0.30 (#423, merged), and nv-stx's #437 holds 0.31 (XO numbering, 3 November 2026); renumbered at rebase if needed. **Found by the plan check:** §3.20 had two classes for a negative that was not refused by its guard, "another guard" and "empty response", both `NoData`. A forbidden request that *succeeded* could only be recorded as an empty response, so a security failure read as NoData, against the never-relabelled rule (MVP §18 L1289). **New classification row:** `observed_guard = "ACCEPTED"` (`evidence::OBSERVED_ACCEPTED`) is a failed assertion and `ProductFailure` on a healthy run; with `passed = true` it is rejected. **New runner plan fields** (each absent by default, so existing plans are unchanged): `pin` (the target observed before anything is copied and again afterwards; record target from the observation, record fixtures from the pin), `probes` (target-side health probes from a closed vocabulary) and `AssertionSpec::Refused` (a negative assertion whose expected guard must be an Active SEAM-20 code). `nv-stx-testkit` gains the `nv-stx-errors` edge (T → L0) and consumes SEAM-20. CT-WS-15's row gains the ACCEPTED and runner cases. Edited: §3.20 (a classification row and "The DEV-0 runner"), §10 CT-WS-15, the Version row, the four `SEAM_VERSION` constants and the twelve schema headers. No [ARCH] statement changed |
| 0.33 | 3 November 2026 | The DEV-0 S3 test driver, test tier only (lane nv-stx2, WP-D0-03 PR 2, task 4; XO ruling of 3 November 2026, option (1): the AWS SDK for Rust as the independent client oracle, in a HELD SEAM-01 change for nv-stx's review). Takes 0.33: main is at 0.30 (#423 landed), and nv-stx's #437 (next) and lane nv-stx2's PR 1 (0.32) are ahead; it takes main's next free number at rebase. **(1) Dependencies:** `aws-sdk-s3` =1.157.0, `aws-smithy-http-client` =1.5.2 (`rustls-aws-lc`: hyper 1 + rustls on aws-lc-rs), `aws-smithy-runtime-api` =1.19.2, default features off, pinned in the root and named only as `[dev-dependencies]` of `nv-stx-scenarios`; the driver is its example `s3drv` (`test = true`). 35 new lockfile packages, 34 newly classified (`base64` 0.23 is covered by its existing class): `[tool]` test-only, `aws-types` in `[build-scripts]`, `aws-smithy-runtime-api-macros` in `[proc-macros]`, none `[native]`; licences Apache-2.0/MIT. **(2) New INV-WS-59 and CT-WS-59** [PROPOSED]: no test-tier crate (`nv_stx_build::graph::test_tier_crate`) and no `crc-fast` `ffi`/`panic-handler` in a release graph, checked by `check-deps` over every `[artifacts]` package's `dist::build_matrix` and by `xtask dist`'s graph gate on binaries (§3.21 `check-deps` row). **(3) `time` wrappers** in `deny.toml` and `fuzz/deny.toml` gain `aws-smithy-types` and `aws-sigv4` (§3.14 rcgen row, INV-WS-57, CT-WS-58). **(4) INV-WS-53 audit** of `rustls-native-certs`, which now also arrives through `aws-smithy-http-client` and `hyper-rustls`: `banned-calls` for `TrustStore::default()`/`TlsContext::default()`, eight `clippy.toml` bans (§3.11 row; two measured on the driver), §3.14 `rustls-native-certs` row with the source lines; the driver trusts `TrustStore::empty()` plus the given CA only. **(5) crc-fast exception** (§3.10, §3.14, `dependency-policy.toml`): `aws-smithy-checksums` enables crc-fast's default `ffi` and `panic-handler` and cannot be told not to; confined to graphs holding the driver, refused in release graphs. §14 trace row. OQ-D0-11's working default is tagged in code as `// SEAM-01 INV-WS-59: … (OQ-D0-11 working default …)`, because the §3.8 grammar requires an INV or OD ID after `SEAM-NN`. No [ARCH] statement changed |
| 0.36 | 3 November 2026 | The identifier scan without `.git` (lane nv-stx3; XO ruling of 3 November 2026; HELD for nv-stx, the owner). Drafted as 0.35; renumbered to 0.36 at the rebase onto main 0.33 (#466), because #459 and #463 hold 0.34 and 0.35 (XO, 3 November 2026: take main's next free number); renumbered again if they land in another order. CT-WS-57's real-tree test and `check-secrets` itself failed on every aarch64 builder `test` and `dist` leg, also at main 4eaf0048: `offcard_build.py` unpacks a `git archive` with no `.git`, so `git ls-files` had nothing to list (the `ci` leg was unaffected because it builds a one-commit repository). §3.21 `check-secrets`: without `.git` the tree is listed by the runner's `.nv-stx-tracked-files` (the header, then the `git ls-tree -r -z --name-only` paths of the archived revision), under rules (a)-(e); with neither git nor a manifest the scan is NO DATA, never a pass. `nv_stx_build::pipeline::TRACKED_FILES_MANIFEST` and `TRACKED_FILES_HEADER` name it once; `tree_digest` skips it, so `source.tree_sha256` of a `dist` record is unchanged; `.gitignore` lists it. CT-WS-57 DENY and PRESERVE extended, §13 row. INV-WS-58's meaning is unchanged. No [ARCH] statement changed |
| 0.37 | 3 November 2026 | Lane nv-stx4, with SEAM-19 0.23: the `0x8041 CoreUpgrade` journal payload codec. This is nv-stx's ruling D1 of 2 November 2026 (SEAM-01 and SEAM-19 owner); the version is HELD for nv-stx. Numbered 0.37 by the SEAM-01 owner's merge order of 3 November (main at 0.36 after #465; #463 0.38, #437 0.39, #475 0.40); first drafted as 0.32, then 0.34. **(1) L1 edge `nv-stx-config` → `nv-stx-dcbor`:** the §3.3 L1 row, `layers.toml` `[same-layer]` L1, and the acyclicity sentence (nv-stx-config's one same-layer edge goes to nv-stx-dcbor, which has none). nv-stx-config names no CBOR crate (INV-WS-57 unchanged). Both crates are `forbid`, so the core-only graphs of nv-stx-agent and nv-stx-helper gain no first-party unsafe (`check-unsafe`, and `xtask dist`'s graph audit on both profiles). **(2) §3.18 header comments** name their comment forms, and `;` (CDDL, RFC 8610 §3.1) is added. `check-schemas` read `#`, `//`, `<!--`, `*` and `--` only, so the first CDDL schema (`schemas/records/dep/host-journal-dep.v1.cddl`) could not declare its seam. Two-sided test in `schemas::tests::toml_header_parse_and_braces`. No INV, CT or OD changed. No [ARCH] statement changed |
| 0.38 | 3 November 2026 | WP-D0-02 slice A (lane nv-stx, SEAM-01 and SEAM-19 owner), with SEAM-19 0.24. Drafted as 0.23 (with SEAM-19 0.21), renumbered in merge order (XO, 3 November 2026): main took 0.32 (#455), 0.33 (#466), 0.36 (#465) and 0.37 (#459), and SEAM-01 contract PRs are now serialized, so this takes 0.38 at the head of the queue. **§3.21:** a new `cargo xtask package-core` row, which builds SEAM-19 §3.16's core-only `.deb` from the three `dist` outputs (agent, helper, `nv-stxctl`) of one clean release revision, target and deployment profile, laid out per SEAM-19 §3.9; it refuses a SEAM-19 §3.16 budget overrun before writing. `nv-stx-build` (L8, unchanged layer and edges) gains the `deb` module, the deterministic writer of the SEAM-19 §3.16 dialect. **§3.16:** the `source.dirty` row now says how `dirty` is computed. A `git status` that cannot run counts as dirty (it was silently clean), and `dist` prints each reported path. The first remote-cargo release builds of this slice were all dirty: locally smudged Git LFS objects (`vendor/ubuntu/jammy/arm64/*.deb`) compared against their pointer blobs on a builder without the LFS filter. That is a build-train harness defect, reported to its owner, and the printed paths are how it was found. No INV, CT or OD added, renumbered or retired; no [ARCH] statement changed |
| 0.39 | 3 November 2026 | D36 S2b-2 B1 (the walking skeleton, plan amendment M4), by lane nv-stx (owner). Drafted stacked on #423 (0.30) as 0.35, renumbered in merge order; SEAM-01 contract PRs are serialized (XO), and this takes 0.39 at the head of the queue after #437's 0.38. **Problem:** the first real PUT/GET's tests in nv-stx-storage and nv-stx-object-io need a kernel-minted `RequestContext`. `mint_request_context` needs an `AuthenticatedNamespaceAuthority`, and its only constructor is `#[cfg(test)] pub(crate)`. The production builder, the lb's credential binding (SEAM-14, WP-D0-17), comes with the gateway leg. **Change (§3.5, §3.9, INV-WS-40, CT-WS-23):** new kernel feature `test-doubles`, under which `for_test` is `pub` (`cfg(any(test, feature = "test-doubles"))`; nothing else changes). `[mint.dev-only]` gains `"nv-stx-kernel/test-doubles" = ["nv-stx-storage", "nv-stx-object-io"]`, so `check_dev_only_features` refuses every other route. `check_feature_grants` no longer applies `[kernel-features]` (INV-WS-09) to a sealed kernel feature: without that, storage's sealed dev edge would be refused, because storage's list is `object, keys, buffers`. Every unsealed kernel feature is still checked on every edge kind. `xtask dist` refuses `test-doubles` in every artifact graph (INV-WS-15, CT-WS-06), the independent second check. No consumer edge is added yet; the engine and harness PR adds it. **Call sites (#463 review F1, nv-stx7, 3 November 2026):** the edge seal alone leaks. With storage's permitted dev edge, `cargo check -p nv-stx-lb -p nv-stx-storage --tests` compiled an nv-stx-lb `src/main.rs` that named `for_test` (rc 0, `check-layers` green; only a lone `-p nv-stx-lb` build failed). So `check-layers` now confines each `[mint.dev-only]` constructor, `MetadataScope::for_test` included (the review's A1), to its owner and its grantees' dev-only code, and refuses renames of the type outside the owner (§3.5, INV-WS-40, CT-WS-23). **All routes (#463 review F2/F3, nv-stx7):** a name scan of `Type::ctor(` missed `Self::ctor` inside `impl LocalTrait for Type`, `<$t>::ctor` in a macro and a function pointer. F3 was already on main: an nv-stx-lb `impl Forge for RequestContext { … Self::mint(p) … }` passed `check-layers`, and a release `-p nv-stx-lb` build compiled it, so a release lb could mint a context for any namespace. Round 3 (F4/F5) added two more: `RequestContext::$c` with `call!(mint, p)`, and `RequestContext::r#mint(p)`. A name scan cannot be complete against macros in general, so the structural seal (a kernel-only argument to the constructor) is raised separately as a SEAM-02 item; this scan is the gate until then. One helper now refuses every route for both the sealed and the kernel-only constructors. Real-workspace probes in a scratch worktree: both reviewer forms now fail `check-layers` (exit 1, INV-WS-40 naming nv-stx-lb `src/main.rs`); a mutant that drops the impl route turns `ct_dm_12_every_route_to_a_kernel_only_constructor_is_refused` red. **Tests:** `ct_ws_23_kernel_test_doubles_are_sealed_and_exempt_from_kernel_features`, PRESERVE and DENY; the kernel integration tests `tests/test_doubles_authority.rs` (with the feature, built outside the kernel; PRESERVE mints a context, and DENY shows that a foreign namespace and a node-authority principal are still refused); `check-layers` on the real workspace. Falsified by scratch mutations: M-b1a drops the `[mint.dev-only]` row, and M-b1c exempts every kernel feature from `[kernel-features]`. No [ARCH] statement changed |
| 0.40 | 3 November 2026 | Header-only interface files outside the shim trees (drafted by lane nv-stx6 for the owner, lane nv-stx, who ruled option (i) on 3 November 2026, set this number and reviews; HELD; #475). The WP-M0-15 C-ABI arm (F47) needs one shared header for the FFI conventions (`native/include/nvstx_common.h`, SEAM-10, with lane nv-stx8's agreement) and SEAM-16's normative provider header (`schemas/ffi/ext-provider-abi.v1.h`). Both were outside INV-WS-02's two shim trees, and a generic-host provider must not need the NVIDIA shim tree. (1) INV-WS-02 admits `native/include/*.h` and `schemas/ffi/*.h` as direct-child, declarations-only headers: no function body, no `inline` function, no `#define` whose replacement contains `{`, no other file type and no build rule beside them, reaching Rust only through a `-sys` crate or generated bindings. (2) `check-deps`' `check_native_sources` enforces exactly that. It reads those headers: a function body is `)` then `{` after comments, string contents and preprocessor lines are removed, and a `#define` carrying `{` is refused because it can hide a body (nv-stx's review, R1). It fails closed if its patterns cannot run. It also tightens the old rule, which admitted any C/C++ under `native/`, to the two shim trees, matching INV-WS-02's text. (3) CT-WS-26: DENY and PRESERVE cases and a real-tree pass (`deps::tests::ct_ws_26_*`; falsified four ways). §3.1 layout and the §3.21 `check-deps` row follow. No first-party file moved: the tree had C/C++ only in the two shim trees. No [ARCH] statement changed |
| 0.41 | 3 November 2026 | `toml` becomes a product dependency (lane nv-stx3; XO ruling of 3 November 2026; HELD for the SEAM-01 owner nv-stx). Drafted behind #475; SEAM-01 contract PRs are serialized, and this took 0.41 when #475 merged 0.40 and the XO named it head. **Why:** WP-D0-04 task 2 parses SEAM-19's `node.toml` and its configuration layers in `nv-stx-config` (L1), and `toml` was `[tool]`, which `check-deps` refuses as a direct dependency of a product crate. **Change (§3.14, INV-WS-38, CT-WS-28):** `dependency-policy.toml` moves `toml` from `[tool]` to `[library]`; its chain stays `[tool]` (direct dependencies only are classified); new §3.14 row with the product feature set (`std`, `parse`, `serde`; no `display` writer). The root pin `1.1.8` and every existing tool and test use are unchanged; no manifest edge is added here (the WP-D0-04 task 2 PR adds `nv-stx-config`'s). Not confined (INV-WS-57): a general-purpose parser, like `serde_json`. `SEAM_VERSION` and every SEAM-01 schema header move to 0.41. No [ARCH] statement, INV, CT or OD changed |
| 0.42 | 3 November 2026 | D36 D12 part 2b (lane nv-stx5; HELD; drafted as 0.40, renumbered in merge order after #475 (0.40) and #495 (0.41); the XO named it SEAM-01 head at 0.42; owner ruling nv-stx, 3 November 2026; XO ruling on B2-B5). `[mint.dev-only]` gains `"nv-stx-cp-019-tikv-metadata/test-doubles" = ["nv-stx-storage"]`. That is CP-019's `test_doubles::LbAdapterFixture::for_test`, the LB adapter's skeleton stand-ins for the endpoint directory, service assignments, credential records and ring key (SEAM-03 §3.16 (c), OD-MD-29). Only nv-stx-storage's tests may use it (the skeleton harness, D9's exec-server tests); object-io never links a provider. `DEV_ONLY_CONSTRUCTORS` names `LbAdapterFixture`, so the call-site rule of 0.39 applies to it. §3.5 gains its row, the §3.9 table its feature, and INV-WS-40 names it. New CT-WS-23 test `ct_ws_23_cp019_test_doubles_are_sealed_to_storage` (PRESERVE storage's dev edge and storage's tests; DENY storage's normal edge, object-io's and lb's dev edges, a `[features]` entry, storage's `src/` and lb's tests). The 0.30 test's synthetic CP-019 now declares the feature, as the real one does. No [ARCH] statement changed |
| 0.43 | 3 November 2026 | Follow-up G of #463's review (nv-stx7's finding), by lane nv-stx (owner). Drafted as 0.42; it took 0.43 after #503 (0.42), in the order the XO set. **Problem:** the call-site scans (kernel-only and `[mint.dev-only]` constructors, INV-WS-40, INV-DM-32) read only `*.rs` files. `include!("x.txt")` and `#[path = "x.txt"] mod m;` compile a file of any extension, so a release nv-stx-lb could call `RequestContext::mint` from `x.txt` with `check-layers` green. **Change (§3.5, INV-WS-40, CT-WS-23):** `check-layers` follows every `include!` and `#[path]` (also inside `cfg_attr`) recursively, reading each target under the rules of the file that includes it. A `tests/`, `benches/` or `examples/` file that product code pulls in is read again under the product rules. It refuses a non-literal argument, an out-of-package target from product code, and a missing target. After nv-stx3's review (F1, F2), it also refuses, in product code, a `use` that renames the `include` macro and a `#[path]` inside an inline module. Sites are found on the comment- and string-blanked text, so a mention in a comment or a string is not a site, and the literal is read from the raw text at the same offset. The real workspace stays green: its sites are all literal, in-package or in tests, and CP-019's `#[cfg(test)] #[path]` test modules keep their test-only kind. **Tests:** `ct_ws_23_include_and_path_targets_are_scanned`, `ct_ws_23_clean_includes_pass`, plus two real-workspace probes in the verification manifest. `SEAM_VERSION` and every SEAM-01 schema header move to 0.43. No [ARCH] statement, INV or OD changed |
| 0.44 | 3 November 2026 | The core/plugin boundary (lane nv-stx6, the SEAM-16 owner; HELD for nv-stx, the SEAM-01 owner; the operator's standing order of 3 November 2026: "Make sure you don't drift and move code that should be in a plugin into the core"). Drafted as 0.43; it took 0.44 after #509 (0.43, follow-up G), in the order the XO set. New INV-WS-60 and CT-WS-60, four rules: R1 two `layers.toml` `[[forbidden]]` rows (no hardware or vendor library family, native adapter or provider in L0-L4, L5p or the core-only artifacts, transitively; and none named directly by nv-stx-lb, nv-stx-storage or nv-stx-kms, whose optional provider edges legitimately reach vendor code; the second row from nv-stx's review F1; both rows also ban the erasure-code and Galois-field families, by the operator's "erasure coding is a plugin" of 3 November 2026. No locked crate matches them today: CP-012's software engine does GF(2^8) in-crate); R2 and R3 `check_core_plugin_boundary` in `layers.rs` (provider edges of `[artifacts]` packages optional; no package links a plugin); R4 the `ci` step "zero-provider build" (`cargo check -p <svc> --no-default-features --all-targets` for nv-stx-lb, nv-stx-storage and nv-stx-kms, one invocation each). §3.21 `check-layers` row. The audit behind it: no core crate links vendor code today. The services' provider edges are all optional; the four native adapters are reached only from providers; the TPM code in `nv-stx-identity` is a verifier-side parser with no device library, moving to `providers/attest-tpm` (lane nv-stx7, who adds the TPM-specific checks on top of R1). No [ARCH] statement changed; INV-WS-60 restates MVP §20 L1416/L1418 and §18 L1342 |
| 0.45 | 3 November 2026 | CP-019 takes `aws-lc-rs` as a normal dependency (lane nv-stx5, D36 D12 part 4a, with SEAM-03 0.19): the §3.14 allowed-in row lists CP-019 for the HKDF-SHA-256 and AES-256-GCM of the SEAM-03 §3.10 sealed token envelope (the SEAM-02 §3.14 envelope that CP-019 alone seals and opens, SEAM-02 OD-DM-08 (d)); the `nv-stx-cp-019-tikv-metadata/test-doubles` row no longer turns on an optional edge. `aws-lc-rs` was already a `[library]` crate and already linked into nv-stx-storage through rustls, so no new crate, native library or artifact inventory entry. No [ARCH] statement changed; no INV, CT or OD added or renumbered |
| 0.46 | 4 November 2026 | The structural MintToken seal (lane nv-stx7; HELD for nv-stx, the SEAM-01 and SEAM-02 owner; XO routing of 3 November 2026 of the seal proposed in nv-stx7's #463 review), with SEAM-02 0.27 §3.13. Numbered by the XO's SEAM-01 ruling of 4 November 2026 (#565 0.45, this change 0.46, #564 0.47, #568 0.48). #564 and #568 merged first, so this row follows the 0.47 and 0.48 rows, and the Version row, `SEAM_VERSION` and the SEAM-01 schema headers stay at 0.48. **Problem:** the five kernel-only `nv-stx-types` constructors were sealed by the `mint-context` feature and a text scan (CT-WS-23), and #463's review showed text scans can be bypassed (G1/G2). **Change:** a new L0 crate `nv-stx-mint-seal` (`no_std`, no dependencies, `forbid`) holds `MintToken`, a zero-sized type with a private field, and `pub const fn token()`. `nv-stx-types` re-exports only the type and the five constructors take `&MintToken`; the kernel holds the one `pub(crate) const SEAL`. §3.1 layout, §3.2 catalogue row, §3.3 L0 row and `[same-layer]` L0 pair `["nv-stx-types", "nv-stx-mint-seal"]`, §3.4 home row, §3.7 members, §3.10 paragraph (no allowlisted `unsafe` module names `MintToken`; the seal is as strong as the unsafe rule, not cryptographic), §3.14 confined row `nv-stx-mint-seal = ["nv-stx-types", "nv-stx-kernel"]` (INV-WS-57 applied to a first-party crate), §11 SEAM-02 row. The CT-WS-23 text scan stays as defence in depth. **Tests:** new CT-WS-62 (`ct_ws_62_mint_seal_source_rules` in `layers.rs`, `ct_ws_62_mint_seal_confined_to_types_and_kernel` in `deps.rs`). `SEAM_VERSION` and every SEAM-01 schema header stay at 0.48 (see above). No [ARCH] statement, INV or OD changed |
| 0.47 | 3 November 2026 | The provisional provider C ABI prototype, lane nv-stx6 (the SEAM-16 owner; HELD for nv-stx, the SEAM-01 owner; WP-M0-15 F46, task 5's CT-EXT-46 cdylib-vs-static measurement; D20 working assumption OD-EXT-03 (b)), with SEAM-16 0.19. **Change:**<br>(1) `nv-stx-provider-abi` moves from `[conditional]` to `[layers]` L2 as a provisional crate (§3.1 layout, §3.2 catalogue rows, `members`, `[workspace.dependencies]`), std only, `native` with `generated` its only unsafe module.<br>(2) `unsafe-allowlist.toml`: `nv-stx-provider-abi` `["generated"]`, and `nv-stx-extension` gains `providers::cabi`, compiled only under its new non-default feature `cabi-prototype` (optional edges to `nv-stx-provider-abi` and `nv-stx-package`).<br>(3) `check-layers` refuses any `[artifacts]` package that enables `nv-stx-extension/cabi-prototype`, on the edge or through a feature forward (`check_cabi_prototype_absent`, tests `ct_ext_95_no_artifact_enables_the_cabi_prototype`; §3.21 row).<br>OD-WS-04 and OD-EXT-03 stay open: this ships the prototype the measurement needs, not the decision, and WP-M0-18 removes both pieces if static is selected. `SEAM_VERSION` and every SEAM-01 schema header move to 0.47 (drafted as 0.45; renumbered by the XO's SEAM-01 ruling of 4 November 2026: #565 took 0.45, #560 holds 0.46, #568 holds 0.48). No [ARCH] statement, INV or OD changed |
| 0.48 | 4 November 2026 | A new crate, `nv-stx-journal` (lane nv-stx4, WP-D1-03 task 3c PR 1; HELD for nv-stx, the SEAM-01 owner; nv-stx ruling, 3 November 2026, option (B); drafted as 0.45, renumbered 0.48 by the XO's version ruling of 4 November 2026: #565 took 0.45, #560 takes 0.46 and #564 0.47). **Why:** the root core updater `nv-stx-helper core-update` writes the step journal of SEAM-19 §3.18.3, a second `[[bin]]` crate root that cannot use the agent bin's NVJ1 codec. **What:** the crate holds the NVJ1 framing codec, CRC-32C, the recovery and torn-tail scan and the `JournalHeader` payload (moved from the agent's `journal/`, no copy), and the updater step-journal reader (moved from the agent's `upgrade/updater_journal.rs`) with its writer `append_step`, sharing one scan. L2 (its edges go down to L1 `nv-stx-config` and L0 `nv-stx-types`), `forbid(unsafe_code)`, no async, no sockets, `rustix` `fs` only (§3.14 row widened: `openat2`, `openat`, `fstat`, `fchown`, `fchmod`, `flock`, `ftruncate`, `fdatasync`, `fsync`). `seams-owned = []`: it implements bytes SEAM-19 owns, so it has no `SEAM_VERSION`. §3.1 layout and rationale, §3.2 row, §3.3 forbidden-edge row and the `layers.toml` sketch, §3.6 agent and helper rows, §3.7 members sketch, §3.21 `check-layers` row, §11 SEAM-19 row, §14. New INV-WS-61 (linked only by `nv-stx-agent` and `nv-stx-helper`; never by lb, storage, kms, console, verifier or any provider, transitively) and CT-WS-61. `layers.toml`: `L2` gains the crate, both `[artifacts]` rows gain it, and a transitive `[[forbidden]]` INV-WS-61 row whose providers are `@L5` (nv-stx ruling on #568: a `nv-stx-cp-*` entry would have been read as a literal name and would in any case miss `nv-stx-authn-reference` and `nv-stx-fabric-transport`; CT-WS-61 names both). No `[same-layer]` pair: `nv-stx-config` is L1, so the edge points down (nv-stx, agreed). No [ARCH] statement changed |
| 0.49 | 4 November 2026 | (lands after 0.56; stamps stay at 0.56, XO out-of-order rule) Two `[mint.dev-only]` seal gaps, by lane nv-stx (owner), in the D36 D9-1 PR (Dispatch admission in nv-stx-storage; plan `PLANS/implementation/notes/D36-D9-1-dispatch-admission-plan.md` §2.3). The XO's SEAM-01 ruling of 4 November 2026 gives this PR 0.49 (#568 holds 0.48) and both seals. **Problem 1:** D9-0 put `AuthenticatedPeer::for_test` behind `nv-stx-kernel/test-doubles` with no `DEV_ONLY_CONSTRUCTORS` row, while nv-stx-object-io already enables the feature on its dev edge. Under `cargo test --workspace` unification, product code anywhere could name it unscanned. **Problem 2:** `nv-stx-identity/bed-test-pki` (SEAM-13 0.23 §3.15a, the bed tests' scratch CA, which exports leaf private keys) was described as dev-dependencies only but sealed by nothing. Its constructor is `BedCa::new`, and the call-site scan hardwired `for_test`, so a plain table row would have been a vacuous seal. **Change (§3.5, §3.9, INV-WS-40, CT-WS-23):**<br>(1) `DEV_ONLY_CONSTRUCTORS` rows become (feature, type, constructor). Both site scans (the path, qualified-path and impl routes, and the metavariable route) use the row's constructor, and the finding names it. The three existing rows keep `for_test`.<br>(2) New rows `("nv-stx-kernel/test-doubles", "AuthenticatedPeer", "for_test")` and `("nv-stx-identity/bed-test-pki", "BedCa", "new")`.<br>(3) `layers.toml` `[mint.dev-only]` gains `"nv-stx-identity/bed-test-pki" = ["nv-stx-storage", "nv-stx-lb"]`. Nothing chains to it (`bed-test-pki = ["bed-files"]` points the other way). nv-stx-lb is a grantee since the rebase onto e6ac86e4: #584 (P5-3c-2, merged after this PR branched) enables `bed-test-pki` on lb's dev edge for its `#[cfg(test)]` bed session and admission tests, which the storage-only seal refused (`check-layers`, 3 errors); the test's non-grantee DENY moved from lb's dev edge to nv-stx-object-io's.<br>(4) `xtask dist`: `nv_stx_build::graph::forbidden_feature` names `bed-test-pki`, and `audit_graph` also refuses any resolved `<package>/<feature>` that is a `[mint.dev-only]` key, so the release audit follows the seal table instead of a second hand-kept list (check-your-plan re-run recommendation). `bed-files` and `bed-file-identity` stay allowed: they are product features of a bed build, and keeping bed builds out of release artifacts is a SEAM-19 question.<br>**Tests:** `ct_ws_23_kernel_peer_for_test_is_sealed`, `ct_ws_23_bed_test_pki_is_sealed_to_storage`, and `ct_ws_23_every_dev_only_seal_has_a_call_site_rule`, which now also checks each row's constructor against the owner's source. `ct_ws_06_dev_only_seals_are_refused_in_artifacts` (dist) and the nv-stx-build `forbidden_feature` unit test. The existing CT-WS-23 tests stay green unchanged. Falsified in a scratch worktree (manifest `evidence/verification/2026/d36-d9-1-dispatch-admission.json`): passing `"for_test"` instead of the row's constructor turns the `BedCa::new` DENYs red. `SEAM_VERSION` (xtask, nv-stx-build, nv-stx-testkit, nv-stx-scenarios), the catalogue and every SEAM-01 schema header move to 0.49. No [ARCH] statement changed; no INV, CT or OD added or renumbered |
| 0.50 | 4 November 2026 | The attestation move's SEAM-01 rows (drafted by lane nv-stx7 with SEAM-13 0.25 and SEAM-22 0.14, HELD for nv-stx, the SEAM-01 owner; numbered 0.50 per the XO's correction of 4 November 2026: the MASTER_PLAN X7 ruling gives 0.49 to nv-stx (the `for_test` DEV_ONLY row and the bed-test-pki seal), #568 holds 0.48 and #560 0.46). §3.2: two L5 catalogue rows, `nv-stx-attest-tpm` (`providers/attest-tpm`) and `nv-stx-attest-bf3` (`providers/attest-bf3`): lib, `link-mode = "static"`, no CP number (SEAM-16 OD-EXT-37 (a); the `providers/fabric-transport` precedent), forbid, portable; each verifier half is the library feature `verify`. §3.6 `nv-stx-verifier` row: the two providers as optional edges under `provider-attest-tpm` (in `generic`) and `provider-attest-bf3` (in `default`), R2. Machine files: `layers.toml` L5 rows and `[artifacts]` `"nv-stx-verifier"` (commented "only under the optional features provider-attest-*", the `nv-stx-fabric-transport` precedent); `nv-stx-attest-*` joins the INV-WS-09 row (agent, nv-stxctl) and both INV-WS-60 R1 rows (the core, transitively; lb, storage and kms, directly), as R1's "providers" says and as `nv-stx-fabric-transport` is listed, so only nv-stx-verifier links them (`ct_ws_60_r1_no_hardware_or_vendor_library_in_the_core` gains the DENY cases identity/agent/lb → a provider and the verifier's PRESERVE, recorded in the CT-WS-60 row); the §3.6 verifier row's linked-providers cell names them (static: bf3 by default, tpm under `generic`, none with `--no-default-features`), and the §2 verifier party row says it is their one linker (the SEAM-01 owner's review of #590); root `Cargo.toml` members and pins; `Cargo.lock` by `cargo update -w`. `nv-stx-identity` drops its features `collect-bf3`, `verify-bf3`, `verify-tpm`; `tools/xtask/src/ci.rs`'s CT-WS-47 comment names `nv-stx-attest-tpm`'s `verify` instead. **INV-WS-60 R4 and CT-WS-60 cover the verifier:** with an L5 edge in its `[artifacts]` row the verifier is an artifact that may link a provider, so `ci.rs` `ZERO_PROVIDER_SERVICES` gains `nv-stx-verifier` (the `ci` step "zero-provider build" runs `cargo check -p nv-stx-verifier --no-default-features --all-targets`, the zero-provider verifier of SEAM-16 §3.19.6 item 5); `ct_ws_60_zero_provider_build_covers_every_artifact_that_may_link_a_provider` failed on the tree without it. The R4 text names the verifier; the rule's [PROPOSED] tag and its [ARCH] citations are unchanged. The layer class `[attestation-providers]`, the identifier scan over core sources and the edge confinement are PR D's (plan revision 3). Later versions merged first, so the Version row, SEAM_VERSION and the SEAM-01 schema headers stay at 0.56 (the #560 0.46 precedent; XO out-of-order rule, 4 November 2026). No [ARCH] statement, INV ID, CT ID or OD changed |
| 0.56 | 4 November 2026 | D36 X5-c1, the sealed record verifier.<br>**Authorship and numbering.** Drafted by lane nv-stx6. nv-stx (SEAM-01 owner) approved the rule in principle and allocated CT-WS-66. nv-stx8 (SEAM-09 owner) asked for it. The XO named the version on 4 November 2026: 0.48-0.55 are held by #568, #583, #590, #592, S4a, the kernel ids split, the train speed-up and #571, and this is renumbered at rebase if those land in another order.<br>**Why.** SEAM-09 0.12 adds `verify::seal_record`, the only minter of a stored record's `TypedBuf<Raw, Verified>`, behind `nv-stx-transport/mint`. The kernel's `buffers` feature enables that feature, so feature unification compiles `seal_record`, `mint::mint` and `set_written` into lb, storage and object-io.<br>**Change.** §3.5 gains a row and INV-WS-40 a clause: those three entry points are named only in `nv-stx-transport` and in the kernel's `resources::buffers` module, in any target. `check-layers` enforces this with `buffer_seal_violations` over `BUFFER_SEALED_SITES`, for walked files and for `include!`/`#[path]` targets alike. CT-WS-66.<br>`SEAM_VERSION` and every SEAM-01 schema header move to 0.56. No [ARCH] statement or OD changed |
| 0.57 | 4 November 2026 | Changelog fragments, generated Changelog blocks and derived version stamps (lane nv-stx5; owner lane nv-stx, rulings R1-R5 and the plan-check amendments of 4 November 2026; train half lane nv-stx4; the XO's consistent-prefix endorsement). A seam change adds one fragment `PLANS/architecture/seams/changelog/SEAM-NN/<version>-<slug>.md` (one row) and never edits a derived region; `schemas/workspace/seam-derived.toml` lists the regions with a closed kind set (never a wire or format version); `check-seams` enforces a consistent prefix, checks the stamped view and refuses a literal pinning a document version; `cargo xtask seam-stamp` (§3.21, with `--check`, `--porcelain`, `--patch`, `--derived-edits`) is the one writer, in the build train's post-merge stamp PR (by hand at the XO's call until the train's stamp step is enabled: SEAM-10 and SEAM-19 decouplings plus a full-ci dry run); `package-core` refuses pending fragments and drift, and `dist` refuses drift and only reports pending fragments; a pure stamp (only captured version or digest values changed) needs no verification manifest. `seam-changelog --migrate` turned the 26 hand-written Changelog sections into 556 fragments (555 entries; SEAM-16's joined 0.3 row split) against the pinned commit f15249f0b1cda1c73d79a64b71f98802a848142f, verified by `--verify` (every entry's normalized text in exactly one fragment; the block regenerates byte-identically): SEAM-01's 0.46 row moved into numeric order, SEAM-16's 0.18 row joined with `<br>`, SEAM-17's unversioned 31 October entry takes 0.1, the bullet changelogs of SEAM-03, -17, -19 and -25 became rows, and a `\|` escapes each pipe inside a code span. The migration patch was applied once with the skill gate off, under the operator's one-command GO. At the freeze (rebased onto main b0a872b8), the 16 entries main had added since f15249f0 became fragments with Write, their text taken from `--migrate --patch` on the pre-migration rebase (nothing applied), and rows with Edit: 572 fragments plus this one, verified by `--verify b0a872b8 --allow-extra` this fragment. New INV-WS-63, CT-WS-68, CT-WS-69 and CT-WS-70; INV-WS-47, CT-WS-16, CT-WS-41 and the §13 version row amended; the dcbor and nvidia unit tests compare with `SEAM_VERSION` instead of a literal |
<!-- nv-stx:seam-changelog end -->
