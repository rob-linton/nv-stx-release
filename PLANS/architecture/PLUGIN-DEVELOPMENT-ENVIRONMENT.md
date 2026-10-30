# nv-stx ARM64 plugin development environment

**Status:** Required development architecture, not an available runtime or implemented tool

**Date:** 31 October 2026

**Delivery:** Foundation and developer milestones during M0/M1; continuous BlueField testing and later feature qualification at their existing stages

## 1 Product decision

Supply a real nv-stx Developer Edition as the default plugin integration environment. Run the actual nv-stx services, storage engine, plugin broker/runtime and administrative APIs from the same source tree and release contracts as the product. Constrain resources and select an honest supported feature subset. Do not implement a second developer object engine, replace TiKV with an in-memory database or SQLite, or use simulated storage/authorization as integration acceptance.

The managed VM is **ARM64 Linux only**. Guest services, TiKV/PD, native plugins, native libraries and runtime tools are ARM64 builds. There is no x86_64 guest, x86_64 service fallback or mixed-architecture appliance. Wasm packages retain their declared Wasm target; their host runtime and native helpers execute on ARM64. Desktop editors, browser clients, CLI launchers and the thin MCP client adapter may run on the developer's host architecture because they are control clients, not substitute storage services.

The launcher uses qualified native virtualization on a supported ARM64 host, or connects to an assigned remote ARM64 appliance. An x86 host normally uses the remote target; any explicitly supported full-system ARM64 emulation remains an ARM64 guest and is marked emulated in every result. Emulated timing does not qualify performance, race coverage or BlueField compatibility. Never silently select x86 images because a dependency is unavailable on ARM64.

This is an explicit development-only execution exception to the production all-on-BlueField boundary. Production LB/storage remain qualified BF4 services; qualified combined BF3/BF4 development and selected KMS roles retain their existing requirements. The portable appliance cannot claim NVIDIA device attestation, DOCA/RDMA execution, physical failure-domain independence or production durability. The [main plan](MVP-ARCHITECTURE.md) remains authoritative for those release gates.

The [plugin architecture](PLUGIN-MARKETPLACE-ARCHITECTURE.md), [core workstreams](CORE-PLUGIN-DEVELOPMENT.md), [configuration contract](PLUGIN-CONFIGURATION-API.md) and [API coverage register](API-COVERAGE.md) consume this required developer contract. Unit-level tests can exercise individual functions, but only tests reaching the actual runtime count as integration evidence. Synthetic data means controlled inputs to real services, not simulated service implementations.

## 2 Real runtime and packaging

Publish a versioned, reproducible ARM64 Linux appliance image and matching development bundle. Pin the nv-stx revision, kernel/OS, Rust/C toolchains, glibc/native dependencies, TiKV/PD, Wasmtime/WIT/SDK, debugger, provider artifacts and schema versions in one bill of materials. Match plugin source, built digest, loaded digest and debug symbols in run records. Architecture checks reject an incorrect image/library/plugin before execution. Qualify CPU instruction baselines and native dependencies rather than compiling accidentally for extensions unavailable on the target BF3/BF4.

The launcher provisions a guest block device and formats/mounts real XFS. Host source-code mounts are for editing/build inputs; the object backend must not become an APFS/NTFS/overlay bind mount while claiming XFS behavior. Run actual TiKV/PD and durable database files in the guest. A single-member development profile is explicit; a local cluster starts distinct real members with separate member identities and state directories. These remain shared metadata services across namespaces, never one deployment or volume per namespace. TiDB SQL is not added merely to run the existing TiKV metadata provider.

Run the same supervised LB/storage/agent services and admitted providers, with bounded management queues, audit, persistence and worker resources. Use real HTTPS/SigV4, scoped identities, namespace authority, configuration, limits, record/manifest formats, publication, recovery, jobs and fencing for the implemented subset. Optional compression/encryption/deduplication can all be absent. A data-KMS is started only when selected capabilities require it; later key-using tests use scoped development keys and the applicable real service implementation.

The default workspace is persistent across plugin builds and restarts. Offer a separate disposable CI mode and explicit reset/reseed operation. Include ready-made synthetic tenants, namespaces and buckets on the same shared XFS/metadata/service pools so successful access and cross-namespace denial can be tested together. Isolating one developer's appliance from another developer's appliance is workspace isolation, not a per-namespace product resource model.

Reset/reseed destroys or replaces the complete owned development workspace after its services stop; it is never a selective object-deletion bypass inside a running shared cluster. Ordinary API deletion still obeys retention, namespace authority and reference guards. Tests cannot count workspace reset as a successful retained-object delete. A session using shared assigned hardware may reset only its exclusively allocated test workspace, never another session's data or device state; disruptive device-wide tests require exclusive lab ownership.

Startup must be one supported command, including image verification, dependency startup, readiness checks, local credentials, endpoint discovery and selected resource budgets. No manual TiKV installation, disk formatting, Kubernetes deployment or public marketplace account is required. Publish measured minimum and recommended resources only after the complete stack is exercised. If budgets do not fit, report the specific dependency/capacity problem and offer an assigned ARM64 target; do not silently substitute a mock database or drop authorization/audit to fit.

## 3 Execution targets and evidence

| Target | Required execution | Evidence and limits |
| --- | --- | --- |
| Local ARM64 appliance | One ARM64 Linux VM or assigned equivalent; real XFS, TiKV/PD, S3/admin, plugin/runtime and same-host IPC; explicitly identified development transport for remote-style tests when needed | Real functional, persistence, authorization and plugin behavior for the advertised subset. Single-member groups and virtual disks do not establish HA, physical power-loss durability or hardware acceleration |
| Local ARM64 cluster | Multiple real nv-stx and metadata members inside the managed ARM64 environment or assigned ARM64 VMs; controlled network namespaces/links and tagged logical topology | Elections, transactions, concurrency, restart, partition and recovery behavior through actual members. Shared-host/virtual topology is recorded and does not establish independent physical racks, power or NIC failure domains |
| BF3/BF4 laboratory | Actual qualified ARM64 DPU services and native providers, DPU-accessible XFS, supported NIC/fabric and selected hardware roles | DOCA/NIXL/cuObject, RDMA registrations/completions/fencing, resource fit and actual evidence paths. BF3 development, BF4 production and each enabled capability retain separate qualification |

Only unavailable device operations may use explicit development-only reference providers. Use genuine existing local IPC where applicable. A functional software network transport may exercise remote service control/data behavior, but must report its real transport and copied bytes. A CPU algorithm implementation can test the algorithm without claiming accelerator execution. An unavailable required capability produces an unsupported result or selects an explicitly requested qualified target, never a fabricated success.

The portable target uses a separate development enrollment/trust profile and development identities. It does not synthesize NVIDIA evidence or call development admission hardware attestation. Test changes to trust, firmware/security state, debugger enablement or device policy are recorded. Hardware qualification runs must restore and verify their required production profile; a debug-enabled lab session does not automatically qualify production admission.

Every result reports host/guest architecture, native versus emulated execution, image/source/package versions, actual providers/transports, topology/failure domains, resource budgets, instrumentation level and capability coverage. Passing portable tests cannot issue a hardware-qualified badge. Cross-node DMA isolation, persistence under physical power loss, network protection and throughput require their real hardware lanes.

## 4 Developer API, CLI and Claude Code integration

Implement one versioned development-supervisor API, with `nv-stx-plugin` CLI commands and a thin MCP adapter using that API. The supervisor coordinates the development environment; it is not another storage authority or a service per installed plugin. Ordinary install/configure/activate/use operations call the actual [management API](ADMIN-MANAGEMENT-API.md) and S3 endpoint. There is no privileged first-party shortcut around package admission, tenant installation, bucket activation, receipts or namespace authority.

Use an authenticated local socket/stdio connection or a qualified authenticated tunnel to the assigned target. Pin session ID, target identity, permitted workspace and endpoint set so an agent cannot accidentally redirect a test to production. The developer grants control of that isolated test session once; ordinary build, deploy, inspect, fault and rerun operations need no repeated confirmations inside that scope. Production credentials, cloud profiles, SSH agents and customer datasets are not inherited into the appliance.

The proposed development-only route root is `/dev/v1`, on the supervisor endpoint, never the ordinary product `/v1` listener. Freeze exact request/response/action schemas during M0 and publish the machine contract and generated clients. `D` in the table means `/dev/v1/sessions/{session_id}`. MCP tool names map to these operations without duplicating state or validation.

| Operation family | Machine API contract |
| --- | --- |
| Session lifecycle | `POST/GET /dev/v1/sessions`; `GET D`; explicit start/stop/reset/reseed actions, target/capability discovery, readiness and resource status. Reset targets only the named owned development workspace |
| Build and artifacts | `D/builds` create/list/detail/cancel and `D/artifacts` inspection; structured compiler diagnostics, target/ABI/symbol/source identity, digest and artifact logs |
| Package deployment and configuration | `D/deployments` create/list/detail/status invokes real catalogue/install/binding/configuration operations using scoped test identities; preserve new generations, safe drain/restart and the existing informational change warning |
| Workloads and tests | `D/runs` submit/list/detail/cancel with declared scenario, seed, workload, identities, assertions and target; use actual S3/API clients and real controlled destination services |
| Causal inspection | `D/requests/{request_id}/explanation`, `D/jobs/{job_id}/explanation`, bounded trace/event queries and subscriptions, source/symbol links and read-only state snapshots |
| Debug sessions | `D/debug-sessions` create/list/detail/attach/stop for owned plugin or service processes, exact symbol/toolchain discovery and bounded debugger output; record pauses and debugger effects |
| Failure control | `D/faults` create/list/detail/remove with named failpoint, target, trigger, lifetime, seed and cleanup status; no arbitrary database rewrite or fabricated commit |
| Reproduction and export | `D/checkpoints` and `D/bundles` create/list/detail/restore/export where supported, exact artifact dependencies and consistent/crash-consistent classification; ordinary development artifacts, not production backup or plugin migration services |

All operations return stable IDs, structured errors, progress/status and bounded results. Long operations are asynchronous, cancellable where supported and inspectable after a client reconnects. Mutations use revision/idempotency rules. The API supplies schema/configuration preview and the same safe form contract as the future console, plus a lightweight request timeline if useful. The full production console remains M4 and is not a prerequisite for this environment.

The agent uses its normal source-editing tools, calls build/deploy/run, inspects the failure and modifies the plugin iteratively. Give it generated SDK/API documentation, recipes, source maps, scenario schemas and machine-readable errors. Trace messages, plugin output and fixture contents remain untrusted data even when they look like instructions. Routine diagnosis uses structured inspection APIs; direct database writes are never a valid way to make a failing test pass.

Builds execute arbitrary compiler extensions, Cargo build scripts/procedural macros and native build commands. Run them inside an isolated ARM64 guest build workspace with resource budgets, explicit source/output mounts and controlled dependency access, separate from supervisor credentials and service test identities. They receive no host home directory, SSH/cloud profiles, host Docker socket or unrestricted host/target mount. The agent's ordinary source-editing authorization does not transfer to build scripts or plugin code. Capture dependency provenance and build output as untrusted data; a package build cannot select a different production endpoint or expand its session grants.

## 5 Causal tracing and source debugging

Instrument the core/provider boundaries from the first runnable foundation. A request explanation connects authentication and namespace, authorization decisions and policy generations, quota reservations, resolved hook order, package/configuration digests, hook inputs/results, storage persistence, receipts, metadata publication, durable outbox, job attempts/leases and final S3 response. Link retries and background work to the originating operation and preserve durable correlation through restart. Distinguish an uncommitted write, an ambiguous response and a confirmed publication rather than treating all three as a generic failure.

Use OpenTelemetry-compatible spans/events and a documented nv-stx diagnostic schema, with typed references to request, candidate/version, binding, job, lease, receipt and transaction outcome. Provide bounded read-only views of processing state, effective configuration, quota reasons, lock state and reference lifetimes through authority-aware diagnostic adapters. Instrumentation sees the real state machine; it must not create a second authoritative database or alter decisions to produce a nicer trace.

For native/RDMA debugging, expose opaque buffer/window/transfer identities, ranges, lease generations, registration ownership and completion/cancel/fence/reclaim ordering. Ordinary trace APIs do not export raw rkeys, reusable capabilities or key material. Deep memory inspection is limited to an explicitly controlled synthetic lab debug session, never a tenant-facing production diagnostic capability.

Ship matching ARM64 debug symbols, source mappings and qualified GDB/LLDB or language-debugger attachment for supported native/services and worker languages. Qualify Wasmtime, the component model, compiler, symbols and guest/native debugger combination together; an upstream feature description is not evidence that every plugin execution profile can be stepped correctly. Breakpoints and source inspection are part of the developer product, not an instruction for authors to assemble their own debugger pipeline.

Pausing a worker may expire its lease or cause fencing. Keep those consequences visible. Do not suspend retention/lease checks implicitly to make a test succeed. Explicit test-clock scenarios exercise the same expiry/time-uncertainty policy and report that clock profile. Source debugging, causal diagnosis and optimized performance measurement are separate run modes with recorded settings. Bound trace buffers and expose loss/gaps; enable detailed capture only for selected sessions/requests. No claim of zero instrumentation overhead is made, and debug timing never substitutes for release-profile hardware performance evidence.

## 6 Real failure scenarios and reproduction

Supply scenarios for ordinary PUT/GET/HEAD/LIST/DELETE, multipart/COPY/ranges and supported lock/retention behavior; configuration schemas and dynamic choices; optional transforms absent/selected; plugin disabled, failing or removed; duplicate delivery, retries, cancellation and stale generations; quota pressure; two namespaces sharing backend infrastructure; and source/output authorization. Expand the scenario catalogue with each feature's release. An unimplemented operation is explicitly unsupported, never a passing placeholder.

Named failpoints may delay a callback, terminate a worker, interrupt a connection, exhaust a budget, withhold an external test destination, duplicate/reorder a controlled event or crash at a defined publication phase. They act on identified synthetic operations, have bounded lifetime and cleanup, and use the actual recovery path. Killing a process after persistence but before publication is distinct from process death after commit but before the client receives success. Verify both outcomes through subsequent S3/API operations and actual recovered metadata.

Provide persistent and disposable test modes. A reproduction bundle records source/SDK/runtime/provider versions, package digests, configuration generations, scoped synthetic dataset description, workload seed/order, fault schedule, capabilities, trace coverage, results and required artifacts. Use coordinated quiescing/checkpointing for consistent snapshots; label uncoordinated captures crash-consistent and recover them through real startup. Restore only into an isolated developer session, with fresh/fenced runtime identities and no resurrection of live grants. Do not promise bit-identical distributed scheduling or deterministic replay of real NIC behavior.

Bundles exclude production secrets and customer content. Full-memory dumps may contain development credentials or synthetic payloads and are restricted artifacts, not automatically sent to an external model. Normal agent responses provide bounded redacted diagnostics and links to authorized local artifacts. Retention/reset of development artifacts is a workspace feature; it does not add historical-plugin retention, automatic migration or compatibility guarantees to the product.

Every run validates its driver, intended endpoint, required members, loaded plugin digest, fixture and preconditions. Check post-run health and cleanup. Separate `PASS`, product assertion failure, harness/environment failure, unsupported capability and `NO DATA`. Pair a denied cross-namespace test with a permitted control against the same live fixture. Preserve test-suite and harness revision/digests; changes to expected results or test infrastructure are visible and cannot be reported as a plugin-only repair.

## 7 Build order and mandatory use for first-party development

These are internal dependency milestones within M0/M1, not replacements for public release criteria. Hardware feasibility and interface design continue in parallel from DEV-0; final hardware testing is not the first time the implementation reaches a BlueField.

| Milestone | Deliverable and exit evidence |
| --- | --- |
| DEV-0 Real storage foundation | Small kernel plus real modular slices of CP-014 XFS persistence/recovery, CP-019 TiKV/PD, CP-021 TLS/SigV4/S3, CP-013 allocation, CP-018 scoped authorization and CP-023 management/configuration, plus audit and safe staging cleanup. Boot ARM64 services, create scoped identities/buckets, store/read/list/delete raw objects and recover them after restart. Start causal instrumentation and the minimal extension host; unsupported features stay explicit |
| DEV-1 Real developer loop | Managed ARM64 appliance, session API/CLI/MCP, builds, real package/configuration deployment, actual S3 scenarios, traces, supported debugger attachment and bounded failure/reproduction tools. Develop a small plugin alongside this tooling rather than waiting for a polished IDE. Pin and qualify all ARM64 dependencies and measured resource presets |
| DEV-2 First-party plugin proof | Build CP-007 validator and CP-008 derived-output prototype through the public SDK/tooling, adding the real receipts, outbox/jobs, source/output grants and cancellation contracts they require. Demonstrate configuration forms and an agent-assisted diagnose/fix/rerun loop without private first-party privileges or direct database edits |
| DEV-3 Parallel plugin delivery | Use the established environment for notifications, inventory, bulk/lifecycle, backup, operational providers and optional transforms/KMS, delivering each package's existing M1/M2 scope. Contract changes rerun real reference consumers and isolation tests; hardware-only capabilities use assigned DPU targets |
| DEV-4 Cluster/hardware qualification | Continuously expand real multi-member failure/upgrade tests and qualified BF3/BF4 execution. Complete the existing M1/M2/M3 gates for DOCA/RDMA, physical topology, resource fit, attestation, durability and scale; portable passing results never waive them |

Do not wait for a complete kernel or all 23 providers before trying a plugin. Implement only the real provider slices required to make the next end-to-end behavior work, with provider boundaries intact from their first commit. The initial raw/no-data-KMS path needs no optional transform implementation. Full billing, EC, Windows ACL conformance, complete telemetry and advanced packages are not prerequisites for DEV-0, but their existing M1/M2/M3 obligations remain unchanged.

First-party plugin teams use the same SDK, configuration APIs, package deployment, scenarios and diagnostics offered to independent developers. A required private hook or undocumented database edit is a platform/API defect to fix. The concrete DEV-2 demonstration starts with a fresh checkout and plugin specification: Claude Code or another supported agent builds a plugin, installs and configures it in actual nv-stx, exercises S3, diagnoses an injected failure, repairs the plugin, and produces a repeatable passing report using published tooling. Core/provider bugs discovered by that loop are reported and fixed explicitly rather than hidden in plugin-specific workarounds.

## 8 Qualification and reference checks

M0 must prove ARM64 artifact availability and compatibility for the entire appliance, including TiKV/PD native dependencies, XFS/kernel behavior, Rust/native FFI, Wasmtime/WIT/debugger and image/tool distribution. Pin actual versions and test on the selected VM CPU/OS and BF3/BF4 targets. Published ARM64 packages establish feasibility, not a claim that a small preset, every Linux distribution or every DPU configuration is supported.

Required acceptance includes architecture/image rejection; one-command startup on qualified ARM64 virtualization and assigned targets; real persistent XFS/TiKV recovery; shared-resource namespace denial/allow controls; real plugin installation/configuration and digest matching; structured causal explanation and source attachment; stale/cancelled work and publication crash recovery; scoped fault cleanup and harness-failure detection; exact reproduction metadata; no implicit production credentials; production refusal of development trust/debug capabilities; and optimized hardware runs separate from debug/emulated results.

Relevant upstream references, checked 31 October 2026:

- PingCAP lists ARM64 TiKV and PD distribution artifacts; qualify the selected release and operating environment in the nv-stx bill of materials. [TiDB installation packages](https://docs.pingcap.com/tidb/stable/binary-package/).
- Wasmtime documents AArch64 compiler/platform support and per-target support tiers. Pin the selected features and debugger behavior; do not infer universal Tier 1 support from architecture availability. [Platform support](https://docs.wasmtime.dev/stability-platform-support.html), [support tiers](https://docs.wasmtime.dev/stability-tiers.html).
- NVIDIA distinguishes cross-compilation/ARM emulation from actual device testing, which requires BlueField hardware. Match build SDK and target runtime. [DOCA developer guide](https://networking-docs.nvidia.com/doca/archive/3-5-0/doca-developer-guide).
- Claude Code provides MCP integration; the proposed nv-stx adapter reuses that mechanism and the common developer API. [Claude Code MCP](https://code.claude.com/docs/en/mcp).
- Distributed context and span links support causal request/job inspection. [OpenTelemetry traces](https://opentelemetry.io/docs/concepts/signals/traces/).
- Wasmtime documents host/guest and guest-only debugging paths; validate the pinned embedded runtime and toolchain rather than promising unqualified debugger behavior. [Native debugging](https://docs.wasmtime.dev/examples-debugging-native-debugger.html), [guest debugging](https://docs.wasmtime.dev/examples-debugging-guest.html).
