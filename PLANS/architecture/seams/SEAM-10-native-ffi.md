# SEAM-10 NVIDIA native adapter C ABI

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-10 / native-ffi / FFI |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 2 November 2026 (0.5, 0.6); 1 November 2026 (0.3; 0.2 the same day); first draft 31 October 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-native-ffi/SKILL.md` |
| nv-stx services and tools involved | **Loads the shim (consumers):** `nv-stx-storage` (in-process trusted providers CP-010 decompression, CP-011 AES-GCM, CP-012 EC, CP-015 NIXL/cuObject/DOCA transfer) and `nv-stx-lb` (CP-015 relay windows for remote RDMA). **Optional, gated consumer:** `nv-stx-kms` (DOCA AES-GCM/SHA/PKA only after qualification, OD-FFI-12). **Must never load it (enforcers and projectors):** `nv-stx-agent` with its built-in management host (projects capability reports on node `/accelerators` and `S/transport-profiles`, verifies the shim artifact during package admission), `nv-stx-console` (name: [PROPOSED] decision, named by product owner 31 Oct 2026; carries the signed shim artifact and qualification rows, never executes it), `nv-stx-verifier` (name: [PROPOSED] decision, named by product owner 31 Oct 2026; treats capability reports as runtime observations, never device evidence), the extension host and ordinary isolated plugin workers (broker-mediated `request_native_operation` only; qualified native processing workers are an M2 profile, OD-FFI-10), `nv-stxctl` (displays capability and diagnostics), `nv-stx-plugin` (pack rejects C/C++ worker packages and undeclared FFI), `tools/pdk-mcp` (RDMA diagnostic views). **Third parties:** NVIDIA DOCA SDK libraries, cuObject server library, NIXL and its UCX backend, Linux kernel RDMA/driver stack |
| Owning crates | `native/nvidia-shim/` (C/C++ shim, C header, CMake build, vendor pins), `crates/nv-stx-nvidia-sys/` (raw generated bindings, loader), `crates/nv-stx-nvidia/` (safe wrappers, capability discovery, ownership tracking) |
| Consuming crates/services | `providers/cp-015-nvidia-transport/`; `providers/cp-010-compression/`, `providers/cp-011-crypto-at-rest/`, `providers/cp-012-ec/` (directory names from SEAM-01 §3.1; engine access through CP-015 per OD-FFI-17); `crates/nv-stx-transport/` (through CP-015, never directly); `crates/nv-stx-errors/` (status mapping); `crates/nv-stx-telemetry/` (counters); `services/nv-stx-storage/`, `services/nv-stx-lb/`; optionally `services/nv-stx-kms/` (M2+, OD-FFI-12); `crates/nv-stx-testkit/` (null backend fixtures) |
| Machine-readable schemas | `schemas/ffi/capability-report.v1.schema.json`, `schemas/errors/nvstx-shim-status.v1.json` (status table and SEAM-20 mapping) |
| Planned schemas (created with the code that first needs them) | `schemas/ffi/nvstx-shim-abi.v1.layout.json` (struct sizes/offsets golden), `schemas/ffi/vendor-pins.v1.schema.json`, `schemas/ffi/export-envelope.v1.layout.json`, `schemas/ffi/debug-snapshot.v1.layout.json`, `schemas/errors/ffi.v1.toml` (FFI-domain nv-stx codes, domain `0x0A`, SEAM-20 §3.4), all to be created, the C header `native/nvidia-shim/include/nvstx_nvidia_shim.h` is itself the normative ABI text |
| Architecture sources | MVP §1 (L10, L48), §2 (L52-L76), §3 (L155, L162, L166, L183-L191, L212-L214, L230-L234, L240, L250-L254, L262, L272), §4 (L284-L310, L333, L337), §6 (L421, L428-L430), §8 (L582), §9 (L593, L597, L605, L609), §10 (L617, L635, L639, L686-L700, L712), §11 (L770), §12 (L923-L958), §15 (L1079), §16 (L1087-L1093, L1107, L1127, L1165), §18 (L1229, L1235, L1270, L1299, L1313, L1333, L1360-L1362), §19 (L1408), §20 (L1446-L1448, L1460, L1472, L1500-L1526, L1540-L1542), §21 (L1556-L1584), §22 (L1593, L1620), §23 (L1682, L1690, L1696, L1760); MKT intro (L15), §2 (L64, L68), §3 (L74, L80), §5 (L175-L188), §8 (L275), §9 (L336, L388-L444), §12 (L596-L616), §13 (L661), §16 (L728), §17 (L741, L776); CPD (L15, L19, L27, L63, L145, L150-L155, L165, L173-L181, L242); PDE §2 (L23, L41-L45), §5 (L103-L123), §7 (L139-L155); DIST §1 (L11-L23), §2.1 (L51, L63); ADMIN §5.2 (L196), §9.3 (L302, L307), §9.5 (L336-L344), §9.7 (L358-L368), §10 (L376); PCFG §7 (L193, L213); COV (L22, L34, L52, L112, L115, L135, L143, L146); CONF (L23, L54, L65, L132, L136, L195, L198, L262, L302-L314, L417, L435, L487, L489, L557, L599); NVI §1-§6 (L9-L13, L95-L107, L138, L156-L158, L166, L171, L179); FPC §5 (L96-L98), §8 (L172); FUTURE-AI-DATA-CENTER-PLAN §10 (L153); CHECK (L29, L37, L88, L202-L213, L253) |

## 1 Purpose and boundary

nv-stx is Rust, but the NVIDIA libraries it depends on are C (DOCA) and C++ (cuObject server, NIXL). The architecture
requires "a small, isolated C/C++ adapter for NVIDIA libraries" [ARCH] (MVP §1 L10) that exposes "stable C functions and
opaque handles from C++ to Rust, using explicit ownership of registered regions, channel handles, completion queues and
cancellation" [ARCH] (MVP §4 L292), described in the service table as the "Trusted native accelerator adapter pool: C ABI
boundary around DOCA, cuObject C++ APIs, and selected NIXL APIs; namespace-scoped active buffers and completion ownership,
with safe reuse" [ARCH] (MVP §3 L166).

This seam is that boundary. It defines:

- the C header and binary interface of `native/nvidia-shim` (types, layout rules, handles, status codes, the function
  table, the operation catalogue, the completion record);
- ownership and lifetime of registered regions, tasks, engines, keys and peers *at the ABI level*, including the
  "device will never touch this memory again" signal that the Rust buffer broker relies on;
- the failure contract: `noexcept` wrappers, exception translation, the no-unwind rule, fail-stop and fencing;
- Rust bindings (`nv-stx-nvidia-sys`), safe wrappers (`nv-stx-nvidia`) and the `// SAFETY:` convention;
- pinned vendor headers and versions, how the shim is built (CMake, bindgen, `cc` layout probe), and how it is loaded;
- capability and task-limit discovery when a consuming provider activates, and the capability report it produces;
- sanitizer, fuzzing and fault-injection obligations.

**What crosses the seam:** fixed-layout C structs passed by pointer for the duration of one call; 64-bit generational
handle values; addresses of broker-owned memory passed once at registration; opaque byte blobs (NIXL peer metadata,
exported region descriptors, cuObject tokens) that the shim validates and Rust never interprets; status codes and
bounded error detail. Payload bytes never cross as function arguments; they are reached through registered regions.

**Explicit non-goals (owned elsewhere):**

| Topic | Owner |
|---|---|
| Which buffer is allocated, granted, cleared, relabelled and reissued to whom; `RegisteredBufferLease`/`TransferBroker`; transport selection; descriptor windows and segmentation; "no silent TCP fallback" | SEAM-09 data-transport (TR) |
| Crate layering DAG, workspace `unsafe` policy per crate, toolchain pin, target triple, lints configuration | SEAM-01 workspace-crates (WS) |
| Error taxonomy, S3/HTTP mapping and retry classes for the statuses defined here | SEAM-20 errors-retries (ERR) |
| Provider ABI for independently loaded providers in general, package manifests, privilege classes, `request_native_operation` RPC | SEAM-16 plugin-extension (EXT) |
| Packaging, systemd units, `LimitMEMLOCK`, hugepage configuration, resource presets | SEAM-19 deployment-runtime (DEP) |
| Registered-memory and accelerator-queue budgets, admission of fitting profiles | SEAM-21 admission-quotas (ADM) |
| `SoftwareIntegrationDescriptor`, compatibility/qualification matrix, platform service ownership, `PlatformLifecycleAdapter` | SEAM-26 nvidia-platform (NVP) |
| Record framing, codec and representation tags, EC fragment layout on disk | SEAM-04 persistence-format (PF) |
| Nonce uniqueness, DEK lifecycle, which key a record uses | SEAM-15 key-provider (KEY), SEAM-22 kms-service (KMS) |
| Device evidence (SPDM/BMC), admission results | SEAM-13 service-identity (ID) |
| Metric names, trace propagation format | SEAM-18 telemetry-audit (TEL) |
| `/accelerators`, `S/transport-profiles`, `S/qualification-manifests` routes | SEAM-17 management-api (MGT) |
| Optional NVIDIA *service* adapters NVI-01..NVI-16 (Sentry/Tower/OpenShell, Argus/App Shield, DPF, DTS/Flow Inspector, SNAP, DMS, BMC/Redfish, device attestation, UROM, Memos/CMX cache adapters). Their boundaries are reserved now and shipped only at qualified profile gates [ARCH] (MVP §2 L76; §20 L1542; FPC §5 L98). ABI v1 defines no engine for any of them [PROPOSED]; adding one is a §5 minor bump | SEAM-26 nvidia-platform (NVP) |

Disk access is not part of this seam: "Disk access remains Linux/XFS I/O even when submitted through the native adapter.
There is no claim that DOCA directly implements XFS" [ARCH] (MVP §3 L155). The shim exposes no filesystem operation
[PROPOSED]; CP-014 issues XFS I/O from Rust through ordinary Linux interfaces (SEAM-04). DOCA/NIXL/cuObject are
qualified through the current buffer, storage and cache interfaces, with no independent raw-device path or extra
mandatory storage engine [ARCH] (CPD §4 L181). The planned nv-stx interface names used in this document
(`RegisteredBufferLease`, `TransferBroker`, `SoftwareIntegrationDescriptor`, `PlatformLifecycleAdapter` and the
`nvstx_*` C names) are nv-stx designs, not NVIDIA API names [ARCH] (MVP §20 L1540; MKT intro L15; NVI §1 L13).

## 2 Parties and responsibilities

| Party | Role | Must | Must not |
|---|---|---|---|
| `native/nvidia-shim` (C/C++) | Implements the C ABI over DOCA, cuObject server and NIXL | Catch every exception in `noexcept` wrappers and return bounded status [ARCH] (MVP §4 L292); validate every argument and bound again inside the shim [PROPOSED]; compile against pinned vendor headers [ARCH] (MVP §4 L292); emit exactly one completion per accepted task [PROPOSED]; set `QUIESCED` only when the device can no longer access the task's memory [PROPOSED] | Call into Rust; run unbounded work in vendor completion callbacks [ARCH] (MKT §12 L610); allocate payload memory; expose a filesystem operation; scan networks or initialize on load [ARCH] (NVI §3 L138) |
| `crates/nv-stx-nvidia-sys` | Generated `#[repr(C)]` types, function-table struct, loader | Match the header layout byte for byte (golden test) [PROPOSED]; load only an admitted, digest-verified artifact [ARCH] (MVP §20 L1448) | Contain logic beyond loading and layout assertions; be a dependency of any crate other than `nv-stx-nvidia` [PROPOSED] |
| `crates/nv-stx-nvidia` | Safe Rust API, ownership tracking, capability discovery, status translation | Validate bounds before every native call [ARCH] (MVP §4 L294); keep memory alive until quiescence [ARCH] (MVP §4 L294); quarantine on unproven fence [PROPOSED]; document every `unsafe` block [ARCH] (MVP §4 L292) | Expose raw pointers, handles or export blobs in its public API outside the `cp-015`/provider-private surface [ARCH] (MVP §4 L337); free memory on `Drop` while device-owned |
| `nv-stx-storage` | Hosts trusted data-path providers that use the shim (CP-010/011/012/015) | Load the shim only when an admitted profile activates one of those providers [PROPOSED], following the rule that optional native providers stay unloaded until an admitted operation needs them [ARCH] (MVP §3 L187); include native queues and registered buffers in its admitted budget [ARCH] (MVP §3 L234) | Load it at service start when no such provider is active (DEV-0 raw storage runs without it, PDE §7 L145); let an ordinary sandboxed plugin worker reach it |
| `nv-stx-lb` | Uses CP-015 for registered relay windows and NIXL RDMA; coordinates cuObject control/completion [ARCH] (MVP §3 L162; §12 L923, L946-L949) | Load the shim only when the remote-RDMA profile is admitted [PROPOSED]; keep relay windows exclusive per namespace with fenced, cleared reassignment [ARCH] (MVP §12 L952) | Link the cuObject server library unless OD-FFI-06 decides otherwise [PROPOSED]; cache raw client tokens as placement hints [ARCH] (MVP §12 L952); forward them to any process other than the selected worker [PROPOSED] |
| `nv-stx-kms` | Optional consumer of DOCA AES-GCM/SHA/PKA [ARCH] (MVP §10 L690-L691) | Keep a qualified Arm software implementation [ARCH] (MVP §10 L696); apply the same native conventions to any HSM shim (§3.20) | Depend on the shim for availability; treat acceleration as key custody [ARCH] (MVP §10 L690) |
| `nv-stx-agent` + built-in management host | Package admission for the shim artifact; projection of capability reports to node `/accelerators` and `S/transport-profiles` [ARCH] (ADMIN §9.3 L302) | Verify artifact digest, target ABI and declared vendor dependencies before install [ARCH] (ADMIN §5.2 L196); report `not_discovered` when no consuming service is running [PROPOSED] | Link `nv-stx-nvidia-sys`, load vendor libraries or run DOCA discovery [ARCH] (MVP §3 L183, L189; ADMIN §9.7 L368); native providers run outside the host supervisor's failure boundary [ARCH] (MKT §3 L74; DIST §1 L23) |
| `nv-stx-console` (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Distributes the signed shim artifact as a declared native dependency; stores qualification rows | Carry the artifact and its vendor-pins manifest unchanged; advertise a matrix row as qualified only with linked evidence [ARCH] (NVI §6 L166) | Execute or load native code; forward vendor commands [ARCH] (ADMIN §9.3 L307) |
| `nv-stx-verifier` (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Device admission | Keep shim capability reports in the "runtime observation" claim class [ARCH] (MVP §3 L262) | Accept a capability report as hardware-measured evidence |
| Extension host (`crates/nv-stx-extension`) and plugin workers | Broker-mediated native operations | Translate `host.request_native_operation(approved_operation, opaque_handles)` into shim operations inside the trusted service [ARCH] (MKT §9 L409); keep mapping, device context and outstanding work of any qualified native processing worker under broker lifetime/control [ARCH] (MVP §20 L1521) | Give an ordinary sandboxed worker shim handles, host pointers, raw registration keys or another namespace's buffers [ARCH] (CPD §4 L165); let an opaque handle reveal a native address [ARCH] (MKT §9 L412); give any worker or remote peer an rkey/map that also grants another namespace's active memory [ARCH] (MVP §6 L430) |
| `nv-stxctl` | Displays `/accelerators`, transport profiles and diagnostics | Show `unsupported`, `present_unqualified` and simulated states verbatim [ARCH] (MVP §3 L254) | Link the shim or probe devices itself |
| `nv-stx-plugin` (PDK CLI) | Build and pack | Reject C/C++ plugin-owned worker packages and undeclared unsafe/FFI; admit a Rust worker only with declared, separately qualified native dependencies [ARCH] (MKT §17 L741; MVP §18 L1362; PDE §5 L103); run the SDK CI recipe's unsafe/FFI declaration checks and SBOM [ARCH] (MKT §13 L661) | Ship the shim inside a plugin package [PROPOSED] (the shim is a system-qualified platform dependency, DIST §1 L13) |
| `tools/pdk-mcp` | Agent access to development diagnostics | Expose buffer/window/transfer identity, ranges, registration ownership and completion/cancel/fence/reclaim ordering from the shim debug snapshot [ARCH] (PDE §5 L123) | Expose addresses or key bytes outside development mode |
| NVIDIA DOCA | Device contexts, memory registration, EC, decompression, AES-GCM, DMA, RDMA [ARCH] (MVP §2 L58); vendor libraries execute bounded operations only inside admitted native providers [ARCH] (NVI §1 L9) | Be pinned to a tested SDK and firmware combination [ARCH] (MVP §2 L58) | Be assumed to implement XFS, durability or placement [ARCH] (MVP §2 L72; §11 L770) |
| NVIDIA cuObject server library | Client-facing RDMA payloads, HTTP control plus RDMA payload path [ARCH] (MVP §4 L296; §12 L942; CHECK L202) | Respect per-call limits pinned from the vendor documentation (1 GiB per GET/PUT call, ten SGEs for server 2.0.0) [ARCH] (MVP §2 L66); on BF3 only the server library is used, and the cuObject client is validated on its own supported compute systems [ARCH] (MVP §2 L68) | Turn its limits into object-size limits [ARCH] (MVP §8 L582) |
| NIXL (+ UCX backend) | Inter-DPU bulk transfer and owner-to-worker fetches [ARCH] (MVP §4 L296; §12 L942) | Use an explicitly selected, pinned backend with a qualified Arm build; verify NIC counters [ARCH] (MVP §2 L60, L74; CHECK L213) | Be treated as proof of RDMA or of protection [ARCH] (CONF §6 L308); be treated as supplying object consistency or durable storage [ARCH] (MVP §2 L60); load a NIXL backend plugin from tenant input (backend plugins are privileged transport code) [ARCH] (MKT §2 L64) |
| Linux kernel and RDMA driver | Pinning, MR teardown on process exit | Provide the supported cleanup path the shim reports as the release point for quarantined memory [PROPOSED] (qualify in M0) | Be assumed to complete DMA on process exit without qualification [ARCH] (DIST §2.1 L63) |
| TiKV/PD, HAProxy | Not parties | — | — |

## 3 Contract

### 3.1 Layering and file map

```
native/include/
  nvstx_common.h                   0.7: the shared FFI conventions (status type and values, NVSTX_VC_*, nvstx_hdr_t,
                                   nvstx_error_detail_t); header-only (SEAM-01 INV-WS-02); included by the shim header
                                   and by the SEAM-16 provider C ABI header (§3.20, OD-FFI-11)
native/nvidia-shim/
  include/nvstx_nvidia_shim.h      normative C ABI (C11 + stdint/stddef only; no vendor header included)
  src/guard.hpp                    NVSTX_GUARD catch-all translation macro
  src/handles.{hpp,cpp}            generational handle tables
  src/validate.{hpp,cpp}           argument/bounds/owner validation (fuzzed)
  src/api_v1.cpp                   function table, nvstx_shim_query_api
  src/backend_doca_{ec,compress,aesgcm,dma}.cpp
  src/backend_nixl.cpp  src/backend_cuobj.cpp
  src/backend_null.cpp             deterministic software fixture backend (test builds only)
  src/fault_inject.cpp             compiled only with NVSTX_FAULT_INJECTION
  nvstx_shim.map                   linker version script exporting only nvstx_shim_query_api
  vendor-pins.toml                 pinned vendor versions and header digests (§3.13)
  CMakeLists.txt                   off-card ARM64 build
  tests/  fuzz/                    C++ unit tests (null backend) and libFuzzer targets
crates/nv-stx-nvidia-sys/          bindings_v1.rs (bindgen output, checked in), loader.rs, layout tests
crates/nv-stx-nvidia/              safe API, ownership, discovery, status mapping, fuzz/
```

Dependency direction [PROPOSED]: `nv-stx-types`, `nv-stx-errors` ← `nv-stx-nvidia-sys` ← `nv-stx-nvidia` ←
`providers/cp-015-nvidia-transport` and the CP-010/011/012 providers. `nv-stx-nvidia` does not depend on
`nv-stx-kernel` or `nv-stx-transport`. Because `RegistrableMemory` (§3.14) is an `unsafe trait` and the orphan rule
forbids implementing it directly for the SEAM-09 allocation type, CP-015 wraps that allocation in a newtype and holds
the single `unsafe impl` in one allowlisted module (`providers/cp-015-nvidia-transport/src/native_mem.rs`) [PROPOSED];
SEAM-01 records this edge in the layering DAG and that module in its unsafe allowlist.

The architecture assigns device contexts to CP-015 ("Own qualified DOCA/NIXL/cuObject implementations and selected
device contexts behind broker capabilities" [ARCH] (CPD §4 L155); "CP-015 supplies qualified hardware operations for
whichever operations are selected" [ARCH] (MVP §10 L617)) while CP-012 "implement[s] the qualified DOCA
encoder/decoder" [ARCH] (CPD §4 L152) and CP-015 uses "CP-011/CP-012 accelerators without per-chunk RPC" [ARCH]
(CPD §4 L165). This seam therefore proposes [PROPOSED; OD-FFI-17]: CP-015 alone creates the `NativeContext` and
opens `Device`s; CP-010/011/012 receive `Arc<Device>`/`Engine` objects of their own engine kind from CP-015 through
an in-process typed accelerator handle and then build and submit ops through `nv-stx-nvidia` directly (no per-chunk
RPC). The crate edge CP-010/011/012 → `nv-stx-nvidia` stays as SEAM-01 lists it.

Seam tagging [PROPOSED, brief convention]: both Rust crates declare
`[package.metadata.nv-stx] seams-owned = ["SEAM-10"]`, `seams-consumed = ["SEAM-01", "SEAM-02", "SEAM-18", "SEAM-20"]`;
both `nv-stx-nvidia-sys` and `nv-stx-nvidia` expose `pub const SEAM_VERSION: &str = "0.6";` (each owns SEAM-10, as do
`nv-stx-fabric-sys` and `nv-stx-fabric` since 0.5); the
header defines `#define NVSTX_SHIM_SEAM_VERSION "0.6"` and a test asserts all three are equal (CT-FFI-01). Every
commit that changes this document's Version also updates `NVSTX_SHIM_SEAM_VERSION` in
`native/nvidia-shim/include/nvstx_nvidia_shim.h`, rebuilds the shim and reruns CT-FFI-01 (§13); the stamped value is
diagnostic at load time and never decides compatibility (§3.2 step 4) [PROPOSED; M0 §11 F50, applied by operator
decision, 31 October 2026 (D22)]. Enforcement points carry `// SEAM-10 INV-FFI-NN: <reason>` in Rust and C++.

### 3.2 Loading model and entry point

The shim ships as a shared object `libnvstx_nvidia_shim.so.1` inside one system-qualified native dependency artifact
declared by every provider that needs it [PROPOSED; OD-FFI-01]. Reasons:

- the core-only package installs no DOCA runtime [ARCH] (MVP §3 L183), and the empty core starts no DOCA discovery and
  creates no device contexts [ARCH] (MVP §3 L189);
- DEV-0 raw object storage installs the CP-014/019/021/013/018/023 slices [ARCH] (PDE §7 L145); CP-015 is not among
  them, so `nv-stx-storage` must start without NVIDIA libraries present [PROPOSED reading];
- independently loaded native modules use an explicitly versioned C ABI and ownership schema [ARCH] (MVP §4 L304;
  MKT §5 L184; DIST §1 L23); provider loading happens through a signed compatibility manifest and admission policy,
  never arbitrary tenant `dlopen` [ARCH] (MVP §20 L1448). The `dlopen` below is performed only by trusted service code
  on an admitted artifact [PROPOSED].

Load sequence [PROPOSED]:

1. The extension host activates a provider whose manifest declares the shim dependency (EXT, SEAM-16). The agent has
   already verified the artifact (digest, ARM64 target, glibc/BSP ABI, declared vendor dependencies) at installation
   [ARCH] (ADMIN §5.2 L196).
2. `nv-stx-nvidia-sys::load(&AdmittedArtifact)` opens the installed file `O_RDONLY|O_CLOEXEC`, recomputes SHA-256 on
   that file descriptor, compares it with the admitted digest, then calls `dlopen("/proc/self/fd/<n>",
   RTLD_NOW | RTLD_LOCAL)` so the verified bytes are the loaded bytes (no path race).
3. It resolves the single exported symbol `nvstx_shim_query_api` and calls it with `(1, 0, &table, sizeof table)`.
4. It calls `build_info`. Compatibility is decided only by the ABI version, `required_flags` and the vendor pins:
   `abi_major == 1` and `abi_minor` at least the minor the loader requested in step 3; no `required_flags` bit the
   loader does not understand (INV-FFI-26); `vendor_pins_digest` equals the digest recorded in the admitted manifest.
   Build flags must be acceptable for the node mode (production rejects `FAULT_INJECTION`, `NULL_BACKEND`, `SANITIZER`
   builds, §3.19). `seam_version` is diagnostic only: it is logged and carried in the capability report's `shim`
   block (§3.12), and a shim whose ABI, flags and pins pass loads whatever document version it was stamped with
   [PROPOSED; M0 §11 F50, applied by operator decision, 31 October 2026 (D22)].
5. Only then is `ctx_create` called. One loaded shim and one context exist per process; CP-015 creates it and hands
   typed engine access to the other providers in the same process (OD-FFI-17) [PROPOSED].

The library is never unloaded (`dlclose` is not called) while the process lives [PROPOSED]; vendor libraries may keep
threads or registrations whose teardown ordering is not qualified. The `providers` API manages signed product profiles,
runtime API/ABI compatibility, admitted digests and authorised replacement with safe draining/cancellation [ARCH]
(MVP §15 L1079), so replacing the shim artifact is [PROPOSED]: stop admission on every engine
(`engine_fence(DRAIN)`), reap every completion, deregister every region, destroy keys and peers, then perform a
supervised restart of the data-service process (SEAM-19), which loads the newly admitted artifact. A drain that ends in
`FENCE_UNPROVEN` follows §3.10 (quarantine, readiness closed) and does not block the restart.

### 3.3 ABI conventions

| Rule | Tag |
|---|---|
| Single target: `aarch64-unknown-linux-gnu`, LP64, little endian, glibc 2.35 baseline on the dev card (the shim's target, `bluefield` artifacts; `generic-host`: §3.23) | [ARCH] single native ARM64 Linux target (DIST §1 L17; MVP §23 L1690); glibc value from brief §6 |
| Header is C11 using only `<stdint.h>` and `<stddef.h>`; it never includes a vendor header, so Rust bindings do not depend on vendor headers | [PROPOSED] |
| Since 0.7 the conventions shared by every nv-stx C ABI (`nvstx_status_t` and the `NVSTX_E_*` values, `NVSTX_VC_*`, `nvstx_hdr_t`, `nvstx_error_detail_t`) are declared once, in `native/include/nvstx_common.h`, under the same C11 rule. The shim header includes it, and the SEAM-16 provider C ABI header will include it (§3.20, OD-FFI-11). Layouts and values are unchanged by the move. The C11 and C++17 translation units in `native/nvidia-shim/tests/common_header_*` compile it with the shim header, and `nv-stx-nvidia-sys`'s test runs them (T5-08) | [PROPOSED] |
| Struct fields use fixed-width integers only. No `bool`, no C `enum` types in structs (enum width is implementation-defined); constants are `#define`d `uint32_t` values | [PROPOSED] |
| Every struct crossing the ABI begins with `nvstx_hdr_t {uint32_t struct_size; uint32_t struct_version; uint64_t required_flags;}` (16 bytes). Exceptions, fixed in layout and versioned only with the ABI minor: `nvstx_handle_t`, `nvstx_range_t`, `nvstx_name_t`, `nvstx_counter_t`; output records `nvstx_completion_t`, `nvstx_error_detail_t`, `nvstx_log_record_t` and the table `nvstx_api_v1_t` begin with `struct_size` instead | [PROPOSED] |
| Callee accepts `struct_size >=` the size defined in the ABI minor that introduced the struct; reads only fields it knows; on output writes `min(caller size, own size)` and sets `struct_size` to the bytes written | [PROPOSED] |
| `required_flags` bits a callee does not understand cause `NVSTX_E_ABI_MISMATCH`; optional behaviour uses separate `flags` fields that may be ignored. Unknown required means reject, never strip | [ARCH] older nodes reject unknown required profiles/capabilities (MVP §4 L333) |
| Explicit padding fields named `reserved*`, must be zero on input (`NVSTX_E_INVALID_ARGUMENT` otherwise) and are zeroed on output | [PROPOSED] |
| Strings are fixed-size `char[N]`, NUL-terminated and truncated; the shim never returns a pointer to its own memory | [PROPOSED] |
| Pointers passed into a call are valid only for that call, except the `addr` passed to `region_register`, which must stay mapped until successful `region_deregister`, or until process exit plus qualified driver cleanup if quarantined. At `submit` the shim copies the `src`/`dst` range arrays and the `aad`, `token` and `remote_blob` bytes into per-task storage it owns until the completion is reaped | [ARCH] explicit ownership of registered regions (MVP §4 L292); copy rule [PROPOSED] |
| Every function returns `nvstx_status_t` (`int32_t`) and takes a trailing nullable `nvstx_error_detail_t*` | [PROPOSED] |
| Sizes and offsets are in bytes (`uint64_t`); counts are `uint32_t`; there are no time values in the ABI (deadlines live in Rust) | [PROPOSED] |
| `_Static_assert` on every struct size in the header; matching `const _: () = assert!(size_of::<T>() == N)` in `nv-stx-nvidia-sys`; both checked against `schemas/ffi/nvstx-shim-abi.v1.layout.json` | [PROPOSED] |

### 3.4 Handles

Handles are values, not pointers [PROPOSED; OD-FFI-02]. A stale or forged handle yields a bounded status
(`NVSTX_E_STALE_HANDLE`, or `NVSTX_E_WRONG_HANDLE_KIND` / `NVSTX_E_INVALID_ARGUMENT` per the validation order below)
instead of a use-after-free.

```
nvstx_handle_t.raw (uint64, little endian)
 63        56 55                     32 31                              0
+------------+-------------------------+---------------------------------+
| kind (8)   | slot index (24)         | generation (32), never 0        |
+------------+-------------------------+---------------------------------+
raw == 0 is NVSTX_HANDLE_NULL. Issued generations are 1..=0xFFFFFFFE; a slot's generation increments on every
free, and a slot whose generation reaches 0xFFFFFFFF is retired permanently (never wraps, never reissued).
```

Generation exhaustion and validation [PROPOSED; M0 §11 F48, applied by operator decision, 31 October 2026 (D22)]:

| Rule | Detail |
|---|---|
| Retirement | On free, the slot's generation increments. If the result is `0xFFFFFFFF`, the slot becomes retired and is never issued again, so a handle value is never reused for a different object (no ABA) |
| Capacity | Retired slots count against the table's capacity. When no free slot remains (live + retired = capacity), the create call returns `NVSTX_E_RESOURCE_EXHAUSTED` |
| Free-list order | TASK and REGION free lists are FIFO, so a freed slot is reused as late as possible. Other kinds may use FIFO as well |
| Lifetime sizing | FIFO spreads frees evenly, so the slots of one table retire at about the same time. Time to exhaustion ≈ `capacity × (2^32 − 2) / frees per second`; for example, 1,024 TASK slots at 1,000,000 tasks/s last about 51 days. Tables are sized so this exceeds the service's supervised-restart interval with margin. REGION capacity is `nvstx_ctx_config_t.max_regions` (§3.6). An engine's TASK table may hold more slots than `nvstx_engine_config_t.max_outstanding` (§3.6), but never admits more tasks in flight than that limit |
| Exhaustion handling | A create on a full table returns `NVSTX_E_RESOURCE_EXHAUSTED`, keeping its §3.5 retry class (`backoff`): a table full of live handles is ordinary backpressure. When the table is full **and** retirement has lowered its usable (non-retired) capacity below its configured limit (`max_regions`, `max_keys`, `max_peers`, `max_engines`, `max_devices`, or for TASK the engine's `max_outstanding`), the shim sets `nvstx_error_detail_t.message_id` to a dedicated stable id, `handle_capacity_retired`. Its numeric value is assigned in `schemas/errors/nvstx-shim-status.v1.json` when that file is created in WP-M0-09 task 1. On that `message_id` the Rust wrapper marks the provider not ready, because the configured concurrency can no longer be met, and the data-service process takes a supervised restart at a drained point (the §3.2 replacement path; SEAM-19 supervision). Generations never wrap to avoid it. No status code or retry class changes, so the SEAM-20 mapping is unchanged |
| Validation order | On every use: `raw == 0` ⇒ `NVSTX_E_INVALID_ARGUMENT`; kind byte differs from the expected kind ⇒ `NVSTX_E_WRONG_HANDLE_KIND`; slot index beyond capacity, slot not live (free or retired), or generation mismatch (which includes a double destroy) ⇒ `NVSTX_E_STALE_HANDLE`. No case reaches a vendor call or dereferences freed state |

| Kind | Value | Created by | Owned by | Destroyed by | Preconditions to destroy |
|---|---|---|---|---|---|
| `CTX` | 0x01 | `ctx_create` | process (Rust `NativeContext`) | `ctx_destroy` | no open device |
| `DEV` | 0x02 | `dev_open` | `Device` | `dev_close` | no engine, region, key open |
| `REGION` | 0x03 | `region_register` | `Region` (holds the memory `Arc`) | `region_deregister` | in-flight count 0, not quarantined |
| `ENGINE` | 0x04 | `engine_open` | `Engine` (one reactor thread) | `engine_close` | state `FENCED` or no task ever outstanding |
| `TASK` | 0x05 | `submit` | engine in-flight table | implicit when its completion is returned by `poll` | — |
| `KEY` | 0x06 | `key_create` | `AeadKey` | `key_destroy` (zeroizes) | in-flight count 0 |
| `PEER` | 0x07 | `peer_load` | `Peer` | `peer_unload` | in-flight count 0 |
| `DOMAIN` | 0x08 | reserved, no function in ABI v1.0 | — | — | Isolated active device domain for raw/native RDMA profiles (OD-FFI-20); until specified, those profiles are rejected at admission [ARCH] use a brokered profile or reject admission when hardware isolation cannot be qualified (MKT §12 L612) |

Destroy calls that fail their precondition return `NVSTX_E_BUSY` and change nothing [PROPOSED]. Shim-internal handle
tables are bounded by `nvstx_ctx_config_t` limits (§3.6); exhaustion returns `NVSTX_E_RESOURCE_EXHAUSTED`.

### 3.5 Status codes and error detail

`0` is the only success value [ARCH] (error translation must not publish success, MVP §4 L292). Rust maps any
value outside this table to `ShimStatus::Unknown(i32)`, which is an error (`FFI_UNKNOWN_STATUS`) [PROPOSED]. SEAM-20 owns
the final taxonomy; the class and retry columns below repeat its `ErrorKind`/`RetryClass` mapping (SEAM-20 §3.23) and
SEAM-20 wins on any difference.

| Code | Value | Meaning | SEAM-20 kind (§3.23) | Retry by caller |
|---|---|---|---|---|
| `NVSTX_OK` | 0 | Success; for `submit`, task accepted | — | — |
| `NVSTX_E_INVALID_ARGUMENT` | -1 | Null/misaligned pointer, bad `struct_size`, non-zero reserved, bad enum value | `internal` (caller bug) | `no` |
| `NVSTX_E_OUT_OF_BOUNDS` | -2 | Range outside region, overflow, length 0, count above limit | `internal` (caller bug) | `no` |
| `NVSTX_E_STALE_HANDLE` | -3 | Generation mismatch or freed handle | `internal` | `no` |
| `NVSTX_E_WRONG_HANDLE_KIND` | -4 | Handle kind does not match parameter | `internal` | `no` |
| `NVSTX_E_ABI_MISMATCH` | -5 | ABI major differs, minor too old, unknown required flag | `runtime_abi_incompatible` | `after_change` |
| `NVSTX_E_OWNER_MISMATCH` | -6 | Region/key/peer owner tag differs from the operation's | `internal` + isolation alarm and security audit | `no` |
| `NVSTX_E_UNSUPPORTED` | -10 | Device, firmware or library lacks the capability | `unsupported_feature` | `reselect`: another worker or reject [ARCH] (MVP §12 L958) |
| `NVSTX_E_NOT_QUALIFIED` | -11 | Present but outside the pinned qualified set and policy forbids use | `unsupported_feature` | `after_change` |
| `NVSTX_E_LIMIT_EXCEEDED` | -12 | Task larger than discovered limit (bytes, SGEs, k/m) | `internal` (segmentation bug, SEAM-09) | `no` |
| `NVSTX_E_QUEUE_FULL` | -20 | Engine at `max_outstanding` | `overloaded` | `backoff`: after a completion |
| `NVSTX_E_NO_MEMORY` | -21 | Host allocation failed inside shim (incl. caught `std::bad_alloc`) | `overloaded` | `backoff` (bounded, SEAM-20 parameters) |
| `NVSTX_E_RESOURCE_EXHAUSTED` | -22 | Device or handle-table resource exhausted | `overloaded` | `backoff` (bounded, SEAM-20 parameters) |
| `NVSTX_E_BUSY` | -23 | Destroy precondition failed (references outstanding). 0.3 (S26): also returned by `engine_fence(DRAIN)` while a healthy engine's device still holds tasks (drain incomplete, nothing changed); for that call it is informational: the Rust wrapper returns `FenceOutcome::Draining`, never an nv-stx error, so the mapping in this row applies only to the destroy case | `internal` (lifetime bug) | `no` |
| `NVSTX_E_NOT_CANCELLABLE` | -24 | `cancel` cannot stop this task; its completion still arrives | none (informational) | — |
| `NVSTX_E_CANCELLED` | -30 | Completion: task cancelled | `cancelled` | `no` |
| `NVSTX_E_DEVICE_ERROR` | -40 | Vendor reported a task or device failure | `device_lost` | `reselect` once; engine marked failed after the M0-qualified threshold |
| `NVSTX_E_DATA_INTEGRITY` | -41 | AES-GCM tag mismatch, decompression format error, EC decode inconsistency | `integrity_failure` | `reselect` (another copy), never the same input; repair path (SEAM-05) |
| `NVSTX_E_REMOTE_ERROR` | -42 | NIXL or cuObject peer/client side failure | `transport_failure` | `reselect` before execution (SEAM-09) |
| `NVSTX_E_TRANSPORT_UNAVAILABLE` | -43 | Selected backend/path not available (for example NIXL backend is not the pinned RDMA backend) | `unsupported_feature` | `reselect`; no silent fallback [ARCH] (MVP §4 L296) |
| `NVSTX_E_FENCED` | -50 | Engine/device fenced; no new work. As completion: synthesized with quiescence proven | `device_lost` | `reselect` after re-open |
| `NVSTX_E_FENCE_UNPROVEN` | -51 | As completion: synthesized without quiescence; memory quarantined | `device_lost` | `no`; process restart |
| `NVSTX_E_INTERNAL_EXCEPTION` | -60 | C++ exception caught by a wrapper | `internal`; engine fail-stop | `no` |
| `NVSTX_E_INTERNAL` | -61 | Shim invariant violated | `internal`; context fail-stop | `no` |
| `NVSTX_E_VENDOR_UNKNOWN` | -62 | Vendor error code with no mapping | `internal` | `no` |
| `NVSTX_E_PANIC` | -63 | A Rust panic caught at a provider C ABI export (`catch_unwind`, SEAM-16 §3.19.4); never returned by this shim (0.7) | `internal`; provider fail-stop | `no` |

```c
typedef struct nvstx_error_detail {   /* 120 bytes */
  uint32_t struct_size;               /*  0 */
  uint32_t struct_version;            /*  4 */
  int64_t  vendor_code;               /*  8  raw vendor error value, 0 if none */
  uint32_t vendor_component;          /* 16  NVSTX_VC_SHIM=1, DOCA=2, NIXL=3, CUOBJ=4, LIBC=5, UCX=6 */
  uint32_t message_id;                /* 20  stable id in schemas/errors/nvstx-shim-status.v1.json */
  char     message[96];               /* 24  NUL-terminated; no addresses, keys, tokens or payload */
} nvstx_error_detail_t;
```

### 3.6 Function table, ABI v1.0

Exported symbol (the only one, enforced by `nvstx_shim.map`):

```c
#define NVSTX_SHIM_ABI_MAJOR 1u
#define NVSTX_SHIM_ABI_MINOR 0u
#define NVSTX_SHIM_SEAM_VERSION "0.6"

NVSTX_EXPORT nvstx_status_t nvstx_shim_query_api(uint16_t abi_major, uint16_t min_abi_minor,
                                                 nvstx_api_v1_t *out, uint32_t out_size) NVSTX_NOEXCEPT;
```

`NVSTX_NOEXCEPT` expands to `noexcept` in C++ and nothing in C. Every member below is a function pointer with
`NVSTX_NOEXCEPT` and a trailing `nvstx_error_detail_t *detail` (omitted in the table). Members beyond the returned
`struct_size` are absent; Rust wraps them as `Option<unsafe extern "C" fn ...>`.

| # | Member | Signature (detail omitted) | Notes |
|---|---|---|---|
| 1 | `build_info` | `(nvstx_build_info_t *out)` | §3.13 |
| 2 | `ctx_create` | `(const nvstx_ctx_config_t *cfg, nvstx_handle_t *out_ctx)` | One per process |
| 3 | `ctx_destroy` | `(nvstx_handle_t ctx)` | `BUSY` if devices open |
| 4 | `dev_enumerate` | `(nvstx_handle_t ctx, const nvstx_name_t *allow, uint32_t n_allow, nvstx_dev_info_t *out, uint32_t cap, uint32_t *n_out)` | Only devices named in the configured allowlist are inspected [ARCH] bounded, explicitly configured discovery (NVI §3 L138) |
| 5 | `dev_open` | `(nvstx_handle_t ctx, const nvstx_name_t *name, uint64_t flags, nvstx_handle_t *out_dev)` | |
| 6 | `dev_capabilities` | `(nvstx_handle_t dev, nvstx_engine_caps_t *out, uint32_t cap, uint32_t *n_out)` | §3.12 |
| 7 | `dev_counters` | `(nvstx_handle_t dev, nvstx_counter_t *out, uint32_t cap, uint32_t *n_out)` | Unsupported counters absent, never zero |
| 8 | `dev_fence` | `(nvstx_handle_t dev, nvstx_fence_result_t *out)` | Fences every engine on the device |
| 9 | `dev_close` | `(nvstx_handle_t dev)` | |
| 10 | `region_register` | `(nvstx_handle_t dev, void *addr, uint64_t len, uint32_t access, uint64_t owner_tag, nvstx_handle_t *out_region)` | `access`: `LOCAL_READ=1, LOCAL_WRITE=2, REMOTE_READ=4, REMOTE_WRITE=8`; `addr` and `len` page aligned |
| 11 | `region_deregister` | `(nvstx_handle_t region)` | `BUSY` while in flight. 0.3 (S30): if the backend cannot tear down its device mapping, `DEVICE_ERROR` with `message_id` `region_release_failed`; the region stays registered and dead (quarantined, later calls `BUSY`) and its memory must never be freed |
| 12 | `region_rekey` | `(nvstx_handle_t region)` | Invalidates every exported descriptor; new remote access identity |
| 13 | `region_relabel` | `(nvstx_handle_t region, uint64_t new_owner_tag)` | Only when idle and (not remotely exportable, or rekeyed since last export) |
| 14 | `region_export` | `(nvstx_handle_t region, uint32_t engine_kind, uint8_t *out, uint32_t cap, uint32_t *len)` | Envelope §3.16; whole region only |
| 15 | `key_create` | `(nvstx_handle_t dev, uint32_t alg, const uint8_t *key, uint32_t key_len, uint64_t owner_tag, nvstx_handle_t *out_key)` | `alg = NVSTX_ALG_AES256_GCM`, `key_len = 32` only |
| 16 | `key_destroy` | `(nvstx_handle_t key)` | Zeroizes shim copy |
| 17 | `engine_open` | `(nvstx_handle_t dev, uint32_t engine_kind, const nvstx_engine_config_t *cfg, nvstx_handle_t *out_engine)` | 0.3 (S30): `max_outstanding` is clamped to the discovered limit, where a discovered 0 means unavailable (not zero tasks); a backend setup failure returns its status with `message_id` `backend_open_failed` and leaves no engine |
| 18 | `engine_close` | `(nvstx_handle_t engine)` | |
| 19 | `peer_load` | `(nvstx_handle_t engine, const uint8_t *blob, uint32_t len, uint64_t owner_tag, nvstx_handle_t *out_peer)` | Remote NIXL connection description (form per pinned NIXL release, qualify in M0) in a validated §3.16 envelope |
| 20 | `peer_unload` | `(nvstx_handle_t peer)` | |
| 21 | `submit` | `(nvstx_handle_t engine, const nvstx_op_t *op, nvstx_handle_t *out_task)` | Atomic: on error no task, no reference |
| 22 | `poll` | `(nvstx_handle_t engine, nvstx_completion_t *out, uint32_t cap, uint32_t *n_out)` | Non-blocking, bounded by `cap` |
| 23 | `event_fd` | `(nvstx_handle_t engine, int32_t *out_fd)` | `UNSUPPORTED` if no vendor event source (qualify in M0); fd is `O_CLOEXEC` |
| 24 | `cancel` | `(nvstx_handle_t task)` | Request only; completion still arrives |
| 25 | `engine_fence` | `(nvstx_handle_t engine, uint32_t mode, nvstx_fence_result_t *out)` | `mode`: `DRAIN=1` (stop admission, wait for completions via poll) or `STOP=2` (fail-stop). 0.3 (S26): the shim never blocks. DRAIN collects what the device has finished; if a healthy engine's device still holds tasks it returns `BUSY` and changes nothing (no completion synthesized, no reference released), and the caller polls and fences again. STOP, or any fence on a fail-stopped engine, cancels queued tasks (`NOT_STARTED`) and completes tasks still in the device `FENCE_UNPROVEN` + `SYNTHESIZED` without `QUIESCED` (§3.10; no profile records `fence_proof = "vendor-documented"` yet, so the shim implements only the unproven path) |
| 26 | `log_drain` | `(nvstx_handle_t ctx, nvstx_log_record_t *out, uint32_t cap, uint32_t *n_out)` | Vendor/shim log lines captured in a bounded ring |
| 27 | `debug_snapshot` | `(nvstx_handle_t ctx, uint8_t *out, uint32_t cap, uint32_t *len)` | §3.18 |

`nvstx_ctx_config_t` [PROPOSED defaults; final values are SEAM-21 budgets]:

| Field | Type | Default | Limit / note |
|---|---|---|---|
| `hdr` | `nvstx_hdr_t` | — | |
| `flags` | `uint32_t` | 0 | `DEVELOPMENT_MODE=1` (snapshot may include addresses): development-only deep captures may include memory [ARCH] (PDE §5 L123); the flag is derived only from the card-local development mode, by analogy with `allow_unsigned` (ADMIN §9.5 L344) [PROPOSED] |
| `max_devices` | `uint32_t` | 4 | dev card has `mlx5_0..mlx5_3` (brief §6) |
| `max_regions` | `uint32_t` | 4096 | |
| `max_engines` | `uint32_t` | 32 | |
| `max_keys` | `uint32_t` | 1024 | |
| `max_peers` | `uint32_t` | 256 | |
| `log_ring_entries` | `uint32_t` | 256 | records of 160 bytes |
| `reserved` | `uint32_t` | 0 | explicit padding so `fault_seed` sits at offset 48; total size 56 bytes |
| `fault_seed` | `uint64_t` | 0 | honoured only in `FAULT_INJECTION` builds |

Auxiliary structs [PROPOSED]:

| Struct | Size | Fields |
|---|---|---|
| `nvstx_name_t` | 32 | `char name[32]`, NUL-terminated device name such as `mlx5_0` |
| `nvstx_fence_result_t` | 40 | `hdr`; `outcome:u32` (`FENCED=1`, `UNPROVEN=2`); `tasks_synthesized:u32`; `quarantined_bytes:u64`; `reserved:u64` |
| `nvstx_counter_t` | 24 | `id:u32`; `unit:u32` (`BYTES=1, PACKETS=2, EVENTS=3, TASKS=4`); `value:u64`; `flags:u32` (`MONOTONIC=1, GAUGE=2, RESET_SEEN=4`); `reserved:u32` |
| `nvstx_log_record_t` | 160 | `struct_size:u32`; `level:u32`; `component:u32` (vendor component ids, §3.5); `message_id:u32`; `seq:u64` (gaps mean ring overflow); `text:char[136]` (scrubbed: no addresses, keys, tokens) |
| `nvstx_build_info_t` | 256 | `hdr`; `abi_major:u16`; `abi_minor:u16`; `build_flags:u32`; `tree_digest:u8[32]`; `vendor_pins_digest:u8[32]`; `seam_version:char[8]`; `vendor_profile:char[64]`; `compiler:char[48]`; `reserved` to 256 |

`nvstx_engine_config_t`: `hdr`, `max_outstanding` (`uint32_t`, default 256, clamped to the discovered limit),
`completion_ring` (`uint32_t`, equal to `max_outstanding`; the ring can never overflow because submission stops at
`max_outstanding`), `backend_id` (`uint32_t`, required for `NIXL`: `NVSTX_NIXL_BACKEND_UCX=1`; 0 is rejected so the
backend is always explicit [ARCH] (MVP §2 L74)), `flags` (`uint32_t`, no bits defined in v1.0, must be 0); total size
32 bytes [PROPOSED].

### 3.7 Operation catalogue

```c
typedef struct nvstx_range {          /* 24 bytes */
  nvstx_handle_t region;              /*  0 */
  uint64_t offset;                    /*  8  bytes from region start */
  uint64_t length;                    /* 16  bytes, > 0 */
} nvstx_range_t;

typedef struct nvstx_op {             /* 272 bytes */
  nvstx_hdr_t hdr;                    /*   0 */
  uint32_t op_kind;                   /*  16 */
  uint32_t op_flags;                  /*  20 */
  uint64_t correlation_id;            /*  24  echoed in completion; Rust maps to trace context (SEAM-18) */
  uint64_t owner_tag;                 /*  32  must equal every region/key/peer owner tag */
  nvstx_handle_t key;                 /*  40  AES-GCM only, else NULL */
  nvstx_handle_t peer;                /*  48  NIXL only, else NULL */
  const nvstx_range_t *src;           /*  56 */
  const nvstx_range_t *dst;           /*  64 */
  uint32_t n_src;                     /*  72 */
  uint32_t n_dst;                     /*  76 */
  nvstx_op_params_t params;           /*  80  union, 192 bytes */
} nvstx_op_t;
```

| Engine (`engine_kind`) | Value | Op kinds | `src` / `dst` | Params | Status in ABI v1.0 |
|---|---|---|---|---|---|
| `DOCA_EC` | 1 | `EC_ENCODE=0x0101`, `EC_DECODE=0x0102` | encode: `k` data blocks / `m` parity blocks; decode: present blocks in index order / blocks named by `target_mask` | `k:u16, m:u16, block_size:u32, matrix_kind:u32, reserved:u32, present_mask:u64, target_mask:u64` (32 bytes; `matrix_kind` values are nv-stx ids mapped to the vendor's matrix types in `vendor-pins.toml`, mapping qualify in M0) | Implemented; CP-012 production use is M2, with management discovery reporting EC unsupported before then [ARCH] (CPD §4 L152; COV §4 L112). DOCA computes parity/reconstruction on buffers only; layout, padding, placement and durable acknowledgement stay in CP-012/SEAM-04 [ARCH] (MVP §11 L770) |
| `DOCA_COMPRESS` | 2 | `DECOMPRESS=0x0201`, `COMPRESS=0x0202` | 1 / 1 | `codec:u32` (`LZ4=1`, `DEFLATE=2`), `reserved:u32`, `expected_out:u64` | `DECOMPRESS` implemented; `COMPRESS` returns `UNSUPPORTED` on BF3 [ARCH] (MVP §2 L70; NVI §2 L99; CHECK L207), queried on BF4. The initial write path compresses LZ4 on the Arm CPU (CP-010), not through this engine [ARCH] (MVP §2 L70; §10 L635) |
| `DOCA_AES_GCM` | 3 | `AEAD_ENCRYPT=0x0301`, `AEAD_DECRYPT=0x0302` | 1 / 1, equal length | `aad:*const u8, aad_len:u32, reserved:u32, iv[12], tag_in[16], reserved2:u32` (48 bytes, explicit tail padding). The shim copies the AAD into a per-task slot at `submit`, so `aad` is valid only for the call; how the shim presents AAD and tag to the vendor task qualify in M0 | Implemented; advertised `present_unqualified` until OD-FFI-05 resolves |
| `DOCA_DMA` | 4 | `DMA_COPY=0x0401` | 1..`max_sge` / same total length | none | Implemented; no M1 consumer required |
| `DOCA_RDMA` | 5 | reserved | — | — | `NOT_IMPLEMENTED`; slot reserved for a measured replacement of NIXL [ARCH] (MVP §12 L942) |
| `NIXL` | 6 | `XFER_WRITE=0x0601`, `XFER_READ=0x0602` | write: local ranges / –; read: – / local ranges | `remote_blob:*u8, remote_blob_len:u32, reserved:u32, remote_offset:u64` (the remote side's export envelope, §3.16; offset within the exported region) | Implemented with explicit backend; completion means bytes moved, never consistency or durability [ARCH] (MVP §2 L60; §9 L593) |
| `CUOBJ_SERVER` | 7 | `CUOBJ_PULL=0x0701` (client to server, PUT/upload-part), `CUOBJ_PUSH=0x0702` (server to client, GET/range) | pull: – / local SG ranges; push: local SG ranges / – | `token:*u8, token_len:u32, reserved:u32, remote_offset:u64, length:u64` | Implemented; exact vendor call mapping, token semantics and lifetime qualify in M0 |
| `DOCA_SHA` | 8 | reserved | — | — | `NOT_IMPLEMENTED`; reserved for KMS hashing (MVP §10 L690). No PKA or PQ engine exists in ABI v1: PKA offers classical operations only and Rust PQC is qualified on Arm without it [ARCH] (MVP §10 L691; NVI §2 L99); PQ operations stay outside the per-chunk data path [ARCH] (MVP §10 L712) |

Validation performed by the shim before any vendor call [ARCH: validate bounds before every native call (MVP §4 L294);
duplicating it in the shim is PROPOSED]:

1. `op` non-null, `hdr.struct_size >= 272`, reserved fields zero, `required_flags` known.
2. Engine kind supports `op_kind`; engine state `READY`.
3. Every handle is live, of the right kind, on the same device as the engine.
4. `owner_tag` equals the owner tag of every referenced region, the key and the peer (`OWNER_MISMATCH` otherwise).
5. For every range: `length > 0`, `offset + length` computed with overflow check, `<= region length`; region access
   flags permit the direction.
6. `n_src`, `n_dst`, total bytes, `k`, `m`, `block_size` alignment within the engine's discovered limits
   (`LIMIT_EXCEEDED`), never silently split [ARCH: NVIDIA call limits are not object limits; segmentation lives above
   the shim (MVP §8 L582; MKT §12 L614)].
7. AES-GCM: key algorithm `AES256_GCM`, `1 <= aad_len <= max_aad_len` (engine capability; proposed shim limit 1024
   bytes, because the SEAM-04 §3.11 canonical AAD is 110 fixed bytes (12 + 6 + 64 + 16 + 12) plus every `IN_AAD`
   TLV), `iv` 12 bytes and tag 16
   bytes are fixed by layout [ARCH] (MVP §10 L639). Destination must not overlap source unless `op_flags & IN_PLACE`
   and the engine reports in-place support.
8. cuObject: `token_len <= max_token_len` (taken from the pinned vendor documentation or M0 qualification, since no
   discovery call is assumed; proposed cap 4096 bytes), `length <= max_task_bytes` (1 GiB documented for server
   2.0.0), local SGE count `<= max_sge` (ten documented) [ARCH] (MVP §2 L66); the remote window
   `[remote_offset, remote_offset+length)` must lie inside the descriptor's authorized range wherever the vendor library
   exposes that range [ARCH] (MVP §8 L582; §12 L926) — exact token semantics qualify in M0. At most one outstanding
   task per (token, client registration): no concurrent client operations on the same registered buffer [ARCH]
   (MVP §12 L928); `CUOBJ_PUSH` `length` equals the negotiated window, so a length-changing transform output never
   targets a cuObject window without a qualified profile [ARCH] (MKT §8 L275).
9. NIXL: `peer` live and loaded under the same owner tag; envelope engine kind and vendor version match (§3.16).

The 4 GiB minus 64 KiB cuObject *client* registration limit [ARCH] (MVP §2 L68) does not apply to the server-side shim
but is reported in the capability report's client-limits block so SEAM-09 segmentation can honour it for 5 GiB parts
[ARCH] (MVP §8 L582). Repeated server calls alone do not solve the client registration limit, and until multi-
registration sequencing passes, those parts stay on HTTPS while the full S3 object-size contract is preserved [ARCH]
(MVP §8 L582). Client 1.3.1 also warns about stale IO after buffer reuse [ARCH] (NVI §2 L95), which CT-FFI-32 covers.

### 3.8 Completion contract

```c
typedef struct nvstx_completion {     /* 80 bytes */
  uint32_t struct_size;               /*  0 */
  uint32_t struct_version;            /*  4 */
  nvstx_handle_t task;                /*  8  stale once returned */
  uint64_t correlation_id;            /* 16 */
  int32_t  status;                    /* 24  nvstx_status_t */
  uint32_t flags;                     /* 28  NVSTX_CF_* */
  int64_t  vendor_code;               /* 32 */
  uint32_t vendor_component;          /* 40 */
  uint32_t reserved0;                 /* 44 */
  uint64_t bytes_out;                 /* 48  bytes produced/transferred */
  uint64_t reserved1;                 /* 56  explicit padding, zero */
  uint8_t  tag[16];                   /* 64  AEAD_ENCRYPT output tag; zero otherwise */
} nvstx_completion_t;

#define NVSTX_CF_QUIESCED      0x1u   /* device can never again access any range of this task */
#define NVSTX_CF_NOT_STARTED   0x2u   /* cancelled before reaching the device */
#define NVSTX_CF_SYNTHESIZED   0x4u   /* produced by a fence, not by the vendor */
```

| Rule | Tag |
|---|---|
| Every task accepted by `submit` produces exactly one completion, including after `cancel`, `engine_fence` or `dev_fence`. A rejected `submit` produces none and holds no reference | [PROPOSED] |
| `status == 0` implies `QUIESCED`. Rust treats a task as successful only if `status == 0`, `QUIESCED` is set and `bytes_out` equals the expected length for the op (decompression: equals the recorded logical length; transfers: equals requested length) | [ARCH] error translation must not publish success (MVP §4 L292); a completed RDMA operation means bytes arrived, not durability or validation (MVP §9 L593). The `QUIESCED`/`bytes_out` test is [PROPOSED] |
| A completion without `QUIESCED` keeps every referenced region, key and peer in the quarantine set; they are released only by process exit plus the qualified driver cleanup, or a vendor-documented device reset observed by the shim (qualify in M0) | [ARCH] process death, timeout or restart is not DMA completion (MKT §5 L188; ADMIN §9.5 L336) |
| 0.3 (S30): a vendor **error** completion while the engine's profile has no `fence_proof = "vendor-documented"` carries no `QUIESCED`: status `DEVICE_ERROR`, `bytes_out` 0, every referenced region stays pinned (the rule above applies), because an error callback is not proof that the device has stopped using the buffers. A task the backend refuses before the device saw it (the vendor submit or task allocation failed, or the backend cannot express the task, for example an unsupported recover selection) completes with that status, `QUIESCED` and `bytes_out` 0 | [ARCH] no false success and fence before reuse (MVP §4 L292); not-completion is not release (ADMIN §9.5 L336); the error-completion rule [PROPOSED] |
| The shim decrements its own per-region in-flight counts when it records a `QUIESCED` completion; Rust releases its memory references when it reaps the completion. Two levels: the shim protects device lifetime, Rust protects memory lifetime | [PROPOSED] |
| Vendor completion callbacks (C/C++ inside the shim) only write a fixed-size record into the engine's preallocated ring and signal the event fd; no allocation, no lock held across vendor calls, no Rust code, no registry lookup | [ARCH] no unbounded plugin logic in DOCA progress/completion callbacks; no registry lookup or attestation per transfer window on a completion thread (MKT §12 L610; MVP §20 L1524) |
| `poll` returns at most `cap` records, never blocks and never allocates | [PROPOSED] |

### 3.9 Ownership and lifetime

The architecture names the buffer states "owned, registered, in-flight, completed/fenced and cleared/reusable"
[ARCH] (MKT §12 L612). The shim implements the middle three; SEAM-09's kernel broker owns *owned* and
*cleared/reusable*. Mapping to the SEAM-09 slot lifecycle [PROPOSED]: shim `Registered`/`InFlight` = TR
`Registered`/`InFlight`; a reaped `QUIESCED` completion = TR `Completed` (TR `Fenced` when `SYNTHESIZED`); a
completion without `QUIESCED` or an engine in `FENCE_UNPROVEN` = TR `Quarantined`; successful `region_deregister` or
`region_rekey` = TR "invalidate confirmed"; the shim's `Released` = TR `Quarantined -> Fenced` on observed driver
cleanup.

```mermaid
stateDiagram-v2
  [*] --> Owned: TR broker allocates (SEAM-09)
  Owned --> Registered: region_register OK
  Registered --> InFlight: submit references a range
  InFlight --> InFlight: more submits or partial completions
  InFlight --> Registered: last referencing completion QUIESCED (completed/fenced)
  InFlight --> Quarantined: completion without QUIESCED / FENCE_UNPROVEN
  Registered --> Registered: region_rekey (exported descriptors invalidated)
  Registered --> Deregistered: region_deregister (in-flight = 0)
  Deregistered --> Owned: Rust drops memory reference to broker
  Owned --> [*]: broker clears, relabels, reissues (SEAM-09, cleared/reusable)
  Quarantined --> Released: process exit + driver cleanup, or vendor reset observed
  Released --> [*]
```

```mermaid
stateDiagram-v2
  [*] --> Submitted: submit OK (refs taken)
  Submitted --> CancelRequested: cancel
  Submitted --> Completed: vendor completion
  CancelRequested --> Completed: vendor completion, any status
  Submitted --> Synthesized: engine/dev fence
  CancelRequested --> Synthesized: engine/dev fence
  Completed --> Reaped: returned by poll
  Synthesized --> Reaped: returned by poll
  Reaped --> [*]
```

```mermaid
stateDiagram-v2
  [*] --> Ready: engine_open
  Ready --> Draining: engine_fence(DRAIN)
  Ready --> Failed: fatal vendor error, caught exception, invariant breach
  Draining --> Draining: engine_fence(DRAIN) returns BUSY (tasks still in the device; poll, fence again)
  Draining --> Fenced: every task completed QUIESCED
  Failed --> Fenced: engine_fence(STOP) with vendor quiescence guarantee
  Failed --> FenceUnproven: no quiescence guarantee
  Draining --> FenceUnproven: drain cannot complete
  Fenced --> Closed: engine_close
  FenceUnproven --> [*]: only process exit, supervisor restart (SEAM-19)
```

Submission and completion sequence (generic; SEAM-09 adds grants, windows and RPC):

```mermaid
sequenceDiagram
  participant B as Kernel broker (SEAM-09)
  participant P as Provider (CP-015/012/011/010)
  participant N as nv-stx-nvidia (Rust)
  participant S as nvidia-shim (C++)
  participant V as Vendor lib + device
  B->>P: grant window(s) with owner_tag, generation
  P->>N: build op (RangeRef borrows Region)
  N->>N: checked bounds, owner, limits (INV-FFI-05)
  N->>S: submit(engine, op)
  S->>S: validate again, take in-flight refs
  S->>V: vendor submit
  S-->>N: OK + task handle
  N->>N: store Arc refs in engine in-flight table
  V-->>S: completion (vendor callback, bounded)
  S->>S: write ring record, set QUIESCED if proven, drop in-flight count
  N->>S: poll
  S-->>N: completion record
  N->>N: success only if status 0 && QUIESCED && bytes_out matches
  N->>P: Completion, release Arc refs (or move to quarantine)
  P->>B: report window state (completed/fenced or quarantined)
```

### 3.10 Cancellation, fencing and fail-stop

| Event | Shim behaviour | Rust behaviour | Tag |
|---|---|---|---|
| Rust deadline expires | Nothing (the shim has no clocks) | Calls `cancel`; keeps every reference until the completion is reaped | [ARCH] timeout is not evidence of release (ADMIN §9.5 L336) |
| `cancel(task)` | Forwards to the vendor where supported; returns `OK` (requested) or `NOT_CANCELLABLE` | Waits for the completion; `NOT_STARTED` + `QUIESCED` permits release | [ARCH] cancelled task retains buffers until DMA completes or is fenced (MVP §20 L1524) |
| Future/request dropped in Rust | — | The engine's in-flight table owns the references; dropping a future never frees memory | [ARCH] (MVP §12 L936) |
| Vendor fatal error on an engine | Engine `FAILED`; new submits return `FENCED` | Calls `engine_fence(STOP)`; reports degraded capability; SEAM-09 drains or reroutes | [ARCH] fence the failed device context before reuse (MVP §4 L292) |
| Caught C++ exception | Returns `INTERNAL_EXCEPTION`; marks the engine `FAILED` if the exception came from a vendor call on that engine; context `FAILED` if from shim core | As above; context failure fences every device | [ARCH] (MVP §4 L292) |
| `engine_fence(STOP)` succeeds with quiescence | Synthesizes `FENCED` + `QUIESCED` + `SYNTHESIZED` completions for outstanding tasks | Releases references after reaping | [PROPOSED] |
| `engine_fence(DRAIN)` while a healthy engine's device still holds tasks (0.3, S26) | Collects what the device has finished, then returns `BUSY`; synthesizes nothing and releases nothing; the tasks stay in the device and keep their references | `Engine::fence` returns `FenceOutcome::Draining`; the caller polls and fences again. Dropping the engine polls a bounded number of times and quarantines whatever is still outstanding | [ARCH] timeout is not evidence of release (ADMIN §9.5 L336); mechanism [PROPOSED] |
| `engine_fence(STOP)` without quiescence proof | Synthesizes `FENCE_UNPROVEN` without `QUIESCED` for every task still in the device (0.3, S26: also for a fence on a fail-stopped engine, whatever the mode); engine `FENCE_UNPROVEN` | Quarantines all memory referenced by the engine's outstanding tasks and every region exported for remote access on that device; marks provider not ready; requests supervised restart through SEAM-19 | [ARCH] report unresolved cleanup explicitly, keep readiness closed (PDE §5 L119; ADMIN §9.5 L336) |
| Process crash or abort | Nothing runs | Peer services that loaned memory to this process keep those windows quarantined until they observe this process's exit and the qualified driver cleanup | [ARCH] process exit or supervisor restart alone is not proof (DIST §2.1 L63); cross-process detail is SEAM-09 |
| Debugger pause, breakpoint | NIC DMA continues | No lease, timer or reuse decision is relaxed | [ARCH] (MVP §3 L252; PDE §5 L119) |
| Callback/request timeout, revoked application token, core stop | Nothing | Not treated as completion: references stay until the completion is reaped or a fence result is recorded | [ARCH] (PCFG §7 L213; NVI §5 L156; CPD L27) |
| Provider deactivated, adapter disabled or binding revoked | New `submit` on that provider's engines returns `FENCED` | `nv-stx-nvidia` stops admitting work for that provider, calls `engine_fence(DRAIN)` and keeps every reference until completions are reaped or quarantined | [ARCH] disabling an adapter fences its authority and new work (ADMIN §9.7 L368); revoked binding never frees reachable memory (MKT §12 L612); mechanism [PROPOSED] |

Which vendor operations give a quiescence guarantee (for example, destroying a queue or deregistering memory after the
vendor confirms no outstanding work) is a vendor fact; it must be established per engine and per pinned release in M0
and recorded in `vendor-pins.toml` as `fence_proof = "vendor-documented" | "tested-only" | "none"` [PROPOSED]. Only
`vendor-documented` permits `QUIESCED` on synthesized completions in production; `tested-only` is allowed in development
mode and labelled.

### 3.11 Exceptions, panics and unwinding

| Rule | Tag |
|---|---|
| No C++ exception may cross the ABI boundary | [ARCH] (MVP §4 L292) |
| Every function-table entry and `nvstx_shim_query_api` is `extern "C"` and `noexcept`; its body is wrapped by `NVSTX_GUARD`, which catches `std::bad_alloc` → `NO_MEMORY`, `std::exception` → `INTERNAL_EXCEPTION` (message id, `what()` truncated and scrubbed), `...` → `INTERNAL_EXCEPTION` | [ARCH] wrappers catch and translate rather than relying on termination alone (MVP §4 L292); mapping [PROPOSED] |
| An exception that escapes a guard by mistake meets `noexcept` and calls `std::terminate` inside C++, i.e. fail-stop of the process, never an unwind into Rust frames | [ARCH] no C++ exception crosses the boundary; qualified fail-stop (MVP §4 L292; CHECK L253) |
| Vendor callbacks invoked by DOCA/NIXL/cuObject are C++ lambdas or static functions inside the shim, also guarded; a caught exception in a callback marks the engine `FAILED` and records the completion as `INTERNAL_EXCEPTION` without `QUIESCED` | [PROPOSED] |
| No Rust panic may unwind into native code | [ARCH] (MVP §4 L292) |
| A Rust provider exporting the SEAM-16 provider C ABI wraps every export in `catch_unwind` and returns `NVSTX_E_PANIC` (-63) on a caught panic, fail-stopping the provider; the status comes from the shared header (§3.20) | [ARCH] no panic unwinds into native code (MVP §4 L292); value and name [PROPOSED] (0.7) |
| ABI v1 contains no native-to-Rust callback or Rust-exported symbol, so no Rust frame is ever called by native code | [PROPOSED; OD-FFI-03] |
| Rust imports the table as `extern "C"` (never `"C-unwind"`) function pointers | [PROPOSED] |
| If a future minor adds a Rust callback, it must be `extern "C"`, wrap its body in `std::panic::catch_unwind` only where unwinding and safe recovery are supported, return a status on caught panic, and otherwise abort (qualified fail-stop) | [ARCH] (MVP §4 L292; CHECK L88, L253) |
| The service panic strategy (`unwind` or `abort`) is a SEAM-01 workspace setting; FFI safety must hold under both: memory references are held by `Arc`s inside engine tables, so neither unwinding destructors nor abort can free device-owned memory | [PROPOSED] |

### 3.12 Capability discovery and qualification

"Discover capabilities and task limits at startup; pin a tested SDK and firmware combination" [ARCH] (MVP §2 L58) is
reconciled with "Empty-core startup must not ... start ... DOCA discovery" [ARCH] (MVP §3 L189) as follows
[PROPOSED]: discovery runs when a consuming data service activates its first shim-using provider, not when
`nv-stx-agent` or an idle `nv-stx-storage` starts.

```mermaid
sequenceDiagram
  participant A as nv-stx-agent (management host)
  participant S as nv-stx-storage or nv-stx-lb
  participant N as nv-stx-nvidia
  participant H as nvidia-shim
  A->>S: activate admitted provider generation (SEAM-16)
  S->>N: ShimLibrary::load(admitted artifact)
  N->>H: query_api(1,0), build_info
  N->>N: check ABI, build flags vs node mode, vendor_pins_digest
  N->>H: ctx_create, dev_enumerate(allowlist from config)
  N->>H: dev_open, dev_capabilities (per engine)
  N->>N: join with qualification manifest -> effective state
  N-->>S: CapabilityReport
  S-->>A: publish report (local IPC, SEAM-17)
  A-->>A: project to node /accelerators, S/transport-profiles
```

Per device the shim reports `nvstx_dev_info_t` (192 bytes: `hdr`; `name[32]` such as `mlx5_0`; `pci_bdf[16]`;
`fw_version[32]`; `psid[32]`; `part_number[32]`; `link_layer:u32` (`ETH=1, IB=2, UNKNOWN=0`); `flags:u32`; reserved).
Fields the vendor API does not expose are empty strings meaning "unavailable", never guessed [ARCH] (missing hardware visibility is unavailable, not invented, MVP §16
L1127). Per engine it reports `nvstx_engine_caps_t`:

| Field | Type | Unit | Meaning |
|---|---|---|---|
| `hdr` | `nvstx_hdr_t` | — | |
| `engine_kind` | `u32` | — | §3.7 values |
| `support` | `u32` | — | `ABSENT=0`, `PRESENT=1`, `NOT_IMPLEMENTED=2` (shim lacks it), `PROBE_FAILED=3`, `SIMULATED=4` (null backend) |
| `directions` | `u32` | bitmask | `ENCODE, DECODE, ENCRYPT, DECRYPT, COMPRESS, DECOMPRESS, READ, WRITE, PULL, PUSH` [ARCH] per-direction queries (NVI §2 L101) |
| `algorithms` | `u64` | bitmask | `LZ4=bit0, DEFLATE=bit1, AES256_GCM=bit8, EC_MATRIX_<n>=bit16+n` |
| `max_task_bytes` | `u64` | bytes | largest single task |
| `max_sge` | `u32` | entries | |
| `max_outstanding` | `u32` | tasks | |
| `max_ec_k`, `max_ec_m` | `u16`, `u16` | blocks | |
| `min_alignment` | `u32` | bytes | buffer address/length alignment |
| `block_size_multiple` | `u32` | bytes | EC block size granularity |
| `max_token_len` | `u32` | bytes | cuObject only |
| `max_aad_len` | `u32` | bytes | AES-GCM only; shim limit 1024 unless the vendor limit is lower (§3.7 rule 7) |
| `limit_source` | `u32` | bitmask | per limit field: bit set = value taken from the pinned `vendor-pins.toml` profile because the vendor library exposes no query for it (qualify in M0 which limits are queryable) |
| `plaintext_exposure` | `u32` | — | `ORDINARY_DEVICE_MEMORY=1` for every v1 engine that sees plaintext or keys [ARCH] capabilities must say so explicitly (MVP §4 L337; CONF §3.4 L132) |
| `vendor_lib_version` | `char[32]` | — | as reported by the loaded vendor library where it exposes one |

`nv-stx-nvidia` joins the observation with the pinned qualification manifest and the admitted profile:

```rust
pub struct CapabilityReport {
    pub schema: &'static str,              // "nv-stx.ffi.capability-report/1"
    pub node_id: NodeId,                   // SEAM-02 type
    pub boot_id: [u8; 16],                 // /proc/sys/kernel/random/boot_id
    pub observed_monotonic_ns: u64,
    pub observed_wall_clock_advisory: Option<u64>, // dev card clock is not trustworthy (brief §6); SEAM-06 owns time
    pub shim: ShimBuildInfo,
    pub source: ReportSource,              // { service: ServiceKind (storage | lb), provider: "cp-015", provider_generation: u64 }
    pub vendor_pins_profile: String,       // e.g. "dev-bf3-b3220-doca-3_5_0098" (key in vendor-pins.toml)
    pub devices: Vec<DeviceCaps>,
    pub cuobject_client_limits: Option<CuObjectClientLimits>, // documented client limits for SEAM-09
    pub claim_class: ClaimClass,           // nv_stx_types::ClaimClass (SEAM-02 §3.7; semantics SEAM-13 §3.7);
                                           // always ClaimClass::RuntimeObserved, wire `runtime_observed` (MVP §3 L262)
}
pub struct DeviceCaps { pub name: String, pub pci_bdf: String, pub fw_version: Option<String>,
                        pub psid: Option<String>, pub engines: Vec<EngineCaps> }
pub struct EngineCaps {
    pub kind: EngineKind,
    pub observed: Support,                 // from the shim
    pub qualification: Qualification,      // Qualified { manifest_row } | Unqualified { reason }
    pub policy: PolicyState,               // Admitted | DisabledByPolicy | NotSelected
    pub effective: Effective,              // Usable only if Present && Qualified && Admitted
    pub limits: EngineLimits,
    pub directions: Directions,
    pub algorithms: BTreeSet<Algorithm>,
    pub plaintext_exposure: PlaintextExposure,
}
```

| Rule | Tag |
|---|---|
| An unsupported capability is reported `unsupported`, never emulated as a passing integration; a CPU implementation proves software behaviour, not accelerator use | [ARCH] (MVP §3 L254; PDE §2 L45) |
| `SIMULATED` (null backend) and `present_unqualified` are never `Usable` in production; development mode may use `present_unqualified` with the label carried into every test record | [ARCH] no mocked device operation qualifies (PDE §2 L45); development labelling (MVP §3 L250) |
| Device capability differences are qualification metadata, not alternative execution targets | [ARCH] (DIST §1 L17) |
| Capability is taken from the exact card, BSP/DOCA release and operation, not inferred from BlueField generation; BF4 compression must be queried | [ARCH] (MVP §10 L686; §2 L70) |
| BF4 and BF3 never inherit Vera STX capabilities by product name | [ARCH] (CONF §1 L23) |
| A capability report is a runtime observation; `nv-stx-verifier` never treats it as hardware-measured evidence | [ARCH] (MVP §3 L262) |
| Re-discovery runs on provider re-activation and after any `PlatformLifecycleAdapter` firmware/BSP change; any matrix component change requires re-qualification | [ARCH] (MVP §19 L1408); trigger [PROPOSED] |
| The report never contains addresses, keys, tokens, export blobs or tenant identifiers | [ARCH] no public raw rkeys or memory maps (ADMIN §9.3 L302); customer identifiers stay out of shared metrics (MVP §16 L1087) |
| The report carries its `source` (service, provider, provider generation) and `observed_monotonic_ns`; the MGT projection keeps unknown, stale, unsupported and unqualified distinct from absent or healthy and never triggers unrequested discovery | [ARCH] (ADMIN §9.7 L360) |
| A `PRESENT` engine or a vendor API enum value is not qualification; announced vendor interfaces are never reported implemented or qualified | [ARCH] (COV §5 L146; MVP §18 L1360) |
| ARM64 availability does not establish BlueField compatibility; BF4 DPU and Vera BF4 STX are distinct targets, standalone and DPF-managed support are separate dimensions; mixed-generation clusters and any future BF3 storage/ingress production profile need separate codec, capability, resource and scheduling qualification. A vendor-pins profile id names one exact SKU/BSP/DOCA combination and never inherits another profile's rows | [ARCH] (NVI §1 L11; FUTURE-AI-DATA-CENTER-PLAN §10 L153; MVP §19 L1408); profile rule [PROPOSED] |
| Vendor APIs, feature combinations and performance claims do not transfer automatically; documentation anchor checks establish a documented capability, not that the combination works on a chosen SKU. Every new vendor-pins row starts `qualification = "unqualified"` until M0 evidence is linked | [ARCH] (MKT §2 L68; CHECK L37); default [PROPOSED] |

### 3.13 Vendor pins, build and bindings

`native/nvidia-shim/vendor-pins.toml` [PROPOSED format, schema `schemas/ffi/vendor-pins.v1.schema.json`]. The dev
profile values are the verified fsp01 facts (brief §6); everything else is "qualify in M0". The profile carries the
native-dependency part of the per-profile declaration of exact hardware/BSP/firmware/service/API versions [ARCH]
(MVP §3 L212), of the development-profile compatibility bill of materials [ARCH] (PDE §2 L23) and of the versioned
compatibility matrix (firmware/BSP/DOCA, CUDA/cuObject/NIXL, kernel) [ARCH] (MVP §19 L1408; FUTURE-AI-DATA-CENTER-PLAN
§10 L153); precise versions are selected in M0 against maintained releases and actual hardware [ARCH] (MKT §17 L776).
The full matrix row and `SoftwareIntegrationDescriptor` belong to SEAM-26.

The authority is `native/nvidia-shim/vendor-pins.toml`; this excerpt mirrors it (0.2: the development pin is DOCA
3.5.0098, operator decision, 1 November 2026 (D26), superseding D11's 3.0.0058; the 3.0.0058 profile stays in the
file as `status = "superseded"`, never edited, SEAM-26 INV-NVP-11):

```toml
schema = "nv-stx.ffi.vendor-pins/1"

[profile.dev-bf3-b3220-doca-3_5_0098]
card            = "BlueField-3 B3220 P-Series FHHL DPU, 900-9D3B6-00CV-A_Ax, PSID MT_0000000884"
mode            = "DPU"
firmware        = "32.50.1002"
bfb             = "bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod"
bf_release      = "4.16.0"
os              = "Ubuntu 24.04.4"
kernel          = "6.8.0-1030-bluefield"
glibc           = "2.39"            # card; the shim is built on the Ubuntu 22.04 builders and CI keeps GLIBC_ <= 2.35
page_size       = 4096              # measured (getconf PAGESIZE), not the documented 64 KiB
doca            = "3.5.0098"
rdma_core       = "2607.0.8"
cuobject_server = "2.0.0.109"
nixl            = "v1.5.2"          # source tag; immutable commit recorded at the task 4 build (NVI §1 L13)
ucx             = "1.22.0"
qualification   = "development-only"

[profile.dev-bf3-b3220-doca-3_5_0098.headers]   # digest definition below
doca  = { root = "opt/mellanox/doca/include", patterns = ["**/*.h"], files = 41, digest = "sha256:<elided; see vendor-pins.toml>" }
cuobj = { root = "usr/include", patterns = ["cuobj*.h"], files = 5, digest = "sha256:<elided; see vendor-pins.toml>" }

[profile.dev-bf3-b3220-doca-3_5_0098.libs]       # one entry per linked vendor library (0.2, S14)
libdoca_common = { path = "opt/mellanox/doca/lib/aarch64-linux-gnu/libdoca_common.so.2", soname = "libdoca_common.so.2", file = "libdoca_common.so.3.5.0098", sha256 = "<elided; see vendor-pins.toml>" }

[profile.dev-bf3-b3220-doca-3_5_0098.engines]
DOCA_COMPRESS = { fence_proof = "qualify-in-M0", compress = [], decompress = ["LZ4"], decompress_unverified = ["DEFLATE"] }
CUOBJ_SERVER  = { fence_proof = "qualify-in-M0", max_call_bytes = 1073741824, max_sge = 10 }

[profile.dev-bf3-b3220-doca-3_0_0058]
status        = "superseded"
superseded_by = "dev-bf3-b3220-doca-3_5_0098"
```

The vendor-document notes on these rows (LZ4 from prior `doca_bench` evidence; DEFLATE documented for BF3 in the DOCA
3.0.0 and 3.5.0 Compress guides, MVP §2 L70, NVI §2 L99, unverified until observed; the cuObject limits documented
for server 2.0.0, MVP §2 L66 and the cuObject Server Release Notes v2.0.0) are kept as comments in the file.
File rules (0.2, S8, S14) [PROPOSED]:

| Key | Rule |
|---|---|
| Header entry | `{ root, patterns, files, digest }`. The digest is SHA-256 over the lines `<file sha256>  <path relative to root>\n`, sorted bytewise, of every file the patterns match. `files` is informational. CMake recomputes it at configure time (`cmake/HeaderDigest.cmake`) and fails on a mismatch |
| `libs` entry | `{ path, soname, file, sha256 }`: `path` is the soname link in the sysroot, `file` the real file it resolves to. Checked by `tools/lib_pins.py` (a stdlib ELF `DT_SONAME` reader; `readelf -d` is the second oracle). `sha256 = "not-pinned:built-from-source"` is allowed only for libraries built from a pinned source tarball under `opt/ucx/lib/` (UCX builds are not byte-reproducible); soname and file stay pinned |
| Inline tables | One line each (TOML 1.0 rejects multi-line inline tables) |
| Profile keys | Besides the rows above, `rdma_core`; a superseded profile carries `status = "superseded"` and `superseded_by`, and is never edited |
| NIXL headers | From the vendored tag tarball (`opt/nixl-src/src/api/cpp` in the sysroot); NIXL library pins stay `qualify-in-M0` until the task 4 build |

Build rules:

| Rule | Tag |
|---|---|
| Compile against pinned vendor headers; CMake recomputes the header digests and fails on mismatch | [ARCH] pinned headers (MVP §4 L292); digest check [PROPOSED] |
| Build off card on the ARM64 Ubuntu 22.04 / glibc 2.35 build box; no compiler on the card | [ARCH] source compilation stays off card (MVP §4 L310; PDE §5 L105); host facts brief §6 |
| C++17, `-O2 -g -fPIC -fexceptions -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fvisibility=hidden -Wall -Wextra -Werror`, link `-Wl,-z,relro,-z,now -Wl,--no-undefined -Wl,--version-script=nvstx_shim.map` | [PROPOSED] |
| CI checks the `.so`: only `nvstx_shim_query_api` exported; no `GLIBC_` symbol version above 2.35; `DT_NEEDED` list equals the pinned vendor sonames plus libc/libstdc++/libgcc_s; no instruction outside the pinned CPU feature set | [PROPOSED]; qualify CPU features and symbols [ARCH] (MVP §3 L254) |
| Rust bindings are generated by a pinned `bindgen` from `nvstx_nvidia_shim.h` only, checked in as `crates/nv-stx-nvidia-sys/src/bindings_v1.rs`; CI regenerates and diffs. Rust crates therefore build without vendor headers or libraries; only the `native/nvidia-shim` CMake build needs the pinned DOCA/cuObject/NIXL headers | [PROPOSED; OD-FFI-07, OD-FFI-18] |
| `crates/nv-stx-nvidia-sys/build.rs` uses the `cc` crate only to compile `native/nvidia-shim/tests/layout_probe.c` (0.2, S13: first-party C lives only under `native/nvidia-shim`, SEAM-01 INV-WS-02, CT-WS-26), which emits `offsetof`/`sizeof` for every struct; `tests/layout.rs` compares it with the Rust layout (CT-FFI-01, the C compiler as oracle), and `schemas/ffi/nvstx-shim-abi.v1.layout.json` joins at the task 7 freeze | [PROPOSED] |
| Exactly one backend per library: the null backend (default, every host) or, with `-DNVSTX_NULL_BACKEND=OFF -DNVSTX_DOCA_BACKEND=ON`, the DOCA backend, which needs the pinned `NVSTX_VENDOR_SYSROOT` and an aarch64 target and links the pinned DOCA sonames. Both backends ON, or neither, is refused at configure (0.2, S19) | [PROPOSED] |
| Every aarch64 ELF the lane ships has `PT_LOAD` alignment ≥ 64 KiB (`readelf -lW`), so one artifact loads on 4 KiB and 64 KiB kernels (0.2, S6). Recorded rule; the CI check is not yet implemented | [PROPOSED] |
| `build_info` embeds ABI version, seam version, the git tree digest of `native/nvidia-shim`, `vendor_pins_digest`, compiler identity and `build_flags` (`FAULT_INJECTION=1, NULL_BACKEND=2, SANITIZER=4, DEBUG=8`). The seam version is diagnostic; the loader decides compatibility from ABI major/minor, `required_flags` and `vendor_pins_digest` (§3.2 step 4) | [PROPOSED]; diagnostic seam version: M0 §11 F50, applied by operator decision, 31 October 2026 (D22) |
| Release records reference immutable vendor commits/versions, not moving branches | [ARCH] (NVI §1 L13) |
| The shim artifact declares its vendor dependencies, SBOM and provenance in its package manifest | [ARCH] declared, versioned native dependencies (DIST §1 L13; ADMIN §5.2 L196) |

### 3.14 Rust safe wrapper (`crates/nv-stx-nvidia`)

```rust
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks, clippy::multiple_unsafe_ops_per_block)]
pub const SEAM_VERSION: &str = "0.6";

/// Produced by the EXT package verifier; the only way to obtain a loadable path.
pub struct AdmittedArtifact { pub path: PathBuf, pub sha256: [u8; 32],
                              pub signature: SignatureState /* Signed | UnsignedDevelopment */,
                              pub vendor_pins_digest: [u8; 32] }

pub struct ShimLibrary { /* table: nvstx_api_v1_t, build: ShimBuildInfo, _lib: never unloaded */ }
impl ShimLibrary {
    pub fn load(a: &AdmittedArtifact, mode: NodeMode) -> Result<Arc<Self>, NativeError>;
    pub fn build_info(&self) -> &ShimBuildInfo;
}

pub struct NativeContext { /* Arc<ShimLibrary>, ctx handle, quarantine: Mutex<Quarantine> */ }
impl NativeContext {
    pub fn create(lib: Arc<ShimLibrary>, cfg: ContextConfig) -> Result<Arc<Self>, NativeError>;
    pub fn discover(&self, allow: &[DeviceName]) -> Result<Vec<DeviceObservation>, NativeError>;
    pub fn open_device(self: &Arc<Self>, name: &DeviceName) -> Result<Arc<Device>, NativeError>;
    pub fn quarantined_bytes(&self) -> u64;
}

/// SAFETY contract for implementors: `as_ptr()..as_ptr()+len()` is a single mapping that stays
/// mapped, unmoved and not reused for any other purpose while any clone of the Arc lives, is page
/// aligned, and is not inherited by child processes (MADV_DONTFORK applied by the allocator).
pub unsafe trait RegistrableMemory: Send + Sync + 'static {
    fn as_ptr(&self) -> NonNull<u8>;
    fn len(&self) -> usize;
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)] pub struct OwnerTag(pub u64); // opaque, issued by SEAM-09 broker
bitflags::bitflags! { pub struct Access: u32 { const LOCAL_READ = 1; const LOCAL_WRITE = 2;
                                                const REMOTE_READ = 4; const REMOTE_WRITE = 8; } }

pub struct Region { /* Arc<RegionInner { dev, handle, mem: Arc<dyn RegistrableMemory>, owner, access, state }> */ }
impl Region {
    pub fn register(dev: &Arc<Device>, mem: Arc<dyn RegistrableMemory>, access: Access, owner: OwnerTag)
        -> Result<Region, NativeError>;
    pub fn range(&self, offset: u64, len: u64) -> Result<RangeRef<'_>, NativeError>; // checked here (INV-FFI-05)
    pub fn rekey(&mut self) -> Result<(), NativeError>;                 // requires &mut: no outstanding RangeRef
    pub fn relabel(&mut self, new: OwnerTag) -> Result<(), NativeError>;
    pub(crate) fn export(&self, engine: EngineKind) -> Result<ExportBlob, NativeError>; // crate-private
}
// Drop for RegionInner: region_deregister; on BUSY or error the memory Arc is moved to the
// context quarantine (never unmapped). SEAM-10 INV-FFI-06.

pub struct RangeRef<'r> { region: &'r Region, offset: u64, len: u64 }

pub enum Op<'r> {
    EcEncode { k: u16, m: u16, block_size: u32, matrix: EcMatrix, data: Vec<RangeRef<'r>>, parity: Vec<RangeRef<'r>> },
    EcDecode { k: u16, m: u16, block_size: u32, matrix: EcMatrix, present: u64, target: u64,
               available: Vec<RangeRef<'r>>, out: Vec<RangeRef<'r>> },
    Decompress { codec: Codec, src: RangeRef<'r>, dst: RangeRef<'r>, expected_out: u64 },
    AeadEncrypt { key: &'r AeadKey, iv: [u8; 12], aad: AadBuf, src: RangeRef<'r>, dst: RangeRef<'r> },
    AeadDecrypt { key: &'r AeadKey, iv: [u8; 12], aad: AadBuf, tag: [u8; 16], src: RangeRef<'r>, dst: RangeRef<'r> },
    DmaCopy { src: Vec<RangeRef<'r>>, dst: Vec<RangeRef<'r>> },
    NixlWrite { peer: &'r Peer, remote: RemoteWindow, local: Vec<RangeRef<'r>> },
    NixlRead  { peer: &'r Peer, remote: RemoteWindow, local: Vec<RangeRef<'r>> },
    CuObjPull { token: CuObjToken, remote_offset: u64, length: u64, local: Vec<RangeRef<'r>> },
    CuObjPush { token: CuObjToken, remote_offset: u64, length: u64, local: Vec<RangeRef<'r>> },
}

pub struct Engine { /* Send + !Sync; owns in-flight table: HashMap<TaskId, InFlight> */ }
struct InFlight { regions: SmallVec<[Arc<RegionInner>; 8]>, key: Option<Arc<KeyInner>>,
                  peer: Option<Arc<PeerInner>>, expected_out: u64, correlation: u64 }
impl Engine {
    pub fn open(dev: &Arc<Device>, kind: EngineKind, cfg: EngineConfig) -> Result<Engine, NativeError>;
    pub fn submit(&mut self, owner: OwnerTag, correlation: u64, op: Op<'_>) -> Result<TaskId, NativeError>;
    pub fn poll(&mut self, out: &mut Vec<Completion>, max: usize) -> Result<usize, NativeError>;
    pub fn event_fd(&self) -> Option<BorrowedFd<'_>>;
    pub fn cancel(&mut self, task: TaskId) -> Result<CancelOutcome, NativeError>;
    pub fn fence(&mut self, mode: FenceMode) -> Result<FenceOutcome, NativeError>; // Fenced | Unproven | Draining (0.3)
    pub fn in_flight(&self) -> usize;
}

pub enum Completion {
    Ok { task: TaskId, correlation: u64, bytes_out: u64, tag: Option<[u8; 16]> },
    Failed { task: TaskId, correlation: u64, error: NativeError, quiesced: bool },
}

#[derive(Debug, Clone)]
pub struct NativeError { pub status: ShimStatus, pub vendor: Option<VendorError>,
                         pub call: &'static str, pub message_id: u32 }
impl From<NativeError> for nv_stx_errors::NvStxError { /* SEAM-20 §3.23 mapping, `FFI_*` codes */ }
```

`ExportBlob`, `Peer::load`, `CuObjToken` and `RemoteWindow` are visible only to `providers/cp-015-nvidia-transport`
(through a sealed `cp015` module feature) [PROPOSED], so no other crate can move an rkey-bearing blob [ARCH]
(ADMIN §9.3 L302; CPD §4 L165).

### 3.15 `unsafe` code and `// SAFETY:` convention

Only `crates/nv-stx-nvidia-sys`, `crates/nv-stx-nvidia` and the one CP-015 `native_mem` module (§3.1) may contain
`unsafe` for NVIDIA FFI [PROPOSED; SEAM-01 records the allowlist]. Each `unsafe` block holds one unsafe operation and a comment with four labelled clauses
[ARCH: ownership, bounds, aliasing and lifetime assumptions in a reviewed `// SAFETY:` comment (MVP §4 L292)]:

```rust
// SEAM-10 INV-FFI-05: bounds checked in RangeRef::new before this call.
// SAFETY:
//   ownership: `op` is a stack-local nvstx_op_t owned by this frame; the shim copies it during the call.
//   bounds:    every nvstx_range_t was produced by Region::range (checked offset+len <= region len).
//   aliasing:  `op`, `src`, `dst` are not mutated during the call; the shim writes only `task`.
//   lifetime:  regions referenced by `op` are cloned into self.inflight before submit returns Ok and
//              stay there until a QUIESCED completion is reaped (INV-FFI-06).
let st = unsafe { (self.api.submit)(self.handle, &op, &mut task, detail.as_mut_ptr()) };
```

A CI check rejects an `unsafe` block in these crates whose `SAFETY:` comment lacks any of `ownership:`, `bounds:`,
`aliasing:`, `lifetime:` [PROPOSED]. Every crate that consumes `nv-stx-nvidia` declares `#![forbid(unsafe_code)]`
unless SEAM-01 lists it [PROPOSED]. Unsafe-block invariants of exercised adapters are reviewed as part of
qualification [ARCH] (MVP §18 L1333). Rust and signing do not prove the vendor library or DMA path safe [ARCH]
(MKT §5 L180). Ordinary author code forbids `unsafe`; only explicitly admitted platform adapters and audited SDK ABI
shims may use narrow reviewed unsafe/FFI boundaries, and no bucket setting can enable unsafe or foreign code [ARCH]
(PCFG §7 L193; CPD §6 L242; DIST §1 L13). The public API of `nv-stx-nvidia` exposes no `unsafe fn` and no raw
pointer except the `unsafe trait RegistrableMemory`, implemented only by CP-015's `native_mem` wrapper around the SEAM-09 allocation (§3.1) [PROPOSED], so internal typed
APIs are tested for ownership, cancellation and failure guarantees without exposing unsafe primitives publicly [ARCH]
(ADMIN §10 L376) (CT-FFI-34).

### 3.16 Remote export envelope

`region_export` produces, and `peer_load`/NIXL ops consume, an opaque blob carried by SEAM-08/SEAM-09 control messages
over mutual TLS [ARCH] (MVP §12 L950). Byte layout [PROPOSED], all integers little endian:

| Offset | Size | Field | Value / rule |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `NVXB` (0x4E 0x56 0x58 0x42) |
| 4 | 2 | `envelope_version` | 1; unknown version rejected (`ABI_MISMATCH`) |
| 6 | 2 | `engine_kind` | 6 (`NIXL`) or 5 (`DOCA_RDMA`, reserved) |
| 8 | 4 | `flags` | bit0 `REMOTE_READ`, bit1 `REMOTE_WRITE`; must be a subset of the region's access |
| 12 | 4 | `vendor_len` | bytes of vendor payload, `<= 3968` so the envelope fits 4096 bytes |
| 16 | 8 | `owner_tag` | must equal the importing operation's owner tag |
| 24 | 8 | `region_length` | bytes; remote ranges are validated against it |
| 32 | 8 | `registration_epoch` | increments on every `region_rekey`; a stale epoch fails at the exporter's device |
| 40 | 16 | `vendor_version_id` | first 16 bytes of SHA-256 of the pinned vendor version string; mismatch ⇒ `TRANSPORT_UNAVAILABLE` |
| 56 | 16 | `shim_build_id` | first 16 bytes of the exporter's tree digest (diagnostic only) |
| 72 | 56 | `reserved` | zero |
| 128 | `vendor_len` | `vendor_payload` | Whatever remote-access description the pinned NIXL release requires for this registration (its exact content and size qualify in M0), opaque, parsed only by the vendor library after the header checks |

The registration unit is one broker window, so an exported descriptor never covers memory outside that window
[PROPOSED, implementing ARCH "reject such mappings or use an isolated bounded staging region" (MKT §9 L440) and
"software labels cannot protect an overbroad registration" (CPD §1 L63)]. Whether the vendor payload carries a
remote key and how invalidation works is a vendor fact to qualify in M0; `region_rekey` is defined as
deregister-and-reregister unless M0 proves a cheaper vendor-supported invalidation (OD-FFI-08). The 4096-byte envelope
bound is a proposal; if the pinned NIXL release needs more, the bound is raised before the v1 freeze (OD-FFI-19).
Likewise `peer_load` takes the remote NIXL instance's connection description in whatever form the pinned NIXL release defines;
the shim wraps it in the same envelope (engine kind 6) and nothing above the shim interprets it [PROPOSED].

### 3.17 Threading, fork and file descriptors

| Rule | Tag |
|---|---|
| `ctx_*` and `dev_*` functions are internally synchronized. All calls on one `ENGINE` handle (and tasks/peers created on it) must be externally serialized; the Rust `Engine` is `Send + !Sync` and is driven by one reactor thread | [PROPOSED]; vendor thread-safety qualify in M0 |
| No busy polling when no task is outstanding; with tasks outstanding the reactor waits on `event_fd` when available, otherwise polls with exponential backoff from 10 µs to a 1 ms ceiling, reset on every completion (values tuned in M0) | [ARCH] no busy loops (MVP §3 L187); polling policy [PROPOSED] |
| The shim's background threads, if a vendor library creates any, are reported in `debug_snapshot` and counted in the service's CPU budget | [ARCH] count all incremental helpers (MVP §3 L191) |
| Registered memory is not inherited by child processes (the allocator applies `MADV_DONTFORK`; vendor fork-safety requirements qualify in M0); every fd the shim creates is `O_CLOEXEC`; plugin workers are spawned without inheriting shim fds | [ARCH] inherited fds and worker reuse covered by isolation tests (DIST §1 L19); mechanism [PROPOSED] |
| No `fork()` without `exec` in a process after `ctx_create` | [PROPOSED] |
| AES-GCM key copies live in shim-owned memory that is `mlock`ed, excluded from core dumps (`MADV_DONTDUMP`) and zeroized on `key_destroy` | [PROPOSED] |
| Only per-record data keys released by `KeyProvider` (SEAM-15) enter the shim; KMS root/wrapping material never does | [PROPOSED], following: native crypto adapters cannot expose root material to storage plugins (MVP §20 L1501) and LB/storage do not carry root-provider credentials (MVP §4 L290) [ARCH] |

### 3.18 Telemetry and diagnostics surface

`dev_counters` returns `nvstx_counter_t {u32 id; u32 unit; u64 value; u32 flags (MONOTONIC, GAUGE, RESET_SEEN); u32
reserved}` for counters the device and DOCA actually expose ("DOCA counters where supported" [ARCH] (MVP §16 L1093)).
`nv-stx-nvidia` adds software counters per engine [PROPOSED; names owned by SEAM-18]:

| Counter | Kind | Unit |
|---|---|---|
| `nvstx_native_tasks_submitted_total{engine,op}` | counter | tasks |
| `nvstx_native_tasks_completed_total{engine,op,status}` | counter | tasks |
| `nvstx_native_bytes_total{engine,direction}` | counter | bytes |
| `nvstx_native_queue_full_total{engine}` | counter | events |
| `nvstx_native_in_flight{engine}` | gauge | tasks |
| `nvstx_native_registered_bytes{device}` | gauge | bytes |
| `nvstx_native_quarantined_bytes{device}` | gauge | bytes |
| `nvstx_native_exceptions_caught_total{component}` | counter | events |
| `nvstx_native_fence_total{engine,outcome}` | counter | events |

Labels carry no tenant, namespace or object identity [ARCH] (MVP §16 L1087). Missing hardware visibility is reported
unavailable, not zero [ARCH] (MVP §16 L1127). Counters from this seam are service transfer counters, reconciled by
SEAM-18 against NIC counters within distinct byte bases [ARCH] (MVP §16 L1127; §18 L1313). `dev_counters` returns a
value and counter identity only; it makes no cadence claim. SEAM-18 records the actual read time and measured source
update rate, and a hardware field is advertised at 30 Hz only after a verified 30 Hz source rate [ARCH] (MVP §16
L1107, L1165) [PROPOSED split of responsibility]. On fsp01 the same RDMA stack also carries the NVMe-oF/RDMA traffic
of the host-exported data disk (brief §6), so device counters there are never attributed wholly to nv-stx transfers.

`debug_snapshot` writes a bounded binary record (`schemas/ffi/debug-snapshot.v1.layout.json`, proposed) listing per
handle: kind, slot, generation, state, owner tag, in-flight count, registration epoch, fence state and the last 64
completion correlation IDs per engine. Addresses are included only when the context was created with
`DEVELOPMENT_MODE`; payload bytes and key bytes are never included [PROPOSED]. `tools/pdk-mcp` and `nv-stxctl`
present it as the RDMA diagnostic view [ARCH] (PDE §5 L123).

### 3.19 Testing hooks: null backend, fault injection, sanitizers, fuzzing

| Hook | Rule | Tag |
|---|---|---|
| Null backend | `backend_null.cpp` implements the internal vendor interface in software and sets `build_flags.NULL_BACKEND`. As implemented (0.2, S10, S15): one device `nvstx_null0` (link ETH; firmware, PSID and part number empty); no fence proof is recorded for it (the `[profile.null]` table names none; a null-backend fence is synthetic and never production evidence, INV-FFI-08); DMA (memcpy), EC (reference Reed-Solomon, `matrix_kind` id 1 = `cauchy-gf256-0x11d`, P[i][j] = 1/((k+i) XOR j) over GF(2^8) mod 0x11D, listed per profile in `vendor-pins.toml` `[profile.null] ec_matrix_kinds`) and DECOMPRESS (LZ4 block, the OD-FFI-15 default, and raw DEFLATE) report `support=SIMULATED`; AES_GCM, NIXL and CUOBJ_SERVER report `NOT_IMPLEMENTED`. A native software crypto library for the shim would be AWS-LC under SEAM-01's vendoring rule (aws-lc is the only crypto first-party code calls), so the null AES_GCM engine stays `NOT_IMPLEMENTED` until then. A decoder error, an EC inconsistency or `bytes_out != expected_out` completes `DATA_INTEGRITY` with `QUIESCED`. Used for offline unit tests, sanitizer runs and Miri-free Rust tests; never integration evidence | [ARCH] offline fixtures are labelled and cannot satisfy integration (MVP §4 L306; PDE §2 L45); design [PROPOSED] |
| Fault injection | Compiled only with `-DNVSTX_FAULT_INJECTION`; injection points before/after every vendor call and inside callbacks: throw `std::runtime_error`, throw `std::bad_alloc`, return a vendor error, delay or drop a completion, withhold `QUIESCED`. Production admission rejects such builds. Fault-plan selection (0.2, S2, as implemented in WP-M0-09 part B1; this replaces an earlier `fault_seed` proposal that was not built): in a `FAULT_INJECTION` build the plan is read once at `ctx_create` from the `NVSTX_FAULT_PLAN` environment variable, grammar `plan := entry (';' entry)*`, `entry := point '=' action ('@' n)?` (n ≥ 1: fire on the n-th hit only; default every hit), `point := dev_open | engine_open | submit | execute | complete`, `action := throw_runtime | throw_bad_alloc | throw_other | vendor_error | drop_completion | withhold_quiesced | delay`. An unknown point or action makes the whole plan invalid and `ctx_create` returns `INVALID_ARGUMENT` (fail closed). Builds without `FAULT_INJECTION` never read the variable (a unit test asserts it). `nvstx_ctx_config_t.fault_seed` stays reserved for a seeded plan and is not read today. Test-only pause points (`SubmitRefsTaken`, `RelabelLocked`) exist in the same builds only | [ARCH] inject native exceptions and exercise abort/fail-stop (MVP §18 L1333); build separation and plan grammar [PROPOSED] |
| Fake DOCA (0.3, S27) | `native/nvidia-shim/tests/fake_doca/` implements exactly the DOCA symbols `backend_doca.cpp` calls (69 at 0.3), compiled against the pinned DOCA headers, so every signature is the compiler's, and computing EC results with the shim's reference codec; controls inject a held (delayed) completion, an error completion, a submit, allocation or `doca_mmap_stop` failure. It is compiled only into the test executable `nvstx_doca_engine_tests` (the glue in the static `nvstx_shim_doca_testlib`), only when `NVSTX_VENDOR_SYSROOT` is set, and never into `libnvstx_nvidia_shim.so`: the builder qualification asserts the DOCA library defines no `doca_` symbol and the test executable defines them. Results are `SIMULATED`. It proves the glue's control flow and the status contract, not DOCA's arithmetic, matrix layout, recover rule or fence behaviour: its matrix and recover interpretation are the shim's own assumptions (S25) | [ARCH] offline fixtures are labelled and cannot satisfy integration (MVP §4 L306; PDE §2 L45); design [PROPOSED] |
| Sanitizers | ASan+UBSan and TSan builds of the shim with the null backend on every change (off-card ARM64); ASan with the real backend on the dev card where the vendor stack tolerates it (qualify in M0) | [ARCH] sanitizers on native components (MVP §4 L294) |
| Fuzzing | libFuzzer targets in `native/nvidia-shim/fuzz/`: `fuzz_op_validate` (arbitrary `nvstx_op_t` + range arrays), `fuzz_export_envelope` (peer blobs), `fuzz_handle_table` (create/destroy/use sequences), `fuzz_token_bounds`; cargo-fuzz targets in `crates/nv-stx-nvidia/fuzz/` for op building and completion decoding. Proposed budget: 10 min per target per change, 8 h nightly, both off card on the ARM64 build box with the null backend (the dev card runs only real-backend checks inside `card-guard`, which is throttle-only with no run cap, D25, brief §6) | [ARCH] fuzzing (MVP §4 L294); targets and budget [PROPOSED] |
| Concurrency | `loom` models of the Rust in-flight table, cancel/complete/fence/drop races and quarantine; TSan on the shim handle tables; real-card race tests of cancel against late completion | [ARCH] concurrency testing of cancellation and timeout paths (MVP §4 L294) |
| Miri | `nv-stx-nvidia` unit tests run under Miri against a pure-Rust mock function table | [PROPOSED] |
| Evidence limits | Null backend, Miri, loom and sanitizer runs prove contract logic only. Offline tests and static analysis cannot qualify device behaviour or performance; software simulation or a NIXL API call cannot establish RDMA performance or protected payload transfer; local tests may simulate the native transfer contract, but only real devices qualify DMA access, fencing and cancellation | [ARCH] (MVP §3 L240; §18 L1333; MKT §9 L440) |

### 3.20 Conventions for every native boundary in nv-stx

"Every native boundary has an explicit failure contract" [ARCH] (MVP §4 L292), and "Rust native providers/helpers
inherit baseline Section 4's explicitly qualified unsafe invariants, declared vendor-FFI error/exception translation,
explicit Rust panic policy and DMA-safe fail-stop contract" [ARCH] (MKT §9 L432; CPD §6 L242). This seam publishes
§3.3, §3.5, §3.11 and §3.15 as the reusable convention set [PROPOSED]; SEAM-22 applies it to any external HSM shim
(PKCS#11 or vendor bindings, MVP §23 L1682) and SEAM-16 decides whether independently loaded providers adopt the same
`nvstx_hdr_t`/`required_flags` struct convention (OD-FFI-11). Since 0.7 they do: the convention set is one header,
`native/include/nvstx_common.h` (header-only, SEAM-01 INV-WS-02 0.40), that the shim header includes and the SEAM-16
provider C ABI header will include, so the two boundaries share one status table (`schemas/errors/nvstx-shim-status.v1.json`)
and one struct header [PROPOSED].

### 3.21 Further architecture constraints carried by this seam

| # | Rule at this seam | Tag |
|---|---|---|
| 1 | The shim has no function that changes firmware, device configuration, NIC/eSwitch/OVS forwarding, routing, offloads or link settings; loading it never inserts nv-stx into the card's existing data path. Admitted integration configuration cannot silently enable firmware changes, and required firmware/device settings are not disabled together with signing in development mode | [ARCH] (MVP §3 L189; MKT §9 L444; DIST §2.1 L51); "no such function" [PROPOSED] |
| 2 | No NVIDIA integration is required for zero-plugin local management, and no privileged adapter (this shim included) grants tenant hardware authority | [ARCH] (MVP §3 L214) |
| 3 | Trusted data-path providers (XFS, codecs, crypto, EC, DOCA/NIXL/cuObject transport) are Rust implementations of typed traits behind direct/batched calls with private namespace/device context and broker-owned lifetimes; narrow reviewed platform FFI only for declared vendor/crypto/OS dependencies | [ARCH] (MVP §20 L1446; MKT §3 L80; CPD §4 L145) |
| 4 | Privilege classes do not create a second package format or authoring language; native execution alone grants no raw device access and does not make a transfer zero-copy; an `.rlib` or Rust trait object is never a runtime plugin ABI | [ARCH] (DIST §1 L21, L23; MVP §18 L1362) |
| 5 | RDMA and accelerators: scoped buffers and capabilities with exclusive active ownership, hardware-enforced peer/worker access, fencing before reuse; shared device infrastructure only where it cannot expose foreign memory. Separate RDMA protection domains alone are not proof; a compromised tenant worker must be unable to register, read or DMA into foreign memory | [ARCH] (MVP §6 L421, L428) |
| 6 | Active exposure uses exact-range windows or qualified isolated registrations/device contexts; where the NIC cannot enforce the granularity, use brokered transfer. No permanent VF/PD/registered-memory pool is reserved for every inactive namespace; registrations are allocated lazily and fenced and cleared before reassignment | [ARCH] (MVP §6 L430; CONF §1.2 L54); exact-range per window here, isolated domains OD-FFI-20 |
| 7 | A qualified native transfer helper owns device contexts and exposes registered-buffer handles bound by range, namespace, generation and lifetime; hardware registration and peer enforcement must match those limits. In this seam: region range = one granted window, `owner_tag` = SEAM-09 owner scope + generation | [ARCH] (MKT §9 L414); mapping [PROPOSED] |
| 8 | cuObject client path: LB terminates control HTTPS, authorizes and coordinates; the selected worker pushes/pulls payload with cuObject; one execution worker per operation/descriptor window initially; keep the client callback/control request and its registrations alive for the complete offload; a copied token does not extend the descriptor lifetime | [ARCH] (MVP §12 L923, L928); shim rule §3.7 rule 8, INV-FFI-32 |
| 9 | Qualify, for the exact cuObject SDK: client reachability, DC transport, token bounds and lifetime, descriptor offsets, completion/error handling and cancellation; NVIDIA documents gateway-controlled transfers with final HTTP completion at the gateway | [ARCH] (MVP §12 L926); M0/M2 rows of §9 |
| 10 | GDS/cuFile does not accelerate XFS on a DPU; use concrete cuFile/cuObject names, never an invented `cuStorage` API; GPU-aware transfer and executing CUDA kernels are separate qualified capabilities. ABI v1 has no cuFile/GDS or CUDA operation. "cuStorage" in the architecture means cuObject (OD-FFI-14, closed) | [ARCH] (NVI §2 L97; FUTURE-AI-DATA-CENTER-PLAN §10 L153; MVP §2 L62); "no operation" [PROPOSED]; cuStorage = cuObject: operator decision, 31 October 2026 (D13) |
| 11 | DOCA EC over ciphertext uses authenticated layout/manifests and verifies reconstructed content; EC is computed over namespace-owned ciphertext groups including framing; exact task limits and repair bandwidth are qualified. The shim's EC engine is content-agnostic; CP-012 verifies | [ARCH] (CONF §12 L417; §5.2 L195) |
| 12 | Record, nonce, AEAD and SDK call limits never become whole-object limits | [ARCH] (CONF §5.2 L198; MVP §8 L582) |
| 13 | An unavailable acceleration capability may use a declared CPU implementation (protected CPU under confidential profiles); CPU fallback is a declared profile, benchmarked separately for direct and relay flows; an unavailable confidential runtime fails admission | [ARCH] (CONF §7 L314; §12 L435) |
| 14 | Confidential profiles (later C stages): no plaintext buffer, key or unkeyed fingerprint crosses into ordinary device memory; device-assignment/protected-I/O evidence is needed only when enabling a plaintext offload; direct plaintext cuObject/accelerator DMA is a qualification gate, not a default; trusted-I/O qualification covers DOCA/cuObject/NIXL's actual buffer path; IDE protects a link only; identical release checks precede direct RDMA capability issuance and scoped native buffer mappings; a trusted-I/O or plaintext RDMA optimization passes the same security/fault suites first. ABI v1 has no protected-device mode; `plaintext_exposure` is the hook that lets those profiles refuse v1 engines | [ARCH] (CONF §1.3 L65; §3.4 L136; §5.7 L262; §6 L302, L310; §14 L557, L599); hook [PROPOSED] |
| 15 | Ordinary sandboxed plugin workers never receive pointers, rkeys or foreign buffers; generic workers use `request_native_operation`; `map_window`, `submit_transfer` and `await_completion` exist only in qualified native profiles; RDMA-aware native bucket workers need hardware-qualified registration granularity, peer policy and cancellation | [ARCH] (CPD §4 L165; MKT §9 L440; §12 L605); worker FFI OD-FFI-10 |
| 16 | NVIDIA/OEM inputs required before qualification: actual DOCA/cuObject/NIXL buffer paths and which plaintext offloads are supported; supported Arm64 libraries, licensing, device task limits, resource reservations and processor/memory/storage topology | [ARCH] (CONF §13.1 L487, L489; NVI §6 L179) |
| 17 | Interface class for this seam: a versioned typed contract with a declared vendor C ABI/FFI boundary and tested capabilities, ownership, lifetime and failure semantics; payload-path types are `RegisteredBufferLease`/`TransferBroker`, DOCA/NIXL adapters and same-DPU IPC | [ARCH] (COV §1 L22; §2 L52) |

### 3.22 Details fixed by the WP-M0-09 implementation (0.2, 0.3)

WP-M0-09 tasks 1-2 (PRs #50, #66, #74, #81, #104, #107, #124, #138, #147 and, for the 0.3 rows, #178) implemented the
shim and the Rust crates against 0.1 and 0.2, and the details below were settled while implementing. Each row refines
the section it names and records what that code does; this document is the contract, and if the code and a row ever
disagree, the disagreement is fixed through the §13 change protocol, never by reading the code as the rule (0.3,
S28). Every row is [PROPOSED] for the M0 freeze unless it cites an operator decision.

| # | Refines | Rule |
|---|---|---|
| S7 | §3.6, §3.12 | Struct sizes and member offsets are those the header fixes with `_Static_assert` (`native/nvidia-shim/include/nvstx_nvidia_shim.h`), including the explicit padding after `nvstx_api_v1_t.struct_size`. `crates/nv-stx-nvidia-sys/tests/layout.rs` compares the bindgen types with the C compiler's values (CT-FFI-01), and `schemas/ffi/nvstx-shim-abi.v1.layout.json` freezes them at task 7 |
| S9 | §3.18 | `debug_snapshot` writes `debug-snapshot.v1` (`src/debug_snapshot.cpp`): a 32-byte header with magic `"NVDS"`, 48-byte entries and 528-byte engine blocks; addresses appear only in development mode. A buffer too small returns `NVSTX_E_LIMIT_EXCEEDED` and sets `*len` to the required size. The layout file freezes at task 7 |
| S11 | §3.8, §3.10 | Work runs when the caller calls `poll` or `engine_fence`. An exception in an engine-scope call fail-stops that engine only: the call that met it returns `INTERNAL_EXCEPTION`, later `submit` calls return `NVSTX_E_INTERNAL` ("engine fail-stopped"), while `poll`, `cancel`, `fence` and `close` keep working, and queued tasks complete `NOT_STARTED`. Context-scope calls keep the context rule. A completion without `QUIESCED` (withheld, or a fence-synthesized `FENCE_UNPROVEN`) leaves its regions pinned, so `region_deregister` returns `BUSY` until the process restarts. `dev_enumerate` with an empty allowlist discovers nothing |
| S12 | §3.2 step 3 | The loader refuses an artifact that is group- or world-writable (`fstat` of the opened fd), because a writer could change the file between the re-hash and `dlopen`. A sealed `memfd` copy (`F_SEAL_WRITE`, `SHRINK`, `GROW`) that is then `dlopen`ed is a further proposal, not implemented |
| S16 | §3.14, §3.15 | `RegistrableMemory` is declared in the allowlisted `ffi` module (an `unsafe trait` is unsafe code). `OwnedBuffer`, a page-aligned buffer with `MADV_DONTFORK` (best effort), is the in-crate memory for tests and tooling; production memory stays CP-015 `native_mem`. One registration per byte per context: an overlapping registration is refused. `Region::read` and `write` take `&mut self` and return `Busy` while any task pins the region. `NativeError` has `OutOfBounds`, `Busy`, `InvalidOp` and `ProtocolViolation`; an unknown or repeated completion is a `ProtocolViolation`, never a release. `NativeContext::create` returns `Self`, with an internal `Arc` shared by devices, regions and engines, so a quarantined region keeps the context alive. The lifecycle (`crate::lifecycle`) is generic over `SyncFamily`, so `loom` models check the production functions; `loom` is a dev-dependency only (SEAM-01) |
| S17 | §3.12 | `nvstx_engine_caps_t.directions` bits follow the §3.12 order: `NVSTX_DIR_ENCODE` = bit 0, then DECODE, ENCRYPT, DECRYPT, COMPRESS, DECOMPRESS, READ, WRITE, PULL, up to `NVSTX_DIR_PUSH` = bit 9 (`#define` constants in the header). While the shim can discover an engine but not run it, the engine is `NOT_IMPLEMENTED`, with the observed directions, algorithms and limits filled in; `PRESENT` waits for the shim's implementation. On DOCA 3.5.0098, `doca_dev.h` has no firmware, PSID, part-number or link-layer query, so those fields are empty or `UNKNOWN`. `max_outstanding` stays 0 (unavailable) until an engine is opened, because its DOCA queries take a context |
| S18 | §3.12 | A device name or PCI address longer than its `nvstx_dev_info_t` field is skipped and logged, never truncated. A failed vendor enumeration makes `dev_enumerate` return `NVSTX_E_DEVICE_ERROR`, never an empty success |
| S20 | §3.12 | The effective state joins the observation with the qualification manifest and the admission policy: `usable` only if observed `PRESENT`, qualified and admitted. In production a present but unqualified engine is `present_unqualified` and the null backend's is `simulated`, never `usable`. In development an admitted engine in either state is `usable_development_only` with the label `simulated` or `present_unqualified`. A not-admitted present or simulated engine is `disabled`. `NOT_IMPLEMENTED`, `ABSENT`, `PROBE_FAILED` and an unknown support value map to `not_implemented`, `unsupported` and `probe_failed`. `crates/nv-stx-nvidia/src/report.rs` `effective()` implements it |
| S21 | §3.12 | The report's wire form is JSON, schema id `nv-stx.ffi.capability-report/1`, `schemas/ffi/capability-report.v1.schema.json` (strict, `additionalProperties: false`); names are snake_case; `fw_version`, `psid`, `part_number` and `pci_bdf` are absent when unavailable; `claim_class` is `runtime_observed` |
| S22 | §3.12 | An unreadable or malformed `/proc/sys/kernel/random/boot_id` fails the report; it is never filled with zeros. `observed_wall_clock_advisory` is supplied by the caller and `None` by default (SEAM-06 owns time) |
| S24 | §3.17, §3.19 | The shim's internal backend interface is asynchronous (#147): `submit` hands one validated task to the device, and `progress` returns the tasks it has finished. Each runs with that engine's lock held, from the queue run at `poll` or `engine_fence`. A submitted task stays in the engine's in-device list, holding its region references, until the backend reports it (INV-FFI-06); the shim never waits on or times out a device task (INV-FFI-19). The null backend finishes each task at once and in submit order |
| S25 | §3.7, §3.12, §3.13 | The DOCA EC engine as built (0.3, #178), DOCA 3.5.0098. `doca_dev_open` runs at the first `engine_open` of an EC engine on that device, never at discovery (F44); discovery keeps the devinfo list for it. Each shim engine has its own `doca_ec` context and progress engine, with `num_tasks` = the engine's `max_outstanding`; each region gets one `doca_mmap` at its first use by an engine. The raw parity matrix for `doca_ec_matrix_create_from_raw` is assumed to be one row per parity block (`RowMajorByRedundancy`); the transpose is built too, so the card run can switch layouts without other changes. Recover (`EC_DECODE`) is accepted only when exactly k blocks survive, the targets are exactly the missing data blocks, and the surviving parity blocks are the lowest-numbered (`k` .. `k+n-1`), because `doca_ec_matrix_create_recover` takes only the missing data indices (`doca_erasure_coding.h:1198`) and does not say which parity it assumes; any other decode completes `UNSUPPORTED` + `QUIESCED`. A buffer list above the observed `max_buf_list_len` is refused, never split. With the engine built and both the create and recover tasks observed, EC is `PRESENT` with matrix kind `cauchy-gf256-0x11d` (`algorithms` bit 17) and the shim's own limits (k ≤ 32, m ≤ 8, `block_size_multiple` 64, `min_alignment` 1; DOCA has no devinfo query for them); `vendor-pins.toml` keeps `matrix_kinds = "qualify-in-M0"`, so the report says `present_unqualified`. The matrix byte order, DOCA's GF(2^8) polynomial, its recover rule, chained-buffer semantics, whether `doca_ctx_start` is synchronous and fence behaviour are vendor facts for the card run (WP-M0-09 2b-card); nothing here claims them |
| S26 | §3.6 row 25, §3.5, §3.10, §3.14 | A DRAIN fence never quarantines work a healthy device still holds: it returns `BUSY`, changes nothing, and `Engine::fence` returns `FenceOutcome::Draining` (poll, then fence again). STOP, or a fence on a fail-stopped engine, completes the tasks still in the device `FENCE_UNPROVEN` + `SYNTHESIZED` without `QUIESCED`; if the device reports such a task later, the report is ignored and its references stay held. The fence result's `tasks_synthesized` and `quarantined_bytes` count those tasks |
| S27 | §3.19 | The test-only fake DOCA and its build separation (the §3.19 "Fake DOCA" row) |
| S30 | §3.6 rows 11 and 17, §3.8 | A vendor error completion without vendor-documented fence proof is not `QUIESCED`; a refusal before the device saw the task is. `region_deregister` returns `DEVICE_ERROR` (`message_id` `region_release_failed`) and quarantines the region when the device mapping cannot be torn down; `engine_open` returns the backend's status (`message_id` `backend_open_failed`) when the backend cannot set the engine up, and a discovered `max_outstanding` of 0 means unavailable. The message ids are 37 and 38 in `native/nvidia-shim/src/messages.hpp`; they become stable when `schemas/errors/nvstx-shim-status.v1.json` is created |

### 3.23 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). SEAM-19 §3.28 defines the profiles, the host classes and when "a BlueField exists";
this subsection does not redefine them. It lists each BlueField-only statement of this seam and how it reads in each
profile. Every statement not listed applies to both profiles unchanged, and nothing here relaxes a `bluefield` rule.

- [ARCH] (MVP §24 L1775; SEAM-19 §3.28.2, INV-DEP-58) The shim and every NVIDIA engine behind it (DOCA, NIXL and the
  cuObject server library) exist only in `bluefield` artifacts. A `generic-host` artifact, on either architecture,
  contains no shim, no `nv-stx-nvidia-sys` or `nv-stx-nvidia` crate, no CP-015 and no DOCA library, so no
  `generic-host` process can load the shim. CP-010..CP-012 may appear only as portable software providers built
  without their DOCA engine feature (SEAM-16 OD-EXT-31 (a)), which keeps `nv-stx-nvidia` out of the graph. A ConnectX or other NIC on a plain host, with or without DOCA
  installed, is not a BlueField: that host is `generic-host` and gets no shim.
- [ARCH] (MVP §24 L1775) Data transforms on a generic host come from portable software providers (SEAM-16, D35 item 3),
  never from the shim's null backend, which stays `SIMULATED` and refused in production (INV-FFI-24).
- [ARCH] (MVP §24 L1776) Until the operator decides D35.2, `generic-host` is for development and test only.
- [ARCH] (MVP §24 L1780) A `generic-host` node is not deployable, and records no generic-host evidence, until the
  rules SEAM-19 §3.28 tags "D35 item 2" are implemented.

**CT-FFI-11 positive control** [PROPOSED] (XO ruling R-G, 2 November 2026; owner: lane nv-stx8). Off-card evidence
that idle storage maps no shim must include a positive control: run it on Graviton (aarch64), with the shim placed on
the library path, so that a load would have been possible. An x86_64-only run passes trivially, because no aarch64
shim can load there, and is never evidence for CT-FFI-11. That run is generic-host evidence under SEAM-19 §3.28.5; it
never satisfies CT-FFI-11's real-card half.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §3.3 "Single target: `aarch64-unknown-linux-gnu`" (DIST §1 L17; MVP §23 L1690) | Unchanged: it is the shim's target, and the shim ships only in `bluefield` artifacts | No shim, so no shim target. The `generic-host` server triples (SEAM-19 §3.28.2) never build or carry the shim |
| §3.2 load step 1: the agent verified the artifact's "ARM64 target" at installation | Unchanged | No shim artifact is ever installed. A `generic-host` manifest that declares a native dependency on the shim or DOCA is refused at install step 7 (SEAM-19 §3.28.2) |
| §2 rows `nv-stx-storage` and `nv-stx-lb`: load the shim only when an admitted profile activates CP-010/011/012/015 or the remote-RDMA profile | Unchanged | Never loaded: those NVIDIA engines and CP-015 are absent from the artifact (MVP §24 L1775). `nv-stx-storage` starts without NVIDIA libraries, as §3.2 already requires for DEV-0 |
| §2 row `nv-stx-kms`: optional DOCA AES-GCM/SHA/PKA consumer | Unchanged | Never: the Arm or x86_64 software implementation is the only one, and until D35.2 only the development KMS runs (MVP §24 L1776) |
| §3.12 capability discovery and reports, including "ARM64 availability does not establish BlueField compatibility" | Unchanged | The shim reports nothing, because it is absent. Neither aarch64 nor a ConnectX NIC with DOCA establishes a BlueField (MVP §24 L1775) |
| §3.13 build and pins: off-card ARM64 build box, `vendor-pins.toml`, the DOCA backend | Unchanged | Not built for `generic-host` artifacts |
| INV-FFI-13: the empty core and the listed services never load the shim | Unchanged | Holds unchanged; in `generic-host` it also holds for `nv-stx-storage`, `nv-stx-lb` and `nv-stx-kms` |
| §3.24 fabric shim (0.5) | Unchanged; not built for `bluefield` artifacts | The only native boundary a `generic-host` artifact may carry, and only when the build enables `provider-fabric` (off in every default and `generic` set) |
| §9 fsp01 limits, including the data-disk row (MVP §1 L48), and the real-card and multi-card levels of §10 | Unchanged; BlueField `NOT_AVAILABLE` rows stay open (D35.5) | A generic-host run is recorded at level `generic-host` or `multi-host` and never ticks a real-card or multi-card row [ARCH] (MVP §24 L1777, L1779; SEAM-19 §3.28.5) |

### 3.24 Fabric shim: vendor-neutral RDMA (D35 item 4, 0.5)

[PROPOSED] The non-NVIDIA RDMA plugin of D35 item 4 has its own native boundary, `native/fabric-shim/`, beside the
NVIDIA shim. It is separate so that a `generic-host` artifact never contains `nv-stx-nvidia*` (§3.23; SEAM-19 §3.28),
and so that the NVIDIA shim's vendor pins, DOCA backend and engine catalogue stay unchanged. The design record is
lane nv-stx8's D35 EFA plugin design note, accepted by the XO on 2 November 2026: NIXL's LIBFABRIC backend first, with
direct libfabric kept as the documented fallback. This version adds only the scaffolding.

| Item | Statement |
|---|---|
| Files | `include/nvstx_fabric_shim.h` (the normative ABI text), `src/api.cpp`, `src/guard.hpp`, `src/backend_null.cpp`, `nvstx_fabric_shim.map` (version script, one exported symbol), `CMakeLists.txt`, `tests/fabric_tests.cpp` |
| ABI | `NVSTX_FABRIC_ABI_MAJOR 0`, `NVSTX_FABRIC_ABI_MINOR 1`. 0.x is pre-freeze; ABI 1.0 freezes with the libfabric backend. Soname `libnvstx_fabric_shim.so.0`. One exported symbol: `nvstx_fabric_status_t nvstx_fabric_query_api(uint32_t abi_major, uint32_t abi_minor, const nvstx_fabric_api_v0_t **out)`. A major other than 0, or a minor above the shim's, returns `NVSTX_FABRIC_E_ABI_MISMATCH` |
| Conventions | The §3.20 set unchanged: C11 header with `<stdint.h>`/`<stddef.h>` only and fixed-width fields; every crossing struct leads with `uint32_t struct_size`; `0` is the only success, and an unknown status is an error; every entry is `noexcept` inside `NVSTX_FABRIC_GUARD`, which maps `std::bad_alloc` to `NVSTX_FABRIC_E_NO_MEMORY` and anything else to `NVSTX_FABRIC_E_INTERNAL_EXCEPTION` (§3.11); Rust imports `extern "C"` only, and ABI v0 has no callback (INV-FFI-02, INV-FFI-03) |
| Statuses | `NVSTX_FABRIC_OK` 0, `_E_INVALID_ARGUMENT` 1, `_E_ABI_MISMATCH` 2, `_E_NO_MEMORY` 3, `_E_INTERNAL_EXCEPTION` 4, `_E_NOT_IMPLEMENTED` 5 |
| Table v0 | `nvstx_fabric_api_v0_t { uint32_t struct_size; uint32_t abi_major; uint32_t abi_minor; uint32_t reserved0; nvstx_fabric_status_t (*build_info)(nvstx_fabric_build_info_t *out); nvstx_fabric_status_t (*probe)(nvstx_fabric_report_t *out); }`. A caller's `out` must carry a `struct_size` of at least the shim's, else `_E_INVALID_ARGUMENT` |
| Build info | `nvstx_fabric_build_info_t { uint32_t struct_size; uint32_t build_flags; char backend[16]; char seam_version[8]; }`. `build_flags` bit 0 `NVSTX_FABRIC_BUILD_NULL_BACKEND` |
| Probe report | `nvstx_fabric_report_t { uint32_t struct_size; uint32_t device_count; char provider[32]; uint8_t write_emulated; uint8_t read_emulated; uint8_t reserved[6]; }`. Emulation is `0` real, `1` emulated, `2` unknown; strings are NUL-terminated and zero-padded |
| Layout (the oracle) | `api_v0`: 32 bytes on LP64 (four `u32`, two function pointers). `build_info`: 32 bytes (`struct_size` 0, `build_flags` 4, `backend` 8, `seam_version` 24). `report`: 48 bytes (`struct_size` 0, `device_count` 4, `provider` 8, `write_emulated` 40, `read_emulated` 41, `reserved` 42). The header's `_Static_assert`s and the Rust `const` asserts both check these numbers |
| Backends | Three backend identifiers: the values of `NVSTX_FABRIC_BACKEND` and the strings in `build_info.backend` (0.6). `null` is the only one built: it opens nothing and reports `device_count = 0`, `provider = ""` and emulation unknown (`2`). `nixl` (NIXL's LIBFABRIC backend) and `libfabric` (direct libfabric) are configure-time errors until the PRs that add them. Any other value is also a configure-time error |
| Loading | The same as §3.2 for the NVIDIA shim: load only an admitted artifact (open, re-hash the fd, refuse a group- or world-writable file, `dlopen("/proc/self/fd/N", RTLD_NOW \| RTLD_LOCAL)`), never `dlclose`. Production refuses a `NULL_BACKEND` build (as INV-FFI-24) |
| Crates | `crates/nv-stx-fabric-sys` (checked-in `#[repr(C)]` bindings and the loader; `unsafe` throughout; **no `build.rs`**; `libc` only) and `crates/nv-stx-fabric` (the safe API: `FabricShim::load`, `probe() -> FabricReport`; `unsafe` only in module `ffi`). Both own SEAM-10, are layer `native` and `portable`, and are reached only by SEAM-01 `[fabric-providers]` |
| Qualification (rulings of 2 November 2026) | The fabric provider (`providers/fabric-transport`, package `nv-stx-fabric-transport`) registers `RdmaKind::Libfabric` (SEAM-09 `TransportKind::RdmaLibfabric` 0x09) only if (i) the report's provider is exactly `efa`, (ii) `device_count ≥ 1`, (iii) `write_emulated == 0` (pull-only is a later step, SEAM-09 OD-TR-08), and (iv) the build is not a null backend outside development. Otherwise it refuses with a typed reason, and never reports `RdmaLibfabric` over libfabric's `tcp`, `sockets` or any other provider. The kind names the mechanism; qualification and admission key on the provider recorded in `BackendId` (`fabric-shim-<abi>/<backend>/<provider>`), never on the kind alone. This is the no-silent-fallback rule (SEAM-09 INV-TR-08, INV-TR-20) applied to NIXL's provider fallthrough (cxi, efa, tcp, sockets) |
| Backend selection, NIXL first (0.6) | [PROPOSED] The provider is given at most one admitted shim artifact per backend slot and tries them in a fixed order, `nixl` then `libfabric`, whatever order they arrive in (design note, accepted 2 November 2026: NIXL first, direct libfabric as the documented fallback). **A capability refusal falls through to the next slot:** the library does not load or does not answer the ABI query, a table call fails, the report is malformed, or qualification refuses it. **An integrity or configuration fault refuses the whole selection, with no fallback:** an admission error (digest mismatch, writable or non-regular file, unsigned or null build in production, ABI or build-flag mismatch), a `build_info.backend` that differs from its slot, a duplicate slot, or a null build outside development. A tampered or mis-deployed artifact is fixed, not routed around. The first slot that qualifies registers, and the earlier slots' refusals are reported with the registration (`fell_back_from`). If none qualifies, the provider refuses with every reason. A null-backend build is accepted in any slot only in development, where qualification then refuses it. A fallback never changes the kind (`RdmaLibfabric`) or the provider rule (`efa`, real write), so it is not a transport fallback (SEAM-09 INV-TR-08 is unaffected). The serving backend is visible in `BackendId` |
| Scope | The provider is off by default: the services' feature `provider-fabric` is in no default and no `generic` set. With the null backend only, it cannot register on any host. Its SEAM-09, SEAM-12, SEAM-16 and SEAM-26 rows are nv-stx's D35 item-4 contract follow-up |

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-FFI-01 | No C++ exception crosses the ABI; every exported function and table entry is `extern "C"` + `noexcept` with catch-all translation to a bounded status | [ARCH] (MVP §4 L292) | CT-FFI-04 |
| INV-FFI-02 | No Rust panic unwinds into native code | [ARCH] (MVP §4 L292) | CT-FFI-05 |
| INV-FFI-03 | ABI v1 contains no native-to-Rust callback; completions are delivered by `poll` | [PROPOSED] | CT-FFI-05 |
| INV-FFI-04 | Only status 0 is success; unknown statuses are errors; error translation never publishes success | [ARCH] (MVP §4 L292) | CT-FFI-02, CT-FFI-03 |
| INV-FFI-05 | Buffer bounds, counts and limits are validated before every native call, in Rust and again in the shim, with overflow-checked arithmetic | [ARCH] (MVP §4 L294; §8 L582) | CT-FFI-07 |
| INV-FFI-06 | Registered memory stays alive until every operation, retry, error and DMA completion referencing it has drained; `Drop` never frees device-owned memory | [ARCH] (MVP §4 L294) | CT-FFI-08 |
| INV-FFI-07 | A task is successful only if status 0, `QUIESCED` set and `bytes_out` matches the expected length | [ARCH] no false success (MVP §4 L292; §9 L593); the `QUIESCED` test is [PROPOSED] | CT-FFI-09 |
| INV-FFI-08 | After fail-stop the engine/device is fenced before its memory is reused; without quiescence proof memory is quarantined until process exit and qualified driver cleanup | [ARCH] (MVP §4 L292; PDE §5 L119) | CT-FFI-10 |
| INV-FFI-09 | Cancellation, timeout, dropped futures, worker death, binding revocation, debugger detach or process restart never authorize buffer reuse | [ARCH] (MVP §12 L936; MKT §12 L612; ADMIN §9.5 L342) | CT-FFI-09, CT-FFI-27 |
| INV-FFI-10 | Exactly one completion per accepted task; a rejected submit holds no reference | [PROPOSED] | CT-FFI-09 |
| INV-FFI-11 | Every `unsafe` block in the FFI crates carries a reviewed `// SAFETY:` comment covering ownership, bounds, aliasing and lifetime | [ARCH] (MVP §4 L292) | CT-FFI-14 |
| INV-FFI-12 | The shim compiles only against the pinned vendor headers recorded in `vendor-pins.toml`; release records use immutable versions | [ARCH] (MVP §4 L292; NVI §1 L13) | CT-FFI-13 |
| INV-FFI-13 | The empty core never loads the shim or vendor libraries and never runs DOCA discovery; `nv-stx-agent`, `nv-stx-console`, `nv-stx-verifier`, `nv-stxctl`, `nv-stx-plugin`, `pdk-mcp` and ordinary sandboxed plugin workers never link `nv-stx-nvidia-sys` | [ARCH] empty core (MVP §3 L183, L189; ADMIN §9.7 L368; NVI §3 L138); the list of non-linking components is [PROPOSED] (qualified native processing workers: OD-FFI-10) | CT-FFI-11 |
| INV-FFI-14 | Capabilities and task limits are discovered when a consuming provider activates; unsupported or simulated capabilities are reported as such and never emulated as a pass | [ARCH] (MVP §2 L58; §3 L254; PDE §2 L45) | CT-FFI-12 |
| INV-FFI-15 | No raw pointer, handle, MR, rkey or export blob leaves the trusted data service through REST, telemetry, plugin worker APIs or another namespace's operation | [ARCH] (ADMIN §9.3 L302; MKT §9 L336, L412; CPD §4 L165) | CT-FFI-17, CT-FFI-30 |
| INV-FFI-16 | A registration exposes exactly one granted window; a request that would expose a wider region is rejected | [ARCH] reject wider NIC registrations or use an isolated bounded staging region; software labels cannot protect an overbroad registration (MKT §9 L440; CPD §1 L63; MVP §6 L430); one-window-per-registration is [PROPOSED] | CT-FFI-18 |
| INV-FFI-17 | A region changes owner tag only when idle, and only after `region_rekey` if it was ever exported for remote access | [ARCH] revoke/fence, clear, relabel, new capability before cross-namespace reuse (MKT §12 L612); shim rule [PROPOSED] | CT-FFI-19 |
| INV-FFI-18 | Every region, key and peer referenced by an operation carries the operation's owner tag | [PROPOSED] | CT-FFI-17 |
| INV-FFI-19 | Vendor completion callbacks do bounded work only: write a ring record and signal | [ARCH] (MKT §12 L610; MVP §20 L1524) | CT-FFI-29, CT-FFI-31 |
| INV-FFI-20 | NVIDIA call limits never become object-size limits; the shim rejects oversize tasks and segmentation happens above it | [ARCH] (MVP §8 L582; §20 L1524; MKT §12 L614; CONF §5.2 L198) | CT-FFI-21 |
| INV-FFI-21 | The shim is loaded only from an admitted, digest-verified artifact (signed in production, unsigned only in local development mode); never by tenant request | [ARCH] (MVP §20 L1448; §4 L302; ADMIN §9.5 L344) | CT-FFI-28 |
| INV-FFI-22 | NIXL backend is explicit and pinned; NIXL success alone is not reported as RDMA; unavailable backend is an error, never a silent fallback | [ARCH] (MVP §2 L74; §4 L296; NVI §2 L97) | CT-FFI-20 |
| INV-FFI-23 | Capability reports are runtime observations, never hardware-measured evidence | [ARCH] (MVP §3 L262) | CT-FFI-12 |
| INV-FFI-24 | Null-backend, sanitizer and fault-injection builds are labelled in `build_info` and rejected by production admission | [PROPOSED] | CT-FFI-25 |
| INV-FFI-25 | AES-GCM through the shim is AES-256 with 96-bit IV and 128-bit tag only; plaintext/key exposure to ordinary device memory is declared in capabilities | [ARCH] (MVP §10 L639; §4 L337; CONF §3.4 L132) | CT-FFI-22 |
| INV-FFI-26 | ABI major mismatch, a too-old minor, or an unknown `required_flags` bit is rejected; struct sizes are prefix-checked | [ARCH] versioned C ABI; unknown required capabilities rejected (MVP §4 L304, L333); prefix-size rule [PROPOSED] | CT-FFI-01 |
| INV-FFI-27 | Registered memory and shim fds are not inherited by child processes | [PROPOSED] (supports the inherited-descriptor isolation tests of DIST §1 L19) | CT-FFI-26 |
| INV-FFI-28 | Hardware counters the device does not expose are absent, never zero | [ARCH] (MVP §16 L1127) | CT-FFI-12 |
| INV-FFI-29 | DOCA crypto acceleration never stands in for key custody; only `KeyProvider`-released data keys enter the shim, never KMS root or wrapping material | [ARCH] custody (MVP §10 L690); no root material exposed by native crypto adapters (MVP §20 L1501); data-key-only rule [PROPOSED] | CT-FFI-22 |
| INV-FFI-30 | C/C++ plugin-owned worker packages are rejected; ordinary sandboxed workers never link the shim; a Rust worker with declared, separately qualified native dependencies is admitted only under the qualified native processing profile, with mapping, device context and outstanding work under broker lifetime/control (whether that dependency may be this shim is OD-FFI-10) | [ARCH] (MVP §18 L1362; §20 L1521; §23 L1760; DIST §1 L11; CPD §4 L165) | CT-FFI-24 |
| INV-FFI-31 | The shim exposes no operation that changes firmware, device configuration, NIC/eSwitch forwarding, routing or offloads | [ARCH] (MVP §3 L189; MKT §9 L444; DIST §2.1 L51); operation-catalogue rule [PROPOSED] | CT-FFI-36 |
| INV-FFI-32 | At most one outstanding cuObject task per (token, client registration); a copied token never extends the descriptor lifetime; client registrations are kept alive for the whole offload | [ARCH] (MVP §12 L928) | CT-FFI-35 |
| INV-FFI-33 | Provider deactivation, adapter disablement or shim replacement stops new submits and drains or fences every outstanding task before any referenced memory is released or a different shim build is loaded | [ARCH] (ADMIN §9.7 L368; MVP §15 L1079; MKT §12 L612); sequence [PROPOSED] | CT-FFI-33 |
| INV-FFI-34 | Stale rkeys/tokens and delayed completions are tested against the exact pinned vendor SDK behaviour before a profile is qualified | [ARCH] (NVI §5 L156) | CT-FFI-32 |

## 5 Versioning and compatibility

| Aspect | Rule | Tag |
|---|---|---|
| ABI version | `NVSTX_SHIM_ABI_MAJOR.MINOR` starting at 1.0; independent of `SEAM_VERSION` (document version, 0.6). Load-time compatibility is decided by ABI major/minor, `required_flags` and `vendor_pins_digest`; the build's `seam_version` is diagnostic only (§3.2 step 4) | [PROPOSED]; diagnostic seam version: M0 §11 F50, applied by operator decision, 31 October 2026 (D22) |
| Minor bump | Additive only: new function-table members appended, new optional struct fields appended (struct size grows), new status codes, new op/engine kinds, new optional flags. Old Rust callers keep working; new Rust callers request `min_abi_minor` and treat absent members as unsupported | [PROPOSED] |
| Major bump | Any removal, reordering, size shrink or semantic change of an existing member/field/status. A major bump ships a new soname (`libnvstx_nvidia_shim.so.2`), a new entry contract and new golden layout; both majors may be packaged during a transition | [PROPOSED] |
| Required behaviour | Expressed only through `required_flags`; a callee that does not understand a bit rejects | [ARCH] reject unknown required capabilities (MVP §4 L333) |
| Mixed versions across nodes | `nv-stx-lb` and `nv-stx-storage` on different nodes may run different shim minors and vendor builds; the export envelope's `envelope_version` and `vendor_version_id` must match for a NIXL transfer, otherwise `TRANSPORT_UNAVAILABLE` and SEAM-09 picks another worker or rejects | [ARCH] check reachability/capabilities before dispatch, no silent fallback (MVP §12 L958); envelope rule [PROPOSED] |
| Vendor upgrades | Any change of DOCA/BSP/firmware/cuObject/NIXL/UCX is a new `vendor-pins` profile, new header digests, re-run of the CT suite on real hardware and re-qualification of data integrity and throughput | [ARCH] (MVP §19 L1408; NVI §1 L13) |
| EC compatibility | The EC matrix kind used to encode a stripe is recorded by CP-012/PF; the shim encodes and decodes only matrix kinds listed as qualified for the active vendor-pins profile, and any other recorded kind yields `UNSUPPORTED` (an explicit error, never reinterpretation). Dropping a matrix kind from a profile is a provider change under the Section 20 warning-only policy: the shim keeps no legacy decoder for it. For kinds the profile keeps, a vendor-pins change re-runs the golden fixtures as data-integrity re-qualification | [ARCH] missing decoder is an explicit error (MVP §9 L605); operator owns compatibility, no historical compatibility machinery or legacy-reader retention (MVP §20 L1448; §10 L635; §23 L1690; CPD L150); re-qualify on matrix change (MVP §19 L1408); shim rule [PROPOSED]; record format is SEAM-04 |
| Provider changes | Plugin/provider replacement carries the warning-only policy; there is no historical compatibility machinery, but runtime ABI admission and active DMA safety still apply | [ARCH] (MVP §20 L1448, L1460) |
| Golden files | `schemas/ffi/nvstx-shim-abi.v1.layout.json` is append-only within major 1; a CI test fails on any change to an existing entry | [PROPOSED] |
| Versioned from first prototype | Provider ABI is versioned from the first prototype | [ARCH] (MVP §21 L1584) |

## 6 Failure semantics

| Failure | Detection | Result to caller | Recovery | Tag |
|---|---|---|---|---|
| Shim artifact missing, digest mismatch, ABI mismatch | `ShimLibrary::load` | Provider activation fails; capability report `observed=PROBE_FAILED` with reason | Operator installs the admitted artifact; no fallback to another library | [ARCH] missing required provider makes operations unavailable (MVP §20 L1448) |
| Vendor library missing or wrong soname at `dlopen` | `dlopen` error | As above, `vendor_component=LIBC` detail | BSP/profile fix through NVP | [PROPOSED] |
| Capability absent | discovery | `FFI_CAPABILITY_UNSUPPORTED` (`unsupported_feature`); SEAM-09 selects another qualified worker or rejects; never emulates | — | [ARCH] (MVP §12 L958; §3 L254) |
| Argument/bounds error | shim or Rust validation | `FFI_INVALID_ARGUMENT`/`FFI_OUT_OF_BOUNDS` (`internal`); nothing submitted | Bug; audit as internal error | [ARCH] (MVP §4 L294) |
| Queue full | `submit` | `FFI_QUEUE_FULL` (`overloaded`); SEAM-21 propagates (S3 `SlowDown` only at the edge) | Retry after a completion | [PROPOSED] |
| Device task error | completion | `FFI_DEVICE_ERROR` (`device_lost`); one task fails; engine stays `READY` unless the vendor marks it fatal | SEAM-05/09 decide retry or reroute | [PROPOSED] |
| Integrity error (AES-GCM tag, decompress, EC) | completion | `FFI_DATA_INTEGRITY` (`integrity_failure`); no bytes released to clients | Read repair / alternate replica (SEAM-05) | [ARCH] never expose unauthenticated decrypted bytes (MVP §9 L609) |
| Caught C++ exception | wrapper | `FFI_NATIVE_EXCEPTION` (`internal`); engine (or context) fail-stop | Fence; quarantine if unproven; supervised restart | [ARCH] (MVP §4 L292) |
| Escaped exception (bug) | `std::terminate` | Process abort | Supervisor restart (SEAM-19); peers keep loaned windows quarantined until cleanup observed | [ARCH] qualified fail-stop (MVP §4 L292) |
| Rust panic in a service thread holding shim objects | panic | Under `unwind`, `Drop` impls move device-owned memory to quarantine; under `abort`, process exits | Supervisor restart | [PROPOSED] |
| Fence without quiescence proof | `FENCE_UNPROVEN` | `FFI_FENCE_UNPROVEN` (`device_lost`); provider not ready; quarantined bytes reported; production readiness closed | Process restart, then re-discovery; release only after cleanup | [ARCH] (ADMIN §9.5 L336; PDE §5 L119) |
| Ambiguous outcome (completion lost because the process died) | restart | No result for that task | SEAM-05 reconciles by commit/upload ID; never assume failure or success | [ARCH] (MVP §9 L597; PDE §5 L115) |
| Peer envelope mismatch | `peer_load` | `FFI_TRANSPORT_UNAVAILABLE` (`unsupported_feature`) | Choose another worker; no TCP fallback in accelerated profiles | [ARCH] (MVP §4 L296; §12 L958) |
| Quarantine exceeds budget | `quarantined_bytes` gauge above `quarantine_limit` (proposed default: the smaller of 64 MiB and 25 % of the service's registered-memory budget; SEAM-21 owns the final value) | New registrations refused (`FFI_RESOURCE_EXHAUSTED`, `overloaded`); provider reported not ready | Drain and restart the affected service | [PROPOSED] |

The shim never retries a vendor call on its own and never times out a task [PROPOSED]; retries, deadlines and
idempotency are decided above the seam (SEAM-05, SEAM-09, SEAM-20). Crash recovery has no persistent FFI state: on
restart the shim is reloaded and capability discovery re-runs; all registrations are new [PROPOSED].

## 7 Security and isolation

| Topic | Rule | Tag |
|---|---|---|
| Trust | The shim and vendor libraries run inside the trusted data service TCB; a compromised trusted multi-namespace service is a baseline TCB failure | [ARCH] (MVP §18 L1299) |
| Authority | Only system administrators or delegated infrastructure roles admit hardware operations and adapters; no adapter infers hardware authority from a bucket binding or tenant installation | [ARCH] (ADMIN §9.7 L362; PDE §5 L109) |
| Tenant code | Ordinary sandboxed (tenant) workers never receive shim handles, host pointers, raw registration keys or another namespace's buffers; generic workers use `host.request_native_operation(approved_operation, opaque_handles)` whose handles reveal no native address | [ARCH] (CPD §4 L165; MKT §9 L409, L412) |
| No tenant native code | No arbitrary native library from a tenant can be loaded into LB, storage or KMS | [ARCH] (MVP §4 L302) |
| Namespace isolation of memory | Exclusive active namespace ownership of registered windows; hardware-enforced range per window; fenced and cleared reassignment | [ARCH] (MVP §12 L952; MKT §12 L612) |
| Compromised worker | Must be unable to register foreign memory or perform cross-namespace DMA | [ARCH] (MVP §18 L1299; §6 L428-L430) |
| Software labels | `owner_tag` checks are defence in depth; they never make an overbroad registration safe | [ARCH] (CPD §1 L63; MKT §12 L612) |
| Wire confidentiality | mTLS protects control only; RDMA payloads need the isolated fabric and qualified encryption policy from SEAM-09/SEAM-12 | [ARCH] (MVP §12 L956; §20 L1526) |
| Keys | AES-GCM through DOCA takes key and plaintext in ordinary memory; acceptable in the baseline trusted-operator model, refused by future confidential profiles via `plaintext_exposure` | [ARCH] (CONF §3.4 L132; §7 L314; MVP §4 L337) |
| Diagnostics | No addresses, keys, tokens or payload in production diagnostics; development snapshots may contain addresses and are access-controlled development artifacts | [ARCH] (ADMIN §9.5 L338); field rules [PROPOSED] |
| Development mode | Unsigned shim builds load only in locally enabled development mode, with digest, target/ABI and layout checks still enforced; a fault-injection build is development-only | [ARCH] (ADMIN §9.5 L344; MVP §3 L250) |
| Evidence classes | Capability reports never upgrade to hardware-measured claims; device firmware identity in a report is an observation | [ARCH] (MVP §3 L262) |
| Vendor proxy | There is no generic vendor-command proxy through the shim or management API | [ARCH] (ADMIN §9.3 L307) |
| NIXL backends | NIXL backend plugins are privileged native transport code, not a tenant-extension interface; the shim loads only the backend pinned in the admitted vendor-pins profile | [ARCH] (MKT §2 L64; MVP §2 L74); loading rule [PROPOSED] |
| Unsafe exceptions | Any unsafe Rust in these crates is explicit, bounded and system-qualified with dependency, ownership/lifetime and fault evidence; tenant installation or a bucket binding cannot grant one | [ARCH] (MKT §5 L180; MVP §4 L300; DIST §1 L13) |
| Release checks | Under the confidential layer (stage C3), identical release checks apply before direct RDMA capability issuance and scoped native buffer mappings; the baseline applies the same order: SEAM-09 grant check first, then `region_register`/`region_export` | [ARCH] for C3 (CONF §14 L557); baseline ordering [PROPOSED] |

## 8 Performance and resource budgets

| Item | Value | Tag |
|---|---|---|
| Empty core cost | Zero: no shim, no vendor library, no device context, no pinned memory, no hugepages | [ARCH] (MVP §3 L189) |
| cuObject server per-call limit | 1 GiB per GET/PUT library call; ten scatter/gather entries per operation (server 2.0.0). Vendor documentation states the same: "Maximum operation size: 1 GiB per handleGetObject() or handlePutObject() call" and "Maximum scatter-gather entries: 10 entries per operation" (NVIDIA cuObject Server Release Notes v2.0.0, "Known limitations", read 1 November 2026). The same notes say "Binaries compiled with older versions are not expected to work with this version", so a server-version change is a new vendor-pins profile (§5) | [ARCH] (MVP §2 L66) — integration constraints, not object limits; vendor citation added |
| cuObject server memory | Recommended minimum 16 GB RAM (server 2.0.0; Release Notes v2.0.0: "Minimum 16 GB system RAM recommended"); must fit the whole-stack budget on a 32 GB B3220 alongside TiKV/PD and the card baseline (≈2.0 GB idle) | [ARCH] (MVP §2 L66; §3 L234); card facts brief §6 |
| cuObject client registration | 4 GiB minus 64 KiB (client side, reported for segmentation; cuObjClient API Specification v1.3.1: `cuMemObjGetDescriptor` maximum "4 GiB - 64 KiB", reduced from 4 GiB in client v1.2.0; not rechecked) | [ARCH] (MVP §2 L68) |
| Registration frequency | Reusable registered pools; no allocation or registration per object | [ARCH] (MVP §18 L1229) |
| Rekey cost | Measured per engine in M0; drives window size and reuse policy (SEAM-09) | [PROPOSED] |
| Shim call overhead | Target p99 ≤ 2 µs per `submit` or `poll` call excluding vendor time, on Cortex-A78AE, to be measured in M0 | [PROPOSED] engineering target, not a measurement |
| Completion batch | `poll` default `cap` 64; no allocation on the completion path | [PROPOSED] |
| Per-engine outstanding | Default 256, clamped to discovered `max_outstanding` | [PROPOSED] |
| Registered memory on dev card | Must fit under the card's memlock limit (≈4 GB on fsp01) together with quarantine headroom; no hugepages assumed (none configured on fsp01). Per-service split of the SEAM-09 §8 budget (combined target ≤ 320 MiB, hard cap 512 MiB across nv-stx-lb and nv-stx-storage; sized by SEAM-21/SEAM-19 after M0 measurement); this seam sets no separate figure | [PROPOSED] (SEAM-09 §8); card facts brief §6 |
| BF3 compression | No hardware compression on BF3; LZ4 compression is budgeted on Arm CPU; DOCA decompression where qualified | [ARCH] (MVP §2 L70; §10 L635) |
| Zero-copy | Never promised when TLS, codecs or ownership need copies; report actual copies and registered bytes | [ARCH] (MVP §12 L936, L956; §18 L1235, L1333) |
| Native queues and buffers | Counted in the admitted per-service budget and in the whole-stack fit | [ARCH] (MVP §3 L230, L234) |

## 9 Stage applicability

Stage definitions follow MVP §21 L1556-L1584 and PDE §7 L139-L154. "fsp01" is the single BF3 B3220 development card
(DOCA 3.5.0098, BSP 4.16.0, firmware 32.50.1002, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39, 4 KiB
pages, 16 × A78AE, 32 GB, no hugepages, memlock ≈4 GB, p0/p1 cabled port-to-port, data disk host-exported over
NVMe-oF, no gdb/lldb on card, clock not synchronized, no BFB or firmware change outside the gated upgrade runbook)
(brief §6; operator decision, 1 November 2026 (D26), superseding D11's 3.0.0058 pin). Every card run is inside
`card-guard`: thermal control is throttle-only, with no run-length cap and a heartbeat timeout covering the whole run
(operator decision, 1 November 2026 (D25), superseding D2 and D3). Untagged cells are this seam's [PROPOSED] stage
assignments; tagged cells cite the architecture.

What a single fsp01 card can and cannot prove for this seam (applies to every row):

| Limit | Consequence for SEAM-10 evidence |
|---|---|
| One card, no second BF3/BF4, no switch | Same-card IPC and the p0↔p1 port-to-port loopback do not prove remote RDMA [ARCH] (PDE §2 L41-L42, L45); NIXL/cuObject remote enforcement, rekey/stale-descriptor and peer fencing tests are multi-card only |
| No BF4 | No BF4 row, no BF4 compression query, no BF4 production qualification; BF3 results never stand in for BF4 [ARCH] (MVP §10 L686; NVI §2 L101) |
| Data disk is the host's NVMe exported to the card over NVMe-oF/RDMA (`nvme1`, traddr 192.168.98.1) | Fails "a BlueField must actually own or access the disks without a host storage service" [ARCH] (MVP §1 L48), so no end-to-end PUT/GET through the shim on fsp01 counts toward the M0 disk stop/go criterion (MVP §21 L1582) or the M1 combined BF3 profile; every such record is labelled development-only. The same SF↔host link and RDMA stack carry that disk traffic, so NIC/RDMA counters on fsp01 mix NVMe-oF bytes with nv-stx bytes |
| SF `enp3s0f0s0` ↔ host `enp1s0f0np0` (192.168.98.0/24) is a host-to-own-card link | A client on the fsp01 host is not a fabric client and not a supported cuObject client system; results are labelled "host-attached, unqualified client" |
| DOCA 3.5.0098 on the card (0.2: operator decision, 1 November 2026 (D26), superseding D11's 3.0.0058), while the architecture cites DOCA 3.4/3.5 documentation | Capability evidence is for 3.5.0098 only; nothing is inferred for another release or BF4, and evidence taken on 3.0.0058 stays labelled with that release. 3.5.0098 is the development pin for M0 and the DEV stages; the production release stays open (OD-FFI-04) |
| Pre-existing card software (kubelet + doca-telemetry-service pod, OVS, DMS, XLIO/VMA, ≈2.0 GB idle) | Counted in the whole-stack fit, never disabled to make the shim fit [ARCH] (MVP §3 L214) |
| No gdb/lldb on card, clock not synchronized, `card-guard` | Shim source debugging needs the on-demand debugger artifact; capability reports carry only monotonic time; on-card runs go through `card-guard` (throttle-only, no run cap, D25), and fuzz/sanitizer budgets run off card |

| Stage | Frozen / built | What fsp01 (one BF3) can prove | Needs more hardware or vendor input |
|---|---|---|---|
| **M0** | Freeze ABI v1.0 header, handle encoding, status table, struct/`required_flags` convention, completion `QUIESCED` contract, ownership state machines, export envelope v1, capability report schema v1, vendor-pins schema, loading model, `SAFETY` and lint rules, build-flag labelling [ARCH: M0 freezes the native ABI (MVP §21 L1566); provider ABI versioned from the first prototype (MVP §21 L1584); pin native ABI/loading policy (MVP §23 L1690)]. The capability report and vendor-pins schemas are this seam's part of the API-B02 qualification evidence format [ARCH] (COV §2 L34: M0 evidence format). Build the shim skeleton with null backend and real DOCA EC/decompress/AES-GCM/DMA, cuObject server and NIXL probes; `nv-stx-nvidia-sys` bindings; a capability-probe example in `crates/nv-stx-nvidia/examples/` (test tooling, not a product binary). Produce the BF3 native-dependency BOM row [ARCH] BOM (MVP §21 L1566). At the freeze commit that sets this document to 1.0, `NVSTX_SHIM_SEAM_VERSION` becomes "1.0", the shim is rebuilt, CT-FFI-01 reruns, and the M0 real-card tests (WP-M0-09) rerun on the shim stamped 1.0 (M0 §11 F50, applied by operator decision, 31 October 2026 (D22)) | Device enumeration of `mlx5_0..mlx5_3`; capability report for the pinned DOCA release (3.5.0098, D26); EC encode/decode known-answer tests on device; LZ4 decompression vs CPU reference (prior `doca_bench` LZ4 naming quirks recorded) and a DEFLATE probe on the pinned release; BF3 hardware compression reported unsupported; AES-GCM status probe (OD-FFI-05); cuObject server 2.0 loads on Arm with a GPU-less verbs test client on the fsp01 host (prior lab evidence, re-run through the shim, labelled host-attached and unqualified); NIXL ARM64 build with UCX over the p0↔p1 port-to-port link, labelled same-card loopback (whether that path leaves the card is itself qualify in M0); exception/panic injection and fail-stop on real vendor calls; per-engine `fence_proof` investigation; registered pools under the 4 GB memlock limit; this seam's share of the BF3 whole-stack pinned-buffer/accelerator budget [ARCH] (MVP §21 L1570) | BF4 card and its SKU/BSP/DOCA row: M0 delivers the stack on selected BF3 *and* BF4 SKUs [ARCH] (MVP §21 L1570); a supported cuObject/DOCA package — failure to obtain one forces an architecture revision [ARCH] (MVP §21 L1582); local disks the card owns or accesses without a host storage service (not fsp01's NVMe-oF disk) [ARCH] (MVP §1 L48; §21 L1582); second card for remote RDMA [ARCH] (MVP §21 L1570; PDE §2 L42); a supported cuObject client system (client 1.3.1 is Grace-only ARM64) [ARCH] (NVI §2 L95); production DOCA release choice (OD-FFI-04, still open; DOCA 3.5.0098 is the development pin, operator decision, 1 November 2026 (D26), superseding D11); vendor answers on AES-GCM status, fence guarantees, task limits, licensing/redistribution and buffer paths [ARCH] (NVI §6 L179; CONF §13.1 L487, L489), with the operator as the NVIDIA contact for AES-GCM status, fence guarantees, cuObject server packages and licensing terms (operator decision, 31 October 2026 (D11)) |
| **DEV-0** | No shim in the zero-plugin core [ARCH] (MVP §3 L183, L189). The first raw provider slices are CP-014/019/021/013/018/023 [ARCH] (PDE §7 L145); CP-015 is not among them, so they run without the shim [PROPOSED]. Off-card CI produces the shim `.so` with sanitizer, symbol and glibc checks | `nv-stx-agent` and an idle `nv-stx-storage` have no shim or `libdoca*` in `/proc/<pid>/maps`; raw S3 path and restart recovery work without the shim (development evidence only: the XFS pool is on the host-exported NVMe-oF disk) | A card-owned data disk before any of this counts as qualification evidence |
| **DEV-1** | Shim artifact packaged as a declared native dependency and deployed unsigned under local development mode through the console channel [ARCH] (PDE §7 L146; ADMIN §9.5 L344); capability report projected to node `/accelerators` and shown by `nv-stxctl`; debug snapshot exposed through `pdk-mcp`; fault-injection build usable in PDK fault scenarios | Unsigned deploy accepted only in development mode and rejected outside it; digest/ABI checks still enforced; native fault scenarios through the PDK; SSH/OS restart after an injected abort, with the outage and the quarantine/cleanup state reported rather than hidden [ARCH] (PDE §5 L115, L119) | — |
| **DEV-2** | CP-007/CP-008 reference plugins do not use the shim | Ordinary plugin worker processes have no shim mappings; `nv-stx-plugin pack` rejects a C/C++ worker package; paired C/C++ worker rejection vs Rust worker admission [ARCH] (MVP §18 L1362) | — |
| **DEV-3** | CP-010 DOCA decompression, CP-011 AES-GCM (or declared Arm software implementation until OD-FFI-05 resolves), CP-012 EC prototype, CP-015 NIXL relay windows and cuObject server path built on the shim at their M1/M2 scope [ARCH] existing M1/M2 gates; unavailable capabilities need suitable real hardware (PDE §7 L148) | Device transforms with CPU cross-checks; CP-015 local paths; cuObject server tests from the fsp01 host over the SF link `192.168.98.x`, labelled "host-attached, unqualified client" and sharing that link with the NVMe-oF data disk; cancellation races against late completions on real DOCA engines | Remote NIXL between independent cards; qualified cuObject client system |
| **DEV-4** | Continuing qualification through M1-M3 [ARCH] (MVP §21 L1564; PDE §7 L149) | Single-card regression after each vendor-pins change (results reported separately as BF3 development) [ARCH] (MVP §21 L1573) | ≥2 cards and qualified fabric for remote RDMA, per-window remote enforcement, stale-descriptor and rekey tests, fencing with a real peer; BF4 cards for the production matrix; real multi-card failure tests [ARCH] (MVP §21 L1564; PDE §7 L149) |
| **M1** | ABI v1.x in signed production packages; capability discovery exposed through MGT; NIXL relay LB⇄storage ("M1 relay" [ARCH] (COV §4 L115)); local-capability/buffer validation [ARCH] (MVP §21 L1571); native exception/panic/fail-stop and DMA lifetime tests for the M1 required providers [ARCH] trusted provider SDK exit evidence (MKT §16 L728) | Shim loaded inside the combined BF3 development stack and measured in the whole-stack fit, as development evidence only; it cannot qualify the mandatory combined BF3 profile (MVP §21 L1580) because the data disk is host-exported | Combined BF3 profile on a card that owns its disks; combined BF4 profile; 3–4-node BF4 replicated profile with qualified remote RDMA [ARCH] (MVP §21 L1571, L1580) |
| **M2** | Direct cuObject/NIXL acceleration, DOCA 4+2 EC, native buffer-lifetime tests, multi-descriptor and cross-namespace RDMA tests, qualified RDMA-compatible plugin profiles [ARCH] (MVP §21 L1572; COV §4 L115; §5 L135); MVP §18 test 29 completed for the qualified profiles [PROPOSED] | Single-card parts of test 29 (exception/panic injection, local fencing, decompress/EC/AES-GCM correctness), labelled BF3 development | Multi-card RDMA isolation and cancellation; client systems for cuObject; rack-loss EC tests; BF4 |
| **M3** | Matrix re-qualification on every component change; rolling upgrades; 8–64-node load [ARCH] (MVP §19 L1408; §21 L1573); mixed shim minors during rolling upgrade [PROPOSED] | BF3 development results reported separately [ARCH] (MVP §21 L1573) | BF4 production fleet, Rubin clients, sustained performance |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-FFI-01 | Header layout matches `nvstx-shim-abi.v1.layout.json`, Rust layout and the `cc` layout probe; ABI major/minor/`required_flags` rejection; `NVSTX_SHIM_SEAM_VERSION` equals this document's Version and both crates' `SEAM_VERSION`; a shim whose ABI, flags and `vendor_pins_digest` pass loads whatever its `build_info.seam_version`, and a `vendor_pins_digest` mismatch is refused whatever its `seam_version` (§3.2 step 4) | golden-fixture |
| CT-FFI-02 | Status table round trip between header, `schemas/errors/nvstx-shim-status.v1.json` and Rust `ShimStatus`; only 0 maps to success | golden-fixture |
| CT-FFI-03 | Unknown status value from a mock table becomes `ShimStatus::Unknown` and an error | unit |
| CT-FFI-04 | Every table entry, with fault injection, throws `runtime_error`/`bad_alloc`/non-std types: bounded status returned, no crash; repeated on the real backend | unit (null backend) + real-card |
| CT-FFI-05 | Static check: header declares no Rust-callable callback types; `nv-stx-nvidia-sys` imports only `extern "C"` (no `"C-unwind"`) | unit |
| CT-FFI-06 | Stale, double-destroy, wrong-kind, null and forged handles return the §3.4 validation-order status; no sanitizer report. Generations seeded near 2^32 (`0xFFFFFFFD`, `0xFFFFFFFE`): the last handle works, the slot then retires, the old handle returns `STALE_HANDLE`, and the table's free capacity drops by one (F48) | unit (ASan/UBSan) |
| CT-FFI-07 | Fuzzed ops and ranges: overflow, out-of-range, zero length, count above limits, misaligned addresses all rejected before vendor calls | unit (fuzz) |
| CT-FFI-08 | Deregister/destroy with work in flight returns `BUSY`; `Drop` of a busy region quarantines and never unmaps (checked by mapping still present) | unit + real-card |
| CT-FFI-09 | Exactly-once completion under cancel/complete/fence races (loom model + real DOCA engine); success only with status 0, `QUIESCED`, matching `bytes_out`. 0.3: a DRAIN fence with tasks still in the device returns `BUSY` and synthesizes nothing, the task's own completion then arrives once, and a later DRAIN is `FENCED` (off card against the fake DOCA, `doca_engine_tests`; the real-card half stays) | unit (loom, fake DOCA) + real-card |
| CT-FFI-10 | Injected fatal error: engine fenced; with `fence_proof=none` memory quarantined, provider not ready, quarantined bytes reported | real-card |
| CT-FFI-11 | Empty core and idle storage: no shim or vendor libraries in `/proc/<pid>/maps`, no device contexts, no pinned memory; `cargo tree` shows no `nv-stx-nvidia-sys` in agent/console/verifier/ctl/plugin/pdk-mcp/ordinary-worker builds<br>D35 (XO ruling R-G, §3.23): an off-card run counts only with its positive control, on Graviton (aarch64) with the shim on the library path; an x86_64-only run passes trivially and is not evidence (owner: lane nv-stx8). The fabric shim (§3.24) has its own positive control (0.6): loading the null fabric shim makes the oracle report the mapping. | real-card + unit |
| CT-FFI-12 | Capability report on fsp01: BF3 compress `ABSENT`; LZ4 decompress `PRESENT`; DEFLATE decompress reported as observed on the pinned DOCA release (3.5.0098, D26; not assumed); unexposed fields empty (not guessed); `limit_source` marks pinned limits; `claim_class=runtime_observed` (`ClaimClass::RuntimeObserved`); null backend `SIMULATED` never `Usable` in production mode; report labelled BF3 development | real-card |
| CT-FFI-13 | Build fails when a vendor header digest differs from `vendor-pins.toml`; runtime vendor version mismatch yields `present_unqualified` | unit + real-card |
| CT-FFI-14 | Lint: every `unsafe` block in the FFI crates has `SAFETY:` with the four clauses; clippy `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block` deny | unit |
| CT-FFI-15 | Shim test suite under ASan+UBSan and TSan with the null backend | unit |
| CT-FFI-16 | Fuzz targets run for the per-change and nightly budgets without findings | unit (fuzz) |
| CT-FFI-17 | Owner-tag mismatch between op and region/key/peer rejected; no export blob reachable from non-CP-015 crates (compile-fail test) | unit |
| CT-FFI-18 | Remote peer granted one window cannot read/write beyond it (pre-check over p0↔p1 loopback on fsp01; qualification on two cards) | real-card (pre-check) + multi-card |
| CT-FFI-19 | Relabel refused while exported without rekey; after rekey the old descriptor fails at the device | multi-card |
| CT-FFI-20 | NIXL engine requires explicit backend; NIC counters confirm RDMA bytes; unavailable backend yields `TRANSPORT_UNAVAILABLE`, never TCP | multi-card |
| CT-FFI-21 | cuObject: task > 1 GiB or > 10 SGEs rejected with `LIMIT_EXCEEDED`; a 5 GiB part succeeds only through SEAM-09 segmentation | real-card + client system |
| CT-FFI-22 | AES-256-GCM known-answer tests vs a software reference, including the SEAM-04 §3.11 AAD with and without `IN_AAD` TLVs up to `max_aad_len`; tag mismatch → `DATA_INTEGRITY` with no released bytes; key copy zeroized on destroy | real-card |
| CT-FFI-23 | EC golden fixtures: for every matrix kind the active vendor-pins profile lists, stripes encoded under the previous profile decode identically on the current profile and on the CPU reference; a recorded kind the profile does not list yields `UNSUPPORTED` | golden-fixture + real-card |
| CT-FFI-24 | Paired: C/C++ plugin-owned worker package rejected; Rust worker with declared qualified native dependency admitted only under the qualified profile (shared with SEAM-16) | real-card |
| CT-FFI-25 | Production admission rejects shim builds with `FAULT_INJECTION`, `NULL_BACKEND` or `SANITIZER` flags; development mode accepts and labels them | unit + real-card |
| CT-FFI-26 | Child processes spawned by a service with the shim loaded inherit no shim fds and no registered mappings | real-card |
| CT-FFI-27 | Kill the process during in-flight DMA into a loaned window: the peer keeps the window quarantined until cleanup is observed (SEAM-09 drives, FFI supplies status) | real-card |
| CT-FFI-28 | Tampered shim file (digest mismatch after admission) is not loaded; load uses the verified fd | unit + real-card |
| CT-FFI-29 | Idle service with the shim loaded and no tasks: no polling wakeups attributable to the reactor | real-card |
| CT-FFI-30 | Debug snapshot and capability report contain no addresses (production), keys, tokens or payload | unit |
| CT-FFI-31 | Vendor-callback boundedness: in test builds every callback records allocations and lock acquisitions (both must be 0) and calls only the ring-write and signal helpers; a static call-graph check of `src/backend_*.cpp` callbacks enforces the same | unit + real-card |
| CT-FFI-32 | Stale rkeys/tokens and delayed completions against the exact pinned vendor SDK: a rekeyed or deregistered window and an expired cuObject token are refused by the device or library; a late completion after cancel is reaped and never frees early | multi-card (NIXL) + client system (cuObject) |
| CT-FFI-33 | Provider deactivation and shim replacement: new submits return `FENCED`, outstanding tasks drain or quarantine, no memory released before reaping, the restarted process loads only the newly admitted digest | real-card |
| CT-FFI-34 | Public API audit of `nv-stx-nvidia`: no `unsafe fn`, no raw pointer or handle type outside `RegistrableMemory`; ownership, cancellation and failure guarantees exercised through the safe API only | unit |
| CT-FFI-35 | cuObject: a second task on the same (token, client registration) while one is outstanding is rejected; registrations stay alive until the offload completes; a copied token past descriptor lifetime fails | real-card + client system |
| CT-FFI-36 | Operation-catalogue audit: no function-table member or op kind changes firmware, device configuration, eSwitch/OVS forwarding, routing or offloads; loading the shim changes no OVS flow, link or offload setting on the card (before/after snapshot) | unit + real-card |
| CT-FFI-37 | Fabric shim ABI v0 (§3.24): `nvstx_fabric_query_api` returns the table for major 0 and refuses another major or a higher minor with `_E_ABI_MISMATCH`; the layout matches the §3.24 table (header `_Static_assert`s, Rust `const` asserts); an undersized `struct_size` is `_E_INVALID_ARGUMENT`; the null probe reports 0 devices, provider `""` and emulation unknown; the guard maps an exception to `_E_INTERNAL_EXCEPTION`; development admits the null build and production refuses it | unit + golden (native ctest and Rust; x86_64 and aarch64) |
| CT-FFI-38 | Fabric qualification (§3.24): DENY for provider `tcp`, `sockets`, `verbs` or `""`, `device_count = 0`, emulated or unknown write, and a null build outside development, each with a typed refusal and never `RdmaLibfabric`; PRESERVE for `efa` with real write and ≥ 1 device ⇒ `RdmaKind::Libfabric` with a `BackendId` ending `/efa`; end to end, the built null shim's report is refused | unit |
| CT-FFI-39 | Fabric backend selection, NIXL first (§3.24, 0.6). `nixl` wins when it qualifies, even when `libfabric` also qualifies and whatever the input order. A capability refusal of `nixl` (provider `tcp`, emulated write, a library that does not load) falls back to `libfabric`, and the refusal is recorded in `fell_back_from`. If both are refused, every reason is reported. An integrity or configuration fault on `nixl` refuses the whole selection even when `libfabric` would qualify: a digest mismatch, an unsigned production build, a mismatched backend name, a null build outside development, a duplicate slot. An empty candidate list is refused. Every selected registration is `RdmaKind::Libfabric` on `efa` | unit |


## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Places `nv-stx-nvidia-sys`/`nv-stx-nvidia` in the DAG; owns `unsafe` allowlist, toolchain, panic strategy (`unwind`, OD-WS-07), target triple, provider directory names; its `-sys` build model is aligned through OD-WS-18; SEAM-01 must also list the CP-015 `native_mem` unsafe module (§3.15) | INV-FFI-11, INV-FFI-13 (dependency bans) |
| SEAM-02 domain-model (DM) | `NodeId` and `ClaimClass` (declared in `nv-stx-types`, §3.7 there) in capability reports; namespace identity never enters the shim (only opaque `OwnerTag`). 0.2 request (S23): `ClaimClass` has no wire-name helper or serde impl in `nv-stx-types`, so `nv-stx-nvidia`'s report writes `runtime_observed` itself; SEAM-02 is asked for a shared one | `NodeId`, `ClaimClass` |
| SEAM-04 persistence-format (PF) | Codec and EC matrix identity recorded per record; the shim decodes the kinds the active profile lists and returns `UNSUPPORTED` for others; canonical AAD (§3.11 there) must fit `max_aad_len` | `Codec`, `EcMatrix` ids, AAD length |
| SEAM-06 locking-fencing (LK) | Owns time policy; capability reports carry only an advisory wall clock (the dev card clock is unsynchronized) | `observed_wall_clock_advisory` |
| SEAM-07 s3-api (S3) | CP-021 parses `x-amz-rdma-token`/`x-amz-rdma-reply`; the token bytes reach the shim's cuObject ops unchanged and bounded | `max_token_len` |
| SEAM-05 object-io-protocol (IO) | Uses completions; RDMA completion is not durability; integrity errors trigger repair | INV-FFI-07 |
| SEAM-08 lb-storage-rpc (RPC) | Carries export envelopes and cuObject tokens opaquely over mTLS | §3.16 envelope |
| SEAM-09 data-transport (TR) | Primary consumer: CP-015 implements TR's `DeviceTransferProvider` and `RemoteBulkTransport` over `nv-stx-nvidia`; TR owns broker, windows, grants, segmentation, clearing, relabel policy, no-TCP-fallback; TR OD-TR-12 (in-process adapter) matches OD-FFI-01 | `OwnerTag` (TR owner scope/generation), `RegistrableMemory`, slot-state mapping (§3.9), `QUIESCED`, registered-memory budget (§8 there) |
| SEAM-12 network-topology (NET) | RDMA device names, fabric planes and link layer referenced by the device allowlist | device allowlist |
| SEAM-13 service-identity (ID) | Device evidence is separate; capability reports stay runtime observations (`ClaimClass::RuntimeObserved`, semantics §3.7 there) | INV-FFI-23, `ClaimClass` |
| SEAM-15 key-provider (KEY) | Supplies DEKs to CP-011; nonce uniqueness is KEY's; shim only enforces sizes | INV-FFI-25 |
| SEAM-16 plugin-extension (EXT) | Package verifier produces `AdmittedArtifact`; `request_native_operation`; provider ABI conventions (OD-FFI-11) | INV-FFI-21, INV-FFI-30 |
| SEAM-17 management-api (MGT) | Projects capability reports to node `/accelerators`, `S/transport-profiles`, `S/qualification-manifests` | `CapabilityReport` schema |
| SEAM-18 telemetry-audit (TEL) | Counter names, trace correlation via `correlation_id`, reconciliation with NIC counters | §3.18 |
| SEAM-19 deployment-runtime (DEP) | Packages the shim artifact, sets `LimitMEMLOCK`, hugepages, supervision/restart after fail-stop, on-demand debugger | build flags, restart |
| SEAM-20 errors-retries (ERR) | Owns final mapping of `nvstx_status_t` into the taxonomy. 0.3: `engine_fence(DRAIN)` reuses `BUSY` for "drain incomplete"; the Rust wrapper consumes it as `FenceOutcome::Draining`, so no fence `BUSY` reaches SEAM-20's mapping and its `BUSY` row (caller bug) is unchanged; `DEVICE_ERROR` from `region_deregister` keeps the `device_lost` row | §3.5 table |
| SEAM-21 admission-quotas (ADM) | Budgets for registered memory, quarantine headroom, native queues | §8 |
| SEAM-22 kms-service (KMS) | Optional DOCA crypto consumer; applies §3.20 conventions to HSM shims | OD-FFI-12 |
| SEAM-26 nvidia-platform (NVP) | Owns `SoftwareIntegrationDescriptor`, compatibility matrix rows and lifecycle triggers that cause re-discovery; this seam supplies the vendor-pins profile and capability evidence | vendor-pins profile id |
| SEAM-11 cluster-topology (TOP) | Inventory may reference capability reports for placement eligibility | `CapabilityReport` |
| SEAM-23 console-distribution (CON) | Distributes the shim artifact; never executes it | artifact digest |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-FFI-01 | How is the shim linked and loaded? | (a) separate `.so` lazily loaded by Rust from the admitted artifact; (b) static shim linked into lb/storage, vendor libs `dlopen`ed by the shim; (c) static shim with vendor libs as `DT_NEEDED` | Interim (M0 freeze, 6 November 2026): (a): keeps lb/storage startable without NVIDIA libraries for DEV-0 raw storage and the core package DOCA-free; one verified entry symbol; C++ vendor APIs (cuObject, NIXL) cannot be practically `dlsym`ed as in (b) | M0 ABI freeze |
| OD-FFI-02 | Handle representation | generational `u64` values vs opaque struct pointers | Interim (M0 freeze, 6 November 2026): Generational values (stale-handle detection instead of UB) | M0 |
| OD-FFI-03 | Completion delivery | poll (+ optional event fd) vs native-to-Rust callbacks | Interim (M0 freeze, 6 November 2026): Poll only in ABI v1; no Rust callbacks | M0 |
| OD-FFI-04 | Which DOCA release is pinned? The dev card runs DOCA 3.5.0098 (D26); the architecture cites DOCA 3.4/3.5 documentation | stay on the development pin; upgrade BFB; pick per-profile | Interim (M0 freeze, 6 November 2026): Develop on the development pin; choose the production DOCA release with the BF4 BOM in M0 and re-run the CT suite on any change. Development pin: DOCA 3.5.0098, BSP 4.16.0 (operator decision, 1 November 2026 (D26), superseding D11's 3.0.0058 with no BFB change; upgrades only through the gated runbook); the production release is still chosen with the BF4 BOM (M0 hardware item H1; no BF4 yet, operator decision D8) | M0 |
| OD-FFI-05 | DOCA AES-GCM GA vs alpha discrepancy (MVP §2 L72; §10 L696; NVI §2 L99; CHECK L208) | trust library table; trust guide; ask NVIDIA | Interim (M0 freeze, 6 November 2026): Advertise DOCA AES-GCM as `present_unqualified`; CP-011 uses a qualified Arm software implementation by default until NVIDIA support is confirmed for the pinned release | M0 (vendor answer), before M1 encryption release |
| OD-FFI-06 | Which process links the cuObject server library, and does `nv-stx-lb` need any cuObject call for control/completion? | worker only; LB and worker | Interim (M0 freeze, 6 November 2026): Worker (`nv-stx-storage`) only; LB forwards the token bytes opaquely and performs HTTP completion. Revisit if M0 shows the gateway flow needs a library call on the LB | M0 |
| OD-FFI-07 | Shim build system | CMake; Meson; `cc` crate from build.rs | Interim (M0 freeze, 6 November 2026): CMake for the `.so`; `cc` only for the layout probe; pinned `bindgen` output checked in | M0 |
| OD-FFI-08 | Cross-namespace reuse of an exported window: how is old remote access revoked? | deregister + reregister; vendor key invalidation if available | Interim (M0 freeze, 6 November 2026): Deregister + reregister (`region_rekey`), cost measured in M0; switch only with vendor-documented invalidation | M0 measurement, M2 qualification |
| OD-FFI-09 | Scope of the NIXL runtime instance that owns registrations inside the shim (the exact NIXL object and its thread-safety qualify in M0) | one per process; one per namespace | Interim (M0 freeze, 6 November 2026): One per process with per-window registrations and owner tags; no per-namespace instances (no per-namespace service instances as an isolation option, NVI §5 L158; no permanent per-namespace registered-memory pool, MVP §6 L430) | M0 |
| OD-FFI-10 | Qualified native processing workers: the architecture lets an approved Rust worker "submit compatible native work through separately qualified narrow NVIDIA/OS/crypto FFI where necessary" with mapping, device context and outstanding work under broker control (MVP §20 L1521), lets RDMA-aware native workers operate on mapped windows in their private process/device domain (MKT §9 L414; §12 L605), and offers `map_window`/`submit_transfer`/`await_completion` only in qualified native profiles (MKT §9 L440). Is that FFI this shim, loaded in the worker process? | (a) via broker `request_native_operation` only; (b) a restricted direct shim surface in the worker process (DOMAIN-scoped, OD-FFI-20); (c) a separate native helper process owned by CP-015 | (a) for M1 (API-P05 is M2, COV §5 L135); decide (b) vs (c) at M2 with OD-FFI-20, keeping device context under broker control either way | M2 |
| OD-FFI-11 | Should independently loaded C-ABI providers (EXT) adopt this seam's `nvstx_hdr_t`/`required_flags`/status conventions? | yes; EXT defines its own | **Closed in draft (0.7): yes**, one native convention set: the conventions live in `native/include/nvstx_common.h`, which the shim header and the SEAM-16 provider C ABI header both include (§3.1, §3.20); paired with SEAM-16 OD-EXT-07 (adopt), closed in its F47 change (lane nv-stx8 as SEAM-10 owner and lane nv-stx6 as SEAM-16 owner, 3 November 2026) | M0 (with SEAM-16) |
| OD-FFI-12 | Does `nv-stx-kms` use DOCA AES-GCM/SHA/PKA through the shim? | never; optional profile at M2+ | Not in M1; optional qualified profile later; Arm software crypto remains the qualified default (MVP §10 L696). PKA is classical only and gives no ML-KEM/ML-DSA (MVP §10 L691; NVI §2 L99), so it is never on the PQ path | M2 (with SEAM-22) |
| OD-FFI-13 | Is device evidence (SPDM) ever collected through the shim? | via shim; via BMC/Redfish path owned by ID/NVP | Interim (M0 freeze, 6 November 2026): Not through the shim; ID/NVP own the BMC collection path (MVP §3 L272) | M0 (with SEAM-13) |
| OD-FFI-14 | Literal "DOCA, cuStorage, NIXL and RDMA exclusively" requirement and supporting-protocol exceptions (MVP §22 L1593; §23 L1682) | (a) record named supporting-protocol exceptions; (b) force every path, including control and metadata, through DOCA/NIXL/RDMA | **Closed 31 October 2026 (architecture-owner ruling, operator decision D13)**: (a). "cuStorage" means cuObject; supporting protocols (ordinary TCP/TLS for control and management traffic) are allowed beside DOCA, cuObject, NIXL and RDMA; the recorded exceptions (HTTPS/TLS control, TCP to TiKV/PD, Linux XFS I/O, Unix-domain local IPC, Arm CPU codecs/crypto where the device lacks the capability) are those supporting protocols. Interpretation, MVP text unchanged (MVP §22 L1593; §23 L1682); the same ruling closes SEAM-09 OD-TR-10. Recommended default as drafted: (a). Record as exceptions: HTTPS/TLS control, TCP to TiKV/PD, Linux XFS I/O, Unix-domain local IPC, Arm CPU codecs/crypto where the device lacks the capability; cuStorage resolved as cuObject (MVP §2 L62) | M0; closed 31 October 2026 (D13) |
| OD-FFI-15 | Which LZ4 framing does DOCA decompression accept, and does CP-010's Arm compressor emit it? | block; frame; both | Interim (M0 freeze, 6 November 2026): Qualify on the pinned development release (DOCA 3.5.0098, D26) and the BF4 release; CP-010 emits only the accepted framing; PF records it in the codec tag | M0 |
| OD-FFI-16 | Which engines can prove quiescence after `STOP` (`fence_proof`)? | per vendor documentation | Interim (M0 freeze, 6 November 2026): Treat every engine as `none` until vendor documentation or qualified tests justify more; production `QUIESCED` on synthesized completions only with `vendor-documented` | M0 → M2 |
| OD-FFI-17 | Who owns the `NativeContext` and device contexts? CPD §4 L155 gives CP-015 "selected device contexts" and MVP §10 L617 says CP-015 supplies hardware operations for selected transforms, while CPD §4 L152 has CP-012 "implement the qualified DOCA encoder/decoder" and SEAM-01 lets CP-010/011/012 depend on `nv-stx-nvidia` | (a) CP-015 owns context and devices and lends typed engines to CP-010/011/012; (b) each provider opens its own context; (c) CP-010/011/012 call CP-015 for every op | Interim (M0 freeze, 6 November 2026): (a): one owner of device contexts per process as the architecture assigns, no per-chunk RPC (CPD §4 L165), crate edges unchanged | M0 (with SEAM-09, SEAM-16, SEAM-01) |
| OD-FFI-18 | An earlier SEAM-01 draft described `nv-stx-nvidia-sys` as compiling the shim behind feature `native` with `links = "nv_stx_shim"`, an `NV_STX_NVIDIA_SDK` path and DOCA headers on the Rust builders; this seam builds the shim separately with CMake and loads it at runtime from an admitted artifact | (a) SEAM-10 model: `-sys` contains checked-in bindings, loader and layout probe only; DOCA/cuObject/NIXL headers needed only by the CMake shim build; (b) SEAM-01 model: link-time binding from `build.rs` | **Decided (a): adopted by SEAM-01 OD-WS-18 (SEAM-01 §3.2 crate table and §3.9 feature rule).** (a), because DEV-0 storage must start without NVIDIA libraries and the core package carries no DOCA runtime (MVP §3 L183); SEAM-01 updates its feature table and builder note in the same change | M0 ABI freeze (with SEAM-01) |
| OD-FFI-19 | Export envelope size: 4096-byte bound and 3968-byte vendor payload (§3.16) versus the actual size of the pinned NIXL release's remote-access description | keep 4096; raise to 16384; length-prefixed unbounded | Interim (M0 freeze, 6 November 2026): Measure in M0 against the pinned NIXL release and set the bound before the v1 freeze; never unbounded | M0 |
| OD-FFI-20 | Isolated active device domains for raw/native RDMA profiles (MKT §12 L612; CPD §1 L63; MVP §6 L430): does ABI v1 need a per-owner domain handle (reserved kind `DOMAIN` 0x08) so registrations exposed to an untrusted native worker or remote peer live in an isolated hardware domain? | (a) specify `DOMAIN` functions in v1.0; (b) reserve the kind now, specify in a v1.x minor at M2; (c) no domain, brokered profiles only | (b): M1 uses brokered profiles with exact-range per-window registration in the shared context; raw/native profiles are rejected at admission until `DOMAIN` is specified and hardware-qualified | M2 |

## 13 Change protocol

Any change to this seam updates, in the same change set (router skill `nv-stx-seams`, guard skill
`.claude/skills/nv-stx-seam-native-ffi/SKILL.md`):

| If you change | Also change |
|---|---|
| `native/nvidia-shim/include/nvstx_nvidia_shim.h` | `crates/nv-stx-nvidia-sys/src/bindings_v1.rs` (regenerate), `schemas/ffi/nvstx-shim-abi.v1.layout.json`, layout probe, ABI minor/major, this document §3 and §5, Changelog |
| A status code | `native/include/nvstx_common.h` (since 0.7), `crates/nv-stx-nvidia-sys/src/bindings_v1.rs`, `schemas/errors/nvstx-shim-status.v1.json`, `crates/nv-stx-nvidia/src/status.rs`, SEAM-20 mapping, §3.5; CT-FFI-02 checks the first four agree |
| `native/include/nvstx_common.h` (since 0.7) | Everything in the `nvstx_nvidia_shim.h` row, the T5-08 units `native/nvidia-shim/tests/common_header_{c11.c,cxx17.cpp}`, and the SEAM-16 provider C ABI header that includes it (OD-FFI-11) |
| An op or engine kind | §3.7, `schemas/ffi/capability-report.v1.schema.json`, validation code and fuzz corpus, affected provider (CP-010/011/012/015) |
| `vendor-pins.toml` | Header digests, BOM/qualification manifest row (SEAM-26), CT real-card suite rerun, §9 if stage evidence changes |
| Export envelope | `schemas/ffi/export-envelope.v1.layout.json`, SEAM-08/SEAM-09 message fields |
| Ownership or completion semantics | SEAM-09 broker state machine, INV-FFI-06..10, loom models |
| Loading model or build flags | SEAM-16 package verifier, SEAM-19 packaging, INV-FFI-21/24 |
| AES-GCM parameters or `max_aad_len` | SEAM-04 §3.11 AAD layout, SEAM-15 (DEK release), CT-FFI-22 |
| Debug snapshot record | `schemas/ffi/debug-snapshot.v1.layout.json`, `tools/pdk-mcp` and `nv-stxctl` views (SEAM-17), CT-FFI-30 |
| `unsafe` placement (`nv-stx-nvidia-sys`, `nv-stx-nvidia`, CP-015 `native_mem`) | SEAM-01 `schemas/workspace/unsafe-allowlist.toml`, CT-FFI-14, CT-FFI-34 |
| Build model of the shim or `nv-stx-nvidia-sys` | SEAM-01 feature table and builder notes (OD-FFI-18), SEAM-19 artifact layout |

Rules: IDs (INV/OD/CT) are append-only; retired items are marked "Retired". `SEAM_VERSION` in `crates/nv-stx-nvidia-sys`
and `crates/nv-stx-nvidia`, `NVSTX_SHIM_SEAM_VERSION` in the header and this document's Version row change together; the
same commit rebuilds the shim and reruns CT-FFI-01, and at the M0 freeze (Version 1.0) the M0 real-card tests rerun on
the shim stamped 1.0 (M0 §11 F50, applied by operator decision, 31 October 2026 (D22)). Code enforcing an invariant
carries `// SEAM-10 INV-FFI-NN: <reason>`. Real consumers (CP-010/011/012/015 and the native-adapter conformance suite)
are rerun on every contract change [ARCH] (MVP §18 L1270; PDE §7 L148).

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Small, isolated C/C++ adapter for NVIDIA libraries; DOCA, NIXL, cuObject roles | MVP §1 L10 |
| DOCA capability and task-limit discovery; pinned SDK/firmware | MVP §2 L58 |
| NIXL needs an Arm build and specific backend; supplies no consistency or durability | MVP §2 L60 |
| cuStorage terminology; cuObject selected | MVP §2 L62 |
| cuObject server 2.0.0 limits: 16 GB RAM, 1 GiB per call, ten SGEs; package combination needs qualification | MVP §2 L66 |
| cuObject client limit 4 GiB minus 64 KiB; client not required on BF3 | MVP §2 L68 |
| BF3 DOCA Compress decompression only; BF4 queried | MVP §2 L70 |
| DOCA EC/AES-GCM are buffer operations; GA/alpha discrepancy | MVP §2 L72 |
| NIXL success does not prove RDMA; pin and verify counters | MVP §2 L74 |
| Disk access remains Linux/XFS I/O | MVP §3 L155 |
| Native accelerator adapter pool C ABI boundary | MVP §3 L166 |
| Core-only package without DOCA runtime | MVP §3 L183 |
| One resident host; heavy helpers short-lived; no busy loops | MVP §3 L187 |
| Empty-core startup creates no pinned/DMA buffers, device contexts, DOCA discovery | MVP §3 L189 |
| Optional adapters; one owner per resource; no tenant hardware authority | MVP §3 L212-L214 |
| Native adapters and accelerator queues in whole-stack budget | MVP §3 L230, L234 |
| Unsupported hardware features reported unsupported | MVP §3 L254 |
| Three claim types kept separate | MVP §3 L262 |
| Qualified Rust crypto plus narrow NVIDIA/HSM adapters | MVP §4 L290 |
| Stable C functions, opaque handles, explicit ownership, pinned headers, noexcept, no unwind, fail-stop, SAFETY comments | MVP §4 L292 |
| Bounds before every call; memory alive until drained; fuzzing, sanitizers, concurrency tests | MVP §4 L294 |
| Distinct NIXL/DOCA/cuObject roles; no silent TCP fallback | MVP §4 L296 |
| Unavoidable unsafe/native shims need system qualification | MVP §4 L300 |
| No tenant native library in LB/storage/KMS | MVP §4 L302 |
| Independently loaded native modules use versioned C ABI; no Rust trait objects across builds | MVP §4 L304 |
| Unknown required capability rejected | MVP §4 L333 |
| Device registration/DMA stays in adapters; capabilities state plaintext paths | MVP §4 L337 |
| NVIDIA call limits never object limits; 5 GiB part sequencing | MVP §8 L582 |
| Completed RDMA is not durability | MVP §9 L593 |
| CP-015 supplies qualified hardware operations | MVP §10 L617 |
| LZ4 with compatible DOCA decompression | MVP §10 L635 |
| AES-256-GCM, 96-bit nonce, 128-bit tag | MVP §10 L639 |
| Use exact support matrix, not generation inference | MVP §10 L686 |
| DOCA AES-GCM/SHA no custody; PKA no PQ | MVP §10 L690-L691 |
| AES-GCM status mismatch; Arm software crypto qualified | MVP §10 L696 |
| DOCA computes parity only; nv-stx owns protection logic | MVP §11 L770 |
| cuObject gateway split and qualification items | MVP §12 L923, L926 |
| Keep registrations alive; no concurrent use of a registered buffer | MVP §12 L928 |
| Buffer references until every accelerator/DMA/TLS operation finishes | MVP §12 L936 |
| NIXL for inter-DPU, cuObject for clients, DOCA RDMA replacement behind same adapter | MVP §12 L942 |
| Exclusive namespace windows, fenced reassignment | MVP §12 L952 |
| mTLS protects control only; kTLS qualification | MVP §12 L956 |
| Check RDMA path before dispatch; reject instead of silent fallback | MVP §12 L958 |
| DOCA counters where supported; missing visibility not zero | MVP §16 L1093, L1127 |
| Reusable registered pools; no per-object registration | MVP §18 L1229 |
| Native-adapter conformance suites are regression consumers | MVP §18 L1270 |
| Compromised worker cannot register foreign memory or DMA cross-namespace | MVP §18 L1299 |
| Test 29: exception/panic injection, no ABI unwind, no false publication, unsafe review | MVP §18 L1333 |
| Test 43/44: NVIDIA integrations; C/C++ worker rejection paired with Rust admission | MVP §18 L1360-L1362 |
| Tested compatibility matrix; re-qualify on change | MVP §19 L1408 |
| Trusted data-path provider class; signed manifest loading, never tenant dlopen | MVP §20 L1446-L1448 |
| CP-012/CP-015 own EC and NVIDIA transfer | MVP §20 L1472 |
| `RegisteredBufferLease`/`TransferBroker` without raw device authority | MVP §20 L1500 |
| Qualified native processing profile; no C/C++ plugin worker | MVP §20 L1521 |
| No registry lookup/attestation/plugin work on completion threads; cancelled tasks retain buffers | MVP §20 L1524 |
| Planned interface names are nv-stx designs | MVP §20 L1540 |
| M0 freezes native ABI; DEV-0..DEV-4; M1-M3 deliverables | MVP §21 L1556-L1573 |
| M0 stop/go on supported cuObject/DOCA package | MVP §21 L1582 |
| Provider ABI versioned from first prototype | MVP §21 L1584 |
| cuObject mapping and exclusivity exceptions resolved in M0 | MVP §22 L1593 |
| "cuStorage" means cuObject; supporting TCP/TLS control and management protocols allowed beside DOCA, cuObject, NIXL and RDMA (OD-FFI-14 closed; interpretation, MVP text unchanged) | Operator decision, 31 October 2026 (D13); MVP §22 L1593; §23 L1682 |
| DOCA 3.0.0058 development pin for M0 and the DEV stages, no BFB change; operator is the NVIDIA contact (OD-FFI-04 stays open for production) | Operator decision, 31 October 2026 (D11); the pin is superseded by D26, the contact role stands |
| DOCA 3.5.0098 / BSP 4.16.0 / firmware 32.50.1002 development pin after the gated BFB upgrade; 4 KiB pages measured | Operator decision, 1 November 2026 (D26); measurement in `evidence/runs/bf3-upgrade-20261101-up1/README.md` (#30) |
| Throttle-only thermal control, no run cap, `card-guard` heartbeat for every card run | Operator decision, 1 November 2026 (D25), superseding D2 and D3 |
| Seam-version stamp rebuilt with every Version change; `build_info.seam_version` diagnostic only | M0 §11 F50; operator decision, 31 October 2026 (D22) |
| Pin native ABI/loading policy | MVP §23 L1690 |
| Native failure conventions made explicit after review | MVP §23 L1696; CHECK L29, L88 |
| `catch_unwind` recovery conditional; C boundary may abort | CHECK L253 |
| Runtime API published; native helpers use versioned ownership model | MKT §9 L390 |
| `request_native_operation`; opaque handles reveal no addresses | MKT §9 L409-L412 |
| Native transfer helper owns device contexts; handles bound by range/namespace/generation/lifetime | MKT §9 L414 |
| Transport/buffer provider operations and kernel broker ownership | MKT §9 L429 |
| Native providers inherit §4 conventions | MKT §9 L432 |
| Native SDK helpers only in qualified profiles; reject wider registrations | MKT §9 L440 |
| No unbounded logic in DOCA callbacks | MKT §12 L610 |
| Buffer states; cross-namespace reuse sequence | MKT §12 L612 |
| Segmented transfers; NIXL selection measured | MKT §12 L614 |
| CP-015 definition | CPD L155 |
| Workers never receive pointers, registration keys or foreign buffers | CPD §4 L165 |
| Native providers follow §4 with boundary failure injection | CPD §6 L242 |
| Report actual devices; no mocked device qualifies | PDE §2 L45 |
| Narrow reviewed FFI shims; C/C++ not a plugin option | PDE §5 L103 |
| DMA continues while paused; cleanup before reuse | PDE §5 L119 |
| RDMA diagnostics content | PDE §5 L123 |
| Generated ABI shims and declared native dependencies | DIST §1 L11-L13 |
| Single ARM64 target; capability differences are metadata | DIST §1 L17 |
| Process exit is not DMA completion | DIST §2.1 L63 |
| C ABI/FFI binds vendor libraries, not a plugin language | ADMIN §5.2 L196 |
| Transport/accelerator profile reporting; broker APIs, no raw rkeys | ADMIN §9.3 L302 |
| No vendor-command proxy | ADMIN §9.3 L307 |
| Timeout is not DMA release; development unsigned policy | ADMIN §9.5 L336, L344 |
| Empty core does not load NVIDIA providers | ADMIN §9.7 L368 |
| CP-015 internal contract and stages | COV L115, L135 |
| DOCA AES-GCM raw key pointer exposure | CONF §3.4 L132 |
| Fence and drain DMA; metadata fencing does not cancel DMA | CONF §6 L306 |
| Bounded, explicitly configured discovery; Rust ownership boundaries | NVI §3 L138 |
| Token revocation or timeout is not DMA completion | NVI §5 L156 |
| Empty-host boot with every NVIDIA adapter absent | NVI §6 L171 |
| Reuse requires completed fencing; old endpoints cannot access reassigned memory | FPC §5 L96; §8 L172 |
| BlueField must own or access disks without a host storage service | MVP §1 L48 |
| Reserve optional NVIDIA provider boundaries; Sentry not a dependency | MVP §2 L76; §20 L1542 |
| Optional native providers unloaded until needed | MVP §3 L187 |
| Profile declares exact versions, placement, privileges, budgets | MVP §3 L212 |
| No NVIDIA integration needed for zero-plugin management; no tenant hardware authority; DTS stays in baseline | MVP §3 L214 |
| Offline tests cannot qualify device behaviour | MVP §3 L240 |
| Qualify SKU, BSP/firmware/DOCA, CPU features and symbols | MVP §3 L254 |
| LB/storage carry no root-provider credentials | MVP §4 L290 |
| RDMA/accelerator isolation; separate PDs not proof; no rkey granting foreign memory; no per-namespace PD pools | MVP §6 L421, L428, L430 |
| Missing decoder is an explicit error | MVP §9 L605 |
| PKA classical only; PQ outside per-chunk path | MVP §10 L691, L712 |
| `providers` API: signed profiles, ABI compatibility, replacement with draining | MVP §15 L1079 |
| Vendor feeds and 30 Hz source-rate rule | MVP §16 L1107, L1165 |
| Announced interfaces never reported qualified | MVP §18 L1360 |
| C/C++ worker exception removed from RDMA profile | MVP §23 L1760 |
| Adapter families are proposed nv-stx contracts | MKT intro L15; CPD L15 |
| NIXL backend plugins privileged; vendor claims do not transfer | MKT §2 L64, L68 |
| Native providers outside the host failure boundary; fast data-path provider class | MKT §3 L74, L80 |
| Versioned ABI for independently loaded providers; unsafe exceptions qualified | MKT §5 L180-L184 |
| Length-changing GET transforms vs cuObject buffers | MKT §8 L275 |
| SDK CI unsafe/FFI declaration checks | MKT §13 L661 |
| Trusted provider SDK exit evidence | MKT §16 L728 |
| Precise versions selected in M0/P0 | MKT §17 L776 |
| CP-010/011/012/015 roles; device contexts owned by CP-015 | CPD §4 L150-L155, L165; MVP §10 L617 |
| No independent raw-device path | CPD §4 L181 |
| Core stop/restart is not DMA fencing | CPD L27 |
| Compatibility bill of materials per development profile | PDE §2 L23 |
| Single card does not prove remote RDMA; two cards required | PDE §2 L41-L42 |
| Privileged providers have separately admitted device/FFI permissions | PDE §5 L109 |
| Privilege classes, `.rlib` ban, native failure outside the host | DIST §1 L21-L23 |
| Firmware/device settings not disabled with signing | DIST §2.1 L51 |
| Live state keeps source and freshness; unknown/stale/unqualified distinct | ADMIN §9.7 L360 |
| Disabling an adapter fences authority and new work | ADMIN §9.7 L368 |
| Internal typed APIs tested without public unsafe | ADMIN §10 L376 |
| Ordinary author code forbids unsafe; adapters and SDK ABI shims may use FFI | PCFG §7 L193 |
| Timeout is not safe reclamation | PCFG §7 L213 |
| Interface class; payload-path types; API-B02 evidence format | COV §1 L22; §2 L34, L52 |
| CP-012 EC M2 with unsupported discovery before | COV §4 L112 |
| API presence is not qualification | COV §5 L146 |
| Confidential constraints on plaintext, trusted I/O and release checks | CONF §1.3 L65; §3.4 L136; §5.7 L262; §6 L302, L310; §14 L557, L599 |
| EC over ciphertext; SDK call limits not object limits | CONF §5.2 L195, L198; §12 L417 |
| CPU fallback as declared profile; confidential runtime fails admission | CONF §7 L314; §12 L435 |
| Vendor inputs: buffer paths, libraries, limits, topology | CONF §13.1 L487, L489 |
| Vendor libraries bounded in admitted providers; ARM64 ≠ BF compatibility | NVI §1 L9, L11 |
| cuObject client stale-IO warning; GDS/cuFile scope; DOCA 3.5 compress/PKA | NVI §2 L95-L101 |
| Compatibility matrix dimensions; GPU transfer vs CUDA kernels | FUTURE-AI-DATA-CENTER-PLAN §10 L153 |
| Anchor checks are not combination qualification; cuObject, DOCA, UCX anchors | CHECK L37, L202-L213 |
| Dev card versions and lab facts | brief §6 (verified 31 October 2026) |
| Handle generation retirement, FIFO free lists, CT-FFI-06 boundary seeds | M0 §11 F48 (applied by operator decision, 31 October 2026 (D22)); rule [PROPOSED] |
| cuObject server and client limits, ABI note, DOCA Compress BF3 algorithms (vendor confirmation of the [ARCH] rows) | NVIDIA cuObject Server Release Notes v2.0.0; cuObjClient API Specification v1.3.1; DOCA Compress guide v3.0.0 and v3.5.0 (read 1 November 2026; `PLANS/implementation/notes/WP-M0-09-vendor-facts.md` C-1..C-3, C-7, D-7, L-7) |
| 0.3 DRAIN fence returns `BUSY` with work still in a healthy device; STOP quarantines it (S26) | refines MVP §4 L292 (fence before reuse) and ADMIN §9.5 L336 (timeout is not release); mechanism [PROPOSED], `PLANS/implementation/notes/WP-M0-09-task2b-ii-doca-ec-plan.md` E5 |
| 0.3 vendor error completion without fence proof is not `QUIESCED`; teardown that cannot unmap quarantines the region (S30) | refines MVP §4 L292, MKT §5 L188 and ADMIN §9.5 L336; rule [PROPOSED], 2b-ii plan E3, V2 |
| 0.3 DOCA EC engine as built, its assumptions and refusals (S25) | DOCA 3.5.0098 headers (`doca_erasure_coding.h:1130`, `:1198`; `doca_dev.h`), read 1 November 2026; 2b-ii plan §1, E1-E4, E6; card facts owed to `WP-M0-09-task2b-card-plan.md` |
| 0.3 test-only fake DOCA (S27) | MVP §4 L306, PDE §2 L45 (offline fixtures labelled, never integration evidence); 2b-ii plan E7 |
| 0.3 wording: §3.22 rows record the code, the document is the contract (S28); elided digests say so (S29) | nv-stx review of #161 (1 November 2026) |
| 0.7 shared convention header `nvstx_common.h`, `NVSTX_E_PANIC`, the status JSON and CT-FFI-02, OD-FFI-11 closed in draft | MVP §4 L292 (no panic or exception across the boundary); `PLANS/implementation/notes/WP-M0-15-sdk-prototype-design.md` §5.6 (F46, F47; deltas D-2, D-3); lane nv-stx8's agreement (3 November 2026); SEAM-01 0.40 (#475) for the header-only location |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-10/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for M0 freeze |
| 0.1 | 31 October 2026 | Verification pass (same version): citations re-checked; worker-FFI and root-key claims retagged; EC legacy-decode rule replaced by explicit `UNSUPPORTED` per the warning-only policy; AAD moved out of line to fit SEAM-04 AAD; struct padding fixed (`nvstx_completion_t`, `nvstx_ctx_config_t`); §3.21 constraint table; stage table made explicit about fsp01 limits; INV-FFI-31..34, CT-FFI-31..36, OD-FFI-17..20 appended |
| 0.1 | 31 October 2026 | Cross-seam audit fixes: OD-FFI-18 marked decided (a) through SEAM-01 OD-WS-18 and the stale SEAM-01 conflict text removed from §3.13 and §11; §11 records that SEAM-01's unsafe allowlist must add the CP-015 `native_mem` module; layout golden renamed `schemas/ffi/nvstx-shim-abi.v1.layout.json` (SEAM-01 §3.18 naming); header lists `schemas/errors/ffi.v1.toml` (SEAM-20 §3.4, domain `0x0A`) |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `CapabilityReport.claim_class` and CT-FFI-12 use SEAM-02 `ClaimClass::RuntimeObserved` (wire `runtime_observed`, semantics SEAM-13 §3.7) instead of the non-existent `RuntimeObservation`; §8 dev-card registered-memory row drops its own 256 MiB-per-service figure and cites the SEAM-09 §8 budget (combined target ≤ 320 MiB, hard cap 512 MiB across nv-stx-lb and nv-stx-storage; split sized by SEAM-21/SEAM-19); §3.6 `DEVELOPMENT_MODE` flag retagged ([ARCH] deep captures may include memory, PDE §5 L123; local-mode derivation [PROPOSED] by analogy with ADMIN §9.5 L344); §11 SEAM-02/SEAM-09/SEAM-13 rows name `ClaimClass` and the SEAM-09 §8 budget; `nv-stx-console`/`nv-stx-verifier` labelled "[PROPOSED] decision, named by product owner 31 Oct 2026" (INV, OD and CT IDs unchanged) |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; OD-FFI-14 closed (D13, architecture-owner ruling: option (a), "cuStorage" means cuObject, supporting TCP/TLS control and management protocols allowed beside DOCA, cuObject, NIXL and RDMA, the recorded exceptions are those protocols; interpretation, MVP §22 L1593 and §23 L1682 text unchanged; same ruling closes SEAM-09 OD-TR-10), with a D13 note on §3.21 row 10; OD-FFI-04 stays open with the D11 development pin appended (DOCA 3.0.0058 for M0 and the DEV stages, no BFB change; production release with the BF4 BOM, no BF4 yet, D8) and §9 intro, fsp01-limit row and M0 row updated to match, naming the operator as NVIDIA contact (D11); M0 §11 F50 applied (D22): §3.2 step 4 decides shim compatibility by ABI major/minor, `required_flags` and `vendor_pins_digest`, with `build_info.seam_version` diagnostic only (§3.1, §3.13, §5 aligned), CT-FFI-01 extended to check the seam-version stamp and the diagnostic-only rule, §13 rule and §9 M0 row require rebuilding the shim and rerunning CT-FFI-01 with every Version change and rerunning the M0 real-card tests on the shim stamped 1.0 at the freeze; §14 trace rows added; guarding skill `nv-stx-seam-native-ffi` updated to match (D11 pin, OD-FFI-14 closed, diagnostic `seam_version`, rebuild-and-rerun rule); no ID renumbered; version stays 0.1 (pre-freeze draft) |
| 0.2 | 1 November 2026 | WP-M0-09 (lane nv-stx8), recorded before the task 7 freeze as M0 §11 F48 asks:<br>(1) §3.4 handle generation exhaustion: issued generations `1..=0xFFFFFFFE`, permanent retirement at `0xFFFFFFFF` (no wrap), retired slots count against capacity, FIFO free lists for TASK and REGION, a lifetime-sizing formula, retirement-driven exhaustion marked by `message_id` `handle_capacity_retired` and handled as provider not ready plus a supervised restart (status code and its `backoff` retry class unchanged), and the validation order (null ⇒ `INVALID_ARGUMENT`, kind ⇒ `WRONG_HANDLE_KIND`, otherwise `STALE_HANDLE`);<br>(2) CT-FFI-06 adds the near-2^32 boundary seeds;<br>(3) §3.19 fault-plan selection through the existing `nvstx_ctx_config_t.fault_seed`, with no new symbol, field or environment variable;<br>(4) vendor citations added beside the [ARCH] cuObject rows in §3.13 and §8 (cuObject Server Release Notes v2.0.0, cuObjClient API v1.3.1), and the `DOCA_COMPRESS` comment now cites the DOCA 3.0.0 and 3.5.0 Compress guides (BF3 deflate and LZ4 decompress) instead of "3.4/3.5";<br>(5) §14 rows for both;<br>(6) `SEAM_VERSION` and `NVSTX_SHIM_SEAM_VERSION` literals set to 0.2 (§3.1, §3.6, §3.14, §5).<br>(7) D26 re-pin (operator decision, 1 November 2026, superseding D11): §3.13's example now mirrors `vendor-pins.toml`'s `dev-bf3-b3220-doca-3_5_0098` profile (the 3.0.0058 profile kept as superseded), plus the `headers`/`libs`/inline-table/profile-key rules (S8, S14), the §9 dev-card facts, the §9 version row, the M0 row, CT-FFI-12, OD-FFI-04, OD-FFI-15 and §14 rows; 4 KiB pages as measured (#30);<br>(8) D25 (superseding D2/D3): every card run inside `card-guard`, throttle-only, no run cap (§9, the fuzz and limitation rows, §14);<br>(9) corrections to what was implemented: §3.19 fault plan read from `NVSTX_FAULT_PLAN` at `ctx_create` with its grammar (S2; the earlier `fault_seed` proposal was not built and the field stays reserved), the §3.19 null backend as built (S10, S15: `nvstx_null0`, EC `cauchy-gf256-0x11d`, LZ4 block and raw DEFLATE, AES-GCM `NOT_IMPLEMENTED` until AWS-LC, `DATA_INTEGRITY` + `QUIESCED`), the layout probe path (S13), one backend per library with `NVSTX_DOCA_BACKEND` (S19), and the ELF `PT_LOAD` ≥ 64 KiB rule recorded but not yet checked (S6);<br>(10) new §3.22 with the details tasks 1-2 fixed in code: S7 offsets, S9 debug snapshot, S11 execution and fail-stop, S12 writable-artifact refusal, S16 the Rust API, S17 directions and discovery-only reporting, S18 skip-not-truncate, S20 the effective-state join, S21 the report wire form, S22 `boot_id`, S24 the asynchronous backend interface (#147);<br>(11) §11 SEAM-02 row: a request for a shared `ClaimClass` wire helper (S23; no SEAM-02 change here).<br>No status code, struct, function-table member, OD, INV or CT ID is added, removed or renumbered; no ABI version change; the header gains only the `NVSTX_DIR_*` constants already merged (#124). Dependent seams unchanged; SEAM-26 still cites the superseded `dev-bf3-b3220-doca-3_0_0058` profile name in one example (its owner re-pins it) |
| 0.3 | 1 November 2026 | WP-M0-09 task 2b-ii (lane nv-stx8, #178), recorded before the task 7 freeze; plan `PLANS/implementation/notes/WP-M0-09-seam10-0.3-plan.md`:<br>(1) S26 fences: §3.6 row 25, §3.10 (a new DRAIN row, the STOP row) and the engine state diagram: a DRAIN fence returns `BUSY` and changes nothing while a healthy engine's device still holds tasks, and STOP (or any fence on a fail-stopped engine) completes them `FENCE_UNPROVEN` without `QUIESCED`; §3.5's `BUSY` row gains that meaning; §3.14 `FenceOutcome::Draining`, which `Engine::fence` returns for it, so it never reaches SEAM-20's mapping; CT-FFI-09 gains the DRAIN case;<br>(2) S30 error completions and teardown: §3.8 (a vendor error completion without vendor-documented fence proof is not `QUIESCED`; a refusal before the device saw the task is), §3.6 row 11 (`region_deregister` `DEVICE_ERROR`, `region_release_failed`, quarantine) and row 17 (`backend_open_failed`; a discovered `max_outstanding` of 0 means unavailable);<br>(3) S27 §3.19 "Fake DOCA" row: the test-only fake and its build separation;<br>(4) §3.22 S25 (the DOCA EC engine as built, its assumptions and refusals; the vendor facts owed to 2b-card), S26, S27, S30;<br>(5) nv-stx's #161 review: §3.22's intro and S20 no longer call the code "the reference" (S28: the rows record what the code does, the document is the contract); §3.13's elided digests say `<elided; see vendor-pins.toml>` (S29);<br>(6) §11 SEAM-20 row; §14 rows; `SEAM_VERSION`, `NVSTX_SHIM_SEAM_VERSION` and the in-document version literals (§3.1, §3.6, §3.14, §5) set to 0.3.<br>No status code, struct, function-table member, OD, INV or CT ID is added, removed or renumbered. The `engine_fence` and `region_deregister` results are refinements before the ABI 1.0 freeze (the golden layout does not exist yet; it freezes at task 7, S7) with no released consumer, so the ABI stays 1.0 with no soname change; after the freeze such a change needs §5's major bump. Dependent seams unchanged (SEAM-20 and SEAM-09 checked: §11) |
| 0.3 | 2 November 2026 | Editorial, version unchanged (lane nv-stx8, found in nv-stx6's software CP-011 work and checked by nv-stx). §3.7 rule 7's sizing note gave the SEAM-04 §3.11 fixed AAD prefix as 108 bytes; counted from §3.11 it is 110 (`"NVSTX-AAD-v1"` 12 + three u16 6 + four 16-byte IDs 64 + two u64 16 + six u16 12). Only the note changes: the proposed 1024-byte shim limit and the engine-reported `max_aad_len` are unchanged, and no wire, ABI, schema, fixture or code value depends on the figure |
| 0.4 | 2 November 2026 | D35 contract PR (a), by lane nv-stx. Operator directive D35 and the XO decisions D35.1, D35.3, D35.4 and D35.5 (MVP §24) add the `generic-host` deployment profile beside `bluefield`, defined once in SEAM-19 §3.28; D35.2 is pending, so `generic-host` is for development and test only. New §3.23 lists this seam's BlueField-only statements and how each reads in `generic-host`: the shim and every NVIDIA engine exist only in `bluefield` artifacts (MVP §24 L1775; SEAM-19 §3.28.2, INV-DEP-58), so no `generic-host` process loads the shim, and generic transforms come from software providers, never the null backend. The §3.3 "Single target" row is marked as the shim's target (`bluefield` artifacts). §3.23 also records XO ruling R-G for CT-FFI-11: off-card evidence that idle storage maps no shim needs a positive control on Graviton with the shim on the library path, because an x86_64-only run passes trivially (owner: lane nv-stx8); CT-FFI-11's text gains that sentence, and its ID and level are unchanged. No ID is added or renumbered, and the ABI, header and status table do not change. No BlueField rule is relaxed. The §9 fsp01 data-disk row and the §14 source-trace rows are unchanged. The rules tagged "D35 item 2" in SEAM-19 §3.28 (the generic artifact contents, the install-time refusal of a shim dependency) are not implemented yet |
| 0.5 | 2 November 2026 | D35 item 4 scaffolding (lane nv-stx8, SEAM-10 owner; held for review, stacked on SEAM-09 0.4 #273 and 0.4 #260). New §3.24: the fabric shim, a second, separately versioned native boundary (`native/fabric-shim`, ABI 0.1, null backend only) applying the §3.20 convention set; the crates `nv-stx-fabric-sys` and `nv-stx-fabric`; the qualification rule for the fabric provider (efa with real write only; never `RdmaLibfabric` over tcp or sockets; qualification keys on `BackendId`), per nv-stx's rulings of 2 November 2026. CT-FFI-37 and CT-FFI-38 added; the §3.23 table gains the fabric-shim row. The NVIDIA shim's ABI, header layout and status table do not change; only its `NVSTX_SHIM_SEAM_VERSION` stamp moves to 0.5. The in-document version literals (§3.1, §3.6, §3.14, §5), which 0.4 left at 0.3, now read 0.5. No INV or OD is added, and no ID is renumbered |
| 0.6 | 2 November 2026 | D35 item 4, step 2 (lane nv-stx8; held for review; stacked on 0.5, #297). This is off-hardware work, so the EFA session later has to prove only the real transport. §3.24 Backends names the three backend identifiers (`null`, `nixl`, `libfabric`); the last two stay configure-time errors. A new §3.24 row, **Backend selection, NIXL first**: a fixed order, capability refusals fall through, integrity and configuration faults refuse everything, and fallbacks are reported in `fell_back_from`. CT-FFI-39 is added, and CT-FFI-11 names the fabric shim's positive control. Version lockstep: both shim headers and bindings, the four SEAM-10 crates and the capability-report schema read 0.6. No INV or OD is added, and no ID is renumbered |
| 0.7 | 3 November 2026 | The shared FFI convention header and `NVSTX_E_PANIC` (WP-M0-15 C-ABI arm, F47 part 1; drafted by lane nv-stx6 for the owner, lane nv-stx8, who agreed the split and reviews; HELD; stacked on SEAM-01 0.40 #475, which admits header-only `native/include/*.h`). (1) §3.1, §3.3, §3.20: `native/include/nvstx_common.h` holds the status type and values, `NVSTX_VC_*`, `nvstx_hdr_t` and `nvstx_error_detail_t`, moved verbatim from `nvstx_nvidia_shim.h`, which includes it relative to itself. No layout, value or name changes, and the shim ABI stays 1.0. (2) §3.5: `NVSTX_E_PANIC` (-63), `internal`, provider fail-stop, `no`. It is for a Rust panic caught at a SEAM-16 provider export, and this shim never returns it. §3.11 gains the provider rule. The SEAM-20 §3.23 mapping row is the SEAM-20 owner's to add. (3) `schemas/errors/nvstx-shim-status.v1.json` is created: the §3.5 statuses and the `messages.hpp` message ids. CT-FFI-02 is implemented as a three-way round trip (the header text, the JSON and `ShimStatus`, plus the message ids against `messages.hpp`). `ShimStatus::Panic` is added, and `bindings_v1.rs` gains the one constant. (4) The WP-M0-15 T5-08 precursor: `common_header_c11.c` and `common_header_cxx17.cpp` compile both headers together, built by `nv-stx-nvidia-sys`'s `build.rs` and run by its test `common_header.rs`. (5) OD-FFI-11 closed in draft: yes, paired with SEAM-16 OD-EXT-07 (closed in F47 part 2). (6) §13: the status-code row names the header, the bindings and CT-FFI-02, and a new row covers `nvstx_common.h`. The T5-08 units run through cargo, not CMake `add_test`: they export check functions, have no `main`, and remote-cargo cannot run `ctest`. Version lockstep 0.7: both shim headers and bindings, the four SEAM-10 crates, the catalogue and the capability-report schema. No INV added, and no ID renumbered |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 14 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 10 November 2026 | Operator ruling q78 (9 November 2026: remove debugger support completely; XO order, adversary panel M0, 10 November 2026). §9 DEV-1 "Needs more hardware or vendor input" no longer asks for an on-demand native debugger artifact for shim source debugging (it cited PDE §5 L111 and L117, whose GDB/LLDB text q78 removed; SEAM-19's `debug-tool` kind is retired); the cell reads "—". No ID, ABI or test changes. Clarified in place at 1.0 |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.13 (vendor pins, build and bindings) and §3.2 (loading model), the shim release, recorded as built (S4.13 slice 3, WP-D3-13 T1; SEAM-10 owner ruling R-S413-2a of 16 November 2026; code #2742). The CMake-built aarch64 shim ships as a signed SEAM-19 `native-dependency` `.nvx`: `cargo xtask package-native-dep --nvx --name nvidia-shim` (`tools/xtask/src/native_nvx.rs`) compiles nothing and packages the library at `lib/libnvstx_nvidia_shim.so.1` and the vendor-pins file byte for byte at `share/nvidia-shim/vendor-pins.toml`, every file `0444`, no entrypoint. Before writing anything it refuses a library that is not an AArch64 ELF shared object with `DT_SONAME` `libnvstx_nvidia_shim.so.1`, a vendor-pins file that is not a `nv-stx.ffi.vendor-pins/1` document, a compiled-in `NVSTX_VENDOR_PINS_DIGEST_HEX` that differs from the file's SHA-256 (skipped with a warning when the digest cannot be read; the loader's `build_info` check at load stays the gate), and a `release.json` (from `builder_qualify.py --build-release`) that is not clean or names other library or vendor-pins digests. The vendor-pins digest "recorded in the admitted manifest" is that file's `files[].sha256`, which also is the manifest's `build.lockfile_sha256` (R-S413-2a). Provenance build type `https://nv-stx.invalid/build/native-cmake/v1` is admitted only for a `native-dependency` (SEAM-19's row). An installed release is selected by storage's `accelerators.shim_release` (#2735). cuObject is in a release build only with `NVSTX_RELEASE_CUOBJ=1`. Real-card evidence of 16 November 2026 in #2742: shim 1.0.0 signed with the pre-release keys and admitted by `verify-nvx` in Production with the pre-release trust policy. No ABI, status, INV, CT or OD change; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 21 November 2026 | Docs (nv-stx8 owed lines): the capability report's RDMA device carries `ownership`, recorded as built by #2976 (S4.13 task 5, WP-D3-13 task 5). `schemas/ffi/capability-report.v1.schema.json` device member `ownership` (SEAM-09 `RdmaDeviceReport.ownership`) is the SEAM-26 `ResourceOwnerRef` of the provider's claim on the device's PCI function on the report's node: `{kind_code, selector, owner, generation, delegation}` (`delegation` null or `[id, version]`), closed; absent means discovered, not claimed. Discovery and the allowlist are unchanged. CP-015's `open_claimed` refuses `not_delegated` before any native call (SEAM-26 INV-NVP-02). |
<!-- nv-stx:seam-changelog end -->
