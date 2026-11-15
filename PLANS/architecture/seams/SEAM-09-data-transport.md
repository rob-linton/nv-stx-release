# SEAM-09 Payload transport and typed buffers

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-09 / data-transport / TR |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-data-transport/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-lb** (GET relay consumer, PUT relay producer, final-validation permit issuer, local IPC client, cuObject control/completion; its card hosts the CP-020 rack telemetry publisher, a separate `nv-stx-provider@cp-020` companion process that consumes transfer counters, SEAM-18 §3.15). **nv-stx-storage** (execution worker: GET relay producer, PUT staging consumer, encoded-record fetch source and sink, replica/EC fragment mover, cuObject server-side direct transfer, local IPC server). **Kernel buffer broker** (shared code inside nv-stx-lb and nv-stx-storage). **Extension host and isolated plugin workers** (brokered, native-mapped and remote processing profiles through `RegisteredBufferLease`/`TransferBroker`). **nv-stx-agent** with the built-in management host (reports node accelerators and transport profiles, never initialises RDMA in the empty host, gates development-mode transitions on DMA fencing, reports unresolved DMA cleanup). **nv-stx-verifier** (signs the device/service admission results every RDMA peer must hold). **nv-stx-kms** (non-party by rule: never on the payload fabric, key memory never registered). **nv-stx-console** (headless console and PDK backend: receives transport telemetry and RDMA diagnostics, distributes the CP-015 package; carries no payload). **nv-stxctl** (transport-profile and accelerator diagnostics; `development enable/disable` with DMA fencing). **nv-stx-plugin** and **pdk-mcp** (PDK templates for native profiles, simulated-contract unit tests labelled as such, RDMA diagnostic views). Third parties: NVIDIA NIXL/UCX, DOCA, cuObject server and client libraries, HAProxy (HTTPS/control only), Linux kernel (Unix sockets, memfd, kTLS), standard S3 clients. The service names `nv-stx-console` and `nv-stx-verifier` are a [PROPOSED] decision, named by product owner 31 Oct 2026; the architecture describes their functions (MVP §3 L141-L145, §21 L1566), not these names |
| Owning crates | `crates/nv-stx-transport/` (owner: typed buffers, lease/descriptor/window types, stream digest and permit matcher, `TransferBroker` and `DeviceTransferProvider` traits, transport selection, local IPC, compatibility TCP/mTLS relay, segmentation); `crates/nv-stx-kernel/` module `resources` behind Cargo feature `buffers` (co-owner, module name per the SEAM-01 kernel module split: the kernel's buffer/operation lifetime ledger, MVP §1 L12; since 0.14 its host buffer broker is the kernel crate `crates/nv-stx-kernel-buffers/`, re-exported whole as `resources::buffers`, and the seal of the sealed entry points is `crates/nv-stx-buffer-seal/`, SEAM-01 0.69); `providers/cp-015-nvidia-transport/` (implementing provider: NIXL/UCX, DOCA RDMA, cuObject server, capability discovery, over `crates/nv-stx-nvidia/` from SEAM-10) |
| Consuming crates/services | `crates/nv-stx-object-io/`, `crates/nv-stx-rpc/` (owns the wire encoding of descriptors, window grants/notices and the final-validation permit message, SEAM-08 §3.9, §3.14; L1 below `nv-stx-transport` at L2, OD-TR-17), `crates/nv-stx-extension/`, `crates/nv-stx-plugin-sdk/`, `crates/nv-stx-admission/`, `crates/nv-stx-telemetry/`, `crates/nv-stx-mgmt-api/`, `providers/cp-021-s3/` (cuObject header hand-off), `providers/cp-013-placement/` (path-cost inputs), `providers/cp-014-xfs-store/` (staging buffers), `providers/cp-020-rack-telemetry/`, CP-011/CP-012 accelerated crypto/EC on borrowed buffers, `plugins/*`, `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-agent/` (reporting only), `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/` |
| Machine-readable schemas | not nvrpc/1 messages: `schemas/formats/transport-window-header.v1.md` and `schemas/formats/payload-channel-bind.v1.md` (`PayloadChannelBind`, the first frame on a TR payload channel or compatibility-relay connection, §3.13, §3.15), The window header and `PayloadChannelBind` (since 0.13) exist with their fixtures under `schemas/formats/fixtures/` |
| Planned schemas (created with the code that first needs them) | TR byte formats, each with golden fixtures, `schemas/config/transport-profile.v1.schema.json`, TR rows in SEAM-18's single metric registry `schemas/telemetry/metrics.v1.toml` (§3.17), `schemas/errors/tr.v1.toml` (SEAM-20 registry fragment, `TR_*` codes, §6), the transport-profile schema and `tr.v1.toml` are still to be created, The wire messages that carry TR semantics (`TransportPlan` with the transfer descriptor, `WindowGrant`, `WindowPosted`, `WindowReleased`, `StreamEnd`, `PayloadChannelToken`, `TransportKind`, `FabricProtection`) and the final-validation permit are SEAM-08's, in `schemas/rpc/v1/exec.proto` (or a `schemas/rpc/v1/` file that SEAM-08 names and `exec.proto` imports), generated into `nv-stx-rpc` (SEAM-08 §3.2, §3.9, §3.14; OD-TR-17 (a)), Since SEAM-08 0.5, `exec.proto` exists with the walking-skeleton subset of these messages: `TransportPlan` for `local_ipc` (the descriptor is field 9, reserved for remote legs, §3.7), `WindowGrant`/`WindowGrantEntry`, `WindowPosted`, `WindowReleased`, `StreamEnd`, `PayloadChannelToken`, `Cancel` (this seam's `StreamAbort`) and `FinalValidationPermit` (SEAM-08 §3.28), `TransportKind` and `FabricProtection` cross as their §3.2 codes |
| Architecture sources | MVP §1 (L10-L12, L22, L40-L48), §2 (L56-L74), §3 (L86-L172, L189, L218-L236, L252, L278), §4 (L288-L296, L302, L312, L318, L333-L343), §6 (L397, L413-L440, L486), §7 (L514, L568-L570), §8 (L578-L584), §9 (L592-L613), §10 (L617, L631, L647, L663, L682), §12 (L818-L971), §13 (L989), §15 (L1077), §16 (L1085-L1187), §18 (L1214-L1360), §19 (L1370, L1386, L1394, L1408), §20 (L1418, L1437-L1552), §21 (L1560-L1584), §22 (L1593, L1631, L1641), §23 (L1678-L1756); ADMIN §1.2 L50, §3.1 L128, §5 L169, §6 L210, §9 L265-L352, §10 L376; MKT intro L7, L15; MKT §1 L31, L52, §2 L63-L68, §3 L74-L123, §5 L176-L188, §6 L192-L247, §7 L259, §8 L269-L275, §9 L336-L473, §11 L547-L553, §12 L594-L622, §14 L675-L677, §16 L714-L731, §17 L744-L764; CPD L7, L15, L27-L63, L155-L202, L242-L289; PDE §2 L41-L45, §3 L58-L68, §5 L109-L123, §7 L139-L153, §8 L166-L169; DIST L19-L21, L63, L73, L119, L138-L140, L155; PCFG L81, L101, L111, L212-L213; COV L19-L25, L52, L81, L91, L110-L136, L207, L226, L242-L246; CONF §1-§14 (L19-L76, L132-L138, L165-L192, L262-L276, L294-L314, L353, L369-L376, L424-L435, L487-L499, L535-L607); NVI §2 L35, L95-L113, §3 L134, §5 L152-L158, §6 L175; FPC §1 L23, §2 L42, §5 L86-L96, §7 L146-L152, §8 L164-L172; FUTURE-FEATURES L206; FUTURE-AI-DATA-CENTER-PLAN §1 L23, §4 L58, §7 L103, §10 L153; CHECK L25, L37, L68, L88, L99-L100, L172-L213 |

## 1 Purpose and boundary

This seam is the contract for **moving payload bytes** between nv-stx processes, between DPUs, and between an
nv-stx execution worker and an accelerated client, and for the **typed buffers and registered memory** that hold
those bytes while they move. It fixes:

1. The transport vocabulary: same-DPU local IPC, remote RDMA (NIXL/UCX first, DOCA RDMA behind the same adapter),
   cuObject client RDMA, and the explicitly configured compatibility TCP/mTLS relay (MVP §1 L10, §4 L296,
   §12 L942-L958).
2. Typed buffers (raw, compressed, encrypted, metadata) with explicit ownership, namespace and lifetime
   (MVP §4 L337).
3. The buffer lifecycle (owned, registered, in-flight, completed/fenced, cleared/reusable; MKT §12 L612) and the
   rule that nothing except observed completion or qualified fencing ends a DMA lifetime.
4. `RegisteredBufferLease` and `TransferBroker` (MVP §20 L1500), the device-provider trait CP-015 implements, the
   transfer descriptor, the relay window and window-credit protocol, and the stream digest and matching rule that
   bind a relayed upload to its final-validation permit (MVP §12 L952-L954). The permit message itself (fields,
   authentication, persistence) is SEAM-08 §3.14.
5. Transport selection, the "no silent fallback" rule and actual-path reporting (MVP §12 L958, §20 L1526).
6. The CP-015 provider boundary: the kernel owns authority and lifetimes, CP-015 owns concrete device operations
   (MKT §9 L429, §12 L596).

The NVIDIA adapter families named in this document are proposed nv-stx contracts, not a claim that NVIDIA publishes
equivalent APIs; exact vendor interfaces and compatibility are qualified per release, and vendor APIs, feature
combinations and performance claims do not transfer automatically [ARCH] (MKT intro L15, §2 L68; CPD intro L15).
External anchor checks establish a documented capability, not that the combination works on a chosen BlueField SKU
[ARCH] (CHECK L37).

**What crosses this seam:** payload windows (logical object bytes, encoded records, EC fragments), the
descriptors/leases that authorise access to them, completion and fence notices, window grants (window credits), the
stream digest a final-validation permit is matched against, and per-transfer actual-path reports.

**Explicit non-goals (owned elsewhere):**

| Topic | Owner |
|---|---|
| Control message envelope, encoding, deadlines, idempotency, LB⇄storage and storage⇄storage control messages, execution credits (`ReserveCredits`/`CreditGrant`), the `FinalValidationPermit` message | SEAM-08 RPC (TR defines the semantics of descriptors, window grants, window notices and the permit-matching rule; RPC owns their encoding and the permit's fields and authentication; "window credits" here are never SEAM-08 execution credits) |
| `x-amz-rdma-token` / `x-amz-rdma-reply` header parsing and S3 semantics | SEAM-07 S3 |
| C ABI, opaque native handles, status codes, `noexcept` wrappers, unwind rules | SEAM-10 FFI |
| When a transfer may be published, durability receipts, staging/commit ordering, replica/EC protocol | SEAM-05 IO |
| Record framing, checksums, representation tags on disk | SEAM-04 PF |
| Service identities, mTLS, device admission results | SEAM-13 ID |
| Listener/port registry, RDMA fabric plane addressing, MTU | SEAM-12 NET |
| Quota totals, registered-memory budgets per namespace, overload responses | SEAM-21 ADM (TR declares the dimensions) |
| Metric naming, trace propagation, 1 Hz/30 Hz streams | SEAM-18 TEL (TR declares what must be counted) |
| Error code registry, kinds, retry classes and S3/HTTP mapping | SEAM-20 ERR (TR's codes are registered as `TR_*` in `schemas/errors/tr.v1.toml`, §6) |
| Hook semantics (`put.inspect`, `get.admit`, ...) and plugin SDK method signatures | SEAM-16 EXT |
| RDMA device / PF/VF/SF / queue ownership on the card | SEAM-26 NVP |
| Key transport (KMS uses PQ TLS, never RDMA) | SEAM-15 KEY, SEAM-22 KMS |
| Routing score and placement decisions | SEAM-11 TOP / CP-013 (TR supplies path facts and reachability) |

Metadata/control traffic is **not** a TR transport: routing, capabilities, admission and completion control are
small namespace RPCs over mutual TLS, and TiKV keeps its own TCP/gRPC protocol (MVP §6 L397, §12 L950). [ARCH]

## 2 Parties and responsibilities

Tagging in this table: a Must/Must-not cell that carries a citation is [ARCH]; an uncited cell is [PROPOSED].

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-lb` | GET relay consumer, PUT/UploadPart relay producer, permit issuer, local IPC client, cuObject control/completion owner | Own namespace-private registered relay windows; grant bounded window credits; release a window only after its TLS send (including kTLS/NIC offload references) completes (MVP §12 L952); verify streaming signatures/checksums/trailers before issuing the final-validation permit (MVP §12 L954); check RDMA reachability for the actual path before dispatch (MVP §12 L958); revoke capabilities, drain/fence DMA and release TLS/NIC buffer references before destroying registrations or identity at shutdown (MVP §12 L860); report local IPC bytes separately from network/RDMA bytes (MVP §12 L938) | Buffer a whole object to route or verify it (MVP §12 L952); move TLS/DMA state midstream (MVP §12 L832); cache raw client tokens or RDMA descriptors as placement hints (MVP §12 L882, L952); assume a failed ingress cancelled a remote DMA (MVP §12 L971); HTTP-proxy remote internal bulk payloads when qualified RDMA is available and admitted (MVP §12 L942) |
| `nv-stx-storage` (execution worker, data holder, protection target) | GET relay producer, PUT staging consumer, encoded-record fetch source/sink, replica/EC fragment mover, cuObject server-side direct transfer, local IPC server | Write only verified logical bytes into relay windows (MVP §12 L946, §9 L609); independently match a relayed upload to the permit before part success or publication (MVP §12 L954); validate direct cuObject uploads itself (MVP §12 L954); enforce enabled plugin gates before issuing usable transfer authority (MVP §9 L613, §20 L1524); fence stale operations and clear buffers before reuse (MVP §9 L613) | Treat RDMA completion as durability or validation (MVP §9 L593); decompress on an overloaded owner before shipping expanded bytes (MVP §12 L900); run unbounded plugin logic on a DOCA progress/completion callback (MKT §12 L610); race a retry into a client descriptor before the previous DMA is completed/cancelled and fenced (MVP §12 L971) |
| Kernel buffer broker (`nv-stx-kernel::resources::buffers`, feature `buffers`, in both data services; since 0.14 the kernel crate `nv-stx-kernel-buffers`, re-exported) | Authority and lifetime ledger for every pooled slot, lease, exposure and task | Issue leases only under a current scoped capability; enforce the lifecycle state machine (§3.5); refuse reuse until completion or qualified fence; verify purpose, immutable source identity, writer ownership, registered extent and current fence before submission and before final publication (MKT §9 L440) | Accept a timeout, cancel, process exit, debugger detach or binding revocation as DMA completion (MKT §5 L188, §12 L612; PDE §5 L119); expose raw device authority to plugin code (MVP §20 L1500) |
| `providers/cp-015-nvidia-transport` (trusted data-path provider) | Concrete NIXL/UCX, DOCA RDMA and cuObject operations, device contexts, capability discovery | Enforce real NIC mappings, isolation and completion semantics (MKT §9 L429); hold RDMA functions and queue allocations only under an explicit SEAM-26 delegation, one admitted owner per PF/VF/SF and queue allocation (NVI §4 L142), checked by `OwnershipGuard::check` at device-context open and queue/QP creation (SEAM-26 §3.8); discover capabilities and task limits at startup against a pinned SDK/firmware (MVP §2 L58); validate bounds before every native call (MVP §4 L294); report the actual backend and path (MVP §2 L74) | Create a parallel storage path or raw-device namespace (NVI §3 L134); register memory wider than the capability (MKT §9 L440); maintain a second mandatory transfer stack without evidence (MVP §4 L296) |
| Extension host / `ProcessingBroker` (`crates/nv-stx-extension/`) | Issues scoped buffer/transfer grants to plugin workers under binding grants | Use `TransferBroker` for every worker grant; give metadata-only hooks no body handle (MKT §9 L412); fence grants/DMA before reassigning a worker's namespace (MVP §4 L312) | Rely on an untrusted plugin to clear its own state (DIST §1 L19); add a per-chunk RPC or copy to a trusted provider path (MKT §3 L80) |
| Isolated plugin workers (`plugins/*`, confined processes) | Consumers of brokered readers/writers, opaque handles or qualified mapped windows | Use `host.read_range`, `request_native_operation`, or (qualified native profile only) `map_window`/`submit_transfer`/`await_completion` (MKT §9 L401-L409, L440) | Receive host pointers, raw rkeys/MRs or another namespace's buffers (CPD L165); load arbitrary libraries into UROM or acquire unbounded DMA (NVI §2 NVI-15 L113) |
| `nv-stx-agent` + built-in management host | Node reporting and mode gating | Serve node `/accelerators` and `S/transport-profiles` diagnostics (ADMIN §9.3 L302); refuse development-mode entry while unsafe outstanding DMA remains (PDE §3 L58); on disable, have data services drain or fence active transfers before reclaiming resources (PDE §3 L68); keep production readiness closed while DMA cleanup is unresolved (ADMIN §9.5 L336) | Initialise RDMA, pinned/DMA buffers, RDMA queues or device contexts in the empty host (MVP §3 L189; ADMIN §1.2 L50; MKT §1 L31); register memory itself |
| `nv-stx-verifier` (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Signs device and service admission results | Provide the admission result that every RDMA peer and routing candidate must hold (MVP §12 L900; §3 L141-L145) | Act as a transfer peer or grant transfer authority |
| `nv-stx-kms` | Not a transport party | Stay off the storage fabric | Use RDMA or expose key memory to the storage fabric (MVP §10 L682); carry object bytes (MVP §10 L663); share TR local IPC sockets with lb/storage [PROPOSED] |
| `nv-stx-console` (headless console, PDK backend; name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Receives transport telemetry and diagnostics; distributes CP-015 artifacts | Show actual transport, fallback and unresolved cleanup state from TEL and MGT | Carry payload bytes or receive raw rkeys/descriptors (logs redact raw RDMA capabilities, MVP §16 L1089) |
| `nv-stxctl` | Operator CLI over the management API | Read transport profiles and accelerator capability; run `development enable/disable` whose DMA rules are above | Expose raw pointers, MRs or rkeys (COV §4 L115) |
| `nv-stx-plugin` (PDK CLI) and `tools/pdk-mcp` | Developer tooling | Generate native-profile templates; label simulated transfer-contract tests as unit level (MKT §9 L440); show buffer/window/transfer identity, ranges, registration ownership and completion/cancel/fence/reclaim ordering (PDE §5 L123) | Count a simulated provider or NIXL API call as RDMA qualification (MVP §18 L1333; MKT §11 L553) |
| CP-020 rack telemetry publisher (`nv-stx-provider@cp-020`, separate resource-bounded companion process on the nv-stx-lb card; SEAM-18 §3.15) | Consumer of bounded transfer counters | Collect counters from relays, storage workers and NVIDIA adapters including direct client RDMA (MVP §16 L1127, L1141); receive bounded transfer counters from relays, storage workers and NVIDIA adapters through the CP-020 node collector (SEAM-12 `tel.collector.local`, the sampler-to-collector socket SEAM-18 §3.22 requests), never in-process | Run collection or encoding in request-processing callbacks (MVP §16 L1141) |
| NVIDIA NIXL/UCX, DOCA, cuObject server library (on the DPU) | Vendor transfer/acceleration libraries behind SEAM-10 | Be pinned by exact version with an explicitly selected backend (MVP §2 L58, L74) | Be trusted to prove RDMA use by API success alone (MVP §2 L74) |
| cuObject client (on the GPU/compute host, not on BF3) | Remote accelerated client | Run on its own supported compute target (MVP §2 L68; NVI §2 L97) | Be required on BlueField-3 (MVP §2 L68) |
| HAProxy | TCP round robin of HTTPS and cuObject control | Carry HTTPS ciphertext and cuObject control | Proxy RDMA (an HTTP proxy or NAT does not proxy RDMA, MVP §12 L926) |

## 3 Contract

Tagging in §3: Rust sketches, field tables, message shapes, byte layouts and default values are [PROPOSED] unless the
row or sentence carries [ARCH] with a citation. Rule tables tag each row.

### 3.1 Transfer legs

Each actual transfer leg has one primary traffic class (MVP §16 L1121) and one canonical accounting point
(MVP §16 L1129) [ARCH]. The table is the authoritative list of legs this seam supports; the leg list and stage
cells without a citation are [PROPOSED].

| Leg | Direction and payload | Preferred transport | Permitted alternative | Traffic class | Accounting point | Stage |
|---|---|---|---|---|---|---|
| TL-01 GET result relay | worker → LB; verified logical bytes (`Raw<Verified>`) | Remote: NIXL RDMA write into LB relay windows. Same DPU: local IPC (MVP §12 L946, L934) | Encrypted TCP/mTLS relay only in an explicit compatibility profile (MVP §12 L958) | GET result relay | Sender (worker) | M1 |
| TL-02 PUT/UploadPart relay | LB → worker; logical upload bytes, unvalidated until permit | Remote: NIXL RDMA write into worker staging windows. Same DPU: local IPC (MVP §12 L947, L934) | As TL-01 | upload relay | Sender (LB) | M1 |
| TL-03 Encoded-record fetch | data holder → execution worker; stored raw/transformed records or EC fragments (MVP §12 L900, L948) | NIXL RDMA | Explicit compatibility profile only, never silent (MVP §4 L296); extending the L958 backend-relay alternative to storage-to-storage legs is [PROPOSED] | encoded chunk fetch | Sender for push; designated completing receiver for pull (MVP §16 L1129) | M1 (replicated), M2 (EC) |
| TL-04 Protection writes and reconstruction | storage → storage; replica records, EC fragments (MVP §3 L123, §16 L1121) | NIXL RDMA | As TL-03 | replica writes / EC fragment writes/reconstruction | Sender | M1 replicas, M2 EC |
| TL-05 Direct cuObject payload | worker ⇄ client registered memory for GET, PUT, UploadPart, range GET (MVP §2 L64, §12 L949) | cuObject server library; control and completion stay on LB HTTPS (MVP §12 L836) | Negotiated client HTTPS only where the namespace profile permits, reported (MVP §12 L958; MKT §9 L414) | client ingress/egress | Worker | M2 qualified (MVP §21 L1572; COV L52, L115); whether the M1 "accelerated path on a small BF4 cluster" (MVP §1 L42) includes a direct cuObject prototype is OD-TR-15 |
| TL-06 Plugin worker access | broker ⇄ confined worker; logical windows or mapped ranges | Bounded streaming buffers or brokered native operation (MVP §20 L1520) | Qualified native mapped windows (M2) | Local execution (not network) when same node | Broker | M1 brokered, M2 native/remote |
| TL-07 Qualified remote processing | worker ⇄ authorised external processor | Negotiated cuObject/NIXL/native helper (MVP §20 L1522) | None implicit; explicit profile only | client ingress/egress | Sender | M2+ |
| TL-08 Context-cache payloads (reserved) | FP-03 cache entries | CP-015 NIXL/DOCA/RDMA via `TransferBroker` (FPC §5 L96) | Explicit, measured portable path (FPC §5 L96) | client ingress/egress | Sender | ADC-004 at A3 (FPC §7 L146) |

Not TR legs: metadata/control (SEAM-08, TiKV gRPC), KMS exchanges (SEAM-15), 1 Hz/30 Hz telemetry (SEAM-18; QUIC
streams "do not replace the S3 payload RDMA design", MVP §16 L1187), management API object access (bodies go
through S3 or the accelerated protocol, ADMIN §9.1 L271), external backup destinations (SEAM-24 uses S3/HTTPS
clients; TR only classifies "external backup/export" bytes). [ARCH as cited]

| Rule | Tag |
|---|---|
| A colocated execution role can avoid the GET relay leg (TL-01); remote execution still moves logical response bytes back to the LB, so locality alone does not guarantee fewer network bytes | [ARCH] (MVP §12 L922) |
| With lb and storage as separate processes, "colocated" is realised as same-DPU local IPC under the same request, validation and completion contract, never as a different object engine | [PROPOSED] (consistent with MVP §4 L288, §3 L218) |
| JSON and RPC messages carry metadata and handles, never multi-gigabyte payloads; gRPC is at most a bounded control adapter and carries no RDMA payload | [ARCH] (MKT §9 L388) |
| Large tensor/object payloads of management, service-family and context-cache APIs use their qualified transport, never mandatory JSON bodies; `/v1/search` stays metadata search | [ARCH] (ADMIN §9.6 L352; MKT §9 L469; FUTURE-AI-DATA-CENTER-PLAN §7 L103; FPC §5 L86) |
| Large plugin inputs/outputs move through short-lived object capabilities via S3 or an approved transfer broker, not worker RPC | [ARCH] (MKT §9 L414) |
| High-rate S3/RDMA payloads use the qualified data-plane path, never a BMC or switch-management port; TR refuses to bind a payload leg to a management interface | [ARCH] (MVP §19 L1386); refusal [PROPOSED] |
| Rubin is a client platform using S3/cuObject/NIXL for model ingestion, checkpoint streaming, range reads, training datasets and durable inference artifacts (TL-05 and standard HTTPS); the storage node needs no Rubin GPU and the server execution boundary remains the BlueField processor | [ARCH] (MVP §19 L1370) |
| Client/GPU libraries (cuObject client, NIXL clients, cuFile) run on their qualified compute targets, not automatically on BlueField; cuFile/GPUDirect Storage are optional client-side integrations and do not replace the DPU's XFS persistence | [ARCH] (NVI §2 L97; MVP §2 L61) |
| GPU-aware transfer and executing CUDA kernels are separate qualified capabilities; BF4 DPU and Vera BF4 STX are distinct hardware choices | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §10 L153; MVP §19 L1404) |
| R-D, the same-machine hop's lb checks (TL-01): on a same-machine hop (an `AF_UNIX` local session) nv-stx-lb does not recompute the CRC-32C of storage's GET windows and does not zero-fill each received packet; its window length check always runs; storage still computes and sends the CRC (the wire is unchanged). A cross-machine hop keeps the CRC check. On main since #1149 (d3e4e7d07; the zero-fill was already gone with #1128's pooled receive buffers) | Operator decision, 7 November 2026 20:07 (q44 R-D); mechanism [PROPOSED] |
| R-F, one SHA-256 per PUT byte (TL-02): storage keeps the SHA-256 it records for the object; nv-stx-lb hashes only payloads the client's signature covers and carries that hash in the permit; an unsigned PutObject's permit carries a CRC-32C instead (SEAM-08 feature bit 18 `permit.crc32c`). On main since #1115 (d7bb3a509) for PutObject; the permit rules are SEAM-08 §3.14/§3.28 and §3.10 here | Operator decision, 7 November 2026 20:07 (q44 R-F); mechanism [PROPOSED] |
| R-E, the same-machine data path (TL-01, TL-02): the local shared-memory channel is to be the default same-machine data path, cross-card legs use RDMA, and the inline path stays as the fallback until the shared-memory path is proven. **On main for GET** (corrected 16 November 2026; the text said "not on main yet"): the relay (`LocalRelay`, SEAM-08 feature bit 19 `transport.local-relay`, in the registered set and offered by nv-stx-lb unless `NVSTX_IPC_RELAY=0`) carries local IPC GET window bytes through one `RelayPool` per exec session (`nv_stx_transport::local_ipc::relay::RelayPool::create`), bound to storage after Ready by EXEC `BindRelayPool` (§3.5 "Read into the relay slot as built", #1393), with its earlier arm64 evidence in `evidence/runs/re-relay-get-diag-arm64-20261107/` (#1246) | Operator decision, 7 November 2026 20:07 (q44 R-E); mechanism [PROPOSED] when it lands |

### 3.2 Transport kinds, protection classes and profiles

```rust
// crates/nv-stx-transport/src/profile.rs
// (`SEAM_VERSION` lives in src/lib.rs: this document's Version, stamped by `cargo xtask seam-stamp`; §3.18)

/// The concrete mechanism that moved the bytes. Reported per leg (INV-TR-20).
#[repr(u8)]
#[non_exhaustive]
pub enum TransportKind {
    LocalIpc       = 0x01, // same-DPU, Unix-domain, explicit local transport (MVP §12 L934)
    RdmaNixl       = 0x02, // NIXL with the pinned RDMA backend (MVP §12 L942)
    RdmaDoca       = 0x03, // measured DOCA RDMA replacement behind the same adapter (MVP §4 L296)
    CuObjectDirect = 0x04, // client-facing RDMA (MVP §12 L942)
    CompatTlsTcp   = 0x05, // bounded encrypted TCP/mTLS backend relay, compatibility profile only
    ClientHttps    = 0x06, // ordinary client HTTPS delivery (reporting only; S3/NET own the socket)
    InProcess      = 0x07, // same-process hand-off, no transport (reporting only)
    RdmaVerbs      = 0x08, // vendor-neutral RC-verbs provider over rdma-core (0.4, OD-TR-20)
    RdmaLibfabric  = 0x09, // vendor-neutral libfabric provider, for example EFA SRD (0.4, OD-TR-20)
}

/// The kind of the registered, admitted internal-bulk `RemoteBulkTransport` (0.4, OD-TR-20). Selection step 4
/// reports the provider's kind, not a fixed vendor name; no provider registered means RDMA is unavailable.
pub enum RdmaKind { Nixl, Doca, Verbs, Libfabric }   // -> RdmaNixl, RdmaDoca, RdmaVerbs, RdmaLibfabric

/// What protects the payload on the leg. A plaintext RDMA path is declared, never implied (MVP §4 L337).
#[repr(u8)]
#[non_exhaustive]
pub enum FabricProtection {
    LocalProcess            = 0x01, // no wire; process/OS isolation only
    PlaintextIsolatedFabric = 0x02, // baseline qualified plaintext RDMA on an authenticated isolated fabric
    EncryptedFabric         = 0x03, // qualified RDMA-compatible protection; suite id carried separately
    StoredCiphertext        = 0x04, // payload is already AEAD-encrypted records (CONF §6 L300)
    TlsStream               = 0x05, // compatibility TCP/mTLS relay
}
```

| Item | Statement | Tag |
|---|---|---|
| Local IPC | Chosen only when the scheduler selects a same-DPU `nv-stx-storage`; it is never a fallback for remote RDMA and needs no NIC hop or loopback RDMA | [ARCH] (MVP §4 L296, §12 L934) |
| NIXL first | NIXL/UCX for inter-DPU bulk and owner-to-worker fetch; DOCA RDMA may replace a measured NIXL bottleneck behind the same `RemoteBulkTransport` trait | [ARCH] (MVP §4 L296, §12 L942) |
| cuObject | Client-facing RDMA only; control and completion stay on HTTPS through HAProxy and nv-stx-lb | [ARCH] (MVP §12 L836, L942) |
| Plaintext RDMA | Allowed on the baseline qualified path; the capability names it `PlaintextIsolatedFabric` so a future profile can refuse it | [ARCH] (MVP §4 L337) |
| mTLS | Protects control only; never counted as payload protection | [ARCH] (MVP §12 L956) |
| Suite identity | `EncryptedFabric` carries a `FabricSuiteId(u16)` from a registry frozen at M0; candidate link protections (MACsec, IPsec, PSP are named in CONF §6 L308) are "qualify in M0" for the selected BF4 | [PROPOSED] |
| Profile enforcement | Enforcing the selected security/transport profile is a kernel function; CP-015 implements the transport the routing decision selected | [ARCH] (MVP §20 L1437, §12 L818) |
| Development vs production | The combined development profile runs lb and storage on one BF3/BF4 with local IPC, small admitted workloads and one physical failure domain; the production profile runs qualified BF4 ingress and storage DPUs independently scaled with remote RDMA | [ARCH] (MVP §3 L224-L225) |
| Separate transport planes | NVIDIA technologies and RDMA move object payloads; TCP/TLS carries standard S3 and control; QUIC/WebTransport carries only live telemetry | [ARCH] (MVP §1 L46) |

**Transport profiles** are part of the namespace's product-provider profile ("approved protection/transport
profile", MVP §6 L486) and are managed as audited versioned configuration (MVP §15 L1077). Names below are
[PROPOSED]; the behaviour column is [ARCH] where cited.

| Profile id | Remote internal bulk (TL-01..TL-04) | Accelerated client (TL-05) | Fallback |
|---|---|---|---|
| `accelerated-strict` | RDMA only; unavailable path rejected (MVP §4 L296, §12 L958) | cuObject; unavailable or declined acceleration is a hard error, like NIXL OBJ `accelerated=true` (NVI §2 L97) | None. Standard clients still use HTTPS, which is their ordinary path, not a fallback |
| `accelerated-compat` | RDMA preferred; bounded encrypted TCP/mTLS relay permitted with degraded-transport metric (MVP §12 L958) | cuObject preferred; negotiated client HTTPS permitted and reported (MKT §9 L414; FUTURE-AI-DATA-CENTER-PLAN §4 L58) | Explicit, visible, never satisfies an accelerated claim (NVI §2 L97) |
| `development-local` | Local IPC only; any remote leg rejected (single physical failure domain, MVP §3 L224) | cuObject only where qualified on that card; otherwise HTTPS | None |
| `compat-only` | Encrypted TCP/mTLS relay, reported as non-accelerated; selectable only where no qualified and admitted RDMA path exists for the leg, because remote internal bulk must not bypass an available admitted RDMA path (MVP §12 L942). Where a qualified, admitted RDMA path does exist for TL-01..TL-04, a request under this profile is refused (`ProfileBypassesRdma`), never substituted: serving RDMA would change the transport the profile names, and serving the relay would bypass the admitted path. The primary guard is a configuration-time refusal of such a profile, owned by SEAM-17/PCFG (OD-TR-19); the per-request refusal is defence in depth [PROPOSED] | HTTPS only | n/a; may never be advertised as accelerated or RDMA |
| `generic` (0.4; `generic-host` nodes only, §3.19) | The §3.15 encrypted TCP/mTLS relay as the declared baseline: `Use{CompatTlsTcp, TlsStream}`, never `Degraded` and never counted as degraded; refused (`ProfileBypassesRdma`) where an admitted RDMA path exists for the leg (MVP §12 L942) | HTTPS only | None: the relay is the profile's own path [PROPOSED; basis ARCH MVP §24 L1773] |

A profile also carries `allowed_protection: BitSet<FabricProtection>`; a leg whose actual protection is not in the
set is rejected, never downgraded (MVP §20 L1526; MKT §12 L616). [ARCH]

Parts larger than one cuObject client registration go over HTTPS until multi-registration sequencing is qualified
(MVP §8 L582) [ARCH]. Under `accelerated-strict` that HTTPS part is an architecture-mandated path, not a silent
fallback: it is reported with reason `requires_multi_registration` and never counted as accelerated; whether a
strict namespace may instead reject such a part is OD-TR-16 [PROPOSED].

```rust
// crates/nv-stx-transport/src/profile.rs  [PROPOSED]
pub struct TransportProfile {
    pub id: TransportProfileId,                       // e.g. "accelerated-strict"
    pub generation: nv_stx_types::ConfigGeneration,   // audited versioned configuration (MVP §15 L1077)
    pub remote_bulk: RemoteBulkPolicy,                // RdmaOnly | RdmaPreferredCompat | LocalOnly | CompatOnly | RelayBaseline
    pub accelerated_client: ClientPolicy,             // CuObjectStrict | CuObjectOrHttps | HttpsOnly
    pub allowed_protection: BitSet<FabricProtection>,
    pub inline_threshold_bytes: u32,                  // 0 = disabled (OD-TR-09)
    pub queue_when_unavailable: Option<QueueBound>,   // explicit bounded queueing instead of rejection (MKT §9 L414)
}
```

### 3.3 Transport selection

Executed by the dispatching party (nv-stx-lb for TL-01/02/05, the execution worker for TL-03, the protection
writer for TL-04) after CP-013 has scored candidates. Selection never overrides eligibility (MVP §12 L818, L900).

```text
select(leg, candidate_worker, profile, path_facts):            [PROPOSED order; each step's rule is ARCH as cited]
  1. require peer admission for EVERY candidate, local or remote (verifier result, service identity,
     namespace authority) else REJECT_PEER                     (MVP §12 L900, §3 L278)
  2. if candidate is same-DPU and the scheduler chose it        -> LocalIpc   (MVP §12 L934; never a
     fallback for a remote RDMA failure, MVP §4 L296)
  3. probe/lookup RDMA reachability + capabilities for the ACTUAL path
       (worker->LB, LB->worker, holder->worker, worker->client) (MVP §12 L958, L912);
       no registered provider for the leg (facts.rdma_provider / facts.cuobject_registered) = unavailable (0.4)
  4. if reachable and protection in profile.allowed_protection
       -> TL-01..TL-04: the kind of the registered, admitted RemoteBulkTransport (facts.rdma_provider:
          Nixl -> RdmaNixl, Doca -> RdmaDoca, Verbs -> RdmaVerbs, Libfabric -> RdmaLibfabric; OD-TR-20 (a));
          on `bluefield` that is NIXL, with DOCA RDMA only where pinned as the measured replacement (MVP §4 L296)
       -> TL-05: CuObjectDirect                                  (MVP §12 L942)
     under `compat-only` and `generic` an admitted RDMA path here is REJECT (ProfileBypassesRdma), never a
     substitution (MVP §12 L942; OD-TR-19)
  4g. `generic`, no admitted RDMA path: TL-01..TL-04 -> Use CompatTlsTcp/TlsStream, the declared path (no
     degraded metric, no step 5); TL-05 -> ClientHttps (0.4, §3.19)
  5. else ask CP-013 for ONE other eligible qualified worker, goto 1 (at most once)  (MVP §12 L958, L896)
  6. else if profile permits compat for this leg -> CompatTlsTcp / ClientHttps, emit degraded metric+reason
  7. else if profile.queue_when_unavailable -> bounded queue, then re-run from 1 (MKT §9 L414)
  8. else REJECT (TR_PATH_UNAVAILABLE)                         (MVP §12 L958; MKT §9 L414)
  Never after partial client RDMA: changing kind requires drain/fence of the previous op and a negotiated
  safe retry (MVP §12 L958, L971).
```

| Rule | Tag |
|---|---|
| Unknown or stale reachability is treated as unavailable, never as zero-cost local (MVP §12 L842, L892) | [ARCH] |
| At most one alternative worker per request for transport reasons, matching the bounded retry rule | [PROPOSED] (consistent with MVP §12 L896) |
| Small-payload inline threshold: disabled (0 bytes) until M1 measurements; configurable 0..64 KiB, reported; large-object bulk always uses the selected qualified path | [PROPOSED] within [ARCH] MVP §12 L958 (OD-TR-09) |
| Selection result and reason are recorded in the scoped trace (not as metric labels) | [ARCH] (MVP §16 L1099, L1129) |
| An established stream stays with its chosen execution worker unless explicit recovery is safe; TLS/DMA state is never moved midstream and one long-lived connection is not spread over several balancers | [ARCH] (MVP §12 L870, L832) |
| Direct cuObject paths are scored with measured worker-to-client reachability/cost; a same-rack control endpoint is not proof of a shorter payload path | [ARCH] (MVP §12 L842, L912) |
| Locality or load never overrides the admission check of a candidate or RDMA peer | [ARCH] (MVP §12 L900) |

```rust
/// Not SEAM-02 `Selection<T> { None, Selected(T) }` (the explicit-none configuration type).
pub enum TransportSelection {
    Use { kind: TransportKind, protection: FabricProtection },
    TryOtherWorker { reason: PathReason },
    Degraded { kind: TransportKind, protection: FabricProtection, reason: DegradedReason },
    Reject(TransportError),
}
pub fn select_transport(leg: TransferLeg, profile: &TransportProfile, facts: &PathFacts) -> TransportSelection;

/// OD-TR-19's configuration-time refusal (0.4): the check SEAM-17/PCFG calls before a profile is configured.
pub struct NodeTransportFacts { pub generic_host_node: bool, pub admitted_rdma_provider: Option<RdmaKind> }
pub enum ProfileConfigError { GenericOnBluefield, BypassesAdmittedRdma }
pub fn check_profile_config(id: TransportProfileId, node: &NodeTransportFacts) -> Result<(), ProfileConfigError>;
```

`check_profile_config` refuses `generic` on a node that is not `generic-host`, and refuses `compat-only` or `generic`
while an admitted RDMA provider exists for internal bulk; it accepts every other combination [PROPOSED] (OD-TR-19 (a),
R-J). TR supplies the check, and SEAM-17 calls it at configuration time: SEAM-17 0.7 §3.20 "Transport profiles" runs
it on both edges (OD-TR-19, closed in draft in 0.5). Until that route code exists (M1), no configuration names
`generic` (§3.19).

### 3.4 Typed buffers

```rust
// crates/nv-stx-transport/src/class.rs
/// Values are the SEAM-02 representation-code registry's payload-class family (0x04xx); 0x0000 is invalid.
#[repr(u16)]
#[non_exhaustive]
pub enum BufferClassTag {
    Raw        = 0x0401, // logical object bytes, or a stored record with compression=none, encryption=none
    Compressed = 0x0402, // outermost representation is a codec output (CP-010)
    Encrypted  = 0x0403, // outermost representation is AEAD ciphertext (CP-011)
    Metadata   = 0x0404, // manifest pages, record headers, bounded metadata payloads
    // 0x0480..=0x04BF proposed for registration in SEAM-02 for the confidential layer:
    // PrivatePlaintext=0x0480, TransferableCiphertext=0x0481 (CONF §1.3 L65). A baseline build rejects them
    // (INV-TR-29).
}

mod sealed { pub trait Sealed {} }
pub trait BufferClass: sealed::Sealed + Send + Sync + 'static { const TAG: BufferClassTag; }
pub enum Raw {}  pub enum Compressed {}  pub enum Encrypted {}  pub enum Metadata {}

/// Verification typestate. Only reviewed sealed constructors mint `Verified`: the record verifier
/// `verify::seal_record` (0.12, rule table below; it replaces the earlier "sealed `IntegrityVerifier` trait in
/// nv-stx-format / nv-stx-object-io", which the layering cannot build: only this crate constructs a `TypedBuf`),
/// the permit matcher (§3.10) and the LB relay-window constructor (rule table below).
pub enum Unverified {}
pub enum Verified {}

pub struct TypedBuf<C: BufferClass, V = Unverified> {
    slot: SlotRef,        // refcounted reference into the broker ledger
    scope: OwnerScope,
    offset: u64,          // start of this buffer's bytes in the slot; 0 unless narrowed (0.12)
    len: u64,             // valid bytes from `offset`, checked arithmetic
    capacity: u64,        // the slot's capacity, recorded at mint; bounds every set_written (0.9)
    _p: core::marker::PhantomData<(C, V)>,
}

/// Owner label of a slot. Every field is checked on every lease, notice and release.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OwnerScope {
    pub tenant: nv_stx_types::TenantId,                       // SEAM-02
    pub namespace: nv_stx_types::NamespaceId,                 // SEAM-02
    pub request: nv_stx_types::RequestId,                     // SEAM-02 0x0016 (one external request); not
                                                              // OperationId, which names management operations
    pub execution_gen: nv_stx_types::ExecutionGeneration,     // SEAM-02 Generation (non-zero u64)
    pub owner_gen: nv_stx_types::OwnershipGeneration,         // SEAM-02 type; TR rule: per slot, strictly
                                                              // increasing, never reused (INV-TR-31)
}

/// The only sink that may emit bytes to a client (TLS socket or cuObject GET).
pub trait ClientEgress {
    fn send(&mut self, buf: TypedBuf<Raw, Verified>) -> Result<SendTicket, TransportError>;
}
```

| Rule | Tag |
|---|---|
| Buffers are typed raw/compressed/encrypted/metadata with explicit ownership, namespace and lifetime | [ARCH] (MVP §4 L337) |
| No `From`/`Into`/transmute between classes. Class changes only through a provider call that consumes the input buffer and returns a new typed buffer (`CodecProvider`, `CryptoProvider`, `ProtectionProvider`; SEAM-16) | [PROPOSED] |
| `ClientEgress` accepts only `TypedBuf<Raw, Verified>`, so bytes from an unauthenticated decrypted buffer cannot reach a client by construction | [ARCH] intent (MVP §9 L609); typestate [PROPOSED] |
| A relay producer (TL-01) accepts only `TypedBuf<Raw, Verified>` | [ARCH] (MVP §12 L946 "verified logical bytes") |
| A received upload window is `TypedBuf<Raw, Unverified>` until the permit match (§3.10) succeeds | [PROPOSED] |
| Transforms and protection writes may run on `Unverified` upload bytes (the write protocol completes transport/checksum validation and the permit only at step 5, after transform and staging), but nothing derived from them becomes visible, succeeds as a part or is published before the match; unverified upload bytes stay non-public | [ARCH] ordering (MVP §9 L594-L596; MKT §6 L231); typestate [PROPOSED] |
| On nv-stx-lb a GET relay window (TL-01) becomes `TypedBuf<Raw, Verified>` only through a sealed constructor that requires a `WindowPosted` notice on the bound stream from the admitted worker named in the descriptor, the matching `execution_gen`, and a passing per-window CRC-32C; the worker is the party that verified the logical bytes | [ARCH] worker sends verified bytes (MVP §12 L946); constructor [PROPOSED] |
| Qualified native transform implementations (CP-010/011/012) may borrow approved buffers through a lease rather than copy; CP-015 supplies the qualified hardware operations for whichever transforms are selected | [ARCH] (MVP §20 L1495, §10 L617) |
| Bytes received from another process or device that will be parsed or authenticated are snapshotted into private immutable memory, or held under enforced read-only sealing, before validation; validate-then-reread of mutable shared memory is forbidden | [ARCH] (MVP §12 L936; CONF §6 L306) |
| Device-registration details, raw pointers and rkeys never appear in `TypedBuf` or any type outside `nv-stx-transport::provider` and CP-015 | [ARCH] (MVP §4 L337) |
| The broker mints a `TypedBuf` only through `nv_stx_transport::mint::mint`, which takes a `&BufferSeal` that only the broker and the transport can obtain (since 0.14; "Sealed entry points" below; until 0.14 a Cargo feature `mint` that only `nv-stx-kernel` could enable). (a) It yields only `TypedBuf<C, Unverified>`: `Verified` stays reachable only through the sealed verifiers above and the §3.10 permit matcher. (b) Minting is the allocation: it takes the slot's §3.5 state machine, requires `Cleared` and applies `Allocate` itself, so a cross-owner reuse has passed the INV-TR-05 order (only `Clearing` → `Zeroed` reaches `Cleared`), and a second mint for one allocation is refused because the slot is no longer `Cleared`. (c) The presented `OwnerScope.owner_gen` must equal the slot's next generation; a stale or replayed scope is refused before anything changes (INV-TR-31). (d) `len ≤ capacity`, with checked `u64`. (e) `TypedBuf::view` returns exactly the first `len` bytes of the slot memory, or refuses when the memory is shorter. (f) `len` counts only the bytes the broker has already written for this owner: 0 for a fresh allocation, the received length for a window, and raised by rule (g) as the broker writes. So no view reaches bytes the current owner did not write. Zeroing before `Zeroed` stays the kernel ledger's "clear" obligation (INV-TR-05). (g) (0.9) `TypedBuf::<C, Unverified>::set_written(&mut self, seal: &BufferSeal, n)` (the seal since 0.14), broker-only for the same reason, raises `len` to `n` when `len ≤ n ≤ capacity`, where `capacity` is the value `mint` was given, recorded inside the buffer and never a caller argument; it refuses a decrease (`WrittenBelowLen`) or a value above the capacity (`LenExceedsCapacity`) with the buffer unchanged, and never changes the class, the scope or the verification state. It exists only on `Unverified` buffers, so a buffer's length cannot move after a sealed verifier has typed it `Verified`, and `&mut self` means no view of the buffer is outstanding while `len` moves. It is how a host buffer filled after the grant (§3.5 "fill" in `Owned`) gets its length. The buffer cannot know which bytes were written, so the kernel's duty is to raise `len` only over bytes it has written for this owner (its high-water mark); because the INV-TR-05 clear zeroes every byte the previous owner could have written before the next `mint`, even a wrong `set_written` exposes only zeros or the current owner's bytes, never another owner's. The lease field `owner_tag` (§3.6) is minted with `RegisteredBufferLease` under the same strictly-increasing rule; host-memory `TypedBuf`s carry no lease | [PROPOSED] (0.7); class and owner rules [ARCH] (MVP §4 L337, §6 L428) |
| **Record verifier** (0.12). A stored record read back for a client GET becomes `TypedBuf<Raw, Verified>` only through `nv_stx_transport::verify::seal_record(seal: &BufferSeal, buf: TypedBuf<Raw, Unverified>, slot_mem: &[u8], header: &RecordFacts, check: &RecordCheck) -> Result<TypedBuf<Raw, Verified>, (TypedBuf<Raw, Unverified>, VerifyError)>` (the seal since 0.14). **Sealed entry points** (0.14, SEAM-01 0.69 CT-WS-66): `seal_record`, `mint::mint` and `set_written` each take `&nv_stx_buffer_seal::BufferSeal`, a zero-sized type with a private field and no `Clone`, `Copy` or `Default`, whose only constructor is `nv_stx_buffer_seal::issue()`. SEAM-01 `[first-party] confined` lets only `nv-stx-transport` and `nv-stx-kernel-buffers` (the kernel's broker crate, re-exported as `nv-stx-kernel::resources::buffers`) declare the seal crate, and rustc lets a crate name only what it declares, so no other crate, the rest of the kernel included, can call them. This replaces 0.12's Cargo feature `mint` and SEAM-01 call-site scan: feature unification compiled the entry points into every crate of a kernel graph, and the scan was a text rule that macros could route around. **The limit** (INV-TR-45), with the reviewer checks it leaves. (1) The only public items of `nv-stx-kernel-buffers` that reach a sealed entry point are `HostPool::grant` (reaches `mint::mint`), `HostLease::write` and `HostLease::commit` (each reaches `set_written`) and `HostLease::into_verified` (reaches `seal_record`). Each issues a seal for that one call. A new one needs SEAM-09 owner review. (2) Apart from the three entry points themselves, no public item of either holder takes, returns or stores a `BufferSeal`. Neither holder re-exports `issue`, `BufferSeal` or the seal crate, or `#[macro_export]`s a macro that issues a seal. SEAM-01's doctest D8 catches a re-export of `issue` through the kernel's glob re-export; the rest is checked only by review. (3) `unsafe` code can produce the zero-sized seal without naming the seal crate: by type inference in a crate that declares `nv-stx-transport`, or through a generic item an allowlisted crate exports (a `pub` function returning a `&T` or a `T` for any `T` out of nothing), which a crate that declares the transport can call with no `unsafe` of its own. So every new allowlisted `unsafe` module, whatever its dependencies, needs SEAM-01 owner review, and no allowlisted module exports such an item. (4) SEAM-01 CT-WS-66 checks four routes in check-deps: the seal crate's edges in each package's dependency list in `cargo metadata` (by its real package name, whatever manifest key or alias), a root alias key, its name as a whole word in any other package's code (a path, `extern crate`, `use … as`), and first-party build scripts (allowlisted). So a `build.rs` `rustc-link-search` or a `RUSTFLAGS -L` path does not give access on its own. A third-party macro that writes the name, a flag set outside the repository's manifests (the environment, or `.cargo/config.toml`; a `--extern` there can give the crate another name, which the name check does not see), and the name in a file the source checks do not read (they read the `.rs` files under each package's directory in the root and `plugins/` workspaces, skipping directories named `build`, `target`, `node_modules`, `.git` and `.nv-stx-dev`; they follow neither an `include!` of any other file nor a `#[path]` to a non-`.rs` file or to a file outside the package, which is read, if at all, as another package's source; `fuzz/`'s manifests are checked, its sources and dependency edges are not), are checked only by review. The kernel calls it only from `HostLease::into_verified(self, header, check)`, which passes the lease's own slot memory and re-types the lease `VerifiedLease` over the same slot. The checks of rules (a), (c) and (d) run inside `seal_record`, on the sealed path. Rule (b)'s provenance is not sealed by the type system: `into_verified` and `RecordCheck` are public kernel API, so `check` must carry the committed directory entry's values. It is the caller's duty, and the only caller is the object engine's GET path (X5-c3). That path builds `RecordCheck` only from the RecordDirectoryEntry it read in the GET's metadata snapshot under the authenticated manifest, never from the request or the bytes, and its tests prove it. A caller that broke this could mark only its own lease's bytes `Verified`, never another owner's or a decrypted buffer. Rule (b) is therefore the GET path's duty, proven by its tests, and not a type guarantee (#599 review); a kernel-sourced check value that would make (b) structural is OD-TR-21 (0.13). Rules: (a) the CRC-32C (`nv_stx_format::crc32c`) runs over `buf.view(slot_mem)`, the lease's own private slot bytes, and only after the read's completion has been observed (INV-TR-03; a host lease is filled synchronously, so its read has completed when `into_verified` runs). It never runs over shared or peer-visible memory (MVP §12 L936). (b) `RecordCheck { directory: RecordFacts, payload_crc32c, range }` holds the expected values. (0.13) Their sources differ by range. The record facts (`directory`) always, and for `Whole` also `payload_crc32c`, come from the committed SEAM-03 RecordDirectoryEntry, which the kernel reached through the authenticated manifest root. For `CheckRange::Blocks`, the values `check_block_size`, `first_block` and `block_crcs` come only from `EncodedRecord.blocks` (SEAM-04 0.12 §3.21a `VerifiedBlocks`, INV-PF-50; #620), which CP-014 copies from the record's decoded block table after `verify_blocks`. The record-prefix CRC protects that table. The block CRCs are therefore the store's word (SEAM-05 OD-IO-21 (b)), not values of the directory entry. They are anchored to the directory entry through the locator and the prefix CRC (SEAM-04 §3.8, §3.17 step 3). The record facts still come from the directory entry. No expected value ever comes from a request, an unverified buffer or the window's bytes being checked. `range` is `Whole`, where `buf.len()` must equal `stored_length` and the CRC must equal `payload_crc32c`. Or it is `Blocks { check_block_size, first_block, block_crcs }`, a block-aligned sub-record read (SEAM-05 OD-IO-21 (b), SEAM-04 §3.8) checked against those blocks' CRCs from the record's own block table, which the record-prefix CRC protects and SEAM-04 §3.17 step 3 ties to the record's identity. The window is exactly `[first_block × check_block_size, min((first_block + n) × check_block_size, stored_length))`, with `n = block_crcs.len() ≥ 1`. `buf.len()` must equal its length. The last named block must start before `stored_length`. When the window ends on the record's partial last block, that block's CRC covers only its stored bytes. (c) The record header the read returned (`header: RecordFacts`) and the directory entry (`check.directory`) must agree on `record_id`, `security_domain`, `stored_length` and the representation (SEAM-04 §3.17), else `VerifyError::HeaderMismatch`. Only the all-`none` representation (encryption `0x0201`, compression `0x0101`, chunking `0x0301`) is sealed as `Raw`. Any other representation is refused (`VerifyError::Representation`) until its own verifier exists, and never sealed on CRC alone. (d) A mismatch is a typed refusal (`VerifyError::HeaderMismatch`, `Representation`, `Length`, `BlockCoverage`, `SlotMemory`, `Crc`). `into_verified` hands back the unchanged `HostLease`. The buffer comes back `Unverified`, unchanged. The kernel releases its slot through the INV-TR-05 clear, or quarantines it per INV-TR-35 if its device state is uncertain, and never hands it out as it stands. (e) This is an integrity check, not authentication. For egress, `Verified` from this constructor means "the bytes the store committed for this record, as named by the authenticated manifest". It does not prove the bytes are those the client sent; that end-to-end check is the object payload digest of SEAM-05. (f) (0.13) **The caller's window duty (X5-c4).** `seal_record` checks the window it is given only against the block CRCs it is given (CRC against bytes, length against `first_block`). It therefore cannot detect a window shifted by whole blocks whose blocks carry their own correct table CRCs. Before `into_verified`, the reader must check that the returned window is exactly the covering window of the requested piece, at the returned header's `check_block_size` and the directory's `stored_length`. That means `EncodedRecord.verified`, `blocks.first_block` and the block count, and the payload length must be the window's length. Any other window is refused before `seal_record` runs, as an integrity failure (the GET's `Integrity::WindowMismatch`, rendered `IO_INTEGRITY_FAILURE`), and the lease is released as in (d). Tests: `deny_a_shifted_window_that_verifies_is_refused` (nv-stx-object-io `pipeline/get_tests.rs`, X5-c4 #620, merged cd6e4bab) and `deny_a_window_whose_blocks_disagree_with_its_verified_extent_is_refused` (the `verified`-unchanged variant, #628, merged a9699470); CT-TR-59 | [PROPOSED] (0.12; (b) sources and (f) 0.13; sealed entry points and the limit 0.14); the reader sends verified logical bytes [ARCH] (MVP §12 L946); snapshot before validation [ARCH] (MVP §12 L936) |
| **Narrowing** (0.12). `TypedBuf::<C, Verified>::narrow(self, start: u64, len: u64) -> Result<TypedBuf<C, Verified>, (TypedBuf<C, Verified>, NarrowError)>` is the only way to send part of a buffer. It is defined **only on `Verified` buffers**, whose length is final: `set_written` exists only on `Unverified`, so a narrowed buffer can never grow back past its range (INV-TR-06). An `Unverified` buffer is never narrowed, so its `offset` stays 0. It only shrinks: `start + len ≤ self.len()` with checked `u64` (else `NarrowError::OutOfRange`, buffer returned unchanged). The new buffer keeps the class, the `OwnerScope` (including `owner_gen`), the slot reference and the verification state. Its `offset` becomes `self.offset + start`, and `view` returns exactly `[offset, offset + len)` of the slot. `Verified` survives only because the narrowed bytes are a sub-range of bytes already verified. The kernel's `VerifiedLease::narrow` narrows its buffer in place and keeps holding the slot. The slot is zeroed and relabelled only when that lease is dropped, which its holder does after the egress, a TLS or kTLS send, or a device has finished with the bytes (INV-TR-13; a broker `release` meanwhile returns `Deferred`, §3.6). The slot is never released while any narrowed buffer of it is outstanding (§3.5) | [PROPOSED] (0.12); release after the consumer [ARCH] (MVP §12 L952) |

### 3.5 Buffer lifecycle

The five architecture states (MKT §12 L612) plus `Quarantined` for uncertain DMA state (COV L81 "uncertain DMA
retains resources until fenced"; ADMIN §9.5 L336) and `Clearing`.

```mermaid
stateDiagram-v2
    [*] --> Cleared
    Cleared --> Owned: allocate(scope) / owner_gen += 1
    Owned --> Registered: expose(range, access, peer)
    Owned --> Clearing: release (never exposed to a device or foreign reader)
    Registered --> InFlight: submit(op)
    Registered --> Owned: invalidate confirmed
    InFlight --> InFlight: more ops / cancel requested (still in flight)
    InFlight --> Completed: all completions observed
    InFlight --> Fenced: device fence or registration invalidation confirmed
    InFlight --> Quarantined: timeout, process death, debugger stop, provider error with unknown device state
    Quarantined --> Fenced: qualified fence or observed driver cleanup
    Completed --> Registered: same-stream reuse (same scope, consumer released)
    Completed --> Clearing: last reference released
    Fenced --> Clearing: last reference released
    Clearing --> Cleared: zeroed and unlabelled
```

| State | References that may exist | Allowed operations | Exit condition |
|---|---|---|---|
| Cleared | Pool only | allocate | Allocation with a new `OwnerScope`; `owner_gen` strictly increases |
| Owned | One owner scope; CPU access only | fill, read, expose, release | Exposure created, or release |
| Registered | Owner + one exposure per peer/range | submit, invalidate | Submit, or invalidation confirmed by provider |
| InFlight | Owner + device; possibly peer | poll, cancel (request only), fence | All completions observed, or fence confirmed. **Never** by cancel, timeout, process death, lease expiry, token revocation or debugger detach (INV-TR-04) |
| Quarantined | Device state unknown | fence, report | Qualified device fence or observed OS/driver cleanup (PDE §5 L119) |
| Completed / Fenced | Owner; consumers holding read/TLS/kTLS references | same-stream reuse, release | All references released (MVP §12 L952) |
| Clearing | Broker only | zero the exposed range | Zero complete |

**Clearing rule** [PROPOSED, implementing MVP §6 L428-L440 and §12 L952]: a slot is zeroed before it is labelled
with a different namespace or a different request (MVP §12 L952: never expose another request's memory), or exposed to an untrusted worker or a peer with read access.
A slot reused within the same stream (same `OwnerScope`) after the consumer released it needs no clearing; the
reader only consumes `len` bytes named in the notice.

**Cross-owner reuse sequence** [ARCH] (MVP §6 L428; MKT §3 L88, §12 L612; CPD L63): revoke old capabilities →
fence outstanding operations → drain or prove completion of every I/O/DMA reference → clear → relabel with a new
ownership generation → issue a new lifetime-bound capability.

| Rule | Tag |
|---|---|
| After revoke/fence and completion, cleared memory may be reassigned only such that old capabilities cannot observe new data; relabelling a namespace never transfers live data, mutable worker state or active registration authority | [ARCH] (MVP §18 L1295; MKT §3 L88) |
| Management-API cancellation of maintenance work can never reclaim a live buffer early | [ARCH] (ADMIN §9.3 L299) |
| Artifact/code cache eviction can never free an in-flight transfer; package change drains or fences in-flight DMA before memory/code is reclaimed | [ARCH] (DIST §4 L119, §5 L140) |
| Unloading a worker fences outstanding work, terminates it and clears its buffers; allocation reuse requires relabelling and a fresh capability | [ARCH] (MKT §16 L714) |
| Cancellation stops future work and lets current transfers finish or drain through their real completion contracts; it never claims to undo an issued transfer | [ARCH] (DIST §5 L138) |

**Read into the relay slot as built** (R-E K1, #1393; the SEAM-09 owner's ruling of 8 November 2026) [PROPOSED]:

- **Ledger.** `HostPool::over_slots` (kernel-buffers feature `relay-slots`) builds a kernel pool whose memory is a
  session's relay slots: a sealed `SlotMemory`, so the mapping and its `unsafe` stay in the transport. nv-stx-storage
  builds this ledger only on a session whose slot size equals the engine's read window (1 MiB), so every
  whole-object read fits one slot. A session without the ledger copies every relayed GET as before.
- **Hand-off.** The lb names the slot. `HostPool::grant_slot` leases it (the ownership generation is still the
  ledger's), the read lands in it, and the sealed verifier checks it there. `VerifiedLease::hand_off` consumes the
  lease and gives the slot to the lb unzeroed. The slot is then `HandedOff`: the pool never writes, clears or grants
  it until the lb's next grant of it, and `RelayPool::write` refuses a handed-off slot.
- **INV-TR-05 still holds.** The next grant gives the slot back to the same namespace with its bytes, or to another
  owner only after `Clearing` → `Zeroed`. A lease dropped or discarded before its hand-off zeroes as usual.
  `grant_slot` and `hand_off` also work on a heap pool.

### 3.6 `RegisteredBufferLease` and `TransferBroker`

`RegisteredBufferLease`/`TransferBroker` are proposed greenfield contracts (CHECK L172-L173) named by MVP §20
L1500: "scoped offsets, lengths, access modes, endpoint/profile, task completion and cancellation fences". The
broker is kernel-owned (MKT §12 L596; FPC §5 L96).

| Lease field | Type | Unit / size | Meaning |
|---|---|---|---|
| `lease_id` | `BufferLeaseId(u128)` | 16 B random | Unique per service instance lifetime; never reused. A process-local handle, not a SEAM-02 `TypedId` kind: never persisted, never carried in a wire message, shown only as opaque hex in redacted ledger diagnostics. Not named `LeaseId`, which is SEAM-02 kind 0x0061 (the SEAM-15 KMS lease); ID type names are unique (SEAM-02 §3.2) |
| `slot` | `SlotId { pool: u32, index: u32 }` | 8 B | Pool slot; opaque outside the broker |
| `scope` | `OwnerScope` | see §3.4 | Owner label |
| `owner_tag` | `u64` | 8 B | Broker-assigned per process, strictly increasing, never reused, minted on every allocate/relabel (each `owner_gen` change), and mapped in the ledger to the full `OwnerScope`; passed as SEAM-10 `OwnerTag` on `region_register`/`region_relabel`, `key_create`, `peer_load` and every submitted op, so the shim rejects an op whose tag differs from the regions, key or peer it touches (SEAM-10 §3.7 check 4, INV-FFI-18). `0` is never minted: it labels a registered slot that is `Cleared`, so no op can name it. Cross-process equality for NIXL imports is OD-TR-18 |
| `class` | `BufferClassTag` | 2 B | Content class (SEAM-02 payload-class code) |
| `range` | `BufferRange { offset: u64, len: u64 }` | bytes | Window relative to the registered slot; `offset + len` checked. Not SEAM-02 `ByteRange`, which is an object range `{ start, end_exclusive }` |
| `access` | `AccessMode` bitflags `u8` | — | `LOCAL_READ=1`, `LOCAL_WRITE=2`, `REMOTE_READ=4`, `REMOTE_WRITE=8`, `MAP_READ=16`, `MAP_WRITE=32` |
| `endpoint` | `AdmittedPeer { peer_instance: nv_stx_types::InstanceRef, peer_device, admission: nv_stx_types::AdmissionRef, admission_expiry }` | — | Admitted peer; the same type `DeviceTransferProvider::open_peer` takes (below); `InstanceRef` is the SEAM-11 §3.3 service-instance reference (requested in `nv-stx-types`) and `AdmissionRef` the SEAM-02 type, so `nv-stx-transport` needs no edge to `nv-stx-topology` or `nv-stx-identity` (OD-TR-17) |
| `profile` | `(TransportKind, FabricProtection, Option<FabricSuiteId>)` | 4 B | Selected transport and protection |
| `exposure` | `ExposureMode` | 1 B | §3.8 |
| `expires_at` | `MonoDeadline(u64)` | ns, `CLOCK_MONOTONIC` of the holder | Lease expiry; stops new submissions, does not end DMA |
| `cancel_fence` | `FenceToken { scope: FenceScope, seq: u64 }` | — | Fence that cancels outstanding work under this lease |
| `purpose` | `TransferPurpose` (SEAM-18 §3.16) | 1 B | `Foreground/Repair/Rebalance/Backup/Export` dimension, separate from the traffic class (MVP §16 L1121); the leg TL-01..TL-08 is the descriptor's `leg` (§3.7) |

```rust
// crates/nv-stx-transport/src/broker.rs  (implemented by nv-stx-kernel::resources)
pub trait TransferBroker: Send + Sync {
    /// The kernel binds `Capability` to SEAM-14's `ScopedCapability`; the associated type keeps
    /// `nv-stx-transport` (L2) free of an `nv-stx-auth` edge (OD-TR-17).
    type Capability;
    /// Requires a current scoped capability whose namespace/range covers `req`.
    fn grant(&self, req: GrantRequest, cap: &Self::Capability) -> Result<RegisteredBufferLease, TransportError>;
    /// Checks purpose, immutable source identity, writer ownership, registered extent, current fence (MKT §9 L440).
    fn submit(&self, lease: &LeaseRef, op: TransferOp) -> Result<TaskHandle, TransportError>;
    /// Bounded; never calls plugin code (MVP §20 L1524).
    fn poll(&self, out: &mut Vec<TransferCompletion>, max: usize) -> usize;
    /// A request, not a completion (INV-TR-04).
    fn cancel(&self, task: TaskHandle) -> CancelOutcome;
    fn fence(&self, scope: FenceScope) -> FenceTicket;
    /// Deferred while any device, consumer, TLS or kTLS reference remains.
    fn release(&self, lease: LeaseRef) -> ReleaseOutcome;
    /// Redacted diagnostics for PDK/TEL (PDE §5 L123): ids, ranges, owners, ordering; never rkeys.
    fn ledger_view(&self, filter: LedgerFilter) -> LedgerView;
}

pub enum CancelOutcome { AlreadyCompleted, CancelledConfirmed, Pending { fence: FenceTicket } }
pub enum ReleaseOutcome { Released, Deferred { reason: DeferReason } }
pub enum FenceScope { Task(TaskHandle), Stream(StreamId), Operation,
                      Peer(nv_stx_types::InstanceRef),          // remote service instance (SEAM-11 §3.3)
                      Worker(nv_stx_types::WorkerInstanceId),   // plugin worker process (SEAM-02 0x004A, SEAM-16)
                      Namespace(nv_stx_types::NamespaceId),
                      Device(nv_stx_types::ResourceOwnerRef) }  // CP-015's SEAM-26 claim on an RDMA function or
                                                                // queue allocation (as in RdmaDeviceReport.ownership)
/// Slot-relative window. SEAM-02 `ByteRange { start, end_exclusive }` stays the type for object ranges.
pub struct BufferRange { pub offset: u64, pub len: u64 }  // offset + len checked; relative to the registered slot
pub enum TransferOp {
    Push { src: LeaseRef, src_range: BufferRange, dst: RemoteWindowRef },    // RDMA write / IPC send
    Pull { dst: LeaseRef, dst_range: BufferRange, src: RemoteWindowRef },    // RDMA read
    CuObjectGet { src: LeaseRef, client: CuObjectTokenRef, plan: SegmentPlan },
    CuObjectPut { dst: LeaseRef, client: CuObjectTokenRef, plan: SegmentPlan },
}
```

```rust
// crates/nv-stx-transport/src/provider.rs  (implemented by providers/cp-015-nvidia-transport)
/// # Safety
/// An implementor reports a completion only when the device can no longer access the exposure's memory for that
/// operation, and resolves `invalidate`/`fence_peer` only when no further DMA through that exposure/peer is
/// possible. Error translation never reports success and never releases memory a device may still own
/// (MVP §4 L292).
pub unsafe trait DeviceTransferProvider: Send + Sync {
    fn capabilities(&self) -> &TransportCapabilityReport;
    fn open_peer(&self, peer: &AdmittedPeer) -> Result<PeerHandle, TransportError>;
    fn expose(&self, region: &PinnedRegion, range: BufferRange, access: AccessMode, peer: &PeerHandle,
              mode: ExposureMode) -> Result<Exposure, TransportError>;
    fn post(&self, batch: &[PostedOp]) -> Result<(), PostError>;              // batched, bounded
    fn poll(&self, cq: CompletionQueueId, out: &mut [RawCompletion]) -> usize; // no callbacks into Rust plugins
    fn invalidate(&self, exposure: &Exposure) -> InvalidateTicket;
    fn fence_peer(&self, peer: &PeerHandle) -> FenceTicket;
    fn close_peer(&self, peer: PeerHandle) -> CloseTicket;
}
```

| Rule | Tag |
|---|---|
| Kernel broker controls lifetime and grants; CP-015 enforces actual NIC mappings, isolation and completion semantics | [ARCH] (MKT §9 L429, §12 L596) |
| Plugin-facing operations: generic workers use `host.request_native_operation(approved_operation, opaque_handles) -> task_handle`; qualified native profiles may use `map_window(registered_handle, range, access)`, `submit_transfer(source_handle, destination_handle, range)`, `await_completion(task)` | [ARCH] (MKT §9 L409, L440) |
| Opaque handles reveal no native address and authorise no arbitrary device command | [ARCH] (MKT §9 L412) |
| A qualified native transfer helper owns device contexts and exposes range-, namespace-, generation- and lifetime-bound handles; hardware registration and peer enforcement match those limits | [ARCH] (MKT §9 L414) |
| No allocation or memory registration per object: pools are registered once per service instance and leased | [ARCH] (MVP §18 L1229) |
| The `IsolatedRegistration` exposure mode (§3.8) registers per active exposure, as MVP §6 L430 allows when exact-range windows are unavailable; it is therefore a measured exception to the pooled-registration rule, chosen per OD-TR-06 and its registration cost reported | [PROPOSED] reconciling MVP §6 L430 with §18 L1229 |
| Completion workers for network/storage are separate from metadata, compression, administration and repair workers | [ARCH] (MVP §18 L1230) |
| The execution-worker native transfer surface is service-authenticated claim/heartbeat/checkpoint/complete/cancel RPC plus brokered source/output handles, transfer/window leases, submission, progress/completion and fencing; no generic REST API exposes a raw pointer, MR, rkey or unrestricted device/database authority | [ARCH] (MKT §9 L336) |
| Windowing, retries and completion ownership are hidden behind the SDK/helper; ordinary HTTP S3 clients do not acquire RDMA by enabling a plugin | [ARCH] (MKT §12 L614) |
| `RegisteredBufferLease` and `TransferBroker` are part of the M0 "scoped buffer/transfer API and per-profile resource ceilings" that must be pinned | [ARCH] (MVP §23 L1690) |

### 3.7 Transfer descriptor

Descriptors are internal capabilities exchanged only between trusted services over an authenticated SEAM-08
session. They are tied to namespace, request, operation, worker, range and execution generation (MVP §12 L952) and
carry the §9 capability scope (MVP §9 L613; CONF §6 L306 adds object version and range) [ARCH]. The field layout
below is [PROPOSED]; the set of bound attributes is [ARCH].

| Field | Type | Unit | Notes |
|---|---|---|---|
| `desc_version` | `u16` | — | `1`; unknown version rejected |
| `leg` | `u8` | — | TL-01..TL-08 |
| `access` | `u8` | bitflags | §3.6 |
| `tenant_id`, `namespace_id`, `bucket_id` | SEAM-02 types | — | Must equal the session's verified scope |
| `object_ref` | exact `ObjectKey` bytes (≤ 1,024 B) + `InternalGenerationId` (SEAM-02) | — | Exact key, not a hash: MVP §9 L613 scopes capabilities to the "exact object key". Public `versionId` resolved before issue (MVP §9 L613) |
| `upload_ref` | upload id + part number + part generation (optional) | — | PUT legs only |
| `request_id`, `route_attempt_id` | SEAM-02 `RequestId` (0x0016); SEAM-08 `RouteAttemptId` | — | Loop/duplicate prevention (MVP §12 L971); carried in SEAM-08 `RequestIds` |
| `operation` | `u16` | — | Normalised operation code (SEAM-07/08) |
| `worker_id` | `InstanceRef` (SEAM-11 §3.3; `nv-stx-types`) | — | Only this worker may use it |
| `execution_gen` | `u64` | — | Stale generation ⇒ reject |
| `writer_fence` | fencing counter (SEAM-06), optional | — | Write legs |
| `policy_gen`, `binding_profile_gen` | SEAM-14/16 generations | — | Revalidated at bounded intervals (§3.12) |
| `logical_offset`, `length` | `u64`, `u64` | bytes | `offset + length` checked; inside the authorised object/part range |
| `window_size`, `window_count` | `u32`, `u16` | bytes, count | Relay legs |
| `ttl_ms` | `u32` | ms | Relative; receiver computes a local monotonic deadline at receipt (OD-TR-11) |
| `profile` | `TransportKind`, `FabricProtection`, `FabricSuiteId` | — | Selected at dispatch |
| `peer_blob` | `bytes` (≤ 4 KiB, proposed bound) | — | Provider-private remote addressing material whose content is defined by the pinned vendor stack (qualify in M0 on DOCA 3.5.0098, D26 / the pinned NIXL/UCX release; the plans do not specify it). Opaque to every crate except CP-015; redacted from logs and traces (MVP §16 L1089); never cached as a placement hint (MVP §12 L882) |

Rules [ARCH unless marked]: every remote range stays inside its authorised descriptor (MVP §8 L582); possession of a
descriptor, chunk location or RDMA token is not authorisation to disclose (MVP §9 L613); the receiver validates
every field against its own session scope before any native call (MVP §4 L294); a descriptor never selects a
namespace: the namespace comes from authenticated namespace authority, i.e. the authenticated session's authorised
namespace set plus the stream's verified capability, one namespace per stream (MVP §4 L333, §12 L874; SEAM-08 §3.7).

[PROPOSED] (0.11; SEAM-08 0.5 §3.28) Two points on where the descriptor lives:
- **`local_ipc` carries no separate descriptor.** A `TransportPlan` on `local_ipc` carries no `TransferDescriptor`,
  because every attribute the descriptor binds is already a field of the same `Dispatch`. Tenant and namespace are
  in the envelope scope; bucket, object, generation and range in the target; request and route attempt in
  `RequestIds`; the worker in `route.chosen`; the policy and binding generations and the writer fence in `pins`.
  The execution generation is in `Accepted.exec`. The descriptor's only further content, `peer_blob`, does not exist
  on a local channel. There, the namespace binding is the payload channel's single-use bind token (§3.13), and each
  window header carries the execution generation. A remote leg carries the full descriptor, in `TransportPlan` field
  9.
- **The execution generation is not in `Dispatch`.** The worker mints the `ExecutionRef` at `Accepted` (SEAM-08
  §3.5), and every later window and permit of the stream is bound to it. Likewise, a Put's `CommitId` is allocated
  at W1 and returned in `Accepted` (SEAM-08 OD-RPC-10), never sent in `Dispatch`.

### 3.8 Memory exposure modes

```rust
#[repr(u8)]
pub enum ExposureMode {
    ExactRangeWindow     = 1, // hardware-enforced exact-range window over pooled registered memory
    IsolatedRegistration = 2, // separate registration/device context covering exactly the granted range
    BrokeredStaging      = 3, // copy into an isolated bounded staging region; copy cost reported
}
```

| Rule | Tag |
|---|---|
| Pool the allocator and completion machinery, but expose actively only through exact-range windows or qualified isolated registrations/device contexts | [ARCH] (MVP §6 L430) |
| Where the NIC/provider cannot enforce that granularity, use brokered transfer or an enforceably scoped resource loan and budget it honestly | [ARCH] (MVP §6 L430) |
| A registration wider than the capability is rejected or replaced by an isolated bounded staging region | [ARCH] (MKT §9 L440, §12 L612) |
| Which of modes 1 and 2 the pinned DOCA/NIXL/UCX stack supports on BF3/BF4, and at what granularity, is not stated in the plans: qualify in M0 (dev card: DOCA 3.5.0098, firmware 32.50.1002 since 1 November 2026, operator decision D26) | [PROPOSED] (OD-TR-06) |
| On SEAM-10 ABI v1, `ExactRangeWindow` is realised as one shim region per pool slot, registered when the pool is created and rekeyed (`region_rekey`: deregister/reregister unless OD-FFI-08 qualifies a cheaper vendor invalidation) before relabel whenever the slot was exported since its last rekey (SEAM-10 INV-FFI-17). Sub-range export of a larger registration does not exist in ABI v1 (`region_export` is whole region only; INV-FFI-16: one registration exposes one granted window) and needs a SEAM-10 minor version. A remotely exposed lease in this mode therefore covers its whole slot (`range = [0, slot_len)`), and relay pools size slots to the window; a grant smaller than its slot uses mode 2 or 3. The relabel rekey is a registration cost per cross-owner reuse of an exported slot, measured in M0 and reported (MVP §18 L1229 asks to avoid per-object registration); same-scope reuse needs none | [PROPOSED] |
| Separate protection domains alone are not proof of isolation; a compromised tenant worker must be unable to register, read or DMA into foreign memory | [ARCH] (MVP §6 L428) |
| No permanent VF/PD/registered-memory pool per inactive namespace; active isolation resources are allocated on demand | [ARCH] (MVP §6 L430; MKT §3 L123; CPD L63) |

### 3.9 Relay windows and window-credit flow control

Model [PROPOSED]: **receiver-granted, sender-pushed**. The receiver of a leg owns the destination memory and grants
windows; the sender writes into granted windows only. For TL-01 the LB grants its relay windows to the worker; for
TL-02 the worker grants staging windows to the LB. This makes the sender the accounting point for pushes (MVP §16
L1129) and keeps each party's registered memory under its own broker.

Control messages. TR defines their semantics; SEAM-08 owns envelope, encoding and event codes, and the names below
match SEAM-08 §3.9 (`Dispatch`, `Accepted`, `WindowPosted`, `WindowReleased`). "Window credits" are the number of
granted windows outstanding; they are unrelated to SEAM-08 execution credits (`ReserveCredits`/`CreditGrant`). The
stream is the SEAM-08 exec stream; `stream_id` below is that stream's identity. A relay window here is one granted
slot of `window_size` bytes on a TL-01..TL-04 leg; it is distinct from the cuObject segmentation planner's `window`
(§3.12), which is the server-side buffer window one scatter/gather entry addresses on TL-05, although both name a
registered slot and a data service may use one slot size for both [PROPOSED] (0.2).

| Message | Carried as (SEAM-08) | Direction | Fields |
|---|---|---|---|
| Transport plan | `Dispatch.transport: TransportPlan` | dispatcher → peer | descriptor (§3.7), `window_size`, `initial_window_credits: u16`, `class`, `release_token` (TL-01: proof that `get.admit`/whole-object gates completed before bytes may escape, MVP §9 L607; MKT §6 L203) |
| `WindowGrant` | `Accepted.windows` for the first grant; later grants are SEAM-08's `WindowGrant` stream event (`schemas/rpc/v1/exec.proto`, OD-TR-17) | receiver → sender | list of `{window_seq: u32, remote_window: RemoteWindowRef}` |
| `WindowPosted` | stream event | sender → receiver | `window_seq`, `logical_offset: u64`, `len: u32`, `crc32c: u32`; sent only after the sender observed its completion for the write, or after a provider notification whose ordering guarantee is qualified in M0 (the plans do not state NIXL notification semantics) |
| `WindowReleased` | stream event | receiver → sender | `window_seq`; implies the receiver finished reading/TLS-sending the window, including kTLS/NIC offload references, or finished its private copy (MVP §12 L952) |
| `StreamEnd` | SEAM-08 `StreamEnd` stream event, before the permit (PUT) or `Completed` (GET) | sender → receiver | `total_len: u64` |
| `StreamAbort` | SEAM-08 `Cancel` with a TR reason | either | `reason: TransportErrorCode`, `fence_seq: u64` |

| Rule | Tag |
|---|---|
| Bounded credits and backpressure to both producer and client; a producer cannot overwrite a window until the consumer released it | [ARCH] (MVP §12 L952) |
| Bounded per-role queues so a slow local storage process cannot exhaust LB ingress memory | [ARCH] (MVP §12 L938) |
| Never buffer an entire object to route or verify it | [ARCH] (MVP §12 L952) |
| Receiver reads a window only after `WindowPosted`; sender writes only granted windows; overlapping or duplicate `window_seq` ⇒ `StreamAbort` | [PROPOSED] |
| Window size is independent of chunk size and multipart part size | [ARCH] (MVP §18 L1231) |
| Defaults: window 1 MiB, 8 initial window credits, max 16 MiB windows (power of two, 64 KiB minimum) | [PROPOSED] (OD-TR-02; measured in M0) |
| Pilot deviation, local IPC GET (#1137, 13873d3d1; XO approval of 7 November 2026, stage 1 of the lb analysis): a GET window's bytes travel inline in its `WindowPosted` `EVENT`, which SEAM-08 §3.3's second exception lets reach the agreed `max_frame_body` (hard cap 1 MiB). nv-stx-lb plans `window_size` = 262,144 (256 KiB), and each GET window is posted against the stream's 16 event credits (SEAM-08 §3.6; the plan's `initial_window_credits` is 4 and a GET does not use it); storage sends windows of min(plan `window_size`, min(agreed body bound, packet cap) − 64), so a window is no longer cut to the 61,440 bytes a 64 KiB frame carries. PUT windows stay within 65,536-byte frames | [PROPOSED] |
| Credit stall bound: a sender with no granted window waits at most `window_stall_ms` (default 2,000 ms, range 100-30,000 ms, aligned with the SEAM-08 control `budget_ms` default) and then fails the stream with `TR_BACKPRESSURE`; in-flight writes still reach completion or fence before their windows are released | [PROPOSED] (bound); backpressure to producer and client [ARCH] (MVP §12 L952) |
| Slow clients and relay-buffer exhaustion surface as bounded backpressure and retryable overload, never as unbounded LB buffering or memory collapse | [ARCH] (MVP §18 L1237, L1308) |
| An invalid streaming upload abandons its staged data and prevents publication even if some windows reached the worker | [ARCH] (MVP §12 L952) |

### 3.10 Final-validation permit matching (relayed uploads)

The LB issues an authenticated permit only after complete body framing/length, applicable streaming signatures,
checksums and final trailers validate; the permit binds namespace, upload/part/commit ID, execution generation,
actual length and a digest of the received bytes (MVP §12 L954). [ARCH]

**Ownership split** [PROPOSED, aligned with SEAM-08 §3.14, OD-RPC-17 decided]: the `FinalValidationPermit` message
(field set as SEAM-08 §3.14: `permit_id`, tenant/namespace, `target`, `exec`, `actual_len`,
`digest { alg: u16, bytes: [u8; 32] }`, `content_md5`, `checksums`, `validated`, `issuer`, `auth`) is SEAM-08's. Its `auth` is a MAC or signature under the LB service identity, verifiable after the session
ends and persisted with the staged manifest so reconcile can prove delivery (SEAM-08 OD-RPC-08); the digest
algorithm default is SHA-256 over the decoded payload bytes in logical order (SEAM-08 OD-RPC-12, mirrored by
OD-TR-03). TR owns the computation of the worker's own stream digest over received windows, the per-window CRC-32C
transport check and the matcher below.

```rust
// crates/nv-stx-transport/src/permit.rs  [PROPOSED]
/// Incremental digest over decoded upload bytes in logical offset order, fed from privately snapshotted windows.
pub struct StreamDigester { alg: DigestAlg, state: DigestState, next_offset: u64, seen: WindowSeqSet }
impl StreamDigester {
    pub fn new(alg: DigestAlg) -> Self;          // alg from the TransportPlan, = the permit's `digest.alg`
    pub fn absorb(&mut self, seq: u32, logical_offset: u64, snapshot: &TypedBuf<Raw, Unverified>)
        -> Result<(), PermitMatchError>;         // rejects gap, overlap, duplicate seq, CRC-32C mismatch
    pub fn finish(self) -> StreamSummary;        // { len: u64, digest: [u8; 32], windows: u32 }
}
pub enum PermitMatchError { Gap, Overlap, DuplicateSeq, CrcMismatch, LengthMismatch, DigestMismatch,
                            ScopeMismatch, AuthInvalid, StreamFenced }
/// Consumes the verified-by-auth permit (`nv_stx_rpc::FinalValidationPermit`, L1) and the summary; on success
/// converts the staged windows' typestate to `Verified` for publication (§3.4).
pub fn match_permit(p: &nv_stx_rpc::FinalValidationPermit, s: &StreamSummary, d: &TransferDescriptor)
    -> Result<PermitMatch, PermitMatchError>;
```

**Worker matching rule** (all must hold before part success or publication; "receiving the expected number of
RDMA windows is insufficient", MVP §12 L954): [ARCH intent, rule list PROPOSED]

1. The permit arrives on the exec stream that carried the windows and its `auth` verifies under the admitted LB
   identity named in the descriptor (SEAM-08 §3.14); `namespace`, `target` (upload/part/commit ID) and `exec`
   (execution generation) equal the stream's descriptor.
2. Received windows cover `[0, actual_len)` exactly: no gap, no overlap, no duplicate `window_seq`.
3. The worker's own digest (permit `digest.alg`) over the received bytes in logical offset order equals the permit.
4. Every per-window `crc32c` matched on arrival.
5. The stream was not aborted or fenced.

Outcomes: no permit ⇒ staged data only; mismatch ⇒ abandon staging, `TR_PERMIT_MISMATCH`; permit delivered
but outcome uncertain ⇒ reconcile the same `commit_id` (SEAM-05), never replay blindly (MVP §12 L954).
**Direct cuObject uploads** have no LB permit: the designated execution worker performs equivalent complete payload
validation under the LB's authenticated request authority; an empty HTTP control body is not proof of a valid RDMA
payload (MVP §12 L954). [ARCH]

### 3.11 Sequences

Message names follow SEAM-08 (`Dispatch`, `Accepted`, `WindowPosted`, `WindowReleased`, `Completed`); the diagrams
are [PROPOSED] orderings of the [ARCH] rules cited in §3.9-§3.12.

**Standard GET over backend RDMA relay (TL-01):**

```mermaid
sequenceDiagram
    participant C as S3 client
    participant H as HAProxy
    participant L as nv-stx-lb
    participant W as nv-stx-storage worker
    C->>H: TLS (ciphertext)
    H->>L: TCP round robin, TLS unterminated
    L->>L: terminate TLS, SigV4, authorise, resolve version (S3/AUZ/IO)
    L->>W: Dispatch(Read, TransportPlan{descriptor, window_size, credits}) [SEAM-08, mTLS or local]
    W->>W: get.admit/get.prepare done, release_token valid, then read, verify, decode to Raw Verified
    W-->>L: Accepted(exec, HeadConfirm)
    L->>W: WindowGrant(windows 0..7 in LB registered memory)
    loop per window
        W->>L: RDMA write (NIXL) into granted window
        W->>L: WindowPosted(seq, offset, len, crc32c)
        L->>C: TLS send from window
        L->>W: WindowReleased(seq) after TLS/kTLS send completed
    end
    W->>L: StreamEnd(total_len), then Completed(ReadDone)
    L->>C: final bytes, response complete
```

After response bytes start, no different object version may be spliced in; recover verified missing chunks of the
same version or terminate the response (MVP §12 L971). [ARCH]

**Standard PUT/UploadPart over backend RDMA relay with permit (TL-02):**

```mermaid
sequenceDiagram
    participant C as S3 client
    participant L as nv-stx-lb
    participant W as nv-stx-storage worker
    C->>L: PUT over TLS (via HAProxy)
    L->>L: authenticate, authorise, put.admit, quota reserve (S3/AUZ/EXT/ADM)
    L->>W: Dispatch(Put or Part, TransportPlan{descriptor}) [SEAM-08; no commit_id or exec_gen yet, §3.7]
    W-->>L: Accepted(exec, commit_id, WindowGrant = staging windows in worker registered memory)
    loop per window
        L->>L: decode aws-chunked/streaming signature, checksum update
        L->>W: RDMA write window, then WindowPosted
        W->>W: private snapshot, crc32c check, digest absorb, transform/stage on Unverified bytes (IO/PF)
        W->>L: WindowReleased / new WindowGrant
    end
    L->>L: final length, trailers, checksums, signatures valid
    L->>W: StreamEnd(total_len), FinalValidationPermit (SEAM-08 §3.14, same exec stream, auth under LB identity)
    W->>W: match permit (§3.10), then IO publication protocol
    W->>L: Completed(Committed or PartStaged)
    L->>C: 200 only under declared durability profile
```

**Direct cuObject GET/PUT (TL-05):**

```mermaid
sequenceDiagram
    participant G as GPU client (cuObject client)
    participant L as nv-stx-lb
    participant W as nv-stx-storage worker (cuObject server)
    G->>L: HTTPS control request carrying the cuObject headers (direction/encoding: SEAM-07 OD-S3-24, qualify in M0)
    L->>L: authenticate, authorise, resolve version or PUT destination, score client-to-worker RDMA path
    L->>W: Dispatch(op, TransportPlan{descriptor, segment plan}, direct = opaque token) [SEAM-08]
    W->>W: enforce plugin gates and get.admit at the data-serving worker
    W->>G: cuObject RDMA transfers, one segment at a time (GET push / PUT pull)
    W->>W: PUT only: complete payload validation, then IO publication
    W->>L: Completed after all segments complete (or failure + fence state)
    L->>G: HTTP completion (reply-header semantics per SEAM-07, qualify in M0); success only after all transfers complete
```

### 3.12 cuObject direct path rules and segmentation

| Rule | Tag |
|---|---|
| cuObject separates S3 control from RDMA payload; uses `x-amz-rdma-token`/`x-amz-rdma-reply`; Dynamic Connection transport over RoCEv2 or InfiniBand | [ARCH] (MVP §2 L64) |
| Accelerated operations: GET, PUT, upload-part, range reads; LIST and search remain metadata operations | [ARCH] (MVP §2 L64) |
| Same authorisation and durability rules as HTTPS | [ARCH] (MVP §7 L514) |
| Gateway split: one selected execution worker per request initially; success only after all authorised payload transfers complete; PUT additionally requires durability/publication | [ARCH] (MVP §12 L926) |
| Destination resolved before PUT RDMA starts; actual client-to-worker path scored | [ARCH] (MVP §12 L912) |
| Keep the client callback/control request and registrations alive for the whole offload; a copied token does not extend the descriptor lifetime | [ARCH] (MVP §12 L928) |
| No concurrent client operations on the same registered buffer; one worker per operation/descriptor window; multiworker striping needs separate proof | [ARCH] (MVP §12 L928) |
| Usable transfer authority only after `get.admit` and readiness guards; an old token or direct reachability cannot bypass them | [ARCH] (MKT §6 L203, L247) |
| A dynamic GET transform with unknown/different output length is not automatically compatible with negotiated client buffers | [ARCH] (MKT §8 L275) |
| Confidential later: never silently return ciphertext to an unmodified client expecting plaintext | [ARCH] (CONF §6 L304) |
| HTTP(S) control remains for cuObject operations; only clients that support the cuObject extension use TL-05 | [ARCH] (MVP §2 L59) |
| Policy runs before payload transfer is authorised; large bodies stay out of plugin control RPCs | [ARCH] (MKT §2 L63) |
| Direct transfer has the same access and completion semantics as the relayed path; this is a qualification requirement of the accelerated routing profile. Any shared gateway keeps verified namespace scope and the selected transport/security profile; failed required processing cannot be bypassed | [ARCH] (MVP §9 L611) |
| Metadata fencing alone cannot stop an already-issued DMA transfer; a fenced request still waits for completion or a qualified device fence before reuse | [ARCH] (MVP §12 L928; CONF §6 L306) |
| While policy requires validation, accelerated (cuObject/RDMA) reads of the object stay blocked; materialized outputs require current source-dependency and output authorization for accelerated access | [ARCH] (MKT §7 L259, §8 L269) |
| Qualify for the exact cuObject SDK: client reachability, DC transport, token bounds and lifetime, descriptor offsets, completion/error handling and cancellation; until then TL-05 stays disabled in that profile | [ARCH] (MVP §12 L926); disabled-until rule [PROPOSED] |
| cuObject client 1.3.1 has a Grace-only ARM64 statement, registration limits and warnings about stale IO after buffer reuse; TL-05 therefore never reuses a client-side registration while an earlier DMA could still complete (INV-TR-25) | [ARCH] (NVI §2 L95; MVP §12 L928) |

**Vendor call limits** (integration constraints, not object-size limits; MVP §2 L66-L68, §8 L582; NVI §2 L95-L97):

| Constraint | Value | Source |
|---|---|---|
| cuObject server bytes per GET/PUT library call | ≤ 1 GiB (1,073,741,824 B) | [ARCH] MVP §2 L66 (cuObject server 2.0.0; qualify on the selected BSP) |
| Scatter/gather entries per server operation | ≤ 10 | [ARCH] MVP §2 L66 |
| cuObject client registration | ≤ 4 GiB − 64 KiB (4,294,901,760 B) | [ARCH] MVP §2 L68 |
| Recommended server RAM | ≥ 16 GB | [ARCH] MVP §2 L66 |

```rust
// crates/nv-stx-transport/src/segment.rs
pub struct SegmentLimits {
    pub server_call_max: u64,              // 1 GiB for cuObject server 2.0.0
    pub sg_entries_max: u8,                // 10
    pub client_registration_max: Option<u64>,
    pub multi_registration_qualified: bool, // false until M2 qualification passes
}
impl SegmentLimits {
    // The vendor-limit table above (cuObject server 2.0.0, client 4 GiB − 64 KiB); qualify on the selected BSP.
    pub const CUOBJECT_SERVER_2_0_0: SegmentLimits = SegmentLimits {
        server_call_max: 1 << 30, sg_entries_max: 10,
        client_registration_max: Some(4_294_901_760), multi_registration_qualified: false,
    };
}
#[non_exhaustive]
pub enum SegmentError { RangeOutsideDescriptor, Overflow, RequiresMultiRegistration, InvalidLimits }
pub fn plan_segments(req: ByteRange, descriptor: ByteRange, lim: &SegmentLimits, window: u64)
    -> Result<SegmentPlan, SegmentError>;     // SEAM-02 `ByteRange` object ranges, not slot-relative `BufferRange`

/// A computed plan of constant size: `calls()` yields each server call lazily, so nothing is allocated per segment.
#[derive(Clone, Copy)]
pub struct SegmentPlan { /* range, call and registration bounds */ }
impl SegmentPlan {
    pub fn range(&self) -> ByteRange;
    pub fn call_count(&self) -> u64;
    pub fn calls(&self) -> Calls;              // Iterator<Item = ServerCall>, lazy
}
/// One cuObject server library call: an object range and its scatter/gather entries, each ≤ `window`.
#[derive(Clone, Copy)]
pub struct ServerCall { /* range, entry bound */ }
impl ServerCall {
    pub fn range(&self) -> ByteRange;
    pub fn entry_count(&self) -> u64;
    pub fn entries(&self) -> Entries;          // Iterator<Item = ByteRange>, lazy
}
```

Planner rules: checked `u64` arithmetic; every segment inside the descriptor; each server call ≤ `server_call_max`
with ≤ `sg_entries_max` entries; if the request exceeds one client registration and
`multi_registration_qualified == false`, return `RequiresMultiRegistration` and the caller uses HTTPS for that part
while preserving the full S3 object-size contract. Capping part size to fit a registration is forbidden (MVP §8
L582). [ARCH]

Planner definitions (0.2) [PROPOSED]:

- `window` is the byte size of one server-side buffer window, the registered slot that one scatter/gather entry
  addresses. Every entry is ≤ `window`, so a call is ≤ min(`sg_entries_max` × `window`, `server_call_max`). This is
  the TL-05 server buffer window, not the §3.9 relay window (`window_size` of a TL-01..TL-04 leg); §3.9 points here.
- The calls tile `req` in order and are contiguous; the entries of a call tile it in `window`-sized pieces, the last
  shorter. An empty request is a plan with no calls.
- A zero `server_call_max`, `sg_entries_max`, `window` or `client_registration_max` is `InvalidLimits`, checked
  first; then a `req` not inside `descriptor` is `RangeOutsideDescriptor`; then the registration rule above.
- With `multi_registration_qualified == true`, client registrations tile the descriptor (the client buffer it maps)
  from `descriptor.start` in `client_registration_max` units, and no server call spans two registrations. M2
  qualification of multi-registration sequencing may refine this rule.
- `Overflow` is returned when a checked step fails. Segments never pass `req.end_exclusive`, so valid `ByteRange`
  inputs do not reach it.

**Capability revalidation for long transfers** [PROPOSED within MVP §13 L989, MKT §6 L245]: a stream rechecks
`policy_gen`, binding generation, transport-profile generation and peer admission expiry at every window grant and at
least every 5 s; on revocation, or when a profile change makes the stream's actual protection no longer allowed, it
stops granting windows, fences in-flight operations and fails the request without reusing live buffers (OD-TR-14).

### 3.13 Same-DPU local IPC

| Item | Statement | Tag |
|---|---|---|
| Mechanism | Bounded namespace-private Unix-domain IPC between independently supervised services; authenticated endpoint and peer service identity; validated capabilities and protocol versions; operations bound to namespace, execution generation and immutable object/upload identity | [ARCH] (MVP §12 L934) |
| Phase 1 | Bounded owned-buffer transfers (payload copied through the socket) | [ARCH] (MVP §12 L936) |
| Phase 2 | Namespace-private shared-memory loans only after lifetime, access and completion qualification | [ARCH] (MVP §12 L936) |
| Sockets | Control session: SEAM-08 over `SOCK_SEQPACKET`. Payload channels: 1..=K `SOCK_STREAM` sockets per (control session, namespace), K = `payload_channels_max` (0.8; default 16, range 1-64, the acceptor's bound), each carrying framed windows of that one namespace, so payload bytes of different namespaces never share a socket queue even though one SEAM-08 local session may carry streams of several namespaces (SEAM-08 OD-RPC-02). Paths under the DEP runtime directory, mode 0660, owned by distinct service uids; nv-stx-storage listens on SEAM-12 listener 0x0022 `storage.payload.local` (`storage/payload.sock`) | "namespace-private" [ARCH] (MVP §12 L934); mechanism [PROPOSED] (OD-TR-04) |
| Binding | The payload channel's first frame is `PayloadChannelBind { token: [u8; 32], namespace: NamespaceId, header_versions: u32 }` (byte layout `schemas/formats/payload-channel-bind.v1.md`; a TR frame, not an nvrpc/1 message) where the token was issued on the authenticated control session for that namespace as SEAM-08 `Accepted.payload_bind: PayloadChannelToken` (single use, 10 s TTL); `SO_PEERCRED` of the payload socket must equal that of the control socket. (0.13) **v1 bytes:** 64 bytes, little-endian integers: magic `NVCB`, `bind_version` 1, `frame_len` 64, `header_versions` (bit *n* = window-header version *n* + 1, the versions the dialler speaks in both directions; bit 0 required, unknown bits ignored), 4 reserved zero bytes, the 16 raw `NamespaceId` bytes, the 32 token bytes. The acceptor reads exactly 64 bytes before anything else and refuses, for the first failing check: a wrong length, magic, version or `frame_len`; non-zero reserved bytes; no window-header v1; an all-zero namespace or token (`local_ipc::bind`, CT-TR-58); then the ledger checks token, namespace, peer and K. **No reply:** a refused connection is closed before the acceptor writes any byte to it, and the streams the dialler started on it fail and never move channel. **Deadline:** a connection whose 64 bytes have not arrived within 10 s is closed, and the connections awaiting a bind are bounded; both are counted | [PROPOSED] (OD-TR-05; v1 bytes 0.13) |
| Channel set (0.8) | Every channel of a (session, namespace) is bound as the "Binding" row says, each with **its own** single-use token: a token is never reusable on the same channel or another. A bind beyond K is refused before any window is read (the acceptor closes the connection and counts the refusal); the dialler's open channels are unaffected. **A stream lives on one channel:** its first window picks the channel (the sender's choice, for example the one with the fewest outstanding bytes), and every later window of that stream must arrive on the same channel. A window of a known stream on another channel aborts that stream with `TR_STREAM_TERMINATED`, and the other streams and channels continue. Window sequence and credits stay per stream (§3.9), so no ordering crosses channels. No deployed implementation predates 0.8, so this is local IPC v1 behaviour with no feature bit; a dialler that opens one channel is a conforming K = 1 peer. Why: one shared payload socket carried 3.2-11.9 GB/s on generic EC2 hosts, while 16 split channels carried 68-86 GB/s (T0 `mux-probe`, 2 November 2026, generic-host facts, never card evidence), below and above the D36 target of ≥ 95 % of a 100 Gbit/s line (≈ 11.9 GB/s) respectively | [PROPOSED] (OD-TR-04; operator ruling, 2 November 2026 17:3x, D36) |
| Loans (phase 2) | `memfd_create` + `F_SEAL_WRITE`, `F_SEAL_SHRINK`, `F_SEAL_GROW` before passing by `SCM_RIGHTS`; the lender first unmaps its own writable shared mapping (Linux refuses `F_SEAL_WRITE` while one exists) and keeps the region pinned in its ledger until the explicit release; the borrower verifies the seals with `F_GET_SEALS`, maps read-only, may not register a loaned buffer with a device in v1, and returns it with an explicit release. A sealed region cannot be rewritten, so a loaned slot is retired (unmapped and closed) rather than reused | [PROPOSED] |
| Completion | Local handoff completion is not a durable acknowledgment | [ARCH] (MVP §12 L938) |
| Restart | Restarting or draining one role never assumes the other role's work or DMA stopped; stale-generation messages and process restart cannot permit early reuse | [ARCH] (MVP §12 L936, L938) |
| Reporting | Local IPC bytes/latency reported separately from network/RDMA; within-rack network totals exclude node-local IPC | [ARCH] (MVP §12 L938, §16 L1121) |
| KMS | nv-stx-kms's development local transport (SEAM-15) is separate; KMS processes have no access to TR sockets | [PROPOSED] |

**Window header v1** (payload channel and compatibility relay; little-endian; `schemas/formats/transport-window-header.v1.md`) [PROPOSED]:

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `NVTW` (0x4E 0x56 0x54 0x57) |
| 4 | 2 | `header_version` | `1` |
| 6 | 2 | `flags` | bits 0-7 required: b0 `END_OF_STREAM`, b1 `ABORT`, b2 `LOAN` (payload is an `SCM_RIGHTS` memfd, phase 2), b3 `HAS_CRC`; bits 8-15 optional (ignored if unknown). Unknown required bit ⇒ reject |
| 8 | 8 | `stream_id` | Valid only on the bound session |
| 16 | 8 | `execution_gen` | Must equal the stream's descriptor |
| 24 | 4 | `window_seq` | Monotonic per stream |
| 28 | 2 | `class` | `BufferClassTag` (SEAM-02 payload-class code, 0x0401-0x0404); 0x0000 or a code outside family 0x04 ⇒ reject |
| 30 | 2 | `header_len` | `48` in v1 |
| 32 | 8 | `logical_offset` | Bytes |
| 40 | 4 | `payload_len` | ≤ negotiated window size (≤ 16 MiB) |
| 44 | 4 | `crc32c` | CRC-32C of payload; 0 when `HAS_CRC` clear |
| 48 | `payload_len` | payload | Absent when `LOAN` |

The header never names a tenant or namespace: scope is the bound payload channel's, which serves exactly one namespace (INV-TR-28).

### 3.14 Remote RDMA (NIXL/UCX, DOCA RDMA)

| Rule | Tag |
|---|---|
| Pin NIXL version and select the intended backend explicitly; never rely on automatic backend choice; verify NIC counters and transfer traces | [ARCH] (MVP §2 L74; MKT §12 L614) |
| Qualify an Arm build and a specific RDMA backend; NIXL supplies neither consistency nor durability | [ARCH] (MVP §2 L60) |
| UCX transports require explicit backend qualification | [ARCH] (CHECK L213) |
| The NIXL OBJ plugin documents standard and accelerated object-access profiles; for its `accelerated=true` profile an unavailable or declined acceleration is a hard error, and any permitted standard-S3 alternative is explicitly selected, reported and never satisfies an accelerated claim | [ARCH] (CHECK L212; NVI §2 L97) |
| NIXL backend plugins are privileged native transport code, admitted only as system providers with explicit scoped credentials | [ARCH] (MKT §2 L64; NVI §2 L97) |
| A successful NIXL request or a software simulation never establishes RDMA performance or protected payload transfer | [ARCH] (MVP §2 L74, §18 L1333) |
| `RemoteBulkTransport` trait (in `nv-stx-transport`) has a NIXL implementation first; a DOCA RDMA implementation replaces it only after a measured NIXL bottleneck; both are not mandatory at once | [ARCH] (MVP §4 L296) with trait name [PROPOSED] |
| No silent TCP fallback for inter-DPU bulk in the production accelerated profile | [ARCH] (MVP §4 L296) |
| Member enters HAProxy rotation only after required RDMA reachability is validated | [ARCH] (MVP §12 L856) |
| HAProxy/VIP reachability and client RDMA routes must survive independently; isolated members fail closed | [ARCH] (MVP §12 L846) |
| Peer connections (`open_peer`) are opened only for admitted peers and are pooled per (peer instance, protection profile), never per namespace; per-namespace isolation comes from exposures, not connections | [PROPOSED] (pooling per MVP §6 L413) |
| ECN/congestion control, queue depths, MTU and switch buffers tuned fabric-wide; no uncontrolled polling, unbounded queues or indiscriminate PFC | [ARCH] (MVP §18 L1236) |

```rust
pub trait RemoteBulkTransport: Send + Sync {
    fn backend(&self) -> BackendId;                    // e.g. "nixl/ucx/<pinned-backend>"; reported verbatim
    fn push(&self, src: &LeaseRef, src_range: BufferRange, dst: &RemoteWindowRef) -> Result<TaskHandle, TransportError>;
    fn pull(&self, dst: &LeaseRef, dst_range: BufferRange, src: &RemoteWindowRef) -> Result<TaskHandle, TransportError>;
}
```

### 3.15 Compatibility TCP/mTLS relay

Only in a profile that explicitly permits it (§3.2). Uses SEAM-13 mTLS with TLS 0-RTT disabled (MVP §12 L868; MKT
§9 L432), the same descriptors, window grants, window header v1 and permit matching; bounded windows; every stream
counts in the visible degraded-transport metric with its reason (§3.17) (MVP §12 L958). [ARCH semantics; framing PROPOSED]

| Item | Statement | Tag |
|---|---|---|
| Protocol and listener | ALPN `nvxfer/1` on SEAM-12 listener 0x0023 `storage.xfer.compat` (nv-stx-storage, default port 7451, TLS policy `svc-mtls-v1`); nv-stx-lb, or the sending/fetching nv-stx-storage for TL-03/TL-04, dials it | [PROPOSED] (names and port are SEAM-12's) |
| Gate | Used only when the SEAM-08 session negotiated feature bit 4 `transport.tcp-compat` and the namespace profile permits compat for the leg; otherwise selection step 6 (§3.3) is skipped | Explicit profile only [ARCH] (MVP §12 L958); gate [PROPOSED] |
| Binding | First frame is `PayloadChannelBind` (§3.13, the same v1 bytes and refusals, CT-TR-58) carrying the single-use `PayloadChannelToken` that the listening nv-stx-storage issued on the SEAM-08 stream carrying the leg's `TransportPlan` (`Accepted.payload_bind` of the SEAM-08 C1 `Dispatch` stream for TL-01/TL-02, of the C4 `StageProtected` stream for TL-04 and of the C4 `FetchSource` stream for TL-03; SEAM-08 §3.9, §3.23); the TLS peer service identity of the connection must equal the authenticated peer of that SEAM-08 session (the analogue of the `SO_PEERCRED` check) | [PROPOSED] (OD-TR-05) |
| Namespace scope | One connection per (SEAM-08 session, namespace), opened with the first such stream's token; the window header's `stream_id` selects the stream; a `stream_id` of another namespace's stream ⇒ `StreamAbort` (INV-TR-28) | [PROPOSED] |
| Framing | Window header v1 (§3.13) over the TLS stream; `LOAN` flag invalid on this transport | [PROPOSED] |

### 3.16 Plugin processing profiles

| Profile (MVP §20 L1519-L1522) | TR primitive | Boundary |
|---|---|---|
| RDMA-transparent logic | None on the payload; metadata-only hook keeps the eligible direct path | No body copy or extra relay to invoke the hook [ARCH] |
| Brokered accelerated operation | `request_native_operation` with opaque handles; trusted helper performs transfer; worker inspection via bounded IPC or qualified mapped windows; copies reported | [ARCH] |
| Qualified native processing | `map_window` from a `RegisteredBufferLease`, fixed range; mapping, device context and outstanding work stay under broker lifetime | [ARCH] |
| Qualified remote processing | Negotiated cuObject/NIXL/native helper; exact endpoint, namespace, range, transport and protected-path admission; no implicit trust from RDMA | [ARCH] |

Before a worker's tenant/namespace authority changes: terminate it, start a fresh process, clear broker context,
fence grants/DMA before buffer reuse (MVP §4 L312; PDE §5 L109). [ARCH]

| Rule | Tag |
|---|---|
| RDMA compatibility is an explicit package/provider capability and a tested execution profile; each profile is qualified on supported BF3/BF4 deployments | [ARCH] (MVP §20 L1515, §18 L1333) |
| The S3/RDMA fast path is preserved only when plugins are disabled, metadata-only or asynchronous; full-object synchronous scanning or transformation cannot keep latency and throughput unchanged | [ARCH] (MKT §1 L52) |
| Metadata-only hooks are small bounded invocations and the bulk payload keeps its eligible accelerated route; sandboxed body inspection uses bounded streaming buffers or separately qualified mapped windows, with copies, memory bandwidth, isolation and compute accounted | [ARCH] (MKT §12 L601, L603) |
| The plugin pipeline runs identically for direct endpoints, load-balanced, ordinary HTTPS and accelerated requests; GET checks apply equally to direct and accelerated reads; byte inspection happens at the execution worker, never through an extra LB payload round trip | [ARCH] (MKT §6 L192, L242, L243) |
| `put.inspect` receives logical bytes in bounded windows only after transport validation; the default stream reader presents increasing logical offsets within one attempt, explicit end-of-stream and bounded windows; `get.completed` is an asynchronous event that never runs on an RDMA completion thread | [ARCH] (MKT §6 L197, L224, L207) |
| Local plugin workers use authenticated Unix sockets or another qualified IPC mechanism; remote workers use the admitted authenticated transport | [ARCH] (MKT §5 L184) |
| RDMA-aware native bucket workers need hardware-qualified registration granularity, peer policy and cancellation; they receive only the mapped buffers/device operations their admitted profile declares, with separate OS/device confinement and budgets | [ARCH] (MKT §12 L605, §14 L675) |
| Trusted product data-path providers use direct/batched calls on owned buffers with no mandatory worker RPC or cross-process copy per chunk and remain in the trusted computing base; adding a network hop per chunk merely to call a module a plugin is forbidden | [ARCH] (MKT §12 L606, §3 L80; MVP §4 L302) |
| Native execution alone grants no raw device access and does not make a transfer zero-copy; privilege classes are not a second package format | [ARCH] (DIST §1 L21; MKT §12 L596) |
| Streaming-SDK and native-buffer plugins are integrated on the physical-card PDK; off-card unit tests do not qualify plugin integration, NIC isolation or RDMA throughput | [ARCH] (MVP §20 L1526) |

### 3.17 Capability discovery and actual-path reporting

CP-015 discovers capabilities at data-service startup, never in the empty host (MVP §2 L58, §3 L189). [ARCH]

```rust
pub struct TransportCapabilityReport {
    pub node: nv_stx_types::NodeId,
    pub service: ServiceKind,                        // Lb | Storage
    pub sdk_pins: Vec<VendorPin>,                    // name, discovered version, pinned version, match: bool
    pub devices: Vec<RdmaDeviceReport>,
    pub doca_task_limits: Vec<DocaTaskLimit>,        // as discovered; never assumed (MVP §2 L58)
    pub kinds: Vec<KindAvailability>,                // kind, available, qualified, evidence_ref, reason
    pub exposure_modes: Vec<ExposureMode>,
    pub protections: Vec<(FabricProtection, Option<FabricSuiteId>)>,
    pub ktls: KtlsStatus,                            // Unavailable | Software | Offload; fallback recorded (MVP §18 L1235)
}

pub struct RdmaDeviceReport {                        // device name, port, link layer, state: as discovered (qualify in M0)
    pub device: String, pub port: u8, pub link_layer: LinkLayer, pub state: PortState,
    /// SEAM-26 claim or delegation under which CP-015 holds this function/queue allocation; None = discovered,
    /// not claimed. Type `nv_stx_types::ResourceOwnerRef` (semantics SEAM-26 §3.2; home per SEAM-01 OD-WS-20 (b),
    /// SEAM-26 OD-NVP-19 (b)), so `nv-stx-transport` has no edge to `nv-stx-platform`.
    pub ownership: Option<nv_stx_types::ResourceOwnerRef>,
}

pub struct ActualPath {                              // per leg, in traces and bounded aggregates
    pub kind: TransportKind,
    pub backend: BackendId,
    pub protection: FabricProtection,
    pub copies: u8,                                  // measured, not assumed (MKT §12 L596)
    pub registered_bytes: u64,
    pub traffic_class: TrafficClass,                 // exactly one (MVP §16 L1121)
    pub purpose: TransferPurpose,
    pub locality: Locality,                          // LocalExecution | WithinRack | CrossRack | External | Unknown
    pub degraded: Option<DegradedReason>,
}
```

`qualified = true` requires an evidence link in the SEAM-26 qualification matrix; `available` alone is not
`qualified` (MVP §19 L1408; PDE §2 L45). [PROPOSED] The management host exposes this through `S/transport-profiles`
and node `/accelerators` (ADMIN §9.3 L302; SEAM-17) and TEL publishes the counters (§8). Required metric dimensions
[ARCH: MVP §16 L1087-L1103, L1121-L1129]: logical RDMA relay bytes, backend encoded fetch bytes, direct-client RDMA
bytes, upload-relay bytes separate from replica/EC bytes, local IPC bytes, transport fallback, registered memory,
RDMA errors and congestion, copies, cancellation, actual transport mode. Proposed rows for SEAM-18's single registry
`schemas/telemetry/metrics.v1.toml` (TEL owns final names, label keys and domains, SEAM-18 §3.11):
`nvstx_transport_bytes_total{class,purpose,transport,basis,direction,locality}` with SEAM-18 label keys (`class` =
`TrafficClass`, `purpose` = `TransferPurpose`, `transport` = `TransportKind`, `basis` = `ByteBasis`; application
transfers count with `basis=payload`; series of different `basis` are never summed, MVP §16 L1129; SEAM-18
INV-TEL-11, INV-TEL-12; `direction` and `locality` are per-metric enums requested from SEAM-18). Fallback on legs
nv-stx-lb dispatches (TL-01, TL-02, TL-05) counts in SEAM-18's `nvstx_lb_transport_fallback_total{reason}`;
`nvstx_transport_degraded_total{transport,reason}` is requested as a distinct storage-side series for legs
nv-stx-storage dispatches (TL-03, TL-04), never counted twice. Also `nvstx_transport_registered_bytes{service,pool}`
(SEAM-18 name), `nvstx_transport_dma_quarantined_slots`, `nvstx_transport_copies_total{leg}`. Request and transfer
IDs are never metric labels (MVP §16 L1129).

| Reporting rule | Tag |
|---|---|
| Keep logical object bytes, encoded/application-transfer bytes and hardware link bytes separate; attribute bytes to the actual data source/destination, not the node that issued the RDMA command; sender and receiver reconciliation views are never summed | [ARCH] (MVP §16 L1129) |
| A completed-transfer counter counts completed payload only; use bounded sub-transfer progress or qualified hardware counters for in-flight progress; never spread a large completion's bytes over preceding frames | [ARCH] (MVP §16 L1165) |
| Measure local versus remote-rack worker choices, encoded inter-rack fetch bytes, expanded inter-rack relay bytes, uplink congestion and rack/fabric failure effects; for PUTs separate upload-relay bytes from replica/EC traffic | [ARCH] (MVP §16 L1101, L1103) |
| Report ordinary HTTPS and direct cuObject results separately so a control-rack label cannot conceal a different payload path; client edges (HTTPS, direct client RDMA, HAProxy forwarding, backup/export) are marked external or unknown-topology unless trusted inventory identifies the remote rack | [ARCH] (MVP §16 L1103, L1119) |
| Collect bounded transfer counters from LB relays, storage workers and NVIDIA adapters, NIC/port and supported RDMA/DOCA counters from the qualified hardware interface, and switch/uplink counters only through an explicitly configured supported integration | [ARCH] (MVP §16 L1127) |
| Record actual transport, encryption/fabric policy, copies, registered bytes and the effect on S3/repair throughput for every processing profile; clients and installations report actual transport and fallback reason (installations through `/status`, without secret material) | [ARCH] (MVP §18 L1333; FUTURE-AI-DATA-CENTER-PLAN §4 L58; ADMIN §5 L169) |
| A path with required TLS, decrypt or decompress buffers is never reported as universally zero-copy | [ARCH] (MVP §18 L1235; MVP §12 L936) |

### 3.18 Crate layout

```text
crates/nv-stx-transport/            (L2) [package.metadata.nv-stx] seams-owned = ["SEAM-09"]
                                    seams-consumed = ["SEAM-02", "SEAM-04", "SEAM-08", "SEAM-18", "SEAM-19", "SEAM-20"]
  src/lib.rs        pub const SEAM_VERSION (this document's Version, stamped by `cargo xtask seam-stamp`);
                    #![deny(unsafe_code)]
  src/buffer/raw.rs the only #[allow(unsafe_code)] module (SEAM-01 unsafe allowlist entry `buffer::raw`):
                    pinned slot allocation (mmap/mlock/madvise) and, behind feature "ipc-loans", the memfd
                    mmap/seal calls that local_ipc::loan uses; every unsafe block carries `// SAFETY:`.
                    Slot memory is page aligned, MADV_DONTFORK, never moved or unmapped while any lease,
                    exposure or in-flight reference exists, so CP-015's native_mem newtype can implement
                    SEAM-10 RegistrableMemory (SEAM-10 §3.1, §3.14)
  src/class.rs      BufferClassTag, class markers, Verified/Unverified, TypedBuf, TypedBuf::view (bounded by len)
  src/mint.rs       (0.7) the broker's sealed constructor mint::mint(&BufferSeal, …) -> TypedBuf<C, Unverified>
                    (§3.4 rule); since 0.14 sealed by nv-stx-buffer-seal, no longer by a feature "mint"
  src/verify.rs     (0.12) the sealed record verifier seal_record(&BufferSeal, …) (§3.4 "Record verifier")
  src/state.rs      pure lifecycle state machine (§3.5), used by the kernel ledger and tests
  src/lease.rs      RegisteredBufferLease, AdmittedPeer, BufferRange, AccessMode, ExposureMode, FenceToken, owner-tag minting
  src/broker.rs     TransferBroker trait, GrantRequest, TransferOp, outcomes
  src/provider.rs   DeviceTransferProvider (unsafe trait), RemoteBulkTransport
  src/descriptor.rs TransferDescriptor v1
  src/window.rs     WindowHeader v1 codec, credit accounting
  src/permit.rs     StreamDigester, StreamSummary, match_permit (consumes nv_stx_rpc::FinalValidationPermit, owned by SEAM-08 §3.14)
  src/profile.rs    TransportKind, FabricProtection, TransportProfile, TransportSelection, select_transport
  src/segment.rs    plan_segments
  src/local_ipc/    owned-buffer channel; channels.rs: ChannelSet, the acceptor's per-(session, namespace) ledger of
                    1..=K payload channels (0.8); loan.rs behind feature "ipc-loans" (safe code over buffer::raw);
                    channel.rs: the WindowCrc trait and Crc32c, its product implementation over SEAM-04 OD-PF-02's
                    nv_stx_format::crc32c (0.10; the trait stays so tests can inject a reference) [PROPOSED]
  src/compat/       TCP/mTLS relay behind feature "compat-relay"
  src/report.rs     TransportCapabilityReport, RdmaDeviceReport, ActualPath, counters
  src/error.rs      TransportError -> nv-stx-errors `TR_*` (SEAM-20, schemas/errors/tr.v1.toml)
  src/sim.rs        feature "test-sim": simulated provider for unit tests only, never in release builds
crates/nv-stx-kernel/src/resources/buffers/  re-export of nv-stx-kernel-buffers (feature `buffers`), and its tests
                                          through the public grant path (0.14)
crates/nv-stx-kernel-buffers/  (L3, SEAM-01 0.69) the broker: HostPool, HostLease, VerifiedLease; slot ledger; later
                               impl TransferBroker and fence tickets; the only kernel caller of the sealed entry points
crates/nv-stx-buffer-seal/     (L0, SEAM-01 0.69) BufferSeal and issue(); declared only by nv-stx-transport and
                               nv-stx-kernel-buffers
providers/cp-015-nvidia-transport/        (L5) seams-owned = []  seams-consumed = ["SEAM-09", "SEAM-10", "SEAM-02", "SEAM-20", "SEAM-26"]
                                          impl DeviceTransferProvider, RemoteBulkTransport over nv-stx-nvidia;
                                          SEAM-26 enforcement point: OwnershipGuard::check at device-context open
                                          and queue/QP creation (SEAM-26 §3.8); executes RevokeTransferGrants
                                          (SEAM-26 §3.20)
  src/discovery.rs  src/nixl.rs  src/doca_rdma.rs  src/cuobject.rs  src/exposure.rs
  src/native_mem.rs the single `unsafe impl RegistrableMemory` for the newtype over the buffer::raw slot
                    allocation (SEAM-10 §3.1; SEAM-01 unsafe allowlist)
```

Enforcement points carry `// SEAM-09 INV-TR-NN: <reason>` comments. The `test-sim` provider exists because local
tests may simulate the native transfer contract; only real devices qualify DMA access, fencing and cancellation
(MKT §9 L440, §11 L553). [ARCH]

### 3.19 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). SEAM-19 §3.28 defines the profiles, the host classes and when "a BlueField
exists"; this subsection does not redefine them. It lists how each BlueField-only statement of this seam reads in
`generic-host`, and it defines the `generic` transport profile. Every `bluefield` rule stays as written: the
generic profile adds rules and never relaxes one.

- **Status** [ARCH] (MVP §24 L1780). A `generic-host` node is not deployable, and records no generic-host evidence,
  until D35 item 2 lands (SEAM-19 §3.28). Until the operator decides D35.2, `generic-host` is for development and
  test only (MVP §24 L1776).
- **No NVIDIA transport on a generic host** [ARCH] (MVP §24 L1775; SEAM-19 INV-DEP-58). A `generic-host` artifact
  contains no CP-015, no NVIDIA shim and no DOCA library, on either architecture. So no NIXL, DOCA RDMA or cuObject
  implementation is registered there. A ConnectX NIC on a plain host does not change this.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| "Same-DPU" local IPC: §1 item 1, §3.1 TL-01/TL-02 and the "colocated" row, §3.2 `LocalIpc` comment and "Local IPC" row, §3.3 step 2, §3.13 heading, INV-TR-09, CT-TR-49, the OD-TR-10 exception list | As written | "Same DPU" means "same node": Unix-domain IPC between processes on one host (MVP §12 L934 says "a local `nv-stx-storage` instance"). It is chosen only when the scheduler chose a same-node worker, never as a fallback (INV-TR-09 unchanged). §3.13's mechanism, sockets, binding and window header apply unchanged [ARCH] (MVP §24 L1773) |
| Remote RDMA for TL-01..TL-04: §3.1 "NIXL RDMA" preferred transport, §3.2 "NIXL first" row, §3.14 | As written | No RDMA provider is registered. TL-01..TL-04 use the §3.15 relay as the declared path of the `generic` profile (below) [ARCH] (MVP §24 L1773) |
| cuObject: §3.1 TL-05, §3.2 "cuObject" row, §3.12 | As written | No cuObject server exists. TL-05 is not offered, and clients use HTTPS only (`ClientHttps`) [ARCH] (MVP §24 L1773) |
| §3.1 TL-07 and TL-08 (cuObject, NIXL or native helper; CP-015 context-cache transfers) | As written | Not offered. A later profile may name an explicit portable path [PROPOSED] |
| §3.2 "Development vs production" row (MVP §3 L224-L225) and "Separate transport planes" row (MVP §1 L46) | As written | lb and storage run as separate processes on the host CPU (SEAM-19 §3.28.1). Payload moves over local IPC and the TCP/mTLS relay, never RDMA. TCP/TLS still carries S3 and control [ARCH] (MVP §24 L1773) |
| §3.2 profile table | As written | `accelerated-strict` and `accelerated-compat` expected RDMA, so they behave as written: strict rejects every remote leg, and compat reports every relay leg as degraded. `development-local` and `compat-only` apply as written. The baseline is `generic` (below) |
| §3.3 step 4 (since 0.4 the registered provider's kind, OD-TR-20 (a)) | As written: on `bluefield` the registered provider is NIXL (`RdmaNixl`), or DOCA RDMA where pinned | Never reached: with no RDMA provider registered, RDMA is unavailable at step 3. A later vendor-neutral provider reports its own kind (`RdmaVerbs`, `RdmaLibfabric`) |
| "Degraded" relay: §3.3 step 6, §3.15 lead paragraph, §3.17 `nvstx_transport_degraded_total` and `nvstx_lb_transport_fallback_total`, INV-TR-08 | As written: every relay stream counts as degraded | Under `generic` the relay is the declared path, not a fallback, and is not counted as degraded (below). Under `accelerated-compat` and `compat-only` it still is |
| §3.14 "No silent TCP fallback for inter-DPU bulk" and "Member enters HAProxy rotation only after required RDMA reachability is validated" | As written | No inter-DPU bulk exists. Under `generic` no RDMA reachability is required, so rotation waits only for the other readiness checks (SEAM-11 §3.9) |
| §3.8 exposure modes; OD-TR-06 and OD-TR-07 (BF3/BF4 exposure and fabric protection) | As written | No remote memory is exposed. The relay's protection is `TlsStream`, and `allowed_protection` is checked as written |
| §3.16 native, remote and RDMA-compatible plugin processing profiles, "qualified on supported BF3/BF4 deployments" | As written | Only the RDMA-transparent and brokered streaming forms apply, with no native device operation. No RDMA-compatible plugin profile is qualified on a generic host [PROPOSED] |
| §3.18 crate layout: CP-015 modules `nixl`, `doca_rdma`, `cuobject`, `native_mem` | As written | CP-015 is absent. `nv-stx-transport` (typed buffers, local IPC, relay, permit matching, segmentation) carries no NVIDIA dependency and is in both profiles' artifacts |
| §8 budgets naming BF3/BF4 cores, BF4 DRAM, embedded DPUs or cuObject server memory | As written | Measured per host class (SEAM-19 §3.28.1). A generic figure never stands in for a BlueField figure |
| §9 stage table and fsp01 capability table; INV-TR-20 ("NIXL API success is not proof of RDMA") | As written; card rows unchanged | A generic-host transport result (local IPC, or the relay between EC2 hosts) is generic-host evidence only. It never satisfies an RDMA, cuObject, multi-card or BlueField row, and those rows stay open [ARCH] (MVP §24 L1777, L1779; SEAM-19 INV-DEP-61) |

**Transport profile `generic`** [PROPOSED, D35 item 2]. Since 0.4 its code exists and it is also a §3.2 row; this
table and the rules below are its full definition.

| Profile id | Remote internal bulk (TL-01..TL-04) | Accelerated client (TL-05) | Fallback |
|---|---|---|---|
| `generic` | The §3.15 encrypted TCP/mTLS relay as the declared baseline, reported `CompatTlsTcp` with protection `TlsStream` and `accelerated = false`; never advertised as RDMA or zero-copy (INV-TR-42). Local IPC only where the scheduler chose a same-node worker (§3.3 step 2), never as a fallback (INV-TR-09) | None: client HTTPS only (`ClientHttps`) | None: the relay is the profile's own path, not a fallback |

- **Basis** [ARCH] (MVP §24 L1773): in `generic-host`, remote internal bulk uses the encrypted TCP/mTLS relay and
  clients use HTTPS.
- **"Degraded" only where RDMA was expected** [PROPOSED]. "Degraded" and the degraded-transport metrics (§3.3
  step 6, §3.15, §3.17) apply only under a profile that expected RDMA (`accelerated-*`). A `generic` relay leg is
  counted in neither `nvstx_transport_degraded_total` nor `nvstx_lb_transport_fallback_total`. It stays visible
  through actual-path reporting (§3.17, INV-TR-20): kind `CompatTlsTcp`, protection `TlsStream`, copies counted
  (INV-TR-42).
- **INV-TR-08 is unchanged.** It forbids a silent fallback from an RDMA path. `generic` is an explicitly configured
  profile whose declared path is the relay, so a `generic` relay leg is neither silent nor a fallback.
- **Never while an admitted RDMA path exists** [ARCH] (MVP §12 L942). Remote internal bulk must not bypass an
  available, admitted RDMA path. Where one exists for a TL-01..TL-04 leg, a `generic` request is refused with
  `ProfileBypassesRdma` (`crates/nv-stx-transport/src/profile.rs`) and never substituted, exactly as for
  `compat-only` (§3.2).
- **Hard precondition: OD-TR-19 first** [PROPOSED] (XO ruling R-J). `generic` ships only after the OD-TR-19
  configuration-time refusal exists in SEAM-17/PCFG. The contract is in place: SEAM-17 0.7 §3.20 "Transport
  profiles" (0.5; OD-TR-19 closed in draft). Its route code is M1, and until it lands no configuration may name
  `generic`. The per-request refusal stays as defence in depth.
- **Where it is offered** [PROPOSED]: on `generic-host` nodes only. On `bluefield` nodes the four §3.2 profiles
  apply unchanged, and `compat-only` already covers a leg with no admitted RDMA path.
- **Relay rules unchanged.** The §3.15 gate (SEAM-08 feature bit 4 `transport.tcp-compat`), binding, namespace
  scope, window header v1, window credits and permit matching apply as written (INV-TR-10, INV-TR-12, INV-TR-15).
  Whether generic sessions negotiate bit 4 by default is SEAM-08's decision; it is not settled here.
- **Code** (0.4). `TransportProfileId::Generic`, `RemoteBulkPolicy::RelayBaseline`, the selection branch and the
  OD-TR-19 check `check_profile_config` are in `crates/nv-stx-transport/src/profile.rs` (CT-TR-52). The
  `schemas/config/transport-profile` entry is still D35 item 2 and does not exist yet, and R-J holds: no configuration
  names `generic` before SEAM-17/PCFG calls `check_profile_config`.

## 4 Invariants

| ID | Invariant | Tag |
|---|---|---|
| INV-TR-01 | Every buffer has exactly one class (raw, compressed, encrypted, metadata), one owner scope with namespace, one ownership generation and an explicit lifetime | [ARCH] (MVP §4 L337) |
| INV-TR-02 | Raw pointers, MRs, rkeys, global registrations and device handles never leave `nv-stx-transport::provider` and CP-015; REST and plugin APIs never return unrestricted rkeys, MRs or pointers | [ARCH] (MVP §4 L337, §20 L1500; ADMIN §9.3 L302; COV L135; MKT §9 L414) |
| INV-TR-03 | Registered memory stays alive until all operations, retries, errors and DMA completions drained; reuse only after documented completion or safe fencing | [ARCH] (MVP §4 L294) |
| INV-TR-04 | Cancellation (including management-API cancellation), timeout, lease expiry, token revocation, binding revocation, worker or process death, core stop/restart, debugger pause/detach, callback timeout and artifact-cache eviction never count as DMA completion or permit reclaiming a live buffer | [ARCH] (MKT §5 L188, §11 L547, §12 L612; ADMIN §9.3 L299, §9.5 L336, L342; PDE §5 L119; NVI §5 L156; CPD L27; DIST L63, L119; PCFG §7 L213) |
| INV-TR-05 | Cross-owner reuse follows revoke → fence → drain/prove completion → clear → relabel (new `owner_gen`) → new capability | [ARCH] (MVP §6 L428; MKT §3 L88, §12 L612; CPD L63) |
| INV-TR-06 | Hardware exposure matches capability scope: exact-range window or isolated registration; otherwise brokered staging or rejection; no rkey/map that grants another namespace's active memory | [ARCH] (MVP §6 L430; MKT §9 L440, §12 L612) |
| INV-TR-07 | Bounds are validated before every native call; every remote range lies inside its authorised descriptor; all length/offset arithmetic is checked `u64` | [ARCH] (MVP §4 L294, §8 L582) |
| INV-TR-08 | No silent fallback: a strict accelerated profile rejects unavailable RDMA; only an explicitly configured compatibility profile may use encrypted TCP/mTLS relay or negotiated client HTTPS, always with a visible degraded metric | [ARCH] (MVP §4 L296, §12 L958; MKT §9 L414; NVI §2 L97) |
| INV-TR-09 | Local IPC is an explicit transport selected by the scheduler, never a fallback for remote RDMA; same-DPU requests need no NIC hop or loopback RDMA (in `generic-host`, "same-DPU" means "same node", §3.19) | [ARCH] (MVP §4 L296, §12 L934; MVP §24 L1773) |
| INV-TR-10 | Local and remote transports preserve identical authorisation, cancellation, completion, checksums, upload framing/signatures/trailers, permits, retention/writer fencing, receipts and publication rules | [ARCH] (MVP §4 L288, L337; §12 L938) |
| INV-TR-11 | Transfer completion (RDMA or local handoff) means bytes arrived in memory, never durability or validation | [ARCH] (MVP §9 L593, §12 L938) |
| INV-TR-12 | A relayed upload reaches part success or publication only after an LB permit and the worker's independent full stream match; window count alone never suffices | [ARCH] (MVP §12 L954) |
| INV-TR-13 | A producer never writes a relay window the consumer has not released; release follows completion of the consumer's read/TLS send including kTLS/NIC offload references | [ARCH] (MVP §12 L952) |
| INV-TR-14 | Descriptors bind namespace, request, operation, worker, range and execution generation; another request's memory is never exposed; raw client tokens and descriptors are never cached as placement hints | [ARCH] (MVP §12 L882, L952) |
| INV-TR-15 | Transfers are windowed with bounded credits and backpressure; no whole-object buffering to route or verify | [ARCH] (MVP §12 L938, L952) |
| INV-TR-16 | No transport change after partial client RDMA, and no overlapping retry into a client descriptor, until the previous DMA is completed or cancelled and fenced | [ARCH] (MVP §12 L958, L971) |
| INV-TR-17 | Usable transfer authority is issued only after authentication, version resolution and enabled gates at the data-serving worker; chunk location, old token or direct reachability never authorise | [ARCH] (MVP §9 L605, L613; §20 L1524; MKT §6 L247, §12 L610) |
| INV-TR-18 | Vendor call, registration and window limits never become object-size limits; parts larger than one client registration use HTTPS until multi-registration sequencing is qualified | [ARCH] (MVP §8 L582, §20 L1524; MKT §12 L614) |
| INV-TR-19 | Control-channel TLS/mTLS is never reported as payload protection; plaintext RDMA is declared as `PlaintextIsolatedFabric`; the namespace's fabric/confidentiality policy holds in both directions; unsupported mandatory profiles are rejected | [ARCH] (MVP §4 L337, §10 L647, §12 L956, §20 L1526; MKT §12 L616) |
| INV-TR-20 | Actual transport, backend, protection, copies, registered bytes and fallback reason are reported; NIXL API success is not proof of RDMA, NIC/library counters are | [ARCH] (MVP §2 L74, §18 L1308, §20 L1526; PDE §2 L45) |
| INV-TR-21 | The empty core creates or reserves no hugepages, pinned/DMA buffers, RDMA queues, device contexts or GPU resources, and needs no RDMA device to run | [ARCH] (MVP §3 L189, §20 L1418; MKT §1 L31; CPD L39, L43; ADMIN §1.1 L21) |
| INV-TR-22 | Bytes from an unauthenticated decrypted buffer never reach a client (`ClientEgress` takes `TypedBuf<Raw, Verified>` only) | [ARCH] (MVP §9 L609) |
| INV-TR-23 | nv-stx-kms is never a transport party: no RDMA, no key memory registered on the storage fabric, no object bytes through the KMS | [ARCH] (MVP §10 L663, L682) |
| INV-TR-24 | No unbounded plugin logic, registry lookup or hardware attestation on a completion or progress thread, or per transfer window | [ARCH] (MVP §16 L1085, §20 L1524; MKT §12 L610) |
| INV-TR-25 | One execution worker per operation/descriptor window; no concurrent client operations on one registered buffer | [ARCH] (MVP §12 L928) |
| INV-TR-26 | Every RDMA peer passes the same admission check as routing candidates; expired authorisation drains/fences outstanding RDMA | [ARCH] (MVP §3 L278, §12 L900) |
| INV-TR-27 | No permanent VF/PD/registered-memory pool per inactive namespace; isolation resources are allocated lazily | [ARCH] (MVP §6 L430; MKT §3 L123; CPD L63) |
| INV-TR-28 | Namespace scope of a stream comes from authenticated namespace authority (the session's authorised namespace set plus the stream's verified capability; one namespace per stream and per local payload channel); no header, descriptor field or route hint selects a namespace | [ARCH] (MVP §4 L333, §12 L874); per-channel binding [PROPOSED] |
| INV-TR-29 | A baseline build rejects confidential-layer buffer classes, unknown required capabilities (SEAM-02 `compact_code`) and unknown required window-header flag bits rather than stripping them | [ARCH] (MVP §4 L333) |
| INV-TR-30 | Loaned local buffers never cross namespaces, and mutation after validation is prevented by sealing or a private copy | [ARCH] (MVP §12 L936) |
| INV-TR-31 | `owner_gen` (SEAM-02 `OwnershipGeneration`) is strictly monotonic per slot; a completion, release or notice carrying a stale generation is dropped, counted and never applied; a stale owner's fencing token never publishes or frees a new owner's buffers | [PROPOSED] mechanism; stale-token rule [ARCH] (MVP §18 L1303) |
| INV-TR-32 | Each transfer leg has one primary traffic class and one canonical accounting point; local IPC is a separate local-execution measure | [ARCH] (MVP §16 L1121, L1129) |
| INV-TR-33 | Raw RDMA capabilities (`peer_blob`, tokens, keys) are redacted from logs, traces, dumps and diagnostics; the only exception is an authorised deep development capture that carries a capture label and access controls | [ARCH] (MVP §16 L1089; PDE §5 L123) |
| INV-TR-34 | cuObject success is returned only after every authorised payload transfer completes; PUT additionally needs the full publication protocol; the worker validates direct uploads | [ARCH] (MVP §12 L926, L954) |
| INV-TR-35 | Any slot whose DMA state is uncertain is `Quarantined` and reported until a qualified fence or observed driver cleanup; production readiness stays closed meanwhile | [ARCH] (ADMIN §9.5 L336; COV L81; PDE §5 L119) |
| INV-TR-36 | Every entry point (direct endpoint, RDMA, bulk job, local CLI, future file gateway) obeys the same lock/fence checks; a partitioned or stale owner never publishes even if its network or RDMA I/O completes later | [ARCH] (MVP §7 L568-L570) |
| INV-TR-37 | Direct cuObject transfer has the same access and completion semantics as the relayed path; a shared gateway keeps verified namespace scope and the selected transport/security profile, and failed required processing is never bypassed | [ARCH] (MVP §9 L611; MKT §6 L242) |
| INV-TR-38 | HTTP/HTTPS inspection is never claimed to cover direct RDMA payloads; coverage is reported separately for HTTP control, HTTPS plaintext, RDMA payload, local IPC and host memory; a required-inspection policy uses a covered path or rejects the operation/profile | [ARCH] (MVP §12 L876; NVI §5 L154; CONF §9.1 L353) |
| INV-TR-39 | No payload leg is bound to a BMC, switch-management or node management interface | [ARCH] (MVP §19 L1386; ADMIN §1.2 L50) |
| INV-TR-40 | Metadata fencing alone is never treated as stopping an issued DMA; reuse waits for completion or a qualified device fence | [ARCH] (MVP §12 L928; CONF §6 L306) |
| INV-TR-41 | Payload bytes never travel in management JSON bodies, worker/plugin control RPCs or gRPC; those carry metadata and opaque handles only | [ARCH] (MKT §9 L388, L414; ADMIN §9.1 L271, §9.6 L352; FPC §5 L86) |
| INV-TR-42 | A path that needs TLS, decrypt, decompress or private-snapshot buffers is never reported as zero-copy; copies are measured per leg | [ARCH] (MVP §12 L936, L956, §18 L1235; MKT §12 L596; DIST §1 L21) |
| INV-TR-43 | Transfer counters count completed payload at one canonical accounting point, attributed to the actual source/destination; bytes of a large completion are never spread over earlier frames | [ARCH] (MVP §16 L1129, L1165) |
| INV-TR-44 | A part larger than one cuObject client registration is never capped to fit; until multi-registration sequencing is qualified it is served over HTTPS and reported as non-accelerated with its reason | [ARCH] (MVP §8 L582); reporting [PROPOSED] |
| INV-TR-45 | A stored record becomes `TypedBuf<Raw, Verified>` only through the sealed record verifier. The verifier runs over the kernel lease's own slot bytes after observed completion, checks them against the committed RecordDirectoryEntry's CRC-32C (whole record, or block-level CRCs for a sub-record range), seals only the all-`none` representation, and on a mismatch returns the buffer `Unverified` for clearing or quarantine (0.12). Since 0.14 the verifier, `mint::mint` and `set_written` take a `&BufferSeal` that only `nv-stx-transport` and the kernel's broker crate `nv-stx-kernel-buffers` can obtain, enforced by the compiler through SEAM-01's confined seal crate; the holders' re-export and `unsafe` limit is stated in §3.4 | [PROPOSED]; verified bytes to the client [ARCH] (MVP §12 L946, §9 L609) |
| INV-TR-46 | Only a `Verified` buffer (whose length is final) is narrowed; narrowing only shrinks it, keeps its class, `OwnerScope` and verification state, and the slot is not released while any narrowed buffer of it is outstanding (0.12) | [PROPOSED]; release after the consumer [ARCH] (MVP §12 L952) |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Seam version | `nv-stx-transport::SEAM_VERSION` equals this document's version; bumped with any contract change, by `cargo xtask seam-stamp` from the changelog fragments (SEAM-01 0.57) | [PROPOSED] (brief §4 convention) |
| Wire structures | Descriptor, window grant/notice events, window header and channel bind each carry their own `*_version` (the bind's is `bind_version`, 0.13); a receiver rejects unknown versions. The descriptor (inside `TransportPlan`), window grant and window events are SEAM-08 messages in `schemas/rpc/v1/exec.proto`, generated into `nv-stx-rpc` (L1) with SEAM-08's envelope; the window header and `PayloadChannelBind` are TR byte formats in `schemas/formats/`; `nv-stx-transport` (L2) owns semantics and conversion (OD-TR-17). The permit's version is SEAM-08's | [PROPOSED] |
| Required vs optional | Window-header flag bits 0-7 and capabilities marked required ⇒ reject when unknown; optional bits and capabilities ignored; missing required fields never default | [ARCH] (MVP §4 L333, L339) |
| Negotiation | Payload channels and RDMA streams negotiate `{header_versions, required_caps: Vec<u16>, optional_caps: Vec<u16>, max_window}` at open, where the capability lists are SEAM-02 §3.12 `compact_code` values (u16, `0` invalid; an unregistered code in a required list is an unknown required capability), for example `transport.rdma.plaintext` (0x0002); the intersection must contain every required capability of the namespace profile. Bit flags remain only for window-header features that are not SEAM-02 capabilities | [PROPOSED] |
| Cross-version nodes | Older nodes reject unknown required profiles or capabilities rather than strip fields or pick a weaker implementation | [ARCH] (MVP §4 L333) |
| Vendor stack | DOCA, NIXL/UCX, cuObject and firmware are pinned; any change re-runs data-integrity and throughput qualification for the matrix row | [ARCH] (MVP §2 L58, §19 L1408) |
| Profile changes | A namespace transport-profile change is audited versioned configuration; it applies to new streams; in-flight streams keep their pinned profile until completion or fence | [ARCH] (MVP §15 L1077) / application rule [PROPOSED] |
| Trust class | A move to a confidential profile is a migration into a new namespace, never a transport toggle | [ARCH] (MVP §4 L347) |
| Confidential reservation | Payload-class codes 0x0480-0x04BF (SEAM-02 family 0x04) and `FabricProtection` values for protected recipients are reserved now | [PROPOSED] (CONF §14 C1 L535) |
| Plugin changes | Plugin changes never relax authority, isolation, ABI admission or buffer lifetimes; no historical compatibility machinery | [ARCH] (MVP §20 L1460; MVP §18 L1348; CHECK L25) |
| Configuration processing | Transport-profile schema display and compilation happen in the management plane; data services use validated typed configuration cached by generation, with no schema lookup or form validation per object, chunk or transfer window | [ARCH] (PCFG §5 L111; MVP §18 L1348) |
| Confidential handoff | The baseline-to-confidential handoff includes the RDMA contracts and plugin conformance fixtures; confidential adapters reuse the same transport-lifetime code, including the no-transform path, and the confidential phase admits the actual transfer path through the same contracts before plaintext release | [ARCH] (MVP §21 L1578, §20 L1552; CONF §14 C1 L535) |
| Reserved suites | "Qualified transfer fencing" is a reserved future contract suite; CT-TR-* fence tests are written so that suite can extend them rather than replace them | [ARCH] reservation (MVP §18 L1352); reuse [PROPOSED] |

## 6 Failure semantics

Codes are SEAM-20's registered `TR_*` names in `schemas/errors/tr.v1.toml` (this document's earlier dotted
`transport.*` proposals were renamed in the 31 October 2026 cross-seam audit, SEAM-20 OD-ERR-02). The Kind and
RetryClass columns are copied from SEAM-20 §3.6, which owns them and the S3/HTTP mapping; where SEAM-20 §3.6 lists
two codes in one row with `a` / `b`, they are read in code order. A raising site may choose another class only from
the entry's `retry_allowed` (SEAM-20 §3.4). Behaviour cells with a citation are [ARCH]; uncited cells are [PROPOSED].

| Failure | Required behaviour | Code (SEAM-20) | Kind | RetryClass |
|---|---|---|---|---|
| RDMA path unreachable before dispatch | Choose one other eligible qualified worker; then compat if the profile permits, else reject (MVP §12 L958) | `TR_PATH_UNAVAILABLE` | `dependency_unavailable` | `reselect`, then surfaced |
| Required fabric protection unavailable | Reject the RDMA path; ordinary HTTPS stays available where policy permits (MVP §10 L647) | `TR_PROTECTION_UNAVAILABLE` | `dependency_unavailable` | `reselect`, then surfaced |
| Required-inspection policy and the selected path is direct RDMA | Reject before dispatch, or select a qualified inspecting path (INV-TR-38; MVP §12 L876; NVI §5 L154) | `TR_INSPECTION_NOT_COVERED` | `unsupported_feature` | `reselect` (a qualified inspecting path, before dispatch only), then surfaced |
| Peer not admitted or admission expired | Fail closed; drain/fence outstanding RDMA with that peer (MVP §3 L278) | `TR_PEER_NOT_ADMITTED` | `fenced` | `no` |
| Descriptor out of bounds, overflow, wrong namespace or worker | Reject before any native call; audit (MVP §4 L294) | `TR_DESCRIPTOR_INVALID` | `invalid_argument` | `no` |
| Stale execution or owner generation | Drop, count, never apply (INV-TR-31); stale owner never publishes or frees new owner's buffers (MVP §18 L1303) | `TR_STALE_GENERATION` | `stale_generation` | `no` (dropped and counted) |
| Window credits exhausted / slow consumer or slow client | Wait at most `window_stall_ms` (§3.9), then backpressure to ADM, which maps to a clear retryable overload response (MVP §18 L1237) | `TR_BACKPRESSURE` | `overloaded` | `backoff` |
| Registered/relay buffer pool exhausted | Refuse new streams at admission; never allocate or register per object to escape (MVP §18 L1229) | `TR_BACKPRESSURE` | `overloaded` | `backoff` |
| Transport-profile change or revocation during a stream | Treated as revocation at the next revalidation point: stop window grants, fence in-flight operations, fail the request, keep live buffers (§3.12) | `TR_PROTECTION_UNAVAILABLE` | `dependency_unavailable` | `reselect` (a new stream under the new profile) |
| Part exceeds one cuObject client registration in a strict profile | HTTPS for that part, reported non-accelerated (INV-TR-44), or rejection if OD-TR-16 selects it | `TR_REQUIRES_HTTPS` | `unsupported_feature` | `no` on this transport; the client resends the part over HTTPS (SEAM-07 §3.20) |
| Confidential runtime unavailable (future layer) | Fail admission; an unavailable acceleration may use only a declared protected CPU implementation; never fall back to ordinary memory (CONF §7 L314) | `TR_UNSUPPORTED_CAPABILITY` | `unsupported_feature` | `reselect` (a peer with the capability), else surfaced |
| Lease expiry mid-transfer | Stop new submissions; in-flight ops reach completion or fence; request fails; buffers retained | `TR_LEASE_EXPIRED` | `fenced` | `client_restart` |
| Cancel | `CancelOutcome::Pending` keeps buffers until fence confirmed (MVP §20 L1524) | — | — | — |
| Device error completion | `Completed(with error)` only if the provider guarantees no further DMA; else `Quarantined` | `TR_DEVICE_ERROR` | `device_lost` | `reselect` |
| Native exception / panic in adapter | Bounded status through SEAM-10; fail-stop fences the failed operation/device context before memory reuse; never reports success (MVP §4 L292) | `TR_NATIVE_FAILURE` | `device_lost` | `reselect` (after the fence) |
| Local peer crash | Survivor keeps loaned memory until peer exit is observed and its device cleanup confirmed; own buffers freed after own completions (MVP §12 L938) | `TR_PEER_LOST` | `transport_failure` | `client_restart` (`reselect` before execution) |
| LB member lost mid-request | No other member inherits its TLS connection, permit in progress or registered memory; client retry (MVP §12 L854); worker fences writes to the dead member's windows | `TR_PEER_LOST` | `transport_failure` | `client_restart` |
| Worker lost before permit | Staged data only; no publication (MVP §12 L954) | `TR_PEER_LOST` | `transport_failure` | `client_restart` (`reselect` before execution) |
| Permit mismatch | Abandon staging; no publication | `TR_PERMIT_MISMATCH` | `payload_invalid` | `no` (client resend) |
| Permit delivered, outcome uncertain | Reconcile the same commit ID (SEAM-05), never blind replay | — | — | `reconcile` |
| cuObject token expired or range outside descriptor | Reject before transfer; if partial transfer occurred, fence before any retry | `TR_CLIENT_DESCRIPTOR_INVALID` | `invalid_argument` | `no` |
| Part larger than one client registration, multi-registration unqualified | HTTPS for that part (MVP §8 L582) | `TR_REQUIRES_HTTPS` (informational to S3 seam) | `unsupported_feature` | `no` on this transport; the client resends the part over HTTPS (SEAM-07 §3.20) |
| Response already started and a source fails | Recover verified chunks of the same version or terminate the response; never splice another version (MVP §12 L971) | `TR_STREAM_TERMINATED` | `transport_failure` | `client_restart` |
| Unknown required version/capability | Reject at negotiation | `TR_UNSUPPORTED_CAPABILITY` | `unsupported_feature` | `reselect` (a compatible peer), else surfaced |
| Empty core asked for RDMA | Report unsupported; never initialise devices implicitly | `TR_NOT_ENABLED` | `feature_not_installed` | `after_change` |

Retries: re-selection before payload execution may choose another worker; a route attempt ID, execution generation
and bounded delegation depth prevent loops and duplicates (MVP §12 L971). Deadlines follow SEAM-20; a deadline
expiry is a cancel request, not completion (INV-TR-04). Crash recovery: the broker ledger is volatile per service
instance; after an unclean exit nv-stx-agent reports "DMA cleanup unresolved" for that service until the OS/driver
cleanup is observed, and shared memory exposed by the dead process is not reused before then (PDE §5 L119;
ADMIN §9.5 L336). The observation method on DOCA 3.5 / kernel 6.8 (the D26 pin) is "qualify in M0". [PROPOSED]

Failpoints: this seam confirms the SEAM-20 §3.28 names `tr.peer.unreachable` (RDMA path unreachable before
dispatch), `tr.permit.drop` (permit lost: staged data only) and `tr.descriptor.expire` (descriptor TTL expiry),
used by CT-ERR-48. They are compiled only with the `dev-failpoints` feature and armed only through the PDK fault
API [PROPOSED] (SEAM-20 §3.28); named faults affect only resources the development session owns and use actual
recovery [ARCH] (MVP §20 L1536; PDE §6 L131).

## 7 Security and isolation

| Topic | Rule | Tag |
|---|---|---|
| Namespace ownership | Active RDMA capabilities, cache entries and buffers retain exclusive namespace ownership; shared listeners, connections and caches carry namespace/policy identity; buffer capabilities are never interchangeable | [ARCH] (MVP §1 L40, §3 L155, §12 L866) |
| Pooling | Pool listener, allocator and device infrastructure; active grants precisely scoped | [ARCH] (MVP §6 L413) |
| Who may own RDMA capability | Only trusted services and isolated workers currently authorised for the namespace | [ARCH] (MVP §12 L872) |
| Compromised tenant worker | Cannot obtain raw pooled authority, register foreign memory or perform cross-namespace DMA | [ARCH] (MVP §18 L1299) |
| Opaque handles | Grant only their operation, scope and lifetime; reveal no addresses | [ARCH] (MKT §5 L184, §9 L412) |
| Workers | Customer data reachable only through brokered reads/writes and explicitly qualified mapped-buffer/device grants | [ARCH] (MKT §5 L186) |
| Bucket plugins | Never host-memory DMA privileges; tenant code cannot load into UROM or acquire unbounded DMA | [ARCH] (NVI §2 L35, L113) |
| NIXL backends | Privileged native transport code, not a tenant extension interface; explicit scoped credentials, never ambient host credentials | [ARCH] (MKT §2 L64; NVI §2 L97) |
| Wire protection | At-rest encryption does not protect RDMA payloads; keep the authenticated isolated fabric and qualified RDMA-compatible protection required by the production profile | [ARCH] (MVP §10 L647, §12 L956) |
| Signed manifests | No package may claim a signed manifest or HTTPS job channel establishes protected GPU/NIC transfer | [ARCH] (MKT §12 L616) |
| Inspection coverage | HTTP inspection does not cover direct RDMA; coverage is reported separately for HTTP control, HTTPS plaintext, RDMA payload, local IPC and host memory; a required-inspection policy selects a covered path or rejects | [ARCH] (MVP §12 L876; NVI §5 L154) |
| Containment | Maps to CP-015 grants, endpoints and registered ranges; revoking a token is not DMA completion | [ARCH] (NVI §5 L156) |
| Shared-memory adversary | Received shared buffers are treated as mutable adversarial memory in the confidential profile; baseline local IPC already requires sealing or private copy | [ARCH] (CONF §6 L306; MVP §12 L936) |
| Confidential DMA | No plaintext buffer, key or unkeyed fingerprint crosses into ordinary device memory in a confidential profile; unqualified plaintext RDMA is prohibited for NVIDIA S3 extensions there | [ARCH] (CONF §1.3 L65, §12 L424) |
| Development mode | Mode entry refused with unsafe outstanding DMA; disable drains or fences transfers; debugger pauses do not stop NIC DMA or leases | [ARCH] (PDE §3 L58, L68; MVP §3 L252; DIST L63) |
| Benchmark endpoints | No benchmark-control endpoint enters the production payload path | [ARCH] (COV L246) |
| Entry points | Direct endpoints, RDMA, bulk jobs, local CLI and future file gateways obey the same lock/fence checks (INV-TR-36) | [ARCH] (MVP §7 L568) |
| Transport protection vs transforms | TLS, authentication, integrity and logical namespace isolation are required independently of payload transformations; removing CP-011 never disables TLS or peer authorisation | [ARCH] (CONF §1 L19; MVP §10 L631, L647) |
| PQ scope | KMS post-quantum claims cover key management only; they do not upgrade RDMA fabric encryption | [ARCH] (MVP §10 L730) |
| No raw authority over APIs | Complete API coverage never exposes raw keys, database sessions, raw buffers or unrestricted RDMA authority over REST; read/write placement and RDMA memory authority stay behind kernel/provider contracts; the settings API exposes no raw RDMA capability and broker/RPC messages carry no device access | [ARCH] (MKT intro L7; CPD intro L7; COV §1 L25; ADMIN §9 L265, §9.4 L324; PCFG §3 L81, §5 L101) |
| Tenant approval | Tenant approval grants no shared-process or unrestricted device access; provider receipts never prove isolation or durability | [ARCH] (MKT §3 L82, §17 L755) |
| Unsafe and FFI | Unsafe dependencies and runtime/FFI boundaries are audited; Rust, compilation and signatures do not prove a DMA path memory-safe | [ARCH] (MKT §5 L180) |
| Advisors | Runtime policy advisors only add denials or bounded containment proposals; the kernel rechecks authority, grants and DMA fencing, and one admitted owner executes device/flow changes | [ARCH] (MKT §9 L449) |
| Vendor software | Accelerator, transport and cache software integrates through CP-015 and FP-03 interfaces with no parallel raw-device path, storage engine or object namespace; connectors get no rkeys | [ARCH] (MKT §9 L452, L473; CPD L181; NVI §3 L134) |
| Descriptors and cache hits | A cache hit, NIXL descriptor, vendor metadata or network address never grants access or bypasses namespace identity and current source authority | [ARCH] (NVI §2 L107, §5 L156) |
| Pooling vs content | Physical infrastructure may be pooled, but cross-namespace data references, customer-content reuse, cross-namespace dedupe and shared customer cache entries are prohibited; live-buffer capabilities stay per namespace in both trust classes | [ARCH] (MKT §14 L677; NVI §5 L158; CONF §1.2 L50) |
| Shared LB pool | A shared 1+N LB pool may serve several namespaces, but requests, TLS credentials/session entries, placement hints and live buffers stay namespace-bound | [ARCH] (CONF §5.1 L179) |
| Lazy isolation resources | Workers, registrations and buffers are allocated lazily; namespace creation allocates no VF/protection domain; in-flight device authority is fenced and sensitive state cleared before reassignment | [ARCH] (CONF §1.2 L54; MKT §17 L758; FUTURE-FEATURES L206) |
| Confidential transfers (future) | Protected storage exchanges only authenticated ciphertext with the BF3/BF4 tier over RDMA or a qualified transport; plaintext between protected workers uses an authenticated encrypted channel; device-assignment evidence is needed only to enable a plaintext offload; trusted-I/O qualification covers DOCA/cuObject/NIXL's actual buffer path; the NVIDIA CVM threat model excludes GPUDirect RDMA, so the unrestricted direct GPU path is not qualified for confidential storage | [ARCH] (CONF §5 L165, §5.2 L192, §5.7 L262, §6 L310, §3.4 L136-L138) |
| Confidential release checks | Identical release checks precede direct RDMA capability issuance and scoped native mappings; at an enrollment deadline the instance is fenced and outstanding DMA drained | [ARCH] (CONF §14 C3 L557, §5.7 L276) |
| Export grants | Confidential export grants use `AdmissionPolicy`/`EndpointIdentity` and scoped broker transfers; tenant installation or bucket activation cannot bypass them | [ARCH] (COV §9 L226) |
| Generic jobs | Generic `job.requested`/`state.private` never permits raw disk/SQL/RDMA operations; such features extend a typed provider interface | [ARCH] (FPC §7 L152) |
| Must never cross this seam | rkeys/MRs to plugins or REST; key material; another namespace's buffer; raw client tokens into caches or logs; plaintext into shared confidential bounce buffers | [ARCH] (as cited above; CONF §3.4 L134) |

## 8 Performance and resource budgets

| Item | Statement | Tag |
|---|---|---|
| Throughput bound | Achievable throughput ≤ min(media, PCIe, DRAM, transform, metadata admission, fabric, gateway, client) | [ARCH] (MVP §18 L1214-L1219) |
| Registered memory | `registered memory budget >= concurrent windows * bytes per window + transformation scratch + repair reserve` | [ARCH] (MVP §18 L1221) |
| Raw link ceilings | 400 Gb/s = 50 GB/s, 800 Gb/s = 100 GB/s before overhead; not disk-to-S3 claims. Dev card B3220 port: 200 Gb/s = 25 GB/s raw (arithmetic) | [ARCH] (MVP §18 L1225) |
| Copies | One full copy is a read plus a write; at 100 GB/s one extra copy can cost 200 GB/s DRAM traffic against 250 GB/s advertised BF4 peak (illustration) | [ARCH] (MKT §12 L620; CONF §10 L376) |
| Zero-copy | Never promised when TLS, codecs, decrypt/decompress or safe ownership need copies; native execution alone does not establish zero-copy | [ARCH] (MVP §12 L936, L956, §18 L1235; MKT §12 L596) |
| kTLS | Qualify kTLS/NIC offload with registered buffers on the chosen kernel/firmware; record software fallback | [ARCH] (MVP §12 L956, §18 L1235) |
| Pipelining | Disk I/O, verification, crypto, decompression and network transfer pipelined with backpressure at every stage | [ARCH] (MVP §18 L1231) |
| Admission inputs | Registered/local buffers, native accelerator queues, NIC bandwidth count in whole-stack admission; registered memory is a quota dimension | [ARCH] (MVP §3 L234; ADMIN §6 L210; MKT §12 L622) |
| Extension cost | No mandatory copies, remote calls or per-byte virtual dispatch for an extension point; dispatch resolved once; benchmark against the direct path | [ARCH] (MVP §4 L343; MKT §9 L432) |
| LB saturation | Aggregate LB NIC/DRAM/TLS saturation measured, not hidden | [ARCH] (MVP §18 L1308) |
| Benchmarks | Benchmark direct owner-to-client RDMA for large reads, batched metadata lookup for small objects and pooled HTTP/TLS for ordinary clients; compare BF3/BF4 network/storage latency and throughput with the core absent, factory-dormant and enabled-empty; measure memory copies, pinned buffers and queue growth with each package active | [ARCH] (MVP §18 L1233; CPD L261, L277) |
| Per-transfer control cost | Session/credential caches and bound request contexts avoid an identity-provider round trip per object chunk or RDMA transfer; registry lookup, attestation and plugin work never run per transfer window on a completion thread | [ARCH] (ADMIN §3.1 L128; MVP §20 L1524) |
| Embedded DPU | On an embedded DPU nv-stx runs with bounded CPU, RAM, pinned buffers, accelerator/RDMA queues and network bandwidth | [ARCH] (MVP §19 L1394) |
| Context-cache payloads | Use qualified CP-015 transfers with no per-token JSON serialization, no TiKV transaction per cache byte and no unnecessary worker copies | [ARCH] (MVP §20 L1550; FPC §2 L42) |
| cuObject server memory | cuObject server 2.0.0 recommends at least 16 GB RAM; enabling it in a combined profile must fit the whole-stack budget with TiKV/PD, lb, storage and resident platform services | [ARCH] figure (MVP §2 L66); fit rule (MVP §3 L234) |
| Confidential memory/DMA (future) | Reusable bounded ciphertext pools, batched transfers, NUMA-aware placement and explicit private/shared buffer types | [ARCH] (CONF §10 L369) |

**Proposed initial budget for the combined development profile on fsp01** [PROPOSED; measure in DEV-0/M0]: relay
window 1 MiB × 8 credits × 8 concurrent streams × 2 directions = 128 MiB; transform scratch 128 MiB; repair reserve
64 MiB; total registered/pinned target ≤ 320 MiB, hard cap 512 MiB across nv-stx-lb and nv-stx-storage. This sits
well inside the card's observed memlock limit (≈ 4 GB) and 32 GB RAM with ≈ 2.0 GB baseline use, and leaves room for
TiKV/PD, XFS buffers and resident platform services. No hugepages are configured on the card; whether a data-service
profile may request them is a SEAM-19/SEAM-26 decision, never an empty-core action (INV-TR-21). If the cuObject server
is enabled on fsp01 for TL-05 development, its ≥ 16 GB recommendation (MVP §2 L66) leaves about 14 GB of the 32 GB for
everything else after the ≈ 2.0 GB baseline; M0 must measure whether that fits or whether cuObject runs are done with
TiKV/PD reduced to a development footprint, and must say which.

## 9 Stage applicability

Stage content with a citation is [ARCH]; the assignment of TR items to DEV stages without a citation is [PROPOSED].
Governing limits [ARCH]: a VM or hardware-free run cannot qualify plugin integration, and single-card success cannot
qualify multi-card RDMA or independent failure domains (MVP §1 L22); remote and independent-failure claims need
actual multiple cards and fabric (MVP §20 L1536; DIST §2.2 L73; PDE §2 L42); qualified BF3 development uses the same
formats without implying BF3 production storage/ingress support or BF4-equivalent throughput (MVP §19 L1408).

| Stage | What is frozen, built or qualified for this seam | Evidence | Provable on the single fsp01 BF3? |
|---|---|---|---|
| M0 Hardware and SDK feasibility | Freeze this contract: buffer classes, lifecycle, lease/descriptor/window v1 schemas and the permit-matching rule (permit message frozen with SEAM-08), transport-profile vocabulary, CP-015 boundary, the cuObject mapping and supporting-protocol exception list (MVP §22 L1593; OD-TR-10, closed by operator decision, 31 October 2026 (D13): cuObject client-facing only, NIXL internal, cuStorage = cuObject), error and metric proposals. Feasibility: local IPC and remote RDMA (MVP §21 L1570); pinned DOCA/NIXL/UCX/cuObject versions; exposure granularity (OD-TR-06); fabric protection options (OD-TR-07); obtainable supported cuObject/DOCA package as a stop/go item (MVP §21 L1582) | Whole-stack CPU/RAM/pinned-buffer/accelerator budgets for both development targets, namespace/device isolation, local transport ownership, durable I/O/relay measurements (MVP §21 L1570); the pinned scoped buffer/transfer API and per-profile resource ceilings (MVP §23 L1690) | Local IPC, BF3 budgets, DOCA discovery, off-card ARM64 builds of the NIXL/cuObject server integration and loopback mechanics: yes, as development evidence. **No** for: remote RDMA feasibility (needs a second real card and a qualified fabric, PDE §2 L42); the BF4 half of "both development targets" (MVP §21 L1570; no BF4 in the lab); DPU-owned storage, because `/mnt/kingston1tb` is host-exported NVMe-oF (MVP §1 L48), so its durable I/O/relay numbers are development evidence only |
| DEV-0 Real foundation | Empty core with zero plugins creates no RDMA/pinned resources (CT-TR-10). Raw S3 slices (CP-014/019/021/013/018/023) run with lb and storage as separate processes over local IPC owned-buffer transfer; no CP-015 needed. Full-stack fit includes buffer pools | Empty-host resource probe; local IPC restart recovery | Yes for the transport parts; the on-card XFS under the raw S3 slice sits on host-exported NVMe-oF, so DEV-0 storage results are labelled development-only (MVP §1 L48) |
| DEV-1 Developer environment | PDK/MCP show buffer/window/transfer identity, ranges, owners and completion/cancel/fence/reclaim ordering (PDE §5 L123); traces include device completion (MVP §20 L1534); development enable refuses outstanding DMA, disable fences | Diagnostic views and mode-transition tests | Yes |
| DEV-2 Reference plugin proof | CP-007/CP-008 use bounded streaming readers and `host.read_range` over typed buffers; RDMA-transparent rule holds (metadata-only hooks keep the payload path) | Real receipts/jobs through the public SDK | Yes |
| DEV-3 Parallel plugin work | CP-015 built in parallel at its M1/M2 scope: discovery, NIXL/UCX, DOCA RDMA, cuObject server, exposure modes, segmentation; CP-011/CP-012 borrow buffers through leases | Contract changes rerun real consumers | Partly: single-card loopback over p0↔p1 and host↔card verbs exercise code paths, labelled "not remote RDMA" |
| DEV-4 Continuing qualification | Multi-card RDMA, peer admission, stale DMA after failover, fencing, exposure enforcement, fabric protection, BF4 profiles, expanding through M1-M3 (MVP §21 L1564) | Multi-card failure evidence per claim (PDE §8 L169) | No |
| M1 Minimal functional MVP | Local IPC and remote RDMA relay in both HTTPS directions; permits; compatibility profile and degraded reporting; actual-path reporting; combined BF3/BF4 single-node development; 3-4-node BF4 cluster; "TLS/SigV4 and local-capability/buffer validation" (MVP §21 L1571); multi-node BF4 profile proves qualified remote RDMA and independent protection domains (MVP §21 L1580). COV: "M1 local/remote profile" (COV L52), "M1 relay" (COV L115). Development-mode tests cover unsafe DMA pauses and production re-entry (ADMIN §9.5 L346); physical BF3/BF4 tests cover actual RDMA coverage, restart/drain and ownership collisions (CPD L183) | The CTs staged M1 in §10 (real-card and multi-card) | Combined single-node local IPC part on BF3 only; the BF4 combined profile, 1+N ingress, remote RDMA and independent protection domains need more hardware (MVP §21 L1580) |
| M2 Complete storage and security | Qualified direct cuObject/NIXL acceleration; EC fragment movement for DOCA 4+2; multi-descriptor and cross-namespace RDMA tests; direct-worker completion and failure tests; native buffer-lifetime tests; qualified RDMA-compatible plugins (brokered, native, remote) (MVP §21 L1572; COV L135; CPD L250); provider-SDK native exception/panic/fail-stop and DMA lifetime tests (MKT §16 L728); qualified native transport with actual RDMA/copy accounting (MKT §16 L731); multi-registration cuObject sequencing if qualified | The CTs staged M2 in §10 | No (qualified cuObject client on supported compute plus multi-card); server-side cuObject mechanics only, as development evidence (CT-TR-23) |
| M3 Production and scale | 8-64 nodes, rack ingress scale-out, Rubin clients, published whole-system benchmarks with measured copy/latency/throughput costs; BF3 development results reported separately (MVP §21 L1573) | Benchmarks and soak | No; fsp01 results may appear only in the separate BF3 development report |

**What fsp01 can and cannot prove for this seam** (brief §6 facts; all results labelled development evidence):

| Capability | fsp01 (BF3 B3220, DOCA 3.5.0098, fw 32.50.1002, kernel 6.8.0-1030-bluefield; D26) | Needs |
|---|---|---|
| Typed buffers, ledger, state machine, permit matcher, segmentation planner | Yes (unit and golden fixtures off card; on-card runs for real processes) | — |
| Empty-core no-RDMA/no-pinned check | Yes | — |
| Local IPC lb⇄storage, crash/restart, backpressure, forged-peer rejection | Yes | — |
| DOCA capability discovery and task limits | Yes; production pins remain an M0 matrix item | BF4 for production profile |
| NIXL/UCX Arm build, registration, completion, fence and cancellation mechanics | Development only over p0↔p1 port-to-port loopback (100G optics, no switch) or host↔card RDMA via SF `enp3s0f0s0` 192.168.98.2 ↔ host `enp1s0f0np0` 192.168.98.1. Prefer p0↔p1: the SF link also carries the NVMe-oF data disk (`nvme1 rdma traddr=192.168.98.1`), so RDMA tests on it contend with development storage I/O and their counters must be separated | Remote RDMA qualification needs ≥ 2 real cards and the qualified fabric; the x86 host is not an nv-stx card or failure domain (PDE §2 L41-L42) |
| Link layer | Ports are `LINK_TYPE=ETH`, so only RoCE paths exist; InfiniBand variants of cuObject Dynamic Connection transport (MVP §2 L64) cannot be exercised | A qualified fabric of the selected type |
| cuObject server | Prior lab evidence: `libcuobjserver` 2.0 ran on the card's Arm cores with a GPU-less verbs client; usable for server-side token, descriptor, segmentation and completion handling | Qualified cuObject client on its supported compute target, multi-card, M2 |
| Exposure granularity and peer enforcement | Probe as development evidence | BF4 qualification |
| kTLS/NIC TLS offload with registered windows | Probe on this kernel | BF4 kernel/firmware |
| 1+N ingress, failover, stale DMA after failover | No | Multi-node |
| Data disk | `/mnt/kingston1tb` is host-exported NVMe-oF over RDMA: development only, does not meet MVP §1 L48 | DPU-owned disks |

Card constraints that bind TR work: memlock ≈ 4 GB caps registered memory per process unless DEP raises it; no
hugepages; resident OVS, XLIO/VMA daemons and the DOCA telemetry pod may hold contexts or queues on the RDMA devices
(`mlx5_0..mlx5_3`); this is unverified and is confirmed read-only at M0 (SEAM-26 §3.28) before CP-015 receives
`Use`/`Allocate` delegations; CP-015 claims devices and queues only through the SEAM-26 ownership registry and
changes no OVS/eSwitch state; RDMA loopback
runs carry a `card-guard` heartbeat timeout and pull back only on a throttle signal (operator decision,
1 November 2026 (D25)); the card clock is unreliable after reboot, hence relative TTLs
(OD-TR-11).

## 10 Conformance tests

| ID | What | Level | Stage |
|---|---|---|---|
| CT-TR-01 | Buffer classes cannot convert without a provider call (compile-fail tests) | unit | M0 |
| CT-TR-02 | `ClientEgress` and relay producer reject `Unverified` buffers (compile-fail) | unit | M0 |
| CT-TR-03 | State machine property test: no path from InFlight or Quarantined to Cleared without Completed or Fenced; `owner_gen` strictly increases | unit | M0 |
| CT-TR-04 | Cancel, timeout, lease expiry, process death and token revocation never yield a reusable slot (model/loom test) | unit | M0 |
| CT-TR-05 | Window header v1 encode/decode; unknown version, unknown required flag, class code 0x0000 or outside the SEAM-02 payload-class family, oversize payload rejected | golden-fixture | M0 |
| CT-TR-06 | Descriptor v1 fixtures; overflow, out-of-range, wrong namespace/worker/generation rejected before any native call | golden-fixture | M0 |
| CT-TR-07 | Permit matcher against SEAM-08 permit fixtures: length, digest, gap, overlap, duplicate window, wrong exec gen, wrong exec stream, invalid `auth`, window-count-only cases | golden-fixture | M0 |
| CT-TR-08 | Segmentation planner: ≤ 1 GiB calls, ≤ 10 SG entries, registration limit, `RequiresMultiRegistration`, no size cap up to 10,000 × 5 GiB; since 0.2 also every entry ≤ `window`, exact contiguous coverage, `RangeOutsideDescriptor`, `InvalidLimits`, no qualified call across a registration boundary, and a plan that allocates nothing per segment | unit | M0 |
| CT-TR-09 | Selection table: strict rejects, compat reports degraded, local IPC never chosen as remote fallback, unknown reachability unavailable | unit | M0 |
| CT-TR-10 | Enabled empty core: no hugepages, pinned memory, RDMA queues or device contexts | real-card | DEV-0 |
| CT-TR-11 | Local IPC: forged local peer, mismatched `SO_PEERCRED`, replayed bind token, stale instance epoch rejected | real-card | DEV-0/M1 |
| CT-TR-12 | Local IPC crash/restart of either service during reads and staged writes: safe retirement, no early reuse, acknowledgments follow durability policy (MVP §18 L1317) | real-card | M1 |
| CT-TR-13 | Slow local storage: LB ingress memory stays within its bound | real-card | M1 |
| CT-TR-14 | Cross-namespace descriptor and forged scope rejected on local IPC and RDMA relay windows (MVP §18 L1305, L1317) | real-card / multi-card | M1 |
| CT-TR-15 | Development mode: entry refused with outstanding DMA; disable fences; debugger pause keeps buffers pinned (PDE §8 L166) | real-card | DEV-1 |
| CT-TR-16 | NIXL backend pinned explicitly; NIC counter delta covers payload bytes; API success alone fails the test | real-card (loopback, labelled) / multi-card | DEV-3 / M1 |
| CT-TR-17 | GET and PUT relay over RDMA in both directions with NIC/library counters (MVP §18 L1308) | multi-card | M1 |
| CT-TR-18 | Unreachable worker → alternative; strict rejects; compat uses TCP/mTLS with degraded metric | multi-card | M1 |
| CT-TR-19 | Invalid final signature/trailer: windows arrived but no publication; lost permit: staged only; uncertain permit: reconcile | multi-card | M1 |
| CT-TR-20 | Busiest LB member lost during GET, PUT validation, multipart completion and direct RDMA: no duplicate publication or unsafe DMA reuse (MVP §18 L1310) | multi-card | M1/M3 |
| CT-TR-21 | Stale DMA after failover, late completion after fence, reuse raced against late completions and stale capabilities (MVP §18 L1299) | multi-card | M1/M2 |
| CT-TR-22 | Exposure: peer access outside the granted range fails in hardware; overbroad registration rejected or staged | real-card (probe) / multi-card | M0/M2 |
| CT-TR-23 | cuObject server segmentation, descriptor offsets, token expiry and completion with a verbs client | real-card (development evidence) | DEV-3 |
| CT-TR-24 | Direct cuObject GET/PUT/UploadPart/range with a qualified client: success only after all transfers; worker validates PUT; oversize parts use HTTPS | multi-card | M2 |
| CT-TR-25 | No concurrent ops on one client buffer; overlapping retry waits for fence; no transport change after partial RDMA | multi-card | M2 |
| CT-TR-26 | Multi-descriptor and cross-namespace RDMA tests; direct-worker completion and failure tests (MVP §21 L1572) | multi-card | M2 |
| CT-TR-27 | Native failure injection: exception and panic produce bounded errors, no ABI unwind, no false completion, slot quarantined until fenced (MVP §18 L1333) | real-card | M2 |
| CT-TR-28 | Plugin profiles: range overreach, mismatched endpoint/profile, stale lease, completion/cancel races, memory reuse, direct-path gate bypass (MVP §18 L1333) | multi-card | M2 |
| CT-TR-29 | Compromised tenant worker cannot register foreign memory or DMA cross-namespace (MVP §18 L1299) | real-card / multi-card | M1/M2 |
| CT-TR-30 | Actual-path reports: one traffic class per leg, local IPC separated, no request IDs in labels, A→B pull reported by B (MVP §18 L1315) | real-card / multi-card | M1 |
| CT-TR-31 | Relay window held until kTLS/NIC offload send completes (when offload qualified) | real-card | M1 |
| CT-TR-32 | Namespace profile requiring encrypted fabric rejects a plaintext RDMA path; plaintext path is declared in capabilities | multi-card | M1/M2 |
| CT-TR-33 | Aggregate LB NIC/DRAM/TLS saturation and copy counts measured with backend numbers | multi-card | M3 |
| CT-TR-34 | nv-stx-kms host has no RDMA registrations or device contexts on the storage fabric | real-card | M1 |
| CT-TR-35 | Slow client, relay-buffer exhaustion, descriptor expiry, lost validation permit and cancellation on both relay directions: bounded backpressure, no unbounded buffering, staged-only on permit loss (MVP §18 L1308) | real-card (local IPC) / multi-card (RDMA) | M1 |
| CT-TR-36 | Typed buffer ownership and format/optional-envelope round trips across local IPC and RDMA relay; staged `Unverified` bytes never visible before the permit match (MVP §18 L1325; MKT §6 L231) | golden-fixture / real-card | M0 / M1 |
| CT-TR-37 | Malicious bucket fixtures cannot cross namespace/bucket grants, reuse foreign or stale handles or acquire unrestricted DMA (MKT §17 L744) | real-card / multi-card | M1 / M2 |
| CT-TR-38 | Quarantine, binding revocation and core ACLs hold on every accelerated read/write path; accelerated reads stay blocked while validation is required (MKT §17 L747, §7 L259; CPD L161) | multi-card | M2 |
| CT-TR-39 | Worker crash or cancellation cannot publish fenced outputs or reclaim live RDMA memory early (MKT §17 L748; CPD L257) | real-card | M1 |
| CT-TR-40 | Unsupported transport/protection combinations never report accelerated or confidential; actual RDMA/encryption/copy behaviour is reported (MKT §17 L753; NVI §6 L175) | real-card / multi-card | M1 / M2 |
| CT-TR-41 | Cross-namespace reassignment of pooled memory: stale capabilities fail, old contents cleared, active DMA cannot reach the reassigned allocation, exercised with real range/device enforcement (MKT §17 L757; FPC §8 L172; MVP §18 L1295) | multi-card | M2 |
| CT-TR-42 | Namespace creation allocates no registered-memory pool, VF or protection domain; idle-namespace overhead measured (MKT §17 L758; CPD L277) | real-card | M1 |
| CT-TR-43 | Same object names in two namespaces, forged prefixes, stale pooled request context and cleared resource reassignment across RDMA capabilities and relay windows (CONF §13.2 L499; MVP §18 L1250, L1305) | multi-card | M2 |
| CT-TR-44 | Development mode: unsafe DMA pause, disconnect and DMA cleanup, production re-entry requalification (ADMIN §9.5 L346; DIST §6 L155; COV §5 L136) | real-card | DEV-1 / M1 |
| CT-TR-45 | Inspection coverage reported per path (HTTP control, HTTPS plaintext, RDMA payload, local IPC, host memory); a required-inspection policy rejects an RDMA bypass (NVI §5 L154, §6 L175; CPD L178) | multi-card | M2 |
| CT-TR-46 | No schema lookup, form validation or registry lookup per object, chunk or transfer window (PCFG §7 L212; MVP §18 L1348, §20 L1524) | real-card (profiling) | M1 |
| CT-TR-47 | Network/storage latency and throughput with core absent, factory-dormant and enabled-empty (CPD L261) | real-card | DEV-0 |
| CT-TR-48 | Oversize part under each profile: HTTPS path, reason reported, part never capped, never counted as accelerated (INV-TR-44; MVP §8 L582) | unit / multi-card | M0 / M2 |
| CT-TR-49 | Selection admits every candidate including same-DPU local IPC; a non-admitted local peer is rejected before any window grant (MVP §12 L900) | unit / real-card | M0 / DEV-0 |
| CT-TR-50 | Loaned memfd regions: write-sealed before passing, borrower verifies seals, loaned slot retired not reused, held until explicit release across a peer crash | real-card | M1 (if loans enabled) |
| CT-TR-51 | Compatibility relay (§3.15), for lb-dialled (TL-01/TL-02) and storage-dialled (TL-03/TL-04) connections: rejected without negotiated `transport.tcp-compat`, with a missing or wrong ALPN, a replayed or foreign `PayloadChannelBind` token, a TLS peer identity different from the SEAM-08 session peer, or a `stream_id` of another namespace's stream; every accepted stream counts in the degraded-transport metric | real-card (protocol mechanics, development evidence) / multi-card | M1 |
| CT-TR-52 | Selection by the registered provider's kind and the `generic` profile (0.4; OD-TR-20, §3.19): step 4 reports each `RdmaKind`'s `TransportKind`; no provider registered is unavailable; under `generic` every TL-01..TL-04 without an admitted RDMA path uses the relay as `Use` (never `Degraded`), and an admitted RDMA path is refused with `ProfileBypassesRdma` while `accelerated-*` select it; `check_profile_config` refuses `generic` on a BlueField node and `compat-only`/`generic` beside an admitted RDMA provider, and accepts the paired cases | unit | M0 (D35) |
| CT-TR-53 | `RdmaLibfabric` end to end through the fabric provider (0.6; SEAM-10 §3.24; D35 item 4, off hardware, with mock backends and the real null fabric shim). A registration, and only a registration, sets `PathFacts.rdma_provider = Some(Libfabric)`; every refusal sets `None` (provider `tcp` or `sockets`, emulated or unknown write, no device, a null build, every backend refused, a fatal fault). With `Some`: `accelerated-strict` and `accelerated-compat` select `Use{RdmaLibfabric}`; `compat-only` and `generic` reject with `ProfileBypassesRdma`; `check_profile_config` refuses `generic` and `compat-only` with `BypassesAdmittedRdma` and accepts `accelerated-*`. With `None`: no profile selects `RdmaLibfabric`; `accelerated-strict` rejects (after one other worker); `accelerated-compat` degrades to the relay with a reason; `generic` uses the relay as its declared path. A NIXL-to-libfabric backend fallback still yields `RdmaLibfabric`, with the serving backend named in `BackendId`. End to end, the real null shim yields `None` | unit | M0 (D35) |
| CT-TR-54 | The broker constructor (§3.4 rule, 0.7), each refusal paired with an acceptance on the same slot: a `Cleared` slot with the next `owner_gen` mints, while a stale generation, and the first scope replayed after a full clear, are refused with the slot unchanged; a second mint on the now-`Owned` slot is refused; a slot in `Owned`, `Registered`, `InFlight`, `Quarantined`, `Completed`, `Fenced` or `Clearing` is refused, and the same slot after `LastReferenceReleased` → `Zeroed` mints; `len == capacity` mints and `capacity + 1` is refused; `view` returns exactly `len` bytes of a longer slot memory and refuses a shorter one; a minted buffer cannot be typed `Verified` (compile-fail). Since 0.9, rule (g), each refusal paired with an acceptance on the same buffer: `set_written` below `len` is refused while `n == len` and `n > len` are accepted; `capacity + 1` is refused while `capacity` (recorded at mint) is accepted; a view taken after `set_written` is bounded by the new `len`; `set_written` does not exist on a `Verified` buffer (compile-fail, paired with the `Unverified` call compiling) | unit | M0 |
| CT-TR-55 | The local IPC channel set (§3.13 "Channel set", 0.8), each refusal paired with an acceptance on the same set: K binds are accepted and the K+1th refused, then a bind is accepted again after one channel closes; a reused token is refused while a fresh one binds; an expired token is refused while an unexpired one binds; a token issued for another namespace is refused while the set's own binds; a `SO_PEERCRED` mismatch is refused while the matching peer binds; a stream's window on a second channel aborts that stream while interleaved streams on several channels keep working. The unit half runs over the pure ledger; the two-process throughput half is the T0 `mux-probe` | unit; generic-host (T0) | M0 / D36 |
| CT-TR-56 | The record verifier (§3.4 rule, 0.12), each refusal paired with an acceptance. A whole record whose CRC-32C equals the directory's seals `Verified`. On the same lease, each of these is refused with the buffer returned `Unverified`: a flipped byte, a wrong expected CRC, a length mismatch, a header disagreeing with the directory (record ID, security domain, length or representation), and a representation other than all-`none`. A refused kernel lease comes back unchanged and its drop zeroes the slot. `Blocks`: a sub-record window seals when its covering blocks match, and refuses when a covering block is flipped. A flipped byte in a block outside the window does not refuse it. A window ending on the record's partial last block seals at exactly `min((first + n) × bs, stored_length) − first × bs` bytes, and the same window padded to a full block is refused. No blocks, a zero block size, a block starting at or past `stored_length`, and an overflowing block number are each refused. Verify and narrow allocate nothing per window. A `compile_fail` doctest shows `Verified` cannot be built outside the crate (the crate-private `sealed_from`). Since 0.14 `seal_record`, `mint::mint` and `set_written` take a `&BufferSeal`, and a crate that cannot declare the seal cannot call them: SEAM-01 CT-WS-66's compile-fail doctests (D1-D11, each paired with a compiling twin; D10a-c and D11a/b reuse the twins of D1, D4 and D5) and transport's signature pin `ct_tr_56_every_sealed_entry_point_takes_a_buffer_seal`, with each case shown red under its weakening mutant (falsification recorded in SEAM-01 0.69's verification manifest). This replaces 0.12's SEAM-01 call-site scan (INV-TR-45) | unit | M0 (D36) |
| CT-TR-57 | Narrowing (§3.4 rule, 0.12). A range inside a `Verified` buffer narrows, and `view` returns exactly those bytes. Narrowing twice composes offsets. A range past the end, or one whose `start + len` overflows `u64`, is refused with the buffer unchanged. Class, scope, `owner_gen` and verification state are kept. A `compile_fail` doctest shows an `Unverified` buffer cannot be narrowed, so `set_written` can never widen a narrowed buffer. While a narrowed `VerifiedLease` is held, its slot is not free (another request's grant is refused with `TR_BACKPRESSURE`) and its bytes are intact. Once it is dropped, the slot is zeroed and granted again (INV-TR-46, INV-TR-13) | unit | M0 (D36) |
| CT-TR-58 | `PayloadChannelBind` v1 (§3.13 "Binding", 0.13), against the golden vectors `schemas/formats/fixtures/payload-channel-bind.v1/cases.tsv` written by the independent reference `tools/fixture-ref/payload_channel_bind.py`. Every valid vector decodes to its fields and re-encodes byte-exact; each refusal (short, trailing bytes, magic including the probe-local `NVPB`, unknown and zero `bind_version`, `frame_len`, non-zero reserved bytes, no window-header v1, all-zero namespace, all-zero token) is refused alone with its reason, and several defects at once report the first in the documented order; every reason has a vector. A decoded frame feeds `ChannelSet::bind`, which accepts its token for its namespace, while the same frame again (single use) and a frame naming another namespace are refused on the same set (INV-TR-28). `Debug` of a decoded frame never shows the token (OD-TR-05) | golden-fixture | M0 |
| CT-TR-59 | The caller's window duty (§3.4 rule (f), 0.13), in the reader that calls `into_verified` (X5-c4, `deny_a_shifted_window_that_verifies_is_refused` in nv-stx-object-io `pipeline/get_tests.rs`, #620). A store returns a window shifted by one block, forward or back and across a block boundary, with that window's own correct table CRCs, so `seal_record` alone would accept it. The reader refuses it before `into_verified` runs: the integrity failure (`WindowMismatch`, `IO_INTEGRITY_FAILURE`, never a verifier error), no byte sent, the lease released. This holds whether the shifted block holds other bytes or the very same bytes. The variant with `verified` equal to the planned window, but bytes, `first_block` and CRCs one block later: #620 shifts `verified` with the window, so #628 (merged a9699470) covers it with `deny_a_window_whose_blocks_disagree_with_its_verified_extent_is_refused`; `window_check` compares `first_block` and the count and refuses it. PRESERVE: the same request, unshifted, serves the exact bytes | unit | M0 (D36) |

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 WS | Crate layout, layering (rpc L1 < transport L2 < kernel L3), `unsafe` allowlist, feature flags | `nv-stx-transport` restricted `buffer::raw`; kernel module `resources` feature `buffers` (since 0.14 the kernel crate `nv-stx-kernel-buffers`, re-exported, and the confined seal crate `nv-stx-buffer-seal`, SEAM-01 0.69 CT-WS-66); no `nv-stx-transport` → `nv-stx-platform` edge (`ResourceOwnerRef` in `nv-stx-types`, OD-WS-20 (b)); OD-TR-01, OD-TR-17 |
| SEAM-02 DM | Identity and generation types; payload-class codes; capability codes; object ranges | `TenantId`, `NamespaceId`, `RequestId` (0x0016), `WorkerInstanceId` (0x004A, `FenceScope::Worker`), `ExecutionGeneration`, `OwnershipGeneration`, `CommitId`, `ObjectKey`, `InternalGenerationId`, `AdmissionRef`, `ConfigGeneration`, `ByteRange` (object ranges only; TR's slot-relative type is `BufferRange`); payload-class codes 0x0401-0x0404 (confidential 0x0480-0x04BF proposed); capability `compact_code` (§3.12) in negotiated capability lists (§5); TR's `TransportSelection` is distinct from DM `Selection<T>`; TR's process-local `BufferLeaseId` is not a DM kind and is distinct from KEY's `LeaseId` (0x0061) |
| SEAM-03 MD | Placement hints exclude raw RDMA descriptors and tokens | INV-TR-14 |
| SEAM-04 PF | Record checksums verified on received encoded records; class of a stored record; the CRC-32C implementation of the per-window check (OD-PF-02's `nv_stx_format::crc32c`, 0.10) | `Verified` minting; `local_ipc::channel::Crc32c` |
| SEAM-05 IO | Publication gated on permit match; completion ≠ durability | INV-TR-11, INV-TR-12 |
| SEAM-06 LK | Writer fence in descriptors; stale owners never publish or free | `writer_fence` |
| SEAM-07 S3 | cuObject headers (direction/encoding OD-S3-24), part limits, HTTPS path for oversize parts | INV-TR-18, INV-TR-44 |
| SEAM-08 RPC | Owns envelope, `Dispatch`/`Accepted`/`WindowGrant`/`WindowPosted`/`WindowReleased`/`StreamEnd`/`Completed` events, `PayloadChannelToken` (carried as `Accepted.payload_bind` on C1 and on C4 `StageProtected`/`FetchSource`, SEAM-08 §3.9, §3.23), execution credits and the `FinalValidationPermit` message (§3.14, OD-RPC-08, OD-RPC-12, OD-RPC-17); carries TR descriptors, `TransportPlan` and window grants as messages of `schemas/rpc/v1/exec.proto`; feature bits 2 `transport.local-loan` and 4 `transport.tcp-compat` gate TR loans and the compat relay | §3.7, §3.9, §3.10, §3.13, §3.15; OD-TR-03, OD-TR-17 |
| SEAM-10 FFI | Native adapter handles and status translation under CP-015; ABI v1 realisation of `ExactRangeWindow` (§3.8) | `DeviceTransferProvider` safety contract; `OwnerTag` (lease `owner_tag`, §3.6; OD-TR-18), `RegistrableMemory` (slot obligations in §3.18 `buffer::raw`), `QUIESCED` → `Completed`/`Fenced`/`Quarantined` mapping (SEAM-10 §3.9) |
| SEAM-11 TOP | Path costs, reachability, candidate sets; service-instance identity | `PathFacts`, `InstanceRef` (descriptor `worker_id`, `AdmittedPeer.peer_instance`, `FenceScope::Peer`) |
| SEAM-12 NET | RDMA fabric plane, listeners, local socket paths, MTU | Payload channel endpoints: 0x0022 `storage.payload.local`, 0x0023 `storage.xfer.compat` (ALPN `nvxfer/1`), fabric 0x0016/0x0024, client RDMA 0x0025 |
| SEAM-13 ID | mTLS sessions, service identity, admission results | `AdmittedPeer` (lease `endpoint`: `admission`, `admission_expiry`), INV-TR-26 |
| SEAM-14 AUZ | Scoped capabilities and policy generations behind leases | `ScopedCapability`; OD-TR-14 |
| SEAM-15 KEY | KMS uses PQ TLS, never TR | INV-TR-23 |
| SEAM-16 EXT | Plugin SDK native operations, processing profiles, hooks gating transfer authority | §3.16 |
| SEAM-17 MGT | `S/transport-profiles`, node `/accelerators` | `TransportCapabilityReport` |
| SEAM-18 TEL | Counters, traffic classes, traces, redaction; owns the single metric registry `schemas/telemetry/metrics.v1.toml` | `ActualPath`, `TrafficClass`, `TransferPurpose`, `ByteBasis`, `nvstx_transport_*` rows and `nvstx_lb_transport_fallback_total` (§3.17), INV-TR-32/33/43 |
| SEAM-19 DEP | Process model, memlock/hugepage limits, socket directories, supervision and unclean-exit handling | §8 budget |
| SEAM-20 ERR | Registers TR's `TR_*` codes in `schemas/errors/tr.v1.toml` and owns their kinds and retry classes (§3.6) | §6 |
| SEAM-21 ADM | Registered-memory and queue budgets, backpressure to `SlowDown` | §8 |
| SEAM-22 KMS | KMS cards stay off the payload fabric | INV-TR-23 |
| SEAM-23 CON | Distributes CP-015 artifacts; shows diagnostics | — |
| SEAM-24 BAK | Backup traversal uses encoded fetch; external backup/export is a traffic class, destination protocol is BAK | TL-03 purpose `Backup` |
| SEAM-25 BIL | Transfer counters are telemetry, never ledger evidence on their own | — |
| SEAM-26 NVP | RDMA device, PF/VF/SF and queue ownership (CP-015 is an enforcement point, SEAM-26 §3.8); transfer-grant containment; qualification matrix for "qualified" flags; lifecycle drain/fence | `RdmaDeviceReport.ownership` and `FenceScope::Device` as `nv_stx_types::ResourceOwnerRef` (SEAM-01 OD-WS-20 (b), SEAM-26 OD-NVP-19 (b)); `RevokeTransferGrants` (SEAM-26 §3.20: revoke, invalidate/fence, pins kept until fence, INV-TR-04); fsp01 device check before `Allocate` (SEAM-26 §3.28) |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-TR-01 | Where do the `TransferBroker`/`RegisteredBufferLease` traits live? | (a) types and traits in `nv-stx-transport`, kernel implements; (b) traits in `nv-stx-kernel` | Interim (M0 freeze, 6 November 2026): (a): keeps the kernel free of device types and lets CP-015 depend on `nv-stx-transport` without the kernel | M0 freeze with SEAM-01 |
| OD-TR-02 | Relay window size and credits | 256 KiB-16 MiB; 4-32 credits | Interim (M0 freeze, 6 November 2026): 1 MiB windows, 8 credits, 16 MiB max; tune from M0 relay measurements | M0 |
| OD-TR-03 | Permit stream digest algorithm (decided jointly with SEAM-08 OD-RPC-12, which owns the permit) | SHA-256, CRC64-NVME, BLAKE3, xxh3-128 | Closed (7 November 2026), closed at M0 by WP-M0-10 evidence, jointly with SEAM-08 OD-RPC-12: SHA-256 over decoded logical bytes in offset order, matching SEAM-08's default; the per-window CRC-32C stays a TR transport check (`local_ipc::channel::Crc32c` over SEAM-04 OD-PF-02's `nv_stx_format::crc32c`). On the fsp01 BF3 A78AE the worker's stream digest costs 0.75 ns per byte (SHA-256 1.34 GB/s per core, 1 MiB median 784.6 µs) and the window CRC-32C 0.07 ns per byte (`crc-fast` 14.4 GB/s per core, 1 MiB median 72.7 µs), both passing their known answers on the card. CRC64-NVME with session-only authenticity stays withdrawn because the permit must be authenticated and provable after session loss for reconcile (MVP §12 L954; SEAM-08 OD-RPC-08); BLAKE3 and xxh3-128 are not adopted. Single-card development evidence (D24); BF4 NOT_AVAILABLE (D8). | M0 with SEAM-08 |
| OD-TR-04 | Local IPC payload channel and loans; meaning of "namespace-private" (MVP §12 L934) when one SEAM-08 local session carries several namespaces (SEAM-08 OD-RPC-02) | single SEQPACKET socket; SEQPACKET control + one STREAM payload channel per session; SEQPACKET control + one STREAM payload channel per (session, namespace); shared-memory ring; (0.8) SEQPACKET control + 1..=K STREAM payload channels per (session, namespace) | Interim (M0 freeze, 6 November 2026): SEQPACKET control (SEAM-08) + 1..=K STREAM payload channels per (session, namespace), K = `payload_channels_max` (default 16), each serving one namespace, so no socket queue is shared between namespaces (§3.13 "Channel set"). Revised in 0.8 from the generic-host T0 measurement: one shared channel 3.2-11.9 GB/s, 16 split channels 68-86 GB/s. The BF3 measurement (WP-M0-13 task 1) is still owed, so the decision stays open. Sealed single-use memfd loans only after M1 qualification | M0 (channel), M1 (loans) |
| OD-TR-05 | Local peer authentication | `SO_PEERCRED` + distinct uids + bind token; mTLS over Unix socket | Interim (M0 freeze, 6 November 2026): `SO_PEERCRED` + distinct service uids + bind token from the authenticated control session; control-session identity proof per SEAM-13. (0.13) **Bed-only exception (XO ruling D-R3, 3 November 2026, WP-D0-16 P5-3c):** under the `bed-file-identity` feature, nv-stx-lb and nv-stx-storage run as one uid, not distinct service uids. nv-stx-lb `session::check_peer` requires the storage peer's uid to equal its own and admits no peer when its own uid is unmapped (fail closed); storage's acceptor mirrors it (D9-1b); production builds refuse to start the storage client until SEAM-19's service-account rule exists. The code is tagged `SEAM-09 OD-TR-05`. It is a development-bed deviation, not a production rule, and the default above is unchanged | M0 with SEAM-13 |
| OD-TR-06 | Remote exposure mechanism on BF3/BF4 | exact-range memory windows; per-range registration; brokered staging | Interim (M0 freeze, 6 November 2026): Exact-range mechanism the pinned stack enforces; else isolated registration; else brokered staging with reported copy cost | M0 qualification |
| OD-TR-07 | Production fabric protection | declared plaintext isolated fabric; qualified link encryption (candidates named in CONF §6 L308) | Interim (M0 freeze, 6 November 2026): Baseline profiles declare `PlaintextIsolatedFabric` explicitly; production BF4 profile choice after M0 qualification; no claim before evidence | M0/M1 |
| OD-TR-08 | Push vs pull for TL-03/TL-04 | holder pushes; worker pulls | Interim (M0 freeze, 6 November 2026): Push by the data holder (sender accounting); pull allowed when the provider requires, accounted at the completing receiver | M0 |
| OD-TR-09 | Small-payload inline threshold | 0; 4-64 KiB | 0 (disabled) until M1 measurements show setup cost matters | M1 |
| OD-TR-10 | cuObject mapping and the unavoidable supporting-protocol exceptions to the "DOCA, cuStorage, NIXL and RDMA exclusively" requirement (MVP §22 L1593) | (a) cuObject client-facing only, NIXL internal; (b) cuObject also internal. Exceptions to list: client HTTPS (MVP §1 L10), mTLS control RPC (MVP §12 L950), TiKV TCP/gRPC (MVP §6 L397), same-DPU local IPC (MVP §4 L296), explicit compatibility TCP/mTLS relay (MVP §12 L958), QUIC telemetry (MVP §1 L46) | **Closed 31 October 2026 (D13)**: (a) cuObject client-facing only, NIXL internal; cuStorage = cuObject; the exception list is recorded as the M0 resolution; interpretation, MVP text unchanged. Operator decision, 31 October 2026 (D13): "cuStorage" in the architecture means cuObject, and supporting protocols (ordinary TCP/TLS for control and management traffic) are allowed beside DOCA, cuObject, NIXL and RDMA. Same-DPU local IPC and the explicit compatibility TCP/mTLS relay carry payload, so they remain exceptions on their own [ARCH] citations (MVP §4 L296, §12 L958) and keep their selection, profile and reporting rules (INV-TR-08, INV-TR-09). The same ruling closes SEAM-10 OD-FFI-14 | M0; closed 31 October 2026 (operator decision, D13) |
| OD-TR-11 | Descriptor expiry clock | wall-clock deadline; relative TTL + local monotonic deadline | Interim (M0 freeze, 6 November 2026): Relative TTL: the dev card clock is unreliable and wall clocks are not a fencing primitive | M0 |
| OD-TR-12 | Where the native accelerator adapter runs (MVP §3 L166 lists an "adapter pool") | in-process in lb/storage; separate helper process | Interim (M0 freeze, 6 November 2026): In-process, one adapter instance per data-service process: trusted fast providers run inside qualified data-service processes (MKT §3 L74) and keeping device registration in the process that owns the memory avoids a cross-process lifetime hand-off [PROPOSED rationale]; separate helper only for the brokered plugin profile | M0 with SEAM-10/19 |
| OD-TR-13 | kTLS with registered relay windows | software TLS copy; kTLS; NIC TLS offload | Software TLS from the relay window (one counted copy) until kTLS/offload is qualified | M1 |
| OD-TR-14 | When ACL/policy/transport-profile changes affect in-flight transfers (MVP §13 L989) | per window; fixed interval; on generation change only | Interim (M0 freeze, 6 November 2026): Recheck at every window grant and at least every 5 s; on revocation, or when the stream's actual protection is no longer allowed, stop window grants, fence in flight, fail the request | M0 with SEAM-14 |
| OD-TR-15 | Does M1 include a direct cuObject (TL-05) prototype? MVP §1 L42 says the first MVP proves "the accelerated path on a small BF4 cluster", while §21 L1571 lists "local IPC and remote RDMA" for M1 and §21 L1572 lists "qualified direct cuObject/NIXL acceleration" for M2; COV L52/L115 say "M1 relay, M2 direct" | (a) "accelerated path" in M1 = backend RDMA relay only; (b) M1 also ships an unqualified cuObject prototype | Interim (M0 freeze, 6 November 2026): (a): it satisfies every cited line without claiming an unqualified accelerated client path; any earlier cuObject work is development evidence | M0 |
| OD-TR-16 | Oversize parts under `accelerated-strict`: MVP §8 L582 retains HTTPS for parts above one client registration, MVP §12 L958 says a profile that requires RDMA rejects unsupported paths | (a) serve the part over HTTPS, reported non-accelerated; (b) reject the part in strict profiles; (c) per-namespace choice | Interim (M0 freeze, 6 November 2026): (a): §8 L582 states the HTTPS path explicitly and preserves the full object-size contract; reporting keeps it from counting as accelerated (INV-TR-44) | M0 with SEAM-07 |
| OD-TR-17 | Crate placement of wire-carried TR types and broker dependencies under SEAM-01 layering (`nv-stx-rpc` L1 below `nv-stx-transport` L2; `ScopedCapability` in `nv-stx-auth` L2; SEAM-08 references `TransportKind`/`TransportPlan` as SEAM-09 types) | (a) wire schemas for descriptor, `TransportPlan`, `WindowGrant`, `TransportKind`, `FabricProtection` generated into `nv-stx-rpc`, semantic types in `nv-stx-transport`, broker capability as an associated type; (b) move these types to `nv-stx-types` (L0); (c) add same-layer edges transport → auth/identity in SEAM-01 | Interim (M0 freeze, 6 November 2026): (a): no layer violation, no new same-layer edge, and TR keeps semantic ownership. SEAM-08 has adopted (a) (SEAM-08 §3.2, §3.9): the wire messages, including later `WindowGrant`s, `StreamEnd` and `PayloadChannelToken`, are in `schemas/rpc/v1/exec.proto`; TR keeps no `schemas/rpc/` files of its own (its byte formats are in `schemas/formats/`) | M0 with SEAM-01 and SEAM-08 |
| OD-TR-18 | Owner tags across processes. §3.6 mints `owner_tag` per process, but SEAM-10 §3.16 (export envelope `owner_tag` "must equal the importing operation's owner tag") and §3.7 check 9 (peer loaded under the op's tag) make a NIXL write or read succeed only if the exporter's slot tag equals the importer's op tag, i.e. two independently minted tags | (a) tags stay per process; SEAM-10 checks the envelope tag against an expected exporter tag that the importer's broker takes from the authenticated `WindowGrant`/descriptor, and checks the op tag against local regions and the importer-local peer handle (SEAM-10 minor change before the ABI v1 freeze); (b) one tag per stream minted by the window granter with a per-process prefix and adopted by the sender's slot (fails when one source slot is pushed to several receivers, e.g. replica writes); (c) tags derived from shared scope fields (weaker: equal for every slot of one request) | Interim (M0 freeze, 6 November 2026): (a): keeps "strictly increasing, never reused" per broker and the per-slot ledger mapping, and still rejects a mismatched import | M0 with SEAM-10, before the ABI v1 freeze |
| OD-TR-19 | Where a `compat-only` profile is refused when a qualified, admitted RDMA path exists for TL-01..TL-04 (§3.2; MVP §12 L942): the per-request refusal `ProfileBypassesRdma` exists, but a profile that can only be refused should not be configurable for such a leg | (a) a configuration-time refusal in SEAM-17/PCFG, with the per-request refusal kept as defence in depth; (b) per-request refusal only; (c) silently serve RDMA under `compat-only` (rejected: it changes the transport the profile names) | **Closed in draft (2 November 2026, SEAM-09 0.5): (a).** The operator learns at configuration time, and no request is ever substituted (reviewed with nv-stx, 1 November 2026). TR supplies the check, `check_profile_config` (§3.3, since 0.4). It also refuses `generic` beside an admitted RDMA provider and on a non-`generic-host` node. SEAM-17 0.7 §3.20 "Transport profiles" (#284) calls it atomically against the node revision on both edges: setting a profile, scoped selection included, and `RemoteBulkTransport` provider admission. It refuses with `MGT_*` 16/17 (field errors, 422) or 18 (409), and with `MGT_VALIDATION_UNAVAILABLE` when the facts are unavailable. Scoped callers get no node details (INV-MGT-09). The per-request `ProfileBypassesRdma` stays as defence in depth. The route code is M1, and until it lands no configuration names `generic` (§3.19) | M0 with SEAM-17 |
| OD-TR-20 | Vendor-neutral RDMA transport (D35 item 4). The `TransportKind` codes 0x02 `RdmaNixl`, 0x03 `RdmaDoca` and 0x04 `CuObjectDirect` name NVIDIA mechanisms, and §3.3 step 4 hard-codes them, so a non-NVIDIA RDMA provider (for example NIXL over libfabric, or a verbs provider) has no kind to report and no selection step (lane nv-stx8's D35 boundary study, items M1 and M2) | (a) append generic `TransportKind` codes and make step 4 select the kind of the registered, admitted `RemoteBulkTransport`; (b) one generic `Rdma` kind, with the backend carried only in the reported `BackendId`; (c) keep the NVIDIA kinds and add a step-4 branch per new vendor | **Closed in draft (2 November 2026, SEAM-09 0.4, lane nv-stx8): (a).** Appended `RdmaVerbs` = 0x08 and `RdmaLibfabric` = 0x09; the registered internal-bulk provider is the closed `RdmaKind` {Nixl, Doca, Verbs, Libfabric}, and step 4 reports its kind (§3.3; `crates/nv-stx-transport/src/profile.rs`, CT-TR-52). The enum is `#[non_exhaustive]` and append-only, so 0x02-0x04 keep their meaning in `bluefield`. "No provider registered" means RDMA is unavailable, which leads to step 6 or 8. A new provider still pins its backend explicitly and fails closed when the active backend is not the selected one (§3.14) | Before any non-NVIDIA RDMA plugin (D35 item 4); closed in draft 2 November 2026 |
| OD-TR-21 | Kernel-sourced `RecordCheck` (0.13; #599 review). The record verifier's expected values (§3.4 rule (b)) reach `seal_record` through public kernel API (`HostLease::into_verified`, `RecordCheck`), so their provenance from the committed directory entry is the GET path's duty, proven by its tests, not a type guarantee. The `Blocks` values have the same gap one layer down. `VerifiedBlocks::from_table` is `pub` (SEAM-04 0.12, #620), so any code can build one, and the provenance of `check_block_size`, `first_block` and the block CRCs from the verified, prefix-CRC-protected table is a store-trust duty: only CP-014's range read builds them, after `verify_blocks` (INV-PF-50) | (a) caller duty plus tests, as today; (b) a kernel-sourced check: the kernel builds `RecordCheck` itself from the RecordDirectoryEntry it read under the authenticated manifest root (and, for `Blocks`, the record's block table), and `into_verified` accepts only that sealed value, so no caller can supply expected values (with SEAM-04, the `Blocks` values then come from a constructor only the store can call); (c) (a) for the existing GET path and (b) required of every new caller | (b): it makes rule (b) structural, as rules (a), (c) and (d) already are, and closes the gap before a second caller exists. Until it is decided, (a) holds and the object engine's GET path (X5-c3) stays the only caller | M1, and before any second caller of `into_verified` |

## 13 Change protocol

Changes to this seam follow the router skill `nv-stx-seams` and the guarding skill
`.claude/skills/nv-stx-seam-data-transport/SKILL.md`. Files that must change together:

1. This document (bump Version and add a Changelog line) and `crates/nv-stx-transport/src/lib.rs` `SEAM_VERSION`.
2. `crates/nv-stx-transport/**`, `crates/nv-stx-kernel/src/resources/buffers/**`, `crates/nv-stx-kernel-buffers/**`,
   `crates/nv-stx-buffer-seal/**`, `crates/nv-stx-kernel/src/buffer_seal_cases.rs` (the seal's compile-fail cases; all
   three since 0.14) and `providers/cp-015-nvidia-transport/**`
   for any type, state or rule change; every enforcement point keeps its `// SEAM-09 INV-TR-NN:` comment.
3. Schemas and golden fixtures: `schemas/formats/transport-window-header.v1.md`,
   `schemas/formats/payload-channel-bind.v1.md`, `schemas/config/transport-profile.v1.schema.json`, the TR rows of
   SEAM-18's `schemas/telemetry/metrics.v1.toml`, `schemas/errors/tr.v1.toml`. A wire change adds a new version
   file; v1 fixtures stay. A change to a TR-carrying wire message (`TransportPlan`/descriptor, `WindowGrant`,
   window events, `StreamEnd`, `PayloadChannelToken`) is made in SEAM-08's `schemas/rpc/v1/exec.proto` and its
   fixtures in `schemas/rpc/v1/fixtures/`. A change to the permit-matching rule also updates the SEAM-08 permit
   fixtures and SEAM-08 §3.14.
4. Real-card scenarios under `tests/scenarios/tr/` (SEAM-01 §3.19 `tests/scenarios/<seam-code>/`) for any behaviour change.
5. Neighbours in the same change when shared items move: SEAM-08 (carried messages, permit, event names, feature
   bits), SEAM-01 (layering, unsafe allowlist, kernel module), SEAM-02 (payload-class codes, capability codes,
   generation types, `RequestId`, `WorkerInstanceId`), SEAM-10 (provider safety contract, `OwnerTag`,
   `RegistrableMemory` slot obligations, `ExactRangeWindow` realisation), SEAM-11 (`InstanceRef`), SEAM-12
   (listeners 0x0022/0x0023, ALPN `nvxfer/1`), SEAM-16 (SDK native operations), SEAM-18 (metric rows and labels),
   SEAM-20 (error codes, kinds, retry classes), SEAM-21 (budget dimensions), SEAM-26 (device ownership,
   `ResourceOwnerRef`, `RevokeTransferGrants`).
6. Every `Cargo.toml` that declares `seams-owned` or `seams-consumed` containing `SEAM-09`.
7. IDs (INV-TR, OD-TR, CT-TR) are append-only; retired ones are marked "Retired".

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| RDMA for remote payloads and direct cuObject, local IPC on a shared DPU, HTTPS for standard clients | MVP §1 L10 |
| Kernel owns buffer/resource lifetimes | MVP §1 L12; §20 L1438 |
| Active RDMA capabilities keep exclusive namespace ownership | MVP §1 L40 |
| NVIDIA/RDMA for object movement, TCP/TLS for S3 and control | MVP §1 L46 |
| DOCA capability discovery and pinning; NIXL qualification; cuObject control/payload split | MVP §2 L58-L64 |
| cuObject server and client limits | MVP §2 L66-L68; NVI §2 L95 |
| NIXL success does not prove RDMA | MVP §2 L74; MKT §12 L614; CONF §6 L308 |
| Topology: LB→storage control and RDMA relay; storage RDMA movement; direct client RDMA | MVP §3 L86-L131 |
| Buffer capabilities not interchangeable across namespaces | MVP §3 L155 |
| LB responsibilities include local IPC or remote RDMA relay | MVP §3 L162 |
| Native adapter pool with namespace-scoped buffers | MVP §3 L166 |
| Empty core creates no RDMA/pinned resources | MVP §3 L189; ADMIN §1.2 L50; MKT §1 L31; CPD L39 |
| Same-process not required; combined development uses local IPC | MVP §3 L218, L224 |
| Whole-stack admission includes registered buffers and accelerator queues | MVP §3 L234 |
| Breakpoints do not stop NIC DMA | MVP §3 L252; DIST L63 |
| Drain/fence outstanding RDMA on authorisation expiry | MVP §3 L278 |
| Same contract for local and remote execution | MVP §4 L288 |
| Native ownership, failure contract, fail-stop fencing | MVP §4 L292 |
| Bounds before native calls; memory alive until drained | MVP §4 L294 |
| Distinct NIXL/cuObject/DOCA roles; no silent TCP fallback; local IPC not a fallback | MVP §4 L296 |
| Fresh worker process before namespace change; fence DMA | MVP §4 L312; PDE §5 L109; DIST §1 L19 |
| Trusted context derived from authenticated authority; reject unknown required capabilities | MVP §4 L333 |
| Typed buffers; DMA details in adapters; explicit plaintext RDMA capability | MVP §4 L337 |
| No mandatory copies for extension points | MVP §4 L343 |
| TiKV transport is a proposed exception; metadata off payload path | MVP §6 L397 |
| Pool infrastructure, scope grants; isolation table row for RDMA | MVP §6 L413-L421 |
| Separate PDs not proof; reuse sequence | MVP §6 L428 |
| Exact-range exposure, brokered fallback, no per-namespace pools | MVP §6 L430 |
| Clear buffers before new owner | MVP §6 L440 |
| Product-provider profile carries transport profile | MVP §6 L486 |
| cuObject path with same authorisation and durability | MVP §7 L514 |
| All entry points including RDMA obey lock checks; drain/fence RDMA before reclaim | MVP §7 L568-L570 |
| Call limits never become object limits; multi-registration sequencing | MVP §8 L582 |
| CP-015 receives bytes into broker-owned buffers; completion ≠ durability | MVP §9 L593 |
| Permit validation before publication | MVP §9 L596; §12 L954 |
| Nonowner fetches encoded chunks by RDMA | MVP §9 L605 |
| Whole-object gate before bytes escape | MVP §9 L607; MKT §8 L275 |
| Never expose unauthenticated decrypted bytes | MVP §9 L609 |
| Relay into LB private registered buffers; direct client transfer | MVP §9 L611 |
| Internal capability scope; token is not authorisation | MVP §9 L613 |
| At-rest encryption does not protect RDMA; HTTPS remains available | MVP §10 L647 |
| Object bytes never through KMS; KMS never on RDMA | MVP §10 L663, L682 |
| CP-015 implements the selected transport | MVP §12 L818 |
| No TLS/DMA state migration midstream | MVP §12 L832 |
| Direct cuObject bypasses proxies; control does not | MVP §12 L836 |
| Path scoring for relay and direct paths; unknown topology not free | MVP §12 L842 |
| Client RDMA routes survive independently | MVP §12 L846 |
| LB members hold bounded RDMA state; member loss rules | MVP §12 L852-L854 |
| RDMA reachability before rotation; shutdown ordering | MVP §12 L856, L860 |
| Buffers bound to endpoint/namespace policy | MVP §12 L866 |
| 0-RTT disabled on control endpoints | MVP §12 L868 |
| Only authorised workers own active RDMA capabilities | MVP §12 L872 |
| Remote control mTLS, local control authenticated local transport | MVP §12 L874 |
| Inspection does not cover direct RDMA | MVP §12 L876; NVI §5 L154 |
| Placement hints exclude RDMA descriptors | MVP §12 L882 |
| Encoded records shipped to offload worker; every RDMA peer admitted | MVP §12 L900 |
| Direct PUT scoring and destination before RDMA | MVP §12 L912 |
| Delivery path table | MVP §12 L922-L923 |
| Gateway split, success after all transfers, no RDMA proxying | MVP §12 L926 |
| Client registration lifetime, single worker, metadata fencing insufficient | MVP §12 L928 |
| Same-DPU local IPC rules | MVP §12 L934-L938 |
| NIXL for inter-DPU, cuObject for clients, transfer table | MVP §12 L942-L950 |
| Relay windows, credits, descriptor binding, no whole-object buffering | MVP §12 L952 |
| mTLS protects control only; kTLS qualification | MVP §12 L956 |
| Reachability check, compatibility profile, no silent fallback, inline threshold | MVP §12 L958 |
| No splice after bytes start; no overlapping client-descriptor retry | MVP §12 L971 |
| In-flight transfer revalidation | MVP §13 L989; MKT §6 L245 |
| Transport fallback profiles are audited versioned configuration | MVP §15 L1077 |
| Telemetry bounds, metrics, redaction, traffic classes, accounting point | MVP §16 L1085-L1129 |
| Rack publisher collects direct client RDMA | MVP §16 L1141 |
| Telemetry streams do not replace payload RDMA | MVP §16 L1187 |
| Budget formula, link ceilings, optimisation rules | MVP §18 L1214-L1236 |
| Correctness: no stale-buffer DMA | MVP §18 L1266 |
| Isolation and transport acceptance items | MVP §18 L1295-L1333 |
| Hardware matrix requalification | MVP §19 L1408 |
| Trusted data-path provider class; interface family | MVP §20 L1446, L1500 |
| RDMA-compatible plugin profiles and rules | MVP §20 L1515-L1526 |
| Debugging does not fabricate DMA completion | MVP §20 L1534 |
| Stage deliverables | MVP §21 L1560-L1584; PDE §7 L139-L153 |
| Follow-up 7 and 17 coverage | MVP §22 L1631, L1641 |
| Dependency exclusivity ("DOCA, cuStorage, NIXL and RDMA exclusively"), cuObject mapping and supporting-protocol exceptions resolved in M0 (OD-TR-10, closed by operator decision, 31 October 2026 (D13); interpretation, MVP text unchanged) | MVP §22 L1593; §23 L1682 |
| Decisions on budgets, scoped buffer/transfer API pinning, DMA cleanup qualification | MVP §23 L1678-L1690, L1756 |
| Management reporting of transport profiles; broker APIs only | ADMIN §9.3 L302 |
| Timeout is not DMA release; production readiness stays closed | ADMIN §9.5 L336, L342 |
| Kernel broker vs provider split | MKT §9 L429; §12 L596 |
| SDK host calls and native helpers | MKT §9 L401-L414, L440 |
| Buffer lifecycle states; registration ranges | MKT §12 L612 |
| Segmented transfers, plugins do not give HTTP clients RDMA | MKT §12 L614 |
| Process death is not DMA completion | MKT §5 L188 |
| Mocks never satisfy RDMA acceptance | MKT §11 L553 |
| CP-015 definition | CPD L155, L165; COV L115 |
| Native transfer authority brokered, never REST rkeys | CPD L202; COV L135 |
| Single card cannot prove remote RDMA; two real cards | PDE §2 L41-L45 |
| Development mode DMA rules | PDE §3 L58, L68; §5 L119, L123 |
| Three transfer capability classes; shared buffers adversarial | CONF §6 L296-L306 |
| Confidential reserved buffer classes | CONF §1.3 L65; §14 C1 L535 |
| NIXL OBJ accelerated hard error; no ambient credentials | NVI §2 L97 |
| Containment and fencing | NVI §5 L156 |
| Context-cache transfers via TransferBroker | FPC §5 L96 |
| `RegisteredBufferLease`/`TransferBroker` are greenfield contracts | CHECK L172-L173 |
| VM or single-card runs cannot qualify plugin integration, multi-card RDMA or independent failure domains | MVP §1 L22; §20 L1536; DIST §2.2 L73 |
| cuObject HTTP(S) control remains; clients must support the extension | MVP §2 L59 |
| cuFile/GDS optional client-side; client libraries on compute targets | MVP §2 L61; NVI §2 L97 |
| Development vs production profile | MVP §3 L224-L225 |
| All entry points obey lock/fence checks; stale owners never publish | MVP §7 L568-L570 |
| Relay with fabric confidentiality; identical direct-path semantics; shared gateway scope | MVP §9 L611 |
| Write order: transform/stage before permit; core-owned bounded buffers; unverified bytes non-public | MVP §9 L594-L596; MKT §6 L231-L232 |
| CP-015 supplies hardware operations for selected transforms; native transforms borrow buffers | MVP §10 L617; §20 L1495 |
| TLS/auth independent of transforms; KMS PQ does not upgrade RDMA fabric | MVP §10 L631, L730; CONF §1 L19 |
| Established stream stays with its worker | MVP §12 L870 |
| Colocated execution avoids relay | MVP §12 L922 |
| cuObject SDK qualification items | MVP §12 L926 |
| Locality/rack measurements; HTTPS vs direct split; external edges; completed-payload counting | MVP §16 L1101-L1103, L1119, L1127, L1165 |
| Benchmarks for direct RDMA, batched metadata, pooled TLS | MVP §18 L1233 |
| Isolation axis; typed buffer ownership checks; schema work outside RDMA path; reserved transfer-fencing suite | MVP §18 L1250, L1325, L1348, L1352 |
| Rubin clients; BMC never carries payload; embedded DPU bounds; BF3 vs BF4 claims | MVP §19 L1370, L1386, L1394, L1404, L1408 |
| Kernel enforces transport profile; CP-012/CP-015 ownership; reject unsafe-DMA APIs | MVP §20 L1437, L1472, L1503 |
| Off-card tests do not qualify; context-cache payloads; confidential admits transfer path | MVP §20 L1526, L1550, L1552 |
| Handoff includes RDMA contracts | MVP §21 L1578 |
| Qualify internal RDMA transport/security; pin delivery profiles; truthful coverage; DMA fencing preserved | MVP §23 L1684, L1740, L1748 |
| No IdP round trip per chunk/transfer; installation status shows actual transport | ADMIN §3.1 L128; §5 L169 |
| Cancellation never reclaims live buffers; raw buffers behind capabilities; dev DMA pause tests | ADMIN §9.3 L299; §9.4 L324; §9.5 L346 |
| Payloads never in JSON; internal typed APIs tested | ADMIN §9.6 L352; §10 L376; MKT §9 L388, L469; FUTURE-AI-DATA-CENTER-PLAN §7 L103 |
| Adapter families are proposed contracts; vendor claims do not transfer; anchors not SKU proof | MKT intro L15, §2 L68; CPD intro L15; CHECK L37 |
| No raw RDMA authority over REST or settings/broker messages | MKT intro L7; CPD intro L7; COV §1 L25; PCFG §3 L81, §5 L101 |
| Plugin fast path, hook windows, inspection placement | MKT §1 L52; §6 L192-L243; §12 L601-L606 |
| Policy before payload authorisation; accelerated reads blocked during validation; outputs dependency policy | MKT §2 L63; §7 L259; §8 L269 |
| Tenant approval grants no device access; unsafe/FFI audit; advisors; vendor software; connectors | MKT §3 L82; §5 L180; §9 L449-L473 |
| Native workers' mapped buffers; pooling without content reuse; unloading | MKT §14 L675-L677; §16 L714 |
| Acceptance suites | MKT §16 L728-L731; §17 L744-L764; CPD L161, L178, L183, L250, L257, L261, L277; NVI §6 L175; FPC §8 L164-L172 |
| Privilege classes; native execution not zero-copy | DIST §1 L21 |
| NIXL OBJ profiles; cuObject server bounded calls | CHECK L202-L212; NVI §2 L95-L97 |
| Confidential-layer transfer rules | CONF §1.2 L50-L54; §3.4 L136-L138; §5 L165-L192; §5.7 L262-L276; §6 L310; §7 L314; §9.1 L353; §10 L369; §13.2 L499; §14 L557, L599, L607 |
| Cache hits and descriptors never grant access | NVI §2 L107; §5 L156 |
| Generic jobs never issue raw RDMA operations; lazy allocation and fencing | FPC §7 L152; FUTURE-FEATURES L206 |
| GPU-aware transfer vs CUDA kernels | FUTURE-AI-DATA-CENTER-PLAN §10 L153 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-09/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Verification pass (still draft 0.1): permit message deferred to SEAM-08 §3.14 and OD-TR-03 aligned with OD-RPC-08/12; control-event names aligned with SEAM-08 (`WindowPosted`, `WindowReleased`, `WindowGrant`; no clash with execution `CreditGrant`); buffer class codes and `OwnershipGeneration` taken from SEAM-02; kernel module and unsafe module aligned with SEAM-01; selection now admits local candidates and selects `CuObjectDirect` for TL-05; descriptor binds the exact object key; invented cuObject header and NIXL details replaced by "qualify in M0"; stage table made explicit about fsp01 limits; coverage rows, INV-TR-36..44, CT-TR-35..50 and OD-TR-15..17 added |
| 0.1 | 31 October 2026 | Cross-seam audit fixes: `OwnerScope.request` is SEAM-02 `RequestId` (0x0016), also in the descriptor; lease field `owner_tag` (SEAM-10 `OwnerTag`) with OD-TR-18 for cross-process tag equality; `buffer::raw` states the SEAM-10 `RegistrableMemory` obligations and CP-015 `native_mem.rs` is listed; §3.8 rule for `ExactRangeWindow` on SEAM-10 ABI v1; §11 SEAM-10 shared types; `Selection` renamed `TransportSelection`; slot-relative `BufferRange` replaces the misused `ByteRange`; §3.18 permit module lists `StreamDigester`/`StreamSummary`/`match_permit`; §5 reservation uses payload-class codes 0x0480-0x04BF; §6 adds `transport.inspection_not_covered` and confirms SEAM-20 failpoints; scenarios move to `tests/scenarios/tr/`; CP-020 publisher is the separate `nv-stx-provider@cp-020` process fed through the node collector |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: lease ID renamed `BufferLeaseId` (process-local, not KEY's `LeaseId`); `FenceScope` uses `InstanceRef`, `WorkerInstanceId` and `ResourceOwnerRef`, descriptor `worker_id` and `EndpointBinding.peer_instance` use `InstanceRef`; negotiated capabilities are SEAM-02 `compact_code` lists; §6 uses SEAM-20 `TR_*` codes with SEAM-20 Kind and RetryClass columns, remaining dotted names replaced; TR-carrying wire messages live in SEAM-08 `schemas/rpc/v1/exec.proto`, `PayloadChannelBind` moves to `schemas/formats/payload-channel-bind.v1.md` (OD-TR-17 text updated); §3.15 compat relay defined (ALPN `nvxfer/1`, SEAM-12 listener 0x0023, `PayloadChannelBind` first frame, one namespace per connection, SEAM-08 feature bit 4); permit field list adds `content_md5` and `checksums`; metric rows go to SEAM-18 `metrics.v1.yaml` with `transport`/`purpose`/`basis` labels and fallback mapped to `nvstx_lb_transport_fallback_total`; `RdmaDeviceReport.ownership` is `nv_stx_types::ResourceOwnerRef` (OD-WS-20 (b)), CP-015 consumes SEAM-26 as an ownership enforcement point; fsp01 XLIO/VMA/DTS device use marked unverified until the M0 read-only check; console/verifier names marked as product-owner decision; CT-TR-51 added |
| 0.1 | 31 October 2026 | Cross-seam adjudication (compat-relay binding): §3.15 names the SEAM-08 streams that carry `Accepted.payload_bind` (C1 for TL-01/TL-02, C4 `StageProtected` for TL-04, C4 `FetchSource` for TL-03); SEAM-08 now issues the token on compat streams; CT-TR-51 covers storage-dialled connections; no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): lease field `endpoint` typed `AdmittedPeer` (formerly `EndpointBinding`, a name reserved for SEAM-02's `(EndpointId, EndpointGeneration)` pair), the same type `DeviceTransferProvider::open_peer` takes; declared in `src/lease.rs` (§3.6, §3.18, §11) |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: compat-relay `PayloadChannelToken` binding sourced per leg from SEAM-08 C1/C4 `Accepted.payload_bind` (§3.15, CT-TR-51, §11); lease `endpoint` type renamed `AdmittedPeer` (§3.6, §3.18, §11); no OD changed |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; OD-TR-10 closed by operator decision, 31 October 2026 (D13): option (a), cuObject client-facing only and NIXL internal, "cuStorage" means cuObject, and the supporting-protocol exception list is recorded as the M0 resolution (interpretation, MVP §22 L1593 text unchanged; same ruling closes SEAM-10 OD-FFI-14); §9 M0 row moves the mapping from the feasibility list into the frozen contract; §14 trace row added for MVP §22 L1593 and §23 L1682; no ID renumbered; version stays 0.1 (pre-freeze draft) |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): DOCA/firmware/kernel facts in §3 and the §9 capability table name the D26 pin (DOCA 3.5.0098, firmware 32.50.1002, kernel 6.8.0-1030-bluefield); RDMA loopback runs follow D25 (`card-guard` heartbeat, throttle-signal pull-back); version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | WP-M0-13 PR 5 (lane nv-stx8; nv-stx reviewing). §3.12: the segmentation planner's types are completed: `SegmentPlan` and `ServerCall` (a constant-size plan iterated lazily, so nothing is allocated per segment), the meaning of `window` (the server-side buffer window one scatter/gather entry addresses), `SegmentError::InvalidLimits` with the enum `#[non_exhaustive]`, the check order, registration tiling from `descriptor.start` when multi-registration is qualified, and `SegmentLimits::CUOBJECT_SERVER_2_0_0`; all [PROPOSED] inside the [ARCH] planner rules. §3.9 and §3.12 tell the relay window (`window_size`, TL-01..TL-04) from the planner's server buffer `window` (TL-05). CT-TR-08 names the new checks. §3.2 `compat-only` row: the per-request refusal (`ProfileBypassesRdma`, never a substitution) is recorded as reviewed with nv-stx, and new OD-TR-19 asks SEAM-17/PCFG for the configuration-time refusal. `SEAM_VERSION` 0.2 |
| 0.3 | 2 November 2026 | D35 contract PR (a), lane nv-stx. Operator directive D35 adds the `generic-host` deployment profile beside `bluefield`. This version applies the XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026 (MVP §24). D35.2 is still pending, so `generic-host` is for development and test only. The new §3.19 lists how each BlueField-only statement of this seam reads in `generic-host`, and it defines the `generic` transport profile [PROPOSED, D35 item 2]. In that profile the §3.15 TCP/mTLS relay is the declared path: it is reported `CompatTlsTcp`/`TlsStream` and is not counted as degraded. Local IPC is used only for a same-node worker, and clients use HTTPS only. `generic` is refused where an admitted RDMA path exists, and it ships only after the OD-TR-19 configuration-time refusal exists (XO ruling R-J). INV-TR-09 gains a same-line marker: in `generic-host`, "same-DPU" means "same node". One ID is added: OD-TR-20, on vendor-neutral RDMA transport kinds and a provider-driven selection step 4. No INV or CT is added, and no ID is renumbered or retired. No `bluefield` rule is relaxed. The rules tagged D35 item 2 are not implemented yet; the `SEAM_VERSION` constant and the catalogue are stamped by the lead |
| 0.4 | 2 November 2026 | D35 study R14 (lane nv-stx8, SEAM-09 owner), stacked on 0.3 (#260); held for review. Selection follows the registered provider's kind: `TransportKind` appends `RdmaVerbs` 0x08 and `RdmaLibfabric` 0x09, `PathFacts` carries the registered internal-bulk provider (`RdmaKind`) and whether a cuObject server is registered, and §3.3 step 4 reports the provider's kind; no provider registered is unavailable. OD-TR-20 closed in draft (a). The `generic` profile gets its code (`TransportProfileId::Generic`, `RemoteBulkPolicy::RelayBaseline`) and a §3.2 row: the relay is the declared `Use`, never `Degraded`; an admitted RDMA path is refused with `ProfileBypassesRdma`. `check_profile_config` supplies OD-TR-19's configuration-time refusal for SEAM-17/PCFG to call; R-J holds until that wiring exists. CT-TR-52 added. §3.19 rows updated. `SEAM_VERSION` 0.4, and the document's §3.2, §3.18 and §5 version literals, which 0.3 left at 0.2, now read 0.4. No INV is added, and no ID is renumbered or retired; no `bluefield` rule is relaxed |
| 0.5 | 2 November 2026 | OD-TR-19 closed in draft as (a) (lane nv-stx8, SEAM-09 owner; agreed with nv-stx, the SEAM-17 owner; held for review). SEAM-17 0.7 §3.20 "Transport profiles" (#284) now specifies the configuration-time call of `check_profile_config` on both edges, so the decision's remaining half is in contract. Edited: the §3.3 note under `check_profile_config`, the §3.19 R-J precondition (contract in place, route code M1, `generic` still unconfigurable until it lands) and the §12 row. No code, CT or INV changes; `SEAM_VERSION` moves to 0.5 with the catalogue, the schema header and the skill |
| 0.6 | 2 November 2026 | D35 item 4, step 2 (lane nv-stx8, SEAM-09 owner; held for review; stacked on 0.5, #300, and on SEAM-10 0.5, #297). CT-TR-53 adds the `RdmaLibfabric` kind's end-to-end contract tests: the fabric provider's registration outcome is the only source of `PathFacts.rdma_provider`. They run off hardware against mock backends and the real null fabric shim, so the EFA session later has to prove only the real transport. The NIXL-first backend selection they exercise is SEAM-10 0.6 §3.24. No INV, OD or §3 rule changes. The §3.19 qualifier ("no NVIDIA RDMA provider") and the §3.14 provider rows stay in nv-stx's D35 item-4 follow-up. `SEAM_VERSION` moves to 0.6 with the catalogue, the schema header and the skill |
| 0.7 | 2 November 2026 | The broker's sealed constructor (lane nv-stx8, SEAM-09 owner; requested by nv-stx for WP-D0-13 S1, D36, with nv-stx reviewing as consumer and confirming as SEAM-01 owner that `layers.toml` `"*/mint"` already restricts the feature to the kernel; held for review). A new §3.4 rule: Cargo feature `mint` exposes `mint::mint`, which yields only `Unverified` buffers, performs the `Allocate` transition itself from `Cleared` (INV-TR-05), needs the next `owner_gen` (INV-TR-31), bounds `len` by the capacity, and binds `len` to bytes already written for the owner. `TypedBuf::view` bounds every read by `len`. §3.18 lists `src/mint.rs`; CT-TR-54 tests each rule with a refusal paired with an acceptance. No INV or OD changes. `SEAM_VERSION` moves to 0.7 with the catalogue, the schema header and the skill |
| 0.8 | 2 November 2026 | Several local IPC payload channels per (session, namespace) (lane nv-stx8, SEAM-09 owner; the operator's D36 line-rate ruling of 17:3x and WP-D0-16 plan §5.2; nv-stx reviews as SEAM-08 and SEAM-01 owner; held for review). Measured on generic EC2 hosts (T0 `mux-probe`): one shared payload socket carried 3.2-11.9 GB/s, below the ≈ 11.9 GB/s of 95 % of 100 Gbit/s, while 16 split channels carried 68-86 GB/s. §3.13 "Sockets" now allows 1..=K channels (`payload_channels_max`, default 16, range 1-64), and a new "Channel set" row fixes one token per channel, the bind refusal beyond K, and one channel per stream. The OD-TR-04 default is revised and stays open, because the BF3 measurement is owed. CT-TR-55 is new. Code: `local_ipc::channels::ChannelSet`, a pure acceptor ledger. SEAM-08 is unchanged: its `Accepted.payload_bind` already covers opening a new channel. INV-TR-28 is unchanged. `SEAM_VERSION` moves to 0.8 with the catalogue, the schema header and the skill |
| 0.9 | 2 November 2026 | The kernel broker's write count (drafted by lane nv-stx6 for WP-D0-13 S1.2, the kernel host-memory buffer broker; nv-stx8, SEAM-09 owner and author of `mint`, ruled option (B) and reviews; nv-stx, WP-D0-13 owner, agreed; held for review). `mint` fixes `len` at the allocation, and §3.5 allows "fill" only in `Owned`, so a host buffer filled after the grant had no sealed way to state its length. §3.4 rule (g): `TypedBuf::<C, Unverified>::set_written(&mut self, n)` behind `mint` raises `len` monotonically up to the capacity `mint` recorded inside the buffer (`TypedBuf.capacity`, new); it refuses a decrease (`MintError::WrittenBelowLen`, new) or a value above the capacity, does not exist on `Verified`, and leaves class, scope and verification state alone. Rule (f) now says `len` is raised by (g); rule (g) states the kernel's duty to raise `len` only over bytes it wrote and why the INV-TR-05 clear keeps a wrong value from exposing another owner's bytes. CT-TR-54 gains the paired cases. No crate outside nv-stx-transport matches on `MintError` or builds a `TypedBuf`. No INV or OD changes. `SEAM_VERSION` moves to 0.9 with the catalogue, the schema header and the skill |
| 0.10 | 3 November 2026 | The transport's product CRC-32C (lane nv-stx8, SEAM-09 owner; D36; plan `PLANS/implementation/notes/D36-transport-product-crc32c.md`). SEAM-04 OD-PF-02's CRC32C is now implemented in `nv-stx-format` on `crc-fast` (#384), so the transport stops keeping its own: §3.18 names `local_ipc::channel::Crc32c`, the product `WindowCrc`, over `nv_stx_format::crc32c`, and `seams-consumed` gains SEAM-04 (the new L2 → L1 edge `nv-stx-transport` → `nv-stx-format`, no `[same-layer]` entry needed). The `WindowCrc` trait stays, for tests that inject a reference. §11's SEAM-04 row records the dependency. The CRC remains a per-window transport check only, never validation (OD-TR-03; SEAM-04 INV-PF-34). No wire format, INV, CT or OD changes. `SEAM_VERSION` moves to 0.10 with the catalogue, the schema header and the skill |
| 0.11 | 3 November 2026 | With SEAM-08 0.5 (lane nv-stx8, owner of both; WP-D0-16 P5-1; D36; plan `PLANS/implementation/notes/WP-D0-16-P5-gateway-walking-skeleton.md`; HELD). SEAM-08's `exec.proto` now exists and carries this seam's wire messages for the walking skeleton (OD-TR-17 (a)), and the header's schema row says which. §3.7 adds two [PROPOSED] readings. On `local_ipc` the `TransportPlan` carries no `TransferDescriptor`: every attribute it binds is a field of the same `Dispatch` or of `Accepted.exec`, the payload channel's bind token binds the namespace, and the window header carries the execution generation. The descriptor (plan field 9) is for remote legs. The execution generation and a Put's `CommitId` are minted at `Accepted`, never sent in `Dispatch` (SEAM-08 §3.5, OD-RPC-10). §3.11's PUT diagram is corrected to match, since it showed both in `Dispatch`. No wire byte format of this seam, INV, CT or OD changes. `SEAM_VERSION` moves to 0.11 with the catalogue and the `transport-window-header.v1.md` header |
| 0.12 | 4 November 2026 | The sealed record verifier and narrowing (drafted by lane nv-stx6 for D36 X5-c, the object engine GET path; nv-stx8, SEAM-09 owner, ruled the placement and set conditions (a)-(e), and reviews; nv-stx, X5 owner, reviews; plan `PLANS/implementation/notes/D36-X5-c-get-path-plan.md`). §3.4: `Verified` for a stored record is minted only by `verify::seal_record` (feature `mint`). The kernel calls it from `HostLease::into_verified` with the lease's own slot bytes. It checks the bytes against the committed RecordDirectoryEntry's CRC-32C, either the whole record or the block-level CRCs for a sub-record range (SEAM-05 OD-IO-21 (b)), and seals only the all-`none` representation. A mismatch returns the buffer `Unverified` for clearing or quarantine. It is named an integrity check, not authentication. This replaces the unbuildable "sealed `IntegrityVerifier` trait in nv-stx-format / nv-stx-object-io". A SEAM-01 sealed call-site row confines `seal_record`, `mint::mint` and `set_written` to the kernel's `resources::buffers`. `TypedBuf` gains `offset` and `narrow`. Narrowing is defined only on `Verified` buffers, so `set_written` can never widen a narrowed buffer (nv-stx8's review). It only shrinks and keeps class, scope and verification state, and the kernel's `VerifiedLease` holds the slot until it is dropped (INV-TR-13). Also from nv-stx8's review: the header-versus-directory agreement check runs inside `seal_record`, and a `Blocks` window ending on the partial last block is pinned. INV-TR-45/46, CT-TR-56/57. No wire byte format changes. `SEAM_VERSION` moves to 0.12 with the catalogue and the schema headers |
| 0.13 | 4 November 2026 | C1 of the WP-D0-16 P5-3d plan (lane nv-stx8, SEAM-09 owner; XO GO; HELD; plan `PLANS/implementation/notes/SEAM-09-0.13-c1.md`; nv-stx reviews as the D9-4 consumer). **(1) `PayloadChannelBind` v1 bytes** [PROPOSED]: the new `schemas/formats/payload-channel-bind.v1.md` fixes the first frame of a local IPC payload channel and of a compatibility-relay connection, which lb and storage had no shared bytes for (§3.13 and §3.15 "Binding"): 64 bytes, little-endian, magic `NVCB` (not the probe-local `NVPB`), `bind_version` 1, `frame_len` 64, `header_versions` (bit 0 = window-header v1 required, unknown bits ignored), 4 reserved zero bytes, the 16 raw `NamespaceId` bytes and the 32 token bytes, refused for the first failing check in a fixed order. v1 has no reply, and the acceptor closes a connection without a bind after 10 s, with the pending connections bounded. Nothing parsed a bind before (storage's `payload.sock` acceptor reads no byte), so nothing is realigned. Codec `nv_stx_transport::local_ipc::bind`; golden vectors from the independent reference `tools/fixture-ref/payload_channel_bind.py` (`--print`, `--check`); new CT-TR-58. §5: the bind's version field is `bind_version`; the seam-version row drops its stale "0.6" literal and names `seam-stamp` as the writer; the header row says which schemas exist. **(2) The error fragment `tr.v1.toml` is not in this version:** its registration (with two proposed codes for the local IPC refusals) needs the SEAM-20 owner and is split out for the XO's decision; §6 is unchanged. **(3) Owed owner text:** OD-TR-05 records XO ruling D-R3, the bed-only same-uid exception (nv-stx-lb `session::check_peer`, storage's acceptor); new OD-TR-21, the kernel-sourced `RecordCheck` value, default (b), decide by M1 and before a second caller of `into_verified` (#599 review); it also records that SEAM-04's `VerifiedBlocks::from_table` is `pub`, so the `Blocks` values' provenance is a store-trust duty. §3.4 rule (b) states the sources by range. The record facts and a whole record's CRC come from the committed directory entry. The `Blocks` values (`check_block_size`, `first_block`, CRCs) come only from `EncodedRecord.blocks` (SEAM-04 0.12 INV-PF-50), copied by CP-014 from the prefix-CRC-protected table after `verify_blocks`: the store's word (SEAM-05 OD-IO-21 (b)), anchored to the directory through the locator's prefix CRC. New §3.4 rule (f), the caller's window duty: before `into_verified` the reader checks that `verified`, `first_block` and the block count are exactly the covering window of the requested piece, because `seal_record` cannot detect a whole-block shift; a mismatch is `IO_INTEGRITY_FAILURE`. New CT-TR-59 for it. X5-c4 (#620, nv-stx6, SEAM-04 0.12, merged cd6e4bab) is the first product user of `CheckRange::Blocks` and carries `deny_a_shifted_window_that_verifies_is_refused`; #628 (merged a9699470) covers the `verified`-unchanged variant with `deny_a_window_whose_blocks_disagree_with_its_verified_extent_is_refused`. **(4) Lockstep:** the skill's version line and the registry README's §9 SEAM-09 list (OD-TR-21 only). The version stamps (Version row, catalogue, `SEAM_VERSION`, the SEAM-09 schema headers, the new `payload-channel-bind.v1.md` included) are derived by `cargo xtask seam-stamp` in the train's stamp PR (SEAM-01 0.57). No INV changed; no existing wire byte changed |
| 0.14 | 5 November 2026 | The sealed entry points move from a feature and a text scan to a confined seal crate (drafted by lane nv-stx6 with SEAM-01 0.69, #664 Revisions 10 and 11; the version is the XO's ruling Q2; nv-stx, SEAM-01 owner, agreed to the two crates). nv-stx8, SEAM-09 owner, asked for three things: confinement proven in both directions (`ct_ws_66_buffer_seal_and_broker_crate_are_confined` and the mutants M8, M9 and M8b), the limit stated in §3.4 beside INV-TR-45, and the move's verbatim diff with its sha256 (`evidence/runs/seam01-0.69-ct-ws-66-r10-20261105/move-lib.diff.raw`). Its review of Revision 10 then asked for the limit to name every legitimate wrapper, for compile-fail cases against a generic seal parameter, and for `extern crate` to be refused. **Why:** 0.12 put `verify::seal_record`, `mint::mint` and `TypedBuf::set_written` behind Cargo feature `mint` and relied on a SEAM-01 call-site scan, because feature unification compiled them into every crate of a kernel graph; two gate rounds found macro routes past that scan which rustc compiled. **Change** [PROPOSED]: each entry point takes `&nv_stx_buffer_seal::BufferSeal` (zero-sized, private field, `#[non_exhaustive]`, no `Clone`/`Copy`/`Default`, built only by `issue()`); the feature `mint` is removed. Only `nv-stx-transport` and the kernel's broker crate `nv-stx-kernel-buffers` may declare the seal crate (SEAM-01 `[first-party] confined`, CT-WS-66), and rustc lets a crate name only what it declares. The broker crate is the former `nv-stx-kernel::resources::buffers` module, moved unchanged except for its four seal arguments and re-exported whole at the same path. These places say so: §2 (the kernel broker row), §3.4 (the broker constructor, rule (g), the record verifier, and the new "Sealed entry points" paragraph with **the limit**, a review check), the §3.18 layout, INV-TR-45's enforcement sentence, CT-TR-56, the §11 SEAM-01 row and the owned paths. The limit has four parts:<br>- the broker crate's only public items that reach a sealed entry point are `HostPool::grant` (reaches `mint::mint`), `HostLease::write` and `HostLease::commit` (each reaches `set_written`) and `HostLease::into_verified` (reaches `seal_record`), and a new one needs SEAM-09 owner review;<br>- apart from the three entry points themselves, no public item of either holder takes, returns or stores a `BufferSeal`, and neither re-exports `issue`, `BufferSeal` or the seal crate, or `#[macro_export]`s a macro that issues a seal;<br>- `unsafe` code can produce the zero-sized seal by type inference in a crate declaring the transport, or through a generic item an allowlisted crate exports (a `&T` or a `T` for any `T` out of nothing), so every new allowlisted module, whatever its dependencies, needs SEAM-01 owner review and none exports such an item;<br>- SEAM-01's check-deps refuses the seal crate on any other edge in each package's dependency list in `cargo metadata`, under a root alias key or by name in any other package's code, and refuses a first-party build script outside its allowlist; a third-party macro that writes the name, a flag set outside the manifests (the environment or `.cargo/config.toml`, a `--extern` rename included), and a non-`.rs` `include!` or `#[path]` file, a `#[path]` to a file outside the package, a file under a directory the source walk skips (`build`, `target`, `node_modules`, `.git`, `.nv-stx-dev`), and `fuzz/`'s sources and dependency edges are checked only by review.<br>INV-TR-45, CT-TR-54 and CT-TR-56 keep their IDs. CT-TR-56 adds transport's signature pin `ct_tr_56_every_sealed_entry_point_takes_a_buffer_seal`, the kernel doctests D10a-c (`&()` as the seal, E0308) catch an entry point whose seal parameter turns generic, and D11a/b (`seal_record` and `set_written` with no seal, E0061) catch one whose seal parameter is dropped; the CT-TR-56 row cites the doctests as D1-D11. No [ARCH] statement changed (the broker stays kernel-owned: a kernel crate the kernel re-exports, MKT §12 L596, FPC §5 L96); no ID or OD was added or retired |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 15 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | OD-TR-03 closed at M0 at its default, SHA-256 over decoded logical bytes, jointly with SEAM-08 OD-RPC-12, by WP-M0-10 evidence on the fsp01 BF3 (lane nv-stx7; `m0-crypto-bench-1`, #982); the per-window CRC-32C stays a TR transport check and inherits SEAM-04 OD-PF-02's open card-differential run; BF4 NOT_AVAILABLE; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | Contracts follow merged code; clarified in place at 1.0, [PROPOSED]. §3.9 pilot deviation for the local IPC GET: window bytes travel inline in the `WindowPosted` `EVENT` under SEAM-08 §3.3's second frame-bound exception; nv-stx-lb plans `window_size` 262,144 and each window is posted against the stream's 16 event credits (the plan's `initial_window_credits` is 4 and unused by a GET); storage sends min(plan, min(agreed body bound, packet cap) − 64); PUT windows stay within 65,536-byte frames (#1137, 13873d3d1; XO approval of 7 November 2026, stage 1 of the lb analysis) |
| 1.0 | 8 November 2026 | §3.1 records the operator's q44 rulings of 7 November 2026 20:07 on the same-machine and PUT legs, each with what main does; clarified in place at 1.0. R-D (TL-01): on a same-machine hop nv-stx-lb neither recomputes storage's window CRC-32C nor zero-fills each packet, and a cross-machine hop keeps the check (on main: #1149, d3e4e7d07; #1128). R-F (TL-02): one SHA-256 per PUT byte; the lb hashes only payloads the signature covers, and an unsigned PutObject's permit carries a CRC-32C under SEAM-08 bit 18 (on main: #1115, d7bb3a509). R-E (TL-01/TL-02): the local shared-memory channel is to become the default same-machine data path with the inline path as fallback until proven; not on main (the relay is unmerged; evidence #1246). R-C (kTLS) is SEAM-12's row |
| 1.0 | 9 November 2026 | Merged #1393 (R-E K1; SEAM-09 owner nv-stx8's ruling of 8 November 2026): §3.5 "Read into the relay slot as built". `HostPool::over_slots` builds a kernel ledger over a session's relay slots, which storage builds only on 1 MiB sessions. `grant_slot` leases the slot the lb names, and `VerifiedLease::hand_off` gives it to the lb unzeroed as `HandedOff`, which the pool never writes, clears or grants until the lb's next grant. INV-TR-05 still holds: the slot goes back to the same namespace with its bytes, or to another owner only after `Clearing` → `Zeroed`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. The header's schemas row, §3.17, §11's SEAM-18 row and §13 name SEAM-18's `schemas/telemetry/metrics.v1.toml`; history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
