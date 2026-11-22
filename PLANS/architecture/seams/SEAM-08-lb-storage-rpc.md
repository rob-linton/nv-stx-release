# SEAM-08 nv-stx-lb ⇄ nv-stx-storage control RPC

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-08 / lb-storage-rpc / RPC |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 31 October 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-lb-storage-rpc/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-lb** (RPC client: selects the execution worker, mints and attaches scoped capabilities, owns relay windows, issues final-validation permits, consumes load reports and placement hints). **nv-stx-storage** (RPC server: execution worker, host of the CP-019 metadata adapter endpoint, load-report producer, both ends of storage-to-storage protection and source-fetch messages). **nv-stx-agent** with its built-in management host (supervises both roles, delivers the configuration generations this seam pins, triggers drain; never on the request path). **nv-stx-verifier** (issues the signed scoped admission results that session authentication checks; never per request). **nv-stx-kms** (indirect only: key availability and key-cache readiness feed worker eligibility; it is never reached over, and no key material is carried by, this seam). **nv-stx-console** (distributes the signed core packages whose RPC versions must interoperate during rollout; no request-path role). **Extension host** (`crates/nv-stx-extension`, inside nv-stx-lb and nv-stx-storage) and **isolated plugin workers** (binding and runtime requirements feed eligibility; gates are enforced at the data-serving worker; plugin workers never speak this protocol). **nv-stxctl** (reads routing diagnostics and sets routing/transport configuration through SEAM-17). **nv-stx-plugin** and **pdk-mcp** (run real-card scenarios and named channel faults that exercise this seam through the PDK; never speak it directly). The service names `nv-stx-console` and `nv-stx-verifier` are a [PROPOSED] decision (named by product owner 31 Oct 2026); the architecture describes these services (MVP §3 L169; MVP §21 L1566) without naming them |
| Owning crates | `crates/nv-stx-rpc` (frame codec, envelope, message schemas, sans-I/O session state machine, feature registry, status codes) |
| Consuming crates/services | `services/nv-stx-lb` (route engine, exec client, meta client, load consumer), `services/nv-stx-storage` (exec server, meta server host, load producer, peer client and server), `crates/nv-stx-transport` (carries frames over Unix-domain and mTLS channels; payload windows), `crates/nv-stx-kernel` (capability minting/validation, guards), `crates/nv-stx-object-io` (write/read engine behind `Dispatch`), `crates/nv-stx-admission` (credits), `crates/nv-stx-telemetry` (trace context, metrics), `crates/nv-stx-topology` (worker identity, load model, CP-013 scorer trait), `providers/cp-013-placement`, `providers/cp-015-nvidia-transport`, `providers/cp-019-tikv-metadata`, `providers/cp-021-s3`, `crates/nv-stx-testkit` |
| Machine-readable schemas | `schemas/rpc/v1/envelope.proto`, `schemas/rpc/v1/exec.proto` (0.5: the walking-skeleton subset), `schemas/rpc/features.toml` (feature-bit registry), `schemas/rpc/v1/fixtures/` (golden frames), owned elsewhere: `schemas/errors/error-status.v1.proto` (SEAM-20 `ErrorStatus`), `schemas/rpc/md-lb-adapter.v1.proto` (SEAM-03 C2 logical messages), The permit is message `FinalValidationPermit` in `schemas/rpc/v1/exec.proto` |
| Planned schemas (created with the code that first needs them) | `schemas/rpc/v1/common.proto` (0.5: `InstanceRef`, shared by `envelope.proto` and `exec.proto`), (0.7: no `meta.proto`; the META bodies are `envelope.proto` members, §3.28), `schemas/rpc/v1/load.proto`, `schemas/rpc/v1/peer.proto`, `schemas/errors/rpc.v1.toml` (registered `RPC_*` codes, SEAM-20 registry fragment, §6.1), `schemas/errors/rpc-status.toml` (`RpcStatus` to SEAM-20 kind mapping, shared with ERR), `schemas/config/rpc.v1.schema.json` (tunables, shared with DEP) (all to be created), Imported, `schemas/records/pf-durability-receipt.v1.toml` (SEAM-04 `DurabilityReceipt` encoding carried in C4 `StageReceipt`) |
| Architecture sources | MVP §1 (L10, L34, L38); §3 (L106-L129, L155-L174, L218-L236, L258-L283); §4 (L288-L302, L333-L339); §6 (L387, L420-L500); §7 (L504, L511, L562-L570); §8 (L582); §9 (L590-L613); §11 (L756, L770, L776, L810); §12 (L816-L973); §15 (L1077); §16 (L1099, L1163); §17 (L1199); §18 (L1233-L1234, L1253, L1303-L1317, L1340, L1364); §19 (L1392, L1400); §20 (L1473, L1509, L1524); §21 (L1554-L1585, incl. L1566, L1576, L1582); §22 (L1600-L1641); §23 (L1678, L1684); CONF L11, §1.1-§1.4, §5-§5.2, §6, §12, §14, §15.4; MKT §2, §3, §5, §6, §9, §12, §16, §17; CPD L7, L76, L153-L161, L242-L244; COV L22, L33, L51-L52, L63, L91, L121; ADMIN L128, L214, L253, L301; PDE L35, L41-L45, L131, L139-L155 (L145-L149); DIST L123, L136; PCFG L93, L111; NVI §5 L152; CHECK L66, L86, L99; FPC L108; FUTURE-AI-DATA-CENTER-PLAN §3 L50, §6 L91-L97 |

## 1 Purpose and boundary

This seam is the control protocol between the two independently supervised data services. It lets any
`nv-stx-lb` member delegate any authenticated S3 request to any eligible `nv-stx-storage` execution worker,
over either the same-DPU local transport or the remote mutually authenticated transport, with identical
semantics. It also carries the storage-to-storage control messages that move protected records between nodes
and the control half of the placement-hint and load-report contracts.

Boundary rules:

- [ARCH] `nv-stx-lb` and `nv-stx-storage` are separate supervised services by default that share Rust libraries
  and versioned request/capability schemas; a same-process implementation is not required to support same-DPU
  deployment (MVP §3 L218). This seam is therefore always a real inter-process protocol, also on one card.
- [ARCH] Both services are built from common protocol/security libraries with independent entry points and
  versioned compatibility checks; local and remote execution sit behind the same request, validation and
  completion contract so development co-hosting cannot become a different object engine (MVP §4 L288).
- [ARCH] Administrative REST, S3, RPC/native provider contracts, telemetry streams and the local developer
  machine API remain distinct surfaces (CPD L7). This RPC is not reachable from the S3 or management listeners,
  carries no administrative CRUD, and the route engine is an internal algorithm behind versioned SDK/RPC
  interfaces, not an admin CRUD resource (CONF L11). [PROPOSED] Read-only routing explanations reach operators
  only through SEAM-17 `/routing-diagnostics` (ADMIN L301).

**What crosses this seam**

| # | Item | Direction |
|---|---|---|
| 1 | Session handshake: peer identity proof, protocol/schema version and feature negotiation, limits | both |
| 2 | Message envelope: IDs, namespace scope, deadline budget, trace context, required-feature bits | both |
| 3 | Normalized operation forwarding (`Dispatch`): SEAM-07 normalized operation (as `S3OperationWire`), SEAM-02 `ContextClaim`, SEAM-14 scoped capability, byte-exact original request evidence, pinned generations, target identity, transport plan | lb to storage |
| 4 | Execution credits (reserve, grant, decline, release) | lb to storage |
| 5 | Streaming request/response control: window posted/released events, progress, final-validation permit, completion | both |
| 6 | Cancellation, deadlines, GOAWAY/drain, liveness | both |
| 7 | Idempotency and reconciliation: route attempt, execution generation, commit ID, outcome query with fence | both |
| 8 | The SEAM-03 §3.16 CP-019 LB adapter operations: placement-hint query, invalidation stream (`routing.invalidate`, `limits.changed`), credential lookup, policy-state read, limits lookup, time-state read and the single write `AppendMeterCheckpoint` | lb to storage |
| 9 | Worker load reports (about 250 ms cadence) | storage to lb |
| 10 | Storage-to-storage control: stage protected record/fragment, stage receipt carrying SEAM-04 `DurabilityReceipt`s, source fetch, abandon, stage status | storage to storage |
| 11 | The worker-selection procedure the LB runs before dispatch (filter, candidates, estimate, band, reserve) and its decision record | lb (internal, recorded in `Dispatch`) |

**Explicit non-goals (owned elsewhere)**

| Topic | Owner |
|---|---|
| Payload bytes, registered memory, RDMA/NIXL/DOCA/cuObject mechanics, window lifetime and DMA fencing, local data channel, "no silent TCP fallback" enforcement | SEAM-09 TR |
| S3 HTTP/XML, SigV4, header bounds, the normalized operation type (`NormalizedOperation`), S3 error codes | SEAM-07 S3 |
| RequestContext, identity types, generation and fencing-token types | SEAM-02 DM |
| Metadata records, manifest pages, placement-hint record content, outbox format, CP-019 operation semantics | SEAM-03 MD |
| CP-019 broker access by nv-stx-agent and `nv-stx-provider@cp-023` (`InfraCatalog`/`AdminDomain`, metadata health): the protocol and its socket | SEAM-03 MD (protocol, OD-MD-09) on SEAM-12 NET `storage.broker.local` 0x0026 (OD-NET-23; path SEAM-19 DEP); not `nvrpc/1` (OD-RPC-18 default (b)) |
| Write/read/publication protocol semantics behind `Dispatch`, receipts' meaning, crash states | SEAM-05 IO |
| Writer locks, Object Lock, fencing counters, epochs | SEAM-06 LK |
| Scoped capability token format, issuance key, authorization evaluation | SEAM-14 AUZ |
| Worker/instance identity, rack tags, topology generations, CP-013 scoring policy, load-model meaning | SEAM-11 TOP |
| Listener addresses, ports, Unix socket paths as network endpoints | SEAM-12 NET (paths on disk: SEAM-19 DEP) |
| Certificates, mTLS identity, device admission, peer-role authorization data | SEAM-13 ID |
| Quota and admission policy, budget values, overload policy | SEAM-21 ADM |
| Error taxonomy and S3/HTTP mapping | SEAM-20 ERR |
| Plugin worker RPC (claim/heartbeat/checkpoint/complete/cancel, brokered handles, transfer/window leases; MKT §9 L336), hooks, receipts | SEAM-16 EXT |
| Trace context format, metric names, audit events, 1 Hz/30 Hz telemetry (which is a separate contract from load reports) | SEAM-18 TEL |
| KMS wire protocol and leases | SEAM-15 KEY |
| Management API that configures this seam's tunables | SEAM-17 MGT |
| Metering evidence content | SEAM-25 BIL; nv-stx-lb counter checkpoints cross C2 `AppendMeterCheckpoint` as opaque encoded parts (SEAM-03 §3.16, OD-MD-22; SEAM-25 OD-BIL-02) |

```mermaid
flowchart LR
  C[S3 client]
  subgraph DPU_A[Same DPU]
    LB[nv-stx-lb]
    SL[nv-stx-storage local]
  end
  SR[nv-stx-storage remote]
  SP[nv-stx-storage peer]
  AG[nv-stx-agent]
  V[nv-stx-verifier]
  C -->|"TLS via HAProxy TCP round robin"| LB
  LB -->|"C1 exec, C2 meta (local UDS)"| SL
  LB -->|"C1 exec, C2 meta (mTLS RPC)"| SR
  SL -->|"C3 load reports"| LB
  SR -->|"C3 load reports"| LB
  SR <-->|"C4 peer: stage, receipt, fetch (mTLS)"| SP
  LB -.-|"payload windows (SEAM-09)"| SR
  SR -.-|"encoded records (SEAM-09)"| SP
  AG -.-|"supervision, config generations, drain (SEAM-17/19)"| LB
  AG -.-|"supervision, config generations, drain"| SR
  V -.-|"signed admission results (SEAM-13)"| LB
  V -.-|"signed admission results"| SR
```

## 2 Parties and responsibilities

The Basis column tags each row; a row's cells restate rules whose full citations are in §3-§7.

| Party | Role on this seam | Must | Must not | Basis |
|---|---|---|---|---|
| `nv-stx-lb` | Client of exec, meta and load services | Derive namespace context from authenticated authority per request; run the selection procedure; reserve credits before dispatch; attach a capability bound to the chosen worker; preserve original request bytes; issue final-validation permits only after full validation; reconcile uncertain outcomes; honour drain | Hold durable authority; keep sticky affinity; forward through chains; distribute client secret keys or SigV4 `Authorization` signatures; cache raw client RDMA tokens as hints; fall back to another transport silently | [ARCH] (MVP §1 L34; MVP §12 L852, L866, L874, L896, L952-L958, L971); signature redaction [PROPOSED] (OD-RPC-16) |
| `nv-stx-storage` (execution role) | Exec server | Revalidate capability, current authority, commit guards and plugin gates; bind every execution to namespace, execution generation and immutable object/upload identity; match received stream to permit before part success or publication; bound queues; report load | Trust LB checks alone; publish without permit (relayed uploads); acknowledge a local handoff as durable; reuse a window while referenced | [ARCH] (MVP §9 L613; MVP §12 L874, L898, L934-L938, L952-L954) |
| `nv-stx-storage` (metadata adapter host) | Meta server for CP-019 adapter ops | Derive scope from verified authority; return minimal placement plans; stream invalidations as SEAM-03 `InvalidationDelivery` batches with per-event `(partition, commit_order)` and `from`/`reached` frontiers; accept only the single write `AppendMeterCheckpoint`, scoped by ServiceAssignment and the `LbRelay` producer that SEAM-18 records for the authenticated peer's node | Expose raw TiKV/PD API; return foreign-namespace data; treat a cache miss as `NoSuchKey` | placement [PROPOSED] (OD-RPC-05); rules [ARCH] (MVP §6 L387; MVP §12 L880-L886) |
| `nv-stx-storage` (peer) | Both ends of protection writes and source fetch | Check the requester's admission and namespace authorization; return encoded records without decoding; return SEAM-04 `DurabilityReceipt`s (in `StageReceipt`) only after the qualified device boundary | Decompress/decrypt for the requester; accept stale placement/topology generations | [ARCH] (MVP §9 L595; MVP §11 L810; MVP §12 L900, L973) |
| `nv-stx-agent` + management host | Supervisor and configuration source | Start/stop/drain lb and storage independently, through the SEAM-19 §3.7 supervisor channel (OD-RPC-13 decided); publish configuration generations (routing thresholds, transport profiles, buffer budgets); expose node `/services` start/drain/restart (COV L33) | Sit on the request path; proxy RPC frames; approve its own attestation | [ARCH] (MVP §3 L170, L218; MVP §15 L1077; COV L33); "never proxies frames" [PROPOSED] |
| nv-stx-agent and `nv-stx-provider@cp-023` as CP-019 broker clients | Not a party under OD-RPC-18's recommended default (b): they reach the CP-019 broker for `InfraCatalog`/`AdminDomain`/metadata health over SEAM-12 `storage.broker.local` (0x0026, E-22, OD-NET-23 (a)) with the SEAM-03 broker protocol (SEAM-03 §3.2, OD-MD-09) | Use their own admitted identities on that socket (SEAM-12 E-22; SEAM-16 §3.19.5) | Use C1-C5 or open any `nvrpc/1` session (HELLO roles are {`Lb`, `Storage`}); dial `storage.rpc` or `storage.rpc.local` | [PROPOSED] (OD-RPC-18) |
| `nv-stx-verifier` ([PROPOSED] decision, named by product owner 31 Oct 2026) | Admission authority consulted at session setup and refresh | Provide signed scoped admission results associating service keys with devices and namespace/role policy | Be called per request or per object; act as requester and approver | [ARCH] (MVP §3 L169, L274, L278) |
| `nv-stx-kms` | Indirect | Supply leases to lb/storage through SEAM-15; key availability is reported in load reports | Be contacted through this seam; have leases, envelopes or roots carried in RPC frames | roots and key-cache readiness [ARCH] (MVP §3 L276; MVP §12 L898); no leases in frames [PROPOSED] |
| `nv-stx-console` ([PROPOSED] decision, named by product owner 31 Oct 2026) | Package distributor | Deliver core packages whose `nvrpc` minor versions interoperate with the running fleet during staged rollout | Be a dependency of any RPC call (no per-GET console dependency, DIST L123) | [ARCH] (DIST L123; CONF L74); minor-version window [PROPOSED] |
| Extension host (in lb and storage) | Eligibility input and gate enforcement | Publish binding/provider/runtime requirements used in the eligibility filter; enforce enabled gates at the data-serving worker | Inject tenant code into lb/storage; let a hint override eligibility | [ARCH] (MVP §3 L177; MVP §9 L613; MKT §5 L173; MKT §6 L204; DIST L136) |
| Isolated plugin workers | Not a party to the wire | Use SEAM-16 worker RPC; tolerate LB and worker changes between callbacks | Receive raw descriptors, RPC sessions or capabilities of this seam | [ARCH] (MKT §6 L222; MKT §9 L336, L388); no descriptors [PROPOSED] |
| `nv-stxctl` | Operator tool | Read `/routing-diagnostics`, set routing policy, transport fallback profiles and budgets through SEAM-17 | Speak this protocol or obtain placement credentials | [ARCH] (MVP §3 L173; MVP §15 L1077; ADMIN L301) |
| `nv-stx-plugin`, `pdk-mcp` | PDK tooling | Exercise this seam via real S3 scenarios and named faults (interrupt channels/connections) on owned resources | Open a private debug relay or alternate listener into this protocol (PDE L146) | [ARCH] (PDE L131, L146) |
| HAProxy | Upstream of nv-stx-lb, not on this seam | Distribute TCP connections round robin with no stickiness | Inspect or carry any RPC frame | [ARCH] (MVP §12 L828, L830) |
| TiKV/PD | Behind the CP-019 adapter | Serve the adapter only | Be reachable by nv-stx-lb directly | [ARCH] (MVP §6 L387; MVP §12 L880) |
| NVIDIA DOCA/NIXL/cuObject | Payload mechanics via SEAM-09/10 | Implement windows referenced by RPC control messages | Carry RPC control frames (control stays on mTLS/UDS) | [ARCH] (MVP §12 L950; MKT §12 L596) |

## 3 Contract

### 3.1 Services and channels

| Channel | Service ID | Initiator to acceptor | Remote transport | Same-DPU transport | Purpose | First stage |
|---|---|---|---|---|---|---|
| C1 | `EXEC` = 1 | lb to storage | mTLS RPC [ARCH] (MVP §12 L874, L950) | authenticated Unix-domain IPC [ARCH] (MVP §12 L874, L934) | credits, dispatch (including metadata-path operations with target `Metadata`), streaming control, permits, completion, reconcile | DEV-0 (local), DEV-4/M1 (remote) |
| C2 | `META` = 2 | lb to storage (CP-019 adapter) | mTLS RPC [ARCH] (MVP §12 L880) | authenticated local IPC [ARCH] (MVP §12 L880) | the SEAM-03 §3.16 closed set: resolve read, page windows, invalidation stream (`routing.invalidate`, `limits.changed`), credential lookup, policy-state read, limits lookup, time-state read, and the single write `AppendMeterCheckpoint` | DEV-0 |
| C3 | `LOAD` = 3 | lb subscribes, storage pushes | same session as C1 [PROPOSED] | same session as C1 [PROPOSED] | worker load reports | DEV-0 (one worker), M1 |
| C4 | `PEER` = 4 | storage to storage | mTLS RPC [PROPOSED transport choice; control over mTLS is ARCH (MVP §12 L950)] | not used (a peer is another node) [PROPOSED] | protection stage/receipt, source fetch, abandon, status | DEV-4/M1 |
| C5 | `BROKER` = 5 (reserved, unused) | none: nv-stx-agent and `nv-stx-provider@cp-023` reach the CP-019 broker over SEAM-12 `storage.broker.local` (0x0026) with the SEAM-03 broker protocol (OD-MD-09), not `nvrpc/1` | – | – | no method is defined in `nvrpc/1` v1; a receiver rejects service 5 with `METHOD_UNSUPPORTED`, and 5 is never reassigned to another service (OD-RPC-18 default (b)) [PROPOSED] | none |

[ARCH] An `nv-stx-lb` member opens C1/C2 control (and the matching SEAM-09 relay) to storage workers in its own
rack by default and in other racks when beneficial or required (MVP §3 L106-L122); routing, capability,
admission and completion control are small namespace RPCs over mutual TLS, not RDMA (MVP §12 L950).

[PROPOSED] One session per (initiator instance, acceptor instance, transport) pair multiplexes all streams of
services C1-C3; C4 uses its own sessions between storage instances. Session reuse is a resource optimisation
and never creates affinity: every request reruns selection (§3.11).

### 3.2 Crate layout

[PROPOSED] `crates/nv-stx-rpc` is pure: codecs, schemas, the sans-I/O session and stream state machines and
constants. It performs no socket, RDMA or TiKV I/O. Transports in `crates/nv-stx-transport` feed it bytes;
service binaries drive it.

[PROPOSED] `nv-stx-rpc` (L1, SEAM-01 §3.2) depends only on `nv-stx-types` and `nv-stx-errors` (L0). Every foreign
type carried in a frame is a wire message generated into `nv-stx-rpc` from `schemas/rpc/v1/*.proto`:
`S3OperationWire` (field tags exactly as SEAM-07 §3.9), `ScopedCapability` as opaque bytes plus
`ScopedCapabilityId`, `InstanceRef` (SEAM-11 wire form), `TransportPlan`, `WindowGrant`, `TransportKind` and
`FabricProtection` (per SEAM-09 OD-TR-17), `HookCorrelation` (SEAM-16 wire form), the SEAM-03
`md-lb-adapter.v1` logical messages, and SEAM-04 `RecordWrite`/`DurabilityReceipt` encodings as opaque bytes
(decoded by `nv-stx-encoded-store` in the service). Conversions to
`nv_stx_s3::NormalizedOperation`, `nv_stx_auth::ScopedCapability` and the other owning types live in the owning
L2+ crates or in the service binaries. The trace context crosses as the SEAM-18 §3.13 binary `TraceContext` v1
bytes and is decoded by `nv-stx-telemetry` in the service, so there is no `nv-stx-rpc` → `nv-stx-telemetry` edge.

```
crates/nv-stx-rpc/
  Cargo.toml        # [package.metadata.nv-stx] seams-owned = ["SEAM-08"]
                    # seams-consumed = ["SEAM-02","SEAM-20"]   (crate edges: nv-stx-types, nv-stx-errors only)
                    # schema references (wire forms generated here, no crate edge): SEAM-03, SEAM-04, SEAM-06,
                    #   SEAM-07, SEAM-09, SEAM-11, SEAM-13, SEAM-14, SEAM-16, SEAM-18, SEAM-21
  src/generated/    # produced by `cargo xtask codegen` from schemas/rpc/v1/*.proto and checked by
                    # `codegen --check` (SEAM-01 §3.17, OD-WS-12); no build.rs; codec choice OD-RPC-01
                    # 0.2: until a generator is registered, the bodies are hand-written prost derives in
                    # src/proto.rs and FeatureSet in src/features.rs, each held to its schema by golden fixtures
                    # from an independent reference ([DESIGN] interim, as nv-stx-extension's nvwk/1 bodies)
  src/lib.rs        # pub const SEAM_VERSION: &str = "0.3";
  src/proto.rs      # 0.2: Hello, HelloAck and the carried wire forms (envelope.proto); 0.5: RequestIds,
                    # EnvelopeScope, Envelope, ResponseEnvelope; src/proto/exec.rs mirrors exec.proto
  src/hello.rs      # 0.2: HELLO / HELLO_ACK structural validation and negotiation (§3.6 rules 6-7)
  src/machine.rs    # 0.3: the sans-I/O session state machine (§3.6 rules 8-12): handshake gate, stream table,
                    # event credits, PING/PONG, GOAWAY drain; time is a caller-supplied monotonic millisecond count
  src/frame.rs      # 24-byte header codec, FrameType, FrameFlags
  src/envelope.rs   # Envelope, RequestIds, EnvelopeScope (RemainingBudget is nv_stx_errors'); 0.5: the prost
                    # forms are in src/proto.rs and the EXEC rules in src/exec.rs; this module arrives with META
  src/ids.rs        # RouteAttemptId, ExecutionRef, PermitNonce, StageNonce, SessionNonce, CreditGrantId (§3.5)
  src/features.rs   # FeatureSet (u128) generated from schemas/rpc/features.toml
  src/session.rs    # sans-I/O session: handshake, stream table, credits, ping, goaway
  src/exec.rs       # exec messages + LB-side and worker-side operation state machines; 0.5: the structural
                    # rules (§3.28); the state machines follow (WP-D0-16 P5-2)
  src/meta.rs       # C2 envelope wrappers for the SEAM-03 md-lb-adapter.v1 logical messages (§3.20)
  src/load.rs       # LoadReport
  src/peer.rs       # storage-to-storage messages
  src/route.rs      # RouteDecision, SelectionReason, CandidateRole (records only; engine lives in nv-stx-lb)
  src/status.rs     # RpcStatus, retry classes, mapping hooks to nv-stx-errors
services/nv-stx-lb/src/route/   # selection procedure (§3.11), uses nv_stx_topology::RequestScorer (CP-013)
```

Each enforcement point carries a comment such as `// SEAM-08 INV-RPC-06: no publish without matching permit`.

### 3.3 Frame layout (`nvrpc/1`)

[PROPOSED] Every message on C1-C4, over either transport, is one frame: a fixed 24-byte header followed by a
protobuf body (OD-RPC-01). All integers are big-endian. Over Unix-domain sockets the transport uses
`SOCK_SEQPACKET` so one datagram carries exactly one frame; over TLS frames are read from the byte stream by
`body_len`. A local session advertises a `max_frame_body` no larger than its socket send buffer admits
(set `SO_SNDBUF` accordingly; qualify in M0).

[PROPOSED] (Clarified in place at 1.0, 7 November 2026; XO ruling.) Whatever `max_frame_body` a session agrees,
every frame body is at most 65 536 bytes, with one exception: a `REQUEST` whose envelope is an EXEC `Dispatch`
targeting CompleteMultipartUpload may reach the agreed `max_frame_body`, up to the 1 048 576 hard cap, so a
10,000-part list fits in one frame. A second exception (clarified in place at 1.0; XO approval of 7 November
2026, stage 1 of the lb analysis; #1137, 13873d3d1): an `EVENT` whose whole body is exactly one `StreamEvent` member 3
(`WindowPosted`; its key and length varint span the body, so no later member can replace it on decode;
`WINDOW_BODY_MAX`) may reach the agreed `max_frame_body`, up to the 1 048 576 hard cap, so a GET window follows the
plan's `window_size`; the stream's own check against that `window_size` bounds it further. Every other frame, PUT
windows and META stay at 65 536. Storage raises `SO_SNDBUF` on every connection, as nv-stx-lb does, and sends GET
windows of min(plan `window_size`, min(agreed body bound, packet cap) − 64). nv-stx-lb plans `window_size` = 262 144
(`PLAN_WINDOW`) for an inline plan, and the session's bound relay slot size (`NVSTX_RELAY_SLOT_KIB`: 1 048 576, the
default since 9829f9e77, or 262 144) for a relay plan (`plan_window`, the one source of both the plan's `window_size`
and the stream's own bound). Storage serves a relay GET outside `RELAY_BAND` (1 MiB..=64 MiB) inline, announced in
`Accepted.served_inline`, in windows of min(plan `window_size`, min(agreed body bound, packet cap) − 64), and nv-stx-lb
bounds those inline windows by the plan's `window_size`, never by `PLAN_WINDOW` (#1605: bounding them by 262 144
refused every GET between 256 KiB and 1 MiB or over 64 MiB from 8 November 05:21Z). Per exec session (one stream at a
time) the lb holds at most 16 event credits × the plan's window of queued GET windows plus its relay pool
(`POOL_BYTES`, 4 MiB): **20 MiB per session at 1 MiB slots** (8 MiB at 256 KiB), so 640 MiB at the default 32 exec
sessions (`MAX_EXEC_SESSIONS`) in the worst case of slow clients. The SEAM-19 128 MiB relay budget assumed 256 KiB
windows without the pool: card memory sizing uses the per-session ceiling. The plan's `initial_window_credits` is 4
and a GET does not use it. Any other frame over 65 536 bytes is
`PROTOCOL_VIOLATION`. Both sides check it: the receiver in the session machine
(`nv_stx_rpc::exec::body_within_bound`), and nv-stx-lb before it sends.
- **Offers:** nv-stx-storage offers the hard cap. nv-stx-lb offers it on exec sessions and 65 536 on META-only sessions.
- **Packet size:** an AF_UNIX `SOCK_SEQPACKET` packet is refused above `SO_SNDBUF` − 32 bytes, and `SO_SNDBUF` is capped
  at twice the host's `net.core.wmem_max`. On a stock host (212 992) that is 425 952 bytes, measured 7 November 2026.
  nv-stx-lb raises `SO_SNDBUF` on exec sessions and reads back what the kernel granted. A part list over that sending
  cap is refused as S3 `EntityTooLarge` before any frame is sent.
- **Continuation** (clarified in place at 1.0, 7 November 2026; XO order, frame-cap (b)): on a session that enabled
  feature bit 17 `exec.complete-continuation`, nv-stx-lb sends a list longer than its sending cap as a first chunk in
  the `Dispatch` (`CompleteTarget.continued` = true, field 6; the `Dispatch` does not end the stream) followed by
  `CompleteParts` `EVENT`s (`StreamEvent` member 8: `parts` 1, `last` 2) of at most 65 536 bytes each, the one marked
  `last` sent with `END_STREAM`. The envelope of a continued `Dispatch` requires bit 17 (INV-RPC-05), so a worker that
  cannot collect the rest refuses it and never publishes the first chunk alone. The worker collects the chunks
  (`nv_stx_rpc::exec::CompletePartList`: every chunk non-empty, the numbers strictly ascending across all chunks, so at
  most 10,000 parts) before it runs the Complete; any other `EVENT`, a malformed chunk, or a stream that ends before the
  last chunk refuses the Complete with nothing published. Without bit 17, a list over the sending cap stays
  `EntityTooLarge`. With it, 10,000 parts with SHA-256 checksums complete on a stock host.

| Offset | Size | Field | Type | Rule |
|---|---|---|---|---|
| 0 | 4 | `magic` | `[u8;4]` = `4E 56 52 50` ("NVRP") | mismatch: close without reply |
| 4 | 1 | `frame_version` | `u8` = 1 | other: `SESSION_ERROR(VERSION_UNSUPPORTED)` then close |
| 5 | 1 | `frame_type` | `u8` (table below) | unknown: `PROTOCOL_VIOLATION`, close |
| 6 | 2 | `flags` | `u16` | undefined bits set: `PROTOCOL_VIOLATION` |
| 8 | 8 | `stream_id` | `u64` | 0 = session frames; initiator uses odd IDs, acceptor even; strictly increasing, never reused in a session |
| 16 | 4 | `body_len` | `u32` | at most the negotiated `max_frame_body` (default 65 536, hard cap 1 048 576); larger: `PROTOCOL_VIOLATION` before allocation |
| 20 | 4 | `reserved` | `u32` = 0 | non-zero: `PROTOCOL_VIOLATION` |

| `frame_type` | Name | Stream | Body |
|---|---|---|---|
| `0x01` | `HELLO` | 0 | `Hello` |
| `0x02` | `HELLO_ACK` | 0 | `HelloAck` |
| `0x03` | `HELLO_FINISH` | 0 | `HelloFinish { channel_binding_proof: bytes(1..=72) }` (0.9; initiator only, §3.6 rule 15) |
| `0x10` | `REQUEST` | new | `Envelope` (opens the stream) |
| `0x11` | `RESPONSE` | existing | `ResponseEnvelope` (`END_STREAM` on the terminal response) |
| `0x12` | `EVENT` | existing | `StreamEvent` (window grant/posted/released, stream end, progress, permit, load report, invalidation) |
| `0x20` | `CANCEL` | existing | `Cancel { reason: CancelReason, transport_reason: Option<u32> /* SEAM-09 TR code */, fence_seq: u64, detail: string(≤256) }` (§3.9) |
| `0x21` | `STREAM_CREDIT` | existing or 0 | `Credit { events: u32 }` (control-event credits, not payload bytes; `envelope.proto` field 1, `events` ≥ 1; stream 0 is OD-RPC-20) |
| `0x30` / `0x31` | `PING` / `PONG` | 0 | `Ping { nonce: u64 }` (`envelope.proto`, `fixed64` field 1; a PONG echoes its PING's nonce) |
| `0x40` | `GOAWAY` | 0 | `GoAway { last_accepted_stream: u64, reason, drain_budget_ms: u32 }` (`envelope.proto` fields 1-3; `reason` codes 1 `DRAIN`, 2 `ADMISSION_REFRESH_FAILED`, 3 `CAP_KEY_ROTATION`, 4 `REVOKED`, 0 invalid, an unknown code read as `DRAIN`; 0.3) |
| `0x41` | `SESSION_ERROR` | 0 | `SessionError { status: RpcStatus, error: ErrorStatus }` (SEAM-20 §3.22); sender then closes |

Flags: `0x0001 END_STREAM` (sender's half closed), `0x0002 INLINE_PAYLOAD` (feature `inline.small-payload`
only, OD-RPC-04). All other bits reserved.

[PROPOSED] (0.2; nv-stx7's review of #411) Flag scope:
- `END_STREAM` is defined only on a stream frame on a non-zero stream: `REQUEST`, `RESPONSE`, `EVENT`, `CANCEL`, and
  `STREAM_CREDIT` when it names a stream. A session frame, or `STREAM_CREDIT` on stream 0, has no stream half to
  close, so `END_STREAM` there is `PROTOCOL_VIOLATION`.
- `INLINE_PAYLOAD` is defined only on `REQUEST` and `RESPONSE`, and only when the feature is enabled. Elsewhere it is
  `PROTOCOL_VIOLATION`.
- Both are header checks, applied before the stream-class check, so they are refused before any body is read.

```rust
// crates/nv-stx-rpc/src/frame.rs
pub const MAGIC: [u8; 4] = *b"NVRP";
pub const FRAME_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 24;
pub const DEFAULT_MAX_FRAME_BODY: u32 = 64 * 1024;
pub const HARD_MAX_FRAME_BODY: u32 = 1024 * 1024;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameType { Hello = 0x01, HelloAck = 0x02, Request = 0x10, Response = 0x11, Event = 0x12,
                     Cancel = 0x20, StreamCredit = 0x21, Ping = 0x30, Pong = 0x31, GoAway = 0x40,
                     SessionError = 0x41 }

#[derive(Clone, Copy, Debug)]
pub struct FrameHeader { pub frame_type: FrameType, pub flags: u16, pub stream_id: u64, pub body_len: u32 }

impl FrameHeader {
    /// Rejects before any body allocation. SEAM-08 INV-RPC-28.
    pub fn decode(b: &[u8; HEADER_LEN], max_body: u32) -> Result<Self, ProtocolViolation> { /* ... */ }
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) { /* ... */ }
}
```

### 3.4 Envelope

Every `REQUEST` body is an `Envelope`; `RESPONSE` bodies are `ResponseEnvelope`.

| Field | Type | Size/unit | Rule | Tag |
|---|---|---|---|---|
| `service` | enum `Service` | u8 range | `EXEC`, `META`, `LOAD`, `PEER`; 5 `BROKER` reserved and unused, never reassigned (OD-RPC-18 default (b)); (0.13) 0xFF reserved and never assigned, so the request code `PRE_DISPATCH` = 0xFF00 (§3.26) names no real request | [PROPOSED] |
| `method` | u32 | per-service enum, every value below 0x100 | unknown method: `METHOD_UNSUPPORTED`; (0.13) a method ID is always below 0x100, so the §3.26 request code `service × 0x100 + method` names exactly one (service, method) pair | [PROPOSED] |
| `required` | `FeatureSet` | 128 bits | every feature whose semantics this message relies on; unknown bit: reject with `REQUIRED_FEATURE_UNKNOWN`, never ignore | [ARCH] reject-not-strip (MVP §4 L333); encoding [PROPOSED] |
| `ids` | `RequestIds` | see §3.5 | always present | [ARCH] route attempt ID and delegation depth (MVP §12 L971) |
| `scope` | `EnvelopeScope` | see below | required on EXEC, META, PEER; absent only for session-level frames, infrastructure LOAD frames and C2 `ReadTimeState` (method 9, infrastructure time records only, SEAM-03 §3.16) | [ARCH] (MVP §6 L492; CONF §1.2 L48) |
| `budget_ms` | u32 (`nv_stx_errors::RemainingBudget`, SEAM-20 §3.13) | milliseconds remaining at send time | 0 is invalid; receiver computes a local monotonic deadline; never a wall-clock time | [PROPOSED] |
| `trace` | `[u8; 32]`: the SEAM-18 §3.13 binary `TraceContext` v1 | 32 bytes | propagated client to LB to storage to providers; decoded by `nv-stx-telemetry` in the service binary, never by `nv-stx-rpc`; any other length is rejected | [ARCH] causal tracing (MVP §21 L1561); encoding [PROPOSED] |
| `config_generation` | u64 | | effective configuration generation the operation is pinned to | [ARCH] (PCFG L93) |
| `body` | oneof per method | ≤ `max_frame_body` total | | [PROPOSED] |
| `ext` | `ExtensionContext` | field number 15, reserved | authenticated extension context for later claims; must be empty in baseline unless a negotiated feature defines it | [ARCH] reserve extension context (CONF §1.3 L74) |

`EnvelopeScope { scope: nv_stx_types::NamespaceScope, profile_id, profile_version, policy_generation,
namespace_epoch, storage_format_version: u16 /* SEAM-02 StorageFormatVersion */ }` [PROPOSED] (named to avoid
colliding with SEAM-02 `NamespaceScope { tenant, namespace }`, which it embeds):

| Field | Type | Source | Tag |
|---|---|---|---|
| `scope.tenant` | `TenantId` (SEAM-02 `NamespaceScope`) | authenticated endpoint/credential contract | [ARCH] (MVP §12 L866) |
| `scope.namespace` | `NamespaceId` (SEAM-02 `NamespaceScope`) | same | [ARCH] (MVP §12 L866) |
| `profile_id`, `profile_version` | `NamespaceSecurityProfile` ref (SEAM-02): `NamespaceProfileId` (16 B) and `ProfileVersion` (u64, a SEAM-02 §3.8 `NonZeroU64` generation; `uint64` on the wire, 0 rejected) | namespace authority (0.11: nv-stx-lb copies both from `PolicyStateAnswer.namespace_authority` fields 1-2, SEAM-03 0.25); the profile's trust class is bound to the namespace identity and service grants, is immutable for the namespace lifetime, and a receiver rejects downgrade or profile substitution | [ARCH] (CONF §1.2 L46, L48; CONF §1.3 L71) |
| `policy_generation` | u64 | namespace authority (0.11: copied from `namespace_authority` field 4, the NsPolicy stripe 0 generation at the answer's read timestamp) | [ARCH] (MVP §4 L333; CONF §1.2 L48) |
| `namespace_epoch` | u64 (SEAM-06) | namespace authority (0.11: copied from `namespace_authority` field 5; its authority is SEAM-06 NamespaceFence `0x0F`) | [ARCH] reject old epochs (MVP §12 L973) |
| `storage_format_version` | u16, SEAM-02 `StorageFormatVersion` (values SEAM-04) | namespace descriptor (0.11: copied from `namespace_authority` field 6 with `u16::try_from`; its record home is a NamespaceDescriptor field not yet drafted, and a stand-in serves it until then, SEAM-03 0.25 OD-MD-36 rule 5) | [ARCH] (CONF §1.2 L48) |

(0.11) [PROPOSED] On EXEC and PEER, nv-stx-lb fills `profile_id`, `profile_version`, `policy_generation`,
`namespace_epoch` and `storage_format_version` only from the `namespace_authority` view (SEAM-03 0.25 §3.16 "Namespace
authority view", `PolicyStateAnswer` field 6) of the `ReadPolicyState` answer it evaluated the request against, never
from the endpoint record or a default. The C2 envelopes that run before that answer exists
carry advisory values (§3.20).

```proto
// schemas/rpc/v1/envelope.proto (sketch)
syntax = "proto3";
package nvstx.rpc.v1;
import "errors/error-status.v1.proto";   // SEAM-20 nvstx.errors.v1.ErrorStatus

message FeatureSet { fixed64 lo = 1; fixed64 hi = 2; }
message RequestIds {
  bytes  request_id      = 1;  // 16 bytes, SEAM-02 RequestId (0x0016)
  uint32 route_attempt   = 2;  // 1, then 2 for the single alternate; higher only for same-version GET recovery
  uint32 delegation_depth = 3; // must be 1 for lb->storage; 0 is invalid
  bytes  commit_id       = 4;  // 16 bytes, SEAM-02 CommitId (0x0006); absent on Dispatch (allocated by the
                               // storage kernel at W1 and returned in Accepted, §3.5); set on Reconcile and C4
}
message EnvelopeScope {
  bytes tenant = 1; bytes namespace = 2;   // SEAM-02 NamespaceScope
  bytes profile_id = 3;
  uint64 profile_version = 4;              // SEAM-02 ProfileVersion (NonZeroU64); 0 rejected
  uint64 policy_generation = 5; uint64 namespace_epoch = 6;
  uint32 storage_format_version = 7;       // SEAM-02 StorageFormatVersion (u16); 0 and > 65 535 rejected
}
message Envelope {
  uint32 service = 1; uint32 method = 2; FeatureSet required = 3; RequestIds ids = 4;
  EnvelopeScope scope = 5; uint32 budget_ms = 6; bytes trace = 7; uint64 config_generation = 8;
  oneof body { /* exec.*, meta.*, load.*, peer.* request messages */ }
  bytes ext = 15; // reserved ExtensionContext (CONF L74)
}
message ResponseEnvelope {
  uint32 status = 1;            // RpcStatus (§6.1)
  nvstx.errors.v1.ErrorStatus error = 2; // required whenever status != OK; authoritative (SEAM-20 §3.22); <= 2 KiB
  FeatureSet required = 3;
  oneof body { /* response messages */ }
}
message SessionError { uint32 status = 1; nvstx.errors.v1.ErrorStatus error = 2; }
```

```rust
// crates/nv-stx-rpc/src/envelope.rs
use nv_stx_errors::RemainingBudget;  // SEAM-20 §3.13
pub struct Envelope {
    pub service: Service,
    pub method: u32,
    pub required: FeatureSet,  // SEAM-08 INV-RPC-05: unknown required feature rejects the message
    pub ids: RequestIds,
    pub scope: Option<EnvelopeScope>, // Some(..) mandatory for EXEC/META/PEER except META `ReadTimeState` (§3.20)
    pub budget: RemainingBudget,       // relative milliseconds, INV-RPC-27
    pub trace: [u8; 32],               // SEAM-18 §3.13 binary TraceContext v1; decoded by nv-stx-telemetry in the service
    pub config_generation: ConfigGeneration,
    pub body: Body,
    pub ext: ExtensionContext,         // empty in baseline
}
pub struct EnvelopeScope {
    pub scope: nv_stx_types::NamespaceScope,          // SEAM-02 { tenant, namespace }
    pub profile_id: NamespaceProfileId,               // SEAM-02 0x000D
    pub profile_version: ProfileVersion,
    pub policy_generation: PolicyGeneration,
    pub namespace_epoch: NamespaceEpoch,
    pub storage_format_version: StorageFormatVersion, // SEAM-02, u16
}
```

### 3.5 Identifiers

| Name | Type | Size | Minted by | Scope and rule | Tag |
|---|---|---|---|---|---|
| `SessionNonce` (field `session_id`) | 16 random bytes | 16 B | acceptor at `HELLO_ACK` | one transport connection; a transport-local nonce, not a SEAM-02 ID kind | [PROPOSED] |
| `StreamId` | u64 | 8 B | stream opener | parity by side, monotonic | [PROPOSED] |
| `RequestId` | `nv_stx_types::RequestId` (SEAM-02 0x0016) | 16 B | minted by the receiving nv-stx-lb kernel, once per S3 request | stable across route attempts of one S3 request; not across client retries | [PROPOSED] |
| `RouteAttemptId` | u32 | 4 B | nv-stx-lb | 1 for first dispatch, 2 for the single permitted alternate; explicit safe recovery of the same pinned GET version after worker loss uses further attempts, bounded by `route.max_get_recovery_attempts` (§3.25) | [ARCH] existence and purpose (MVP §12 L971); recovery (MVP §12 L870, L971); width and bound [PROPOSED] |
| `delegation_depth` | u8 | 1 B | nv-stx-lb | always 1 on lb-to-storage dispatch; a worker never re-delegates an S3 operation | [ARCH] no forwarding chains (MVP §12 L896, L971); value [PROPOSED] |
| `ExecutionRef` | `{ worker: InstanceId, instance_generation: InstanceGeneration, execution_generation: ExecutionGeneration }` (`InstanceId`: SEAM-11 §3.3 kind requested from SEAM-02, OD-TOP-24, code pending; both generations SEAM-02 §3.8 `NonZeroU64` newtypes, `uint64` on the wire, 0 rejected) | 16 + 8 + 8 B | worker at `Accepted` | `execution_generation` strictly increasing per worker instance; every later message for the execution carries it; stale: `STALE_GENERATION` | [ARCH] execution generation binding (MVP §12 L934, L952, L954, L971); layout [PROPOSED] |
| `CommitId` | `nv_stx_types::CommitId` (SEAM-02 0x0006) | 16 B | Minted by: nv-stx-storage kernel at W1 (SEAM-05); returned in `Accepted`; carried thereafter in the permit, `Completed` and `Reconcile` | identifies one mutation attempt for publication and reconciliation; persisted with staged manifest and published version | [ARCH] commit ID reconciliation (MVP §9 L597, §12 L954); minting side per SEAM-05 §3.5 (OD-RPC-10 decided) |
| `InternalGenerationId` of a PUT (field `PutTarget.generation`) | `nv_stx_types::InternalGenerationId` (SEAM-02 0x0004) | 16 B | the nv-stx-lb kernel when it authorizes the PUT, with the PUT token (SEAM-14 §3.15); carried in the `Dispatch`'s `PutTarget.generation` (§3.28) | the generation the PUT publishes under; the PUT token binds the same bytes; storage adopts it at W1 (SEAM-05 §3.5) and never substitutes its own (INV-RPC-37) | [PROPOSED] (0.10; XO ruling X7 (a), 4 November 2026) |
| `PermitNonce` (field `permit_id`) | 16 random bytes | 16 B | nv-stx-lb | one per relayed upload/part stream; a transport-local nonce persisted only inside its permit, not a SEAM-02 ID kind | [PROPOSED] |
| `CreditGrantId` | u64 | 8 B | worker | valid until `grant_ttl_ms`; single use | [PROPOSED] |
| `StageNonce` (field `stage_id`) | 16 random bytes | 16 B | protection coordinator (execution worker) | one per (commit, replica/fragment target); a transport-local correlation nonce, not a SEAM-02 ID kind (the durable link is SEAM-04's `staging_lease_id`) | [PROPOSED] |
| `WindowSeq` | u32 | 4 B | producer | per stream, starts at 0, gap-free (matches the SEAM-09 window header) | [PROPOSED] |

[PROPOSED] Upload, part, bucket, object key and generation identities are SEAM-02 types carried unchanged.
[PROPOSED] `SessionNonce`, `PermitNonce` and `StageNonce` are transport-local nonces: never `TypedId` kinds, never
record keys and never shown in management APIs; an entity identity this seam needs is requested from the SEAM-02
§3.2 registry instead (SEAM-02 registry rules). [PROPOSED] Every SEAM-02 §3.8 generation or epoch carried in a frame
(including `ProfileVersion`, `InstanceGeneration`, `ExecutionGeneration`, `PolicyGeneration`, `NamespaceEpoch`,
`PartGeneration` and `ConfigGeneration`) is a `NonZeroU64` newtype carried as `uint64`; a 0 value is a malformed
message and is rejected with `PROTOCOL_VIOLATION`.
[ARCH] Logical lengths and offsets in every message use checked 64-bit arithmetic (MVP §8 L582).

### 3.6 Session establishment and version negotiation

```mermaid
stateDiagram-v2
  [*] --> Connected: transport up (UDS connect or TLS 1.3 handshake complete, no early data)
  Connected --> HelloSent: initiator sends HELLO (no proof)
  HelloSent --> FinishSent: HELLO_ACK valid (identity, admission, acceptor proof, version, required features); initiator sends HELLO_FINISH (its proof)
  FinishSent --> Ready: initiator side; the acceptor reaches Ready when HELLO_FINISH verifies (rule 15)
  HelloSent --> Closed: SESSION_ERROR / hello_timeout
  FinishSent --> Closed: SESSION_ERROR (acceptor refused the proof) / hello_timeout
  Ready --> Draining: GOAWAY sent or received
  Ready --> Closed: ping misses, PROTOCOL_VIOLATION, identity or admission revoked
  Draining --> Closed: all streams ended or drain budget spent (remaining streams cancelled)
  Closed --> [*]
```

`Hello` (initiator) / `HelloAck` (acceptor) fields:

| Field | Type | Rule | Tag |
|---|---|---|---|
| `protocol_major_min`, `protocol_major_max`, `protocol_minor` | u16 | pick highest common major; minor informs optional fields only | [PROPOSED] |
| `schema_bundle_digest` | 32 B SHA-256 of `schemas/rpc/v1/*` as built | logged; mismatch with equal minor is a build defect alarm, not a reject. (0.11) Until the shared digest exists, both bed peers send 32 zero bytes (OD-RPC-21) | [PROPOSED] |
| `features_supported`, `features_required` | `FeatureSet` | session fails if either side's required set is not a subset of the other's supported set; enabled set = intersection | [ARCH] reject unknown required (MVP §4 L333; COV L63) |
| `role` | enum `Lb`, `Storage` | acceptor checks against the peer's admitted role; any other value fails the session. The set is {`Lb`, `Storage`}: nv-stx-agent and `nv-stx-provider@cp-023` are not `nvrpc/1` peers (OD-RPC-18 default (b)); they reach the CP-019 broker over SEAM-12 `storage.broker.local` (E-22) | [ARCH] (MVP §3 L268); role set [PROPOSED] (OD-RPC-18) |
| `instance` | `InstanceRef` (`InstanceId` + `instance_generation`, SEAM-11) | stale generation: reject | [ARCH] fence replaced instances (MVP §12 L973) |
| `topology` | `(site, rack, server)` + `topology_generation` (SEAM-11) | informational for scoring; authoritative copy is inventory | [ARCH] (MVP §12 L840) |
| `admission_result` | bytes, ≤ 4 096: the sender's current SEAM-13 §3.10 COSE_Sign1 `ServiceAdmissionDecision`, the same field name and bound as the SEAM-15 KMS HELLO `admission_result` | required; the receiver runs SEAM-13 §3.15 checks 5-6 on it (service decision verifies, audience includes the receiver, key hash equals the sender's certificate key, unrevoked; referenced device decision current) | [ARCH] signed scoped admission result checked at peer authentication (MVP §3 L268, L274); encoding SEAM-13 [PROPOSED] |
| `admission_ref` | SEAM-02 `AdmissionRef` (`AdmissionId` + `AdmissionGeneration` + `ServiceInstanceRef`) | required; must name the lineage and generation of the decision in `admission_result`, else the session fails; used afterwards for refresh and revocation matching | [PROPOSED] |
| `authorized_namespaces_generation` | u64 | per-stream namespace checks use this snapshot; refresh on change | [PROPOSED] |
| `max_frame_body`, `max_streams`, `initial_event_credits` | u32 | agreed value is the minimum of both | [PROPOSED] |
| `payload_transports` | set of `TransportKind` (SEAM-09) | input to transport planning | [PROPOSED] |
| `nonce`, `channel_binding_proof` | 32 B, signature (DER, 1-72 B) | proof of possession of the service key over (both nonces, session transport binding). (0.9) Only the acceptor's proof travels here, in `HelloAck.hello`; the initiator's `Hello` carries none, because SEAM-13 §3.14 `transcript_v1` covers the acceptor's nonce and share, and the initiator sends its proof in `HELLO_FINISH` (rule 15) | [ARCH] proof of possession (MVP §3 L268); construction [PROPOSED], details SEAM-13 |
| `trust_bundle_generation` | u64 | generation of the trust bundle the sender verifies peers against; input to the channel-binding proof (SEAM-13 §3.14) | [PROPOSED] |
| `service_cert_chain` | `Option<Vec<DER>>`, ≤ 8 KiB | the sender's admitted service certificate chain; required on Unix-domain sessions (the receiver verifies `channel_binding_proof` with its key, SEAM-13 §3.14); absent on mTLS sessions, where the TLS handshake supplies it | [PROPOSED] |
| `cap_key_id` | u32 | `HELLO_ACK` only: chosen by the acceptor, unique per acceptor instance generation; names this session's capability MAC key and is the value SEAM-14 `CapHeader.session_key_id` carries | [PROPOSED] (SEAM-14 §3.15, OD-AUZ-04 (a)) |
| `permit_key_ref`, `permit_key`, `permit_key_generation` | 16 B, 32 B (secret; 16 B in 0.6-0.7), u64 | (0.6) `HELLO_ACK` only, from a `Storage` acceptor to an `Lb` initiator: the session's permit MAC key, its name and its session epoch (rule 14) | [PROPOSED] (OD-RPC-08 decided; XO ruling, 3 November 2026) |
| `cap_key_share` | `Option<bytes>`, ephemeral public key, ≤ 256 B | required from both sides on Unix-domain sessions, absent on mTLS. The session capability key is derived as SEAM-14 §3.15.1 (requested from SEAM-14) defines: on mTLS from a TLS 1.3 exporter (RFC 8446 §7.5) under the SEAM-14 label; on Unix-domain sessions by ephemeral ECDH over both shares plus HKDF. The shares are bound by `channel_binding_proof` (requested addition to the SEAM-13 §3.14 transcript) | [PROPOSED] (SEAM-14 OD-AUZ-04 (a): "SEAM-08 handshake for local IPC") |

Rules:

1. [ARCH] No application work before the authenticated handshake completes; TLS 0-RTT is disabled on these
   control endpoints (MVP §12 L868; MKT §9 L432; CHECK L86).
2. [PROPOSED] `hello_timeout_ms` default 5 000. A session that does not reach `Ready` is closed.
3. [PROPOSED] Liveness: `PING` after 5 000 ms idle; three missed `PONG`s close the session, and any frame from the
   peer restarts the miss count (§3.6 rule 10). Stream outcomes on
   close follow §6.
4. [ARCH] A peer whose admission, identity or role authorization expires is drained and fenced, including
   outstanding RDMA (MVP §3 L278). [PROPOSED] On an admission refresh failure the acceptor sends `GOAWAY` and
   rejects new streams immediately.
5. [PROPOSED] Capability key lifetime: a session has exactly one capability MAC key (`cap_key_id`) for its life.
   Rotation opens a new session (new HELLO, new `cap_key_id`) and drains the old one with `GOAWAY`; capabilities
   MACed under the old `cap_key_id` stop verifying when the old session ends (SEAM-14 §3.15 revocation on session
   teardown). Capability key material is never sent in a frame and never logged. (0.6: the permit key of rule 14
   is the one key a frame carries.)
6. [PROPOSED] (0.2) **Wire form and structural validation.**
   - The bodies are `Hello` and `HelloAck` in `schemas/rpc/v1/envelope.proto`. A `HelloAck` is the acceptor's own
     `Hello` plus `cap_key_id`, which is never 0.
   - Before negotiating, a receiver checks every field in field order and refuses the session with
     `PROTOCOL_VIOLATION` on the first failure:
     - the versions fit `u16`, and the digest is 32 bytes;
     - `role` is the SEAM-02 `ServiceRole` code 2 (`Lb`) or 3 (`Storage`), and equals the role of
       `admission_ref.service` (the structural half of "checked against the peer's admitted role");
     - the identifiers are 16 bytes and not all-zero, and every generation is non-zero, built through the SEAM-02
       types' own constructors. `authorized_namespaces_generation` is a `u64` snapshot counter (SEAM-02 names no
       kind for it) and is never 0 either;
     - each topology label is 1-63 bytes, SEAM-02 §3.3's bound. The label character rule is SEAM-02's and is applied
       where the label is interpreted;
     - `admission_result` is 1-4 096 bytes;
     - `max_frame_body`, `max_streams` and `initial_event_credits` are never 0 (nv-stx7's review of #422, F2);
     - `payload_transports` holds no code 0. A SEAM-09 `TransportKind` code this release does not know is ignored
       (§5 staged rollout);
     - `nonce` is 32 bytes. (0.9) `channel_binding_proof` is empty in an initiator's `Hello`
       (`UnexpectedProof`) and 1-72 bytes in a `HelloAck`'s `hello` (`MissingProof`, `ProofLength`);
     - on a Unix-domain session, `service_cert_chain` is non-empty, has no empty certificate and totals at most
       8 KiB, and `cap_key_share` is 1-256 bytes. On an mTLS session both are absent;
     - (0.6) the `HelloAck` permit-key fields follow rule 14: all three on a `Storage` acceptor's ack to an `Lb`
       initiator, with `permit_key_ref` 16 bytes, `permit_key` 32 bytes (0.8) and `permit_key_generation` non-zero,
       and none on any other pairing.
   - A body that passes is structurally valid and still unauthenticated. The SEAM-13 §3.15 checks 5-6 of
     `admission_result`, the `admission_ref` lineage, the `channel_binding_proof` and the SEAM-14 §3.15.1 key
     derivation run before `Ready`.
7. [PROPOSED] (0.2) **Feature rule and status 7, by side.**
   - Our own offer is strict.
   - A peer's supported bit that this release does not know is ignored. The enabled set is the intersection, so such
     a bit can never be enabled.
   - A peer's required bit that this release does not know or support is `REQUIRED_FEATURE_UNKNOWN` (§3.4 `required`
     row; INV-RPC-05).
   - Whichever side finds that the other's required set is not inside its own supported set sends
     `SESSION_ERROR(REQUIRED_FEATURE_UNKNOWN)`: the acceptor on the HELLO, the initiator on the HELLO_ACK
     (nv-stx7's review of #422, F3).
   - A version mismatch is `VERSION_UNSUPPORTED` from either side in the same way.
   - (0.3; nv-stx7's review of #432) Role pairing: an lb session pairs `Lb` with `Storage` (C1-C3), a C4 peer session
     pairs `Storage` with `Storage`, and `Lb` with `Lb` is never a session (`PROTOCOL_VIOLATION`).
8. [PROPOSED] (0.3; 0.9) **The handshake gate.** Before `Ready` a side accepts only the peer's handshake frames, each
   once and in order, or a `SESSION_ERROR`, which ends the session. The acceptor takes the HELLO, then (after it has
   validated, verified and negotiated it and sent HELLO_ACK) the HELLO_FINISH. The initiator takes the HELLO_ACK. Any
   other frame, a second HELLO, HELLO_ACK or HELLO_FINISH, or a HELLO_FINISH at the initiator, is
   `PROTOCOL_VIOLATION`. `Ready` is entered only after the receiver has validated, verified (SEAM-13/14) and
   negotiated what it received (rule 15 for the two sides). A HELLO, HELLO_ACK or HELLO_FINISH after `Ready` is
   `PROTOCOL_VIOLATION`. `hello_timeout_ms` counts from
   the start of the session. The frame decoder's limits follow the session: `PRE_HELLO` before `Ready`, then the
   agreed `max_frame_body`, with `INLINE_PAYLOAD` defined only when `inline.small-payload` is enabled.
9. [PROPOSED] (0.3) **Streams and control-event credits.**
   - `max_streams` bounds, for each side separately, the streams that side has open of its own (as HTTP/2's
     concurrent-stream limit). A peer `REQUEST` that would take the peer's own count beyond it is
     `PROTOCOL_VIOLATION`.
     - A combined count is not used: two conformant sides opening concurrently at the limit would both see a
       violation.
     - The per-side count is race-free on the ordered transports. A side ends its stream only after the other side's
       `END_STREAM`, so both counts of one side's streams agree whenever that side opens another.
     - The stream table is therefore bounded by 2 × `max_streams`.
   - `RESPONSE`, `EVENT` and `CANCEL` are valid only on an open stream whose sender half is still open. A `RESPONSE`
     comes only from the side that did not open the stream; one from the opener is `PROTOCOL_VIOLATION`. A stream
     ends when both halves have sent `END_STREAM`.
   - A frame or `STREAM_CREDIT` for a stream that was never opened is `PROTOCOL_VIOLATION`. A stream was never opened
     when its ID is above the highest ID its opener has used.
   - Each stream starts with `initial_event_credits` in each direction. Sending an `EVENT` spends one of the sender's
     credits; an `EVENT` without one is `PROTOCOL_VIOLATION` (§3.12).
   - The receiver returns credits with `STREAM_CREDIT { events ≥ 1 }` as it frees queue space. A grant that would
     overflow `u32` is `PROTOCOL_VIOLATION`. A grant for a stream that has just ended is ignored.
10. [PROPOSED] (0.3) **Liveness.** After `ping_interval_ms` with no frame received, a side sends one `PING` with a nonce
    of its choosing (liveness only, never a security value). While that PING is unanswered no other is sent, and each
    further `ping_interval_ms` without its `PONG` and without any frame received from the peer counts one miss: the
    count runs from the later of the PING and the last frame received, so a peer that is still sending (draining a
    slow stream, say) is alive even while its PONG waits behind its queued frames, and a silent peer is still closed
    `ping_miss_limit` intervals after the later of the PING and its last frame (clarified in place, 7 November 2026,
    to match #879). `ping_miss_limit` misses close the session with
    `DEADLINE_EXCEEDED`. A `PONG` must echo the outstanding nonce, so a late one still matches; an unsolicited or
    wrong one is `PROTOCOL_VIOLATION`. Every `PING` received is answered with a `PONG` carrying the same nonce.
11. [PROPOSED] (0.3) **GOAWAY.**
    - The sender names in `last_accepted_stream` the highest stream the receiver opened that it accepted (0 = none),
      and gives its `drain_budget_ms`. It processes no receiver stream above that mark, and ignores that stream's
      frames.
    - Neither side opens a new stream after a GOAWAY in either direction. A `REQUEST` that opens a new stream,
      received after the peer's own GOAWAY, is `PROTOCOL_VIOLATION`. This is decidable because the transports are
      ordered: any REQUEST sent before the GOAWAY arrives before it. Streams opened before the GOAWAY continue to drain.
    - The receiver's streams above the mark were never processed and are safe to reselect (§3.17). It drains within
      min(the sender's budget, its own `rpc.session_drain_ms`). A `drain_budget_ms` of 0 means no drain time: the open
      streams are handed over at the receiver's next tick (for example on `REVOKED`).
    - [PROPOSED] (0.15; nv-stx owner ruling, 6 November 2026) `REVOKED` (4) has drain budget 0, and the **receiver**
      enforces it whatever `drain_budget_ms` the frame carries: its drain deadline is the GOAWAY's own tick. The
      sender SHOULD send 0, but the receiver never relies on it. A `PUBLISH` in flight when the session is revoked is
      re-run on another session, and that re-run is SEAM-14 INV-AUZ-30's next bounded revalidation, so it fails
      closed. `DRAIN` and every other reason keep the budget above, min(the sender's budget,
      `rpc.session_drain_ms`). The `CapRevoke` frame and the `ExecutionGeneration` draw rule are owed to this seam's
      next version (text only here).
    - `reason` 0 is `PROTOCOL_VIOLATION`. A mark naming a stream the receiver never opened is `PROTOCOL_VIOLATION`.
    - A later GOAWAY may lower the mark, never raise it, and the shortest budget applies. The sender therefore encodes
      the lowest mark it has sent, even after a REQUEST it ignored above that mark.
    - A session that drains to no open streams closes with `OK`. One whose budget runs out hands its open streams to
      the service to cancel or reconcile (§3.22), then closes with `DEADLINE_EXCEEDED`.
12. [PROPOSED] (0.3) **Closed is final.** After the first violation, timeout or SESSION_ERROR, every later frame and
    timer is ignored. The sans-I/O machine in `nv-stx-rpc::machine` is the one implementation of rules 8-13;
    services drive it and never re-implement them (INV-RPC-02).
13. [PROPOSED] (0.4) **SESSION_ERROR.** The body is
    `SessionError { uint32 status = 1; nvstx.errors.v1.ErrorStatus error = 2; }` (`envelope.proto`, importing SEAM-20's
    `error-status.v1.proto`). `status` is never `OK`, and `error` is required and authoritative.
    - **Received** in any phase, it ends the session. Streams still open are reported first, as when the drain
      budget runs out, and the service cancels or reconciles each (§3.22; SEAM-20 INV-ERR-13). The body is then
      classified by the SEAM-20 §3.22 decoder as a read:
      - a missing `error` gives `ERR_UNKNOWN_CODE`;
      - an undecodable body gives `ERR_MALFORMED_MESSAGE`;
      - an unknown status number, or `OK`, is no status.

      It is never success.
    - **Sent**, it carries the sender's `NvStxError` for the `Internal` audience. Before `Ready` the peer is
      transport-authenticated but not yet admitted, so the guard, origin and vendor detail are left out (SEAM-20
      INV-ERR-05). The sender then closes.
    - **Default codes.** A sender without a more specific error uses SEAM-20's codes for the session-level statuses
      the machine and the frame decoder raise:
      - `PROTOCOL_VIOLATION` → `ERR_MALFORMED_MESSAGE`;
      - `DEADLINE_EXCEEDED` → `ERR_DEADLINE_EXCEEDED`;
      - `VERSION_UNSUPPORTED` and `REQUIRED_FEATURE_UNKNOWN` → `ERR_UNSUPPORTED`;
      - any other status → `ERR_INTERNAL`.

      These hold until this seam's `RPC_*` codes are registered (SEAM-20 §3.6).
14. [PROPOSED] (0.6) **The permit key** (OD-RPC-08 decided; XO ruling of 3 November 2026).
    - **Who sends it.** On a session whose acceptor is `Storage` and whose initiator is `Lb`, the acceptor creates a
      fresh random 32-byte permit key and sends it in `HELLO_ACK`:
      - `permit_key_ref` (field 3), 16 random bytes that name the key;
      - `permit_key` (field 4), the 32-byte key. (0.8, XO ruling of 3 November 2026: the key is as long as the
        SHA-256 output, L = 32, because RFC 2104 §3 strongly discourages HMAC keys shorter than L; 0.6 and 0.7 had
        16 bytes.) The acceptor writes fields 3-5 only through `nv_stx_rpc::permit::PermitKey::write_to_ack`, whose
        fixed-size key makes the length a type fact on the sending side; the receiving side refuses any other length
        (`PermitKey::from_slices`);
      - `permit_key_generation` (field 5), the session epoch: a `u64`, never 0, counting the sessions this storage
        instance has accepted, strictly increasing within one `InstanceRef` generation. With the random
        `permit_key_ref` it names the key uniquely across restarts.
    - **Other pairings.** All three are required on that pairing and absent on every other one. Storage-to-storage
      sessions carry no permit in 0.6. A missing field, a field on the wrong pairing, a wrong length or generation 0
      is `PROTOCOL_VIOLATION` (rule 6).
    - **Secrecy.** It is the one key a frame carries (contrast rule 5). On mTLS it travels inside TLS; on a
      Unix-domain session only the two peer processes see it (§3.7, `SO_PEERCRED`). It is never logged or traced
      (SEAM-18 `NeverEmit`), `Debug` redacts it, and it is zeroized when dropped.
    - **Use.** The lb MACs every `FinalValidationPermit` of the session under it (§3.28).
    - **Generation.** Storage creates the key with `nv_stx_rpc::permit::PermitKey::generate` (aws-lc-rs
      `SystemRandom`). An RNG failure is an error, never a fallback, and the session is not accepted without a key.
    - **Retention, bounded.** Storage retains each key by (`permit_key_ref`, `permit_key_generation`) in memory past
      the end of its session, and only while a staged candidate that cites it can still be reconciled: never longer
      than the reconcile window. It zeroizes the key when the last such candidate is published or abandoned. That is
      what makes the permit verifiable after the session ends (OD-RPC-08); a key kept only for the session would not
      be.
    - **(a) The verdict is durable before publication.** The worker writes its verified-permit verdict into the staged
      candidate (or its `StagingLease` or marker path; SEAM-05 §3.12, §3.25). The verdict is bound to `commit_id`,
      `permit_id`, `actual_len` and the digest, and sits behind the same `fdatasync` as the records, before any
      publication step. The verdict is never inferred from a key's presence or absence. (0.12) Under SEAM-05 §3.12's
      walking skeleton (no `StagingLease` body), the worker publishes in the same request that verified the permit and
      marks the verdict persisted immediately before publication. No other path publishes the candidate, and a crash
      before the commit leaves no verdict, so (b) abandons it.
    - **(b) Recovery never re-verifies.** The key is never persisted: no key in TiKV, on XFS or in a journal, and no
      derived or regenerated key. A storage instance that restarts holds none of the old keys. Its recovery acts only
      on the recorded verdict (SEAM-05 §3.7 crash-state table and §3.25 recovery; INV-IO-21, INV-IO-22). A candidate with no recorded
      verified verdict is abandoned, `NotCommitted` only after fencing, and never published. `Reconcile` answers from
      the recorded verdict, never by verifying again.
15. [PROPOSED] (0.9) **HELLO_FINISH, the initiator's proof** (the SEAM-13 owner's ruling (a), 3 November 2026;
    SEAM-13 §3.14 note in the SEAM-13 change that cites this one).
    - **Why.** SEAM-13 §3.14 `transcript_v1` covers the acceptor's node id, nonce, instance generation and both
      `cap_key_share`s, and each side verifies the other's proof. The initiator sends HELLO first, so it can sign only
      once it has the HELLO_ACK.
    - **Order, on both transports** (one proof construction for both, SEAM-13): HELLO (the initiator's, no proof) →
      HELLO_ACK (the acceptor's proof, `signer_side` 2) → HELLO_FINISH (the initiator's proof, `signer_side` 1).
      Both proofs cover the same `transcript_v1` fields, but not the same bytes. `signer_side` is the domain
      separator, so each verifier rebuilds the transcript with the signer's side, and a proof made over the other
      side's transcript never verifies (nv-stx7's review of #550, B1).
    - **The acceptor** verifies HELLO_FINISH before it reads the next frame, and enters `Ready` only then. Until then it
      accepts no capability and processes no REQUEST. A missing, empty, oversized or invalid proof closes the session
      with `ID_KEY_POSSESSION_FAILED` (SEAM-13); a malformed body is `PROTOCOL_VIOLATION`.
    - **The initiator** sends HELLO_FINISH only after it has verified the HELLO_ACK (the acceptor's proof included)
      and is `Ready` once it has sent it. It may send REQUESTs right behind HELLO_FINISH, as a TLS 1.3 client may after
      Finished: frames arrive in order, the acceptor verifies first, and a failed proof closes the session before any
      REQUEST is processed. The initiator's machine reports those streams as it reports every stream open at a peer
      `SESSION_ERROR`, as `Abandoned` (reconciled by their identity, SEAM-20 INV-ERR-13), never as done; no work was
      done on them. Its first capability travels behind HELLO_FINISH; it is
      bound to this channel and its key, so it is worthless unless the acceptor's verification succeeds. The initiator
      receives no RESPONSE before the acceptor has verified, so it never acts on unverified acceptor state. A fourth
      message adds no property (the SEAM-13 owner's reading, 3 November 2026).
    - **Capability key** (SEAM-14 §3.15.1): it may be derived at HELLO_ACK; no capability is accepted before both
      proofs have verified on the accepting side.
    - **Machine** (`nv-stx-rpc::machine`): the initiator builds the frame with `Session::send_finish(proof)` and only
      then may call `hello_verified`; the acceptor's `hello_verified` waits for HELLO_FINISH, and
      `Session::finish_verified` is its only path to `Ready`. `hello_timeout_ms` covers the whole handshake.

### 3.7 Peer authentication per transport

| Aspect | Remote (C1-C4) | Same-DPU local (C1-C3) |
|---|---|---|
| Channel | TCP + TLS 1.3 with mutual certificate authentication; ALPN `nvrpc/1` [PROPOSED] | `AF_UNIX` `SOCK_SEQPACKET` socket at a DEP-defined path, mode 0660, owned by the storage service user and the lb service group [PROPOSED]; it admits only the supervised nv-stx-lb unit (SEAM-12 0x0021, "no other peer"; SEAM-19 §3.9). nv-stx-agent and `nvstx-cp023` reach the CP-019 broker on the separate SEAM-12 socket 0x0026 `storage.broker.local`, never this one (OD-RPC-18 default (b)) |
| Peer identity | client and server certificates bound to admitted service identity (SEAM-13) [ARCH] (MVP §12 L874; §18 L1305) | `SO_PEERCRED` uid/gid/pid checked against the expected supervised unit, plus `channel_binding_proof` signed with the service identity key [ARCH] authenticate endpoint and peer service identity (MVP §12 L934); mechanism [PROPOSED] |
| Early data | disabled [ARCH] (MVP §12 L868) | not applicable |
| Namespace authority | per stream, from `scope` + capability, checked against the peer's authorized namespace set [ARCH] (MVP §12 L874) | identical [ARCH] (MVP §12 L938) |
| Payload confidentiality | mTLS protects control only; RDMA payload confidentiality is SEAM-09/15 [ARCH] (MVP §12 L956) | same-DPU memory; buffer ownership rules of SEAM-09 [ARCH] (MVP §12 L936) |

### 3.8 Scoped context and capability carriage

Every `Dispatch`, every `META` call (except as §3.20 states for the SEAM-03 adapter operations) and every `PEER`
call carries:

1. `ContextClaim` (SEAM-02 §3.13, v1): the serialisable twin of the SEAM-02 RequestContext (tenant/namespace,
   profile ID/version, bucket transform configuration, encryption-profile/domain identity including explicit
   `none`, policy generation, principal, operation, object/version, authorized range, fencing/admission
   references), which the receiving kernel re-validates before minting its own RequestContext [ARCH] (MVP §4 L333).
2. `ScopedCapability`: SEAM-14 token bytes, short-lived, bound to the fields below [ARCH] (MVP §9 L613;
   MVP §12 L874).

The receiving worker checks, in this order, and rejects on the first failure (no partial execution). Checks 2-5 are
SEAM-14 §3.15 verification steps 1-7 in SEAM-14's order, run by `nv-stx-auth`; SEAM-14 owns them and their `AUZ_*`
codes, which the `ErrorStatus` carries, and this table fixes only the `RpcStatus` each maps to. Retry follows
SEAM-14 §6 for that code, as SEAM-20 §3.6 classifies it: for `AUZ_CAPABILITY_INVALID` (`permission_denied`, retry
`refresh`) the issuing kernel (the SEAM-14 §3.15 `CapKind` issuer: the nv-stx-lb kernel for a `Dispatch`, the
sending storage kernel for a PEER call) re-issues the capability once and redispatches before execution, then the
request fails (this covers expiry), and the rejected token is never presented again; for `AUZ_STALE_GENERATION` the
LB refreshes and retries once. Every `CAPABILITY_INVALID` is audited (§7). The worker raises it, so the storage
audit admission records it: a repeat inside a fold window is counted in that window's summary and never dropped
(SEAM-18 §3.7 "Rejection folding").

| # | Check | Failure status | Tag |
|---|---|---|---|
| 1 | Envelope `scope.namespace` is in the session peer's authorized namespace set | `NAMESPACE_MISMATCH` | [ARCH] (MVP §12 L874, L934) |
| 2 | Capability decodes within SEAM-14 bounds and its MAC verifies under this session's capability key (`session_key_id` = HELLO `cap_key_id`, §3.6) (SEAM-14 steps 1-2) | `CAPABILITY_INVALID` (`AUZ_CAPABILITY_INVALID`) | [ARCH] (MVP §9 L613); order and code SEAM-14 [PROPOSED] |
| 3 | Holder binding (SEAM-14 step 3): the holder `InstanceRef` and the device context (`device_context_digest`, SEAM-14 §3.15) equal this worker; the instance generation equals this worker's current HELLO generation. (0.6, D4b) The token carries no execution generation; the execution comparison is the stream's `ExecutionRef` check (§3.9 `Accepted.exec`, §3.14 permit `exec`) | wrong worker or device context: `CAPABILITY_INVALID` (`AUZ_CAPABILITY_INVALID`); stale instance or execution generation: `STALE_GENERATION` (`AUZ_STALE_GENERATION`) | [ARCH] only the corresponding worker and device context may use it (MVP §9 L613); fence replaced instances (MVP §12 L973) |
| 4 | Lifetime on the holder's monotonic clock, plus trusted time when both sides have it (SEAM-14 step 4) | `CAPABILITY_INVALID` (`AUZ_CAPABILITY_INVALID`); re-issued once by the issuing kernel (SEAM-20 `refresh`) | [ARCH] short-lived (MVP §9 L613); time base SEAM-14 [PROPOSED] |
| 5 | In SEAM-14 order: request tenant, namespace, bucket, exact key, internal generation, byte range and operation lie within the capability (step 5; (0.10) for a PUT the request's internal generation is `PutTarget.generation`, never the token's own, INV-RPC-37); holder admission, policy generation and guard digest, writer fencing counter (when relevant) and binding/provider profile are current or refresh succeeds (step 6); the capability is not on the session's revocation list (step 7). (0.14) Step 6 checks the decision's guards from `Dispatch.policy_guards` (§3.10, §3.28), never a set the worker derives (SEAM-14 0.26 §3.15). The order is SEAM-14 0.26 §3.15's (ruling of nv-stx7, 5 November 2026): the digest comparison runs inside step 6, after the MAC and before any re-read of the keys. Storage (E3) hashes the `policy_guards` bytes as carried, never a re-encoding of them; a set whose `guard_digest` differs from the token's is `CAPABILITY_INVALID` (`AUZ_CAPABILITY_INVALID`), because it is not the set the token binds, so a set the token does not bind never drives a metadata read. Only a matching set is re-read: storage reads its keys in the snapshot it admits from, one snapshot per `Dispatch`, in the envelope's namespace only, and a key with no record there (a foreign `BucketId`, a deleted record, a bound `Folder` that now reads Absent) is not current, answered `STALE_GENERATION` (`AUZ_STALE_GENERATION`) byte-identical to a changed generation (SEAM-14 0.26 §3.12). A store failure is `AUTHORITY_UNAVAILABLE` (12) carrying `AUZ_DEPENDENCY_UNAVAILABLE` in its `ErrorStatus`, except metadata quorum loss, which carries `MD_QUORUM_UNAVAILABLE` (SEAM-14 §6 [ARCH]; SEAM-14 0.26 §3.15; ruling of nv-stx7, corrected 6 November 2026) | step 5 or 7: `CAPABILITY_INVALID` (`AUZ_CAPABILITY_INVALID`); step 6: `STALE_GENERATION` (`AUZ_STALE_GENERATION`); (0.14) step 6 `guard_digest` mismatch: `CAPABILITY_INVALID` (`AUZ_CAPABILITY_INVALID`); step 6 store failure: `AUTHORITY_UNAVAILABLE` (`AUZ_DEPENDENCY_UNAVAILABLE`; metadata quorum loss: `MD_QUORUM_UNAVAILABLE`) | [ARCH] (MVP §9 L613; MVP §6 L494; MKT §16 L716) |
| 6 | Required namespace capability set (profile) is implemented by this worker | `DECLINED_INELIGIBLE` | [ARCH] (CONF §1.2 L56; MVP §4 L333) |
| 7 | Enabled plugin gates for the binding generation are satisfied at this worker | gate-specific (SEAM-16) | [ARCH] (MVP §9 L613; MKT §12 L610) |
| 8 | Commit guards apply at publication (SEAM-05/06), not only at dispatch | per guard | [ARCH] (MVP §12 L874) |

[ARCH] Public S3 version aliases are resolved to internal generations before capabilities are created
(MVP §9 L613). [ARCH] No raw client secret key is distributed (MVP §12 L874). [PROPOSED] The
`Authorization` header value (which is not itself a signed header) is not forwarded: `OriginalRequestEvidence`
carries the credential scope and signed-header list instead, because the worker does not reverify SigV4.
[ARCH] The original query is preserved when delegating (MVP §12 L874); for presigned requests that query
contains `X-Amz-Signature`, which is a bearer-like credential until expiry. Whether that one value is forwarded
byte-exact (marked secret-class, never logged, cached or echoed) or redacted is OD-RPC-16; until it is decided,
implementations forward it byte-exact under the secret-class rule, which is the reading consistent with L874.
[ARCH] The receiving worker never re-derives namespace from anything but the broker-derived context; a tenant or
plugin cannot select or widen it (MKT §3 L84).

### 3.9 Exec service methods (C1)

| Method | ID | Request | Response / events | Idempotent on retry | Tag |
|---|---|---|---|---|---|
| `ReserveCredits` | 1 | `{ op_class, est_bytes, est_cpu_us, namespace }` | `CreditGrant { grant_id, credits: u32, staging_bytes: u64, ttl_ms: u32 }` or `DECLINED_OVERLOAD`/`DECLINED_INELIGIBLE` | yes (same request + attempt returns same grant) | [ARCH] reserve before dispatch (MVP §12 L896); shape [PROPOSED] |
| `ReleaseCredits` | 2 | `{ grant_id }` | `Ok` | yes | [PROPOSED] |
| `Dispatch` | 3 | `DelegatedOperation` (§3.10) | `Accepted` then `StreamEvent`s then terminal `Completed` or failure status | duplicate (`request_id`, `route_attempt`) at the same worker attaches to the existing execution | [ARCH] (MVP §12 L971); dedupe rule [PROPOSED] |
| `Reconcile` | 4 | `{ commit_id, fence_if_unpublished: bool }` (idempotent: repeated calls return the same definitive outcome) | `Committed{..}` or `Fenced`; `Pending` only when `fence_if_unpublished = false` | yes | [ARCH] reconcile the same commit ID and locks before any replay (MVP §12 L954, L971); served by the SEAM-05 §3.25 reconciler; fence and idempotency [PROPOSED] |

`Reconcile` is EXEC method 4 and can be sent to any storage worker when the original worker is gone; any
nv-stx-storage worker of the namespace answers it through the SEAM-05 §3.25 reconciler. Load subscription is the
LOAD service (§3.21).

[PROPOSED, OD-RPC-15 (b), 1.0 (fragment 1.0-03)] `Dispatch.credit` is either an existing `grant_id` or `ReserveInline`, in which
case the worker atomically reserves credits and declines with `DECLINED_OVERLOAD` before starting any execution.
MVP §12 L896 says "reserve bounded execution credits at the chosen worker before dispatch"; an atomic
reserve-on-dispatch that cannot start execution without the reservation keeps that wording's intent (no work before a
reservation, at most one alternate), so OD-RPC-15 is closed as (b) (XO GO, 7 November 2026, with co-owner lane nv-stx;
SEAM-21 review owed). The rules:

- **Negotiated only.** `ReserveInline` is sent only on a session that negotiated feature bit 12
  `exec.reserve-inline`, and a `Dispatch` carrying it lists bit 12 in `Envelope.required`; a worker refuses one whose
  `required` lacks bit 12 as `PROTOCOL_VIOLATION`, even on a session that negotiated it (§3.28). Without bit 12 the
  baseline is explicit `ReserveCredits` then `Dispatch`.
- **Where.** The worker reserves at §3.8 check 8's credit step, after every other check, where an explicit grant is
  redeemed: reserve and consume are one step under the credit table's lock, with the credit class of the `Dispatch`
  target (`ReserveInline` carries no terms). A full table is `DECLINED_OVERLOAD` before `Accepted`, before any
  execution or staging; a repeated `Dispatch` of a live execution is the §3.9 dedupe answer (checked first), never
  `DECLINED_OVERLOAD`; an unused explicit grant on the same (`request_id`, `route_attempt`) and terms is adopted.
- **The lb.** An inline `Dispatch`'s `DECLINED_OVERLOAD` before `Accepted` is the reservation's decline and takes the
  single alternate (§3.14). The LB always uses explicit `ReserveCredits` as the probe for workers whose load report is
  stale (MVP §12 L892); until the C3 load reports exist (§3.21) the lb has no report to judge, and its one candidate
  is the session's own worker.

Stream events on an exec stream:

| Event | Sender | Fields | Tag |
|---|---|---|---|
| `Accepted` | worker | `exec: ExecutionRef`, `commit_id: Option<CommitId>` (`Some` for Put, Part, Complete, Copy, Delete; allocated at W1, §3.5), `windows: Vec<WindowGrant>` (SEAM-09 opaque refs for PUT staging), `head: Option<HeadConfirm>` (GET: internal generation, length, representation, ETag), `payload_bind: Option<PayloadChannelToken { namespace: NamespaceId, token: [u8; 32], ttl_ms: u32 /* 10 000 */ }>` (issued by the accepting nv-stx-storage, which owns the payload listener. It is `Some` on every `Accepted` of a same-DPU session (SEAM-09 §3.13, SEAM-12 listener 0x0022). It is also `Some` on every `Accepted` of a remote session that negotiated feature bit 4 `transport.tcp-compat` whose `Dispatch.transport` selects `TransportKind::CompatTlsTcp` (SEAM-09 §3.15, listener 0x0023). Otherwise it is `None` (RDMA, direct cuObject). The token is single use and bound to (this session, `namespace`). The dialler presents it in SEAM-09 `PayloadChannelBind` only when it opens a new payload channel or compatibility connection for that (session, namespace); an unused token expires after `ttl_ms`. Binding semantics are SEAM-09's (§3.13, §3.15)) | [PROPOSED] |
| `WindowGrant` | receiver (LB for GET, worker for PUT) | `grants: Vec<{ window_seq: u32, remote_window: RemoteWindowRef (SEAM-09) }>`; later grants after `Accepted` (SEAM-09 §3.9) | [PROPOSED] |
| `WindowPosted` | producer (worker for GET, LB for PUT) | `seq: WindowSeq` (u32), `logical_offset: u64`, `len: u32`, `window: WindowRef`, `crc32c: u32` | [ARCH] windows and ownership (MVP §12 L952); fields [PROPOSED] |
| `WindowReleased` | consumer | `seq: WindowSeq` (after TLS send/NIC references end, or after private copy) | [ARCH] producer cannot overwrite until consumer releases (MVP §12 L952) |
| `StreamEnd` | sender (payload producer) | `total_len: u64`; sent before the `FinalValidationPermit` (PUT) or `Completed` (GET) | [PROPOSED] |
| `Progress` | worker | `phase: ExecPhase`, `bytes_staged: u64` | [PROPOSED] |
| `FinalValidationPermit` | LB | §3.14 | [ARCH] (MVP §12 L954) |
| `Completed` | worker | `Outcome` (below), `audit: AuditEvidence` | [ARCH] success only after required audit/validation evidence (MVP §12 L854) |

[PROPOSED] `Cancel { reason: CancelReason, transport_reason: Option<u32> /* SEAM-09 TR code */, fence_seq: u64,
detail: string(≤256) }`: SEAM-09's `StreamAbort` is this frame with `transport_reason` set; the meaning of
`fence_seq` is SEAM-09's (§3.9); it is 0 on a cancel that is not a transport abort. `WindowGrant`, `StreamEnd`, `PayloadChannelToken`,
`Cancel` and `FinalValidationPermit` are messages of `schemas/rpc/v1/exec.proto`; their semantics (window
credits, end-of-stream length check, channel binding) are SEAM-09's.

[ARCH] A successful mutation reported by `Completed` is visible to subsequent GET/HEAD/LIST on any node, because
publication is the authoritative CP-019 transaction (MVP §6 L500; MVP §9 L596); no `nv-stx-lb` member or
storage worker serves stale authorization from an unvalidated cache (MVP §6 L500).

```rust
// crates/nv-stx-rpc/src/exec.rs
pub enum Outcome {
    ReadDone { bytes_sent: u64, checksum_verified: bool },
    Committed { internal_generation: InternalGenerationId, public_version_id: Option<PublicVersionId>,
                etag: ETag, commit_id: CommitId },
    PartStaged { upload_id: UploadId, part_number: u16, part_generation: u64, etag: ETag },
    Meta(MetaResultRef),      // bounded inline result or streamed pages (§3.15)
}
pub struct AuditEvidence { pub required: bool, pub persisted: Option<AuditRef> } // SEAM-18
```

### 3.10 `DelegatedOperation` (normalized operation forwarding)

| Field | Type | Rule | Tag |
|---|---|---|---|
| `op` | `S3OperationWire` (wire form of SEAM-07 `NormalizedOperation`, field tags as SEAM-07 §3.9) | the verified, normalized operation (CP-021 contract: parsed/authenticated canonical operation, namespace binding, bounded control/body validation, typed protocol/error mapping); object key bytes exactly as signed, never normalized | [ARCH] (MVP §12 L874; CPD L161; COV L121) |
| `context` | `ContextClaim` (SEAM-02 §3.13, v1) | derived from authenticated namespace authority; re-validated by the receiving kernel | [ARCH] (MVP §4 L333) |
| `capability` | `ScopedCapability` (SEAM-14) carried as opaque bytes plus `ScopedCapabilityId` | bound to the chosen worker and route attempt; verified by `nv-stx-auth` in the worker as §3.8 checks 2-5 (SEAM-14 §3.15 order and codes) | [ARCH] (MVP §9 L613) |
| `policy_guards` | `PolicyGuardSet` DM-CBE bytes (SEAM-02 §3.13b) | (0.14) required: exactly the decision's `PolicyGuardSet`, the bytes whose SHA-256 prefix the capability's `guard_digest` binds (SEAM-14 0.26 §3.15). The lb sends the set its kernel digested into the token, never a rebuilt one. It names no namespace and is read only in the envelope's namespace (SEAM-14 0.26 §3.12). Storage uses it at §3.8 check 5 and never derives the set itself; structural rules in §3.28 "The policy guard set" | [PROPOSED] (0.14; SEAM-14 0.26 §3.12, §3.15) |
| `evidence` | `OriginalRequestEvidence` | method, host, raw path, raw query (byte-exact; presigned `X-Amz-Signature` handling per OD-RPC-16), signed header names, signed header values (byte-exact), credential scope; no `Authorization` header value, no secret key | [ARCH] preserve original request (MVP §12 L874); `Authorization` omission [PROPOSED] |
| `pins` | `PinnedGenerations` | bucket pipeline, provider profile, authorization/policy, binding, placement, topology, configuration generations; writer fence; namespace epoch; lock-policy generation | [ARCH] bucket pipeline, provider profile, authorisation, writer fence, placement (MVP §9 L592) and configuration generation (PCFG L93); [PROPOSED] adding binding (MKT §16 L716), topology (MVP §12 L840), namespace epoch (MVP §7 L568) and prefix lock-policy generation (MVP §7 L566) to the pinned set |
| `target` | `TargetIdentity` | see below | [ARCH] (MVP §6 L494; MVP §9 L599) |
| `credit` | `CreditRef` | `grant_id` (field 1) from `ReserveCredits`; `ReserveInline` (field 2, an empty message) only under feature bit 12, listed in `required` (OD-RPC-15 (b), §3.9) | [ARCH] reserve before dispatch (MVP §12 L896); inline form [PROPOSED] |
| `transport` | `TransportPlan` (SEAM-09 wire form, OD-TR-17) | selected payload path, relay window size/count, explicit fallback profile if any | [ARCH] explicit, never silent fallback (MVP §12 L958) |
| `route` | `RouteDecisionRecord` | reason code, attempt, candidates considered, band; no hint contents | [ARCH] selection reason exposed (MVP §12 L910; §16 L1099) |
| `hooks` | `Option<HookCorrelation>` (SEAM-16 wire form) | correlation ID and `put.admit`/`get.admit`/`get.prepare` receipt refs; the bucket pipeline runs identically for direct, load-balanced, ordinary HTTPS and accelerated requests; byte inspection (`put.inspect`/`get.inspect`) runs at the execution worker, never through an extra LB payload round trip | [ARCH] correlated private checkpoints, not affinity (MVP §20 L1509; MKT §6 L222); identical pipeline (MKT §6 L192); inspection at worker (MKT §6 L243) |
| `direct` | `Option<DirectClientTransfer>` | M2 cuObject only; opaque client token bytes copied from the S3 control request, used once, never cached or logged | [ARCH] (MVP §12 L949, L952); shape [PROPOSED] |

```rust
/// Dispatch-time target. Mutations carry no CommitId here: the storage kernel allocates it at W1 and returns
/// it in `Accepted.commit_id` (§3.5, OD-RPC-10). (0.10) A Put carries the generation the nv-stx-lb kernel minted
/// at authorization and the PUT token binds; storage adopts it at W1 (INV-RPC-37).
pub enum TargetIdentity {
    Read      { bucket: BucketId, key: ObjectKey, generation: InternalGenerationId, range: Option<ByteRange> },
    Put       { bucket: BucketId, key: ObjectKey, declared_len: Option<u64>, generation: InternalGenerationId },
    Part      { upload_id: UploadId, part_number: u16, part_generation: u64, attempt: u32,
                declared_len: Option<u64> },
    Complete  { upload_id: UploadId, parts_digest: [u8; 32] },
    Copy      { source: Box<TargetIdentity> },
    Delete    { bucket: BucketId, key: ObjectKey, version: Option<InternalGenerationId> },
    Metadata  { op: MetaOpKind },            // HEAD, LIST, retention, legal hold, lock ops (SEAM-03/06/07)
}
```

`ByteRange` is SEAM-02 `ByteRange { start, end_exclusive }`, constructed only through checked conversions
(checked arithmetic, MVP §8 L582); this seam defines no range type of its own.

[PROPOSED] Destination-grant bucket ops (#1682, WP-D2-05 task 2 PR-2; `schemas/rpc/v1/exec.proto`,
`nv_stx_rpc::exec`). `BucketTarget.op` gains 6 `CREATE_GRANT` and 7 `REVOKE_GRANT`, whose `Dispatch` op is SEAM-07
`S3OperationId` 56 or 57. Both name the bucket (16 bytes) and no `name`. `CREATE_GRANT` carries `release_digest` = 5,
the extension release's 32-byte digest, and storage mints the grant ID. `REVOKE_GRANT` carries `grant_id` = 6, the
16-byte `DestinationGrantId`. Each field is refused on every other op. `BucketDone.grant_id` = 3 returns
`CREATE_GRANT`'s storage-minted ID, 16 bytes when present and empty for every other op; the lb requires it exactly for
that op.

### 3.11 Worker selection procedure

The procedure runs in `services/nv-stx-lb/src/route/` once per request (never cached as an assignment) and
calls the CP-013 scorer through the in-process `nv_stx_topology::RequestScorer` trait (SEAM-11) [ARCH]
(MVP §12 L818: in-process policy interface, no tenant-worker RPC per routing decision). [ARCH] Selection is
two-level: HAProxy picks the initial `nv-stx-lb` member by health/capacity-weighted round robin, then the member
runs this per-request procedure after TLS termination; no scheduler is authoritative and its caches are
disposable (MVP §12 L870). [ARCH] For reads the initial algorithm is small and deterministic apart from
independent round-robin cursors; PUT and UploadPart use the separate operation-specific policy in the right-hand
column because new payloads have no chunk owners yet (MVP §12 L890). [ARCH] Mount allocation, placement and
request scoring belong to CP-013; the kernel keeps admitted topology/resources, namespace eligibility and
protection constraints and validates the selected plan (MVP §20 L1473; MVP §12 L818).

| Step | Read path (GET, range GET) | PUT, overwrite, UploadPart | Tag |
|---|---|---|---|
| 1 Filter | namespace membership, current fencing epoch, health, codec/crypto/EC/RDMA capability, allowed topology, key availability, admission credits, memory budget, required binding/provider versions and plugin runtime; required namespace capability set first; nodes whose required provider/runtime for a pending binding is not ready are excluded from that feature | same plus writable pool capacity, staging memory, quota, repair reserves | [ARCH] (MVP §12 L818, L892, L908; CONF §1.2 L56; MKT §6 L243; DIST L136) |
| 2 Candidates | up to 4 useful data holders for the range, 2 underutilized eligible nonowners (one inside and one outside the ingress rack when available, rotating), the colocated execution role if present; deduplicated, cap 8 | healthy same-`(site, rack)` ingestion workers plus eligible other-rack workers; an ingress-only LB node is not a candidate | [ARCH] (MVP §12 L893, L908) |
| 3 Estimate | completion time from queue delay, source disk/cache latency, encoded bytes per fabric path, reconstruction, decrypt/decompress rates, worker capacity, client egress, rack boundaries, uplink contention and the logical-byte return hop to the LB | time to durable success: ingress, transforms, required replica/EC writes, metadata publication | [ARCH] (MVP §12 L894, L910) |
| 4 Choose | round robin among candidates within 10% of the lowest estimate, weighted by bounded available capacity; independent per-member cursors | if same-rack candidates are within the 10% band, capacity-weighted round robin among them; otherwise the better remote worker | [ARCH] (MVP §12 L895, L910) |
| 5 Reserve | reserve credits at the chosen worker; on decline or invalidated estimate try at most one other eligible candidate, then bounded local admission or a retryable overload response | same | [ARCH] (MVP §12 L896, L910) |
| 6 Dispatch | `Dispatch` with `route_attempt` and `delegation_depth = 1` | same; for direct cuObject PUT the destination is resolved before RDMA starts | [ARCH] (MVP §12 L912, L971) |

Further rules:

- [ARCH] Unknown or stale telemetry never makes a worker look idle; use conservative weights or probe
  (MVP §12 L892). Unknown topology is not zero-cost local traffic (MVP §12 L842).
- [ARCH] Rack proximity is a soft preference; every request re-evaluates (MVP §12 L844). Routing never
  changes durability placement (MVP §12 L848, L914).
- [ARCH] The receiving `nv-stx-lb` member dispatches directly to the chosen execution worker in any rack; there
  is no mandatory second load-balancer hop in the destination rack (MVP §12 L844). In this protocol the only
  `Dispatch` sender is an `nv-stx-lb` member and `delegation_depth` is always 1.
- [ARCH] Source selection may vary per bounded chunk window; the execution worker is fixed for the request
  (MVP §12 L902), except that after worker loss an explicitly safe recovery of the same pinned version may use
  another worker (MVP §12 L870, L971). Multi-worker transformations within one object are later work and are not
  part of `nvrpc/1` (MVP §12 L902); a future feature bit would add them.
- [ARCH] A live TCP/TLS connection stays attached to its `nv-stx-lb` member (protocol state, not sticky
  policy), but each request on it, including multiplexed requests, reruns this procedure and may choose a
  different execution worker; an established stream stays with its chosen worker unless explicit recovery is
  safe (MVP §12 L832, L870; MVP §18 L1309).
- [ARCH] Telemetry shard assignments (CP-020 publisher on the LB card) never bind S3 requests, multipart
  operations or object ownership to a load balancer (MVP §12 L824).
- [ARCH] Rack-local PUT preference applies only when an eligible ingestion worker is present in the rack; a
  compute-only rack's ingress selects the best eligible remote worker, with no invented rack-local target and no
  reduction in durability (MVP §12 L826; MVP §19 L1400). `SelectionReason::ComputeOnlyRackRemote` records it.
- [ARCH] The scheduler prefers the owner under spare capacity and offloads to a nonowner only when the full path
  benefits, including TLS termination and backend relay cost; it never requires offload when every path is
  saturated and applies backpressure instead (MVP §12 L900; MVP §18 L1234, L1306).
- [ARCH] Security membership is mandatory and performance locality preferential (CONF §12 L450); in a
  confidential namespace a low-load ordinary BlueField worker is eligible for ciphertext operations only, never
  for decryption because it is idle (CONF §5.1 L181).
- [ARCH] Locality/load routing becomes the default only after its workload profiles meet baseline targets
  within declared regression/overhead budgets; the losing cases and the fallback policy are published; plain round
  robin and locality-only remain selectable for comparison (MVP §18 L1306, L1364).
- [ARCH] HEAD, LIST, search, retention and lock operations select a healthy low-queue metadata service path;
  chunk ownership gives no benefit (MVP §12 L965). COPY/upload-part-copy may prefer source locality within
  the namespace (MVP §12 L916, L967).

```rust
// crates/nv-stx-rpc/src/route.rs (records shared by LB, diagnostics and Dispatch)
#[repr(u16)]
pub enum SelectionReason {
    LocalDataPreferred = 1, NonownerOffload = 2, ColocatedRole = 3, SameRackPut = 4,
    RemotePutFaster = 5, RoundRobinFallback = 6, AlternateAfterDecline = 7, MetadataPath = 8,
    SourceLocalityCopy = 9, ComputeOnlyRackRemote = 10,
}
pub enum CandidateRole { DataHolder, Nonowner, Colocated, SameRackIngest, RemoteIngest, MetadataPath }
pub struct RouteDecisionRecord {
    pub attempt: RouteAttemptId,
    pub chosen: InstanceRef,          // SEAM-11 wire form
    pub reason: SelectionReason,
    pub band_floor_us: u64,           // lowest estimate
    pub band_ceiling_us: u64,         // floor * (100 + band_pct) / 100, checked
    pub candidates_considered: u8,    // <= 8
    pub fallback: Option<FallbackReason>, // HintMiss, HintStale, IndexLag, ScorerUnavailable
}
pub const MAX_CANDIDATES: usize = 8;            // MVP §12 L893 initial tuning value
pub const MAX_DATA_HOLDERS: usize = 4;
pub const MAX_IDLE_NONOWNERS: usize = 2;
pub const NEAR_BEST_BAND_PCT: u32 = 10;         // MVP §12 L895, L910
pub const MAX_ALTERNATES_AFTER_DECLINE: u8 = 1; // MVP §12 L896
pub const LB_DELEGATION_DEPTH: u8 = 1;          // PROPOSED, from MVP §12 L896/L971
```

### 3.12 Credits and backpressure

| Rule | Tag |
|---|---|
| Credits are reserved at the chosen worker before any execution; a decline costs no partial work | [ARCH] (MVP §12 L896) |
| Credit classes: `Read`, `Write`, `Meta`, `PeerStage`, `PeerFetch`; each worker exposes per-class and per-namespace availability in load reports, limited to namespaces the subscribing LB is authorized for | [PROPOSED]; namespace privacy [ARCH] (MVP §12 L898) |
| Unit: one credit is one admitted concurrent operation slot of its class at that worker; staging/relay memory is reserved in the same grant as `staging_bytes`, so a grant can fail on either slots or bytes | [PROPOSED] |
| `grant_ttl_ms` default 2 000; an unused grant expires and is reclaimed | [PROPOSED] |
| Credit accounting, smoothing and a minimum improvement threshold prevent herding onto one idle node | [ARCH] (MVP §12 L896); values `route.min_improvement_pct`, `route.min_improvement_us` and `load.ewma_alpha_permille` are SEAM-11 §3.28 keys (§3.25) [PROPOSED] |
| Bounded per-role queues; a slow local storage process cannot exhaust LB ingress memory | [ARCH] (MVP §12 L938); bound `queue.pending_dispatch_per_session` (§3.25) [PROPOSED] |
| Metadata, commit and audit progress stays available under TLS bursts, transforms or console fan-out, through per-service limits and bounded backpressure | [ARCH] (MVP §3 L234) |
| `Meta` credits and C4 messages on the publication path (`StageProtected`, `StageStatus`) draw from a reserved share that `Read`/`Write` admission cannot consume; the share's size is credit policy owned by SEAM-21 §3.14 (`credits.meta_reserved_pct` in `schemas/config/admission.v1.schema.json`, proposed default 20 %) | [PROPOSED] (implements MVP §3 L234) |
| Credits are capacity reservations only; quota, admission grants and their policies are SEAM-21 and are reserved through namespace authority, never in LB memory or a scheduler adapter's memory | [ARCH] (MVP §6 L458; MVP §12 L852; FPC L108; FUTURE-AI-DATA-CENTER-PLAN §6 L91) |
| Concurrent gateways (`nv-stx-lb` members), multipart uploads and jobs cannot spend the same quota twice; claim, complete, abort, timeout and recovery are idempotent accounting transitions; this seam's `ReserveCredits`/`ReleaseCredits` are idempotent on (`request_id`, `route_attempt`) and `grant_id` so retries never double-reserve | [ARCH] (MVP §6 L458; ADMIN L214); RPC idempotency keys [PROPOSED] |
| Control-event credits (`STREAM_CREDIT`) bound queued events per stream (default 16) | [PROPOSED] |

### 3.13 Relayed GET (standard HTTPS)

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant L as nv-stx-lb
  participant M as CP-019 adapter (META)
  participant W as Execution worker (nv-stx-storage)
  participant H as Holder (nv-stx-storage peer)
  C->>L: TLS GET /bucket/key (Range)
  L->>L: SigV4 + CP-018 authz (SEAM-07/14)
  L->>M: ResolveRead(bucket, key, version selector, range)
  M-->>L: head (internal generation) + page placement summaries
  L->>L: select worker (3.11), mint capability
  L->>W: ReserveCredits(Read) (folded into Dispatch as ReserveInline under bit 12, OD-RPC-15 (b))
  W-->>L: CreditGrant(grant_id)
  L->>W: Dispatch(Read{generation, range}, credit=grant_id)
  W->>W: checks 3.8, plugin gates, get.admit/get.prepare state
  W-->>L: Accepted(exec, HeadConfirm)
  L->>W: WindowGrant(relay windows in LB registered memory)
  opt nonowner execution
    W->>H: PEER FetchSource(generation, records/fragments)
    H-->>W: encoded records via SEAM-09
  end
  L-->>C: HTTP headers (after whole-object gates)
  loop each relay window
    W-->>L: WindowPosted(seq, offset, len) [bytes via RDMA or local]
    L-->>C: TLS send
    L->>W: WindowReleased(seq)
  end
  W-->>L: StreamEnd(total_len)
  W-->>L: Completed(ReadDone)
```

- [ARCH] The worker RDMA-transfers verified logical bytes into the LB's namespace-private registered relay
  windows; the LB encrypts and streams HTTPS (MVP §12 L946; MVP §9 L611).
- [ARCH] The version is pinned through the response; after response bytes start, no other version is spliced;
  only verified missing chunks of the same version may be recovered, otherwise the response is terminated
  (MVP §12 L964, L971; MVP §6 L494).
- [ARCH] A whole-object gate finishes before any bytes escape (MVP §9 L607).
- [PROPOSED] The LB sends HTTP response headers only after `Accepted` with a `HeadConfirm` that matches the
  resolved head.
- [PROPOSED] (#1099, B3; operator: "one metadata snapshot per GET across lb and storage") **An unresolved `Current`
  GET.**
  - `ReadTarget.generation` (field 3) may be empty: an unresolved read of the current version, which the worker
    resolves in the snapshot it admits from. A non-empty value keeps its meaning.
  - `oneof span { ByteRange range = 4; RangeSpec range_spec = 5; }`. `range_spec` is the S3 Range as sent, in typed
    form (`first` and `last`, `first` alone, or `suffix_len`), which the worker resolves against the length it reads:
    clamp and suffix, and an unsatisfiable range is `IO_INVALID_RANGE` (416). Any other combination is refused as
    malformed at the structure check, never 416. Neither field means the whole object.
  - Field 6 `if_match` (≤ 64 bytes; empty is none) is evaluated at the worker after the resolve and before `Accepted`:
    a mismatch is `IO_PRECONDITION_FAILED` (412), and no byte is sent. Fields 7-9 are reserved for `if_none_match`
    (304), `if_modified_since_ms` (304) and `if_unmodified_since_ms` (412), each to be evaluated at the worker before
    `Accepted` when CP-021 stops refusing it. Today CP-021 refuses all three with 501 `S3_HEADER_UNSUPPORTED` before
    normalization (SEAM-07 INV-S3-22), and an If-Match with several tags, or one tag that is too long, takes the
    lb-resolved path, which answers 412.
  - `HeadConfirm` fills field 4 `etag` and adds 5 `public_version`, 6 `last_modified_ms`, 7 `content_type` (≤ 1,024
    bytes, `LbReadPlan.content_type`'s bound) and 8 `served` (the range served; absent is the whole object). The
    object's length is field 2. For an unresolved read the lb adopts the head, never compares it, and renders the
    response from it before the first window; for a resolved read the match above is unchanged.
  - §3.8 check 5 for an unresolved read: the capability binds bucket, key and selector `Current`, with no generation
    (SEAM-02 §3.13). The worker resolves in the same snapshot as its currency check, re-reads the carried
    `policy_guards` there (SEAM-14 §3.15 step 6), and pins the resolved generation for the execution (SEAM-05
    INV-IO-28). An unresolved read with an absolute `range` is admitted and served within its binding (L4); the
    §3.19 dedupe terms carry neither `range_spec` nor `if_match`.
  - Control round trips before a GET's first payload byte drop from 3 to 2 (`ReserveCredits`, `Dispatch`):
    `ResolveRead` leaves the GET path. It stays for HEAD, GetObjectTagging, DELETE and the COPY source (SEAM-03 §3.16
    item (f)).
  - **Deploy order: storage before lb.** The unresolved `ReadTarget` has no HELLO feature bit. A storage built before
    it refuses the zero-generation capability binding, so a new lb in front of an old storage fails every GET closed
    (M4; accepted by the SEAM-08 co-owner).
- [ARCH] Owner locality does not remove the ordinary HTTPS relay hop: remote execution still returns logical
  response bytes to the LB; only an execution role colocated with the LB avoids that relay (MVP §12 L922, L930;
  CHECK L99). Benchmarks therefore report encoded backend fetch bytes and expanded relay bytes separately.
- [ARCH] Ordinary HTTP proxying is not used for remote internal bulk payloads when the qualified RDMA path is
  available and admitted; same-DPU execution uses the local IPC transport (MVP §12 L942).

### 3.14 Relayed PUT and UploadPart with final-validation permit

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant L as nv-stx-lb
  participant W as Execution worker
  participant P as Protection targets (PEER)
  participant M as CP-019 (publication)
  C->>L: TLS PUT (aws-chunked or plain body)
  L->>L: SigV4 seed, authz, pin generations, put.admit
  L->>L: select worker with PUT policy (3.11)
  L->>L: mint generation + PUT token for the chosen worker (SEAM-14 3.15)
  L->>W: Dispatch(Put{generation}, credit)
  W->>W: W1 reserve quota/staging, allocate commit_id, adopt generation
  W-->>L: Accepted(exec, commit_id, staging WindowGrants)
  loop bounded windows
    L->>L: verify chunk signature/checksum incrementally, update content MD5
    L->>W: WindowPosted(seq, offset, len) [bytes via SEAM-09]
    W->>W: private copy, digest update, transforms
    W->>P: StageProtected(stage_id, records) (replicas or EC fragments)
    W->>L: WindowReleased(seq)
  end
  P-->>W: StageReceipt with SEAM-04 DurabilityReceipts (all required targets)
  W->>W: persist staged manifest + receipts (MVP §9 step 4)
  L->>L: final framing/length, trailers, checksums valid
  L->>W: StreamEnd(total_len)
  L->>W: FinalValidationPermit(commit_id, exec, actual_len, digest, content_md5, checksums)
  W->>W: match permit to own stream digest/length (MVP §9 step 5)
  Note over W,P: receipts and the permit may arrive in either order; publication needs both
  W->>M: publication transaction (SEAM-03/05 guards)
  M-->>W: committed
  W-->>L: Completed(Committed{generation, version, etag})
  L-->>C: 200 OK
```

`FinalValidationPermit` (carried on the exec stream as a `StreamEvent`; SEAM-09 §3.10 consumes it as
`nv_stx_rpc::FinalValidationPermit` and owns the matcher). This seam owns the message: fields, authentication
and encoding, as message `FinalValidationPermit` in `schemas/rpc/v1/exec.proto` (OD-RPC-17 decided). SEAM-05
owns the binding requirements of MVP §12 L954 and the rule that publication waits for a matched permit.

| Field | Type | Rule | Tag |
|---|---|---|---|
| `permit_id` | `PermitNonce` (16 random bytes, §3.5) | unique; not a SEAM-02 ID kind | [PROPOSED] |
| `tenant`, `namespace` | SEAM-02 IDs | equal stream scope | [ARCH] (MVP §12 L954) |
| `target` | `Put{commit_id}` or `Part{upload_id, part_number, part_generation, commit_id}` | equal dispatch target; `commit_id` equals `Accepted.commit_id` | [ARCH] (MVP §12 L954) |
| `exec` | `ExecutionRef` | equal `Accepted.exec` | [ARCH] (MVP §12 L954) |
| `actual_len` | u64 bytes | decoded payload length actually relayed; equals `StreamEnd.total_len` | [ARCH] (MVP §12 L954) |
| `digest` | `Digest { alg: u32 (field 1), value: bytes (field 2) }` (32 bytes for alg 1, 4 for alg 2) | over the decoded payload bytes in logical order. Alg 1 SHA-256 (32 bytes; OD-RPC-12) is the default. Alg 2 CRC-32C (Castagnoli, reflected polynomial 0x82F63B78, 4 bytes big-endian; feature bit 18 `permit.crc32c`) only under §3.28's alg-2 rule. The value length is fixed by the alg | [ARCH] digest of received bytes (MVP §12 L954); algorithm [PROPOSED] |
| `content_md5` | `[u8; 16]` | MD5 of the decoded payload bytes; drives the S3 ETag (SEAM-07 §3.11 `FinalValidation.content_md5`); the worker writes it into the version or part record | [PROPOSED] |
| `checksums` | `ChecksumSet` (SEAM-07 vocabulary) | values of every validated `x-amz-checksum-*` header or trailer (trailers arrive only at end of body); the worker writes them into the version or part record | [PROPOSED] |
| `validated` | `ValidatedChecks` bitset (SEAM-05 §3.9 bits: `FRAMING`, `LENGTH`, `STREAM_SIGNATURE`, `TRAILER`, `CHECKSUMS`) | every bit required by the request must be set | [PROPOSED] |
| `issuer` | LB `InstanceRef` (`InstanceId` + `instance_generation`, SEAM-11) | | [PROPOSED] |
| `auth` | MAC under the session's permit key (0.6: `alg` 1 HMAC-SHA256, §3.6 rule 14, §3.28) | verifiable after the session ends and persisted with the staged manifest, so reconcile can prove delivery (OD-RPC-08 option (b)) | [ARCH] authenticated permit (MVP §12 L954); form [PROPOSED] |

[PROPOSED] The permit has no wall-clock expiry (no `issued_at`/`expires_at` field): the worker applies the
relative "Permit wait after last window" timeout of §3.18 on its own monotonic clock (INV-RPC-27).

Worker rules:

1. [ARCH] The worker independently computes length and digest over the bytes it received and matches them to
   the permit before part success or object publication; the window count alone is insufficient
   (MVP §12 L954).
2. [ARCH] Received shared buffers are adversarial; the worker validates a private immutable snapshot
   (CONF §6 L306; MVP §12 L936).
3. [ARCH] An invalid stream abandons staged data and prevents publication even if windows already arrived
   (MVP §12 L952). Loss of the LB before the permit leaves staged data only (MVP §12 L954).
4. [ARCH] Transforms and protection writes may proceed before the permit; publication may not
   (MVP §9 L594-L596).
5. [ARCH] For direct cuObject uploads, the worker performs the equivalent complete payload validation under the
   LB's request authority; an empty HTTP control body proves nothing (MVP §12 L954).
6. [PROPOSED] The permit is persisted with the staged manifest (SEAM-03/05), so `Reconcile` and recovery can
   distinguish "permit delivered" from "never validated".
7. [ARCH] Upload bytes are received into core-owned bounded buffers over the existing HTTPS/local-IPC/RDMA path;
   optional inspectors see only granted logical windows; unverified upload bytes stay non-public
   (MKT §6 L231; MVP §9 L593).

Worker-side write state machine. [ARCH] MVP §9 orders the steps as: transforms and protected writes with
durability receipts and the persisted staged manifest (step 4, L594-L595), then transport/checksum validation
including the LB permit (step 5, L596), then publication; crash states are reserved, data durable, manifest
staged, committed, abandoned (MVP §9 L601). [PROPOSED] Because the permit is issued by the LB as soon as the body
validates, the worker accepts it in any state from `BodyReceived` on, records it, and only publishes when both
the staged manifest and the matched permit exist:

```mermaid
stateDiagram-v2
  [*] --> Reserved: Dispatch accepted (credits, staging)
  Reserved --> Receiving: first WindowPosted
  Receiving --> Receiving: window (private copy, digest, transform, StageProtected)
  Receiving --> BodyReceived: last window
  Receiving --> Abandoned: PAYLOAD_INVALID, Cancel, idle timeout, session lost
  BodyReceived --> ManifestStaged: all required DurabilityReceipts (in StageReceipts), staged manifest persisted (crash state "manifest staged")
  BodyReceived --> PermitMatched: permit matches length+digest+exec before staging completes
  PermitMatched --> ReadyToPublish: all required DurabilityReceipts, staged manifest persisted with permit
  ManifestStaged --> ReadyToPublish: permit matches; permit persisted with staged manifest
  BodyReceived --> Abandoned: permit mismatch, Cancel, session lost before permit
  ManifestStaged --> Abandoned: permit mismatch, permit timeout, Cancel, session lost before permit
  PermitMatched --> Abandoned: protection target lost with no replacement under the same policy (MVP §11 L770), Cancel
  ReadyToPublish --> Committed: publication transaction succeeds
  ReadyToPublish --> Abandoned: guard failure or commit fenced by Reconcile
  Committed --> [*]
  Abandoned --> [*]: staged data reclaimed by CP-017 (SEAM-05)
```

Crash-state mapping [PROPOSED]: `Reserved`/`Receiving` = reserved; `BodyReceived`/`PermitMatched` with every
required receipt held but the staged manifest not yet persisted = data durable (otherwise reserved, with partial
receipts reconciled by `StageStatus`); `ManifestStaged`/`ReadyToPublish` = manifest staged; `Committed` = committed;
`Abandoned` = abandoned. A crash never exposes a partial object (MVP §9 L601).

LB-side operation state machine:

```mermaid
stateDiagram-v2
  [*] --> Selecting
  Selecting --> Reserving
  Selecting --> Dispatched: ReserveInline (bit 12, OD-RPC-15 (b))
  Reserving --> Selecting: declined (once; the single alternate)
  Reserving --> Overloaded: declined twice (bounded local admission, then retryable overload)
  Reserving --> Dispatched
  Dispatched --> Streaming: Accepted
  Dispatched --> Selecting: rejected before execution (STALE, DRAINING, INELIGIBLE; DECLINED_OVERLOAD of a ReserveInline Dispatch)
  Dispatched --> Failed: FAILED before Accepted (W1 reject, for example ADM_QUOTA_EXCEEDED)
  Streaming --> PermitSent: PUT body fully validated
  Streaming --> Failed: payload invalid, client abort, worker lost (PUT)
  PermitSent --> Completed: Completed received
  PermitSent --> Uncertain: session lost, deadline
  Uncertain --> Completed: Reconcile = Committed
  Uncertain --> Failed: Reconcile = Fenced
  Overloaded --> [*]
  Completed --> [*]
  Failed --> [*]
```

### 3.15 Multipart, COPY, DELETE and metadata-path operations

| Operation | Routing and RPC rule | Tag |
|---|---|---|
| UploadPart | Per-upload server affinity: the session to the storage server holding the upload (in a pool of several targets, target 0's node until an upload can name its own node, E4b-2; lb `pick_upload_step`, Joining or Draining included), never a per-part selection; a retryable `503` when membership routes nothing to it, never another server; `Part` target with part generation, attempt and logical offsets | [ARCH] (MVP §12 L916, amended by operator ruling q182, 22 November 2026; MVP §9 L599) |
| CompleteMultipartUpload | `Complete` target referencing protected part manifests; the worker holding the upload (per-upload server affinity, q182; never another worker, which would answer NoSuchUpload); no payload gathering into one rack; authoritative commit path with writer fencing | [ARCH] (MVP §12 L916, L967) |
| Initiate, ListParts, ListMultipartUploads, Abort | metadata path; all state in namespace authority; any LB receives each step; Initiate and Abort run on the worker holding the upload (in a pool of several targets, target 0's node until E4b-2; Initiate takes its least-loaded session that accepts new writes, lb `pick_create`) | [ARCH] (MVP §7 L511; MVP §12 L830, L916, both amended by q182) |
| COPY, UploadPartCopy | source-data-aware; may prefer source locality within the namespace (UploadPartCopy reads the source on the source's holder and writes the part on the worker holding the upload, q182) | [ARCH] (MVP §12 L916, L967) |
| DELETE | authoritative commit path, conditional checks, writer fencing | [ARCH] (MVP §12 L967) |
| HEAD, LIST, search, retention, legal hold, writer-lock ops | `Metadata` target to a healthy low-queue metadata service path; ordered listing preserved | [ARCH] (MVP §12 L965) |

[PROPOSED] Results larger than one frame (LIST pages, multipart part listings) are returned as a sequence of
`RESPONSE` frames, each a bounded `ResultPage`, the last with `END_STREAM`. A page never exceeds
`max_frame_body`; the S3 page limits themselves are SEAM-07.

### 3.16 Direct cuObject paths (M2, feature `direct.cuobject`)

- [ARCH] The LB terminates control HTTPS, authorizes and coordinates; the selected namespace worker pushes or
  pulls payload directly with the client's authorized registration; the LB retains HTTP control and
  completion (MVP §12 L923, L949).
- [ARCH] The data-serving worker enforces binding generation, validation and release policy before usable
  transfer authority is issued; an LB-only callback is insufficient (MKT §12 L610; MVP §20 L1524).
- [ARCH] Success is returned only after all authorized payload transfers complete; PUT also requires full
  durable publication (MVP §12 L926). One execution worker per operation/descriptor window initially
  (MVP §12 L928).
- [ARCH] Never change transport after partial client RDMA without draining/fencing the previous operation and
  negotiating a safe retry (MVP §12 L958, L971).
- [PROPOSED] `DirectClientTransfer { client_token: bytes, offsets, len }` is opaque to this seam; token
  format, bounds and lifetime are qualified in M0 against the pinned cuObject release (SEAM-09/10) and are not
  specified here.

### 3.17 Cancellation

| Trigger | Action | Tag |
|---|---|---|
| Client disconnect, client abort, LB deadline | LB sends `CANCEL(stream)`; worker stops issuing new work, completes or fences outstanding DMA, then releases windows; reply `CANCELLED` | [ARCH] fence before reuse (MVP §9 L613; MVP §12 L936) |
| Invalid upload (signature, trailer, checksum, length) | `CANCEL(PayloadInvalid)`; worker abandons; never publishes | [ARCH] (MVP §12 L952) |
| Worker drain or revocation | worker sends `CANCEL` or `GOAWAY`; LB reselects only if execution has not started | [ARCH] (MVP §12 L860, L971) |
| Cancel after publication committed | no effect; outcome stays `Committed`; reported through `Reconcile` | [ARCH] after-commit cannot veto (MVP §9 L597) |

[ARCH] Cancellation, process restart and stale-generation messages cannot permit early buffer reuse
(MVP §12 L936). [ARCH] A failed ingress cannot be assumed to have cancelled a remote DMA (MVP §12 L971).

### 3.18 Deadlines and timeouts

| Item | Default | Bound | Tag |
|---|---|---|---|
| `budget_ms` on control calls (ReserveCredits, ResolveRead, Reconcile) | 2 000 | 100..30 000 | [PROPOSED] |
| Exec stream idle (no window, event or permit) before worker abandons a write | 60 000 | 5 000..600 000 | [PROPOSED] |
| Permit wait after last window | 30 000 | 1 000..300 000 | [PROPOSED] |
| `rpc.session_drain_ms` (exec/peer session drain) | 30 000 | configurable, always finite | [ARCH] bounded drain (MVP §12 L860); value [PROPOSED] |
| Large-object streams | no total-duration limit on a progressing stream | progress deadlines only | [ARCH] control-envelope/idle limits must not reject supported large streams (MVP §7 L504; §18 L1340) |

[PROPOSED] Deadlines cross the wire as remaining milliseconds, converted to the receiver's monotonic clock on
arrival. No request deadline compares wall-clock times between nodes. (The fsp01 card clock is more than a
year behind after reboot; tests must pass with that skew.) Capability expiry uses the SEAM-14 time base.

### 3.19 Idempotency, retries and reconciliation

| Phase reached | Re-select another worker? | Client-visible rule | Tag |
|---|---|---|---|
| Before credits granted | yes | none | [ARCH] (MVP §12 L896) |
| Credits declined | at most one alternate, then bounded local admission or retryable overload | SEAM-07 maps overload (for example `SlowDown`/503) | [ARCH] (MVP §12 L896) |
| Dispatched, rejected before execution (`STALE_GENERATION`, `DRAINING`, `DECLINED_INELIGIBLE`) | yes, new `route_attempt`; this consumes the single alternate, after which the LB applies bounded local admission or a retryable overload response | none | [ARCH] reselection (MVP §12 L971) and one alternate (MVP §12 L896); counting rule [PROPOSED] |
| Dispatched, no answer within budget | `CANCEL`; reads may reselect; writes for which no Accepted was received may reselect; the first worker's Reserved candidate (if any) is abandoned at staging-lease expiry (SEAM-05 §3.25); also consumes the single alternate | none | [PROPOSED] derived from MVP §12 L896, L954, L971 |
| GET, response bytes not yet sent | yes, same pinned generation | none | [ARCH] (MVP §12 L971) |
| GET, response bytes sent | only recovery of verified missing chunks of the same version, else terminate | truncated response | [ARCH] (MVP §12 L971) |
| PUT/part, payload windows sent, no permit | no; LB does not buffer whole objects to replay | request fails; client retries as a new request | [ARCH] no whole-object buffering (MVP §12 L952); fail rule [PROPOSED] |
| Permit delivered, outcome uncertain | `Reconcile(commit_id, fence_if_unpublished = true)` through any storage worker | definitive success or failure | [ARCH] reconcile, never blind replay (MVP §12 L954; MVP §9 L597); fence [PROPOSED] |
| LB member lost | another member resolves committed upload/operation identities on a safe client retry; cannot inherit TLS, permit in progress or registered memory | client retries | [ARCH] (MVP §12 L854) |

[PROPOSED] `Reconcile` with `fence_if_unpublished` runs as one CP-019 transaction: if the commit ID is
published it returns `Committed{..}`; otherwise it records a commit fence so a later publication attempt with
that commit ID fails its guard. The publication transaction checks this fence (SEAM-03/05). This turns every
uncertain relayed write into exactly one definitive outcome without blind replay.

[ARCH] Duplicate dispatch is prevented by route attempt ID, execution generation and bounded delegation
depth (MVP §12 L971). [PROPOSED] A worker keeps a bounded dedupe table keyed by (`request_id`,
`route_attempt`) for the stream lifetime plus `grant_ttl_ms`, at most `exec.dedupe_entries_per_session` entries
(default 16,384, at least twice `rpc.max_streams_per_session`); when full, new `Dispatch` frames on that session get
`RESOURCE_EXHAUSTED` rather than evicting a live entry, and the worker logs a rate-limited warn with the refused count.
The bound is sized from the admission rate: entries ≥ peak admissions/s per session × `grant_ttl_ms`, so 16,384
admits about 8.2k `Dispatch`/s per session over a 2 s `grant_ttl_ms` (#1200, bbacfcc4e; it was 2,048 until
8 November 2026, which capped a session near 1k/s: arm64 64 KiB GET c32 refused 4,203 dispatches). An entry holds a
SHA-256 digest of the admitted terms, never the terms: domain `nv-stx/rpc/exec-dedupe-terms/v1\0`, then tenant,
namespace, `capability_id`, bucket and generation (16 B each), `declared_len` tagged (0, or 1 then 8 B), and the key
with a u64 length prefix; an equal digest is the dedupe answer and any other digest is the concealed refusal. Expired
entries leave through a FIFO queue. About 1.6-2.4 MiB per session at the bound (an entry is the key, the digest and
a FIFO slot). This table is separate from SEAM-14's first-seen `SeenTable`, which is unchanged.

### 3.20 Placement-hint query and invalidations (C2)

[ARCH] The LB calls the CP-019 metadata adapter over narrow authenticated local IPC or mutually authenticated
RPC; the adapter derives scope from verified authority, resolves the authorized version and returns a minimal
placement plan; the LB has no raw database/PD credential or arbitrary query interface (MVP §12 L880; MVP §6
L387).

C2 carries exactly the closed operation set of the CP-019 LB adapter that SEAM-03 §3.16 owns
(`LbAdapterRequest`), with SEAM-03's names and fields (logical messages in SEAM-03's
`schemas/rpc/md-lb-adapter.v1.proto`; this seam wraps them in the envelope, assigns method IDs and owns encoding and
deadlines) [PROPOSED]. (0.7) There is no separate `meta.proto`: the META bodies are members of `envelope.proto`'s
`Envelope.body` and `ResponseEnvelope.body` oneofs, typed by SEAM-03's messages (§3.28). The set is read-only except
`AppendMeterCheckpoint`, the single write the adapter accepts (SEAM-03 OD-MD-22, INV-MD-61):

| Method | ID | Request | Response | Tag |
|---|---|---|---|---|
| `ResolveRead` | 1 | `{ ctx: LbVerifiedContext, bucket, key, version, range, window_pages: u16 (≤ 16) }` | `LbReadPlan` (SEAM-03 §3.16, distinct from SEAM-05's IO `ReadPlan`: sealed plan token, generation, version sequence, kind, length, ETag, release state, `pages: Vec<PageSummary>`, placement generation, `ttl_ms: u32` relative to the response, `confidence: u8`) | [ARCH] reuse the GET's authoritative lookup; no second lookup for routing (MVP §12 L884); field set SEAM-03 [PROPOSED] |
| `PageWindow` | 2 | `{ plan: ReadPlanToken, from_page, count }` | `{ pages: Vec<PageSummary> }` | [ARCH] refine as later pages enter the pipeline (MVP §12 L884) |
| `SubscribeInvalidations` | 3 | `{ namespace, from }` (SEAM-03 `Frontier`) | stream of SEAM-03 `InvalidationDelivery`: `Batch { from, events, reached }`, whose events each carry their SEAM-03 `(partition, commit_order)` and class `routing.invalidate` (hints) or `limits.changed { scope, limits_generation }` (SEAM-21 rate/concurrency terms), with `from`/`reached` as per-partition `Frontier`s; or `ResetRequired { resume_from: Frontier }` (subscription backlog overflow, or `from` behind the retained outbox: the SEAM-03 §3.12 `MD_FEED_GAP` condition) | [ARCH] scoped invalidations via private outbox; gaps invalidate (MVP §12 L886); `limits.changed` [PROPOSED] (SEAM-03 §3.16; SEAM-21 §3.11); per-partition frontiers [PROPOSED] (SEAM-03 §3.16; SEAM-11 §3.23) |
| `LookupCredential` | 4 | `{ endpoint: EndpointId, endpoint_generation: EndpointGeneration, access_key_id (ASCII, ≤ 128 B), date (ASCII yyyymmdd, 8 B), region (ASCII, ≤ 32 B) }`, all always present (plain values with SEAM-07 §3.6.4 bounds; served by SEAM-14 `CredentialAuthority::derive`) | SEAM-03 `CredentialAnswer`: the date- and region-scoped signing key with `CredentialRef`, `principal`, `namespace_id`, `restriction` and `not_after_ms` (the SEAM-07 §3.6.4 `SigningKeyGrant` fields, which nv-stx-lb maps into the grant), plus (0.15, SEAM-03 0.32) the principal's `principal_kind`, `principal_home` and `membership`, which nv-stx-lb keeps beside the grant; never the client secret key | [ARCH] no raw client secret key is distributed (MVP §12 L874); shape decided by SEAM-03 OD-MD-12 with SEAM-14 OD-AUZ-01 [PROPOSED] |
| `LookupLimits` | 6 | `{ ctx: LbVerifiedContext, scopes: Vec<QuotaScopeRef> }` (namespace, bucket or principal-in-namespace) | `LimitsAnswer { terms, limits_generation }` (SEAM-03 §3.16; semantics SEAM-21 §3.11); read-only, idempotent | [PROPOSED] (SEAM-03 §3.16; SEAM-21 §3.11) |
| `AppendMeterCheckpoint` | 7 | `{ namespace, producer_id: ProducerId (SEAM-02 TypedId 0x00A0), producer_kind: u8 (SEAM-18 §3.18 ProducerKind code; must be 1 = LbRelay; plain value as in SEAM-03 §3.16), producer_index: u16, boot_epoch: u64, seq: u64, parts }`; `parts` are encoded SEAM-25 `MeteringEvidence`, ≤ 52 parts of ≤ 16 KiB each, opaque to this seam | `Committed { commit_order: u64 }` or `Duplicate { commit_order: u64 }` (SEAM-03 `AppendMeterCheckpointResult`); idempotent on (`producer_id`, `boot_epoch`, `seq`) | [PROPOSED] (SEAM-03 §3.16, OD-MD-22, INV-MD-61; SEAM-18 §3.18; SEAM-25 §3.10, OD-BIL-02); keeps [ARCH] no raw database/PD credential or arbitrary query interface (MVP §12 L880) |
| `ReadPolicyState` | 8 | `{ endpoint: EndpointId, endpoint_generation, credential: CredentialRef, guard_keys: ≤ 32 PolicyGuardKey (SEAM-14), bucket: Option<name ≤ 63 B> }` | SEAM-03 `PolicyStateAnswer` (wire fields, SEAM-03 §3.16): 1 `guards` ((key, generation) pairs), 2 `bucket_context` (`Option<BucketContext>`), 3 `bucket_policy` (present exactly with the bucket context, 0.16), 4 `bucket_owner` and 5 `namespace_owner` (`PrincipalId`s, 0.18), and 6 `namespace_authority` (`NamespaceAuthorityView`, **required in every answer**, SEAM-03 0.25), all at one read timestamp; read-only, idempotent | [ARCH] no arbitrary query interface (MVP §12 L880); [PROPOSED] (SEAM-03 §3.16, OD-MD-23; SEAM-14 §3.8) |
| `ReadTimeState` | 9 | `{}`, no `EnvelopeScope`; accepted from any admitted lb identity, including ingress-only members | SEAM-03 `TimeStateAnswer`: the stored TimePolicy, TimeFrontier and RetentionExpiryBlock values with their SEAM-03 §3.5 headers; no tenant data; read-only, idempotent | [ARCH] persisted quorum-backed time policy (MVP §7 L552); [PROPOSED] (SEAM-03 §3.16; SEAM-06 §3.15.1, OD-LK-08) |

ID 5 is reserved and never reused (it held a draft `Reconcile`, now EXEC method 4, §3.9). IDs 8 and 9 carry
SEAM-03's `ReadPolicyState` (OD-MD-23; SEAM-14 §3.8) and `ReadTimeState` (SEAM-06 §3.15.1, OD-LK-08). A further
operation enters C2 only after SEAM-03 adds it to the closed set, and then takes the next free ID (10 onwards).
HEAD, LIST, retention, legal hold and writer-lock operations use C1 `Dispatch` with target `Metadata` (§3.15); C2
has no generic metadata-operation method. [PROPOSED] C2 requests carry SEAM-03's `LbVerifiedContext` (`ResolveRead`,
`LookupLimits`), a sealed `ReadPlanToken` (`PageWindow`), the LB member's namespace assignment
(`SubscribeInvalidations`, `AppendMeterCheckpoint`), the endpoint binding before authentication completes
(`LookupCredential`), the endpoint binding plus the verified `CredentialRef` (`ReadPolicyState`), or only the
admitted lb identity (`ReadTimeState`, which reads infrastructure time records and carries no `EnvelopeScope`) in
place of the §3.8 `ContextClaim` and `ScopedCapability` pair; the adapter checks them per SEAM-03 §3.16. In
particular it accepts `AppendMeterCheckpoint` only for a namespace in the LB member's ServiceAssignment and only
when its `producer_kind` is 1 (the SEAM-18 `LbRelay` code) and its `producer_id` equals the SEAM-18 `ProducerId` recorded for (the
authenticated peer's `NodeId`, `LbRelay`, `producer_index`) (SEAM-03 §3.16; SEAM-18 §3.18; SEAM-25 §3.10,
INV-BIL-30). Pre-authentication budgets apply before any `LookupCredential` (§7). [PROPOSED] A C2 request is one
frame: an `AppendMeterCheckpoint` must fit the session's negotiated `max_frame_body`; how a checkpoint larger than
that (up to 52 × 16 KiB) crosses is OD-RPC-19, and until it is decided the LB bounds each checkpoint to the
negotiated limit.

[PROPOSED] (0.11) For methods 4 `LookupCredential` and 8 `ReadPolicyState`, the generation fields of the request's
`EnvelopeScope` (`profile_version`, `policy_generation`, `namespace_epoch`, and the `storage_format_version`
version) come from the endpoint record and are advisory: the adapter derives scope from verified authority (SEAM-03
INV-MD-02), and the authoritative namespace values come from `ReadPolicyState`'s answer field 6
`NamespaceAuthorityView` (SEAM-03 0.25).

**The namespace authority view at nv-stx-lb (0.11)** (SEAM-03 0.25 §3.16 "Namespace authority view" records these as
this seam's text; OD-MD-36):

| Rule | Tag |
|---|---|
| nv-stx-lb answers a GET with 503 when the `ReadPolicyState` answer has no `namespace_authority` or its `read_audit` is 0 (`READ_AUDIT_UNSPECIFIED`). Both reach the lb only as an answer the strict SEAM-03 decode refuses, which it already fails closed; neither is read as "not required" | [PROPOSED] (SEAM-03 OD-MD-36 rule 6; SEAM-20 INV-ERR-01) |
| A view whose `trust_class` is `ConfidentialNamespace` is refused with `ProfileNotImplemented` before `mint_request_context`, so no `RequestContext`, capability or `Dispatch` is built for it | [ARCH] a baseline build rejects a confidential profile (CONF §1.3 L74; MVP §4 L333); code [PROPOSED] (SEAM-02 INV-DM-11) |
| `authz_selection` (field 7, the DM-CBE `Selection<ProviderRef>`) passes unchanged to SEAM-14 `choose_evaluator`; nv-stx-lb never re-encodes or defaults it | [PROPOSED] (SEAM-14 §3.11.1 rule 8) |
| `storage_provider_profile_generation` (field 9) feeds the lb kernel's `CapabilityBinding` when it issues the capability for the `Dispatch` | [PROPOSED] (SEAM-14 §3.15) |
| In the bed, nv-stx-storage's own check of a dispatch's `namespace_epoch`, profile and `storage_format_version` (INV-RPC-24, §3.8) reads the same CP-019 stand-in, through the same broker, that served the lb's view; never a second copy, otherwise every dispatch fails as stale | [PROPOSED] (SEAM-03 OD-MD-36 rule 3) |

`PageSummary` (content semantics SEAM-03 §3.16; carried here):

| Field | Type | Unit | Tag |
|---|---|---|---|
| `page` | u32 | | [ARCH] keyed by range/page (MVP §12 L882) |
| `logical_start`, `logical_len` | u64 | bytes | [ARCH] range/page summaries (MVP §12 L882, L884) |
| `candidates` | ≤ 4 x `{ worker, local_encoded_bytes: u64 }` (SEAM-03 `CandidateHolder`) | bytes | [ARCH] candidate worker IDs, expected useful local encoded bytes (MVP §12 L882; L902 parity-only is not a full owner); bound of 4 [PROPOSED] (matches SEAM-11 `route.read_max_data_holders`) |
| `layout` | SEAM-03 `LayoutTag` (codec/EC summary, opaque) | | [ARCH] codec/EC layout (MVP §12 L882) |

[PROPOSED] Hint confidence and validity are plan-level `LbReadPlan` fields owned by SEAM-03 (`confidence: u8`,
`ttl_ms: u32`); validity crosses only as the relative `ttl_ms`, never a wall-clock instant (INV-RPC-27).

[ARCH] The LB cache key is `(tenant, namespace, bucket, exact key, immutable internal generation, range/page)`,
never the public `versionId` alone (MVP §12 L882; MVP §6 L494). Hints exclude key material, plaintext, ACL
grants and raw RDMA descriptors (MVP §12 L882). A routing hit never substitutes for authorization, head
resolution or a metadata lease, and a cached miss never proves `NoSuchKey` (MVP §12 L882). [ARCH] Routing hints
are namespace-private, rebuildable summaries with no authority over authorization, object heads or durability
(MVP §6 L487); a cached route never grants object access or bypasses the namespace's current authority
(MVP §6 L426). [ARCH] For a confidential namespace, hints exposed outside the protected boundary contain only
opaque storage references and bounded capabilities, never names, ACLs or a globally readable TiKV index
(CONF §5.1 L179). [PROPOSED] `PageSummary` therefore never carries object keys; the key is in the LB's cache key
only.

### 3.21 Load reports (C3)

LOAD method `Subscribe` (ID 1): request `{ min_interval_ms }` [PROPOSED], response a stream of `LoadReport`
events on the same stream until cancelled or the session closes.

[ARCH] Workers publish lightweight load about every 250 ms; a report older than one second is stale
(MVP §12 L898). This cadence is a control contract separate from the 1 Hz/30 Hz telemetry (MVP §16 L1163), and
telemetry shard assignments never bind requests to a load balancer (MVP §12 L824). [PROPOSED] Load reports are
never routed through the CP-020 publisher or the console.

| Field | Type | Unit | Tag |
|---|---|---|---|
| `worker`, `instance_generation`, `topology_generation` | SEAM-11 IDs | | [ARCH] (MVP §12 L840, L973) |
| `seq` | u64 | | gaps tolerated; older seq ignored [PROPOSED] |
| `interval_ms` | u16 | ms | [PROPOSED] |
| `health` | `Ready`, `Degraded`, `Draining`, `Fenced` | | [ARCH] distinguish failed/draining from momentary saturation; readiness covers authority and transport capacity (MVP §12 L858); state names [PROPOSED] |
| `source_disk_queue` | ≤ 16 x `{ pool: OpaquePoolRef, depth: u32, p99_us: u32 }` | ops, µs | [ARCH] source disk queues (MVP §12 L898) |
| `cpu_busy_permille` | u16 | 0..1000 | [ARCH] CPU (MVP §12 L898) |
| `doca_queue_depth` | u32 | ops | [ARCH] DOCA queues (MVP §12 L898); which DOCA counter supplies it: qualify in M0 against DOCA 3.5.0098 on the dev card (D26) |
| `transform_rate` | `{ class, bytes_per_s: u64 }` per class (compress, decompress, encrypt, decrypt, ec) | B/s | [ARCH] transform throughput (MVP §12 L898) |
| `memory_free`, `staging_free` | u64 | bytes | [ARCH] memory/buffer availability (MVP §12 L898) |
| `relay_windows_free` | u32 | windows | [ARCH] memory/buffer availability (MVP §12 L898) |
| `fabric_congestion_permille` | per port u16 | 0..1000 | [ARCH] NIC/fabric congestion (MVP §12 L898); measurement source qualify in M0 |
| `key_ready` | bitset over namespaces the subscriber is authorized for | | [ARCH] key-cache readiness where applicable (MVP §12 L898) |
| `in_flight` | u32 per credit class | ops | [ARCH] in-flight work (MVP §12 L898) |
| `repair_reserved` | u64 | bytes | [ARCH] repair reservations (MVP §12 L898) |
| `credits_free` | per class, and per authorized namespace | credits | [PROPOSED] |
| `capability_generation` | u64 | | codec/crypto/EC/RDMA/plugin-runtime set changed [PROPOSED] |

[ARCH] Only namespace service metrics and opaque infrastructure capacity grants are exported; another
namespace's object activity stays private (MVP §12 L898). [PROPOSED] Encoded size ≤ 512 bytes per report.

### 3.22 Drain, GOAWAY and restart

| Event | Required behaviour | Tag |
|---|---|---|
| Storage drain | `GOAWAY` to all lb sessions; health `Draining` in load reports; finish admitted work within `rpc.session_drain_ms`; then cancel/reconcile remaining; revoke capabilities; drain/fence DMA; release TLS/NIC buffer references before destroying registrations or identity | [ARCH] (MVP §12 L860) |
| LB drain | HAProxy stops selecting it; LB closes keep-alive after completed responses (or HTTP/2 GOAWAY where supported); in-flight exec streams finish; then `GOAWAY` to storage sessions; member drain deadline per SEAM-11 `ingress.drain_deadline_ms` (300 000), while each exec session's drain is bounded by `rpc.session_drain_ms` | [ARCH] (MVP §12 L860); deadlines [PROPOSED] |
| Either role restarts | new `instance_generation`; old executions are fenced; staged writes without permit are abandoned; nothing durable is lost; LB restart cannot erase storage/lock/multipart or plugin state, nor revive a cancelled job | [ARCH] (MVP §3 L236; MVP §17 L1199; MVP §12 L973) |
| Same-DPU restart of one role | do not assume the other role's work or DMA has stopped | [ARCH] (MVP §12 L938) |
| Topology tag change | invalidate locality/capacity assumptions; remove unsafe new selection; revalidate before re-admission | [ARCH] (MVP §12 L840) |

[PROPOSED] (0.3) The GOAWAY in each drain row follows the §3.6 rule 11 contract:
- The sender processes no receiver stream above `last_accepted_stream`.
- The receiver reselects exactly those streams, since their execution never started (§3.17).
- Both sides drain within the shorter of the two budgets.
- When the budget runs out, the open streams go to the service to cancel or reconcile.

### 3.23 Storage-to-storage peer service (C4)

| Method | ID | Request | Response | Tag |
|---|---|---|---|---|
| `StageProtected` | 1 | `{ stage_id: StageNonce, commit_id, records: Vec<RecordWrite wire form> (SEAM-04 §3.21 RecordWrite exactly as SEAM-04 defines it, payload replaced by its SEAM-09 window range), role: Replica{index} or Fragment{index, k, m}, placement_generation, topology_generation, expected_len, checksum, transport: TransportPlan (SEAM-09 wire form, OD-TR-17) }` | `Accepted{ windows, payload_bind: Option<PayloadChannelToken> }` then `StageReceipt` | [ARCH] protected writes on independent nodes, receipts after qualified device boundary (MVP §9 L595; MVP §11 L770) |
| `FetchSource` | 2 | `{ generation, record/fragment handles, ranges, purpose: ComputeOffload or Reconstruct or Repair, transport: TransportPlan (SEAM-09 wire form, OD-TR-17) }` | `Accepted{ payload_bind: Option<PayloadChannelToken> }`, then windows of encoded records, then `FetchDone` | [ARCH] holders return stored raw/transformed records or fragments; no decode on the holder (MVP §12 L900) |
| `AbandonStage` | 3 | `{ stage_id: StageNonce or commit_id }` | `Ok` | [PROPOSED] |
| `StageStatus` | 4 | `{ commit_id }` | per stage `Reserved`, `Durable`, `Abandoned` | [ARCH] recovery reconciles receipts (MVP §9 L601) |

[PROPOSED] The terminal event of a `StageProtected` stream is this seam's `StageReceipt`, which carries SEAM-04's
receipts unchanged:

```proto
// schemas/rpc/v1/peer.proto (sketch)
message StageReceipt {
  bytes  stage_id = 1;                 // StageNonce (§3.5)
  InstanceRef target = 2;              // SEAM-11 wire form: InstanceId + instance_generation
  uint64 placement_generation = 3;     // SEAM-02 PlacementGeneration; 0 rejected
  uint64 topology_generation = 4;      // SEAM-02 TopologyGeneration; 0 rejected
  repeated bytes receipts = 5;         // one SEAM-04 §3.16 DurabilityReceipt per record, encoded exactly as
                                       // schemas/records/pf-durability-receipt.v1.toml defines; opaque here
}
```

`DurabilityReceipt` is SEAM-04's type and encoding (SEAM-04 §3.16); this seam defines no receipt fields of its own
and never re-encodes one. Its meaning, the aggregate `ProtectionReceipt` and validation at publication are
SEAM-05/SEAM-04 [ARCH] (MVP §11 L756, L810). [PROPOSED] Per SEAM-05 §3.11, a remote receipt's authenticity is the
authenticated C4 session that carried it (§3.7); `StageReceipt` has no separate authenticator.

[PROPOSED] A C4 `Accepted.payload_bind` follows the §3.9 rule on C4 sessions. C4 is never same-DPU (§3.1), so the C4
acceptor (the `StageProtected` target for TL-04, the `FetchSource` holder for TL-03) sets it only when the C4
session negotiated feature bit 4 `transport.tcp-compat` and the request's `transport` selects
`TransportKind::CompatTlsTcp`; otherwise it is `None`. The acceptor listens on SEAM-12 listener 0x0023
`storage.xfer.compat`. The C4 initiator (the sending or fetching nv-stx-storage) dials that listener and presents
the token in SEAM-09 `PayloadChannelBind` (SEAM-09 §3.15). `PayloadChannelToken` is the `exec.proto` message (§3.9),
imported by `peer.proto`.

Rules:

- [ARCH] Storage-node-to-storage-node object movement uses RDMA (MVP §3 L123; MVP §12 L948); C4 carries only its
  control over mTLS, and the encoded records/fragments move as SEAM-09 payload windows. [PROPOSED] Only under an
  explicit compatibility profile (feature bit 4), never silently, may TL-03/TL-04 windows use the SEAM-09 §3.15
  compatibility relay instead (MVP §4 L296; MVP §12 L958; SEAM-09 §3.1).
- [ARCH] Every RDMA peer passes the same admission check as a routing candidate (MVP §12 L900).
- [ARCH] A fresh stripe is acknowledged only when all required fragments are durable on independent nodes and
  publication succeeds; insufficient domains fail admission, never silently reduce protection
  (MVP §11 L770; MVP §12 L914).
- [PROPOSED] The execution worker coordinates protection by direct fan-out to each target chosen by CP-013 and
  validated by the kernel; there are no chained forwards (OD-RPC-11).
- [ARCH] Repair, rebalance and migration use the same scoped placement/persistence interfaces (MVP §17
  L1199); `purpose = Repair` uses these messages.
- [ARCH] Publication is the kernel's CP-019 transaction (MVP §9 L596), run by the coordinator through SEAM-03;
  [PROPOSED] it is never a peer message.

### 3.24 Same-DPU local IPC specifics

- [ARCH] When a local `nv-stx-storage` is chosen, use bounded namespace-private Unix-domain IPC between the
  independently supervised services; local placement is a measured-cost candidate, not affinity; no NIC hop
  or loopback RDMA is required (MVP §12 L934).
- [ARCH] Start with bounded owned-buffer transfers; shared-memory buffer loans only after lifetime, access and
  completion qualification (MVP §12 L936). [PROPOSED] Loans, if qualified, use sealed memfd regions passed by
  `SCM_RIGHTS` under feature `transport.local-loan`; the data channel itself is SEAM-09.
- [ARCH] Local handoff completion is not a durable acknowledgment; report local IPC bytes/latency separately
  (MVP §12 L938).
- [PROPOSED] One local session carries streams of all namespaces; each stream binds one namespace; queues and
  buffer pools are per namespace (OD-RPC-02).

### 3.25 Tunables

All are versioned audited configuration delivered by nv-stx-agent through SEAM-17 [ARCH] (MVP §15 L1077;
ADMIN L301; COV L51 API-B19 routing/capacity/reserve policy and rack-local PUT settings). Schema:
`schemas/config/rpc.v1.schema.json`. [ARCH] Schema compilation and validation happen in the management plane;
lb and storage use validated typed configuration cached by generation, with no schema lookup or validation
per object or chunk (PCFG L111), and every operation pins one effective configuration generation (PCFG L93).

Keys owned elsewhere that this seam reads [PROPOSED]:

- Routing, load-model and hint-cache tunables are SEAM-11 §3.28 keys (`schemas/config/topology.v1.schema.json`):
  `route.mode`, `route.max_candidates`, `route.read_max_data_holders`, `route.read_max_idle_nonowners`,
  `route.near_best_band_pct`, `route.min_improvement_pct` = 5 and `route.min_improvement_us` = 200,
  `route.put.rack_local_preference`, `load.interval_ms`, `load.stale_after_ms`, `load.ewma_alpha_permille` = 300,
  `hints.cache_bytes_per_namespace` (8 MiB), `hints.cache_bytes_total` (64 MiB, BF3 dev) and `hints.max_ttl_ms`
  (60 000); this seam reads them. Meaning and defaults are SEAM-11 §3.28.
- Relay windows: window size and count per SEAM-09 §3.9 / OD-TR-02 (1 MiB, 8 initial window credits,
  64 KiB..16 MiB power of two).
- Registered relay memory per SEAM-21 §3.12 and SEAM-19 presets (SEAM-09 §8 proposes 128 MiB of relay windows).
- The reserved `Meta` credit share (`credits.meta_reserved_pct`) is SEAM-21 §3.14 credit policy
  (`schemas/config/admission.v1.schema.json`); INV-RPC-36 here requires that the share exists.

Keys owned by this seam:

| Key | Default | Bounds | Tag |
|---|---|---|---|
| `rpc.max_frame_body` | 65 536 B | 4 096..1 048 576 | [PROPOSED] |
| `rpc.max_streams_per_session` | 1 024 | 16..65 536 | [PROPOSED] |
| `rpc.hello_timeout_ms`, `rpc.ping_interval_ms`, `rpc.ping_miss_limit` | 5 000, 5 000, 3 | | [PROPOSED] |
| `route.max_alternates` | 1 | fixed | [ARCH] (MVP §12 L896) |
| `route.max_get_recovery_attempts` | 2 | 0..4 | [PROPOSED]; safe same-version recovery (MVP §12 L870, L971) |
| `queue.pending_dispatch_per_session` | 256 | 16..4 096 | [ARCH] bounded per-role queues (MVP §12 L938); value [PROPOSED] |
| `exec.dedupe_entries_per_session` | 16 384 (2 048 until #1200, 8 November 2026) | ≥ 2 x `rpc.max_streams_per_session`; ≥ peak admissions/s per session × `grant_ttl_ms` | [PROPOSED] (§3.19) |
| `hints.invalidation_backlog` | 4 096 entries per namespace subscription | 256..65 536 | [ARCH] gaps invalidate (MVP §12 L886); value [PROPOSED]; overflow sends `ResetRequired` (C2 subscription backlog, not a SEAM-11 hint-cache key) |
| `credits.grant_ttl_ms` | 2 000 | 100..10 000 | [PROPOSED] |
| `transport.fallback_profile` | none | explicit named profile only | [ARCH] (MVP §12 L958) |
| `inline.small_payload_threshold` | 0 (disabled) | 0..64 KiB | [ARCH] permitted when measured (MVP §12 L958); value OD-RPC-04 |
| timeouts, including `rpc.session_drain_ms` | §3.18 | | |

### 3.26 Observability obligations

[ARCH] The LB emits namespace-private metrics: TLS handshake/resumption rate and CPU, relay-buffer pressure,
placement-cache hit/staleness, route-decision latency, predicted versus actual completion time, local-byte
fraction, owner/nonowner selections, compute-offload reason, backend encoded fetch bytes, logical RDMA relay
bytes, direct-client RDMA bytes, transport fallback, worker admission refusal, bounded retries and per-stage
queues; route explanations stay in scoped sampled traces and object keys never enter shared diagnostics
(MVP §16 L1099). Metric names and trace format are SEAM-18. [PROPOSED] This seam adds: session count and
state, negotiated feature set per peer, frames rejected by reason, reconcile outcomes, permit mismatches.

**The request code space (0.13).** [PROPOSED] Audit and telemetry name an `nvrpc/1` request by one `u32` code,
`service × 0x100 + method`, using the §3.4 `service` and the §3.9 or per-service method number: EXEC `Dispatch` is
0x0103, EXEC `Reconcile` 0x0104, META `LookupCredential` 0x0204. Method numbers stay below 0x100 while this code
space stands, so a code names exactly one (service, method) pair. Code 0 is never used. `PRE_DISPATCH` = 0xFF00 is
reserved and names a rejection made before a method was decoded: a forged local peer refused at accept, or a
HELLO-stage refusal. Service 0xFF is never assigned, so `PRE_DISPATCH` never collides with a real request. SEAM-18
§3.5 carries this code as the `action` of an `rpc.*` audit event.

### 3.27 Statelessness and affinity summary

| Rule | Tag |
|---|---|
| No sticky sessions at either tier: no persistence cookies, source-IP hashing, client/object stick tables or multipart-owner affinity; nothing in an `nvrpc/1` frame names a preferred LB member for later requests | [ARCH] (MVP §1 L34; MVP §12 L830; MVP §22 L1633); frame rule [PROPOSED] |
| Multipart initiation, parts, completion and later requests may reach different LB members and different workers without losing state, because all multipart state is in the namespace authority | [ARCH] (MVP §7 L511; MVP §12 L830) |
| An `nv-stx-lb` member keeps only disposable placement/load caches, scheduling cursors and bounded live TLS, buffer, request-validation and RDMA state; there is no leader on the request path and no synchronous replication of LB caches | [ARCH] (MVP §12 L852) |
| Plugin installation approvals, binding generations, jobs/checkpoints, receipts, lineage, destination grants and resource reservations persist through CP-019/namespace authority, never in an LB; correlation and durable jobs need no sticky session; reservation leases survive LB failover | [ARCH] (MKT §12 L618; MKT §16 L712; FUTURE-AI-DATA-CENTER-PLAN §3 L50, §6 L91, L97) |
| Mixed placement (combined, ingress-only, storage-only) changes are remotely managed and create no affinity | [ARCH] (MVP §3 L227) |
| Local placement is a measured-cost candidate, not automatic affinity; `nv-stx-lb` may still choose a remote worker | [ARCH] (MVP §12 L934) |
| If the local storage role fails, the LB may choose eligible remote workers only while namespace authority and required metadata stay healthy; a single-node development installation becomes unavailable when those are lost | [ARCH] (MVP §3 L236) |

### 3.28 Exec wire forms and structural rules (0.5)

0.5 fixes the field numbers that §3.4 and §3.9-§3.14 leave to the schema (WP-D0-16 P5-1). It covers the request
envelope (`envelope.proto`: `RequestIds`, `EnvelopeScope`, `Envelope`, `ResponseEnvelope`) and the walking-skeleton
subset of the exec service (`exec.proto`). The subset is:
- `ReserveCredits`/`CreditGrant`, `ReleaseCredits`, `Dispatch` with targets `Read` and `Put`, and `Reconcile`/`ReconcileResult`;
- the events `Accepted`, `WindowGrant`, `WindowPosted`, `WindowReleased`, `StreamEnd` and `FinalValidationPermit`;
- the terminal `Completed`, and `CANCEL`.

Every member not yet fixed is a `reserved` field number (the targets part, complete, copy, delete and metadata; the
`progress` event; `ReserveInline`; hooks; direct cuObject), so later slices add members without renumbering.
`InstanceRef` moves unchanged to `common.proto`, so that `envelope.proto` can import `exec.proto`: the package, name
and field numbers are the same, and the wire does not change. Field numbers are append-only (§5). All of §3.28 is
[PROPOSED].

**Framing rules**
- **Responses.** `Completed` is the body of the terminal `OK` `ResponseEnvelope` of a `Dispatch`. A failure is a
  terminal `ResponseEnvelope` with a non-`OK` status, its `ErrorStatus` and no body (§3.9 "terminal Completed or
  failure status"). `ReleaseCredits` answers `OK` with no body.
- **Body numbering.** The `Envelope` body members are 16-19 (EXEC 1-4) and the `ResponseEnvelope` members 16-18.
  Numbers 20-63 (19-63 in the response) are reserved for the META, LOAD and PEER bodies. A body that does not belong
  to `(service, method)` is `PROTOCOL_VIOLATION`.
- **Services served.** In 0.5, `nv-stx-rpc` serves EXEC (service 1) only. Every other service, including the
  reserved 5 `BROKER` (OD-RPC-18), and every unknown method is `METHOD_UNSUPPORTED`.

**Request envelope rules**
- `required` lies within the session's negotiated feature set, else `REQUIRED_FEATURE_UNKNOWN` (INV-RPC-05).
- `delegation_depth` is exactly 1 (INV-RPC-08). `route_attempt`, `budget_ms` (INV-RPC-27), `config_generation`,
  and every scope generation and epoch are nonzero.
- `storage_format_version` is 1..=65535. `trace` is exactly 32 bytes. `ext` is empty.
- `ids.commit_id` is absent on `ReserveCredits`, `ReleaseCredits` and `Dispatch` (OD-RPC-10), and on `Reconcile`
  equals the body's `commit_id`. `ReserveCredits.namespace` equals the scope's namespace (INV-RPC-01).
- `op_class` is 1 `READ`, 2 `WRITE` or 3 `META` (the §3.12 reserved share). 0 and unknown codes are malformed.

**Dispatch rules**
- **Carriage bounds** for the opaque owner encodings. Each owner's decoder enforces its own bound, which may be
  tighter. (0.14) `policy_guards` is not opaque: `nv-stx-rpc` also decodes it ("The policy guard set" below).

  | Field | Bound |
  |---|---|
  | `op` (S3OperationWire) | 1-16 384 bytes |
  | `context` (ContextClaim v1) | 1-8 192 bytes |
  | `capability` | 1-4 096 bytes (SEAM-14 §3.15 step 1) |
  | `policy_guards` (PolicyGuardSet DM-CBE) | 1-33 668 bytes (0.14) |
  | `writer_fence` (WriterFenceRef DM-CBE) | ≤ 64 bytes |
  | `release_token` | ≤ 256 bytes |
  | `RemoteWindowRef` / `WindowRef` | ≤ 4 096 bytes |
  | ETag | 1-64 bytes |
  | `PublicVersionId` text | ≤ 27 bytes |
  | `representation` | ≤ 64 bytes |
  | `AuditEvidence.persisted` (one SEAM-18 §3.5 `AuditRef`) | ≤ 128 bytes (0.13; `MAX_AUDIT_REF`). The ref stays self-describing, because it is stored with the staged manifest and the published version and outlives the envelope. No feature bit: no mixed-version peers exist before the M0 freeze |

- **Original request evidence.**
  - Bounds: method 1-16 bytes, host 1-255, raw path 1-4 096, raw query ≤ 8 192, credential scope 1-128.
  - Signed headers: at most 64, each name 1-128 bytes and each value ≤ 8 192 bytes, with exactly one value per name.
  - A signed header named `authorization` (any case) is refused: its value is never forwarded (INV-RPC-19). Byte
    values are not normalized (INV-RPC-20).
- **Identities and generations.** Every 16-byte identity is a SEAM-02 `TypedId`, so it is not all zeros. Every
  pinned generation is nonzero, `lock_policy` is present only when a prefix lock policy applies, and
  `pins.namespace_epoch` equals the scope's epoch.
- **Targets.** A target with no known variant is refused, never ignored (INV-RPC-05). A read target carries its
  resolved `InternalGenerationId` (§3.8: version aliases are resolved before the capability). An `ObjectKey` is
  1-1 024 bytes of valid UTF-8, never normalized (SEAM-02 INV-DM-05). A `ByteRange` has `start <= end_exclusive`.
- **The PUT generation (0.10, INV-RPC-37).** A put target carries `generation` (field 4): the `InternalGenerationId`
  the nv-stx-lb kernel minted when it authorized the PUT, the same bytes the PUT token binds (SEAM-14 §3.15). It is
  exactly 16 bytes and not all zeros (a SEAM-02 `TypedId`). In proto3 absent reads as empty, so absent, empty, another
  length and all zeros are one refusal: `BadId` (field `target.generation`), `PROTOCOL_VIOLATION` with
  `ERR_MALFORMED_MESSAGE` (§3.6 rule 13), raised by `validate_target` before §3.8 check 1. It is required: a
  `Dispatch` always carries a capability, and the only PUT capability binds a generation, so there is no PUT without
  one. The worker's step 5 compares the token with this field, never with the token's own value (§3.8 check 5).
  Part, Complete, Copy and Delete targets stay reserved.
- **Content-Type and user metadata (1.x, #1238, bffe43175).** PutTarget field 5 `content_type` (bytes, ≤ 1,024,
  empty = none) and field 6 `user_metadata` (repeated `UserMetadataEntry {bytes name = 1; bytes value = 2}`; each name
  1..=2,048 B; names strictly ascending by bytes, so one encoding and no duplicate; names plus values ≤ 2,048 B in
  total) carry the client's Content-Type and x-amz-meta-* as CP-021 parsed them; absent = none; storage refuses an
  out-of-bound or unsorted set `PROTOCOL_VIOLATION` (Length / Malformed) in `validate_target`, before check 1;
  additive under core.v1. No feature bit, because no released storage serves a PUT (§5, as for X7's field 4: every PUT
  version mix fails closed); once a release serves PUT, a new PutTarget field that changes what storage stores needs a
  feature bit [PROPOSED].
- **The declared length (0.12).** `declared_len` is optional on the wire, but this release serves only a PUT whose
  decoded length is declared: the lb always knows it, and it binds the decoded length (`FinalValidation`'s decoded
  length), never the wire `Content-Length`. A put target without it is refused with 8 `METHOD_UNSUPPORTED`
  (`ERR_UNSUPPORTED`) after §3.8 check 1 and before any live read or capability check; it is not 21, because the field
  is optional in the schema, and not 7, which would send the lb reselecting into the same refusal. The capability's
  step 5 range for a PUT is [0, `declared_len`). An unknown-length PUT needs a feature bit. [PROPOSED] (D9-3a;
  nv-stx8's Q2 answer and the SEAM-08 owner's review, 5 November 2026)
- **The policy guard set (0.14).** `policy_guards` (field 13) is required. It holds exactly the decision's SEAM-02
  §3.13b `PolicyGuardSet` DM-CBE, the bytes the capability's `guard_digest` hashes (SEAM-14 0.26 §3.15): a 4-byte
  count, then `(PolicyGuardKey, generation u64)` pairs sorted by their own encoding, one generation per key, no
  generation 0. There is no second encoding. `validate_dispatch` decodes it strictly, before §3.8 check 1, in this
  order, the same for every count; every refusal is `PROTOCOL_VIOLATION` with `ERR_MALFORMED_MESSAGE` (§3.6
  rule 13):
  1. empty (absent reads as empty in proto3) or above 33 668 bytes: `Length` (field `policy_guards`);
  2. fewer than 4 bytes, so no count: `Malformed` (field `policy_guards`);
  3. the count, the first 4 bytes read as a big-endian `u32`, is 0 or above 32: `Length` (field `policy_guards`).
     (Revision 2) This step comes before any decode or allocation, so a declared count never sizes anything: a
     count of 1 025 over a short body is `Length`, never the decoder's `Malformed`;
  4. not exactly one canonical set (trailing bytes, too few bytes for the count, unsorted or repeated pairs, one key
     with two generations, a generation 0, an unknown variant code, a folder prefix above 1 024 bytes or not UTF-8):
     `Malformed` (field `policy_guards`);
  5. a key kind outside `0x0001`-`0x0006` (NsPolicy, BucketPolicy, Folder, Credential, PrincipalMirror,
     TenantMirror): `BadCode` (field `policy_guards.kind`). The administrative-domain kinds `0x0007`-`0x000A` never
     belong to a data decision; the allowlist is the one SEAM-03 §3.16 `ReadPolicyState` applies to `guard_keys`.

  **Why 32.** SEAM-03 §3.16 caps one `ReadPolicyState` at 32 guard keys, and a decision's set comes from one such
  read: the `Credential` key is one of its ≤ 32 keys. A decision always binds its namespace stripe, so a set holds
  1-32 pairs. (Revision 3, correcting revision 2; the SEAM-08 owner's LOW-1) SEAM-03 OD-MD-27's default (a) keeps
  one `ReadPolicyState` and adds a separate folder-discovery list of up to 128 prefixes. That list's `Absent`
  answers are never bound, but a `Present` answer (an explicit ancestor `FolderSecurity` record) is bound (SEAM-03
  §12 OD-MD-27). So under (a) a decision can bind more than 32 pairs. Such a set is small (short prefixes encode in
  about 1 KB) and fits the frame budget, and the lb's set type allows 1 024 pairs. But storage refuses a count above
  32 as `Length`, a §6.1 row 21 `PROTOCOL_VIOLATION` that closes the pooled session for every namespace on it. The
  lb therefore checks the pair bound before sending ("Frame budget" below). The 32-pair wire bound moves only in
  the same change as a decision that makes storage accept more.
  33 668 bytes is 4 + 32 × 1 052, the largest pair being a `Folder` (kind `0x0003`): a 2-byte kind code, `BucketId`
  16, the prefix's 2-byte length and 1 024 bytes, generation 8.
  **No absent entry.** SEAM-14 OD-AUZ-28 (b) never folds an Absent read into a set, so an "absent" entry could only
  arrive as a generation-0 pair, which the decode refuses. No extra rule is needed.
  **Namespace.** The set names no namespace: it is read only in the envelope's namespace (INV-RPC-01). The worker
  decodes the carried bytes again with the same SEAM-02 decode and uses them at §3.8 check 5; `nv-stx-rpc` returns
  no decoded set. (Revision 2) Storage (E3) computes `guard_digest` over the bytes as carried, never over a
  re-encoding of the decoded set (§3.8 check 5).
  **Frame budget (revision 2).** The overflow is possible: a guard set at its depth bound (32 `Folder` pairs,
  33 668 B) beside a SEAM-07-capped `op` (16 384 B, which carries the target key) and 16 KiB of signed headers can
  exceed the default `rpc.max_frame_body` (65 536 B). The SEAM-08 owner's figures: 57 525 B with no guards, and
  85 580 B with a real 27-folder set. With the golden `dispatch-guards-32-max-bytes` `Dispatch`, a 16 384-byte `op`
  and two 8 192-byte signed headers, 32 pairs encode to 67 387 B and 30 pairs, the deepest set that fits, to
  65 283 B. The rule:
  - nv-stx-lb encodes the `Dispatch` envelope before it opens a stream. If the encoding is over the session's
    negotiated `max_frame_body`, the lb sends nothing (no stream is opened and no byte is written) and tries no
    other worker or session.
  - The client gets SEAM-20 `ERR_LIMIT_EXCEEDED`, the existing code: kind `limit_exceeded`, S3 400
    `InvalidArgument`, retry `no`. Never `PROTOCOL_VIOLATION` or `InvalidRequest`: the client sent a valid request,
    and the overflow comes from guard-set depth the operator controls. The S3 error message stays generic and
    reveals nothing of the policy structure.
  - Operator visibility (the SEAM-08 owner's condition): on the refusal the lb logs one `tracing::warn!` and
    increments one metric. Both carry the encoded sizes (the request target within `op`, `op` as a whole, signed
    headers, `policy_guards` and the total envelope) and the pair count, never a folder name, prefix, key or ID. No metric fits in `schemas/telemetry/` today
    (`metrics.v1.toml`, created by #1396, has no row for it), so the metric's row is owed to SEAM-18's owner, lane nv-stx3; this seam
    names no metric.
  - The receiver path stays as it is: an over-bound frame is §6.1 row 21 `PROTOCOL_VIOLATION`, which closes the
    session of a non-compliant sender.
  - The pair bound (revision 3, the SEAM-08 owner's LOW-1). Before sending, the lb also refuses a decision whose
    guard set holds more than 32 pairs (possible under OD-MD-27 (a), above). The refusal is the same as for the
    frame: nothing sent, no other worker or session, `ERR_LIMIT_EXCEEDED`, and one warn and the metric with the
    pair count. So storage's `Length` refusal, and the session close that comes with it, is reached only by a
    non-compliant sender.
  - Owed code (lane nv-stx8, P5-3d's exec client): the `streams::open` `TooLarge` refusal → `ERR_LIMIT_EXCEEDED`
    mapping for exec, the pre-send 32-pair check, and the warn and metric for both. The sender half proven here is that `streams::open` refuses
    before any stream or byte (CT-RPC-02).
  - A deployment may negotiate a larger `max_frame_body` (up to the 1 MiB hard cap) to carry deeper sets.

  [PROPOSED] (0.14; agreed with nv-stx5 and nv-stx8, 5 November 2026; revision 2, the SEAM-08 owner's #712 review,
  5 November 2026)
- **Credit.** `credit` is an explicit non-zero `grant_id`, or `ReserveInline` only with bit 12 in `required` (else
  `PROTOCOL_VIOLATION`, OD-RPC-15 (b), §3.9). `route.attempt` equals `ids.route_attempt`.
- **Route record.** `route.chosen` is a valid `InstanceRef`; `reason` is nonzero, and an unknown nonzero
  `reason` or `fallback` is kept, because the record is diagnostic. `band_floor_us <= band_ceiling_us`, and
  `candidates_considered` is 1-8.

**Transport plan rules (SEAM-09 wire form, OD-TR-17)**
- `kind`, `protection` and `digest_alg` (1 SHA-256, OD-RPC-12; 2 CRC-32C, bit 18; 3 and above are `BadCode`) are known
  codes. `suite` is present exactly with `EncryptedFabric`.
- **(1.x) Alg 2, CRC-32C.** A transport plan may name `digest_alg` 2 only when all three hold: (a) the target is a
  Put (an UploadPart, and COPY, keep SHA-256; per-part CRC is a follow-up); (b) the forwarded evidence is eligible
  (`exec::crc32c_digest_eligible`): the signed `x-amz-content-sha256` is `UNSIGNED-PAYLOAD` with no signed
  `x-amz-trailer`, or `STREAMING-UNSIGNED-PAYLOAD-TRAILER` with a signed `x-amz-trailer` that names no
  `x-amz-checksum-sha256`, and there is no signed `x-amz-checksum-sha256`; anything not signed is not eligible;
  (c) the envelope's `required` carries bit 18 (`validate_envelope`; `validate_header` holds `required` to the
  negotiated set). Otherwise the dispatch is refused. The permit's alg must equal the dispatch's
  `TransportPlan.digest_alg` (`PermitContext.digest_alg`), else `PermitBinding { field: "digest.alg" }`.
- 0.5 serves `local_ipc` with `LocalProcess` protection only. A known other kind is refused with
  `TRANSPORT_UNAVAILABLE` and is never served over another path (INV-RPC-04).
- `window_size` is a power of two from 64 KiB to 16 MiB, and `initial_window_credits` is 1-65535 (SEAM-09 §3.9).
  `class` is a SEAM-02 payload class, 0x0401-0x0404.
- A Read plan carries a `release_token`, and a Put plan carries none.
- On `local_ipc` the plan carries no `TransferDescriptor` (SEAM-09 0.11 §3.7). The descriptor's bindings are the
  Dispatch's own fields and `Accepted.exec`. Field 9 holds the descriptor for remote legs.

**Stream event rules**
- **`Accepted` (all targets):**
  - a valid `ExecutionRef`;
  - on `local_ipc`, a `payload_bind` for the stream's namespace: a 32-byte token with a `ttl_ms` of 1-10 000.
- **`Accepted` for a Put:** a `CommitId`, and no `head`.
- **`Accepted` for a Read:** a `head`, and no `CommitId` and no windows.
- **`WindowGrant`:** `window_seq` values are unique (a duplicate aborts, SEAM-09 §3.9), and on `local_ipc` every
  provider window reference is empty.
- **`WindowPosted`:** `len` is 1..=`window_size`, and `logical_offset + len` fits in a u64.
- **`CANCEL`:** a reason 0 is malformed. An unknown reason still cancels (read as `CLIENT_ABORT`).
  `transport_reason` is present exactly with `TRANSPORT`, and `detail` is ≤ 256 bytes.

The order of events (an `Accepted` first, the permit after `StreamEnd`) belongs to the stream machines (WP-D0-16
P5-2).

**Permit rules (§3.14, INV-RPC-06)**
- **Binding.** The permit binds tenant and namespace (the scope), `target.commit_id` (`Accepted.commit_id`),
  `exec` (`Accepted.exec`) and `actual_len` (`StreamEnd.total_len`). (0.12) `issuer` equals the session peer's
  verified HELLO `instance` (id and generation), which the worker takes from the authenticated session, never from
  the frame (`PermitContext.issuer`): the durable verdict keeps the issuer, and once retained keys span sessions for
  `Reconcile` the key alone no longer binds the permit to its session. A binding mismatch is `PERMIT_MISMATCH`, and a
  foreign scope is `NAMESPACE_MISMATCH`.
- **Field rules.**
  - `digest` is alg 1 SHA-256 (32 bytes) or, under the alg-2 rule, alg 2 CRC-32C (4 bytes); its alg equals the
    dispatch's `digest_alg`. `content_md5` is 16 bytes.
  - At most 8 checksums, each with an ASCII algorithm name of 1-16 bytes and a value of 1-64 bytes.
  - `validated` sets only the SEAM-05 bits 0-4.
  - `issuer` is a valid `InstanceRef`.
  - `auth` is `{ alg, key_ref (1-64 bytes), value (1-512 bytes), key_generation }` (field 4 since 0.6).
- **The registered `auth` algorithm (0.6, OD-RPC-08 decided; D14).** `alg` 1 is `HMAC_SHA256` (aws-lc-rs) under the
  session's permit key (§3.6 rule 14). With `alg` 1, `key_ref` is exactly 16 bytes and equals the session's
  `permit_key_ref`, `key_generation` equals `permit_key_generation`, and `value` is the full 32-byte tag. Any other
  `alg` (0 included) is refused with `PERMIT_MISMATCH`: there is never an unauthenticated default.
- **MAC input.** The tag is HMAC-SHA256(permit key, input), the key being the session's 32-byte key (0.8), where the input is the concatenation below, every integer
  big-endian at its stated width. One function in `nv-stx-rpc` (`permit::permit_mac_input`) validates the fields it
  covers and encodes them, and both the signer (the lb) and the verifier (storage) call it, so the two cannot drift.
  ```
  "nv-stx/permit/v1\0"                                   17 bytes; the NUL is part of the label
  permit_id 16 ‖ tenant 16 ‖ namespace 16
  target kind u8 (1 = Put) ‖ target.commit_id 16
  exec.worker 16 ‖ exec.instance_generation u64 ‖ exec.execution_generation u64
  actual_len u64
  digest.alg u32 ‖ digest.value (32 for alg 1, 4 for alg 2)
  content_md5 16
  validated u32
  checksum count u8, then per checksum: algorithm length u8 ‖ algorithm ‖ value length u8 ‖ value
  issuer.instance_id 16 ‖ issuer.generation u64
  auth.key_ref 16 ‖ auth.key_generation u64
  ```
  The alg is inside the MAC, so a permit cannot be re-labelled to another alg.
  `auth.alg` is not in the input: it selects the function, and only `alg` 1 exists. `auth.value` is the output.
- **Verification.** The binding check above, then the `alg` 1 field rules, then the key looked up by (`key_ref`,
  `key_generation`), then a constant-time tag comparison. On a live stream the key must be that session's key; a
  `Reconcile` looks up a retained key (§3.6 rule 14). Every refusal is `PERMIT_MISMATCH` and is audited as a security
  event, naming the cause (unknown algorithm, unknown key, bad tag), never the key or the tag (§7).
- **Scope.** The worker's own length and digest match is SEAM-09 §3.10, and it still runs before publication. For
  alg 2 the worker's own digest is the CRC-32C combine of the window CRC-32Cs it verified over the received bytes, in
  posting order (`WorkerPut::on_permit_with_crc32c`), and `VerifiedPermit.digest` stays the worker's own SHA-256.

**Completion and reconciliation**
- `Completed.outcome` matches the target: `Committed` for a Put, carrying the stream's `CommitId`, and `ReadDone`
  for a Read.
- `audit.required` with no `persisted` reference is refused: there is no success without the required audit
  evidence (MVP §12 L854).
- `ReconcileResult` `Pending` is refused after `fence_if_unpublished = true`.

**Where the rules are enforced.** `nv-stx-rpc::exec` implements them: `validate_envelope`, `validate_scope`,
`validate_dispatch`, `validate_plan`, `validate_accepted`, `validate_event`, `validate_permit_binding`,
`validate_permit`, `validate_completed`, `validate_reconcile_result`, `validate_cancel` and
`validate_credit_grant`. Every refusal names its §6.1 status. They are structural checks that never authorize: the
receiving worker's §3.8 checks run after them (INV-RPC-03).

**META bodies (0.7, §3.20)** [PROPOSED]

The first three C2 methods have wire bodies:

| Method | Request member (`Envelope.body`) | Response member (`ResponseEnvelope.body`) | Carriage bound (request / response, bytes) |
|---|---|---|---|
| 1 `ResolveRead` | 20 `nvstx.md.lb.v1.ResolveReadRequest` | 19 `nvstx.md.lb.v1.LbReadPlan` | 4,096 / 16,384 |
| 4 `LookupCredential` | 21 `nvstx.md.lb.v1.LookupCredentialRequest` | 20 `nvstx.md.lb.v1.CredentialAnswer` | 512 / 16,384 (the largest valid answer, 64 bucket IDs, 64 action IDs of 128 bytes, a 10-byte `not_after_ms` varint and, since 0.15, a tenant home and both facts, is 9,672 bytes; 9,646 before 0.15) |
| 8 `ReadPolicyState` | 22 `nvstx.md.lb.v1.ReadPolicyStateRequest` | 21 `nvstx.md.lb.v1.PolicyStateAnswer` | 2,048 / 32,768 (0.11: the required `namespace_authority` view of SEAM-03 0.25 adds about 145 bytes, well within the bound) |

Members 23-63 of the request and 22-63 of the response stay reserved. Methods 2, 3, 6, 7 and 9 follow in a later
minor.

- **Carriage.** A length-delimited field holding an embedded message is wire-identical to a `bytes` field. So
  `nv-stx-rpc` (L1), which cannot depend on `nv-stx-metadata` (L2), carries each META body as its encoded bytes. The
  strict SEAM-03 decode (`nv_stx_metadata::lb_adapter::wire::decode_*`) runs in the service, never in nv-stx-rpc.
- **Header.** A META envelope passes the same header checks as EXEC: required features, ids, scope, budget, trace,
  `config_generation`, and an empty `ext`. It carries no `ids.commit_id` and no capability: SEAM-03's context fields
  replace the §3.8 pair, and the adapter checks them.
- **Method and body.** A META method outside {1, 4, 8} is `METHOD_UNSUPPORTED`. The body must be the method's
  (`BODY_MISMATCH` otherwise), non-empty and within its bound.
- **Method 8** requires feature bit 15 `meta.policy-state`: it must be in the negotiated set and in `required`.
- **Responses.** An `OK` response carries its method's body, within its bound; a non-`OK` response carries none, and
  its `ErrorStatus` is authoritative (an `AUZ_*` code from `LookupCredential` reaches the lb unchanged).
- **The status of a C2 failure (0.11)** [PROPOSED] (XO ruling, 4 November 2026). A C2 failure takes its `RpcStatus`
  from the code's SEAM-20 `ErrorKind`:

  | Kind of the failure's code | `RpcStatus` |
  |---|---|
  | `authority_unavailable` or `quorum_unavailable` | 12 `AUTHORITY_UNAVAILABLE` (fail closed, no routing fallback, INV-RPC-32) |
  | `stale_generation` | 3 `STALE_GENERATION` (refresh once) |
  | `not_found` from `ResolveRead` (method 1) | 13 `NOT_FOUND` (authoritative absence, §6.1 row 13, never from a hint; INV-RPC-12) |
  | everything else, `AUZ_*` included (and `not_found` from any other method) | 23 `FAILED` |

  Every status carries the code's `ErrorStatus`. The rule is by kind, so an `AUZ_*` code whose kind is listed takes
  that row (`AUZ_STALE_GENERATION` and `AUZ_POLICY_CHANGED` are `stale_generation`, so 3; `AUZ_NOT_FOUND` from
  `ResolveRead` is 13), and every other `AUZ_*` code is 23, never 4 `CAPABILITY_INVALID` or 5 `NAMESPACE_MISMATCH`
  (this reading of "`AUZ_*` included" is lane nv-stx8's, pending the XO's confirmation). A `not_found` answers only a
  request whose `LbVerifiedContext` the adapter has already accepted (SEAM-03 §3.16), so 13 is never a
  pre-authorization existence oracle. The rule is C2's own and narrower than SEAM-20 §3.22's general sender table:
  on C2, `key_unavailable`, `permission_denied` and `overloaded`, for example, are 23. Envelope refusals keep their
  statuses (an unknown method stays 8 `METHOD_UNSUPPORTED`, a missing bit 15 7 `REQUIRED_FEATURE_UNKNOWN`, a malformed
  envelope 21 `PROTOCOL_VIOLATION`). `nv_stx_rpc::meta::meta_status_for(method, kind)` is the one mapping; the
  CP-019 adapter host in nv-stx-storage must call it (its call site is lane nv-stx5's, not yet on main).
- **The secret.** `CredentialAnswer` holds the scoped signing key (SEAM-07 §3.6.4).
  - The envelopes' `Debug` prints META bodies as lengths only.
  - `nv-stx-rpc::meta::take_response_body` moves the body, in place, into a zeroizing buffer for the service.
  - The response body type wipes a `CredentialAnswer` when dropped. So every copy is wiped: a decoded response
    dropped without the hand-over, a clone, a body left in place after a mismatch, and every error path.
  - The transport's read buffer of that frame is the session code's to wipe.

`nv-stx-rpc::meta` implements these rules: `validate_meta_envelope` and `take_response_body`.

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-RPC-01 | Every EXEC/META/PEER message's namespace scope is derived from authenticated authority (broker-derived, not selectable or widened by a tenant or plugin) and equals the capability's namespace (on C2, the namespace of SEAM-03's `LbVerifiedContext` or plan token, or a namespace in the LB member's ServiceAssignment, §3.20; C2 `ReadTimeState` carries no namespace scope and returns only infrastructure time records, SEAM-03 §3.16); a raw IP, route hint or forwarded header never selects a namespace | [ARCH] (MVP §4 L333; MVP §12 L874; MKT §3 L84) | CT-RPC-07 |
| INV-RPC-02 | Local IPC and remote transports give identical authorization, checksums, framing/signatures/trailers, permits, retention/writer fencing, protection receipts, publication, cancellation and completion semantics; the bucket pipeline runs identically for direct, load-balanced, HTTPS and accelerated requests | [ARCH] (MVP §4 L288, L337; MVP §12 L938; MKT §6 L192) | CT-RPC-10 |
| INV-RPC-03 | The execution worker revalidates capability, current authority, commit guards and plugin gates; an LB-only check never authorizes execution | [ARCH] (MVP §12 L874; MVP §9 L613; MKT §12 L610) | CT-RPC-09 |
| INV-RPC-04 | No transport is changed or substituted silently; any fallback is an explicit configured profile with visible metrics; an accelerated profile rejects unsupported paths | [ARCH] (MVP §4 L296; MVP §12 L958) | CT-RPC-30 |
| INV-RPC-05 | A receiver rejects any message or session that requires an unknown feature, profile or capability; it never strips fields or selects a weaker implementation | [ARCH] (MVP §4 L333; CONF §1.3 L74) | CT-RPC-03, CT-RPC-04 |
| INV-RPC-06 | A relayed upload or part is never published or reported successful unless the worker matched its own received length and digest to an authenticated permit bound to namespace, upload/part/commit ID and execution generation | [ARCH] (MVP §12 L954) | CT-RPC-11, CT-RPC-12 |
| INV-RPC-07 | An uncertain mutation outcome is resolved by reconciling the same commit ID; it is never blindly replayed | [ARCH] (MVP §9 L597; MVP §12 L954) | CT-RPC-14 |
| INV-RPC-08 | Delegation depth is 1; a worker never re-delegates an S3 operation; after a decline at most one alternate is tried | [ARCH] (MVP §12 L896, L971) | CT-RPC-15 |
| INV-RPC-09 | Bounded execution credits are reserved at the chosen worker before dispatch, and no execution starts without a held reservation (the inline form, reserved by the `Dispatch` itself at the credit check under bit 12, holds it before any execution: OD-RPC-15 (b)) | [ARCH] (MVP §12 L896); inline form [PROPOSED] (OD-RPC-15) | CT-RPC-15 |
| INV-RPC-10 | No LB member holds sole durable authority for objects, uploads, locks, quotas, admission grants, pre-ack audit, publication outcomes, plugin/job state or reservations; restarting an LB loses none of them and cannot make a cancelled job current again | [ARCH] (MVP §1 L34; MVP §12 L852; MVP §3 L236; MVP §17 L1199; MKT §16 L712; FUTURE-AI-DATA-CENTER-PLAN §6 L91) | CT-RPC-28 |
| INV-RPC-11 | A load report older than `load.stale_after_ms` never makes a worker appear idle | [ARCH] (MVP §12 L892, L898) | CT-RPC-17 |
| INV-RPC-12 | Placement hints are advisory: they cannot change the pinned version, authorization, retention or fencing outcome; a miss never yields `NoSuchKey` | [ARCH] (MVP §12 L882; MVP §18 L1307) | CT-RPC-21 |
| INV-RPC-13 | Hint and capability keys include the immutable internal generation; the public `versionId` alone never keys a cache or pin | [ARCH] (MVP §6 L494; MVP §12 L882) | CT-RPC-22 |
| INV-RPC-14 | Once response bytes are sent, the request never switches object version | [ARCH] (MVP §6 L494; MVP §12 L971) | CT-RPC-23 |
| INV-RPC-15 | A window is never written by its producer before the consumer releases it, and never reused across namespaces before fencing and clearing | [ARCH] (MVP §12 L936, L952) | CT-RPC-25 |
| INV-RPC-16 | Per-role queues are bounded; a slow storage peer cannot exhaust LB memory | [ARCH] (MVP §12 L938) | CT-RPC-26 |
| INV-RPC-17 | Control frames carry metadata and handles only; bulk payload never travels in control messages (except the explicitly enabled small-payload threshold) | [ARCH] (MVP §20 L1524; MKT §2 L63, §9 L388, §12 L596; MVP §12 L958) | CT-RPC-35 |
| INV-RPC-18 | Remote sessions authenticate both peers with mTLS; local sessions authenticate the endpoint and peer service identity; no application work is accepted as TLS early data | [ARCH] (MVP §12 L868, L874, L934; MVP §18 L1305) | CT-RPC-05, CT-RPC-06 |
| INV-RPC-19 | No raw client secret key, no SigV4 `Authorization` header value and no KMS key material appear in any frame; a presigned query's `X-Amz-Signature` appears only inside `OriginalRequestEvidence` of its own dispatch (or is redacted, per OD-RPC-16) and is never logged, cached or echoed; raw client RDMA tokens appear only in the dispatch they belong to and are never cached or logged | [ARCH] secret key, tokens (MVP §12 L874, L952); `Authorization`, presigned signature handling and key material [PROPOSED] | CT-RPC-36 |
| INV-RPC-20 | Method, host, path, query and signed headers are forwarded byte-exact; object keys are never normalized and the signed host is never rewritten | [ARCH] (MVP §12 L874) | CT-RPC-10 |
| INV-RPC-21 | The execution worker is fixed for a request; only source selection may vary per chunk window; the sole exception is explicit safe recovery of the same pinned GET version after worker loss | [ARCH] (MVP §12 L870, L902, L971) | CT-RPC-23 |
| INV-RPC-22 | Local handoff or RDMA completion is never a durable acknowledgment; S3 success requires durable publication under the declared profile, including every required replica/fragment | [ARCH] (MVP §9 L593, L597; MVP §11 L770; MVP §12 L938) | CT-RPC-32 |
| INV-RPC-23 | Re-selection of a worker is allowed only before payload execution starts; after client RDMA starts no worker or transport change happens without fencing the previous operation | [ARCH] (MVP §12 L958, L971) | CT-RPC-23, CT-RPC-37 |
| INV-RPC-24 | Messages carrying a stale instance generation, execution generation, namespace epoch or topology generation are rejected for new work and for writes | [ARCH] (MVP §12 L840, L973) | CT-RPC-40 |
| INV-RPC-25 | Eligibility (namespace capability set, admission, key availability, plugin runtime) is evaluated before any load/locality scoring and cannot be overridden by scoring, hints or plugin advice; security membership is mandatory, locality preferential | [ARCH] (CONF §1.2 L56; CONF §12 L450; MVP §12 L818, L900; MKT §6 L204) | CT-RPC-18 |
| INV-RPC-26 | Rack proximity is a soft preference; routing never alters durability placement, and multipart parts carry no node or rack affinity | [ARCH] (MVP §12 L844, L848, L914, L916) | CT-RPC-20 |
| INV-RPC-27 | Request deadlines cross the wire only as relative budgets; no correctness decision compares wall-clock times between nodes | [PROPOSED] | CT-RPC-34 |
| INV-RPC-28 | Frames exceeding the negotiated body limit, with non-zero reserved bits or unknown types, are rejected before body allocation | [PROPOSED] | CT-RPC-02 |
| INV-RPC-29 | No EXEC dispatch is sent before S3 authentication and authorization complete for that request | [ARCH] (MVP §9 L592, L605; MVP §12 L874) | CT-RPC-08 |
| INV-RPC-30 | Every uncertain relayed write ends in exactly one definitive outcome: committed once, or fenced and never published | [PROPOSED] | CT-RPC-14 |
| INV-RPC-31 | Peer source fetches return encoded records/fragments only; the holder never decodes on behalf of the requester | [ARCH] (MVP §12 L900) | CT-RPC-33 |
| INV-RPC-32 | Loss of metadata quorum, expired key leases or loss of namespace authority fail the request; they never trigger a routing fallback | [ARCH] (MVP §12 L969; MVP §6 L426) | CT-RPC-21 |
| INV-RPC-33 | Every request, including each request on one client TLS connection and each multipart step, reruns worker selection; no frame, cache entry or telemetry assignment binds a client, object or upload to an LB member or worker | [ARCH] (MVP §1 L34; MVP §12 L824, L830, L832, L870) | CT-RPC-42 |
| INV-RPC-34 | A `Completed` mutation is visible to subsequent GET/HEAD/LIST through any LB member and worker; no member serves stale authorization from an unvalidated cache | [ARCH] (MVP §6 L500) | CT-RPC-28, CT-RPC-44 |
| INV-RPC-35 | Remote internal bulk payload never uses ordinary HTTP proxying when the qualified RDMA path is available and admitted; a compatibility TCP/mTLS relay is used only under an explicit profile | [ARCH] (MVP §12 L942, L958) | CT-RPC-30 |
| INV-RPC-36 | Metadata, commit and audit control messages keep a reserved share of worker credits so they progress under TLS bursts, transforms or console fan-out | [ARCH] (MVP §3 L234); reserved-share mechanism [PROPOSED] | CT-RPC-45 |
| INV-RPC-37 | (0.10) A PUT `Dispatch` carries, in `PutTarget.generation`, the generation the nv-stx-lb kernel minted when it authorized the PUT and the PUT token binds. Storage executes no PUT without a valid one (16 bytes, not all zeros), refuses one that differs from the token's (SEAM-14 step 5) and never substitutes its own | [PROPOSED] (0.10; XO ruling X7 (a), 4 November 2026); fresh generation per publication [ARCH] (MVP §6 L494) | CT-RPC-53 |

## 5 Versioning and compatibility

| Rule | Tag |
|---|---|
| Wire identity: frame version 1, protocol `nvrpc/1`, schema bundle `rpc-v1.<minor>`; `SEAM_VERSION` in `crates/nv-stx-rpc` equals this document's version | [PROPOSED] |
| RPC schemas carry format versions and authenticated namespace/security-domain context from the first release | [ARCH] (MVP §4 L339) |
| Additive optional fields bump the minor version; field numbers are never reused (retired numbers go into `reserved`) | [PROPOSED] |
| Any field whose absence would change meaning is introduced under a new feature bit and listed in `Envelope.required` when used | [ARCH] explicit required-capability handling (MVP §4 L339); mechanism [PROPOSED] |
| (0.10) `PutTarget.generation` (field 4) ships under `core.v1` in an `rpc-v1` minor, with no feature bit. No release has served a PUT ((0.12) main's storage acceptor, `services/nv-stx-storage/src/acceptor.rs` `serve`, answers every EXEC REQUEST `METHOD_UNSUPPORTED` (`answer_unsupported`, `ERR_UNSUPPORTED`) before any admission or live authority read, until D9-4 wires `exec::admit` to the session; from D9-3a `exec::admit` admits a PUT, but no frame reaches it, and D9-4 rewrites this row when it wires exec), so its absence has no earlier meaning to preserve, and every version mix fails closed (`BadId`, §3.28). (0.11) The staged-rollout rule below ("each release accepts its own minor and the previous minor") does not save an old PUT either: no previous minor ever accepted a PUT, so there is no earlier PUT form for a release to keep accepting | [PROPOSED] (0.10; staged-rollout note 0.11) |
| (0.10) The no-feature-bit rule above holds only while no released nv-stx-lb sends a PUT `Dispatch`. On main none does: P5-2's exec client is a state machine only, and #584 and P5-3d-0 open a session but send no `Dispatch`. So X7 (this version) merges before the lb's PUT path (P5-3d proper) ships, and the SEAM-08 owner holds that PR behind X7. A PUT `Dispatch` sent by an lb built before this version would carry no generation and be refused `BadId`, never executed | [PROPOSED] (nv-stx8's SEAM-08 owner confirmation, 4 November 2026) |
| (0.14) `Dispatch.policy_guards` (field 13) is required, and ships under `core.v1` in an `rpc-v1` minor with no feature bit. No release has served a `Dispatch`: main's storage acceptor, `services/nv-stx-storage/src/acceptor.rs` `serve`, answers every EXEC REQUEST `METHOD_UNSUPPORTED` (`answer_unsupported`, `ERR_UNSUPPORTED`). So an absent field has no earlier meaning to preserve, and every version mix fails closed (`Length`, §3.28). The staged-rollout rule below saves no older `Dispatch` either, because no previous minor ever served one | [PROPOSED] (0.14) |
| (0.14) That rule holds only while no released nv-stx-lb sends a `Dispatch`. So 0.14 merges before the lb's `Dispatch` path (nv-stx8's P5-3d), that lb change fills `policy_guards`, and the SEAM-08 owner holds it behind 0.14. A `Dispatch` from an lb built before 0.14 carries no set and is refused `Length`, never executed | [PROPOSED] (0.14) |
| The chosen decoder (prost under OD-RPC-01) does not retain unknown fields on re-encode, so a receiver must never re-encode and forward a message it received; there is no forwarding in this protocol (confirm the pinned prost version's behaviour in M0) | [PROPOSED] |
| Staged rollout: each release accepts its own minor and the previous minor of the same major; a new feature is enabled fleet-wide only after every member advertises it (configuration generation gate via nv-stx-agent) | [ARCH] staged rollout permitted (CONF §1.3 L74); window [PROPOSED] |
| A major version change ships first as a release that speaks both majors, then switches | [PROPOSED] |
| Mixed placement (combined, ingress-only, storage-only) keeps the same discovery, authentication, scheduling and object format | [ARCH] (MVP §3 L227) |
| Unsupported required format/security capability fails explicitly; a baseline build rejects a confidential profile | [ARCH] (CONF §1.3 L74; MVP §4 L333) |
| Golden fixtures for every released minor stay decodable by later releases (`schemas/rpc/v1/fixtures/`) | [PROPOSED] |
| Versioning contracts frozen at M0 and maintained through M1-M3 and C1 | [ARCH] (COV L63) |
| This seam is an "Internal/provider API" class contract: versioned typed Rust/RPC with tested capabilities, ownership, lifetime and failure semantics | [ARCH] (COV L22) |
| API completeness release gate: every method in §3 ships in the same release as its feature with its typed schema, permitted and denied fixtures and status/error coverage, and is listed in the coverage manifest; a future-stage feature bit reports unsupported rather than accepting a no-op | [ARCH] (CPD L244; MVP §21 L1576) |
| Confidential C1 reuses the baseline versioned authenticated context and required-capability negotiation of this seam rather than defining a second protocol; confidential adds authenticated protected-to-storage requests through `ExtensionContext` and new feature bits | [ARCH] (CONF §1.1 L37; CONF §14 L535; CONF §1.3 L74) |

Feature registry (`schemas/rpc/features.toml`) [PROPOSED]:

| Bit | Name | First stage | Meaning |
|---|---|---|---|
| 0 | `core.v1` | M0 | Base frames, envelope, exec/meta/load methods |
| 1 | `transport.local-owned` | DEV-0 | Same-DPU owned-buffer relay |
| 2 | `transport.local-loan` | after qualification | Sealed shared-memory loans (MVP §12 L936) |
| 3 | `transport.rdma-relay` | DEV-4 / M1 | Internal RDMA relay windows |
| 4 | `transport.tcp-compat` | M1, explicit profile only | Encrypted TCP/mTLS compatibility relay (MVP §12 L958) on C1 and C4 sessions: SEAM-09 §3.15, SEAM-12 listener 0x0023 `nvxfer/1`, bound by `Accepted.payload_bind` (§3.9, §3.23) |
| 5 | `permit.sha256` | M0 | Permit digest algorithm |
| 6 | `peer.protect-v1` | DEV-4 / M1 | Storage-to-storage stage/receipt/fetch |
| 7 | `meta.invalidation-stream` | M1 | Hint invalidation subscription |
| 8 | `direct.cuobject` | M2 | Direct client RDMA control flows |
| 9 | `read.ec-aware` | M2 | EC fragment scoring and fetch |
| 10 | `inline.small-payload` | after M0 measurement | OD-RPC-04 |
| 11 | `reconcile.fence` | DEV-0 | `Reconcile` with commit fence |
| 12 | `exec.reserve-inline` | DEV-0 (OD-RPC-15 (b), 1.0 (fragment 1.0-03)) | `Dispatch.credit = ReserveInline` (atomic reserve-on-dispatch) |
| 13 | `meta.lookup-limits` | schema M0; built with SEAM-21 LB rate terms | C2 `LookupLimits` (method 6) and `limits.changed` events on `SubscribeInvalidations` |
| 14 | `meta.meter-checkpoint` | schema M0; built with SEAM-25 LB checkpoints (DEV-3) | C2 `AppendMeterCheckpoint` (method 7) |
| 15 | `meta.policy-state` | schema M0; built with the SEAM-14 LB CP-018 evaluation | C2 `ReadPolicyState` (method 8) |
| 16 | `meta.time-state` | schema M0; built with the SEAM-06 nv-stx-lb time evaluator | C2 `ReadTimeState` (method 9) |
| 17 | `exec.complete-continuation` | DEV-0 | A CompleteMultipartUpload part list continued in `CompleteParts` EVENTs (§3.3) |
| 18 | `permit.crc32c` | DEV-0 | Permit digest algorithm CRC-32C (alg 2) for an unsigned PutObject with no SHA-256 checksum (§3.14 rule 14) |
| 19 | `transport.local-relay` | DEV-0 | lb-owned GET relay pool on one machine: `BindRelayPool`, plan kind `LocalRelay`, slot windows (operator q44 R-E) |
| 20 | `exec.early-windows` | DEV-0 | A single-shot PutObject posts its first `Dispatch.early_windows` windows before `Accepted`, up to the storage HELLO's `max_early_windows` (D36 (c)) |
| 21 | `meta.list-versions` | DEV-0 | C2 ListObjects versions mode: `ListObjectsRequest` fields 9-10, `ListEntry` fields 5-8 (S4.6 slice 3b) |
| 22 | `exec.delete-version` | DEV-0 | EXEC DELETE whose context names a version removes exactly that version (S4.6 slice 3c) |
| 23 | `exec.object-lock-config` | DEV-0 | Lock-enabled CreateBucket (`BucketTarget.object_lock_enabled`, tag 7) and bucket ops 8/9 `PUT_LOCK_CONFIG` / `GET_LOCK_CONFIG` (S4.6 Object Lock slice 2) |
| 24 | `meta.resolve-pin` | DEV-0 | C2 `ResolveReadRequest` field 8 `expected_generation`, refused `MD_SELECTION_MOVED` on a moved head; nv-stx-lb uses a `ReadPolicyState` `caller_is_owner` only when it can pin it (S4.7 task 3) |
| 25 | `exec.put-pin` | DEV-0 | EXEC `PutTarget` oneof `expected_head` (fields 9 `expected_generation`, 10 `expected_none`): storage publishes only while the key's head selects that version or nothing (SEAM-05 G3 `HeadIs`, in the W6 transaction), else `IO_SELECTION_MOVED`; nv-stx-lb refuses a folder decision that needs a pin without it (S4.7 folder ACL slice B). The same pin rides `CompleteTarget` oneof `expected_head` (fields 7 `expected_generation`, 8 `expected_none`): storage honours `expected_head` on `PutTarget` AND `CompleteTarget`; a storage advertising 25 honours both (they ship together) |
| 26 | `exec.put-if-none-match` | DEV-0 | EXEC `PutTarget` field 11 and `CompleteTarget` field 9, `bool if_none_match_any` (S3 `If-None-Match: *`, SEAM-07 §3.11): storage publishes only while the key has no current version (no head, or a current delete marker; SEAM-05 G3 `IfNoneMatchAny`, in the W6 transaction), else `IO_PRECONDITION_FAILED` (412); a conditional Complete never takes the one-sync early answer. nv-stx-lb refuses the header with `S3_HEADER_UNSUPPORTED` (501) on a session without 26, never sending the write unconditional; a storage advertising 26 honours both fields |
| 27 | `exec.complete-permit` | DEV-0 | A Complete `Dispatch` that requires bit 27 is permit-gated: storage answers one `Accepted{exec, commit_id}` and runs W6 only after the lb's `PermitComplete`; with bit 27 negotiated a unary answer to such a Complete is a protocol violation, and without it the Complete stays unary. Bit 11 `reconcile.fence` keeps its meaning (S1.16 G4 PR-2; nv-stx's SEAM-08 ruling of 23 November 2026) |
| 64 | `conf.ext-context` | C1 (reserved) | Confidential extension context claims (CONF §1.3 L74) |
| others | reserved | | Must be zero |

## 6 Failure semantics

### 6.1 Status codes

`RpcStatus` values are local to this seam and coarse. Every non-`OK` response and every `SESSION_ERROR` also
carries a SEAM-20 `ErrorStatus` (`ResponseEnvelope.error`, §3.4), which is authoritative for code, kind, retry
class, effect and `ReconcileRef` (SEAM-20 §3.22). The registered `RPC_*` codes are defined in
`schemas/errors/rpc.v1.toml` (SEAM-20 §3.4 fragment, prefix `0x08`); `schemas/errors/rpc-status.toml` stays the
status-to-kind mapping. Where the Registered code column shows "—", the `ErrorStatus` carries the owning seam's
code. S3-facing mapping is SEAM-07.

| Code | Name | Meaning | Retry class | Registered code | Tag |
|---|---|---|---|---|---|
| 0 | `OK` | | | — | |
| 1 | `DECLINED_OVERLOAD` | no credits | one alternate, then local admission or retryable overload | `RPC_DECLINED_OVERLOAD` | [ARCH] (MVP §12 L896) |
| 2 | `DECLINED_INELIGIBLE` | capability/runtime/key not available here; (as built, #2078) also a `Write` `ReserveCredits` whose (tenant, namespace) has no allocation on any open pool of the worker | reselect (counts as the alternate) | `RPC_DECLINED_INELIGIBLE` | [ARCH] (MVP §12 L892); reserve-time allocation rule [PROPOSED] |
| 3 | `STALE_GENERATION` | instance/execution/topology/policy/config/epoch stale | refresh then reselect before execution; writes never proceed | `RPC_STALE_GENERATION`; SEAM-14 `AUZ_STALE_GENERATION` when §3.8 check 3 or 5 raises it | [ARCH] (MVP §12 L973) |
| 4 | `CAPABILITY_INVALID` | capability MAC, holder identity or device context, lifetime, scope or revocation check failed (§3.8 checks 2-5) | per `ErrorStatus.retry`: SEAM-14 `AUZ_CAPABILITY_INVALID` is SEAM-20 `refresh` (SEAM-20 §3.6, §3.22), so the issuing kernel (the nv-stx-lb kernel for a `Dispatch`) re-issues once before execution, then the request fails (SEAM-14 §6); `RPC_CAPABILITY_INVALID` is `no`; always audited | SEAM-14 `AUZ_CAPABILITY_INVALID` for §3.8 checks 2-5; `RPC_CAPABILITY_INVALID` only when a message that requires a capability carries none | [ARCH] (MVP §9 L613); retry SEAM-14 [PROPOSED] |
| 5 | `NAMESPACE_MISMATCH` | scope not authorized for peer or capability | none; audit | `RPC_NAMESPACE_MISMATCH` | [ARCH] (MVP §12 L874) |
| 6 | `VERSION_UNSUPPORTED` | no common protocol major | none on this peer | `RPC_VERSION_UNSUPPORTED` | [ARCH] (MVP §4 L333) |
| 7 | `REQUIRED_FEATURE_UNKNOWN` | unknown required bit; sent by whichever side finds the other's required set outside its own supported set (§3.6 rule 7, 0.2) | none on this peer | `RPC_REQUIRED_FEATURE_UNKNOWN` | [ARCH] (MVP §4 L333); side rule [PROPOSED] |
| 8 | `METHOD_UNSUPPORTED` | unknown method, or (0.12) a request form this release does not serve (a PUT with no declared length, §3.28) | none | `RPC_METHOD_UNSUPPORTED` | [PROPOSED] |
| 9 | `DEADLINE_EXCEEDED` | budget spent | reads: reselect if no bytes sent; writes: reconcile | `RPC_DEADLINE_EXCEEDED` | [PROPOSED] |
| 10 | `CANCELLED` | | none | — (SEAM-20 `ERR_CANCELLED`) | [PROPOSED] |
| 11 | `OUTCOME_UNKNOWN` | mutation may or may not have committed | `Reconcile` | — (SEAM-20 `ERR_OUTCOME_UNKNOWN`, with `ReconcileRef`) | [ARCH] (MVP §12 L954) |
| 12 | `AUTHORITY_UNAVAILABLE` | metadata quorum, namespace authority or key lease unavailable | no routing fallback; fail closed | — (owning seam: SEAM-03, SEAM-15 or SEAM-20) | [ARCH] (MVP §12 L969) |
| 13 | `NOT_FOUND` | authoritative absence (never from a hint) | none | — (owning seam) | [ARCH] (MVP §12 L882) |
| 14 | `SOURCE_MOVED` | stale location for the pinned version | refresh, bounded alternate source, same version | `RPC_SOURCE_MOVED` | [ARCH] (MVP §12 L969) |
| 15 | `PERMIT_MISMATCH` | permit does not match received stream | none; abandon; audit | — (SEAM-09 `TR_*` permit-mismatch code) | [ARCH] (MVP §12 L954) |
| 16 | `PAYLOAD_INVALID` | signature/trailer/checksum/length invalid | none; abandon | — (SEAM-07/SEAM-09 code) | [ARCH] (MVP §12 L952) |
| 17 | `TRANSPORT_UNAVAILABLE` | path not reachable/qualified | another qualified worker; explicit profile only | `RPC_TRANSPORT_UNAVAILABLE` | [ARCH] (MVP §12 L958) |
| 18 | `DRAINING` | peer draining | reselect before execution | `RPC_DRAINING` | [ARCH] (MVP §12 L860) |
| 19 | `CONFLICT` | lock, fence, conditional or retention guard | SEAM-06/07 mapping | — (SEAM-05/06/07 guard code) | [ARCH] (MVP §7 L568) |
| 20 | `RESOURCE_EXHAUSTED` | windows/buffers/queues full | backpressure | `RPC_RESOURCE_EXHAUSTED` | [ARCH] (MVP §12 L938, L952) |
| 21 | `PROTOCOL_VIOLATION` | malformed frame | close session | `RPC_PROTOCOL_VIOLATION` | [PROPOSED] |
| 22 | `INTERNAL` | | never reported as success | — (SEAM-20 `ERR_INTERNAL`) | [ARCH] (MVP §4 L292) |
| 23 | `FAILED` | the operation failed for a reason carried only in `ErrorStatus` (quota, gate, release state, integrity, provider, validation, limit) | retry per `ErrorStatus.retry`; never mapped to `INTERNAL` | — (owning seam, for example SEAM-21 `ADM_QUOTA_EXCEEDED`) | [PROPOSED] |

[PROPOSED] A worker that rejects a `Dispatch` at W1 (for example `ADM_QUOTA_EXCEEDED`) returns `FAILED` before
`Accepted`, with no window granted. Status 23 needs a matching row in SEAM-20 §3.22 and
`schemas/errors/rpc-status.toml` (kind taken from `ErrorStatus`), added through SEAM-20's change protocol.

[PROPOSED] (#2078, S6.29-AIS-L1 option C; SEAM-08 owner ruling, 13 November 2026) **Reserve-time decline for a
missing allocation.**
- **Worker.** A `Write` `ReserveCredits` whose scope's (tenant, namespace) has no allocation on any open pool of the
  worker is declined `DECLINED_INELIGIBLE` with `RPC_DECLINED_INELIGIBLE` (registered in `schemas/errors/rpc.v1.toml`)
  before any grant. The answer comes from the worker's in-memory pool allocations only. While no data path is open
  the answer is unknown and nothing is declined (`services/nv-stx-storage/src/exec.rs` L918-953). The `Dispatch`'s own
  no-allocation refusal stays: a reservation is a preference, never the only gate.
- **nv-stx-lb**, for a PUT on a multi-target pool (`services/nv-stx-lb/src/pipeline/exec/place.rs` L1-28, L38-46).
  - **Caches.** The lb learns which (namespace, node) pairs hold an allocation from the reservation answers: a granted
    probe caches the pair eligible, a declined one ineligible, each for 10 s, in caches of at most 1,024 pairs. Both
    caches are dropped whenever a storage session is re-established; the lb has no topology or placement generation
    signal today.
  - **Probe.** Only when a pair is in neither cache does the lb probe the session with an explicit `ReserveCredits`,
    before it mints the capability. A steady-state PUT therefore costs no extra round trip. The PUT's own reservation
    at the same (request, attempt) gets the same grant (§3.9).
  - **Alternate.** A declined probe runs the PUT exactly once on the least-loaded session of another node not cached
    ineligible, at `route_attempt` 2: the single alternate (§3.11). A decline there is a retryable overload (503),
    never a client 4xx and never a third worker.
  - **Known limit.** If a node loses the namespace's allocation while its pair is cached eligible, its PUTs answer the
    decline as a retryable 503 until the pair lapses.
  - **Locality.** Own-node preference (`put_local_preference`) is a separate knob: default off and unmeasured. It never
    changes eligibility.

### 6.2 Failure behaviour

| Failure | Behaviour | Tag |
|---|---|---|
| Hint miss, stale hint, routing-index lag, scorer failure | use authoritative metadata where available, otherwise eligible health/load-aware round robin; never invent placement or bypass authorization/quorum | [ARCH] (MVP §12 L886, L969) |
| Worker lost before `Accepted` | reselect | [ARCH] (MVP §12 L971) |
| Worker lost mid-GET | §3.19 | [ARCH] (MVP §12 L971) |
| Worker lost mid-PUT before permit | request fails; staged data abandoned and reclaimed | [ARCH] (MVP §12 L954) |
| Session lost after permit | `Reconcile` with fence through any storage worker | [ARCH] reconcile (MVP §12 L954); fence [PROPOSED] |
| LB lost | in-flight requests fail; storage abandons unpermitted stages; permitted stages may publish; client retry through another member | [ARCH] (MVP §12 L854) |
| Protection target fails | coordinator replaces the target under the same policy or fails admission; never acknowledges reduced protection | [ARCH] (MVP §11 L756, L770) |
| RDMA unreachable for the chosen path | choose another eligible qualified worker first; explicit compatibility profile only | [ARCH] (MVP §12 L958) |
| Slow client | progress deadlines at the LB; windows held only within budgets; bounded backpressure to the producer | [ARCH] (MVP §7 L504; MVP §12 L952) |
| Peer admission expired or revoked | drain and fence, including outstanding RDMA; no data deletion or membership rewrite on a timed-out probe | [ARCH] (MVP §3 L278) |
| Catalog unavailable | only operations with a still-valid signed routing/configuration generation and healthy namespace authority continue | [ARCH] (MVP §6 L426) |
| Crash of either role during reads or staged writes | safe buffer retirement and recovery; local acknowledgments follow the selected durability policy | [ARCH] (MVP §18 L1317) |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Backend control authenticates both peers; TLS for client traffic terminates in nv-stx-lb, never in HAProxy | [ARCH] (MVP §18 L1305; MVP §12 L828) |
| Service keys are bound to enrolled device and authorized namespace/role; proof of possession and current authorization are required at peer authentication, routing, metadata/control requests and capabilities | [ARCH] (MVP §3 L268) |
| Only trusted services and isolated workers currently authorized for the namespace may inspect requests, query its metadata, transform bytes or own its RDMA capabilities; namespace authority, residency and security class beat locality or idle capacity | [ARCH] (MVP §12 L872) |
| Each stream binds exactly one namespace; no cross-namespace content, authentication-result or cache reuse; the same-name namespace in another tenant is a different scope; tenant/namespace ownership is enforced on every RPC | [ARCH] (MVP §6 L420, L440, L492; MKT §17 L756) |
| Capabilities are short-lived and scoped (tenant, namespace, bucket, exact key, internal generation, range, operation, worker, fence, binding/provider profile, policy generation); usable only by that worker and device context | [ARCH] (MVP §9 L613) |
| Placement hints are sensitive namespace metadata: not in the shared catalog, public responses or another namespace's cache | [ARCH] (MVP §12 L882) |
| mTLS protects control only; plaintext relay payload requires the authenticated isolated fabric and qualified RDMA-compatible encryption (SEAM-09/15) | [ARCH] (MVP §12 L956) |
| Received shared buffers are adversarial: copy and validate a private immutable snapshot | [ARCH] (CONF §6 L306) |
| Tenant shared libraries are never loaded into nv-stx-lb or nv-stx-storage; plugin workers use their own versioned RPC | [ARCH] (MKT §5 L173; MVP §4 L302) |
| Confidential namespaces (C-phase): a baseline worker never receives confidential keys, terminates protected TLS or becomes an eligible plaintext failover worker; mixed deployments never send confidential traffic to plaintext workers | [ARCH] (CONF §1.2 L50; CONF §14 L579) |
| Confidential namespaces (C-phase): protected nv-stx-storage exchanges only authenticated ciphertext with the ordinary BF3/BF4 ciphertext tier; any plaintext moved between protected workers uses an authenticated encrypted channel; ordinary low-load workers are eligible for ciphertext operations only | [ARCH] (CONF §5 L165; CONF §5.2 L192; CONF §5.1 L181) |
| Forwarded control traffic is re-encrypted under the admitted endpoint policy; the baseline ingress topology (HAProxy TCP to nv-stx-lb, TLS termination and per-request selection there) is unchanged by optional inspection gateways | [ARCH] (NVI §5 L152; MVP §12 L876) |
| Pre-authentication budgets apply before any credential lookup reaches C2 | [ARCH] (MVP §7 L504; CHECK L66) |
| Security-relevant rejections (`CAPABILITY_INVALID`, `NAMESPACE_MISMATCH`, `PERMIT_MISMATCH`, forged local peer) emit audit events with no foreign identifiers | [PROPOSED] (SEAM-18) |
| (0.13) The event is SEAM-18 `rpc.request.rejected` (0x000F0001; A1, infrastructure stream; INV-TEL-55), whose `details` this seam owns: `reason` (`capability_invalid`, `namespace_mismatch`, `permit_mismatch`, `permit_issuer_mismatch`, `forged_peer`), the peer's verified `NodeId`, whether the peer passed HELLO admission, and the first and last `RequestId` of a folded window, never the claimed namespace, bucket, key, capability, permit or token bytes. `action` is the §3.26 request code (`PRE_DISPATCH` for `forged_peer`). A rejection is audited by its `RpcStatus`, not by whether the caller conceals it: a `NAMESPACE_MISMATCH` returned as a concealed miss is still audited. All five reasons are detected by `nv-stx-storage` (the §3.8 checks and the permit match run at the worker; a forged local peer is refused at storage's accept), so they are audited through the storage spool (SEAM-18 §3.7 S1). Rejections detected by `nv-stx-lb` are not yet audited: a storage acceptor whose `HELLO_ACK` proof or admission fails the lb's checks, and an lb-side refusal of a malformed response. They wait for SEAM-19 OD-DEP-36, which decides where an lb spool lives | [PROPOSED] (SEAM-18 0.15) |
| (0.6) The permit key is a secret. It crosses the seam only in `HELLO_ACK`, from a `Storage` acceptor to an `Lb` initiator. It is never logged, traced, persisted or echoed in an error; `Debug` redacts it; it is zeroized when dropped (§3.6 rule 14). The permit tag is compared in constant time (§3.28) | [PROPOSED] |
| `ErrorStatus` detail parameters, `origin` and `vendor` never echo credentials, foreign IDs or object keys of another request (SEAM-20 detail-key sensitivity rules) | [ARCH] style of PCFG L93; applied here [PROPOSED] |

**Never crosses this seam:** client secret keys; the SigV4 `Authorization` header value [PROPOSED] (presigned
query signatures: OD-RPC-16); KMS roots, DEKs or lease secrets
[PROPOSED; roots ARCH (MVP §3 L276)]; TiKV/PD credentials (the LB has none) [ARCH] (MVP §12 L880); raw RDMA
descriptors or client tokens inside hints [ARCH] (MVP §12 L882, L952); another namespace's buffers [ARCH]
(MVP §12 L936).

## 8 Performance and resource budgets

| Item | Statement | Tag |
|---|---|---|
| No tenant-worker RPC per routing decision; scoring in process | | [ARCH] (MVP §12 L818) |
| No consensus transaction per route | | [ARCH] (MVP §12 L898) |
| No TiKV lookup solely for routing; batch chunk-location resolution per bounded window; no full manifest scan before first byte | | [ARCH] (MVP §12 L884) |
| No per-chunk RPC for trusted providers; no extra network hop per chunk | | [ARCH] (MVP §3 L177; MVP §4 L302; CONF §1.3 L60) |
| Scheduling comparisons include TLS termination and backend relay cost; offload only when the full path benefits | | [ARCH] (MVP §18 L1234) |
| Measure local IPC bytes/latency separately from network/RDMA | | [ARCH] (MVP §12 L938) |
| No identity-provider round trip per object chunk, relay window or RDMA transfer: the LB authenticates once per request, and qualified session/credential caches and the bound request context plus scoped capability carry authority, while current generations and expiry are still enforced | | [ARCH] (ADMIN L128) |
| Data-path providers behind `Dispatch` use direct typed calls and batches on trusted buffers; per-chunk data is never serialized into RPC | | [ARCH] (MKT §9 L432) |
| Benchmarks cover direct owner-to-client RDMA for large reads, batched metadata lookup for small objects and pooled HTTP/TLS connections for ordinary clients, and report memory copies, pinned buffers, metadata contention and queue growth with packages active | | [ARCH] (MVP §18 L1233; CPD L277) |
| Control round trips before first GET payload byte | target 3 (`ResolveRead`, `ReserveCredits`, `Dispatch`); 2 with inline reserve (bit 12, OD-RPC-15 (b)) | [PROPOSED] |
| Route decision CPU for 8 candidates | target p99 ≤ 50 µs on one BF3 Arm core; measure in M0 | [PROPOSED] |
| Envelope size for `Dispatch` without large signed-header sets | target ≤ 4 KiB | [PROPOSED] |
| Load-report traffic | ≤ 512 B x 4 Hz per worker per subscribing LB; at 64 workers about 128 KiB/s per LB | [PROPOSED] |
| Frame-decoder memory per session (0.2; nv-stx7's review of #411) | One buffer of `24 + max_frame_body` bytes per session: 64 KiB + 24 before HELLO completes, at most 1 MiB + 24 after. The pre-HELLO buffer counts against the listener's pre-authentication connection budget (SEAM-12 `PreAuthGate`, SEAM-21's pre-auth model), so an unauthenticated peer can hold at most that much per accepted connection | [PROPOSED] |
| Relay pool and window sizes | window size and count per SEAM-09 §3.9 / OD-TR-02; registered relay memory per SEAM-21 §3.12 and SEAM-19 presets (SEAM-09 §8 proposes 128 MiB of relay windows); must fit the role's resource preset and memlock limit (fsp01: about 4 GB memlock, no hugepages) | [PROPOSED]; measure M0 |
| All numbers here are proposed engineering targets, not achieved benchmarks | | [ARCH] framing (MVP §1 L50) |

## 9 Stage applicability

| Stage | Frozen | Built | Qualified / evidence | Tag |
|---|---|---|---|---|
| M0 | `nvrpc/1` frame, envelope, HELLO, feature registry bits 0, 1, 5, 11 (bits 13-16 reserved with their C2 methods 6-9), exec/meta/load/peer v1 schemas and golden fixtures; status table; OD-RPC-01..05, 07..13 and 15..19 decided (OD-RPC-03 already closed by operator decision, 31 October 2026 (D16); OD-RPC-06 at M3, OD-RPC-14 at M1) | sans-I/O session and codec prototype; local IPC harness on BF3 and BF4; remote RDMA feasibility harness (needs at least two real cards and the qualified fabric; not provable on fsp01) | "local IPC and remote RDMA", "local transport ownership and metadata-adapter contracts", "durable I/O/relay measurements" and reviewed interface/schema ownership on the "complete combined development stack on selected BF3 and BF4 SKUs" (MVP §21 L1570); relay pool/window sizing measured on the dev SKUs | stage scope [ARCH] (MVP §21 L1570, L1582); feature/OD mapping [PROPOSED] |
| DEV-0 | | nv-stx-lb and nv-stx-storage as separate supervised processes on one card with nv-stx-agent; local UDS sessions; `Dispatch` for raw object operations (PUT/GET/HEAD/LIST/DELETE) through real CP-021/CP-019/CP-014/CP-013/CP-018 slices; permits; `Reconcile` with fence; `ResolveRead`. Multipart dispatch arrives with the first multipart slice, no later than M1 | restart recovery of either role on the physical card; full-stack resource fit (PDE L145) | stage scope [ARCH] (MVP §21 L1560; PDE L35, L145); feature mapping [PROPOSED] |
| DEV-1 | | causal trace context across C1/C2; PDK named faults on channels and connections; mixed-build version negotiation during unsigned iterative deployment | traces and debugging on the real card; rejection of unknown required features between builds | stage scope [ARCH] (MVP §21 L1561; PDE L131, L146); feature mapping [PROPOSED] |
| DEV-2 | | plugin gates enforced at the worker; hooks correlated without affinity; required receipts gate publication | CP-007/CP-008 through the public SDK with real receipt/publication paths | stage scope [ARCH] (MVP §21 L1562; PDE L147; MKT §6 L222); feature mapping [PROPOSED] |
| DEV-3 | | CP-013 scorer, CP-015 transport, full CP-019 adapter ops; load reports from the real worker | contract changes rerun real consumers (CT-RPC suite) | stage scope [ARCH] (MVP §21 L1563; PDE L148); feature mapping [PROPOSED] |
| DEV-4 | | remote mTLS sessions; RDMA relay windows; `peer.protect-v1` on three or more cards; 1+1 LB. None of this runs on fsp01 alone (one card) | multi-card failure tests (MVP §18 tests 11-14, 21) on actual independent nodes/failure domains | stage scope [ARCH] (MVP §21 L1564; PDE L42, L149); feature mapping [PROPOSED] |
| M1 | minor bumps only | independently managed lb/storage; local and remote routing; 1+1 ingress behind HAProxy without sticky sessions; separate and combined roles; 3-4 node replicated BF4 | "TLS/SigV4 and local-capability/buffer validation; separate-role and combined operation/restart tests; 1+1 ingress ... local/remote routing, durable publication" (MVP §21 L1571); combined BF3 and BF4 single-DPU with scoped local IPC mandatory, and the multi-node BF4 profile proves active 1+N TLS ingress behind HAProxy without sticky sessions, qualified remote RDMA and independent protection domains (MVP §21 L1580); fsp01 supplies only the BF3 half of the combined single-DPU evidence | stage scope [ARCH] (MVP §21 L1571, L1580; COV L52); "minor bumps only" and feature mapping [PROPOSED] |
| M2 | adds bits 8, 9 | direct cuObject control, EC-aware routing and fragment fetch; local buffer loans if qualified | "multi-descriptor and cross-namespace RDMA tests; direct-worker completion and failure tests" and multipart/COPY/direct-path parity (MVP §21 L1572; COV L52) | stage scope [ARCH] (MVP §21 L1572); bit assignment [PROPOSED] |
| M3 | | 8-64 node operation, rack ingress scale-out, rolling upgrades across minors | routing-mode comparisons at 8-64 nodes, rack-local PUT tests, whole-rack/ToR ingress loss (MVP §21 L1573; MVP §18 tests 10, 15, 16); BF3 development results reported separately (MVP §21 L1573) | stage scope [ARCH] (MVP §21 L1573); feature mapping [PROPOSED] |
| C1 | `conf.ext-context` defined | confidential claims in `ExtensionContext` | baseline API/format versions and extension interfaces recorded at M3-to-C1 handoff (CONF §15.4 L641); the `ext` field reservation itself ships from M0/M1 because baseline M1 delivers the seams the confidential layer needs, and C0 exploration may run alongside M0 (CONF §1.4 L80) | [ARCH] (CONF §1.4 L80; CONF §15.4 L641); bit 64 [PROPOSED] |

**What the single fsp01 BF3 (B3220, DOCA 3.5.0098, Ubuntu 24.04.4, 32 GB since 1 November 2026, operator decision D26) can and cannot prove**

| Provable on fsp01 (label as single-card development evidence) | Needs more hardware |
|---|---|
| Frame codec, fuzzing, golden fixtures (off-card as unit tests; on-card as integration) | Remote RDMA relay qualification: at least two real cards and qualified fabric (PDE L42, L45) |
| Combined lb + storage as separate processes over local UDS: full exec protocol, permits, cancellation, reconcile/fence, crash and restart of either role, backpressure from a stalled storage process (MVP §18 test 21 single-card subset) | Storage-to-storage protection with real independent replicas: three or more cards; never fabricate replicas with extra processes on one card (MVP §3 L232) |
| Version negotiation between two builds of nv-stx-lb/nv-stx-storage | 1+N ingress behind HAProxy, LB member loss, multipart across members on different cards (MVP §18 tests 13-14) |
| Remote mTLS code path between the two processes on distinct card addresses, as a smoke test only; same failure domain | Load reports from multiple storage nodes, candidate sets, band/round-robin behaviour under real skew; 8-64-node comparisons (M3) |
| Port-to-port cabled `p0`/`p1` loopback with `mlx5_*` devices to smoke-test RDMA adapter wiring; does not prove remote RDMA (PDE L45) | Rack-local PUT, cross-rack and whole-rack tests: multiple racks (M3) |
| Deadline handling with the card's skewed clock (set it from the host before mTLS certificate tests) | BF4 profiles; EC routing (six or more nodes, M2); direct cuObject with real clients (M2) |
| Relay pool sizing against the card's memlock (about 4 GB) and no hugepages; whole-stack fit with resident OVS/kubelet/DMS | Durability qualification: the XFS data disk is host-exported NVMe-oF and does not satisfy MVP §1 constraint 3; receipts are development-only |
| The BF3 half of the M1 "combined single-DPU development on qualified BF3 and BF4" evidence for this seam, labelled development-only because of the host-exported data disk | The BF4 half of that evidence (no BF4 available); any BF4 production profile |

[ARCH] Local-only success never passes multi-node/RDMA qualification; separate-role deployments and
local-versus-remote scheduling must stay functional (MVP §18 L1317), and extra processes on one card never stand
in for independent replicas, EC domains or voters (MVP §3 L232). Every fsp01 result for this seam is reported as
"single BF3 B3220, DOCA 3.5.0098, host-exported NVMe-oF data disk, development evidence only" (the DOCA the run
used: 3.5.0098 since 1 November 2026, D26; earlier records keep 3.0.0058).

Thermal note: the card idles at 84-91 °C and its SSD dropped off the bus on 29 October 2026; run short,
thermally guarded scenarios. Performance numbers from fsp01 are not representative.

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-RPC-01 | Encode/decode every frame type and message against `schemas/rpc/v1/fixtures/`; round trip byte-exact (0.2: `frame-header.v1/` and `hello.v1/`; 0.3: `session.v1/`, which 0.4 extends with the SESSION_ERROR bodies; 0.5: `exec.v1/`, the request envelope and the exec bodies, each case with the §3.29 verdict it is built to have, from `tools/fixture-ref/nvrpc_exec.py`, test `ct_rpc_01_exec_bodies_golden_fixtures`, with `the_mirror_matches_the_proto_files`; 0.7: `exec.v1/` also holds META envelopes and responses for methods 1, 4 and 8, embedding SEAM-03's own golden bodies, each also decoded by `nv_stx_metadata::lb_adapter::wire`; 0.10: `PutTarget.generation` (field 4) in every put target, and the `BadId` cases `dispatch-put-no-generation` (also the decodable 0.9 form), `dispatch-put-generation-zero`, `-15` and `-17`; 0.14: `Dispatch.policy_guards` (field 13, a five-pair set) in every dispatch, the ok cases `dispatch-guards-one` and `dispatch-guards-32-max-bytes` (33 668 bytes), and the `dispatch-guards-*` refusals of §3.28 (`Length`, `Malformed`, `BadCode`), with revision 2's `dispatch-guards-count-1025` (`Length` by the count step, before the decode); each from an independent reference under `tools/fixture-ref/`) | golden-fixture |
| CT-RPC-02 | Fuzz frame header and bodies: oversize, reserved bits, unknown types, truncated bodies; bounded allocation, correct rejection. (0.14) Sender half: an envelope over the peer's negotiated `max_frame_body` is never sent; nv-stx-lb refuses it before opening a stream and writes no bytes (§3.28 "Frame budget"; `services/nv-stx-lb/src/session/tests.rs` `a_dispatch_with_a_worst_case_guard_set_over_max_frame_body_is_never_sent`, with `a_dispatch_with_the_deepest_guard_set_that_fits_is_sent_whole` its PRESERVE half; the pre-send 32-pair refusal is owed with P5-3d's exec client) | unit (fuzz); sender half: lb session test (`--all-features`) |
| CT-RPC-03 | HELLO negotiation matrix: majors, minors, supported/required feature sets; unknown required bit rejects the session (0.2: `negotiation.v1/`, including a newer peer under the §5 staged rollout) | golden-fixture |
| CT-RPC-04 | Message with unknown required feature or required extension field is rejected, not stripped | golden-fixture |
| CT-RPC-05 | Forged local peer (wrong uid, missing or invalid identity proof, wrong role) rejected on the UDS socket | real-card |
| CT-RPC-06 | Remote session without client certificate, with an unadmitted device, wrong role or early data rejected; resumed full handshakes still work | real-card (smoke) / multi-card |
| CT-RPC-07 | Stream namespace differs from capability or peer authorization: `NAMESPACE_MISMATCH`; same-name namespaces in two tenants stay separate; part of the shared-profile conformance suite (namespace scope in trusted processes/listeners, stale handles after cross-namespace capacity reuse; CPD L242; MKT §17 L756) | real-card |
| CT-RPC-08 | Capability field mismatches (worker, generation, range, operation, expiry, fence) each rejected; no dispatch before authentication. (0.10) For a PUT the generation compared is `PutTarget.generation` (CT-RPC-53 (b)). (0.14) `Dispatch.policy_guards`: each §3.28 strict-decode refusal (`Length`, `Malformed`, `BadCode`, all `PROTOCOL_VIOLATION`) before §3.8 check 1, and a set whose `guard_digest`, computed over the bytes as carried, differs from the token's: `CAPABILITY_INVALID` at check 5, before any re-read. (Revision 3) A key of the set that is not current in the envelope's namespace (absent, recorded only in another namespace, or at a changed generation) gives `STALE_GENERATION` at check 5, and the three answers are byte-identical; PRESERVE: the exact set with every key current passes check 5. (Revision 4) A step 6 store failure gives `AUTHORITY_UNAVAILABLE` with `AUZ_DEPENDENCY_UNAVAILABLE`, and a metadata quorum loss gives `AUTHORITY_UNAVAILABLE` with `MD_QUORUM_UNAVAILABLE`, never an `AUZ_*` code (SEAM-14 §6). The storage half is E3's (lane nv-stx5) | unit + real-card |
| CT-RPC-09 | Policy generation advanced or plugin gate enabled after the LB check: worker refreshes or rejects; gate not bypassed | real-card |
| CT-RPC-10 | Parity suite: the same S3/multipart/retention/lock scenarios produce identical outcomes over local IPC and remote transport; original request bytes preserved (encoded keys, duplicate slashes); this is the release-gate "protocol/path parity for S3, local and RDMA work" (COV L91; MVP §18 L1317) | real-card + multi-card |
| CT-RPC-11 | Invalid streaming signature, trailer or checksum after windows reached the worker: never published | real-card |
| CT-RPC-12 | Permit with wrong length, digest, execution generation or commit ID: `PERMIT_MISMATCH`, abandoned. (0.6) The unit and golden half: the HMAC-SHA256 tag over the §3.28 input matches the independent `nvrpc_exec.py` vectors. A reordered field, a moved checksum, `key_generation + 1`, the label without its NUL, a flipped tag bit, another session's key, an unknown key and `alg` 0 or 2 are each refused. Every covered field changes the tag. The `HELLO_ACK` permit-key pairing rule is tested both ways. (0.12) A permit signed under the session key that names another issuer, or the session peer at another generation, is `PERMIT_MISMATCH` from the binding check before the MAC, and a `WorkerPut` built with another peer abandons it; the peer's own permit passes (`permit::tests`, `exec::tests`, `exec::server::tests`) | unit + golden-fixture + real-card |
| CT-RPC-13 | LB killed before the permit: staged data only, reclaimed by CP-017 | real-card |
| CT-RPC-14 | Session cut after the permit: `Reconcile` with fence yields one definitive outcome; no duplicate publication across repeated runs | real-card (fault) |
| CT-RPC-15 | Credit decline: exactly one alternate, then overload response; delegation depth 1; no chains | unit + real-card |
| CT-RPC-16 | Duplicate `Dispatch` with same request and attempt attaches to one execution | unit + real-card |
| CT-RPC-17 | Stale load report (> 1 s) never chosen as idle; probe used before admission | unit (fake monotonic clock) |
| CT-RPC-18 | Candidate set bounds (≤ 8, ≤ 4 holders, ≤ 2 nonowners, colocated included) and eligibility-before-scoring | unit (property) |
| CT-RPC-19 | 10% band round robin weighted by capacity; independent cursors do not herd | unit (simulation) |
| CT-RPC-20 | PUT rack-local preference: comparable cost picks local; faster remote wins; compute-only rack picks remote; no extra local copy; parts route independently | unit + multi-card (M3 multi-rack) |
| CT-RPC-21 | Forged, stale or missing hints cannot change version, authorization, retention or fencing; miss is not `NoSuchKey`; quorum loss fails instead of falling back | real-card |
| CT-RPC-22 | Null-version overwrite races with cached routing and range reads: generations stay distinct | real-card |
| CT-RPC-23 | Worker loss mid-GET before and after response bytes: reselect same version or recover/terminate; never splice | real-card (fault) / multi-card |
| CT-RPC-24 | Client disconnect propagates `CANCEL`; worker fences DMA before window reuse | real-card |
| CT-RPC-25 | Producer cannot overwrite an unreleased window; cross-namespace reuse is fenced and cleared | real-card / multi-card (M2) |
| CT-RPC-26 | Paused local storage process: LB memory stays within its bound; requests get backpressure | real-card |
| CT-RPC-27 | Crash/restart either role during reads and staged writes; buffers retired safely; recovery correct | real-card |
| CT-RPC-28 | LB restart with empty caches and multipart parts across members; committed state intact | multi-card |
| CT-RPC-29 | Drain: `GOAWAY`, bounded interval, capability revocation, DMA fence before registration release | real-card / multi-card |
| CT-RPC-30 | RDMA unreachable: another worker chosen; explicit compatibility profile visible in metrics; accelerated profile rejects; no silent TCP | multi-card |
| CT-RPC-31 | Rolling upgrade: release N and N+1 interoperate; N rejects N+1 required features | real-card + multi-card (M3) |
| CT-RPC-32 | Protection: publication waits for all required receipts; target failure replaces or fails admission; never reduced acknowledgment | multi-card (≥ 3) |
| CT-RPC-33 | Source fetch: holder returns encoded records only; requester admission checked; nonowner decodes | multi-card |
| CT-RPC-34 | Deadlines with skewed node clocks (fsp01 clock behind): budgets behave correctly | real-card |
| CT-RPC-35 | Large-object streams are not rejected by control-envelope or idle limits; control frames never carry bulk payload | real-card |
| CT-RPC-36 | Capture of all frames during a scenario contains no secret keys, `Authorization` header values, key material or hint-cached client tokens; presigned `X-Amz-Signature` appears only as OD-RPC-16 allows and never in logs, traces or `ErrorStatus` | unit + real-card |
| CT-RPC-37 | Direct cuObject: worker enforces gates and validation; completion only after all transfers; no transport change mid-RDMA | multi-card (M2) |
| CT-RPC-38 | Routing modes compared on identical workloads at 8-64 nodes (MVP §18 test 10) | multi-card (M3) |
| CT-RPC-39 | Metadata operations routed to a healthy low-queue path; LIST pages streamed within `max_frame_body`, order preserved | real-card |
| CT-RPC-40 | Topology or instance generation change invalidates locality and rejects stale-generation writes; unknown topology not scored as local | unit + multi-card |
| CT-RPC-41 | Writer-lock owner paused/partitioned; its LB member fails during multipart completion; the orphaned lock is recovered/broken; the stale owner resumes: its old fencing token never publishes through any `Dispatch` or C4 stage (MVP §18 test 7, L1303) | multi-card |
| CT-RPC-42 | 1+1 and 1+2 active LB groups behind HAProxy with no cookies, source-IP persistence or multipart affinity: requests on one client TLS connection go to different workers when locality/load changes; multipart parts and completion through different members (MVP §18 test 13, L1309) | multi-card |
| CT-RPC-43 | Loss of the busiest LB member during GET, PUT validation (before and after the permit), multipart completion and direct RDMA: no duplicate publication, unsafe DMA reuse or namespace crossover; clients recover by retry (MVP §18 test 14, L1310) | multi-card |
| CT-RPC-44 | While serving GET/range/multipart: change placement, drop outbox invalidations (sequence gap), expire load reports, drain/fail workers and restart LB members; outcomes unchanged, safe round-robin fallback used, no forwarding loops; a completed PUT is visible through every member (MVP §18 test 11, L1307; MVP §6 L500) | real-card (single-member subset) / multi-card |
| CT-RPC-45 | Transport edge cases: slow client holding relay windows, relay/staging buffer exhaustion, lost permit (LB dies after body, before permit), descriptor/grant expiry and stale completion after failover; `Meta` credits still admitted under `Read`/`Write` saturation (MVP §18 test 12, L1308; MVP §3 L234) | real-card / multi-card |
| CT-RPC-46 | Multi-rack read and PUT routing: same-rack preference under spare capacity, cross-rack selection when local transforms or uplinks saturate, compute-only-rack ingress, and topology tag correction (MVP §18 tests 15-16, 20, L1311-L1312, L1316) | multi-card (M3 multi-rack) |
| CT-RPC-47 | Quota race across two LB members: concurrent PUT/UploadPart and plugin jobs consuming the same namespace/user quota with crashes between reserve, commit and completion; no overspend, uncharged data or double debit (ADMIN §8 L253; MVP §6 L458) | multi-card (with SEAM-21) |
| CT-RPC-48 | C2 methods 6 and 7 against `schemas/rpc/v1/fixtures/` and SEAM-03 `md-lb-adapter.v1`: `LookupLimits` returns terms only for scopes in an assigned namespace and the LB refreshes on `limits.changed`; `AppendMeterCheckpoint` returns `Duplicate` with the same `commit_order` on a resend of (`producer_id`, `boot_epoch`, `seq`), rejects a foreign namespace, a `producer_kind` other than 1 (`LbRelay`) or a `producer_id` other than the one SEAM-18 records for the peer's node and `producer_index`, exposes no read, and a checkpoint above the negotiated `max_frame_body` is never sent as one frame (OD-RPC-19); method ID 5 rejected with `METHOD_UNSUPPORTED` | golden-fixture + real-card |
| CT-RPC-49 | Capability key per session: a capability MACed under another session's `cap_key_id` fails §3.8 check 2; capabilities die when their session ends; Unix-domain sessions without `cap_key_share` fail HELLO; check order and `RpcStatus`/`AUZ_*` mapping of §3.8 checks 2-5 (stale holder generation is `STALE_GENERATION`, wrong worker is `CAPABILITY_INVALID`, expiry is re-issued once) | unit + real-card |
| CT-RPC-50 | HELLO admission fields: missing or oversize `admission_result`, an `admission_ref` naming a different lineage or generation, a revoked or wrong-audience decision, and a HELLO `role` other than `Lb`/`Storage` (OD-RPC-18 default (b)) each fail the session | golden-fixture + real-card |
| CT-RPC-51 | C2 methods 3, 4, 8 and 9 against `schemas/rpc/v1/fixtures/` and SEAM-03 `md-lb-adapter.v1`. `LookupCredential` rejects a request missing `endpoint_generation`, `date` or `region` and returns a `CredentialAnswer` with no secret bytes. `ReadPolicyState` rejects more than 32 guard keys. `ReadTimeState` is accepted without `EnvelopeScope` from an ingress-only lb identity and returns the three records byte-exact. `SubscribeInvalidations` batches carry a per-event `(partition, commit_order)` and `from`/`reached` frontiers, and backlog overflow yields `ResetRequired { resume_from }`. Each case is paired with a permitted control. (0.11) The unit half of the §3.28 C2 status rule (`ct_rpc_51_meta_status_*`, against a literal table of every SEAM-20 kind): `authority_unavailable` and `quorum_unavailable` are 12 from every method, `stale_generation` is 3, `not_found` is 13 only from `ResolveRead` and 23 from `LookupCredential`, `ReadPolicyState` and an unassigned method, every other kind (the `AUZ_*` codes' kinds included) is 23, no kind is `OK` or `INTERNAL`, and a kind added to SEAM-20 fails the test until the table lists it. | unit + golden-fixture + real-card |
| CT-RPC-52 | `payload_bind` presence and binding: `Some` on every `Accepted` of a same-DPU session, and on every C1 `Accepted`, C4 `StageProtected` `Accepted` and C4 `FetchSource` `Accepted` whose `transport` selects `CompatTlsTcp` on a session that negotiated feature bit 4; `None` on RDMA and direct cuObject streams (fixtures in `schemas/rpc/v1/fixtures/`). A compatibility connection for TL-01..TL-04 opened without a token, with an expired or reused token, or with a token issued on another session or for another namespace fails `PayloadChannelBind` (with SEAM-09 CT-TR-51) | golden-fixture + multi-card |
| CT-RPC-53 | (0.10) The PUT generation (INV-RPC-37), in three parts. **(a) Structure** (this version, `nv-stx-rpc`): DENY a put target with no generation, an empty one, 15 or 17 bytes, or all zeros, each `BadId` → `PROTOCOL_VIOLATION` before §3.8 check 1 (unit `exec::tests` and the golden `exec.v1/` cases); PRESERVE a 16-byte non-zero generation passes. **(b) Admission** (D9-3, nv-stx-storage): DENY a token binding generation g dispatched with `PutTarget.generation` g' ≠ g is `CAPABILITY_INVALID` (`AUZ_CAPABILITY_INVALID`) at check 5; PRESERVE g' = g is admitted; falsified by taking `RequestFacts.generation` from the token instead of `PutTarget.generation` (M6). (0.12) A put target with no `declared_len` is 8 `METHOD_UNSUPPORTED` before any live read, and the same PUT with a declared length proceeds to admission. **(c) Publication** (X5-b2 and D9-3): DENY a generation that already names a committed version at the key ends in `INTERNAL` with SEAM-05 `IO_GENERATION_EXISTS` and nothing published; PRESERVE the published version's generation is the `PutTarget`'s, never one storage minted (falsified by M9) | unit + golden-fixture (a); unit + real-card (b), (c) |

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 WS (`SEAM-01-workspace-crates.md`) | places `nv-stx-rpc` at L1 in the layering DAG (edges to L0 only, §3.2); committed `xtask codegen` output (§3.17 there); nv-stx-agent has no `nv-stx-rpc` edge (SEAM-01 §3.6 `[artifacts]`; SEAM-17 OD-MGT-02 closed; OD-RPC-18 default (b)) | crate metadata, seam tags |
| SEAM-02 DM (`SEAM-02-domain-model.md`) | supplies identity and context types | `ContextClaim` (RequestContext's serialisable twin), `RequestId`, `CommitId`, `NamespaceScope`, `StorageFormatVersion`, `ByteRange`, `InternalGenerationId`, `AdmissionRef`, `NonZeroU64` generations (`ProfileVersion`, `InstanceGeneration`, `ExecutionGeneration`, ...; 0 rejected), fencing tokens, representation tags; `SessionNonce`/`PermitNonce`/`StageNonce` are not ID kinds (§3.5); (0.10) a PUT's `InternalGenerationId` in `PutTarget.generation`, issued by the nv-stx-lb kernel (SEAM-02 0.28 §3.2) |
| SEAM-03 MD (`SEAM-03-metadata-store.md`) | owns the closed CP-019 LB adapter operation set carried on C2 (§3.20; C2 method IDs are this seam's); commit fence record; outbox; owns the CP-019 broker protocol used by nv-stx-agent and CP-023 (OD-MD-09), which is not `nvrpc/1` (OD-RPC-18 default (b)) | `schemas/rpc/md-lb-adapter.v1.proto`: `ResolveRead` 1, `PageWindow` 2, `SubscribeInvalidations` 3 (`routing.invalidate`, `limits.changed`; `InvalidationDelivery` with per-partition `Frontier`s), `LookupCredential` 4 (OD-MD-12; `CredentialAnswer`), `LookupLimits` 6, `AppendMeterCheckpoint` 7 (OD-MD-22, the only write; `producer_id`/`producer_kind`/`producer_index`), `ReadPolicyState` 8 (OD-MD-23; `PolicyStateAnswer`), `ReadTimeState` 9 (`TimeStateAnswer`), `LbReadPlan` (`ttl_ms`, `confidence`), `PageSummary`, `LimitsAnswer`, `AppendMeterCheckpointResult`; publication transaction |
| SEAM-04 PF (`SEAM-04-persistence-format.md`) | C4 carries its record writes and receipts unchanged (§3.23) | `RecordWrite` wire form (§3.21 there), `DurabilityReceipt` and its encoding `schemas/records/pf-durability-receipt.v1.toml` (§3.16 there), checksums |
| SEAM-05 IO (`SEAM-05-object-io-protocol.md`) | engine behind `Dispatch`; crash states; allocates `CommitId` at W1; (0.10) adopts a PUT's token-bound `PutTarget.generation` at W1 and never mints one (SEAM-05 0.5 INV-IO-54); reconciler behind EXEC `Reconcile`; permit binding requirements and the rule that publication waits for a matched permit | write steps 1-7, read protocol, `ValidatedChecks` bits, `IO_GENERATION_EXISTS` (CT-RPC-53 (c)) |
| SEAM-06 LK (`SEAM-06-locking-fencing.md`) | fences, epochs, lock checks at publication; C2 `ReadTimeState` (method 9) carries the time records the nv-stx-lb evaluator reads (OD-LK-08) | fencing counter, namespace epoch, SEAM-03 `TimeStateAnswer` |
| SEAM-07 S3 (`SEAM-07-s3-api.md`) | produces the normalized operation and validation facts in the permit (content MD5, checksums); maps statuses | `S3OperationWire` (wire form of SEAM-07 `NormalizedOperation`), checksum vocabulary (`ChecksumSet`) |
| SEAM-09 TR (`SEAM-09-data-transport.md`) | carries payload windows referenced by RPC events; local data channel and compatibility relay, both bound by `payload_bind` (C1 §3.9, C4 §3.23); defines descriptor and window semantics and the permit-matching rule; the permit message is this seam's | WindowRef, `WindowGrant`, `StreamEnd`, `PayloadChannelBind`, TransportKind, fencing; consumes `FinalValidationPermit` |
| SEAM-10 FFI (`SEAM-10-native-ffi.md`) | cuObject/NIXL/DOCA under TR | none directly |
| SEAM-11 TOP (`SEAM-11-cluster-topology.md`) | worker identity, rack tags, load-model meaning, CP-013 scorer trait; owns routing, load and hint-cache tunables (§3.25); its hint cache detects gaps from the per-partition frontiers of C2 `SubscribeInvalidations` (§3.23 there) | `InstanceId`, `InstanceRef`, topology generation, `route.*`/`load.*`/`hints.cache_*` keys |
| SEAM-12 NET (`SEAM-12-network-topology.md`) | listener and port registry for C1-C4 (0x0020/0x0021 admit only `Lb`/`Storage` peers); routes nv-stx-agent and `nv-stx-provider@cp-023` to the CP-019 broker on 0x0026 `storage.broker.local`, never 0x0020/0x0021 (E-22, OD-NET-23 (a); OD-RPC-18 default (b)) | listeners 0x0020 `storage.rpc`, 0x0021 `storage.rpc.local`; 0x0026 `storage.broker.local` and E-22 (carry no `nvrpc/1`) |
| SEAM-13 ID (`SEAM-13-service-identity.md`) | mTLS certificates, admission results, channel binding (§3.14 requires HELLO `trust_bundle_generation` and, on Unix-domain sessions, `service_cert_chain`; requested: the transcript also binds `cap_key_share`); HELLO `admission_result` is checked by §3.15 checks 5-6 there | service identity, COSE_Sign1 `ServiceAdmissionDecision` (≤ 4 KiB), `AdmissionRef` |
| SEAM-14 AUZ (`SEAM-14-authn-authz.md`) | capability format, issuance and verification (§3.15 steps = §3.8 checks 2-5, with its `AUZ_*` codes and §6 retry); session capability key derivation (requested as §3.15.1 there, OD-AUZ-04 (a)) from HELLO `cap_key_id`/`cap_key_share`; `CredentialAuthority::derive` behind C2 method 4 `LookupCredential` (OD-AUZ-01 (d)); `ReadPolicyState` on C2 method 8 (SEAM-03 OD-MD-23); (0.10) the PUT token binds the lb-minted generation that `PutTarget.generation` carries (SEAM-14 0.16 §3.15, INV-AUZ-64); (0.14) `Dispatch.policy_guards` carries the decision's `PolicyGuardSet`, the bytes the token's `guard_digest` binds, which storage re-reads at step 6 and never derives (SEAM-14 0.26 §3.12, §3.15) | ScopedCapability, `session_key_id`, `HolderBinding` generations, SEAM-03 `CredentialAnswer` (mapped to SEAM-07 `SigningKeyGrant` in nv-stx-lb) |
| SEAM-15 KEY (`SEAM-15-key-provider.md`) | key availability feeds eligibility; fabric encryption keys | none in frames |
| SEAM-16 EXT (`SEAM-16-plugin-extension.md`) | hook correlation, gates at the worker | HookCorrelation |
| SEAM-17 MGT (`SEAM-17-management-api.md`) | configures tunables; routing diagnostics; node services drain; decided OD-RPC-13 there (OD-MGT-14: no lb/storage management listeners) | config keys |
| SEAM-18 TEL (`SEAM-18-telemetry-audit.md`) | trace context, metrics, audit evidence | binary `TraceContext` v1 (32 B, §3.13 there) carried as bytes, AuditRef |
| SEAM-19 DEP (`SEAM-19-deployment-runtime.md`) | process model, socket paths and groups, supervisor channel (§3.7 there; OD-RPC-13), resource presets (registered relay memory) | config schema, `/run/nv-stx/storage/rpc.sock` |
| SEAM-20 ERR (`SEAM-20-errors-retries.md`) | status taxonomy mapping; `ErrorStatus` on every non-OK response; deadline types | `ErrorStatus`, `RemainingBudget`, `rpc.v1.toml`, `rpc-status.toml` |
| SEAM-21 ADM (`SEAM-21-admission-quotas.md`) | credit/backpressure policy (including the reserved `Meta` share), quotas, registered-memory budgets | credit classes, `credits.meta_reserved_pct`, `ADM_*` codes returned with `FAILED` |
| SEAM-23 CON (`SEAM-23-console-distribution.md`) | ships compatible releases; not on request path | version window |
| SEAM-24 BAK (`SEAM-24-backup-recovery.md`) | restore fencing advances epochs that this seam checks | namespace epoch |
| SEAM-25 BIL (`SEAM-25-billing-metering.md`) | nv-stx-lb counter checkpoints cross C2 `AppendMeterCheckpoint` (SEAM-03 §3.16, OD-MD-22, OD-BIL-02); other evidence through the outbox | encoded `MeteringEvidence` parts (opaque here), checkpoint size versus `max_frame_body` (OD-RPC-19) |
| SEAM-26 NVP (`SEAM-26-nvidia-platform.md`) | lifecycle drain/fence/containment of lb and storage triggers §3.22 | drain semantics |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-RPC-01 | Wire encoding | (a) protobuf bodies (prost) in the `nvrpc/1` frame; (b) gRPC over HTTP/2 remote plus a different local codec; (c) FlatBuffers/Cap'n Proto for zero-copy decode | Interim (M0 freeze, 6 November 2026): (a): one codec for UDS and TLS, explicit required-feature bits compensate for protobuf dropping unknown fields; gRPC remains an optional adapter only for plugin workers (MKT §9 L388) | M0 schema freeze |
| OD-RPC-02 | Granularity of "namespace-private" local IPC (MVP §12 L934) | (a) one socket per namespace; (b) shared socket, per-stream namespace binding, per-namespace queues and buffer pools | Interim (M0 freeze, 6 November 2026): (b), because listeners and machinery are pooled and active contexts are on demand (MVP §12 L866; MVP §6 L440) | M0 (local IPC ownership, MVP §23 L1678) |
| OD-RPC-03 | MVP §9 L611 says "namespace-private load balancer" while §3 L162 and §12 L866 describe a trusted pooled multi-namespace `nv-stx-lb` | (a) per-namespace LB instances; (b) pooled nv-stx-lb with namespace-bound contexts, keys, caches and buffers | **Closed: operator decision, 31 October 2026 (D16)**, the architecture-owner ruling on M0 Q-14 ("nv-stx-lb is a pooled service"): (b) pooled nv-stx-lb with namespace-bound contexts, keys, caches and buffers; MVP §9 L611 "namespace-private load balancer" is read as the namespace-bound context inside the pooled service; interpretation, MVP text unchanged. Option (a), per-namespace LB instances, is not selected. Basis of the default: MVP §12 L866, MVP §1 L34 and MVP §19 L1392 ("scoped pooled TLS/RDMA load balancer"). SEAM-11 OD-TOP-01 records the same decision, also closed by D16 | M0 review; closed 31 October 2026 (D16) |
| OD-RPC-04 | Small-payload inline threshold value (MVP §12 L958) | 0 (disabled), 4 KiB, 16 KiB, 64 KiB | Interim (M0 freeze, 6 November 2026): 0 until M0 measurements show benefit; never above 64 KiB | M0 measurements |
| OD-RPC-05 | Where the CP-019 metadata adapter endpoint runs (MVP §12 L880; diagram L128-L129) | (a) inside nv-stx-storage; (b) separate process; (c) in-process in nv-stx-lb with broker credentials | Interim (M0 freeze, 6 November 2026): (a); (c) contradicts "no raw database/PD credential" for the LB, so it is excluded unless the broker boundary is proven equivalent | M0 with SEAM-03 |
| OD-RPC-06 | Load report distribution at 64 nodes | (a) direct push over existing sessions; (b) rack-level aggregation | (a) up to 64 storage nodes; measure; must not reuse the CP-020 telemetry path (MVP §16 L1163) | M3 scale test |
| OD-RPC-07 | Capability issuer | (a) LB-side kernel mints, bound to the worker; (b) metadata adapter mints | Interim (M0 freeze, 6 November 2026): (a), with format owned by SEAM-14 | M0 with SEAM-14 |
| OD-RPC-08 | Permit authentication form | (a) only the authenticated session; (b) MAC/signature under LB service identity, persisted with staged manifest | (b), so reconcile and recovery can prove delivery after session loss; (b) adopted by OD-RPC-17 (31 October 2026). 0.5 fixed only the carriage `PermitAuth { alg, key_ref, value }`. **Decided in 0.6 (3 November 2026; D14 and the XO ruling on the key):** a MAC, `alg` 1 HMAC-SHA256 through aws-lc-rs, under a fresh permit key per storage session (16 bytes in 0.6, 32 bytes since 0.8) sent in `HELLO_ACK` with its session epoch as `key_generation` (§3.6 rule 14, §3.28). Storage retains the key past the session while a staged manifest citing it can be reconciled, so a key that lived only for the session (not acceptable, because reconcile after a lost session could not verify it) is avoided; the key is never persisted | Decided 3 November 2026 (0.6) |
| OD-RPC-09 | Capability expiry time base on cards with unreliable clocks | (a) wall-clock with bounded skew policy; (b) issuer-relative TTL checked against receive time | Interim (M0 freeze, 6 November 2026): defer to SEAM-14/06 time policy; this seam uses relative budgets only | M0 |
| OD-RPC-10 | Who mints `CommitId` | (a) LB at pin; (b) worker at accept | Decided (b): the storage kernel allocates the CommitId at W1 when it accepts the Dispatch (SEAM-05 §3.5, SEAM-02 ID 0x0006); it is returned in `Accepted.commit_id`, and the LB reconciles with it after `Accepted` | Decided 31 October 2026 (cross-seam audit) |
| OD-RPC-11 | Protection write topology | (a) coordinator fan-out to each target; (b) chained replication | Interim (M0 freeze, 6 November 2026): (a): no forwarding chains, simpler fencing | M0 with SEAM-05/11 |
| OD-RPC-12 | Permit digest algorithm | SHA-256, CRC64-NVME, BLAKE3 | Closed (7 November 2026), closed at M0 by WP-M0-10 evidence: SHA-256 (`digest_alg` 1), the recorded default. The fsp01 card's crypto-enabled B3220 SKU exposes the Arm SHA-2 instructions (detected at run time by `aws-lc-rs` 1.18.2), and the per-core cost on its A78AE is 1.34 GB/s, 0.75 ns per byte (1 MiB median 784.6 µs; 4 KiB 1.31 GB/s), with its known answer passing on the card; nv-stx-lb and the worker each pay it on every permit-covered byte. An alternative algorithm comes only as a new feature bit. Single-card development evidence (D24); the BF4 Arm cores are release-gate evidence, NOT_AVAILABLE (D8). (1.x) Alg 2 CRC-32C was added as feature bit 18 for an unsigned PutObject only (XO operator directive, 7 November 2026, P2); SHA-256 stays the default and the only alg for every other target. | M0 |
| OD-RPC-13 | Whether nv-stx-lb/nv-stx-storage expose their own management listeners or are managed only through nv-stx-agent (COV L33 lists only node `/services`) | owned by SEAM-17 (OD-MGT-14) with SEAM-19 (OD-DEP-27): (a) no own listeners, local supervisor channel only; (b) per-service HTTPS | Decided (a): nv-stx-lb and nv-stx-storage expose no management listeners of their own; drain and other management messages arrive through the SEAM-19 §3.7 supervisor channel (SEAM-17 §3.21.1; OD-MGT-14 closed), which does not use `nvrpc/1`; this seam only propagates `GOAWAY` (§3.22) | Decided 31 October 2026 (cross-seam reconciliation, SEAM-17 OD-MGT-14) |
| OD-RPC-14 | Default `route.mode` at M1 before profile evidence, and the tuned thresholds | `round_robin`, `locality_load` | `round_robin` with eligibility and load filtering; switch per workload profile once MVP §18 L1364 evidence exists; tune band, candidate counts and improvement threshold from complete-path measurements and pin the supported ordinary-HTTPS and direct-cuObject delivery profiles (MVP §23 L1684) | M1 (thresholds re-tuned at M3) |
| OD-RPC-15 | Does an atomic reserve-on-dispatch (`ReserveInline`) satisfy MVP §12 L896 "reserve bounded execution credits at the chosen worker before dispatch"? | (a) always explicit `ReserveCredits` then `Dispatch`; (b) allow `ReserveInline` under feature bit 12 when the worker's load report is fresh, with decline guaranteed before any execution or staging | Closed (1.0, fragment 1.0-03, 7 November 2026): (b), under bit 12, as §3.9 states it (negotiated and required; reserved and consumed at the credit check; a full table declines before any execution; a repeat is the dedupe answer). XO GO with co-owner lane nv-stx (D36: remove a round trip; the x86 A/B is the measurement). Was interim (a) at the M0 freeze, 6 November 2026. The SEAM-21 review of the credit terms is owed; the load-report freshness condition applies once C3 exists (§3.9) | M0 review with SEAM-21 |
| OD-RPC-16 | Presigned requests: MVP §12 L874 requires preserving the original query when delegating, but the query carries `X-Amz-Signature`, a bearer-like credential until expiry | (a) forward byte-exact, marked secret-class, never logged/cached/echoed, dropped at stream end; (b) replace the value with a fixed-length marker and a flag, since the worker never reverifies SigV4 | Interim (M0 freeze, 6 November 2026): (a), because it is the reading consistent with the ARCH preservation rule; (b) needs architecture-owner approval as a change to L874 | M0 with SEAM-07/14 |
| OD-RPC-17 | Ownership of the `FinalValidationPermit` field set and its authentication (SEAM-08, SEAM-09 and SEAM-05 each described a version) | (a) SEAM-09 owns the struct, SEAM-08 carries it opaquely and owns only delivery; (b) SEAM-08 owns it; either way one schema file | Decided: SEAM-08 owns the FinalValidationPermit message: fields, authentication (OD-RPC-08 option (b): MAC or signature under the LB service identity, persisted with the staged manifest) and encoding, as message FinalValidationPermit in schemas/rpc/v1/exec.proto. SEAM-09 §3.10 owns the stream digest and matching rule. SEAM-05 owns only the binding requirements of MVP §12 L954 and the rule that publication waits for a matched permit. | Decided 31 October 2026 (cross-seam audit) |
| OD-RPC-18 | Does `nvrpc/1` carry the CP-019 broker's `InfraCatalog`/`AdminDomain`/metadata-health operations for nv-stx-agent and `nv-stx-provider@cp-023`? SEAM-12 OD-NET-23 (a) and SEAM-19 §3.9 route these peers to the separate socket `storage.broker.local` (0x0026, `/run/nv-stx/mdbroker/broker.sock`, group `nvstx-mdadmin`) and never to `storage.rpc`/`storage.rpc.local` (E-22). SEAM-03 OD-MD-09 (a) says "authenticated RPC to the broker in nv-stx-storage" without naming a protocol, and SEAM-01 §3.6 gives nv-stx-agent no `nv-stx-rpc` edge (SEAM-17 OD-MGT-02, closed) | (a) a fifth channel C5, service `BROKER` = 5, with typed methods mirroring SEAM-03 §3.2, HELLO roles `Agent` and `Provider`, an `EnvelopeScope` rule for the infrastructure scope, a feature bit, party rows, the §3.7 local socket widened to the accounts SEAM-19 grants, a SEAM-01 edge nv-stx-agent → `nv-stx-rpc` (reopening SEAM-17 OD-MGT-02), and §1's "no administrative CRUD" restated as "no Administrative REST surface" (CPD L7 keeps RPC/native provider contracts distinct from it); (b) no: the broker protocol is SEAM-03's (OD-MD-09), carried on SEAM-12 `storage.broker.local` (0x0026, OD-NET-23) and on its later remote listener | Interim (M0 freeze, 6 November 2026): (b), as SEAM-12 OD-NET-23 (a), SEAM-19 §3.9 and SEAM-01 §3.6 already have it. It keeps nv-stx-agent free of `nv-stx-rpc` (SEAM-17 OD-MGT-02 closed), keeps the data-path sockets closed to the agent and CP-023 (SEAM-19 §3.7), and keeps TiKV credentials in nv-stx-storage (SEAM-03 OD-MD-09 (a)). `nvrpc/1` HELLO roles stay {`Lb`, `Storage`}; service 5 `BROKER` stays reserved and unused, a receiver rejects it with `METHOD_UNSUPPORTED`, and 5 is never reassigned; nv-stx-agent and CP-023 open no `nvrpc/1` session | M0 with SEAM-03, SEAM-01, SEAM-12, SEAM-17 and SEAM-19 |
| OD-RPC-19 | How a C2 `AppendMeterCheckpoint` larger than the session's `max_frame_body` crosses: SEAM-03/SEAM-25 allow up to 52 parts of 16 KiB (832 KiB), while the default `max_frame_body` is 64 KiB and a request is one frame | (a) the LB bounds each checkpoint to the negotiated `max_frame_body` and sends further parts as separate checkpoints with consecutive `seq`; (b) C2 sessions negotiate `max_frame_body` up to the 1 MiB hard cap; (c) add request continuation frames | Interim (M0 freeze, 6 November 2026): (a): no protocol change and bounded allocation stay intact (INV-RPC-28); needs SEAM-25 to confirm that splitting a checkpoint keeps its evidence semantics | M0 with SEAM-25 and SEAM-03 |
| OD-RPC-20 | (0.3) What a `STREAM_CREDIT` on stream 0 means: §3.3 admits stream 0 for it, but no session-scoped event consumes a credit (`EVENT` is a stream frame) | (a) refused as `PROTOCOL_VIOLATION` until a session-scoped credited event is defined; (b) a session-wide credit pool that every stream draws on; (c) a credit for streams not yet opened (raises `initial_event_credits` for later streams) | Interim (M0 freeze, 6 November 2026): (a): fail closed and reversible, since a later minor can define (b) or (c) under a feature bit without breaking a peer that never sends it | M0 |
| OD-RPC-21 | (0.11) What the bed peers send as HELLO `schema_bundle_digest` (§3.6) before a shared schema-bundle digest exists. Both bed peers send 32 zero bytes: nv-stx-lb's initiator HELLO (`services/nv-stx-lb/src/session.rs`, since P5-3c-2 #584) and nv-stx-storage's acceptor `HelloAck.hello` (`services/nv-stx-storage/src/acceptor.rs`), agreed between the two in #576. `hello::validate_hello` checks only the length, and §3.6 makes a mismatch a logged build-defect alarm, never a refusal, so the interim value refuses nothing, and it detects nothing either | (a) 32 zero bytes until `nv_stx_rpc::hello::schema_bundle_digest()` exists (the SHA-256 of `schemas/rpc/v1/*` as committed, generated by `cargo xtask codegen`, since `nv-stx-rpc` has no `build.rs`), then both peers send it in the same change; (b) compute and send a digest now in each service; (c) drop the field from HELLO | Interim (M0 freeze, 6 November 2026): (a): the zero value is an explicit interim, not the digest of any bundle; no peer treats a zero digest as a match or as proof of schema equality, and nothing may depend on the digest until (a)'s exit lands; (c) would be a wire change for no gain | M0 freeze, with the `rpc-v1` schema-bundle generator |

## 13 Change protocol

A change to this seam updates, in the same change set:

1. This document (bump `Version`, add a Changelog line; never renumber INV/OD/CT IDs).
2. `schemas/rpc/v1/*.proto`, `schemas/rpc/features.toml`, and new golden fixtures under
   `schemas/rpc/v1/fixtures/` (old fixtures stay).
3. `crates/nv-stx-rpc` (`SEAM_VERSION`, codecs, state machines) and every `// SEAM-08 INV-RPC-NN` enforcement
   point affected.
4. Consumers: `services/nv-stx-lb`, `services/nv-stx-storage`, `crates/nv-stx-transport` (if channel, window
   events or the permit change; the permit also requires the SEAM-09 document and
   `schemas/rpc/v1/exec.proto` in the same change set, OD-RPC-17), `providers/cp-013-placement`, `providers/cp-015-nvidia-transport`,
   `providers/cp-019-tikv-metadata`, `providers/cp-021-s3`.
5. `schemas/errors/rpc.v1.toml` and `schemas/errors/rpc-status.toml` with SEAM-20, and
   `schemas/config/rpc.v1.schema.json` with SEAM-19 for any status or tunable change.
6. Neighbour seam documents when a shared type changes (§11), through their own change protocols.
7. `.claude/skills/nv-stx-seam-lb-storage-rpc/SKILL.md` if rules or file lists change; the router skill
   `nv-stx-seams` routes edits here.
8. Rerun CT-RPC tests at the levels the change touches, including real-card parity (CT-RPC-10) for any
   semantic change.

## 14 Source trace

| Requirement/statement | Citation |
|---|---|
| LB terminates TLS; storage-aware, load-aware round robin; RDMA, local IPC, HTTPS transports | MVP §1 L10 |
| No sticky sessions; durable state outside LB instances | MVP §1 L34 |
| Rack-local PUT preference, load-aware | MVP §1 L38 |
| Same-rack control and RDMA relay; cross rack when beneficial | MVP §3 L106-L122 |
| HAProxy round robin; LB chooses execution worker per request | MVP §3 L155 |
| LB and storage service responsibilities; may share a DPU | MVP §3 L162-L163 |
| Trusted providers use direct typed calls, no per-chunk RPC | MVP §3 L177 |
| Separate supervised services sharing versioned schemas; same process not required | MVP §3 L218 |
| Mixed placement keeps same discovery, auth, scheduling | MVP §3 L227 |
| No fabricated replicas on one card; single-node development limits | MVP §3 L232 |
| Metadata/commit progress under bursts; bounded backpressure | MVP §3 L234 |
| Remote workers only with healthy authority; LB restart keeps state | MVP §3 L236 |
| Service key bound to device and namespace/role; proof of possession | MVP §3 L268 |
| No roots to LB/storage; drain/fence on authorization expiry | MVP §3 L276-L278 |
| Common libraries, versioned compatibility checks; same contract local/remote | MVP §4 L288 |
| No exception or panic crosses FFI; never publish success on error | MVP §4 L292 |
| No silent TCP fallback; local IPC is explicit | MVP §4 L296 |
| No network hop per chunk for a plugin | MVP §4 L302 |
| Trusted RequestContext; revalidate at each boundary; reject unknown required | MVP §4 L333 |
| Local and remote adapters preserve semantics | MVP §4 L337 |
| RPC schemas carry versions and authenticated context; required-capability handling | MVP §4 L339 |
| Broker-only database requests | MVP §6 L387 |
| No cross-namespace authentication-result reuse | MVP §6 L420 |
| Cached route never grants access; catalog-unavailable rule | MVP §6 L426 |
| Namespace-keyed caches | MVP §6 L440 |
| Gateways must not overspend quota | MVP §6 L458 |
| Routing hints advisory record | MVP §6 L487 |
| Ownership enforced on RPC | MVP §6 L492 |
| Bind pins/hints/capabilities to internal generation | MVP §6 L494 |
| Read-after-write on any node; no stale authorization | MVP §6 L500 |
| Pre-authentication budgets, progress deadlines | MVP §7 L504 |
| Multipart any node per step | MVP §7 L511 |
| Writer lock checks at publication | MVP §7 L562-L570 |
| Checked 64-bit arithmetic | MVP §8 L582 |
| Write protocol steps 1-6 | MVP §9 L592-L597 |
| Multipart hooks and no sticky sessions | MVP §9 L599 |
| Crash states | MVP §9 L601 |
| Read protocol; nonowner fetch | MVP §9 L605 |
| Whole-object gate before bytes escape | MVP §9 L607 |
| LB streams response; worker RDMA into LB buffers | MVP §9 L611 |
| Scoped short-lived capabilities; worker enforces gates | MVP §9 L613 |
| (0.14) `Dispatch.policy_guards`: the decision's `PolicyGuardSet` next to the token, 1-32 pairs, at most 33 668 bytes, kinds `0x0001`-`0x0006`, strict DM-CBE decode; storage re-reads it at step 6, never derives it; no feature bit (§3.8 check 5, §3.10, §3.28, §5) | XO grant of 0.14, 5 November 2026; SEAM-14 0.26 §3.12, §3.15; SEAM-03 §3.16; SEAM-02 §3.13b; MVP §9 L613; MVP §4 L339 |
| Kernel enforces protection; no silent weaker profile | MVP §11 L756 |
| 4+2 acknowledged only when all fragments durable | MVP §11 L770 |
| Instance ID and rack tags | MVP §11 L776 |
| Topology/placement generation with receipts | MVP §11 L810 |
| CP-013 scoring in process; kernel eligibility | MVP §12 L818 |
| Telemetry assignments do not bind requests; compute-only rack | MVP §12 L824-L826 |
| No sticky affinity; multipart across members | MVP §12 L830 |
| Live connection vs sticky policy | MVP §12 L832 |
| Topology generations invalidate locality | MVP §12 L840 |
| Separate source-to-worker and worker-to-LB paths; unknown topology not free | MVP §12 L842 |
| Soft rack preference; no second LB hop | MVP §12 L844 |
| Routing never changes durability placement | MVP §12 L848 |
| Stateless members | MVP §12 L852 |
| In-flight failure, safe retry, no inheritance | MVP §12 L854 |
| Readiness covers authority and transport capacity | MVP §12 L858 |
| Drain sequence | MVP §12 L860 |
| Trusted multi-namespace nv-stx-lb; separate from storage | MVP §12 L866 |
| No 0-RTT | MVP §12 L868 |
| Round robin then per-request scheduling; stream stays with worker | MVP §12 L870 |
| Only authorized services touch namespace | MVP §12 L872 |
| Preserve signed request; mTLS remote, authenticated local; capabilities; revalidation | MVP §12 L874 |
| CP-019 adapter, no raw credentials | MVP §12 L880 |
| Namespace-private hint cache key and content | MVP §12 L882 |
| Reuse GET lookup; batch | MVP §12 L884 |
| Invalidations via outbox; fallback | MVP §12 L886 |
| Read selection steps 1-5 | MVP §12 L890-L896 |
| Load tunables and fields | MVP §12 L898 |
| Compute offload source return; same admission for peers | MVP §12 L900 |
| Replica/EC scoring; fixed execution worker | MVP §12 L902 |
| PUT rack-local default and candidates | MVP §12 L906-L910 |
| cuObject PUT destination before RDMA | MVP §12 L912 |
| Ingestion separate from durability | MVP §12 L914 |
| Multipart parts independent; COPY source-aware | MVP §12 L916 |
| Delivery paths table | MVP §12 L922-L924 |
| Gateway-controlled direct transfer completion | MVP §12 L926-L928 |
| Same-DPU Unix-domain IPC | MVP §12 L934 |
| Owned buffers first; loans after qualification | MVP §12 L936 |
| Local/remote parity; local completion not durable; bounded queues | MVP §12 L938 |
| RDMA for remote bulk; no HTTP proxying | MVP §12 L942 |
| Transfer table incl. control over mTLS | MVP §12 L946-L950 |
| Windows, ownership, descriptor binding, invalid upload abandon | MVP §12 L952 |
| Final-validation permit | MVP §12 L954 |
| mTLS protects control only | MVP §12 L956 |
| Reachability check, explicit fallback, inline threshold | MVP §12 L958 |
| Operation routing table | MVP §12 L964-L967 |
| Degraded behaviour, no fallback on authority loss | MVP §12 L969 |
| Re-selection, no splice, route attempt/execution generation/depth | MVP §12 L971 |
| Epochs, fencing removed instances | MVP §12 L973 |
| Remote management of routing thresholds and fallback profiles | MVP §15 L1077 |
| LB metrics list | MVP §16 L1099 |
| 250 ms load cadence separate from telemetry | MVP §16 L1163 |
| LB restart cannot erase plugin state | MVP §17 L1199 |
| Benchmark and include TLS/relay costs | MVP §18 L1233-L1234 |
| Load-balancing qualification row | MVP §18 L1253 |
| Mandatory tests 7, 9-16, 20-21 | MVP §18 L1303-L1317 |
| Large streams not rejected by control limits | MVP §18 L1340 |
| Locality/load default only after evidence | MVP §18 L1364 |
| Rack-local PUT only with eligible local worker | MVP §19 L1400 |
| CP-013 owns request scoring; kernel eligibility | MVP §20 L1473 |
| Correlated checkpoints, not affinity | MVP §20 L1509 |
| Control separate from data; worker checks before RDMA authority | MVP §20 L1524 |
| Stage definitions and exit evidence | MVP §21 L1554-L1585 |
| Requirement coverage rows | MVP §22 L1600, L1629-L1641 |
| Qualify local IPC ownership; tune thresholds | MVP §23 L1678, L1684 |
| Confidential: control context fields, capability filter first, no baseline plaintext failover | CONF §1.2 L46-L56 |
| Baseline adapters in process; staged rollout; reserved extension context | CONF §1.3 L60-L74 |
| Hints outside boundary opaque | CONF §5.1 L179-L181 |
| Adversarial shared buffers; capability binding | CONF §6 L306 |
| Policy before payload; no large bodies in control RPC | MKT §2 L63 |
| Broker-derived namespace context | MKT §3 L84 |
| No tenant libraries in LB/storage | MKT §5 L173 |
| Hints advisory; LB nodes change between callbacks | MKT §6 L204, L222 |
| Worker selection includes plugin capability; inspection at worker | MKT §6 L243 |
| Control RPC carries metadata and handles; no 0-RTT on worker control | MKT §9 L388, L432 |
| Data-serving endpoint enforces policy; LB stateless 1+n | MKT §12 L596-L618 |
| Stale caches refresh or reject | MKT §16 L716 |
| Shared-profile isolation acceptance | MKT §17 L756 |
| Distinct surfaces | CPD L7 |
| Shared versioned RPC contracts | CPD L76 |
| CP-013, CP-015, CP-021 roles | CPD L153-L161 |
| API completeness gate | CPD L244 |
| Internal/provider API class | COV L22 |
| Node services start/drain/restart | COV L33 |
| API-B19 ingress, API-B20 RDMA/local IPC | COV L51-L52 |
| API-B31 versioning | COV L63 |
| Protocol/path parity tests | COV L91 |
| CP-021 internal contract | COV L121 |
| Ingress routes and routing diagnostics | ADMIN L301 |
| Concurrent gateways cannot double spend | ADMIN L214 |
| Development stack runs real lb/storage/agent roles | PDE L35 |
| Single card and loopback do not prove remote RDMA | PDE L41-L45 |
| Named faults; no custom debug relay | PDE L131, L146 |
| No per-GET console dependency | DIST L123 |
| Unready nodes excluded from a feature | DIST L136 |
| Pin effective configuration generation | PCFG L93 |
| Typed configuration cached by generation | PCFG L111 |
| Baseline ingress unchanged; re-encrypt forwarded control | NVI §5 L152 |
| Pre-auth admission amendment; 0-RTT; consistency review | CHECK L66, L86, L99 |
| LB memory is not a reservation ledger | FPC L108 |
| Reservations never pin sessions to an LB | FUTURE-AI-DATA-CENTER-PLAN §3 L50, §6 L91-L97 |
| Storage-to-storage RDMA object movement | MVP §3 L123 |
| Prefix lock-policy generation; namespace epoch at publication | MVP §7 L566-L568 |
| Pooled scoped TLS/RDMA load balancer; MVP §9 L611 "namespace-private load balancer" read as its namespace-bound context (OD-RPC-03, closed by operator decision, 31 October 2026 (D16)) | MVP §19 L1392; MVP §12 L866; MVP §9 L611 |
| Coverage manifest; stop/go M0 | MVP §21 L1576, L1582 |
| Inspection gateway leaves baseline ingress unchanged | MVP §12 L876 |
| Internal algorithms are not admin CRUD | CONF L11 |
| Confidential protected-to-storage requests; trust class binding | CONF §1.1 L37; §1.2 L46 |
| Baseline M1 delivers confidential seams; C0 alongside M0 | CONF §1.4 L80 |
| Ciphertext-only exchange with ordinary tier; encrypted channel between protected workers | CONF §5 L165; §5.2 L192 |
| Security membership mandatory, locality preferential | CONF §12 L450 |
| C1 reuses versioned authenticated context and capability negotiation | CONF §14 L535 |
| Identical pipeline for direct, LB, HTTPS and accelerated | MKT §6 L192 |
| Core-owned bounded receive buffers; unverified bytes non-public | MKT §6 L231 |
| Execution worker RPC surface (EXT, not this seam) | MKT §9 L336 |
| Direct typed provider calls; no per-chunk RPC | MKT §9 L432 |
| Binding/job authority persisted through CP-019, never in an LB | MKT §16 L712 |
| No IdP round trip per chunk or RDMA transfer | ADMIN L128 |
| Quota race acceptance | ADMIN §8 L253 |
| Shared-profile conformance; measured copies/pinned buffers/queues | CPD L242, L277 |
| DEV-2..DEV-4 deliverables | PDE L147-L149 |
| Same-rack preference vs cross-rack; rack-local PUT vs cost; embedded profile | MVP §18 L1311-L1312, L1316 |
| PUT generation: lb-minted at authorization, carried in `PutTarget.generation`, bound by the PUT token, adopted at W1; no feature bit (§3.5, §3.8 check 5, §3.10, §3.14, §3.28, §5, INV-RPC-37, CT-RPC-53) | XO ruling X7 (a), 4 November 2026; MVP §6 L494; MVP §4 L339 |
| Rejection audit: the request code space and `PRE_DISPATCH`, the 128-byte `AuditRef` bound, which rejections storage audits and which lb-side ones wait for OD-DEP-36 (§3.8, §3.26, §3.28, §7; 0.13) | MVP §16 L1085, L1091; MVP §12 L854; the X10 rulings of 5 November 2026 (nv-stx, SEAM-08 owner) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-08/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Verification pass (still the pre-freeze draft, version unchanged): `ReserveInline` moved behind OD-RPC-15 and INV-RPC-09 restored to the "before dispatch" wording; presigned-query signature tension recorded as OD-RPC-16; permit ownership conflict with SEAM-09 recorded as OD-RPC-17; worker write state machine reordered to MVP §9 steps 4-5; Basis column added to §2; §3.27 and INV-RPC-33..36, CT-RPC-41..47 added; stage table tags split into [ARCH] scope and [PROPOSED] mapping; coverage additions with citations |
| 0.1 | 31 October 2026 | Cross-seam audit fixes: OD-RPC-17 decided (this seam owns the `FinalValidationPermit` message in `schemas/rpc/v1/exec.proto`; permit gains `content_md5` and `checksums`, `validated` uses SEAM-05 `ValidatedChecks`, no wall-clock expiry); `nv-stx-rpc` kept at L1 with wire forms only (`S3OperationWire`, opaque capability, `InstanceRef`, TR wire types, `HookCorrelation`, 32-byte trace bytes), seams-consumed reduced to SEAM-02/SEAM-20, committed `xtask codegen` output instead of `build.rs`; responses and `SESSION_ERROR` carry SEAM-20 `ErrorStatus`, status 23 `FAILED` and a Registered code column (`schemas/errors/rpc.v1.toml`) added; OD-RPC-10 decided (b): `CommitId` allocated by the storage kernel at W1 and returned in `Accepted`; C2 reduced to the SEAM-03 §3.16 closed set and `Reconcile` moved to EXEC method 4; SEAM-02 types adopted (`RequestId`, `CommitId`, `ContextClaim`, `ByteRange`, `InternalGenerationId`, `EnvelopeScope` wrapping `NamespaceScope`, u16 storage format version); `WindowGrant`, `StreamEnd`, `PayloadChannelToken` and the extended `Cancel` added, `WindowSeq` is u32; routing/load/hint tunables cited from SEAM-11 §3.28, relay sizing from SEAM-09/SEAM-21, `credits.meta_reserved_pct` moved to SEAM-21, `rpc.session_drain_ms` named; HELLO gains `trust_bundle_generation` and `service_cert_chain` (SEAM-13 §3.14); `InstanceId`/`InstanceRef` replace `WorkerInstanceId`/`WorkerInstanceRef`; `RemainingBudget` imported from `nv-stx-errors`; title uses ⇄; tunables schema renamed `schemas/config/rpc.v1.schema.json` |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `EnvelopeScope.profile_version` is `uint64` (SEAM-02 `ProfileVersion`), and every SEAM-02 generation in a frame is a `NonZeroU64` carried as `uint64` with 0 rejected; `ExecutionRef` uses `InstanceGeneration`/`ExecutionGeneration`; `PermitId`/`StageId`/`SessionId` renamed `PermitNonce`/`StageNonce`/`SessionNonce` (transport-local nonces, not SEAM-02 ID kinds; wire field names unchanged); C2 mirrors the full SEAM-03 §3.16 set: `LookupLimits` = 6 and `AppendMeterCheckpoint` = 7 (the only write) added with feature bits 13/14, `LbReadPlan` with `ttl_ms`, `SubscribeInvalidations` also carries `limits.changed`, `LookupCredential` (4) shaped by SEAM-03 OD-MD-12 with SEAM-14 OD-AUZ-01 (d) `derive`, ID 5 still reserved, `PolicyState` waits for SEAM-03; metering non-goal and §11 SEAM-03/SEAM-25 rows corrected; schema paths `md-lb-adapter.v1.proto`, `admission.v1.schema.json`, `topology.v1.schema.json`; C4 terminal event is `StageReceipt` carrying SEAM-04 `DurabilityReceipt` encodings unchanged and `StageProtected` carries SEAM-04 `RecordWrite` wire forms (no SEAM-08 receipt field set, no separate receipt authenticator, per SEAM-05 §3.11); HELLO `admission_ref` split into `admission_result` (SEAM-13 COSE_Sign1, ≤ 4 096 B) and `admission_ref` (SEAM-02 `AdmissionRef`), and `cap_key_id`/`cap_key_share` plus rule 5 establish the per-session capability MAC key (SEAM-14 OD-AUZ-04 (a)); §3.8 checks 2-5 follow SEAM-14 §3.15 order, codes and retry (stale holder generation `STALE_GENERATION`, expiry re-issued once), §6.1 rows 3-4 updated; OD-RPC-13 decided (no lb/storage management listeners, SEAM-17 OD-MGT-14); OD-RPC-18 (agent/CP-023 broker access over `nvrpc/1`, service 5 `BROKER` reserved, HELLO roles stay {`Lb`, `Storage`}) and OD-RPC-19 (checkpoint size versus `max_frame_body`) added; CT-RPC-48..50 added; `nv-stx-console`/`nv-stx-verifier` rows read "[PROPOSED] decision, named by product owner 31 Oct 2026" |
| 0.1 | 31 October 2026 | Cross-seam adjudication, CP-019 LB adapter on C2: methods 8 `ReadPolicyState` and 9 `ReadTimeState` added with feature bits 15 `meta.policy-state` and 16 `meta.time-state` (the next free ID is 10); the `LookupCredential` request is fixed to SEAM-03's five fields with no OD condition, and its response is SEAM-03 `CredentialAnswer`; `AppendMeterCheckpoint` carries `producer_id`/`producer_kind`/`producer_index` and is idempotent on (`producer_id`, `boot_epoch`, `seq`); `SubscribeInvalidations` delivers SEAM-03 `InvalidationDelivery` with per-partition frontiers; `EnvelopeScope` is absent on `ReadTimeState`; INV-RPC-01 and CT-RPC-48 updated, CT-RPC-51 added |
| 0.1 | 31 October 2026 | Cross-seam adjudication (`RpcStatus` 4): `AUZ_CAPABILITY_INVALID` retry named as SEAM-20 `refresh` (SEAM-20 §3.6/§3.22 now agree: one re-issue before execution, then failure); the re-issuer is the SEAM-14 issuing kernel (nv-stx-lb kernel for a `Dispatch`, sending storage kernel for PEER) in §3.8 and §6.1 row 4 |
| 0.1 | 31 October 2026 | Cross-seam adjudication (compat-relay binding, with SEAM-09 §3.15): `Accepted.payload_bind` is also issued on remote sessions with feature bit 4 for streams whose `TransportPlan` selects `CompatTlsTcp`; C4 `StageProtected` and `FetchSource` carry `transport: TransportPlan` and an `Accepted` with `payload_bind` (TL-04/TL-03); feature bit 4 covers C1 and C4; CT-RPC-52 added (CT-RPC-51 went to the CP-019 adapter adjudication); no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered or reused): OD-RPC-18 recommended default changed from (a) to (b) to match SEAM-12 OD-NET-23 (a), SEAM-19 §3.9, SEAM-01 §3.6 and closed SEAM-17 OD-MGT-02. nv-stx-agent and CP-023 reach the CP-019 broker over `storage.broker.local` (0x0026) with SEAM-03's protocol (OD-MD-09); service 5 `BROKER` stays reserved and unused. §1, §2, §3.1, §3.4, §3.6, §3.7, CT-RPC-50 and §11 aligned, and the stale claim that SEAM-12 lists these peers on 0x0020/0x0021 removed |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: CP-019 C2 methods 8/9 and bits 15/16, `LookupCredential`/`AppendMeterCheckpoint`/`SubscribeInvalidations` shapes mirror SEAM-03 §3.16 (CT-RPC-51); `AUZ_CAPABILITY_INVALID` is SEAM-20 `refresh`, re-issued by the issuing kernel; `payload_bind` on compat-relay C1/C4 legs (CT-RPC-52); OD-RPC-18 default (b) |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 2; no method ID or code changed): the C2 method 7 `AppendMeterCheckpoint` request carries `producer_kind: u8`, the SEAM-18 `ProducerKind` code (must be 1 = `LbRelay`), mirroring SEAM-03 §3.16. Neither `nv-stx-metadata` nor `nv-stx-rpc` needs an `nv-stx-telemetry` edge. The §3.20 prose and CT-RPC-48 now say "1 (`LbRelay`)". |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2: C2 `AppendMeterCheckpoint` `producer_kind` is a plain `u8` SEAM-18 code (1 = `LbRelay`) mirroring SEAM-03 §3.16, `producer_id` noted as SEAM-02 TypedId 0x00A0; §3.20 prose and CT-RPC-48 aligned; no OD, method ID or crate edge changed |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded (version unchanged, pre-freeze draft); §12 OD-RPC-03 closed at (b), a pooled nv-stx-lb with namespace-bound contexts, keys, caches and buffers, with MVP §9 L611 "namespace-private load balancer" read as namespace-bound context, an interpretation with the MVP text unchanged (operator decision, 31 October 2026 (D16); SEAM-11 OD-TOP-01 is the same decision); the §9 M0 row and the §14 source-trace row for MVP §19 L1392 now cite the closure. D16 is the only decision routed to this seam; no M0 §11 recommendation applies here; no ID added, renumbered or removed |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): the `doca_queue_depth` qualification, the §9 fsp01 heading and the evidence label name the D26 pin (DOCA 3.5.0098, Ubuntu 24.04.4); records from before 1 November 2026 keep 3.0.0058; version unchanged (editorial, no contract change) |
| 0.2 | 3 November 2026 | WP-D0-16 P3b-1 (lane nv-stx8; D36; plan `PLANS/implementation/notes/WP-D0-16-P3b1-hello-bodies.md`; HELD). The P3a frame layer (#411) and the P3b-0 feature registry and negotiation (#422) implemented 0.1 as written. This version fixes the HELLO wire form and four rules. **(1)** `schemas/rpc/v1/envelope.proto` holds `Hello` and `HelloAck` (field numbers 1-21, and `cap_key_id` 2 in `HelloAck`) with the carried SEAM-02, SEAM-09 and SEAM-11 wire forms; `nv-stx-rpc::proto` is its hand-written prost mirror ([DESIGN] interim, §3.2). **(2)** §3.6 rule 6: the structural validation of every HELLO field, including 0 being `PROTOCOL_VIOLATION` for the three limits (nv-stx7's review of #422, F2), unknown `TransportKind` codes being ignored (§5 staged rollout), and the topology labels' 1-63-byte bound with the character rule left to SEAM-02. **(3)** §3.6 rule 7 and §6.1 row 7: the receiver's feature rule (our offer strict, a peer's unknown supported bit ignored, its unknown required bit status 7), and status 7 from whichever side detects it (F3). **(4)** §3.3 flag scope: `END_STREAM` only on stream frames on a non-zero stream, `INLINE_PAYLOAD` only on `REQUEST`/`RESPONSE` (nv-stx7's review of #411, advisories 1-2). **(5)** §8: the per-session decoder buffer, with the pre-HELLO buffer counted in the pre-auth connection budget (advisory 3). §10 CT-RPC-01 and CT-RPC-03 name their fixture directories. Admission and proof verification stay SEAM-13/SEAM-14's (P5). GOAWAY, PING, STREAM_CREDIT and SESSION_ERROR bodies follow in a later minor, with SEAM-20's `ErrorStatus`. No INV, CT, OD, method ID, status number or feature bit changes. `SEAM_VERSION` 0.2 with the catalogue and the `features.toml` and `envelope.proto` headers |
| 0.3 | 3 November 2026 | WP-D0-16 P3b-2 (lane nv-stx8; D36; plan `PLANS/implementation/notes/WP-D0-16-P3b2-session-machine.md`; HELD; stacked on 0.2's #432). **(1)** `envelope.proto` gains the `GoAway` (fields 1-3), `Ping` (`fixed64` field 1) and `Credit` (field 1) bodies and the GOAWAY reason codes 1-4. A code this release does not know reads as `DRAIN`, and 0 is invalid. **(2)** §3.6 rules 8-12: the handshake gate (one HELLO or HELLO_ACK, or a SESSION_ERROR, before `Ready`; the decoder limits follow the session, so `INLINE_PAYLOAD` is defined only when negotiated), streams and control-event credits (`max_streams` counts both sides; EVENT spends a credit; STREAM_CREDIT returns them), liveness (one outstanding PING, misses counted per interval, so a late PONG matches), GOAWAY (the last-accepted mark, unprocessed streams safe to reselect, budget = the minimum, a mark that only lowers, drain-to-empty closes OK) and closed-is-final. All are implemented once, in `nv-stx-rpc::machine`. **(3)** Rule 6 adds the role pairing: `Lb` with `Lb` is never a session, and C4 is `Storage` with `Storage` (nv-stx7's #432 advisory (d)). **(4)** OD-RPC-20 (STREAM_CREDIT on stream 0), default (a) refused. **(5)** §10 CT-RPC-01 names `session.v1/`, and §3.22 points its drain rows at rule 11. **(6)** Fixes from nv-stx7's non-author review of #446: the GOAWAY sender opens no new stream, and a peer REQUEST after its own GOAWAY is a violation; `max_streams` is counted per side (F1); a later GOAWAY encodes the lowest mark sent (F2); a RESPONSE comes only from the non-opener (F3); frames and credits for never-opened streams are violations (A1); `drain_budget_ms` 0 means no drain time (A3). The `SESSION_ERROR` body is still not defined, because SEAM-20's `schemas/errors/error-status.v1.proto` is not on main; the machine emits `Close { status }`, and the service renders SESSION_ERROR once the body exists. No INV, CT, status number, method ID or feature bit changes. `SEAM_VERSION` 0.3 with the catalogue and the `features.toml` and `envelope.proto` headers |
| 0.4 | 3 November 2026 | WP-D0-16 P3b-3 (lane nv-stx8; D36; plan `PLANS/implementation/notes/WP-D0-16-P3b3-session-error.md`; HELD; stacked on SEAM-20 0.14's #462). It closes the 0.3 gap with the SESSION_ERROR body. `envelope.proto` gains `SessionError { status = 1; ErrorStatus error = 2 }` (the §3.4 sketch, unchanged), importing `errors/error-status.v1.proto`. New §3.6 rule 13: a received SESSION_ERROR reports open streams as abandoned, then the peer's error classified by the SEAM-20 decoder (never success); a sent one leaves out the operator fields before `Ready`; and the default SEAM-20 codes for session-level statuses. Rule 12 covers rules 8-13. `nv-stx-rpc` gains the `nv-stx-errors` edge (L1 → L0; SEAM-20 was already consumed), prost mirrors of the SEAM-20 messages (`proto::errors`), `Action::PeerError`, `Session::session_error` and `session_error_for`. CT-RPC-01's `session.v1/` gains the SESSION_ERROR cases. No INV, CT, status number, method ID or feature bit changes. `SEAM_VERSION` 0.4 with the catalogue and the `features.toml` and `envelope.proto` headers |
| 0.5 | 3 November 2026 | WP-D0-16 P5-1 (lane nv-stx8; D36, the gateway leg of the S2b-2 walking skeleton; plan `PLANS/implementation/notes/WP-D0-16-P5-gateway-walking-skeleton.md`; HELD; stacked on 0.4's #468). It fixes the field numbers §3.4 and §3.9-§3.14 leave to the schema (new §3.28, all [PROPOSED]). `envelope.proto` gains `RequestIds`, `EnvelopeScope`, `Envelope` and `ResponseEnvelope`, with body members 16-19 and 16-18 and 20-63 reserved. New `exec.proto` holds the walking-skeleton subset: `ReserveCredits`/`CreditGrant`, `ReleaseCredits`, `Dispatch` (targets `Read`/`Put`), `Reconcile`/`ReconcileResult`, the events `Accepted`, `WindowGrant`, `WindowPosted`, `WindowReleased`, `StreamEnd` and `FinalValidationPermit`, `Completed` and `Cancel`; every later member is a `reserved` number. New `common.proto` takes `InstanceRef`, moved from `envelope.proto` unchanged (same package, name and field numbers, so the wire is unchanged), which avoids an import cycle. §3.28 states the structural rules. `Completed` is the terminal `OK` response body. `OpClass` and `CancelReason` codes are given. The carriage bounds of the opaque owner encodings are given. `local_ipc` only in 0.5, so another known transport is `TRANSPORT_UNAVAILABLE`, never substituted. Every permit is refused until OD-RPC-08 registers an `auth` algorithm (`PermitAuth { alg, key_ref, value }`). §3.2's layout notes where 0.5 put the code. CT-RPC-01 gains `exec.v1/` (61 cases from the independent `tools/fixture-ref/nvrpc_exec.py`, each with the verdict it is built to have) and a mirror-against-proto test. `nv-stx-rpc::exec` implements the rules with both-halves unit tests. SEAM-09 0.11 records the `local_ipc` descriptor reading and corrects its PUT diagram. No INV, CT ID, status number, method ID or feature bit changes. `SEAM_VERSION` 0.5 with the catalogue and the `features.toml`, `envelope.proto`, `exec.proto` and `common.proto` headers |
| 0.6 | 3 November 2026 | WP-D0-16 P5 permit MAC (lane nv-stx8; D36; plan `PLANS/implementation/notes/WP-D0-16-P5-seam-08-0.6-permit-mac.md`; HELD). **OD-RPC-08 is decided** (D14; the XO ruling on the key, 3 November 2026). **(1)** `PermitAuth.alg` 1 is HMAC-SHA256 through aws-lc-rs, and `PermitAuth` gains `key_generation = 4`. **(2)** §3.6 rule 14 defines the per-session permit key. A `Storage` acceptor sends a fresh random 16-byte key to an `Lb` initiator in `HELLO_ACK`, with `permit_key_ref = 3`, `permit_key = 4` and `permit_key_generation = 5` (the session epoch). The three are absent on every other pairing. Storage creates the key with `PermitKey::generate` (aws-lc-rs `SystemRandom`, no fallback). It retains the key past the session while a staged candidate citing it can be reconciled, bounded by the reconcile window. Rules agreed with nv-stx, the consumer: (a) the verified-permit verdict is durable in the staged candidate before publication, behind the records' `fdatasync`; (b) recovery never re-verifies, because the key is never persisted, so a candidate without a recorded verdict is abandoned (SEAM-05 §3.25). Rule 5 is scoped to capability keys. **(3)** §3.28 gives the fixed MAC input, which one shared `permit_mac_input` builds for the signer and the verifier, and the verification order with a constant-time compare. **(4)** §3.8 check 3 follows SEAM-14 0.12 (D4b, nv-stx7): the holder is an `InstanceRef` with a device context, and the execution comparison is the stream's `ExecutionRef` check. **(5)** §7 adds the permit-key secrecy row, and CT-RPC-12 gains its unit and golden half. No INV ID, CT ID, status number, method ID or feature bit changes. `SEAM_VERSION` 0.6 with the catalogue and the proto and `features.toml` headers |
| 0.7 | 3 November 2026 | WP-D0-16 P5-3b (lane nv-stx8; D36, D11 of the gateway leg; plan `PLANS/implementation/notes/WP-D0-16-P5-3b-seam-08-0.7-meta-bodies.md`; HELD; stacked on 0.6's #507 via P5-2 #517). It gives the C2 META wire bodies for methods 1 `ResolveRead`, 4 `LookupCredential` and 8 `ReadPolicyState`. `envelope.proto` imports SEAM-03's `md-lb-adapter.v1.proto`. `Envelope.body` gains members 20-22 and `ResponseEnvelope.body` gains 19-21, typed by SEAM-03's messages; the rest stay reserved. There is no separate `meta.proto` (§3.20 and the header row amended). §3.28 states the META rules: the shared header checks, no `commit_id` or capability, the method-body match, bit 15 for method 8, the carriage bounds, and an authoritative `ErrorStatus` on a non-`OK` response. `nv-stx-rpc` carries each body as its encoded bytes (wire-identical; L1 cannot depend on L2 `nv-stx-metadata`), never prints them in `Debug`, and hands a response body over in a zeroizing buffer (`CredentialAnswer` holds the scoped signing key). CT-RPC-01 gains META cases embedding SEAM-03's own golden bodies. SEAM-03 is unchanged. No INV ID, CT ID, status number, method ID or feature bit changes. `SEAM_VERSION` 0.7 with the catalogue and the proto and `features.toml` headers |
| 0.8 | 3 November 2026 | The #507 follow-up (lane nv-stx8; escalation tick-train44-stack-gate-bypass-507; plan `PLANS/implementation/notes/WP-D0-16-P5-seam-08-0.6-key-hygiene.md` §4; HELD; [PROPOSED]). **(1) The permit key is 32 bytes** (XO ruling on the retroactive gates' L1, 3 November 2026: RFC 2104 §3 strongly discourages HMAC keys shorter than the hash output, L = 32 for SHA-256; the cost is 16 bytes per `HELLO_ACK`, once per session). The §3.6 field table, HELLO_ACK validation and rule 14, §3.28 and OD-RPC-08 say 32; `permit_key_ref` stays 16 bytes (an identifier). No feature bit or field number changes: no 0.6 or 0.7 build is deployed (development only, D24), and a peer that sends a 16-byte key is refused with `PROTOCOL_VIOLATION` (`HelloError::PermitKey`), fail closed. **(2) Both sides check the length.** The acceptor writes `HelloAck` fields 3-5 only through `PermitKey::write_to_ack` (fixed-size key); the initiator refuses any other length (`PermitKey::from_slices`). **(3) Rule 14's "zeroized when dropped" and "never logged" now hold on every path** (the gates' A1/A2, code only): `proto::HelloAck` wipes `permit_key` on drop; `hello::decode_hello_ack` refuses a repeated field 3, 4 or 5 (`DuplicateField`) or a malformed field encoding (`Undecodable`) before prost could merge a repeated `bytes` field and leave a copy in freed heap; `PermitKey::from_slices` copies straight into the zeroizing struct. Golden fixtures from the independent writers: `hello.v1` gains `ack-permit-key-duplicated`, `ack-permit-key-16` and `ack-permit-key-31` (all refused); every `exec.v1` permit tag is recomputed by Python under the 32-byte key. No INV, CT, OD or error code is added or renumbered. `SEAM_VERSION` 0.8 |
| 0.9 | 3 November 2026 | HELLO_FINISH (lane nv-stx8; plan `PLANS/implementation/notes/WP-D0-16-P5-3c0-seam-08-0.9-hello-finish.md`; HELD; stacked on 0.8 #547; [PROPOSED]), the prerequisite of P5-3c. SEAM-13 §3.14 `transcript_v1` covers the acceptor's nonce, identity and share, so the initiator could not sign its proof in HELLO; the SEAM-13 owner (lane nv-stx7) ruled a third frame, (a), over zero-filled acceptor fields, (b), which would lose the acceptor-nonce freshness and the share binding. **New frame `0x03 HELLO_FINISH`** (stream 0, `HelloFinish { channel_binding_proof }`, 1-72 bytes DER) carries the initiator's proof; the initiator's `Hello` carries none (`UnexpectedProof`), the acceptor's `HelloAck.hello` carries its own (1-72 bytes). §3.3 frame table; §3.6 diagram, field row, rule 6, rule 8 (the gate takes HELLO then HELLO_FINISH at the acceptor) and new rule 15: the acceptor is `Ready` only after HELLO_FINISH verifies (a failure is SEAM-13 `ID_KEY_POSSESSION_FAILED`), the initiator once it has sent it and may pipeline REQUESTs behind it (TLS 1.3 client-after-Finished; the SEAM-13 owner's reading). `nv-stx-rpc`: `FrameType::HelloFinish`, `proto::HelloFinish`, `hello::validate_hello(.., sender)` and `validate_hello_finish`, `machine::Session::send_finish` / `finish_verified`. No feature bit: nothing is deployed (D24), and a 0.8 peer fails closed (its HELLO proof is refused, or it never sends HELLO_FINISH and times out). Golden fixtures from the independent writers (`nvrpc_frame.py`, `nvrpc_hello.py`). No INV, CT, OD or status number is added or renumbered. `SEAM_VERSION` 0.9 |
| 0.10 | 4 November 2026 | X7, the PUT generation contract (lane nv-stx, drafting; nv-stx8 approves as SEAM-08 owner; XO ruling X7 (a) with conditions, 4 November 2026; plan `PLANS/implementation/notes/D36-X7-put-generation-contract-plan.md`; one contract PR with SEAM-05 0.5, SEAM-14 0.16 and SEAM-02 0.28; HELD). **Why:** a single-shot PUT `Dispatch` carries one `ObjectStage` token whose binding holds a generation, and the worker compares the request's generation with it at §3.8 check 5. `PutTarget` had no generation, so no PUT could pass check 5. **Change:** `exec.proto` `PutTarget` gains `bytes generation = 4`: the `InternalGenerationId` the nv-stx-lb kernel minted when it authorized the PUT, the same bytes the token binds, which storage adopts at W1. `nv-stx-rpc::proto::exec` mirrors it. `validate_target` refuses an absent, empty, wrong-length or all-zero generation as `BadId` → `PROTOCOL_VIOLATION` (`ERR_MALFORMED_MESSAGE`). Text changes: a §3.5 identifier row; check 5 (for a PUT the request's generation is `PutTarget.generation`); §3.10 `Put {.., generation}`; the §3.14 sequence (the lb mints the generation and the token after selection, then `Dispatch(Put{generation}, credit)`); a §3.28 "PUT generation" rule; and two §5 rows: no feature bit, because no release has served a PUT, so every version mix fails closed; and that rule holds only while no released lb sends a PUT `Dispatch`, so X7 merges before the lb's PUT path (P5-3d proper), which nv-stx8 holds behind it (nv-stx8's owner confirmation, 4 November 2026, which also confirmed the field rule, the `PROTOCOL_VIOLATION` session close of §6.1 row 21, the step-5 source, `IO_GENERATION_EXISTS` as non-retryable `INTERNAL`, and no MAC change). New INV-RPC-37 and CT-RPC-53 (a)-(c), each with DENY and PRESERVE; (a) lands here, (b) with D9-3 and (c) with X5-b2 and D9-3. CT-RPC-01 names the new golden cases from `tools/fixture-ref/nvrpc_exec.py`, and CT-RPC-08 points at CT-RPC-53 (b). §11 rows for SEAM-02, -05 and -14. The token format, the permit and its MAC input are unchanged. No status number, method ID or feature bit is added. `SEAM_VERSION` 0.10 with the catalogue and the `envelope.proto`, `exec.proto`, `common.proto` and `features.toml` headers |
| 0.11 | 4 November 2026 | The paired SEAM-08 text for SEAM-03 0.25 (lane nv-stx5's #618, merged 4e497e3b; `PolicyStateAnswer` field 6 `NamespaceAuthorityView`), the C2 status rule and two owed items (lane nv-stx8; plan `PLANS/implementation/notes/WP-D0-16-seam-08-0.10-meta-status.md`; HELD; [PROPOSED]). Drafted beside #619 and numbered after it (coordinator's ruling, 4 November 2026); rebased onto 0.10 once #619 merged (5c3ac860). **(1) The C2 status rule** (§3.28 "META bodies"; XO ruling, 4 November 2026): a C2 failure takes its `RpcStatus` from its code's SEAM-20 `ErrorKind`: `authority_unavailable` or `quorum_unavailable` → 12 (fail closed, INV-RPC-32); `stale_generation` → 3 (refresh once); `not_found` from `ResolveRead` → 13 (§6.1 row 13, INV-RPC-12); everything else, `AUZ_*` included and `not_found` from any other method → 23; every status carries the code's `ErrorStatus`; envelope refusals keep theirs. Read by kind (lane nv-stx8's reading of "`AUZ_*` included", pending the XO's confirmation). Narrower than SEAM-20 §3.22's general sender table (on C2, `key_unavailable`, `permission_denied` and `overloaded` are 23, where §3.22 gives 12, 4 and 1); a pointer in SEAM-20 §3.22 is owed by its owner. Code: `nv_stx_rpc::meta::meta_status_for(method: u32, kind: ErrorKind) -> RpcStatus`, which nv-stx-storage's CP-019 adapter host must call (its call site is lane nv-stx5's, not yet on main); CT-RPC-51 gains its unit half (`ct_rpc_51_meta_status_*`, a literal table of all 44 SEAM-20 kinds, and the `AUZ_*` codes resolved through the `nv-stx-errors` registry). **(2) Advisory generations on methods 4 and 8** (§3.20): the generation fields of their `EnvelopeScope` come from the endpoint record and are advisory; the adapter derives scope from verified authority (SEAM-03 INV-MD-02), and the authoritative values come from `ReadPolicyState`'s field 6. **(3) The namespace authority view** (co-changes from the #618 review): §3.4's Source column names the view's fields 1, 2, 4, 5 and 6 as what nv-stx-lb copies into `EnvelopeScope` on EXEC and PEER (`storage_format_version`'s source stays the namespace descriptor, SEAM-03 OD-MD-36 rule 5; the proto sketch now says 0 is rejected, as §3.28 already did); §3.20's method 8 response cell lists `PolicyStateAnswer` fields 1-6; a new §3.20 table holds the lb rules SEAM-03 0.25 assigns to this seam (503 on an absent view or `read_audit` 0; `ConfidentialNamespace` refused with `ProfileNotImplemented` before `mint_request_context`; `authz_selection` unchanged to SEAM-14 `choose_evaluator`; field 9 into `CapabilityBinding`) and the bed rule that storage's INV-RPC-24 check reads the same CP-019 stand-in (OD-MD-36 rule 3); §3.28 notes the view's ~145 bytes fit the 32,768-byte answer bound. **(4) New OD-RPC-21**, the interim 32 zero-byte HELLO `schema_bundle_digest` both bed peers send (P5-3c-2 #584, storage's acceptor, agreed in #576); default (a), keep it until `hello::schema_bundle_digest()` exists; §3.6's field row points to it. Registry §9 and the OD schedule gain its row. **(5) §5's `PutTarget.generation` row** (from 0.10, after #619's review): main's acceptor exists since #583 and is GET-only (`services/nv-stx-storage/src/exec.rs` answers every PUT `Dispatch` `METHOD_UNSUPPORTED` before it reads live authority), replacing "has no `nvrpc/1` exec acceptor"; and the staged-rollout rule saves no old PUT, because no previous minor ever accepted one. **Not done:** `ResolveRead`'s `LbReadPlan` fields 12-15 (SEAM-03 0.22, #587) are not listed, because #587 is still open and main's SEAM-03 stops at field 11. No wire, field number, feature bit, status number or INV is added or renumbered. The version stamps (Version row, catalogue, `SEAM_VERSION`, schema headers) are derived by `cargo xtask seam-stamp` in the train's stamp PR (SEAM-01 0.57) |
| 0.12 | 5 November 2026 | D36 D9-3a, PUT admission (lane nv-stx6, drafting; nv-stx approves as SEAM-08 owner; nv-stx8 as the lb consumer; the XO numbered it 0.12 and ruled, 5 November 2026, that it carries the four items below; plan `PLANS/implementation/notes/D36-D9-3-put-admission-permit-plan.md`; HELD; [PROPOSED]). **Why:** D9-3a makes `exec::admit` admit a PUT (step 5 against `PutTarget.generation`, the SEAM-05 W1 point read), which made the §5 row's "GET-only under D9-1" false, and the SEAM-08 owner's review of the plan asked for three more items. **Change:** (1) §5, the 0.10 no-feature-bit row: no release serves a PUT because main's storage acceptor answers every EXEC REQUEST `METHOD_UNSUPPORTED` (`answer_unsupported`) before any admission until D9-4 wires `exec::admit`; from D9-3a `exec::admit` admits a PUT, but no frame reaches it, and D9-4 rewrites the row. (2) §3.28 "The declared length": `declared_len` stays optional on the wire, but this release serves only a PUT whose decoded length is declared; a put target without it is 8 `METHOD_UNSUPPORTED` (`ERR_UNSUPPORTED`) after check 1 and before any live read or capability check (not 21: the field is optional; not 7: the lb would reselect into the same refusal); the step 5 range is [0, `declared_len`), the decoded length, never the wire `Content-Length`; an unknown-length PUT needs a feature bit (nv-stx8's Q2). §6.1 row 8 reads "unknown method, or a request form this release does not serve". (3) Rule 14 (a), the walking skeleton: under SEAM-05 §3.12 (no `StagingLease` body) the worker publishes in the same request that verified the permit and marks the verdict persisted immediately before publication; nothing else publishes the candidate, and a crash before the commit leaves no verdict, so (b) abandons it (text ahead of D9-3b's code, the allowed direction). (4) §3.28 permit binding: `issuer` equals the session peer's verified HELLO `instance` (id and generation), from the authenticated session, never the frame. Reason: the durable verdict keeps the issuer, and once retained keys span sessions for `Reconcile`, the key alone no longer binds a permit to its session (nv-stx's Q12 answer; it closes nv-stx8's Q12). Code: `PermitContext.issuer`; `validate_permit_binding` refuses another issuer, or the peer at another generation, as `PermitBinding { field: "issuer" }` (15), before the MAC; `WorkerPut::new` takes the peer; the lb's `Operation` checks the issuer it wrote. CT-RPC-12 and CT-RPC-53 (b) gain the matching cases: issuer DENY and PRESERVE in `permit::tests`, `exec::tests` and `exec::server::tests`; Put0 both ways and the PUT admission tests in nv-stx-storage `exec::tests`. No INV, CT or OD ID added or retired; no wire change (`declared_len` and `issuer` already exist); no [ARCH] statement changed. |
| 0.13 | 5 November 2026 | X10a, the rejection audit (lane nv-stx6; XO assignment and version of 5 November 2026; nv-stx approves as SEAM-08 owner; plan `PLANS/implementation/notes/X10-seam18-0.15-audit-admission-plan.md` §12 item 8; HELD; [PROPOSED]), with SEAM-18 0.15. **§3.26** registers the request code space `service × 0x100 + method` (EXEC `Dispatch` 0x0103; methods stay below 0x100; 0 never used) and the reserved `PRE_DISPATCH` = 0xFF00 for a rejection made before a method is decoded (service 0xFF is never assigned). SEAM-18 carries the code as an `rpc.*` event's `action`. Revision 2 (nv-stx LOW-3): **§3.4**'s `service` row reserves 0xFF and its `method` row keeps every method below 0x100, so the rule is stated where services and methods are defined, not only in §3.26. **§3.28** splits the carriage bound: `representation` stays at 64 bytes, and `AuditEvidence.persisted`, one self-describing SEAM-18 `AuditRef`, rises to 128 bytes (`nv_stx_rpc::exec::MAX_AUDIT_REF`, with a 99/65/128-byte PRESERVE, 99 being SEAM-18's largest form (117 before SEAM-18 0.15's revision 2 fixed each stream kind's partition, so S1 carries none), and a 129-byte DENY; the stored bytes are canonical, SEAM-18 §3.5). There is no feature bit, because no mixed-version peers exist before the M0 freeze. **§3.8**: the worker raises `CAPABILITY_INVALID`, so the storage audit admission records it, and a folded repeat is counted, never dropped. **§7** gains a row that names the event (`rpc.request.rejected`, 0x000F0001, INV-TEL-55) and the content this seam owns in it. A rejection is audited by `RpcStatus`, so a concealed `NAMESPACE_MISMATCH` is still audited. All five reasons are detected by storage. Rejections detected by the lb (a failed `HELLO_ACK` proof or admission, a malformed response) are not audited until SEAM-19 OD-DEP-36 places an lb spool. No new INV, CT or OD ID. |
| 0.14 | 5 November 2026 | `Dispatch.policy_guards`, the decision's `PolicyGuardSet` next to the token (lane nv-stx6, drafting; the XO granted 0.14 on 5 November 2026 after nv-stx7's #699 MED-3 ruling; shape agreed with nv-stx5, storage's E3, and nv-stx8, the lb's fill and SEAM-14 0.26; nv-stx approves as SEAM-08 owner and nv-stx7 the SEAM-14 citations; plan `PLANS/implementation/notes/SEAM-08-0.14-dispatch-policy-guards-plan.md`; HELD; [PROPOSED]). **Why:** storage's §3.8 check 5 (SEAM-14 step 6) must re-check the decision's policy guards, but the token carries only `guard_digest`, a 16-byte SHA-256 prefix; storage cannot re-read keys it does not know and must never derive the set itself (SEAM-14 0.26 §3.15). **Change:** `exec.proto` `Dispatch` gains `bytes policy_guards = 13`, required: exactly the decision's SEAM-02 §3.13b `PolicyGuardSet` DM-CBE, the bytes `guard_digest` hashes, with no second encoding. `nv-stx-rpc::proto::exec` mirrors it. `validate_dispatch` decodes it strictly through `nv_stx_types::Cbe::from_cbe_slice`: empty or above 33 668 bytes is `Length`; a non-canonical set (trailing bytes, unsorted or repeated pairs, one key twice, generation 0, unknown variant, bad folder prefix) is the new `ExecError::Malformed`; 0 or more than 32 pairs is `Length`; a kind outside `0x0001`-`0x0006` is `BadCode`; all `PROTOCOL_VIOLATION`. Text: a §3.10 row; §3.8 check 5 (digest mismatch `CAPABILITY_INVALID`; a key not current in the envelope's namespace `STALE_GENERATION`, byte-identical to a changed generation; store failure 12; one snapshot per `Dispatch`; SEAM-14 0.26 §3.12, §3.15); a §3.28 carriage row and "The policy guard set" rule (the 32-pair bound from SEAM-03 §3.16's `ReadPolicyState` cap, coupled to OD-MD-27; 33 668 = 4 + 32 × 1 052; no absent entry; the default frame budget); two §5 rows: no feature bit, because no release has served a `Dispatch` (main's acceptor answers every EXEC REQUEST `METHOD_UNSUPPORTED`), and that holds only while no released lb sends one, so 0.14 merges before the lb's `Dispatch` path (nv-stx8's P5-3d), which fills the field; CT-RPC-01 names the new golden cases from `tools/fixture-ref/nvrpc_exec.py`; §11 SEAM-14 row; a §14 row. No INV, CT, OD, status number, method ID, feature bit or error code is added; the token format and the permit are unchanged. **Revision 2 (nv-stx's #712 review):** (1) MED-1, the §3.28 "Frame budget" note becomes a rule: the lb encodes the `Dispatch` envelope before it opens a stream; over the session's negotiated `max_frame_body` it sends nothing and tries no other worker or session, and the client gets SEAM-20's existing `ERR_LIMIT_EXCEEDED` (kind `limit_exceeded`, S3 400 `InvalidArgument`, retry `no`), never `PROTOCOL_VIOLATION` or `InvalidRequest`; the receiver path stays §6.1 row 21; why it can happen: 32 `Folder` pairs (33 668 B) beside a 16 KiB `op` and 16 KiB of headers (67 387 B with the golden case; the owner's figures 57 525 B with no guards and 85 580 B with a real 27-folder set). nv-stx's condition: on the refusal the lb logs one `tracing::warn!` and increments one metric, both with the encoded sizes (`op`, headers, `policy_guards`, total) and the pair count and never a folder name or ID, and the S3 message stays generic; `schemas/telemetry/` has no fitting metric (`metrics.v1.yaml` does not exist yet), so the metric row is owed to SEAM-18's owner nv-stx3 and no metric is named here. Owed code: the `TooLarge` to `ERR_LIMIT_EXCEEDED` mapping for exec and the warn and metric are P5-3d's exec client, lane nv-stx8. CT-RPC-02 gains a "(0.14) sender half" clause (no new CT); tests in `services/nv-stx-lb/src/session/tests.rs`: DENY, the 32-folder envelope is refused by `streams::open` with `TooLarge`, no stream id spent and nothing received; PRESERVE, 30 folders (65 283 B, the deepest that fits) arrive whole. (2) LOW-4 and the CYW pre-allocation advisory: `validate_policy_guards` reads in this order for every count: the byte bound (`Length`), fewer than 4 bytes (`Malformed`), the 4-byte big-endian count 0 or above 32 (`Length`, before any decode or allocation), the strict decode (`Malformed`), the kinds (`BadCode`); the reference adds `dispatch-guards-count-1025` (`Length`), the truncation count is 112. (3) LOW-1: the OD-MD-27 sentence says its default (a) keeps one `ReadPolicyState` and adds a separate folder-discovery list of up to 128 prefixes, so the 32-pair bound moves only if a decision comes to bind more than 32 keys. (4) LOW-2: §3.8 check 5 carries nv-stx7's rulings as SEAM-14 0.26 §3.15's content: a store failure is status 12 `AUTHORITY_UNAVAILABLE` with `AUZ_DEPENDENCY_UNAVAILABLE`, except metadata quorum loss, which carries `MD_QUORUM_UNAVAILABLE` (SEAM-14 §6 [ARCH]; nv-stx7's ruling, corrected 6 November 2026 after nv-stx8 found the first wording contradicted that row; revision 4, with a CT-RPC-08 quorum-loss case); the digest comparison runs inside step 6, after the MAC and before any re-read, so an unbound set never drives a metadata read; an absent or foreign key stays `STALE_GENERATION`, byte-identical to a changed generation. (5) LOW-3: CT-RPC-08 gains a "(0.14)" clause for the strict-decode refusals and the digest mismatch to `CAPABILITY_INVALID`; §3.8 and §3.28 state that storage (E3) hashes the bytes as carried, never a re-encoding. **Revision 3 (nv-stx's #712 re-review, text only):** (1) LOW-1: under SEAM-03 OD-MD-27 (a) a Present folder answer is bound, so a decision can bind more than 32 pairs; the lb refuses such a set before sending, the same way as an over-bound frame (`ERR_LIMIT_EXCEEDED`, nothing sent, no other worker, warn and metric), so storage's `Length` and its session close are reached only by a non-compliant sender; the pre-send check is owed with P5-3d (lane nv-stx8). (2) The warn and metric sizes name the request target. (3) The largest pair is written as kind `0x0003` with a 2-byte kind code. (4) CT-RPC-08 names the stale-key DENY (absent, foreign or changed generation, byte-identical `STALE_GENERATION`) with its PRESERVE. (5) CT-RPC-02's level column names the lb session test |
| 0.15 | 6 November 2026 | Storage serves `BucketTarget` op 2 (DELETE) (lane nv-stx3, bucket ops PR2c, stacked on PR2b #797; code PR, version stamped by the daily docs PR; [PROPOSED]). This supersedes PR2b's "DELETE is refused `METHOD_UNSUPPORTED` until PR2c": a DELETE `Dispatch` (`op` = SEAM-07 `DeleteBucket` 3, big-endian) carries the 16-byte `BucketId` the lb resolved under the request's namespace, an empty name, and a SEAM-14 kind 13 token whose binding is `Delete { bucket }`. The worker admits it through §3.8 checks 2-5 (`verify_bucket_admin`: scope, target, operation and ops must equal the request's), reads the live view for that bucket (in the D9 pilot view this checks only that the bucket is Active and that the carried guard set matches the token's digest, which is consistency, not currency: a policy or owner guard that advances between the lb decision and the commit is not caught, and CP-019 `delete_bucket` re-checks only the Active state and emptiness; residual), then runs SEAM-03's CP-019 `delete_bucket` under a storage-minted `CommitId` and answers `BucketDone`, or `FAILED` (23) with the MD code (`MD_BUCKET_NOT_EMPTY` → 409 `BucketNotEmpty`; a bucket absent or not Active → the concealed not-found, 404 `NoSuchBucket`). Unary, as for CREATE. The dispatch-admission oracle `tools/fixture-ref/d91_dispatch_admission_ref.py` gains `token-bucket-delete-a`, `-delete-b`, `-delete-a-other-bucket` and `token-bucket-create-a-other-name`. No INV, CT, OD, field, status or feature bit is added. Residual: a PUT racing DeleteBucket can publish into a Deleting bucket; fix = RecordLive guard in publication (SEAM-05). |
| 0.15 | 6 November 2026 | EXEC target `TargetIdentity.bucket` = tag 9 `BucketTarget` and outcome `Outcome.bucket` = tag 5 `BucketDone` (lane nv-stx3, bucket ops PR2b; XO approval of 6 November 2026; code PR, version stamped by the daily docs PR; [PROPOSED]). `BucketTarget { op = 1 (1 CREATE, 2 DELETE; others refused), name = 2 (CREATE: 3-63 bytes exactly as signed; empty for DELETE), bucket = 3 (DELETE: 16-byte `BucketId`; empty for CREATE) }`; `BucketDone { bucket = 1, commit_id = 2 }` (both 16 bytes, storage-minted for CREATE). `Dispatch.op` of a `Bucket` target is the 2-byte big-endian SEAM-07 `S3OperationId` of its operation (CreateBucket 2, DeleteBucket 3; `validate_dispatch` refuses another value as `Inconsistent`), because SEAM-07 v1 has no `NormalizedOperation` form for a key-less operation; storage reads nothing else from it. Unary like `DeleteTarget` and `UploadTarget`: no `Accepted`, no stream events, a Write credit grant, an empty release token. The `Dispatch` carries a SEAM-14 kind 13 `BucketAdmin` token (SEAM-14 0.30) whose binding names the same target; §3.8 checks 2-5 run `verify_bucket_admin`. Storage mints the created bucket's `BucketId` and the transaction's `CommitId` (SEAM-02 §3.2: both storage-issued) and answers `MD_BUCKET_OWNED` / `MD_BUCKET_EXISTS` as `FAILED` (23) with the code. In PR2b storage serves CREATE only; DELETE is refused `METHOD_UNSUPPORTED` before any live read until PR2c. Tag 9 is the next free target tag (6 and 7 stay reserved), tag 5 the next free outcome tag. `nv-stx-rpc`: `TargetKind::Bucket`, `validate_target`, `validate_plan`, `validate_accepted` (unary: `BodyMismatch`), `validate_completed`; CT-RPC-01's mirror lists the seven fields. No INV, CT, OD, status or feature bit is added or renumbered: nothing older sends the target, and an older storage refuses an unknown target variant (INV-RPC-05). |
| 0.15 | 6 November 2026 | META method 11 `ListBuckets` (lane nv-stx3, bucket ops PR2a; XO ruling of 6 November 2026; code PR, version stamped by the daily docs PR; [PROPOSED]). §3.20 and §3.28 gain method 11, the next free C2 ID after 10 (`ListObjects`). Like methods 1, 4 and 10 it needs no feature bit: nothing older serves it, and an older storage answers `METHOD_UNSUPPORTED`. Bodies: `Envelope.body` tag 24 `list_buckets` (SEAM-03 `ListBucketsRequest`, bound `MAX_LIST_BUCKETS` 4,096 B) and `ResponseEnvelope.body` tag 23 `list_buckets_answer` (SEAM-03 `ListBucketsAnswer`, bound `MAX_LIST_BUCKETS_ANSWER` 48 KiB; an empty namespace's answer is zero bytes). The reserved ranges become 25-63 (request) and 24-63 (response). `nv-stx-rpc`: `meta::method::LIST_BUCKETS`, `MetaRequest::ListBuckets`, `validate_meta_envelope` and `take_response_body` arms. nv-stx-storage routes it to CP-019's `LbAdapter::list_buckets`; nv-stx-lb's `MetaClient::list_buckets` binds the stream to the verified context's namespace (INV-RPC-01). No INV, CT, OD, status or feature bit is added or renumbered. |
| 0.16 | 6 November 2026 | The pilot DELETE and multipart targets on EXEC, and how storage admits them. Lane nv-stx6; code: #739 (the DELETE wire), #754 (W, the multipart wire), #759 (storage DELETE), S1 and S2 (storage multipart). The XO's multipart rulings of 6 November 2026: (1) the SEAM-02 `UploadId` kind `0x0005`, 16 raw bytes on nvrpc; (2) the token kinds below, with an lb-minted generation on Create and Abort, accepted. All [PROPOSED]; contracts follow code (MASTER_PLAN PROCESS: pilot rule 3), and this row is the text those PRs owe. **§3.28 `exec.proto` `TargetIdentity`:** `delete = 3` `DeleteTarget{bucket, key, generation = 3}`, where the generation is the resolved current version the DELETE token binds; `part = 4` `PartTarget{bucket, key, upload_id, part_number 1..=10,000, optional declared_len, generation = 6}`; `complete = 5` `CompleteTarget{bucket, key, upload_id, generation = 4, parts = 5}`, where `parts` is a list of `CompletedPart{part_number, etag 1..=64 bytes}`, 1..=10,000 entries, strictly ascending (`validate_target` refuses a disordered list as `PROTOCOL_VIOLATION`); `upload = 8` `UploadTarget{bucket, key, upload_id, op = 4, generation = 5}`, where op 1 is CREATE, 2 is ABORT and 0 or any other value is refused. Fields 6 and 7 are reserved. Part, Complete and Upload carry the 16-byte `InternalGenerationId` the lb kernel minted with the request's token; Delete carries the resolved one. CT-RPC-01's unknown-variant golden case moved to field 6. `Completed` outcomes gain `part_staged = 3` `PartStaged{upload_id, part_number, part_generation >= 1, etag, commit_id}`, whose `commit_id` equals `Accepted.commit_id`, and `meta = 4` `MetaDone{upload_id}`. **Permit:** `PermitTarget` gains `part = 2` `PermitPart{commit_id, upload_id, part_number, generation}`, whose MAC input is target kind 2, then commit 16 bytes, upload 16 bytes, part number as u32 big-endian, generation 16 bytes, built only by `permit_mac_input`. Storage checks it with `exec::validate_permit_part(permit, &PartTarget)`; a Put permit on a part target, or a Part permit on a PUT, is `PermitBinding`. **Shape:** DELETE, Create, Abort and Complete are unary: one REQUEST, one `Completed`, no `Accepted`, no window events. UploadPart streams exactly as a PUT does: `Accepted` with the storage-minted `CommitId`, windows, the permit, G12 and the PUBLISH re-run, then `Completed(PartStaged)`. Put0 applies to a part, so with no `declared_len` it is 8 `METHOD_UNSUPPORTED` before any live read. DELETE answers `Committed{internal_generation: the removed generation, commit_id, empty etag, empty version id}`, Create and Abort answer `MetaDone`, and Complete answers `Committed{generation, etag, commit_id}`, accepted by `validate_completed` for the Complete target. **§3.8 check 5 at storage (`exec::admit`):** right after the claim decodes, the claim's operation must be the one the target names (SEAM-07 §3.9 codes, mirrored in the kernel's `authority::op`): Put requires 20, Delete 23, Part 31, Create 30, Abort 34 and Complete 33. A mismatch is `CAPABILITY_INVALID` (`AdmitCheck::TokenBinding`), so a token minted for one operation never admits a target of another. A Read target (GET 21 or HEAD 22, both read-only) is left to the token's kind. The minimum token each target requires: Part, an ObjectStage token with STAGE and PUBLISH (the PUBLISH re-run needs PUBLISH) covering [0, `declared_len`); Create and Abort, an ObjectStage token with STAGE covering [0,0); Complete, an ObjectPublish token with PUBLISH covering [0,0), with the kind itself checked because a STAGE-and-PUBLISH ObjectStage token would pass `verify`, and W1 refuses a generation that names a committed version; DELETE, an ObjectDelete token with DELETE covering [0,0). Storage requires the ops and the range to be contained in the token; a wider token is not refused. Each target is checked by step 5 against its generation, and each takes a Write grant. **Statuses:** `ERR_UNSUPPORTED` (versioned bucket, more than 509 parts, a zero-length final part) is 8 `METHOD_UNSUPPORTED`; `ERR_CONCEALED_NOT_FOUND` (the concealed upload miss, rendered `NoSuchUpload`), `S3_PART_INVALID`, `S3_PART_TOO_SMALL` (a zero-length non-final part included) and `S3_ENTITY_TOO_LARGE` are 23 `FAILED` with that code; an integrity failure is `INTERNAL`; `IO_COMMIT_AMBIGUOUS` is `OUTCOME_UNKNOWN`. **§5:** no feature bit, because no released lb sends these targets, and main's storage answered all four 8 `METHOD_UNSUPPORTED` before these PRs (D9-4's placeholder arm). No INV, CT, OD, status number, method ID or error code is added. Tests: `nv-stx-rpc` exec and permit tests (both halves per target, including `a_part_permit_binds_upload_part_and_generation`) and `tests/ct_rpc_01_exec_bodies.rs`; storage `exec/tests.rs` (allow and deny per target, including `deny_pilot_multipart_token_presented_for_another_operation`, `deny_pilot_complete_with_a_token_or_claim_of_another_operation_or_kind` and `deny_pilot_put_or_delete_with_a_claim_of_another_operation`, with tokens from the independent `tools/fixture-ref/d91_dispatch_admission_ref.py`) |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 14 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | OD-RPC-12 closed at M0 at its default, SHA-256 (`digest_alg` 1), by WP-M0-10 evidence on the fsp01 BF3 (lane nv-stx7; `m0-crypto-bench-1`, #982: SHA-2 instructions present, 1.34 GB/s per A78AE core, paid once by nv-stx-lb and once by the worker), with SEAM-05 OD-IO-04 and SEAM-09 OD-TR-03; BF4 NOT_AVAILABLE; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | OD-RPC-15 closed as (b): `ReserveInline`, a `Dispatch` that reserves its own execution credit (lane nv-stx6, XO GO 7 November 2026, wire agreed with co-owner lane nv-stx; D36: one control round trip fewer per operation). `CreditRef.kind` field 2 `ReserveInline reserve_inline` (was `reserved 2`), an empty message: the credit class is the `Dispatch` target's. Feature bit 12 `exec.reserve-inline` first stage DEV-0. §3.9 rules: sent only on a session that negotiated bit 12 and always with bit 12 in `Envelope.required` (a worker refuses it otherwise as `PROTOCOL_VIOLATION`, even when negotiated; §3.28 "Credit"); the worker reserves and consumes in one step at the credit check, after every other check; a full table is `DECLINED_OVERLOAD` before `Accepted`, before any execution or staging; a repeated `Dispatch` of a live execution is the dedupe answer, never `DECLINED_OVERLOAD`; an unused explicit grant on the same key and terms is adopted. §3.14: `Selecting → Dispatched` on `ReserveInline`, and an inline `Dispatch`'s `DECLINED_OVERLOAD` before `Accepted` takes the single alternate. INV-RPC-09 wording names the inline form; §7 round trips before the first GET byte: 2 with inline reserve. The load-report freshness condition of option (b) applies once C3 load reports exist (§3.21); the SEAM-21 review of the credit terms is owed. Additive: a peer without bit 12 keeps explicit `ReserveCredits` then `Dispatch` |
| 1.0 | 8 November 2026 | Contracts follow merged code, all [PROPOSED]. (1) §3.28: PutTarget field 5 `content_type` (≤ 1,024 B) and field 6 `user_metadata` (`UserMetadataEntry`; names 1..=2,048 B, strictly ascending by bytes; names plus values ≤ 2,048 B), refused out of bound or unsorted as `PROTOCOL_VIOLATION` in `validate_target` before check 1; additive under core.v1 with no feature bit while no released storage serves a PUT, and a feature bit for any later PutTarget field that changes what storage stores (#1238, bffe43175, lane nv-stx6; text agreed with the SEAM-08 owner, lane nv-stx). (2) §3.19 and the §3.25 tunables table: `exec.dedupe_entries_per_session` default 16,384 (was 2,048), sized from the admission rate (entries ≥ peak admissions/s per session × `grant_ttl_ms`); an entry holds a domain-separated SHA-256 digest of the admitted terms; FIFO expiry; a full table still answers `RESOURCE_EXHAUSTED` and warns rate-limited; entry lifetime unchanged (#1200, bbacfcc4e; arm64 64 KiB GET c32 had refused 4,203 dispatches). (3) §3.3 second frame-bound exception: an `EVENT` that is exactly one `WindowPosted` may reach the agreed `max_frame_body` (hard cap 1 MiB); storage raises `SO_SNDBUF` and sends GET windows of min(plan `window_size`, min(body bound, packet cap) − 64); nv-stx-lb plans 262,144, posted against the stream's 16 event credits (XO approval 7 November 2026, stage 1 of the lb analysis; #1137, 13873d3d1) |
| 1.0 | 8 November 2026 | P2: permit digest alg 2 CRC-32C behind feature bit 18 `permit.crc32c` (§5 row already in 1.0's tree) for an unsigned PutObject with no SHA-256 checksum only (§3.14 `digest` row; §3.28 transport-plan and permit rules, MAC layout with the value length fixed by alg; OD-RPC-12 note). Storage still computes its SHA-256; hop integrity for alg 2 rests on the per-window CRC-32C, offsets, the whole-payload CRC-32C and the authenticated hop. UploadPart and COPY stay SHA-256. Tests: `crc32c_eligibility_both_halves`, `a_crc32c_dispatch_needs_bit_18_a_put_and_unsigned_evidence`, `the_permit_digest_alg_is_the_dispatchs`, `the_digest_alg_is_inside_the_mac`, `a_crc32c_permit_matches_only_the_workers_own_crc_on_an_alg_2_stream`, `transport_plans`. Lane nv-stx6, code #1115 (d7bb3a509); [PROPOSED] |
| 1.0 | 8 November 2026 | #1099 (B3, lane nv-stx7; operator: one metadata snapshot per GET): §3.10 the unresolved `Current` GET: `ReadTarget.generation` may be empty, `range_spec` (field 5, oneof with `range`), `if_match` (field 6, worker-side 412), fields 7-9 reserved for the other conditionals (CP-021 refuses them 501 today); `HeadConfirm` fields 4-8 as merged (no `total_length`; `content_type` ≤ 1,024 B); check 5 binds selector `Current` with no generation and the worker resolves in its step-6 snapshot; an absolute `range` is served within its binding (L4); GET drops from 3 to 2 control round trips; deploy order storage before lb, no HELLO bit (M4). Also (chunk 3's review MED): the digest row's type cell names `Digest { alg, value }` with 32 bytes for alg 1 and 4 for alg 2. [PROPOSED] |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. §3.28's envelope-overflow paragraph says the registry `metrics.v1.toml` exists (created by #1396) and has no row for that metric, which stays owed to SEAM-18's owner; history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1682 (WP-D2-05 task 2 PR-2): §3.10 destination-grant bucket ops: `BucketTarget.op` 6 `CREATE_GRANT` and 7 `REVOKE_GRANT` (Dispatch op = SEAM-07 56/57), `BucketTarget.release_digest` = 5 (32 bytes, `CREATE_GRANT` only) and `grant_id` = 6 (16 bytes, `REVOKE_GRANT` only), each refused on every other op; `BucketDone.grant_id` = 3, the storage-minted grant of `CREATE_GRANT`, empty otherwise. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | §3.3 GET window budget restated per slot size (lane nv-stx6, #1605, the 1 GiB / 512 KiB GET failure fix; XO ruling (1): keep the 1 MiB slot and state the ceiling). nv-stx-lb plans `window_size` = 262 144 (`PLAN_WINDOW`) for an inline plan and the session's bound relay slot size (`NVSTX_RELAY_SLOT_KIB`, default 1 048 576) for a relay plan (`plan_window`). A relay GET outside `RELAY_BAND` is served inline at min(plan window, min(body bound, packet cap) − 64), and the lb bounds those windows by the plan's `window_size`, never by `PLAN_WINDOW`. Per-session ceiling: 16 event credits × plan window + the 4 MiB relay pool, so 20 MiB at 1 MiB slots and 640 MiB at 32 exec sessions in the worst case; the SEAM-19 128 MiB relay budget assumed 256 KiB windows. Not a fail-open. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | #1784 review L2 (lane nv-stx, owner): the three prose citations of OD-RPC-15's closure that still read "1.1" (§3.9 the `ReserveInline` paragraph, §5 feature bit 12 `exec.reserve-inline`, §12 the OD-RPC-15 row) now read 1.0, fragment 1.0-03 (#1784 renames code PR #1168's `1.1-01` fragment to `1.0-03`; a frozen seam stays at 1.0, operator decision 7b.2). `PLANS/implementation/OPEN-DECISION-SCHEDULE.md`'s OD-RPC-15 row follows. No rule, field, bit or default changed. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs rows for merged code (#2078, S6.29-AIS-L1 option C; SEAM-08 owner ruling of 13 November 2026). §6.1 status 2 `DECLINED_INELIGIBLE` also covers a `Write` `ReserveCredits` whose (tenant, namespace) has no allocation on any open pool of the worker, decided from in-memory allocations only, with nothing declined while no data path is open; the `Dispatch`-time no-allocation refusal stays. A new paragraph after the table gives nv-stx-lb's side: eligible and ineligible (namespace, node) caches (10 s, 1,024 pairs, dropped on session re-establishment), a `ReserveCredits` probe only on a cache miss, exactly one alternate at `route_attempt` 2 and a retryable 503 after a second decline, plus the default-off `put_local_preference`. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: SEAM-08 rows whose code is on main, recorded as built; section text follows in the seam document. (1) §3.20 and §3.28 "META bodies", C2 method 7 `AppendMeterCheckpoint` (S4.20 slice 1; SEAM-08 owner nv-stx's ruling; code #2725 storage half, #2732 lb half): `Envelope` request tag 28 carries the encoded `nvstx.md.lb.v1.AppendMeterCheckpointRequest` and response tag 26 the encoded `AppendMeterCheckpointAnswer{committed \| duplicate}` (`schemas/rpc/v1/envelope.proto:184`, `:208`); the method needs feature bit 14 `meta.meter-checkpoint` negotiated and declared required, as method 8 needs bit 15, and the lb refuses to send it on a session that did not negotiate bit 14. The request crosses as one frame (OD-RPC-19 (a)): at most 61,440 bytes (`MAX_APPEND_METER_CHECKPOINT`, the 64 KiB frame body less 4 KiB), the answer at most 64 bytes; a checkpoint over the bound is never sent, and the lb keeps it with an ERROR line. It is the lb adapter's only write. Storage offers bit 14 and serves method 7 only on a META host whose CP-019 adapter is built with meter ports (the bed host, and the product host since S4.21 5a); an adapter without them answers `ERR_FEATURE_DISABLED`. The lb offers bit 14 in its HELLO only when its producer appends (`metering.append`, default true since #2861, XO ruling of 17 November 2026; #2732 shipped it off), and takes the envelope scope from the checkpoint's own namespace binding, refusing a mismatch. #2725 also aligned `envelope.proto` with `proto.rs` (request tags 25-27, response tags 24-25). (2) §3.20, C2 method 14 `ReadClusterMembership` (S6.23 L1, XO rulings Q1-Q3 of 18 November 2026; code #2965; method added bed-only by S6.23 M5a): every storage that links CP-019 serves it, the product META host included (`services/nv-stx-storage/src/product_meta.rs`), with no feature bit (`crates/nv-stx-rpc/src/meta.rs:40`). Request tag 29 carries the ClusterMembership `0x22` key (at most 64 bytes), response tag 27 the stored value (at most 48 KiB; empty when no record exists). It is an infrastructure read with no `EnvelopeScope`, as `ReadTimeState`; a wrong key is `MD_KEY_MALFORMED` with nothing read. An older storage, or a host with no membership read, answers `METHOD_UNSUPPORTED`, and the lb keeps its last view (none at first, so it routes every node). The product lb bars only Fenced and Removed nodes (at their fenced generation) and sends no new write to Draining or Drained nodes. The `proto.rs` doc comments on tags 29 and 27 still say "bed only"; that is stale. No new INV, CT, OD, feature bit or error code; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 21 November 2026 | Docs (nv-stx8 owed lines): `exec.v1` multipart targets carry the writer-lock holder's token, recorded as built by #3493 (S5.12 step 2b; SEAM-08 co-owner ruling of nv-stx8, 20 November 2026, ACKed by nv-stx). `UploadTarget.lock_token` = 7 (CreateMultipartUpload only), `PartTarget.lock_token` = 8 and `CompleteTarget.lock_token` = 10, each `bytes`, exactly 210 bytes (the SEAM-06 §3.8 token, bound by the capability io's `lock_token_fp`, `IoCapabilityFields` 0x0501) or empty for none, secret class (Debug shows the length): the same meaning and handling as `PutTarget.lock_token`, and storage refuses a wrong-length token as on PUT. Additive with no HELLO feature bit: an older storage drops the field and runs the step token-less, which a held lock refuses (SEAM-06 §3.9), so a mixed pair fails closed; upgrade storage before nv-stx-lb (packaging README "Upgrade order"). |
| 1.0 | 22 November 2026 | Daily docs 20261122c, recorded as built by #3684 (7e1d05ee51; S5.6 slice 3a-R1): §3.23 / INV-RPC-16, storage's acceptor keeps two session budgets by role, implementing the SEAM-08 owner's Q2b FINAL ruling R12 (nv-stx8 with nv-stx7, 21 November 2026). The Lb-role pool is unchanged: `max_sessions_for` gives 56 on a big generic host (the `generic` build with the CP-014 pool provider on a host `pools::big_generic_host` accepts), else 40 (`services/nv-stx-storage/src/acceptor.rs:99-101`). C4 storage-peer sessions get a separate budget `min(2 × admitted storage peers, 16)` (`MAX_PEER_SESSIONS` = 16, `PEER_SESSIONS_PER_NODE` = 2, `max_peer_sessions_for`; `services/nv-stx-storage/src/acceptor/session_budget.rs:21-34`), where the admitted peers are the distinct NodeIds of the process's `StoragePeers` set (`acceptor/storage_peer.rs:114`), and at most 2 C4 sessions from one peer NodeId. A session is charged by the role its verified admission decision names, after its HELLO is verified and before HELLO_ACK: lb at `acceptor.rs:3638`, peer at `storage_peer.rs:238`. A charge is refused when that role's budget is full or, for a peer, when its node already holds 2; neither budget borrows from the other (`session_budget.rs:138-175`). A refused session is closed on the over-cap path with no SESSION_ERROR and one WARN naming the role, the peer node, the bound and the limit (`:178-193`). The accept-level cap is the lb pool plus the peer budget (`:127-129`, applied at `acceptor.rs:2070`), and SEAM-12 §3.7's per-source gate on `storage.rpc` (256 connections per source, an IPv4 address or an IPv6 /64; `acceptor/tcp.rs:63`, `:349`) applies to both roles unchanged. A C4 charge is released when the session's `PeerServe::end` runs (`services/nv-stx-storage/src/exec/peer_stage.rs:1016`), else when the session drops. As built, the peer budget is 0 in the product: the process starts with no admitted storage peers (`acceptor.rs:1816`), and only `with_storage_peers` (`:1834`), which the product start does not call yet (S4.32 S5 wires it), sets it; until then the accept-level cap is the lb pool alone. Tests: `session_budget.rs:267` (DENY a C4 session over budget), `:307` (DENY a third from one node), `:327` (ALLOW each role with the other budget full), `:358` (PRESERVE 56/40); over the real acceptor `acceptor/product_tests/storage_peer_tests.rs:495` and `:541` (the C4 charge released once). |
| 1.0 | 22 November 2026 | Operator ruling q182 (22 November 2026, 22:13 AEDT: "Accept per-upload server affinity"), standalone docs PR: the [ARCH] multipart routing lines MVP §12 L916 and §7 L511 / §12 L830 are amended to the shipped design, and this seam's dispatch-table rows follow. UploadPart, CompleteMultipartUpload, Initiate and Abort run on the worker holding the upload, never a per-part selection and never another worker (which would answer NoSuchUpload). As built, in a pool of several targets that is target 0's node until an upload can name its own node (E4b-2): Initiate takes target 0's least-loaded session that accepts new writes (lb `pick_create`), later steps use target 0's node even when it is Joining or Draining (`pick_upload_step`), and when membership routes nothing there the step is a retryable 503. UploadPartCopy reads its source on the source's holder and writes the part on the worker holding the upload. No code change. Rows changed: UploadPart, CompleteMultipartUpload, "Initiate, ListParts, ListMultipartUploads, Abort", and "COPY, UploadPartCopy". |
<!-- nv-stx:seam-changelog end -->
