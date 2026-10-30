# Core plugin development plan

Design date: **30 October 2026**.

This is the parallel development plan for the core extension subsystem in [MVP-ARCHITECTURE.md](MVP-ARCHITECTURE.md). The [plugin architecture](PLUGIN-MARKETPLACE-ARCHITECTURE.md) owns detailed hooks, APIs, sandboxing, package distribution and developer tooling. The 22 stable identifiers below are required first-party deliverables, not a requirement to build every potential marketplace package before releasing nv-stx.

## 1 Required availability and explicit activation

The framework and these qualified packages ship with the product, can be installed from its signed offline bundle and remain usable without an internet marketplace. Shipping a bucket package does not install or activate it for every tenant/bucket. Required product providers are installed and admitted by the selected signed deployment profile so the appliance starts with its mandatory implementations.

For **CP-001, CP-002, CP-003, CP-004, CP-007 and CP-008**, a tenant administrator installs an approved release and its capability ceiling. A bucket owner explicitly enables, configures or disables the bucket binding. A supported S3 bucket-configuration operation can express that owner's explicit activation of an already installed bundled handler. It must not install unapproved code, activate another bucket or grant wider rights. Disabled bindings dispatch no new work; existing leases, quarantine obligations and retained outputs follow the documented drain/cancel rules.

**CP-005, CP-006 and CP-009 through CP-022 are privileged product-provider modules, not bucket plugins.** Platform and namespace administrators select qualified profiles and scoped destinations through normal management policy. Bucket owners cannot disable required backup protection, audit export or instrumentation. These providers receive narrow namespace service capabilities, never unrestricted tenant credentials or a second policy authority.

All CP packages follow the same simple change policy in baseline Section 20: warn on update, replacement, reconfiguration, disabling or removal. The authorised administrator or bucket owner owns consequences for data, backups, state, jobs and service availability. Do not build automatic migration, compatibility scans, old-version retention, rollback or history-based change/removal blockers. Plugin authors may provide optional tools or guidance. Normal authority, namespace isolation, runtime admission and safe drain/cancellation still apply.

All baseline implementations execute on qualified BF3/BF4 Arm services. Independent backup systems and telemetry or notification destinations are permitted external endpoints. No mandatory external workflow engine, CPU processing service, GPU or Kubernetes cluster is introduced.

## 2 Framework prerequisites, not additional plugins

Implement these shared capabilities once in the core subsystem:

- Versioned hook contexts and generated Rust/Wasm and worker SDKs; laptop runner, fixtures, package tooling and conformance tests.
- Tenant installation, immutable bucket-binding generations, capability grants, resource admission and namespace-private executor isolation.
- Transactional outbox, durable jobs, leases, cancellation fencing, checkpoints, bounded retries and replay.
- Scoped object readers, staged output writers, stable enumeration cursors and mutation APIs that recheck current authority.
- Core processing receipts, release state, lineage dependencies, destination authorization, audit and plugin metrics.
- Verified local package distribution and qualified provider loading, with distinct trust rules for bucket code and product providers.

Keep a small authority kernel for namespace/service grants, commit coordination, policy generations, writer fencing, key-release decisions, retention/protection and reachability checks, and raw buffer lifetimes. Extract protocol, policy evaluation, codecs, persistence and transport implementation into the signed product providers below. Standard `DeleteObjects` still uses authoritative per-object mutation processing; it does not depend on a bucket bulk-job binding. Do not duplicate a complete provider implementation in the kernel. Trusted providers remain part of the trusted computing base: a kernel cannot prove that a dishonest persistence provider performed `fsync` merely by checking its receipt. No untrusted callback runs inside a metadata commit transaction.

## 3 Required package list

### CP-001: Object notifications

Implement a bundled event-delivery package over committed namespace outbox records. Support bucket-selected event classes and prefix filters, stable scoped identifiers, CloudEvents serialization, retries, checkpointing and dead-letter inspection. Start with one authenticated HTTPS destination connector; choose its exact protocol/security profile in M0. Keep destination credentials private to the binding and restrict actual destinations, including redirects.

**Minimum evidence:** duplicate and out-of-order delivery is documented; retries do not lose committed events; cancellation fences new dispatch; a failing sink cannot exhaust foreground S3 resources. No cross-bucket access arises from subscribing to events. This is not complete AWS SNS, SQS, EventBridge or IAM service emulation. Add specific S3 notification-configuration compatibility only through the published operation matrix.

### CP-002: Snapshot inventory export

Move inventory traversal, report generation, scheduling and export into a package. Consume a core-issued bounded-lifetime snapshot and stable continuation cursor. Produce paged or streamed reports containing only approved fields and authorized entries. Start with a simple documented JSON Lines output in a granted bucket/prefix in the same namespace. Additional formats are independent adapters.

**Minimum evidence:** a changing source does not corrupt the declared snapshot; restart resumes without silently skipping or duplicating logical entries; expired snapshots are reported explicitly. ACL changes cannot leak names or counts through stale authorization. Ordinary `ListObjectsV2`, delimiter behavior and typed search use CP-019/CP-021 and do not require this bucket package.

### CP-003: Resumable bulk-operation jobs

Implement large-job orchestration for copy, tags, rich metadata updates and explicitly requested reprocessing. Read a scoped source manifest or enumeration cursor and invoke ordinary core APIs per object. Provide bounded parallelism, per-object outcomes, progress, retries, cancellation and durable resume. Reprocessing requires an installed, enabled target binding and a recorded processing revision.

**Minimum evidence:** retries reconcile ambiguous outcomes, current ACL/lock/retention checks apply to every mutation, and one failed item does not invent all-or-nothing success. Retain source generation and conditional-write expectations where required. `DeleteObjects` remains the standard bounded core API; this package does not redefine it or claim AWS Batch Operations control-plane compatibility.

### CP-004: Lifecycle rules

Implement supported bucket lifecycle rule evaluation, scheduling, candidate discovery and execution through core-validated mutations. Initial candidates include configured object/noncurrent-version expiry and incomplete-multipart cleanup. Support only the action set published in the S3 compatibility manifest. Storage-class transition actions require an actually implemented destination profile; do not invent storage tiers to complete the package.

**Minimum evidence:** rule changes and disable operations have committed generations; stale scheduled work cannot mutate under superseded authority. Every action rechecks eligibility, trusted time, legal hold, retention, writer fencing and current object identity. Plugin failure delays eligible actions and reports lag; it never causes premature deletion. CP-017 abandoned-staging recovery and safe reclamation remain operational without a lifecycle binding, under kernel reachability and retention guards.

### CP-005: Backup orchestration and destination provider

Extract backup scheduling, snapshot/replay orchestration, destination transfer and restore planning into a signed product module. It transfers namespace-private protected records, manifests and metadata and obtains qualified durable destination receipts. Use another nv-stx cluster as the initial reference target; pin the precise transfer, authentication, retention and repository profile during M0. Generic third-party S3 targets require separate qualification.

**Minimum evidence:** reconnect and retries preserve record identity and scope; a destination receipt is accepted only after the declared durability boundary. The provider implements consistent snapshot/replay ordering and recovery-barrier construction. The kernel validates the selected checkpoint/protection context, maintains source pins and enforces protection-state rules, recovery epochs and restore authorization before publication or reclamation. M2 qualifies the existing production RPO and restore requirements under load. Provider loss exposes lag and invokes core protection policy; it cannot falsely advance a checkpoint or drop required source history.

### CP-006: Telemetry export and reporting provider

Implement scoped adapters for the existing OpenTelemetry/Prometheus-compatible integration, with an initial qualified OTLP export profile and published Prometheus metric mapping. Keep destination authentication, batching, retries and export formatting outside request handlers. Audit records use the core's protected spool and separately qualified delivery/acknowledgment contract; a best-effort metrics transport cannot acknowledge protected audit retention.

**Minimum evidence:** sink outages and reconnects remain bounded; sensitive fields and metric cardinality follow namespace policy; required audit records are not silently discarded. Mandatory audit creation, protected spool admission and security decisions remain kernel-controlled. CP-006 implements export/report formatting and alert delivery; CP-020 implements the required reliable and fast rack streams. Neither is a bucket-owner toggle, and export outages cannot disable evidence collection.

### CP-007: Multi-hook metadata/schema validator reference

Ship a small readable Rust/Wasm example using `put.admit`, bounded inspection and `object.pre-publish`, plus a committed-event handler. Validate simple JSON or metadata against a deliberately small declared schema. Demonstrate correlated private state, optional hook selection, actionable errors, generated configuration and resource limits. It is a conformance package, not mandatory customer content policy.

**Minimum evidence:** local tests cover required and optional hooks, multipart assembly, denied reads, cancellation and commit-receipt binding. Invalid or unsupported content follows the owner's selected policy. Demonstrate the ordinary no-binding fast path and prove that a successful plugin result cannot override a denied core operation.

### CP-008: Derived-output transformation reference

Ship a simple post-commit transformation that creates a deterministic JSON summary or metadata document in an explicitly granted output prefix. Use the same SDK as independent authors, normal staged output publication and recorded source/configuration lineage. Exclude generated outputs from its own input selector and impose a bounded fan-out limit.

**Minimum evidence:** output bytes, length, checksum and ETag describe the new object; current source-dependent authorization and destination authorization both apply. Duplicate events converge, cancellation fences publication, and source permission changes cannot be bypassed through the derived object. Prototype in M1 and qualify in M2. PDF/OCR, embeddings, models, arbitrary virtual GET views and GPU processing are not required to demonstrate this contract.

## 4 Mandatory product providers

These modules use authenticated product configuration rather than tenant installation or bucket activation. Only signed, vetted releases admitted for the selected namespace/profile can replace them. Typed Rust interfaces and narrow C/C++ adapters permit direct calls, batching and zero-extra-hop implementations. A module need not be a separate process; isolation is selected according to privilege, fault containment and measured performance. This reduces the coordinator's implementation size, not necessarily the trusted computing base.

| ID | Extracted responsibility and minimum evidence |
| --- | --- |
| **CP-009** | **Chunking, fingerprints and deduplication policy.** Stream bounded chunks and propose same-domain reuse with versioned algorithms. Validate collisions, boundaries, retry behavior and namespace-private lookup. Kernel publication requires valid protection/pins; no cross-namespace sharing is permitted. |
| **CP-010** | **Compression codecs.** Supply the initial throughput codec and decoding interfaces, incompressibility decisions and later stronger profiles. Test exact byte round trips and cold/accelerated readers. Supported-format correctness belongs to the selected provider. Warn when changing/removing a stored-format provider; the framework does not preserve old decoders or guarantee historical compatibility. |
| **CP-011** | **Data cryptography.** Implement qualified authenticated record encryption/decryption and envelope operations behind scoped key-release policy. Test nonce safety, corruption, namespace context and buffer clearing. Resolve the creation-time bucket encryption profile and key authority beneath namespace policy. A different encryption configuration requires a new bucket and ordinary source-decrypt/destination-encrypt copy, with no cross-profile ciphertext/dedup reuse. Provide the management warning; do not build automatic conversion, legacy compatibility or uninstall blocking. The kernel still decides who may receive keys or plaintext; this privileged implementation is not a guest crypto hook. |
| **CP-012** | **Erasure coding.** Implement the qualified DOCA encoder/decoder and fragment layout through the protected-record interface. Test exact reconstruction, corruption and rack-loss cases. Full EC qualification is M2; M1 uses the declared replicated protection profile. |
| **CP-013** | **Placement, pool and tiering policy.** Propose allocations, capacity management, rack-local routing and rebalancing targets from admitted inventory. Test unequal mounts, overload and failures. The kernel validates approved domains, generations and required protection before committing a placement. |
| **CP-014** | **XFS persistence.** Implement bounded record reads/writes, durability, allocation and segment operations on DPU-accessible XFS. Prove crash recovery, torn-write detection and the actual device flush boundary. Receipts are trusted provider assertions backed by qualification, not proof against malicious storage code. |
| **CP-015** | **NVIDIA transport and accelerator integration.** Own qualified DOCA/NIXL/cuObject implementations and selected device contexts behind broker capabilities. Test actual RDMA, descriptor bounds, cancellation and completion. Kernel lifetime ownership prevents reuse while DMA remains live. |
| **CP-016** | **Scrub, repair and rebalancing planners.** Discover work, prioritize risk and schedule bounded recovery through protected-record APIs. Test failure during replacement and foreground contention. No planner can drop the last valid protection set or redefine rack identity. |
| **CP-017** | **Garbage-collection and compaction planners.** Discover abandoned stages and reclaim/relocate candidates. Kernel reachability, retention, active read/backup pins and current generations guard destructive operations. Test concurrent publication, legal-hold changes and crash recovery before reclaim. |
| **CP-018** | **Windows ACL evaluation and SID/identity resolution.** Implement descriptor inheritance, ordered access checking and approved identity mappings as trusted policy providers. Kernel admission accepts results only from the configured provider with matching scope/generation. Initial supported enforcement is M1; full Windows reference conformance is M2. |
| **CP-019** | **TiKV metadata, indexes and queries.** Implement private transactions, manifests, ordered LIST, typed indexes, cursors and protected query execution. Own TiKV MVCC safe-point coordination and shared fenced transaction/snapshot/backup timestamp leases under baseline Section 6, separately from CP-017 object reclamation. Kernel coordinates authoritative publication/fencing using this interface. Pin and qualify the exact Rust client/TiKV/PD/Arm combination through baseline Section 6's M0-M3 gates, including upstream maturity, retries/ambiguous commits, pessimistic locks, TLS and sustained failover. Test visibility, revocation races, snapshot registration versus GC, expiry/failover, pagination and recovery; do not duplicate TiKV/query logic in the kernel. |
| **CP-020** | **Rack telemetry aggregation and publication.** Implement source accounting, reliable 1 Hz state, 30 Hz UDP-based publication, discovery and takeover. Test cadence, gaps, scope and failover under load. Kernel grants and audit requirements remain mandatory regardless of console availability. |
| **CP-021** | **S3 protocol and SigV4 adapter.** Implement HTTP/XML parsing, authenticated request verification, compatibility behavior, multipart/control handling and error mapping. Submit normalized operations to the kernel with verified identity. Test standard clients, malformed requests and accelerated parity, reject TLS early-data application work under baseline Section 12, and verify ordinary resumed sessions still work; tenant code cannot substitute its own authentication verdict. |
| **CP-022** | **KMS crypto, external-service and hardware adapters.** Implement selected cryptographic operations, PQ transport and provider integrations behind the KMS authority. The software/dedicated-DPU profile is mandatory; external HSM adapters remain optional qualifications. Allow approved per-bucket key-authority/profile references beneath namespace authority. Test key scope, downgrade refusal, outage and supported same-provider recovery without granting adapters new release policy. Cross-provider encryption changes use CP-011's new-bucket/copy contract rather than automatic rewrapping or historical compatibility. |

Qualified RDMA-compatible processing plugins are supported through scoped readers/writers and native transfer helpers. Trusted CP-015 can use verified device contexts and CP-011/CP-012 accelerators without per-chunk RPC. Untrusted Wasm and ordinary workers never receive arbitrary host pointers, raw registration keys or another namespace's buffers. M2 validates actual RDMA behavior, protected transfers, direct-path policy enforcement and mixed-plugin memory lifetimes. An API handle alone is not a zero-copy guarantee.

## 5 Parallel workstreams and dependencies

Develop against versioned contracts and shared fixtures so independent teams can begin before production transports are finished. Local adapters exercise the real broker interfaces; mocks do not replace final integration qualification.

```mermaid
flowchart TD
    C[Authority kernel and versioned provider contracts] --> F[SDK, broker, bindings and local harness]
    C --> V[CP-009 to CP-022 trusted product providers]
    C --> J[Outbox, jobs, leases and checkpoints]
    F --> R[CP-007 validator and CP-008 transformer]
    J --> E[CP-001 notifications]
    F --> E
    C --> Q[Stable scoped enumeration and mutation API]
    Q --> B[CP-002 inventory, CP-003 bulk jobs, CP-004 lifecycle]
    J --> B
    F --> B
    C --> K[Core backup barriers and protection protocol]
    K --> P[CP-005 backup provider]
    C --> T[Core instrumentation and protected audit spool]
    T --> O[CP-006 telemetry provider]
    R --> A[Shared integration, isolation and performance qualification]
    E --> A
    B --> A
    P --> A
    O --> A
    V --> A
```

Run parallel workstreams for framework/developer tooling; CP-001–CP-004 processing packages; CP-005 backup; CP-006/CP-020 observability; CP-009–CP-012 codecs; CP-013–CP-017 storage/transport; CP-018/CP-019 identity/metadata; and CP-021/CP-022 protocol/key integration. Build CP-007 and CP-008 alongside the framework as continuously running consumers of its public SDK. Their developers should expose awkward APIs early rather than acquire undocumented privileges.

Schedules use durable product job records and current owner grants. Packages receive no arbitrary operating-system cron, shell, filesystem or administrator permissions. The same state and capability rules apply when jobs resume on another node.

## 6 Milestones and shared release gates

Every package/provider release uses baseline Section 18's existing-consumer, pre/post harness-health and paired-positive/falsification gates. Native providers and helpers follow Section 4's reviewed unsafe invariants, exception translation, Rust panic policy and DMA-safe fail-stop requirements, with boundary failure injection. CP-021 includes pre-authentication admission and parser limits; CP-019 includes metadata MVCC retention coordination before snapshot inventory or backup is accepted.

| Main milestone | Required package and framework outcome |
| --- | --- |
| M0 | Freeze initial typed provider and SDK/hook contracts, state ownership and capability schemas. Choose protocols, run local examples, measure BF feasibility and establish all parallel workstreams. |
| M1 | Mandatory framework and local harness; initial CP-001–CP-007 functions and CP-008 prototype. Required default CP-009–CP-011 and CP-013–CP-022 implementations provide the declared initial service contract. CP-012 EC and full CP-018 Windows conformance remain M2. Initial backup/restore uses CP-005. |
| M2 | Complete supported CP-001–CP-008 functions; qualify CP-012 EC, full CP-018 ACLs, advanced CP-013/CP-016/CP-017 policies, streaming/final receipts and RDMA-compatible execution. Preserve the main plan's KMS, backup and production security gates. |
| M3 | Qualify all supported packages at 8–64 nodes, mixed role placement, rolling upgrades, rack failures, resource contention and sustained backlog. Publish measured limits and runbooks. |

Every supported package needs change-warning, safe drain/cancellation, disabled-state restore, missing/incompatible-plugin and revoked-release checks. Back up binding generations, grants, checkpoints, receipts and package references. Operators supply the plugin artifacts/dependencies needed for restore and own compatibility and recovery; the framework does not preserve old implementations or migrate their state. Restoration applies current trust floors and never substitutes unverified code or automatically activates a disabled binding.

Measure S3 latency/throughput, memory copies, pinned buffers, metadata contention, queue growth and repair progress with each package active and with failing destinations. Combined-role BF3/BF4 tests include the actual framework and enabled baseline packages, not an empty extension system. New developers must complete the documented local multi-hook exercise without hardware or enterprise credentials.

## 7 Optional following packages

OCR, vector database ingestion, full-text indexing, malware engines, model processing, complex workflow connectors, format conversion and richer analytics follow through the same public SDK. Their engine restrictions and supported formats belong to their authors. They do not add hidden object limits to the core or become prerequisites for M1–M3. Public marketplace commerce and broader publisher operations can follow private/offline distribution; confidential-profile qualification follows the separate confidential-layer plan.
