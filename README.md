# nv-stx

*System design and experimental results · Rob Linton*

## Introduction

The goal of nv-stx is to build a **high-speed, pluggable S3 object storage service in Rust**. Operators can choose how to place, protect and process objects while applications keep using the same S3 interface. The design targets both general-purpose Linux servers and NVIDIA BlueField data processing units (DPUs). On BlueField, the storage service runs on the card’s Arm processors.

The challenge is to make the service extensible without paying for every extension on every request. A bucket with no processing rules should incur no worker call. A metadata validator should see only the fields it needs. An erasure coding provider should be able to work directly on buffers the storage service already owns.

The [architecture plan](PLANS/architecture/MVP-ARCHITECTURE.md) extends this model from a single development node to a rack-aware cluster of up to 64 storage nodes. Tenants share physical capacity, metadata servers and compute resources while retaining independent control of their data. The 64-node configuration remains a qualification target.

## Design summary

- **Data path.** A load balancer authenticates S3 requests. Storage workers stream bytes through bounded buffers, persist records on XFS and publish object versions in TiKV.
- **Extension model.** A small Rust kernel enforces namespace isolation, resource limits and publication rules. Trusted providers implement storage, policy and transport. Isolated workers run bucket-specific processing.
- **Recovery.** Durable records, a visible object and a successful client response are three distinct events. Their order determines what a restart must recover.
- **Performance.** The [goals](#performance-goals) include 95% of line rate for large transfers. A [four-drive experiment](#throughput-and-concurrency) reached **4,359 MiB/s** for 64 MiB PUTs at concurrency 32.

This document describes the 24 November 2026 research implementation. The [technical paper](docs/research/nv-stx.md) analyses earlier experiments on metadata latency and crash recovery.

## Index

1. [System architecture](#system-architecture)
2. [Providers and processing plugins](#providers-and-processing-plugins)
3. [Deployment and BlueField integration](#deployment-and-bluefield-integration)
4. [Namespace and object model](#namespace-and-object-model)
5. [S3 request routing and admission](#s3-request-routing-and-admission)
6. [Record layout and data protection](#record-layout-and-data-protection)
7. [Object operations](#object-operations)
8. [Concurrency and recovery](#concurrency-and-recovery)
9. [Repair, reclamation and backup](#repair-reclamation-and-backup)
10. [Service identity and key management](#service-identity-and-key-management)
11. [Administration and observability](#administration-and-observability)
12. [Performance goals](#performance-goals)
13. [Benchmarks and research results](#benchmarks-and-research-results)
14. [Verification and source guide](#verification-and-source-guide)
15. [Licence and attribution](#licence-and-attribution)

## System architecture

The load balancer owns the client connection. The storage service coordinates object I/O and hosts the metadata provider. A node runs the subset of the six services required for its assigned roles.

```mermaid
flowchart TB
    client["S3 client"] -->|HTTPS| lb["Load balancer"]
    lb -->|Metadata and execution requests| storage["Storage service"]
    storage -->|Records| xfs["XFS storage pools"]
    storage -->|Versions and manifests| db["TiKV metadata"]
    storage -.->|Key leases| kms["Key service"]
    console["Console"] -->|Management API| agent["Node agent"]
    agent -.->|Supervision| lb
    agent -.->|Supervision| storage
    agent -.->|Admission evidence| verifier["Verifier"]
```

Solid arrows show requests and data flow. Dashed arrows show supervision and supporting services. The diagram follows a relayed request to one storage node.

The [Rust kernel](crates/nv-stx-kernel/src/) is a library shared by the services. It binds a request to an authenticated principal and namespace, issues scoped permissions and tracks resources. Providers can propose a placement or return a policy decision. The host checks the result before making a change visible.

| Service | Responsibility |
| --- | --- |
| [nv-stx-lb](services/nv-stx-lb/src/) | Parse and authenticate S3 operations, maintain storage sessions and relay requests and responses. |
| [nv-stx-storage](services/nv-stx-storage/src/) | Execute reads and writes, coordinate metadata transactions and run background maintenance. |
| [nv-stx-agent](services/nv-stx-agent/src/) | Check node configuration, supervise roles and serve the management API. |
| [nv-stx-console](services/nv-stx-console/src/) | Manage console logins, device enrolment and the console’s own state. |
| [nv-stx-verifier](services/nv-stx-verifier/src/) | Evaluate admission evidence and maintain a revocation journal. |
| [nv-stx-kms](services/nv-stx-kms/src/) | Coordinate unsealing of key service members and issue key leases. |

## Providers and processing plugins

The [extension architecture](PLANS/architecture/seams/SEAM-16-plugin-extension.md) separates three decisions. An administrator chooses the trusted providers available to the system. A bucket owner chooses which installed processing packages run for that bucket. The host decides whether a request can proceed and whether its result can be published.

### Execution boundaries

The [component catalogue](PLANS/architecture/CORE-PLUGIN-DEVELOPMENT.md) assigns each responsibility a number such as CP-014 for XFS. The execution model determines which resources a component can access.

| Execution model | Examples | Boundary |
| --- | --- | --- |
| Linked provider | [S3](providers/cp-021-s3/), [XFS](providers/cp-014-xfs-store/), [TiKV](providers/cp-019-tikv-metadata/) | Cargo features select trusted code that runs inside the host process. |
| Trusted shared library | [Erasure coding](providers/cp-012-ec/src/cabi_export.rs) | The host checks the library and lends buffers through a [versioned C interface](schemas/ffi/ext-provider-abi.v1.h). Calls run in the storage process. |
| Service provider process | [Backup](providers/cp-005-backup/), [administration](providers/cp-023-admin/), [telemetry export](providers/cp-006-telemetry-export/) | The supervisor manages a separate process. The [provider protocol](crates/nv-stx-provider-sdk/src/nvpv.rs) checks peer credentials and carries requests over `nvpv/1`. |
| Bucket plugin worker | [Metadata validation](plugins/cp-007-validator/), [notifications](plugins/cp-001-notifications/), [derived output](plugins/cp-008-derived-output/) | A [supervised worker](crates/nv-stx-extension/src/supervisor.rs) uses the Rust SDK and `nvwk/1`. A broker restricts its host calls. The [Linux sandbox](crates/nv-stx-extension/src/sandbox.rs) restricts access to the operating system. |

### From installation to publication

A signed package declares its hooks, configuration schema and requested capabilities. The [node agent](services/nv-stx-agent/src/mgmt/package.rs) manages installation. A bucket owner activates a package by binding a specific release and configuration to the bucket. The operator is responsible for migrating data and backups that still require an older provider.

The [CP-007 validator](plugins/cp-007-validator/README.md) illustrates how one package participates in several stages of a PUT.

1. The host resolves the bucket’s active bindings for the operation. The [load balancer’s `put.admit` hook](services/nv-stx-lb/src/pipeline/put_admit.rs) can reject invalid metadata before it sends `100 Continue` or reads the body.
2. An optional `put.inspect` hook examines the first body window. The `object.pre-publish` hook checks the final candidate and can propose a schema version.
3. The host binds [processing receipts](services/nv-stx-storage/src/exec/receipts.rs) to the candidate and the admitted plugin release. A plugin can veto or restrict an operation. It cannot grant the caller additional authority. A crash, timeout or indeterminate response at a [required gate](crates/nv-stx-extension/src/gate.rs) blocks progress.
4. After commit, a consumer can act on the [durable event](services/nv-stx-storage/src/exec/committed_feed.rs). A notification or a derived-output job cannot withdraw an acknowledged write.

The [plan cache](crates/nv-stx-extension/src/resolver.rs) keeps a bounded map per request thread. An unbound bucket returns `PlanRef::Empty` by value, avoiding a shared reference count and a worker call. Changes invalidate cached plans through a shared generation counter. This design grew out of the [contention measurement](#plugin-dispatch) below.

The [CP-008 example](plugins/cp-008-derived-output/README.md) builds a JSON summary of a committed version. The [storage host](services/nv-stx-storage/src/serve.rs#L1295-L1341) checks the job’s destination grant and routes the new object through the publication rules.

The [plugin workspace](plugins/Cargo.toml) also includes inventory, bulk jobs and lifecycle rules. The [SDK](crates/nv-stx-plugin-sdk/), [package tool](tools/nv-stx-plugin/) and [configuration specification](PLANS/architecture/PLUGIN-CONFIGURATION-API.md) describe how packages are built and configured.

## Deployment and BlueField integration

The [deployment profiles](PLANS/architecture/MVP-ARCHITECTURE.md?plain=1#L1766-L1782) share the S3 interface, object model and publication protocol. They differ in where the services run, how they reach the disks and which transfers they can accelerate.

### Generic Linux host

The `generic-host` profile runs the services as separate Linux processes on x86-64 or Arm64 with directly attached NVMe. Clients use HTTPS. Remote transfers use the encrypted TCP relay. The [load balancer](services/nv-stx-lb/Cargo.toml) and [storage service](services/nv-stx-storage/Cargo.toml) both include NVIDIA transport in their default features. Building either service for a generic host requires `--no-default-features --features generic`.

### NVIDIA BlueField

The BlueField design places the storage software on the DPU itself. The card’s Arm cores run the Rust services, and the storage DPU must be able to reach the drives and mount XFS without a storage process on the host CPU. A machine with disks accessible only through the host cannot exercise that design.

The [combined development profile](PLANS/architecture/MVP-ARCHITECTURE.md?plain=1#L216-L236) places ingress, storage, the agent and local TiKV and Placement Driver (PD) services on one BlueField-3 or BlueField-4. The load balancer and storage process exchange data over [bounded local channels](crates/nv-stx-transport/src/local_ipc/). They share a card’s CPU, memory and failure domain.

The production design targets **BlueField-4** for ingress and storage. It allows both roles to share a card or scale independently. HAProxy distributes connections across active ingress cards in a rack. The load balancer then chooses a worker for each request, preferring local capacity when that reduces the total transfer cost. Placement still has to satisfy the protection policy across failure domains. The design places the key service on separate, qualified BlueField-3 or BlueField-4 cards when key custody is required.

### Hardware acceleration and memory ownership

1. **Discover capabilities.** The [NVIDIA transport provider](providers/cp-015-nvidia-transport/src/discovery.rs) loads an approved [native library](native/nvidia-shim/), queries the permitted devices and reports capabilities. The [DOCA backend](native/nvidia-shim/src/backend_doca.cpp) contains engines for erasure coding and LZ4 and DEFLATE decompression. Discovery and selection of a device operation are separate steps.
2. **Move the payload.** With cuObject, the S3 control request travels over HTTP while remote direct memory access (RDMA) moves bytes between registered buffers. The [optional cuObject backend](native/nvidia-shim/src/backend_cuobj.cpp) implements pull and push operations. In the separate [development GET path](services/nv-stx-lb/src/pipeline/direct.rs), the load balancer posts writes to client memory through an [opt-in provider](providers/cuobject-rdma/). Direct transfer from the storage worker remains a design goal.
3. **Release buffers safely.** A timeout can leave the device able to write into memory. The [Rust engine](crates/nv-stx-nvidia/src/engine.rs) retains the allocation until a completion proves that access has stopped. If completion leaves that uncertain, the engine stops and quarantines the memory for the lifetime of the process. The storage flush and publication rules still apply after a successful transfer.

The [platform contract](PLANS/architecture/seams/SEAM-26-nvidia-platform.md) assigns responsibility for resources already managed by the card’s software. Read-only adapters report [DOCA telemetry](providers/nvi-06-dts/) and [Redfish inventory](providers/nvi-11-redfish/). The [BlueField-3 evidence parser](providers/attest-bf3/src/bf3/mod.rs) rejects evidence pending qualification. The [native build](native/nvidia-shim/CMakeLists.txt#L61-L68) includes an optional NIXL linkage check but no NIXL transfer engine. Generic-host benchmarks cannot establish BlueField throughput or hardware qualification.

## Namespace and object model

Ownership follows the hierarchy **tenant → namespace → bucket → object key → version**. Two namespaces belonging to one tenant are separate security domains. The [scope types](crates/nv-stx-types/src/scope.rs) carry their ancestry, allowing the kernel to check ownership without another lookup. A shared filesystem can hold allocations for many namespaces while each segment belongs to one namespace.

An object key is a name within a bucket. The [key tests](crates/nv-stx-types/tests/ct_dm_04_object_key.rs) preserve repeated slashes, literal `%2F` and distinct Unicode normalisation forms. A slash can delimit a listing prefix without turning the key into a filesystem path.

The [metadata schema](schemas/records/md/publication.v1.proto) separates a name, its contents and the attempt that published them.

| Record | Meaning |
| --- | --- |
| `ObjectHead` | Identifies the current version of a key. Overwriting the object changes this reference. |
| `ObjectVersion` | Describes a particular generation, including its length, attributes and inline bytes or manifest reference. |
| `PublicationMarker` | Records the result of a publication attempt under its `CommitId`. A later change to the head can hide the version from a normal lookup. |

A [manifest](crates/nv-stx-format/src/manifest.rs) maps logical byte ranges to record identifiers. The record directory supplies the physical locations and expected verification data. This indirection lets maintenance move a record while preserving the identity of the object that refers to it.

Every write has an internal generation, even in an unversioned bucket. The [version lifecycle provider](services/nv-stx-storage/src/exec/versioning.rs) separately determines which versions and delete markers an S3 client can address.

### Metadata transactions and indexes

The [metadata provider](providers/cp-019-tikv-metadata/src/authority.rs) uses TiKV’s transactional key-value interface. It derives the key prefix from the verified namespace, checks the owner recorded in each value and compares revisions when committing an update. Sharing one TiKV deployment avoids running a separate database for every namespace.

A [LIST page](providers/cp-019-tikv-metadata/src/lb_adapter_list.rs) scans object heads in key order at one snapshot. Its continuation token binds the position to the bucket, principal, endpoint generation and query. The optional [content-type index](services/nv-stx-storage/src/exec/index_feed.rs) updates in the background from committed events, so it can lag behind a direct lookup by key.

## S3 request routing and admission

The [S3 adapter](providers/cp-021-s3/src/) parses HTTP framing, decodes the key and checks the request signature. The load balancer resolves the endpoint against the [signed catalogue](services/nv-stx-lb/src/pipeline/catalog_door.rs). The policy decision and the authenticated principal must agree with the requested namespace before the [kernel issues a request context](crates/nv-stx-kernel/src/authority.rs). Where Windows access controls apply, both the product policy and the [access control list](providers/cp-018-authz/src/compose.rs) must permit the operation.

The load balancer uses two interfaces to storage. The **metadata interface** resolves a version for HEAD or GET and serves [paginated listings](services/nv-stx-lb/src/pipeline/list.rs). HEAD can finish there. The **execution interface** carries a [worker-specific permission and the body stream](services/nv-stx-lb/src/pipeline/relay.rs) for PUT or GET.

[Routing](services/nv-stx-lb/src/membership.rs) excludes draining members from new writes. [Storage](services/nv-stx-storage/src/exec/membership.rs) independently checks its right to serve. This second check matters when a node has been replaced and the load balancer still holds an older membership view.

Three limits apply at different points in a write.

- **Bucket quota** limits logical usage. For a finite byte limit, the [quota protocol](crates/nv-stx-object-io/src/pipeline/quota.rs) reserves capacity and converts the reservation to usage on commit or releases it on cancellation.
- **Pool capacity** limits physical allocation. The [placement check](services/nv-stx-storage/src/exec/serve/placement.rs) can stop new writes while preserving room for repair and migration.
- **Transfer credits** limit memory in flight. Each [receive window](services/nv-stx-storage/src/windows.rs) has a leased buffer before storage grants the credit. A slow disk can therefore slow the sender without growing an unbounded queue.

## Record layout and data protection

### Object representation

With the [default engine limits](crates/nv-stx-object-io/src/pipeline/engine.rs), an eligible body of up to 16 KiB can live in the version row. Larger bodies normally use 4 MiB records. The engine’s inline manifest holds up to 16 record extents, covering 64 MiB at the default record size. Larger writes can stage sub-manifests before publishing the root.

For example, a plain 10 MiB upload of `reports/april` occupies three logical records of 4 MiB, 4 MiB and 2 MiB. Its manifest gives their order. The records may occupy different physical offsets. A 2 MiB range read beginning at offset 3 MiB needs the last 1 MiB of the first record and the first 1 MiB of the second.

The [XFS write lane](providers/cp-014-xfs-store/src/lane.rs) appends batches to segment files. It issues durability receipts only after a successful flush covers the end of the batch. Several writers can share a flush. If that flush fails, the lane discards the receipts and stops accepting appends.

### Optional transformations

Bucket policy selects the representation. A plain bucket needs no transformation provider. The architecture orders reuse, compression and encryption ahead of redundancy. The [current PUT implementation](services/nv-stx-storage/src/exec/route_put.rs) rejects some combinations, including compression with encryption and deduplication with either.

- [Deduplication](crates/nv-stx-object-io/src/pipeline/dedup.rs) uses a namespace-keyed fingerprint to find a same-bucket candidate. Storage verifies the existing bytes and pins the record against reclamation before reuse.
- [Compression](crates/nv-stx-object-io/src/pipeline/codec.rs) keeps the compressed representation only when it saves space. Each record identifies the representation actually used.
- [Encryption](services/nv-stx-storage/src/cp011.rs) seals each record with a single-use data key and stores the wrapped key with it. A reader must authenticate the record before releasing plaintext.

### Placement and redundancy

The machine that accepts an upload and the devices that retain it are separate choices. The [placement model](crates/nv-stx-topology/src/layout.rs) evaluates eligible pools and server failure domains. With three copies on two servers, losing one server can remove two copies at once. The model records this layout as below policy.

[Node-local erasure coding](services/nv-stx-storage/src/ec.rs) can divide a stripe into `k` data and `m` parity records on distinct pools when a layout and coding library are configured. It is off by default. Cluster erasure-coded writes remain disabled. The [cross-server copy path](services/nv-stx-storage/src/exec/cross_server.rs) can acknowledge bound copies only in tests and builds using `bed-config-source`. The placement model describes more configurations than the standard build can serve.

## Object operations

### PUT and publication

Consider a client creating the 10 MiB object `reports/april` with `If-None-Match: *`. The condition requires the key to be absent when the write takes effect. Another client can create it while the first upload is still in progress.

1. **Admit the request.** The load balancer assigns a generation. Storage checks the destination, reserves resources and accepts a stream for that generation.
2. **Stage the body.** The worker writes the three records, collects their receipts and builds the manifest. The records are durable at this point, but readers still resolve the previous head.
3. **Validate the candidate.** Storage compares the length and digest in the [final permit](schemas/rpc/v1/exec.proto) with its own observations. Required processing checks must succeed before publication.
4. **Publish the version.** The [publication transaction](crates/nv-stx-object-io/src/pipeline/publication.rs) reads the head for update, evaluates the condition and writes the new head, version, release state, manifest references and publication marker together.
5. **Acknowledge the write.** On this path storage confirms the generation and commit ID before the load balancer returns success.

If a competing create commits between the head read and the commit, the transaction conflicts. The next attempt reads the new head and fails the precondition. The [concurrent create test](crates/nv-stx-object-io/src/pipeline/publication_tests.rs#L2348-L2364) demonstrates why an admission check alone would be insufficient.

### GET and range reads

A [GET plan](crates/nv-stx-object-io/src/pipeline/get.rs) resolves the generation, release state, manifest and relevant directory entries at one metadata timestamp. The reader drops the snapshot before streaming. It checks each window against the expected record, decodes the stored representation and returns the requested bytes in order.

A concurrent overwrite can now publish a different head without changing which bytes the existing reader receives. This is also why reclamation must allow time for readers of the old generation to finish.

### Multipart uploads, copies and deletes

[Multipart upload](crates/nv-stx-object-io/src/pipeline/multipart.rs) stages parts independently. Completion validates the client’s ordered selection and publishes an assembled object. Aborting an upload releases unreferenced staging data for cleanup.

[CopyObject](services/nv-stx-lb/src/pipeline/copy.rs) authorises a source read and a destination write separately within the namespace. The destination gets a fresh generation under its own bucket policy. Copying into an encrypted bucket seals the destination records with that bucket’s keys. This implementation buffers the source and [limits copies to 256 MiB](services/nv-stx-lb/src/pipeline/copy.rs#L79). It refuses copies from an encrypted source to an unencrypted destination.

[DELETE](crates/nv-stx-object-io/src/pipeline/delete.rs) checks the selected generation. An unversioned delete clears the current reference. In a versioned bucket, deleting the current name can create a delete marker while earlier versions remain addressable. Removing a particular version is a separate operation.

## Concurrency and recovery

### Writer coordination and retention

Three mechanisms protect different resources. A [writer lock](crates/nv-stx-locks/src/writer.rs) lets a holder coordinate changes to a key. A fencing counter prevents an earlier holder from resuming writes after ownership changes. A [member lease](services/nv-stx-storage/src/exec/writer_lease.rs) limits the authority of a storage instance. [Retention](crates/nv-stx-object-io/src/pipeline/retention.rs) and [legal holds](crates/nv-stx-object-io/src/pipeline/legal_hold.rs) protect an existing version against destructive changes, including changes requested by a writer with a valid lock.

### Publication and acknowledgement order

```text
Ordinary write
    Flush records ──► Publish head and marker ──► Return success

Eligible one-sync write
    Flush records and recovery metadata ──► Return success ──► Publish
                                                           │
                                                   Crash before publish
                                                           │
                                                   Replay if still owed
```

**Ordinary write.** A database reply can be lost after commit. Reading the current head is insufficient because a later writer may already have replaced it. [Reconciliation](crates/nv-stx-object-io/src/pipeline/reconcile.rs) checks the original commit marker. If the sole publisher has yet to answer and finds no marker, it can try to record abandonment conditionally. The original commit competes for the same marker. If neither outcome can be established by the deadline, the result remains unknown.

**One-sync write.** An eligible write can persist its recovery information in the same flush as its records. Once the service answers, a missing marker can mean publication is still owed. The [local read barrier](services/nv-stx-storage/src/exec/bench_ack.rs) orders subsequent operations on that key behind earlier acknowledged writes. [Restart replay](services/nv-stx-storage/src/exec/bench_replay.rs) checks the marker and generation order so it can finish outstanding work without resurrecting a later deletion.

The [runtime defaults](services/nv-stx-storage/src/config.rs#L917-L947) enable one-sync for [eligible requests](services/nv-stx-storage/src/exec/put.rs#L3276-L3338). In the standard build, the [membership check](services/nv-stx-storage/src/exec/bench_ack.rs#L1002-L1015) also requires a single member capable of acknowledging writes. Conditional one-sync is off by default, so the create above follows the ordinary path.

The [storage walkthrough](docs/storage-path.md) also identifies a benchmark-only mode that omits the recovery information and can lose acknowledged writes. The default and generic builds exclude that mode.

## Repair, reclamation and backup

**Media repair** preserves a live version. The [background scrubber](services/nv-stx-storage/src/exec/serve/scrub.rs) verifies sealed segments under a configured byte budget. With sufficient redundancy, [repair](crates/nv-stx-object-io/src/pipeline/repair.rs) can reconstruct a damaged record and conditionally update its location. A damaged sole copy stays reported and held.

**Reclamation** removes unreachable data. The transaction that supersedes or removes a version also records a [cleanup event](crates/nv-stx-object-io/src/pipeline/gc_handoff.rs) in a durable queue called the outbox. A [background consumer](services/nv-stx-storage/src/exec/reclaim.rs) checks references and retirement delays before freeing or compacting a segment. A retired file may remain allocated for reuse.

**Metadata maintenance** has a separate failure model. Before a rolling restart, the [quorum check](crates/nv-stx-topology/src/meta_quorum.rs) evaluates whether PD and TiKV can retain a majority with that member offline. If the remaining replicas cannot be established, the check treats the restart as unsafe.

**Backup** preserves a recoverable namespace outside the live object path. Storage opens a checkpoint at a consistent metadata boundary. The [backup provider](providers/cp-005-backup/src/) assembles the checkpoint and the [kernel](crates/nv-stx-kernel/src/protection/recovery.rs) checks its acceptance conditions. The [current protocol](services/nv-stx-storage/src/recovery_methods.rs) supports full checkpoints. The [restore handler](providers/cp-005-backup/src/restores.rs) reserves arbitrary point-in-time selection, bucket-only restores and unsealed restores for future work.

## Service identity and key management

A valid S3 signature authenticates a client request. Internal communication also requires the receiving service to establish which process is calling and which operations its role may perform. For example, a [peer write](services/nv-stx-storage/src/exec/peer_stage.rs) requires a storage peer and a permission bound to the destination, allocation, commit and placement generation.

The verifier separates the signer from a [keyless worker](services/nv-stx-verifier/src/worker.rs) that evaluates evidence against a single-use challenge. The [revocation journal](services/nv-stx-verifier/src/journal/) survives restarts. The development evidence format is confined to development trust domains. Hardware admission requires separate qualification.

The [key service](services/nv-stx-kms/src/) manages key custody independently of the data workers. The [storage client](services/nv-stx-storage/src/kms.rs) presents its role identity and admission evidence. If it cannot obtain the required lease, operations that depend on that key fail. Storage cannot silently substitute an unencrypted representation.

## Administration and observability

The [management design](PLANS/architecture/ADMIN-MANAGEMENT-API.md) keeps node login, package management and recovery available on an empty installation. A node can be manageable before it has storage providers, an enrolled pool or a working metadata quorum. The load balancer reports [S3 readiness per pool](services/nv-stx-lb/src/readiness.rs).

The console and [command-line client](tools/nv-stxctl/) use the [management API](schemas/openapi/nv-stx-management.v1.openapi.json). The [route registry](schemas/openapi/route-registry.v1.json) associates each operation with an authority, handler, retry policy and audit code. A local administrator can manage a node. A [namespace search](services/nv-stx-agent/src/mgmt/broker_dispatch.rs) also requires a verified cluster principal with membership in that namespace. Storage executes the query on the principal’s behalf.

For [retryable node changes](services/nv-stx-agent/src/mgmt/idempotency.rs), the agent commits the state change, retry record and audit entry behind one journal flush. A retry after a lost reply can recover the original result. A separate [operation record](services/nv-stx-agent/src/mgmt/operations.rs) tracks the progress of long-running work.

The system records operational activity in three forms.

- **Monitoring** uses [metrics and traces](crates/nv-stx-telemetry/) to locate delays. The [rack collector](providers/cp-020-rack-telemetry/) tracks traffic and the exporter buffers metrics during outages.
- **Audit records** link actions to changes in system state. The [storage service](services/nv-stx-storage/src/exec/audit_sealer.rs) seals records for delivery with separate acknowledgement rules.
- **Usage accounting** records [meter checkpoints](services/nv-stx-storage/src/meter_log.rs) from assigned producers. The [billing provider](providers/cp-023-admin/src/billing/) handles ledger intake, interval close, reconciliation and invoices.

## Performance goals

The [performance plan](PLANS/architecture/MVP-ARCHITECTURE.md?plain=1#L1210-L1266) counts acknowledged durable logical bytes per second for writes and verified logical bytes delivered to the client for reads. The comparison must hold the workload, redundancy, compression and encryption policies constant. A device benchmark alone leaves out the cost of authorisation, hashing, metadata and the client connection.

| Goal | Acceptance criterion | Evidence in this repository |
| --- | --- | --- |
| Large-object throughput | [At least 95% of line rate](crates/nv-stx-auth/examples/auth-cost.rs#L18-L23), about 11.9 GB/s for 100 Gbit/s | The local channel experiment exceeds that rate with 16 channels. End-to-end S3 at that rate remains unverified. |
| Pipeline efficiency | Reach at least 80% of the independently measured slowest stage under the same policy | The worker experiments identify bottlenecks. A complete set of matching stage measurements is still needed. |
| Indexed listing and search | Provisional 99th-percentile latency (p99) below 100 ms for a 1,000-result indexed LIST page and a selective indexed query on NVMe at stated concurrency | The plan calls for at least 10 million real object records, with cold-cache and restrictive access policies measured separately. These results remain open. |
| Plugin dispatch | [At most 1 µs added p99](PLANS/architecture/seams/SEAM-16-plugin-extension.md?plain=1#L3613-L3617) for an empty plan with 16 request threads on BlueField-3, with no heap allocation on a cache hit | The x86 cache measurements below explain the implementation choice. BlueField-3 timing remains open. |

## Benchmarks and research results

### Throughput and concurrency

These are recorded development experiments from November 2026. Each row compares configurations within one experiment. Hardware, workload and build differ between rows. MiB/s uses binary units. The local transport experiment reports decimal GB/s.

| Workload and test conditions | Measured result | Design implication |
| --- | --- | --- |
| [64 MiB PUT](services/nv-stx-lb/src/pipeline/md5x.rs#L253-L261), concurrency 32, four drives on an i4i.16xlarge, load balancer pinned to 16 CPUs | **990 → 3,041 → 4,359 MiB/s** with 1, 4 and 8 hashing workers | A single worker computing object ETags saturated a CPU core. Increasing the hashing pool let the write path use more of the available disk bandwidth. |
| [64 MiB cold GET](services/nv-stx-storage/src/pools.rs#L85-L94), concurrency 32, four interleaved rounds | Mean **415 → 598 → 599 MiB/s** with 2, 8 and 16 read workers | Most of the gain came from the first increase in read concurrency. |
| [64 KiB one-sync PUT](providers/cp-014-xfs-store/src/store.rs#L146-L150), concurrency 32, x86 with ext4 on EBS | **2,041 objects/s** with one lane and **3,309 objects/s** with four. Four lanes gave 24 ms p99, eight gave 56 ms and sixteen gave 90 ms. | Additional lanes increased tail latency without improving throughput over four. |
| [64 MiB hot GET](services/nv-stx-lb/src/serve.rs#L456-L460), one stream over a persistent connection | **369 → 406 MiB/s**. The median gap between requests fell from 40.6 to 0.3 ms. | Setting `TCP_NODELAY` reduced the delay at the end of each response. |
| [Local interprocess transfer](PLANS/architecture/seams/SEAM-09-data-transport.md?plain=1#L1657), generic EC2 hosts | **3.2–11.9 GB/s** over one shared socket and **68–86 GB/s** across 16 channels | Separate channels removed contention within a host. This test excludes the client network and durable object writes. |

### Plugin dispatch

An early implementation put all lookups of empty plans behind one lock. It exceeded the 1 µs budget at four concurrent threads on the x86-64 build machine. Sharing a reference-counted plan moved that limit to 16 threads. Returning an empty value from a per-thread cache removed the shared write.

In [two runs with release optimisation](PLANS/architecture/seams/SEAM-16-plugin-extension.md?plain=1#L4109), the cache lookup measured **23–40 ns p99** across the tested thread counts from 1 to 64. The [harness](crates/nv-stx-extension/examples/hook_overhead.rs) measures per-call averages over batches of 1,000 calls and takes the percentile of those averages. The [allocation test](crates/nv-stx-extension/tests/ct_ext_43_empty_plan_alloc.rs) separately checks 10,000 cached lookups. Neither measurement includes a worker invocation.

### Metadata publication

The [research paper](docs/research/nv-stx.md) analyses experiments from 6–13 November 2026. The main series used one x86 host, local TiKV and PD, and an ext4 volume backed by gp3. Warp sent single-stream 1 MiB PUTs, then 64 KiB PUTs at concurrency 32, then repeated the first workload.

![Mean server time for baseline and asynchronous commit before and after the small-write workload](docs/research/publication-time.svg)

| Instrumented baseline | Fresh | After small writes | Change |
| --- | ---: | ---: | ---: |
| Completed objects per second | 55.00 | 42.03 | −23.6% |
| Mean server time | 17.673 ms | 23.267 ms | +5.594 ms |
| Mean body phase | 7.212 ms | 7.071 ms | −0.141 ms |
| Mean metadata publication | 6.209 ms | 11.789 ms | +5.580 ms |

Nearly all the increase in mean request time appeared in publication. A separate instrumented run showed how a TiKV region boundary inside the set of keys written by a transaction could change the commit protocol. The asynchronous-commit build reduced the measured publication penalty from **5.580 ms to 1.533 ms**. The runs had different region layouts and the lock timestamp also changed, so the experiment cannot attribute the full difference to asynchronous commit.

TiKV asynchronous commit changes how the database commits a transaction. One-sync changes when the storage service answers the client. The [paper](docs/research/nv-stx.md#what-asynchronous-commit-changed) also records a negative result from batching data flushes, which produced no material throughput gain in that trial.

### Recovery and space reclamation

The [Arm/XFS restart series](docs/research/nv-stx-restarts.csv) recorded **53 abrupt restarts**, 11,376 acknowledged PUTs, 150 completed multipart writes and 1,635 acknowledged deletes. The final checks recorded no failed keys and the workload received 40 HTTP 503 responses. All 53 starts scanned zero outstanding segments. The reported 62–69 ms to data readiness therefore leaves the cost of replaying outstanding publications unmeasured. The tests interrupted the host while the backing storage retained acknowledged writes.

A separate process-interruption series found four initial cases that failed the HTTP criterion despite correct final contents. In an overwrite and cancellation trial, live blocks fell from 192,712 to zero while segment files still occupied 188,664 blocks. The [corrected analysis](docs/research/nv-stx.md#correct-reads-can-coexist-with-retained-storage) measures live records and blocks returned to the filesystem separately.

## Verification and source guide

From the repository root, use Python 3.9 or later and the [pinned Rust 1.98.1 toolchain](rust-toolchain.toml). The first command recalculates the publication and restart results from the [PUT windows](docs/research/nv-stx-put.csv) and [restart ledger](docs/research/nv-stx-restarts.csv). The Rust commands inspect the workspace and exercise the portable domain, admission and provider interface tests.

```sh
python3 -I -B -S docs/research/check_results.py
cargo metadata --locked --no-deps --format-version 1
cargo test --locked -p nv-stx-types -p nv-stx-admission -p nv-stx-provider-abi
```

The portable run on Apple silicon passed **320 tests**, including documentation tests. The [verification guide](docs/verification.md) covers individual tests, Linux publication and reconciliation checks, external hardware requirements and the retained source history. The historical benchmarks require their original workload and hardware configurations.

The [workspace](Cargo.toml) has 89 members across 51 library crates, 26 providers, six service packages, five tools and one scenario package. [Plugins](plugins/) and [fuzzing](fuzz/) use separate workspaces.

| Reference | Contents |
| --- | --- |
| [Architecture plan](PLANS/architecture/MVP-ARCHITECTURE.md) · [26 design contracts](PLANS/architecture/seams/README.md#3-registry) · [Change records](PLANS/architecture/seams/changelog/) | Original design decisions, invariants, alternatives and test identifiers. Each contract is called a *seam* in the source. |
| [Service architecture](docs/architecture.md) · [Object I/O walkthrough](docs/storage-path.md) | Process boundaries, management dispatch, publication transactions and replay, with links to the relevant source and tests. |
| [API coverage](PLANS/architecture/API-COVERAGE.md) · [Schemas](schemas/) · [Scenarios](tests/) | Planned interfaces, versioned records, protocol definitions, compatibility fixtures and integration tests. |
| [Plugin development plan](PLANS/architecture/PLUGIN-DEVELOPMENT-ENVIRONMENT.md) · [Tools](tools/) · [Packaging](packaging/README.md) | Development workflow, command-line utilities, build checks and deployment units. |
| [Research paper and references](docs/research/nv-stx.md#evidence-and-references) | Measurement methods, source records, caveats and follow-up experiments. |

## Licence and attribution

Rob Linton maintains this research implementation. The [MIT licence](LICENSE) covers first-party software and accompanying software documentation. [Third-party notices](THIRD_PARTY.md) identify upstream code, schemas and fixtures. Research sources and quotations retain their original attribution. The [security notes](SECURITY.md) describe the limits of the test credentials, fixtures and deployment examples.
