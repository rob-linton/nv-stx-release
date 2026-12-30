# nv-stx

**Object storage research in Rust · Rob Linton**

[Research paper](docs/research/nv-stx.md) · [Follow a PUT](docs/storage-path.md) · [Service architecture](docs/architecture.md) · [Run the checks](#run-the-checks) · [26 design contracts](PLANS/architecture/seams/README.md)

A client uploads an object. The storage device flushes the bytes, the metadata service changes what readers can see, and the client receives a successful response. **What happens if the machine stops between those events?**

nv-stx is a research implementation of an S3 object store. It separates the path that stores the bytes from the transaction that publishes a version. That separation makes two questions measurable. How much does it cost to publish an object once its data is durable? What must survive a crash if the service answers before publication?

The repository includes the Rust implementation, XFS and TiKV providers, protocol definitions, conformance fixtures, design decisions and a retrospective study of the November 2026 experiments. The hardware integrations and deployment material have different prerequisites from the portable tests below. Treat the system as research software.

## Choose a starting point

| Question | Where to start | What to look for |
| --- | --- | --- |
| Why did a single stream of writes slow down after a burst of smaller writes? | [When is an object written?](docs/research/nv-stx.md) | Phase measurements, a region split, an asynchronous commit comparison and an unsuccessful attempt to batch flushes. |
| A client lost its reply. Can it discover whether that particular write succeeded? | [A PUT, a lost reply and a restart](docs/storage-path.md) | The distinction between a key, a generation and a publication attempt. |
| Which process owns a request, a session or a buffer? | [Service boundaries and extension points](docs/architecture.md) | Six processes, provider selection, worker isolation and the lifetime of native allocations. |
| What behaviour can I check on a laptop? | [Run the checks](#run-the-checks) | Byte-exact object names, quota reservations, binary layout and the arithmetic behind the paper. |
| How do I find the design decision behind a test? | [Contract index](PLANS/architecture/seams/README.md) | Invariants, decision records, change histories and test identifiers. |

## Architecture

The diagram follows the relayed object path. The load balancer maintains sessions to storage. The storage executor coordinates record placement and metadata publication. The agent, console, verifier and key service have separate responsibilities and lifetimes.

```mermaid
flowchart LR
    client["S3 client"] --> lb["Load balancer"]
    lb -->|"selected storage session"| storage["Storage executor"]
    storage -->|"append records"| xfs["XFS provider"]
    xfs -->|"flush receipt"| storage
    storage -->|"publish head, version and marker"| meta["TiKV provider"]
    meta --> kv[("TiKV")]
    console["Console"] --> agent["Node agent"]
    agent -->|"management requests"| storage
    agent -.->|"admission evidence"| verifier["Verifier"]
    storage -.->|"key service client"| kms["Key service"]
```

Solid arrows follow request or data flow. Dotted arrows indicate supporting services. The diagram omits peer traffic, workers, device-specific transports and the details of service startup. The [architecture guide](docs/architecture.md#six-services) links each role to its implementation and explains the pilot configuration.

| Boundary | Implementation | Responsibility |
| --- | --- | --- |
| Request admission | [S3 provider](providers/cp-021-s3/) · [load balancer](services/nv-stx-lb/src/) · [admission](crates/nv-stx-admission/) | Decode the operation, apply request limits and select a storage session. |
| Execution | [Storage service](services/nv-stx-storage/src/exec/) · [object I/O pipeline](crates/nv-stx-object-io/src/pipeline/) | Coordinate data movement, publication, read planning and recovery. |
| Stored bytes | [Storage contracts](crates/nv-stx-encoded-store/) · [XFS write lane](providers/cp-014-xfs-store/src/lane.rs) | Place records in segments and establish which bytes a completed flush covers. |
| Published state | [Metadata contracts](crates/nv-stx-metadata/) · [TiKV implementation](providers/cp-019-tikv-metadata/) · [record schema](schemas/records/md/publication.v1.proto) | Resolve a consistent version and install a new head under a transaction. |
| Administration | [Agent](services/nv-stx-agent/) · [console](services/nv-stx-console/) · [management API](schemas/openapi/nv-stx-management.v1.openapi.json) | Manage roles, sessions, devices and cluster operations. See the [dispatch example](docs/architecture.md#following-a-management-request) for where authorisation occurs. |
| Service trust | [Verifier](services/nv-stx-verifier/) · [key service](services/nv-stx-kms/) | Evaluate admission evidence and manage key leases under separate service identities. |
| Extensions | [Provider ABI](crates/nv-stx-provider-abi/) · [plugin SDK](crates/nv-stx-plugin-sdk/) · [native code](native/) | Define how data and control cross extension boundaries. Some paths require Linux and specific devices. |

## Follow a write through a failure

Suppose `reports/april` is absent. A client creates it with `If-None-Match: *`. In the reviewed configuration, this conditional write takes the ordinary publication path.

1. **Write the records.** The [write lane](providers/cp-014-xfs-store/src/lane.rs#L977-L1005) appends a batch and waits for a flush covering its end. A flush receipt establishes data durability. Readers still resolve the previous head.
2. **Check the condition where it can race.** The [publication transaction](crates/nv-stx-object-io/src/pipeline/publication.rs#L2691-L2729) reads the head and proposed version for update. A competing create can win while the body is in flight. The [test for this race](crates/nv-stx-object-io/src/pipeline/publication_tests.rs#L2348-L2364) shows why checking only at admission would be insufficient.
3. **Publish a generation.** The transaction installs the head, version and publication marker. The marker identifies the particular attempt. A reader can pin a generation and stream its records after releasing the metadata snapshot.
4. **Resolve an uncertain result.** If the database commits but the reply is lost, a later overwrite can hide that result from a simple lookup of the current head. [Reconciliation](crates/nv-stx-object-io/src/pipeline/reconcile.rs#L315-L390) checks the marker. Under the ordinary path, an unanswered sole publisher can try to abandon an uncommitted candidate with a conditional write. A race with the original transaction has to be resolved before disposal.
5. **Recover the space.** The [handoff](crates/nv-stx-object-io/src/pipeline/gc_handoff.rs) records the reclamation obligation. A later worker can retire eligible records. Segment recycling means an empty live directory and physical space returned to the filesystem are different observations.

### What changes with an early reply?

The [one-sync path](services/nv-stx-storage/src/exec/bench_ack.rs) makes the recovery information durable in the same flush as the data for eligible writes. A successful response can then precede the metadata transaction. In this case an absent marker can mean **publication is still owed**. Readers must respect the pending write, and [restart replay](services/nv-stx-storage/src/exec/bench_replay.rs) must complete the obligation.

The [runtime defaults](services/nv-stx-storage/src/config.rs#L917-L947) and [per-request eligibility checks](services/nv-stx-storage/src/exec/put.rs#L3276-L3338) determine which path is taken. The design contract describes the ordinary rule and the proposed exception separately. The code also contains a benchmark-only early response mode without a durable recovery record. Results for those paths must be interpreted separately.

## What the measurements show

The [technical paper](docs/research/nv-stx.md) analyses recorded experiments from 6–13 November 2026 against a later implementation snapshot. The main experiment used one x86 host, local TiKV and PD, and an ext4 volume backed by gp3. Warp sent single-stream 1 MiB PUTs, then 64 KiB PUTs at concurrency 32, then repeated the first workload.

![Mean server time for baseline and asynchronous commit before and after the small-write workload](docs/research/publication-time.svg)

| Instrumented baseline | Fresh | After small writes | Change |
| --- | ---: | ---: | ---: |
| Completed objects per second | 55.00 | 42.03 | −23.6% |
| Mean server time | 17.673 ms | 23.267 ms | +5.594 ms |
| Mean body phase | 7.212 ms | 7.071 ms | −0.141 ms |
| Mean metadata publication | 6.209 ms | 11.789 ms | +5.580 ms |

Nearly all the increase in mean request time appeared in publication. Five minutes of idle time did little to change the result. A separate instrumented run showed how a region boundary inside the write set could change the commit protocol. The asynchronous-commit comparison reduced the measured penalty from 5.580 ms to 1.533 ms. The runs had different placement histories, so the paper reports the comparison and the remaining uncertainty together.

**Recovery evidence.** A separate Arm/XFS series recorded 53 abrupt restarts, 11,376 acknowledged PUTs, 150 completed multipart writes and 1,635 acknowledged deletes. The final checks recorded no failed keys. There were 40 HTTP 503 responses. Every restart scanned zero outstanding segments, leaving recovery time with an unpublished tail unmeasured. In a different set of process interruptions, four initial cases failed the HTTP criterion despite correct final contents.

**Reclamation evidence.** In one overwrite and cancellation trial, live blocks fell from 192,712 to zero. Segment files still occupied 188,664 blocks. The [corrected measurement and restart trials](docs/research/nv-stx.md#correct-reads-can-coexist-with-retained-storage) explain why a test for disappearance from the live directory was too weak.

[PUT measurements](docs/research/nv-stx-put.csv) · [Restart groups](docs/research/nv-stx-restarts.csv) · [Method, limits and references](docs/research/nv-stx.md#evidence-and-references)

## Run the checks

### Recalculate the published numbers

From the repository root, run the following with Python 3.9 or later. It reads the two accompanying CSV files using only the standard library.

```sh
python3 -I -B -S docs/research/check_results.py
```

The [script](docs/research/check_results.py) checks the 13 client windows and nine restart groups. It prints each change in throughput, the latency breakdown and the restart totals. This checks the published arithmetic. Repeating the original experiments would also require the original build, device and workload configuration.

### Exercise the portable Rust code

Use [Rust 1.98.1](rust-toolchain.toml) and Cargo from the repository root. If a system installation overrides the pin, [select the compiler and Cargo together](docs/verification.md#selecting-the-pinned-compiler). Cargo may download registry dependencies on the first run. These tests need no storage cluster, cloud account, attached accelerator or signing credentials.

```sh
cargo metadata --locked --no-deps --format-version 1
cargo test --locked -p nv-stx-types --test ct_dm_04_object_key
cargo test --locked -p nv-stx-admission --test ct_adm_04_escrow_interleavings
cargo test --locked -p nv-stx-provider-abi --test ct_ext_93_rust_layout
```

- [Object names](crates/nv-stx-types/tests/ct_dm_04_object_key.rs) preserve repeated slashes, literal `%2F` and distinct Unicode normalisation forms within the byte limit.
- [Escrow interleavings](crates/nv-stx-admission/tests/ct_adm_04_escrow_interleavings.rs) exercise quota reservations under different orderings of reserve, commit and release.
- [Provider layout](crates/nv-stx-provider-abi/tests/ct_ext_93_rust_layout.rs) compares Rust representation details with the recorded interface layout.

For the wider portable check, run all three packages together.

```sh
cargo test --locked -p nv-stx-types -p nv-stx-admission -p nv-stx-provider-abi
```

The preparation run on Apple silicon with Rust 1.98.1 passed **320 tests**, including documentation tests. The [Linux publication tests](docs/verification.md#object-publication-on-linux) exercise the race and lost replies described above. The [verification guide](docs/verification.md) records the scope, dependencies and hardware exclusions. The workspace also contains deployment tooling and privileged integration tests. Use a dedicated test environment for those paths.

## Navigate the source

The [workspace manifest](Cargo.toml) has **89 members** across 51 library crates, 26 providers, six service packages, five tools and one scenario package. Plugins and fuzzing have separate workspace boundaries.

| Directory | Reading guide |
| --- | --- |
| [crates](crates/) | Shared types, wire formats, contracts, object execution, runtime and SDKs. Begin with the [domain model](PLANS/architecture/seams/SEAM-02-domain-model.md). |
| [services](services/) | Process entry points and runtime coordination. The [service guide](docs/architecture.md) follows a management request into storage. |
| [providers](providers/) | Implementations of the storage, metadata, placement, repair and extension contracts. The [extension guide](docs/architecture.md#how-an-extension-gets-called) compares execution models. |
| [schemas](schemas/) | Records, protocols, management routes, error taxonomy and compatibility fixtures. Compare the [route registry](schemas/openapi/route-registry.v1.json) with the [OpenAPI description](schemas/openapi/nv-stx-management.v1.openapi.json). |
| [tools](tools/) | Control client, build checks, plugin tooling and fixture generators. |
| [tests](tests/) | Scenario harnesses and retained fixtures. Some scenarios need external infrastructure and private recordings. |
| [PLANS/architecture](PLANS/architecture/) | Original technical analysis, [architecture specification](PLANS/architecture/MVP-ARCHITECTURE.md), [contracts](PLANS/architecture/seams/README.md) and their [change records](PLANS/architecture/seams/changelog/). |

The project calls a boundary that components must agree on a **seam**. A document such as [SEAM-05](PLANS/architecture/seams/SEAM-05-object-io-protocol.md) records invariants, unresolved questions and tests for that boundary. Search a test identifier or invariant across the source to connect the design with executable behaviour.

```sh
git grep -n 'INV-IO-01' -- PLANS/architecture/seams crates services
git grep -n 'CT-DM-04' -- crates/nv-stx-types
```

## Research scope and licence

Rob Linton maintains this research implementation. The [history and verification notes](docs/verification.md) describe what was retained and how to interpret earlier revisions. The [safety notes](SECURITY.md) cover private inputs, test fixtures and deployment boundaries.

The [MIT licence](LICENSE) applies to first-party software and its accompanying software documentation. [Third-party notices](THIRD_PARTY.md) identify upstream code, schemas and fixtures. Research sources and quoted material retain their original attribution.
