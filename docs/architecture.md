# Service boundaries and extension points

[Project overview](../README.md) · [Architecture specification](../PLANS/architecture/MVP-ARCHITECTURE.md) · [Contract index](../PLANS/architecture/seams/README.md) · [Developer checks](#developer-checks)

Three questions help when reading nv-stx. Which process accepts the request? Which component can authorise the action? Which component owns the resources until the action has finished? The answers often involve different crates.

For example, a management client can ask the agent to search a namespace. The agent checks a cluster session. The search goes to a metadata broker in storage, where the caller’s namespace membership matters. Giving the agent a route for search does not give it a TiKV client.

## How to read the evidence

The project calls a contract between components a **seam**. The [26 specifications](../PLANS/architecture/seams/) identify invariants (`INV-…`), design decisions (`OD-…`) and contract tests (`CT-…`). The names carry into source comments, fixture directories and test filenames. Start with the specification for the intended behaviour, then check the manifest, caller and implementation for the build you care about. Some module introductions still describe an earlier skeleton.

The examples below trace the checked-in source. A Cargo dependency declares what a build can link. A runtime setting, installed artifact or admission decision can still prevent its use. A test source identifies a check and its assumptions. Execution results require a separate run against a specific revision, target and feature set.

## Six services

The [workspace](../Cargo.toml) defines six service packages. A node can run a subset of these roles. The [packaging tree](../packaging/README.md) also describes helper processes, units and socket activation. Those have their own lifetimes.

| Process | Responsibility | Source to inspect |
|---|---|---|
| `nv-stx-agent` | Preflight the node, host management, and supervise installed roles and provider processes. | [Startup](../services/nv-stx-agent/src/lifecycle/serve.rs) · [Provider selection](../services/nv-stx-agent/src/mgmt/providers.rs) |
| `nv-stx-lb` | Accept S3 traffic, track storage sessions and select destinations. A distinct readiness listener reports per-pool readiness. | [Listener](../services/nv-stx-lb/src/serve.rs) · [Session supervision](../services/nv-stx-lb/src/supervise.rs) · [Readiness](../services/nv-stx-lb/src/readiness.rs) |
| `nv-stx-storage` | Host object execution, the metadata adapter, the local management broker and worker slots. | [Product start](../services/nv-stx-storage/src/product_start.rs) · [Metadata host](../services/nv-stx-storage/src/product_meta.rs) · [Workers](../services/nv-stx-storage/src/workers.rs) |
| `nv-stx-verifier` | Evaluate admission evidence. The signer hands a consumed challenge to a keyless worker. The journal retains revocation-feed entries across restarts. | [Worker](../services/nv-stx-verifier/src/worker.rs) · [Journal](../services/nv-stx-verifier/src/journal/) |
| `nv-stx-kms` | Serve key leases and coordinate member unseal. The local development service and peer protocol have different entry points. | [Local service](../services/nv-stx-kms/src/serve.rs) · [Supervisor](../services/nv-stx-kms/src/supervisor.rs) · [Peers](../services/nv-stx-kms/src/peer.rs) |
| `nv-stx-console` | Own the console login realm, device enrolment and console state. The console reuses the journal framing with its own record types. | [API](../services/nv-stx-console/src/api.rs) · [Store](../services/nv-stx-console/src/store.rs) · [Custody](../services/nv-stx-console/src/custody.rs) |

[Service runtime](../crates/nv-stx-runtime/src/service.rs) centralises Tokio runtime construction and stop signals. The [kernel crate](../crates/nv-stx-kernel/src/lib.rs) is a Rust library linked into its callers. Its [authority module](../crates/nv-stx-kernel/src/authority.rs) derives a `RequestContext` from an authenticated namespace authority. A request naming a different namespace fails that check. The [buffer broker](../crates/nv-stx-kernel/src/resources/buffers/mod.rs) gives the data services a common place to account for host memory.

### Where routing ends

The load balancer [reads cluster membership](../services/nv-stx-lb/src/membership.rs) for routing. It withholds new writes from draining members and tracks instance generations. Storage makes an independent [serving decision](../services/nv-stx-storage/src/exec/membership.rs). A balancer can have an out-of-date view when a node is being replaced.

Look at the [product membership tests](../services/nv-stx-storage/src/exec/membership_product_tests.rs) alongside that implementation. The product join path requires an existing entry. The test-bed path can seed the first record from configured holders. This distinction matters when reproducing a join on an empty store.

A separate [pilot exception](../services/nv-stx-storage/src/node_mode.rs) fixes the startup node mode to the production policy at development epoch 1. The module documents the planned handoff from the supervisor. Its constant is a concrete example of where the [deployment contract](../PLANS/architecture/seams/SEAM-19-deployment-runtime.md) and the pilot differ.

## Following a management request

The [route registry](../schemas/openapi/route-registry.v1.json) records the HTTP method, path template, allowed authorities, dispatch class, action, idempotency, audit code and schemas together. Its 178 rows include three reserved entries. The [management OpenAPI document](../schemas/openapi/nv-stx-management.v1.openapi.json) describes 163 operations on 141 paths. These counts describe different artifacts. To check a particular operation, follow the route through the [generated Rust table](../crates/nv-stx-mgmt-api/src/generated/routes.rs) and the actual handler. The [development API](../schemas/openapi/nv-stx-dev.v1.openapi.json) has a separate description.

### Search through the metadata broker

1. Find `search.query` in the registry. `POST /v1/search` requires cluster authority and dispatches to metadata. The same registry allows login at both node and cluster authority.
2. Read the [agent’s metadata dispatch](../services/nv-stx-agent/src/mgmt/broker_dispatch.rs). The forwarded principal needs active membership in the namespace. A local node administrator session alone is insufficient.
3. Follow [`storage.broker.local`](../services/nv-stx-storage/src/broker.rs) to the [CP-019 TiKV provider](../providers/cp-019-tikv-metadata/src/). The socket speaks broker protocol v1. This is distinct from the load balancer’s [META client](../services/nv-stx-lb/src/meta.rs).

Other routes have different owners. For a product administration route, [cluster dispatch](../services/nv-stx-agent/src/mgmt/cluster_dispatch.rs) sends the verified request to [CP-023](../providers/cp-023-admin/src/provider.rs) over `nvpv/1`. When the handler needs `metadata.dispatch`, the agent relays that call to storage over the [supervisor channel](../crates/nv-stx-mgmt-api/src/scc.rs). The [wire schema](../schemas/rpc/mgmt/v1/service-control.proto) and [message fixtures](../schemas/rpc/fixtures/mgmt-scc/v1/) make this boundary independently inspectable.

### What happens if the client retries?

For node-authority mutations, the [idempotency helper](../services/nv-stx-agent/src/mgmt/idempotency.rs) binds the key to the authority, actor, operation, target, exact `If-Match` and body digest. A committed change batches its state, idempotency and audit records behind one `fdatasync`. The helper rechecks for a concurrent commit under the journal lock. A restart can therefore answer a retry from the committed journal while the binding is retained.

Compare the [binding tests](../services/nv-stx-agent/src/mgmt/idempotency/tests.rs) with [long-running operations](../services/nv-stx-agent/src/mgmt/operations.rs). Idempotency records answer whether a mutation already committed. An operation record tells a client how far the accepted work has progressed.

## How an extension gets called

[SEAM-16](../PLANS/architecture/seams/SEAM-16-plugin-extension.md) uses a common catalogue across several execution models. A component number like `CP-012` identifies a responsibility. Check how the host invokes that component before making assumptions about isolation or replacement.

| Execution model | Concrete implementation | Boundary to inspect |
|---|---|---|
| Linked provider | [CP-021 S3](../providers/cp-021-s3/) in the load balancer, [CP-014 XFS](../providers/cp-014-xfs-store/) and [CP-019 metadata](../providers/cp-019-tikv-metadata/) in storage | Cargo features select dependencies at compile time. Calls run in the host process. |
| Provider process | [CP-023 administration](../providers/cp-023-admin/) and [CP-005 backup](../providers/cp-005-backup/) | The [activation code](../crates/nv-stx-provider-sdk/src/activation.rs) accepts a systemd socket. The [provider session](../crates/nv-stx-provider-sdk/src/nvpv.rs) checks peer credentials and speaks `nvpv/1`. |
| Provider library | [CP-012 erasure coding](../providers/cp-012-ec/src/cabi_export.rs) | A separately built shared library crosses a [versioned C ABI](../schemas/ffi/ext-provider-abi.v1.h) in the storage process. The caller lends buffers to the provider. |
| Plugin worker | [CP-007 metadata validator](../plugins/cp-007-validator/src/main.rs) | A separately supervised worker returns a hook decision over [`nvwk/1`](../crates/nv-stx-extension/src/rpc.rs). The host decides how that result affects the operation. |

Two details make these boundaries easier to review.

**A library can be optional even when its loader is compiled.** In the [storage manifest](../services/nv-stx-storage/Cargo.toml), `data-path` enables `nv-stx-extension/cabi-prototype`. The [storage EC configuration](../services/nv-stx-storage/src/ec.rs) leaves `ec_layout` unset by default. With a layout configured, the [EC adapter](../crates/nv-stx-extension/src/providers/ec.rs) requests the `nv-stx.ec.v1` family from the provisional loader. Compare [the lent-buffer test](../crates/nv-stx-extension/tests/ct_ext_96_lent_batch.rs) with [the dispatch copy check](../crates/nv-stx-extension/tests/ct_ext_97_no_copying_dispatch.rs) for the exact scope of the copy claim.

**A worker can fail before its hook answers.** The [binding resolver](../crates/nv-stx-extension/src/resolver.rs) builds the bucket’s plan and checks the failure policy. The [supervisor](../crates/nv-stx-extension/src/supervisor.rs) owns the process. The [sandbox](../crates/nv-stx-extension/src/sandbox.rs) maps its policy to Linux controls including seccomp and Landlock. At a synchronous gate, a timeout, crash or indeterminate answer cannot become permission to proceed. The [decision function](../crates/nv-stx-extension/src/gate.rs) separates that case from retry or drop policies for asynchronous work. The worker SDK and examples live in the [SDK crate](../crates/nv-stx-plugin-sdk/src/lib.rs) and a [separate plugin workspace](../plugins/Cargo.toml).

## Native code and device ownership

The [load-balancer](../services/nv-stx-lb/Cargo.toml) and [storage](../services/nv-stx-storage/Cargo.toml) manifests both include CP-015 NVIDIA transport in `default`. Selecting `--no-default-features --features generic` on the individual service removes that default selection. Cargo features are additive. Enabling `generic` alone leaves the default features active. The alternative [fabric provider](../providers/fabric-transport/src/lib.rs) documents a null backend and a separate feature. A generic build does not establish working RDMA on another vendor’s device.

### What keeps memory alive after cancellation?

Consider an accelerator task that stops producing completions. A caller’s timeout says nothing about whether the device can still write into a registered region.

1. **Load.** The [safe wrapper](../crates/nv-stx-nvidia/src/lib.rs) checks an admitted artifact. The [runtime loader](../crates/nv-stx-nvidia-sys/src/loader.rs) loads through the same open descriptor the caller hashed. Compare the [raw Rust bindings](../crates/nv-stx-nvidia-sys/src/bindings_v1.rs) with the [shim header](../native/nvidia-shim/include/nvstx_nvidia_shim.h).
2. **Register.** The [budget calculation](../crates/nv-stx-nvidia/src/budget.rs) accounts for memory the process can pin. The [region wrapper](../crates/nv-stx-nvidia/src/region.rs) checks the range before the native call and retains ownership of the allocation.
3. **Submit and reap.** The [engine](../crates/nv-stx-nvidia/src/engine.rs) holds references and pins for accepted tasks. A reaped `QUIESCED` completion allows the pins to be released. An unproven completion moves the regions into context quarantine. Cancelling a task or dropping an engine alone cannot release the memory.

Quarantine trades available memory for safety when completion is uncertain. The [lifecycle model](../crates/nv-stx-nvidia/src/lifecycle.rs) separates that state machine from native calls. [Loom tests](../crates/nv-stx-nvidia/tests/loom_lifecycle.rs) explore thread interleavings. The [C++ tests and fake backends](../native/nvidia-shim/tests/) and [live device tests](../crates/nv-stx-nvidia/tests/live_quarantine.rs) exercise different layers. The [sysroot builder](../native/nvidia-shim/tools/make-sysroot.sh) expects external package archives omitted from this source distribution.

## Developer checks

The [pinned toolchain](../rust-toolchain.toml) specifies Rust 1.98.1. The workspace uses the 2024 edition. Start from the repository root on a development machine with that toolchain and access to the locked dependencies. The first command describes the workspace. The remaining commands select individual test targets without starting a cluster.

```sh
cargo metadata --locked --no-deps --format-version 1
cargo test --locked -p nv-stx-types --test ct_dm_04_object_key
cargo test --locked -p nv-stx-admission --test ct_adm_04_escrow_interleavings
cargo test --locked -p nv-stx-provider-abi --test ct_ext_93_rust_layout
```

| Check | What to look for |
|---|---|
| [Object keys](../crates/nv-stx-types/tests/ct_dm_04_object_key.rs) | The byte-length boundary, repeated slashes, literal `%2F` and distinct Unicode normalisation forms. |
| [Quota escrow](../crates/nv-stx-admission/tests/ct_adm_04_escrow_interleavings.rs) | A seeded serial schedule interleaves reserve, commit, release and free. The outstanding reservations must sum to the reserved counter. The model covers one shard. |
| [Provider layout](../crates/nv-stx-provider-abi/tests/ct_ext_93_rust_layout.rs) | Rust layout keys and values must match the [checked-in layout](../schemas/ffi/ext-provider-abi.v1.layout.json). C and C++ checks are separate. |

For a larger change, use [the dependency policy](../schemas/workspace/dependency-policy.toml) and [layer checks](../tools/xtask/src/layers.rs) to see which crates can depend on one another. Check the [deployment specification](../PLANS/architecture/seams/SEAM-19-deployment-runtime.md) before interpreting hardware results. Several [configuration](../crates/nv-stx-config/tests/ct_dep_43_bom_digest_binding.rs), [topology](../crates/nv-stx-topology/tests/ct_top_37_inventory.rs) and [device discovery](../providers/cp-014-xfs-store/tests/discovery_io.rs) tests read private hardware inventories or captures omitted here. A full workspace run needs those external inputs.
