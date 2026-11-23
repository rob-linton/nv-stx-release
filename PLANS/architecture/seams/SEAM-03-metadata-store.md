# SEAM-03 Metadata database (TiKV/PD) and MetadataAuthority

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-03 / metadata-store / MD |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-metadata-store/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-storage** (hosts the kernel that coordinates publication, and the CP-019 namespace-enforcing broker that alone holds TiKV/PD credentials, runs the per-deployment MVCC GC coordinator and serves the nv-stx-lb metadata adapter); **nv-stx-lb** (client of the private placement-hint/metadata adapter, read-only except the write-only `AppendMeterCheckpoint` of OD-MD-22; no TiKV credentials); **nv-stx-agent** and its built-in management host (routes `S/metadata/*`, `/v1/search` and other metadata-backed requests; routes CP-023 handlers, which run as a separate provider process outside the host's failure boundary (CPD §1 L45) and whose product, tenant and billing records live in the administrative domain; the host journal is never MD); **extension host and plugin workers** (`ScopedCatalog` facade, binding-private state, durable jobs, receipts, outbox consumers; never raw TiKV); **nv-stx-kms** (never stores its state in the storage TiKV/PD; MD stores namespace-scoped key references and envelopes, and optional metadata-value encryption uses KMS metadata key hierarchies); **nv-stx-verifier** (admits the service identities of TiKV/PD members, CP-019 broker instances and restore targets; stores no MD records in v0.1); **nv-stx-console** (stores no MD records, never polls the storage database, reads status only through the management API); **nv-stxctl** (metadata health, GC status, search, locks, backups through the management API only); **nv-stx-plugin** and the **PDK MCP adapter** (`tools/pdk-mcp/`) (no direct database control plane; fixtures through real APIs; diagnostics through scoped APIs); third parties **TiKV** and **PD** (the database); **HAProxy** (must never hold TiKV credentials, object keys or chunk placement). The service names `nv-stx-console` and `nv-stx-verifier` are a [PROPOSED] decision, named by product owner 31 Oct 2026; the architecture does not name them |
| Owning crates | `crates/nv-stx-metadata/` (contract traits, key codec, value codec, record schemas, search query/page types; pure, no I/O); `providers/cp-019-tikv-metadata/` (CP-019 broker, pinned TiKV client, GC coordinator, nv-stx-lb adapter server; links `crates/nv-stx-kms-client/` only for the optional metadata-value encryption of §3.22) |
| Consuming crates/services | `crates/nv-stx-kernel/`, `crates/nv-stx-object-io/`, `crates/nv-stx-locks/`, `crates/nv-stx-s3/`, `crates/nv-stx-rpc/` (adapter envelope), `crates/nv-stx-topology/`, `crates/nv-stx-auth/`, `crates/nv-stx-admission/`, `crates/nv-stx-extension/`, `crates/nv-stx-plugin-sdk/` (facade types only), `crates/nv-stx-mgmt-api/`, `crates/nv-stx-telemetry/`, `crates/nv-stx-testkit/`; providers `cp-013-placement`, `cp-018-authz`, `cp-021-s3`, `cp-023-admin`, the CP-005, CP-016 and CP-017 provider crates under `providers/`, and the CP-001..CP-004 plugin crates under `plugins/` (through the SDK only, SEAM-01 §3.1-§3.3); services `services/nv-stx-storage/`, `services/nv-stx-lb/`, `services/nv-stx-agent/`; `tools/nv-stxctl/` (through MGT only) |
| Machine-readable schemas | `schemas/records/md/key-layout.v1.toml` (family registry), `schemas/records/md/fixtures/<name>/v1/` (hex fixtures, SEAM-01 §3.18 naming; 0.9 replaces the earlier `golden/` name: `family-keys`, `value-header`, `list-token`, `read-plan`, `policy-stripe`, `publication-bodies`; 0.13: `record-bodies`; 0.16: `policy-state-bodies`; 0.21: `s3-credential-bodies`), `schemas/rpc/md-lb-adapter.v1.proto` (logical adapter messages; envelope is SEAM-08; 0.14: wire form v1 of `LookupCredential`, `ReadPolicyState` and `ResolveRead`, §3.16, golden fixtures `schemas/rpc/fixtures/md-lb-adapter/v1/`), `schemas/errors/md.v1.toml` |
| Planned schemas (created with the code that first needs them) | `schemas/records/md/value-header.v1.md` (header byte layout), `schemas/records/md/<name>.v1.proto` (value bodies; 0.9: `publication.v1.proto`, §3.6.11; 0.13: `record-directory.v1.proto`; 0.16: `policy-state.v1.proto`; 0.21: `s3-credential.v1.proto`), `schemas/records/md/search.v1.schema.json` (`POST /v1/search` request/response bodies, §3.11; route, authentication and HTTP envelope are SEAM-17), and the `nvstx_md_*` rows (`owner_seam = SEAM-03`) of SEAM-18's `schemas/telemetry/metrics.v1.toml` (no per-seam metric file, SEAM-18 §3.11) (all to be created; file names follow SEAM-01 §3.18 `<name>.v<major>.<ext>` and SEAM-20 §3.4) |
| Architecture sources | MVP §1 (L10-L48), §3 (L80-L283), §4 (L318-L349), §5 (L359-L375), §6 (L381-L501), §7 (L504-L572), §8 (L576-L582), §9 (L586-L614), §10 (L633-L752), §11 (L758-L812), §12 (L822-L973), §13 (L979-L993), §14 (L997-L1013), §15 (L1029-L1067), §16 (L1093-L1163), §17 (L1199-L1208), §18 (L1232-L1354), §20 (L1418-L1550), §21 (L1554-L1585), §23 (L1680-L1764); ADMIN §1-§9; MKT §1-§17; CPD §1-§7; PDE §1-§8; COV §1-§10; CONF §1-§14; CHECK H1; FPC §2-§8; NVI §3-§5; DIST §2, §5, §6; PCFG §1-§7; FUTURE-AI-DATA-CENTER-PLAN §3-§9; FUTURE-FEATURES FF-006; AI-DATA-FACTORY-FEATURE-GAPS §3, §5 |

## 1 Purpose and boundary

This seam is the contract between every nv-stx component that reads or writes durable logical metadata and the one shared TiKV/PD deployment behind the CP-019 broker. It owns the bytes in TiKV and the typed operations that produce them.

What crosses this seam:

| Crossing | From | To | Carried |
|---|---|---|---|
| Kernel to MetadataAuthority | `nv-stx-kernel` in nv-stx-storage | CP-019 (`MetadataAuthority` implementation) | Guarded transactions, point reads, ordered LIST, search, snapshot leases, outbox reads, health |
| CP-019 to TiKV/PD | `cp-019-tikv-metadata` | TiKV stores and PD members | Encoded keys and values through the pinned TiKV client over authenticated TCP/gRPC |
| nv-stx-lb to metadata adapter | nv-stx-lb | CP-019 adapter in nv-stx-storage (local IPC or mTLS RPC) | Read plans, page windows, hint and limits invalidations, signing-key derivation, policy-state, limits and time-state point reads, and one write-only meter-checkpoint append (closed operation set, §3.16) |
| Extension host to ScopedCatalog | `nv-stx-extension` broker serving plugin workers | CP-019 | Bounded catalog reads, snapshot cursors, change batches, binding-private state |
| Management host to MetadataAuthority | nv-stx-agent (MGT routes, CP-023) | CP-019 | Admin-domain records, infra catalog operations, metadata health, search; for CP-023 under `ScopePurpose::MeteringReconcile`, usage-counter reads and per-bucket version counts (`count_bucket_versions`, OD-MD-26) |
| Backup/GC planners to MetadataAuthority | CP-005, CP-016/CP-017 in nv-stx-storage | CP-019 + kernel | Snapshot leases, outbox frontiers, recovery barriers, record-directory candidates |

Explicit non-goals (owned by a neighbour; this document states only the interface):

- Identity types and their semantics (tenant, namespace, bucket, generation, principal): SEAM-02 DM. MD owns only their byte encoding inside keys.
- Writer-lock and Object Lock semantics, epochs, FreshnessProvider hooks, time policy: SEAM-06 LK. MD stores the lock and retention record bytes.
- S3 wire semantics of LIST, versioning, versionId strings, error XML: SEAM-07 S3. MD executes ordered queries.
- Publication and crash protocol ordering: SEAM-05 IO. MD supplies transactions, guards and markers.
- On-disk XFS record and manifest framing: SEAM-04 PF. MD stores manifest pages and record-directory entries that reference PF handles.
- Quota semantics and backpressure: SEAM-21 ADM. MD stores the records.
- Backup protocol, destinations, RPO and restore authority: SEAM-24 BAK. MD supplies snapshot leases, outbox, barriers, export/import of logical records and the staging domain.
- Billing semantics: SEAM-25 BIL. MD stores the administrative-domain record bytes.
- TiKV/PD process placement, data directories, presets and upgrades: SEAM-19 DEP. Ports and planes: SEAM-12 NET. mTLS identities: SEAM-13 ID.
- The node-local host installation journal of nv-stx-agent: SEAM-17 MGT and SEAM-19 DEP. It is not part of MD and never substitutes for it. [ARCH] The built-in management host uses ordinary host state storage, not the customer XFS/TiKV stack (MVP §1 L14).
- HTTP routes, authentication and problem documents of `POST /v1/search`, `B/metadata-indexes`, `N/objects/{object_ref}/metadata` and the reserved `N/vector-*`, `N/rag-queries`, `N/context-caches`, `N/datasets` families: SEAM-17 MGT. MD owns the search request/response body contract (query model, keyset cursor, counts/facets, explain, watermark) because CP-019 implements typed search [ARCH] (MVP §7 L504, L524) [PROPOSED] ownership split (OD-MD-19).
- FP-01..FP-04 provider traits (`DerivedIndexProvider`, `RetrievalPipeline`, `DatasetPreparationProvider` and the KV-cache family): SEAM-16 EXT. MD supplies only the snapshot, changefeed-frontier and catalog primitives they wrap (§3.11) (OD-MD-19).
- FF-016 tables/queries and any external SQL/Arrow query protocol: [ARCH] not part of the M1 metadata-store API (COV §6 L178), and a query protocol is published per adapter, never inferred from the TiKV layout (COV §6 L168).

## 2 Parties and responsibilities

| Party | Role | Must | Must not |
|---|---|---|---|
| nv-stx-storage: kernel (`crates/nv-stx-kernel/`) | Coordinator of canonical state transitions | [ARCH] Coordinate publication, capability/policy generations and commit guards through CP-019 (MVP §6 L383); build `MetadataScope` only from verified context (MVP §6 L387); recheck authority, conditional head, locks/fences, receipts and durability under CP-019 guards (MVP §9 L596) | [ARCH] Duplicate TiKV/query logic (MVP §20 L1440; CPD §4 L159); run plugin callbacks inside a metadata transaction (MVP §9 L596) |
| nv-stx-storage: CP-019 broker (`providers/cp-019-tikv-metadata/`) | Sole constructor of TiKV requests; namespace enforcement | [ARCH] Hold TiKV/PD credentials inside the trusted provider (MVP §6 L385); centralize key encoding; enforce bounds; reject cross-namespace requests before submission; validate returned ownership before release (MVP §6 L387); own MVCC safe-point coordination (MVP §6 L401; CPD §4 L159) | [ARCH] Expose raw range/admin APIs, reverse/boundary scans, forged transaction members or foreign continuations (MVP §18 L1295); return TiKV pages to tenant code (MVP §6 L440) |
| nv-stx-storage: GC coordinator role (inside CP-019) | One fenced MVCC GC coordinator per deployment | [ARCH] Advance the safe point monotonically below every protected timestamp across all namespaces, the infrastructure catalog and backup retention; pause on uncertainty (MVP §6 L403-L405) | [ARCH] Let any namespace advance the shared safe point (MVP §6 L403) |
| nv-stx-lb | Consumer of the private metadata adapter | [ARCH] Call the CP-019 adapter over narrow authenticated local IPC or mTLS RPC; keep a bounded namespace-private in-memory hint cache keyed by exact identity and internal generation (MVP §12 L880-L882) | [ARCH] Hold any TiKV/PD credential or arbitrary query interface (MVP §12 L880); be the sole authority for uploads, locks, quotas or publication outcomes (MVP §12 L852) |
| nv-stx-agent and built-in management host | Serves metadata-backed management routes; routes CP-023 handlers across a process boundary | [ARCH] Serve `S/metadata/health`, `/topology`, `/gc-status`, `N/reclamation-status` (ADMIN §9.3 L300) and `/v1/search` (ADMIN §9.2 L279); CP-023 stores authoritative records through CP-019 (COV §3 L79) | [ARCH] Depend on CP-019/TiKV to boot or serve host APIs (ADMIN §1.1 L21; MVP §20 L1418); load CP-023 or other native providers into the host process (CPD §1 L45); store customer catalogues or act as a fallback cluster database in its journal (MVP §20 L1418; ADMIN §1.1 L36); expose an API that advances safe points or executes raw TiKV ranges (ADMIN §9.3 L300) |
| CP-023 product administration (provider process outside the nv-stx-agent host failure boundary, reached by bounded typed dispatch from the agent's router) | Producer/consumer of administrative-domain records | [ARCH] Keep tenant billing records in protected administrative metadata domains of the shared engine (MVP §15 L1065); product local accounts in CP-019 (ADMIN §3.1 L110); run outside the host supervisor's failure boundary (CPD §1 L45); use the same scoped authority, metadata and job interfaces as other providers (CPD §5 L234) | [ARCH] Introduce a second authority or database (MKT §3 L129); import users into the host journal on metadata loss (CPD §6 L263); acquire undocumented database or namespace privileges (CPD §5 L234) |
| Extension host (`crates/nv-stx-extension/`) and plugin workers | Consumers of `ScopedCatalog` | [ARCH] Use the bounded catalog facade (MVP §20 L1493); keep binding state through `host.state_get` / `state_compare_exchange` (MKT §9 L406); persist installations, bindings, jobs, receipts and lineage through CP-019 (MKT §16 L712) | [ARCH] Receive raw TiKV sessions, credentials or caller-selected prefixes (MKT §14 L675; CONF §5.3 L206); run inside a metadata commit transaction (CPD §2 L79) |
| CP-005 backup, CP-002 inventory, CP-001 notifications | Long readers and outbox consumers | [ARCH] Register protected timestamps before reads (MVP §6 L403); consume the namespace-private transactional outbox at least once with idempotent application (MVP §14 L1005) | [ARCH] Silently continue from a newer snapshot after lease expiry (MVP §6 L405); export another namespace's records (MVP §14 L1005) |
| CP-016/CP-017 planners | Reclamation and repair proposals | [ARCH] Propose; the kernel rechecks reachability, retention and pins in the authoritative transaction (MVP §10 L746) | [ARCH] Hold deletion authority (MVP §10 L746) |
| CP-018 policy evaluator | Producer/consumer of descriptor and identity-mapping records | [ARCH] Evaluate inside the trusted boundary; decisions bound to policy generation (MVP §13 L977) | [ARCH] Keep authoritative authorization state anywhere other than the metadata database, which is authoritative for authorization state (MVP §6 L500); [PROPOSED] cache decisions beyond the policy generation they were bound to |
| nv-stx-kms | Key authority referenced by MD records | [ARCH] Keep its state recoverable without the storage TiKV/PD deployment (MVP §10 L678) | [ARCH] Store state needed for its own recovery in the storage TiKV/PD (MVP §10 L678); [PROPOSED] hold any TiKV/PD client or credential at all |
| nv-stx-verifier ([PROPOSED] decision, named by product owner 31 Oct 2026) | Admits service identities that MD relies on | [ARCH] Associate approved service identities with devices and namespace/role policy (MVP §3 L169) | [ARCH] Grant hardware attestation to TiKV/PD processes merely because they run on an admitted card (MVP §3 L260) |
| nv-stx-console ([PROPOSED] decision, named by product owner 31 Oct 2026) | Remote observer; also the PDK console backend | [ARCH] Consume management/telemetry APIs (MVP §15 L1029) | [ARCH] Poll the storage database (MVP §15 L1029); hold a duplicate customer database (DIST §6 L151); act as a customer database or off-card storage/metadata service in its PDK role (PDE §4 L72) |
| nv-stxctl | CLI over MGT | [ARCH] Use the documented API (ADMIN §1 L15) | [ARCH] Require direct TiKV edits (ADMIN §1 L15) |
| nv-stx-plugin and PDK MCP adapter | Developer tooling | [ARCH] Provision fixtures through real product APIs on shared infrastructure (PDE §2 L37) | [ARCH] Provide a direct database control plane (PDE §1 L15); use database edits to make tests pass (PDE §6 L131; §7 L153) |
| TiKV | Shared transactional KV store | [ARCH] Serve namespace and infrastructure domains on shared WAL/SST/Raft resources (MVP §6 L385); hold namespace-enforced logical metadata, manifests, indexes, uploads, locks, policy and recovery state with broker-only raw access (MVP §3 L167) | [ARCH] Be treated as an authorization or encryption boundary through keyspaces or prefixes (MVP §6 L387) |
| PD | Placement driver and timestamp oracle | [ARCH] Three members on approved DPUs initially, five for the two-failure target (MVP §3 L168) | [ARCH] Be deployed per namespace (MVP §6 L385) |
| HAProxy | TCP frontend | [ARCH] Know only endpoint membership and minimal health (MVP §12 L828) | [ARCH] Hold TiKV credentials, object keys or chunk placement (MVP §12 L828) |

## 3 Contract

### 3.1 Deployment model

| Statement | Tag |
|---|---|
| Metadata uses TiKV transactional KV with PD, without TiDB SQL or TiFlash. | [ARCH] (MVP §6 L385; AI-DATA-FACTORY-FEATURE-GAPS §3.6 L107) |
| One qualified shared TiKV/PD deployment serves many namespace domains through CP-019. Namespace creation starts no database or PD quorum; no per-namespace database or PD instance exists, including as a fallback or premium option. | [ARCH] (MVP §6 L385; §5 L361; §18 L1297; MKT §3 L84) |
| WALs, SST files, region/Raft resources, storage encryption, connection pools and maintenance may be shared. Record separation does not require separate SST/WAL files. | [ARCH] (MVP §6 L385, L387) |
| The protected infrastructure catalog occupies its own domain in the same deployment, with authority distinct from customer metadata; correlated loss of both is accounted for. | [ARCH] (MVP §6 L426) |
| Administrative product records (CP-023: tenants, product local accounts, installations, billing) occupy protected administrative domains of the same engine. | [ARCH] billing records in protected administrative domains (MVP §15 L1065), installation approvals through CP-019 (MKT §16 L712), product local accounts in CP-019 (ADMIN §3.1 L110); [PROPOSED] tenant records, accounts and installations share the administrative domain class |
| Exactly one TiKV/PD deployment per nv-stx cluster in M1. Records carry `md_deployment_id` (SEAM-02 `MetadataDeploymentId`, kind `0x002C`, minted at metadata-deployment bootstrap and recorded in DeploymentDescriptor `0x40`/`0x01`) so a later multi-deployment profile can bind each namespace to one deployment. | [PROPOSED] (OD-MD-11) |
| TiKV/PD run only on approved BlueField DPUs; ingress-only nodes own no metadata members, and adding an ingress role creates no database voter. | [ARCH] (MVP §1 L10; §3 L82, L168; §12 L822) |
| Each record has a small replica group, not 64 copies. | [ARCH] (MVP §6 L385) |
| Metadata WAL/SST files live on NVMe, isolated from bulk object writes. | [ARCH] (MVP §5 L365; §18 L1232) |
| TiKV's authenticated TCP/gRPC transport is used (a proposed exception to RDMA-only networking); metadata traffic is bounded and kept off the payload path. | [ARCH] (MVP §6 L397) |
| (0.26) CP-019's meta-plane client verifies PD/TiKV server chains against `identity.files.metadata_trust_bundle`, never the service-plane `trust_bundle`; on the bed the two files may hold the same PEM. `client::MetaTls { ca, cert, key }` is the only TLS input of the TiKV client. Its `ca` is a `client::MetaCaBundle`, a distinct type made only by the named constructor `MetaCaBundle::from_meta_plane_pem`, so a service-plane bundle path does not type-check where the meta CA is expected (a `compile_fail` doctest proves it). nv-stx-storage holds the key as its own `MetadataTrustBundle` type and builds the `MetaCaBundle` only from that. The key's place in storage's configuration is SEAM-13 §3.15a (the bed `identity.files` table) and SEAM-19 §3.10. | [PROPOSED] (lane nv-stx, owner, 5 November 2026; the planes stay separate, SEAM-13 INV-ID-25) |
| The transaction and query contract does not depend on where TiKV/PD runs. | [ARCH] (MVP §4 L341) |
| Metadata replicas are restored only through the database's supported recovery process. | [ARCH] (MVP §17 L1203) |
| nv-stx-storage, nv-stx-lb and nv-stx-kms have no runtime dependency on an external metadata database; all metadata execution stays on BlueField with no host CPU dependency. | [ARCH] (MVP §3 L80; §22 L1606) |
| Moving LB/storage/metadata roles between approved DPUs never changes S3 behaviour, immutable record formats, namespace identity or the metadata authority. | [ARCH] (MVP §3 L218) |
| If the TiKV resource/isolation gate fails, the hardware requirement or the database decision is revised explicitly; a custom RocksDB/Raft database is a separate engineering project, never a fallback. | [ARCH] (MVP §6 L393) |
| Development cards run the real shared TiKV/PD on the card: explicitly configured single-member groups with qualified small resource settings and separate logical customer and infrastructure domains, in both the no-transform/no-data-KMS and the key-using configuration; never a host-side database, mock store or VM/emulator. | [ARCH] (MVP §3 L222, L230, L254) |

**The meta link** [PROPOSED] (operator ruling q40, 7 November 2026; #1135). CP-019 reaches PD and TiKV over `MetaLink::Mtls`, which is mutual TLS on the `meta` plane and the default. The one exception is `MetaLink::LoopbackPlaintext`: no TLS, only when PD and every TiKV run on this host and are reached over loopback. That is enforced three times:
1. nv-stx-storage's configuration refuses `metadata.tikv_link = "loopback-plaintext"` unless every `metadata.pd_endpoints` entry is a loopback IP (127.0.0.0/8 or ::1).
2. CP-019's `client::link_config` gives no configuration for a plaintext link whose PD endpoints are not all loopback.
3. The pinned client (vendor patch 0002) refuses a plaintext dial to any non-loopback address before a channel is built, including the store addresses PD returns.

A remote PD or TiKV is therefore never reached without mutual TLS. **Connections per store** (#1132, S6.12): CP-019 spreads its TiKV RPCs over N gRPC connections per store, round-robin (vendor patch 0001, `Config.kv_connections_per_store`; upstream's single connection is N = 1). nv-stx-storage sets N from `metadata.tikv_connections_per_store`, 1-16, default 4: one HTTP/2 connection keeps every stream's state behind one lock, which was 40 % of storage's context switches at 64 KiB GET c32 on b1 (7 November 2026).

Member counts per profile (counted per physical member, never per namespace):

| Profile | TiKV replicas | PD members | Source |
|---|---|---|---|
| Single-DPU development | 1 (explicit single-member group; both logical domains) | 1 | [ARCH] (MVP §3 L230; §11 L762) |
| Two nodes | Experimental only; no ordinary three-member independent quorum | - | [ARCH] (MVP §11 L763) |
| Three nodes | 3 | 3 | [ARCH] (MVP §11 L764) |
| Four or more nodes | 3 initially | 3 initially | [ARCH] (MVP §11 L765) |
| Two-node control-plane failure target (EC tier) | 5 | 5 | [ARCH] (MVP §11 L766; §3 L168) |
| Five voters, one-rack-loss tolerance | No rack holds more than 2 voters | same | [ARCH] (MVP §11 L806) |
| Five voters, two-rack tolerance | Any two racks together hold at most 2 voters | same | [ARCH] (MVP §11 L806) |
| Three replicas with one-rack tolerance | Metadata/PD topology also survives any one rack loss (3 voters in 3 racks) | same | [ARCH] (MVP §11 L799) |

[ARCH] Data redundancy and metadata quorum are separate conditions; policies must leave both surviving data and the metadata/PD quorum after the advertised failure (MVP §11 L768, L795). [ARCH] Single-card development must not fabricate independent replicas or voters by starting extra processes (MVP §3 L232). Voter placement mechanics are SEAM-11 TOP; process layout is SEAM-19 DEP.

### 3.2 Layering, crates and contract names

```mermaid
flowchart LR
  K[nv-stx-kernel] -->|MetadataAuthority| C19
  EH[nv-stx-extension broker] -->|ScopedCatalog| C19
  AG[nv-stx-agent: MGT routes and CP-023] -->|AdminDomain, InfraCatalog, health via RPC| C19
  LB[nv-stx-lb] -->|lb adapter: local IPC or mTLS RPC| AD[CP-019 adapter server]
  AD --> C19
  C19[cp-019-tikv-metadata broker] -->|pinned TiKV client, mTLS gRPC| TK[(TiKV stores)]
  C19 --> PD[(PD quorum)]
  W[plugin workers] -->|worker RPC, SEAM-16| EH
```

| Contract | Kind | Crate | Implemented by | Used by | Tag |
|---|---|---|---|---|---|
| `MetadataAuthority` | Rust trait, kernel-facing, complete trusted contract | `nv-stx-metadata::authority` | CP-019 | kernel, object-io, locks, admission, CP-005, CP-017 | [ARCH] name (MVP §4 L325); [PROPOSED] shape |
| `MetadataBackend` | Provider contract-family ID under which CP-019 is admitted (`nv-stx.metadata-backend`) | provider manifest (SEAM-16) | CP-019 | ExtensionHost provider admission | [ARCH] name (MVP §20 L1493); [PROPOSED] it denotes the same contract as `MetadataAuthority` (OD-MD-01) |
| `ScopedCatalog` | Bounded facade for bucket plugins and jobs | `nv-stx-metadata::catalog` | CP-019, wrapped by the extension broker | plugin workers via SEAM-16 | [ARCH] (MVP §20 L1493) |
| `InfraCatalog` | Privileged infrastructure-domain operations | `nv-stx-metadata::infra` | CP-019 | kernel namespace lifecycle, topology, admission, CP-023 | [PROPOSED] (MVP §6 L424-L426) |
| `AdminDomain` | Administrative-domain typed records | `nv-stx-metadata::admin` | CP-019 | CP-023 (BIL, AUZ semantics) | [PROPOSED] (MVP §15 L1065) |
| `LbMetadataAdapter` | Closed operation set for nv-stx-lb, read-only except the write-only `AppendMeterCheckpoint` (OD-MD-22) | `nv-stx-metadata::lb_adapter` (logical messages); envelope in `nv-stx-rpc` | CP-019 adapter server | nv-stx-lb | [ARCH] adapter (MVP §12 L880); [PROPOSED] name and closed operation set |
| `MvccRetention` | Protected-timestamp leases and safe point | `nv-stx-metadata::retention` | CP-019 GC coordinator | every long reader | [ARCH] coordination duty (MVP §6 L401-L407); [PROPOSED] name and shape |

`crates/nv-stx-metadata/` module map [PROPOSED]:

```text
crates/nv-stx-metadata/
  Cargo.toml        # [package.metadata.nv-stx] seams-owned = ["SEAM-03"]
                    # seams-consumed = ["SEAM-02", "SEAM-20"]
  src/lib.rs        # pub const SEAM_VERSION: &str = "0.1";
  src/key.rs        # canonical key codec (INV-MD-06): escape, ints, typed values, ranges, family builders
  src/value.rs      # value header codec, required capabilities, CRC32C
  src/records/      # generated from schemas/records/md/*.proto; one module per family
  src/scope.rs      # MetadataScope, DomainClass, AuthorityKind
  src/authority.rs  # MetadataAuthority, GuardedTxn, Guard, CommitOutcome
  src/query.rs      # ListObjectsQuery, ListVersionsQuery, SearchQuery, ListPage, tokens
  src/outbox.rs     # OutboxEventDraft, Frontier, RecoveryBarrier, ConsumerId
  src/retention.rs  # ProtectedTimestampLease, SnapshotLease, SafePoint
  src/catalog.rs    # ScopedCatalog
  src/infra.rs      # InfraCatalog
  src/admin.rs      # AdminDomain
  src/lb_adapter.rs # LbMetadataAdapter request/response types
  src/error.rs      # MdError -> nv-stx-errors mapping
```

Dependency rules:

- [PROPOSED] `nv-stx-metadata` depends only on `nv-stx-types` and `nv-stx-errors` plus pure serialization/hash crates; it has no I/O and no TiKV client dependency. No same-layer (L2) edge leaves `nv-stx-metadata`; SEAM-01 §3.3's acyclicity argument for `nv-stx-s3` → `nv-stx-locks` and `nv-stx-kms-client` → `nv-stx-locks` relies on this. Its public types, including the §3.8 `Guard` and the §3.16 LB adapter messages, name no type of `nv-stx-s3`, `nv-stx-auth`, `nv-stx-locks`, `nv-stx-admission` or any other L2 crate. Such values cross as `nv-stx-types` types, as plain values with the owning seam's bounds, or as stored values with their §3.5 header (§3.16), and nv-stx-storage and nv-stx-lb convert them. `PolicyGuardKey`/`PolicyGuardSet` are named through `nv-stx-types` (OD-MD-25). SEAM-18's `ProducerKind` (declared in `nv-stx-telemetry`) crosses the §3.16 adapter as its `u8` code, and `ProducerId` crosses as the `nv-stx-types` `TypedId` that SEAM-18 re-exports. `nv-stx-metadata` therefore has no `nv-stx-telemetry` dependency, and its `seams-consumed` stays `["SEAM-02", "SEAM-20"]`.
- [PROPOSED] `providers/cp-019-tikv-metadata/` is the only crate in the workspace that may depend on the TiKV client crate; a SEAM-01 workspace lint enforces this (INV-MD-01, CT-MD-45).
- [PROPOSED] The kernel is generic over `M: MetadataAuthority` and `nv-stx-storage` instantiates it with CP-019 at service initialization (static dispatch), following [ARCH] "choose implementations at service initialization where practical" and no per-byte virtual dispatch (MVP §4 L343).

### 3.3 Metadata scope and domains

[ARCH] Database scope derives from the kernel-verified principal, endpoint and capability, never a caller-supplied prefix or namespace selector alone (MVP §6 L387). [ARCH] Native TiKV keyspaces or prefixes are partitioning, not an authorization or encryption boundary (MVP §6 L387).

```rust
// nv-stx-metadata::scope   [PROPOSED]
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DomainClass {
    Infrastructure   = 0x10, // protected catalog (MVP §6 L424-L426)
    Administrative   = 0x20, // CP-023 product/tenant/billing records (MVP §15 L1065)
    Namespace        = 0x30, // customer records of exactly one namespace
    NamespaceStaging = 0x31, // fenced restore staging (MVP §14 L1011)
    Deployment       = 0x40, // broker-internal: safe point, leases, schema registry
}

pub enum AuthorityKind {
    Kernel,                                    // canonical object operations
    LbAdapter { member: NodeId },              // nv-stx-lb, closed set (read-only except AppendMeterCheckpoint)
    Binding { binding: BindingId, generation: BindingGeneration }, // ScopedCatalog for a plugin binding (SEAM-02 §3.8)
    Job { job: JobId, fence: u64 },            // durable job (CP-001..CP-005)
    Admin { role: AdminRole },                 // CP-023
    Infra { role: InfraRole },                 // infrastructure authority
    GcCoordinator { epoch: u64 },
}

/// Fields are private. Constructed only from a kernel-minted SEAM-02 `RequestContext`
/// (never from the unverified `ContextClaim`) or, inside CP-019, from an authenticated
/// peer identity plus a kernel-issued capability. Never from a namespace field in a request body.
pub struct MetadataScope {
    domain: DomainClass,
    tenant: Option<TenantId>,          // None only for Infrastructure/Deployment and system-scope Administrative
    namespace: Option<NamespaceId>,    // Some iff Namespace or NamespaceStaging
    restore_id: Option<RestoreId>,     // Some iff NamespaceStaging
    principal: PrincipalContext,       // SEAM-02 §3.6 (0.9: the kernel-minted RequestContext's principal)
    authority: AuthorityKind,
    policy_generation: PolicyGeneration,
    namespace_epoch: NamespaceEpoch,
    capability: CapabilityRef,         // SEAM-02 / SEAM-14
    budget: QueryBudget,               // §3.23 limits
    deadline: Deadline,
    // no trace field (0.11, §3.7a): in process, trace context is the current `tracing` span (SEAM-18 §3.13)
}

impl MetadataScope {
    pub fn from_verified(ctx: &RequestContext, purpose: ScopePurpose) -> Result<Self, MdError>; // SEAM-02 §3.13
    pub fn infra(token: &InfraAuthorityToken, purpose: ScopePurpose) -> Result<Self, MdError>;
    pub fn namespace_id(&self) -> Option<NamespaceId>;
    pub fn tenant_id(&self) -> Option<TenantId>;
}

/// Why a scope was built; CP-019 narrows the families a scope may touch by purpose. [PROPOSED]
#[repr(u8)]
pub enum ScopePurpose {
    ObjectIo          = 1, // kernel object operations (AuthorityKind::Kernel)
    LbAdapter         = 2, // the closed §3.16 operation set (AuthorityKind::LbAdapter)
    Catalog           = 3, // ScopedCatalog for a binding or job (§3.17)
    Management        = 4, // MGT routes and CP-023 administration (Admin / Infra)
    BackupRead        = 5, // CP-005 under a BackupReader lease (§3.21)
    Export            = 6, // SEAM-24 namespace export under an Export lease (§3.21)
    Restore           = 7, // staging writes into 0x31 and promotion (§3.21)
    GcPlanning        = 8, // CP-016/CP-017 proposals under a GcSnapshot lease (§3.15)
    MeteringReconcile = 9, // CP-023 usage reconciliation (SEAM-25 OD-BIL-11, OD-BIL-23): read-only; 0x61, 0x63 and count_bucket_versions (OD-MD-26) only
    BucketAdmin       = 10, // (0.32) CP-019's CreateBucket and DeleteBucket transactions (MetadataScope::for_bucket_admin)
    PrincipalAdmin    = 11, // (S1.14 task 3, #993) CP-019's CreatePrincipal: principal, its mirror and first S3 credential (MetadataScope::for_principal_admin)
    OutboxScan        = 12, // (S6.25 (F), #1745) a storage instance's read-only scan of one namespace's outbox under its OutboxScanGrant (MetadataScope::for_outbox_scan)
    FeedDelivery      = 13, // (S6.25 (F), #1745) the delivery step of one page under that grant (MetadataScope::for_feed_delivery)
    ClusterBootstrap  = 14, // (P9 9b-1) the first-tenant bootstrap's system-scope step: the ClusterBootstrap 0x2B latch only; no tenant or namespace
    IdentityAdmin     = 15, // (S4.7, WP-D3-07 task 2) namespace SID-realm administration: IdentityMapping 0x07 and the NsPolicy guard bump (MetadataScope::for_identity_admin)
    FolderSecurityAdmin = 16, // (S4.7, WP-D3-07) folder security: 0x40 and 0x41, the nearest explicit ancestor's 0x40 or BucketPolicy guard bump, NsPolicy bump (MetadataScope::for_folder_security_admin)
    NamespaceProfileAdmin = 17, // (KMS slice 2e (ii-a1)) one forwarded NamespaceSecurityProfile update under a NamespaceProfileGrant: own 0xC0 rows (get, scan, insert-if-absent only), the actor's own Idempotency 0x0B (get, put), OutboxEvent 0x70 put and OutboxPartitionHead 0x71 get/put on partition 0, and the owner check's exact-key gets of its own TenantRecord 0x01 and actor Principal 0x04 (MetadataScope::for_namespace_profile; scope_gate.rs)
    ClusterSessionRead = 18, // (S1.18 step 3) one internal.auz.session_resolve lookup under a ClusterSessionReadGrant: exact-key gets of 0x29, 0x28 and 0x04 only (MetadataScope::for_cluster_session_read)
    // Reserved, not on main (15 November 2026): each number is held for the named work and is never reused; it becomes
    // a variant when its code merges. Held by open branches: LimitsAdmin = 19 (S4.19b /limits), AdminAudit = 20 and
    // AdminAuditSeal = 21 (T2 administrative audit), InstallationAdmin = 22 and BindingAdmin = 27 (S2.7 installation
    // and binding create), RoleBindingAdmin = 26 (S4.7 slice 5, role-binding create/revoke). No code yet:
    // BackupPolicyAdmin = 23, TenantCreate = 24, RoleBindingRead = 25.
}
```

Scope rules:

| Rule | Tag |
|---|---|
| A namespace-domain scope can address only keys whose header carries exactly its `(tenant, namespace)`; every key the broker builds for that scope is derived from the scope, never from request fields. | [PROPOSED] implementing [ARCH] (MVP §6 L387) |
| A transaction carries exactly one scope. A transaction touching two namespaces is rejected before submission. | [ARCH] (MVP §6 L387) |
| Infrastructure-domain and namespace-domain writes are never assumed atomic together; cross-authority effects use a two-step fenced protocol (§3.13). | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §6 L91; MVP §6 L458) |
| Remote callers (nv-stx-lb, nv-stx-agent, the CP-023 provider process, extension broker in another process) never send a scope. CP-019 derives it from the mTLS/local peer identity admitted by SEAM-13 plus a kernel-issued capability bound to tenant, namespace, operation and generation. | [PROPOSED] implementing [ARCH] (MVP §12 L880; MVP §9 L613) |
| A service key is associated with its enrolled device and authorized namespace/role, and CP-019 requires proof of possession and current authorization on every metadata/control request. | [ARCH] (MVP §3 L268) |
| Customer catalog records stay logically separate from infrastructure routing metadata even though both live in the shared deployment. | [ARCH] (FUTURE-FEATURES §FF-006 L90; MVP §6 L426) |
| A namespace-domain scope with `AuthorityKind::Admin` exists only for `ScopePurpose::MeteringReconcile`: it names exactly one namespace taken from the CP-023 capability, may read (never write) only UsageCounterShard `0x61` and UsageReconciliation `0x63` of that namespace, and may call `count_bucket_versions` (§3.7) for a bucket of that namespace, which returns per-bucket counts of ObjectVersionOrder `0x19` entries by kind and never an entry, key or version ID (OD-MD-26). Any other family, any `0x11` or `0x19` read by key or range, any write and any second namespace fails with `MD_SCOPE_VIOLATION`. | [PROPOSED] (SEAM-25 OD-BIL-11, OD-BIL-23, §3.13; OD-MD-26) |

[PROPOSED] **The outbox-grant purposes as built** (INV-MD-02; S6.25 (F) D3 and SEAM-14's rulings of 9 November 2026,
code on main through #1745 ab7a80547; the `0x80` arm #1359 362aca993; nv-stx's SEAM-03 owner ruling of 10 November
2026). `OutboxScan` and `FeedDelivery` scopes are built only from SEAM-14 §3.16.1's sealed `OutboxScanGrant`, carry
no principal, and are gated per family and operation by the `ScopeGate` (`crates/nv-stx-metadata/src/scope_gate.rs`),
built at `begin` from the transaction's scope and checked at the one typed-operation choke point before the store is
asked. Every key must carry the grant's own `(tenant, namespace)` header and name the family it is checked as (the
logical family under an ObjectGroup `0xE7` key, so an object's `0x11` version qualifies); a key of another namespace
or family is `MD_SCOPE_VIOLATION`.
- `OutboxScan` (read-only): OutboxEvent `0x70` get and range read; OutboxConsumer `0x72` get. No write of any family
  and no PublicationMarker.
- `FeedDelivery` (one page, built after that page's revalidation):
  - `0x70` get and range read;
  - `0x72` get and put of the feed's own consumer cursor rows only (another consumer's row is refused, read or
    write), a put being a compare-and-set forward only from the value this transaction read;
  - Job `0x82` get and put; JobIdempotencyIndex `0x86` get and put;
  - JobQueueIndex `0x83` get, range read, put and delete (a job's queue row moves with its state);
  - BucketRecord `0x03` and ObjectVersion `0x11` get only;
  - PluginBinding `0x80` get and range read only (#1359), so a delivery under the grant follows the same binding plan
    as one under a live context (SEAM-16 INV-EXT-18). The gate checks namespace and family, not bucket: it admits
    every `0x80` row of the grant's namespace, not only the event bucket's. Delivery reads only the event bucket's
    binding head and rows;
  - PublicationMarker `0x16` only as the commit's own standalone marker, in a transaction that also wrote an admitted
    row: no typed get, put or delete of `0x16`, no object-grouped marker, no marker-only commit.
- Under either purpose, every other family, any write or delete of `0x70`, `0x71`, `0x03`, `0x11` or `0x80`,
  lock-ahead, guards, fenced reads, `resolve` and read snapshots are `MD_SCOPE_VIOLATION`.

[PROPOSED] **The NamespaceCreate purpose as built** (INV-MD-02, INV-MD-16; S2.x-M #3834 e6bc35c34c, nv-stx5's SEAM-03
review of 22 November 2026). Besides the rows the namespace create already writes, the `ScopeGate` admits under
`ScopePurpose::NamespaceCreate` (52) exactly one more key: a principal mirror row of the scope's own new namespace,
PolicyStripe `0x05` with `scope_kind` principal `0x03` at stripe 0 (`<namespace header> 05 03 ‖ principal ‖ 00 00`, no
trailing bytes), point get and insert-if-absent only (`crates/nv-stx-metadata/src/scope_gate.rs:2997-3002`,
`new_namespace_mirror_key` `:5090`; the purpose's writes are insert-if-absent, `:4530-4543`). The tenant and namespace
are pinned to the scope's NamespaceFence key. The principal is not pinned by the gate: CP-019 writes only the tenant
root's, named by the TenantRecord the same transaction reads (`LocalUser`, home the tenant, `Active`, generation 1, as
CreatePrincipal writes one; `providers/cp-019-tikv-metadata/src/namespace_admin.rs:252-256`, `:320-336`), so the root,
the namespace owner (SEAM-14 §3.3), is an Active member of its new namespace from the create's own commit. No other
namespace's, tenant's or stripe's mirror, NsPolicy or bucket stripe is admitted; no overwrite. S2.x-M2 (#3848
921dc83488): under `ScopePurpose::PrincipalAdmin`'s add-credential arm, one first-touch backfill of that same row for
namespaces created before #3834. Its preconditions: one exact point get of the scope's own tenant's TenantRecord `0x01`,
admitted under that arm only (`scope_gate.rs:3304-3317`); the transaction's own read finding the path user's mirror
absent; that TenantRecord naming the path user as the Active tenant's root (`:3722-3747`); then insert-if-absent, at
most once, byte-equal value (`:3356-3365`, `:4253-4263`, `backfills_root_mirror` `:5281`). Any other path user gets
the concealed not-found with nothing written (`principal_admin.rs:594-624`, `:685-697`).

[PROPOSED] **The SecurityDomainRegistrationAdmin purpose as built** (INV-MD-02, INV-MD-16; S4.10b2-1 #3773 41c665b4f9,
the route S4.10 b2-1b #3795 9ddaaae3cf; the SEAM-03 owner's rulings of 22 November 2026, changelog 1.0-42 item (2),
now on main). `ScopePurpose::SecurityDomainRegistrationAdmin = 59` (`crates/nv-stx-metadata/src/authority.rs:686`) is
built only from a kernel-minted `NamespaceProfileGrant` of operation `NamespaceAdminOp::SecurityDomainRegister`
(`crates/nv-stx-types/src/context.rs:1611`), and that grant builds no other scope: `for_security_domain_registration`
(the record, self-marked by its `CommitId`) and `for_security_domain_registration_check` (the route's pre-KMS check, no
`CommitId`) refuse any other grant operation with `MD_SCOPE_VIOLATION` (`authority.rs:2554-2590`). Under its own
namespace header the gate admits (`scope_gate.rs:1366-1377`, `:2504-2524`, `:4590-4600`):
- SecurityDomainRegistration `0xC3` (§3.4.4): point get, and a write narrowed to insert-if-absent; the key is exactly
  16 bytes after the family byte, never a prefix. No other purpose writes, deletes or range-reads `0xC3` (an
  unrestricted purpose keeps its point get; `:730-739`);
- its own actor's Idempotency `0x0B` rows (`(actor_id, idem_key)`, the prefix built from the scope's actor): point get,
  and an insert only after this transaction's `0xC3` insert;
- outbox partition 0, only after this transaction's `0xC3` insert: one OutboxEvent `0x70` insert-if-absent and the
  OutboxPartitionHead `0x71` get and compare-and-set, the record's one T1 audit row (action 157, the registry
  `audit_code` of SEAM-17's `POST /v1/namespaces/{namespace_id}/keys/security-domains`;
  `services/nv-stx-storage/src/scc_metadata/security_domain_registration.rs:66`).

Under the check scope every write is refused, the `0xC3` insert included (`:4222-4228`); under either scope every range
read, delete, overwrite, marker, other family, partition or namespace is `MD_SCOPE_VIOLATION`, and the commit is
self-marked (`:4960`). CP-019's `record_registration` (`providers/cp-019-tikv-metadata/src/security_domain_registration.rs:235`)
runs ONE transaction: a key already answered replays its first answer and audit position, nothing written; the same key
with another binding is `ERR_IDEMPOTENCY_KEY_REUSED` (`:164-165`); an identical record (security domain and suite only,
`records/security_domain_registration.rs:177-184`) answers with nothing written and no second audit row; a different
one is refused; otherwise the `0xC3` row (revision 1), its audit event and the `0x0B` record (the answer and the audit
position) commit together. The two nested operations are `metadata.security_domain_registration.check` (read only,
`check_registration` `:191`) and `.record` (the only writer) (`crates/nv-stx-mgmt-api/src/dispatch.rs:214-216`).

### 3.4 Key encoding (byte level)

The key codec in `nv-stx-metadata::key` is the only code that builds TiKV keys [ARCH] (MVP §6 L387). Any keyspace prefix that the pinned TiKV client adds is outside this layout [PROPOSED] (OD-MD-08).

#### 3.4.1 Common key header

| Offset | Size | Field | Value | Tag |
|---|---|---|---|---|
| 0 | 1 | `key_format` | `0x01` for this version | [PROPOSED] |
| 1 | 1 | `domain_class` | `0x10`, `0x20`, `0x30`, `0x31`, `0x40` (§3.3) | [PROPOSED] |

Bed tooling note (XO ruling, 6 November 2026, #808): CP-019's `bed-meta-probe` example writes and deletes one key with
the prefix `0xFE nvstx-bed-meta-probe/` in a dev bed's TiKV, outside `key_format`, to prove the store serves. It is
never built into product code or run against a product deployment, and no product key ever starts with `0xFE`.

Per domain, after the two header bytes:

| Domain | Following bytes | Tag |
|---|---|---|
| Namespace `0x30` | `tenant_id[16]`, `namespace_id[16]`, `family[1]`, family tuple | [ARCH] tenant and namespace lead every customer key (MVP §6 L470-L488); [PROPOSED] byte form |
| NamespaceStaging `0x31` | `tenant_id[16]`, `namespace_id[16]`, `restore_id[16]`, `family[1]`, family tuple (same family tags as `0x30`) | [PROPOSED] |
| Infrastructure `0x10` | `family[1]`, family tuple | [PROPOSED] |
| Administrative `0x20` | `scope[1]` (`0x00` system, `0x01` tenant), `tenant_id[16]` only when scope is `0x01`, `family[1]`, family tuple | [PROPOSED] |
| Deployment `0x40` | `family[1]`, family tuple | [PROPOSED] |

#### 3.4.2 Component encodings

| Component | Encoding | Order property | Tag |
|---|---|---|---|
| `id128` (every ID type in the table below) | 16 raw bytes in SEAM-02's canonical binary form (SEAM-02 §3.2; all-zero is invalid and rejected except in fields this document marks zero-when-absent) | Byte order of the ID | [PROPOSED]; SEAM-02 §3.2 fixes entity IDs at 128 bits (OD-DM-01); if SEAM-02 changes, the codec changes in the same change |
| `u16`, `u32`, `u64` | Fixed-width big-endian | Numeric ascending | [PROPOSED] |
| `inv_u64` | Bitwise NOT of the value, big-endian | Numeric descending | [PROPOSED] |
| `esc` (object key, bucket name, prefix, endpoint alias, binding key, idempotency key, consumer ID, user name) | Each `0x00` byte becomes `0x00 0xFF`; terminator `0x00 0x01` | Byte-lexicographic order of the raw bytes, including when one is a prefix of another | [ARCH] exact S3 byte order with unambiguous tuple encoding (MVP §6 L492); [PROPOSED] scheme |
| `generation` (internal generation) | `id128` of the SEAM-02 `InternalGenerationId` (kind `0x0004`), 16 bytes; never combined with a sequence number | Byte order of the random ID (no time meaning); newest-first order comes from `inv_u64(version_seq)` in ObjectVersionOrder `0x19`, never from these bytes | [PROPOSED] per SEAM-02 OD-DM-02 and OD-DM-15 (a), which keep the [ARCH] version key `(…, object-key, internal-generation-id)` (MVP §6 L474) (closes OD-MD-04) |
| `digest` | `alg[1]` then fixed-length digest (`0x01` = SHA-256, 32 bytes); algorithm registry shared with SEAM-04 | Byte order | [PROPOSED] |
| `typed_value` | `type[1]` then order-preserving payload (table below) | Ascending per type | [PROPOSED] |

`id128` types used in MD keys and values [PROPOSED]. Every type is a SEAM-02 `TypedId`; MD encodes the bytes and never generates the value (§3.18 rule "MD inserts kernel-minted IDs"):

| Type | SEAM-02 ID kind | Used in |
|---|---|---|
| `TenantId`, `NamespaceId`, `BucketId` | `0x0001`, `0x0002`, `0x0003` | Key headers and tuples everywhere |
| `InternalGenerationId` | `0x0004` | `generation` component (0x11, 0x14, 0x15, 0x17, 0x19 value, 0x50, 0x81, 0xA0) |
| `UploadId`, `CommitId`, `ManifestId`, `RecordId` | `0x0005`, `0x0006`, `0x0007`, `0x0008` | Multipart families; PublicationMarker `0x16`; ManifestPage `0x20`; RecordDirectory/RecordPin/SupersedingEnvelope |
| `SegmentId`, `AllocationId`, `EcGroupId` (stripe ID) | `0x0009`, `0x000A`, `0x000B` | SegmentInventory `0x28`, Allocation `0x27`, StripeDescriptor `0x25` |
| `SecurityDomainId`, `NamespaceProfileId`, `BucketEncryptionProfileId`, `PrincipalId` | `0x000C`, `0x000D`, `0x000E`, `0x000F` | FingerprintIndex, profile families `0xC0`-`0xC2`, principal fields |
| `NodeId`, `PoolId` | `0x0010`, `0x0012` | Infrastructure families, NodeTimeStatus, AuditForwardCursor |
| `RackId`, `EndpointId`, `CredentialId` | `0x0014`, `0x0015`, `0x0018` | Rack `0x1C`; EndpointRecord `0x19` and endpoint index/tombstone values; administrative credential families (SEAM-14 `CredentialKind` inside the value) |
| `ServerId`, `SiteId`, `PowerDomainId`, `DependencyId`, `InstanceId` | `0x0027`, `0x0028`, `0x0029`, `0x002A`, `0x002B` | Topology families `0x1B`-`0x20`; `InstanceId` (in SEAM-02 `InstanceRef { id, generation }` where a fenced instance is meant, SEAM-02 §3.7) also in BrokerInstance `0x07`, GcCoordinatorLease and ProtectedTimestampLease holders, RoutingHint `0xA0` and `CandidateHolder` (§3.16) |
| `MetadataDeploymentId` | `0x002C` | `md_deployment_id` fields; DeploymentDescriptor (OD-MD-11) |
| `BindingId`, `JobId` and other EXT IDs (`DerivedArtifactId`, `ReceiptId`) | SEAM-16 range `0x0040`-`0x005F` (`BindingId` `0x0043`, `JobId` `0x0045`) | Extension families `0x80`-`0x85`, `0x17` |
| `KeyId`, `KeyHierarchyId` | SEAM-15 `0x0060`, `0x0064` | SupersedingEnvelope `0x26` tuple, NamespaceDescriptor references |
| `RepositoryId`, `RestoreId` | SEAM-24 `0x0081`, `0x0083` | `0xB0` (kind `0x05`, `0x0B`); NamespaceStaging header |
| `ShardId` | SEAM-18 `0x00A2` | TelemetryAssignment `0x11` (SEAM-18 OD-TEL-20) |
| `ReservationId`, `GrantId` | SEAM-21 range (`0x00B0`-`0x00BF` per SEAM-02 OD-DM-20) | `0x60`, `0x62`, guards |
| `RealmId`, `ProviderInstanceId`, `GroupId`, `RoleId`, `RoleBindingId`, `LoginTransactionId`, `DescriptorId`, `DestinationGrantId`, `AccountMappingId` | SEAM-14 `0x00D0`, `0x00D1`, `0x00D2`, `0x00D3`, `0x00D4`, `0x00D5`, `0x00D7`, `0x00D8`, `0x00D9` | Administrative AUZ families (§3.4.6), SecurityDescriptor `0x41`, FolderSecurity `0x40`, namespace AUZ families `0x42`-`0x44` |
| `MvccLeaseId` (MVCC protected-timestamp and snapshot lease; renamed from `LeaseId` so it cannot be confused with SEAM-15 `LeaseId` `0x0061`, a KMS lease) | `0x0021` (`mv`) | Deployment families `0x05`/`0x06`/`0x07`, RecordPin `Snapshot`, continuation payload `snapshot_lease_id` |
| `OutboxEventId` (renamed from `EventId`) | `0x0022` (`oe`) | OutboxEvent `0x70` |
| `StagingLeaseId` (renamed from `StagingId`) | `0x0020` (`sl`) | StagingLease `0x24`, MultipartUpload |

Zero-when-absent fields [PROPOSED]: the only `id128` fields in which an all-zero value is valid, each meaning "not applicable". Everywhere else all-zero is rejected (`MD_KEY_MALFORMED` in a key, `MD_VALUE_MALFORMED` in a value).

| Field | Zero means |
|---|---|
| PluginBinding `0x80` `scope_id` | Namespace-level binding (no bucket) |
| PluginBinding `0x80` `binding_id` (with `generation = 0`) | The scope's binding-set head row (§3.6.11 R23) |
| ProcessingState `0x81` `binding_id` (with `binding_gen = 0`) | The version-level release row (§3.6.7) |
| BudgetGrant infrastructure `0x0A` `tenant_id` | Grant kind `0x00` `SystemGuaranteeLedger` only (SEAM-21 §3.8.1, OD-ADM-10) |
| BudgetGrant `0x0A` `namespace_id` | Grant kinds `0x00`, `0x03` `TenantEnvelope`, `0x04` `PrincipalEnvelope` only (SEAM-21 OD-ADM-10) |
| BudgetGrant `0x0A` `user_id` | Grant kinds `0x00`, `0x01` `NamespaceGrant`, `0x03` only |
| Quota families `0x60`-`0x63` `scope_id` | `scope_kind` `0x01` System only (SEAM-21 §3.9.1) |
| PolicyStripe `0x05` `scope_id` | `scope_kind` Namespace and System only (§3.8) |
| RecordDirectory `0x22` placement `node_id`, `pool_id` | Kind-2 (stripe member) locator (§3.6.3) |

Escaping is applied byte by byte, so `esc(A + B)` without the terminator equals `esc(A)` without terminator followed by `esc(B)`. Decoding rejects any `0x00` not followed by `0xFF` or `0x01` (`MD_KEY_MALFORMED`) [PROPOSED]. Object keys are never normalized: case, Unicode encoding, repeated and trailing slashes are preserved byte for byte [ARCH] (MVP §7 L528; ADMIN §9.1 L271).

Typed index values:

| Tag | Type | Payload | Tag |
|---|---|---|---|
| `0x01` | bool | 1 byte `0x00`/`0x01` | [PROPOSED] |
| `0x02` | i64 | `(v as u64) ^ 0x8000_0000_0000_0000`, big-endian | [PROPOSED] |
| `0x03` | u64 | big-endian | [PROPOSED] |
| `0x04` | f64 | IEEE bits; if sign bit set, bitwise NOT, else XOR `0x8000_0000_0000_0000`; NaN rejected; `-0.0` canonicalized to `+0.0` before encoding so equal values have one key | [PROPOSED] |
| `0x05` | timestamp | i64 nanoseconds since Unix epoch UTC, encoded as `0x02` payload | [PROPOSED] |
| `0x06` | string | `esc` of exact UTF-8 bytes, at most 512 bytes before escaping | [PROPOSED] |
| `0x07` | bytes | `esc`, at most 512 bytes before escaping | [PROPOSED] |

#### 3.4.3 Range construction

| Operation | Range (half-open `[start, end)`) | Tag |
|---|---|---|
| Prefix `P` within family header `H` | `start = H + esc_unterminated(P)`; `end = strinc(start)` | [PROPOSED] |
| Empty prefix | `start = H`; `end = strinc(H)` | [PROPOSED]; [ARCH] empty-prefix and range-end broker paths are tested (MVP §6 L387) |
| `strinc(b)` | Drop trailing `0xFF` bytes, increment the last remaining byte; an empty or all-`0xFF` input is an error, never an open-ended range | [PROPOSED] |
| Exclusive start after key `K` (StartAfter, token resume) when `K` is the last tuple component (ObjectHead) | `start = H + esc(K) + 0x00` | [PROPOSED] |
| Skip every entry of key `K` when more tuple components follow (ObjectVersion, ObjectVersionOrder, RichMetadataPage, UploadByKey) | `start = strinc(H + esc(K))`; resuming inside `K` uses the full encoded key of the last returned entry plus `0x00` | [PROPOSED] |
| Delimiter skip after common prefix `CP` | Emit `CP` once, seek to `strinc(H + esc_unterminated(CP))` | [PROPOSED]; [ARCH] prefix range skipping instead of enumerating descendants (MVP §13 L993) |

[PROPOSED] Every scan the broker issues has both bounds inside the scope's family header; no scan ever crosses into another family, namespace or domain (INV-MD-07). Reverse scans are available only to trusted kernel code within the same bounds; facades reject them [ARCH] (MVP §18 L1295).

#### 3.4.4 Namespace-domain family registry

Key = `01 30 tenant_id namespace_id family` followed by the tuple below. "Semantics" names the seam that owns field meaning; MD owns the bytes. The key order follows the [ARCH] identity hierarchy `tenant -> namespace -> bucket -> object key -> version` (MVP §1 L40). [ARCH] Bucket-name uniqueness is local to a namespace, so `prod/acme`, `test/acme` and `prod/other-tenant` may each hold a bucket named `models` (MVP §6 L446); BucketNameCatalog therefore sits under the namespace header, never in the infrastructure domain.

| Tag | Family | Tuple after family byte | Semantics | Source and tag |
|---|---|---|---|---|
| `0x01` | NamespaceDescriptor | (none) | MD, DM | [ARCH] (MVP §6 L411); [PROPOSED] layout |
| `0x02` | BucketNameCatalog | `bucket_name:esc` | MD, S3 | [ARCH] `(tenant, namespace, bucket-name)` (MVP §6 L472) |
| `0x03` | BucketRecord | `bucket_id` | MD, S3, LK | [PROPOSED] (MVP §6 L411, L472; §7 L548) |
| `0x04` | BucketIdTombstone | `bucket_id` | MD | [ARCH] retired IDs tombstoned (MVP §6 L464) |
| `0x05` | PolicyStripe | `scope_kind:u8`, `scope_id:id128`, `stripe:u16` | MD (generations from AUZ) | [PROPOSED] physical form of the SEAM-14 §3.12 guard keys (§3.8): `scope_kind` `0x01` Namespace (`NsPolicy`, `scope_id` zero), `0x02` Bucket (`BucketPolicy`, `scope_id` = `bucket_id`); kinds `0x03`-`0x05` (Principal, Tenant, System mirrors) reserved for OD-MD-24 (MVP §6 L498; OD-MD-07) |
| `0x06` | PolicyDocument | `scope_kind:u8`, `scope_id:id128`, `doc_kind:u8` | AUZ | [PROPOSED] |
| `0x07` | IdentityMapping | Subject row: `subject_kind:u8` (`0x01` Principal, `0x02` Group; `0x00` invalid; `0x03`-`0xFE` reserved), `subject_id:id128` (SEAM-02 `PrincipalId` or `GroupId`). SID lookup row: leading byte `0xFF`, then `sid:esc` (the SID's MS-DTYP binary form, the bytes a self-relative descriptor carries; ≤ 68 bytes before escaping, since SEAM-14 `Sid` has at most 15 sub-authorities) | AUZ (CP-018) | [ARCH] SID/group mappings are bound to the namespace and its trusted identity realm (MVP §6 L452) and map principals to SID/group tokens within the namespace's identity realm (MVP §13 L979). [PROPOSED] key and lookup form (SEAM-14 §3.3, §3.14; OD-AUZ-17): the namespace header carries the realm binding because SEAM-14 §3.14 (OD-AUZ-10) gives each namespace one SID realm, separate from login realms. The subject-row value is SEAM-14 `identity-mapping.v1`. The SID-row value is `{subject_kind:u8, subject_id:id128, mapping_generation:u64, state:u8}` (`state` `0x01` Active, `0x02` Retired, `0x00` invalid), told apart from subject rows by the leading key byte. CP-018 writes both rows and the `NsPolicy` guard bump (§3.8) in one namespace transaction. A lookup by subject is one point read; a lookup by SID is a point read on the SID row, then on the subject row at the same snapshot. Listings scan subject rows only (`subject_kind` `0x01`-`0x02`). SID rows are kept `Retired`, never deleted or re-pointed (SEAM-14 §3.14). The external-identity key `(authority_scope, tenant_or_realm, provider_instance_id, issuer, subject)` is stored only in administrative AccountMapping `0x0C` (§3.4.6), never here |
| `0x08` | S3Credential | `access_key_id:esc` | AUZ | [ARCH] namespace-bound S3 credentials (MVP §6 L448); [PROPOSED] (0.21) value `S3CredentialBody` (§3.6.11 R17), written only together with its S3CredentialById `0x45` row (R18) |
| `0x09` | ProviderProfile | `service_role:u16`, `generation:inv_u64` | EXT, DM | [ARCH] (MVP §6 L486) |
| `0x0A` | BucketConfigDocument | `bucket_id`, `config_kind:u16` | S3, EXT, ADM | [ARCH] canonical bucket configuration (MVP §7 L530); [PROPOSED] `config_kind` registry: `0x0000` invalid; `0x0001`-`0x00FF` S3 bucket configuration documents, codes assigned by SEAM-07; `0x0100` bucket limits document (SEAM-21 §3.8.3, OD-ADM-10); `0x0200`-`0x02FF` EXT bucket configuration, codes assigned by SEAM-16; the rest reserved. The list lives in `schemas/records/md/key-layout.v1.toml` |
| `0x0B` | Idempotency | `actor_id:id128`, `idem_key:esc` | MGT | [ARCH] (ADMIN §3 L100) |
| `0x0C` | LockPolicy | `scope_kind:u8`, `scope_id:id128`, `prefix:esc` | LK | [ARCH] (MVP §7 L566) |
| `0x0D` | SecretReference | `ref_id:id128` | KEY, MGT (metadata only; never secret values) | [ARCH] `N/secret-references` with metadata-only readback (ADMIN §9.2 L284); [PROPOSED] stored here |
| `0x0E` | Destination | `dest_id:id128` | EXT, BAK | [ARCH] `N/destinations`, `N/delivery-policies` (ADMIN §9.2 L285); [PROPOSED] stored here |
| `0x0F` | NamespaceFence | (none) | LK | [ARCH] restore/DR promotion advance the namespace fencing epoch before writes (MVP §14 L1013; §7 L572); [PROPOSED] value = SEAM-06 `schemas/records/lk/namespace-fence.v1` (SEAM-06 §3.17), bytes only |
| `0x10` | ObjectHead | `bucket_id`, `key:esc` | MD | [ARCH] (MVP §6 L473) |
| `0x11` | ObjectVersion | `bucket_id`, `key:esc`, `generation:id128` | MD, LK | [ARCH] key `(…, bucket-id, object-key, internal-generation-id)` (MVP §6 L474) |
| `0x12` | WriterLock | `bucket_id`, `key:esc` | LK | [ARCH] distinct family from head (MVP §6 L475; §7 L562) |
| `0x13` | ChildPrefixIndex (optional) | `bucket_id`, `parent:esc`, `child_segment:esc` | MD | [ARCH] optional child-prefix index (MVP §13 L993); [PROPOSED] layout |
| `0x14` | RichMetadataPage | `bucket_id`, `key:esc`, `generation:id128`, `page:u32` | MD | [ARCH] (MVP §7 L526) |
| `0x15` | ObjectTags | `bucket_id`, `key:esc`, `generation:id128` | MD, S3 | [PROPOSED] (MVP §7 L513) |
| `0x16` | PublicationMarker | `commit_id:id128` (SEAM-02 `CommitId`) | MD, IO | [PROPOSED] (MVP §9 L597); exclusion key of SEAM-05 §3.7 |
| `0x17` | DerivedArtifact | `bucket_id`, `key:esc`, `generation:id128`, `artifact_id` | EXT | [ARCH] (MKT §8 L269) |
| `0x18` | WriterLockStateIndex | `state:u8`, `bucket_id`, `key:esc` | LK | [PROPOSED]: written in the same transaction as every WriterLock state change so the SEAM-06 orphan sweeper pages active locks without scanning heads; never a lock authority itself |
| `0x19` | ObjectVersionOrder | `bucket_id`, `key:esc`, `inv_u64(version_seq)` | MD | [PROPOSED] MD-owned ordering index per SEAM-02 OD-DM-15 (a); value `{generation: InternalGenerationId, kind: Object \| DeleteMarker}`; written in the publication transaction together with `0x11`; never an authority (the `0x11` record is) |
| `0x1A` | ReadLease | the leased record's family byte, then that record's key remainder (key = the leased record's namespace header ‖ `0x1A` ‖ its family byte and key remainder) | MD (CP-019) | [PROPOSED] (#1140; q40 B; family confirmed free by nv-stx5) storage's read lease on one mutable record (R20). Leased families: `0x03`, `0x05`, `0x06`, `0x08`, `0x10`, `0x11`, `0x15`, `0x20`, `0x22`, `0x45`, `0x81`. A populate holds one token per node per row. Every writer rewrites the row in its commit with all holders kept and marked revoked, and removes only the holders it waited out (INV-MD-62). Lease rows count against INV-MD-08's bound (key + 512 B each, `ROW_VALUE_MAX`); a write set that exceeds it fails closed with `MD_BOUND_EXCEEDED`. The row is CP-019-private: it is never read through the registry's `decode_value` path, and nothing scans `0x1A`. Ephemeral: excluded from backup (SEAM-24 §3.7.4); namespace delete, OD-MD-38 |
| `0x20` | ManifestPage | `manifest_id`, `page:u32` | MD, PF | [ARCH] (MVP §6 L476) |
| `0x21` | FingerprintIndex (optional, CP-009) | `security_domain:id128`, `digest`, `encoding_version:u16` | MD | [ARCH] MVP §6 L477 fingerprint-index part (row updated by operator decision, 31 October 2026 (D15)): optional, only when CP-009 deduplication is selected, mapping to candidate record IDs (MVP §23 L1764; OD-MD-20 closed) |
| `0x22` | RecordDirectory (mandatory) | `record_id` | MD, PF, IO | [ARCH] immutable namespace-owned record IDs for location, protection, pins and generation (MVP §23 L1764); [ARCH] MVP §6 L477 record directory (updated by operator decision, 31 October 2026 (D15); OD-MD-20 closed) |
| `0x23` | RecordPin | `record_id`, `pin_kind:u8`, `holder:id128` | IO | [PROPOSED] (MVP §10 L748-L750) |
| `0x24` | StagingLease | `staging_id:id128` (SEAM-02 `StagingLeaseId`) | IO | [ARCH] staged under upload leases (MVP §6 L496); [PROPOSED] value schema §3.6.3 |
| `0x25` | StripeDescriptor (M2) | `stripe_id:id128` (SEAM-02 `EcGroupId`) | PF, IO | [ARCH] EC layouts persist coding matrix/version, fragment order, lengths, checksums and encryption descriptors (MVP §11 L772); [PROPOSED] value = SEAM-04 §3.12 stripe descriptor bytes verbatim; written from M2 |
| `0x26` | SupersedingEnvelope | `record_id`, `key_id:id128` (SEAM-15 `KeyId`), `inv_u64(key_version)` | PF, KEY | [ARCH] same-provider rotation may rewrap DEKs without rewriting object data (MVP §10 L643); [PROPOSED] SEAM-04 OD-PF-18 (b); newest key version first |
| `0x27` | Allocation | `allocation_id` | PF, TOP | [ARCH] namespace-owned allocation descriptors carry immutable tenant/namespace, allocation ID and generation (MVP §5 L357); [PROPOSED] authoritative allocation state per SEAM-04 OD-PF-17 (`ALLOC.desc` holds identity) |
| `0x28` | SegmentInventory | `allocation_id`, `segment_id` | PF | [PROPOSED] (SEAM-04 §11): authoritative segment inventory used by CP-017 and recovery |
| `0x30` | MultipartUpload | `bucket_id`, `upload_id` | MD, S3 | [PROPOSED] header for (MVP §6 L478) |
| `0x31` | MultipartPart | `bucket_id`, `upload_id`, `part:u16` (SEAM-02 `PartNumber`) | MD, S3 | [ARCH] (MVP §6 L478) |
| `0x32` | UploadByKey | `bucket_id`, `key:esc`, `initiated_ns:u64`, `upload_id` | MD | [PROPOSED] |
| `0x40` | FolderSecurity | `bucket_id`, `exact_prefix:esc` | AUZ (CP-018) | [ARCH] (MVP §6 L479; §13 L985) |
| `0x41` | SecurityDescriptor | `descriptor_id` | AUZ | [ARCH] (MVP §13 L979) |
| `0x42` | NamespaceMembership | `principal_id` | AUZ | [PROPOSED] SEAM-14 §3.3 stores it in the namespace's policy domain so data-plane checks stay namespace-local; value = SEAM-14 `namespace-membership.v1` |
| `0x43` | NamespaceRoleBinding | `binding_id` (`RoleBindingId`) | AUZ | [PROPOSED] SEAM-14 `role-binding.v1` whose scope is `Namespace`, `Bucket` or `Prefix`, stored here so the binding change and the `NsPolicy`/`BucketPolicy` guard bump (§3.8) commit in one namespace transaction; System- and Tenant-scope bindings are administrative `0x06` |
| `0x44` | DestinationGrant | `grant_id` (`DestinationGrantId`) | AUZ, EXT | [ARCH] destination grants persist through CP-019 (MKT §16 L712; MKT §4 L151); [PROPOSED] value = SEAM-14 §3.16 `destination-grant.v1` (the family SEAM-16 §3.8 asks for) |
| `0x45` | S3CredentialById | `credential_id` (SEAM-02 `CredentialId`) | AUZ, MD | [PROPOSED] (0.16; D36 D12 B6, owner ruling of 3 November 2026) the index from a credential's ID to its `0x08` key: value `S3CredentialById { access_key_id }` (§3.6.11 R16). Written in the same transaction as each S3Credential `0x08` create or delete; a re-created credential deletes its `0x45` row and creates a new one, never re-points it. The §3.8 `Credential(c)` guard resolves `0x45` → `0x08` with both reads at the transaction's one read timestamp |
| `0x50` | IndexEntry | `bucket_id`, `field_id:u32`, `typed_value`, `key:esc`, `generation:id128` | MD | [ARCH] field order (MVP §6 L480); [PROPOSED] the last component is the internal generation (`generation:id128`) in place of the table's `version-id`, because public `versionId` can be `null` and is not a unique identity (MVP §6 L494) |
| `0x51` | IndexDefinition | `bucket_id`, `field_id:u32` | MD | [ARCH] (ADMIN §9.2 L279) |
| `0x60` | QuotaReservation | `scope_kind:u8`, `scope_id:id128`, `reservation_id` | ADM | [ARCH] (MVP §6 L481) |
| `0x61` | UsageCounterShard | `scope_kind:u8`, `scope_id:id128`, `dimension:u16`, `shard:u16` | ADM | [ARCH] (MVP §6 L481); [PROPOSED] sharding |
| `0x62` | GrantInstance | `grant_kind:u8`, `grant_id` | ADM | [ARCH] (MVP §6 L458) |
| `0x63` | UsageReconciliation | `scope_kind:u8`, `scope_id:id128` | ADM | [ARCH] (MVP §6 L481) |
| `0x70` | OutboxEvent | `partition:u16`, `commit_order:u64`, `event_id:id128` (`OutboxEventId`) | MD | [ARCH] (MVP §6 L482) |
| `0x71` | OutboxPartitionHead | `partition:u16` | MD | [PROPOSED] (OD-MD-06) |
| `0x72` | OutboxConsumer | `consumer_id:esc`, `partition:u16` | MD | [PROPOSED] |
| `0x80` | PluginBinding | `scope_id:id128` (bucket ID or all-zero for namespace), `binding_id`, `generation:inv_u64` | EXT | [ARCH] (MVP §6 L483) |
| `0x81` | ProcessingState | `binding_id`, `binding_gen:u64`, `bucket_id`, `key:esc`, `generation:id128` | EXT, IO | [ARCH] (MVP §6 L484); [PROPOSED] the row with all-zero `binding_id` and `binding_gen = 0` is the version-level release row (§3.6.7) |
| `0x82` | Job | `job_id` | EXT | [ARCH] (MVP §6 L485) |
| `0x83` | JobQueueIndex | `state:u8`, `due_ns:u64`, `job_id` | EXT | [PROPOSED] |
| `0x84` | Schedule | `schedule_id` | EXT | [ARCH] `N/schedules` with timezone/trigger state (ADMIN §9.2 L286); durable job and schedule family (MVP §6 L485) |
| `0x85` | BindingState | `binding_id`, `binding_key:esc` | EXT | [ARCH] (MKT §9 L406) |
| `0x86` | JobIdempotencyIndex | `idem_key:digest` | EXT | [PROPOSED] (#1655 d39f07bc1, WP-D2-04 task 2 slice 5; tag cleared with nv-stx8 and nv-stx5, 9 November 2026) the SEAM-16 §3.18.3 `IdempotencyKey` (32 bytes) → the job holding it: value JobIdempotencyEntry `{job_id}` (`job.v1.proto`), written expected-absent in the enqueue transaction that writes the Job `0x82` and its `0x83` entry, and never removed; an enqueue whose key is held resolves to that job, whatever its state, and writes nothing |
| `0x90` | AuditBatch | `stream_kind:u8`, `partition:u16`, `batch_seq:u64` | TEL | [PROPOSED] requested by SEAM-18 §13 (R1 sealed batches, OD-TEL-04) |
| `0x91` | AuditStreamHead | `stream_kind:u8`, `partition:u16` | TEL | [PROPOSED] (SEAM-18 §13) |
| `0x92` | AuditForwardCursor | `node_id`, `boot_seq:u32` | TEL | [PROPOSED] (SEAM-18 §13) |
| `0x93` | AuditExportCursor | `sink_id:id128`, `stream_kind:u8`, `partition:u16` | TEL | [PROPOSED] (SEAM-18 §13) |
| `0xA0` | RoutingHint | `bucket_id`, `key:esc`, `generation:id128`, `page:u32` | MD, TOP | [ARCH] (MVP §6 L487) |
| `0xB0` | BackupRecord | `kind:u8`, `id:id128`; kind `0x05` (`CheckpointBySeq`) only: an additional `sub:u64` suffix; kind `0x0B` (`BackupKeyDependency`) only: `id` = `key_id` (SEAM-15 `KeyId`) and the same `sub:u64` suffix carrying `key_version`; the repositories that depend on that key version are in the value (SEAM-24 §3.12.1) | BAK | [ARCH] namespace backup records (MVP §14 L1003); key versions retained while backups depend on them (MVP §10 L680); [PROPOSED] `sub:u64` suffix for ordered checkpoint listing (SEAM-24 OD-BAK-07 (a)) and for the SEAM-24 key-dependency index that SEAM-06 §3.18 and SEAM-22 §3.20 guard 3 read, frozen at M0 with the other SEAM-24 additions |
| `0xC0` | NamespaceSecurityProfile | `profile_version:u64` (SEAM-02 `ProfileVersion`) | DM | [ARCH] versioned profile persisted at namespace creation, immutable identity (MVP §4 L322; CONF §1.2 L46); [PROPOSED] every version retained; value = SEAM-02 `namespace-security-profile.v1` |
| `0xC1` | BucketEncryptionProfile | `bucket_id` | DM, KEY | [ARCH] selected at bucket creation, explicit `none` or an approved suite (MVP §10 L653); [PROPOSED] value = SEAM-02 `bucket-encryption-profile.v1`; written in the bucket-create transaction and never updated (SEAM-02 §3.10: every bucket has exactly one, `none` included); as built (S4.10a #3748 23544db335; the SEAM-02/SEAM-03 owner's rulings Q1-Q3 of 22 November 2026): body `schema_id` `0x0201` v1, SEAM-02's `BucketEncryptionProfile` DM-CBE bytes (struct code `0x0204` v1) verbatim under SEAM-02's high byte (§3.5 rule; `crates/nv-stx-metadata/src/records/bucket_encryption_profile.rs:10-14`); CP-019 `stage_create` inserts it if absent beside the `0x02` entry and the `0x03` record, mode `none` included, its id the BucketRecord's `encryption_profile`, `created_with` = (the version of the `0xC0` row this transaction read, or 1 with no row; the request scope's `policy_generation`) (`providers/cp-019-tikv-metadata/src/bucket_admin.rs:614-641`, `:729-735`); the gate admits a `0xC1` put only from a BucketAdmin CreateBucket scope as an insert (`scope_gate.rs:4229-4236`). Nothing backfills a bucket created before #3748 (no row) |
| `0xC2` | BucketTransformConfig | `bucket_id`, `inv_u64(pipeline_generation)` | DM, EXT, IO | [ARCH] pipeline generation pinned at write (MVP §9 L592); [PROPOSED] value = SEAM-02 `bucket-transform-config.v1`; newest generation first |
| `0xC3` | SecurityDomainRegistration | `security_domain` (SEAM-02 `SecurityDomainId`) | MD, KEY | [PROPOSED] as built (S4.10b2-1 #3773 41c665b4f9; the SEAM-03 owner's ruling of 22 November 2026): one record per (namespace, security domain), MD's projection of a key-domain registration the KMS accepted (SEAM-22 op `0x0201`; the KMS state stays SEAM-15/SEAM-22's); body `schema_id` `0x0353` v1 (§3.6.11); field 1 equals the key's security domain on every read and write; written only under `ScopePurpose::SecurityDomainRegistrationAdmin` (59, §3.3), insert-if-absent, never rewritten |
| `0xE7` | ObjectGroup | `bucket_id`, `key:esc`, `family:u8` | MD, IO | [PROPOSED] (#1320, #1376; D37 key layout K1, plan K-6, operator ruling q50) one object's records under one prefix: the namespace header ‖ `0xE7` ‖ `bucket_id` ‖ `esc(key)`, then the grouped logical family byte and that family's own tuple without its `bucket_id` and `key`. The grouped families are `0x11`, `0x12`, `0x16`, `0x19`, `0x20`, `0x22` and `0x81` (`families.rs` `GROUPED`); any other inner family is `MD_KEY_MALFORMED`. `0x10` and `0x80` stay flat. The value header names the logical family, never `0xE7` (`key.rs` `record_family`) |

[ARCH] The writer-lock family shares the `(bucket_id, key)` tuple with the head but is a distinct family, so lock identity exists for keys not yet created (MVP §6 L475; §7 L562). [ARCH] Ordered object records are range-sharded within each namespace so prefix LIST scans only relevant ranges; hash-oriented chunk records (`0x21`, `0x22`) distribute independently (MVP §6 L492). [PROPOSED] Hot-range splitting and leader redistribution use the database's own scheduling as qualified in M0 (no nv-stx rebalancer); the listing families `0x10`/`0x11`/`0x19` are never hashed.

[PROPOSED] Tag allocation: MD owns every family tag. The audit tags `0x90`-`0x93` (namespace), `0x12`-`0x15` (infrastructure) and `0x20`-`0x22` (administrative) are allocated as SEAM-18 §13 requested them. The DM profile families, proposed for `0x90`-`0x92` in the cross-seam audit, would collide with SEAM-18's earlier request and are allocated `0xC0`-`0xC2` instead; likewise the LK time records proposed for infrastructure `0x12`-`0x14` are allocated `0x16`-`0x18` (§3.4.5). The namespace AUZ families `0x42`-`0x44`, the infrastructure endpoint and topology families `0x19`-`0x20` and the administrative AUZ families `0x0E`, `0x0F` and `0x23`-`0x2A` were allocated in the cross-seam reconciliation for SEAM-12, SEAM-11 and SEAM-14 (AUZ owns the logical schemas and MD the bytes, SEAM-14 OD-AUZ-17). Neighbour documents cite these tags from this registry, and every new namespace-domain family also needs a SEAM-24 §3.7.4 backup row (§13 item 5).

#### 3.4.5 Infrastructure-domain family registry

Key = `01 10 family` followed by the tuple. [ARCH] The catalog contains only protected tenant/namespace ownership, endpoint routing, placement, opaque budget allocations and aggregate health; never object names, user metadata, ACLs, key material or object-lock state (MVP §6 L424).

| Tag | Family | Tuple | Semantics | Source and tag |
|---|---|---|---|---|
| `0x01` | TenantOwnership | `tenant_id` | MD, MGT | [ARCH] (MVP §6 L424) |
| `0x02` | NamespaceOwnership | `tenant_id`, `namespace_id` | MD, DM | [ARCH] (MVP §6 L424) |
| `0x03` | NamespaceIdRegistry | `namespace_id` | MD | [ARCH] nonrecycled IDs (MVP §6 L413) |
| `0x04` | EndpointAlias | `reversed_alias:esc` (the alias's DNS labels in reverse order joined by `.`, e.g. `com.example.s3.acme.prod`, so suffixes are contiguous for longest-suffix virtual-host lookup) | NET | [ARCH] endpoint registry (MVP §6 L446); [PROPOSED] key and value per SEAM-12 §3.8.5: value `{endpoint_id, generation, state}` |
| `0x05` | EndpointTombstone | `endpoint_id`, `generation:inv_u64` | NET | [ARCH] retired endpoint generations stay tombstoned (MVP §6 L464); [PROPOSED] per SEAM-12 §3.8.5, value `{retired_at_ms, aliases}`, never deleted |
| `0x06` | RoutingGeneration | (none) | NET, TOP | [ARCH] signed routing/configuration generation (MVP §6 L426) |
| `0x07` | Node | `node_id` | TOP | [ARCH] (MVP §6 L488; §12 L973) |
| `0x08` | Pool | `pool_id` | PF, TOP | [ARCH] (MVP §6 L488) |
| `0x09` | PlacementGeneration | (none) | TOP | [ARCH] (MVP §12 L973) |
| `0x0A` | BudgetGrant | `tenant_id`, `grant_kind:u8`, `namespace_id`, `user_id:id128`; `tenant_id`, `namespace_id` and `user_id` are zero-when-absent per grant kind (§3.4.2; SEAM-21 §3.8.1 kinds `0x00`-`0x04`) | ADM | [ARCH] (MVP §6 L458; ADMIN §6 L214); [PROPOSED] per-kind zero fields (SEAM-21 OD-ADM-10) |
| `0x0B` | IngressGroup | `group_id` | TOP, NET | [ARCH] (MVP §12 L856) |
| `0x0C` | AggregateHealth | `subject_kind:u8`, `subject_id:id128` | TOP, TEL | [ARCH] (MVP §6 L424) |
| `0x0D` | CompatibilityState | `component_kind:u8`, `component_id:id128` | DEP, EXT | [ARCH] (MVP §6 L488) |
| `0x0E` | ServiceAssignment | `tenant_id`, `namespace_id`, `role:u16`, `member_id` | TOP, ID | [ARCH] (MVP §12 L856) |
| `0x0F` | TimePolicy | (none) | LK | [ARCH] persisted quorum-backed time policy (MVP §7 L552) |
| `0x10` | PlatformResourceOwnership | `resource_kind:u16`, `resource_id:esc`; `resource_kind` `0xFF00`-`0xFFFF` = NVP registry metadata (`0xFF01` OwnerCatalogEntry, `resource_id` = `esc(owner_id:u16 BE)`), told apart from desired-ownership records by `schema_id` (`0x1A01` desired record, `0x1A02` OwnerCatalogEntry; SEAM-26 §3.6, §3.5 allocation) | NVP | [PROPOSED] (SEAM-26 OD-NVP-01; reserved pending M0 acceptance under MVP §6 L424, which does not name platform ownership; fallback (d) needs no family); no second database (NVI §3 L123); values are SEAM-26 `ResourceOwnershipRecord` and `OwnerRecord` under the §3.5 neighbour-schema rule, with NVP golden fixtures |
| `0x11` | TelemetryAssignment | `site_rack:esc`, `shard_id:id128` (SEAM-02 `ShardId`, kind `0x00A2`; width per SEAM-18 OD-TEL-20) | TEL, TOP | [ARCH] desired telemetry assignments stay in the existing management authority and change only on membership, failure, drain or topology events, never per sample (MVP §12 L824; §16 L1145); [PROPOSED] stored here |
| `0x12` | AuditEvent | `partition:u16`, `seq:u64` | TEL | [PROPOSED] infrastructure-domain R1 audit (SEAM-18 §13, OD-TEL-04 (a)) |
| `0x13` | AuditHead | `partition:u16` | TEL | [PROPOSED] gap-free head per partition, the outbox head pattern of §3.12 (SEAM-18 §13) |
| `0x14` | AuditBatch | `partition:u16`, `batch_seq:u64` | TEL | [PROPOSED] (SEAM-18 §13); as built (OD-TEL-24 infrastructure T2 sealer, #3854 ddf97337fa): `batch_seq` ≥ 1, 0 is `MD_KEY_MALFORMED`; value = SEAM-18's AuditBatch body `0x1201` v1 verbatim, as Administrative `0x22` and namespace `0x90` store it (`crates/nv-stx-metadata/src/records/infra_audit.rs:9-16`, `:100-108`); the only writer is CP-019 `TikvAuthority::seal_infra_audit` (`providers/cp-019-tikv-metadata/src/infra_seal.rs:351`): one pessimistic transaction, insert-if-absent under the next batch row's lock (a present row is a lost race, nothing written); appenders snapshot-read the newest batch for `sealed_through`, never locked. (#3859 b26b3410de) `ScopePurpose::BudgetGrantAdmin` may Scan exactly `infra_audit_batch_range(INFRA_AUDIT_PARTITION)` (partition 0) through `GuardedTxn::last_infra_audit_batch` (one row, newest first, at the start timestamp, never locked; the default answers nothing sealed, which fails closed); no `0x14` get, put or delete under it (`scope_gate.rs:901-911`, `:3974-3985`; `crates/nv-stx-metadata/src/authority.rs:10950-10963`) |
| `0x15` | TelemetryBaselineLease | `partition:u16` | TEL | [PROPOSED] (SEAM-18 §13) |
| `0x16` | TimeFrontier | (none) | LK | [ARCH] persisted quorum-backed time policy; rollback detection (MVP §7 L552); [PROPOSED] value = SEAM-06 §3.15.2 `TimeFrontier` |
| `0x17` | RetentionExpiryBlock | (none) | LK | [ARCH] uncertain time prevents expiry-based deletion until resolved (MVP §7 L552); [PROPOSED] value = SEAM-06 §3.15.2 `RetentionExpiryBlock` |
| `0x18` | NodeTimeStatus | `node_id` | LK | [PROPOSED] value = SEAM-06 §3.15.2 `NodeTimeStatus` |
| `0x19` | EndpointRecord | `endpoint_id` (SEAM-02 `EndpointId`) | NET | [ARCH] endpoint routing records in the catalog (MVP §6 L424, L446); [PROPOSED] primary record per SEAM-12 §3.8.5, value = SEAM-12 `endpoint.v1` (`EndpointRecord`, §3.8.1 there) |
| `0x1A` | EndpointByNamespace | `namespace_id`, `endpoint_id` | NET | [PROPOSED] per-namespace listing for `N/endpoints` (SEAM-12 §3.8.5); header-only value |
| `0x1B` | Site | `site_id` (SEAM-02 `SiteId`) | TOP | [ARCH] cluster routing state (MVP §6 L488; §11 L776); [PROPOSED] value = SEAM-11 §3.4 `Site` |
| `0x1C` | Rack | `rack_id` (SEAM-02 `RackId`) | TOP | [ARCH] rack tags in quorum-controlled state (MVP §12 L973; §11 L791); [PROPOSED] value = SEAM-11 §3.4 `Rack` |
| `0x1D` | Server | `server_id` (SEAM-02 `ServerId`) | TOP | [ARCH] (MVP §11 L776); [PROPOSED] value = SEAM-11 §3.4 `Server` |
| `0x1E` | PowerDomain | `power_domain_id` (SEAM-02 `PowerDomainId`) | TOP | [ARCH] common power domains recorded (MVP §11 L791); [PROPOSED] value = SEAM-11 `PowerDomain`, used while SEAM-11 keeps it a record of its own |
| `0x1F` | Dependency | `dependency_id` (SEAM-02 `DependencyId`) | TOP | [ARCH] actual rack/tray/power dependencies recorded (MVP §3 L82; §12 L846); [PROPOSED] value = SEAM-11 §3.4 `Dependency` |
| `0x20` | Instance | `instance_id` (SEAM-02 `InstanceId`) | TOP | [ARCH] immutable instance identity (MVP §11 L776); [PROPOSED] value = SEAM-11 §3.4 `Instance` (`node_id`, role, `InstanceGeneration`, membership, admission reference, listener refs) |
| `0x25` | MetaRollLease | (none) | MD (CP-019 only, for the agent's SEAM-19 §3.19 metadata-member roll) | [PROPOSED] (OQ-D0-17 (B) slice 3, #3375; the SEAM-03 owner's yes for one infrastructure roll-lease key): the cluster's one TiKV/PD member roll lease, key `01 10 25`, body `0x034E` v1 (§3.6.8, §3.6.11; `nv-stx-metadata` `records/meta_roll_lease.rs:22`) |

[PROPOSED] The endpoint (`0x04`, `0x05`, `0x19`, `0x1A`) and topology (`0x07`-`0x09`, `0x0B`, `0x0E`, `0x1B`-`0x20`) families carry SEAM-12 and SEAM-11 logical records; MD owns only their bytes. None holds object names, user metadata, ACLs, key material or lock state (INV-MD-11; CT-MD-31 lints them). Infrastructure records have no outbox (outboxes are namespace-private, §3.12): every infrastructure transaction that changes an endpoint, ingress group, service assignment, membership, inventory or placement record also advances RoutingGeneration `0x06` in the same transaction, and members learn of the change through the SEAM-11 §3.26 management event stream, which carries revision numbers only, then fetch the new signed snapshot through the management host; namespace-scoped hint invalidations still travel through the affected namespaces' outboxes (`routing.invalidate`). SEAM-12 §3.8.4 cites this path.

[PROPOSED] `0x0F`, `0x10` and `0x12`-`0x18` are protected infrastructure-domain records outside the minimal routing catalog that MVP §6 L424 describes (`0x10` only if SEAM-26 OD-NVP-01 accepts it at M0): SEAM-06 OD-LK-08 recommends "a separate record family in the protected infrastructure metadata domain, not inside the minimal catalog" for the time records (`0x0F`, `0x16`-`0x18`, the record home OD-LK-08 asks for), and SEAM-18 OD-TEL-04 (a) gives infrastructure audit per-domain families. They carry no object names, user metadata, ACLs, key material or per-object lock state, so INV-MD-11 holds and CT-MD-31 lints them like the catalog families.

#### 3.4.6 Administrative-domain family registry

Key = `01 20 scope [tenant_id] family` followed by the tuple. [ARCH] Separate from the routing catalogue and object namespace state (MVP §15 L1065).

| Tag | Family | Scope | Tuple | Semantics | Tag |
|---|---|---|---|---|---|
| `0x01` | TenantRecord | tenant | (none) | MGT | [PROPOSED] |
| `0x02` | TenantNameIndex | system | `name:esc` | MGT | [PROPOSED] |
| `0x03` | ProductRealm | tenant or system | `realm_id` (SEAM-02 `RealmId`) | AUZ | [ARCH] (MVP §20 L1424); [PROPOSED] value = SEAM-14 `realm.v1`, every product login realm |
| `0x04` | Principal (renamed from LocalAccount) | tenant or system (the principal's `home`) | `principal_id` (SEAM-02 `PrincipalId` `0x000F`) | AUZ | [ARCH] product local accounts in CP-019 (MVP §1 L18; ADMIN §3.1 L110); [PROPOSED] value = SEAM-14 §3.3 `principal.v1` |
| `0x05` | PrincipalByLoginName (renamed from LocalAccountByName) | tenant or system | `realm_id`, `login_name:esc` | AUZ | [PROPOSED] value `{principal_id}`; `login_name` is unique within its realm only (SEAM-14 §3.3) |
| `0x06` | RoleBinding (renamed from RoleAssignment) | tenant or system | `binding_id` (SEAM-02 `RoleBindingId` `0x00D4`) | AUZ | [PROPOSED] value = SEAM-14 §3.9 `role-binding.v1` with scope `System` or `Tenant`; subjects are principals or groups; Namespace-, Bucket- and Prefix-scope bindings are namespace family `0x43` |
| `0x07` | TenantInstallation | tenant | `install_id` | EXT | [ARCH] approved software identities and capability ceilings only, never a tenant-wide object catalog, processing identity or namespace secret (MVP §6 L490; MKT §3 L120, L125) |
| `0x08` | SystemInstallation | system | `install_id` | EXT | [ARCH] (MKT §16 L712) |
| `0x09` | LimitsConfig | tenant or system | `scope_kind:u8`, `scope_id` | ADM | [ARCH] (ADMIN §6 L210) |
| `0x0A` | Operation | tenant or system | `operation_id` | MGT | [ARCH] cluster/product operation outcomes are persisted before durable acceptance is acknowledged (ADMIN §3 L100); [PROPOSED] stored here. Node-scoped `/v1/operations` records stay in the host journal (ADMIN §1.1 L31) |
| `0x0B` | AdminIdempotency | tenant or system | `actor_id`, `idem_key:esc` | MGT | [ARCH] (ADMIN §3 L100) |
| `0x0C` | AccountMapping (renamed from IdentityBinding) | tenant or system | SEAM-02 `ExternalIdentityKey`: `authority_scope:u8`, `tenant_or_realm:id128`, `provider_instance_id`, `issuer:esc` (≤ 512 bytes), `subject:esc` (≤ 512 bytes) | AUZ | [ARCH] identity bound to `(authority_scope, tenant_or_realm, provider_instance_id, issuer, subject)` plus explicit account mappings (ADMIN §3.1 L116); [PROPOSED] byte form; value = SEAM-14 §3.3 `account-mapping.v1` (`mapping_id: AccountMappingId`, `principal_id`, validity, generation, state) |
| `0x0D` | PluginPackage | system | `package_id`, `release_digest:digest` | EXT | [ARCH] versioned `PluginPackage` records behind existing contracts (MKT §3 L125); release and approval references only (MKT §3 L120); [PROPOSED] stored here |
| `0x0E` | ProviderInstance | tenant or system | `provider_instance_id` (SEAM-02 `ProviderInstanceId` `0x00D1`) | AUZ | [PROPOSED] value = SEAM-14 `provider-instance.v1` |
| `0x0F` | Role | tenant or system | `role_id` (SEAM-02 `RoleId` `0x00D3`) | AUZ | [PROPOSED] value = SEAM-14 §3.9 `role.v1` (custom roles; built-in roles are code, `roles-builtin.v1`) |
| `0x10`-`0x1F` | Billing families (accounts, rate-plan versions, meter definitions, usage ledger, invoices, adjustments, watermarks) | tenant or system | defined by SEAM-25 | BIL | [ARCH] (MVP §15 L1065; CPD §4 L163) |
| `0x20` | AuditEvent | tenant or system | `partition:u16`, `seq:u64` | TEL | [PROPOSED] administrative-domain R1 audit (SEAM-18 §13, OD-TEL-04 (a)); tuples as the infrastructure-domain families |
| `0x21` | AuditHead | tenant or system | `partition:u16` | TEL | [PROPOSED] (SEAM-18 §13) |
| `0x22` | AuditBatch | tenant or system | `partition:u16`, `batch_seq:u64` | TEL | [PROPOSED] (SEAM-18 §13) |
| `0x23` | Group | tenant or system | `group_id` (SEAM-02 `GroupId` `0x00D2`) | AUZ | [PROPOSED] value = SEAM-14 §3.3 `Group` (`group.v1`) |
| `0x24` | GroupMembership | tenant or system | `group_id`, `principal_id` | AUZ | [ARCH] group membership has explicit validity periods (MVP §13 L979); [PROPOSED] value = SEAM-14 §3.3 `GroupMembership` |
| `0x25` | LocalCredential | tenant or system | `principal_id`, `credential_id` (SEAM-02 `CredentialId`) | AUZ | [ARCH] product local accounts in CP-019 (ADMIN §3.1 L110); [PROPOSED] value = SEAM-14 §3.4 `local-credential.v1` (verifier hash only, never a password) |
| `0x26` | ApiKey | tenant or system | `credential_id` | AUZ | [PROPOSED] value = SEAM-14 §3.7 `api-key.v1` (`secret_sha256`, never the secret) |
| `0x27` | CredentialReset | tenant or system | `credential_id` | AUZ | [PROPOSED] value = SEAM-14 §3.4 `credential-reset.v1` (single-use, expiring) |
| `0x28` | Session | tenant or system | `session_id` (`CredentialId` of kind `Session`) | AUZ | [PROPOSED] value = SEAM-14 §3.7 `session.v1` for cluster-scope sessions; node-scope sessions stay in the host journal (SEAM-14 §3.3) |
| `0x29` | CredentialHashIndex | tenant or system | `credential_kind:u8`, `token_hash:digest` | AUZ | [PROPOSED] value `{credential_id, principal_id}`; the SHA-256 lookup SEAM-14 §3.7 uses for access tokens and API keys |
| `0x2A` | LoginTransaction | tenant or system | `login_transaction_id` (SEAM-02 `LoginTransactionId` `0x00D5`) | AUZ | [PROPOSED] only if SEAM-14 OD-AUZ-15 keeps option (a) for multi-step logins; TTL-bounded, removed by metadata GC |

[PROPOSED] AUZ owns the logical schemas of the AUZ families above and MD owns their bytes (SEAM-14 OD-AUZ-17). Records whose policy guard is read on the data path (memberships, namespace-scope role bindings, S3 credentials, identity mappings, descriptors, destination grants) live in the namespace domain (§3.4.4) so that a change and its guard bump commit in one namespace transaction (§3.3, §3.8).

#### 3.4.7 Deployment-domain family registry

Key = `01 40 family` followed by the tuple. Only CP-019 reads or writes these [PROPOSED].

| Tag | Family | Tuple | Purpose | Tag |
|---|---|---|---|---|
| `0x01` | DeploymentDescriptor | (none) | Deployment ID, schema write ceilings, active required capabilities, defaults | [PROPOSED] |
| `0x02` | SafePoint | (none) | Current recorded MVCC safe point and coordinator epoch | [ARCH] (MVP §6 L403); [PROPOSED] layout |
| `0x03` | RegistrationEpoch | (none) | Conflict key shared by lease registration and safe-point advancement | [PROPOSED] |
| `0x04` | GcCoordinatorLease | (none) | Fenced coordinator lease | [ARCH] (MVP §6 L403) |
| `0x05` | ProtectedTimestampLease | `lease_id:id128` (`MvccLeaseId`) | One protected reader | [ARCH] (MVP §6 L403) |
| `0x06` | LeaseOwnerIndex | `owner_kind:u8`, `tenant_id`, `namespace_id`, `lease_id:id128` (`MvccLeaseId`) | Scoped pin summaries for `N/reclamation-status` | [PROPOSED] (ADMIN §9.3 L300) |
| `0x07` | BrokerInstance | `instance_id` (SEAM-02 `InstanceId` of the hosting nv-stx-storage role instance) | Broker instance registration, supported capabilities, short-transaction floor lease | [PROPOSED] |
| `0x08` | SchemaRegistry | `schema_id:u16`, `version:u16` | Schema digests | [PROPOSED] (MKT §9 L316) |

#### 3.4.8 Worked example

Object head for tenant `11..11`, namespace `22..22`, bucket `33..33`, key bytes `a/b<NUL>c`:

```text
01 30                                              key_format, Namespace domain
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11    tenant_id
22 22 22 22 22 22 22 22 22 22 22 22 22 22 22 22    namespace_id
10                                                 family ObjectHead
33 33 33 33 33 33 33 33 33 33 33 33 33 33 33 33    bucket_id
61 2F 62 00 FF 63                                  esc("a/b\0c")
00 01                                              terminator
```

LIST with prefix `a/` scans `[01 30 <t> <ns> 10 <b> 61 2F, 01 30 <t> <ns> 10 <b> 61 30)`. Maximum encoded key length for the largest family (IndexEntry with a 1,024-byte S3 key and a 512-byte typed value, all bytes `0x00`) is about 3.1 KiB; [PROPOSED] the codec rejects any key above 4,096 bytes, subject to the pinned TiKV key-size limit qualified in M0.

### 3.5 Value encoding

Every value starts with a fixed header [PROPOSED]:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 2 | `magic` | `0x4D 0x44` ("MD") |
| 2 | 1 | `header_version` | `1` |
| 3 | 1 | `domain_class` | Must equal key byte 1 |
| 4 | 1 | `family` | Must equal the key family byte |
| 5 | 1 | `value_protection` | `0x00` = invalid (rejected with `MD_VALUE_MALFORMED`, so a zeroed or truncated byte never decodes as none); `0x01` = explicit none; `0x02` = sealed by a selected metadata-value provider. Missing or unknown values are rejected, never read as none [ARCH] (MVP §4 L339); [PROPOSED] code values, following the SEAM-02 §3.11 rule that a zero code is invalid and `none` has a non-zero code |
| 6 | 2 | `schema_id` | u16 BE; high byte = the number of the seam that owns the body's logical schema, written in binary as in the SEAM-20 §3.4 error domain (`0x03` for MD-owned bodies, `0x19` for SEAM-25, `0x1A` for SEAM-26), low byte assigned by that seam (rule below) |
| 8 | 2 | `schema_version` | u16 BE |
| 10 | 2 | `flags` | bit 0 tombstone; bit 1 rebuildable (routing hints); bit 2 external body (ManifestPage `0x20` only: the body is a SEAM-04 record locator, §3.6.3); other bits reserved, must be zero |
| 12 | 16 | `owner_tenant` | All-zero only in Infrastructure/Deployment and system-scope Administrative records |
| 28 | 16 | `owner_namespace` | Non-zero exactly in Namespace and NamespaceStaging records. Together with `owner_tenant` this is the SEAM-02 §3.1 ownership stamp (`NamespaceScope`, the field SEAM-02 calls `owner`); where a neighbour's logical schema carries `owner` (for example the SEAM-02 profile records), the codec checks it against these bytes and rejects a mismatch with `MD_OWNERSHIP_MISMATCH`. Principal fields in MD bodies are named `owner_principal`, never `owner` |
| 44 | 8 | `record_revision` | u64 BE, incremented on every rewrite; used for compare-and-swap |
| 52 | 2 | `required_caps_count` | `n` |
| 54 | 2n | `required_caps` | u16 BE SEAM-02 §3.12 capability `compact_code` values (`0` invalid). SEAM-02's `CapabilityId` is a string; SEAM-02 §3.12 assigns each capability its u16 `compact_code`; any unknown or zero code makes the record unreadable to that broker [ARCH] (MVP §4 L333; CONF §1.3 L74) |
| 54+2n | 4 | `ext_len` | u32 BE |
| 58+2n | `ext_len` | `ext` | Extension TLVs: `type:u16`, `len:u16`, `value`. Reserved for the authenticated extension context of the confidential layer [ARCH] (CONF §1.3 L74); baseline writes none |
| ... | 4 | `body_len` | u32 BE |
| ... | `body_len` | `body` | Protobuf message (plain), a neighbour's canonical bytes for the two verbatim families (rules below), or provider-sealed bytes when `value_protection = 0x02` |
| ... | 4 | `crc32c` | Over every preceding byte of the value |

Rules:

- [ARCH] Every logical record carries explicit tenant/namespace ownership, enforced on lookup, RPC, recovery and import (MVP §6 L492). [PROPOSED] The broker compares `owner_tenant`/`owner_namespace` with the key header on every read and rejects mismatches with `MD_OWNERSHIP_MISMATCH` before releasing the record (INV-MD-05).
- [PROPOSED] Body encoding is protobuf (proto3 via `prost`) generated from `schemas/records/md/*.proto`; schemas must not use `map` fields so encodings are deterministic; field numbers are never reused (OD-MD-03). Two exceptions store another seam's canonical binary body verbatim, with `schema_id`/`schema_version` naming that seam's format: ManifestPage `0x20` (SEAM-04 §3.13 page body) and StripeDescriptor `0x25` (SEAM-04 §3.12 descriptor). Where a neighbour owns the logical schema (SEAM-02 profile records; SEAM-06 writer-lock, namespace-fence, version-protection and time records; SEAM-11 inventory; SEAM-12 endpoint; SEAM-14 AUZ; SEAM-18 audit; SEAM-21 quota; SEAM-24 backup; SEAM-25 billing; SEAM-26 ownership records), the owner's machine-readable schema is the single source of the record's fields: when the owner publishes it as `.proto` (for example SEAM-12 `schemas/records/endpoint.v1.proto`, SEAM-25 `schemas/records/bil/*.proto`), MD's codec imports that file and keeps no copy; when the owner publishes it in another notation (SEAM-14 JSON Schema, SEAM-26 CBOR), `schemas/records/md/<code>/*.proto` is MD's storage mapping, kept field for field with the owner's schema and checked against the owner's golden fixtures.
- [PROPOSED] `schema_id` allocation (adopts SEAM-25 OD-BIL-12 (a) for every seam): the high byte is the owning seam's number in binary (the SEAM-20 §3.4 domain byte; not the hex-digit spelling that SEAM-02 §3.16a uses for DM-CBE struct codes) and the low byte is assigned by that seam in its own document, so `0x0300`-`0x03FF` are MD's, `0x1900`-`0x19FF` SEAM-25's and `0x1A00`-`0x1AFF` SEAM-26's (`0x1A01` PlatformResourceOwnership, `0x1A02` OwnerCatalogEntry, family `0x10`, SEAM-26 §3.6); the two verbatim SEAM-04 bodies use `0x04xx`. `schemas/records/md/key-layout.v1.toml` is the registry: it lists, per family, every `(schema_id, schema_version)` a writer may use and the owner's schema file. It is generated from the §3.6.11 table by `tools/fixture-ref/md_registry.py`, which refuses a duplicate `schema_id`, a body for an unregistered family, and a high byte that is not a catalogued seam number (`0x00`, or `0x1B` and above until a seam is catalogued). `crates/nv-stx-metadata/tests/ct_md_registry.rs` checks the generated registry independently against the codec's constants (0.9; earlier drafts named `cargo xtask codegen --check`, which has no such check).
- [PROPOSED] (0.9) One exception to the neighbour rule above: a neighbour body whose owner has not yet published its machine-readable schema in any notation may be carried as that owner's bytes **verbatim** in a `bytes` field of an MD body, which MD checks only for presence and length and never decodes. The first case is the ObjectVersion protection section (SEAM-06 §3.14.1 `version-protection.v1`, §3.6.11). When the owner publishes its schema, the MD body follows the neighbour rule above (import of a `.proto`, or a field-for-field mapping of another notation) under a new `schema_version`; the verbatim form stays decodable.
- [PROPOSED] Maximum value size is 64 KiB including the header, subject to M0 qualification against the pinned TiKV limits. Larger logical data (manifest pages, rich metadata, descriptors) is paged or stored as namespace-owned protected records through SEAM-04 [ARCH] (MVP §6 L476; §7 L526).
- [ARCH] Formats are identical across Arm64 and x86_64 (CONF §7 L316); [PROPOSED] the codec uses only explicit big-endian integers and never native layout.

### 3.6 Record schemas

Field types reference SEAM-02 identity types. Units are explicit. Only fields MD needs are listed; neighbouring seams may add optional fields through §5.

#### 3.6.1 Namespace and bucket records

NamespaceDescriptor (`0x30`/`0x01`) [PROPOSED layout; fields from MVP §6 L411, CONF §1.2 L46-L48]:

| Field | Type | Notes |
|---|---|---|
| `tenant_id`, `namespace_id` | id128 | Immutable |
| `trust_class` | enum `TrustedInfrastructure`, `ConfidentialNamespace` | [ARCH] immutable for the namespace lifetime (CONF §1.2 L46); a baseline broker rejects `ConfidentialNamespace` as an unsupported required profile [ARCH] (MVP §4 L333) |
| `security_profile` | `{profile_id: NamespaceProfileId, profile_version: ProfileVersion (u64)}` | Current version of the NamespaceSecurityProfile record `0xC0` (semantics DM, SEAM-02 §3.9) |
| `namespace_epoch` | u64 | Fencing epoch; advanced on restore promotion and DR promotion [ARCH] (MVP §7 L572; §14 L1013) |
| `policy_generation` | u64 | Namespace policy-root generation |
| `policy_root_descriptor` | id128 | Root security descriptor (AUZ) |
| `outbox_partitions` | u16 | Fixed at creation; default 16 [PROPOSED] |
| `policy_stripes` | u16 | Fixed at creation; default 16 [PROPOSED] |
| `state` | enum (mirror of infra NamespaceOwnership.state, SEAM-02 §3.15 values) | Authoritative copy is in the infrastructure domain |
| `suspension_reason` | optional enum `operator`, `dr_fenced` (mirror of infra NamespaceOwnership.suspension_reason, SEAM-02 §3.15 `NamespaceSuspensionReason`) | Present exactly when `state` is `Suspended`; written with the `state` mirror; authoritative copy is in the infrastructure domain |
| `encryption_hierarchy_ref` | optional `KeyHierarchyId` (SEAM-15 kind `0x0064`) | Present only when selected [ARCH] (MVP §6 L411) |
| `dedup_secret_ref` | optional `KeyId` (SEAM-15 kind `0x0060`) of the namespace's `fingerprint`-purpose key lineage | Present only when CP-009 is selected |
| `md_deployment_id` | `MetadataDeploymentId` (SEAM-02 kind `0x002C`) | The deployment holding the namespace; one per cluster in M1 (OD-MD-11) |

Backup policies and repositories are not descriptor fields: a namespace has up to 4 policies, each with its own repository, held in BackupRecord `0xB0` kinds `0x01`/`0x02` (SEAM-24 §3.3, §3.20) [PROPOSED].

BucketNameCatalog (`0x02`) [ARCH] fields from MVP §6 L472:

| Field | Type | Notes |
|---|---|---|
| `bucket_id` | id128 | Immutable; names are scoped aliases [ARCH] (MVP §6 L411) |
| `owner_principal` | `PrincipalId` (16 B; 0.9, persisted, never the whole `PrincipalContext`) | Bucket creator becomes owner [ARCH] (ADMIN §4 L146) |
| `generation` | u64 | Name binding generation; a recreated name gets a new ID and generation |
| `encryption_profile` | `BucketEncryptionProfileId` (always present) | Creation-time profile; mode `none` lives in the `0xC1` record, never as an absent field [ARCH] (MVP §6 L472; §10 L653; §4 L339) |

No state field [PROPOSED]: a catalog entry exists only while its bucket is `Active`. The transaction that sets BucketRecord to `Deleting` deletes the entry, which releases the name as SEAM-02 §3.15 requires; a new bucket with the same name gets a new `BucketId`.

BucketRecord (`0x03`) [PROPOSED]:

| Field | Type | Notes |
|---|---|---|
| `bucket_id`, `name` | id128, bytes | Current alias |
| `owner_principal`, `created_at_ns` | `PrincipalId` (0.9), i64 | |
| `versioning` | enum `Unversioned`, `Enabled`, `Suspended` | [ARCH] Object Lock buckets are versioned and cannot suspend versioning (MVP §7 L548) |
| `object_lock` | `{enabled: bool, default_mode: None/Governance/Compliance, default_days: u32, default_years: u32, config_generation: u64}` | LK semantics |
| `encryption_profile` | `BucketEncryptionProfileId` | Equals the catalog entry; the `0xC1` record is immutable after creation |
| `protection_policy_ref`, `pipeline_generation`, `lock_policy_generation` | ref, u64, u64 | TOP, EXT/IO, LK; `pipeline_generation` names the current BucketTransformConfig `0xC2` |
| `bucket_policy_generation` | u64 | Also written to every bucket PolicyStripe |
| `quota_scope_id` | id128 | ADM |
| `state` | enum `Active`, `Deleting`, `Tombstoned` | SEAM-02 §3.15 bucket lifecycle; MD effects in §3.20 |
| `context` (0.16) | SEAM-02 §3.13 `BucketContext`, its DM-CBE bytes | The bucket's context as nv-stx-lb and the storage kernel see it, denormalised here so `ReadPolicyState` reads the catalog entry and this record only (§3.16). `context.bucket` equals `bucket_id`, `context.pipeline_generation` equals `pipeline_generation`, and `context.bucket_generation` equals the catalog entry's `generation`. Its encryption summary cannot drift, because `0xC1` is immutable per bucket (SEAM-02 INV-DM-13) |

**BucketContext inputs are rewritten together** [PROPOSED] (0.16; owner ruling of 3 November 2026). Every transaction
that writes a BucketContext input (the `0xC1` create, a `0xC2` change, a versioning change) rewrites the BucketRecord
`0x03` of the same bucket in the same transaction. CP-019's write path enforces it, never its callers: a write set
that mutates `0xC1` or `0xC2` of a bucket without a `0x03` mutation of that bucket is refused with `MD_VALUE_MALFORMED`
before anything is applied (a writer never stores what a reader refuses). The read side checks the record against
the catalog and itself (§3.6.11 R14 and the `ReadPolicyState` assembly in §3.16), and a mismatch fails closed with
`MD_VALUE_MALFORMED`.

**The catalog entry is coupled too** [PROPOSED] (0.18; lane nv-stx's advisories 1 and 4 on #522). The catalog entry
`0x02` carries `generation` (the context's `bucket_generation`) and `owner_principal`, so it is a BucketContext input
as well. CP-019's write check (same refusal, same point) also requires:
- a `0x02` put names a bucket whose `0x03` is put in the same transaction, in the same namespace;
- a `0x02` delete comes with a `0x03` put in the same namespace. The `0x02` key carries the name only, and the check
  reads nothing, so it cannot match the bucket; the `0x03` must still be the one the name pointed at;
- a `0x02` put never names a bucket whose `0x03` put in that transaction is not `Active`. SEAM-02 §3.15 (L1517)
  releases the name alias at the `Active` → `Deleting` commit, so that commit deletes the `0x02` entry. A catalog entry
  of a bucket that is not `Active` is therefore never a race: the read side's `MD_VALUE_MALFORMED` for it
  (`assemble_bucket`) is corruption.

The check sees the write set only, never the stored state: a `0x03` put that leaves `Active` without the `0x02`
delete is not caught here, because it looks like a later rewrite of a bucket already `Deleting`. The read side still
fails closed on it.

**v1 bodies** (0.16, §3.6.11): BucketNameCatalog carries all four fields above. BucketRecord v1 carries `bucket_id`,
`name`, `owner_principal`, `created_at_ns`, `versioning`, `encryption_profile`, `pipeline_generation`,
`bucket_policy_generation`, `state` and `context`. `object_lock` and `lock_policy_generation` (SEAM-06),
`protection_policy_ref` (SEAM-11) and `quota_scope_id` (SEAM-21) join in a later `schema_version`, each added by its
owner with its first reader.

Profile records (bytes only; logical schemas and rules SEAM-02 §3.9-§3.10) [PROPOSED]:

| Family | Value | Write rule |
|---|---|---|
| NamespaceSecurityProfile `0xC0` | SEAM-02 `namespace-security-profile.v1` | Version 1 written in the transaction that moves the namespace out of `Provisioning`; each later change writes a new `profile_version` row and updates `NamespaceDescriptor.security_profile` in the same transaction; no version is rewritten or deleted while the namespace exists [ARCH] immutable profile identity prevents silent downgrade (MVP §4 L322) |
| BucketEncryptionProfile `0xC1` | SEAM-02 `bucket-encryption-profile.v1`, including mode `none` | Written in the bucket-create transaction together with BucketNameCatalog and BucketRecord; never updated [ARCH] changing encryption means a new bucket (MVP §10 L655) |
| BucketTransformConfig `0xC2` | SEAM-02 `bucket-transform-config.v1` | A transform-selection change writes a new `pipeline_generation` row and updates `BucketRecord.pipeline_generation` in one guarded transaction; earlier generations stay readable for versions that pinned them [ARCH] (MVP §9 L592) |

#### 3.6.2 Object head and version records

ObjectHead (`0x10`) [ARCH] "current version, deletion state and manifest root" (MVP §6 L473); [PROPOSED] remaining fields:

| Field | Type | Notes |
|---|---|---|
| `current` | optional `InternalGenerationId` | Absent only before the first publication or after permanent removal of all versions |
| `current_kind` | enum `Object`, `DeleteMarker` | Deletion state |
| `last_version_seq` | `VersionSeq` (u64) | Last allocated SEAM-02 `VersionSeq` for this key; the publication transaction assigns `last_version_seq + 1` (SEAM-02 §3.4) |
| `null_version` | optional `InternalGenerationId` | Generation currently answering S3 `versionId=null` (SEAM-02 §3.4; OD-MD-05 closed) |
| `manifest_root` | optional `ManifestRootRef` (§3.6.3) | Of the current object version |
| `summary` | `{logical_length: u64 bytes, etag: bytes ≤ 64, last_modified_ns: i64, storage_class: u8, tso_ordered: bool}` | Lets LIST and HEAD answer from one record; the version record stays authoritative. (#1711, S6.23 A2) `tso_ordered` (`HeadSummary` field 5): true only when `last_modified_ns` is this commit's own raw PD TSO stamp, which only the PUT publication under the bed's option (A) writes (a one-sync PUT's view TSO, a two-sync PUT's fresh one); every other path, a replayed carrier and multipart Complete included, writes false, and it is never copied from the head it replaces. False or absent means pre-TSO (head order below) |
| `head_revision` | u64 | Equals `record_revision`; conditional-write guard input |
| `last_commit_id` | `CommitId` | SEAM-02 kind `0x0006` |

[PROPOSED] (#1711, S6.23 A2, operator q85; as built) **Head order for a one-sync PUT.** CP-019's
`exec_reads::read_put_facts_at` reads a PUT's facts and TSO as `read_exec_facts_at` does, plus the key's `HeadOrder`
from the same snapshot (the ObjectHead is primed in the facts' first batch, so no extra round trip): `Absent` for no
head row, `Tso` for a summary with `tso_ordered` true, and `PreTso` for anything else (no summary, the flag false, or
a row that fails decode or the §3.5 owner check, logged at `warn`); a failure is never `Tso` and never an error.
`read_exec_facts_at` is unchanged. nv-stx-storage sends a one-sync PUT over a `PreTso` head down the two-sync path
once, so the key's head becomes TSO-ordered, and the key's next PUT is one-sync again. The R4 decoder refuses an
unknown field, so a build without A2 refuses a head that carries field 5 = true; only option (A), bed-only, sets it.

ObjectVersion (`0x11`) [ARCH] fields from MVP §6 L474 and §7 L550; [PROPOSED] split into an immutable core section and an optional provider attachment (0.20, D37 step 2a). S3-visible versioning, lifecycle and Object Lock are provider concerns (operator directives of 3 November 2026), so the rows marked "Provider" below are owned, encoded and interpreted by the bucket's versioning/lock provider and travel inside its SEAM-02 §3.13d `ProviderAttachment` (field 64, R5). Core neither stores them in its own fields nor interprets them. `published_under`, the writer-lock "lock generation", stays core because writer locks and fencing stay core (XO ruling of 3 November 2026):

| Section | Field | Type | Notes |
|---|---|---|---|
| Immutable | `generation`, `version_seq` | `InternalGenerationId` (16 B), `VersionSeq` (u64) | SEAM-02 §3.4; `generation` is the key tuple's last component and is fresh for every publication including unversioned overwrites [ARCH] (MVP §6 L494); `version_seq` is also the key of ObjectVersionOrder `0x19` |
| Immutable | `public_version` | SEAM-02 `PublicVersionId` (`Null` \| `Versioned`) | Stored as the variant only: the `Versioned` text (`1` + base32 of `generation`, SEAM-02 §3.4, OD-DM-02) is derived from `generation`, never stored or keyed separately; never a cache or pin identity [ARCH] (MVP §6 L494) |
| Immutable | `kind` | `Object`, `DeleteMarker` | |
| Immutable | `commit_id`, `committed_at_ns` | `CommitId`, i64 | Time from the bounded time policy (SEAM-06), advisory for ordering |
| Immutable | `logical_length` | u64 bytes | Checked 64-bit arithmetic [ARCH] (MVP §8 L582) |
| Immutable | `etag`, `checksums` | bytes, list of `{alg: u8, scope: Full/Composite, value: bytes}` | Separate from internal chunk digests [ARCH] (MVP §7 L528) |
| Immutable | `content_type`, `system_metadata`, `user_metadata` | bytes, list, list | User metadata ≤ 2 KiB, copy-to-replace [ARCH] (MVP §7 L526) |
| Immutable | `manifest_root` | `ManifestRootRef` (§3.6.3) | `root_digest` anchors the SEAM-04 page digest chain (SEAM-04 `manifest_root_digest`) |
| Immutable | `representation` | `{encryption_profile: BucketEncryptionProfileId, pipeline_digest: digest, record_format_version: u16}` | Always present; explicit `none` is the mode of the referenced `0xC1` record, never an absent field [ARCH] (MVP §4 L339) |
| Immutable | `policy_generation`, `pipeline_generation`, `placement_generation`, `binding_set_generation` | u64 | Generations pinned at publication [ARCH] (MVP §9 L592) |
| Immutable | `owner_principal` | `PrincipalId` (0.9) | Charge target (ADM) |
| Immutable | `payload_sha256` | `Option<[u8; 32]>` (0.24, field 21) | SHA-256 of the version's logical object bytes, as the client sent them (SEAM-05 OD-IO-04, the permit's digest), for the reader's whole-object check (§3.6.11 R19). Core and internal: it is not an S3 checksum, so it is never a `checksums` entry, never rendered to a client and never an ETag. Absent means the version records no whole-object digest. A multipart object has no whole-object permit digest, so Complete leaves it absent unless the writer computes the SHA-256 of the assembled logical bytes itself; a metadata-only COPY carries the source's value over unchanged (the logical bytes are the same). [PROPOSED] (SEAM-05 OD-IO-04) |
| Immutable | `published_under` | `Option<WriterFenceRef>` | The version's "lock generation" (MVP §6 L474): fence of the workflow lock that authorized the publication, `None` when unlocked (SEAM-06 OD-LK-03); set at publication, never changed. Core (0.20). Field 20 is reserved for it; until the writer-lock publication path defines its bytes the field is never written, and a value carrying it is refused as an unknown field (§3.6.11), so absent (`None`) is the only accepted state |
| Provider | `retention` | `Option<{mode: Governance \| Compliance, retain_until_ms: UnixMillis (i64), source: BucketDefault{config_generation: u64} \| Explicit}>` | Absolute date; survives backup/restore unchanged [ARCH] (MVP §7 L540, L556). Inside the provider attachment (0.20) |
| Provider | `legal_hold` | `{status: On \| Off, changed_at: UnixMillis, change_audit_ref}` | No expiry [ARCH] (MVP §7 L546). Inside the provider attachment (0.20) |
| Provider | `protection_generation` | u64 | +1 per retention or hold change. Inside the provider attachment (0.20) |
| Provider | `bucket_lock_config_generation` | `Option<u64>` | Bucket Object Lock configuration generation applied at publication. Inside the provider attachment (0.20) |
| Core | `protective_hold` | bool | Set by restore when protection state is uncertain [ARCH] (MVP §14 L1013). Restore safety, so core, not a provider row (0.20). It has no body v1 field, as before 0.20; its field and the kernel's destructive check that reads it are D37 step 2b (SEAM-05 `destructive_gate`) |

[ARCH] Retention and hold state live beside the immutable version in the namespace's private metadata authority; publication applies defaults atomically (MVP §7 L550).

ObjectVersionOrder (`0x19`) [PROPOSED] (SEAM-02 OD-DM-15 (a)): value `{generation: InternalGenerationId, kind: Object | DeleteMarker}`. The publication transaction writes it with the ObjectVersion and the head; permanent version deletion removes both in one transaction. Newest-first version LIST is one range scan of `0x19` per key; an exact-version read (`versionId` decoded to its generation, or `null` through `ObjectHead.null_version`) is one point read of `0x11` under the request's own `(bucket, key)`, so a `versionId` copied from another key resolves to `NoSuchVersion` (SEAM-02 §3.4).

WriterLock (`0x12`): value body = SEAM-06 `schemas/records/lk/writer-lock.v1` (SEAM-06 §3.6), bytes only; semantics are SEAM-06's [ARCH] fields (MVP §6 L475; §7 L562). MD encodes exactly these fields:

| Field | Type (SEAM-06 §3.6) |
|---|---|
| `format_version` | u16 |
| `kind` | enum u8: `1` workflow, `2` operation |
| `operation_id` | `OperationId` (only for `kind = operation`) |
| `state` | enum u8 + payload: `1` active, `2` orphaned, `3` recovery-blocked, `4` released (tombstone) |
| `owner_principal`, `owner_session` | `PrincipalId`, `LockSessionId` |
| `client_session_label` | UTF-8 ≤ 128 B |
| `fencing_counter` | u64 |
| `acquired_epoch` | `NamespaceEpoch` u64 |
| `base_generation`, `last_published_generation` | `Option<InternalGenerationId>` each |
| `lock_policy_generation` | u64 |
| `token_key_generation` | u32 |
| `heartbeat_seq`, `heartbeat_interval_ms`, `orphan_after_ms` | u64, u32, u32 |
| `acquired_at`, `last_heartbeat_at`, `state_changed_at` | `UnixMillis` i64 + `TimeQuality` u8 each |
| `orphan_reason` | enum u8 |
| `recovery` | `Option<{restore_id, restored_at_epoch}>` |
| `release` | `Option<{kind, actor, audit_event_id}>` |
| `idempotency` | ≤ 4 `{key_digest: [u8;32], op: u8, result_ref}` |
| `record_revision` | u64; carried by the MD value header `record_revision` (§3.5), which is the SEAM-06 CAS token (OD-LK-03) |
| `extensions` | `Vec<{tag: u16, required: bool, bytes}>` ≤ 1 KiB |

There is no separate lock generation, heartbeat timestamp or lease TTL field: SEAM-06 OD-LK-03 uses `record_revision`, and orphan detection uses `heartbeat_seq` with `orphan_after_ms`.

NamespaceFence (`0x0F`, namespace domain, no tuple) [PROPOSED]: value body = SEAM-06 `schemas/records/lk/namespace-fence.v1` (SEAM-06 §3.17: `namespace_epoch`, `fence_state`, `protection_state`, `lock_token_key_generation`, `lock_counter_floor`, `epoch_history`, `revision`), bytes only. `NamespaceDescriptor.namespace_epoch` mirrors `namespace_epoch` and is written in the same transaction.

PublicationMarker (`0x16`) [PROPOSED] (SEAM-05 §3.7 exclusion key; OD-IO-19 closed with (a)):

| Field | Type | Notes |
|---|---|---|
| `commit_id` | `CommitId` | Key tuple; the SEAM-05 candidate identity |
| `outcome` | enum `Committed` \| `Abandoned` | `Committed` is written only by the publication transaction; `Abandoned` only by a transaction that read the key absent (CAS on absence). Both write the same key, so CP-019 conflict detection admits exactly one (SEAM-05 INV-IO-44) |
| `bucket_id`, `key`, `generation` | id128, bytes, `InternalGenerationId` | |
| `expires_after_ns` | i64 | Removed by metadata GC after the retry window (default 7 days) |

#### 3.6.3 Manifest, record directory and pins

ManifestPage (`0x20`) [ARCH] bounded logical extent references; larger pages may be namespace-owned protected records (MVP §6 L476); [PROPOSED] (SEAM-04 OD-PF-07, closed): key tuple `(manifest_id, page:u32)`, where page 0 is the root page (SEAM-04 §3.13). Value body = the SEAM-04 §3.13 page body bytes verbatim (`schema_id` = the SEAM-04 manifest page format; `schema_version` = `page_format_version`). MD adds no fields of its own and never re-encodes the body; the one exception is `external_page`: when the page is stored as a SEAM-04 kind-2 record, the value header sets `flags` bit 2 and the body is that record's 80-byte SEAM-04 `RecordLocatorV1` (§3.14 there) instead of the page bytes. Bound: SEAM-04 page body ≤ 32 KiB (≤ 509 64-byte entries), which fits the 64 KiB value bound (§3.5).

Page authentication [ARCH] manifest pages are independently authenticated (MVP §10 L639) and the object/version/range-to-record mapping is authenticated separately from the reusable records (MVP §4 L339); [PROPOSED] per SEAM-04 §3.13: child digests are the SEAM-04 interior-entry `child_sha256` values, and the root digest is `ObjectVersion.manifest_root.root_digest`, the SHA-256 of the root page body as stored. Verifiers hash the bytes read (inline or fetched through `external_page`) and compare them with the parent's digest.

`ManifestRootRef` [PROPOSED] (used by ObjectVersion, ObjectHead, StagingLease and `read_manifest_window`):

| Field | Type | Notes |
|---|---|---|
| `manifest_id` | `ManifestId` | SEAM-02 kind `0x0007` |
| `page_count` | u32 | Number of `0x20` pages of this manifest |
| `root_digest` | `[u8; 32]` SHA-256 | Of the root page (page 0) body bytes; SEAM-04 `manifest_root_digest` |
| `page_format_version` | u16 | SEAM-04 `page_format_version` of every page in the manifest |

[ARCH] No manifest must fit in one database value or transaction (MVP §5 L375).

RecordDirectory (`0x22`) [ARCH] immutable namespace-owned record IDs for location, protection, pins and generation (MVP §23 L1764); [PROPOSED] layout:

| Field | Type | Notes |
|---|---|---|
| `record_id`, `security_domain` | id128, id128 | |
| `representation` | `{compression: ReprTag, encryption: ReprTag, chunking: ReprTag}`; 0.13 adds `representation_version: u16` and `checksum_code: u16` (SEAM-04 §3.8, from the `DurabilityReceipt`) | SEAM-02 §3.11 `RecordRepresentation` (code `0x0000` invalid; `none` is an explicit non-zero code); planning copy, the record header is authoritative (SEAM-04) |
| `logical_length`, `stored_length` | u64 bytes | |
| `placements` | list of `{node_id: NodeId, pool_id: PoolId, locator: [u8; 80], placement_generation: u64}`; 0.13 adds, from the copy's `DurabilityReceipt` (SEAM-04 §3.15): `allocation_generation: u64`, `flush_profile: u16`, `qualification: u16`, `writer_epoch: u64` | `locator` is the SEAM-04 §3.14 `RecordLocatorV1`; allocation and segment identity are inside it and only CP-014 interprets them; for a kind-2 (stripe member) locator `node_id` and `pool_id` are zero and the fragments are found through StripeDescriptor `0x25`; locators never leave trusted processes (SEAM-04 §3.14) |
| `protection_state` | enum `Staged`, `Protected`, `UnderProtected`, `Retiring`, `Retired` | |
| `live_generation` | u64 | Reuse pins are conditional on this [ARCH] (MVP §10 L750) |
| `retiring_since_ts` | optional u64 (TiKV timestamp) | Set by the retire transaction (§3.15) to the `GcSnapshot` lease timestamp at which CP-017 found the record unreachable, an upper bound of the commit at which it last became unreachable, so it is conservative for SEAM-24 INV-BAK-05 (`retiring_since_ts ≤ reclaim_floor`) [PROPOSED] (SEAM-24 OD-BAK-07 (a)) |
| `pin_count_hint` | u32 | Acceleration only; never proof of reclaimability [ARCH] (MVP §10 L748) |
| `key_ref` | optional SEAM-15 `KeyRef v1` (96 B) | Only for encrypted records; the creation envelope's key; later rewraps are SupersedingEnvelope `0x26` rows |
| `fingerprint` | optional digest | Only when CP-009 recorded one |
| `stripe` | `Option<{stripe_id: EcGroupId, member_index: u8}>` | Present only for EC-protected records; the layout itself is the StripeDescriptor `0x25`, which locator kind 2 resolves through. [ARCH] EC layouts persist the coding matrix/version, fragment order, lengths, checksums and encryption descriptors; replication-to-EC conversion validates the new protection and atomically publishes the new layout before releasing replicas (MVP §11 L772); [PROPOSED] reference form, semantics SEAM-04/SEAM-05 |
| `protection_receipt_generation` | u64 | Topology/placement generation recorded with the protection receipt [ARCH] (MVP §11 L810) |
| `payload_crc32c` | u32 (0.13) | The record's payload CRC32C from its `DurabilityReceipt` (SEAM-04 §3.15), for a check before decode; the record header stays authoritative |

StripeDescriptor (`0x25`, M2) [PROPOSED]: value body = the SEAM-04 §3.12 stripe descriptor bytes verbatim (`b"NVSTXSTR"` …, including the optional authentication tag); MD adds nothing. Replication-to-EC conversion writes the descriptor and switches every member's `RecordDirectory.stripe` and placements in one guarded transaction before replicas are released [ARCH] (MVP §11 L772).

SupersedingEnvelope (`0x26`) [PROPOSED] (SEAM-04 OD-PF-18 (b); semantics SEAM-15): tuple `(record_id, key_id, inv_u64(key_version))`; value `{key_context: [u8; 40] (SEAM-04 KEY_CONTEXT TLV value), wrapped_dek_value: bytes (SEAM-04 WRAPPED_DEK TLV value), key_ref: SEAM-15 KeyRef v1, created_stamp: {commit_ts: u64, at_ms: UnixMillis}}`. A same-provider rewrap writes only this row; the record and its segment stay untouched [ARCH] (MVP §10 L643). Readers take the newest row whose key version is still valid, else the in-record creation envelope.

Allocation (`0x27`) [PROPOSED] (authoritative per SEAM-04 OD-PF-17; `ALLOC.desc` holds identity): value `{pool_id: PoolId, allocation_generation: u64, state: Active | Draining | Retiring (the SEAM-04 §3.6 `ALLOC.desc` state codes 1-3), xfs_project_id: u32 (0 = none)}`. [ARCH] Allocations are created lazily and never per namespace filesystem (MVP §5 L357, L361; §6 L440).

SegmentInventory (`0x28`) [PROPOSED] (SEAM-04 §11): value `{security_domain: SecurityDomainId, segment_generation: u64, state: the SEAM-04 §3.7 segment state (creating, open, sealing, sealed, poisoned, compaction_source, retiring, deleted, quarantined), live_bytes: u64, dead_bytes: u64}`; updated by the transactions that seal, relocate or retire segments, never per I/O [ARCH] (MVP §16 L1137).

StagingLease (`0x24`) [PROPOSED] (SEAM-05 §3.7 persisted evidence; key `staging_id: StagingLeaseId`):

| Field | Type | Notes |
|---|---|---|
| `commit_id` | `CommitId` | Links the SEAM-04 receipt's `staging_lease_id` to the SEAM-05 candidate |
| `generation` | `InternalGenerationId` | Candidate generation |
| `bucket_id`, `key` | id128, bytes ≤ 1,024 | |
| `part` | `Option<{upload_id: UploadId, part_number: u16, part_generation: u64}>` | Present for multipart parts |
| `lease_generation` | u64 | SEAM-02 `LeaseGeneration`; only the holder of the current value moves the candidate forward |
| `state` | enum `Reserved`, `DataDurable`, `ManifestStaged`, `Abandoned` | SEAM-05 §3.7 durable states; `Committed` is never stored here (the PublicationMarker and version record prove it) |
| `manifest_root` | `Option<ManifestRootRef>` | Present from `ManifestStaged` on |
| `inline_pages` | list of SEAM-04 leaf entries, ≤ 16 extents | Inline manifest path (SEAM-05 OD-IO-03, OD-IO-08) |
| `receipt_refs` | list of `ReceiptId` | Durability/protection receipts |
| `reservation_id` | `ReservationId` | SEAM-21 reservation |
| `permit_digest` | `Option<[u8; 32]>` | Digest of the LB final-validation permit persisted with the staged candidate (SEAM-08) |

FingerprintIndex (`0x21`) value: up to 8 candidate `record_id`s with `encoding_version`. [ARCH] Ordinary GET, repair and reclamation resolve record IDs without this optional index (MVP §23 L1764; MKT §1 L48).

RecordPin (`0x23`) [PROPOSED]: `pin_kind` ∈ {`Version` (holder = `InternalGenerationId`), `Upload` (holder = `UploadId`), `Staging` (holder = `StagingLeaseId`), `Backup` (holder = checkpoint ID), `Snapshot` (holder = `MvccLeaseId`)}; value `{live_generation_at_pin: u64, created_ns: i64, expires_ns: optional i64}`. [ARCH] Read protection uses read epochs and a conservative reclamation delay, not a TiKV mutation per I/O (MVP §10 L748-L750; §16 L1137); per-GET pins are therefore not written [PROPOSED].

#### 3.6.4 Multipart records

MultipartUpload (`0x30`) [PROPOSED; fields from MVP §9 L592]: `upload_id`, `key`, `initiated_ns`, `initiator`, `owner_principal`, `state` (`Initiated`, `Completing`, `Completed`, `Aborted`, `Expired`), pinned generations `{pipeline, provider_profile, policy, placement, encryption_profile: BucketEncryptionProfileId, writer_fence}`, requested headers snapshot (bounded), `checksum_alg`, `staging_id: StagingLeaseId`, `quota_reservation_id: ReservationId`.

MultipartPart (`0x31`) [ARCH] private staged part manifest and checksum (MVP §6 L478): `part_number: u16` (SEAM-02 `PartNumber`, 1..=10,000 [ARCH] MVP §8 L578), `part_generation: u64`, `attempt: u32`, `size: u64`, `etag`, `checksum`, `staged_manifest_id: id128`, `receipt_set_ref`, `uploaded_ns`.

[ARCH] All multipart state lives in the metadata authority, so any nv-stx-lb member can handle any step (MVP §7 L511; §12 L830).

#### 3.6.5 Indexes

IndexDefinition (`0x51`) [ARCH] states and watermark (ADMIN §9.2 L279); [PROPOSED] fields: `field_id: u32`, `source` (`SystemField(u16)`, `UserMetadata(name)`, `RichPath(bytes)`), `value_type` (typed tag), `required: bool` (transactional with visibility), `state` (`Building`, `Ready`, `Failed`, `Dropping`), `definition_generation: u64`, `watermark: {snapshot_ts: u64, frontier: Frontier}`, `failure_reason`.

IndexEntry (`0x50`) value [PROPOSED]: header only plus an optional projection of at most 8 small fields used for residual filters. Entries exist only for current versions in M1; the publication transaction deletes the previous generation's entries [PROPOSED].

RichMetadataPage (`0x14`) [ARCH] richer editable JSON metadata is stored separately, referenced by object version, indexed selectively, and large values are paged or stored as protected blobs (MVP §7 L526); `PATCH N/objects/{object_ref}/metadata` authorizes the exact object version and coordinates required indexes transactionally, while standard S3 user metadata keeps copy-to-replace (ADMIN §9.2 L278). [PROPOSED] value: `{schema_ref: id128, schema_version: u32, page: u32, page_count: u32, json_bytes: bytes ≤ 60 KiB, metadata_revision: u64}`; a PATCH rewrites the affected pages, the required IndexEntry rows and bumps `metadata_revision` in one guarded transaction (≤ 256 mutations, §3.8); larger documents go through SEAM-04 protected records (OD-MD-15). [ARCH] Plugin-proposed custom metadata is merged through namespaced fields and declared conflict rules, never accidental last-writer-wins (MKT §6 L226); [PROPOSED] each plugin writes only fields under its binding's namespace prefix and the `metadata_revision` compare-and-swap rejects a stale merge.

#### 3.6.6 Outbox records

OutboxEvent (`0x70`) [ARCH] CloudEvents-compatible envelope with private source identifiers and stable IDs (MKT §10 L497); [PROPOSED] fields:

| Field | Type | Notes |
|---|---|---|
| `specversion` | string | `"1.0"` |
| `id` | `OutboxEventId` (SEAM-02 kind `0x0022`, rendered in its canonical text form `oe_` + 26 base32 characters, SEAM-02 §3.2) | Stable event ID; `source` + `id` gives duplicate recognition, not exactly-once effects [ARCH] (MKT §10 L497) |
| `source` | string | `nvstx:md/<deployment>/<tenant>/<namespace>/<partition>` with opaque IDs |
| `type` | string | `nvstx.<class>.v1`, class list below |
| `time` | i64 ns | Advisory; ordering uses `commit_order` [ARCH] (MVP §14 L1007) |
| `partition`, `commit_order` | u16, u64 | Gap-free per partition |
| `commit_id`, `policy_generation`, `trace_id` | `Option<CommitId>`, u64, bytes | `commit_id` present for events of publication-class transactions |
| `touched_keys` | list of `{family: u8, tuple_digest: [u8; 32], tuple: bytes ≤ 1,100}` | Every transaction that mutates a family SEAM-24 §3.7.4 marks as backed up carries the complete list of its touched backed-up keys across its events (SEAM-24 asks for at least one event listing every key); the broker fills it from the transaction's write set, never the producer, so no backed-up key is missed; `tuple_digest` is SHA-256 of the encoded tuple. When the list would push an event past 16 KiB, the transaction emits further events of the same class carrying the rest [PROPOSED] (SEAM-24 OD-BAK-07 (a)) |
| `data` | protobuf, ≤ 16 KiB | Namespace-private; may carry exact keys because only that namespace's authorized consumers read it |

Event classes [PROPOSED; triggers from MKT §6 L202-L209, MVP §7 L572, §12 L886, §14 L1005, L1013, §15 L1067]: `object.committed`, `object.delete-marker`, `object.version-deleted`, `object.metadata-changed`, `object.acl-changed`, `object.tags-changed`, `object.retention-changed`, `object.legal-hold-changed`, `object.release-changed`, `upload.initiated`, `upload.completed`, `upload.aborted`, `bucket.config-changed`, `binding.changed`, `lock.changed`, `routing.invalidate`, `limits.changed`, `metering.evidence`, `audit.required`, `index.changed`, `namespace.fence-changed`, `gc.handoff` (ordinal 22, the last).

Emitters [PROPOSED]: this list is the registry of class names, and SEAM-05 §3.28 uses these names directly. The earlier SEAM-05 labels `release.changed` and `placement.changed` (and `object.version-committed`, `object.delete-marker-committed`, `multipart.completed`, `multipart.aborted`) are retired and never emitted. Each class is emitted inside the transaction that commits its change:

| Class | Emitter (owning seam) | Emitted when |
|---|---|---|
| `object.committed` | SEAM-05 | W6 publication (payload SEAM-05 §3.28) |
| `object.delete-marker`, `object.version-deleted` | SEAM-05 | Delete-marker commit; permanent version deletion |
| `object.metadata-changed` | SEAM-05 | Rich or system metadata mutation (§3.6.5 PATCH included) |
| `object.tags-changed` | SEAM-05 | Tag mutation |
| `object.acl-changed` | SEAM-14 (CP-018) | ACL or descriptor change of an object |
| `object.retention-changed`, `object.legal-hold-changed` | SEAM-06 `ProtectionChangeEvent` | Retention or legal-hold change |
| `lock.changed` | SEAM-06 `LockChangeEvent` (SEAM-06 §3.18) | Writer-lock state or ownership change: acquire, sweeper orphaning, reconcile, release, administrative break, transfer, restore recovery-blocking; a heartbeat that only advances `heartbeat_seq` and tombstone GC emit none |
| `namespace.fence-changed` | SEAM-06: `ProtectionChangeEvent` (kind `protective_state_changed`) for a `protection_state` change, otherwise the SEAM-06 §3.18 fence-change body `{namespace_epoch: {old, new}, fence_state: {old, new}, reason, restore_id?}` | Every NamespaceFence `0x0F` write: `namespace_epoch` advance, `fence_state`, `protection_state` or `lock_token_key_generation` change, `lock_counter_floor` raise (SEAM-06 §3.12 tombstone GC, §3.17 step 2); namespace-level, so partition 0 (§3.12); its broker-filled `touched_keys` cover the `0x0F` key and the `0x01` `namespace_epoch` mirror; [ARCH] restore and DR promotion advance the namespace epoch before accepting writes (MVP §7 L572; §14 L1013) |
| `object.release-changed` | SEAM-05 | Release transition of a version (payload: bucket, key, generation, new SEAM-16 `ReleaseState`; §3.6.7) |
| `upload.initiated`, `upload.completed`, `upload.aborted` | SEAM-05 | Multipart initiate, complete, abort |
| `bucket.config-changed` | The bucket-configuration writer: SEAM-07 (CP-021) for S3 configuration other than Object Lock; SEAM-06 for the Object Lock configuration (`BucketRecord.object_lock`, payload `ProtectionChangeEvent` kind `object_lock_config_changed`, SEAM-06 §3.18); SEAM-21 for bucket limits (`config_kind` `0x0100`) | BucketConfigDocument `0x0A` or BucketRecord `0x03` configuration change |
| `binding.changed` | SEAM-16 | PluginBinding `0x80` change |
| `routing.invalidate` | SEAM-05 (W6, delete commits, MT5 maintenance apply with old and new protection generation); the kernel on SEAM-11 membership or placement changes that affect the namespace (SEAM-11 §3.26) | [ARCH] publication, relocation, repair and membership invalidation (MVP §12 L886); no separate placement class exists |
| `limits.changed` | SEAM-21 | Enforced limits of a namespace, bucket or principal-in-namespace scope commit there (payload: scope, `limits_generation`; SEAM-21 §3.8.3, §3.11) |
| `metering.evidence` | SEAM-05 (lifecycle evidence); the SEAM-25 counter-checkpoint producers: nv-stx-storage (kernel, extension broker, CP-015 counters) through the in-process broker, nv-stx-lb through `AppendMeterCheckpoint` (§3.16); payload SEAM-25 | Lifecycle evidence in the metered change's transaction; checkpoints in their own append transaction (SEAM-25 §3.9-§3.10) |
| `audit.required` | The kernel on the SEAM-18 T1 path, inside any of the transactions above, whenever SEAM-05 E11 requires the mutation's audit capture ([ARCH] MVP §20 L1438). When it is required is not MD's rule: it is SEAM-05 §3.28's and SEAM-18 §3.6's (the event kind's namespace policy). MD stores and orders the event and reads no audit policy itself (0.30) | SEAM-18 §3.8 |
| `index.changed` | MD index administration (§3.11) | IndexDefinition `0x51` state change |
| `gc.handoff` (event type `nvstx.gc.handoff.v1`; ordinal 22) | SEAM-05, owner WP-D0-13 task 6 / CP-017 [PROPOSED] | The durable hand-off of bytes that became unreachable, in the transaction that made them so: the unversioned overwrite's publication transaction (in the same emit as its `audit.required` event, same partition, one head lock; kind Superseded), DELETE (with the removed version's manifest root; kind Deleted), AbortMultipartUpload (the upload id; kind Aborted) and a chunked PUT's first chunk-staging transaction (the staging lease and every chunk manifest it stages; kind StagedChunks). Partition = the object's partition, SHA-256(`bucket_id` ‖ `esc(key)`) mod `P`, as `audit.required`. Consumer: CP-017's reclaim cursor (lands in a follow-up PR; until then nothing consumes the class and the audit sealer reads past full pages that hold no audit event). Payload v1 below |

`gc.handoff` payload v1 [PROPOSED] (code: object-io `pipeline::gc_handoff`): `version` 0x01; `kind` 1 Superseded, 2 Deleted, 3 Aborted or 4 StagedChunks; `bucket` 16 B; `generation` 16 B; `u16` key length and the key (1..=1,024 bytes); then the kind's fields: Deleted, the manifest root ref; Aborted, the upload id (16 B); StagedChunks, the staging lease (16 B), a `u16` count (at most 509) and that many 16 B manifest IDs.

OutboxPartitionHead (`0x71`) [PROPOSED]: `next_order: u64`, `last_event_id: OutboxEventId`. OutboxConsumer (`0x72`): `consumer_id`, `mandatory: bool`, `class_filter: list<EventClass>` (empty = all classes the consumer is authorized for), `max_evidence_version: u16` (highest SEAM-25 `MeteringEvidence.schema_version` the consumer accepts; `0` = not applicable; a producer emits evidence v2 only after every registered metering consumer reports ≥ 2, SEAM-25 §5, OD-BIL-11), `acked_order: u64`, `consumer_fence: u64`, `updated_ns: i64`.

[ARCH] Event delivery is at least once and unordered across partitions; an after-commit event cannot veto a completed PUT (MKT §2 L60; §6 L202). [ARCH] `object.metadata-changed` and `object.acl-changed` fire on authoritative committed changes; core permissions change immediately and asynchronous indexes never authorize access (MKT §6 L208).

#### 3.6.7 Extension records (bytes only; semantics SEAM-16)

| Family | Fields (from the architecture) | Source |
|---|---|---|
| PluginBinding `0x80` | tenant-approved package digest, selected hooks, per-hook modes/budgets, capabilities, destination grants, `desired_state`, `effective_state`, schema digest. Body v1 and the scope's binding-set head row: §3.6.11 R22, R23 (`plugin-binding.v1.proto`) | [ARCH] (MVP §6 L483; MKT §4 L159; MKT §9 L316); [PROPOSED] the v1 bytes and the head row |
| ProcessingState `0x81` | private checkpoints, required-receipt set, coverage/result, release state, derived-output lineage; receipt fields per MKT §7 L263; evidence state ∈ `pending`, `clean`, `malicious`, `indeterminate`, `error`, `expired`, stored separately from the access/release decision; the release decision records the required-receipt set and pipeline generation | [ARCH] (MVP §6 L484; MKT §7 L259; MKT §6 L226) |
| Job `0x82` | lease/fence, idempotency identity `(namespace, binding generation, source version, processing revision, output action)`, dependencies, progress, retry/dead-letter, cancellation; state ∈ queued, leased, running, staged-output, succeeded, retryable, indeterminate, dead-letter, cancelled | [ARCH] (MVP §6 L485; MKT §10 L499) |
| Version release row (ProcessingState `0x81` with all-zero `binding_id`, `binding_gen = 0`) | The version-level SEAM-16 §3.16.3 `ReleaseState` (`Released`, `Pending`, `Denied`, `Indeterminate`, `Error`, `Expired`), the required-receipt set, the pipeline generation (`binding_set_generation`) and `changed_at`. Written in the publication transaction (W6) and in every kernel release transition; `ResolveRead` (§3.16) and `resolve` read it at the same snapshot timestamp as the version record (SEAM-05 R1). In the body `ReleaseState` is a proto3 enum: 0 `RELEASE_STATE_UNSPECIFIED` and any value above 6 are refused on decode with `MD_VALUE_MALFORMED`, never read as a default, and 1..6 are `Released`, `Pending`, `Denied`, `Indeterminate`, `Error`, `Expired` in SEAM-16 order (0.5; the Rust type is `nv_stx_types::processing::ReleaseState`, SEAM-16 OD-EXT-02 (a)) | [ARCH] processing release state is a processing-state record keyed by candidate/version identity (MVP §6 L484); the release decision records the required-receipt set and pipeline generation (MKT §6 L226); [PROPOSED] reserved row |
| BindingState `0x85` | `version: u64`, `value: bytes ≤ 64 KiB` [PROPOSED] | [ARCH] (MKT §9 L406) |
| Invocation (no family of its own) | An invocation's durable identity and outcome are fields of the owning Job or ProcessingState record; synchronous hook invocations persist only their receipts | [ARCH] `Invocation` is one of the versioned records behind existing contracts (MKT §3 L125); [PROPOSED] no separate family |

[ARCH] The job coordinator uses the namespace-owned outbox and durable job records through CP-019 and adds no tenant-visible global queue or new mandatory global database (MKT §3 L118); job list/detail and replay/cancel operate on the same durable records as worker leases, with no separate plugin-only queue authority (MKT §9 L346). JobQueueIndex (`0x83`) is therefore a per-namespace index under the namespace header, never a cluster-wide queue key [PROPOSED]. [ARCH] Explicit checkpoints live in the owning binding's durable records, so an inactive catalogue costs metadata and package-cache capacity, not DPU processes, VFs or device protection domains (MKT §16 L714).

#### 3.6.8 Infrastructure records

NamespaceOwnership (`0x10`/`0x02`) [PROPOSED; ARCH content limits MVP §6 L424]:

| Field | Type | Notes |
|---|---|---|
| `state` | enum `Provisioning`, `Unavailable`, `Active`, `Suspended`, `Restoring`, `Deleting`, `Tombstoned` | SEAM-02 §3.15 owns the enum and its transitions; MD effects in §3.20 |
| `suspension_reason` | optional enum `operator` (1), `dr_fenced` (2) (SEAM-02 §3.15 `NamespaceSuspensionReason`) | Present exactly when `state` is `Suspended`; SEAM-02 owns the values and the transitions that set and clear them (OD-DM-21); MD effects in §3.20 |
| `trust_class`, `security_profile` | as NamespaceDescriptor | |
| `namespace_epoch` | u64 | Infrastructure copy used for routing validity |
| `created_ns`, `state_generation` | i64, u64 | `state_generation` is SEAM-02 `NamespaceStateGeneration` |
| `md_deployment_id` | `MetadataDeploymentId` (`0x002C`) | OD-MD-11 |

No display names, bucket names, object names, ACLs, key material or lock state appear in any infrastructure record [ARCH] (MVP §6 L424).

Endpoint records (bytes only; logical content and lifecycle SEAM-12 §3.8) [PROPOSED]: EndpointRecord `0x19` holds SEAM-12 `EndpointRecord` (`endpoint_id`, `generation`, immutable `tenant_id`/`namespace_id`, 4-state `EndpointState` `Pending`/`Active`/`Suspended`/`Retired`, 1..=16 `AliasEntry` with the `PATH`/`VIRTUAL` style bitset, `signing_region`, `tls_identity`, `security_profile`, `exposure`, `exposure_revision`, `port`). Each alias has one EndpointAlias `0x04` row `{endpoint_id, generation, state}` under its reversed labels, so an exact lookup is one point read and a virtual-host lookup is a bounded longest-suffix scan; EndpointByNamespace `0x1A` lists a namespace's endpoints; a generation bump or retirement writes EndpointTombstone `0x05` `(endpoint_id, generation)` rows that are never deleted. One infrastructure transaction writes the record, its alias and listing rows, any tombstone and RoutingGeneration `0x06`. [ARCH] The endpoint registry binds aliases to immutable tenant/namespace IDs (MVP §6 L446); retired endpoint generations stay tombstoned (MVP §6 L464).

BudgetGrant (`0x0A`) [PROPOSED]: `limit_bytes/ops` per dimension, `grant_generation: u64`, `fence: u64`, `state` (`Issued`, `Accepted`, `Reclaiming`, `Reclaimed`). Semantics SEAM-21.

MetaRollLease (`0x25`) [PROPOSED] (OQ-D0-17 (B) slice 3, #3375; `schemas/records/md/meta-roll-lease.v1.proto`; Rust
`nv-stx-metadata` `records/meta_roll_lease.rs`):
- **Bytes.** Key `01 10 25`, with no tuple (`meta_roll_lease_key`, `:98`). The header has an all-zero owner, no
  protection and no flags. `record_revision` is the stored revision + 1 on every write. The body is `0x034E` v1:
  `holder` (1, the holding roll's 16-byte operation ID, never all zero), `member` (2, `store:<id>` or `pd:<name>`,
  1..=256 bytes, for diagnosis only) and `expires_at_ms` (3, non-zero). Decode checks schema, version, protection and
  flags, then the body (`:46`, `:148`); every refusal is `MD_VALUE_MALFORMED`.
- **Who.** CP-019 alone reads and writes it, through its own TiKV client, for the broker's `MetaRoll` hold and resume
  (§3.11). Each transaction is in the broker's active set (§3.14)
  (`providers/cp-019-tikv-metadata/src/meta_roll_lease.rs`).
- **Hold.** One optimistic transaction reads the row and writes `{holder, member, expires_at_ms: now + TTL}` when the
  row is absent, expired (`expires_at_ms` ≤ now) or already the holder's (`lease_step`, `records/meta_roll_lease.rs:71`).
  Another holder's live lease answers "not held" and writes nothing. Two concurrent takers both write the key, so at
  most one commits; the other's conflict is an error, never a lease.
- **Expiry.** `now` is the transaction's PD TSO physical milliseconds (the start timestamp shifted right by 18 logical
  bits), never a host clock. The TTL is `ROLL_LEASE_TTL` 600 s (`meta_roll_lease.rs:30`), longer than a roll's drain
  (120 s) and readiness (300 s) bounds together. The gate renews the lease immediately before every restart, so a dead
  holder blocks the next roll for at most 600 s.
- **Release.** The holder's resume deletes the row only when the holder holds it (`releases`, `:90`). Another
  holder's row, live or expired, is never touched.
- **Failure.** A row that does not decode is never overwritten or read as absent. Every failure (the GC lease refusing
  the transaction, a client error, a conflict, the deadline) is an error, so the roll's gate refuses.

#### 3.6.9 Deployment records

| Family | Fields [PROPOSED] |
|---|---|
| SafePoint `0x02` | `safe_point_ts: u64` (TiKV timestamp), `coordinator_epoch: u64`, `advanced_at_ns: i64`, `last_gc_call_outcome: enum` |
| RegistrationEpoch `0x03` | `counter: u64` |
| GcCoordinatorLease `0x04` | `holder_instance: InstanceRef` (SEAM-02 §3.7: the hosting nv-stx-storage `InstanceId` + `InstanceGeneration`), `epoch: u64`, `expires_at_tso_ms: u64` |
| ProtectedTimestampLease `0x05` | `lease_id: MvccLeaseId`, `owner_scope` (`Namespace{tenant, namespace}`, `Infrastructure`, `Administrative{tenant?}`, `Deployment`), `kind` (`BrokerInstance`, `SnapshotInventory`, `BackupReader`, `IndexBuild`, `GcSnapshot`, `Changefeed`, `Export`, `Restore`), `protected_ts: u64`, `registered_ts: u64`, `expires_at_tso_ms: u64`, `max_until_tso_ms: u64`, `holder_instance: InstanceRef`, `holder_epoch: u64`, `state` (`Active`, `Expired`, `Fenced`, `Released`), `job_id: Option<JobId>` |
| BrokerInstance `0x07` | `instance_id: InstanceId` (key), `instance_generation: InstanceGeneration` (a restart re-registers under the new generation; the old one is fenced), `node_id`, `broker_version`, `supported_caps: list<u16>` (SEAM-02 §3.12 capability `compact_code` values, `0` invalid, as in the value header §3.5), `max_known_schema: list<{schema_id, version}>`, `lease_id: MvccLeaseId` |

#### 3.6.10 Security descriptor records (bytes only; semantics SEAM-14 and CP-018)

SecurityDescriptor (`0x41`) [ARCH] stores owner and group SIDs, ordered DACLs and SACLs, access masks, inheritance/protection flags, descriptor versions and a lossless serialization; neither a grant nor inheritance crosses a namespace boundary (MVP §13 L979). [ARCH] ACE order, explicit versus inherited entries and the null-DACL versus empty-DACL distinction are preserved (MVP §13 L981); inheritance materializes entries in the child's descriptor (MVP §13 L983); unsupported descriptor forms are rejected losslessly, never stripped (MVP §13 L991). [PROPOSED] value: `{descriptor_id: id128, descriptor_version: u32, generation: u64, inherited_from: optional id128, inherited_generation: optional u64, sddl_lossless: bytes ≤ 60 KiB, materialization_state: enum {Current, Stale}}`; a larger descriptor is stored as a namespace-owned protected record through SEAM-04 and referenced here. MD never interprets ACEs [ARCH] (MVP §20 L1440).

FolderSecurity (`0x40`) [ARCH] gives `a`, `a/` and `a/b` distinct folder records, each a separate namespace entity (MVP §13 L985); [PROPOSED] value: `{descriptor_id, descriptor_generation: u64, guard_generation: u64}` (0.8: `guard_generation` is SEAM-14 §3.14 `FolderSecurityRecord`'s name for the `Folder` guard; it was called `policy_generation` here before).

[ARCH] Large inherited changes use descriptor generations and durable propagation jobs; until a child's materialized descriptor is current, the descriptor for the required generation is calculated from the inheritance rules or the request is rejected/refreshed, and a stale cached allow is never valid (MVP §13 L989). [PROPOSED] A propagation job is an ordinary `Job` record (`0x82`). Following SEAM-14 §3.12, a folder change bumps only that folder's guard (its FolderSecurity `0x40` record) before the job starts; descendants depend on it because every decision lists each explicit ancestor folder guard it used in its `PolicyGuardSet`, so publications decided under the old generation conflict on that key instead of slipping through (§3.8).

#### 3.6.11 Body schemas v1 of the publication key set (0.9)

[PROPOSED] (D36 WP-D0-14 S1b) The bodies of the records one simple publication writes (§3.9) are proto3 messages in `schemas/records/md/publication.v1.proto` (package `nvstx.md.v1`). Field lists follow §3.6.1-§3.6.7; the Rust mirror is `nv-stx-metadata::records::publication`, hand-written from the `.proto` and held to it by golden fixtures (`schemas/records/md/fixtures/publication-bodies/v1/`, laid by the independent reference `tools/fixture-ref/md_bodies.py`, which encodes the wire format itself). This table is the source of the `schemas` column of `key-layout.v1.toml`:

| Family | Record | `schema_id` | `schema_version` | Message |
|---|---|---|---|---|
| `0x10` | ObjectHead | `0x0301` | 1 | `ObjectHead` |
| `0x11` | ObjectVersion | `0x0302` | 1 | `ObjectVersion` |
| `0x19` | ObjectVersionOrder | `0x0303` | 1 | `ObjectVersionOrder` |
| `0x16` | PublicationMarker | `0x0304` | 1 | `PublicationMarker` |
| `0x05` | PolicyStripe | `0x0305` | 1 | `PolicyStripe` |
| `0x81` | ProcessingState, version release row only (zero `binding_id`, `binding_gen = 0`) | `0x0306` | 1 | `VersionReleaseRow` |
| `0x22` | RecordDirectory (0.13; `record-directory.v1.proto`) | `0x0307` | 1 | `RecordDirectoryEntry` |
| `0x20` | ManifestPage, inline page (0.13; SEAM-04 §3.13 page body, verbatim) | `0x0401` | 1 | `SEAM-04 page body` |
| `0x02` | BucketNameCatalog (0.16; `policy-state.v1.proto`) | `0x0308` | 1 | `BucketNameEntry` |
| `0x03` | BucketRecord (0.16; `policy-state.v1.proto`) | `0x0309` | 1 | `BucketRecord` |
| `0x06` | PolicyDocument, bucket policy only (0.16; `policy-state.v1.proto`) | `0x030A` | 1 | `PolicyDocument` |
| `0x45` | S3CredentialById (0.16; `policy-state.v1.proto`) | `0x030B` | 1 | `S3CredentialById` |
| `0x08` | S3Credential (0.21; `s3-credential.v1.proto`) | `0x030C` | 1 | `S3CredentialBody` |
| `0x30` | MultipartUpload (multipart pilot #755, §3.6.4; `multipart.v1.proto` owed, bytes defined by `nv-stx-metadata` `records::multipart`) | `0x030D` | 1 | `MultipartUpload` |
| `0x31` | MultipartPart (multipart pilot #755, §3.6.4; `multipart.v1.proto` owed, bytes defined by `nv-stx-metadata` `records::multipart`) | `0x030E` | 1 | `MultipartPart` |
| `0x70` | OutboxEvent (WP-D0-11 (e), §3.6.6; `outbox.v1.proto`) | `0x030F` | 1 | `OutboxEvent` |
| `0x71` | OutboxPartitionHead (WP-D0-11 (e), §3.6.6; `outbox.v1.proto`) | `0x0310` | 1 | `OutboxPartitionHead` |
| `0x72` | OutboxConsumer (WP-D0-11 (e) slice 2, §3.6.5; `outbox.v1.proto`) | `0x0311` | 1 | `OutboxConsumer` |
| `0x05` | PolicyStripe, the principal mirror row only (`scope_kind` `0x03`, OD-MD-24 (a); S1.14 task 3, #993; `principal-mirror.v1.proto` owed, bytes defined by `nv-stx-metadata` `records::principal_mirror`) | `0x0312` | 1 | `PrincipalMirror` |
| `0x1A` | ReadLease (#1140, R20; CP-019-private; not protobuf: the R20 byte layout, written and read only by `providers/cp-019-tikv-metadata/src/read_lease.rs`, constant `READ_LEASE_SCHEMA_ID`) | `0x0313` | 1 | `ReadLease` |
| `0x86` | JobIdempotencyIndex entry (WP-D2-04 task 2 slice 5, #1655; `job.v1.proto`; `0x0323` since #1766, off DestinationGrant's `0x0321`) | `0x0323` | 1 | `JobIdempotencyEntry` |
| `0x90` | AuditBatch (WP-D0-11 (e) slice 2; SEAM-18 §3.8 body, verbatim, `audit-batch.v1.proto`) | `0x1201` | 1 | `AuditBatch` |
| `0x80` | PluginBinding, one binding generation (WP-D1-07 task 3; R22; `plugin-binding.v1.proto`; semantics SEAM-16 §3.8) | `0x0318` | 1 | `PluginBinding` |
| `0x80` | PluginBinding, the scope's binding-set head row only (all-zero `binding_id`, `generation = 0`; R23; `plugin-binding.v1.proto`) | `0x0319` | 1 | `BindingSetHead` |
| `0x02` | SafePoint, Deployment domain `0x40` (§3.6.9, §3.14; #1284; `deployment-gc.v1.proto`, package `nvstx.md.deployment.v1`, Rust `nv-stx-metadata::records::deployment_gc`) | `0x0314` | 1 | `SafePoint` |
| `0x03` | RegistrationEpoch, Deployment domain `0x40` (#1284; `deployment-gc.v1.proto`) | `0x0315` | 1 | `RegistrationEpoch` |
| `0x04` | GcCoordinatorLease, Deployment domain `0x40` (#1284; `deployment-gc.v1.proto`) | `0x0316` | 1 | `GcCoordinatorLease` |
| `0x05` | ProtectedTimestampLease, Deployment domain `0x40` (#1284; `deployment-gc.v1.proto`) | `0x0317` | 1 | `ProtectedTimestampLease` |
| `0x82` | Job (WP-D2-04 task 2 slice 1, #1632; `job.v1.proto`; semantics SEAM-16 §3.18.1) | `0x031E` | 1 | `Job` |
| `0x83` | JobQueueIndex entry (#1632; `job.v1.proto`; key `state:u8, due_ns:u64, job_id:id128`) | `0x031F` | 1 | `JobQueueEntry` |
| `0x44` | DestinationGrant (WP-D2-05 task 2 PR-1, #1669; pilot allocation; `destination-grant.v1.proto`; semantics SEAM-14 §3.16) | `0x0321` | 1 | `DestinationGrant` |
| `0x25` | MetaRollLease, Infrastructure domain `0x10` (OQ-D0-17 (B) slice 3, #3375; pilot allocation; `meta-roll-lease.v1.proto`; §3.6.8) | `0x034E` | 1 | `MetaRollLease` |
| `0xC3` | SecurityDomainRegistration (S4.10b2-1, #3773 41c665b4f9; pilot allocation, the SEAM-03 owner's Q1 of 22 November 2026; `security-domain-registration.v1.proto`; every field required, an absent or zero one `MD_VALUE_MALFORMED`) | `0x0353` | 1 | `SecurityDomainRegistration` |

[PROPOSED] (#1632, WP-D2-04 task 2 slice 1, lane nv-stx6) The Job body (`0x031E` v1, package `nvstx.md.v1`, Rust
`nv-stx-metadata::records::job`) holds `job_id` (1, a SEAM-02 `JobId`, 16 bytes, never all-zero, equal to the key's
`job_id`), `kind` (2, 1 = HookDelivery only in v1), `hook` (3, 1..=64 bytes), `state` (4, SEAM-16 §3.18.1 `JobState`
codes 1 queued .. 9 cancelled), `fence` (5, 0 until the first claim, +1 on every lease grant), `lease_holder` (6),
`lease_expires_ms` (7), `attempts` (8), `next_due_ms` (9), `progress` (10, ≤ 4,096 bytes), the HookDelivery input
`input_partition` (11, below the namespace's P), `input_order` (12, ≥ 1) and `input_commit_id` (13, 16 bytes or
empty), and `updated_ns` (14, advisory). The JobQueueIndex entry (`0x031F` v1) holds the job's `fence` (1) when the
entry was written; its key orders due jobs by `(state, due_ns)`. A job and its index entry are written in one
transaction. Decode rules R1, R2 and R4 apply, and every refusal is `MD_VALUE_MALFORMED`. Ownership is in the §3.5
header, never in the body (INV-MD-05). The other SEAM-16 `JobRecord` fields are added append-only when their writer
lands; field numbers are never reused. (#1642, slice 4) Job field 15 `outcome` (string, `[A-Z0-9_]{0,64}`,
append-only): the registered error code of the last failed attempt or of the refusal that ended the job
(dead-letter); empty when none.

[PROPOSED] (#1669, WP-D2-05 task 2 PR-1, pilot `schema_id` `0x0321`) The DestinationGrant `0x44` body (`0x0321` v1,
Rust `nv-stx-metadata::records::destination_grant`) is SEAM-14 §3.16's `destination-grant.v1`: `grant_id` (1, a
SEAM-02 `DestinationGrantId` 0x00D8, 16 bytes, never all-zero, equal to the key's `grant_id`: `self_key`, INV-MD-38),
`bucket` (2, a bucket of this namespace), `release_digest` (3, 32 bytes, never all-zero), `binding_id` (4, 16 bytes or
empty until PluginBinding) and `binding_generation` (5, 0 exactly when `binding_id` is empty), `actions` (6, 1..=8
SEAM-14 ActionIds, no duplicates, including `nvstx:derived.create`), field 7 reserved (`folder_prefix`, a later slice),
`granted_by` (8), `created_ms` (9, ≥ 1), `expires_at_ms` (10, 0 = no expiry, else > `created_ms`), `generation` (11,
≥ 1, + 1 on every rewrite), `state` (12, 1 active, 2 revoked, nothing else) and `revoked_ms` (13, 0 exactly when
active). Decode rules R1, R2 and R4; every refusal is `MD_VALUE_MALFORMED`. Ownership is in the §3.5 header, so another
tenant's grant is never read under this scope. A revoke rewrites the row (`state` 2, `generation` + 1); the row is
never deleted while a job may name it.

[PROPOSED] (#1682, WP-D2-05 task 2 PR-2) The `0x44` writer is CP-019 `bucket_admin`, under a `BucketAdmin` scope whose
operation is `OP_CREATE_DESTINATION_GRANT` (56) or `OP_REVOKE_DESTINATION_GRANT` (57) (`MetadataScope::for_bucket_admin`;
any other scope is `MD_SCOPE_VIOLATION` before anything is read). Each is one guarded transaction whose marker stays at
`0x16 commit_id`:
- **Create** reads the context's bucket (no `Active` bucket of this ID in the scope's namespace is
  `ERR_CONCEALED_NOT_FOUND`), checks the body (INV-MD-38) and puts it expected-absent (`put_if_revision(…, None)`), so a
  reused grant ID is `MD_CONFLICT`, never an overwrite (INV-MD-16).
- **Revoke** reads the grant for update. A grant that is absent or of another bucket is `ERR_CONCEALED_NOT_FOUND`. It
  then writes `state` 2, `revoked_ms` and `generation` + 1 with `put_if_revision` at the read revision, so two revokes
  conflict. A grant already revoked writes nothing.

[PROPOSED] (S1.14 task 3, #993; XO rulings of 7 November 2026) The principal mirror row is PolicyStripe `0x05` with
`scope_kind` `0x03` (Principal), `scope_id` = the principal and stripe 0 (`authority::PrincipalMirrorKey`; OD-MD-24
(a)): one row per (namespace, principal). Its body `PrincipalMirror` (`0x0312` v1) holds `principal_id` (1, 16
bytes, equal to the key's `scope_id`, R9's rule through `Record::self_key`), `generation` (2, the `PrincipalMirror(p)`
guard generation, ≥ 1), `kind` (3, SEAM-02 §3.6 `PrincipalKind`), `home` (4, `System` or `Tenant`), `home_tenant` (5,
16 bytes exactly for a tenant home, empty for a system home) and `membership` (6, `Active` or `Inactive`). A zero
code or generation, an unlisted code and a `home_tenant` that disagrees with `home` are `MD_VALUE_MALFORMED`, never
a default; a change of any fact bumps `generation`. Owed with the code that next touches the registry: the
`key-layout.v1.toml` `schemas` entry for `0x0312` (regenerated by `md_registry.py`, together with the registry list
in `ct_md_04_publication_bodies.rs`), `principal-mirror.v1.proto` and reference-laid golden fixtures.

[PROPOSED] (0.13, D36 WP-D0-14 B4 for WP-D0-13 S2b-2) The publication transaction also writes, at SEAM-05 E3 and E9:
- the inline manifest page or pages of the version (ManifestPage `0x20`, `(manifest_id, page)`, §3.6.3);
- one RecordDirectory `0x22` entry per record the manifest references.

RecordDirectoryEntry is a proto3 message in `schemas/records/md/record-directory.v1.proto` (package `nvstx.md.v1`).
Its golden fixtures are in `schemas/records/md/fixtures/record-bodies/v1/`, laid by the independent reference
`tools/fixture-ref/md_record_bodies.py`. The Rust mirror is `nv-stx-metadata::records::record_directory`.

The kernel writes an entry `Protected` only from a SEAM-04 `DurabilityReceipt`, that is, after the record's
`fdatasync` (SEAM-04 §3.15, SEAM-05 E9). MD cannot see the receipt; it stores what the publication transaction writes.

Decode rules (every failure is `MD_VALUE_MALFORMED`; a record is never read with a default in place of a refused field):

- R1 An `id128` field is exactly 16 bytes and non-zero. An optional ID is either absent or 16 non-zero bytes, never 16 zero bytes.
- R2 Enum code 0 (`*_UNSPECIFIED`) and any code the schema does not list are refused where the field is required; never read as a default (the 0.5 release-row rule, generalised).
- R3 Bounds: `etag` ≤ 64 B; user metadata ≤ 2 KiB in total, names plus values [ARCH] (MVP §7 L526); (0.22) each user-metadata name is 1..=2,048 bytes, so a writer never stores what `ResolveRead` refuses and the entries are at most 2,048 [PROPOSED]; `content_type` ≤ 1 KiB; system metadata ≤ 2 KiB in total; at most 8 `checksums`, each `value` 1..=64 B and `alg` 1..=255; `root_digest` exactly 32 B; `pipeline_digest` alg `0x01` (SHA-256) and 32 B; `page_format_version` and `record_format_version` 1..=65535; `storage_class` ≤ 255; `version_seq`, `last_version_seq` and `policy_generation` ≥ 1 (SEAM-02 `VersionSeq`; INV-DM-22); a PublicationMarker `key` ≤ 4,096 B.
- R4 Canonical form: a body that does not re-encode byte for byte (an unknown field, a non-minimal varint, an explicitly encoded default, fields out of order, a repeated singular field) is refused, so every accepted body of a known `schema_version` has exactly one encoding (CT-MD-06).
- R5 (0.20, D37 step 2a; replaces the 0.9 interim) ObjectVersion `provider_attachment` (field 64; renamed from `protection`, same tag and wire type, so existing encodings keep their meaning only where they are valid under this rule) is optional:
  - **Absent** (empty bytes) when no versioning or lock provider is bound to the bucket. This is the zero-plugin state, and an absence, never filler.
  - **Otherwise** exactly the DM-CBE of one SEAM-02 §3.13d `ProviderAttachment`: struct code `0x0203` v1, at most 1,096 B. MD decodes the attachment's structure (`ProviderAttachment` decoded exactly, no trailing byte) and refuses anything else with `MD_VALUE_MALFORMED`. MD never interprets the provider's `bytes` (SEAM-02 INV-DM-46).
  - **The binding coupling is not MD's.** "Absent exactly when no versioning/lock provider is bound" is enforced by the kernel at publication (SEAM-05 `destructive_gate`/`on_publish` sequencing, D37 step 2b), which must never drop a bound provider's attachment. Until step 2b, SEAM-16 has no such provider class and lock-enabled CreateBucket is refused without the plugin, so absent is the only reachable state.
  - The provider owns the content (retention, legal hold, protection generation, lock configuration generation), including what an unprotected version and a delete marker carry. SEAM-06 no longer defines `version-protection.v1` for core (SEAM-06 0.5 §3.14.1).
- R6 VersionReleaseRow `required_receipts` must be empty in v1: a non-empty set is refused until SEAM-16 publishes `ReceiptRef` bytes (OD-EXT-02). A publication without required gates writes `release_state = Released` and no receipts.
- R7 `public_version` stores the SEAM-02 `PublicVersionId` variant only (`NULL` = 1, `VERSIONED` = 2); the `Versioned` text is derived from `generation` (§3.6.2).
- R8 Presence couplings: ObjectHead `current_kind`, `summary` and `manifest_root` are present exactly when `current` is (`manifest_root` only for kind `Object`); ObjectVersion `manifest_root` is present exactly for kind `Object`; ObjectHead `head_revision` equals the value header's `record_revision` (§3.5). R19 (0.24, below) adds ObjectVersion
  `payload_sha256`.
- **R9** (0.13) RecordDirectoryEntry identity:
  - `record_id`, `security_domain` and every placement's `node_id` and `pool_id` follow R1.
  - `record_id` equals the record ID of the key the value is stored under. The writer and the reader both check this
    through `Record::self_key` (§3.7a).
- **R10** (0.13) RecordDirectoryEntry required fields and codes:
  - `representation` is present:
    - `compression`, `encryption` and `chunking` are SEAM-02 §3.11 `ReprTag`s; the code is non-zero and its high byte
      is the field's family (`0x01`, `0x02`, `0x03`), with the version ≤ 65,535;
    - `representation_version` and `checksum_code` are 1..=65,535 (SEAM-04 §3.8; MD does not interpret them).
  - `protection_state` follows R2.
  - `live_generation` ≥ 1, and `stored_length` ≥ 1.
  - Per placement:
    - `allocation_generation` and `writer_epoch` ≥ 1;
    - `flush_profile` and `qualification` are 1..=65,535 (SEAM-04 §3.5/§3.15 codes, carried, not interpreted);
    - `locator` is exactly 80 B (SEAM-04 §3.14 `RecordLocatorV1`; only CP-014 interprets it).
- **R11** (0.13) RecordDirectoryEntry bounds and couplings:
  - `placements`: 1..=8.
  - `key_ref`: absent or exactly 96 B (SEAM-15 `KeyRef v1`).
  - `fingerprint`: absent or 1..=64 B.
  - `retiring_since_ts` is present exactly when `protection_state` is `Retiring` or `Retired`.
  - `stripe` must be absent in v1, so every placement is a kind-1 segment-copy locator with non-zero `node_id` and
    `pool_id`. EC stripes are M2 (SEAM-04 §3.12) and come with a later `schema_version`.
- **R12** (0.13) ManifestPage inline body:
  - The value body is the SEAM-04 §3.13 page bytes, 1..=32,768 B, stored and returned verbatim. MD never decodes or
    re-encodes them.
  - The §3.7a subset writes the value header with `flags` 0. It refuses a value with `flags` bit 2 (`external_page`)
    with `ERR_FEATURE_DISABLED`, never reading it as inline bytes.
  - The reader decodes the bytes with SEAM-04 (`nv_stx_format::manifest::decode_manifest_page`). It checks the page header's
    tenant and namespace against its scope, and the SHA-256 of the bytes against `ManifestRootRef.root_digest` (page 0)
    or the parent's `child_sha256` (§3.6.3).

[PROPOSED] (0.16, D36 D12 part 3, the `ReadPolicyState` read set; owner rulings of 3 November 2026) BucketNameEntry,
BucketRecord, PolicyDocument and S3CredentialById are proto3 messages in `schemas/records/md/policy-state.v1.proto`
(package `nvstx.md.v1`). Their golden fixtures are in `schemas/records/md/fixtures/policy-state-bodies/v1/`, laid by the
independent reference `tools/fixture-ref/md_policy_bodies.py`. The Rust mirror is
`nv-stx-metadata::records::policy_state`. R1, R2 and R4 apply to all four.

- **R13** (0.16) BucketNameEntry: `bucket_id`, `owner_principal` and `encryption_profile` follow R1; `generation` ≥ 1.
- **R14** (0.16) BucketRecord:
  - `bucket_id`, `owner_principal` and `encryption_profile` follow R1.
  - `name` is 1..=63 bytes (SEAM-02 `BucketName` rules apply when a bucket is created; MD does not re-check them).
  - `versioning` (1 `Unversioned`, 2 `Enabled`, 3 `Suspended`) and `state` (1 `Active`, 2 `Deleting`, 3 `Tombstoned`)
    follow R2.
  - `pipeline_generation` and `bucket_policy_generation` are ≥ 1.
  - `context` is required. It decodes whole as SEAM-02 `BucketContext` DM-CBE, its `bucket` equals `bucket_id`, and its
    `pipeline_generation` equals the record's.
  - (0.18) Read together with its catalog entry (`assemble_bucket`), `owner_principal` equals the entry's, as do
    `bucket_id`, `encryption_profile` and the context's `bucket_generation` (the entry's `generation`); any difference
    is `MD_VALUE_MALFORMED`.
- **R15** (0.16) PolicyDocument: `document` is 1..=20,480 bytes (SEAM-14 §3.13's bound), stored and returned verbatim.
  MD never parses it and never logs or renders it. In v1 the key is `scope_kind` `0x02` (Bucket) with `doc_kind` `0x01`
  (SEAM-14 `bucket-policy.v1`, the value SEAM-14 §3.3 asks SEAM-03 to assign); every other `(scope_kind, doc_kind)`
  is reserved, and `0x00` is invalid in both. No record means the bucket has no policy.
- **R16** (0.16) S3CredentialById: `access_key_id` is 1..=128 bytes of printable ASCII (`0x21`-`0x7E`, SEAM-07
  §3.6.4 `AccessKeyId`). MD never renders it.

[PROPOSED] (0.21, Q1 (b): the XO's ruling of 3 November 2026; body confirmed by the SEAM-03 owner, lane nv-stx: SEAM-03
owns the bytes, SEAM-14 §3.8 the meaning, the PolicyDocument pattern, scope from the §3.5 header; field list acked by
the SEAM-14 owner, lane nv-stx7, with `principal_id` non-zero and field 11 reserved) S3CredentialBody, the value of
S3Credential `0x08`, is a proto3 message in `schemas/records/md/s3-credential.v1.proto` (package `nvstx.md.v1`). Its
golden fixtures are in `schemas/records/md/fixtures/s3-credential-bodies/v1/`, laid by the independent reference
`tools/fixture-ref/md_s3_credential.py`. The Rust mirror is `nv-stx-metadata::records::credential`. R1, R2 and R4 apply.
The meaning of every field is SEAM-14 §3.8's S3 credential record; MD stores the bytes. The tenant and namespace binding
is the §3.5 header's owner stamp, never a body field (INV-MD-05).

- **R17** (0.21) S3CredentialBody:
  - 1 `credential_id` (SEAM-02 `CredentialId`) follows R1.
  - 2 `access_key_id` is exactly 20 bytes: `NX` and 18 RFC 4648 base32 characters (`A-Z`, `2-7`), the SEAM-14 §3.8
    form (`nv_stx_auth::s3cred::is_record_access_key_id`, re-implemented in MD with no `nv-stx-auth` edge). It equals
    the `access_key_id` of the `0x08` key the value is stored under: the writer and the reader both check this through
    `Record::self_key` (§3.7a, as R9), and a scope-free reader through `Record::self_key_in`. The key builder
    `S3CredentialKey` refuses any other tail with `MD_KEY_MALFORMED`. MD never renders it.
  - 3 `principal_id` (SEAM-02 `PrincipalId`) follows R1 (non-zero).
  - 4 `kind` (`CredentialKind`): 1 `PERMANENT`. 2 `TEMPORARY` is reserved for FF-001 and refused in v1 (SEAM-14 §3.8,
    COV §6 L163); 0 and any unlisted code are refused (R2).
  - 5 `restriction` (`Restriction { repeated bytes buckets = 1; repeated string actions = 2; }`) is optional. When
    present, at least one list is non-empty; `buckets` holds at most 64 entries (SEAM-14 §3.8, `RESTRICTION_MAX`), each
    R1, with no duplicate; `actions` holds at most 64 entries, each a SEAM-02 §3.13c `ActionId` text, with no duplicate.
  - 6 `sealed_secret` (`SealedSecret { uint32 key_id = 1; bytes nonce = 2; bytes ciphertext = 3; bytes tag = 4; }`) is
    required: `nonce` 12 bytes, `ciphertext` 30 bytes (the SEAM-14 §3.8 30-byte secret), `tag` 16 bytes; `key_id` is
    the `s3-credential-seal` ring member (SEAM-13 §3.19), any value. MD never renders or opens it. Where the sealed
    secret lives against the backup rules (CT-MD-62, SEAM-24 §3.7.4 "never secret material") is OD-MD-31; until it
    closes, nothing backs up or exports a `0x08` value or its coupled `0x45` row (R18 refuses a `0x45` put without its
    `0x08`, so a backed-up `0x45` alone could never be promoted).
  - 7 `state` (`CredentialState`): 1 `ACTIVE`, 2 `DISABLED`, 3 `REVOKED`, 4 `EXPIRED`; 0 and unlisted codes are
    refused (R2).
  - 8 `credential_generation` ≥ 1 (SEAM-02 `CredentialGeneration`, the §3.8 `Credential(c)` guard value).
  - 9 `created_at_ms` ≥ 1 (Unix milliseconds, SEAM-14 §3.8's unit).
  - 10 `expires_at_ms` is proto3 `optional`; when present it is greater than `created_at_ms`.
  - 11 is reserved for FF-001's `Temporary { parent_session }` (16 non-zero bytes, present exactly when `kind` is 2). In
    v1 it is absent; a present field 11 is refused (R4, an unknown field).
- **R18** (0.21) The `0x08`/`0x45` write coupling (closes lane nv-stx's advisory 2 on #522). A credential's S3Credential
  `0x08` and its S3CredentialById `0x45` are written in one transaction, and CP-019's `commit` refuses an uncoupled
  write set over the whole buffer (`check_bucket_context_coupling`; a refused write set writes nothing):
  - every `0x08` put needs a `0x45` put in the same namespace whose key `credential_id` equals the `0x08` body's
    `credential_id` and whose body `access_key_id` equals the `0x08` key's `access_key_id`;
  - every `0x45` put needs the matching `0x08` put;
  - a `0x08` delete needs a `0x45` delete in the same namespace, and a `0x45` delete needs a `0x08` delete in the same
    namespace (a delete carries no body, so the check reads no stored state and cannot pair the two by ID);
  - for each key, only the LAST mutation in the buffer counts (the commit applies the buffer in order; the 0.18 rule);
  - a violation, or a key or body of either family that does not decode, is `MD_VALUE_MALFORMED`.
  - Residual (owner review of #577, advisory 3 and N2): the check reads no stored state, so a coupled write set can
    leave an orphan row of either family behind. `0x08` is keyed by `access_key_id` and `0x45` maps `credential_id` →
    `access_key_id`, so there are two cases:
    - a new pair for an **existing `credential_id`** (another `access_key_id`) overwrites that credential's `0x45` and
      leaves its **old `0x08`** behind. `LookupCredential` reads only `0x08`, so the old access key still answers with
      its old secret: the orphan is **live, not fail-closed**;
    - a new pair for an **existing `access_key_id`** (another `credential_id`) overwrites the `0x08` and leaves the
      **old `0x45`** behind. A `Credential(c)` read through it fails closed (an index row whose `0x08` names another
      `credential_id` is malformed state, §3.16 (d)).

    A product credential writer must therefore read-check both keys in its transaction, or write both insert-if-absent;
    the bed seed tool writes both insert-if-absent.
- **R19** (0.24, D36 X5-c; a `publication.v1.proto` rule, numbered after 0.21's R17/R18) ObjectVersion
  `payload_sha256` (field 21, `bytes`) is optional. R1-R4 apply as to every publication body:
  - **Absent** (empty bytes, omitted per proto3) means the version records no whole-object digest. A reader decodes it
    as `None`, never as 32 zero bytes, and makes no whole-object check; it relies on the per-record and per-block
    checks (SEAM-05 INV-IO-12) and never reports the object as digest-verified.
  - **Present** means exactly 32 bytes, the SHA-256 of the logical object bytes. Any other length is
    `MD_VALUE_MALFORMED` on decode and on encode. An explicitly encoded empty field 21 is refused by R4.
  - It is present only for kind `Object`: a delete marker has no bytes, so a delete marker carrying it is refused.
  - **Its use is the reader's (SEAM-05).** A GET that reads the whole object (no range, or exactly
    `[0, logical_length)`) computes the digest of the bytes it emits and compares it before releasing the last
    chunk; a mismatch is SEAM-05's `IO_INTEGRITY_FAILURE` with the tail withheld. A ranged GET does not check it,
    because it would have to read the whole object (MVP §18 L1232). MD stores and validates the field only; it never
    computes or compares the digest.
  - The writer (SEAM-05 publication, X5-b2) sets it once at publication, and it never changes (immutable section).
- **R20** (#1140; q40 B; lane nv-stx7's text, numbered by the docs owner) ReadLease `0x1A`. The value is the §3.5
  header with `schema_id` `0x0313` (CP-019's `read_lease.rs` `READ_LEASE_SCHEMA_ID`; in this section's table since
  the 10 November 2026 docs PR), `schema_version` 1, protection none, then body v1:
  `[version: u8 = 1][n: u8][n × (node: 16 B ‖ token: u64 big-endian ‖ revoked: u8)]`. Holders ≤ 16, tokens non-zero,
  the flag ∈ {0, 1}. A wrong family or `schema_id`, a protection other than none, another version, n > 16, a length
  mismatch, a zero token or another flag value is refused; a writer treats a malformed row as a foreign holder (fail
  closed).
- **R21** (#1284; lane nv-stx5's text, numbered by the docs owner) The Deployment-domain GC bodies `0x0314`-`0x0317`
  (§3.6.9, §3.14; `deployment-gc.v1.proto`):
  - The stored value is the §3.5 header with `schema_version` 1, protection none and flags 0.
  - Enum codes (`last_gc_call_outcome` `NONE_YET`/`OK`/`PD_NEWER`/`FAILED`, the lease's `owner_scope` kind, `kind` and
    `state`): an unlisted code or 0 is `MD_VALUE_MALFORMED`.
  - SafePoint: `advanced_at_ns` comes from the PD TSO, never a host clock. RegistrationEpoch: `counter` ≥ 1; it is the
    conflict key that lease registration and safe-point advancement both write. GcCoordinatorLease: `holder_instance`
    is `InstanceRef { instance_id, generation }`.
  - ProtectedTimestampLease (fields 1-13 per §3.6.9): `protected_ts`, `registered_ts` and `expires_at_tso_ms` are
    non-zero; `max_until_tso_ms` is 0 exactly for kind `BrokerInstance` and otherwise ≥ `expires_at_tso_ms`; the key's
    `lease_id` must equal the body's.
  - Keys: SafePoint, RegistrationEpoch and GcCoordinatorLease are singletons; ProtectedTimestampLease is keyed by its
    16-byte `lease_id`. The coordinator scans at most `MAX_LEASES` (65,536) lease rows and pauses advancement above it
    (fail closed).
- **R22** (WP-D1-07 task 3; lane nv-stx6's text, SEAM-16 owner; [PROPOSED]) PluginBinding `0x80` body v1, `PluginBinding`
  (`0x0318`, `plugin-binding.v1.proto`; semantics SEAM-16 §3.8 and §3.7.3). It is one binding generation. Every
  failure below is `MD_VALUE_MALFORMED`, never a default.
  - **Identity.** `binding_id` (R1) and `generation` (≥ 1) equal the key's. `bucket_id` (R1) equals the key's
    `scope_id`. The check runs on write and read through `Record::self_key`, as R9. A key with an all-zero
    `binding_id` is the R23 head row, never a binding.
  - **Bucket scope only in v1** (pilot review MED-4; XO ruling of 8 November 2026). `bucket_id` is required. A
    namespace-level binding, or a namespace head row (an all-zero `scope_id`), is refused on write and read with
    `MD_VALUE_MALFORMED`. The reason is that a bucket's plan cache key, W1 pin, G5 guard and recorded
    `binding_set_generation` each carry one value, the bucket's, so a namespace-level binding could change a bucket's
    plan without moving them. It stays refused until the namespace scope's generation is defined. The §3.4.2
    zero-when-absent `scope_id` row is kept for that version.
  - **Pins.** `installation_id` (R1, `InstallationId` `0x0042`) and `installation_generation` (≥ 1); `release_digest`
    and `schema_digest` exactly 32 bytes each.
  - **States.** `desired_state` 1 `Enabled`, 2 `Disabled`. `disable_mode` 1 `Drain`, 2 `Cancel`, present exactly with
    `Disabled`. `effective_state` 1 `Pending`, 2 `Active`, 3 `Draining`, 4 `Cancelling`, 5 `Suspended`, 6 `Disabled`
    (the SEAM-16 §3.7.3 states). `reason` (SEAM-16 `StateReason`) 1 `ParentRevoked`, 2 `ProfileUnavailable`, 3
    `RuntimeUnavailable`, 4 `FeedGap`, 5 `Restored`, present exactly with `Suspended`. Couplings: `Pending`,
    `Active` and `Suspended` need `Enabled`; `Draining` needs `Disabled` with `Drain`, `Cancelling` `Disabled` with
    `Cancel`, and `Disabled` needs `Disabled`. Code 0 and unlisted codes are refused (R2).
  - **Subscriptions.** 1..=26 entries in strictly increasing `hook` order, so a hook appears once. Each `hook` is a
    code that SEAM-16's `ext-hook-catalogue.v1.json` marks subscribable, and `mode` (1 `sync`, 2 `streaming`, 3
    `async`, 4 `job`, 5 `best-effort`) is one that hook offers (SEAM-16 §3.9.1). `deadline_ms` is 1..=30,000 for
    `sync` and `streaming` and absent for every other mode. MD reads the catalogue's codes as data; what a mode means
    stays SEAM-16's.
  - **Order.** `order` ≥ 1.
  - **Reserved.** Fields 14 (the SEAM-16 INV-EXT-75 extensions) and 15-31 (the other §3.8 fields) are reserved and
    refused in v1 (R4). Each arrives as an append-only field with its own rule here.
- **R23** (WP-D1-07 task 3; [PROPOSED]) The binding-set head row. For each bound bucket (v1 has bucket scopes only,
  R22) the PluginBinding key `(bucket_id, all-zero binding_id, inv_u64(0))` holds `BindingSetHead` (`0x0319`):
  `binding_set_generation` ≥ 1, SEAM-16's `BindingSetGeneration` for that bucket (OD-EXT-18).
  - **Generation.** A scope with no head row has `BindingSetGeneration` 0, which means never bound. The head row
    exists only once the scope has had a binding.
  - **Coupling.** Every write set that puts or deletes a PluginBinding of a scope also puts that scope's head row.
    The writer reads the head row in the same transaction with a locking read and writes the value it read plus 1,
    or 1 when the row is absent. CP-019 refuses before commit (`MD_VALUE_MALFORMED`) any write set that changes a
    binding of a scope without that scope's head put; this is a write-set check, in the pattern of
    `check_bucket_context_coupling`. Each scope's change locks and writes the one head key, so two concurrent binding
    changes of a scope conflict, and one of them retries over the other's committed value (§3.8).
  - **Reading.** A reader gets the head row by its key. It then reads the scope's bindings with a range under the
    scope's key prefix that starts just after the head key. The head key sorts first, because its `binding_id` is
    all-zero, so a binding read never decodes the head body.
    - A head row with generation 0 is `MD_VALUE_MALFORMED`. So is any binding found under a scope with no head row.
      Neither is ever read as unbound (fail closed, SEAM-16 INV-EXT-18).
    - A scope with neither a head row nor bindings has no bindings, which is the empty plan (SEAM-16 INV-EXT-38).
  - **The publication-side guard** (pilot review MED-3; XO ruling (b) of 8 November 2026). A PUT never puts the head
    row in its write set, because that would serialise a bucket's PUTs on one key. Instead:
    - The bucket's `BindingSetPin` (SEAM-16 OD-EXT-35 (a′)) inside BucketRecord `0x03`'s `context` carries the head
      row's generation. Every PUT already guards `0x03`.
    - Once the pin's DM-CBE field is defined (SEAM-02, OD-EXT-35 text pending), every write set that advances a
      bucket's head row also rewrites its `0x03` with the pin equal to the new generation. From then on CP-019
      refuses a write set that puts a head row without that `0x03` put, in the same `check_bucket_context_coupling`
      pass.
    - Until then, SEAM-16's G5 keeps refusing every non-empty plan (INV-EXT-78), so no publication depends on a
      binding yet. The head row is the reader's source, and the pin will be the PUT's guard.

Ownership is not in the bodies: it stays in the §3.5 header (INV-MD-05). Timestamps are `i64` nanoseconds since the Unix epoch (`*_ns`), as elsewhere in §3.6.

### 3.7 MetadataAuthority trait

Sketch [PROPOSED]; names follow [ARCH] MVP §4 L325 and §20 L1493. Methods use `async fn` in traits with static dispatch.

```rust
// nv-stx-metadata::authority
pub trait Record: Sized {
    const DOMAIN: DomainClass;
    const FAMILY: u8;
    const SCHEMA_ID: u16;
    const SCHEMA_VERSION: u16;
    type Key: RecordKey;                       // built only by nv-stx-metadata::key
    fn encode_body(&self, out: &mut Vec<u8>);
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError>;
}

pub struct Versioned<R> { pub record: R, pub revision: u64 }

pub trait MetadataAuthority: Send + Sync + 'static {
    type Txn<'a>: GuardedTxn + 'a where Self: 'a;

    // Transactions (namespace, infrastructure or administrative scope; never mixed)
    async fn begin(&self, scope: &MetadataScope, opts: TxnOptions) -> Result<Self::Txn<'_>, MdError>;

    // Snapshot reads at a fresh read timestamp
    // Returns an unminted view; the kernel verifies ownership and mints SEAM-02 `ResolvedVersion`
    // (SEAM-02 OD-DM-17 (c); nv-stx-metadata and CP-019 enable no mint feature, SEAM-01 INV-WS-40).
    async fn resolve(&self, scope: &MetadataScope, sel: &ObjectSelector) -> Result<VersionRecordView, MdError>;
    async fn read_manifest_window(&self, scope: &MetadataScope, root: &ManifestRootRef, w: PageWindow)
        -> Result<Vec<ManifestPage>, MdError>;
    async fn records(&self, scope: &MetadataScope, ids: &[RecordId]) -> Result<Vec<RecordDirectoryEntry>, MdError>;

    // Ordered queries (§3.10, §3.11)
    async fn list_objects(&self, scope: &MetadataScope, q: &ListObjectsQuery) -> Result<ListPage, MdError>;
    async fn list_versions(&self, scope: &MetadataScope, q: &ListVersionsQuery) -> Result<VersionPage, MdError>;
    async fn list_uploads(&self, scope: &MetadataScope, q: &ListUploadsQuery) -> Result<UploadPage, MdError>;
    async fn list_parts(&self, scope: &MetadataScope, q: &ListPartsQuery) -> Result<PartPage, MdError>;
    async fn search(&self, scope: &MetadataScope, q: &SearchQuery) -> Result<SearchPage, MdError>;

    // MVCC retention (§3.14)
    async fn open_snapshot(&self, scope: &MetadataScope, req: SnapshotRequest) -> Result<SnapshotLease, MdError>;
    async fn renew_snapshot(&self, lease: &SnapshotLease) -> Result<SnapshotLease, MdError>;
    async fn release_snapshot(&self, lease: SnapshotLease) -> Result<(), MdError>;
    async fn scan_snapshot(&self, lease: &SnapshotLease, cursor: &SnapshotCursor, limit: u32)
        -> Result<SnapshotPage, MdError>;

    // Outbox (§3.12). Only events whose class is in `class_filter` (a subset of the consumer's
    // registered filter; empty = the registered filter) are returned, plus the frontier reached.
    async fn read_outbox(&self, scope: &MetadataScope, consumer: &ConsumerId, from: &Frontier,
                         class_filter: &[EventClass], limit: u32) -> Result<OutboxBatch, MdError>;
    async fn ack_outbox(&self, scope: &MetadataScope, consumer: &ConsumerId, upto: &Frontier, fence: u64)
        -> Result<(), MdError>;
    async fn recovery_barrier(&self, scope: &MetadataScope, lease: &SnapshotLease) -> Result<RecoveryBarrier, MdError>;
    // Metering baseline count (§3.3 `MeteringReconcile` scopes only; OD-MD-26 (a), SEAM-25 OD-BIL-23 (a))
    async fn count_bucket_versions(&self, scope: &MetadataScope, lease: &SnapshotLease, bucket: BucketId)
        -> Result<BucketVersionCount, MdError>;

    // Health (S/metadata/* and N/reclamation-status via SEAM-17)
    async fn health(&self, scope: &MetadataScope) -> Result<MetadataHealth, MdError>;
}

pub trait GuardedTxn {
    fn start_ts(&self) -> u64;
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError>;
    async fn get_for_update<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError>;
    async fn scan<R: Record>(&mut self, r: &ScopedRange<R>, limit: u32) -> Result<Vec<(R::Key, Versioned<R>)>, MdError>;
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError>;
    fn put_if_revision<R: Record>(&mut self, k: &R::Key, v: &R, expected: Option<u64>) -> Result<(), MdError>;
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError>;
    async fn guard(&mut self, g: Guard) -> Result<(), MdError>;
    fn emit(&mut self, ev: OutboxEventDraft) -> Result<(), MdError>;   // §3.12
    fn emit_all(&mut self, evs: Vec<OutboxEventDraft>) -> Result<(), MdError>;   // §3.12: several events of one partition in one emit
    async fn commit(self, marker: Option<PublicationMarker>) -> Result<CommitOutcome, MdError>;
    async fn rollback(self) -> Result<(), MdError>;
}

pub struct TxnOptions {
    pub mode: TxnMode,              // Optimistic | Pessimistic (qualified in M1, MVP §6 L395)
    pub max_mutations: u16,         // default 256
    pub max_write_bytes: u32,       // default 1 MiB
    pub deadline: Deadline,         // ≤ 30 s short-transaction lifetime
    pub idempotency: Option<IdempotencyRef>,
}

pub enum CommitOutcome { Committed { commit_ts: u64 } }
// Conflict -> MdError::Conflict (retryable)
// Undetermined commit -> MdError::AmbiguousCommit { marker: Option<CommitId> } (§3.8)

/// Plain nv-stx-metadata struct (no SEAM-02 mint feature needed). The kernel checks
/// `owner_tenant`/`owner_namespace` against the scope and only then mints `ResolvedVersion`.
pub struct VersionRecordView {
    pub bucket_id: BucketId,
    pub key: Vec<u8>,                      // exact key bytes, ≤ 1,024
    pub generation: [u8; 16],              // InternalGenerationId bytes, not yet a minted identity
    pub version_seq: u64,                  // VersionSeq
    pub public_version: PublicVersionKind, // Null | Versioned (text derived from `generation`)
    pub kind: VersionKind,                 // Object | DeleteMarker
    pub manifest_root: Option<ManifestRootRef>, // None for delete markers
    pub logical_length: Option<u64>,
    pub owner_tenant: TenantId,            // from the value header (§3.5)
    pub owner_namespace: NamespaceId,
}

/// Result of `count_bucket_versions` (§3.3 `MeteringReconcile` only; OD-MD-26 (a)). Counts only:
/// no key, version ID, generation or resume position.
pub struct BucketVersionCount {
    pub bucket_id: BucketId,
    pub snapshot_ts: u64,      // the lease's protected timestamp
    pub versions: u64,         // ObjectVersionOrder 0x19 entries with kind Object
    pub delete_markers: u64,   // ObjectVersionOrder 0x19 entries with kind DeleteMarker
}
```

[PROPOSED] Rule: the kernel verifies ownership and mints `ResolvedVersion` from a `VersionRecordView` (SEAM-02 OD-DM-17 (c)); neither `nv-stx-metadata` nor CP-019 enables `mint-ids` or `mint-context`.

[PROPOSED] Rule (OD-MD-26 (a); SEAM-25 OD-BIL-23 (a)): `count_bucket_versions` is accepted only for a `ScopePurpose::MeteringReconcile` scope (§3.3) and a snapshot lease whose `owner_scope` is that scope's namespace; any other purpose fails with `MD_SCOPE_VIOLATION`. The broker range-scans ObjectVersionOrder `0x19` of `bucket` inside the scope's namespace header (the range the §3.10 version listing scans) at the lease's protected timestamp, in successive reads of at most 10,000 examined keys (§3.23), checks each entry's header owner against the scope (INV-MD-05) and counts entries by the value's `kind`. It reads no ObjectVersion `0x11` body, because `0x19` is written and removed in the same transactions as `0x11` (§3.6). Only `BucketVersionCount` leaves the broker: no key, version ID, generation or resume position. A bucket with no `0x19` entries in the scope's namespace, including a foreign or non-existent bucket ID, returns zero counts, so the answer discloses nothing about other namespaces. The call returns the whole bucket's count or an error, never a partial count: expiry of the scope's `deadline` returns `MD_DEADLINE`, and a fenced lease returns `MD_LEASE_FENCED`. CP-023 calls it with the lease it passed to `recovery_barrier`, so the counts are at the barrier's timestamp (SEAM-25 §3.13). [ARCH] Counts are bounded broker operations, with scope derived by the broker and ownership validated before release (MVP §6 L387; INV-MD-08); administrative rights are not object-data rights (ADMIN §2 L87); CP-023 uses documented administrative contracts, not undocumented database privileges (CPD §5 L234).

### 3.7a Publication-path subset v1 (0.10)

[PROPOSED] (D36 WP-D0-14 S1c; lane nv-stx's WP-D0-13 S2 commit stage needs it) `nv-stx-metadata::authority` ships the part of §3.3, §3.7 and §3.8 that one simple publication and its read use, exactly as written above, with the definitions below. Every item §3.3/§3.7/§3.8 names and this subset leaves out is **deferred, never stood in for**. Each comes with its owner's type or with its own slice.

**Definitions** (names §3.7/§3.8 use and no section defined). Each reuses the owning seam's type, so nothing has a second owner:

| Name | Definition |
|---|---|
| `MdError` | SEAM-20 `NvStxError` carrying a registered `MD_*` code. There is no separate error type. §3.7's `Conflict` is `MD_CONFLICT` (retryable). `AmbiguousCommit` is `MD_AMBIGUOUS_COMMIT` with `Effect::Unknown` and `ReconcileRef::Commit { commit_id }` (INV-MD-60). Codec failures arrive through `From<MdCodecError>` |
| `RecordKey` | A typed key that encodes its tuple through `KeyBuf` under the scope's `(tenant, namespace)` header: `fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError>`. Keys are still built only by this crate (INV-MD-06), and the header comes only from the scope (INV-MD-02) |
| `ObjectKeyBytes` (§3.8 before 0.10) | **SEAM-02 `ObjectKey`** (`nv_stx_types::name::ObjectKey`, exact bytes, never normalised). 0.10 renames it in §3.8; MD defines no key type |
| `ObjectSelector` | `{ bucket: BucketId, key: ObjectKey, version: PublicVersionSelector }`, all SEAM-02 types (`Current`, `Null`, `Id(VersionToken)`). The exact-version and `null` rules are §3.6.2's |
| `HeadCondition` | MD's **head-state** check: `Absent`, `CurrentGeneration(InternalGenerationId)` or `Revision(u64)` (the head's `record_revision`). The S3 `If-Match`/`If-None-Match` semantics are SEAM-07's and guard G3 is SEAM-05's: the kernel maps a SEAM-05 `Conditional` onto a `HeadCondition` (it resolves an ETag to a generation itself), and MD compares stored head state only |
| `QueryBudget` | `{ max_examined: u32, max_millis: u32 }`, defaults from §3.23 for the scope's purpose |

**Changed for v1:** `Record::encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError>` is fallible. A §3.6.11 body refuses on encode what a reader would refuse on decode.

**In the subset:**
- `Record` and `RecordKey`.
- `MetadataAuthority { type Txn; begin; resolve }`.
- `GuardedTxn { start_ts, get, get_for_update, put, put_if_revision, delete, guard, commit, rollback }`.
- `TxnOptions { mode, max_mutations, max_write_bytes, deadline }` (SEAM-20 `Deadline`).
- `Guard { NamespaceEpoch, PolicyGuards, HeadCondition, BindingGeneration, ProviderProfile, QuotaReservation, RecordLive }`.
- `MetadataScope`, with `from_verified(&RequestContext, ScopePurpose::ObjectIo)`. It takes:
  - `domain` = `Namespace`;
  - `tenant` and `namespace` from `ctx.scope()`;
  - `principal` from `ctx.principal()`;
  - `authority` = `Kernel`;
  - `policy_generation` from `ctx.policy_generation()`;
  - `namespace_epoch` from `ctx.fencing().namespace_epoch`;
  - `deadline` from `ctx.deadline()`;
  - `budget` from the §3.23 defaults.

  Nothing comes from a request field. Any other purpose is `MD_SCOPE_VIOLATION`.
- `MetadataScope::for_test(TestScopeParts)` [PROPOSED] (0.12), behind the `test-doubles` feature of `nv-stx-metadata`:
  an `ObjectIo` scope built from explicit fields, for CP-019's real-TiKV test only (a provider cannot reach the
  kernel's `mint_request_context`, SEAM-01 §3.3). The feature is sealed by SEAM-01 `[mint.dev-only]`: only CP-019's
  `[dev-dependencies]` may enable it, and `xtask dist` refuses it in any artifact (SEAM-01 INV-WS-15, INV-WS-40). It
  is never a product path and never evidence of authority; INV-MD-02 is unchanged for every product scope.
- The six §3.6.11 records implement `Record` with typed keys. Since 0.13 there are eight:
  - ManifestPage `0x20`, as `ManifestPageBody` (the SEAM-04 page bytes, R12), keyed by
    `ManifestPageKey { manifest: ManifestId, page: u32 }`;
  - RecordDirectory `0x22`, as `RecordDirectoryEntry` (R9-R11), keyed by `RecordDirectoryKey { record: RecordId }`.

  The publication transaction writes both with `put_if_revision(.., None)`, since a manifest page and a record ID are
  new to each publication.
- `Record::self_key(&self) -> Option<Self::Key>` (0.13), default `None`. A record whose body names its own key
  (RecordDirectoryEntry's `record_id`) returns it, and CP-019 compares its encoding with the stored key on every write
  and read (R9). A mismatch is `MD_VALUE_MALFORMED`.
- `GuardedTxn::job_queue_after(state, after, limit)` [PROPOSED] (#1642, WP-D2-04 task 2 slice 2; SEAM-16 §3.18.2
  restart resume): at most `limit` (≤ `MAX_JOB_QUEUE_READ` = 256) JobQueueIndex `0x83` rows of one `state` in the
  scope's namespace, in `(due_ns, job_id)` order, strictly after `after` when given, read (not locked) at the
  transaction's read timestamp over the bounded `job_queue_range` only; every row passes the §3.5 owner check. A state
  that is not a `JobState` code, or a `limit` of 0 or above 256, is `MD_KEY_MALFORMED`; a store failure is its failure
  class, never a short answer. The default implementation refuses with `ERR_FEATURE_DISABLED`.
- In the subset, ManifestPage is inline only: `flags` 0 on write, and `external_page` (flags bit 2) refused with
  `ERR_FEATURE_DISABLED` on read (R12).
- RecordDirectory entries are live only:
  - written once, `Protected`, `live_generation` 1, `pin_count_hint` 0, with no RecordPin `0x23`;
  - no reuse pins and no retire transaction (§3.15, INV-MD-25, INV-MD-43, OD-MD-28);
  - locators never leave trusted processes (SEAM-04 §3.14), and the subset has no LB-adapter path that returns them.

**Trace context** [PROPOSED] (0.11; XO ruling option (1), 2 November 2026, after lane nv-stx3's SEAM-18 review). It is
not a `MetadataScope` field, and §3.3's earlier `trace: TraceContext` is withdrawn:
- **In process.** The kernel → CP-019 hop is in-process, because CP-019 runs inside nv-stx-storage (§2). SEAM-18 §3.13
  says "Within a process (kernel, providers, CP-014/CP-019/CP-013): `tracing` span context; no serialization". So
  CP-019 parents its `md.txn`/`md.scan` spans from the caller's current `tracing` span and serializes no trace value.
  Nothing is propagated into TiKV/PD (SEAM-18 §3.13).
- **Across a process boundary.** A request reaches the broker from another process when the CP-023 provider process
  or the agent's metadata-backed routes call it over `storage.broker.local` (§3.19, OD-MD-09). The **broker message**
  carries `TraceContext` v1 as 32 opaque bytes, as SEAM-08's envelope `trace` does. No scope ever crosses the boundary
  (INV-MD-02), and no `nv-stx-metadata` → `nv-stx-telemetry` edge is added (INV-MD-59). That field is defined with the
  broker protocol (OD-MD-09), not here. Those callers' purposes are still deferred.

**Deferred** (named, so no caller expects them):
- `Guard::WriterLock`, until SEAM-06 `LockOwnerRef`.
- `TxnOptions.idempotency`, until SEAM-20 `IdempotencyRef`.
- `MetadataScope.capability`, until SEAM-02/SEAM-14 name the binding.
- `MetadataScope.restore_id` and `MetadataScope::infra`.
- Every `ScopePurpose` other than `ObjectIo`.
- `Guard::UploadState` (multipart).
- `GuardedTxn::scan` and `emit` (ranges and the outbox, slice S7).
- The query, snapshot-lease (§3.14), outbox, metering and health methods of `MetadataAuthority`. The short-lived
  read-only snapshot of one GET is not deferred since 0.24: it is §3.7b.

Adding a deferred item later is a compatible 0.x change: the only implementor, CP-019, lands after this subset.

### 3.7b Read-only snapshot of one read (0.24)

[PROPOSED] (D36 X5-c, the object engine's GET path; lane nv-stx6 drafted it, and nv-stx, SEAM-03 owner, approved the
design on 4 November 2026). SEAM-05 R1 resolves the version and its release state "from the same snapshot", and the
GET then reads the version's manifest root page and RecordDirectory entries. All of them must come from one timestamp
(SEAM-05 INV-IO-29, INV-IO-49). §3.7a offers only `resolve` (its own snapshot) and `begin` (a pessimistic publication
transaction), so `nv-stx-metadata::authority` adds:

```rust
pub trait MetadataAuthority: Send + Sync + 'static {
    type Snapshot<'a>: ReadSnapshot + Send + 'a where Self: 'a;
    // `at`: None takes a fresh read timestamp; Some(ReadTs) pins another snapshot's timestamp
    async fn read_snapshot(&self, scope: &MetadataScope, at: Option<ReadTs>) -> Result<Self::Snapshot<'_>, MdError>;
    // ... begin, resolve as in §3.7a
}

pub struct ReadTs { /* private: version NonZeroU64, hold_until Deadline */ }   // no public constructor,
                                                       // no From<u64>, no Default, no serde
pub const MAX_SNAPSHOT_HOLD: Duration = 300 s;         // below min_mvcc_history (10 min, §3.23); OD-MD-35
pub trait SnapshotRecord: Record + Clone + 'static + sealed::Sealed {}   // (#1490) ObjectHead, ObjectVersion, VersionReleaseRow,
                                                       // ManifestPageBody, RecordDirectoryEntry, (#1626) ObjectTags
pub trait ReadSnapshot: Send {
    fn scope(&self) -> &MetadataScope;                 // snapshot_scope's result: deadline = the hold bound
    #[doc(hidden)] fn snapshot_version(&self) -> NonZeroU64;                     // implementors only
    fn read_ts(&self) -> ReadTs;                                                 // provided; the only mint
    async fn get<R: SnapshotRecord>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError>;
    async fn get_many<R: SnapshotRecord>(&mut self, ks: &[R::Key]) -> Result<Vec<Option<Versioned<R>>>, MdError>;
        // provided: one answer per key in ks order, each what get answers with the same checks; CP-019 answers it in
        // one batch read (the GET plan's RecordDirectory entries)
    async fn resolve(&mut self, sel: &ObjectSelector) -> Result<VersionRecordView, MdError>;            // provided
    async fn resolve_generation(&mut self, bucket: BucketId, key: &ObjectKey, generation: InternalGenerationId)
        -> Result<VersionRecordView, MdError>;                                                          // provided
}
pub fn snapshot_scope(scope: &MetadataScope, at: Option<ReadTs>, now: Instant) -> Result<MetadataScope, MdError>;
pub fn snapshot_key<R: SnapshotRecord>(scope: &MetadataScope, k: &R::Key, now: Instant) -> Result<Vec<u8>, MdError>;
// VersionRecordView gains `payload_sha256: Option<[u8; 32]>` (R19), filled by every resolve
```

The rules:

- **One timestamp.** A snapshot reads at exactly one timestamp, `read_ts`, for its whole life: one TSO per snapshot,
  taken when it opens (CP-019: `client.current_timestamp()` then `client.snapshot(ts, ..)`, the mechanism the LB
  adapter's `PolicyStateStore` already uses, §3.16 skeleton item (d)), with read-only optimistic options. With
  `at = Some(t)` the snapshot opens at `t`'s timestamp and takes no TSO. A write committed after the snapshot's
  timestamp is never visible to it.
- **`at` is an opaque `ReadTs`.** A `ReadTs` is minted only by `ReadSnapshot::read_ts()` (later a transaction's
  `start_ts` or a §3.14 lease may mint one too, each a seam change). It has no public constructor, no `From<u64>`, no
  `Default` and no serde (compile-fail doctests), so a pinned timestamp is always one an earlier snapshot read at,
  never a number from client data (a token, a header, a request field). CP-019 reads the number through a
  `#[doc(hidden)]` accessor (`store_version`). **Who mints:** exactly the `ReadSnapshot` implementors, which must
  report the store timestamp they opened at: CP-019's TiKV snapshot (from the TSO), nv-stx-metadata's in-memory test
  double and an external crate's test double (object-io's, X5-c3). They do so by implementing the hidden required
  `snapshot_version(&self) -> NonZeroU64`, from which the provided `read_ts()` builds the `ReadTs` (with the hold
  bound of the implementor's `snapshot_scope` scope). There is no other constructor, so request code that does not
  implement the trait cannot turn a `u64` into a `ReadTs` (the compile-fail doctests, with an external
  implementor's compiling twin). This is the smallest sound option without a new seal; the remaining gap is a
  `ReadSnapshot` impl written in request code only to mint. **Rule:** implementors of `ReadSnapshot` are CP-019's
  `src`, nv-stx-metadata, and test code (`tests/`, `benches/`, `examples/` and `#[cfg(test)]`) only; a SEAM-01
  check-layers call-site rule refusing `impl … ReadSnapshot for` and a `snapshot_version` definition or call elsewhere
  follows (nv-stx's SEAM-01 follow-up, after 0.57), in the manner of CT-WS-66 / `DEV_ONLY_CONSTRUCTORS`; it is not
  added here. Until it lands, an impl elsewhere is a review finding. Even such an impl cannot extend a hold: a
  pinned `ReadTs` is also clamped to `MAX_SNAPSHOT_HOLD` from the open (next item).
- **Fail-closed below the SafePoint.** A read at a timestamp at or below the GC SafePoint is `MD_SNAPSHOT_TOO_OLD`,
  never an empty or partial answer. A holder of a snapshot (and of its `ReadTs`) is bounded by a deadline below
  `min_mvcc_history`, or holds a §3.14 snapshot lease. The coordinator never sets the SafePoint above
  `ts(now − min_mvcc_history)` (§3.14 step 3), so a holder that stops reading before `min_mvcc_history` has passed
  since its timestamp was issued never reads below it. In code:
  - the snapshot's scope deadline is the earliest of the request's deadline, open time plus `MAX_SNAPSHOT_HOLD`
    (300 s, below the 10 min default of §3.23) and, for a pinned snapshot, the bound its `ReadTs` carries, so pinning
    never extends the first snapshot's hold, and a pinned `ReadTs` is also clamped to `MAX_SNAPSHOT_HOLD` from the
    open: no `ReadTs`, forged or not, holds a snapshot past 300 s from its open;
  - every `get`, and so every `resolve`, rechecks that deadline: past it, `MD_DEADLINE` with no store read;
  - opening with an `at` whose hold bound has passed is `MD_SNAPSHOT_TOO_OLD` with no store call.
  Since #1284 (OD-MD-35 closed) CP-019 also compares a pinned `ReadTs` with the SafePoint: at or below it is
  `MD_SNAPSHOT_TOO_OLD` before any read (`BrokerLease::check_read_ts`, §3.14 "As built"). A deployment must not set `min_mvcc_history` at or below `MAX_SNAPSHOT_HOLD` (OD-MD-35). Qualified (#1334,
  `tikv-pd-fit` S24, pinned TiKV v8.5.8, 8 November 2026): once TiKV's GC has collected the history below its safe
  point, a read there answers absent with no error. TiKV is not a second guard, so CP-019's `check_read_ts` and the
  hold bound below `min_mvcc_history` are the only guards against a silent empty answer. Any long reader needs a §3.14
  snapshot lease.
- **Checks before the store.** Every implementor builds the snapshot's scope with `snapshot_scope` first and keeps
  it. It refuses a scope whose purpose is not `ObjectIo` (`MD_SCOPE_VIOLATION`; the only purpose §3.7a builds today,
  so this keeps the snapshot to object reads when the deferred purposes arrive), a scope past its deadline
  (`MD_DEADLINE`, as `begin` does) and an `at` past its hold bound (`MD_SNAPSHOT_TOO_OLD`), and returns the scope
  with the hold bound as its deadline.
- **Read-only.** A snapshot takes no lock, has no write set and no `put`, `delete`, `guard`, `commit` or `rollback`;
  dropping it ends it. It is not a §3.14 snapshot lease: it registers no protected timestamp, so it serves one short
  request and never a long reader (backup, LIST continuation), which still needs a lease.
- **Typed keys under the snapshot's own scope** (INV-MD-02, INV-MD-04, INV-MD-06). `get` takes the typed key of a
  `SnapshotRecord`, never raw bytes. The set is sealed to the six records a GET reads (ObjectTags since #1626); adding one is a compatible 0.x
  seam change. Every implementor builds the key with `snapshot_key`, which encodes it under the snapshot's scope and
  refuses, with `MD_SCOPE_VIOLATION` and before any read, a key whose header is not the scope's domain, tenant and
  namespace or whose family is not the record's. A bucket of another namespace encodes under the snapshot's namespace
  and reads as absent, the same answer as a bucket that does not exist (SEAM-20 §3.9 concealment).
- **Every value passes §3.5 before use.** The store returns raw bytes; the implementor decodes each with the §3.5
  checks (CRC, the owner stamp against the key header, `MD_OWNERSHIP_MISMATCH`, INV-MD-05; family, `schema_id`,
  R8 and R9, R12's `external_page` refusal) and only then returns the typed record. A missing key is `Ok(None)`; a
  store failure keeps its own class (`MD_QUORUM_UNAVAILABLE`, …) and is never `Ok(None)` (INV-MD-19).
- **`resolve` on the snapshot** is the provided method, built on `get`: the head and the version are read at
  `read_ts`, so the version release row, the root page and the directory entries the caller then reads come from the
  same timestamp. `Current` and `Null` go through the head; `Id(VersionToken)` stays `ERR_FEATURE_DISABLED` as in §3.7a.
  `resolve_generation` reads the version by its `InternalGenerationId` (one point read, no head). A missing head, an
  empty `current` or a missing version is `ERR_CONCEALED_NOT_FOUND`; a delete marker is returned as a view of kind
  `DeleteMarker` for the caller to conceal. The views are unminted (INV-MD-59).
- **Checking the release state is the caller's.** The snapshot returns the release row; SEAM-05 R1 releases no
  content unless it is `Released` (INV-IO-29).
- `MetadataAuthority::resolve` (§3.7a) still opens its own snapshot; a reader that needs more than the version uses
  `read_snapshot`. Its `VersionRecordView`, like the snapshot's, now carries `payload_sha256` (R19), so a reader never
  re-reads the version for it.
- **Bed-only held view snapshot** (CP-019 feature `bed-config-source`; #1079, D37 item 2). This is the one exception to
  `read_snapshot` as the only public way to a `ScopedSnapshot`.
  - Storage's exec view (`exec_reads::read_exec_facts_held`) keeps the raw snapshot it read at as an opaque
    `HeldSnapshot`, which has private fields and is built only there.
  - After admission has minted the request context, `HeldSnapshot::into_scoped(&MetadataScope)` re-scopes it into a
    `ScopedSnapshot` (`read_snapshot::scoped_from_open`, crate-private) through `snapshot_scope`.
  - That path checks the scope's purpose (`ObjectIo`) and its deadline at that moment. It counts the hold bound
    (`MAX_SNAPSHOT_HOLD`) from the raw snapshot's open, never from the re-scope, and takes no TSO.
  - Every key is still built by `snapshot_key` under the request's own scope, and every value is decoded with the §3.5
    checks.
  - The GET engine reads it through object-io's `GetEngine::get_held` (object-io's `HeldRead` seam), so a GET's view
    and resolve share one timestamp (INV-MD-62).
  - `ReadTs` is still minted only by `ReadSnapshot::read_ts`, and `SnapshotSource`/`open` stay crate-private.
- **Read-lease entry content** (S6 B1, CP-019 `read_lease`; R2b, #1490) [PROPOSED]. A read-lease entry holds exactly
  the keys and values its GET read at one timestamp (policy stripes and guard records, head, version, release row,
  pages, RecordDirectory entries), plus a memo of `decode_record::<R>(key, bytes)` per (key, record type)
  (`LeasedValues::decoded`). The memo is a pure function of the entry's own bytes, keeps successful decodes only (a
  refused decode runs again on every GET), and lives and is revoked with the entry, under the lease over every key that
  GET read, so a decode is never served past the entry's lease. No guard answer is cached: the guard comparison, R9
  and the capability checks re-run on every GET; the §3.5 checks ran on the first decode of those exact bytes.
  Revocation: every writer of a leased key revokes the entry's lease row in its own commit (`0x1A`, INV-MD-62); a GET
  that read any non-leased key is never cached. The memo is why `SnapshotRecord` is `Record + Clone + 'static +
  sealed::Sealed` (#1490): its members were already `Clone`, and no consumer changed.

### 3.8 Transactions and guards

| Statement | Tag |
|---|---|
| Authorization and conditional-write validation participate in a shared locking or compare-and-swap guard with concurrent policy/head updates; reading a generation under snapshot isolation is insufficient. | [ARCH] (MVP §6 L498) |
| Coordination is scoped narrowly, accounts for inherited policy changes and is benchmarked, not serialized on one cluster key. | [ARCH] (MVP §6 L498) |
| Every guard key enters the transaction's write set (a write or a lock-only mutation through the pinned client's facility), so a concurrent writer of that key conflicts. The exact client facility is qualified in M0. | [PROPOSED] (MVP §6 L387, L395) |
| No arbitrary plugin callback or remote policy RPC runs while a transaction is open; the admitted backend never invokes callbacks while holding it. | [ARCH] (MVP §9 L596; MKT §9 L432) |
| Transaction mutation bound: 256 keys and 1 MiB written; short-transaction lifetime: 30 s. The broker aborts anything older. | [PROPOSED] (MVP §6 L387 bounds) |
| The commit path exposes explicit before-commit/acknowledgment and read-authorization hooks to `FreshnessProvider`, carrying object, lock and key-policy generations. The baseline implementation uses the existing metadata quorum, writer epochs, fencing and conservative clock rules with no external witness; a later provider adds stronger freshness without bypassing atomic publication or adding a second commit protocol. | [ARCH] (MVP §4 L329, L341) |
| Hook placement: the kernel calls `FreshnessProvider::before_commit` after every guard of the open `GuardedTxn` has been recorded and immediately before `GuardedTxn::commit`, `before_acknowledge` with the `CommitOutcome` before the client acknowledgement, and `authorize_read` after `resolve`/`open_snapshot` and before issuing read or transfer authority. MD never calls the provider itself; it supplies the inputs: `GuardedTxn` reports the generations it guarded (namespace epoch, object generation, lock fencing counter, policy and key-policy generations) and `CommitOutcome` carries `commit_ts`. The trait, context types and baseline implementation are SEAM-06 (`crates/nv-stx-locks/`). | [PROPOSED] (aligned with SEAM-06 §3.16) |
| Policy stripes are write-set guards, so publishers that hash to the same stripe of a bucket serialize with each other: `S` bounds per-bucket publication parallelism as well as the cost of a policy change. M1 benchmarks `S` (§8); a different guard is an OD-MD-07 decision, not a silent change. | [PROPOSED] |
| The logical guard keys and what bumps them are SEAM-14's (§3.12 there); MD maps each to bytes and supplies the conflict mechanism. The input is the decision's SEAM-14 `PolicyGuardSet` (the SEAM-05 G2 `policy_guard_keys`). | [PROPOSED] (SEAM-14 §3.12; SEAM-05 G2) |

SEAM-14 guard kinds and their MD keys [PROPOSED]:

| SEAM-14 guard kind | MD key | A publication writes | A change writes |
|---|---|---|---|
| `NsPolicy(ns, stripe)` | PolicyStripe `0x05` (`scope_kind` `0x01`, `scope_id` zero, `stripe` = SEAM-14 stripe, K = S = 16) | Its one stripe | All K stripes, same new generation |
| `BucketPolicy(ns, bucket)` | One logical generation per bucket, stored as PolicyStripe `0x05` (`scope_kind` `0x02`, `scope_id` = `bucket_id`) in S physical stripes so publishers in one bucket do not serialize on one key (OD-MD-07) | Stripe `h(bucket_id ‖ key) mod S` | All S stripes, same new generation |
| `Folder(ns, bucket, prefix)` | FolderSecurity `0x40` record of that exact prefix | Every explicit ancestor folder listed in the set | That one record (descendants are covered because they list it) |
| `ObjectSecurity` | The ObjectHead/ObjectVersion already guarded by `HeadCondition` | (covered by the head guard) | The version or head record |
| `Credential(c)` | S3Credential `0x08` record (`credential_generation`), found through S3CredentialById `0x45` (0.16; both read at one timestamp) | That record | That record |
| `Principal(p)`, `Tenant(t)`, `System` | Administrative-domain generations, outside the namespace transaction's single scope (§3.3) | Per OD-MD-24 (default: a namespace-domain mirror row in PolicyStripe `0x05` kinds `0x03`-`0x05`) | Per OD-MD-24 |

**Guarding absence: write-set rules** [PROPOSED] (0.8; SEAM-14 OD-AUZ-28 (b)). A decision never binds a guard key that has no
record:

- **(b1) Records that exist by construction.** Each guard record a data decision binds, other than a folder's, is
  written in the same transaction as the scope that makes it readable:
  - the S `NsPolicy` stripes are written with the namespace;
  - the S `BucketPolicy` stripes with the bucket;
  - the S3Credential record with the credential.

  Each is written at generation 1; its key carries a fresh, never-reused ID.
  - **The `TenantMirror` and `PrincipalMirror` rows** (PolicyStripe `0x05` kinds `0x04` and `0x03`, OD-MD-24 (a)) are
    created with the namespace and with the principal's first membership in it. They take the **current**
    administrative generation, never 1, so that a delete and re-create cannot return a mirror to a value a live
    capability bound.
  - **Creating a mirror is a §3.13 two-step.** Step 1 writes the principal's or tenant's administrative record, which
    serialises it with step 1 of every suspend, delete or reactivate. Step 2 writes the mirror. A propagation also
    covers pending creations.
  - **A fresh principal may start at generation 1** [PROPOSED]. A `PrincipalMirror` row created together with a freshly minted, never-reused `PrincipalId` (no prior row, no delete path yet) may start at generation 1: no capability can have bound an earlier generation (S1.14 pilot: the bed seed since #993, CreateTenantPrincipal since #1020). Once principal deletion exists, a re-create takes the current administrative generation.
  - **Every mirror write strictly advances the stored generation** (nv-stx7's SEAM-14 0.30 finding, 6 November
    2026; code `nv_stx_metadata::authority::mirror_generation_after`):
    - a change of the principal's facts in the namespace (kind, home or membership state) writes stored + 1;
    - step 2 of a propagation (suspend, delete, reactivate) writes max(stored + 1, the administrative generation its
      step 1 read), and a creation with no stored row writes that administrative generation;
    - a stored generation of 2^64 − 1 cannot advance, and the write is refused.

    A write that leaves the stored value unchanged loses the change it carries: once a membership change has moved
    the mirror past the administrative generation, a suspend whose step 2 wrote max(stored, administrative) would
    leave the mirror where it was, and a decision bound to it would stay valid in that namespace. The two step-2
    writes of concurrent propagations may still land in either order, and each one moves the mirror.
- **(b2) Folder records.** A transaction that creates or deletes a FolderSecurity `0x40` record also bumps the
  `guard_generation` of the nearest explicit ancestor's FolderSecurity record, as read in that same transaction.
  - With no explicit ancestor, it writes `BucketPolicy(bucket)` on all S stripes: 16 writes, inside the 256-mutation
    bound.
  - Every decision for a key under that prefix already binds that guard, so an in-flight publication conflicts on it.
- **An `Absent` read** of a `Folder` key means "no record at that prefix": it is discovery only and is never bound.
  `Absent` on any other kind is malformed state (§3.16).

Guard catalogue [PROPOSED]:

```rust
pub enum Guard {
    NamespaceEpoch { expected: NamespaceEpoch },
    // Every key of the decision's SEAM-14 PolicyGuardSet enters the write set, mapped by the table
    // above: NsPolicy -> 1 namespace stripe, BucketPolicy -> 1 bucket stripe h(bucket_id, key) mod S,
    // Folder -> each listed FolderSecurity record, Credential -> the S3Credential record.
    // A namespace or bucket policy change writes all stripes of its scope; a folder change writes
    // only its FolderSecurity record (SEAM-14 §3.12).
    PolicyGuards { set: PolicyGuardSet /* SEAM-14 §3.12; nv_stx_types::PolicyGuardSet, SEAM-02 §3.13b (OD-MD-25 (a), closed 0.4), no nv-stx-auth edge */, expected_digest: [u8; 16] },
    HeadCondition { bucket: BucketId, key: ObjectKey, cond: HeadCondition }, // §3.7a: head state (absent, generation, revision); S3 If-Match is SEAM-07/SEAM-05 G3
    WriterLock { bucket: BucketId, key: ObjectKey, owner: LockOwnerRef, fencing: u64 }, // semantics SEAM-06 (deferred in §3.7a)
    BindingGeneration { binding: BindingId, expected: u64 },
    ProviderProfile { role: u16, expected: u64 },
    QuotaReservation { reservation: ReservationId },                               // semantics SEAM-21
    RecordLive { record: RecordId, live_generation: u64 },                         // reuse pins, §3.15
    UploadState { bucket: BucketId, upload: UploadId, expected: UploadState },
}
```

Stripe selection: `stripe = u16::from_be_bytes(SHA-256(bucket_id ‖ esc(key))[0..2]) mod S` [PROPOSED]; SEAM-14's `h(bucket_id ‖ key) mod K` is this function. A namespace or bucket policy-generation writer writes `{namespace_epoch, policy_generation}` into all `S` stripes of the scope in one transaction; with `S = 16` that is 16 small writes (OD-MD-07). The v1 `PolicyStripe` body carries `policy_generation` only: see OD-MD-37.

Retries and ambiguity:

| Situation | Behaviour | Tag |
|---|---|---|
| Write conflict | The broker retries transaction builders marked idempotent up to 3 times with jittered backoff 5-50 ms within the deadline, then returns `MD_CONFLICT` (retryable). | [PROPOSED] |
| Commit outcome unknown (timeout after commit request) | Never treated as failure. For publication-class transactions the broker reads `PublicationMarker(commit_id)` at a fresh timestamp: outcome `Committed` ⇒ committed; outcome `Abandoned` ⇒ not committed; absent after all locks of the transaction resolve ⇒ the SEAM-05 reconciler writes `Abandoned` by CAS on absence (SEAM-05 §3.25), and whichever of commit and abandonment holds the key is the outcome. MD itself never infers commit from absence. If unresolved by the deadline, return `MD_AMBIGUOUS_COMMIT` with the `CommitId` for SEAM-05 reconciliation. | [ARCH] recover using upload/commit ID and version state (MVP §9 L597; §12 L971); [PROPOSED] marker (SEAM-05 OD-IO-19 (a)) |
| Other mutation classes | Carry an idempotency record (`0x0B` or the job's idempotency identity) written in the same transaction; replay checks it. | [ARCH] (ADMIN §3 L100; MKT §10 L499) |
| Pessimistic lock left by a crashed broker | Cleaned up by the pinned client/server lock-resolution facility; behaviour qualified in M1. | [ARCH] (MVP §6 L395; §18 L1339) |

### 3.9 Publication transaction

[ARCH] Publication commits one small transaction with the new head, immutable version reference, required inline indexes and mutation event (MVP §6 L496), and atomically publishes version/head, retention, permitted metadata and scoped outbox events after the kernel rechecks authority, conditional head, locks/fences, package/pipeline validity, receipts, release state and durability (MVP §9 L596). The ordering of the surrounding steps is SEAM-05.

```mermaid
sequenceDiagram
  participant K as kernel (nv-stx-storage)
  participant B as CP-019 broker
  participant T as TiKV/PD
  Note over K: outside the transaction: data durable, manifest staged,<br/>required hooks finished, receipts collected (SEAM-05, SEAM-16)
  K->>B: begin(scope, Pessimistic)
  B->>T: obtain start timestamp
  K->>B: guard NamespaceEpoch, PolicyGuards (ns stripe, bucket stripe, folders, credential)
  K->>B: get_for_update ObjectHead (HeadCondition)
  K->>B: guard WriterLock (if lock policy applies), BindingGeneration, ProviderProfile
  K->>B: guard QuotaReservation
  K->>B: put ObjectVersion (immutable + protection defaults)
  K->>B: put ObjectVersionOrder (inv_u64(version_seq) -> generation)
  K->>B: put version release row (ProcessingState 0x81, zero binding)
  K->>B: put ObjectHead (last_version_seq+1, current, summary)
  K->>B: put/delete IndexEntry for required indexes (old gen removed)
  K->>B: put ObjectTags / RichMetadataPage (if supplied)
  K->>B: emit object.committed (+ routing.invalidate, metering.evidence, audit.required)
  K->>B: consume reservation, update UsageCounterShard
  K->>B: commit(PublicationMarker{commit_id, Committed})
  B->>T: commit (OutboxPartitionHead locked last)
  T-->>B: commit_ts
  B-->>K: Committed{commit_ts}
```

Key count for a simple PUT with two required indexes: head, version, version-order entry, marker, 2 index puts, up to 2 index deletes, 1 to 3 outbox events, partition head, reservation, usage shard, version release row, 2 stripe guards and the credential guard, epoch guard: at most about 19 keys, plus one per explicit ancestor folder in a Windows-ACL bucket [PROPOSED]. [ARCH] Large manifests and chunk references are staged incrementally beforehand; publication never needs a transaction with millions of keys (MVP §6 L496). [ARCH] Concurrent writes to one key serialize at the publication point (MVP §9 L601); here the ObjectHead write is that point [PROPOSED]. [ARCH] A fresh 4+2 stripe is acknowledged at its intended protection only after all six fragments are durable on independent nodes and metadata publication succeeds (MVP §11 L770); the publication transaction is that metadata step and its `RecordLive`/RecordDirectory guards fail if any referenced record is not `Protected` [PROPOSED].

**Commit point [PROPOSED] (D37: #1154 one-phase, #1233 async commit).** CP-019 opens the publication as a pessimistic transaction with one-phase commit and async commit both enabled. The publication commits at exactly one of three points:

1. **One-phase.** A write set whose keys all lie in one region commits in its prewrite. It takes no commit timestamp and sends no commit RPC.
2. **Async commit.** A write set of at most 256 mutations and 4 KiB of keys, in several regions, commits when every region's prewrite has answered with a non-zero `min_commit_ts`. The prewrite sets `min_commit_ts = max(start_ts, for_update_ts) + 1` and `max_commit_ts = start_ts + 2 s`. The commit timestamp is the largest `min_commit_ts` answered, and the commit RPCs that follow only clean up.
3. **Two-phase.** Any other write set commits when its primary key's commit succeeds, at a fresh timestamp. This includes a write set where any region answered `min_commit_ts` 0, the fallback when the computed timestamp passes `max_commit_ts`. A publication never commits at timestamp 0.

Two rules apply to an outcome the broker cannot see:
- A prewrite whose outcome is unknown is `MD_AMBIGUOUS_COMMIT` and is reconciled by `CommitId` (INV-MD-60). That covers a lost answer, and a single-region one-phase decline that answers an async-commit `min_commit_ts`. It is never `OnePcFailure`, which rolls back.
- A reader that meets an expired async-commit lock resolves it through the transaction's secondaries, never treating it as a live lock until GC:
  - a committed secondary gives its commit timestamp;
  - a secondary that fell back is settled by a force-sync status check of the primary;
  - a secondary with no lock and no commit rolls the transaction back;
  - otherwise the transaction commits at the largest `min_commit_ts`.

A crashed writer holds its keys for at most the pessimistic lock TTL (20 s) in every mode. Evidence: `tikv-pd-fit` S17 (one-phase), S18 (split write set) and S27 (async commit: deny/allow resolver, forced fallback, lost answer, missing secondary, mixed fallback, race).

### 3.10 Ordered listing and continuation tokens

| Statement | Tag |
|---|---|
| CP-019 implements ordered listing and typed search. | [ARCH] (MVP §7 L504) |
| ListObjectsV2 returns at most 1,000 results per request, ordered by key, with prefix and delimiter semantics; tokens are authenticated, opaque and carry a query fingerprint and resume position. | [ARCH] (MVP §7 L520) |
| Each page is consistent; successive pages are not a frozen snapshot. | [ARCH] (MVP §7 L520) |
| Delimiter listing uses prefix range skipping or a transactionally maintained child-prefix index, never enumerating every descendant. | [ARCH] (MVP §13 L993) |
| Tokens are bound to principal and query and the current authorization generation is revalidated on use. | [ARCH] (MVP §13 L993; ADMIN §3 L99) |
| Tokens, upload IDs, lock tokens and restore handles cannot be replayed in another namespace. | [ARCH] (MVP §6 L450) |
| Ordinary `ListObjectsV2`, delimiter listing and typed search run on CP-019 (with CP-021 for the S3 wire) and never require the CP-002 inventory package or any other unrelated bucket package. | [ARCH] (CPD §3 L105; MVP §20 L1483) |
| Bounded HEAD/LIST admission and observation hooks never add a per-object plugin call to a listing; listing/search results, HEAD validators and pagination stay in the authorized metadata engine. | [ARCH] (MVP §20 L1507; MKT §6 L214) |
| Supported listing calls: ListObjectsV2, compatibility ListObjects (v1), version and delete-marker listing, multipart upload and part listing; DeleteObjects takes up to 1,000 keys and is not atomic across keys. | [ARCH] (MVP §7 L511-L512, L522); [PROPOSED] one guarded transaction per key |

ListObjectsV2 execution [PROPOSED]:

1. Open and verify the token (below) if present and derive `start = max(prefix_start, token.resume)`; `start-after` is ignored when a valid token is present (SEAM-07 §3.13). Without a token, `start = max(prefix_start, start_after + 0x00)`. In both cases `end = strinc(prefix_start)`.
2. Read at one fresh snapshot timestamp for the whole page.
3. Scan ObjectHead in batches of 256 keys. Skip heads whose `current_kind` is `DeleteMarker`.
4. With a delimiter, compute the common prefix; emit it once and seek past it (§3.4.3).
5. Filter by authorization (bucket-level decision plus CP-018 folder decisions where Windows ACLs apply) in batches; denied names are skipped without counting them anywhere visible.
6. Stop at 1,000 emitted entries or when the scan budget (10,000 examined keys or 200 ms) is spent; in the second case return `IsTruncated = true` with fewer entries and a token whose resume position is the last examined key. [ARCH] restricted ACL distributions may scan more than the page size and are measured separately (MVP §13 L993; §18 L1264).

[PROPOSED] Version listing scans ObjectVersionOrder `0x19` (newest first per key through `inv_u64(version_seq)`, delete markers included) and reads the matching ObjectVersion `0x11` records by batched point reads; resuming inside a key uses the last returned `0x19` entry (§3.4.3). An exact-version request (SEAM-02 `PublicVersionId` decoded to its generation, or `null` through `ObjectHead.null_version`) is one point read on `0x11`. Upload listing scans UploadByKey. Part listing scans MultipartPart by part number.

Continuation payload v1 (carried in the SEAM-02 §3.14 scoped-token envelope) [PROPOSED] (SEAM-07 §3.13 and OD-S3-30 (a); SEAM-02 OD-DM-08):

The token is the SEAM-02 §3.14 envelope; MD defines only its payload. Envelope fields MD sets: `token_kind` = 1 (list continuation: every S3 listing below), 6 (search cursor, §3.11) or 7 (ScopedCatalog snapshot cursor, §3.17; allocated by SEAM-02 §3.14); `flags` bit 0 (bucket) set whenever the cursor is bucket-scoped, which every kind-1 token is; `tenant_id`, `namespace_id`, `bucket_id` from the scope; `scope_generation` = the `EndpointGeneration` at issue for kind 1 (S3 data path) and the generation SEAM-02 §3.14 prescribes for kinds 6 and 7 (`PolicyGeneration` when issued on a management route); `expires_at_ms` = issue + 24 h; `sealing_key_id`. The table below is the payload (≤ 2,048 bytes). Management cursors (`token_kind` 5) carry SEAM-17 payloads, restore handles (`token_kind` 4) SEAM-24 payloads; MD defines neither.

| Field | Size | Notes |
|---|---|---|
| `sub_kind` | 1 | `token_kind` 1 only: `1` list-objects-v2, `2` list-objects-v1, `3` list-versions, `4` list-uploads, `5` list-parts; `0` for kinds 6 and 7 |
| `principal_hash` | 32 | SHA-256 of the SEAM-02 canonical principal encoding |
| `query_fingerprint` | 32 | SHA-256 over the canonical query parameters except `continuation-token`, `max-keys` and `start-after` (SEAM-07 §3.13; some SDK paginators drop `start-after` on later pages); includes the list kind |
| `resume_len`, `resume` | 2 + n | Encoded key suffix after the family header |
| `resume_flags` | 1 | exclusive / after-common-prefix |
| `policy_generation` | 8 | At issue; a change triggers revalidation, not rejection |
| `snapshot_lease_id` | 16 | `token_kind` 7 only (`MvccLeaseId`); absent otherwise |

Tenant, namespace, bucket, issue and expiry times are not repeated in the payload: they are envelope header fields. Issue time is `expires_at_ms - 24 h`.

Payload v1 byte rules [PROPOSED] (0.2):
- **Layout.** Integers are big-endian, as in the envelope. The fields appear in the table's order with no padding.
- **`resume`.** It may be empty. `resume_len` is bounded only by the payload limit.
- **`resume_flags`.** Bit 0 *exclusive*: resume strictly after `resume`. Bit 1 *after-common-prefix*: `resume` ends
  a common prefix the previous page emitted, so seek past every key that starts with it. The other bits are zero.
- **`snapshot_lease_id`.** Present exactly when `token_kind` is 7, and never all zero: it is a SEAM-02 `TypedId` of
  kind `MvccLeaseId` (`0x0021`), and an all-zero ID is invalid in every kind (SEAM-02 INV-DM-24, CT-DM-02).
- **`policy_generation`.** Never 0: it is a SEAM-02 `PolicyGeneration`, and DM generations start at 1 (SEAM-02
  INV-DM-22, CT-DM-16).
- **`sub_kind`.** 1-5 for `token_kind` 1 and 0 for kinds 6 and 7. Any other `token_kind` does not carry this
  continuation payload; `token_kind` 8 carries the §3.16 read-plan payload (0.5).
- **Size.** The payload ends exactly at its last field and is at most 2,048 bytes.
- **Errors.** Any violation, like any verification mismatch, is `MD_TOKEN_INVALID`, with no detail.
- **Hashes.** `principal_hash` and `query_fingerprint` are SHA-256 values that CP-019 computes. `nv-stx-metadata`
  stays crypto-free (INV-MD-59) and only carries and compares them. Their canonical input encodings are fixed with the
  CP-019 broker (WP-M0-11 task 3).
- **Golden vectors.** `schemas/records/md/fixtures/list-token/v1/`, produced by `tools/fixture-ref/md_token.py`.

Sealing and custody (OD-MD-18; SEAM-02 OD-DM-08): the envelope header (bytes `0..93`, every field from `envelope_version` to `payload_len`, including `tenant_id`, `namespace_id`, `bucket_id`, `expires_at_ms` and `sealing_key_id`) is the AEAD associated data and the payload is the AEAD plaintext, as SEAM-02 §3.14 defines; text form is base64url without padding. `sealing_key_id` names the per-namespace key, which is HKDF-SHA-256 of the SEAM-13 §3.19 ring key of purpose `cp019-token-root` (delivered only to the CP-019 identity; never to nv-stx-lb) with info `tenant_id ‖ namespace_id ‖ "list-token"`. Ring rotation is SEAM-13's (a new `Active` key every 7 days, the previous one `VerifyOnly` for at least one token lifetime). Nonces are 96-bit random values; CP-019 keeps a per-derived-key seal counter and raises an alarm at 2^31 seals so the ring can be rotated early, well below the 2^32 random-nonce bound. Verification checks the envelope (`token_kind` against the route, scope fields against the current scope, expiry, `scope_generation`) and then `sub_kind`, `principal_hash` and `query_fingerprint`; any mismatch returns `MD_TOKEN_INVALID` without saying which check failed.

**Sealing in code (0.19)** [PROPOSED] (D36 D12 part 4a; the kind-8 `ReadPlanToken` of §3.16 is sealed "like kind 1").
- **One derivation for every kind CP-019 seals** (1, 6, 7 and 8): HKDF-SHA-256 with an **empty salt**, IKM the ring key
  named by `sealing_key_id`, info `tenant_id ‖ namespace_id ‖ "list-token"` (42 bytes), giving the 32-byte AES-256-GCM key
  (SEAM-13 §3.19 `Aes256Gcm`). The kind is in the associated data, never in the key, so one kind cannot be presented as
  another. The AEAD is AES-256-GCM with a fresh 96-bit random nonce, the 16-byte tag last.
- **Ring states.** Only an `Active` ring key whose `not_after_ms` has not passed seals; `Active` and `VerifyOnly` keys
  open; a `Retired` or unknown `sealing_key_id` fails to open.
- **Failures.** Every open failure is `MD_TOKEN_INVALID`, the same for every cause (structure, kind, authority, tenant,
  namespace, bucket, expiry, `scope_generation`, tag). A failure to seal (no usable `Active` key, a payload above 2,048
  bytes, a kind CP-019 does not issue, a kind-8 header without a bucket, a random-source failure) is an internal error of the issuing broker (`ERR_INTERNAL`, logged at error level
  with the key ID and cause class only), never `MD_TOKEN_INVALID`: the client sent no token (lane nv-stx's #188
  advisory 3).
- **The seal counter** is per member: CP-019 counts seals per `(sealing_key_id, tenant, namespace)` in process and
  logs one `tracing::error!` per derived key when it reaches 2^31. The ring's 7-day rotation keeps a cluster-wide count
  far below the nonce bound; the per-member alarm is the early signal, never a reason to keep sealing silently.
- **Code.** The structure codec is SEAM-02's `nv_stx_types::token` (§3.14, §3.18); the derivation, AEAD, ring states
  and counter are CP-019's `token_seal` module, whose `TokenRootRing` port is served in the skeleton only by the sealed
  test-doubles fixture, with the cluster's `authority_id` (OD-MD-29). Golden vectors: `schemas/records/md/fixtures/
  token-envelope/v1/`, from the independent `tools/fixture-ref/md_token_envelope.py` (Python `cryptography`, written
  from this text and SEAM-02 §3.14).

### 3.11 Typed indexes and search

| Statement | Tag |
|---|---|
| Arbitrary metadata search is `POST /v1/search` in exactly one verified namespace context, using declared typed indexes, keyset pagination and resource budgets. The route is SEAM-17; execution is this seam. | [ARCH] (MVP §7 L524; ADMIN §9.2 L279) |
| Indexed queries are answered from indexes, never by scanning object contents or issuing millions of HEADs. | [ARCH] (MVP §7 L524) |
| Required MVP indexes update transactionally with visibility; later extraction/text/vector indexes are eventually consistent and expose a watermark. | [ARCH] (MVP §7 L524) |
| Index create/change/rebuild never yields false-complete results; indexes expose ready/building/failed and a watermark; index administration uses CP-019, never raw TiKV. | [ARCH] (ADMIN §9.2 L279; COV §2 L41) |
| Authorization is rechecked before results, counts or facets; errors never disclose inaccessible names, values or counts. | [ARCH] (MVP §7 L524; ADMIN §9.2 L289) |
| `/v1/search` remains the metadata-search API; vector/RAG routes do not replace it. | [ARCH] (MVP §20 L1548; ADMIN §9.6 L352) |

Query model [PROPOSED]:

```rust
pub struct SearchQuery {
    pub buckets: BucketSelector,          // One(BucketId) | Permitted (all buckets the principal may list)
    pub filters: Vec<Filter>,             // conjunctive; ≤ 8
    pub order: SearchOrder,               // DrivingIndexAsc | DrivingIndexDesc (desc only within trusted code)
    pub page_size: u16,                   // 1..=1000
    pub cursor: Option<ContinuationToken>,
    pub want_count: bool,
    pub facets: Vec<FieldId>,             // ≤ 4, ≤ 100 buckets each
    pub explain: bool,
}
pub enum Filter {
    Eq { field: FieldId, value: TypedValue },
    Range { field: FieldId, lower: Bound<TypedValue>, upper: Bound<TypedValue> },
    Prefix { field: FieldId, value: TypedValue },  // string/bytes only
    In { field: FieldId, values: Vec<TypedValue> }, // ≤ 32
    KeyPrefix { prefix: Vec<u8> },                  // object key prefix
}
pub struct SearchPage {
    pub hits: Vec<SearchHit>,              // bucket_id, key, generation, public version, projected fields
    pub next: Option<ContinuationToken>,
    pub count: Option<CountResult>,        // { value: u64, exact: bool } over authorized hits only
    pub facets: Vec<FacetResult>,
    pub explain: Option<ExplainPlan>,      // driving index, estimated scan, residual filters
    pub watermark: IndexWatermark,
}
```

Execution: choose one driving index (an `Eq` or `Range` on a `Ready` index; else `KeyPrefix` over heads); scan it within budget (50,000 examined entries or 500 ms); evaluate residual filters from the entry projection or batched version reads; recheck authorization in batches; return keyset pages. A query on a `Building` or `Failed` index returns `MD_INDEX_NOT_READY` [PROPOSED]. Counts and facets are over authorized hits; when the budget ends early `exact = false` [PROPOSED].

Index build [PROPOSED]: creating an index writes `IndexDefinition{state: Building}`; from that commit onward every publication writes entries for it; a durable job (SEAM-16) opens a snapshot lease at `T`, backfills from the snapshot, then catches up from the outbox frontier captured at `T`, and finally flips to `Ready` with `watermark = {T, frontier}` in a guarded transaction. This follows [ARCH] the coherent snapshot plus matching changefeed frontier rule (FPC §4.1 L62-L64; MVP §20 L1548).

Search body contract [PROPOSED] (OD-MD-19): MD owns `SearchQuery`, `SearchPage`, `ExplainPlan`, `IndexWatermark`, the keyset continuation payload (SEAM-02 `token_kind` 6, §3.10) and their JSON rendering in `schemas/records/md/search.v1.schema.json`; SEAM-17 owns the `POST /v1/search` route, authentication, request ID, problem documents and OpenAPI inclusion, and references this schema by version. Explain output names the driving index, the estimated and actual examined-entry counts and the residual filters, never inaccessible names, values or counts [ARCH] (ADMIN §9.2 L279, L289).

Broker protocol v1 and the first search slice [PROPOSED] (#1389, #1390, S4.2 slice c, lane nv-stx5; OD-MD-09;
`nv-stx-metadata` `broker.rs`, CP-019 `lb_adapter_search.rs`):
- **Frame.** An 8-byte header, `NVMB` and the body length as a big-endian u32, then a prost body
  (`schemas/rpc/md-broker.v1.proto`; request ≤ 64 KiB, answer ≤ 4 MiB). The header is checked against the
  direction's bound before any body byte is read. One request is in flight per connection, and decode and encode
  run the same strict checks (`ERR_MALFORMED_MESSAGE`).
- **Request and answer.** The request carries the session-verified principal, the namespace the caller selected, an
  optional 32-byte trace and the operation, never a role: the broker takes the peer's role from the socket
  (`SO_PEERCRED`) and serves only `ServiceRole::Agent` (`AUZ_SERVICE_NOT_ASSIGNED`). The answer is one page or one
  registered refusal code. v1 has one read-only operation, a search with one `KeyPrefix` filter (0..=1,024 bytes)
  over ObjectHead in one bucket named by name, `page_size` 1..=1000.
- **Admission.** The selected namespace is a selection, never authority (INV-MD-02). In one snapshot, CP-019 reads
  NsPolicy stripe 0, the principal's `Active` membership homed in its tenant, the bucket by name through `0x02`, and
  `s3:ListBucket` on it from the namespace's evaluator. Every scope, bucket or authorization miss is one concealed
  `ERR_CONCEALED_NOT_FOUND`.
- **Cursor and budget.** The kind-6 cursor is bound to the bucket, the namespace, its NsPolicy stripe-0 generation,
  a hash of the principal and the query fingerprint. A page stops within the budget (50,000 examined heads, 3 MiB of
  items, 500 ms; `list::SEARCH_*`) as truncated with a cursor, never an error.
- **Meta health, the scope-free read** (OQ-D0-17 (B) slice 1, #3336; for the agent's SEAM-19 §3.19 step (2) quorum
  gate). One more call, `BrokerCall::MetaHealth` (`nv-stx-metadata` `broker.rs:171`; proto field 13 `meta_health`,
  answer field 5 `health` `MetaHealthAnswer`).
  - **Request.** It carries only the optional trace. A request that also sets a `principal`, `tenant` or
    `namespace`, or another operation, is refused (`decode_call`, `broker.rs:1241`). `decode_request`, the scoped
    decoder, refuses it, and the scoped operations' answer pairing refuses a `health` answer.
  - **Answer.** PD's own view, read by CP-019 at one moment: 1..=64 PD members, each with a name, 1..=8 client URLs
    and `healthy`; 0..=1,024 TiKV stores, each with an ID ≥ 1, an address and `up` (tombstones are not listed);
    `max_replicas` ≥ 1; and the down-peer and miss-peer region counts. Encode and decode run the same bounds
    (`check_health`, `broker.rs:933`); otherwise the answer is one registered refusal code.
  - **When a store is `up`** (OQ-D0-17 (B) slice 3, d6b270c30e; XO ruling (a), 20 November 2026). PD's state must be
    `Up` and the store must have heartbeated since it last started: PD's `last_heartbeat_ts` falls in a later second
    than its `start_ts`. Only PD's own two RFC 3339 times are compared, never a host clock, and either time missing or
    unparsable is not up (`meta_health.rs:480`, `heartbeat_since_start`; `parse_stores` `:446`). PD keeps a restarted
    store `Up` until its last heartbeat is 20 s old, and it registers the new `start_ts` about 10 s before the first new
    heartbeat. So plain `Up` would pass a store PD has not heard from since its restart. The quorum gate and the roll's
    readiness (SEAM-19 §3.19) both read this `up`.
  - **How CP-019 reads PD.** It reads no TiKV key and takes no metadata scope (`providers/cp-019-tikv-metadata/src/meta_health.rs`).
    - It sends five read-only PD HTTP `GET`s to one PD endpoint: `/pd/api/v1/health`, `/pd/api/v1/stores`,
      `/pd/api/v1/config/replicate`, `/pd/api/v1/regions/check/down-peer` and `/pd/api/v1/regions/check/miss-peer`.
      Endpoints are tried in order until one answers all five.
    - It uses CP-019's own meta-plane credential over its TiKV client's link: mutual TLS 1.3 with the meta-plane CA,
      client chain and key read at each read. Plaintext is used only when every PD endpoint is a loopback IP
      (operator ruling q40). No name is resolved.
    - The whole read must finish within `READ_BUDGET` 800 ms, under storage's 1 s broker call bound, with a 300 ms
      connect bound and a 4 MiB answer cap.
  - **Failure.** A failure is an error, never a default healthy value: `MD_QUORUM_UNAVAILABLE`, `MD_DEADLINE`,
    `ERR_UNSUPPORTED` (plaintext to a non-loopback PD) or `ERR_INTERNAL` (credential unreadable). An adapter with no
    source wired answers `ERR_FEATURE_DISABLED` (`lb_adapter_search.rs:293`).
  - **Who may call it.** Only the agent, as for every broker call: the peer role is checked first, from
    `SO_PEERCRED`, and only `ServiceRole::Agent` passes (`lb_adapter_search.rs:268`, `AUZ_SERVICE_NOT_ASSIGNED`;
    storage's `admit`, `services/nv-stx-storage/src/broker.rs:113`). The read is answered at decode, before trusted
    time, namespace views or a snapshot, and it never waits on the storage search barrier
    (`services/nv-stx-storage/src/meta_serve.rs:583`).
  - **Why it exists.** The agent holds no meta-plane credential and never dials PD or TiKV (SEAM-13 INV-ID-25: only
    the CP-019 broker in nv-stx-storage, TiKV and PD hold `meta` identities). This read lets the agent judge a TiKV or
    PD member roll.
- **Meta roll, the scope-free member-roll call** (OQ-D0-17 (B) slice 3, #3375; for SEAM-19 §3.19's roll).
  `BrokerCall::MetaRoll` (`broker.rs:174`; proto request field 14 `meta_roll`, answer field 6 `roll`
  `RollStateAnswer`, `schemas/rpc/md-broker.v1.proto`).
  - **Request** (`MetaRollRequest`, `broker.rs:221`). It carries an action, exactly one member and a holder:
    - the action (`RollAction`, `broker.rs:188`) is 1 read, 2 drain, 3 resume or 4 hold;
    - the member is a TiKV store by PD store ID ≥ 1 (field 2) or a PD member by name, 1..=256 bytes (field 3);
    - the holder (field 4) is the roll's 16-byte operation ID, never all zero;
    - the trace is optional.

    Decode refuses each of these with `ERR_MALFORMED_MESSAGE` (`broker.rs:1246`): another operation, a `principal`,
    `tenant` or `namespace`, an unknown action, not exactly one of store and PD member, a bad name, holder or trace
    length, or an all-zero holder. Encode runs the same checks (`broker.rs:1187`). The scoped decoder refuses the call.
  - **Answer** (`RollState`, `broker.rs:234`). It is the member's state read after the action, or one registered
    refusal code (`decode_roll_answer`, `broker.rs:1005`). It holds:
    - `evicting` and `leader_count` for a store; `false` and 0 for a PD member;
    - `pd_leader`, PD's leader name, 1..=256 bytes;
    - `store_started`, a store's PD `start_ts` as opaque text of at most 256 bytes, empty for a PD member;
    - for a hold only, `lease_held` and `other_rolls`, at most `OTHER_ROLLS_MAX` = 1,025 (`broker.rs:216`); `false` and
      0 for every other action.

    `check_roll` (`broker.rs:989`) holds both directions to these bounds.
  - **What CP-019 does** (`providers/cp-019-tikv-metadata/src/meta_health.rs:732`, `run_roll`). It uses the read's PD
    link, credential and `READ_BUDGET` 800 ms. Every action reads before it writes, so it is idempotent. It writes only
    PD's scheduling state and the roll lease, never another record.
    - A drain of a store adds PD's `evict-leader-scheduler` for it. A drain of a PD member transfers PD's leadership to
      the first healthy other member by name, only when that member leads.
    - A resume removes the store from the scheduler (a PD member has nothing to remove). It then deletes the holder's
      roll lease when the holder holds it, and never another holder's.
    - A hold takes or renews the cluster roll lease for the holder (MetaRollLease `0x25`, §3.4.5 and §3.6.8). It then
      counts `other_rolls`: the stores other than this member that the scheduler lists, plus 1 when another holder's
      live lease refused the hold. A hold with no lease wired is an error.
  - **Failure.** It is never a made-up state. With no source wired the answer is `ERR_FEATURE_DISABLED`, and a call past
    its budget is `MD_DEADLINE` (`lb_adapter_search.rs:309`). Otherwise a failure on every PD endpoint, including a
    failed lease transaction, is `MD_QUORUM_UNAVAILABLE`. As for the read, a plaintext link to a non-loopback PD is
    `ERR_UNSUPPORTED` and an unreadable credential is `ERR_INTERNAL`.
  - **Who may call it.** The caller and bounds are the read's: only `ServiceRole::Agent` (`lb_adapter_search.rs:268`),
    within storage's 1 s `CALL_BOUND`, never behind the search barrier (`services/nv-stx-storage/src/broker.rs:76`).

Reserved future facades [ARCH] FP-01..FP-04 are broker facades over existing catalog/snapshot/changefeed and jobs, not new databases, vector engines or schedulers (MKT §9 L473; CPD §7 L288-L290); route reservations create no namespace databases or service instances and rebuild is operator-requested (ADMIN §9.6 L354). [ARCH] Each future feature later runs its own contract suite for index snapshot/changefeed recovery, current-authority retrieval, private/session KV reuse, qualified transfer fencing and dataset/reservation publication (MVP §18 L1352). [ARCH] Dataset revisions use manifests and bounded transactions, keep publication records small and page membership (FPC §6 L104; FUTURE-AI-DATA-CENTER-PLAN §5 L68); no TiKV transaction per cache byte (FPC §2 L42). [PROPOSED] MD provides them only `open_snapshot` + `recovery_barrier`/`Frontier` + `read_outbox` + `ScopedCatalog`; their routes are SEAM-17 and their provider traits SEAM-16 (OD-MD-19).

### 3.12 Mutation outbox

| Statement | Tag |
|---|---|
| Namespace-scoped mutations are published into the namespace's private transactional outbox. | [ARCH] (MVP §14 L1005) |
| Delivery is at least once; consumers use stable scoped IDs and idempotent application. | [ARCH] (MVP §14 L1005; §20 L1509) |
| Recovery ordering derives from committed database timestamp/changefeed semantics or a verified serialized partition sequence, never arrival order or precommit wall-clock time. | [ARCH] (MVP §14 L1007) |
| A namespace recovery point is a verified barrier across stream partitions, accounting for multi-partition and unresolved earlier transactions. | [ARCH] (MVP §14 L1007) |
| Source data or log ranges needed by an unfinished backup checkpoint are never discarded. | [ARCH] (MVP §14 L1007) |
| Outbox growth is bounded per binding and namespace. | [ARCH] (MKT §12 L622) |

Partitioning and ordering [PROPOSED]:

- `partition = first two bytes of SHA-256(bucket_id ‖ esc(key)) mod P` for object events; namespace-level events use partition 0; `P` is fixed at namespace creation (default 16, range 1..=256). Per-key order is preserved because one key always maps to one partition. (1.0, #1029) The OD-MD-36 stand-in for every namespace is now 256, the Frontier v1 maximum (D36, XO ruling of 7 Nov 2026), because with 16 heads, c32 distinct-key PUTs retried the `0x71` OutboxPartitionHead lock about 1.2 times per PUT. On b1 the retries went from 1.2 to 0.05 per PUT and p99 from 234-240 ms to 113-169 ms. Consequence: the audit sealer seals about 1.4x more batches at P=256 (about 16 events per batch vs 19-21), and a sealer resume sweeps 256 partitions. A stored position with a different P is reset (LB stream `Start::Reset`) or a gap (`check_batch`), never read as complete. Covered by CT-MD-65's new `ct_md_65_a_256_partition_frontier_streams_and_a_16_partition_position_resets`.
- `commit_order` is taken from `OutboxPartitionHead.next_order` inside the same transaction that writes the event. Aborted transactions consume no number, so each partition's sequence is gap-free and monotonic; consumers treat a gap as an error, not as loss. The head key is locked as late as possible in the transaction to keep the per-partition serialization window short (OD-MD-06). [PROPOSED] (as built; evidence #1992) A locking read that loses its pessimistic lock to a write committed after its `for_update_ts` (TiKV `WriteConflict.Reason::PessimisticRetry`) takes the lock again in place, with a fresh `for_update_ts`, at most `LOCK_RETRIES` = 16 times, before it is `MD_CONFLICT` (`providers/cp-019-tikv-metadata/src/authority.rs` L599-606). Each retake returns the newest committed value, which the caller re-checks, so a retake never hides a state change; retakes are counted and reported as one `warn` line at most per report interval. Distinct-key publications that share one partition head therefore commit in one transaction attempt instead of failing as `MD_CONFLICT` (the 7 November 2026 PUT 503). Evidence: `tikv-pd-fit` S35, 32 distinct-key publications in one bucket and one partition, each run once with no whole-transaction retry: all commit at 32 consecutive orders, none lost and no order shared (`providers/cp-019-tikv-metadata/examples/tikv-pd-fit/scenarios.rs` L1752-1759).
- `GuardedTxn::emit_all` [PROPOSED] writes several events of one partition in one emit: one head read and one head write, so the events take consecutive `commit_order` values. A second `emit` in one transaction would read the stored head again and claim the same `commit_order`, because the transaction buffers its writes until commit. An empty list, or events of more than one partition, is `MD_KEY_MALFORMED`. The unversioned overwrite emits its `audit.required` and `gc.handoff` events this way.
- Recovery barrier: a snapshot read at a protected timestamp `T` of all `P` partition heads yields `{partition → last order}`. Because every event and its partition head are written in one transaction, the snapshot contains exactly the events committed at or before `T`, including transactions that wrote several partitions. The pinned client's snapshot read must not return until locks with start timestamps at or below `T` are resolved; this is qualified in M0.

Consumer contract [PROPOSED] following [ARCH] namespace-bound subscriptions over the existing outbox with defined offsets, retry/backoff, duplicate handling, dead-letter inspection, replay, source version and delivery lag (AI-DATA-FACTORY-FEATURE-GAPS §3.4 L91): the offset is `(partition, commit_order)` and is acknowledged per partition with `ack_outbox` under the consumer's fence; duplicates are recognised by `(source, id)`; retry/backoff, dead letters and replay are Job states (`0x82`) of the consuming binding; delivery lag is `head.next_order - consumer.acked_order` per partition, exposed as `nvstx_md_outbox_lag_events`.

Class filter [PROPOSED] (SEAM-25 OD-BIL-11): a consumer registers a `class_filter` in its OutboxConsumer record, and `read_outbox` takes a `class_filter` that must be a subset of it (empty = the registered set). The broker returns only events of those classes plus the frontier reached, so the consumer acknowledges the whole range it was shown without ever receiving other classes; for example CP-023 registers `cp023.metering` with `["metering.evidence"]` and never sees object events that may carry keys.

Frontier v1 and stream consistency [PROPOSED] (0.3):
- **Frontier.** A Frontier is the namespace's partition count `P` (1..=256) and, for each partition, the last `commit_order` read. `OutboxPartitionHead.next_order` starts at 1, so `commit_order` starts at 1 and 0 means that nothing has been read in that partition yet.
- **Consistent batch.** A delivery batch (`read_outbox`, or §3.16 `InvalidationDelivery::Batch`) is consistent when all of the following hold:
  - its `from` equals the consumer's previous `reached`, with the same `P`;
  - `reached[p] ≥ from[p]` for every partition;
  - every event has `partition < P` and `from[partition] < commit_order ≤ reached[partition]`;
  - commit orders strictly increase within a partition.
  Commit orders missing between consecutive events, or between the last event and `reached`, are class-filter skips, never gaps.
- **Gaps.** Any other batch is a gap (INV-MD-31: a gap is an error, not a loss). An nv-stx-lb consumer drops the namespace's hints and limit terms and resubscribes (§3.16).
- **Reset.** In each of these cases the adapter answers `SubscribeInvalidations` with `ResetRequired { resume_from }` and never streams from that start:
  - a backlog overflow;
  - `from[p]` below partition `p`'s retained floor;
  - `from[p]` above head `p`;
  - a `P` that differs from the namespace's.
  `resume_from` is the partition heads at the read timestamp. On `ResetRequired`, the nv-stx-lb consumer acts exactly as for a gap: it drops the namespace's hints **and limit terms**. It re-reads limits through `LookupLimits` before it enforces any limit term again (a skipped `limits.changed` must never leave stale shares in force, SEAM-21 §3.11), and then resumes from `resume_from`. Skipping history is safe for hints because they are only an optimization (§3.16); it is safe for limits only because of that re-read.
- **Event classes on the LB stream.** `InvalidationEvent.class` is an `EventClass` of the §3.6.6 registry, and the stream carries only `routing.invalidate` and `limits.changed`. An event of any other class in a batch makes the batch inconsistent. Its `data` is at most 16 KiB.
- **Code.** `nv-stx-metadata::outbox`: `Frontier`, `EventClass`, `check_batch` on the consumer side and `start` on the adapter side. CT-MD-65's unit half is `tests/ct_md_65_invalidation_stream.rs`.

Backed-up mutations [PROPOSED] (SEAM-24 OD-BAK-07 (a)): every transaction that mutates a backed-up family carries its `touched_keys` in its outbox events (§3.6.6), so CP-005 can copy exactly the changed records between barriers without scanning.

Mandatory consumers [PROPOSED]: active backup policies (CP-005), `audit-sealer` (SEAM-18 §3.8 R1 sealing; registered at namespace creation) and metering (`cp023.metering`, SEAM-25 §3.10). Audit export is not an outbox consumer: CP-006 reads the sealed R1 batches (`0x90`) through AuditExportCursor `0x93` (SEAM-18 §3.8).

Retention [PROPOSED]: an event is trimmed when every mandatory consumer whose class filter includes it has acknowledged it and the replay window (default 24 h) has passed. A lagging optional consumer beyond the window receives `MD_FEED_GAP` and must perform an explicit reset or rebuild [ARCH] (FPC §4.1 L64). When the namespace outbox byte budget is full, new mutations get `MD_OUTBOX_BACKPRESSURE` (mapped by SEAM-21/SEAM-20 to a retryable overload response); mandatory events are never dropped [ARCH] (MVP §6 L405; ADMIN §7 L239). Headroom for capacity-reducing work follows SEAM-25 OD-BIL-08 (recommended: 10% of the namespace outbox byte budget is reserved for deletes, aborts and management events, so capacity can still be reduced when the rest is full) [PROPOSED].

Outbox byte budget default [PROPOSED] (lane nv-stx5 lead, co-signed by lane nv-stx, 9 November 2026): the default
namespace outbox byte budget is 2 GiB, with the OD-BIL-08 10 % headroom. The T1 event tier (65,536 events; ≤ 768 MiB
audit-only, ≤ 1 GiB all-class overcount at 16 KiB) trips first (0.9 × 2 GiB ≥ 1 GiB). It is a per-namespace ceiling,
not a reservation; a node-wide cap is owed to SEAM-21. Owed code slice (lane nv-stx5): CP-019's commit-time byte check
raising `MD_OUTBOX_BACKPRESSURE`. A backpressured background publication stays Absent (Pending), backs off, and is
never withdrawn or quarantined.

### 3.13 Quota and usage records (bytes only; semantics SEAM-21)

| Statement | Tag |
|---|---|
| Quota is reserved before work is accepted, using transactional reservations or bounded fenced per-node allocations. | [ARCH] (MVP §6 L458) |
| The infrastructure authority allocates fenced namespace budgets whose sum cannot exceed the tenant limit; increasing or transferring grants requires infrastructure quorum. | [ARCH] (MVP §6 L458) |
| A namespace transaction consumes the local user grant together with bucket/namespace reservations; no cross-namespace customer transaction is used; layers are never debited independently and no partial grant survives a crash. | [ARCH] (MVP §6 L458; ADMIN §6 L214) |
| Usage counters are sharded (default 8 shards per scope and dimension, summed on read) so concurrent reservations through different nodes do not serialize on one key. | [PROPOSED] (MVP §18 L1301) |
| Grant delivery is two-step: (1) infrastructure transaction writes BudgetGrant `Issued` with fence `f`; (2) namespace transaction writes GrantInstance `(grant_id, f)` and the infrastructure record moves to `Accepted` only after the namespace commit is observed; reclaim first fences the namespace instance. | [PROPOSED] implementing [ARCH] (MVP §6 L458; FUTURE-AI-DATA-CENTER-PLAN §6 L91) |
| Bucket ownership transfer and user-account reassignment reserve the target budget and reconcile outstanding work before attribution changes atomically; data is never temporarily uncharged or double-billed. | [ARCH] (ADMIN §6 L218; MVP §6 L458) |
| Quorum, audit and repair reserves are protected from tenant load. | [ARCH] (MVP §6 L460) |
| Future resource reservations (`N/resource-reservations`) are granted by canonical shared authority with generation, expiry, renew/release and degradation status, persisted through namespace authority, never in nv-stx-lb, scheduler-adapter memory or telemetry. | [ARCH] (FPC §6 L108; FUTURE-AI-DATA-CENTER-PLAN §6 L91) |

### 3.14 Snapshot leases and MVCC GC coordination

[ARCH] Without TiDB, CP-019 owns MVCC GC coordination for each shared deployment; the TiKV Rust client's GC API (the `TransactionClient` GC method linked from MVP §6 L401) requires the caller to choose a safe point below active transaction timestamps, and creating a snapshot does not establish retention (MVP §6 L401; CHECK H1 L54). Premature collection invalidates an admitted snapshot, while leaving GC disabled grows retained history without bound (CHECK H1 L54). The exact client/server/PD GC calls are qualified in M0; nothing below assumes their behaviour beyond that architecture statement. The protocol below is the [PROPOSED] concrete form of the [ARCH] rules in MVP §6 L403-L407.

Two kinds of protection:

| Kind | Who | Protected timestamp | Tag |
|---|---|---|---|
| Broker instance lease | Every CP-019 broker instance, one lease each | Minimum start timestamp of the instance's active short transactions, or the TSO at the start of the renewal when none are active. An instance adds a transaction to its active set before requesting its start timestamp. | [PROPOSED] covers [ARCH] "every active transaction" (MVP §6 L403) |
| Snapshot lease | Snapshot inventory (CP-002), backup readers (CP-005), index builds, GC snapshots (CP-017), exports, restores, changefeed catch-up | The snapshot timestamp | [ARCH] (MVP §6 L403) |

Defaults [PROPOSED]: broker lease TTL 30 s, renew every 5 s; snapshot lease TTL 60 s, renew every 10 s, maximum duration 24 h for every kind except `BackupReader`, whose maximum follows SEAM-24 OD-BAK-12 (recommended 7 d with retention-cost reporting, qualified in M2 against MVCC growth) (policy may lower either); `min_mvcc_history` 10 min (an nv-stx coordinator parameter, not a TiKV/PD configuration key); GC cycle 60 s; coordinator lease TTL 30 s, renew every 10 s; at most 65,536 leases per deployment.

Lease state machine:

```mermaid
stateDiagram-v2
  [*] --> Registering
  Registering --> Active: registration txn commits (protected_ts > SafePoint)
  Registering --> Rejected: protected_ts <= SafePoint (MD_SNAPSHOT_TOO_OLD)
  Active --> Active: renew (holder writes lease key)
  Active --> Released: holder releases
  Active --> Expired: coordinator observes tso > expires_at + grace
  Expired --> Fenced: coordinator txn writes state=Fenced
  Fenced --> [*]: next advancement may pass protected_ts
  Released --> [*]
```

Protocol:

1. **Registration** [PROPOSED]: one transaction reads `SafePoint`; if `protected_ts <= safe_point_ts` it fails with `MD_SNAPSHOT_TOO_OLD`; otherwise it writes the lease, its `LeaseOwnerIndex` entry and increments `RegistrationEpoch`. Advancement also writes `RegistrationEpoch`, so registration and advancement always conflict and serialize. Reads under the lease are admitted only after this commit [ARCH] (MVP §6 L403).
2. **Renewal** [PROPOSED]: writes only the lease key (`expires_at`, and for broker leases a non-decreasing `protected_ts`). It conflicts with the coordinator's fencing write on the same key. The holder stops using a lease once local monotonic time since the renewal request was sent exceeds `TTL - 10 s`, so the holder stops before the coordinator can treat it as expired.
3. **Advancement** [PROPOSED]: the coordinator, holding a valid `GcCoordinatorLease` epoch, runs one transaction that guards its epoch, scans all leases, computes `candidate = min(min(protected_ts of leases in Active or Expired state) - 1, ts(now - min_mvcc_history), backup/replay retention floor)`, where `ts(t)` is the database timestamp corresponding to wall time `t` (the timestamp layout and its relation to PD time are qualified in M0, OD-MD-16), writes `SafePoint = max(old, candidate)` and increments `RegistrationEpoch`. The `- 1` keeps the safe point strictly below every protected timestamp, matching the registration rule that rejects `protected_ts <= safe_point_ts`. Only after commit does it call the pinned client's GC facility with a value at or below the recorded safe point. [ARCH] Monotonic and below every protected timestamp across all members, all namespaces and the infrastructure catalog, accounting for unresolved transactions and required backup/replay retention (MVP §6 L403; CHECK H1 L56). [PROPOSED] The same rule covers the administrative and deployment domains, which share the deployment.
4. **Expiry** [ARCH] expired readers are fenced before protection is released (MVP §6 L405): the coordinator first writes `state = Fenced` in its own transaction; only a later advancement excludes the lease. A holder that renews a fenced lease gets `MD_LEASE_FENCED` and fails every operation under it; a resumed job validates its durable lease and fails explicitly, never continuing from a newer snapshot [ARCH] (MVP §6 L405).
5. **Coordinator** [ARCH] one fenced coordinator per deployment; uncertainty or loss pauses advancement (MVP §6 L403-L405). [PROPOSED] Any broker instance may campaign by writing `GcCoordinatorLease` with `epoch + 1` after expiry; a coordinator that cannot renew stops advancing immediately.
6. **Per-keyspace GC** only where the pinned client/server explicitly supports and qualifies it [ARCH] (MVP §6 L403).

**As built (#1284, CP-019 `gc_safepoint.rs`; bodies R21)** [PROPOSED]:
- **Broker instance lease.** The lease is required: with no current lease, MD requests fail with
  `MD_AUTHORITY_UNAVAILABLE`. Every transaction and snapshot registers in the instance's active set before its TSO
  request. A pending entry's floor is the newest TSO the instance received before it registered.
- **`ts(t)`** (OD-MD-16 settled). A TiKV timestamp is the PD physical milliseconds shifted left by 18 bits, plus a
  logical counter. So `ts(now − h) = ((now_tso >> 18) − h_ms) << 18`, computed from a fresh TSO, never from a host
  clock.
- **Defaults (`GcConfig`):**
  - broker lease TTL 30 s, renewed every 5 s;
  - coordinator TTL 30 s, renewed every 10 s;
  - cycle 60 s;
  - `min_mvcc_history` 600 s;
  - grace 10 s;
  - a holder stops at max(TTL − 10 s, 2/3 · TTL).
- **Advancement.** `candidate = min(min protected_ts of Active or Expired leases − 1, ts(now − min_mvcc_history))`, and
  `SafePoint = max(old, candidate)` is committed under the coordinator epoch. The TiKV `gc(sp)` call (`cleanup_locks`,
  then the PD safe point) runs only after that commit. Expired leases are fenced in their own transaction and excluded
  from the next advancement.
- **A fenced broker lease** answers `MD_LEASE_FENCED`, then re-registers at generation + 1 with a fresh `lease_id`.
- **A pinned `ReadTs` at or below the SafePoint** is `MD_SNAPSHOT_TOO_OLD` (`BrokerLease::check_read_ts`), checked
  before any read (OD-MD-35 closed).
- **Evidence:** real TiKV, scenario S24 in `tikv-pd-fit`; bed, #1302 (x86-2 #36: the safe point moves off 0 while PUTs
  succeed, and TiKV write-CF keys drop 36 %).

```mermaid
sequenceDiagram
  participant R as Reader (CP-005 job)
  participant B as CP-019 broker
  participant C as GC coordinator (CP-019)
  participant T as TiKV/PD
  R->>B: open_snapshot(scope, BackupReader)
  B->>T: txn: read SafePoint, write Lease + RegistrationEpoch
  T-->>B: commit ok
  B-->>R: SnapshotLease(ts, expires)
  par renewals
    R->>B: renew_snapshot
    B->>T: write Lease.expires_at
  and GC cycle
    C->>T: txn: guard coordinator epoch, scan leases, write SafePoint<min, RegistrationEpoch
    T-->>C: commit ok
    C->>T: GC(safe_point) via pinned client facility
  end
  Note over C,T: if R stops renewing: Expired -> Fenced (txn) -> excluded at next cycle
  R->>B: scan_snapshot after fencing
  B-->>R: MD_LEASE_FENCED (explicit failure)
```

[ARCH] Object/chunk pins and MVCC retention are separate obligations; both must cover a valid inventory or recovery point (MVP §6 L405). Required backup protection may throttle new work under the RPO policy but is never dropped to free space (MVP §6 L405). The GC metrics in §3.24 are [ARCH] (MVP §6 L407).

Metadata GC of nv-stx records (distinct from MVCC GC) [PROPOSED]: CP-017 proposes, the kernel removes expired PublicationMarkers, trimmed outbox events, aborted/expired upload records, released leases, and superseded generations whose reads, recovery and retention no longer need them [ARCH] (MVP §6 L494; §10 L748). [ARCH] Metadata garbage collection, staged leases and immutable-root reachability form one recovery protocol (MVP §6 L496): a StagingLease, its staged ManifestPages and their RecordPins are removed in one guarded transaction only after the lease expired, the candidate's PublicationMarker holds `Abandoned` (written by CAS on absence, §3.8) or the candidate committed, and the kernel confirmed no committed version references the removed pages [PROPOSED]. Routing hints are rebuildable and may be deleted at any time.

### 3.15 Record directory, pins and the reclamation handshake

[ARCH] A writer acquires a reuse pin conditionally against the record's live generation; GC changes the same coordination record to retiring before deletion, which prevents new reuse pins; reclamation waits for existing pins, read epochs and retention barriers; a writer losing the race creates a fresh record (MVP §10 L750). [PROPOSED] The RecordDirectory entry is that coordination record and the conflict key: a pin transaction writes the entry (`pin_count_hint + 1`) and the RecordPin key under `Guard::RecordLive`; the retire transaction writes the entry (`protection_state = Retiring`, `live_generation + 1`, `retiring_since_ts` = the `GcSnapshot` timestamp at which the record was found unreachable, for SEAM-24's reclaim-floor check). Both write the same key, so exactly one wins. Protocol ordering and the destructive call to CP-014 are SEAM-05 and SEAM-04.

| Rule | Tag |
|---|---|
| A retained manifest and every record it references stay pinned, including records shared with other versions in the namespace. | [ARCH] (MVP §7 L550) |
| A metadata-only COPY reuses protected records only inside the same namespace and only when security domain, retention and key policy allow it; otherwise the destination gets new records. | [ARCH] (MVP §7 L528; §10 L633) |
| GC runs against a defined metadata snapshot (a `GcSnapshot` lease, §3.14) plus the active lease/pin set and never reclaims records published after that snapshot. | [ARCH] (MVP §10 L750) |
| Compaction and repair write new durable segments, verify them and persist the required protection, then switch RecordDirectory placements transactionally; the kernel fences replaced identities and commits new generations before CP-017 may reclaim old segments, which happens only after readers, backups and recovery have moved past them. | [ARCH] (MVP §10 L752; §17 L1199, L1205) |
| Placement, repair and GC planners (`PlacementPolicy`/`MaintenancePlanner`, CP-016/CP-017) only propose; the kernel revalidates topology, leases, protection, reachability and pins in the authoritative transaction. | [ARCH] (MVP §20 L1497; CPD §4 L157) |

### 3.16 nv-stx-lb placement-hint and metadata adapter

[ARCH] nv-stx-lb calls the CP-019 adapter over narrow authenticated local IPC or mutually authenticated RPC; the adapter derives namespace scope from verified authority, resolves the authorized version and returns a minimal placement plan; the LB has no raw database/PD credential or arbitrary query interface; this reuses the metadata authority instead of a separate location store (MVP §12 L880).

Closed operation set [PROPOSED] (logical messages in `schemas/rpc/md-lb-adapter.v1.proto`; envelope, deadlines and encoding SEAM-08). The set is read-only except `AppendMeterCheckpoint`, the single write the adapter accepts (OD-MD-22). [ARCH] MVP §12 L880 forbids the LB a raw database/PD credential or an arbitrary query interface; "read-only" beyond that is this document's proposal.

```rust
pub enum LbAdapterRequest {
    /// Authoritative resolution for a GET/HEAD; the same lookup the GET needs (MVP §12 L884).
    ResolveRead {
        ctx: LbVerifiedContext,       // endpoint-bound tenant/namespace, principal, CP-018 decision's policy generation and guard set (SEAM-14 `DecisionBinding`)
        bucket: BucketId,
        key: Vec<u8>,                 // exact, ≤ 1024 bytes
        version: PublicVersionSelector, // SEAM-02 §3.4: Current | Null | Id(PublicVersionId)
        range: Option<ByteRange>,     // SEAM-02 half-open byte range; S3 inclusive `bytes=a-b` is converted by SEAM-07
        window_pages: u16,            // ≤ 16
    },
    /// Next bounded streaming window for a pinned generation.
    PageWindow { plan: ReadPlanToken, from_page: u32, count: u16 },
    /// Invalidation stream for the namespaces assigned to this LB member: `routing.invalidate`
    /// (hints) and `limits.changed { scope, limits_generation }` (rate/concurrency terms).
    SubscribeInvalidations { namespace: NamespaceId, from: Frontier },
    /// Date- and region-scoped SigV4 signing key (OD-MD-12; SEAM-14 OD-AUZ-01 (d)). Served by the SEAM-14
    /// `CredentialAuthority` beside the broker, which alone reads the sealed credential; the secret never leaves it. Response: `CredentialAnswer`.
    LookupCredential {
        endpoint: EndpointId,                 // SEAM-02 0x0015: the namespace endpoint (SEAM-12 §3.8), never a listener
        endpoint_generation: EndpointGeneration,
        access_key_id: Vec<u8>,               // ASCII, ≤ 128 bytes, as received (SEAM-07 §3.6.4 `AccessKeyId`)
        date: [u8; 8],                        // ASCII yyyymmdd from the credential scope (SEAM-07 §3.6.4 `SigV4Date`)
        region: String,                       // ASCII, ≤ 32 bytes (SEAM-07 §3.6.4 `SigningRegion`); plain values, no nv-stx-s3 edge (§3.2)
    },
    /// Fixed-shape point read of guard values and bucket context for the LB's CP-018 evaluation (OD-MD-23;
    /// SEAM-14 §3.8). No ranges, no filters, no other families.
    ReadPolicyState {
        endpoint: EndpointId, endpoint_generation: EndpointGeneration,
        credential: CredentialRef,            // from the verified SigningKeyGrant (SEAM-07 §3.6.4)
        guard_keys: Vec<PolicyGuardKey>,      // SEAM-14 §3.12 kinds 0x0001-0x0006 (SEAM-02 §3.13b codes), ≤ 32; declared in nv-stx-types per OD-MD-25 (a)
        bucket: Option<Vec<u8>>,              // bucket name from the request, ≤ 63 bytes
    },
    /// Effective rate/concurrency terms (read-only; semantics SEAM-21 §3.11).
    LookupLimits { ctx: LbVerifiedContext, scopes: Vec<QuotaScopeRef> }, // namespace | bucket | principal-in-namespace
    /// Read-only: the infrastructure time records the nv-stx-lb `time::Evaluator` needs (SEAM-06 §3.15.1, OD-LK-08).
    ReadTimeState {},
    /// Write-only: append one counter checkpoint for one namespace (SEAM-25 §3.10, OD-MD-22).
    AppendMeterCheckpoint {
        namespace: NamespaceId,
        producer_id: ProducerId,      // nv-stx-types TypedId (SEAM-02 kind 0x00A0; SEAM-18 §3.18)
        producer_kind: u8,            // SEAM-18 §3.18 `ProducerKind` code; must be 1 (LbRelay); plain value, no
                                      // nv-stx-telemetry edge (§3.2); nv-stx-lb and nv-stx-storage convert
        producer_index: u16, boot_epoch: u64, seq: u64,
        parts: Vec<Vec<u8>>,          // encoded SEAM-25 MeteringEvidence, ≤ 52 parts of ≤ 16 KiB each
    },
}

pub struct PolicyStateAnswer {        // response to ReadPolicyState, all values at one read timestamp
    pub guards: Vec<(PolicyGuardKey, GuardRead)>, // every requested key exactly once (rule row below)
    pub bucket: Option<BucketContext>, // SEAM-02 §3.13 `BucketContext`
    pub bucket_policy: Option<BucketPolicyState>, // 0.16 (D13): Some exactly when `bucket` is
    pub bucket_owner: Option<PrincipalId>,    // 0.18: the answered bucket's owner_principal; Some exactly when `bucket` is
    pub namespace_owner: Option<PrincipalId>, // 0.18: the tenant root principal of the endpoint's namespace; None: not held
    pub namespace_authority: NamespaceAuthorityView, // 0.25: required in every answer (Wire form v1, field 6)
}
pub enum GuardRead { Present(NonZeroU64 /* generation as read */), Absent /* the key has no record */ }
pub struct NamespaceAuthorityView {   // 0.25: the endpoint namespace's authority facts nv-stx-lb copies into SEAM-08
                                      // EnvelopeScope and its RequestContext; one per answer, never caller-selected
    pub profile_id: NamespaceProfileId,           // SEAM-02 0x000D, never all zero
    pub profile_version: ProfileVersion,          // SEAM-02 §3.8, ≥ 1
    pub trust_class: TrustClass,                  // SEAM-02 §3.9; only TrustedInfrastructure (0x0001) is answered (INV-DM-11)
    pub policy_generation: PolicyGeneration,      // NsPolicy stripe 0 at the read timestamp; equals every answered NsPolicy stripe
    pub namespace_epoch: NamespaceEpoch,          // SEAM-06 §3.17 NamespaceFence 0x0F's epoch, ≥ 1
    pub storage_format_version: NonZeroU16,       // 1..=65535 (SEAM-08 EnvelopeScope, u32 on the wire)
    pub authz_selection: Selection<ProviderRef>,  // SEAM-14 §3.11.1 rule 8 input: DM-CBE 2 B (None) or 66 B (Selected)
    pub read_audit: ReadAudit,                    // SEAM-05 R3/R7; the owner of the policy is SEAM-18 OD-TEL-05
    pub storage_provider_profile_generation: ProviderProfileGeneration, // ProviderProfile 0x09 generation of ServiceRole::Storage
}
pub enum ReadAudit { NotRequired /* wire 1 */, Required /* wire 2 */ } // wire 0 (unspecified) and others refused
pub struct BucketPolicyState {        // 0.16 (D13): the bucket policy content the LB evaluates before Dispatch
    pub generation: NonZeroU64,       // the bucket's BucketPolicy guard at the read timestamp: the LB's cache key
    pub document: Option<Vec<u8>>,    // PolicyDocument 0x06 bytes verbatim, 1..=20,480; None: the bucket has no policy
}
pub struct TimeStateAnswer {          // response to ReadTimeState: stored values, no tenant data
    pub time_policy: Vec<u8>,            // infrastructure 0x0F TimePolicy value: §3.5 header + SEAM-06 §3.15.2 body
    pub time_frontier: Vec<u8>,          // infrastructure 0x16 TimeFrontier value, same form
    pub retention_expiry_block: Vec<u8>, // infrastructure 0x17 RetentionExpiryBlock value, same form
}   // byte-exact as stored (schema_id, schema_version, record_revision in the §3.5 header); nv-stx-lb decodes with nv-stx-locks

/// LookupLimits scope inside the ctx's namespace: SEAM-21 `QuotaScope` kinds Namespace, Bucket and
/// PrincipalInNamespace with nv-stx-types IDs only (no nv-stx-admission edge, §3.2).
pub enum QuotaScopeRef { Namespace, Bucket(BucketId), PrincipalInNamespace(PrincipalId) }
pub struct LimitsAnswer {             // response to LookupLimits
    pub terms: Vec<(QuotaScopeRef,
                    u16,              // SEAM-21 §3.4 `DimensionCode` value, 0x0010-0x0013
                    Vec<u8>)>,        // one SEAM-21 `LimitTerms` in its §3.5 record-body encoding (SEAM-21 limits records,
                                      // schemas/records/md); nv-stx-lb converts it to nv_stx_admission::LimitTerms
    pub limits_generation: LimitsGeneration,   // SEAM-02 §3.8
}
pub enum AppendMeterCheckpointResult { Committed { commit_order: u64 }, Duplicate { commit_order: u64 } }

pub struct LbReadPlan {
    pub plan: ReadPlanToken,          // sealed; binds (tenant, ns, bucket, exact key, generation, range)
    pub generation: InternalGenerationId,  // SEAM-02
    pub version_seq: VersionSeq,           // SEAM-02
    pub kind: VersionKind, pub logical_length: u64, pub etag: Vec<u8>,
    pub release_state: ReleaseState,  // SEAM-16 §3.16.3, from the version release row (§3.6.7) at the version's snapshot
    pub pages: Vec<PageSummary>,
    pub placement_generation: u64,
    pub ttl_ms: u32,                  // validity relative to the response; never an absolute time (SEAM-08 INV-RPC-27, SEAM-20 INV-ERR-19)
    pub confidence: u8,               // 0..=100
    // 0.22 (D36 D12 part 4b), wire fields 12-15; rules in "Wire form v1" (0.22)
    pub public_version: Option<PublicVersionId>, // 12: SEAM-02 §3.4, DM-CBE; None = the null version, never an explicit Null
    pub last_modified_ms: NonZeroU64, // 13: the version's commit time, ms since the Unix epoch, ≥ 1 (S3 Last-Modified); both kinds
    pub content_type: Vec<u8>,        // 14: 0..=1,024 bytes as stored (§3.6.11 R3); empty = absent; empty for a delete marker
    pub user_metadata: Vec<UserMetadataEntry>, // 15: as stored, in the stored order (R3); empty for a delete marker
}
pub struct UserMetadataEntry {        // 0.22: one stored x-amz-meta-* pair (R3)
    pub name: Vec<u8>,                // 1..=2,048 bytes
    pub value: Vec<u8>,               // names plus values of one version ≤ 2,048 bytes in total
}
pub struct PageSummary {
    pub page: u32, pub logical_start: u64, pub logical_len: u64,
    pub candidates: Vec<CandidateHolder>, // ≤ 4 useful holders
    pub layout: LayoutTag,                // codec/EC summary, opaque
}
pub struct CandidateHolder { pub worker: InstanceRef /* SEAM-02 §3.7, SEAM-11 §3.3 */, pub local_encoded_bytes: u64 }
/// Response to LookupCredential: the SEAM-07 §3.6.4 `SigningKeyGrant` fields as nv-stx-types and plain values
/// (§3.2), plus (0.32) the principal's kind, home and membership state, which nv-stx-lb keeps beside the grant (SEAM-07's
/// grant is unchanged). nv-stx-storage fills the grant fields from the SEAM-14 `DerivedSigningKey` and the three facts
/// from the endpoint namespace's principal mirror (skeleton item (c), "The principal's facts"); nv-stx-lb maps the
/// grant fields field for field into the grant. Never the client secret.
pub struct CredentialAnswer {
    pub k_signing: [u8; 32],          // HMAC-SHA256 kSigning; never logged; zeroised by both ends after use
    pub credential: CredentialRef,    // SEAM-02: CredentialId + CredentialGeneration
    pub principal: PrincipalId,
    pub namespace_id: NamespaceId,    // equals the endpoint's namespace
    pub restriction: Option<(Vec<BucketId> /* ≤ 64 */, Vec<String> /* ≤ 64 SEAM-14 ActionId texts */)>,
    pub not_after_ms: u64,            // calendar validity bound (rule below), not a deadline or TTL
    pub principal_kind: PrincipalKind, // 0.32: SEAM-02 §3.6; required (Wire form v1 field 7)
    pub principal_home: PrincipalHome, // 0.32: SEAM-02 §3.6, System or one tenant (INV-DM-30); required (field 8)
    pub membership: MembershipFact,    // 0.32: SEAM-14 §3.8 check 4's input; required (field 9)
    pub principal_mirror_generation: NonZeroU64, // 0.32: PrincipalMirror(p) of the same row and read (field 10)
}
/// 0.32: `Active` means the principal is `Active` and its membership in the endpoint's namespace is `Active`, as the
/// namespace mirror holds them at the answer's read; `Inactive` means either is not. Finer states stay in SEAM-14's
/// records. Not a SEAM-02 type: it is an adapter answer field (nv-stx-metadata has no nv-stx-auth edge).
pub enum MembershipFact { Active, Inactive }
/// Stream items of SubscribeInvalidations.
pub enum InvalidationDelivery {
    Batch {
        from: Frontier,                 // per-partition position this batch starts after (= the previous `reached`)
        events: Vec<InvalidationEvent>, // class-filtered, so commit orders within a partition may skip
        reached: Frontier,              // per-partition commit_order the read reached (§3.12)
    },
    /// Subscription backlog overflow (SEAM-08 `hints.invalidation_backlog`) or `from` behind the retained
    /// outbox (the §3.12 `MD_FEED_GAP` condition).
    ResetRequired { resume_from: Frontier },
}
pub struct InvalidationEvent {
    pub partition: u16, pub commit_order: u64,  // the event's §3.12 outbox position
    pub class: EventClass,                      // `routing.invalidate` or `limits.changed` only
    pub data: Vec<u8>,                          // the OutboxEvent `data` (§3.12), ≤ 16 KiB
}
```

| Rule | Tag |
|---|---|
| The adapter accepts a namespace-scoped request only if the LB member's admitted service identity is assigned to the request's namespace (ServiceAssignment; for `LookupCredential` and `ReadPolicyState` the namespace of the named endpoint at its current generation) and, for requests carrying an `LbVerifiedContext`, the context's policy generation equals the current stripe value at the read timestamp and every `(key, generation)` pair of its `guards` equals the value read at that timestamp (as SEAM-14 §3.11 kernel acceptance step 3; 0.5). | [PROPOSED] implementing [ARCH] (MVP §12 L856, L880) |
| `LookupCredential` always carries all five request fields. It returns only a `CredentialAnswer`: the date- and region-scoped signing key and the other SEAM-07 §3.6.4 `SigningKeyGrant` fields, computed by the SEAM-14 `CredentialAuthority` beside the broker (`DerivedSigningKey`, SEAM-14 §3.8) and mapped field for field into the grant by nv-stx-lb, plus (0.32) the principal's kind, home and membership state, which nv-stx-lb keeps beside the grant (next row). The sealed secret and the credential sealing key never leave nv-stx-storage. The credential is looked up only under the endpoint's `(tenant, namespace)`, and "not found" is the same answer whether the access key exists elsewhere or nowhere. The answer's `not_after_ms` is a calendar validity bound of the SigV4 scope date and the credential's expiry, which the LB evaluates with its SEAM-06 trusted time like a presigned `X-Amz-Expires`; it is not a deadline or TTL. | [ARCH] no raw client secret key is distributed (MVP §12 L874); [PROPOSED] (OD-MD-12; SEAM-14 OD-AUZ-01 (d); SEAM-07 §3.6.4) |
| (0.32) **The principal's facts.** `CredentialAnswer` carries the credential's principal's `principal_kind` and `principal_home` (SEAM-02 §3.6 `PrincipalKind`, `PrincipalHome`) and its `membership` (`MembershipFact`), because nv-stx-lb builds the SEAM-02 `PrincipalContext` from them and SEAM-14 §3.8 check 4 needs the membership state; nv-stx-lb never guesses them (a system-home principal can hold memberships in several tenants). All three come from the **endpoint's namespace mirror** of that principal at the answer's read (the OD-MD-24 principal mirror and SEAM-14's `0x42` NamespaceMembership), never from the administrative-domain `0x04` Principal record, and all three are required: a missing fact refuses the answer and is never defaulted. No facts for (endpoint namespace, principal) is answered **exactly as an unknown access key** (`AUZ_CREDENTIAL_UNKNOWN`, the same bytes as a key with no `0x08` record). `Inactive` is a normal answer that carries the fact: nv-stx-lb refuses it at check 4, after the signature (`AUZ_PRINCIPAL_INACTIVE`, `AccessDenied`), so only a holder of the secret learns of it. The adapter passes a `System` home and the endpoint's own tenant through; a tenant home outside the endpoint's tenant is answered exactly as an unknown access key, with a `warn` alarm naming the endpoint only (defence in depth, post-gate delta of 6 November 2026), and the kernel refuses a tenant-home principal outside its tenant too (SEAM-02 INV-DM-30). **Fence (0.32):** the facts are fenced by the principal's mirror guard `PrincipalMirror(p)` in that namespace. The answer carries that guard's generation as `principal_mirror_generation` (wire field 10), from the same row and the same read as the facts, and nv-stx-lb binds exactly that generation as the decision's `PrincipalMirror(p)` pair. A change of kind, home or membership state writes the mirror's generation to stored + 1 in the same transaction, and every mirror write strictly advances it (§3.8 (b1)), so a grant nv-stx-lb cached with `Active` is not reused after a deactivation once it re-checks the guard. **Consumer rule (0.32):** nv-stx-lb must not start using `principal_kind` or `principal_home` without checking `membership` in the same change; until SEAM-14 check 4's lb half lands (lane nv-stx8's slice 3a-2), an lb that mints grants with no principal check still authenticates an `Inactive` principal. That residual (M-5: nv-stx-lb discards `membership` until check 4's lb half) is decided **before the first external-facing bed, or with nv-stx8's slice 3a-2, whichever is first** (post-gate delta, 6 November 2026). **Owed:** the real mirror body (OD-MD-24) and the `0x42` NamespaceMembership record carry kind, home and membership state, and `LookupCredential` then reads them in the same snapshot as the `0x08` record; until then they are the OD-MD-29 stand-in of skeleton item (c). **Mirror first (S1.14 task 3, #993):** `LookupCredential` and `ReadPolicyState` read the stored principal mirror row (§3.6.11, `0x0312`) first, in the same snapshot; only a principal with no stored row falls back to the `GuardStandIns` stand-in, and `ReadPolicyState` answers `PrincipalMirror(p)` with the generation `LookupCredential` answered from the same row. A stored row that fails decode or the owner check never falls back to the stand-in: `LookupCredential` answers it exactly as an unknown access key, with a `warn` naming the endpoint and the code only, and `ReadPolicyState` fails the read with `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH`. | [PROPOSED] (XO registration of 0.32 and ruling (i), 5 November 2026; SEAM-14 owner ruling, lane nv-stx7: option (a); SEAM-02 §3.6, INV-DM-30) |
| `ReadPolicyState` is a fixed-shape point read: at most 32 SEAM-14 guard keys plus one BucketNameCatalog lookup and the bucket's BucketRecord, all inside the endpoint's namespace and all at one read timestamp; it accepts no range, prefix, filter or family selector and returns guard generations and bucket context only. (0.7) `guard_keys` holds only SEAM-02 §3.13b kinds `0x0001`-`0x0006`: the administrative kinds `0x0008`-`0x000A` are outside the namespace (principal and tenant state reach it only through `PrincipalMirror` and `TenantMirror`, OD-MD-24), and `SystemMirror` `0x0007` has no v1 emitter; a request naming any other kind is refused before the read. The answer's `guards` carries every distinct requested key exactly once, as `GuardRead::Present` with its non-zero generation or `GuardRead::Absent` when the key has no record; a key is never omitted and absence is never written as generation 0. nv-stx-lb refuses an answer with a missing, extra or duplicate key or a generation 0, treats it as a failed read (it never evaluates CP-018 on it, and never reads a missing key or a 0 as "no guard"), and so fails the request closed as SEAM-14's "CP-018 absent or failed" row requires; the C2 status is SEAM-08's. `Absent` is never folded into a `PolicyGuardSet` (whose generations are non-zero, SEAM-02 §3.13b). (0.8) Under SEAM-14 OD-AUZ-28 (b), no guard is ever bound absent (§3.8 "Guarding absence"). `Absent` is valid only for a `Folder` (`0x0003`) key, where it means "no record at that prefix" and serves discovery only. `Absent` for any other kind is malformed state, because those records exist by construction: the adapter's answer check refuses it, and the request fails closed. (0.17, lane nv-stx's owner ruling of 3 November 2026) The CP-019 adapter never answers `Absent` for a non-folder kind: a key naming a caller-chosen ID with no record is refused with `MD_GUARD_KEY_UNKNOWN` (a refresh-class concealed refusal, not corruption), and only a structural key with no record or a record that fails its checks is malformed (skeleton item (d) step 5); an LB still refuses any answer carrying `Absent` for a non-folder kind. How many folder prefixes one read may discover is OD-MD-27. `bucket` is SEAM-02 §3.13 `BucketContext`; a consumer that needs other bucket state (owner, versioning, Object Lock) asks for it through a SEAM-03 open decision naming the consumer and the use, never by widening this answer. (0.16) The one widening so far is D13 (XO decision, 3 November 2026: nv-stx-lb reads the bucket-policy content over C2, caches it keyed by guard generation and evaluates before Dispatch, failing closed on an unknown, stale or mismatched generation; SEAM-14 owns the cache and the error). `bucket_policy` is answered exactly when `bucket` is: for a bucket whose owner is the endpoint's namespace, never for a foreign or absent bucket, whose answer stays the concealed `bucket: None` with no `bucket_policy`. Its `generation` is the bucket's BucketPolicy guard at the read timestamp; `document` is the PolicyDocument `0x06` (`scope_kind` `0x02`, `doc_kind` `0x01`) bytes verbatim, at most 20,480, and `None` means that owned bucket has no policy record, never an empty sentinel. If the request also named `BucketPolicy{that bucket}`, its `Present(g)` must equal `generation`; a mismatch, a `bucket_policy` without a `bucket` or a `bucket` without one is refused by the answer check, and the request fails closed. The adapter assembles `bucket` from BucketNameCatalog and BucketRecord at one timestamp and refuses, with `MD_VALUE_MALFORMED`, a record whose ID differs from the catalog's, whose `context.bucket_generation` differs from the catalog `generation`, whose `bucket_policy_generation` differs from the guard read, or whose `state` is not `Active` (§3.6.1). (0.25) The second widening is the namespace-authority view (Q1; XO order of 4 November 2026, rulings of lanes nv-stx, nv-stx7 and nv-stx8): every answer carries the endpoint namespace's `NamespaceAuthorityView` ("Wire form v1", field 6), which nv-stx-lb needs for every SEAM-08 envelope scope and to mint its `RequestContext`. It describes the endpoint's own namespace and is never selected by a request field. An answer without it is refused, and every answered `NsPolicy{stripe}` (any stripe) that is `Present(g)` must have `g == policy_generation`; a mismatch is malformed state and the request fails closed, never "the newer of the two". | [ARCH] no arbitrary query interface (MVP §12 L880); [PROPOSED] (OD-MD-23; SEAM-14 §3.8; owner rulings of 2 November 2026; 0.16: D13, owner rulings of 3 November 2026; 0.25: OD-MD-36) |
| `ReadTimeState` is read-only and accepted from any admitted nv-stx-lb member identity, including ingress-only nodes. It has no namespace scope (SEAM-08 C2 method 9 carries no `EnvelopeScope`). It returns the stored values of infrastructure TimePolicy `0x0F`, TimeFrontier `0x16` and RetentionExpiryBlock `0x17` byte-exact with their §3.5 headers, so `schema_id`, `schema_version` and `record_revision` arrive unchanged; the adapter never decodes or re-encodes them. nv-stx-lb decodes them with the §3.5 value codec and `nv-stx-locks` (listed edge `nv-stx-locks` → `nv-stx-metadata`, SEAM-01 §3.3). The answer carries no tenant data, and the LB never writes these records. This confirms the SEAM-06 OD-LK-08 default. | [ARCH] persisted quorum-backed time policy (MVP §7 L552); [PROPOSED] (SEAM-06 §3.15.1, OD-LK-08) |
| A route hint or user-supplied prefix can never select a foreign namespace. | [ARCH] (MVP §12 L880) |
| Hints carry no key material, plaintext, ACL grants or raw RDMA descriptors and never appear in the shared catalog, public responses or another namespace's cache. | [ARCH] (MVP §12 L882) |
| The LB cache is bounded, namespace-private, in memory and keyed by `(tenant, namespace, bucket, exact key, internal generation, range/page)`, never by public `versionId` alone; a hit never substitutes for authorization or head resolution; a miss never proves `NoSuchKey`. | [ARCH] (MVP §12 L882); cache mechanics SEAM-11 |
| Chunk-location resolution is batched per streaming window; summaries are top candidates per page, never an object-by-64-node table or full manifest scan before the first byte. | [ARCH] (MVP §12 L884) |
| Publication, relocation, repair and membership changes emit `routing.invalidate` events through the outbox; updates are coalesced and refreshed lazily; sequence gaps, reconnects and expiry invalidate hints. | [ARCH] (MVP §12 L886) |
| `SubscribeInvalidations` streams only the `routing.invalidate` and `limits.changed` events of the subscribed namespace, each with its §3.12 `(partition, commit_order)`. Every `InvalidationDelivery::Batch` names the `Frontier` it starts from (`from`) and the one it reached (`reached`), so nv-stx-lb detects a gap per partition even though class filtering skips commit orders (SEAM-11 §3.23). A subscription backlog overflow (SEAM-08 `hints.invalidation_backlog`), or a `from` behind the retained outbox (the §3.12 `MD_FEED_GAP` condition), yields `ResetRequired { resume_from }`. The LB then drops that namespace's hints and cached limit terms and resubscribes from `resume_from`. | [ARCH] sequence gaps, reconnects and expiry invalidate hints (MVP §12 L886); [PROPOSED] shape |
| RoutingHint records (`0xA0`) are written only by a background refresher consuming the outbox, never on the GET path. | [PROPOSED] ([ARCH] no TiKV mutation per I/O, MVP §16 L1137) |
| RoutingHint (`0xA0`) value: `{candidates: list ≤ 4 of {worker: InstanceRef, local_encoded_bytes: u64}, layout: LayoutTag, placement_generation: u64, topology_generation: u64, expires_at_ms: u64, confidence: u8}`; flag bit 1 (rebuildable) is always set; the record has no authority over authorization, object heads or durability. `expires_at_ms` is an advisory absolute time used only inside CP-019; the adapter exposes it to nv-stx-lb only as a relative `ttl_ms: u32` computed at response time, like `LbReadPlan.ttl_ms`. | [ARCH] fields and no-authority rule (MVP §6 L487; §12 L882), topology generations stored with routing hints (MVP §12 L840); [PROPOSED] encoding and relative TTL (SEAM-08 INV-RPC-27; SEAM-20 INV-ERR-19) |
| `LookupLimits` is read-only and returns terms only for scopes inside a namespace assigned to the LB member (ServiceAssignment), with the `limits_generation` they belong to; the LB caches them per SEAM-21 §3.11 and refreshes on `limits.changed` or a generation mismatch. | [PROPOSED] (SEAM-21 §3.11) |
| `AppendMeterCheckpoint` is the single write the adapter accepts: the namespace must be in the LB member's ServiceAssignment, the checkpoint's `producer_kind` must be 1, the SEAM-18 §3.18 `LbRelay` code (a plain `u8`, carried in `md-lb-adapter.v1.proto` as `uint32` like SEAM-25 `CounterCheckpoint.producer_kind`; 0, any other kind and any unassigned code are rejected), and its `producer_id` must equal the SEAM-18 `ProducerId` recorded for (the authenticated peer's `NodeId`, `LbRelay`, `producer_index`) (SEAM-18 §3.18; SEAM-25 §3.9-§3.10, INV-BIL-30), otherwise SEAM-25 `BIL_EVIDENCE_REJECTED`; it appends `metering.evidence` events to partition 0 of that namespace in one transaction bounded by the §3.8 limits (≤ 256 keys, ≤ 1 MiB; 52 × 16 KiB = 832 KiB); a resend with the same `(producer_id, boot_epoch, seq)` returns `Duplicate { commit_order }`; it has no read path and returns nothing but the commit order. | [PROPOSED] (SEAM-25 §3.10, OD-BIL-02; OD-MD-22); keeps [ARCH] "no raw database/PD credential or arbitrary query interface" (MVP §12 L880) |
| Placement-hint or load-estimator failure (missing or stale hints, hint refresher down, invalidation stream gap) is loss of an optimization: a healthy LB keeps serving authorized requests using the underlying metadata and health/load-aware round-robin fallback. | [ARCH] (MVP §12 L886, L969) |
| If the adapter cannot perform `ResolveRead` at all, the LB does not invent a placement: it forwards to an eligible worker by the fallback policy and the storage kernel performs the authoritative resolution through CP-019; if that also fails, the request fails. | [PROPOSED] implementing [ARCH] fallback cannot bypass unavailable authorization/quorum or invent a placement (MVP §12 L886) |
| Metadata quorum loss, expired key leases or loss of namespace authority are security/consistency failures, never fallback triggers. | [ARCH] (MVP §12 L969) |
| Scheduling is local and needs no consensus transaction per route; HEAD, LIST, search, retention and lock operations go to a healthy low-queue namespace metadata service path, where chunk ownership gives no benefit, and preserve ordered listing and authoritative locks. | [ARCH] (MVP §12 L898, L965) |
| In the confidential profile, hints leaving the protected boundary contain only opaque storage references and bounded capabilities, never names, ACLs or a globally readable TiKV index. | [ARCH] (CONF §5.1 L179; §1.3 L66) |

**LB adapter types v1 (0.5)** [PROPOSED] (owner rulings of 1 November 2026; code `nv-stx-metadata::lb_adapter` and
`nv-stx-metadata::read_plan`):

```rust
pub struct LbVerifiedContext {
    pub endpoint: EndpointId, pub endpoint_generation: EndpointGeneration, // the namespace endpoint (SEAM-12 §3.8)
    pub scope: NamespaceScope,               // SEAM-02 §3.1: carries the tenant; no separate tenant field
    pub principal: PrincipalId,
    pub credential: CredentialRef,           // from the verified SigningKeyGrant (SEAM-07 §3.6.4)
    pub policy_generation: PolicyGeneration, // SEAM-14 DecisionBinding.policy_generation
    pub guards: PolicyGuardSet,              // SEAM-14 DecisionBinding.guards (SEAM-02 §3.13b); no decision ID
}
pub struct LayoutTag(Vec<u8>);              // 1..=64 bytes; byte 0 is the layout version 1..=255; opaque to nv-stx-lb
```

- **`LbVerifiedContext`** is what nv-stx-lb holds after SigV4 verification and its CP-018 evaluation. The
  acceptance rule above compares `policy_generation` and every `guards` pair at the read timestamp; a context
  whose pairs no longer hold is refused like a stale policy generation.
- **`ReadPlanToken`** is the SEAM-02 §3.14 envelope with `token_kind` 8 "read plan (MD)", sealed and opened only by
  CP-019 with the `cp019-token-root` ring like kind 1 (SEAM-13 §3.19). Envelope fields: `flags` bit 0 always set,
  `bucket_id` the plan's bucket, `scope_generation` the `EndpointGeneration` at issue, `expires_at_ms` = issue +
  the plan's `ttl_ms`, never later than the §3.23 continuation-token lifetime. The payload v1 (big-endian, table order, no
  padding, no trailing bytes, at most 2,048 bytes):

| Field | Size | Rule |
|---|---|---|
| `bucket_id` | 16 | `BucketId`, never all zero; equal to the envelope's `bucket_id` |
| `key_len` | 2 | 1..=1,024 |
| `key` | `key_len` | the exact object key bytes, never normalised (INV-MD-09) |
| `generation` | 16 | `InternalGenerationId`, never all zero |
| `range_present` | 1 | 0 or 1; any other value is refused |
| `range` | 16 | present exactly when `range_present` is 1: SEAM-02 `ByteRange` DM-CBE (`start`, `end_exclusive`, `start ≤ end_exclusive`) |
| `page_count` | 4 | ≥ 1: the plan's manifest page count |
| `next_page` | 4 | ≤ `page_count`: the first page whose summary the holder has not yet received |

  The key is length-prefixed rather than `esc`-encoded. `esc` exists only to keep TiKV key order (§3.4.2), and a
  sealed payload is never a sort key (0.7). It can also double a key's length: a 1,024-byte key of `0x00` bytes would
  then exceed the 2,048-byte payload bound; the largest v1 payload is 1,083 bytes. Every
  violation, on encode or decode, is `MD_TOKEN_INVALID` with the reason never rendered (§3.10).
- **`PageWindow`** is checked after the envelope verifies (SEAM-02 §3.14), in this order, every failure being
  `MD_TOKEN_INVALID`:
  1. the payload `bucket_id` equals the envelope's `bucket_id`, so a token never names a bucket outside its sealed
     scope (INV-MD-02);
  2. `count` is 1..=16 and `from_page + count ≤ page_count`, computed without overflow: the window is checked
     against the plan's own page count (ruling 2 (a));
  3. CP-019 looks up the version `(bucket_id, key, generation)` at the window's read timestamp, and a plan whose
     generation no longer resolves (deleted, reclaimed or never published) is refused (ruling 2 (a)); nv-stx-lb
     then re-issues `ResolveRead`.

  A `PageWindow` answer may carry a re-sealed token with `next_page = from_page + count`; its `expires_at_ms` and
  `scope_generation` are copied from the presented token and never extended (ruling 2 (b)). A window may re-read
  pages below `next_page`; the cursor records progress and grants nothing.
- **`LayoutTag`**: 1..=64 bytes, byte 0 the layout version (1..=255, 0 refused), the rest defined by the storage
  layout that wrote it. It carries no locator, key, path or authority (MVP §6 L487), is never an input to
  authorization, and nv-stx-lb never branches on it; it only passes it back to the selected worker.
- **`LbReadPlan`**: `confidence` is 0..=100 and `pages` hold at most `window_pages` summaries; each
  `PageSummary.candidates` holds at most 4 holders (`CANDIDATES_MAX`). `ResolveRead.key` is 1..=1,024 bytes of
  UTF-8 and `window_pages` is 1..=16.

**Wire form v1 (0.14)** [PROPOSED] (D36 D12, the S2b-2 gateway leg; SEAM-08 owner reviews the field
representation). `schemas/rpc/md-lb-adapter.v1.proto`, package `nvstx.md.lb.v1`, holds the logical messages of
`LookupCredential` (`LookupCredentialRequest`, `CredentialAnswer`, `CredentialRestriction`), `ReadPolicyState`
(`ReadPolicyStateRequest`, `PolicyStateAnswer`, `GuardAnswer`) and `ResolveRead` (`ResolveReadRequest`,
`LbVerifiedContext`, `LbReadPlan`, `PageSummary`, `CandidateHolder`, `InstanceRef`). SEAM-08's `meta.proto` wraps
them and assigns the C2 method IDs (SEAM-08 §3.20). The other closed-set operations are added to the same file in
their own slices, additively, and field numbers are never reused.

The code is `nv-stx-metadata::lb_adapter::wire`: the prost mirrors in `wire::pb`, and `encode_*`/`decode_*` per
message. The golden fixtures are `schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex`, laid by the independent
reference `tools/fixture-ref/md_lb_adapter.py`; the test is `tests/ct_md_65_lb_adapter_wire.rs`.

Field rules (every violation is refused before any read, as the operation's fixed-shape refusal; its C2 status is
SEAM-08's):

- **IDs and generations.** An ID is exactly 16 bytes and never all zero (§3.6.11 R1). A generation is a u64 ≥ 1
  (SEAM-02 INV-DM-22).
- **One owner encoding.** A SEAM-02 type with a DM-CBE form crosses as exactly those bytes, consumed whole with no
  trailing byte (SEAM-02 §3.16). This applies to `CredentialRef`, `NamespaceScope`, `PolicyGuardKey`,
  `PolicyGuardSet` (pairs sorted by their bytes), `PublicVersionSelector`, `ByteRange`, `BucketContext`, (0.22)
  `PublicVersionId` and (0.25) `Selection<ProviderRef>`.
- **`InstanceRef`** has no DM-CBE form. It is a message wire-identical to SEAM-08's `nvstx.rpc.v1.InstanceRef`
  (`instance_id` 1, `generation` 2), mirrored rather than imported, so `nv-stx-metadata` gets no `nv-stx-rpc` edge.
  The two keep exactly these fields and numbers.
- **Codes.** `VersionKind` crosses as 1 `Object` / 2 `DeleteMarker`, and `ReleaseState` with its §3.6.7 codes 1..=6.
  `GuardAnswer.state` is 1 present / 2 absent, with a generation ≥ 1 exactly when present and 0 exactly when absent.
  A code of 0, or any code not listed, is refused and never read as a default.
- **Presence.** "Absent" is explicit presence: an unset `optional` field or message field, never a sentinel value.
- **Bounds and checks.** A decode runs the operation's existing shape checks (`check_shape`; for
  `PolicyStateAnswer`, `check_against` its request; for `CredentialAnswer`, `check_namespace` against the
  endpoint's). It also applies `LbReadPlan.etag` ≤ 64 bytes (§3.6.11 R3). An encoder runs the same checks first.
  (0.32) [PROPOSED] Owed (lane nv-stx with nv-stx5, SEAM-03 owners; #701 residual): the lb adapter decoder's shape
  checks run before the namespace check, so an answer that is both foreign-namespace and malformed is refused as 503,
  not the unknown-key 403. Only a storage peer that bypasses this seam's encoder can produce it. The fix is a typed
  decode-refusal discriminator, with the namespace checked before the shape. It lands before nv-stx-lb runs against a
  non-bed CP-019, and at the latest by the M0 freeze. nv-stx-lb then replaces its string match with it.
- **Unknown fields** are ignored (proto3), never echoed, and carry no meaning in v1.
- **Secret.** `CredentialAnswer.k_signing` is exactly 32 bytes and secret. It travels only on the SEAM-08 C2 channel
  (mutually authenticated or local IPC), is never logged (`Debug` redacted on both the type and its prost mirror),
  and the codec wipes every buffer it owns. The transport's frame buffers are SEAM-08's to wipe.
- **Bucket policy (0.16, D13).** `PolicyStateAnswer` field 3 is `BucketPolicyState { uint64 generation = 1;
  optional bytes document = 2; }`: `generation` ≥ 1, `document` 1..=20,480 bytes when present. The policy document is
  never logged or rendered (`Debug` shows its length only, on the type and its prost mirror). The field is additive: a
  decoder without it ignores it, and a v1 decoder with it refuses an answer whose `bucket_context` and
  `bucket_policy` are not present together.
- **Owners (0.18)** [PROPOSED] (lane nv-stx7's SEAM-14 owner-only evaluator, D13, and the XO's OD-AUZ-30 ruling of
  3 November 2026: with no authorization provider, only the bucket owner acts on a bucket and only the namespace
  owner acts at namespace scope, such as `s3:CreateBucket`). Both are additive `optional bytes` fields holding a
  16-byte non-zero SEAM-02 `PrincipalId`; zero or any other length is refused at decode.
  - Field 4 `bucket_owner` is present exactly when `bucket_context` is. It is the answered bucket's `owner_principal`,
    which the catalog entry `0x02` and the BucketRecord `0x03` must agree on (§3.6.11 R14, `assemble_bucket`). It is
    fenced by `BucketPolicy(bucket)`: a commit that changes `owner_principal` rewrites `0x02` and `0x03` and bumps
    `BucketPolicy(bucket)` on all S stripes in the same transaction. No v1 write path changes an owner (CreateBucket
    sets it and no ownership transfer exists), so the rule binds the first writer that adds one.
  - Field 5 `namespace_owner` is the tenant root principal of the endpoint's namespace at the read timestamp (SEAM-14
    §3.3 `TenantRecord.root_principal`, lane nv-stx7's #539). The read never leaves the namespace domain (SEAM-14
    §3.12): it is served from a namespace-local mirror of that value, written by the §3.13 two-step fenced pattern, and
    fenced by `TenantMirror(ns)`, which a tenant-root change bumps in every namespace of the tenant. nv-stx-lb caches it
    under `TenantMirror(ns)`. Absent means no value is held, and nv-stx-lb then denies every namespace-scope action
    (fail closed); an owner is never inferred. Until SEAM-14 defines the mirror record, it comes from the sealed
    fixture (skeleton item (d), OD-MD-29).
  - A decoder without these fields ignores them; a v1 decoder with them refuses `bucket_owner` without
    `bucket_context`, `bucket_context` without `bucket_owner`, and a malformed ID in either field.
- **Namespace authority view (0.25)** [PROPOSED] (Q1; XO order of 4 November 2026; owner ruling of lane nv-stx, names
  and types agreed by lane nv-stx8, field 9 by the XO, lane nv-stx8 and lane nv-stx7's K-CAP ruling; OD-MD-36).
  `PolicyStateAnswer` field 6 is `NamespaceAuthorityView namespace_authority = 6`, **required in every answer**: an
  answer without it is refused at decode (the adapter's own check makes it `MD_VALUE_MALFORMED`). Each field is named
  after the SEAM-08 `EnvelopeScope` field (or SEAM-14 input) that nv-stx-lb copies it into:

  | # | Field | Wire type | Rule (every violation refused, never read as a default) |
  |---|---|---|---|
  | 1 | `profile_id` | bytes | SEAM-02 `NamespaceProfileId` (0x000D), exactly 16 bytes, not all zero |
  | 2 | `profile_version` | uint64 | SEAM-02 `ProfileVersion`, ≥ 1 |
  | 3 | `trust_class` | uint32 | SEAM-02 `TrustClass` code: only 0x0001 `TrustedInfrastructure` is accepted. 0x0002 `ConfidentialNamespace` decodes as a class but is refused, because a baseline broker rejects it (§3.6.1 [ARCH]; SEAM-02 INV-DM-11); 0 and every other code are refused |
  | 4 | `policy_generation` | uint64 | ≥ 1; equals every `NsPolicy` stripe the answer carries as `Present` |
  | 5 | `namespace_epoch` | uint64 | SEAM-02 `NamespaceEpoch`, ≥ 1 |
  | 6 | `storage_format_version` | uint32 | 1..=65535 (nv-stx-lb copies it with `u16::try_from`) |
  | 7 | `authz_selection` | bytes | exactly the SEAM-02 DM-CBE of a `Selection<ProviderRef>` (§3.16, 0.10): 2 bytes `0x0001` (none) or 66 bytes `0x0002` + `ProviderRef`, decoded strictly by `nv-stx-types` and consumed whole; any other length, code, a zero ID or a trailing byte is refused. nv-stx-lb hands these bytes unchanged to SEAM-14 `choose_evaluator` |
  | 8 | `read_audit` | enum `ReadAudit` | 1 `READ_AUDIT_NOT_REQUIRED`, 2 `READ_AUDIT_REQUIRED`; 0 `READ_AUDIT_UNSPECIFIED` is refused (fail closed: never "not required"), and so is any other value. The policy's owner is SEAM-18 OD-TEL-05 (namespace audit policy) |
  | 9 | `storage_provider_profile_generation` | uint64 | ≥ 1: the namespace's ProviderProfile `0x09` generation for `ServiceRole::Storage` (`0x09` is keyed `service_role:u16`, §3.4.4; the publication guard is `ProviderProfile { role, expected }`, §3.8). The role is fixed by the field's definition, so nv-stx-lb never chooses one. It is SEAM-02 `ProviderProfileGeneration`, which the lb kernel's `CapabilityBinding` needs when it issues the capability (SEAM-14 0.12 §3.15). Another role's generation, if a later C2 consumer needs one, is a separate field, never this one |

  The answer rule (`check_against`): the view must be present and pass the field rules, and every requested
  `NsPolicy{stripe}` answered `Present(g)`, for any stripe 0..15 and not only stripe 0, must have `g ==
  policy_generation`. All S stripes of a scope take one generation in one transaction (§3.8), so one snapshot cannot
  disagree; a mismatch is malformed state (`MD_VALUE_MALFORMED` at the adapter, a refused answer at nv-stx-lb), never
  "the newer of the two". A request that names no `NsPolicy` key accepts any valid generation. **Only
  `policy_generation` is read at the snapshot**: until OD-MD-36's exits land, the other eight fields are static
  stand-in configuration, not snapshot reads. The view carries no namespace state: a stand-in implies `Active`.
  **nv-stx-lb's side** (lane nv-stx8's SEAM-08 text, recorded here): it refuses a GET with 503 when the view is
  absent or `read_audit` is 0 (both arrive only as a refused answer, which it already fails closed), and it refuses a
  `ConfidentialNamespace` view with `ProfileNotImplemented` before `mint_request_context`. The view is about 140 bytes,
  well inside SEAM-08's `MAX_POLICY_STATE_ANSWER` (32,768).
- **`LbReadPlan` content fields (0.22)** [PROPOSED] (D36 D12 part 4b: the version fields lane nv-stx8's P5-3d GET path
  renders). Fields 12-15 are additive, and a decoder without them ignores them.
  - Field 12 `public_version` is `optional bytes` holding the SEAM-02 `PublicVersionId` DM-CBE, consumed whole. Absent
    is the null version. An explicit DM-CBE `Null` is refused, so the null version has one spelling (SEAM-02
    INV-DM-42).
  - Field 13 `last_modified_ms` is the version's commit time in milliseconds since the Unix epoch, ≥ 1 (0 is refused),
    for both kinds.
  - Field 14 `content_type` is at most 1,024 bytes, as stored (§3.6.11 R3). Empty means absent.
  - Field 15 `user_metadata` is a repeated `UserMetadataEntry { bytes name = 1; bytes value = 2; }`, as stored and in
    the stored order. Each name is 1..=2,048 bytes, and the names plus values total at most 2,048 bytes (R3, 0.22). A
    name is never empty, so one answer holds at most 2,048 entries and empty entries cannot grow it past every byte
    bound.
  - **The plan token and the delete-marker field set.** An `Object` carries a plan token of 1..=`READ_PLAN_TOKEN_MAX`
    bytes. A `DeleteMarker` keeps `public_version` and `last_modified_ms` (S3 renders them with
    `x-amz-delete-marker`) and carries an empty plan token, no pages, `logical_length` 0, an empty etag, no
    `content_type` and no `user_metadata`; the LB never dispatches a read for it. `LbReadPlan::check_shape` enforces
    both, so the encoder and the decoder do.
  - **META-1 fit.** The largest valid `LbReadPlan` encodes to 13,872 bytes, within the 16,384-byte META-1 response
    bound of SEAM-08 §3.20 (`crates/nv-stx-metadata/tests/ct_md_65_lb_read_plan_size.rs`). The test builds every field
    at its bound with every varint at its maximum, counts the protobuf framing per field, and pairs the fit with the
    encoder refusing one entry more and an empty name. The dominant term is the user metadata: 2,048 one-byte names
    with empty values, 10,240 bytes on the wire.
- **Principal facts (0.32)** [PROPOSED] (XO registration of 0.32 and ruling (i), 5 November 2026; §3.16 rule row
  "The principal's facts"). `CredentialAnswer` gains three fields, all **required**; the encoder always writes all
  three:
  - Field 7 `principal_kind` is `bytes`: exactly the SEAM-02 DM-CBE of `PrincipalKind`, a u16 `0x0001`..`0x0005`
    (`LocalUser`, `ServiceAccount`, `MappedExternal`, `ServiceIdentity`, `NodeMaintenance`), consumed whole.
  - Field 8 `principal_home` is `bytes`: exactly the SEAM-02 DM-CBE of `PrincipalHome`, u16 `0x0001` (System, 2
    bytes) or u16 `0x0002` followed by a 16-byte non-zero `TenantId` (18 bytes), consumed whole.
  - Field 9 `membership` is `uint32`: 1 `Active`, 2 `Inactive`.

  An absent or empty field 7 or 8, an unknown code, a trailing byte and a tenant home with an all-zero `TenantId`
  are refused at decode. Field 9 absent (proto3 reads it as 0), 0 and every value other than 1 and 2 are refused,
  so "missing" is never read as `Active`. A decoder without these fields ignores them (proto3); a v1 decoder with
  them refuses an answer from an older encoder, which is correct pre-M0 because nv-stx-storage and nv-stx-lb ship
  together and the lb needs the facts. The three fields add at most 26 bytes to an answer (4 + 20 + 2); SEAM-08
  0.15 records the new largest valid answer against its unchanged 16,384-byte carriage bound.

**Single-node skeleton subset (0.14)** [PROPOSED] (D36 S2b-2; XO ruling of 3 November 2026; OD-MD-29). The CP-019
adapter server of the walking skeleton serves `LookupCredential`, `ReadPolicyState` and `ResolveRead` only, with
these limits:

- **(a) ResolveRead** answers only for:
  - a version whose manifest is exactly one inline page: ManifestPage `0x20` page 0, flags 0, no child pages
    (§3.6.11 R12);
  - a version whose manifest has more than one page, with page-0 hints only: no candidates, confidence 0, and the
    real `page_count` sealed (OD-MD-29, 1.0 clarification; item (f));
  - a delete marker (no pages).

  Any other read plan (an external-page manifest, or a `PageWindow` over a multi-page one) is refused with SEAM-20 `ERR_FEATURE_DISABLED`
  (`unsupported_feature`). It is never answered with a partial plan, and the LB never falls back to a guess.
- **(b) LookupCredential's record lookup** (0.21; the XO's Q1 (b) ruling of 3 November 2026, C3) reads the real
  S3Credential `0x08` record (§3.6.11 R17) in one read-only snapshot of the adapter's `PolicyStateStore`
  (`TikvAuthority`), keyed by `S3CredentialKey` under the endpoint's `(tenant, namespace)` and decoded with the §3.5
  owner check. It hands that one record to SEAM-14's `RecordCredentialAuthority`, which alone opens the sealed secret
  and derives the key. Before 0.21 the record came from a sealed test-doubles fixture; the fixture now hands out only
  real encoded `0x08`/`0x45` rows for a test store.
- **(c) Acceptance-rule ports** (0.15; XO ruling of 3 November 2026 on B2-B5; OD-MD-29). The §3.16 acceptance rule
  needs two facts that have no record codec yet:
  - `EndpointDirectory::namespace_of(endpoint, generation)` gives the endpoint's `(tenant, namespace)` only at its
    current generation (SEAM-12 EndpointRecord `0x19`). It is `None` otherwise.
  - `ServiceAssignments::is_assigned(peer, scope)` says whether the LB member holds a current assignment
    (SEAM-11 ServiceAssignment `0x0E`).

  Both are CP-019 ports (`nv-stx-cp-019-tikv-metadata::lb_adapter`). In the skeleton their implementations are the
  sealed test-doubles fixture and, since 0.21, the bed-only source of item (e); the same holds for the
  `cp019-token-root` and `s3-credential-seal` ring keys (SEAM-13 §3.19). Neither is reachable from a release build.

  `LookupCredential` runs, in order:
  1. it decodes the request, refusing it with `ERR_MALFORMED_MESSAGE` before any lookup;
  2. it requires the authenticated peer's role to be `Lb`;
  3. it resolves the endpoint;
  4. it checks the assignment;
  5. (0.31) it checks that the `s3-credential-seal` ring is held for the endpoint's scope (SEAM-14
     `SecretOpener::holds_ring`, SEAM-14 0.28 §3.8 "The host checks step 3a before its read"), and if not answers
     `AUZ_DEPENDENCY_UNAVAILABLE` with no snapshot opened;
  6. (0.21) only then does it read the `0x08` record, and only for an access key in the record form (`NX` + 18 base32;
     any other key names no record, is not read, and is answered as unknown);
  7. SEAM-14 `RecordCredentialAuthority::derive` derives the key from that record.

  A non-LB peer, an unknown endpoint, a stale endpoint generation and an unassigned member all get the same
  `AUZ_SERVICE_NOT_ASSIGNED`, before any read. (0.31) With no ring held, every access key, whether active, revoked,
  unknown, foreign or malformed, gets the same `AUZ_DEPENDENCY_UNAVAILABLE`, before any read: the condition does not
  depend on the key (SEAM-14 0.28 §3.8 placement rule, "Key-independent conditions"). The adapter writes one
  `tracing::warn!` (endpoint and reason only) per transition into the no-ring state, never one per request. A foreign
  and a non-existent access key get the same `AUZ_CREDENTIAL_UNKNOWN` (CT-MD-60 unit half); a `Revoked`, `Disabled` or
  `Expired` record gets `AUZ_CREDENTIAL_REVOKED`. (0.21) A failed snapshot keeps the store's failure class
  (`MD_QUORUM_UNAVAILABLE`, …), never "unknown".

  (0.31) [PROPOSED] **A fault confined to one record answers as an unknown key.** A stored `0x08` value that is
  malformed (`MD_VALUE_MALFORMED`) or foreign-owned (`MD_OWNERSHIP_MISMATCH`) is answered exactly as an access key with
  no record, `AUZ_CREDENTIAL_UNKNOWN`, and the record is never used. It replaces 0.21's "fails closed with
  `AUZ_DEPENDENCY_UNAVAILABLE`". Only an existing key can have such a record, so a 503 would be an existence oracle
  for as long as the fault lasts (SEAM-14 0.28 §3.8 "A fault confined to one record answers exactly like an unknown
  key", site 2, the principle lane nv-stx agreed as SEAM-03 owner on 5 November 2026). The SEAM-14 AEAD failure under a
  held ring (`AuthError::SealIntegrity`, site 1) gets the same answer, through `derive`. Three conditions hold:
  - **By cause, never by count.** The refusal is classified by what failed (a record the adapter cannot use), never
    by how often: no switch to a 503 after N faults.
  - **A typed internal reason.** CP-019 keeps the reason (`malformed`, `foreign_owner` or, through `derive`, `aead`)
    internally and passes it only to the alarm. It never reaches the answer, the wire or the lb.
  - **Nothing cached.** The adapter caches the fault neither positively nor negatively, so a repaired record serves on
    the next request.

  The operator alarm is SEAM-14 0.28 §3.8 "The integrity alarm". Until SEAM-18 registers its kind and counter, it is
  CP-019's interim `tracing::error!`, deduplicated per record in a 1,024-entry set that never blocks the answer. It
  carries the reason, the tenant and namespace IDs and, only for a record that decoded, its `credential_id` and
  generation, and never the access key ID, the secret or the sealed bytes.

  (0.21) **Ports and dispatch.** The adapter's ports are bound once at construction (`AdapterPorts`: endpoints,
  assignments, store, guard stand-ins, secret opener, clock; (0.22) the `cp019-token-root` ring, the holder directory
  and the cluster `authority_id`). The adapter holds one long-lived `TokenSealer`, so its §3.10 seal counters count
  every token it seals. `LbAdapter::serve_meta(peer, method, body)` dispatches one C2 META request (SEAM-08 §3.20 method
  IDs): 4 → `LookupCredential`, 8 → `ReadPolicyState`, (0.22) 1 → `ResolveRead`. The other C2 methods (2, 3, 6, 7, 9)
  are refused with `ERR_FEATURE_DISABLED` before any read (option (a) of OD-MD-29). Reserved ID 5 and any other ID are
  SEAM-08's `METHOD_UNSUPPORTED`, which carries no SEAM-20 code. nv-stx-storage wires its C2 side to `serve_meta`.

  (0.32) [PROPOSED] **The principal's facts, the step after `derive`.** `LookupCredential`'s step list above gains
  one step, after SEAM-14's `derive` and before the answer is encoded (it carries no number here, so the list is
  never renumbered):
  - CP-019 asks `GuardStandIns::principal_facts(scope, principal)` for the derived credential's principal under the
    endpoint's own `scope` (never a caller-named scope or ID; INV-MD-02). The answer is `PrincipalFacts { kind, home,
    membership }`, all three from one (namespace, principal) row of the principal-mirror stand-in that OD-MD-29 item
    (3) already names, so they are always the **endpoint's** namespace mirror and never the administrative `0x04`
    Principal record.
  - No facts gives exactly the unknown-key refusal (`AUZ_CREDENTIAL_UNKNOWN`, the same code path and bytes as a
    record-form key with no `0x08` record). The derived key is dropped and wiped (it lives in `Zeroizing` and the
    answer's `SigningKey`). Nothing alarms: a missing mirror is a state (the principal is not, or no longer,
    mirrored in this namespace), not corruption, and it is logged at `debug` with the endpoint only.
  - A row with `membership = Inactive` is copied into the answer and never refused here (§3.16 rule row
    "The principal's facts").
  - A row whose home is `PrincipalHome::Tenant(t)` with `t` other than the endpoint's tenant is answered exactly as
    no facts (`AUZ_CREDENTIAL_UNKNOWN`, the same code, `Display` and `Debug` as a key with no `0x08` record). Unlike
    no facts it is corruption (a namespace's mirror never homes a principal in another tenant, SEAM-02 INV-DM-30), so
    it logs a `warn` alarm naming the endpoint only, never the key, the principal or either tenant (post-gate delta,
    6 November 2026; defence in depth beside the kernel's own INV-DM-30 check). A `System` home and the endpoint's
    own tenant pass through unchanged.
  - Because `derive` runs first, a revoked, disabled or expired key keeps `AUZ_CREDENTIAL_REVOKED` whatever its
    facts (check 3 before check 4). The absence answer (no facts, or a foreign home) costs one `derive` that a key
    with no record does not. Both paths read the `0x08` record, so the record read is not the difference: the
    difference is `derive`'s cryptography (the AES-GCM open of the sealed secret and the SigV4 HMAC chain), which a
    key with no record never reaches. That timing difference is accepted: S3 already tells an existing key from an
    unknown one (`SignatureDoesNotMatch` versus `InvalidAccessKeyId`), and it stays within the endpoint's one
    namespace (post-gate delta, 6 November 2026).
  - On the product path (`NoStandIns`) no facts are held, so every key answers as unknown until OD-MD-24's mirror
    records and SEAM-14's `0x42` body exist. This is uniform across keys, so it is no existence oracle; it is the
    skeleton's limit, the same as for every other OD-MD-29 stand-in.
  - The sealed fixture (`FixtureParts.principal_facts`) and the bed source (item (e)) serve the facts. The fixture
    refuses a (namespace, principal) listed twice, facts with no principal-mirror generation for the same
    (namespace, principal) (the mirror generation is the guard that fences them), and a tenant home of another
    tenant than the row's namespace (INV-DM-30, a configuration check; the adapter refuses such a row again at
    lookup, as above).
- **(d) ReadPolicyState** (0.17; D36 D12 part 3b; XO ruling of 3 November 2026; OD-MD-29, OD-MD-30). CP-019's
  `LbAdapter::read_policy_state` runs, in order:
  1. it decodes the request, refusing it with `ERR_MALFORMED_MESSAGE` before any read (an `NsPolicy` stripe ≥ 16 too);
  2. it applies the acceptance rule of item (c) (Lb role, endpoint at its current generation, assignment), with the same
     uniform `AUZ_SERVICE_NOT_ASSIGNED`;
  3. it refuses a request naming a `Folder` key with `ERR_FEATURE_DISABLED` (FolderSecurity `0x40` has no body yet;
     OD-MD-29), before any read;
  4. it opens **one read-only snapshot** at one timestamp and reads, with keys built by `nv-stx-metadata`'s typed
     builders under the endpoint's `(tenant, namespace)` (`encode_in`; OD-MD-30), every value passing the §3.5 owner
     check (INV-MD-05):
     - `NsPolicy{stripe}`: the namespace PolicyStripe at that stripe;
     - `BucketPolicy{bucket}`: the bucket PolicyStripe at stripe 0 (all S stripes carry one generation, §3.8);
     - `Credential{c}`: S3CredentialById `0x45`, then (0.21) the `0x08` record of that access key at the same snapshot
       timestamp, whose `credential_id` must be `c`; its `credential_generation` answers. R18 writes `0x45` and
       `0x08` together, so a `0x45` row whose `0x08` is absent, or names another credential, is malformed state
       (`MD_VALUE_MALFORMED`), never another credential's generation;
     - `PrincipalMirror{p}` and `TenantMirror`: the generations from the sealed fixture (OD-MD-29; OD-MD-24's mirror
       records have no key or body yet);
     - a named bucket: BucketNameCatalog `0x02` by name, absent ⇒ the concealed `(None, None)`; present ⇒ BucketRecord
       `0x03` (absent ⇒ `MD_VALUE_MALFORMED`), `assemble_bucket` (§3.6.1), the bucket stripe 0 equal to
       `bucket_policy_generation` (else `MD_VALUE_MALFORMED`), and PolicyDocument `0x06` (absent ⇒ `document: None`);
       the answered bucket's `bucket_owner` is the `owner_principal` `assemble_bucket` checked (0.18);
     - `namespace_owner` (0.18), in every answer: from the sealed fixture, looked up by the endpoint's own
       `NamespaceScope` after the acceptance rule and never by a caller-named ID (OD-MD-29, until SEAM-14's
       `TenantRecord.root_principal` and its namespace mirror exist); no value ⇒ the field is absent;
     - (0.25) `NsPolicy{0}`, the namespace PolicyStripe at stripe 0, **on every call**, in the same snapshot and read
       once: it fills `namespace_authority.policy_generation`, and a request that names `NsPolicy{0}` is answered from
       that one read. It is never added to `guards` (the answer check refuses an unrequested key). Stripe 0 is a
       structural key: absent ⇒ `MD_VALUE_MALFORMED`, logged at error level with the endpoint and code only;
     - (0.25) the other eight fields of `namespace_authority` come from the `GuardStandIns::namespace_authority(&
       NamespaceScope)` stand-in, looked up by the endpoint's own scope after the acceptance rule, never by a
       caller-named ID (INV-MD-02). It is static configuration, not a snapshot read (OD-MD-36). Only the sealed
       test-doubles fixture and the bed source of item (e) serve it. The product path (a build with neither
       `test-doubles` nor `bed-config-source`; CP-019's `NoStandIns`) serves no value, so `ReadPolicyState` refuses
       there with `MD_VALUE_MALFORMED` before the snapshot opens, and never answers stand-in values (lane nv-stx8's
       condition C1). [PROPOSED] (#1837, #1848 and #1879, S1.23 P6/P11; OD-MD-36 C3) As built, the product path's
       source is CP-019's `ProductStandIns` (`providers/cp-019-tikv-metadata/src/catalog.rs`): either `None` (no
       `[metadata] catalog`, or one that failed to load: every port empty, exactly what `NoStandIns` serves, so the
       refusal above stands) or one root-signed catalog at a generation not below its floor, whose rows answer
       `namespace_authority`, the mirrors, the namespace owner, the endpoint directory, the assignments and the
       holders. There is no third source and no fallback, and a partly served catalog never exists. nv-stx-storage
       loads it once at start (§3.18). The same refusal answers a namespace the stand-in does not list, never a default. A view the
       answer check refuses (a `ConfidentialNamespace` trust class, a stripe that disagrees) is `MD_VALUE_MALFORMED`;
  5. it answers each distinct requested key once, runs `check_against` on its own answer, and encodes it (a failure
     is `ERR_INTERNAL`). Missing records split two ways (lane nv-stx's owner ruling, 3 November 2026, revising this
     section's 0.7 "exists by construction" rule for the adapter):
     - **(i)** a requested key that names a caller-chosen ID with no record in the namespace (`BucketPolicy{bucket}`,
       `Credential{c}` with no `0x45` row, `PrincipalMirror{p}`) is one uniform
       concealed refusal, **`MD_GUARD_KEY_UNKNOWN`** (`stale_generation`, retry `refresh`: (0.32) nv-stx-lb re-reads
       `ReadPolicyState` once, per §6's `MD_GUARD_KEY_UNKNOWN` row; SEAM-14 §3.8 states the LB side,
       SEAM-14 0.27, pending). It is the same for a foreign, a deleted and an invented
       ID, so it reveals nothing, and it is logged at `debug` at most: an ordinary race (a credential deleted between
       `LookupCredential` and this read) is not corruption;
     - **(ii)** a present record that fails decode or the §3.5 owner check stays `MD_VALUE_MALFORMED` /
       `MD_OWNERSHIP_MISMATCH` at error level, and so does a structural key with no record (`NsPolicy` stripes and
       `TenantMirror` exist with the namespace and name no caller-chosen ID), which `check_against` refuses.

     The `0x08` generation must belong to the credential the key names (0.21: the record's `credential_id` equals the
     key's, read at the same timestamp), so a stale `0x45` row never answers with another credential's generation.

  A TiKV failure is mapped as §3.7a maps it (`MD_QUORUM_UNAVAILABLE`, …), never an answer. No write, lock or commit is
  reachable from this path. An integrity failure logs one `tracing::error!` with the endpoint and the code only.
- **(e) The bed-only source** (0.21; the XO's Q1 (b) ruling of 3 November 2026, conditions C1-C5; OD-MD-29). For the
  development bed, CP-019's `bed_source::BedConfigSource` answers the ports that have no record or API yet from one
  JSON file (`nv-stx.bed-metadata-source.v1`, ≤ 64 KiB, unknown keys refused):
  - the endpoint directory and the lb assignments (items (c));
  - the principal and tenant mirrors and the namespace owner (item (d));
  - (0.25) the namespace authority stand-in of item (d) (OD-MD-36): a `namespace_authority` object inside each
    `namespaces[]` row, with all eight fields explicit (`profile_id`, `profile_version`, `trust_class`,
    `namespace_epoch`, `storage_format_version`, `authz_selection` as the lowercase hex of the exact DM-CBE bytes,
    `read_audit`, `storage_provider_profile_generation`), checked at load by the Wire form v1 rules. A missing field
    or object is a load error, never a code default: in particular `read_audit: "not-required"` must be written
    (lane nv-stx8's condition C3), and `trust_class: "confidential-namespace"` refuses the file (INV-DM-11);
  - the namespace default bucket profile, explicit `none` only (SEAM-07 OD-S3-28 (a));
  - the `cp019-token-root` and `s3-credential-seal` ring members, as paths to key files (0600, owned by the process's
    uid, not symlinks; the 32-byte key as 64 lowercase hex characters, because an SSM parameter is text) that the
    operator fills by SSM parameter name; the JSON never holds key bytes (C5);
  - the cluster's `authority_id`.

  Its `BedHostClock` (the host wall clock) stands in for SEAM-06 trusted time, which has no implementation yet.
  - **Compile-time gate (C1).** The source exists only in a build with CP-019's `bed-config-source` feature. That
    feature is in neither `default` nor `generic`, and no other feature enables it: a manifest test and a cfg-switched
    `compile_fail` doctest prove both halves.
  - **Runtime gate (C2).** `BedConfigSource::load` takes a `DevTrustDomain`, which is made only from SEAM-13
    `names::VerifiedLeaf`s (chains verified to the node's trust bundle; (0.26) in nv-stx-storage's host the service
    leaf to `identity.files.trust_bundle` and the meta-plane leaf to `metadata_trust_bundle`, never crossed), never
    from a configuration string. A `prod`
    leaf, leaves of two domains, or a domain outside the §3.12 ABNF (`dev-` + 1..=16 `[a-z0-9]`) refuses, so a
    non-dev node never starts it.
  - **Real where C3 requires.** The S3 credential is never in the file: it is the real `0x08` record, written by the
    bed seed tool (`examples/bed-seed-credential`: `0x08` + `0x45` in one TiKV transaction, each insert-if-absent,
    the coupling checked first) and read by item (b). Object publication stays real TiKV.
  - (0.27, Q9, bed-only) **The seeds' write sets.** [PROPOSED] (the SEAM-03 owner's Q9 rulings, 5 November 2026)
    - `bed-seed-credential` writes `0x08` + `0x45` **and, in the same transaction, the namespace's `S` NsPolicy
      PolicyStripes `0x05`** (§3.8 (b1): written with the namespace, at generation 1). `bed-seed-bucket` writes
      BucketNameCatalog `0x02`, BucketRecord `0x03` (the explicit `none` encryption profile with its
      `security_domain`, explicit `none` compression and deduplication), the bucket's `S` PolicyStripes `0x05` and
      the no-statement PolicyDocument `0x06`, all at generation 1, and nothing else: no `0xC1`/`0xC2` (neither has a
      body schema) and no mirror, membership or other record for the bucket's owner.
    - `S` is the namespace's `policy_stripes` (§3.6; the bed's is the default 16). Limit: `S` is passed in, not read
      from `policy_stripes`, until OD-MD-36 exits (no record carries it before the NamespaceDescriptor), so both tools
      take `S` and check the stored stripes against it. Only `S = 16` loads (CP-019 `PolicyStripes::new` refuses any
      other value): the product's stripe selection (`stripe_from_digest`, §3.8 "Stripe selection") is `mod 16`,
      so a namespace of another `S` would guard publications on stripes it does not have, until that function takes
      `S`.
    - One symmetric rule over the namespace's stripes, in both tools: all `S` stored, at one `policy_generation`, is a
      no-op for the credential seed and a seeded namespace for the bucket seed; none stored makes the credential seed
      write all `S` in its one transaction and the bucket seed refuse; any other set (stripe 0 without another
      stripe, another stripe without stripe 0, a stripe beyond `S`, or stripes at two generations, never "newer
      wins") is `MD_VALUE_MALFORMED`, refused before any write. The bucket seed also refuses a name outside SEAM-02
      §3.3 `BucketName` itself (`MD_VALUE_MALFORMED`, before any read), not only in the tool.
    - The stripe value is the v1 `PolicyStripe` body through its own encoder. §3.8's "`{namespace_epoch,
      policy_generation}`" has no `namespace_epoch` field in `publication.v1.proto` (only `policy_generation`); the
      body is unchanged and whether it gains the field is OD-MD-37. Until then every reader treats a v1 stripe as
      epoch-unbound.
    - The credential seed writes the credential principal's OD-MD-24 mirror row insert-if-absent at generation 1 (LocalUser, homed in the credential's tenant, active; #993); the stand-in answers only a principal with no row.
  - Evidence from a build with the feature is bed-only and never counts for T1-100 or a DoD row (C4).
  - (0.22) The file may also list `holders[] {node, instance, instance_generation}`, the holder directory of item
    (f); each node and each instance (its `InstanceId`, whatever the generation) at most once. An absent list gives
    zero candidates and the LB falls back.
  - (0.32) **Principal facts.** Each `namespaces[].principal_mirrors[]` row also carries the principal's facts of
    item (c)'s step after `derive`, all three **required**: `kind` (`local-user`, `service-account`,
    `mapped-external`, `service-identity`, `node-maintenance`), `home` (`system` or `tenant:<the canonical TenantId
    text>`, which must be the row's own namespace tenant, INV-DM-30) and `membership` (`active` or `inactive`). The
    row's `generation` is the `PrincipalMirror` guard that fences them: whoever edits a row's facts bumps its
    `generation` in the same edit. A missing or malformed value refuses the file with a `DEP_CONFIG_INVALID` error
    that names the field and the fix, never a default. `bed-seed-credential` writes the facts of the principal it
    mints (the tenant root): `"kind": "local-user"`, `"home": "tenant:<tenant>"`, `"membership": "active"`.
    **Re-seed after 0.32:** a bed file written before 0.32 no longer loads. Either run `bed-seed-credential` again
    (it mints a fresh tenant, namespace, principal and key) or add those three keys to the tool's existing row by
    hand, with `home` naming that row's tenant.
  - (0.26, Q8) **The bed host.** nv-stx-storage hosts `LbAdapter` only in a build with its `bed-config-source`
    feature, which enables this one and is in neither storage's `default` nor `generic`. Storage reads the file path
    from SEAM-19 §3.10's `[metadata] bed_source`. It loads the file **once**, after its own leaves are verified
    (C2: `DevTrustDomain::from_verified` with both the service and the meta-plane leaf). The one loaded source,
    shared as `bed_source::SharedBedSource` (a newtype over `Arc<BedConfigSource>`), then fills every port the source
    answers: endpoints, assignments, guards, ring, holders and opener. It is a newtype because the orphan rule refuses
    SEAM-14's `SecretOpener` on a foreign `Arc`. CP-019 implements each port, and the `GuardStandIns` seal, for that
    one concrete type, never as a blanket `Arc<T>` impl, so the seal is not widened. Anything that later reads the
    stand-in, such as storage's INV-RPC-24 validation, reads this same instance through `SharedBedSource::source`,
    never a second load (OD-MD-36 rule (3)). The store is a `TikvAuthority`
    over a client built from `metadata.pd_endpoints` and §3.1's meta-plane TLS. Storage verifies
    `metadata_cert_chain` and checks `metadata_key` on its own descriptors, and the TiKV client then re-opens both
    by path. So the leaf C2 verified is not provably the one PD sees: a bed-only limit, acceptable while the files
    sit in storage's own 0600 directory and the source is development-only. Any failure fails the start closed,
    with no READY (a configuration or identity refusal is exit 78). A bed build whose configuration has no `bed_source` builds no host: it refuses META and offers no SEAM-08
    bit 15, as a product build does.
  - (0.28, D9 E2b-0; OD-MD-29 item (11)) **Pool rows** [PROPOSED] (lane nv-stx's Q1 ruling, 5 November 2026). The
    file may list `pools[] {node, mount, pool, fs_uuid, attachment}`, the registration of each XFS pool the storage
    node opens (SEAM-04 §3.2, §3.4). Every key is required, and an unknown key refuses the file.
    Since 0.29, a missing, unknown or repeated key, or a value of the wrong JSON type, is refused as a shape error.
    The error names only the parser's position (`Shape { line, column }`, `DEP_CONFIG_UNKNOWN_KEY`), never the key or
    its value. A field that parses but breaks its rule below is refused by key and rule (`DEP_CONFIG_INVALID`).
    - `node`: a `NodeId` that `holders[]` lists (the storage node map). A row naming any other node refuses the file.
    - `mount`: an absolute path in its one normalized spelling (no empty, `.` or `..` segment, no trailing `/`, not
      `/`, no NUL and, since 0.29, no other control character such as a newline or tab, ≤ 4,095 bytes). A space or a
      backslash stays legal, and a log line renders the mount escaped. This is stricter than storage's own `pools` rule, which normalizes. No two rows have
      equal or nested mounts, compared component by component (`/mnt/a` and `/mnt/ab` are siblings).
    - `pool`: a `PoolId` (`pl_…`, never zero), each at most once.
    - `fs_uuid`: lowercase canonical `8-4-4-4-12` text, never all zero, each at most once.
    - `attachment`: one of `dpu-pcie`, `dpu-hba`, `host-exported` (the SEAM-04 §3.10 names). `unknown` and any other
      value refuse the file, because the check below needs a declared class.

    There are at most 16 rows (storage's pool bound). **Single-node limit of the bed:** every row names the same node,
    and rows naming two distinct nodes refuse the file. The limit goes when E4/E5 dispatch by locator. The rows'
    cluster is `cluster`. An absent or empty `pools` means zero pools, so every existing file still loads. CP-019
    exposes the rows as `bed_source::BedPoolRow { node, mount, pool, fs_uuid, attachment }` (`attachment` is SEAM-04's
    `nv_stx_format::desc::AttachmentClass`, through CP-019's existing `nv-stx-format` edge) through `pools()`, in file
    order, and `pool_node()`, the one node the rows name or `None` when there are none. Each refusal names the key and
    the rule, never a value. D9 E2b-0 only parses and validates the rows; the check below is D9 E2b's code.

    **Attachment rule** (lane nv-stx's Q1 and Q2 rulings, 5 November 2026). nv-stx-storage enforces it in D9 E2b,
    because CP-019 cannot depend on CP-014. The row's declared attachment is the registration value. Storage checks it
    against the class CP-014's `discover_host` observes for the row's mount, and never adopts the observed value in
    its place:
    - `attachment-differs`: the observed class is known and differs from the row. The pool is not opened.
    - `attachment-unknown`: the mount is observed, but its class is `unknown` (for example NVMe-oF that udev cannot
      classify). The row alone is used and one warn line is logged. This is the bed's stated limit, and it is not
      fail-closed: the pool still opens only through the full SEAM-04 §3.4 identity check, with the fs UUID from udev
      as the independent oracle. **Bound:** a declared class that was not observed is not trusted for qualification,
      so E2b refuses a `Production` qualification for that pool, and on the bed it may open only for development
      (SEAM-04 INV-PF-42; the SEAM-04 0.13 text in E2b carries the enforcement).
    - `mount-absent`: there is no mountinfo record for the mount path. The pool is never opened (SEAM-04 INV-PF-10, the
      empty-mountpoint case).
    - `discovery-failed`: `discover_host` errors. The pool is not opened, and the role reports `NotReady{PoolsNotOpen}`.
      The next readiness pass retries, because the failure is transient and never latches.
    - Each warn line carries the kind, the mount reference and the row, never descriptor bytes.
- **(f) ResolveRead** (0.22; D36 D12 part 4b; the XO's order of 4 November 2026; selector agreed with lane nv-stx8,
  the P5-3d GET consumer; OD-MD-29, OD-MD-30, OD-MD-32). CP-019's `LbAdapter::resolve_read` runs, in order, every step
  before 6 refusing without a read:
  1. it decodes the request (`ERR_MALFORMED_MESSAGE`);
  2. it applies the acceptance rule of item (c) (Lb role, endpoint at its current generation, `ctx.scope` equal to the
     endpoint's scope, assignment), with the one uniform `AUZ_SERVICE_NOT_ASSIGNED`;
  3. it serves the `Current` selector, and `Null` only on a never-versioned bucket; `Id` is `ERR_FEATURE_DISABLED`
     (OD-MD-29; versioning is a plugin, D37). [PROPOSED] (#1705, the warp-mixed fix; XO and SEAM-07 owner, 10 November
     2026) `Null` resolves the current version only when the bucket's BucketRecord, read in the same snapshot after the
     context check and before the head, says Unversioned; a versioned or suspended bucket answers
     `ERR_FEATURE_DISABLED` before the head is read, whether or not the key exists, so the answer never says whether a
     null version exists (`lb_adapter_resolve.rs`);
  4. it screens the context guard kinds: `Folder` is `ERR_FEATURE_DISABLED` (as item (d) step 3); an administrative
     kind, `SystemMirror` or an `NsPolicy` stripe ≥ 16 is `ERR_MALFORMED_MESSAGE`;
  5. it takes trusted time from the clock port; none is `AUZ_TIME_UNTRUSTED` (SEAM-14 OD-AUZ-05; never the local wall
     clock; the bed's port is `BedHostClock`, OD-MD-29 item (8));
  6. it opens **one read-only snapshot** (keys by `encode_in`, OD-MD-30; every value through the §3.5 owner check):
     - the context: the namespace PolicyStripe 0 generation must equal `ctx.policy_generation` (all S stripes carry
       it, §3.8) and every `ctx.guards` pair its value read as item (d) reads it. A mismatch, or a caller-named guard
       with no record (`MD_GUARD_KEY_UNKNOWN`), is **`AUZ_POLICY_CHANGED`** (OD-MD-32, closed in draft: SEAM-14 §3.11
       names it for a refresh that failed; the LB re-reads policy and re-evaluates once). A structural guard with no
       value (`TenantMirror`, an `NsPolicy` stripe) is `MD_VALUE_MALFORMED`, as item (d) answers it;
     - ObjectHead `0x10`: absent, or `current` empty, is the concealed `ERR_CONCEALED_NOT_FOUND`;
     - ObjectVersion `0x11` of `current`: absent is `ERR_CONCEALED_NOT_FOUND`, the answer `TikvAuthority::resolve`
       gives (INV-MD-34: `ResolveRead` and the GET's lookup answer alike); a key of another namespace and a key that
       exists nowhere answer alike;
     - the version release row `0x81`: absent is `MD_VALUE_MALFORMED`; a non-`Released` state is answered as read at
       the same timestamp (CT-MD-64), and storage re-checks it;
     - a delete marker: `kind = DeleteMarker`, an empty plan, no pages, `logical_length` 0, empty etag, no content
       type or user metadata; `public_version` and `last_modified_ms` are answered;
     - an object: `manifest_root.page_count` must be at least 1 (0 is `MD_VALUE_MALFORMED`). For a `page_count`
       above 1, the root page is verified as below and the plan carries page-0 hints only: one `PageSummary` of the
       whole object with no candidates, confidence 0, and the token sealing the real `page_count` (OD-MD-29, 1.0
       clarification). For `page_count` 1, ManifestPage `0x20` page 0 is
       read (absent is `MD_VALUE_MALFORMED`) and verified with SEAM-04 `manifest::verify_root` against
       `manifest_root.root_digest` (R12; `AuthTagPolicy::Absent`, the manifest-authentication rule below). The page's
       tenant and namespace must be the scope's, its `manifest_id` the root's, `page_number` 0 and
       `object_logical_length` the version's, else `MD_VALUE_MALFORMED`; an assembly page is `ERR_FEATURE_DISABLED`.
       Each leaf entry's RecordDirectory `0x22` row is read, serially (the read-cost note below; absent is
       `MD_VALUE_MALFORMED`); records not `Protected` are skipped;
  7. it builds `LbReadPlan`:
     - one `PageSummary` (page 0, `logical_start` 0, `logical_len` = the length);
     - **candidates:** per placement node, `local_encoded_bytes` = the sum of `stored_length` of the page's
       `Protected` records on it; each node mapped through the **holder directory** port
       (`HolderDirectory::instance_of`, OD-MD-29 item (9)), a node with no instance skipped. An instance is its
       `InstanceId` and the generation only its fence: one instance serving two nodes at one generation is one
       candidate with the summed bytes, and a holder directory answering one `InstanceId` at two generations broke its
       contract and is `ERR_INTERNAL` (logged with the endpoint and the code only), never one generation picked
       silently. Ordered by bytes descending, ties by node ID ascending, at most 4. No candidate is never an error (a
       hint lost; the LB falls back) and gives `confidence` 0, otherwise 100;
     - **`LayoutTag` v1 is the one byte `0x01`**: layout v1, one inline manifest page, every record a kind-1
       segment-copy locator (R11);
     - `placement_generation` from the version; `ttl_ms` 30,000;
     - `public_version` = `Versioned(VersionToken::of(generation))` for a versioned version, absent for the null
       version; `last_modified_ms` = `committed_at_ns / 1,000,000` (below 1 is `ERR_INTERNAL`); `content_type` and
       `user_metadata` as stored;
     - the **token** (object only): SEAM-02 kind 8, sealed by the adapter's `TokenSealer` with the ring's `Active` key;
       header `authority` = the cluster `authority_id`, the scope, the bucket (flags bit 0), `scope_generation` =
       `ctx.endpoint_generation`, `expires_at_ms` = trusted now + `ttl_ms`, never past the §3.23 24 h lifetime;
       payload: bucket, key, generation, range, the manifest's `page_count`, `next_page` 1. A seal failure is
       `ERR_INTERNAL`;
  8. it encodes its own answer through `check_shape` (a failure is `ERR_INTERNAL`). The request's `range` is carried
     in the token unchecked: the LB answers an unsatisfiable range (S3 416) from `logical_length` (SEAM-07).

  **Manifest authentication (0.22)** [PROPOSED]. SEAM-04 §3.13 writes a page `auth_tag` only when the security domain
  requires authenticated manifests, keyed by the SEAM-15 purpose `manifest-auth` (`0x0002`, stage M1; OD-KEY-12's
  default requires it for every encrypted domain). CP-019 holds no `manifest-auth` key and has no keyed page
  verification, so the skeleton subset verifies with `AuthTagPolicy::Absent` only: a page that carries an `auth_tag`
  is refused by `verify_root` as `MD_VALUE_MALFORMED`, never accepted unverified. When a served domain requires
  authenticated manifests, the policy comes from the namespace security profile, and a page under `Required` is
  `ERR_FEATURE_DISABLED` until keyed verification lands. Until then an untagged page of such a domain would pass
  `Absent`, so serving an encrypted bucket through `ResolveRead` is blocked on keyed manifest verification (OD-MD-29;
  no M0 writer produces encrypted objects or tags).

  **Commit time (0.22)** [PROPOSED]. `last_modified_ms` is the version's `committed_at_ns` in milliseconds, and a
  stored commit time below 1 ms is `ERR_INTERNAL`. The publication rules do not yet refuse such a value on write: the
  kernel's publication writer stamps trusted time, and the matching ObjectVersion write bound lands with it (a
  follow-up; the bed's scenario fixtures write a real commit time).

  **Read cost (0.22)** [PROPOSED]. The RecordDirectory rows of the page's leaf entries are read serially, one point
  read per entry, because the `PolicySnapshot` port has only `get`. One inline page bounds them (at most 509 entries in
  at most 32 KiB, SEAM-04 §3.13). A batched read is a later change to the port, not to this contract.

  Integrity failures log the endpoint and the code only. The seal counter map is pruned of keys that can no longer
  seal when a new derived key would take it to 4,096 entries (lane nv-stx's A1 on #565).

  **The unresolved `Current` GET (#1099, B3; lane nv-stx7; co-owner nv-stx5 ACKed with conditions)** [PROPOSED].
  `ResolveRead` stays for HEAD, GetObjectTagging, DELETE and the COPY source. GET stops calling it. The lb sends an
  unresolved `ReadTarget` (empty generation; `range_spec`; `if_match`, SEAM-08 §3.10), and storage resolves `Current`
  in its admission snapshot (item (g)). nv-stx5's conditions, as merged: storage resolves exactly as `resolve` does; the
  release row and the guards are read in the same snapshot; If-Match is compared with the resolved ETag; the GET path
  has no kind-8 token and no `PageWindow`; the view fields are `None` for a delete marker.
- **(g) Storage's exec reads** (0.30; D9 E3; the bed only, CP-019 feature `bed-config-source`; XO ruling of 5 November
  2026) [PROPOSED]. CP-019's `lb_adapter::exec_reads::read_exec_facts` gives nv-stx-storage the facts its SEAM-08
  `Dispatch` admission checks (SEAM-02 §3.13 `LiveAuthority`). **It is not an LB adapter operation:** nv-stx-lb cannot
  reach it, and INV-MD-34's closed set is unchanged.
  - **The acceptance rule runs first, in nv-stx-storage.** For a namespace the session peer is not authorized for
    (SEAM-08 §3.8 row 1), nothing is read (OD-MD-30's note).
  - **One read-only snapshot** through the `PolicyStateStore` port, per `Dispatch`. Keys come only from the typed
    builders' `encode_in(&NamespaceScope)`, and values only through `authority::decode_record` (the §3.5 owner check).
  - **Namespace:** the `GuardStandIns::namespace_authority` stand-in (OD-MD-29 item (10), OD-MD-36), with
    `policy_generation` from NsPolicy stripe 0 read in the snapshot, the same rule as `ReadPolicyState` (§3.8 writes
    all S stripes in one transaction). A stand-in with no stripe 0 is `MD_VALUE_MALFORMED` (a structural key). The
    answer passes `NamespaceAuthorityView::check_shape`, so a confidential stand-in is refused, as item (d) refuses it.
    With no stand-in for the scope, the answer has no namespace, and storage refuses it as concealed.
  - **Endpoints:** the stand-in's `(EndpointId, EndpointGeneration)` rows of the asked scope
    (`GuardStandIns::endpoints_of`, OD-MD-29 item (1)), matched on the whole `(tenant, namespace)`.
  - **Bucket:** BucketRecord `0x03` by ID under the scope's key. Absent is `None`. A record naming another
    `bucket_id` is `MD_VALUE_MALFORMED`. A record whose owner stamp is another namespace's is `MD_OWNERSHIP_MISMATCH`.
    Only an `Active` record answers its `context`: a `Deleting` record keeps its context, so the state is the only
    thing that stops a token issued before the delete.
  - **Failures:** a store failure is its own class (`MD_QUORUM_UNAVAILABLE`, …). Storage refuses with authority
    unavailable, never as "not yours". Storage's log names the code only.
  - **Not answered yet, so storage fails closed:**
    - SEAM-14 §3.15 step 6's guard digest waits for the decision's carried `PolicyGuardSet`, which SEAM-08's
      `Dispatch` field and SEAM-14 0.26 bring. Storage will re-read the set's keys in the snapshot it admits from.
      (#1099 does: see "The guard re-read" below.)
    - The writer fence waits for §3.7a's `WriterLock`.
    - The SEAM-05 W1 point read of a PUT's generation (ObjectVersion at `(bucket, key, generation)`, storage's
      `version_at` since D9-3a) waits for the bed's PUT path, so every PUT is refused as authority unavailable.
  - **Real-TiKV evidence:** scenario S13 in `tikv-pd-fit`.
  - **The guard re-read and the unresolved GET (#1099, B3; lane nv-stx7; co-owner nv-stx5 ACKed)** [PROPOSED].
    Storage's held exec-view snapshot (#1079) also does the worker's live re-read of the carried `policy_guards`
    (SEAM-14 §3.15 step 6), by `ResolveRead`'s context-check rule: an NsPolicy stripe other than stripe 0 is
    `MD_VALUE_MALFORMED`, and a caller-named key with no record, or with a changed generation, is stale (SEAM-08
    `STALE_GENERATION`). This is CP-019 `exec_reads` code: a guard read alongside `read_exec_facts_held`, in the same
    snapshot. `VersionRecordView` (nv-stx-metadata) gains `etag`, `content_type` and `committed_at_ns`, `None` for a
    delete marker. The stored ObjectVersion already holds them, so `HeadConfirm` can carry them. This is an additive
    view change.
- **Server prerequisites.** The server's own prerequisites are recorded with the server slice, not settled here:
  - kind-8 token sealing (SEAM-02 §3.14);
  - ring keys (SEAM-13 §3.19);
  - the ServiceAssignment and EndpointRecord bodies (SEAM-11, SEAM-12);
  - the `PolicyGuardKey` → key mapping (§3.8).

### 3.17 ScopedCatalog facade for plugins

[ARCH] Bucket plugins use the bounded catalog facade, never raw TiKV (MVP §20 L1493); connectors get no raw queries or credentials (MKT §9 L473); generic `state.private` never permits raw disk/SQL operations (FPC §7 L152).

```rust
// nv-stx-metadata::catalog   [PROPOSED]; exposed to workers only through the SEAM-16 broker
pub trait ScopedCatalog: Send + Sync {
    async fn object_summary(&self, obj: &ObjectRef) -> Result<ObjectSummary, MdError>;   // exact authorized version
    async fn list(&self, bucket: BucketId, q: &CatalogListQuery) -> Result<CatalogPage, MdError>; // ≤ 1000, authz-filtered
    async fn snapshot_open(&self, purpose: SnapshotPurpose, max: Duration) -> Result<CatalogSnapshot, MdError>;
    async fn snapshot_scan(&self, s: &CatalogSnapshot, c: &CatalogCursor, limit: u32) -> Result<CatalogPage, MdError>;
    async fn changes(&self, from: &Frontier, classes: &[EventClass], limit: u32) -> Result<ChangeBatch, MdError>;
    async fn state_get(&self, key: &BindingKey) -> Result<Option<(u64, Bytes)>, MdError>;
    async fn state_compare_exchange(&self, key: &BindingKey, expected: Option<u64>, value: Bytes)
        -> Result<u64, MdError>;
}
```

Restrictions [PROPOSED]: the scope is the binding's `(tenant, namespace, bucket, binding, generation)`; no reverse scans, no raw ranges, no transactions, no writes except binding state (all object mutations go through `MutationProposal`, SEAM-16); every call is budgeted; snapshot leases are bounded by the job's lease; `CatalogCursor` is a SEAM-02 scoped-token envelope of `token_kind` 7 carrying the §3.10 payload with `snapshot_lease_id`. [ARCH] Namespace identity is part of every key, index and cursor and is checked in transactions, scans and recovery (MKT §4 L157).

### 3.18 Infrastructure catalog contract

```rust
// nv-stx-metadata::infra   [PROPOSED]; callers hold an InfraAuthorityToken (SEAM-13/SEAM-14)
pub trait InfraCatalog: Send + Sync {
    async fn create_tenant(&self, t: &InfraScope, req: CreateTenant /* carries a kernel-minted TenantId */) -> Result<TenantOwnership, MdError>;
    /// Insert-if-absent against NamespaceIdRegistry (live and tombstoned entries); state `Provisioning`.
    async fn insert_namespace(&self, t: &InfraScope, tenant: TenantId, id: NamespaceId /* kernel-minted */,
                              profile: ProfileRef) -> Result<(), MdError>;
    async fn set_namespace_state(&self, t: &InfraScope, ns: NsRef, to: NamespaceState, expected_gen: u64) -> Result<u64, MdError>;
    async fn advance_namespace_epoch(&self, t: &InfraScope, ns: NsRef, expected: u64) -> Result<u64, MdError>;
    /// Writes EndpointRecord 0x19, one EndpointAlias 0x04 row per alias, EndpointByNamespace 0x1A, a tombstone
    /// 0x05 for a superseded generation and RoutingGeneration 0x06 in one transaction (SEAM-12 §3.8, §3.8.5).
    async fn put_endpoint(&self, t: &InfraScope, rec: &EndpointRecord /* SEAM-12 §3.8.1 */,
                          expected: Option<EndpointGeneration>) -> Result<EndpointGeneration, MdError>;
    async fn retire_endpoint(&self, t: &InfraScope, id: EndpointId, generation: EndpointGeneration) -> Result<(), MdError>;
    async fn routing_generation(&self, t: &InfraScope) -> Result<SignedRoutingGeneration, MdError>;
    async fn issue_grant(&self, t: &InfraScope, g: GrantRequest) -> Result<BudgetGrant, MdError>;   // SEAM-21
    async fn reclaim_grant(&self, t: &InfraScope, id: GrantId, fence: u64) -> Result<(), MdError>;
    // Typed CRUD, semantics SEAM-11/SEAM-12: Node, Pool, PlacementGeneration, IngressGroup, ServiceAssignment,
    // Site, Rack, Server, PowerDomain, Dependency, Instance; each write also advances RoutingGeneration 0x06.
}
```

| Rule | Tag |
|---|---|
| A kernel-minted namespace ID is inserted into NamespaceIdRegistry with insert-if-absent against live and tombstoned entries; the entry is never deleted, so IDs are never reassigned. A collision fails the insert and the kernel mints a new ID. | [PROPOSED] implementing [ARCH] (MVP §6 L413) |
| MD inserts kernel-minted IDs (tenant, namespace, bucket, upload, record, manifest; other SEAM-02 entity IDs arrive from the issuer the SEAM-02 §3.2 registry names) and never generates them; neither `nv-stx-metadata` nor CP-019 enables a SEAM-02 mint feature (SEAM-01 INV-WS-40, CT-WS-23; SEAM-02 OD-DM-17 (c)). | [PROPOSED] |
| Catalog access is privileged and provides no tenant-visible namespace enumeration. | [ARCH] (MVP §6 L424) |
| Membership, budget allocation and placement changes require the infrastructure quorum; during catalog unavailability only operations with a still-valid signed routing/configuration generation and a healthy namespace authority continue; a cached route never grants object access. | [ARCH] (MVP §6 L426; §11 L806) |
| Cluster membership, rack tags and placement generations are stored in this quorum-controlled state. | [ARCH] (MVP §12 L973) |
| The signed routing generation is signed by the infrastructure authority identity (SEAM-13); MD stores the signed bytes and validity window. | [PROPOSED] |
| Product nv-stx-storage verifies the signed metadata catalog (`[metadata] catalog`) once at start, at its durable floor, and hands the one `ProductStandIns` value to the LB adapter's assignments, guards and holders ports and to the pool registration, with no second load (`services/nv-stx-storage/src/product_meta.rs`, `product_start.rs`; storage ignores `SIGHUP`, `serve.rs`). A new catalog generation (an added endpoint or assignment) reaches storage at its next restart; until then storage serves the generation it loaded, and a call that needs a row only the newer generation has is refused by the adapter's acceptance rule (`AUZ_SERVICE_NOT_ASSIGNED` for an unknown or stale endpoint). A live reload would have to swap all of those ports and re-check the durable floor together, so restart is the M0 contract and following generations live is a later change (SEAM-03/SEAM-19 owner decision, lane nv-stx, 11 November 2026; SEAM-19 §3.2). | [PROPOSED] |

### 3.19 Administrative product domain

| Rule | Tag |
|---|---|
| CP-023 extends the built-in management router and stores authoritative product/tenant/billing records through CP-019. | [ARCH] (MVP §20 L1478; COV §3 L79; PCFG §1 L15) |
| Product/tenant local users live in CP-019 metadata under CP-023 administration, never in the node installation journal; missing product metadata never redirects login to the local user store. | [ARCH] (MKT §1 L33; ADMIN §3.1 L110; CPD §1 L41) |
| Losing CP-019 never promotes local host state to tenant or cluster authority; a cluster request never becomes a node-journal write; no successful empty inventory is returned. | [ARCH] (CPD §1 L49; PDE §2 L33; ADMIN §1.1 L42) |
| CP-023 runs as a native provider process outside the nv-stx-agent host failure boundary, reached by bounded typed dispatch from the host router; it is never loaded into the host process. | [ARCH] (CPD §1 L45) |
| The CP-023 provider process and the agent's metadata-backed routes reach CP-019 over authenticated RPC to a broker in nv-stx-storage; neither holds TiKV credentials. The hop is SEAM-12 `storage.broker.local` (0x0026), and it carries this seam's broker protocol, not `nvrpc/1`. | [PROPOSED] (OD-MD-09; SEAM-12 OD-NET-23 (a); SEAM-08 OD-RPC-18 (b)) |
| One schema engine covers system and tenant installations, namespace provider selections, bucket bindings and namespace-owned key/backup/metadata/telemetry settings; namespace configuration never provisions a separate service or configuration database, and a plugin needs no administrative database of its own. | [ARCH] (MKT §9 L312; PCFG §3 L60; PCFG §1 L13) |
| No database, filesystem, daemon or deployment is created per tenant, namespace, user or billing account. | [ARCH] (ADMIN §1 L17) |
| A product-scope `PATCH P/config` persists the desired generation and its audit/outbox record atomically in this administrative or namespace domain; local installation commits go to the host journal. The two are distinct record scopes, and an unavailable cluster request never silently becomes a node-local write. | [ARCH] (PCFG §3 L56, L74) |
| Route aliases never create another state store; existing canonical paths take precedence. | [ARCH] (COV §1 L27) |
| The `AdminDomain` trait exposes typed CRUD per administrative family with `If-Match` revisions and idempotency records; append-only families (usage ledger, finalized invoices) reject updates. | [PROPOSED] (ADMIN §3 L100; MVP §15 L1067) |

### 3.20 Namespace lifecycle, deletion and tombstones

The namespace state enum, the `suspension_reason` that `Suspended` carries (`operator`, `dr_fenced`) and the allowed transitions are SEAM-02 §3.15's (`Provisioning`, `Unavailable`, `Active`, `Suspended`, `Restoring`, `Deleting`, `Tombstoned`). MD stores the record (NamespaceOwnership `0x10`/`0x02`, mirrored in NamespaceDescriptor) with its `state_generation`. It writes `suspension_reason` with every transition into `Suspended` and clears it with every transition out, and performs these effects in the transaction of each transition [PROPOSED]:

| Transition (SEAM-02 §3.15) | MD effect |
|---|---|
| (none) → `Provisioning` | `insert_namespace`: one infrastructure transaction inserts the kernel-minted ID into NamespaceIdRegistry `0x10`/`0x03` (insert-if-absent against live and tombstoned entries) and writes NamespaceOwnership in `Provisioning` |
| `Provisioning` → `Unavailable` | Namespace-domain records committed: NamespaceDescriptor, NamespaceSecurityProfile `0xC0` version 1, NamespaceFence `0x0F`, policy root and stripes, scoped credentials, mandatory outbox consumers (§3.12); infrastructure ServiceAssignment rows; no runtime or data resources |
| `Provisioning` → `Tombstoned` | Records written so far are removed in bounded batches; the NamespaceIdRegistry entry stays, so the ID is retired |
| `Unavailable` → `Active` | State change only after NET has published the endpoint (EndpointRecord `0x10`/`0x19` `Active`, with its EndpointAlias `0x10`/`0x04` rows) |
| `Active` → `Suspended` (`operator`), `Suspended` (`operator`) → `Active` | `set_namespace_state` changes NamespaceOwnership: it sets `suspension_reason = operator` on suspend and clears it on reactivate, and it refuses `Suspended` → `Active` while the stored reason is `dr_fenced` (SEAM-02 OD-DM-21). LK advances the epoch in NamespaceFence and the NamespaceDescriptor mirror in a separate namespace transaction, because infrastructure and namespace writes are never atomic together (§3.3) |
| `Unavailable`, `Active` or `Suspended` (`operator`) → `Suspended` (`dr_fenced`) (SEAM-02 §3.15 DR fence) | `set_namespace_state` writes `state = Suspended` and `suspension_reason = dr_fenced` in NamespaceOwnership. In a separate namespace transaction (§3.3), LK writes NamespaceFence `fence_state = fenced{successor_ref}` with the advanced epoch, and the NamespaceDescriptor mirror (`state`, `suspension_reason`, `namespace_epoch`) |
| `Active`, `Suspended` or `Unavailable` → `Restoring` | Entered when staged-record promotion begins (the timing SEAM-02 adopts with SEAM-24 OD-BAK-13 (a)); `Unavailable` → `Restoring` is the DR-target path (a namespace registered `Unavailable` with the same `NamespaceId`, requested by SEAM-24 OD-BAK-13). While `Restoring`, every customer operation is rejected and promotion moves `0x31` staged records into `0x30` in bounded, resumable batches (§3.21); refused from `Suspended` while `suspension_reason = dr_fenced` (SEAM-02 OD-DM-21) |
| `Restoring` → `Active` or `Suspended` | Promotion complete: NamespaceFence epoch advanced and `fence_state` set by LK, unresolved writer locks `RecoveryBlocked` (§3.21) |
| `Unavailable`, `Active` or `Suspended` → `Deleting` | Endpoint aliases retired (EndpointTombstone), credentials expired, work drained; batched logical removal of namespace records begins once retention, recovery and key obligations allow it |
| `Deleting` → `Tombstoned` | Logical removal complete; NamespaceIdRegistry entry, EndpointTombstone and BucketIdTombstone rows are retained for the cluster lifetime; NamespaceOwnership keeps the `Tombstoned` state |

Buckets [PROPOSED] (SEAM-02 §3.15 bucket lifecycle `Active` → `Deleting` → `Tombstoned`): the transaction that sets BucketRecord to `Deleting` also deletes the bucket's BucketNameCatalog `0x02` entry, which releases the name; a new bucket with the same name gets a new `BucketId`, and tokens bound to the old ID fail. When the bucket's records are removed it reaches `Tombstoned` and BucketIdTombstone `0x04` is written; the tombstone is never deleted, even after metadata GC removes the BucketRecord.

| Rule | Tag |
|---|---|
| Logical namespace, policy, credentials and scoped service assignments exist before an endpoint is published; runtime/data resources are allocated on demand. | [ARCH] (MVP §6 L464) |
| Namespace creation writes records only; it allocates no database, volume or service instance. | [ARCH] (MVP §18 L1297; MKT §17 L758) |
| Deletion drains work, expires credentials, schedules retention-aware reclamation; locked versions, required recovery records and key versions block teardown. | [ARCH] (MVP §6 L464) |
| Logical removal deletes the namespace's records in bounded broker batches (≤ 256 keys per transaction) inside the namespace header range; the broker never issues an unscoped or unqualified bulk range deletion. | [PROPOSED] (MVP §6 L387) |
| Retired namespace IDs, bucket IDs and endpoint generations stay tombstoned. | [ARCH] (MVP §6 L464) |
| Deletion, revocation, GC and restore of one namespace leave every other namespace unchanged. | [ARCH] (MVP §6 L466) |

### 3.21 Backup, export and restore interface (MD side; protocol SEAM-24)

| Rule | Tag |
|---|---|
| Namespace backup/export/restore uses scoped logical records; a whole shared-database snapshot is infrastructure recovery material, never a tenant backup, and stays privileged; its encryption setting is reported explicitly. | [ARCH] (MVP §6 L434; §14 L1001) |
| Backup checkpoint reads (`scan_snapshot` under a `BackupReader` lease, `ScopePurpose::BackupRead`) iterate only the families SEAM-24 §3.7.4 marks as backed up, inside the namespace header range, and return `(family, tuple, value bytes including the §3.5 header)`, the SEAM-24 §3.10.3 SnapshotPart content. Every record's header owner is checked against the scope before it leaves the broker; values are never decoded or unsealed, so `schema_id`, `schema_version`, owner and `value_protection` survive verbatim and sealed metadata stays sealed. For a family SEAM-24 marks "metadata only" the broker omits the secret-bearing fields before release (S3Credential `sealed_secret`; `0x0D`/`0x0E` store no secret values). How this holds for `0x08`, whose R17 field 6 is required, is OD-MD-31: until it closes no reader backs up or exports a `0x08` value or its coupled `0x45` row (R18 makes a `0x45` without its `0x08` unpromotable). Never SST files or raw TiKV pairs. | [PROPOSED] implementing [ARCH] scoped logical records (MVP §6 L434; §14 L1005; MKT §3 L86) |
| Namespace export (SEAM-24 §3.16, `Export` lease, `ScopePurpose::Export`) reads, through the kernel, only what SEAM-24 needs to build logical objects (bucket names, keys, version IDs, sizes, checksums, user metadata, tags, selected rich metadata and the decoded payload); no MD record bytes, RecordIds, key envelopes, `key_ref`s or secret references leave the broker on that path. | [ARCH] no shared chunks or keys across namespaces (CONF §15.3 L633); exports never contain another namespace's data (MVP §14 L1005); [PROPOSED] read set |
| As built (S4.18 T5-1b, #3697 bd112264bd; the SEAM-03 owner's OK C1-C6 and SEAM-14 owner nv-stx7's C1-C7 of 21 November 2026): a held export reads each object through the GET engine under the kernel's export-read context, operation `OP_EXPORT_READ` = `OperationCode(0x7F05)` (SEAM-07 §3.8 internal codes; `crates/nv-stx-metadata/src/authority.rs:791`). It opens only the `ObjectIo` request scope (`from_verified`), only as one namespace's data scope (tenant and namespace set, namespace domain); `ScopeGate::admit_txn` admits only an optimistic transaction with no mutation and no write bytes; and every put, insert-if-absent, compare-and-set, delete, outbox append, idempotency write and marker under it is `MD_SCOPE_VIOLATION`, whatever `ObjectIo` admits (`scope_gate.rs:1772-1787`, `:2448-2468`; DENY/PRESERVE pairs `scope_gate/tests_export_read.rs`). Its reads are `ObjectIo`'s. | [PROPOSED] |
| Restore writes into the NamespaceStaging domain `0x31` under a `restore_id`; nothing outside that range is touched. | [PROPOSED] implementing [ARCH] fenced staging domain (MVP §14 L1011); OD-MD-13 |
| Promotion, in the SEAM-06 §3.17 order (SEAM-24 §3.15.1): set namespace `Restoring` (customer operations rejected; LK `fence_state = promoting`); move staged records into `0x30` in bounded, resumable batches; set every unresolved writer lock to `RecoveryBlocked` with raised counters (SEAM-06); restore retention, holds and lock-policy generations unchanged and set `protective_hold`/`protection_state = uncertain` where protection is uncertain; issue the new lock-token key generation and access generations; advance the namespace epoch; then `fence_state = active` and `Active`. Customers see only the promoted checkpoint, never a partial move, because all customer operations are rejected while `Restoring`. | [ARCH] new access/fencing generation, unresolved workflow locks stay blocked for recovery (MVP §6 L466); one coherent checkpoint published after checksum/ACL verification (MVP §14 L1011); protective hold (MVP §14 L1013); [PROPOSED] batching |
| Rebuild, backup and restore preserve namespace ownership, retention dates, holds, lock-policy generations and necessary key envelopes; a restored protected version is never less protected and its timer never restarts from the restore date. | [ARCH] (MVP §7 L556) |
| Namespace backups include the private bindings, package/provider references, checkpoints, processing receipts, source lineage and stored schema identifiers; backup iterates the families SEAM-24 §3.7.4 lists as backed up, not only object records, and a namespace family that table does not name is excluded until it does. | [ARCH] (MVP §14 L999; MKT §16 L718); [PROPOSED] backup selection (SEAM-24 §3.7.4) |
| Independent whole-deployment database snapshots are preserved for infrastructure recovery; reconstructing policy, ACL and deletion state from raw fragments is not a guaranteed recovery method. | [ARCH] (MVP §11 L812) |
| A shared database is never rewound to restore one namespace. | [ARCH] (MVP §14 L1011) |
| Qualifying the supported transactional TiKV backup/restore path is part of the backup gate. | [ARCH] (MVP §14 L1007) |
| That vendor path is used only as privileged whole-deployment infrastructure recovery, never to restore or export one namespace. | [PROPOSED] following [ARCH] (MVP §6 L434) |
| A completed import creates independent records under the destination's selected profile and never becomes a permanent alias to another namespace's records. | [ARCH] (AI-DATA-FACTORY-FEATURE-GAPS §3.8 L123; MVP §6 L466) |

### 3.22 Metadata-at-rest protection

| Rule | Tag |
|---|---|
| Shared database storage encryption (TiKV media encryption) protects infrastructure media only and never becomes a customer wrapping key. | [ARCH] (MVP §6 L389) |
| Metadata-value encryption applies only through an installed and selected provider or a profile that requires it; it is independent of payload encryption and tested independently. | [ARCH] (MVP §4 L341; §10 L649; §18 L1342) |
| With value encryption selected, `value_protection = 0x02` and the body is sealed with a namespace-scoped metadata key from the KMS metadata key hierarchy (SEAM-15); keys, typed index values and object names remain plaintext in TiKV in the baseline, because opaque keys are not assumed to preserve LIST/search. | [PROPOSED] following [ARCH] (MVP §4 L341; §10 L708) |
| When metadata-value encryption is not selected, CP-019 makes no KMS call and metadata keeps working with the data-KMS service removed. | [ARCH] (MVP §18 L1342 test 34; CPD §6 L275) |
| The deployment records and reports which metadata material is encrypted and which is plaintext (TiKV media encryption on/off, value protection per namespace); without encryption the product claims no at-rest confidentiality or cryptographic erasure for those bytes, and neither a checksum nor transport TLS counts as encryption at rest. LIST/search index visibility is qualified within the trusted metadata boundary. | [ARCH] (MVP §10 L649; CPD §6 L275) |
| The confidential profile runs TiKV/CP-019 inside protected execution, encrypting before pages or traffic reach provider-visible buffers; value-only encryption is rejected for that profile. | [ARCH] (CONF §5.3 L206-L208) |

### 3.23 Defaults and limits

| Item | Value | Tag |
|---|---|---|
| ListObjectsV2 page | ≤ 1,000 entries | [ARCH] (MVP §7 L520) |
| S3 object key | ≤ 1,024 bytes; prefixes count | [ARCH] (MVP §8 L580) |
| S3 user metadata | 2 KiB | [ARCH] (MVP §7 L526) |
| DeleteObjects | ≤ 1,000 keys, not atomic across keys; one guarded transaction per key | [ARCH] (MVP §7 L522); [PROPOSED] per-key transaction |
| Multipart parts | ≤ 10,000 | [ARCH] (MVP §8 L578) |
| Encoded key | ≤ 4,096 bytes | [PROPOSED] |
| Value | ≤ 64 KiB | [PROPOSED] |
| Transaction | ≤ 256 mutations, ≤ 1 MiB, ≤ 30 s | [PROPOSED] |
| Manifest page | SEAM-04 page body ≤ 32 KiB (≤ 509 entries), stored verbatim | [PROPOSED] (SEAM-04 §3.13, OD-PF-07) |
| Typed index value | ≤ 512 bytes | [PROPOSED] |
| Required inline indexes per bucket | ≤ 16 | [PROPOSED] |
| LIST scan budget per page | 10,000 examined keys or 200 ms | [PROPOSED] |
| Search budget per page | 50,000 examined entries or 500 ms | [PROPOSED] |
| `count_bucket_versions` (`MeteringReconcile`) | One bucket per call; successive reads of ≤ 10,000 examined `0x19` keys at the lease timestamp; a whole-bucket count or an error (`MD_DEADLINE`, `MD_LEASE_FENCED`), never a partial count; duration for the largest qualified bucket measured in M1 (OD-MD-26) | [PROPOSED]; [ARCH] bounded counts (MVP §6 L387) |
| Outbox partitions | 16 (1..=256), fixed per namespace | [PROPOSED] |
| Outbox event | ≤ 16 KiB (including `touched_keys`; a longer list continues in further events of the same transaction); replay window 24 h | [PROPOSED] |
| Policy stripes | 16 | [PROPOSED] |
| Usage counter shards | 8 | [PROPOSED] |
| Continuation token lifetime | SEAM-02 envelope `expires_at_ms` = issue + 24 h (`token_kind` 1, 6 and 7) | [PROPOSED] (SEAM-07 OD-S3-30) |
| LB adapter meter checkpoint | ≤ 52 parts of ≤ 16 KiB in one transaction | [PROPOSED] (SEAM-25 §3.10) |
| Snapshot lease | TTL 60 s, renew 10 s; max 24 h, except `BackupReader` per SEAM-24 OD-BAK-12 (recommended 7 d, qualified in M2 against MVCC growth) | [PROPOSED] |
| Broker instance lease | TTL 30 s, renew 5 s | [PROPOSED] |
| `min_mvcc_history` (nv-stx coordinator parameter), GC cycle | 10 min, 60 s | [PROPOSED] |
| Binding state value | ≤ 64 KiB | [PROPOSED] |
| Adapter page window | ≤ 16 pages; ≤ 4 candidates per page | [PROPOSED]; [ARCH] up to four useful data holders in candidate sets (MVP §12 L893) |
| Objects and logical folders per namespace or bucket | No application limit; capacity is bounded by provisioned storage, database resources, protocol fields and configured quotas | [ARCH] (MVP §8 L576; §22 L1624) |
| Effect of MD limits on objects | Encoded-key, value, transaction and page limits above never become object-size, object-count or folder-count limits: manifests are paged, publication stays small and object keys are database keys, not XFS filenames | [ARCH] (MVP §8 L580, L582; §5 L375) |

### 3.24 Observability

[ARCH] Expose safe-point age, protected-reader count, lease expiry and retained metadata size (MVP §6 L407); required metrics include database stalls/replication lag (MVP §16 L1093). Proposed names (final naming SEAM-18) [PROPOSED]:

| Metric | Type | Labels |
|---|---|---|
| `nvstx_md_txn_total` | counter | `outcome` (committed, conflict, ambiguous, aborted), `class` |
| `nvstx_md_txn_seconds` | histogram | `class` |
| `nvstx_md_list_page_seconds`, `nvstx_md_search_seconds` | histogram | `cache` (cold/warm), `acl` (restricted/open) |
| `nvstx_md_scan_keys_total` | counter | `family` |
| `nvstx_md_safe_point_age_seconds` | gauge | none |
| `nvstx_md_protected_readers` | gauge | `kind` |
| `nvstx_md_lease_min_ttl_seconds` | gauge | `kind` |
| `nvstx_md_retained_mvcc_bytes` | gauge | none (only if the pinned stack exposes it; qualify in M0) |
| `nvstx_md_outbox_lag_events` | gauge | `consumer` (namespace-scoped views only to authorized callers) |
| `nvstx_md_outbox_bytes` | gauge | scoped |
| `nvstx_md_quorum_available` | gauge | none |
| `nvstx_md_store_stall_seconds_total`, `nvstx_md_replication_lag_seconds` | counter, gauge | `store` |

[ARCH] Per-worker counters are batched and no TiKV mutation is added per I/O; the fast telemetry view never polls TiKV (MVP §16 L1137, L1163). [ARCH] Causal traces correlate metadata transactions with request/job IDs (CPD §6 L267). [ARCH] The "Data protection placement" live view includes metadata/PD placement (MVP §16 L1116); placement aggregates are maintained from committed allocation/publication/reclamation/migration events (the outbox) plus periodic reconciliation against namespace-private authoritative metadata and physical inventory, never by scanning millions of manifests per refresh (MVP §16 L1123). [PROPOSED] CP-019 exposes `nvstx_md_member_placement{store, site, rack, role}` (TiKV store or PD member to rack) for that view and SEAM-11/SEAM-18 own the aggregate.

### 3.25 Confidential-profile extension points (reserved, not built in M0-M3)

| Statement | Tag |
|---|---|
| The next phase moves the same schema and query/transaction logic into protected execution; stronger persistence checks remain behind `MetadataAuthority`. The baseline must therefore keep all schema, codec and query logic in `nv-stx-metadata`/CP-019, never in S3 handlers or the kernel. | [ARCH] (MVP §4 L325; CONF §1.3 L66); [PROPOSED] placement rule |
| A confidential namespace may share physical infrastructure with ordinary namespaces but never their keys, data, indexes, caches or recovery state; a trust-class change is a migration to a new namespace ID, never a flag flip on existing records. | [ARCH] (MVP §4 L339, L347; CONF §1.2 L46) |
| The confidential implementation keeps the CP-019 broker and runs TiKV/PD inside protected execution, protecting ordered keys, values, secondary indexes, WALs, snapshots, compaction output, ACL/SID maps and caches before they reach provider-visible buffers. | [ARCH] (CONF §5.3 L206-L208) |
| AEAD and Raft do not establish the newest state against replay or forks; a customer-trusted freshness authority anchors writer epochs, policy generations and commit checkpoints, so baseline `namespace_epoch`, `policy_generation`, lock fencing counters and `commit_ts` must be exportable as one consistent tuple per commit (the `FreshnessProvider` inputs of §3.8). The witness never replaces TiKV consensus. | [ARCH] (CONF §8 L328-L335); [PROPOSED] tuple export |
| Version, retention, legal-hold and fencing authority live inside the namespace's (protected) metadata service; Windows ACL evaluation, SID/group maps and folder indexes stay inside it. | [ARCH] (CONF §8 L326; §12 L423) |
| The `ext` TLV area of the value header (§3.5) is the reserved authenticated extension context; baseline writers leave it empty and readers reject unknown required TLVs through `required_caps`. | [ARCH] (CONF §1.3 L74); [PROPOSED] mechanism |
| Placement-catalog entries outside protected execution expose only opaque identifiers, physical placement and approved operational information; the confidential namespace authority maps opaque allocation handles to objects. The infrastructure-domain families of §3.4.5 already hold no object names, so they need no change. | [ARCH] (CONF §1.2 L56; §5.3 L212); [PROPOSED] observation |
| Confidential milestones: C3 implements protected scratch/WAL/database I/O and scoped export/recovery; C4 integrates object heads, ACLs, legal holds, retention, key policy and delete intent into one authenticated history. | [ARCH] (CONF §14 C3 L555; C4 L565) |

### 3.26 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). SEAM-19 §3.28 defines the profiles, the host classes and when "a BlueField exists";
this subsection does not redefine them. It lists each BlueField-only statement of this seam and how it reads in each
profile. Every statement not listed applies to both profiles unchanged, and nothing here relaxes a `bluefield` rule.

- [ARCH] (MVP §24 L1776) Until the operator decides D35.2, `generic-host` is for development and test only: no
  production device admission, no production key release, and only the development KMS.
- [ARCH] (MVP §24 L1780) A `generic-host` node is not deployable, and records no generic-host evidence, until the
  rules SEAM-19 §3.28 tags "D35 item 2" are implemented.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §3.1 "TiKV/PD run only on approved BlueField DPUs" (MVP §1 L10; §3 L82, L168); §2 PD row "three members on approved DPUs" | Unchanged | TiKV/PD members and CP-019 run on the generic host itself, as separate processes on its CPU [ARCH] (MVP §24 L1773; SEAM-19 §3.28.1). Ingress-only nodes still own no metadata members, and the member counts of §3.1 are unchanged |
| §3.1 "all metadata execution stays on BlueField with no host CPU dependency" (MVP §3 L80; §22 L1606) | Unchanged | All metadata execution stays on the node's own execution domain, the host CPU. There is still no external metadata database and no runtime dependency on another machine [ARCH] (MVP §24 L1773) |
| §3.1 "Moving LB/storage/metadata roles between approved DPUs ..." and INV-MD-51 | Unchanged | Reads "between nodes of the cluster's one profile"; a node and a cluster run exactly one profile (SEAM-19 §3.28.1, INV-DEP-58) [PROPOSED] |
| §3.1 "Development cards run the real shared TiKV/PD on the card ... never a host-side database, mock store or VM/emulator" (MVP §3 L222, L230, L254) | Unchanged: card evidence never comes from a host-side database, a mock store, SQLite or a VM | A generic-host development node runs the same real shared TiKV/PD on that host, with explicitly configured single-member groups and separate logical domains. A mock store, SQLite or an emulated TiKV is never integration evidence in either profile. A generic host may itself be a virtual EC2 instance (`virtualized-host`, SEAM-19 §3.28.4); its results are generic-host evidence only and never stand in for card evidence [ARCH] (MVP §24 L1777) |
| §3.1 member table, "Single-DPU development" | Unchanged | Reads "single-node development" on one generic host. Extra TiKV/PD processes on one host never count as replicas or voters, as on a card (MVP §3 L232) [PROPOSED] |
| §3.1 "Metadata WAL/SST files live on NVMe, isolated from bulk object writes" (MVP §5 L365) | Unchanged | Applies unchanged. TiKV/PD state lives in `nv-stx-meta/{tikv,pd}/` beside the pool root on the host's own NVMe (SEAM-19 §3.28.1) |
| TiKV/PD state on EC2 (no `bluefield` counterpart) | Not applicable | Only on NVMe positively classified as instance store, labelled ephemeral; never on EBS or on an unclassified device (SEAM-19 §3.28.4, INV-DEP-60) [ARCH] (MVP §24 L1778). A stop or terminate loses that state, and no generic-host metadata result claims power-loss durability (MVP §24 L1778) |
| INV-MD-46 | Unchanged | "Off-DPU" reads "off the node's execution domain": mandatory metadata execution never moves off the generic host to an external or separate metadata service, and load is rejected rather than isolation waived. Generic-host integration is generic-host evidence (MVP §24 L1777) and never satisfies a card or multi-card row (SEAM-19 §3.28.5) |
| §6 "Combined-production DPU or server loss" | Unchanged | Reads "generic-host loss": it removes every role and every TiKV/PD member on that host at once, and the same joint-loss budgets and voter-placement rule apply [PROPOSED] |
| §8 "TiKV resource gate ... reject load rather than move metadata off-DPU" (MVP §6 L391); §14 row "reject load rather than move off-DPU" | Unchanged | Reject load rather than move metadata off the node's execution domain. The gate is measured per generic host class (SEAM-19 §3.28.1), and the result is generic-host evidence [PROPOSED] |
| §9 note "CP-019 is built off-card for `aarch64-unknown-linux-gnu`/glibc 2.35; TiKV/PD ARM64 artifacts are taken from PingCAP releases" (PDE §8 L176) | Unchanged | CP-019 is built for the artifact's triple (SEAM-19 §3.28.2). TiKV/PD release artifacts for x86_64 and aarch64 are qualified per host class and OS; which upstream builds fit is qualified in phase 0 [PROPOSED, D35 item 2] |
| §9 stage rows, fsp01 notes and the real-card and multi-card levels of §10 | Unchanged; BlueField `NOT_AVAILABLE` rows stay open (D35.5) | A generic-host run of a CT-MD is recorded at level `generic-host` or `multi-host` and never ticks a real-card or multi-card row [ARCH] (MVP §24 L1777, L1779; SEAM-19 §3.28.5) |
| §3.22 metadata-value encryption keys come from the KMS metadata hierarchy | Unchanged | Until D35.2, the only KMS on a generic host is the colocated development KMS (SEAM-19 §3.28.1) [ARCH] (MVP §24 L1776). Without value encryption selected, CP-019 makes no KMS call, as in both profiles |

## 4 Invariants

| ID | Invariant | Tag |
|---|---|---|
| INV-MD-01 | Only CP-019 broker code in `providers/cp-019-tikv-metadata/` holds TiKV/PD credentials and constructs database requests; nv-stx-lb, nv-stx-agent, extension host, plugin workers (first-party included), nv-stx-console, nv-stxctl, PDK tools, HAProxy and tenants never do. | [ARCH] (MVP §6 L385, L387; §12 L828, L880; §20 L1530; COV §2 L39) |
| INV-MD-02 | Database scope is derived from kernel-verified principal, endpoint and capability, never from a caller-supplied prefix or namespace selector alone. | [ARCH] (MVP §6 L387) |
| INV-MD-03 | Every logical record carries an immutable tenant/namespace owner; missing, inconsistent or stale ownership causes rejection. | [ARCH] (MVP §6 L413, L492) |
| INV-MD-04 | Cross-namespace customer transactions and identifiers are rejected before submission. | [ARCH] (MVP §6 L387) |
| INV-MD-05 | Returned ownership is validated before release; value header owner equals key owner. | [ARCH] (MVP §6 L387); [PROPOSED] header check |
| INV-MD-06 | Only `nv-stx-metadata::key` encodes keys. | [ARCH] (MVP §6 L387) |
| INV-MD-07 | Every scan has both bounds inside the scope's family header; empty prefix yields `strinc(header)`; facades reject reverse/boundary scans, raw range/admin APIs, forged transaction members and foreign continuations. | [ARCH] (MVP §6 L387; §18 L1295); [PROPOSED] bound rule |
| INV-MD-08 | Point operations, scans, indexes, counts, transactions, lock resolution, jobs, exports and restore are bounded. | [ARCH] (MVP §6 L387) |
| INV-MD-09 | Object keys are stored in exact S3 byte order with unambiguous tuple encoding; no normalization. | [ARCH] (MVP §6 L492; §7 L528) |
| INV-MD-10 | No per-namespace database or PD deployment; namespace creation allocates no database resource. | [ARCH] (MVP §6 L385; §18 L1297; MKT §3 L84) |
| INV-MD-11 | The infrastructure catalog never contains object names, user metadata, ACLs, key material or object-lock state, and offers no tenant-visible enumeration. | [ARCH] (MVP §6 L424) |
| INV-MD-12 | Namespace IDs are never reassigned; retired IDs and endpoint generations stay tombstoned. | [ARCH] (MVP §6 L413, L464) |
| INV-MD-13 | Every publication gets a fresh immutable internal generation; public `versionId` is never a cache, pin or capability identity. | [ARCH] (MVP §6 L494) |
| INV-MD-14 | Publication is one small transaction containing head, version, retention, required inline indexes and outbox events; no plugin callback runs while it is open. | [ARCH] (MVP §6 L496; §9 L596) |
| INV-MD-15 | No publication requires a transaction with millions of keys or a manifest in one value. | [ARCH] (MVP §6 L496; §5 L375) |
| INV-MD-16 | Authorization and conditional checks conflict with concurrent policy/head updates (no write skew). | [ARCH] (MVP §6 L498); [PROPOSED] stripes |
| INV-MD-17 | A successful mutation is visible to subsequent GET/HEAD/LIST on any node. "Successful" means committed: the mutation's TiKV publication transaction has committed (§3.9 "Commit point"). As built, a one-sync PUT is acknowledged after its data record's one `fdatasync` and before its publication commits (nv-stx-storage `exec::bench_ack`, option (A), `object_meta_one_sync`; `PLANS/architecture/proposals/small-put-parity.md`), on a single storage node and for unversioned buckets only. Until that publication commits, the storage process's reads of the bucket wait for it: exec GET, DELETE and Complete, and the lb's `ResolveRead` and listing META calls. A read that waits longer than 5 s is refused with the retryable `MD_AUTHORITY_UNAVAILABLE`, never answered without the write. A crash before the commit is replayed at the next start, before anything is served (`exec::bench_replay`). With more than one storage node, or for a versioned bucket, every PUT takes two-sync automatically, so its acknowledgement follows the commit. Under q81 a clustered one-sync write may become visible on other nodes only once its publication commits (eventual, a small measured delay); that path is S6.23 and not on main. | [ARCH] (MVP §6 L500; operator ruling q81, 9 November 2026) |
| INV-MD-18 | On quorum loss mutations stop and fresh-authorization reads fail unless an explicit lease policy establishes validity; absent quorum never redirects operations into local state. | [ARCH] (MVP §6 L500; §18 L1354) |
| INV-MD-19 | Unavailable authority never yields success, an empty tenant list or an empty object list. | [ARCH] (ADMIN §1.1 L42; PDE §2 L33) |
| INV-MD-20 | Exactly one fenced GC coordinator per deployment; uncertainty pauses advancement. | [ARCH] (MVP §6 L403, L405) |
| INV-MD-21 | A reader's protected timestamp is registered before its reads; no reader receives a usable lease after GC passed its timestamp. | [ARCH] (MVP §6 L403) |
| INV-MD-22 | The safe point is monotonic and strictly below every protected timestamp of every member, every namespace, the infrastructure catalog, unresolved transactions and required backup/replay retention; the same rule covers the administrative and deployment domains. | [ARCH] (MVP §6 L403; CHECK H1 L56); [PROPOSED] administrative/deployment domains and the strict bound |
| INV-MD-23 | No namespace, client or management API can advance the shared safe point, discard foreign pins or execute raw TiKV ranges. | [ARCH] (MVP §6 L403; ADMIN §9.3 L300; COV §1 L25) |
| INV-MD-24 | Expired readers are fenced before their protection is released; resumed jobs fail explicitly if their lease expired. | [ARCH] (MVP §6 L405) |
| INV-MD-25 | MVCC retention and object/chunk pins are separate obligations. | [ARCH] (MVP §6 L405; CHECK H1 L54) |
| INV-MD-26 | Ordered object records are range-sharded within the namespace; the listing index is never hashed. | [ARCH] (MVP §6 L492) |
| INV-MD-27 | LIST pages hold at most 1,000 entries in key order; continuation tokens are authenticated, opaque and bound to scope, principal and query. | [ARCH] (MVP §7 L520; §6 L450; §13 L993) |
| INV-MD-28 | Required indexes update transactionally with visibility; no false-complete search; index state and watermark are exposed. | [ARCH] (MVP §7 L524; ADMIN §9.2 L279) |
| INV-MD-29 | Authorization is rechecked before results, counts and facets; errors never reveal inaccessible names, values or counts. | [ARCH] (MVP §7 L524; ADMIN §9.2 L289) |
| INV-MD-30 | Outbox delivery is at least once with stable scoped event IDs. | [ARCH] (MVP §14 L1005; §20 L1509) |
| INV-MD-31 | Per-partition `commit_order` is gap-free and monotonic and is allocated in the event's own transaction. | [PROPOSED] |
| INV-MD-32 | Mandatory outbox and backup retention is never dropped to free space; producers are throttled instead. | [ARCH] (MVP §6 L405; §14 L1007) |
| INV-MD-33 | Placement hints are namespace-private, keyed by exact identity and internal generation, carry no keys/plaintext/ACL grants/RDMA descriptors and never authorize. | [ARCH] (MVP §12 L882) |
| INV-MD-34 | The LB adapter exposes only its closed operation set (§3.16: `ResolveRead`, `PageWindow`, `SubscribeInvalidations`, `LookupCredential`, `ReadPolicyState`, `LookupLimits`, `ReadTimeState`, `AppendMeterCheckpoint`), each a fixed-shape operation with no range, filter or family selector, and reuses the GET's authoritative lookup. | [ARCH] (MVP §12 L880, L884); [PROPOSED] operation list |
| INV-MD-35 | The nv-stx-agent host journal stores no MD records, is never replayed into MD and is never a fallback quorum. | [ARCH] (MVP §20 L1418; ADMIN §1.1 L36; CPD §1 L45) |
| INV-MD-36 | Product local accounts live only in the administrative domain. | [ARCH] (MVP §1 L18; MKT §1 L33) |
| INV-MD-37 | Namespace export contains only that namespace's logical records; restore never rewinds the shared database or touches another namespace. | [ARCH] (MVP §6 L434; §14 L1011) |
| INV-MD-38 | Missing or unknown format metadata is never read as `none`; `value_protection` is always explicit, and its zero code is invalid. | [ARCH] (MVP §4 L339); [PROPOSED] zero code |
| INV-MD-39 | A record with an unknown required capability is rejected, never stripped or downgraded. | [ARCH] (MVP §4 L333; CONF §1.3 L74) |
| INV-MD-40 | Shared database media encryption is infrastructure protection, never a customer wrapping key. | [ARCH] (MVP §6 L389) |
| INV-MD-41 | TiKV page/block caches are never returned or mapped to tenant code; CP-019 authorizes every released result. | [ARCH] (MVP §6 L440) |
| INV-MD-42 | GET, repair and reclamation resolve record IDs without the optional fingerprint index. | [ARCH] (MVP §23 L1764; MKT §1 L48) |
| INV-MD-43 | Reuse pins are conditional on the record's live generation and conflict with retirement on the RecordDirectory key. | [ARCH] (MVP §10 L750); [PROPOSED] conflict key |
| INV-MD-44 | Retention/hold state lives beside the version; every destructive path checks it through the same concurrency protocol as retention updates. | [ARCH] (MVP §7 L550) |
| INV-MD-45 | Locks are per object; identical names in different namespaces never contend. | [ARCH] (MVP §7 L562) |
| INV-MD-46 | Mandatory metadata execution never moves off-DPU and integration never uses a mock store, SQLite, a VM or host-side metadata; load is rejected rather than isolation waived (`bluefield` profile; `generic-host`: §3.26). | [ARCH] (MVP §6 L391; §3 L230; PDE §2 L25; MKT §17 L767) |
| INV-MD-47 | Per-namespace work and database background pressure are bounded; quorum, audit and repair reserves are protected. | [ARCH] (MVP §6 L391, L460) |
| INV-MD-48 | Infrastructure and namespace writes are never assumed atomic together. | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §6 L91) |
| INV-MD-49 | The kernel does not duplicate TiKV/query logic. | [ARCH] (MVP §20 L1440; CPD §4 L159) |
| INV-MD-50 | The TiKV key layout is internal and is never published as an external query protocol. | [ARCH] (COV §6 L168) |
| INV-MD-51 | Moving roles between approved DPUs never changes record formats, namespace identity or the metadata authority. | [ARCH] (MVP §3 L218) |
| INV-MD-52 | Core S3 operations, ordinary LIST and transactional typed search never depend on an optional bucket package (CP-002, CP-009 or any unrelated binding). | [ARCH] (MVP §20 L1483; CPD §3 L105; MKT §1 L48) |
| INV-MD-53 | MD key, value, transaction and page limits never become object-size, object-count or folder-count limits. | [ARCH] (MVP §8 L576, L582) |
| INV-MD-54 | Shared database files (WAL/SST, snapshots) are never exposed through namespace segment access, a tenant export or a plugin capability. | [ARCH] (MVP §5 L359; §6 L434) |
| INV-MD-55 | Product, namespace and plugin configuration uses the one schema engine and the existing authorities; no separate configuration or administrative database is created, and no database, filesystem, daemon or deployment exists per tenant, namespace, user or billing account. | [ARCH] (MKT §9 L312; PCFG §1 L13; ADMIN §1 L17) |
| INV-MD-56 | CP-023 and other native product providers never run inside the nv-stx-agent host process, and none of them holds TiKV credentials outside CP-019. | [ARCH] (CPD §1 L45; MVP §6 L385); [PROPOSED] credential placement (OD-MD-09) |
| INV-MD-57 | An external identity binding includes provider instance and issuer; identities are never merged by matching user names or e-mail. | [ARCH] (ADMIN §3.1 L116) |
| INV-MD-58 | Unresolved writer locks become `RecoveryBlocked` on restore promotion and are never silently freed or reactivated. | [ARCH] (MVP §6 L466; §14 L1013) |
| INV-MD-59 | `nv-stx-metadata` and CP-019 never generate a SEAM-02 entity ID or mint `ResolvedVersion`; they insert IDs minted by the kernel or the registered issuer and return unminted views. | [PROPOSED] (SEAM-01 INV-WS-40; SEAM-02 OD-DM-17 (c)) |
| INV-MD-60 | For one `CommitId` the PublicationMarker holds at most one outcome: `Committed` only from the publication transaction, `Abandoned` only by CAS on absence; absence is never read as commit. | [PROPOSED] (SEAM-05 INV-IO-44, OD-IO-19 (a)) |
| INV-MD-61 | The nv-stx-lb adapter accepts exactly one write, `AppendMeterCheckpoint`, scoped by ServiceAssignment and the `LbRelay` producer identity recorded for the authenticated peer's node, and no deadline or TTL crosses it as an absolute time (TTLs are relative); time-record contents (`ReadTimeState`) and a signing-key grant's calendar validity bound are data, not deadlines. | [PROPOSED] (OD-MD-22; SEAM-08 INV-RPC-27); keeps [ARCH] no raw credential or arbitrary query interface (MVP §12 L880) |
| INV-MD-62 | A read snapshot (§3.7b) reads every record at its one `read_ts`, never sees a write committed after it, writes and locks nothing, and reads only typed `SnapshotRecord` keys encoded under its own scope: a key whose header is not the scope's domain, tenant and namespace, or not the record's family, is refused with `MD_SCOPE_VIOLATION` before any read, and every value passes the §3.5 owner check before use. It is pinned only to an opaque `ReadTs` another snapshot minted (never a number from client data), and it is never read past its hold bound: every read rechecks the deadline (`MD_DEADLINE`, no read) and a `ReadTs` past its bound is `MD_SNAPSHOT_TOO_OLD` (OD-MD-35). **The lease rule (q40 B):** a storage-local version-head cache with lease invalidation; writers revoke in-commit; a cached guard decision never outlives a revocation. **As #1140 builds it:** (i) a storage node may answer a read from a cached view only while it holds a read lease (`0x1A`, R20) on every mutable record the view contains; every writer, in the commit that writes such a record, marks the record's holders revoked; (ii) when a holder is another process, the writer's commit returns only after `WRITER_WAIT` (2.3 s) on the monotonic clock, measured after `txn.commit()` returned, on every outcome; (iii) liveness is never decided from a TSO time; (iv) a cached view is one populate's values at one timestamp, and a read never mixes in a value from another timestamp. | [PROPOSED] (0.24; SEAM-05 R1, INV-IO-29, INV-IO-49); keeps [ARCH] scope from verified authority and cross-namespace identifiers rejected before submission (MVP §6 L387). The lease rule: [ARCH] amendment (operator ruling q40 B, 7 November 2026, 17:56 AEDT). Clauses (i)-(iv): [PROPOSED] (#1140; (iii) the XO's ruling (1) of 7 November 2026, clock-free and fail closed). Scope: q40 B covers cached views of mutable records, every leased family (operator ruling q52, 2026-11-08: "yes, it covers that wider cache") |

## 5 Versioning and compatibility

| Rule | Tag |
|---|---|
| Records, manifests, namespace descriptors, backup manifests and RPC schemas carry format/representation versions and authenticated namespace/security-domain context from the first stored object. | [ARCH] (MVP §4 L339) |
| Unknown required profiles or capabilities are rejected, never stripped or replaced with a weaker implementation. | [ARCH] (MVP §4 L333) |
| Shared record and RPC versions permit staged rollout; unsupported required format/security capabilities fail explicitly. | [ARCH] (CONF §1.3 L74) |
| Baseline formats reserve an authenticated extension context (the `ext` TLV area) so the confidential layer can add claims without rewriting core logic. | [ARCH] (CONF §1.3 L74) |
| Schema extensions follow the compatibility protocol rather than a second object engine. | [ARCH] (MVP §21 L1578) |
| `key_format` changes create a new key range; no automatic conversion. | [PROPOSED] |
| Optional fields are added under new protobuf field numbers; old readers ignore them. | [PROPOSED] |
| A broker never rewrites a record whose `schema_version` is newer than it knows (protobuf would drop unknown fields); such writes fail with `MD_SCHEMA_TOO_NEW` (retry on an upgraded instance). | [PROPOSED] |
| Write ceilings: `DeploymentDescriptor` records the highest schema version per family that writers may use; it is raised only after every live `BrokerInstance` reports support. A new required capability becomes writable the same way. | [PROPOSED] |
| Plugin-owned records (BindingState, ProcessingState, plugin job payloads) carry no compatibility guarantee across plugin changes; no historical scans, conversion or rollback. | [ARCH] (MVP §20 L1458; COV §4 L125) |
| TiKV, PD and client versions are pinned in M0; upgrades follow the database's supported rolling procedure (SEAM-19) and rerun CT-MD-38. | [ARCH] (MVP §6 L395); [PROPOSED] procedure link |
| Changes that affect active metadata members roll out in bounded rolling groups with declared minimum availability and quorum checks; at most one TiKV store or PD member per rolling group in a three-member deployment. | [ARCH] (DIST §5 L138); [PROPOSED] group size |
| The §4 contract and format work of this seam completes before broad feature growth; later changes to those decisions update the architecture plan and affected companion contracts in the same change. | [ARCH] (MVP §4 L349) |
| `MetadataAuthority`, the broker contract and the MD record schemas are part of the versioned baseline-to-confidential (C1) handoff, proven during M0/M1 and maintained through M2/M3; a later schema extension follows this compatibility protocol rather than a second object engine. | [ARCH] (COV §10 L240; MVP §21 L1578) |
| `crates/nv-stx-metadata` exports `pub const SEAM_VERSION: &str = "0.1";` and golden fixtures pin every family's bytes. | [PROPOSED] (brief §4) |

## 6 Failure semantics

Error codes [PROPOSED]: meanings are this seam's; `ErrorKind` and `RetryClass` are SEAM-20 §3.6 (MD table), and the S3 and management HTTP renderings follow from the kind through SEAM-20 §3.20/§3.21 (S3 code names from SEAM-07). A different external rendering for one code is a per-code override requested from SEAM-20, never stated here.

| Code | Meaning | Kind (SEAM-20 §3.6) | RetryClass | S3 / HTTP rendering (SEAM-20 §3.20, §3.21) |
|---|---|---|---|---|
| `MD_CONFLICT` | Write-write conflict after the broker's bounded retries | `overloaded` | `backoff` | `SlowDown` 503 / 503 |
| `MD_AMBIGUOUS_COMMIT` | Commit outcome unknown; carries the `CommitId` | `outcome_unknown` (effect `unknown`) | `reconcile`, never blind replay | `InternalError` 500 / 500, after IO reconciliation fails |
| `MD_QUORUM_UNAVAILABLE` | TiKV region or PD/TSO quorum unavailable | `quorum_unavailable` | `backoff` | `ServiceUnavailable` 503 / 503 |
| `MD_AUTHORITY_UNAVAILABLE` | Fresh authorization or namespace state unreadable | `authority_unavailable` | `backoff` | `ServiceUnavailable` 503 / 503; never empty success |
| `MD_CATALOG_UNAVAILABLE` | Infrastructure domain unavailable and no valid signed routing generation | `authority_unavailable` | `backoff` | `ServiceUnavailable` 503 / 503 |
| `MD_SCOPE_VIOLATION` | Request outside scope (foreign namespace, forged prefix, family outside the scope's purpose) | `permission_denied` (concealed) | `no` | Concealment table (SEAM-20 §3.9): the same response as a missing resource; audited |
| `MD_OWNERSHIP_MISMATCH` | Header owner differs from key or scope | `integrity_failure` | `no` | `InternalError` 500 / 500 through the concealment table; alert, audit |
| `MD_BOUND_EXCEEDED` | Transaction, scan, value or key bound exceeded | `limit_exceeded` | `no` | `InvalidArgument` 400 / 400 |
| `MD_KEY_MALFORMED` | Key decode failure | `integrity_failure` | `no` | `InternalError` 500 / 500; alert |
| `MD_VALUE_MALFORMED` | Value header decode failure: bad magic, header/key mismatch, invalid or unknown `value_protection`, CRC mismatch | `integrity_failure` (to be registered in SEAM-20 §3.6) | `no` | `InternalError` 500 / 500; alert |
| `MD_UNKNOWN_REQUIRED_CAPABILITY` | Unknown required capability or profile | `unsupported_feature` | `no` | `NotImplemented` 501 / 501 |
| `MD_SCHEMA_TOO_NEW` | Record newer than this broker can rewrite | `unsupported_feature` | `reselect` (an upgraded broker instance) | If surfaced after reselection: `NotImplemented` 501 / 501 |
| `MD_SNAPSHOT_TOO_OLD` | Requested timestamp at or below safe point | `fenced` | `after_change` | Job fails explicitly; HTTP 409 |
| `MD_LEASE_FENCED` | Lease expired and fenced | `fenced` | `after_change`; job restarts from a new explicit snapshot | Job fails explicitly; HTTP 409 |
| `MD_INSTANCE_FENCED` | Broker instance lease lost | `fenced` | `reselect` | `ServiceUnavailable` 503 (server-instance override of `fenced`, SEAM-20 §3.20) / 409 |
| `MD_TOKEN_INVALID` | Continuation token rejected | `invalid_argument` | `no` | `InvalidArgument` 400 / 400 |
| `MD_INDEX_NOT_READY` | Index building or failed | `not_ready` | `backoff` | `ServiceUnavailable` 503 / 503 |
| `MD_FEED_GAP` | Consumer behind retained outbox history | `stale_generation` | `after_change` (explicit reset or rebuild) | Job state `incomplete`; HTTP 409 |
| `MD_OUTBOX_BACKPRESSURE` | Namespace outbox budget full | `overloaded` | `backoff` | `SlowDown` 503 / 503 |
| `MD_DEADLINE` | Deadline expired before completion | `deadline_exceeded` | `backoff` | `ServiceUnavailable` 503 / 504 |
| `MD_GUARD_KEY_UNKNOWN` (0.17) | A `ReadPolicyState` key naming a caller-chosen ID has no record in the namespace (foreign, deleted or invented alike; §3.16 skeleton item (d) step 5) | `stale_generation` | `refresh` (the LB refreshes its view and retries once) | Not client-facing (C2 only); after the refresh, the LB fails the request closed as its own SEAM-14 decision |
| `MD_BUCKET_EXISTS` (0.32) | CreateBucket: the name's BucketNameCatalog `0x02` entry exists in the namespace and names a bucket of another owner (§3.6.1) | `already_exists` | `no` | S3 `BucketAlreadyExists` 409 (the fragment's per-code `s3` override of SEAM-07 §3.23's catalogue code; the kind default is `BucketAlreadyOwnedByYou`) / 409 |
| `MD_BUCKET_OWNED` (0.32) | CreateBucket: the name is already a bucket of the calling principal in the namespace (§3.6.1) | `already_exists` | `no` | S3 `BucketAlreadyOwnedByYou` 409 / 409 |
| `MD_BUCKET_NOT_EMPTY` (0.32) | DeleteBucket: the bucket holds at least one ObjectHead `0x10` or MultipartUpload `0x30` row at the transaction's read timestamp (§3.6.1) | `state_conflict` | `no` | S3 `BucketNotEmpty` 409 (the fragment's per-code `s3` override of SEAM-07 §3.23's catalogue code; the kind default is `InvalidRequest` 400) / 409 |

| Situation | Behaviour | Tag |
|---|---|---|
| Metadata quorum loss | Mutations stop; fresh-authorization reads fail; no fallback to local state, other nodes' caches or the host journal. | [ARCH] (MVP §6 L500; §12 L969; §18 L1354) |
| Explicit read lease policy under quorum loss | Not offered in M1; reads fail closed. | [PROPOSED] (OD-MD-10) |
| Catalog unavailable | Operations with a still-valid signed routing generation and healthy namespace authority continue; membership, budget and placement changes wait. | [ARCH] (MVP §6 L426) |
| PD/TSO unavailable | No new transactions or snapshot leases; existing leases expire normally; GC pauses. | [PROPOSED] |
| GC coordinator lost | Advancement pauses; alert when safe-point age exceeds 30 min. | [ARCH] pause (MVP §6 L405); [PROPOSED] threshold |
| Broker instance hang beyond lease TTL | Coordinator expires then fences its lease; the instance aborts all transactions and snapshots on recovery and re-registers. | [PROPOSED] |
| Crash during publication | Crash states reserved, data durable, manifest staged, committed, abandoned are reconciled from StagingLease `state`, the PublicationMarker `outcome` (`Committed` or `Abandoned`) and head state; no partial object is exposed. | [ARCH] (MVP §9 L601); [PROPOSED] record mapping |
| Probe or evidence-collector timeout | Never deletes data or rewrites database membership. | [ARCH] (MVP §3 L278; CONF §5.7 L276) |
| Shared database failure | Reports correlated impact across all resident namespaces; recovery preserves all owners. | [ARCH] (MVP §18 L1297; FUTURE-AI-DATA-CENTER-PLAN §9 L147) |
| Combined-production DPU or server loss | Removes ingress, storage, its telemetry publisher and any TiKV/PD members at once; surviving-capacity, quorum and recovery budgets model that joint event, and voter placement (SEAM-11) never puts more members on one server than the quorum can lose. | [ARCH] (MVP §3 L236; §11 L758; §18 L1317) |
| PD leadership loss, database corruption, loss of all local state | Each has a runbook (SEAM-19); successful fragment repair alone is not proof of full-cluster recoverability. | [ARCH] (MVP §17 L1208) |
| TiKV/CP-023 unavailable for normal service | The host's independently authenticated `/v1/recovery` interface can inspect evidence, import signed bundles and restore qualified control/KMS state; its specification lists exactly which operations work without quorum. It never substitutes for MD records. | [ARCH] (ADMIN §9.4 L320-L322; MVP §15 L1029) |
| Recovery error reporting | Distinguishes no quorum, provider unavailable, lost device and unavailable external dependency. | [ARCH] (COV §3 L91) |

## 7 Security and isolation

- [ARCH] A namespace is an enforced authority and data domain, not a key prefix (MVP §6 L411); random IDs and optional database filtering alone are insufficient (MVP §6 L413).
- [ARCH] TiKV keyspaces/prefixes are partitioning only (MVP §6 L387); isolation is enforced by the broker deriving scope from verified authority (INV-MD-02) and checking ownership in both key and value (INV-MD-05).
- [ARCH] The baseline trusted metadata provider may process several namespaces' sensitive indexes inside its trusted boundary; protection from the provider or infrastructure administrator requires the confidential profile (MVP §6 L389).
- [ARCH] A compromised tenant worker cannot obtain raw pooled DB/PD authority or request foreign records through the broker (MVP §18 L1299); `ScopedCatalog` has no raw ranges or transactions (§3.17).
- [ARCH] Super administration does not expose raw database access or bypass Object Lock/retention (ADMIN §2 L87; CONF §5.6 L243).
- [ARCH] Invocations never contain raw database connections (MKT §9 L392); settings resolvers expose no direct TiKV access (PCFG §5 L101).
- [ARCH] TiKV/PD processes gain no hardware attestation by running on an admitted card (MVP §3 L260); their peers are authenticated with service identities from SEAM-13, and TiKV traffic is authenticated TCP/gRPC (MVP §6 L397).
- [ARCH] Errors from object and index APIs never disclose inaccessible names, values or counts (ADMIN §9.2 L289); [PROPOSED] `MD_SCOPE_VIOLATION` is mapped to the same external response as a missing resource.
- [ARCH] Replayed recovery state cannot revive old credentials or writer ownership, reduce retention or map data into another namespace (MVP §18 L1300).
- [ARCH] Dedup reuse is limited to one namespace and one encryption-profile/domain; FingerprintIndex keys include `security_domain` (MVP §10 L633; MVP §6 L477).
- [PROPOSED] The continuation-token root (SEAM-13 §3.19 ring purpose `cp019-token-root`), like TiKV client certificates, lives with CP-019's service credentials and is never written to TiKV, the infrastructure catalog or the host journal, nor delivered to nv-stx-lb.
- [PROPOSED] The only write nv-stx-lb can cause through the adapter is `AppendMeterCheckpoint` into partition 0 of an assigned namespace's outbox; it cannot read what it wrote, name another namespace or impersonate another node (§3.16).
- [PROPOSED] Vendor TiKV/PD administration tools (which ones exist and their behaviour on the pinned release are qualified in M0) are break-glass infrastructure tools under SEAM-19 runbooks; no supported product function requires them [ARCH] (ADMIN §1 L15; COV §1 L11).
- [ARCH] Internal safety-critical algorithms expose scoped proposals and inspected outcomes, never public raw database authority (MVP §4 L318); APIs exposing arbitrary database transactions to tenant code are rejected and no untrusted code runs inside the metadata commit transaction (MVP §20 L1503).
- [ARCH] Shared database files are governed by MVP §6 and never exposed through namespace segment access (MVP §5 L359).
- [ARCH] A metadata-only COPY reuses protected records only inside the same namespace when security domain, retention and key policy allow; cross-namespace source identifiers are rejected (MVP §7 L528).
- [ARCH] A future confidential namespace never shares keys, data, indexes, caches or recovery state with ordinary namespaces (MVP §4 L347).
- [ARCH] Customer datasets and production key stores are never attached to a development workspace (PDE §3 L58); development namespaces on fsp01 hold disposable synthetic data only (DIST §2.1 L45).

## 8 Performance and resource budgets

| Item | Value | Tag |
|---|---|---|
| Indexed LIST page of 1,000 results and selective indexed query | Provisional p99 < 100 ms on the NVMe metadata profile at declared concurrency; cold-cache and restricted-ACL cases reported separately | [ARCH] (MVP §18 L1264) |
| Namespace qualification scale | ≥ 10 million real object records with hot/deep prefixes and mixed ACL visibility | [ARCH] (MVP §18 L1248) |
| TiKV resource gate | Measure fixed deployment cost, incremental records/traffic and compaction/recovery load at admitted concurrency; reject load rather than move metadata off-DPU (`bluefield` profile; `generic-host`: §3.26) | [ARCH] (MVP §6 L391) |
| TiKV production sizing warning | Upstream guidance warns below 8 cores or 32 GiB; the B3220 dev card has 16 cores and 32 GB shared with the whole stack | [ARCH] (CHECK External Anchor L228); card facts brief §6 |
| Per-I/O cost | Telemetry and metering counters add no TiKV mutation, network message or contended global counter per I/O; they are batched per worker | [ARCH] (MVP §16 L1137, L1163: the rule is stated for telemetry counters). Scope note [PROPOSED] (lane nv-stx, SEAM-03 owner, 13 November 2026): the cited lines do not govern the read lease's `0x1A` rows, which rest on the operator's q40 B amendment (INV-MD-62). Their per-read cost is a performance matter for the M-run (q110), not an [ARCH] deviation |
| GET routing | No second TiKV lookup solely for routing | [ARCH] (MVP §12 L884) |
| Publication transaction | One pessimistic transaction of ≤ ~19 keys for a simple PUT (§3.9); one commit round trip after the guarded reads (the pinned client's commit round trips are measured in M0) | [PROPOSED] |
| Policy stripe contention | Benchmark publications per bucket with S ∈ {4, 16, 64} in M1 | [PROPOSED] (MVP §6 L498) |
| Outbox partition throughput | Benchmark per-partition commit rate; raise default `P` if the head key limits throughput | [PROPOSED] (OD-MD-06) |
| Starting dev preset on BF3 B3220 (to be measured, not a commitment) | TiKV memory cap 6 GiB with an explicit block-cache size of 2 GiB, 4 cores; PD 1 GiB, 1 core; CP-019 broker 1 GiB | [PROPOSED]; presets are owned by SEAM-19 and set every cache and memory capacity explicitly rather than relying on vendor defaults; the configuration keys and how the pinned TiKV/PD release honours them are qualified in M0 (MVP §3 L230 "qualified small resource settings") |
| Small-object read path | Benchmark batched metadata lookup for small objects against per-request lookups | [ARCH] (MVP §18 L1233) |
| Management load | Management work (inventory lists, billing close, plugin changes) runs in separate bounded queues on the shared metadata service and cannot stall quorum, audit, repair or recovery progress under foreground S3 load | [ARCH] (ADMIN §8 L256) |
| Huge manifests | Metadata lookups/retries and time to first byte are bounded: `ResolveRead` returns at most 16 pages and later windows are fetched while streaming | [ARCH] (MVP §18 L1307); [PROPOSED] window |

## 9 Stage applicability

Stage definitions follow MVP §21 L1554-L1585 and PDE §7 L139-L154. Cells or clauses without a tag are [PROPOSED] staging of this seam's work; every M0-M3 exit claim inherits the test-evidence gates of MVP §18 L1289-L1291 [ARCH], and a plan-review PASS is not evidence that any gate has passed [ARCH] (CHECK L23).

| Stage | Frozen | Built | Qualified / evidence | On fsp01 BF3 (B3220, single card) | Needs more hardware |
|---|---|---|---|---|---|
| M0 | Key format v1, family registry, value header, `MetadataAuthority`/`ScopedCatalog`/`InfraCatalog`/`AdminDomain`/LB adapter signatures, search body schema, MVCC lease protocol, error codes; continuation payload v1 in the SEAM-02 envelope; cross-seam additions frozen with their requesters: audit families (namespace `0x90`-`0x93`, infrastructure `0x12`-`0x15`, administrative `0x20`-`0x22`) and the mandatory `audit-sealer` consumer (SEAM-18), outbox `class_filter` on consumer reads and the LB adapter `AppendMeterCheckpoint` (SEAM-25 §9, OD-MD-22), the `MeteringReconcile` per-bucket version count `count_bucket_versions` (SEAM-25 OD-BIL-23, OD-MD-26), `LookupLimits` and `limits.changed` (SEAM-21), `touched_keys` in outbox events, `retiring_since_ts` on RecordDirectory reclamation candidates, the `0xB0` kind `0x05` and `0x0B` `sub:u64` suffix (SEAM-24 OD-BAK-07, §3.12.1), and the recovery-barrier and partition-frontier formats (`RecoveryBarrier`, `Frontier`) that SEAM-24 `BarrierVector` and its M1 scheduled Full/Incremental checkpoints use (SEAM-24 §3.7.2, §9 M0), PF families `0x25`-`0x28` (`0x25` written from M2) and the RecordDirectory locator form (SEAM-04), LK families `0x0F` (namespace) and `0x16`-`0x18` (infrastructure) (SEAM-06), profile families `0xC0`-`0xC2` (SEAM-02), ObjectVersionOrder `0x19`, PublicationMarker outcomes, the StagingLease value and the version release row (SEAM-05, SEAM-16); endpoint families `0x04`, `0x05`, `0x19`, `0x1A` (SEAM-12) and topology families `0x1B`-`0x20` (SEAM-11); AUZ families (administrative `0x03`-`0x06`, `0x0C`, `0x0E`, `0x0F`, `0x23`-`0x2A`; namespace `0x07` subject and `0xFF` SID lookup rows, `0x42`-`0x44`) and the guard-key mapping (SEAM-14); LB adapter `LookupCredential`, `ReadPolicyState` and `ReadTimeState` (SEAM-14, SEAM-06; OD-MD-12, OD-MD-23); `schema_id` allocation (SEAM-25 OD-BIL-12); [ARCH] Section 4 contracts and initial versioned record schemas with interface/schema ownership, completed before broad feature growth (MVP §21 L1570; §4 L349); schema digests qualified (CPD §6 L248) | Codec + golden fixtures; prototype broker on real single-member TiKV/PD | [ARCH] Pin exact Rust client, TiKV, PD, native deps, Arm64/BSP build and record the client's support position and qualification route (MVP §6 L395); record the TiKV/PD release in the development bill of materials (PDE §2 L23); qualify GC APIs and the registration/fencing protocol (MVP §6 L407); test every broker path including empty-prefix, range-end and admin operations (MVP §6 L387); whole-stack resource fit and metadata-adapter contracts (MVP §21 L1570); actual BF3/BF4 access, DPU-accessible development storage and full ARM64 dependency fit with no non-BlueField fallback (PDE §8 L157); qualify the nv-stx-lb metadata adapter (MVP §23 L1684) | Partly. Yes for: single-member TiKV/PD with its state on the 1 TB NVMe `/mnt/kingston1tb` (development storage evidence only, operator decision, 31 October 2026 (D24)), broker paths, codec on Arm64, GC protocol logic with several broker processes (protocol evidence only, not failure-domain evidence), BF3 combined-target resource fit, local-IPC adapter. No for: the "DPU-owned shared XFS pools" deliverable, because `/mnt/kingston1tb` is host-exported NVMe-oF (MVP §1 L48 constraint 3 not met; label every object-data result development-only); metadata WAL/SST on DPU-owned NVMe isolated from bulk object writes (MVP §5 L365; §18 L1232), because under D24 TiKV/PD state shares that host-exported disk with the object pool; remote adapter over a real inter-DPU fabric | BF4 SKU for the second combined target (MVP §21 L1570; §3 L230); a BF3/BF4 with DPU-owned data NVMe for the XFS deliverable and the metadata WAL/SST; a second card for the remote adapter. These are M0-M3 release-gate evidence run only on operator-provided hardware and never gate a development stage (D24) |
| DEV-0 | - | [ARCH] Real CP-019 TiKV/PD slice installed through the production framework; on-card XFS/TiKV/S3 and restart recovery (PDE §7 L145; MVP §21 L1560): codec, namespace + infrastructure + administrative domains, publication, LIST, DELETE, multipart, quotas records, outbox | Restart/kill TiKV, PD, broker and storage mid-publication; reconcile; full-stack fit | Yes, single-member; TiKV/PD state and object data both live on the 1 TB NVMe `/mnt/kingston1tb` (host-exported NVMe-oF), and every result from it is labelled development storage evidence only (D24); requires the clock preflight below | - |
| DEV-1 | - | Metadata transactions in causal traces (CPD §6 L267); `S/metadata/health` and `/gc-status` through MGT/CLI/MCP; fixtures through product APIs | No direct DB edits or DB control plane in tools [ARCH] (PDE §1 L15; §7 L153) | Yes | - |
| DEV-2 | - | ProcessingState, Job, BindingState, outbox `object.committed` and `ScopedCatalog` used by CP-007/CP-008 | Real receipts/jobs/publication [ARCH] (PDE §7 L147) | Yes | - |
| DEV-3 | - | CP-001..CP-005 outbox/snapshot consumers, CP-017 record-directory handshake, CP-018 descriptors, CP-023 administrative domain, typed indexes and search, GC coordinator with CP-002/CP-005 readers | [ARCH] Deployment-wide MVCC retention coordination exists before snapshot inventory or backup is accepted (CPD §6 L242) | Functional single-member only | Multi-member behaviour |
| DEV-4 | - | 3-member TiKV/PD on independent cards, then 5 | Node failover, PD leader loss, voter placement per rack, combined-DPU loss with its metadata members (MVP §18 L1317), CT-MD-24 multi-node | No | ≥ 3 independent cards (5 for the two-failure target), BF4, real fabric |
| M1 | Record schemas used by M1 features, including the NamespaceStaging (`0x31`) format and BackupRecord family needed for initial backup/restore | CP-019 delivered with MVCC GC coordination (MVP §6 L407); core S3/multipart/list/search; 3-4 node BF4 replicated storage; initial backup/restore: snapshot-lease export and staged restore with promotion (MVP §21 L1571; COV §2 L53; §4 L105), with deployment-wide MVCC retention in place before backup is accepted (CPD §6 L242) | [ARCH] Conflicts/retries, ambiguous commit resolution, pessimistic locking, snapshot/GC coordination, TLS and node failover on Arm (MVP §6 L395); same-name namespace isolation (MVP §21 L1571); combined BF3 and BF4 single-DPU development with the real metadata stack (MVP §21 L1580); [PROPOSED] recovery ordering and the transactional TiKV backup/restore path qualified at M1 (SEAM-24 OD-BAK-22 (a), re-run at M2 under the continuous profile), as part of the [ARCH] backup gate (MVP §14 L1007) | BF3 combined single-node evidence only (labelled development, not production durability) | 3-4 BF4 nodes; BF4 combined card |
| M2 | - (barrier and frontier formats are frozen at M0) | Continuous backup/PITR on the M0 barrier formats, qualified under the continuous profile with the OD-BAK-22 re-run (MVP §21 L1572; COV §2 L53), full Windows descriptor records and propagation jobs, 5-voter EC control plane | Rack-loss and quorum tests with metadata/PD quorum checked separately (MVP §18 L1304); isolated restore; PITR/RPO qualification (COV §4 L105) | Functional checks only | Multi-rack topology, 5+ cards |
| M3 | - | 8-64 node operation; BF4 separate, combined and mixed-placement profiles with measured namespace counts; rolling upgrades of TiKV/PD/CP-019 [ARCH] (MVP §21 L1573) | [ARCH] Sustained scale/fault evidence before production support is advertised; test 32 under the M3 sustained-load profile (MVP §6 L395; §18 L1339); p99 targets; 10M-object namespaces | No | Production BF4 cluster |

fsp01 notes [PROPOSED unless marked]:

- Metadata data directory: TiKV/PD development state lives on the 1 TB NVMe `/mnt/kingston1tb`, in a directory of its own beside (never inside) the object XFS pool, with a free-space floor alarm (OD-MD-21 closed, operator decision, 31 October 2026 (D24), superseding D5 for development data). That disk sits on the host bus and reaches the BF3 as the host's NVMe exported over NVMe-oF/RDMA (observed 31 October 2026), so it meets neither [ARCH] MVP §1 L48 constraint 3 nor the DPU-owned NVMe metadata WAL/SST isolated from bulk object writes that [ARCH] MVP §5 L365 and §18 L1232 ask for. Every MD result from it, whether metadata alone or dependent on object data (publication, GC handshake, backup, restart recovery, latency), is labelled development storage evidence only, never durability, card-owned-disk or performance-qualification evidence. PD/TiKV start only once that disk is mounted and identified; if it is missing they do not start, and they never fall back to the boot SSD. The card's 128 GB boot NVMe (KIOXIA BG4 / Toshiba KBG40ZPZ128G, root ext4) carries only the OS and the installed nv-stx software, packages, configuration and host journal, plus the development KMS state at `/var/lib/nv-stx/dev/kms` (D28 (a)), never TiKV/PD state; repartitioning or reformatting it stays prohibited, and the eMMC is never wiped as part of the plan (the D5 permissions stay, but nothing relies on them). The card's SSD dropped off the bus on 29 October 2026 (recovered via BMC), so runs carry a `card-guard` heartbeat timeout and pull back only on a throttle signal (operator decision, 1 November 2026 (D25); no run-length cap). Losing the 1 TB NVMe or its NVMe-oF export loses the single metadata member and the object pool together, with no second replica to recover from; the host still boots from the boot SSD without it.
- Clock: the card has no time sync and boots more than a year behind. PD timestamps, lease expiry, TLS validity and retention time policy all depend on time. The DEV-0 preflight must set and verify time from the host before starting PD/TiKV and refuse to start the metadata stack while time status is uncertain (time policy SEAM-06). PD behaviour after a backwards clock step is qualified in M0, not assumed.
- Binaries: no Rust toolchain on the card; CP-019 is built off-card for `aarch64-unknown-linux-gnu`/glibc 2.35; TiKV/PD ARM64 artifacts are taken from PingCAP releases and qualified for the exact card OS and resource profile [ARCH] (PDE §8 L176).
- Resource baseline: about 2.0 GB of 32 GB is used at idle by resident software (OVS, kubelet, DMS); the fit budget counts it.
- What fsp01 cannot prove: independent quorum, node or rack failover, voter placement, PD leader loss across nodes, remote adapter over a real inter-DPU fabric (the `p0`/`p1` port-to-port loopback is one card, not a fabric), BF4 fit, DPU-owned data storage, sustained M3 scale [ARCH] (PDE §2 L41; MVP §3 L232, L254; DIST §2.2 L73). Starting extra TiKV or PD processes on the card to imitate replicas or voters is forbidden [ARCH] (MVP §3 L232). Under operator decision, 31 October 2026 (D24), these items, including the DEV-3 multi-member and DEV-4 multi-card rows above, are M0-M3 release-gate evidence run only on operator-provided hardware; they never block or gate a development stage, which completes on the single fsp01 BF3.
- Consistent metadata snapshots of the development workspace use real quiescing/checkpoints; other captures are labelled crash-consistent and recovered through normal product startup [ARCH] (PDE §6 L135).

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-MD-01 | Escape codec round-trip; property test `a < b` iff `enc(a) < enc(b)` over random byte strings including `0x00`/`0xFF` | unit |
| CT-MD-02 | Decoder rejects malformed escapes and trailing bytes | unit |
| CT-MD-03 | `strinc`/prefix ranges cover exactly the prefix set; empty prefix; prefixes ending in `0xFF` or containing `0x00`; all-`0xFF` input errors | unit |
| CT-MD-04 | Hex golden fixture for one key and one value of every family in every domain, including: ObjectVersion keyed by the 16-byte `generation` with `version_seq` and `PublicVersionId` variant in the value; ObjectVersionOrder `0x19`; ManifestPage `0x20` whose body is a SEAM-04 page-body fixture byte for byte, plus the `external_page` form (flag bit 2, 80-byte locator); `ManifestRootRef`; RecordDirectory with 80-byte locators, `ReprTag` triple and `stripe` reference; `0x24`-`0x28`; NamespaceFence `0x0F`; profile families `0xC0`-`0xC2` (BucketEncryptionProfile with mode `none`); MultipartPart with `part:u16`; infrastructure `0x12`-`0x20` (EndpointAlias keyed by reversed labels, EndpointTombstone keyed `(endpoint_id, inv_u64(generation))`, TelemetryAssignment with a 16-byte `ShardId`, PlatformResourceOwnership including the `0xFF01` OwnerCatalogEntry key); administrative `0x03`-`0x06`, `0x0C`, `0x0E`, `0x0F`, `0x20`-`0x2A`; namespace IdentityMapping `0x07` (a Principal subject row, a Group subject row, and an `0xFF` SID lookup row in state Active and in state Retired), `0x42`-`0x44`, audit `0x90`-`0x93`; the ProcessingState version release row with zero `binding_id`; BudgetGrant kinds `0x00`-`0x04` with their zero-when-absent fields; `0xB0` kinds `0x05` and `0x0B` with `sub:u64`. Neighbour-owned bodies use the owning seam's fixtures. Body half (0.9): the six §3.6.11 bodies round-trip byte for byte against `fixtures/publication-bodies/v1/`, and every R1-R8 negative is refused (`tests/ct_md_04_publication_bodies.rs`); 0.24 adds R19's `payload_sha256` cases (present 32 B, absent decoded as `None`, 31 and 33 B, explicit empty, on a delete marker) | golden-fixture |
| CT-MD-05 | Value header fixtures; unknown required capability rejected; missing/unknown `value_protection` rejected, and a value whose `value_protection` byte is `0x00` (zeroed or truncated) is rejected with `MD_VALUE_MALFORMED`, never read as none, paired with valid `0x01` none and `0x02` sealed fixtures; CRC mismatch rejected | golden-fixture |
| CT-MD-06 | Identical key/value bytes on Arm64 and x86_64 | golden-fixture |
| CT-MD-07 | Header-owner versus key-owner mismatch rejected before release (controlled broken test double, paired with an intact read) | unit, real-card |
| CT-MD-08 | Broker rejects raw range/admin APIs, reverse/boundary scans, forged transaction members and foreign continuations (MVP §18 L1295) | real-card |
| CT-MD-09 | Two tenants x two namespaces with identical bucket/key/user names: independent IDs and records; cross-namespace attempts fail without disclosure (MVP §18 tests 1-2) | real-card |
| CT-MD-10 | Namespace creation adds records only (no new stores, PD members or processes) | real-card |
| CT-MD-11 | Publication atomicity: kill broker/TiKV between every step; never a partial head/version/index/outbox | real-card |
| CT-MD-12 | Ambiguous commit: inject commit timeout; the marker `outcome` resolves it (`Committed` or `Abandoned`); racing the publication transaction against an abandonment CAS on the same `CommitId` admits exactly one; absence alone is never read as commit; no duplicate publication | real-card |
| CT-MD-13 | Revocation-versus-publication race through the SEAM-14 guard keys: namespace and bucket stripes, a folder change that bumps only its FolderSecurity record while a descendant publication that listed it conflicts, and credential revocation | real-card |
| CT-MD-14 | Conditional overwrite races (If-Match, If-None-Match) | real-card |
| CT-MD-15 | Read-after-write from another broker instance (single card) and another node (cluster) | real-card, multi-card |
| CT-MD-16 | LIST semantics: order, prefix/delimiter, StartAfter, 1,000 cap, delete markers, exact keys with repeated/trailing slashes and different Unicode forms | real-card |
| CT-MD-17 | Continuation token = SEAM-02 envelope + §3.10 payload: tamper of any envelope header byte (AAD) or payload byte, wrong `token_kind` for the route, cross-namespace, cross-bucket, cross-principal, query mismatch, expiry from `expires_at_ms`, `cp019-token-root` ring rotation (`VerifyOnly` key still opens, retired key fails); a later page request that omits `start-after` still succeeds because the fingerprint excludes it; every failure is the single `MD_TOKEN_INVALID` | unit, real-card |
| CT-MD-18 | Delimiter LIST over a folder with 1M descendants examines a bounded number of keys | real-card |
| CT-MD-19 | Restricted-ACL LIST returns truncated pages within budget without leaking names or counts | real-card |
| CT-MD-20 | Index build: `Building` returns `MD_INDEX_NOT_READY`; backfill + catch-up reaches `Ready` with correct watermark; no false completeness | real-card |
| CT-MD-21 | Search rechecks authorization for hits, counts and facets | real-card |
| CT-MD-22 | Outbox: gap-free per partition, at-least-once with idempotent consumer, barrier consistent across a multi-partition transaction | real-card |
| CT-MD-23 | Outbox budget full produces backpressure; mandatory consumer events never dropped | real-card |
| CT-MD-24 | MVCC GC (MVP §18 test 32): registration and renewal racing advancement, coordinator loss, lease expiry and resume on another node, each paired with a successful valid-snapshot read under active GC | real-card (protocol), multi-card (failover) |
| CT-MD-25 | Safe point monotonic; no management or catalog API can advance it | real-card |
| CT-MD-26 | Broker instance paused beyond TTL is fenced; its transactions abort | real-card |
| CT-MD-27 | LB adapter rejects forged scope, unassigned namespace, stale policy generation and foreign route hints; exactly one authoritative lookup per GET | real-card |
| CT-MD-28 | Hint invalidation on gaps/reconnect/expiry; null-version overwrite race keeps generations distinct | real-card |
| CT-MD-29 | Compromised plugin worker cannot reach raw DB or foreign records through `ScopedCatalog` (MVP §18 test 3) | real-card |
| CT-MD-30 | Binding state compare-exchange semantics and size bounds | unit, real-card |
| CT-MD-31 | Schema lint: infrastructure-domain schemas (catalog families, the endpoint and topology families `0x19`-`0x20`, and the protected ownership, time and audit families `0x0F`, `0x10`, `0x12`-`0x18`) contain no object-name, user-metadata, ACL, key-material or per-object lock fields | unit |
| CT-MD-32 | Namespace ID never reused; endpoint generation tombstone blocks old tokens | real-card |
| CT-MD-33 | Quorum loss: mutations fail, fresh-authorization reads fail, no local fallback, no empty list | real-card (stop PD/TiKV), multi-card |
| CT-MD-34 | Catalog unavailable with a valid signed routing generation | multi-card |
| CT-MD-35 | Export contains only own records; restore into staging; promotion advances epoch and leaves neighbours byte-identical | real-card |
| CT-MD-36 | Namespace deletion blocked by retained versions; other namespaces unchanged | real-card |
| CT-MD-37 | TiKV/CP-019 down: nv-stx-agent host APIs work, product APIs report unavailable, no host-journal writes of tenant data (CPD §6 L253; PCFG §7 L212) | real-card |
| CT-MD-38 | Pinned client qualification: conflict retry, pessimistic lock cleanup, TLS, node failover on Arm | multi-card |
| CT-MD-39 | TiKV/PD/CP-019 fixed and incremental cost per namespace on BF3 and BF4, with many dormant plus several active namespaces, shared compaction/GC retention running (MVP §18 L1295; §23 L1680) | real-card per SKU |
| CT-MD-40 | 10M-object LIST/search profile with cold-cache and restricted-ACL cases separate | real-card (development), multi-card (production) |
| CT-MD-41 | Metadata-value encryption on and off independently; raw profile makes no KMS call | real-card |
| CT-MD-42 | Fingerprint index absent: GET, repair and reclamation work (MVP §18 test 34) | real-card |
| CT-MD-43 | Reuse pin versus retirement race on one RecordDirectory entry | real-card |
| CT-MD-44 | Rolling upgrade: newer-schema record not rewritten by an older broker; required-capability write ceiling | real-card |
| CT-MD-45 | Workspace lint: only `cp-019-tikv-metadata` depends on the TiKV client; no other crate builds keys | unit |
| CT-MD-46 | Adapter substitution: a boundary-failure test adapter implementing `MetadataAuthority` passes the same conformance suite as CP-019 for scope, ownership, guard and error semantics, and persistent-format round trips survive a broker restart (MVP §4 L349); the test adapter never satisfies integration acceptance (MKT §11 L553) | unit, real-card |
| CT-MD-47 | Huge manifest (≥ 100,000 pages): bounded `ResolveRead` window, bounded metadata lookups/retries and measured time to first byte (MVP §18 L1307) | real-card |
| CT-MD-48 | Placement aggregates reconciled against RecordDirectory and physical inventory, including dedup, staging and migration copies, without a full manifest scan (MVP §18 L1313; §16 L1123) | real-card (development), multi-card |
| CT-MD-49 | Combined-role DPU loss: remove one card with its TiKV/PD members; surviving quorum serves, mutations resume, no record lost (MVP §18 L1317; §3 L236) | multi-card |
| CT-MD-50 | Safe-point strict bound: a registration at `protected_ts == safe_point_ts` is rejected; advancement never records a safe point equal to an active lease's `protected_ts`; paired with a successful registration just above it | unit, real-card |
| CT-MD-51 | Account mappings (`0x0C`): identical subject strings from two issuers or provider instances in one realm map to distinct records and grant nothing to each other (ADMIN §3.1 L116) | real-card |
| CT-MD-52 | Restore promotion sets unresolved writer locks `RecoveryBlocked`; heartbeat or reconnect of the old owner cannot reactivate them (MVP §6 L466; §7 L570) | real-card |
| CT-MD-53 | `FreshnessProvider` hook order: the kernel calls `before_commit` before `GuardedTxn::commit`, `before_acknowledge` before the client acknowledgement and `authorize_read` before read authority; a failing hook blocks the ack or read (MVP §4 L341) | unit, real-card |
| CT-MD-54 | Concurrent quota reservations for one scope through different broker instances (single card) and nodes (cluster) never overspend; overloading one namespace's uploads/search/compaction keeps memory bounded and other namespaces within their qualified targets (MVP §18 L1301; §6 L458) | real-card, multi-card |
| CT-MD-55 | Version listing: newest-first through ObjectVersionOrder, including delete markers and successive `null` versions; an exact-version read is one point read on `0x11`; a `versionId` copied from another key, bucket or namespace returns `NoSuchVersion` without disclosure | real-card |
| CT-MD-56 | LB adapter: `AppendMeterCheckpoint` rejects an unassigned namespace, a `producer_kind` other than 1 (`LbRelay`), including 0 and an unassigned code, a `producer_id` other than the one recorded for the authenticated peer's node and `producer_index`, and oversized parts, returns `Duplicate` on resend and offers no read; `LookupLimits` returns terms only for assigned scopes with their `limits_generation`; `limits.changed` arrives on `SubscribeInvalidations`; `LbReadPlan.ttl_ms` is relative and no absolute time crosses the adapter (paired with permitted controls) | real-card |
| CT-MD-57 | Outbox `class_filter`: a consumer filtered to `metering.evidence` receives only those events plus the frontier and never an object event; `touched_keys` lists every backed-up key the transaction wrote, split across events when it exceeds 16 KiB | real-card |
| CT-MD-58 | No ID minting in MD: static check that `nv-stx-metadata` and CP-019 enable no SEAM-02 mint feature; `resolve` returns `VersionRecordView` and only the kernel mints `ResolvedVersion`; `insert_namespace` rejects an ID present live or tombstoned | unit, real-card |
| CT-MD-59 | Lifecycle effects: each SEAM-02 §3.15 namespace transition performs the §3.20 MD effect and rejects transitions SEAM-02 does not allow (including `Suspended` → `Active` and `Suspended` → `Restoring` while `suspension_reason = dr_fenced`); the DR fence stores `suspension_reason = dr_fenced` in NamespaceOwnership and the NamespaceDescriptor mirror, and every transition out of `Suspended` clears it; a bucket entering `Deleting` releases its name in the same transaction and its `BucketId` stays tombstoned | real-card |
| CT-MD-60 | LB adapter reads: `LookupCredential` returns only a date- and region-scoped `CredentialAnswer` (no secret bytes on the wire), rejects a request missing `endpoint_generation`, `date` or `region`, answers identically for a foreign and a non-existent access key, and rejects an unassigned endpoint; `ReadPolicyState` returns guard generations and bucket context at one read timestamp and rejects more than 32 keys or any range/prefix input; `ReadTimeState` returns the three stored time-record values byte-exact with their §3.5 headers (revisions included) to an ingress-only LB member and carries no tenant data; each paired with a permitted control. (0.21) `LookupCredential` derives from the real `0x08` record read in one snapshot (unit half: `lb_adapter_tests.rs` over a store of real encoded rows; real-store half: scenario S10 of `tikv-pd-fit`, seed → `LookupCredential` → SEAM-14's SigV4 key, and the same key at another namespace's endpoint unknown); refusals before the read open no snapshot; (0.31, replacing 0.21's `AUZ_DEPENDENCY_UNAVAILABLE`) a malformed or foreign-owned `0x08`, and a sealed secret whose AEAD fails under a held ring, answer exactly as an unknown key (`AUZ_CREDENTIAL_UNKNOWN`, equal on status, `Display` and `Debug`), raise the integrity alarm once per record, cache nothing, and leave a healthy key in the same store deriving (`lb_adapter_tests.rs` `deny_malformed_or_foreign_owned_credential_state_fails_closed`, `lookup_credential_a_corrupt_sealed_record_answers_like_an_unknown_key_and_alarms_once`); (0.31) with no `s3-credential-seal` ring held for the scope, every key (active, revoked, unknown, foreign, malformed) answers the same `AUZ_DEPENDENCY_UNAVAILABLE` with no snapshot opened, and with the ring held the same keys keep their own answers (`lookup_credential_without_a_ring_answers_every_key_alike_before_any_read`); `serve_meta` dispatches methods 4 and 8 and refuses the rest before any read | real-card |
| CT-MD-61 | Scope purposes: a `MeteringReconcile` Admin scope reads `0x61` and `0x63` of its one namespace and gets `MD_SCOPE_VIOLATION` for any other family, any `0x11`/`0x19` read by key or range, any write and any second namespace; its `count_bucket_versions` under a lease of that namespace returns, at the lease timestamp, exactly the number of `0x19` entries of kind Object and of kind DeleteMarker in the bucket (fixture with noncurrent versions, successive `null` versions and delete markers, plus a version published after the lease timestamp that is not counted), carries no key, version ID or resume position, returns zeros for a foreign and a non-existent bucket alike, never returns a partial count, and gets `MD_SCOPE_VIOLATION` under any other purpose (OD-MD-26); an evidence v2 event is not emitted while a registered metering consumer reports `max_evidence_version` 1 | unit, real-card |
| CT-MD-62 | Backup and export reads: `scan_snapshot` under a `BackupReader` lease returns only the families SEAM-24 §3.7.4 backs up, with value bytes and §3.5 header byte-identical to the stored value (sealed values stay sealed) and S3Credential without `sealed_secret` (how both hold with R17's required field 6 is OD-MD-31; until it closes neither `0x08` nor its coupled `0x45` is read); the export path releases no MD record bytes, RecordIds, key envelopes or secret references | real-card |
| CT-MD-63 | Endpoint registry bytes: exact and longest-suffix virtual-host lookup over reversed-label EndpointAlias keys, an alias bound to at most one non-retired endpoint, generation bump writes an EndpointTombstone that is never deleted, and every endpoint or topology write advances RoutingGeneration `0x06` in the same transaction | real-card |
| CT-MD-64 | Version release row: written in the publication transaction and every release transition, and `ResolveRead` returns the release state read at the same snapshot timestamp as the version record (racing a release transition) | real-card |
| CT-MD-65 | LB adapter typing and invalidation stream. `cargo xtask check-layers` (SEAM-01 CT-WS-35) accepts `nv-stx-metadata` while `lb_adapter` and `Guard` are complete, with `nv-stx-types` and `nv-stx-errors` as its only first-party dependencies. That means no same-layer edge (no `nv-stx-s3`, `nv-stx-auth`, `nv-stx-locks` or `nv-stx-admission`) and no `nv-stx-telemetry` (`AppendMeterCheckpoint.producer_kind` is a `u8` code, §3.16). `ReadTimeState` values are byte-identical to the stored values, §3.5 header included. A `SubscribeInvalidations` batch carries a per-event `(partition, commit_order)` and `from`/`reached` frontiers, and a class-filtered skip in `commit_order` is not reported as a gap. Backlog overflow, or a `from` behind the retained outbox, yields `ResetRequired { resume_from }`. (0.25) `PolicyStateAnswer.namespace_authority`: an answer without it, each field zero or out of range, `trust_class` 0x0002, a 3-byte or unknown-code `authz_selection`, `read_audit` 0 or 3, and a view generation that differs from an answered `NsPolicy` stripe (stripe 0 and a non-zero stripe) are refused at decode and by the adapter (golden reject cases); CP-019 reads stripe 0 once in every snapshot, and the product path (no stand-in source) refuses while the fixture and bed paths answer. (0.32) `CredentialAnswer` fields 7-9: an absent, empty, unknown-code (0 and 6) or trailing-byte kind or home, a tenant home with a zero `TenantId`, and a membership absent (0) or 3 are refused at decode (golden reject cases), and the encoder writes all three (one golden ok case `Active`, one `Inactive`). Through the real `LookupCredential` (CP-019 `lb_adapter_tests.rs`): a principal with facts gets its kind, home and membership (PRESERVE, LocalUser with a tenant home and ServiceAccount with the system home); an `Inactive` row gets a normal answer carrying `Inactive` with the same key bytes, and a revoked key whose row is `Inactive` still answers `AUZ_CREDENTIAL_REVOKED`; no facts in the endpoint's namespace, facts only in another namespace and facts only for another principal each answer byte-identically (code, `Display`, `Debug`) to a key with no `0x08` record; the product path holds no facts. The bed (`tests/bed_seed.rs`, the seed tool's real fragment through `BedConfigSource` into `LookupCredential`) answers `LocalUser`, the seeded tenant and `Active`; a row missing or misspelling a fact, or naming another tenant's home, refuses the file with the field named, and an `inactive` row answers `Inactive`. This case group is CT-MD-60's `LookupCredential` half for 0.32, recorded here beside the wire cases. Each case is paired with a permitted control. | unit (static) + real-card |
| CT-MD-66 | Read snapshot (§3.7b, INV-MD-62). PRESERVE: one snapshot serves a GET's whole read set (head, version, release row, manifest root page, RecordDirectory entries) at one `read_ts`, the store opens exactly one snapshot for it, and `at = Some(read_ts)` reopens the same state; a write committed after the snapshot opened is invisible to it and visible to a new one. DENY: a key whose header is not the snapshot's namespace or family is `MD_SCOPE_VIOLATION` with no store read; another namespace's record at the same typed key reads as absent (resolve: `ERR_CONCEALED_NOT_FOUND`); a value whose owner stamp differs from its key is `MD_OWNERSHIP_MISMATCH`; an expired deadline, a non-`ObjectIo` scope and an `at` past its hold bound open no snapshot; a snapshot held past its deadline answers every `get` and `resolve` with `MD_DEADLINE` and no store read (paired with the same snapshot reading inside it), and its `ReadTs` can no longer be pinned (`MD_SNAPSHOT_TOO_OLD`); a long request deadline is clamped to `MAX_SNAPSHOT_HOLD`; a store failure is its class, never `None`; the snapshot has no write, guard or commit method, a foreign type cannot add a `SnapshotRecord`, and request code cannot build a `ReadTs` from a number while an implementor can mint one (compile-fail doctests with compiling twins). Unit half: `nv-stx-metadata` `authority_tests.rs` (`ct_md_66_*`, in-memory double) and CP-019 `read_snapshot_tests.rs` (raw-bytes store double, the CP-019 decode path); the real-TiKV half is `tikv-pd-fit` scenario S24 (#1334, delivered 8 November 2026 on pinned TiKV v8.5.8), which also qualified what TiKV returns for a read below its own GC safe point: absent with no error (§3.7b) | unit + real-card |

[ARCH] Every denied-access test is paired with a permitted control on the same fixture; NO DATA is reported separately from product failure (MVP §18 L1289-L1291; PDE §6 L133). [ARCH] Mocks never satisfy metadata integration acceptance (MKT §11 L553).

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 WS | Crate placement and lint | Only CP-019 depends on the TiKV client; `seams-owned`/`seams-consumed` metadata; `nv-stx-metadata` and CP-019 enable no mint feature; `mint-context` is kernel-only and `mint-ids` is limited to the kernel, `nv-stx-verifier` and `nv-stx-console` per `[mint]`/`[mint.kinds]` (INV-WS-40, CT-WS-23; SEAM-02 OD-DM-17 (c)), so MD returns `VersionRecordView` and inserts IDs minted by the kernel or the registered issuer (INV-MD-59); schema file names `<name>.v<major>.<ext>` (§3.18); no same-layer edge leaves `nv-stx-metadata` (§3.2), as SEAM-01 §3.3's acyclicity argument for `nv-stx-s3`/`nv-stx-kms-client` → `nv-stx-locks` requires; the rejected edges are recorded in SEAM-01's edges-not-listed table (OD-MD-25) |
| SEAM-02 DM | Identity types, profiles, lifecycle and token envelope MD stores | 128-bit IDs (§3.4.2 table); `InternalGenerationId` as the version-key component, `VersionSeq` in ObjectVersionOrder `0x19`, `PublicVersionId` derived from the generation (OD-DM-02 and OD-DM-15 (a); OD-MD-04/05 closed); `CommitId`; `RequestContext` (never `ContextClaim`); `BindingGeneration`, `PartNumber` (u16), `ByteRange`; profile records `0xC0`-`0xC2` (`namespace-security-profile.v1`, `bucket-encryption-profile.v1`, `bucket-transform-config.v1`; `ProfileVersion` u64); namespace and bucket lifecycle enums (§3.15) whose MD effects are §3.20; scoped-token envelope (§3.14) with `token_kind` 1, 6 and 7 carrying the §3.10 payload; `ResolvedVersion` minted by the kernel (OD-DM-17 (c)); allocated for MD: `StagingLeaseId` `0x0020`, `MvccLeaseId` `0x0021`, `OutboxEventId` `0x0022`, `MetadataDeploymentId` `0x002C`, `token_kind` 7 (§3.14), capability `compact_code` (§3.12); topology kinds `SiteId`, `PowerDomainId`, `DependencyId`, `InstanceId` (`0x0028`-`0x002B`) and `InstanceRef` (§3.7) used by the infrastructure families; `ExternalIdentityKey` as the AccountMapping `0x0C` key; zero codes invalid (§3.11), as in `value_protection`; `PolicyGuardKey`/`PolicyGuardSet` declared in `nv-stx-types` (DM-CBE encoding there, semantics SEAM-14) under OD-MD-25 (a); `CredentialRef`, `LimitsGeneration`, `BucketContext` in the §3.16 answers; (0.32) `PrincipalKind` and `PrincipalHome` (§3.6, their DM-CBE forms) in `CredentialAnswer` fields 7 and 8 |
| SEAM-04 PF | Records referenced by MD; PF bodies MD stores | ManifestPage `0x20` = §3.13 page body verbatim (≤ 32 KiB, OD-PF-07 closed), `external_page` = 80-byte `RecordLocatorV1`; `ManifestRootRef.root_digest` = `manifest_root_digest`; RecordDirectory placements carry `RecordLocatorV1` (§3.14) and the SEAM-02 `ReprTag` triple; StripeDescriptor `0x25` (§3.12, M2), SupersedingEnvelope `0x26` (OD-PF-18 (b)), Allocation `0x27` (authoritative, OD-PF-17), SegmentInventory `0x28`; StagingLease links `staging_lease_id` to `CommitId` |
| SEAM-05 IO | Uses MD transactions | Publication order, crash states, reuse-pin handshake; PublicationMarker `0x16` keyed by `CommitId` with outcomes `Committed`/`Abandoned` (OD-IO-19 closed with (a)); StagingLease `0x24` value (§3.6.3); SEAM-05 §3.28 uses the §3.6.6 class names directly (`object.release-changed`, and on MT5 apply `routing.invalidate` with old/new protection generation); its earlier labels `release.changed` and `placement.changed` are retired and never emitted; R1 reads the version release row (ProcessingState `0x81`, zero binding, §3.6.7) at the version's snapshot, not a version-record field; (0.24) the GET reads its whole read set through one §3.7b read snapshot, and checks a whole-object read against ObjectVersion `payload_sha256` (R19; a mismatch is SEAM-05's `IO_INTEGRITY_FAILURE`), which the publication writes from the permit digest (OD-IO-04); G2 `policy_guard_keys` is the SEAM-14 `PolicyGuardSet` mapped by §3.8 |
| SEAM-06 LK | Lock, retention, fence and time record bytes here | WriterLock `0x12` = `writer-lock.v1` (§3.6 there); ObjectVersion `published_under` is SEAM-06's `WriterFenceRef` (core, field 20 reserved), while retention and legal hold moved to the versioning/lock provider's attachment (field 64, R5; SEAM-06 0.5 §3.14.1); NamespaceFence `0x0F` = `namespace-fence.v1` (§3.17); infrastructure TimePolicy `0x0F`, TimeFrontier `0x16`, RetentionExpiryBlock `0x17`, NodeTimeStatus `0x18` are the record home OD-LK-08 asks for, readable by nv-stx-lb through the LB adapter's `ReadTimeState` (§3.16, SEAM-08 C2 method 9; stored values with their §3.5 headers, decoded by `nv-stx-locks`; SEAM-03 confirms the OD-LK-08 default); outbox classes `lock.changed` (`LockChangeEvent`), `object.retention-changed`, `object.legal-hold-changed`, `bucket.config-changed` (Object Lock configuration) and `namespace.fence-changed` (every NamespaceFence `0x0F` write, partition 0) (§3.18 there; §3.6.6 here); restore promotion in the §3.17 order (§3.21); WriterLockStateIndex for the orphan sweeper; `ProtectionChangeEvent` is the payload of the retention, legal-hold, Object Lock configuration and `protection_state` events; FreshnessProvider hook inputs (kernel calls the hooks, §3.8) |
| SEAM-07 S3 | LIST and version semantics | Page limits, versionId string form (SEAM-02 `PublicVersionId`), key validation, error mapping; continuation token = SEAM-02 envelope + §3.10 payload whose fingerprint excludes `start-after` (OD-S3-30); `MD_TOKEN_INVALID` → `400 InvalidArgument`; S3 inclusive ranges converted to `ByteRange` by SEAM-07; the LB adapter's `LookupCredential` carries the §3.6.4 `AccessKeyId`, `SigV4Date` and `SigningRegion` values and returns the `SigningKeyGrant` fields (`CredentialAnswer`), all as plain values with SEAM-07's bounds; nv-stx-lb maps the answer into the grant, and no `nv-stx-metadata` → `nv-stx-s3` edge exists (§3.2; SEAM-07 §3.6.4); BucketConfigDocument `config_kind` codes `0x0001`-`0x00FF` assigned by SEAM-07; CP-021 emits `bucket.config-changed` for S3 bucket configuration other than Object Lock (SEAM-06 emits it for PutObjectLockConfiguration, §3.6.6) |
| SEAM-08 RPC | Envelope for the LB adapter (C2) only; nv-stx-agent and CP-023 broker calls do not use `nvrpc/1` (SEAM-08 OD-RPC-18 default (b); OD-MD-09). (0.30) §3.16 item (g) is not on C2: nv-stx-storage's SEAM-08 §3.8 `Dispatch` admission reads its facts in-process through item (g), and no C2 method reaches it | `md-lb-adapter.v1.proto` logical messages (`LbReadPlan`, distinct from SEAM-05's IO `ReadPlan`); relative `ttl_ms` only (INV-RPC-27); C2 carries the whole §3.16 closed set with SEAM-08's method IDs: `ResolveRead` 1, `PageWindow` 2, `SubscribeInvalidations` 3 (response `InvalidationDelivery`), `LookupCredential` 4 with the OD-MD-12 fields (`endpoint`, `endpoint_generation`, `access_key_id`, `date`, `region`; response `CredentialAnswer`, which since 0.32 also carries the principal's kind, home and membership, SEAM-08 0.15), `LookupLimits` 6, `AppendMeterCheckpoint` 7 (OD-MD-22, with `producer_id`/`producer_kind`/`producer_index`), `ReadPolicyState` 8 (OD-MD-23) and `ReadTimeState` 9 (no `EnvelopeScope`); ID 5 stays reserved and the next new operation takes 10; `CandidateHolder.worker` is `InstanceRef` |
| SEAM-11 TOP | Infrastructure records and hint consumers | Node/Pool/PlacementGeneration/IngressGroup/ServiceAssignment families and the inventory families Site `0x1B`, Rack `0x1C`, Server `0x1D`, PowerDomain `0x1E`, Dependency `0x1F`, Instance `0x20` (SEAM-11 §3.4 values); `InstanceRef` for hint holders and broker instances; RoutingGeneration `0x06` advanced with every infrastructure change and announced on the §3.26 management event stream; voter placement, LB cache fed by `SubscribeInvalidations` batches with per-partition `from`/`reached` `Frontier`s and `ResetRequired { resume_from }` (§3.16; SEAM-11 §3.23) |
| SEAM-12 NET | TiKV/PD/adapter listeners and planes; the broker socket `storage.broker.local` (0x0026, E-22, OD-NET-23 (a)), which carries this seam's broker protocol (OD-MD-09); endpoint registry bytes | EndpointRecord `0x19`, EndpointAlias `0x04` (reversed labels), EndpointTombstone `0x05` `(endpoint_id, generation)`, EndpointByNamespace `0x1A` per §3.8.5 there; members learn of endpoint changes through RoutingGeneration and the SEAM-11 §3.26 event stream (§3.4.5), not an outbox; the LB adapter names a namespace endpoint as `(EndpointId, EndpointGeneration)`, never `EndpointRef` (which SEAM-12 §3.3 defines as `ListenerRef`); ports |
| SEAM-13 ID | Service identities | TiKV/PD/CP-019 mTLS, continuation-token root as ring purpose `cp019-token-root` (§3.19 there; OD-MD-18), infra authority signing key |
| SEAM-14 AUZ | Policy record bytes here (AUZ owns the logical schemas, OD-AUZ-17) | Guard keys of §3.12 there mapped to MD keys by §3.8 (`NsPolicy`/`BucketPolicy` stripes, OD-AUZ-06 deferring to OD-MD-07; `Folder` = FolderSecurity; `Credential` = S3Credential; `Principal`/`Tenant`/`System` per OD-MD-24); administrative families Principal `0x04`, PrincipalByLoginName `0x05`, RoleBinding `0x06`, AccountMapping `0x0C`, ProviderInstance `0x0E`, Role `0x0F`, Group/GroupMembership/LocalCredential/ApiKey/CredentialReset/Session/CredentialHashIndex/LoginTransaction `0x23`-`0x2A` (OD-AUZ-15); namespace families IdentityMapping `0x07` (subject rows keyed `(subject_kind, subject_id)` and `0xFF` SID lookup rows; the external-identity key stays in `0x0C`), NamespaceMembership `0x42`, NamespaceRoleBinding `0x43`, DestinationGrant `0x44`; descriptors (`DescriptorId` `0x00D7`), S3 credentials; LB adapter `LookupCredential` served by the `CredentialAuthority` (OD-AUZ-01 (d), OD-MD-12; `derive` takes plain access key ID, date and region, and its `DerivedSigningKey` fills `CredentialAnswer`; (0.32) the answer also carries the principal's kind, home and membership state from the endpoint's namespace mirror, the input of §3.8 check 4's lb half, which lane nv-stx8's slice 3a-2 owes: nv-stx-lb must not use kind or home without checking membership in the same change, and the "exactly the SigningKeyGrant fields" wording of SEAM-14 §3.8 moves with SEAM-14 0.28 and 0.29, pending, lane nv-stx7; 0.29 (#718) adds the membership state) and `ReadPolicyState` (§3.8 there, OD-MD-23); `PolicyGuardKey`/`PolicyGuardSet` named through `nv-stx-types` (OD-MD-25 (a)); CP-018 emits `object.acl-changed` |
| SEAM-15 KEY | Key references in records; metadata-value keys | `key_ref` and SupersedingEnvelope `key_ref` as `KeyRef v1`; `encryption_hierarchy_ref` = `KeyHierarchyId` (`0x0064`); `dedup_secret_ref` = `KeyId` of the `fingerprint` lineage; envelope semantics; metadata key hierarchy |
| SEAM-16 EXT | ScopedCatalog consumers | Bindings (`BindingGeneration`), receipts, jobs, binding state, MutationProposal, PluginPackage records, FP-01..FP-04 provider traits (OD-MD-19); `CatalogCursor` = `token_kind` 7; the version-level `ReleaseState` (§3.16.3 there) in the ProcessingState release row (§3.6.7) and in `object.release-changed`; DestinationGrant family `0x44`; `binding.changed` emitted by EXT; no callbacks in transactions |
| SEAM-17 MGT | Routes over MD | `S/metadata/*`, `N/reclamation-status`, `/v1/search` route (body schema `search.v1` owned here, OD-MD-19), `N/objects/resolve`, idempotency semantics, CP-023 dispatch from the host router; management cursors are `token_kind` 5 SEAM-17 payloads |
| SEAM-18 TEL | Metrics and audit | `nvstx_md_*` metrics as `owner_seam = SEAM-03` rows of `schemas/telemetry/metrics.v1.toml` (§3.11 there; no per-seam file), `audit.required` outbox events, causal trace IDs; audit families namespace `0x90`-`0x93`, infrastructure `0x12`-`0x15`, administrative `0x20`-`0x22` as requested in SEAM-18 §13 (OD-TEL-04); mandatory consumer `audit-sealer` (CP-006 export reads R1 batches, not the outbox); TelemetryAssignment `0x11` keyed by the 16-byte `ShardId` and holding the `ProducerId` mapping (OD-TEL-20); outbox event-class names are registered here; the LB adapter's `AppendMeterCheckpoint` carries `producer_id` as the `nv-stx-types` `ProducerId` and `producer_kind` as the `u8` SEAM-18 §3.18 `ProducerKind` code (must be 1, `LbRelay`), with no `nv-stx-metadata` → `nv-stx-telemetry` edge (§3.2); trace context is not a scope field (§3.7a, 0.11): in process CP-019 parents its spans from the current `tracing` span (SEAM-18 §3.13), and a cross-process broker message carries `TraceContext` v1 as 32 opaque bytes (OD-MD-09), again with no crate edge |
| SEAM-19 DEP | TiKV/PD processes; the CP-019 broker socket path | Data directories, presets, startup order (time preflight), upgrades; `/run/nv-stx/mdbroker/broker.sock` with group `nvstx-mdadmin` for nv-stx-agent and `nvstx-cp023` (§3.9 there; SEAM-12 0x0026) |
| SEAM-20 ERR | Error codes | `MD_*` codes, kinds and retry classes in `schemas/errors/md.v1.toml` (§3.4, §3.6 there) with renderings derived by §3.20/§3.21; `MD_VALUE_MALFORMED` (`integrity_failure`, `no`) to be registered; relative deadlines and TTLs only (INV-ERR-19) |
| SEAM-21 ADM | Quota record bytes here | Reservations, grants, usage shards, backpressure; BudgetGrant kinds `0x00`-`0x04` with zero-when-absent `tenant_id`/`namespace_id`/`user_id` per kind (§3.4.2, OD-ADM-10); bucket limits as BucketConfigDocument `config_kind` `0x0100`; LB adapter `LookupLimits` (SEAM-08 C2 method 6; local `QuotaScopeRef`, `u16` dimension codes and record-body-encoded `LimitTerms`, which nv-stx-lb converts to SEAM-21 types; no `nv-stx-metadata` → `nv-stx-admission` edge) and the `limits.changed` invalidation (§3.11 there) |
| SEAM-22 KMS | Independence | KMS state never in the storage TiKV/PD |
| SEAM-23 CON | Independence | Console stores no MD data and never polls TiKV |
| SEAM-24 BAK | Snapshot leases, outbox, barrier, export/import, staging | BackupRecord family (`0xB0` kinds `0x05` and `0x0B` with the `sub:u64` suffix), `touched_keys` in outbox events, `retiring_since_ts` on RecordDirectory (OD-BAK-07 (a)), protective hold, epoch advance; checkpoint reads return the §3.7.4 families as `(family, tuple, value bytes with header)` for SnapshotPart (§3.10.3 there), export reads logical objects only (§3.16 there); barrier formats frozen at M0; `BackupReader` lease maximum (OD-BAK-12); TiKV backup/restore path stage (OD-BAK-22); promotion order of §3.15.1; repositories live only in `0xB0`; `Restoring` entered at promotion and `Unavailable` → `Restoring` for DR targets (OD-BAK-13); `RestoreId` `0x0083`; restore handles are `token_kind` 4 SEAM-24 payloads |
| SEAM-25 BIL | Administrative-domain billing families | Usage ledger, metering evidence from outbox; LB adapter `AppendMeterCheckpoint` checked against the `LbRelay` `ProducerId` of the peer's node (OD-BIL-02, OD-MD-22, INV-BIL-30); `class_filter` consumer `cp023.metering`, `max_evidence_version` and `ScopePurpose::MeteringReconcile` (OD-BIL-11); `count_bucket_versions` under `MeteringReconcile` for the `storage.versions` baseline (OD-MD-26, paired with SEAM-25 OD-BIL-23, both default (a)); `schema_id` high byte = seam number (OD-BIL-12); outbox headroom for capacity-reducing work (OD-BIL-08) |
| SEAM-26 NVP | Conditional infrastructure family | PlatformResourceOwnership `0x10` reserved pending OD-NVP-01, including the `0xFF00`-`0xFFFF` registry-metadata kinds (`0xFF01` OwnerCatalogEntry); values `ResourceOwnershipRecord`/`OwnerRecord` as MD protobuf mirrors with `schema_id` `0x1A01`/`0x1A02` (high byte `0x1A` = seam 26, §3.5); no namespace database for adapters |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-MD-01 | MVP §4 and COV API-C06/C1 say `MetadataAuthority`; MVP §20 and COV API-B07 say `MetadataBackend`/`ScopedCatalog`. Which names? | (a) one trait `MetadataAuthority`, `MetadataBackend` = provider contract-family ID, `ScopedCatalog` = plugin facade; (b) two traits | Interim (M0 freeze, 6 November 2026): (a) | M0 freeze (C1 handoff) |
| OD-MD-02 | Which TiKV client implementation? The upstream Rust client warns it is not production-ready (MVP §6 L395) | (a) pin upstream Rust client and maintain a vendored fork; (b) other-language client behind FFI; (c) revise the database decision | Interim (M0 freeze, 6 November 2026): (a), with the M0 support/maintenance record; no extra daemon. The vendored copy (`vendor/rust/client-rust-547a216`) carries a numbered patch series under `.nv-stx/patches/`, applied in order and listed with the patched tree's digest in `schemas/workspace/vendored.toml` (checked by `cargo xtask check-deps`): **0001** (#1132): N gRPC connections per TiKV store, round-robin (`Config.kv_connections_per_store`, upstream's single connection is N = 1). **0002** (#1135, operator ruling q40): without TLS the client dials only a loopback address, refusing any other address, including store addresses PD returns, before a channel is built. **0003** (#1162): a pessimistic lock request that asks for no value (put, delete, batch_mutate, lock_keys) skips keys the transaction already holds locked, as TiKV's Go client does. Upstream locked them again, costing one more `for_update_ts` timestamp and one more lock round trip per mutation batch. The earlier lock stays held to commit or rollback, and the prewrite carries the transaction's latest `for_update_ts`. **0004** (#1197): `Transaction::insert_unlocked` buffers an Insert that a pessimistic transaction does not lock. Its prewrite mutation carries `PessimisticAction::DoConstraintCheck`: TiKV checks that the key does not exist and that nothing committed to it after the start timestamp (TiDB's lazy uniqueness check), in place of a lock request. The transaction must already hold a lock (its primary). `PrewriteRequest::apply_shard` keeps each region's per-mutation actions aligned with its mutations. **0005** (#1215): a pessimistic transaction's first lock request uses its start timestamp as `for_update_ts` (as TiDB's first statement), one PD timestamp fewer per transaction. A key written after the start timestamp fails that request with a `PessimisticRetry` conflict, and every later lock request takes a fresh timestamp. **0006** (#1233): async commit. A multi-region write set of at most 256 mutations and 4 KiB of keys commits at its prewrite when every region answers a non-zero `min_commit_ts`, and otherwise falls back to two-phase commit (never a commit at timestamp 0). The prewrite sets `min_commit_ts` and `max_commit_ts = start_ts + 2 s`. The read path resolves an expired async-commit lock through its secondaries instead of treating it as live until GC. The feature `nvstx-test-hooks`, enabled only by CP-019's `test-doubles`, adds the crash-case switches. A client bump re-applies the series to the new upstream commit with `patch -p1`, drops any patch upstream has absorbed, and re-records the digest. | M0 |
| OD-MD-03 | Value body encoding | protobuf (prost, no maps) / deterministic CBOR / custom TLV | Interim (M0 freeze, 6 November 2026): protobuf, aligned with SEAM-08 | M0 |
| OD-MD-04 | Internal generation identity shape (SEAM-02) | `inv_u64(per-key seq) + uid128` / uid only / TiKV timestamp | **Closed (31 Oct 2026)** per SEAM-02 OD-DM-02 and OD-DM-15 (a): the version key ends in the 16-byte `InternalGenerationId` (MVP §6 L474 unchanged) and newest-first order comes from the MD ordering index ObjectVersionOrder `0x19` keyed by `inv_u64(VersionSeq)` | M0 with SEAM-02 |
| OD-MD-05 | Public S3 versionId mapping | Reversible encoding of the generation with `null` via `ObjectHead.null_version` / separate alias index | **Closed (31 Oct 2026)** per SEAM-02 OD-DM-02 and OD-DM-15 (a): `PublicVersionId` is SEAM-02's (`1` + base32 of the generation), decoded for one point read on `0x11`; no alias index | M0 with SEAM-07 |
| OD-MD-06 | Outbox commit order | Per-partition counter in the same transaction / a qualified commit-timestamp facility of the pinned stack | Interim (M0 freeze, 6 November 2026): Counter in M1; evaluate commit-timestamp facility in M0 only if it needs no TiDB/TiCDC daemon | M0 |
| OD-MD-07 | Write-skew guard mechanism for the SEAM-14 §3.12 guard keys (SEAM-14 OD-AUZ-06 defers the mechanism and K to this OD) | Striped lock keys / single generation key per bucket / pessimistic read locks | Stripes, S = K = 16, benchmark S in M1. `NsPolicy` is striped by SEAM-14 itself; the one logical `BucketPolicy` generation per bucket is stored as S physical stripes, because a single key would serialize every publication in a bucket while [ARCH] coordination must be scoped narrowly and benchmarked, not serialized on one key (MVP §6 L498); `Folder` and `Credential` guards are their single records (write-set entries) until the M1 benchmark shows contention | M1 benchmark |
| OD-MD-08 | TiKV API/keyspace mode (whether and how the pinned client/server keyspace facility is used; qualify in M0) | (a) no keyspace; (b) one keyspace for all nv-stx records; (c) keyspace per domain class; (d) keyspace per namespace, which the architecture permits only as partitioning, never as an authorization boundary, with per-keyspace GC only where the pinned client/server qualifies it (MVP §6 L387, L403) | Interim (M0 freeze, 6 November 2026): (a) or (b) per pinned client support: (d) adds per-namespace keyspace lifecycle work (any per-keyspace cost is measured in M0, not assumed) and no isolation gain, because the broker enforces isolation regardless | M0 |
| OD-MD-09 | How the CP-023 provider process (outside the nv-stx-agent host failure boundary, CPD §1 L45) and the agent's metadata-backed routes reach CP-019 | (a) authenticated RPC to the broker in nv-stx-storage; (b) a CP-019 client library linked into the CP-023 provider process with its own TiKV credentials. Loading CP-019 into the host process is excluded by CPD §1 L45 | Interim (M0 freeze, 6 November 2026): (a); keeps TiKV credentials in one service class and the host bootable without TiKV. The broker protocol (the `InfraCatalog`/`AdminDomain`/metadata-health messages, their schema and framing) is this seam's, carried on SEAM-12 `storage.broker.local` (0x0026, OD-NET-23 (a); a remote listener is appended there when cards without the storage role need it) and never on `nvrpc/1` (SEAM-08 OD-RPC-18 default (b)). Its client types live in `nv-stx-metadata`, which nv-stx-agent links (SEAM-01 §3.6), and its schema and framing are fixed with this decision at M0 | M0 |
| OD-MD-10 | Explicit read-lease policy during quorum loss (MVP §6 L500) | None / bounded read lease for authorization state | None in M1 (fail closed) | M2 |
| OD-MD-11 | More than one TiKV/PD deployment per cluster | One / namespace-to-deployment binding | One in M1; every record carries the one deployment's `md_deployment_id` (SEAM-02 `MetadataDeploymentId` `0x002C`) | M3 |
| OD-MD-12 | How nv-stx-lb gets SigV4 verification material (SEAM-14 OD-AUZ-01) | (a) adapter `LookupCredential { endpoint: EndpointId, endpoint_generation, access_key_id, date, region }` (date ASCII yyyymmdd, region ASCII ≤ 32 bytes: plain values with SEAM-07 §3.6.4 bounds) returning a `CredentialAnswer` with exactly the SEAM-07 §3.6.4 `SigningKeyGrant` fields, computed by the SEAM-14 `CredentialAuthority` beside the broker (OD-AUZ-01 (d)) and mapped into the grant by nv-stx-lb; (b) the first-draft `LookupCredential { endpoint, access_key_id }` returning verification material (a date-scoped key cannot be derived without date and region, so the secret would reach nv-stx-lb, against MVP §12 L874); (c) pushed provisioning to LB members | Interim (M0 freeze, 6 November 2026): (a), with the LB's bounded generation-checked cache per (namespace, akid, date, region) (SEAM-14 §3.8); C2 method ID 4 (SEAM-08 §3.20) | M0 with SEAM-14, SEAM-07, SEAM-08 |
| OD-MD-13 | Restore staging representation | `0x31` staging domain + promotion / restore into a new namespace ID | `0x31` (ownership retained per MVP §6 L466) | M1 with SEAM-24 (initial backup/restore is an M1 deliverable, MVP §21 L1571) |
| OD-MD-14 | Where nv-stx-verifier keeps its state | Own store / MD infrastructure domain | Interim (M0 freeze, 6 November 2026): Own store (avoids circular dependency on TiKV admission); MD stores references only | M0 with SEAM-13 |
| OD-MD-15 | Rich-metadata page size and protected-blob threshold | 16/64 KiB | 64 KiB pages; larger via SEAM-04 protected records | M1 |
| OD-MD-16 | Lease clock | PD TSO physical part / wall clock under time policy | **Closed (#1284, 8 November 2026): PD TSO physical part.** A TiKV timestamp is PD physical ms << 18 plus a logical counter, so `ts(now − h) = ((now_tso >> 18) − h_ms) << 18` from a fresh TSO, never a host clock (§3.14 "As built"). Was interim (M0 freeze, 6 November 2026): PD TSO physical part with conservative margins; qualify in M0 | M0 |
| OD-MD-17 | Value CRC32C on top of TiKV checksums | keep / drop | Interim (M0 freeze, 6 November 2026): Keep (catches broker serialization and memory faults cheaply) | M0 |
| OD-MD-18 | Continuation-token key custody | CP-019 service credential root + HKDF / KMS key | Interim (M0 freeze, 6 November 2026): Service credential root (raw profile must not need KMS): the per-namespace key is HKDF-derived from the SEAM-13 §3.19 ring purpose `cp019-token-root`, delivered only to the CP-019 identity, and named by the SEAM-02 envelope's `sealing_key_id` (SEAM-02 OD-DM-08 (a)). Since 0.19 the derivation parameters (empty salt, info `tenant ‖ namespace ‖ "list-token"`, AES-256-GCM, one key for kinds 1, 6, 7 and 8) and the seal/open failure split are fixed in §3.10 "Sealing in code"; the custody question itself stays open | M0 with SEAM-13 |
| OD-MD-19 | No seam explicitly owns the `POST /v1/search` query/keyset-paging/explain contract or the FP-01..FP-04 provider families (ADMIN §9.2 L279; §9.6 L350-L354; COV §2 L41); the architecture records them only as routes and extension points | (a) MD owns the search body contract and the snapshot/changefeed/catalog primitives, MGT the routes, EXT the FP provider traits; (b) a new search/retrieval seam; (c) MGT owns the search body | Interim (M0 freeze, 6 November 2026): (a), as written in §1 and §3.11; revisit (b) when FF-004/FF-012 start | M0 freeze, with SEAM-16 and SEAM-17 |
| OD-MD-20 | MVP §6 L477 still keys the "Chunk directory" by `(security-domain, strong-content-digest, encoding-version)`, while MVP §23 L1764 recommends a mandatory record directory keyed by record ID plus an optional CP-009 fingerprint index before the CP-019 schema freeze | (a) adopt the §23 split (`0x22` RecordDirectory + optional `0x21` FingerprintIndex) and have the architecture owner update the §6 table in the same change (MVP §4 L349); (b) keep the digest-keyed directory | **Closed: operator decision, 31 October 2026 (D15)**: (a). MVP §6 L477 now splits the mandatory record directory (keyed by record ID) from the optional CP-009 fingerprint index, which maps to candidate record IDs; this document's `0x22` RecordDirectory and optional `0x21` FingerprintIndex match it, so the §6 table no longer blocks the CP-019 schema freeze | M0 freeze; closed 31 October 2026 (D15) |
| OD-MD-21 | fsp01 development: TiKV/PD data on the root ext4 filesystem of the 128 GB boot NVMe, or a dedicated partition/filesystem on it (the eMMC is unused and slow) | (a) root ext4 directory with a disk-space guard; (b) a separate partition, which needs repartitioning the boot device (operator approval; no BFB reinstall without the operator's go); (c) a directory on the 1 TB NVMe `/mnt/kingston1tb` (added 31 October 2026 for D24) | **Closed: operator decision, 31 October 2026 (D24), superseding D5 for development data**: (c) TiKV/PD development state lives in a directory on the 1 TB NVMe `/mnt/kingston1tb` (host-exported NVMe-oF/RDMA), beside the object XFS pool, with the free-space floor alarm; results from it are development storage evidence only. The boot SSD carries only the OS and the installed nv-stx software, packages, configuration and host journal, plus the colocated development KMS state at `/var/lib/nv-stx/dev/kms` (operator decision, 1 November 2026 (D28 (a))), never TiKV/PD state; (b) stays unavailable (repartitioning or reformatting the boot NVMe stays prohibited) and the eMMC is never wiped as part of the plan. The earlier closure at (a) by D5 is superseded; its permission stays but nothing relies on it | M0; closed 31 October 2026 (D5), outcome replaced by D24 the same day |
| OD-MD-22 | Write-only meter checkpoint on the nv-stx-lb adapter (SEAM-25 OD-BIL-02) | (a) add `AppendMeterCheckpoint { namespace, producer_id, producer_kind, producer_index, boot_epoch, seq, parts }` (SEAM-18 `ProducerId` from `nv-stx-types`; `producer_kind` is the `u8` SEAM-18 `ProducerKind` code, 1 = `LbRelay`, §3.2) to the closed set, bounded by the 1 MiB / 256-key transaction limit and scoped by ServiceAssignment and the peer's `LbRelay` producer identity; (b) keep the adapter read-only and relay through nv-stx-storage | Interim (M0 freeze, 6 November 2026): (a); read-only is [PROPOSED], MVP §12 L880 forbids only raw credentials and arbitrary queries | M0 with SEAM-25, SEAM-08 |
| OD-MD-23 | How nv-stx-lb reads the guard values and bucket context its CP-018 evaluation needs (SEAM-14 §3.8 `PolicyState`) | (a) `ReadPolicyState` in the closed set: a fixed-shape point read of ≤ 32 SEAM-14 guard keys plus the bucket's catalog entry and record, scoped by the endpoint's namespace, at one read timestamp; (b) no LB read: the LB evaluates without guard values and nv-stx-storage alone rechecks at publication and read authority; (c) a general metadata read on C2 (excluded by MVP §12 L880) | Interim (M0 freeze, 6 November 2026): (a): it keeps "no arbitrary query interface" (MVP §12 L880) and lets the LB deny early; SEAM-14 references this OD with the same default; carried as SEAM-08 C2 method 8 (feature bit 15 `meta.policy-state`); the guard-key type home is OD-MD-25 | M0 with SEAM-14, SEAM-08 |
| OD-MD-24 | How a namespace-scope publication guards the SEAM-14 cross-domain guard kinds `Principal(p)`, `Tenant(t)` and `System`, whose generations live in the administrative domain while a transaction has exactly one scope (§3.3). (0.32) Whatever the option, the namespace's principal mirror body carries the principal's kind, home and membership state beside its generation, and a change of any of them bumps that generation (§3.16 rule row "The principal's facts"; `LookupCredential` reads them) | (a) a namespace-domain mirror row per kind (PolicyStripe `0x05` `scope_kind` `0x03` Principal with `scope_id` = `principal_id`, `0x04` Tenant, `0x05` System with zero `scope_id`), written by the two-step fenced protocol (§3.13) into every namespace where the principal or tenant is active, with the change taking effect in a namespace only once its mirror commits; (b) read the administrative generation at the transaction's start timestamp and recheck after commit (a snapshot read, which MVP §6 L498 calls insufficient); (c) allow administrative and namespace scopes in one transaction | Interim (M0 freeze, 6 November 2026): (a); (b) contradicts [ARCH] MVP §6 L498, and (c) breaks the one-scope rule. Decided jointly with SEAM-14 §3.12 | M0 with SEAM-14 |
| OD-MD-25 | How `nv-stx-metadata` (L2) names SEAM-14's `PolicyGuardKey` and `PolicyGuardSet` (in `Guard::PolicyGuards`, §3.8, and in `ReadPolicyState`/`PolicyStateAnswer`, §3.16) without a same-layer edge to `nv-stx-auth`, which SEAM-01 §3.3 does not list | (a) SEAM-02 declares both types in `nv-stx-types` with their DM-CBE encoding; SEAM-14 keeps the guard kinds, stripe function, digest and semantics, and `nv-stx-auth::guard` re-exports the types (as SEAM-16 OD-EXT-02 (a) and SEAM-01 OD-WS-20 (b) do for their types). (b) `nv-stx-metadata` takes guard keys as SEAM-14 DM-CBE bytes and decodes kind and identifiers itself for the §3.8 key mapping. (c) a field-for-field mirror type in `nv-stx-metadata`, converted by the kernel and nv-stx-lb | **Closed (1 November 2026, WP-M0-18; agreed by the SEAM-03 owner lane on #220): (a).** SEAM-02 0.7 §3.13b declares `PolicyGuardKey` (variant codes `0x0001`-`0x000A`, no namespace in the key) and `PolicyGuardSet` (one generation per key, ≤ 1,024 pairs) with their DM-CBE form in `nv-stx-types` module `guard`; SEAM-14 0.4 keeps the semantics and `nv-stx-auth::guard` re-exports them; `nv-stx-metadata` names them through `nv-stx-types` with no new edge. The recorded default: (a): one declaration and one DM-CBE encoding for the value that the evaluator emits, the kernel hands to the publication guard, nv-stx-lb sends on C2 method 8 and the capability digest covers (SEAM-14 §3.12). It adds no crate edge (SEAM-01 §3.3 meets a type-only need through `nv-stx-types` or a plain input struct). (b) and (c) duplicate SEAM-14's codec or type inside MD | M0 with SEAM-14, SEAM-02, SEAM-01 |
| OD-MD-26 | Per-bucket version and delete-marker count for CP-023 metering baselines (SEAM-25 OD-BIL-23). ADM keeps no counter that includes delete markers (SEAM-21 `object_count` is opt-in and excludes them, OD-ADM-13), so the `storage.versions` opening level at metering enable, and at the SEAM-25 OD-BIL-24 rebaseline, needs a broker count, while `MeteringReconcile` otherwise reads only `0x61`/`0x63` | (a) `MetadataAuthority::count_bucket_versions(scope, lease, bucket) -> BucketVersionCount { bucket_id, snapshot_ts, versions, delete_markers }`, allowed only under `ScopePurpose::MeteringReconcile`: a whole-bucket count of ObjectVersionOrder `0x19` entries by `kind` at the lease timestamp, in successive reads of ≤ 10,000 examined keys, counts only and never keys (§3.3, §3.7, §3.23); (b) no MD count: SEAM-21 adds a non-opt-in stock dimension (SEAM-25 OD-BIL-23 (b)) and `MeteringReconcile` stays `0x61`/`0x63` only; (c) as (a) but resumable across calls through a sealed cursor, which needs a new SEAM-02 §3.14 `token_kind` | Interim (M0 freeze, 6 November 2026): (a), matching SEAM-25 OD-BIL-23 (a): no new per-commit counter, a bounded count is an [ARCH] broker operation (MVP §6 L387), and no key leaves the broker (ADMIN §2 L87). Choose (c) only if M1 measurement shows that one call cannot count the largest qualified bucket within its deadline. If SEAM-25 closes OD-BIL-23 as (b), this OD closes as (b) and the operation is removed in the same change | M0 (with SEAM-25, SEAM-21); count duration measured in M1 |
| OD-MD-27 | Folder discovery in `ReadPolicyState` (0.8; SEAM-14 OD-AUZ-28 note 5). A Windows-mode decision must find every explicit ancestor FolderSecurity record of a key. Under OD-AUZ-28 (b) the `Absent` reads are discovery only, but each candidate prefix still costs one of the 32 guard keys, so a key about 26 folders deep overflows the cap next to the six fixed kinds. (0.32) Pointer: SEAM-08 §3.28 bounds `Dispatch.policy_guards` at 32 pairs, and a decision under (a) can bind more than 32 `Present` pairs, which nv-stx-lb refuses before sending (SEAM-08 0.14, pending); the wire bound moves only together with a storage change | (a) a separate bounded `folder_prefixes` list in `ReadPolicyState`, read at the same timestamp: discovery only, its `Absent` answers never bound, its cap measured; (b) a per-bucket folder-depth cap refusing deeper keys in Windows mode; (c) Windows-mode decisions taken beside the CP-019 broker in nv-stx-storage, so nv-stx-lb never discovers folders | Interim (M0 freeze, 6 November 2026): (a), with the list bound set from a CP-019 benchmark of point reads at one timestamp (default proposal 128 prefixes; a deeper key is refused with the SEAM-14 deny, never decided on a partial ancestor set) | M0 (with SEAM-14) |
| OD-MD-28 | RecordDirectory reuse pins and retirement in the §3.7a subset (0.13). The walking skeleton writes live-only entries (one placement, `Protected`, no RecordPin) for raw single-writer objects. Reuse (dedup, metadata-only COPY) and reclamation need the §3.15 coordination: a conditional pin against `live_generation`, and a retire transaction on the same key (INV-MD-25, INV-MD-43). | (a) the existing §3.15 protocol, added to the subset with the first slice that reuses or reclaims a record; (b) a separate coordination family | (a) | The first CP-009/COPY or CP-017 slice (DEV-3 at the latest) |
| OD-MD-29 | The single-node skeleton subset of the LB adapter (0.14, §3.16; XO ruling, 3 November 2026). `ResolveRead` answers only a version whose manifest is one inline page (or a delete marker), and `LookupCredential` reads its credential from a test-doubles fixture only. A larger object needs multi-page and external-page read plans with `PageWindow` (kind-8 tokens over several pages), and a real deployment needs the S3Credential `0x08` record path (SEAM-14 body, `RecordLookup` over CP-019). Since 0.15 (XO ruling on B2-B5) the subset also has these fixture-only stand-ins: the `EndpointDirectory` port (B5; real owner SEAM-12 EndpointRecord `0x19`), the `ServiceAssignments` port (B4; SEAM-11 ServiceAssignment `0x0E`) and the `cp019-token-root`/`s3-credential-seal` ring keys (B2; SEAM-13 §3.19). Each is reachable only through sealed test-doubles, and each is replaced by its owner's record or API. Since 0.16 (B6 ruling) the S3CredentialById `0x45` index row exists, so a `Credential(c)` guard resolves to its `0x08` key through MD; the `credential_generation` behind it still comes from the sealed fixture until SEAM-14's `0x08` body lands, which is that stand-in's exit. Since 0.17 (D12 part 3b, XO ruling of 3 November 2026) `ReadPolicyState` (§3.16 skeleton item (d)) also takes the `PrincipalMirror` and `TenantMirror` generations, and the `0x08` `credential_generation` behind a `Credential` guard, from the same sealed fixture (the `GuardStandIns` port), and refuses a `Folder` key with `ERR_FEATURE_DISABLED` until SEAM-14's FolderSecurity `0x40` body exists; each leaves with its owner's record (OD-MD-24 mirrors, SEAM-14 `0x08` and `0x40`). Since 0.18 (D12 part 3c; XO OD-AUZ-30 ruling, 3 November 2026; shape agreed with lane nv-stx7) `PolicyStateAnswer.namespace_owner` also comes from the sealed fixture, keyed by the endpoint's `NamespaceScope`, until SEAM-14 §3.3's `TenantRecord.root_principal` and its namespace mirror (fenced by `TenantMirror(ns)`) exist; an absent value makes nv-stx-lb deny namespace-scope actions. Since 0.19 (D12 part 4a) the `cp019-token-root` ring (already listed, B2) is reached through CP-019's `TokenRootRing` port with SEAM-13 §3.19 key states, and the cluster's `authority_id` (`ClusterId`) for sealed tokens is a fixture value too; both leave with SEAM-13's ring delivery and the cluster identity record. Since 0.21 (the XO's Q1 (b) ruling of 3 November 2026) the **credential record and its generation are no longer stand-ins**: `LookupCredential` and `ReadPolicyState` read the real S3Credential `0x08` record (§3.6.11 R17, R18). The remaining stand-ins have two implementations: the sealed test-doubles fixture, and the bed-only `BedConfigSource` (§3.16 skeleton item (e), CP-019 feature `bed-config-source`, refused on a non-dev trust domain). Each item below leaves with its owner's record or API, and evidence from a bed build never counts for T1-100 or a DoD row. **(1)** endpoint → namespace map → SEAM-12 EndpointRecord `0x19`; **(2)** lb assignment → SEAM-11 ServiceAssignment `0x0E`; **(3)** principal and tenant mirrors → the OD-MD-24 mirror records; **(4)** namespace owner → SEAM-14 `TenantRecord.root_principal` and its namespace mirror; **(5)** the namespace default bucket profile (explicit `none`) → the namespace profile record (SEAM-07 OD-S3-28); **(6)** the `cp019-token-root` and `s3-credential-seal` ring keys → SEAM-13 §3.19 ring delivery; **(7)** the cluster `authority_id` → the cluster identity record (follow-up, owner review of #577: cross-check it against the cluster of the node's verified SEAM-13 leaf when the bed source loads); **(8)** trusted time on the bed (`BedHostClock`, the host wall clock) → SEAM-06 `TrustedClock`. Since 0.22 (D12 part 4b) `ResolveRead` is served (§3.16 item (f)) for the `Current` selector and a one-inline-page manifest only, and **(9)** the holder directory (`HolderDirectory`: node → storage `InstanceRef`, from the sealed fixture or the bed source's `holders[]`) → SEAM-11 ServiceAssignment and instance records; **(10)** (0.25; item (9) is #587's, numbered under the out-of-order rule) the eight stand-in fields of `PolicyStateAnswer.namespace_authority` (`GuardStandIns::namespace_authority`) → the records named by **OD-MD-36**, which holds that stand-in's exits and rules; **(11)** (0.28, D9 E2b-0) the bed's pool registration (§3.16 item (e): the `pools[]` rows `{node, mount, pool, fs_uuid, attachment}`, each row's node a `holders[]` node and one node on the bed, with `cluster`) → the InfraCatalog Pool `0x08` (domain `0x10`, not the namespace-domain S3Credential `0x08`) and Node `0x07` routing records (SEAM-04 OD-PF-17: metadata authoritative, `POOL.desc` identity only); the single-node limit goes when E4/E5 dispatch by locator. Since 0.30 (D9 E3) items (1) and (10) have a second consumer: storage's exec reads (§3.16 item (g)) take the endpoint rows of the asked scope (`GuardStandIns::endpoints_of`, `(EndpointId, EndpointGeneration)` pairs; its default answers none, so a source without rows answers no endpoint) and the namespace stand-in; they leave with the same records. **1.0 clarification, in place** (7 November 2026, the XO's order for lifting the 509-part limit on large multipart objects; no version change): a version whose manifest has more than one page is served with page-0 hints only. `ResolveRead` answers the full head fields, one page-0 `PageSummary` covering the whole object with no candidates and confidence 0, and a kind-8 token sealing the real `page_count` with `next_page` 1 (§3.16 item (f)). This is not option (b)'s partial plan, whose hints the LB would act on: this summary is a hint and never authority, the LB selects any eligible worker, and storage's GET reads the whole manifest itself under its own snapshot (SEAM-05 §3.21). Before answering, the root page passes `verify_root` against the version's root digest, and the owner, manifest ID, page 0 and object length checks, as for one page. The entry, part and RecordDirectory reads of a one-page answer are not made. A `page_count` of 0 is `MD_VALUE_MALFORMED`, and `PageWindow` stays `ERR_FEATURE_DISABLED`. | (a) refuse every other plan with `ERR_FEATURE_DISABLED`, and keep every stand-in (credential, endpoint, assignment, ring keys) sealed to test-doubles until the multi-page slice and each owner's body or API land (0.21: or in the bed-only `bed-config-source` build of §3.16 item (e), by the XO's Q1 (b) ruling; never in a default or release build); (b) answer a multi-page manifest's first page only | (a); (b) would be a partial plan, which the fail-closed rule forbids | DEV-1 (the first GET of an object above one inline page); each stand-in leaves with its owner's record or API |
| OD-MD-30 | How CP-019's LB adapter reads namespace records (0.17, §3.16 skeleton item (d); D12 part 3b; XO ruling of 3 November 2026). §3.7a's `MetadataScope` has only the kernel's `from_verified` (`ObjectIo`), and `ScopePurpose::LbAdapter` has no constructor. Also: which physical stripe answers a `BucketPolicy` guard and the D13 `bucket_policy.generation` | (a) after the §3.16 acceptance rule, build the read keys with the typed builders under the endpoint's `(tenant, namespace)` (`encode_in(&NamespaceScope)`, the same bytes as `RecordKey::encode`) and read them in one read-only snapshot with the §3.5 owner check; a key confers no authority (only CP-019 holds TiKV credentials), so building one needs no confinement; the bucket stripe 0 answers, and must equal `BucketRecord.bucket_policy_generation`; (b) a `MetadataScope::for_lb_adapter` constructor confined to CP-019 by SEAM-01 `check-layers`, with read-only transactions | Interim (M0 freeze, 6 November 2026): (a): no new scope type or SEAM-01 confinement for a read-only path, and the owner check already binds every value to the endpoint's namespace. Recorded: the XO's ruling of 3 November 2026 took (a) over lane nv-stx's E1 option (b); (a)'s safety rests on call order (`encode_in` takes a plain `NamespaceScope`, built only after the acceptance rule in CP-019), so a scope newtype that only the acceptance check can create, or a `check-layers` call-site rule, is the path to (b) if that reliance is not accepted at M0 (lane nv-stx's review of #535, advisory 3). Since 0.30 storage's exec reads (§3.16 item (g)) are a second caller with the same reliance, with the check in another crate: `read_exec_facts` takes a plain `NamespaceScope`, and its acceptance rule (`AuthenticatedPeer::authorizes`, SEAM-08 §3.8 row 1) runs in nv-stx-storage before the call | M0 with SEAM-01 (if (b) is chosen) |
| OD-MD-31 | Where the S3 credential's sealed secret lives against the backup rules (0.21; lane nv-stx's review of #577, B2). R17 makes `sealed_secret` (field 6) required in the `0x08` value, while CT-MD-62 wants backup values byte-identical to the stored value *and* S3Credential without `sealed_secret`, and SEAM-24 §3.7.4 backs up `0x08` as "metadata only, never secret material" (restored as revoked, MVP §6 L466). A byte-identical backup would carry the sealed secret; a stripped one fails R17 on restore. The coupled `0x45` row (R18) cannot be promoted without its `0x08`. No backup or export code exists yet | (a) back up the `0x08` value byte-identically, sealed ciphertext included, never the `s3-credential-seal` ring (SEAM-13 §3.19), and restore it as revoked; amend CT-MD-62 and the SEAM-24 row; (b) move the sealed secret into its own namespace family (a new tag from §3.4.4, keyed by `credential_id`, body = today's `SealedSecret`), written in the same transaction as `0x08`/`0x45` (one more coupled row under R18), that SEAM-24 §3.7.4 lists as not backed up; `S3CredentialBody` `schema_version` 2 reserves field 6, so the `0x08` value holds no secret material and a backup is byte-identical to it; restore decodes the verbatim `0x08` v2 value as stored, finds no secret row, and the credential is restored revoked (MVP §6 L466); a v1 value (bed only, never backed up) is re-seeded; (c) back up a projection of the `0x08` record without field 6 | Interim (M0 freeze, 6 November 2026): **(b), the SEAM-03 owner's ruling (lane nv-stx, 4 November 2026), with three amendments:** (1) at SEAM-24 promotion (§3.15.1 step 5) each restored `0x08` is written `REVOKED` together with its `0x45`, and the namespace's secret rows are deleted: a verbatim v2 `0x08` keeps its stored `state`, often `ACTIVE`, and in a `Rollback` a surviving secret row would reactivate it, against SEAM-14 INV-AUZ-46; (2) an `ACTIVE` or `DISABLED` `0x08` without its secret row is malformed state: reads fail closed and log it, never the uniform answer, which would hide corruption (a `REVOKED` or `EXPIRED` one is answered as such); (3) a `0x08` delete also deletes its secret row. Why (b): the only option under which CT-MD-62's two clauses, SEAM-24's "never secret material" and INV-MD-37 (backup values never decoded) all hold as written, and no secret, sealed or not, reaches an external repository whose lifetime outlasts the ring key. (a) puts the sealed secrets of live credentials into write-once, Object-Locked repositories that outlive the ring; (c) needs the broker to decode and re-encode a backed-up value (INV-MD-37). Interim: R17 stays as written for the bed source (development data, re-seeded when (b) lands), and nothing backs up or exports a `0x08` value or its coupled `0x45` row until this closes | Recommended default by the owner's ruling; closes when the product credential writer (WP-D0-14) lands, with SEAM-24 (amendment 1, the promotion rule) and SEAM-14; in any case before the first `0x08`/`0x45` backup or export reader (SEAM-24, CP-005) and by the M0 freeze |
| OD-MD-32 | (0.22, §3.16 item (f)) Which code `ResolveRead` answers when the verified context no longer holds at the read timestamp (a different policy generation, a guard value that changed, or a caller-named guard with no record). §3.16's acceptance rule says only "refused like a stale policy generation" | (a) `AUZ_POLICY_CHANGED` (SEAM-14 §3.11, `stale_generation`, retry `refresh`: the LB re-reads policy and re-evaluates once); (b) `AUZ_STALE_GENERATION` (`reselect`) | **Closed in draft (0.22): (a).** SEAM-14 §3.11 already names `AUZ_POLICY_CHANGED` for a refresh that failed, so the GET path and the policy refresh speak one code; (b) means a stale instance or execution generation, not policy | M0 |
| OD-MD-33 | Which stored response headers `ResolveRead`'s `LbReadPlan` carries (0.22; lane nv-stx8's review of #587, the P5-3d GET consumer). Fields 12-15 carry `public_version`, `last_modified_ms`, `content_type` and `user_metadata`; the plan carries no ObjectVersion `system_metadata` (field 11, ≤ 2 KiB: Content-Encoding, Cache-Control, Content-Disposition, Content-Language, Expires), `checksums` (field 9, ≤ 8: `x-amz-checksum-*`) or storage class, so the GET path cannot render those headers. Adding them later takes fields 16 and up (2-byte tags) and pushes the 13,872 B worst case past SEAM-08 META-1's 16,384 B | (a) DEV-0 GET scope renders only what fields 1-15 carry. No writer stores `system_metadata` today; the DEV-0 PUT validates `x-amz-checksum-*` (SEAM-08 permit field 9), and storing them in ObjectVersion field 9 is the PUT slice's choice, so under (a) a stored checksum is not returned on GET until this closes; (b) add `system_metadata`, `checksums` and `storage_class` as fields 16-18 now, with SEAM-08 raising the META-1 response bound (or shrinking another bound) in the same change; (c) leave them out of the plan and have nv-stx-storage return them with the payload | (a) for DEV-0 [PROPOSED]: the walking-skeleton GET renders the fields 1-15 headers, and a PUT that stores system metadata or checksums must not ship before this closes; then (b), sized with SEAM-08 and SEAM-07 together. The SEAM-03 owner (lane nv-stx) and SEAM-07 confirm | Before the first PUT path that stores `system_metadata` or `checksums` (DEV-1 at the latest); with SEAM-07 and SEAM-08 |
| OD-MD-34 | Storage-side detection of an abandoned PUT attempt's generation reuse (0.23; SEAM-05 0.4 §6, SEAM-20 0.21). SEAM-05's `IO_GENERATION_EXISTS` covers committed versions only: a PUT whose generation already names a committed version at the key is refused. Nothing in MD detects a generation reused by a second attempt after the first was abandoned. Uniqueness of such an attempt rests on the nv-stx-lb mint (a CSPRNG value of at least 128 bits from aws-lc-rs) plus the binding and expiry of the SEAM-14 PUT token. `StagingLease` is keyed by `staging_id`, not by generation, so it gives no second check | (a) none: no MD record or guard detects it; (b) key a staging-lease index by generation, so a second staging of the same generation conflicts in the CP-019 transaction; (c) a new family recording every generation an attempt has staged | (a), decided only if a requirement appears; (b) or (c) is chosen in that change, with its family tag from §3.4.4 | A trigger: generations minted by more than one nv-stx-lb, a PUT-token key-compromise model in SEAM-14, or an audit finding |
| OD-MD-35 | How a §3.7b read snapshot fails closed at or below the GC SafePoint (0.24; lane nv-stx's review of #603, B2). §3.7b requires a read at or below the SafePoint to be `MD_SNAPSHOT_TOO_OLD`, and a holder to be bounded by a deadline below `min_mvcc_history` or to hold a §3.14 lease. No GC coordinator, no `SafePoint` record read and no lease exist yet, so nothing can compare a timestamp with the SafePoint | (a) bound every holder by time: the snapshot's deadline is at most `MAX_SNAPSHOT_HOLD` (300 s) after its timestamp was issued, a pinned `ReadTs` carries that bound, every `get` rechecks it (`MD_DEADLINE`, no read) and an `at` past it is `MD_SNAPSHOT_TOO_OLD`; the coordinator must keep `min_mvcc_history` above `MAX_SNAPSHOT_HOLD`; (b) read the `SafePoint` record at open and refuse `read_ts <= safe_point_ts`; (c) register a §3.14 lease for every snapshot | **Closed (#1284, 8 November 2026): (a) and (b).** CP-019 refuses a pinned `ReadTs` at or below the SafePoint with `MD_SNAPSHOT_TOO_OLD` (`BrokerLease::check_read_ts`, before any read), and the deadline bound stays. Owed: #1284 does not yet refuse a `min_mvcc_history` at or below `MAX_SNAPSHOT_HOLD` (the default is 600 s against 300 s). Was interim (M0 freeze, 6 November 2026): **(a) now, (b) added when the GC coordinator lands:** the SafePoint check lands with the GC coordinator (§3.14); until then the deadline bound applies. (c) costs a transaction per GET, against §3.7b's one short read. When the coordinator lands it refuses a `min_mvcc_history` at or below `MAX_SNAPSHOT_HOLD`. What TiKV itself returns below its own safe point is qualified in M0 (`tikv-pd-fit`, CT-MD-66's real-TiKV half) | With the GC coordinator (§3.14, CP-019); M0 freeze at the latest |
| OD-MD-36 | Where the eight stand-in fields of `PolicyStateAnswer.namespace_authority` (0.25, §3.16 "Wire form v1" and skeleton item (d); Q1, XO order of 4 November 2026) come from until their records have bodies. Only `policy_generation` is a real read today (NsPolicy stripe 0 at the snapshot); none of the source records below has a registered body. The stand-in is `GuardStandIns::namespace_authority(&NamespaceScope)`, looked up by the endpoint's own scope (INV-MD-02) and served only by the sealed test-doubles fixture and the bed source (§3.16 item (e)); the product path serves no value and `ReadPolicyState` refuses with `MD_VALUE_MALFORMED` (lane nv-stx8's C1), the same sealing as every OD-MD-29 stand-in, so a release build never serves it | (a) the stand-in until the DEV-0 namespace-create writer (WP-D0-14) lands, then real reads **at the same snapshot as the guards**: `profile_id`, `profile_version` and `trust_class` from NamespaceDescriptor `0x30`/`0x01` once it has a body; `storage_format_version` from a NamespaceDescriptor field added when that body is registered (SEAM-08 §3.4 names the namespace descriptor as its source; this change does not draft the field); `namespace_epoch` from NamespaceFence `0x0F` (SEAM-06 §3.17, the authority; the descriptor's `namespace_epoch` is its same-transaction mirror, §3.6's NamespaceFence paragraph), not the infrastructure copy in NamespaceOwnership `0x10`/`0x02`; `authz_selection` from the ProviderProfile `0x09` body; `storage_provider_profile_generation` from the `ServiceRole::Storage` ProviderProfile `0x09` record's generation read at the same snapshot as the guards, so the capability issuer's `provider_profile` and `guard_digest` describe one moment; `read_audit` from the namespace audit policy once SEAM-18 OD-TEL-05 decides it; (b) a separate C2 method for the view (a closed-set change on SEAM-03 and SEAM-08); (c) the view in `CredentialAnswer` | Interim (M0 freeze, 6 November 2026): (a) (owner ruling of lane nv-stx, 4 November 2026; names and types agreed by lane nv-stx8, field 9 by the XO, lane nv-stx8 and lane nv-stx7's K-CAP ruling). Rules that bind the stand-in and its exits: **(1)** every field is required and refused when zero, missing or out of range; `trust_class` `ConfidentialNamespace` is refused by the bed source at load and by the answer check, so CP-019 never answers it (SEAM-02 INV-DM-11); `read_audit` 0 is refused, never "not required"; **(2)** in the bed, `read_audit = not-required` comes only from explicit bed configuration, and a missing value is a load error (C3); **(3)** in the bed, nv-stx-storage's own validation of the epoch, profile and storage format version on dispatch (SEAM-08 INV-RPC-24) reads the SAME stand-in through the same CP-019 broker, never a second copy (C2; a dependency note for storage's D9 admission), otherwise every dispatch fails; **(4)** a real read refuses, or carries the state of, a namespace that is not `Active` (`Suspended`, `dr_fenced` included, `Restoring`, `Deleting`); the stand-in implies `Active`; **(5)** `storage_format_version`'s home is the NamespaceDescriptor (C4), so SEAM-08's "namespace descriptor" source stays true; **(6)** the view's `read_audit` owner is SEAM-18 OD-TEL-05; nv-stx-lb refuses a GET with 503 when the view is absent or `read_audit` is 0; **(7)** another role's ProviderProfile generation, if a later C2 consumer needs one, is a separate field. Bed evidence never counts for T1-100 or a DoD row (OD-MD-29). OD-MD-29 item (10) points here | Each field when its record's body and WP-D0-14's namespace-create writer land; all by the M0 freeze |
| OD-MD-37 | Does the PolicyStripe value carry `namespace_epoch`? §3.8 "Stripe selection" says a policy-generation writer writes `{namespace_epoch, policy_generation}` into every stripe, but the v1 body (`publication.v1.proto` message `PolicyStripe`, family `0x05`, `schema_id` 0x0305 version 1) has `policy_generation` only (0.27, Q9: the bed seeds write v1, and the body is not changed by that item) | (a) yes: the body moves to v2 with `namespace_epoch` when the first product policy-stripe writer lands, after the SEAM-06 owner confirms that a stripe guard must fail across a `NamespaceEpoch` change; until then the bed seeds write v1 and every reader treats a v1 stripe as epoch-unbound; (b) no: drop `namespace_epoch` from §3.8 "Stripe selection", if the epoch is fenced only by the SEAM-06 FenceSet (SEAM-06 §3.4) | Interim (M0 freeze, 6 November 2026): (a) (ruling of lane nv-stx, SEAM-03 co-owner, 5 November 2026) | When the first product policy-stripe writer lands, with the SEAM-06 owner's answer; by the M0 freeze |
| OD-MD-38 | Namespace delete and the `0x1A` ReadLease family (#1140; nv-stx5's note). When the namespace-delete path exists, do its key ranges include family `0x1A`? | (a) include it: the rows go with the namespace; (b) leave them: a stale row would only make a later writer wait one `WRITER_WAIT` | (a) include it (the rows are ephemeral, R20; SEAM-24 §3.7.4 excludes them from backup) | When the namespace-delete path lands |

## 13 Change protocol

When this seam changes, the following change together in one commit or pull request (router skill `nv-stx-seams`, guarding skill `.claude/skills/nv-stx-seam-metadata-store/SKILL.md`):

1. This document: bump **Version**, add a Changelog line, update affected INV/CT/OD rows (IDs are append-only; retired IDs are marked "Retired").
2. `crates/nv-stx-metadata/`: `SEAM_VERSION`, `key.rs`, `value.rs`, `records/`, trait files.
3. `schemas/records/md/` (`key-layout.v1.toml`, `value-header.v1.md`, `search.v1.schema.json`, `*.proto`, `golden/`), `schemas/rpc/md-lb-adapter.v1.proto`, `schemas/errors/md.v1.toml`, and the `nvstx_md_*` rows (`owner_seam = SEAM-03`) of SEAM-18's `schemas/telemetry/metrics.v1.toml`.
4. `providers/cp-019-tikv-metadata/` and every enforcement point carrying `// SEAM-03 INV-MD-NN:` comments (find them with `grep -rn "SEAM-03"`).
5. Neighbour seam documents when a family they own semantically changes (LK, AUZ, ADM, BAK, BIL, EXT, TOP, NET, NVP, PF, TEL, DM profiles), and SEAM-02 when an identity encoding, lifecycle enum or the token envelope changes. A neighbour-owned body stored verbatim (SEAM-04 page and stripe bodies) changes only with that neighbour's format version. Every new namespace-domain family also needs a SEAM-24 §3.7.4 row (backed up or not, and its restore treatment) in the same change, because SEAM-24 excludes an unlisted family; every new `schema_id` needs a `key-layout.v1.toml` row (§3.5); a change to the LB adapter's closed set also changes SEAM-08 §3.20 (C2 method IDs).
6. Real consumers rerun: CT-MD tests at the levels listed, plus the reference consumers named in [ARCH] DEV-3 (contract changes rerun real consumers, PDE §7 L148); CP-007/CP-008 and the S3, metadata, protection and native-adapter conformance suites are explicit regression consumers once they exist, and each change records its modified files, tests and dependent consumers in the versioned verification manifest [ARCH] (MVP §18 L1270).
7. [ARCH] Changes to §4-level contract decisions also update the architecture plan and affected companion contracts in the same change (MVP §4 L349). This seam document does not edit `PLANS/architecture/*.md`; it records the need in Open decisions until the architecture owner makes that edit.

## 14 Source trace

| Requirement or statement | Citation |
|---|---|
| CP-019 supplies the namespace-enforcing TiKV/PD adapter, ordered queries, typed indexes and transactions; kernel coordinates without duplicating | MVP §6 L383 |
| TiKV transactional KV with PD, no TiDB/TiFlash; shared deployment; no per-namespace DB/PD | MVP §6 L385 |
| Scope from verified authority; central key codec; bounds; reject cross-namespace; broker-only requests; keyspaces are partitioning | MVP §6 L387 |
| Shared media encryption is infrastructure only | MVP §6 L389 |
| Resource and isolation gate; reject load rather than move off-DPU (`bluefield` profile; `generic-host`: §3.26) | MVP §6 L391-L393 |
| Pin client/TiKV/PD in M0; M1 and M3 qualification | MVP §6 L395 |
| TiKV TCP/gRPC exception | MVP §6 L397 |
| MVCC GC coordination owned by CP-019; protocol rules; metrics | MVP §6 L401-L407; CHECK H1 L54-L58 |
| Namespace contract, nonrecycled IDs, ownership everywhere | MVP §6 L411-L413 |
| Infrastructure catalog contents and availability rules | MVP §6 L424-L426 |
| Scoped backup/export/restore; shared snapshots privileged | MVP §6 L434 |
| Trusted engine caches never exposed | MVP §6 L440 |
| Endpoint registry; namespace-local bucket names; replay protection | MVP §6 L446-L450 |
| Quota reservations and fenced grants | MVP §6 L458; ADMIN §6 L214 |
| Namespace lifecycle and restore | MVP §6 L464-L466 |
| Key layout table | MVP §6 L470-L488 |
| Exact key encoding, range sharding | MVP §6 L492 |
| Fresh internal generation per publication | MVP §6 L494 |
| Small publication transaction; staged manifests | MVP §6 L496 |
| Write-skew guards | MVP §6 L498 |
| Database authoritative; read-after-write; quorum loss | MVP §6 L500 |
| `MetadataAuthority` and `FreshnessProvider` baseline | MVP §4 L325, L329 |
| Trusted request context; unknown required capability rejected | MVP §4 L333 |
| Versioned formats; never read missing metadata as none | MVP §4 L339 |
| DB contract independent of TiKV location; metadata-at-rest encryption rule | MVP §4 L341 |
| LIST semantics, tokens, CP-002 snapshot inventory | MVP §7 L520 |
| `/v1/search`, typed indexes, authorization recheck | MVP §7 L524; ADMIN §9.2 L279, L289 |
| Exact object names; same-namespace COPY reuse | MVP §7 L528 |
| Retention beside version; destructive paths | MVP §7 L550 |
| Lock identity and authority | MVP §7 L562-L572 |
| Publication under CP-019 guards; crash states | MVP §9 L596, L601 |
| GC, reuse pins, retiring handshake | MVP §10 L746-L752 |
| Metadata quorum counts and voter placement | MVP §3 L168; §11 L762-L806 |
| Statelessness of nv-stx-lb; group desired state in catalog | MVP §12 L852-L856 |
| LB metadata adapter and hint rules | MVP §12 L880-L886 |
| Metadata quorum loss is not a fallback trigger | MVP §12 L969 |
| Membership and placement generations in quorum state | MVP §12 L973 |
| Delimiter listing and token binding | MVP §13 L993 |
| Outbox, ordering, barrier, restore staging, protective hold | MVP §14 L1005-L1013 |
| Billing records in administrative domains | MVP §15 L1065-L1067 |
| No TiKV mutation per I/O; no polling | MVP §16 L1137, L1163 |
| Metadata replica restore via supported process | MVP §17 L1203 |
| Performance targets and scale | MVP §18 L1248, L1264 |
| Broker rejection tests; isolation tests; test 32 | MVP §18 L1295-L1339 |
| Host independence from CP-019/TiKV; journal limits | MVP §20 L1418; ADMIN §1.1 L21, L36, L42 |
| `MetadataBackend`/`ScopedCatalog`; reject raw DB APIs | MVP §20 L1493, L1503 |
| Record directory versus optional fingerprint index | MVP §23 L1764; MVP §6 L477 (updated by operator decision, 31 October 2026 (D15)) |
| fsp01 development storage: TiKV/PD state and the object pool on the 1 TB NVMe, development storage evidence only; multi-card, BF4 and card-owned-disk work is release-gate evidence only (§9, OD-MD-21) | Operator decision, 31 October 2026 (D24); MVP §21 L1564; PDE §7 L149 |
| Metadata/index backend provider contract | MKT §9 L425, L432 |
| Outbox envelope and job states | MKT §10 L497-L499 |
| Binding state API | MKT §9 L406 |
| CP-019 workstream definition | CPD §4 L159 |
| No direct DB control plane; no DB edits | PDE §1 L15; §6 L131; §7 L153 |
| Confidential metadata authority and freshness | CONF §1.3 L66-L74; §5.3 L206-L212 |
| Coherent snapshot plus changefeed frontier | FPC §4.1 L62-L64 |
| API coverage for metadata and MVCC | COV §2 L39; §4 L119 |
| Host uses ordinary host state, not XFS/TiKV; no external metadata DB; all on BlueField | MVP §1 L14; §3 L80; §22 L1606 |
| Shared TiKV contents; PD on approved DPUs; roles movable without changing the authority | MVP §3 L167-L168, L218 |
| Development cards run real on-card TiKV/PD in single-member groups; no extra processes as voters | MVP §3 L222, L230, L232, L254 |
| Joint loss of a combined DPU's roles and metadata members | MVP §3 L236; §18 L1317 |
| Service identity bound to device and namespace/role at metadata requests | MVP §3 L268 |
| Scoped proposals, no raw database authority | MVP §4 L318; §20 L1503 |
| FreshnessProvider hooks and baseline | MVP §4 L329, L341 |
| Confidential layer shares no keys/data/indexes/caches/recovery state | MVP §4 L347; CONF §8 L326-L335 |
| Shared DB files never exposed through segment access | MVP §5 L359 |
| Gate failure is an explicit revision, no RocksDB/Raft fallback | MVP §6 L393 |
| Namespace-local bucket names; identity hierarchy | MVP §6 L446; §1 L40 |
| GC, staged leases and reachability form one recovery protocol | MVP §6 L496 |
| Listing contract, DeleteObjects | MVP §7 L511-L512, L522 |
| Rich metadata storage and PATCH | MVP §7 L526; ADMIN §9.2 L278 |
| Rebuild/backup preserve retention, holds, lock-policy generations | MVP §7 L556 |
| No application object/folder limit; MD limits are never object limits | MVP §8 L576-L582 |
| 4+2 acknowledgement needs metadata publication; EC layout persistence | MVP §11 L770, L772 |
| One-rack-tolerant metadata/PD topology | MVP §11 L799 |
| Independent database snapshots preserved | MVP §11 L812 |
| Telemetry assignments in the management authority | MVP §12 L824; §16 L1145 |
| Local scheduling; metadata operations on a healthy metadata path | MVP §12 L898, L965 |
| Placement aggregates and metadata/PD placement view | MVP §16 L1116, L1123 |
| Compaction/repair ordering before reclamation; PD-loss runbooks | MVP §10 L752; §17 L1199-L1208 |
| Batched metadata lookup benchmark; bounded lookups for huge manifests | MVP §18 L1233, L1307 |
| Regression consumers and verification manifest | MVP §18 L1270 |
| Core S3 and typed search independent of bucket packages | MVP §20 L1483; CPD §3 L105 |
| CP-023 outside the host failure boundary | CPD §1 L45; §5 L234 |
| Identity binding tuple | ADMIN §3.1 L116 |
| Secret references, destinations, schedules | ADMIN §9.2 L284-L286 |
| Separate bounded management queues | ADMIN §8 L256 |
| `/v1/recovery` without quorum | ADMIN §9.4 L320-L322 |
| Job coordinator and queues; checkpoints in binding records | MKT §3 L118; §9 L346; §16 L714 |
| Evidence states and release decision | MKT §7 L259; §6 L226 |
| One schema engine, no configuration database | MKT §9 L312; PCFG §1 L13; §3 L60 |
| Rolling upgrades with quorum checks | DIST §5 L138 |
| Search body ownership gap; FP families | ADMIN §9.2 L279; §9.6 L350-L354; COV §2 L41 (OD-MD-19) |
| Version key ends in the internal generation; version listing order | MVP §6 L474; SEAM-02 OD-DM-15 |
| Same-provider rewrap without rewriting object data (SupersedingEnvelope) | MVP §10 L643 |
| EC layout persistence and conversion (StripeDescriptor) | MVP §11 L770-L772 |
| Namespace-owned allocation descriptors (Allocation) | MVP §5 L357, L361 |
| Restore/DR promotion advance the fencing epoch (NamespaceFence) | MVP §14 L1013; §7 L572 |
| Persisted quorum-backed time policy and expiry blocking (time records) | MVP §7 L552 |
| LB adapter forbids raw credentials and arbitrary queries only | MVP §12 L880 |
| No raw client secret key is distributed (LookupCredential) | MVP §12 L874 |
| Processing release state lives in the processing-state record (version release row) | MVP §6 L484; MKT §6 L226 |
| Endpoint registry binds aliases to immutable IDs; retired generations tombstoned | MVP §6 L446, L464 |
| Cluster routing state: nodes, approved volumes, placement, compatibility (topology families) | MVP §6 L488; §11 L776, L791; §12 L973 |
| Destination grants persist through CP-019 | MKT §16 L712; MKT §4 L151 |
| No shared chunks or keys in a namespace export | CONF §15.3 L633 |
| Key versions retained while backups depend on them (`0xB0` kind `0x0B`) | MVP §10 L680 |
| Event triggers `object.deleted` / `object.retention-changed` | MKT §6 L209 |
| One read snapshot for a GET's version, release state and manifest (§3.7b) | SEAM-05 R1; MVP §9 L605, L613 (via SEAM-05 INV-IO-29) |
| Whole-object digest checked on whole-object reads only (`payload_sha256`, R19) | MVP §9 L607 ("Ordinary GET preserves the accepted object bytes"); MVP §18 L1232 (no whole-object reads for small ranges); SEAM-05 OD-IO-04 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-03/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | initial draft for the M0 freeze. |
| 0.1 | 31 October 2026 | (verification pass, same version): citations re-checked against the architecture; CP-023 placed outside the agent process (CPD §1 L45) and OD-MD-09 options corrected; WriterLock states aligned with SEAM-06 (`RecoveryBlocked`); safe-point bound made strict and the administrative-domain claim retagged [PROPOSED]; placement-hint failure semantics corrected; FreshnessProvider hook placement, EC layout, identity binding, PluginPackage, TelemetryAssignment and WriterLockStateIndex added; stage table corrected (initial backup/restore in M1, fsp01 limits); security-descriptor and routing-hint value layouts added; INV-MD-51..58, CT-MD-46..54 and OD-MD-19..21 appended. |
| 0.1 | 31 October 2026 | cross-seam audit fixes (same version). Continuation token is now the SEAM-02 §3.14 envelope (`token_kind` 1, 6 and requested 7) carrying an MD payload whose fingerprint excludes `start-after`; own sealing layout and `management-collection` removed; key from SEAM-13 ring `cp019-token-root`. Version keys use the 16-byte `InternalGenerationId`; ObjectVersionOrder `0x19` added; `VersionSeq`, `PublicVersionId`, `CommitId` adopted; OD-MD-04/05 closed. ManifestPage stores the SEAM-04 page body verbatim (≤ 32 KiB, ≤ 509 entries) with `ManifestRootRef`. RecordDirectory uses 80-byte locators, the `ReprTag` triple, a stripe reference and `retiring_since_ts`; families `0x25`-`0x28` added. PublicationMarker keyed by `CommitId` with `Committed`/`Abandoned`; StagingLease value schema added (OD-IO-19 (a)). WriterLock, version protection and NamespaceFence `0x0F` follow SEAM-06; time records at infrastructure `0x16`-`0x18`. Profile families `0xC0`-`0xC2` and their references. Lifecycle enums and effects aligned with SEAM-02 §3.15. `resolve` returns `VersionRecordView`; `insert_namespace` replaces `allocate_namespace`. LB adapter: `LbReadPlan`, `ByteRange`, relative `ttl_ms`, `LookupLimits`, `AppendMeterCheckpoint` (OD-MD-22), `limits.changed`. Outbox: `object.release-changed`, `limits.changed`, emitters, `class_filter`, `touched_keys`, `audit-sealer`; audit families from SEAM-18 §13; `0xB0` `sub:u64`. Type names aligned (`RequestContext`, `BindingGeneration`, `MvccLeaseId`, `StagingLeaseId`, `OutboxEventId`, `PartNumber` u16, `KeyHierarchyId`, `owner_principal`); schema files renamed to `<name>.v1.<ext>`. CT-MD-04/12/17/31 updated; INV-MD-59..61, CT-MD-55..59 and OD-MD-22 appended. Family tags requested for DM profiles (`0x90`-`0x92`) and LK time records (infrastructure `0x12`-`0x14`) collided with SEAM-18's earlier audit requests and were allocated `0xC0`-`0xC2` and `0x16`-`0x18`. |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: SEAM-02 kinds adopted (`0x0020`-`0x0022`, `MetadataDeploymentId` `0x002C`, topology kinds and `InstanceRef` for broker, lease and hint holders; outbox `id` in `oe_` text form; zero-when-absent field list, including BudgetGrant per kind for OD-ADM-10); `value_protection` codes `0x01` none / `0x02` sealed with `0x00` invalid and new `MD_VALUE_MALFORMED`; §6 error table uses SEAM-20 kinds, retry classes and renderings; endpoint families rebuilt to SEAM-12 §3.8.5 (`0x04` reversed-label alias, `0x05` tombstone by endpoint, new `0x19` EndpointRecord, `0x1A` EndpointByNamespace; `put_endpoint`/`retire_endpoint` take SEAM-12 types; infrastructure changes announced through RoutingGeneration and the SEAM-11 event stream); topology families `0x1B`-`0x20` for SEAM-11; guard catalogue takes the SEAM-14 `PolicyGuardSet` with per-kind key mapping (folder change bumps only its record; OD-MD-07 extended, OD-MD-24 added); AUZ families re-keyed and added (administrative `0x03`-`0x06`, `0x0C`, `0x0E`, `0x0F`, `0x23`-`0x2A`; namespace `0x42`-`0x44`); LB adapter: `LookupCredential` keyed by `(EndpointId, EndpointGeneration)` (no `EndpointRef`) with SigV4 date and region, returning a SEAM-07 `SigningKeyGrant` (OD-MD-12 changed, SEAM-14 OD-AUZ-01 (d)), `ReadPolicyState` (OD-MD-23 added), `ReadTimeState` (confirms SEAM-06 OD-LK-08), producer check by SEAM-18 `ProducerId`/`LbRelay`, `CandidateHolder.worker` = `InstanceRef`; version release row in ProcessingState `0x81`; emitter table, retired SEAM-05 labels and mandatory consumers without audit export; OutboxConsumer `max_evidence_version`, `ScopePurpose` with `MeteringReconcile`, OD-BIL-08 headroom, `schema_id` = seam-number high byte (OD-BIL-12) with one schema source per record; §3.21 backup reads return header-bearing value bytes for SEAM-24 §3.7.4 families and export reads logical objects only; promotion in SEAM-06 order; `backup_repository_ref` removed; `0xB0` kind `0x0B` suffix; `BackupReader` lease maximum per OD-BAK-12; barrier formats frozen at M0 and the TiKV backup path stage per OD-BAK-22; `config_kind` registry; TelemetryAssignment `shard_id` 16 bytes (OD-TEL-20); `0x10` conditional on OD-NVP-01 with `0xFF01`; IndexEntry tag split; metrics as SEAM-18 `metrics.v1.yaml` rows; consuming crates corrected for `plugins/`; citation order fixed; CT-MD-04/05/13/31/51/56 updated, CT-MD-60..64 appended; console and verifier names marked as product-owner decisions. |
| 0.1 | 31 October 2026 | (cross-seam adjudication): NamespaceOwnership and the NamespaceDescriptor mirror gain `suspension_reason` (SEAM-02 §3.15 `NamespaceSuspensionReason`: `operator`, `dr_fenced`). §3.20 adds the DR-fence transition and refuses `Suspended` → `Active` or `Restoring` while the reason is `dr_fenced` (SEAM-02 OD-DM-21); CT-MD-59 extended. |
| 0.1 | 31 October 2026 | Cross-seam adjudication, CP-019 LB adapter on C2. Changes:<br>- No same-layer edge leaves `nv-stx-metadata` (§3.2).<br>- `LookupCredential` takes plain `date`/`region` and returns the new `CredentialAnswer` (the SEAM-07 grant fields, mapped in nv-stx-lb).<br>- `TimeStateAnswer` returns the stored values with their §3.5 headers.<br>- `QuotaScopeRef` is defined locally and `LimitsAnswer` is plain-typed.<br>- `SubscribeInvalidations` returns `InvalidationDelivery`: `Batch { from, events, reached }` with a per-event `(partition, commit_order)`, or `ResetRequired { resume_from }`.<br>- C2 IDs recorded: `ReadPolicyState` 8, `ReadTimeState` 9.<br>- OD-MD-12, OD-MD-23 and CT-MD-60 updated.<br>- OD-MD-25 (guard-key type home, default `nv-stx-types`) and CT-MD-65 appended. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 1, same version): added OD-MD-26 (paired with SEAM-25 OD-BIL-23, default (a); numbered 26 because OD-MD-25 went to the guard-key type home in the same round) and `MetadataAuthority::count_bucket_versions` / `BucketVersionCount` for the `storage.versions` baseline; the §3.3 `MeteringReconcile` comment and scope rule now allow exactly that operation; §1 crossing row, §3.7 rule, §3.23 limit row, §9 M0 row, CT-MD-61 and §11 SEAM-25 row updated. No ID renumbered; no new error code, family or token kind. |
| 0.1 | 31 October 2026 | Cross-seam adjudication with SEAM-06: class `namespace.fence-changed` added to the §3.6.6 registry, with an emitter row (SEAM-06; every NamespaceFence `0x0F` write; partition 0; payloads from SEAM-06 §3.18); the `lock.changed` row names `LockChangeEvent`; SEAM-06 added as the `bucket.config-changed` emitter for the Object Lock configuration (`ProtectionChangeEvent` kind `object_lock_config_changed`); §11 SEAM-06 and SEAM-07 rows aligned |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): §3.5 states the `schema_id` high byte as the seam number in binary (the SEAM-20 domain byte, not the SEAM-02 §3.16a struct-code spelling); SEAM-26 range `0x1A00`-`0x1AFF` with `0x1A01` PlatformResourceOwnership / `0x1A02` OwnerCatalogEntry recorded for family `0x10` (§3.4.5 row, §11 SEAM-26 row); codegen check rejects a high byte that is not a catalogued seam number. |
| 0.1 | 31 October 2026 | Cross-seam adjudication with SEAM-14 (IdentityMapping key): namespace `0x07` IdentityMapping re-keyed from the external-identity tuple to the SEAM-14 subject (`subject_kind:u8` `0x01` Principal / `0x02` Group, `subject_id:id128`), plus an `0xFF`, `sid:esc` SID lookup row (value `{subject_kind, subject_id, mapping_generation, state}`), written with the `NsPolicy` bump in one namespace transaction; the external-identity key lives only in administrative AccountMapping `0x0C`; §9 M0 row, §11 SEAM-14 row and CT-MD-04 updated. |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: namespace `suspension_reason` / `dr_fenced` mirrored (SEAM-02 OD-DM-21); CP-019 LB adapter typing on C2 (`CredentialAnswer`, stored-value `TimeStateAnswer`, local `QuotaScopeRef`, `InvalidationDelivery`, C2 IDs 8/9, OD-MD-25, CT-MD-65); `count_bucket_versions` under `MeteringReconcile` (OD-MD-26, SEAM-25 OD-BIL-23); `namespace.fence-changed` registered (SEAM-06); `schema_id` high byte in binary, SEAM-26 `0x1A01`/`0x1A02`; IdentityMapping `0x07` re-keyed by subject with SID lookup rows (SEAM-14); CP-019 broker hop on SEAM-12 `storage.broker.local` (0x0026), not `nvrpc/1` (SEAM-08 OD-RPC-18 (b), OD-MD-09 default text). |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2 (IDs unchanged): SEAM-02 OD-DM-17 is now cited at its default (c), the per-kind allowlist, in the §3.7 `resolve` comment and rule, §3.18, the INV-MD-59 tag and the §11 SEAM-01 and SEAM-02 rows. The §11 SEAM-01 row no longer says that only `nv-stx-kernel` enables a mint feature: `nv-stx-verifier` and `nv-stx-console` hold `mint-ids` for their own kinds (SEAM-01 INV-WS-40; SEAM-02 INV-DM-32). The MD rule is unchanged: `nv-stx-metadata` and CP-019 enable no mint feature and return unminted `VersionRecordView`s that the kernel mints. |
| 0.1 | 31 October 2026 | Cross-seam adjudication (round 2; no ID renumbered or reused): §3.16 `AppendMeterCheckpoint.producer_kind` is a `u8`, the SEAM-18 §3.18 `ProducerKind` code (must be 1, `LbRelay`). It was formerly typed `ProducerKind`, which needed an undeclared `nv-stx-telemetry` dependency. `nv-stx-metadata` keeps only `nv-stx-types` and `nv-stx-errors`, with `seams-consumed = ["SEAM-02", "SEAM-20"]`. Updated: the §3.2 rule, the §3.16 rule, CT-MD-56, CT-MD-65, the §11 SEAM-18 row and the OD-MD-22 text. The wire is `uint32` in `md-lb-adapter.v1.proto`. SEAM-08 C2 method 7, SEAM-25 §3.10, SEAM-18 §3.18 and SEAM-01 §3.8 mirror this change. |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded (version unchanged, pre-freeze); §12 OD-MD-20 closed at (a) by operator decision, 31 October 2026 (D15): MVP §6 L477 now splits the mandatory record directory (keyed by record ID) from the optional CP-009 fingerprint index, so the §3.4.4 `0x21`/`0x22` rows cite it as [ARCH] and the §14 trace row adds it; §12 OD-MD-21 closed at (a) by operator decision, 31 October 2026 (D5): fsp01 TiKV/PD development state lives in a directory on the boot SSD's root ext4 with a free-space floor alarm, option (b) is not available because repartitioning or reformatting the boot NVMe stays prohibited, and the §9 fsp01 metadata-directory note says so. Guarding skill updated. No ID renumbered, retired or added. |
| 0.1 | 31 October 2026 | 31 October 2026: operator decision D24 recorded (single card, 1 TB NVMe development storage); §12 OD-MD-21 outcome replaced (D24 supersedes D5 for development data): TiKV/PD development state lives on the 1 TB NVMe `/mnt/kingston1tb`, not on the card's boot SSD, which carries only the OS, installed nv-stx software, configuration and host journal, and option (c) is appended; §9 M0 and DEV-0 rows and the fsp01 metadata-directory note move TiKV/PD to the 1 TB NVMe, label every result from it development storage evidence only, record that metadata WAL/SST on DPU-owned NVMe isolated from bulk writes (MVP §5 L365; §18 L1232) is not shown on fsp01, and state that multi-card, BF4 and card-owned-disk items are release-gate evidence that never gates a development stage; §14 trace row added. Version unchanged (pre-freeze); no ID renumbered, retired or added. Guarding skill updated. |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): the §9 fsp01 storage note follows D25 (`card-guard` heartbeat, throttle-signal pull-back); its boot-NVMe sentence and the OD-MD-21 outcome's boot-SSD sentence add the colocated development KMS state at `/var/lib/nv-stx/dev/kms` (D28 (a)); the outcome is otherwise unchanged; the off-card glibc 2.35 build target and the 64 KiB value bounds are unchanged; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | WP-M0-11 task 3 (continuation tokens, MD side), by lane nv-stx5; [PROPOSED]. §3.10 gains the payload v1 byte rules: big-endian, table order without padding, empty `resume` allowed, the `resume_flags` bits (0 exclusive, 1 after-common-prefix; others zero), `snapshot_lease_id` present exactly for `token_kind` 7 and never all zero (SEAM-02 INV-DM-24), `policy_generation` never 0 (SEAM-02 INV-DM-22), `sub_kind` per token kind, no trailing bytes, at most 2,048 bytes, every violation `MD_TOKEN_INVALID` with no detail. `principal_hash` and `query_fingerprint` are SHA-256 values computed by CP-019; their canonical inputs are fixed with the broker. Implemented in `nv-stx-metadata::token`, with golden vectors from `tools/fixture-ref/md_token.py`. CT-MD-17's payload-side unit half is covered. No family tag, key byte, error code or ID is added or renumbered |
| 0.3 | 1 November 2026 | WP-M0-11 task 7 (off-card slice, invalidation stream), by lane nv-stx5; [PROPOSED]. §3.12 gains "Frontier v1 and stream consistency":<br>- a Frontier is `P` plus the last `commit_order` read per partition; `next_order` starts at 1, so 0 means nothing read;<br>- a batch is consistent when `from` equals the previous `reached` with the same `P`, `reached ≥ from`, and every event lies in `(from, reached]` with orders strictly increasing per partition; filtered skips are never gaps, and anything else is a gap (INV-MD-31);<br>- the adapter answers `ResetRequired { resume_from = heads }` on overflow, on a `from` behind the retained floor or ahead of the head, or on a `P` mismatch; on a reset, as on a gap, the LB drops the namespace's hints and limit terms and re-reads limits through `LookupLimits` before enforcing (owner ruling on #220);<br>- the LB stream carries only the `routing.invalidate` and `limits.changed` classes, with `data` of at most 16 KiB. Implemented in `nv-stx-metadata::outbox` (`Frontier`, the §3.6.6 `EventClass` registry, `check_batch`, `start`); CT-MD-65's unit half (invalidation stream) is covered. No family tag, key byte, error code or ID is added or renumbered \| |
| 0.4 | 1 November 2026 | OD-MD-25 closed at its recommended default (a) (lane nv-stx, WP-M0-18, the closing WP the schedule names, with the WP-M0-07 DM types; the XO's order; agreed by this seam's owner lane nv-stx5 on #220). SEAM-02 0.7 §3.13b declares `PolicyGuardKey` and `PolicyGuardSet` with their DM-CBE form in `nv-stx-types`; SEAM-14 0.4 keeps their semantics and `nv-stx-auth::guard` re-exports them. §3.8's `Guard::PolicyGuards` names `nv_stx_types::PolicyGuardSet`; `nv-stx-metadata` gains no edge. The row keeps its default text. No family tag, key byte, error code or ID is added or renumbered |
| 0.5 | 2 November 2026 | WP-M0-11 task 7, LB adapter types (lane nv-stx5; owner rulings of 1 November 2026 by lane nv-stx on the four §3.16 gaps; [PROPOSED]). §3.16 gains "LB adapter types v1": `LbVerifiedContext` (endpoint, endpoint generation, `NamespaceScope`, principal, `CredentialRef`, the CP-018 decision's `policy_generation` and `guards`; no decision ID, no tenant field); `ReadPlanToken` as SEAM-02 `token_kind` 8 (SEAM-02 0.8) sealed by CP-019 like kind 1, with payload v1 byte rules (bucket equal to the envelope's, length-prefixed exact key, generation, optional range, page count and cursor; ≤ 2,048 bytes); the `PageWindow` checks (window against the plan's page count, generation still resolving, expiry never extended); `LayoutTag` (1..=64 bytes, versioned by byte 0, no authority); `PageSummary` ≤ 4 candidates. The `ResolveRead` `ctx` comment is reworded, the acceptance rule compares every guard pair (SEAM-14 §3.11 step 3), §3.10 `sub_kind` points kind 8 at §3.16, and the version release row fixes `ReleaseState`'s proto3 encoding (0 and > 6 refused). Implemented in `nv-stx-metadata::lb_adapter` and `::read_plan`, with `nv_stx_types::processing::ReleaseState` (SEAM-16 OD-EXT-02 (a), not closed). No family tag, key byte, error code or ID is added or renumbered |
| 0.6 | 2 November 2026 | D35 contract PR (a), by lane nv-stx (numbered after #254's 0.5). Operator directive D35 and the XO decisions D35.1, D35.3, D35.4 and D35.5 (MVP §24) add the `generic-host` deployment profile beside `bluefield`, defined once in SEAM-19 §3.28; D35.2 is pending, so `generic-host` is for development and test only. New §3.26 lists this seam's BlueField-only statements and how each reads in `generic-host`: TiKV/PD and CP-019 run on the generic host itself, "off-DPU" reads "off the node's execution domain", the rules against host-side metadata, a mock store, SQLite or a VM still hold for card evidence, generic-host integration is generic-host evidence only, and on EC2 TiKV/PD state lives only on classified instance store, never on EBS. INV-MD-46, the §8 TiKV resource-gate row and its §14 source-trace row carry the marker "`bluefield` profile; `generic-host`: §3.26". No ID, family tag, key byte or error code is added or renumbered. No BlueField rule is relaxed. The rules tagged "D35 item 2" (per-host-class TiKV/PD artifacts and the profile rules they depend on) are not implemented yet |
| 0.7 | 2 November 2026 | WP-M0-11 task 7: three §3.16 items lane nv-stx asked for (lane nv-stx5; owner rulings of 1-2 November 2026; [PROPOSED]). 0.6 is lane nv-stx's D35 contract PR (a) (#260), numbered before this one by agreement. (1) `PolicyStateAnswer.bucket` is SEAM-02 §3.13 `BucketContext`; the stale field comment is replaced, and other bucket state goes through a SEAM-03 open decision, never by widening the answer. (2) The `ReadPolicyState` rule row gains the answer shape (`guards: Vec<(PolicyGuardKey, GuardRead)>`, `GuardRead { Present(NonZeroU64), Absent }`, every distinct requested key exactly once; a missing, extra or duplicate key or a generation 0 is refused and the LB fails the request closed; `Absent` is never folded into a `PolicyGuardSet`, and binding absence is SEAM-14's) and the kind rule (`0x0001`-`0x0006` only; the administrative `0x0008`-`0x000A` and `SystemMirror` `0x0007` are refused). (3) The read-plan key is length-prefixed because `esc` exists only for TiKV key order and a sealed payload is never a sort key. Implemented by `nv-stx-metadata::lb_adapter` (`ReadPolicyState::check_shape`, `GuardRead`, `PolicyGuardValues::check_against`, #261). No family tag, key byte, error code, INV, CT or OD is added or renumbered |
| 0.8 | 2 November 2026 | SEAM-14 OD-AUZ-28 (b) follow-up (lane nv-stx5, asked by lane nv-stx, SEAM-14 0.6 #302; [PROPOSED]). §3.6 FolderSecurity's `policy_generation` is renamed `guard_generation`, SEAM-14 §3.14's name (document only: no code or schema names the field). §3.8 adds "Guarding absence: write-set rules": (b1) guard records exist by construction, mirrors are created at the current administrative generation by a §3.13 two-step and written monotonically; (b2) a folder create or delete bumps the nearest explicit ancestor's `guard_generation`, else `BucketPolicy` on all S stripes. §3.16: `Absent` is valid only for `Folder`, any other kind is malformed and refused by the answer check (`PolicyStateAnswer::check_against`, code in the same change). New OD-MD-27 (folder discovery bound of `ReadPolicyState`). No family tag, key byte, error code or INV is added or renumbered |
| 0.9 | 2 November 2026 | D36 WP-D0-14 S1b (lane nv-stx5; HELD; [PROPOSED]). New §3.6.11: the first registered body schemas, the six records one simple publication writes (ObjectHead `0x0301`, ObjectVersion `0x0302`, ObjectVersionOrder `0x0303`, PublicationMarker `0x0304`, PolicyStripe `0x0305`, the version release row `0x0306`) in `schemas/records/md/publication.v1.proto`, with decode rules R1-R8 (canonical form, no read-as-default, bounds, presence couplings); `key-layout.v1.toml` lists them, generated from the §3.6.11 table. §3.5: the registry check is named as it is built (`md_registry.py` and `ct_md_registry.rs`; xtask has none), and one exception to the neighbour rule: an owner body not yet published in any notation is carried verbatim (first case: the SEAM-06 `version-protection.v1` bytes in ObjectVersion field 64, approved as an interim by the SEAM-06 owner, lane nv-stx, 2 November 2026). Lane nv-stx's SEAM-02 rulings of 2 November 2026: `MetadataScope.principal` is SEAM-02 §3.6 `PrincipalContext`, and the persisted `owner_principal` fields (§3.6.1 twice, §3.6.2) are `PrincipalId`; `capability` is unchanged until SEAM-02 names its binding. The header's `golden/` fixture path becomes SEAM-01 §3.18 `fixtures/<name>/v1/`. CT-MD-04 gains its body half for the six bodies. No family tag, key byte, error code, INV, CT or OD is added or renumbered |
| 0.10 | 2 November 2026 | D36 WP-D0-14 S1c (lane nv-stx5; HELD; [PROPOSED]; asked by lane nv-stx, whose WP-D0-13 S2 commit stage plugs into these traits). New §3.7a defines the publication-path subset of §3.3/§3.7/§3.8. `MdError` is SEAM-20 `NvStxError` with `MD_*` codes (`MD_CONFLICT`; `MD_AMBIGUOUS_COMMIT` with `ReconcileRef::Commit`). `RecordKey` encodes under the scope's header. §3.8's `ObjectKeyBytes` is SEAM-02 `ObjectKey`, renamed there. `ObjectSelector` uses SEAM-02 `PublicVersionSelector`. `HeadCondition` is a head-state check only, with S3 `If-Match` staying SEAM-07/SEAM-05 G3. `QueryBudget` is the §3.23 limits. `Record::encode_body` becomes fallible. `MetadataScope::from_verified` is defined for `ObjectIo` from the kernel-minted `RequestContext` (SEAM-02 0.16, #360). The deferred items are named: WriterLock guard (SEAM-06 `LockOwnerRef`), `TxnOptions.idempotency` (SEAM-20 `IdempotencyRef`), `MetadataScope.trace` (SEAM-18 `TraceContext`), `capability`, `restore_id`/`infra`, other purposes, `UploadState`, `scan`/`emit`, and the query/snapshot/outbox/metering/health methods. No family tag, key byte, error code, INV, CT or OD is added or renumbered |
| 0.11 | 2 November 2026 | D36 WP-D0-14 S1d (lane nv-stx5; HELD; [PROPOSED]; owner review lane nv-stx, TEL review lane nv-stx3). The XO ruled option (1) on 2 November 2026, after lane nv-stx3's SEAM-18 review found that serialized trace bytes on an in-process scope contradict SEAM-18 §3.13 (kernel → CP-019 is in-process). It replaces the first draft of this change, which carried them as `TraceContextBytes`.<br>Trace context is not a `MetadataScope` field. §3.3's `trace: TraceContext` is withdrawn, and so is §3.7a's deferred item that promised it.<br>§3.7a gains a "Trace context" paragraph: in process, CP-019 parents its spans from the current `tracing` span. Across a process boundary, the broker message (OD-MD-09) carries `TraceContext` v1 as 32 opaque bytes; no scope crosses, and there is no telemetry edge (INV-MD-02, INV-MD-59).<br>The §11 SEAM-18 row is updated. `from_verified(ctx, purpose)` and the code are unchanged apart from two doc comments. No family tag, key byte, error code, INV, CT or OD is added or renumbered |
| 0.12 | 3 November 2026 | D36 WP-D0-14 S2-min-a (lane nv-stx5; HELD; [PROPOSED]; owner review lane nv-stx, which set the sealing conditions as SEAM-01 owner). §3.7a gains `MetadataScope::for_test(TestScopeParts)` behind the `test-doubles` feature of `nv-stx-metadata`: an `ObjectIo` scope from explicit fields, for CP-019's real-TiKV test (`tikv-pd-fit authority`) and its isolation unit tests. A provider cannot reach the kernel's `mint_request_context` (SEAM-01 §3.3). The feature is sealed by SEAM-01 0.30 `[mint.dev-only]` (CP-019's `[dev-dependencies]` only; refused by `check-layers` on any other route and by `xtask dist` in any artifact). INV-MD-02 is unchanged for product scopes. CP-019 now enforces §3.6.11 R8 (`head_revision` equals the header's `record_revision`) on write as well as on read, as §3.6.11 already requires. No family tag, key byte, error code, INV, CT or OD is added or renumbered |
| 0.13 | 3 November 2026 | D36 WP-D0-14 B4 for lane nv-stx's WP-D0-13 S2b-2 walking skeleton, the first real PUT/GET (lane nv-stx5; HELD; [PROPOSED]; owner review lane nv-stx; stacked on #423). A GET needs the version's manifest and each record's location, so the publication transaction now writes, at SEAM-05 E3 and E9, the inline manifest page(s) and one RecordDirectory entry per record. **§3.6.11:** two rows. RecordDirectory `0x22` uses `schema_id` `0x0307` v1 `RecordDirectoryEntry` (new `record-directory.v1.proto`). ManifestPage `0x20` uses `schema_id` `0x0401` v1, the SEAM-04 page body verbatim (SEAM-04 0.11 assigns the id). New decode rules R9-R12. **§3.6.3:** the RecordDirectory table gains the `DurabilityReceipt` facts nv-stx's commit stage records: per placement `allocation_generation`, `flush_profile`, `qualification` and `writer_epoch`; per record `payload_crc32c`; in the representation, `representation_version` and `checksum_code`. **§3.7a:** eight records; `Record::self_key` (a defaulted method) for R9; ManifestPage inline only; RecordDirectory live-only entries, with reuse pins and retirement deferred to **OD-MD-28** (new). The header's machine-readable schema row and the registry (`key-layout.v1.toml`, regenerated by `md_registry.py`, which now takes a schema file per row and the `0x04` high byte for the verbatim SEAM-04 bodies only) follow. The keys stay as §3.6.3 has them (`(manifest_id, page)`, `record_id`); `ManifestId` is unique per version, so pages of different versions never collide. No family tag, key byte or error code is added or renumbered; OD-MD-28 is appended |
| 0.14 | 3 November 2026 | D36 D12, the CP-019 LB adapter for the S2b-2 gateway leg, part 1: the contract (lane nv-stx5; HELD; [PROPOSED]; owner review lane nv-stx; SEAM-08 field-representation review lane nv-stx8). §3.16 gains "Wire form v1": `schemas/rpc/md-lb-adapter.v1.proto` (package `nvstx.md.lb.v1`) defines the logical messages of `LookupCredential`, `ReadPolicyState` and `ResolveRead`, which SEAM-08's `meta.proto` wraps. Rules: IDs are 16 non-zero bytes; generations are ≥ 1; SEAM-02 types with a DM-CBE form cross as those bytes, consumed whole; `InstanceRef` is a message wire-identical to SEAM-08's `nvstx.rpc.v1.InstanceRef`, mirrored rather than imported; codes 0 or unlisted are refused; `GuardAnswer` carries an explicit present/absent state; absence is explicit presence; decode runs the existing shape checks; `LbReadPlan.etag` ≤ 64 bytes (R3); `k_signing` is a secret, wiped and never rendered. Code: `nv-stx-metadata::lb_adapter::wire`. Golden fixtures in `schemas/rpc/fixtures/md-lb-adapter/v1/` (12 ok, 48 reject) come from the independent `tools/fixture-ref/md_lb_adapter.py`. §3.16 also gains the "Single-node skeleton subset" (XO ruling): ResolveRead answers one inline manifest page or a delete marker only, refusing any other plan with `ERR_FEATURE_DISABLED`, and the credential record comes from a sealed test-doubles fixture only. New **OD-MD-29** records that limitation. The CP-019 server is the next slice. OD-MD-28 (0.13) is also entered in the registry README section 9 and in `OPEN-DECISION-SCHEDULE.md`, which 0.13 had missed. No family tag, key byte or error code is added or renumbered |
| 0.15 | 3 November 2026 | D36 D12 part 2a, the CP-019 adapter's `LookupCredential` (lane nv-stx5; HELD; [PROPOSED]; owner review lane nv-stx; XO ruling on B2-B5, 3 November 2026). The §3.16 "Single-node skeleton subset" gains item (c), the acceptance-rule ports: `EndpointDirectory` (the endpoint's namespace at its current generation; real owner SEAM-12 EndpointRecord) and `ServiceAssignments` (SEAM-11 ServiceAssignment). In the skeleton their only implementations are sealed test-doubles fixtures, as are the SEAM-13 ring keys. `LookupCredential` runs in a fixed order: decode, then the peer role, endpoint and assignment checks, then SEAM-14 `CredentialAuthority::derive`. The answers are uniform: `AUZ_SERVICE_NOT_ASSIGNED` for a non-LB peer, an unknown or stale endpoint and an unassigned member; `AUZ_CREDENTIAL_UNKNOWN` for a foreign or missing key; `ERR_MALFORMED_MESSAGE` before any lookup. OD-MD-29 is widened to these stand-ins, each leaving with its owner's record or API. Code: `nv-stx-cp-019-tikv-metadata::lb_adapter`. No family tag, key byte, error code, INV or CT is added or renumbered |
| 0.16 | 3 November 2026 | D36 D12 part 3a, the `ReadPolicyState` read set (lane nv-stx5; HELD; [PROPOSED]; owner rulings C1-C6 of lane nv-stx, 3 November 2026; D13 shape agreed with the SEAM-14 owner, lane nv-stx7). (1) Body schemas v1 in `policy-state.v1.proto` (§3.6.11 rows and R13-R16): BucketNameEntry `0x02` (`0x0308`), BucketRecord `0x03` (`0x0309`), PolicyDocument `0x06` (`0x030A`) and S3CredentialById `0x45` (`0x030B`), with golden fixtures `policy-state-bodies/v1` from `tools/fixture-ref/md_policy_bodies.py`. (2) BucketRecord gains `context`, the SEAM-02 `BucketContext` DM-CBE, so `ReadPolicyState` stays "catalog + record"; every writer of a BucketContext input rewrites `0x03` in the same transaction, enforced by CP-019's write path (§3.6.1); BucketRecord v1 defers `object_lock`, `lock_policy_generation`, `protection_policy_ref` and `quota_scope_id` to their owners. (3) New namespace family `0x45` S3CredentialById (B6 ruling): the `Credential(c)` guard resolves through it to `0x08` at one timestamp (§3.8); OD-MD-29 records that the `0x08` generation stays a fixture until SEAM-14's body. (4) PolicyDocument `doc_kind` `0x01` = SEAM-14 `bucket-policy.v1` with `scope_kind` `0x02` (SEAM-14 §3.3 asks SEAM-03 to assign it). (5) D13 (XO decision, 3 November 2026): `PolicyStateAnswer.bucket_policy` (`BucketPolicyState { generation, document }`, wire field 3), answered exactly with an owned bucket, checked against a requested `BucketPolicy` guard. SEAM-24 0.2 adds the §3.7.4 row for `0x45` in the same change. One namespace family tag (`0x45`) and four `schema_id`s are added; no existing key byte is changed, and no error code, INV, CT or OD is added or renumbered (wording corrected in 0.18; it first said no key byte was added) |
| 0.17 | 3 November 2026 | D36 D12 part 3b, CP-019's `ReadPolicyState` server (lane nv-stx5; HELD; [PROPOSED]; XO ruling of 3 November 2026: the principal and tenant mirror guards are served from the sealed test-doubles fixture, the other questions take the recommended defaults, each OD-tagged). §3.16 skeleton item (d): the fixed order (decode, acceptance rule, `Folder` refused with `ERR_FEATURE_DISABLED`, one read-only snapshot, distinct keys answered once, `check_against` on the adapter's own answer), the guard sources (namespace and bucket stripes, `0x45` then the fixture `0x08` generation, fixture mirrors), the bucket assembly (catalog, record, `assemble_bucket`, stripe 0 equal to `bucket_policy_generation`, document) and the error table. OD-MD-29 is widened to the new stand-ins; new **OD-MD-30** (the adapter's read keys under the endpoint's `(tenant, namespace)` without a `MetadataScope`; stripe 0). Code: `nv-stx-metadata` typed keys gain `encode_in`; CP-019 `LbAdapter::read_policy_state` over the `PolicyStateStore` (TiKV snapshot) and `GuardStandIns` (sealed fixture) ports. **Revised on lane nv-stx's owner review of #535 (3 November 2026):** (F1, a ruling revising the 0.7 "exists by construction" rule for the adapter) a `ReadPolicyState` key naming a caller-chosen ID with no record is the one concealed refusal **`MD_GUARD_KEY_UNKNOWN`**, a new §6 code (ordinal 21, `stale_generation`, retry `refresh`; SEAM-20 §3.6 row added in the same change, SEAM-20 0.19), uniform for foreign, deleted and invented IDs and logged at `debug` at most; a present record failing decode or the owner check, and a structural key with no record, stay `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` at error level (§3.16 (d) step 5 and the `ReadPolicyState` rule row); (advisory 2) the stand-in's `0x08` generation must match the key's `credential_id`; (advisory 3) the OD-MD-30 row records the XO's choice of (a) over option (b) and its reliance on call order. One error code is added (`MD_GUARD_KEY_UNKNOWN`); no family tag, key byte, INV or CT is added or renumbered |
| 0.18 | 3 November 2026 | D36 D12 part 3c, the owners in `PolicyStateAnswer` (lane nv-stx5; HELD; [PROPOSED]; for lane nv-stx7's SEAM-14 owner-only evaluator (D13) and the XO's OD-AUZ-30 ruling of 3 November 2026; shape agreed with lane nv-stx7). (1) §3.16 "Owners": wire field 4 `bucket_owner` (`PrincipalId`), present exactly with `bucket_context`, the `owner_principal` the catalog entry and the record agree on (§3.6.11 R14, `assemble_bucket`), fenced by `BucketPolicy(bucket)` (an owner change rewrites `0x02` and `0x03` and bumps it on all S stripes); wire field 5 `namespace_owner` (`PrincipalId`), the tenant root principal of the endpoint's namespace, fenced by `TenantMirror(ns)` through a namespace-local mirror of SEAM-14 §3.3's `TenantRecord.root_principal` (lane nv-stx7's #539), served from the sealed fixture until that mirror exists (skeleton item (d), OD-MD-29 widened); absent means nv-stx-lb denies namespace-scope actions. (2) §3.6.1 "The catalog entry is coupled too" (lane nv-stx's #522 advisories 1 and 4): CP-019's write check also couples `0x02` puts and deletes to a `0x03` put, and refuses a `0x02` put naming a bucket whose `0x03` is not `Active` (SEAM-02 §3.15 releases the name at the `Deleting` commit), so the read side's refusal of a catalog entry for a non-Active bucket is corruption, not a race; the check's limit (it reads no stored state) is stated. (3) The 0.16 row's wording is corrected (advisory 3, SEAM-03 half; the SEAM-14 L284 pointer is lane nv-stx7's, in #539). No family tag, key byte, error code, INV, CT or OD is added or renumbered |
| 0.19 | 3 November 2026 | D36 D12 part 4a, the sealed token envelope in code (lane nv-stx5; HELD; [PROPOSED]; owner review lane nv-stx; the XO's D12 part 4 order, split into 4a (this) and 4b, the ResolveRead server). §3.10 gains "Sealing in code": the derivation §3.10 already fixed is completed with an empty salt and applied to every kind CP-019 seals (1, 6, 7 and the §3.16 kind-8 `ReadPlanToken`); AES-256-GCM with a 96-bit random nonce; only an `Active` ring key within its `not_after_ms` seals, `Active` and `VerifyOnly` open; every open failure is `MD_TOKEN_INVALID`, every seal failure `ERR_INTERNAL` (lane nv-stx's #188 advisory 3); the seal counter is per member. Code: SEAM-02's `nv_stx_types::token` structure codec (SEAM-02 §3.14 as written) and CP-019's `token_seal` (`TokenRootRing` port, fixture-only in the skeleton). OD-MD-18 points at §3.10 for the parameters (custody still open); OD-MD-29 widened (the ring through the port, the cluster `authority_id`). Golden vectors `token-envelope/v1` from the independent `tools/fixture-ref/md_token_envelope.py`. 0.19 by the XO's ruling of 3 November 2026 (this change keeps it; lane nv-stx's #554 renumbers at its rebase). No family tag, key byte, error code, INV, CT or OD is added or renumbered |
| 0.20 | 3 November 2026 | D37 step 2a (lane nv-stx; HELD, with SEAM-02 0.26; drafted as 0.19 and renumbered 0.20 per the XO's ruling, since nv-stx5's D12 part 4a #565 keeps 0.19; [PROPOSED]; SEAM-03 review lane nv-stx5), from the operator directives of 3 November 2026 (S3-visible versioning, lifecycle and Object Lock are provider concerns) and the XO's correction of #512. **R5 rewritten:** ObjectVersion field 64, renamed `provider_attachment` (tag and wire type unchanged), is absent when no versioning/lock provider is bound, otherwise exactly one SEAM-02 `ProviderAttachment` (`0x0203` v1, ≤ 1,096 B), decoded structurally and never interpreted. An absent field 64 was refused before and is now accepted; filler bytes were accepted before and are now refused. The binding coupling is the kernel's (D37 step 2b). **§3.6 ObjectVersion table:** retention, legal hold, protection generation and lock configuration generation become provider rows inside the attachment; `published_under` (writer-lock fence) and `protective_hold` (restore) stay core; field 20 is reserved for `published_under` and refused until defined. §11 SEAM-06 row. Code: `nv-stx-metadata` (`ObjectVersion.provider_attachment`, `MAX_PROVIDER_ATTACHMENT_LEN` 1,096, `Body::check`), `publication.v1.proto`, the independent oracle `tools/fixture-ref/md_bodies.py` and the regenerated `publication-bodies/v1` goldens (`version-protection-absent` is now a positive case; new positive `object-version-with-attachment`; new negatives `version-attachment-bad-header`, `-schema-0`, `-1097`, `-trailing`, `-wrong-code`, `-empty-payload` and `version-field-20-present` (proto `reserved 20;`); the old field-64 filler is gone from every other ObjectVersion fixture, so each negative still breaks only its one named rule); CT-MD-04 consumers and the CP-019 `tikv-pd-fit` example write field 64 absent. No family tag, key byte, error code, INV or CT is added or renumbered. `SEAM_VERSION` 0.20 |
| 0.21 | 4 November 2026 | Q1, the bed credential and metadata source (lane nv-stx5; HELD; [PROPOSED]; the XO's Q1 (b) ruling of 3 November 2026 with conditions C1-C5; body shape confirmed by the SEAM-03 owner, lane nv-stx, and field-for-field by the SEAM-14 owner, lane nv-stx7, who also asked for field 11 reserved; tool shape agreed with lane nv-stx2). 0.20 is lane nv-stx's #554, merged first (73d6ada5), so this change carries 0.21. Owner review at 91abb1bc (lane nv-stx): the bed key files' owner check reads the effective uid from `/proc/self/status` and refuses an unmapped uid (nv-stx-lb's `process_uids` rule; B1), with the uid view crate-private so no caller can supply another (a `compile_fail` doctest set proves it), and R17's required `sealed_secret` against CT-MD-62 and SEAM-24 §3.7.4 is recorded as **OD-MD-31** with a SEAM-24 0.3 pointer and a pointer in the §3.21 backup-reads row (B2; text only, no backup code exists). After the owner's re-review at 57e8482d: the interim holds back `0x45` with its `0x08` everywhere it is stated (N1); the R18 residual names both orphan cases, the live old `0x08` and the fail-closed old `0x45` (N2); OD-MD-31's recommended default is the owner's ruling, (b) with three amendments (promotion writes restored `0x08` `REVOKED` and deletes the secret rows; an `ACTIVE`/`DISABLED` `0x08` without its secret row is malformed; a `0x08` delete deletes its secret row), closing when WP-D0-14's writer lands; OD-MD-29 item (7) records the cluster cross-check follow-up. (1) **S3Credential `0x08` body v1**: `S3CredentialBody` in `s3-credential.v1.proto`, `schema_id` 0x030C (§3.6.11 row and **R17**: SEAM-14 §3.8 fields, scope in the §3.5 header only, `Temporary` and field 11 refused until FF-001, the four SEAM-14 states, key-vs-body access key check through `Record::self_key_in`), golden fixtures `s3-credential-bodies/v1` (9 ok, 41 reject) from the independent `tools/fixture-ref/md_s3_credential.py`. (2) **R18**, the write coupling of `0x08` and `0x45` over each key's last mutation, enforced by CP-019's `check_bucket_context_coupling` (closes lane nv-stx's #522 advisory 2). (3) §3.16 item (b): `LookupCredential` reads the real `0x08` record; item (d): `ReadPolicyState` reads the `0x08` generation itself (`GuardStandIns::credential_generation` removed), and an index row without its own record is malformed state; `AdapterPorts` and `serve_meta` (C2 methods 4 and 8, the rest refused before any read; nv-stx-storage wires its C2 side to it). (4) §3.16 item **(e)**, the bed-only `BedConfigSource` behind CP-019's `bed-config-source` feature, gated at compile time (C1) and on the verified SEAM-13 trust domain (C2), and the bed seed tool. (5) **OD-MD-29** rewritten: the credential is no longer a stand-in; the eight remaining stand-ins are listed with their exits, trusted time on the bed included; option (a) amended for the bed build. (6) CT-MD-60 extended. One `schema_id` (0x030C), rules R17-R18 and OD-MD-31 are added; no family tag, key byte, error code, INV or CT is added, and nothing is renumbered |
| 0.22 | 4 November 2026 | D36 D12 part 4b, the CP-019 `ResolveRead` server (lane nv-stx5; HELD, stacked on 0.21's #577; [PROPOSED]; the XO's order of 4 November 2026: it feeds the GET path of the operator's on-disk row; selector `Current` agreed with lane nv-stx8, the P5-3d GET consumer; owner review lane nv-stx). (1) `LbReadPlan` wire fields 12-15 (in the §3.16 type block and a 0.22 "Wire form v1" paragraph; `PublicVersionId` joins the DM-CBE list): `public_version` (DM-CBE `PublicVersionId`, absent for the null version, explicit `Null` refused), `last_modified_ms` (≥ 1), `content_type` (≤ 1,024 B), `user_metadata` (each name 1..=2,048 B, ≤ 2,048 B in total); `check_shape` makes a delete marker's plan, pages, length, etag, content type and metadata empty and an object's plan non-empty; golden fixtures regenerated from `tools/fixture-ref/md_lb_adapter.py`, and SEAM-08's exec.v1 `meta-response-lb-read-plan` with them; a worst-case `LbReadPlan` (13,872 B) is shown ≤ 16,384 B (SEAM-08 META-1). (2) R3: each user-metadata name is 1..=2,048 B, so a writer never stores what `ResolveRead` refuses. (3) §3.16 skeleton item **(f)**, `ResolveRead`: acceptance, `Current` only, the context guard screen, trusted time, one snapshot with the context check, head, version, release row and the one inline page verified by SEAM-04 `verify_root` (`AuthTagPolicy::Absent` only while CP-019 has no keyed manifest verification, so a page carrying an `auth_tag` is `MD_VALUE_MALFORMED`; its RecordDirectory rows read serially, bounded by the one 32 KiB page), candidates from the new `HolderDirectory` port (merged by `InstanceId`; one ID at two generations is `ERR_INTERNAL`), `LayoutTag` v1 = `0x01`, the kind-8 token sealed by the adapter's long-lived `TokenSealer` and capped at the 24 h lifetime; `AdapterPorts` gains the ring, the holders and the cluster `authority_id`; `serve_meta` serves method 1. CP-019 gains the edge to `nv-stx-format` (SEAM-04 consumed). (4) **OD-MD-32** (new, closed in draft at (a); drafted as OD-MD-31, renumbered because #577's OD-MD-31 merges first): a context that no longer holds is `AUZ_POLICY_CHANGED`. OD-MD-29 widened with item (9), the holder directory; the bed source may list `holders[]`. (5) The seal-count map is pruned of keys out of the ring or Retired (lane nv-stx's A1 on #565). (6) **OD-MD-33** (lane nv-stx8's review of #587): which stored response headers (`system_metadata`, `checksums`, storage class) the plan carries; recommended (a) for DEV-0, then sized fields with SEAM-08 and SEAM-07. No family tag, key byte or error code is added; two ODs (OD-MD-32, OD-MD-33) are added. Merged after 0.23 (#601), 0.24 (#603) and 0.25 (#618), so under the XO's out-of-order rule this row keeps 0.22 and the stamps (Version row, `SEAM_VERSION`, catalogue, schema headers) stay at the highest, 0.25 |
| 0.23 | 4 November 2026 | IO-REG (lane nv-stx, owner of SEAM-03, SEAM-05 and SEAM-20; with SEAM-05 0.4 and SEAM-20 0.21; [PROPOSED]; the XO's ruling of 4 November 2026 records the OD with default "none until a requirement appears"). Numbered 0.23 after #577 (0.21) and #587 (0.22). The number and the OD ID follow merge order at rebase: this change takes OD-MD-34 because #587 takes OD-MD-33. **§12:** new OD-MD-34, "Storage-side detection of an abandoned PUT attempt's generation reuse". SEAM-05's new `IO_GENERATION_EXISTS` refuses only a generation that already names a committed version, and an abandoned attempt's generation rests on the nv-stx-lb mint plus the SEAM-14 PUT token. Options: (a) none, the default, decided only if a requirement appears; (b) a staging-lease index by generation; (c) a new family. Registry README §9 and the schedule's §9.4 carry the OD-MD-34 lines. `SEAM_VERSION` and every SEAM-03 schema header move to 0.23. No family tag, key byte, error code, INV or CT is added or renumbered, and no [ARCH] statement changed |
| 0.24 | 4 November 2026 | D36 X5-c2, the metadata half of the object engine's GET path (drafted by lane nv-stx6 for D36 X5-c; nv-stx, SEAM-03 owner, approved the design; HELD; [PROPOSED]; rebased onto 0.23 (#601, merged after 0.21 #577); 0.22 is #587, still open, so this stays 0.24). (1) **New §3.7b, the read-only snapshot of one read:** `MetadataAuthority::read_snapshot(&MetadataScope, at: Option<ReadTs>)` returns a `ReadSnapshot` at one timestamp (one TSO, or a pinned opaque `ReadTs` another snapshot minted, item (4); a non-`ObjectIo` scope is `MD_SCOPE_VIOLATION`), with no lock, write set or commit; `get` takes only the typed keys of the sealed `SnapshotRecord` set (ObjectHead, ObjectVersion, VersionReleaseRow, ManifestPageBody, RecordDirectoryEntry), encoded under the snapshot's own scope by `snapshot_key`, which refuses a key outside the scope's header or the record's family with `MD_SCOPE_VIOLATION` before any read; every value passes §3.5 before use; `resolve` and `resolve_generation` are provided methods on the snapshot, so the version, its release row, the root page and the directory entries share one timestamp (SEAM-05 R1, INV-IO-29, INV-IO-49). CP-019 implements it over the same `current_timestamp()` + `snapshot(ts, ..)` mechanism its LB adapter's `PolicyStateStore` uses (open #587's ResolveRead shares it). §3.7a's deferred list now names the snapshot-lease methods only. (2) **ObjectVersion `payload_sha256`** (field 21, the next unused number after the reserved 20; §3.6.2 row, new rule **R19**): optional, absent decodes as `None` (no whole-object check), present is exactly 32 B (SHA-256 of the logical bytes), any other length and a delete marker carrying it are `MD_VALUE_MALFORMED`; the reader checks it on whole-object GETs only (a mismatch is SEAM-05's `IO_INTEGRITY_FAILURE`, not raised here). It is internal, never a `checksums` entry (those stay S3-visible). (3) New **INV-MD-62** and **CT-MD-66**; CT-MD-04's body half gains the R19 cases. §11 SEAM-05 row and §14 trace rows. Code: `nv-stx-metadata` (`ReadSnapshot`, `SnapshotRecord`, `snapshot_key`, `ObjectVersion.payload_sha256` and `payload_digest()`), CP-019 (`read_snapshot::ScopedSnapshot`, `TikvAuthority::read_snapshot`), `publication.v1.proto`, the oracle `tools/fixture-ref/md_bodies.py` and new `publication-bodies/v1` goldens (`object-version-payload-sha256`; negatives `version-payload-sha256-31`, `-33`, `-empty`, `-on-delete-marker`). (4) After the SEAM-03 owner's review of #603 (lane nv-stx, B1/B2, A1/A3): `at` is an opaque `ReadTs` (no public constructor, no `From<u64>`, no serde), minted only by `ReadSnapshot::read_ts()` from the implementor's hidden `snapshot_version` (store and test doubles; implementors are CP-019's `src`, nv-stx-metadata and test code only, enforced by a SEAM-01 follow-up check-layers call-site rule); every snapshot is held at most `MAX_SNAPSHOT_HOLD` (300 s, below `min_mvcc_history`), a pinned `ReadTs` carries that bound (`MD_SNAPSHOT_TOO_OLD` past it) and is also clamped to `MAX_SNAPSHOT_HOLD` from the open, so no `ReadTs`, forged or not, holds a snapshot past 300 s, every `get` rechecks the deadline (`MD_DEADLINE`, no read), a read at or below the SafePoint is `MD_SNAPSHOT_TOO_OLD`, and **OD-MD-35** records that the SafePoint check lands with the GC coordinator (deadline bound until then); `check_snapshot_open` becomes `snapshot_scope`, which returns the narrowed scope; CP-019's snapshots use read-only optimistic options; the `payload_sha256` row covers multipart Complete and metadata-only COPY (OD-IO-04). One OD (OD-MD-35) is added; no family tag, key byte or error code is added or renumbered. `SEAM_VERSION` 0.24 |
| 0.25 | 4 November 2026 | Q1, the namespace-authority view in `ReadPolicyState`'s answer (lane nv-stx5; HELD; [PROPOSED]; the XO's order of 4 November 2026: Q1 blocks every lb-to-storage dispatch; owner ruling of lane nv-stx (SEAM-03); names and types agreed by lane nv-stx8 (consumer, SEAM-08 owner), with its conditions C1-C4; field 9 by the XO, lane nv-stx8 and lane nv-stx7's K-CAP ruling, which names it `storage_provider_profile_generation`). 0.24 is #603's, merged first (d67fedf0), so this change carries 0.25. **§3.16:** `PolicyStateAnswer` wire field 6 `namespace_authority`, message `NamespaceAuthorityView` (fields 1-9: `profile_id`, `profile_version`, `trust_class`, `policy_generation`, `namespace_epoch`, `storage_format_version`, `authz_selection`, `read_audit`, `storage_provider_profile_generation`) and enum `ReadAudit` (0 unspecified, refused; 1 not required; 2 required), **required in every answer**; only `TrustedInfrastructure` is answered (`ConfidentialNamespace` refused by the answer check and the bed source, SEAM-02 INV-DM-11; nv-stx-lb refuses it with `ProfileNotImplemented`); `authz_selection` is exactly the DM-CBE `Selection<ProviderRef>` (2 or 66 bytes); every answered `NsPolicy` stripe (any stripe) must equal `policy_generation`, a mismatch being `MD_VALUE_MALFORMED`, never "the newer wins". Type block, the `ReadPolicyState` rule row, "Wire form v1" ("Namespace authority view" and its field table; `Selection<ProviderRef>` added to the one-owner-encoding list) and skeleton items (d) and (e). **CP-019:** `read_policy_state` reads NsPolicy stripe 0 once in every snapshot (absent ⇒ `MD_VALUE_MALFORMED`; a request naming `NsPolicy{0}` reuses that read; never added to `guards`); the other eight fields come from the new `GuardStandIns::namespace_authority(&NamespaceScope)` stand-in, served only by the sealed test-doubles fixture and the bed source (a per-namespace `namespace_authority` object in `NamespaceRow`, every field explicit, checked at load; the seed tool takes a required `--read-audit`); the product path (`NoStandIns`) refuses with `MD_VALUE_MALFORMED` before any read (C1). New **OD-MD-36** records the stand-in, its exits (NamespaceDescriptor `0x30`/`0x01` with a `storage_format_version` field added when its body is registered, not drafted here; ProviderProfile `0x09`; NamespaceFence `0x0F`; WP-D0-14's namespace-create writer; SEAM-18 OD-TEL-05) and its rules (C2: in the bed, storage's INV-RPC-24 validation reads the same stand-in through the same CP-019 broker; C3; release builds never serve it; a non-`Active` namespace is refused or carries its state once real reads land); OD-MD-29 gains item (10) pointing at it ((9) is #587's, out-of-order rule). CT-MD-65 is extended. Golden fixtures from the independent `tools/fixture-ref/md_lb_adapter.py`: 21 ok and 84 reject (seven ok and 25 reject added; every existing `PolicyStateAnswer` case gains field 6). SEAM-08's `exec.v1` golden case `meta-response-policy-state-answer`, which embeds this seam's `policy-state-answer` body, is regenerated from its own oracle (`tools/fixture-ref/nvrpc_exec.py`); SEAM-08's contract is unchanged (it carries the body as bytes), and lane nv-stx8's SEAM-08 text for methods 4 and 8 is that lane's. Registry README §9 and the schedule's M0 section carry the OD-MD-36 lines. `SEAM_VERSION`, the catalogue and every SEAM-03 schema header move to 0.25; `crates/nv-stx-errors/src/generated/md.rs` is regenerated for the header stamp. One wire field and one OD are added; no family tag, key byte, `schema_id`, error code, C2 method, INV or CT is added or renumbered, and no [ARCH] statement changed |
| 0.26 | 5 November 2026 | Q8, storage's C2 META host on the bed (lane nv-stx5; HELD; [PROPOSED]; the number is the XO's; rule text by lane nv-stx, owner, 5 November 2026, verbatim). **§3.1** adds the meta-plane trust rule: CP-019's meta-plane client verifies PD/TiKV server chains against `identity.files.metadata_trust_bundle`, never the service-plane `trust_bundle`; on the bed the two files may hold the same PEM. The `ca` of `client::MetaTls` is now its own type, `client::MetaCaBundle`, made only by `from_meta_plane_pem` and built by storage only from its `MetadataTrustBundle`; a plain service-plane path does not type-check there (`compile_fail` doctest). `TikvAuthority::connect(pd_endpoints, &MetaTls, timeout)` builds the client inside CP-019, so CP-019 stays the only crate that links it (INV-MD-01). Its place in storage's configuration is SEAM-13 0.27 §3.15a and SEAM-19 0.34 §3.10, and both point here. Reason: reusing the service-plane bundle would let any service-plane CA authenticate a PD/TiKV server, so the planes could never be split (SEAM-13 INV-ID-25). **§3.16 skeleton item (e)** adds the bed host. nv-stx-storage hosts `LbAdapter` only in its `bed-config-source` build. It reads the source path from SEAM-19's `[metadata] bed_source` and loads the file once, after C2. That one load, shared as `bed_source::SharedBedSource` (a newtype over `Arc<BedConfigSource>`, because the orphan rule refuses `SecretOpener` on a foreign `Arc`), fills every port the source answers through concrete impls in CP-019. There is never a blanket `Arc<T>` impl, so the `GuardStandIns` seal is not widened. Any later reader of the stand-in uses that instance (OD-MD-36 rule (3)). A bed build without `bed_source` builds no host, refuses META and offers no SEAM-08 bit 15. Item (e)'s runtime gate (C2) now names each leaf's bundle in storage's host: the service leaf verifies to `identity.files.trust_bundle`, the meta-plane leaf to `metadata_trust_bundle`, never crossed. No family tag, key byte, `schema_id`, wire field, error code, C2 method, INV, CT or OD is added or renumbered, and no [ARCH] statement changed |
| 0.27 | 5 November 2026 | D36 P5-3d Q9 PR-1, the bed seeds' write sets (lane nv-stx6; HELD; [PROPOSED]; bed-only; the number is the XO's; rules by lane nv-stx, SEAM-03 owner, 5 November 2026). §3.16 item (e) said the bed seed writes "`0x08` + `0x45`" only; it now names both tools' write sets. (1) **`bed-seed-credential`** (from #577) also writes, in the same transaction, the namespace's `S` NsPolicy PolicyStripes `0x05` at generation 1 (§3.8 (b1)). (2) **`bed-seed-bucket`** (new) writes BucketNameCatalog `0x02`, BucketRecord `0x03` (explicit `none` encryption profile with its `security_domain`, explicit `none` compression and deduplication), the bucket's `S` PolicyStripes and the no-statement PolicyDocument `0x06`, all at generation 1, and nothing else: no `0xC1`/`0xC2` (neither has a body schema) and no mirror, membership or other record for the bucket's owner; the library refuses a name outside SEAM-02 §3.3 `BucketName` itself (`MD_VALUE_MALFORMED`). (3) `S` is the namespace's `policy_stripes` (§3.6, default 16), taken by both tools and checked against the store; only `S = 16` loads, because the product's `stripe_from_digest` is `mod 16` (ruling R-3). (4) One symmetric rule over the namespace's stripes: all `S` stored at one `policy_generation` is a no-op (credential seed) or a seeded namespace (bucket seed); none makes the credential seed write all `S` in one transaction and the bucket seed refuse; any other set, stripes at two generations included, is `MD_VALUE_MALFORMED`, refused before any write. (5) The stripe value is the v1 `PolicyStripe { policy_generation }` body through its own encoder, unchanged; whether it carries §3.8's `namespace_epoch` is the new **OD-MD-37** (default (a): body v2 with the first product policy-stripe writer, after the SEAM-06 owner's answer; until then readers treat a v1 stripe as epoch-unbound; ruling R-1), and §3.8 "Stripe selection" points to it. (6) Neither tool writes an OD-MD-24 mirror: the bed binds `PrincipalMirror`/`TenantMirror` only from the bed source's file (an unlisted principal is `MD_GUARD_KEY_UNKNOWN`; `tenant_mirror` is required per namespace; ruling R-2). **Limits:** no mirror rows; guard keys come from the bed source. `S` is passed in, not read from `policy_stripes`, until OD-MD-36 exits. Code: CP-019 `bed_source` (`PolicyStripes`, `is_bucket_name`, `seed_credential`, `seed_bucket`, `SeedTxn`), `examples/bed-seed-bucket`, tests `bed_seed`, `bed_seed_bucket` and `bed_source::tests`, scenario S12 of `tikv-pd-fit` (with SEAM-14's owner-only evaluation over the real `ReadPolicyState` answer). OD-MD-37 is added (§12, registry README §9, open-decision schedule); no family tag, key byte, body, error code, INV or CT is added or renumbered. `SEAM_VERSION` 0.27 |
| 0.28 | 5 November 2026 | D9 E2b-0, the bed pool rows (lane nv-stx5; HELD; [PROPOSED]; the number is the XO's; lane nv-stx's Q1 and Q2 rulings, 5 November 2026, and nv-stx5's M3 ruling as SEAM-04 owner). **§3.16 skeleton item (e)** adds `pools[] {node, mount, pool, fs_uuid, attachment}` to `nv-stx.bed-metadata-source.v1`, each key required and unknown keys refused. Each row's `node` must be a `holders[]` node, and on the bed every row names the same node (the single-node limit goes when E4/E5 dispatch by locator). `mount` is one normalized absolute spelling, with no equal or nested mounts. `pool` is a non-zero `PoolId`, `fs_uuid` lowercase `8-4-4-4-12` and non-zero, each at most once, and `attachment` one of `dpu-pcie`, `dpu-hba`, `host-exported` (`unknown` refuses). There are at most 16 rows, and an absent `pools` means zero pools, so every existing file still loads. CP-019 exposes `bed_source::BedPoolRow` (`attachment` is SEAM-04's `AttachmentClass`, over the existing `nv-stx-format` edge, so there is no new dependency) through `pools()` and `pool_node()`. The item also states the attachment rule that nv-stx-storage enforces in D9 E2b: `attachment-differs` and `mount-absent` never open the pool; `discovery-failed` reports `NotReady{PoolsNotOpen}` and retries; `attachment-unknown` uses the row alone through the full SEAM-04 §3.4 identity check, and refuses a `Production` qualification (the M3 bound, SEAM-04 INV-PF-42). **OD-MD-29** gains item (11), the pool rows, whose exit is the Pool `0x08` and Node `0x07` routing records (SEAM-04 OD-PF-17); its rows in the registry §9 and the open-decision schedule name it. The dependent seam is owed: SEAM-04's side (the open-time check and the INV-PF-42 enforcement) lands with D9 E2b as SEAM-04 0.13. E2b-0 only parses and validates the rows. No family tag, key byte, `schema_id`, wire field, error code, C2 method, INV, CT or OD is added or renumbered, and no [ARCH] statement changed |
| 0.29 | 5 November 2026 | D9 E2b, lane nv-stx5. Version assigned by the XO; co-owner lane nv-stx approves. All [PROPOSED]. Carries lane nv-stx's four #679 review LOWs and lane nv-stx7's.<br>§3.16 skeleton item (e), the bed file's `pools[]` rows. The text now matches the code: a missing, unknown or repeated key, or a value of the wrong JSON type, is a shape refusal. It names only the parser's position (`Shape { line, column }`, `DEP_CONFIG_UNKNOWN_KEY`), never the key or its value. A parsed field that breaks its rule is refused by key and rule (`DEP_CONFIG_INVALID`). `mount` also refuses every control character, not only NUL; a space and a backslash stay legal, and log lines render the mount escaped. CP-019's `bed_mount` and its DENY/PRESERVE tests change with it, and the item (11) code tag no longer cites INV-MD-61 (the LB single-write rule), so it reads `OD-MD-29` only.<br>OD-MD-29 row: "the Pool `0x08`" now reads "the InfraCatalog Pool `0x08` (domain `0x10`)", so it is not confused with the namespace-domain S3Credential `0x08` named in the same row (lane nv-stx7). No key, value, family, code, INV, CT or OD is added or renumbered |
| 0.30 | 5 November 2026 | D9 E3, lane nv-stx5. Version assigned by the XO; co-owner lane nv-stx approves. All [PROPOSED].<br>**§3.16 skeleton item (g), storage's exec reads (bed only, `bed-config-source`).** CP-019's `lb_adapter::exec_reads::read_exec_facts` reads the facts that nv-stx-storage's `Dispatch` admission checks, in one read-only snapshot through `PolicyStateStore`. It is not an LB adapter operation, so INV-MD-34's closed set is unchanged. The facts:<br>- the namespace stand-in, at NsPolicy stripe 0's `policy_generation` (the `ReadPolicyState` rule), through `check_shape`;<br>- the scope's endpoint rows, from the new `GuardStandIns::endpoints_of` (its default is empty);<br>- BucketRecord `0x03` by ID, through the §3.5 owner check: a record naming another `bucket_id` is `MD_VALUE_MALFORMED`, and only an `Active` record answers its context.<br>The acceptance rule runs first, in nv-stx-storage. The guard digest, the writer fence and the SEAM-05 W1 point read of a PUT's generation are not answered, so storage fails closed until SEAM-08's carried `PolicyGuardSet` with SEAM-14 0.26, §3.7a's `WriterLock`, and the bed's PUT path. Real-TiKV evidence: `tikv-pd-fit` scenario S13.<br>**OD-MD-29:** items (1) and (10) gain this consumer. **OD-MD-30:** records that this second caller relies on the same call order, with the check in another crate.<br>**§3.6.6 `audit.required` emitter row** (lane nv-stx's #708 LOW-2): "when the namespace audit policy requires it" is re-worded to follow SEAM-05 E11, mandatory audit capture for the mutation. When capture is required stays SEAM-05 §3.28's and SEAM-18 §3.6's rule; MD reads no audit policy itself. The row names no SEAM-05 version, so it holds both before and after #708 (lane nv-stx's #715 LOW-2).<br>**§11 SEAM-08 row:** it names storage's `Dispatch` admission as item (g)'s in-process reader, never over C2 (lane nv-stx's #715 LOW-3).<br>No key, value, family, code, INV, CT or OD is added or renumbered |
| 0.31 | 5 November 2026 | SEAM-14 0.28's SEAM-03 half (lane nv-stx7, in the SEAM-14 0.28 PR; the number is the XO's, registered 5 November 2026; nv-stx5 and nv-stx approve as SEAM-03 owners; HELD; [PROPOSED]). 0.30 is nv-stx5's E3, still pending; this fragment does not depend on it. **§3.16 skeleton item (c), `LookupCredential`:** the fixed order gains step 5, the host ring gate: after the assignment check and before the `0x08` read, CP-019 checks SEAM-14 `SecretOpener::holds_ring` for the endpoint's scope and, if no `s3-credential-seal` ring is held, answers `AUZ_DEPENDENCY_UNAVAILABLE` for every key with no snapshot opened. It writes one `tracing::warn!` per transition into the no-ring state. The read and `derive` become steps 6 and 7. **A fault confined to one record** (a stored `0x08` value that is malformed or foreign-owned) now gets the unknown-key answer `AUZ_CREDENTIAL_UNKNOWN`, the same as an access key with no record, plus the integrity alarm. This replaces 0.21's "fails closed with `AUZ_DEPENDENCY_UNAVAILABLE`, logged with the endpoint and the code only". **Why:** a 503 that only an existing key can get is an existence oracle (SEAM-14 0.28 §3.8 placement rule, sites 1 and 2; the principle agreed with lane nv-stx as SEAM-03 owner). The refusal is classified by cause, never by count; the typed internal reason (`malformed`, `foreign_owner`, `aead`) reaches only the alarm; nothing is cached. The alarm is CP-019's interim `tracing::error!` until SEAM-18 registers `auz.credential.seal_integrity_failed`. **CT-MD-60** names both answers and their tests. `CredentialAnswer` is unchanged, as are the wire, the fixtures and the error registry. Code: `providers/cp-019-tikv-metadata/src/lb_adapter.rs` (host gate, `IntegrityAlarm`, `Ok(None)` for the two faults), in the same PR. |
| 0.32 | 6 November 2026 | Bucket ops PR2b, the CreateBucket and DeleteBucket metadata (lane nv-stx3; the number is the XO's; [PROPOSED]). **§3.3 `ScopePurpose`** gains `BucketAdmin = 10` (append-only). `nv-stx-metadata::authority::MetadataScope::for_bucket_admin(&RequestContext)` takes every field from the kernel-minted context exactly as `from_verified` does (which still builds `ObjectIo` only), plus the context's operation, and refuses `MD_SCOPE_VIOLATION` unless the operation is SEAM-07 §3.9 `CreateBucket` (2, `OP_CREATE_BUCKET`) or `DeleteBucket` (3, `OP_DELETE_BUCKET`); a CreateBucket context may name no bucket. The scope carries the operation (`MetadataScope::operation`); `read_snapshot` still refuses every scope but `ObjectIo`. The sealed test constructor's `TestScopeParts` gains `bucket_admin: Option<OperationCode>` (`None` keeps `ObjectIo`). New `bucket_content_ranges(scope, bucket)` builds the bucket's ObjectHead `0x10` and MultipartUpload `0x30` ranges under the scope's header. **§3.6.1, two transactions** in CP-019's new `bucket_admin` (generic over a `MetadataAuthority` whose transaction is the sealed `BucketAdminTxn`; `TikvTxn` implements it), each one guarded transaction committed with a PublicationMarker that carries the caller's storage-minted `CommitId` (`key` empty, `generation` = the bucket ID, since a bucket commit has no object). Both refuse a scope that is not `BucketAdmin` of their own operation (`MD_SCOPE_VIOLATION`) before anything is read. `create_bucket` refuses a name outside SEAM-02 §3.3 with `DM_INVALID_NAME`, reads the `0x02` entry for update (a concurrent create of the name conflicts, `MD_CONFLICT`), answers a taken name `MD_BUCKET_OWNED` when the existing `0x03`'s owner is the caller and `MD_BUCKET_EXISTS` otherwise, and otherwise writes, each insert-if-absent, the same record set as the bed seed through one shared builder: `0x02`, `0x03` `Active` at generation 1 (owner = the scope's principal, explicit-`none` profile with the caller's IDs as the OD-S3-28 (a) stand-in), the bucket's `S` PolicyStripes and the owner-only `0x06`. `delete_bucket` reads the `0x03` for update in the scope's namespace (absent or not `Active` is `ERR_CONCEALED_NOT_FOUND`, so another namespace's bucket of the same ID is absent), probes `0x10` and `0x30` at one key each at the transaction's start timestamp (any row is `MD_BUCKET_NOT_EMPTY`, nothing written), checks the name entry names this bucket, then rewrites `0x03` `Deleting` and deletes `0x02` in the same commit. **Residual (accepted by the XO):** a PUT committing a head after the delete's start timestamp does not conflict with it and can publish into a `Deleting` bucket; the fix is a RecordLive guard in publication (SEAM-05). The `0x04` tombstone, `Tombstoned` and the reclaim of the bucket's stripes and document are out of scope. **§6** registers `MD_BUCKET_EXISTS` (22, `already_exists`), `MD_BUCKET_OWNED` (23, `already_exists`) and `MD_BUCKET_NOT_EMPTY` (24, `state_conflict`), all retry `no`, effect `none` (SEAM-20 0.29 §3.6 rows; `schemas/errors/md.v1.toml`, the golden fixture and the regenerated `generated/md.rs`). `MD_BUCKET_EXISTS` and `MD_BUCKET_NOT_EMPTY` carry per-code `s3` overrides (`BucketAlreadyExists`, `BucketNotEmpty`, both SEAM-07 §3.23 catalogue codes of status 409 listing their kinds); `MD_BUCKET_OWNED` renders its kind default `BucketAlreadyOwnedByYou`. No family tag, key byte, body, INV, CT or OD is added or renumbered. |
| 0.32 | 6 November 2026 | DeleteBucket's emptiness probe counts only live heads (lane nv-stx3, bucket ops PR2c; a defect the PR2c bed proof found; code PR, version stamped by the daily docs PR; [PROPOSED]). This corrects PR2b's "probes `0x10` and `0x30` at one key each (any row is `MD_BUCKET_NOT_EMPTY`)". The pilot DELETE (object-io `delete_current`, SEAM-05 XO ruling R2) removes a key's last version but keeps its ObjectHead `0x10`, emptied (no `current`, no `null_version`; it alone holds `last_version_seq`), so under PR2b's rule a bucket that ever held an object could never be deleted. Evidence: on the lane's b1 bed, after `put-object` then `delete-object` of the only key (LIST empty), DeleteBucket answered 409 `BucketNotEmpty`; an instrumented probe logged the hit as family `0x10`, a 55-byte key (that key's head), live in TiKV. **Now:** any MultipartUpload `0x30` row still blocks (one row read). In the ObjectHead `0x10` range only a head with a `current` or `null_version` blocks. Every head is decoded through CP-019's reader (owner stamp included), so an undecodable row is an error, never "empty". Heads are read in pages of 256, at most 10,001 rows in all (INV-MD-08). Past 10,000 emptied heads the probe fails closed and reports content: such a bucket waits for reclamation (CP-017). The sealed `BucketAdminTxn` now exposes `content_page(bucket, Heads \| Uploads, after, limit)`, whose bounds come from the transaction's own scope (`content_bounds`; a resume point outside the bucket's range is `MD_KEY_MALFORMED`, INV-MD-07). The probe logic is one function, `bucket_admin::bucket_has_content`, shared by the TiKV transaction and the unit-test double. The start-timestamp residual is unchanged (a PUT racing DeleteBucket can publish into a Deleting bucket; fix = RecordLive guard in publication, SEAM-05). No family tag, key byte, body, INV, CT, OD or error code is added. |
| 0.32 | 6 November 2026 | C2 `ListBuckets` (lane nv-stx3, bucket ops PR2a; XO ruling of 6 November 2026; code PR, version stamped by the daily docs PR; [PROPOSED]). §3.16 gains a fourth read-only adapter call beside `ListObjects`: `ListBuckets { ctx: LbVerifiedContext }` answers `ListBucketsAnswer { buckets }`, every bucket of the context's namespace in strictly ascending name order, each a `ListedBucket { bucket, name, owner, policy_generation, created_at_ns }`, at most `LIST_BUCKETS_MAX` = 256. No capability: the scope comes from the verified context's endpoint (INV-MD-02), as for `ListObjects`. CP-019 (`lb_adapter_buckets.rs`) runs decode, then the acceptance rule (uniform `AUZ_SERVICE_NOT_ASSIGNED`), then the `Folder` refusal (`ERR_FEATURE_DISABLED`), all before any read. Then, in one snapshot, it checks the context, scans the namespace's BucketNameCatalog `0x02` range, and joins each entry to its BucketRecord `0x03` through `assemble_bucket` and to its bucket policy stripe 0. The stripe must equal the record's `bucket_policy_generation` (OD-MD-30); it is the `BucketPolicy(bucket)` generation that fences the owner, so nv-stx-lb's per-bucket `s3:ListBuckets` decision binds what was read (SEAM-14 §3.11.1 rule 3). A missing record or stripe, or one that disagrees, is `MD_VALUE_MALFORMED`. More than 256 buckets is `MD_BOUND_EXCEEDED`, never a truncated list (SEAM-20 INV-ERR-01); this version has no continuation. Wire form: `md-lb-adapter.v1.proto` `ListBucketsRequest` / `ListedBucket` (field 5 `policy_generation`, non-zero) / `ListBucketsAnswer`; the decoder refuses names outside the bucket-name rule, out of order or duplicated, a negative time, zero IDs, a zero generation and more than 256 entries. Golden cases come from `tools/fixture-ref/md_lb_adapter.py` (148 cases). No INV, CT, OD, error code or family tag is added. |
| 0.33 | 6 November 2026 | §3.16 skeleton subset, item (f): `ResolveRead` resolves a one-page assembly (multipart) root (lane nv-stx6, the XO's order after the b1 multipart run of 6 November 2026, where the GET of a completed 64 MiB multipart object answered 501 `ERR_FEATURE_DISABLED` with no EXEC reaching storage; [PROPOSED]; contracts follow code, MASTER_PLAN PROCESS: pilot rule 3). Before, CP-019's `one_page` refused an ASSEMBLY root as outside the skeleton subset. Now the root page is verified as before (`verify_root`, owner, manifest, page 0, object length); then, for an ASSEMBLY root, each part entry's manifest page 0 is read in the same snapshot and checked with SEAM-04 `verify_part` (the entry's SHA-256, the assembly's owner, a root non-assembly page of this manifest ID, the part length equal to the entry's range) before it is interpreted. The parts' leaf entries feed the same RecordDirectory holder computation as a leaf root (only `Protected` records count), so the plan stays one `PageSummary` of the whole object, and storage's GET descends the parts itself under its own snapshot (SEAM-05 0.7 §3.21). A missing part page, or one failing `verify_part` (another page at the part's key, a part page of another namespace), is `MD_VALUE_MALFORMED`, logged with the endpoint and code only, as for the root. A part whose root is not a leaf page (a multi-page part), and a manifest of more than one page, stay `ERR_FEATURE_DISABLED`; an ASSEMBLY flag that disagrees with the entry kind is `MD_VALUE_MALFORMED`. Bound: at most 509 part pages per assembly root (SEAM-04's one page) and their records' directory rows, in one snapshot. Tests: `preserve_an_assembled_object_resolves_through_its_parts` (the plan's pages equal those of the same records under a leaf root; DENY: forged, foreign and absent part pages) and `deny_m2_pages_other_than_this_manifests_one_inline_root_leaf` (an assembly whose part page is absent is now malformed state, no longer disabled). No INV, CT, OD, wire field or error code is added; the b1 rerun (`aws s3 cp` up via multipart, then a sha-equal GET) is the end-to-end proof |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 22 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | The principal mirror record as #993 (S1.14 task 3 PR-A) built it (lane nv-stx5; XO rulings of 7 November 2026; OD-MD-24 (a)): §3.6.11 row PolicyStripe `0x05` `scope_kind` `0x03` body `PrincipalMirror` `0x0312` v1 with its key and field rules; §3.3 `ScopePurpose` lists `BucketAdmin = 10` (0.32, missing from the sketch) and `PrincipalAdmin = 11`; §3.16 "The principal's facts" says `LookupCredential` and `ReadPolicyState` read the stored mirror row first, the stand-in only for a principal with no row; the `key-layout.v1.toml` entry, `principal-mirror.v1.proto` and goldens stay owed with code; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.8 (b1): a `PrincipalMirror` row created with a freshly minted, never-reused `PrincipalId` may start at generation 1 (S1.14 pilot: the bed seed since #993, CreateTenantPrincipal since #1020); once principal deletion exists a re-create takes the current administrative generation. §3.16 (e) bed-tool limit: the credential seed writes the credential principal's mirror row insert-if-absent at generation 1; the stand-in answers only a principal with no row (lane nv-stx5); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.6.6 appends the outbox event class `gc.handoff` (ordinal 22, the last; event type `nvstx.gc.handoff.v1`; owner WP-D0-13 task 6 / CP-017; lane nv-stx, S1.13 XO ruling) with its emitters (the unversioned overwrite's publication transaction, DELETE, AbortMultipartUpload and a chunked PUT's first chunk-staging transaction), its partition rule and its payload v1; §3.7 and §3.12 add `GuardedTxn::emit_all` (several events of one partition in one emit: one head read, one head write; `MD_KEY_MALFORMED` for an empty list or mixed partitions). [PROPOSED]; code PR/s113-durable-gc-handoff; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.12 partitioning: the OD-MD-36 stand-in partition count for every namespace is 256 (the Frontier v1 maximum), not 16, because 16 OutboxPartitionHead `0x71` locks made c32 distinct-key PUTs retry about 1.2 times per PUT (b1: 0.05 retries per PUT, p99 113-169 ms at 256); the sealer seals about 1.4x more batches and a resume sweeps 256 partitions; a stored position with a different P is reset or a gap, never read as complete (CT-MD-65), as #1029 built it (lane nv-stx4; D36, XO ruling of 7 November 2026); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.7b gains the bed-only held view snapshot (#1079, lane nv-stx7, D37 item 2). Storage's exec view keeps its raw snapshot as an opaque `HeldSnapshot` and re-scopes it after admission through `snapshot_scope`; the hold bound counts from the open and no TSO is taken. `snapshot_key` and the §3.5 checks are unchanged, and `ReadTs`, `SnapshotSource` and `open` stay as they were. A GET's view and resolve share one timestamp (INV-MD-62); clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1132/#1135 (lane nv-stx5): §3.1 states the meta link (`MetaLink::Mtls` by default; `LoopbackPlaintext` only with every PD endpoint on loopback, operator ruling q40, enforced at config parse, by `link_config` and by vendor patch 0002's dial gate) and N gRPC connections per TiKV store (patch 0001, storage default 4). OD-MD-02 lists the vendored TiKV-client patch series 0001-0004 (#1132, #1135, #1162, #1197) and the bump procedure; interim (a) unchanged. No new INV, CT or error code; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1099 (B3, lane nv-stx7; co-owner nv-stx5 ACKed with conditions): §3.16 item (f) `ResolveRead` stays for HEAD, GetObjectTagging, DELETE and the COPY source, and GET stops calling it (storage resolves `Current` in its admission snapshot, under nv-stx5's five conditions); item (g) the held exec-view snapshot (#1079) also does the worker's live `policy_guards` re-read by `ResolveRead`'s context-check rule (stripe ≠ 0 `MD_VALUE_MALFORMED`; no record or a changed generation stale), and `VersionRecordView` gains `etag`, `content_type` and `committed_at_ns` (`None` for a delete marker; additive). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1140 (q40 B, lane nv-stx7; family and rules confirmed by co-owner nv-stx5): new namespace family `0x1A` ReadLease (key, leased families, writer and bound rules; CP-019-private) and decode rule R20 (provisional `schema_id` `0x0313`, body v1; the §3.6.11 table row and `key-layout.v1.toml` follow with B1b, so `md_registry.py --check` reports the new row until then); INV-MD-62 gains the operator's lease rule as an [ARCH] amendment citing q40 B (7 November 2026, 17:56 AEDT), in q40 B's words only, and #1140's clauses (i)-(iv) as [PROPOSED] ((iii) citing the XO's ruling (1) of 7 November 2026); new OD-MD-38 (namespace delete and `0x1A`, default include). Clarified in place at 1.0. |
| 1.0 | 8 November 2026 | #1215 and #1233 (lane nv-stx5, co-owner): OD-MD-02 lists vendored patches 0005 (#1215, first lock at the start timestamp) and 0006 (#1233, async commit); §3.9 states the publication's commit point (one-phase, async commit, two-phase), the ambiguous-outcome rule and the read-path resolution of an expired async-commit lock. No INV, CT or error code. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | MVCC GC coordination (§3.14) in code: Deployment GC bodies 0x0314-0x0317, OD-MD-16 ts(t) settled, OD-MD-35 closed (#1284; lane nv-stx5's rows). §3.6.11 table rows and decode rule R21; §3.14 "As built" (required broker lease, register before TSO, advancement, fencing, `GcConfig` defaults; evidence `tikv-pd-fit` S24 and #1302); §3.7b no longer says the SafePoint check is missing; OD-MD-35 records as owed the refusal of a `min_mvcc_history` at or below `MAX_SNAPSHOT_HOLD`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | PluginBinding `0x80` gets its v1 bytes (WP-D1-07 task 3; lane nv-stx6's text as SEAM-16 owner; XO GO of 8 November 2026; nv-stx3 agrees for the writer side). There are two bodies in `plugin-binding.v1.proto`. `PluginBinding` (`0x0318`, R22) is one binding generation; it holds the fields the B/plugin-bindings writer and the storage resolver need first, and every other SEAM-16 §3.8 field has a reserved number. `BindingSetHead` (`0x0319`, R23) is the scope's binding-set head row, stored under the `0x80` key with an all-zero `binding_id` and generation 0 (§3.4.2 zero-when-absent row). Every binding change advances that row in the same write set, and CP-019 refuses an uncoupled write set. A reader that finds bindings without a head row fails closed. Two XO rulings of 8 November 2026 apply. First, v1 has bucket scope only and refuses a namespace-level binding (MED-4 (a)). Second, the PUT-side guard is OD-EXT-35's `BindingSetPin` in `0x03`, never the head key (MED-3 (b)); the `0x03` coupling applies once the pin field exists, and until then G5 refuses non-empty plans. There is no new family, no key-layout tuple change and no SEAM-24 row change (`0x80` is already backed up). The `key-layout.v1.toml` `schemas` entries, the Rust codec and the reference-laid golden fixtures are owed with the code PR that reads and writes these bodies. |
| 1.0 | 9 November 2026 | §3.7b `ReadSnapshot` gains the provided `get_many<R: SnapshotRecord>(&mut self, ks: &[R::Key]) -> Result<Vec<Option<Versioned<R>>>, MdError>`: one answer per key in `ks` order, each what `get` answers with the same checks; CP-019 answers it in one batch read (the GET plan's RecordDirectory entries). Lane nv-stx6, #1602. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1632 (WP-D2-04 task 2 slice 1, lane nv-stx6): §3.6.11 registers the Job `0x82` body `0x031E` v1 and the JobQueueIndex `0x83` entry `0x031F` v1 (`job.v1.proto`, `nv-stx-metadata::records::job`), with their field lists, one-transaction write and decode rules R1, R2 and R4. The `key-layout.v1.toml` `schemas` entries follow when `md_registry.py` is next run (`--check-lead` accepts a document schema with no committed entry). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1642 (WP-D2-04 task 2 slices 2-4, lane nv-stx6): §3.7a subset gains `GuardedTxn::job_queue_after` (one state's JobQueueIndex `0x83` rows in `(due_ns, job_id)` order, bounded range, at most `MAX_JOB_QUEUE_READ` = 256, read not locked, owner-checked; default `ERR_FEATURE_DISABLED`); §3.6.11 Job field 15 `outcome` (`[A-Z0-9_]{0,64}`, append-only). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | INV-MD-62's scope note: q40 B covers cached views of mutable records, every leased family (operator ruling q52, 2026-11-08: "yes, it covers that wider cache"), replacing "whether q40 B's 'version-head cache' covers all ten leased families is with the operator". The `0x1A` leased-family list is unchanged here; `0x15` (#1662) joins it with the code fix that admits it in `families.rs` `READ_LEASED`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1669 (WP-D2-05 task 2 PR-1): §3.6.11 registers the DestinationGrant `0x44` body, pilot `schema_id` `0x0321` v1 (`destination-grant.v1.proto`, `nv-stx-metadata::records::destination_grant`; SEAM-14 §3.16 `destination-grant.v1`), with its field rules, `self_key` = `grant_id` (INV-MD-38), decode rules R1, R2 and R4, and the revoke rewrite (`state` 2, `generation` + 1, never deleted while a job may name it). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Lane nv-stx5's row, co-signed by lane nv-stx (co-owners): §3.12 default namespace outbox byte budget 2 GiB with the OD-BIL-08 10 % headroom; the T1 event tier (65,536 events) trips first; a per-namespace ceiling, not a reservation, with the node-wide cap owed to SEAM-21; the CP-019 commit-time check raising `MD_OUTBOX_BACKPRESSURE` is an owed code slice, and a backpressured background publication stays Absent (Pending), backs off and is never withdrawn or quarantined. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1490 (R2 storage GET decode memo, R2b; lane nv-stx6): §3.7b records the read-lease entry content (exactly the keys and values its GET read at one timestamp, plus a decode memo per (key, record type) that is a pure function of the entry's bytes, keeps successful decodes only and lives and is revoked with the entry; no guard answer cached, guard comparison, R9 and capability checks re-run every GET; every writer of a leased key revokes in its own commit; a GET that read a non-leased key is never cached) and the `SnapshotRecord` bound `Record + Clone + 'static + sealed::Sealed`. No new INV, CT, OD, family or error code. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1334 (tikv-pd-fit S24, lane nv-stx5): §3.7b "Fail-closed below the SafePoint" replaces "qualify in M0" with the result on pinned TiKV v8.5.8 (once GC has collected the history, a read below TiKV's safe point answers absent with no error; TiKV is not a second guard, so CP-019's `check_read_ts` and the hold bound are the only guards; a long reader needs a §3.14 lease), and CT-MD-66's real-TiKV half is delivered, not owed. With merged #1626 (S4.6 tagging slice 1): the sealed `SnapshotRecord` set is six records, ObjectTags added (`nv-stx-metadata` `authority.rs` `snapshot_record!`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1320, #1324 and #1376 (D37 key layout K1, plan K-6, lane nv-stx5): §3.4.4 registers namespace family `0xE7` ObjectGroup, tuple `bucket_id`, `key:esc`, `family:u8`, followed by the grouped family's own tuple without its `bucket_id` and `key`; grouped families `0x11`, `0x12`, `0x16`, `0x19`, `0x20`, `0x22`, `0x81` (`families.rs` `GROUPED`), any other `MD_KEY_MALFORMED`; `0x10` and `0x80` stay flat; the value header names the logical family. `md_registry.py`'s code-first PENDING entry for `0xE7` stops applying (`--check-lead` green, 136 families). The other K1 rows (marker placement, DeploymentDescriptor layout 2, SEAM-05) are not part of this change. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1389 and #1390 (S4.2 slice c, lane nv-stx5; OD-MD-09 (a) as built): §3.11 records broker protocol v1 (`NVMB` ‖ BE u32 length ‖ prost body, `md-broker.v1.proto`, request ≤ 64 KiB, answer ≤ 4 MiB, header checked before any body byte, one request per connection, the peer role from `SO_PEERCRED`, `ServiceRole::Agent` only) and its one read-only operation, a `KeyPrefix` search over ObjectHead in one named bucket: namespace admitted only through the principal's `Active` membership homed in its tenant, then `s3:ListBucket`, every miss one concealed 404; kind-6 cursor bound to bucket, namespace, NsPolicy stripe-0 generation, principal hash and query fingerprint; budget 50,000 heads, 3 MiB, 500 ms, page ≤ 1000. The S4.2 (d) `content_type` filter on main is a later row. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. The header's planned-schemas row, §11's SEAM-18 row and §13 name SEAM-18's `schemas/telemetry/metrics.v1.toml`; history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1682 (WP-D2-05 task 2 PR-2): §3.6 the DestinationGrant `0x44` writer is CP-019 `bucket_admin` under a `BucketAdmin` scope of operation 56 or 57 (else `MD_SCOPE_VIOLATION`): create puts the checked body expected-absent (`put_if_revision(…, None)`, a reused ID is `MD_CONFLICT`) for an `Active` bucket of the context; revoke reads for update and writes `state` 2, `revoked_ms`, `generation` + 1 with `put_if_revision` at the read revision; an absent or other-bucket grant is `ERR_CONCEALED_NOT_FOUND`; an already revoked grant writes nothing. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1689 (799fdf7f1; lane nv-stx6; `families.rs` `READ_LEASED` admits ObjectTags `0x15`, which the CP-019 read lease leases since #1662; XO-approved under the operator's 6 Nov standing order): §3.4.4 `0x1A` ReadLease's leased families gain `0x15` (eleven: `0x03`, `0x05`, `0x06`, `0x08`, `0x10`, `0x11`, `0x15`, `0x20`, `0x22`, `0x45`, `0x81`), because a tag write revokes its lease row through `lease_key` like every leased write. `tools/fixture-ref/md_registry.py` `READ_LEASED` follows. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Operator ruling q81 (9 November 2026: "Delayed quorum is perfectly fine. Except a small delay. Eventual consistency is perfectly acceptable."; MVP §6 L500 amended in the same PR): INV-MD-17's "successful" means committed, i.e. the TiKV publication has committed. The one-sync PUT as built is noted beside it: acknowledged after one `fdatasync`, before its publication commits, on a single storage node and for unversioned buckets only; that storage process's reads of the bucket wait for the publication (at most 5 s, then the retryable `MD_AUTHORITY_UNAVAILABLE`), and a crash is replayed at start. Elsewhere two-sync is used, and clustered eventual visibility is S6.23, not on main. Merged #1655 (d39f07bc1, WP-D2-04 task 2 slice 5, lane nv-stx6): §3.4.4 registers namespace family `0x86` JobIdempotencyIndex (`idem_key:digest`, EXT), the job holding each SEAM-16 §3.18.3 key, written expected-absent with its Job and never removed; `tools/fixture-ref/md_registry.py` drops its PENDING entry (`--check-lead` ok, 137 families, 153 fixtures). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | §3.6.11 gains two body rows that main already writes: ReadLease `0x1A` (`schema_id` `0x0313`, v1, the R20 byte layout, not protobuf; CP-019 `read_lease.rs` `READ_LEASE_SCHEMA_ID`, #1140), and the JobIdempotencyIndex `0x86` entry (`0x0323`, v1, `JobIdempotencyEntry` in `job.v1.proto`; #1655, moved off DestinationGrant's `0x0321` by #1766, 0786dc3e7). R20 no longer calls `0x0313` provisional. `schemas/records/md/key-layout.v1.toml` and `crates/nv-stx-metadata/src/families_table.rs` are regenerated by `tools/fixture-ref/md_registry.py --write`: the two rows, the PluginBinding `0x0318`/`0x0319` entries the table has listed since WP-D1-07 task 3, and `0x86` in registry order; a body that is not protobuf records the Rust source that lays its bytes as its `file`. `md_registry.py` plain check and `--check-lead` exit 0. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Merged #1711 (50f3f8d61, S6.23 slice A2, operator q85, lane nv-stx5): §3.6.2 ObjectHead `summary` gains `tso_ordered` (`HeadSummary` field 5, `publication.v1.proto`), true only when `last_modified_ns` is this commit's own raw PD TSO stamp, written only by the PUT publication under the bed's option (A) and never copied from the replaced head; a new paragraph states CP-019's `read_put_facts_at` `HeadOrder` (`Absent`, `Tso`, `PreTso`; every failure `PreTso`, from the same snapshot with no extra round trip), that a one-sync PUT over a `PreTso` head goes two-sync once, and that a build without A2 refuses a head carrying field 5 = true (R4). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Daily docs 20261110 (nv-stx's SEAM-03 owner ruling of 10 November 2026; code on main through #1745 ab7a80547 and #1359 362aca993). §3.3: `ScopePurpose` gains `OutboxScan = 12` and `FeedDelivery = 13` in the sketch (append-only, as main's `authority.rs`), and "The outbox-grant purposes as built" states the `ScopeGate` family sets (INV-MD-02): `OutboxScan` reads `0x70` and `0x72` only; `FeedDelivery` reads `0x70`, gets and compare-and-sets forward its own `0x72` cursor rows, gets and puts `0x82` and `0x86`, gets, scans, puts and deletes `0x83`, gets `0x03` and `0x11`, gets and scans `PluginBinding` `0x80` (#1359; namespace-wide, since the gate checks namespace and family, not bucket), and writes `0x16` only as the commit's own standalone marker beside an admitted write; everything else, lock-ahead, guards, fenced reads, `resolve` and read snapshots are `MD_SCOPE_VIOLATION`. No new family, ID, INV, CT or code; clarified in place at 1.0 [PROPOSED] |
| 1.0 | 11 November 2026 | §3.18: product nv-stx-storage verifies the signed metadata catalog once at start and feeds the one `ProductStandIns` value to the adapter's assignments, guards and holders ports and the pool registration, with no second load (`product_meta.rs`); a new catalog generation reaches storage at its next restart, and until then a call needing a row only the newer generation has is refused by the acceptance rule. Restart is the M0 contract; a live follow is a later change (SEAM-03/SEAM-19 owner decision (b), lane nv-stx, 11 November 2026, resolving the XO's S1.23 run 7 design item). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | §3.16 item (d): the product path's stand-in source as built is CP-019's `ProductStandIns` (#1837, #1848, #1879; OD-MD-36 C3): `None` (no catalog, or one that failed to load, serving exactly what `NoStandIns` serves) or one root-signed catalog at a generation not below its floor; no third source, no fallback. §3.16 item (f) step 3: `ResolveRead` serves `Null` only on a bucket whose BucketRecord, read in the same snapshot, says Unversioned; otherwise `ERR_FEATURE_DISABLED` before the head is read (#1705). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs row for merged code (lane nv-stx, SEAM-03 owner). §3.12 `commit_order` bullet: a locking read that loses its pessimistic lock to a later-committed write (`PessimisticRetry`) takes it again in place with a fresh `for_update_ts`, at most `LOCK_RETRIES` = 16 times, before `MD_CONFLICT`. Each retake re-reads the newest committed value for the caller to re-check. As a result, distinct-key publications sharing one partition head commit in one attempt (the 7 November 2026 PUT 503). Evidence: `tikv-pd-fit` S35 (#1992), 32 publications at 32 consecutive orders, none lost and no order shared. [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs row (lane nv-stx, SEAM-03 owner; nv-stx8's question of 13 November 2026). §8 "Per-I/O cost" now states the cited rule's own scope: MVP §16 L1137 and L1163 are telemetry and metering counter rules (batch per-worker counters, no TiKV mutation, network message or contended global counter per I/O). The read lease's `0x1A` rows rest on the operator's q40 B amendment (INV-MD-62), and their per-read cost is a performance matter for the M-run (q110), not an [ARCH] deviation. No ID or code changed; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 15 November 2026 | Daily docs 20261115 (lane nv-stx5, SEAM-03 co-owner). §3.3 `ScopePurpose` catches up with `crates/nv-stx-metadata/src/authority.rs` on main: `ClusterBootstrap = 14`, `IdentityAdmin = 15`, `FolderSecurityAdmin = 16`, `NamespaceProfileAdmin = 17` and `ClusterSessionRead = 18` as built. Numbers 19-27 are listed as reserved, not on main: 19 LimitsAdmin, 20 AdminAudit, 21 AdminAuditSeal, 22 InstallationAdmin, 26 RoleBindingAdmin and 27 BindingAdmin are held by open branches; 23 BackupPolicyAdmin, 24 TenantCreate and 25 RoleBindingRead have no code yet. Each becomes a variant row when its code merges. No key, value or code changed by this row; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116b: SEAM-03 co-owner rulings of 16 November 2026 (lane nv-stx), recorded as rulings; section text follows each code change when it merges. (D3-a, S6.23 M9 product membership, nv-stx5) The 10 membership/lease methods and the commit fence become product API, renamed without `bed_` and no longer cfg-gated, on conditions: 0x21/0x22 keys and values byte-identical (a rename only; codec and golden tests unchanged); each method keeps its current authority check (holding the storage process's own `TikvAuthority` handle; none takes a `MetadataScope`), with a deny pin (amended 16 November 2026 at nv-stx5's request, since no scoped call path exists to test: the cp-019 scoped request dispatch, `BrokerRequest` and the lb adapter op table, has no operation that reads or writes the infrastructure families 0x21 MemberLease or 0x22 ClusterMembership, which also have no `Record` impl a `MetadataScope` transaction could build keys from) and an allow test (the storage authority still acquires, renews and joins); the node-window writers, the 0x1B rows, `bed_rewrite_index_definitions` and `bed_source` stay out of the product build, with a product-build guard. (D3-b, the SEAM-03 half of SEAM-18 1.0-21 R20) Product may write infra 0x12/0x13 unsealed for the release, FINAL and the declare: the audit append and the membership change commit in one transaction; a budget or reserve refusal refuses the change (`TEL_AUDIT_RESERVE_FULL`), with a deny test (at the budget a declare is refused and the 0x22 revision is unchanged); the audit rows are infra-only, plus the standard AdminIdempotency 0x0B record at `AdminScope::System` in the same transaction (amended 16 November 2026 with SEAM-17 R19: the existing 0x0B codec and replay and fingerprint rules unchanged, a refusal of any of the three writes none of them, and a no-op declare still writes its 0x0B record and audit event with no 0x22 revision bump); no tenant or namespace family; no new family or schema id. (D3-c) Product commits may be refused `MD_INSTANCE_FENCED` (registered) with the withdraw-only exemption: with no member fence installed a commit does no fence read and decodes no write set; the exemption applies only to a write set that is exactly a withdraw, and a mixed or undecodable set is refused (deny test: a fenced node's withdraw-plus-PUT commit is `MD_INSTANCE_FENCED` and writes nothing; allow test: a pure withdraw passes); the code's SEAM-20 retry and S3 rows are checked if a product path renders it. (#2670, S4.12b parity scrub) §3.3 `ScopePurpose::ParityScrub` = 31 is reserved, held by #2670 (a variant row when it merges): `for_maintenance` returns it for operation `OP_PARITY_SCRUB` (0x7F01), otherwise `GcPlanning`; it is restricted to Get and Scan, Put only of RecordDirectory 0x22 and PublicationMarker 0x16, no Delete, no unchecked write; `from_verified` refuses `OP_PARITY_SCRUB` (`MD_SCOPE_VIOLATION`); SEAM-14 owner's standing rule in SEAM-14 1.0-19. No key, value or code changed by this row; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116c: SEAM-03 rows whose code is on main, recorded as built; section text follows in the seam document. (§3.6 RecordDirectory `0x22` `protection_state` 3 `UnderProtected`, SEAM-03 co-owner nv-stx5's ruling of 16 November 2026 on S4.12b R1d-2, XO accepted; code the R1 fold #2698) Transitions: Protected to UnderProtected only by `mark_under_protected`, for a stripe member on a lost pool with no spare, in one pessimistic transaction that locks RecordOwner `0x2B` then the `0x22` row and marks it only while it is Protected, names the same stripe member and still has the lost copy as its one placement (`put_if_revision`, a standalone Committed PublicationMarker `0x16`); a row already UnderProtected is a no-op and a Retiring, moved or absent row is not written; the StripeDescriptor `0x25` is untouched. UnderProtected to Protected only by the repair's placement switch (from Protected or UnderProtected, writing Protected with the durable new copy). Reclaim retires an UnderProtected row exactly as a Protected one, so a DELETE leaves none behind and its stripe stays live until then; compaction and reuse still refuse any row that is not Protected, and a reuse pin on an UnderProtected row is `MD_CONFLICT`. GcPlanning footprint: the mark is written under the reclaimer's `GcPlanning` scope (a `0x22` put and its `0x16` marker); `mark_under_protected` refuses the `ParityScrub` scope at entry (`MD_SCOPE_VIOLATION`, nothing written), so a scrub-found loss is reported only. (§3.6.11 schema_id register; pilot allocation of 15 November 2026 in MD's `0x03xx` block, recorded by lane nv-stx; code #2515, S6.23 C1) `0x033A` v1 is the infrastructure MemberLease `0x21` body (`schemas/records/md/member-lease.v1.proto`, `nv-stx-metadata` `records/member_lease.rs`), keyed `(node_id)`, reached only through CP-019's bed-only acquire and renew calls (no `Record` impl, so no tenant or namespace scope reaches it). The other allocations seen on open heads that day (`0x033B` ClusterMembership, `0x033C` TenantInstallation, `0x033D` the SupersedingEnvelope `0x26` body) are not on main and are not registered by this row. No key or value byte changed by this row; no new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: SEAM-03 rows whose code is on main, recorded as built; section text follows in the seam document. (1) §3.16 `AppendMeterCheckpoint` (#2725; rulings of nv-stx5 and nv-stx): CP-019 checks every part first, then in one transaction dedups on the producer's `0x0B` row keyed by SHA-256(`"nvstx.meter-ckpt.v1"` ‖ boot_epoch ‖ seq). For operation `md.lb.append_meter_checkpoint` only, `key_fingerprint` is 32 B and the key 64 hex; other operations keep 8 B. A same-digest resend answers `Duplicate`, another digest `BIL_EVIDENCE_REJECTED`; otherwise one partition-0 `metering.evidence` event is written per part (`meter_append.rs`). The new messages carry no critical-extensions map. (2) §3.3: the append's `LbAdapter` scope (`mint-lb-meter`, CP-019 only) reaches only partition 0, its producer's `0x0B` rows and the NsPolicy stripe-0 get. Under #2906 (owners' conditions and XO ruling (A), 17 November 2026), committing seq N > 1 deletes the producer's verified `(boot_epoch, N − 1)` row (`ScopeGate::delete`), so one `0x0B` row is kept per (producer, boot_epoch, namespace). §3.16: when a request's own row is gone and N + 1's row exists, it answers `Duplicate` with N + 1's commit order. (3) #2732: the golden `append-meter-checkpoint-lb-capture` (`md-lb-adapter/v1/cases.hex`) is a real lb seal; the catalog's `producers[]` rows are bed-only. (4) §3.6.11 (#2909): ServiceAssignment `0x0E` body `0x0343` v1 `{revision, state 1 ACTIVE / 2 DRAINING}` (key role u8 widened to u16); TelemetryAssignment `0x11` body `0x0344` v1 `{assignment_generation, producers[] ≤ 4096, disjoint}`; CP-019 only. (5) §3.22 sealed body v1 (#2739; rulings of nv-stx and nv-stx5, 16 November 2026): `0x01 ‖ key_id[16] ‖ key_version u64 BE ‖ salt[16] ‖ nonce[12] ‖ ct ‖ tag[16]`, AES-256-GCM under HKDF-SHA-384(salt, wk, `"nvstx-seal-v1"` ‖ 0x0004 ‖ tenant ‖ ns), AAD = MD key, value-header fixed part, key ID/version (`value_seal.rs`). (6) §3.11 (#2804, XO ruling A, 17 November 2026): `POST /v1/search`, `metadata-indexes` and `version-counts` reach the broker only from a cluster session, whose principal the agent forwards. (7) §3.3 (#2894): `OP_SCRUB_OPEN` 0x7F03 opens only `ParityScrub` (31); `from_verified` refuses it. (8) #2965: every CP-019 storage serves the `0x22` ClusterMembership read on C2 method 14. (9) #2968 (nv-stx5, 17 November 2026): §3.6.2 ObjectHead field 10 `cleared_at_tso` (cap `md.cleared_at` 0x0006); §3.4.5 NodeMdCapabilities infra `0x23` `(node_id)`, body `0x0346` v1 fields 1-7, written with the MemberLease acquire or rejoin. (10) #2977 (nv-stx5, 18 November 2026): UnstampedDeleteMark namespace `0x1C` `(bucket_id)` body `0x0348`; DeleteMarkFloor infra `0x24` body `0x0349`. (11) #2986: UsageCounterShard `0x61` v2 (`0x1503`): signed per-shard `committed` with the scope sum ≥ 0, field 11 `coverage`, field 12 `sealed`, v1 still read; `LimitsAdmin` adds a range read of a bucket's `0x61` shards and gets of `0x04` principals in its own tenant. (12) #2530 (owners' allocation, 15 November 2026): SupersedingEnvelope `0x26` body `0x033D` v1. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slice 1 (#3336), recorded as built: §3.11 adds the broker's scope-free `BrokerCall::MetaHealth` (`broker.rs:157`; proto request field 13, answer field 5 `MetaHealthAnswer`). (1) Request: the trace only. Any principal, tenant, namespace or second operation is refused, `decode_request` refuses the read, and scoped pairing refuses a `health` answer. (2) Answer: 1..=64 PD members, 0..=1,024 stores, `max_replicas` ≥ 1 and the down-peer and miss-peer counts (`check_health`). (3) CP-019 reads no TiKV key: five PD HTTP `GET`s (`health`, `stores`, `config/replicate`, `regions/check/down-peer`, `regions/check/miss-peer`) with its own meta-plane credential over mTLS 1.3, plaintext only to loopback PD (q40), within an 800 ms `READ_BUDGET` (`providers/cp-019-tikv-metadata/src/meta_health.rs`). Failure is `MD_QUORUM_UNAVAILABLE`, `MD_DEADLINE`, `ERR_UNSUPPORTED` or `ERR_INTERNAL`, and no source wired is `ERR_FEATURE_DISABLED`. (4) The agent role only (`SO_PEERCRED`, `AUZ_SERVICE_NOT_ASSIGNED`), never behind the search barrier. (5) The agent holds no meta-plane credential (SEAM-13 INV-ID-25). No ID or code changed. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slice 3 (#3375), recorded as built. (1) §3.11 adds the scope-free `BrokerCall::MetaRoll` (`broker.rs:174`; request field 14 `meta_roll`, answer field 6 `RollStateAnswer`). Request: an action (1 read, 2 drain, 3 resume, 4 hold), exactly one member (store ID ≥ 1 or PD name 1..=256 bytes), a 16-byte non-zero holder (the roll's operation ID), an optional trace; any scope or second operation is `ERR_MALFORMED_MESSAGE`. Answer: `evicting`, `leader_count`, `pd_leader`, `store_started`, and for a hold `lease_held` and `other_rolls` (at most 1,025). CP-019 runs it against PD with its own credential within 800 ms. A drain adds the evict-leader scheduler or transfers PD leadership. A resume removes the scheduler, then releases the holder's lease. A hold takes or renews the lease, then counts the other stores under the scheduler, plus 1 for another holder's live lease. Only `ServiceRole::Agent` may call it. Failures: `ERR_FEATURE_DISABLED`, `MD_DEADLINE`, `MD_QUORUM_UNAVAILABLE`, `ERR_UNSUPPORTED`, `ERR_INTERNAL`. (2) §3.4.5, §3.6.8 and §3.6.11 add infrastructure `0x25` MetaRollLease: key `01 10 25`, no tuple, body `0x034E` v1 `{holder, member, expires_at_ms}`. Its expiry is PD TSO physical ms and its TTL 600 s. It is written in one optimistic transaction when absent, expired or the holder's, and never over another holder's live lease. Only the holder's resume deletes it, and CP-019 alone reads and writes it. (3) §3.11 MetaHealth (slice 3, d6b270c30e): a store is `up` only when PD's state is `Up` and its `last_heartbeat_ts` falls in a later second than its `start_ts` (PD's own times; missing or unparsable is not up). The slice 1 bullet's citations move to this tree's lines. |
| 1.0 | 22 November 2026 | Daily docs 20261122: SEAM-03 rows whose code is on main, recorded as built; section text follows in the seam document. (1) §3.3 `ScopePurpose::ProtectionCensus = 57` (S4.32 S6r, #3727 2be56bdd87 and #3732 0f7ac6bda2; SEAM-03 owner nv-stx-6e's yes of 22 November 2026, conditions P1-P10 and P9a-P9d; `crates/nv-stx-metadata/src/authority.rs:600`): the read-only scope of one lost-rows census of one namespace. It is built only by `MetadataScope::for_protection_census(ProtectionCensusGrant)` (`authority.rs:2434`), from a grant the kernel mints under the feature `protection-census-mint` (`crates/nv-stx-kernel/src/authority.rs:2398`; enabled only by nv-stx-storage's `data-path`). The grant's deadline is capped at `PROTECTION_CENSUS_GRANT_MAX` = 300 s, the §3.7b `MAX_SNAPSHOT_HOLD`. It never stands in for `RetireCensus`, nor `RetireCensus` for it (P4). (2) The gate (`crates/nv-stx-metadata/src/scope_gate.rs:800`, INV-MD-02): namespace domain only; RecordDirectory `0x22` Get and Scan (plain, and grouped under `0xE7`); StripeDescriptor `0x25` point Get only; no other family or domain, and no write, delete or marker. (3) Read snapshots (INV-MD-62): `snapshot_scope` admits it beside `ObjectIo` and `RetireCensus` (`authority.rs:10482`). `census_range` admits it for the Directory range only; the StagingLease range stays `RetireCensus`-only (`authority.rs:10139`, decided per range, P2). CP-019's census pin check stays `RetireCensus`-only (`providers/cp-019-tikv-metadata/src/read_snapshot.rs:264`). (4) Consumer rules (nv-stx-storage `exec/lost_rows.rs`): complete or nothing, so an open, page, cursor or deadline failure, a row whose state does not decode, or the row bound reached is NO DATA, never a count of 0 (P6). A stripe's descriptor is point-read at most once per run, keyed by the stripe a `0x22` row of the same snapshot names (P8). It is decoded with SEAM-04's `decode_stripe_descriptor_authenticated`, with the tag deliberately unchecked; a descriptor that is absent, does not decode or names another stripe makes that stripe's rows unknown (P9a-P9d). Holder liveness has three states, and an unknown holder never counts as dead (P6; the review's M2). |
| 1.0 | 22 November 2026 | Daily docs 20261122b: SEAM-03 rows whose code is on main, recorded as built; section text follows in the seam document. §3.3 `ScopePurpose::ProtectionAudit = 58` (S4.32 S6r PR C, #3743 50a8d46b69; XO ruling option 1 of 22 November 2026; purpose number granted by SEAM-03 owner nv-stx-6e after an all-branch scan; `crates/nv-stx-metadata/src/authority.rs:609`): the write scope under which the lost-rows census owner records one `top.protection.rows_lost` audit event (SEAM-18 kind `0x000D0001`) for one namespace transition. It is built only by `MetadataScope::for_protection_audit(ProtectionAuditGrant, CommitId)` (`authority.rs:2483`), never from a `ProtectionCensusGrant`, from a grant the kernel mints with `mint_protection_audit_grant` (`crates/nv-stx-kernel/src/authority.rs:2461`) under the feature `protection-audit-mint` (`schemas/workspace/layers.toml:283`, storage's `data-path` only): an admitted storage instance, an Active namespace, a deadline capped at `PROTECTION_AUDIT_GRANT_MAX` = 30 s; the grant is not `Clone` and cannot stand in for a `RequestContext`, `ProtectionCensusGrant` or `RetireCensusGrant`. The scope is self-marking: its commit writes no `0x16` marker row and is named by the caller's `CommitId`. Gate row (`crates/nv-stx-metadata/src/scope_gate.rs`, the event check at `:4424`): in the scope's own namespace only, exactly one insert-if-absent OutboxEvent `0x70` into partition 0, which must be an `audit.required` event of kind `top.protection.rows_lost` by the system actor `storage`, plus partition 0's head as `emit` reads it and one compare-and-set move of it; every other read, scan, range read, write, delete, family, partition, second event and marker is `MD_SCOPE_VIOLATION`. Not yet in the gate (#3743 review L1/L2, SEAM-03 owner MED ruling; nv-stx7's follow-up PR `PR/s432-s6r-audit-pairing`, not on main): the event insert and the head move paired in one transaction, the head advancing by exactly one, and the event's action limited to 155/156. DENY/ALLOW tests: `crates/nv-stx-metadata/src/scope_gate/tests_protection_audit.rs`; the writer is `services/nv-stx-storage/src/exec/lost_rows/audit.rs` (one transaction per record, then the namespace is queued on its T1 sealer; a failed record logs one WARN and changes no count or advisory). |
| 1.0 | 22 November 2026 | Daily docs 20261122c. (1) Recorded as built: §3.3 `ScopePurpose::ProtectionAudit = 58` gains its commit-time pairing (S4.32 S6r follow-up, #3770 20aae51914; nv-stx-6e's L1 of the #3743 review, SEAM-03 owner MED; this closes the "not yet in the gate" sentence of 1.0-41). The gate (`crates/nv-stx-metadata/src/scope_gate.rs`) now holds three more rules for purpose 58. (a) Head move from the head read: `ScopeGate::read` records partition 0's OutboxPartitionHead as this transaction point-read it, an absent head as order 1 with no revision (`:3125-3135`); the one head write is admitted only as a compare-and-set at the revision read whose `next_order` is the order read + 1, and a head write with no prior read, from another partition or a second time is `MD_SCOPE_VIOLATION` (`rows_lost_write`, `:2930-2941`). (b) Action: the one OutboxEvent `0x70` insert must also carry action 155 (`ACTION_ROWS_LOST_RAISED`) or 156 (`ACTION_ROWS_LOST_CLEARED`) (`:4493-4494`, checked in `rows_lost_event`, `:4500`; the same codes as storage's `lost_rows::audit` constants, held by the xtask audit-codes scanner). (c) Pairing at commit: `ScopeGate::at_commit()` (`:4121`) returns `MD_SCOPE_VIOLATION` for a purpose-58 transaction unless it wrote both the event and the head move (an event alone, a head move alone and an empty commit are refused), and `Ok` for every other purpose. CP-019's `commit_many` calls it once per commit, after the marker loop and whether or not there is a marker, and aborts the transaction on refusal (`providers/cp-019-tikv-metadata/src/authority.rs:6341`, call at `:6350`), so a self-marked commit, which never reaches `ScopeGate::marker`, is checked too; the metadata in-memory double (`crates/nv-stx-metadata/src/authority_tests.rs:887`) and storage's audit-sealer double (`services/nv-stx-storage/src/exec/audit_sealer/run_tests.rs:1139`) call it the same way. DENY/ALLOW tests: `crates/nv-stx-metadata/src/scope_gate/tests_protection_audit.rs:427` (pairing), `:457` (exactly +1), `:504` (actions), `:534` (purpose 58 only); real TiKV: scenario `s58_protection_audit_pairing` (`providers/cp-019-tikv-metadata/examples/tikv-pd-fit/scenarios.rs:7598`). Known open item (MED-1 of the SEAM-03 review of #3770, XO ruled MINOR): the event key's `commit_order` (`families_table.rs:57`, key `(partition, commit_order, event_id)`) is not yet tied to the head's `next_order`, so an event at any order beside a head move of +1 is admitted; gap-free order rests on `emit`'s arithmetic. nv-stx7 folds the fix into its S4.32 S5 PR. (2) [RULING, code to come in S4.10 b2-1b, lane nv-stx8] SEAM-03 owner ruling (nv-stx, 22 November 2026) on `ScopePurpose` 59 `SecurityDomainRegistrationAdmin`. Granted 22 November 2026: namespace tag `0xC3` SecurityDomainRegistration, schema `0x0353`, a gate of `0xC3` point get plus insert-if-absent put plus one same-transaction outbox `0x70`/`0x71` audit row, audit code 157. None of this is on main at 20aae51914 (no purpose 59 in `crates/nv-stx-metadata/src/authority.rs`, no `0xC3` row in `families_table.rs`); #3773 is queued. The ruling adds: purpose 59 also admits its own actor's Idempotency `0x0B` rows (the namespace-domain family, `families_table.rs:17`, key `(actor_id, idem_key)`), by point get and insert-if-absent only (no range read, delete or overwrite), the key built exactly from the scope's actor; another producer's or another namespace's `0x0B` key is `MD_SCOPE_VIOLATION`. The `0x0B` row is written in the same transaction as the `0xC3` insert and the outbox audit row. Replay: the same key with the same body returns the first answer, including its `AuditRef`; a new key with an identical body answers `changed: false`, with no `AuditRef` and no KMS call; the same key with a different body is refused (the SEAM-20 idempotency mismatch). Two nested operations run under the one purpose: `metadata.security_domain_registration.check` (read only: point gets of `0xC3` and of its own `0x0B`; any write refused) and `metadata.security_domain_registration.record` (the only writer). Tests owed with the code, each a DENY and an ALLOW: another actor's key refused / own key replayed; a write under `.check` refused / `.record` writes; the same key with a different body refused / the same body replayed. As built on main, the sibling namespace-key route that keeps this namespace `0x0B` family is `namespaces.keys.rewrap` (purpose 48 `KeyRewrapAdmin`, `IdempotencyRecordKey { actor_id, idem_key }`, `providers/cp-019-tikv-metadata/src/key_rewrap.rs:93-99`). `namespaces.keys.rotate` and `namespaces.keys.revoke` keep no metadata idempotency row: nv-stx-kms deduplicates their retries (SEAM-22 `RequestDedup`) under the request ID CP-023 derives from the caller's key fingerprint (`providers/cp-023-admin/src/kms_admin.rs:95`; binding built in `services/nv-stx-agent/src/mgmt/keys_dispatch.rs:381-403`). |
| 1.0 | 23 November 2026 | Daily docs 20261123b. Recorded as built, section text in the seam document. (1) §3.3 `ScopePurpose::NamespaceCreate` (52) admits one more key, the tenant root's principal mirror of its own new namespace (PolicyStripe `0x05`, `scope_kind` `0x03`, stripe 0, point get and insert-if-absent; the principal chosen by CP-019 from the TenantRecord the transaction reads), by S2.x-M #3834 (e6bc35c34c); and its first-touch backfill for pre-#3834 namespaces under `PrincipalAdmin`'s add-credential arm (the scope tenant's TenantRecord point get, mirror read absent, the Active tenant's root, insert-if-absent once with the byte-equal value), by S2.x-M2 #3848 (921dc83488); nv-stx5's text. (2) §3.3 `ScopePurpose::SecurityDomainRegistrationAdmin = 59` as built by S4.10b2-1 #3773 (41c665b4f9) and the route S4.10 b2-1b #3795 (9ddaaae3cf): built only from a `NamespaceProfileGrant` of `NamespaceAdminOp::SecurityDomainRegister` (record scope self-marked; check scope with no `CommitId`, every write refused); `0xC3` point get and insert-if-absent; the actor's own `0x0B` point get and insert, and outbox partition 0 (one `0x70` insert, `0x71` compare-and-set; action 157), both only after the `0xC3` insert; this marks 1.0-42 item (2) built. §3.4.4 gains the `0xC3` SecurityDomainRegistration row (`security_domain`) and §3.6.11 its body `0x0353` v1, so `md_registry.py`'s PENDING entries for `0xC3` stop applying. (3) §3.4.4 `0xC1` BucketEncryptionProfile as built by S4.10a #3748 (23544db335): body `schema_id` `0x0201` v1 = SEAM-02 struct `0x0204` bytes verbatim; written insert-if-absent by CP-019 `stage_create` with `0x02` and `0x03`, `created_with` = (the read `0xC0` version or 1, the scope's `policy_generation`); only a BucketAdmin CreateBucket insert passes the gate. The §3.6.11 table does not list the `0x0201` body: `md_registry.py` admits the `0x02` high byte only through its PENDING_BODIES entry. (4) §3.4.5 infrastructure AuditBatch `0x14` as built by the OD-TEL-24 T2 sealer #3854 (ddf97337fa): `batch_seq` ≥ 1, value SEAM-18's `0x1201` body verbatim, only writer CP-019 `seal_infra_audit` (insert-if-absent under the next row's lock); and by #3859 (b26b3410de): `BudgetGrantAdmin` may Scan exactly partition `INFRA_AUDIT_PARTITION`'s `0x14` range through `GuardedTxn::last_infra_audit_batch` (snapshot, never locked), no get, put or delete. (5) §3.21 the export-read context `OP_EXPORT_READ` `0x7F05` (S4.18 T5-1b #3697, bd112264bd): only the `ObjectIo` request scope of one namespace, only a read-only transaction, every mutation `MD_SCOPE_VIOLATION`. No new INV, CT or OD. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
