# SEAM-17 Management API, CLI and console channel

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-17 / management-api / MGT |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-management-api/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-agent** with its built-in management host (one resident process, OD-MGT-30 closed: operator decision, 31 October 2026 (D16); path `services/nv-stx-agent/` proposed; owner and server: the management router on every enabled card, node authentication, discovery, host installation journal, package/upload/install/upgrade lifecycle, configuration broker, enrollment/console-binding endpoints, local sockets `agent.mgmt.local`, `agent.admin.local` and `agent.recovery.local` for `nv-stxctl`, `/v1/recovery`, dispatch to product handlers over `nvpv/1` (provider processes) and over the SCC (CP-018 and CP-019 statically linked in nv-stx-storage, CP-021 in nv-stx-lb, §3.2.1), the supervisor-channel (SCC) message set to local nv-stx services, on the socket SEAM-19 §3.7 provides); **nv-stx-helper** and **nv-stx-updater** (root oneshots of the core package, SEAM-19 §3.6: execute the root-requiring effects of this seam's routes from typed requests the agent queues after journaling them); **nv-stx-lb** (managed service: reports readiness, configuration generations, footprint and diagnostics over the SEAM-19 supervisor channel; answers `ProductDispatch(S3Adapter)` for its statically linked CP-021 over the SCC (§3.2.1); serves the restricted HAProxy readiness endpoint `lb.readiness`; receives drain/config; opens no management HTTP listener of its own); **nv-stx-storage** (managed service, same channel; supplies storage discoveries, pool state and capability reports projected by MGT routes; answers `ProductDispatch(Authorization)` and `ProductDispatch(Metadata)` for its statically linked CP-018 and CP-019 over the SCC, §3.2.1); **nv-stx-kms** (managed service on dedicated cards; KMS administration is reached through MGT route shapes and conventions, semantics in SEAM-22); **nv-stx-console** (name: [PROPOSED] decision, named by product owner 31 Oct 2026; client of every card's node API through the console channel; serves its own console-authority routes (SEAM-23) and, in its PDK role, the `/dev/v1` API whose schemas this seam owns); **nv-stx-verifier** (name: [PROPOSED] decision, named by product owner 31 Oct 2026; client and server of admission routes `S/admission/*`; never approves a requester through a management call); **extension host and plugin workers** (configuration callbacks executed for the broker; descriptors read from admitted artifacts; product handlers run outside the host: CP-023 and the other provider processes (CP-005, CP-006, CP-020, authentication providers) are reached over `nvpv/1`; CP-018, CP-019 and CP-021, statically linked into nv-stx-storage and nv-stx-lb (SEAM-01 §3.6), are reached through the SCC dispatch pair of the data service that links them (§3.2.1)); **nv-stxctl** (local login console over `agent.mgmt.local`, `development enable/disable` over `agent.admin.local`, recovery over `agent.recovery.local`, and remote CLI over HTTPS, generated from OpenAPI); **nv-stx-plugin** and the **PDK MCP adapter** (`tools/pdk-mcp`, package `nv-stx-pdk-mcp`; clients of `/dev/v1` and of the ordinary node/cluster API through the PDK console); Claude Code `/nv-dev-*` commands and `nv-stx-dev-*` skills (consumers of discovery, `/dev/v1` and `NOT_AVAILABLE` reporting). Third parties: HAProxy (reads the nv-stx-lb readiness endpoint only), TiKV/PD (indirect: cluster-authority records through CP-019; never reachable through a management route), external identity providers (through admitted `AuthenticationProvider` packages behind `/v1/auth`), browsers (the later graphical console, a client of the same API), NVIDIA platform software (projected through node `/capabilities` and `/services`; no vendor-command proxy), BMC/out-of-band tools (outside this API) |
| Owning crates | `crates/nv-stx-mgmt-api/` (route registry, operation IDs, resource envelope, error codes, warnings, pagination and idempotency types, discovery/readiness/footprint schemas, package/upload/upgrade/enrollment/recovery types, PCFG descriptor profile and pure validation engine, product-dispatch bodies of contract family `nv-stx.mgmt-handler.v1`, the complete supervisor-channel (SCC) message set of `schemas/rpc/mgmt/v1/service-control.proto` (§3.21.1; `nv-stx-runtime::supervisor` implements both ends, SEAM-19 §3.7), host-journal payload types, coverage-manifest types, OpenAPI generation; feature `client` = generated HTTP client; feature `dev` = `/dev/v1` types); `services/nv-stx-agent/src/mgmt/` (proposed path; router, listeners, built-in handlers, MGT host-journal payloads, local sockets, dispatcher, agent side of the SCC, read-only development-mode projection, recovery); `tools/nv-stxctl/`. `crates/nv-stx-mgmt-api/` declares `[package.metadata.nv-stx] seams-owned = ["SEAM-17"]` and exposes `pub const SEAM_VERSION: &str = "0.1";` (brief §4). `services/nv-stx-agent` and `tools/nv-stxctl` declare `seams-owned = []` and list "SEAM-17" in `seams-consumed`. Their SEAM-17 enforcement points carry `// SEAM-17 INV-MGT-NN:` comments (SEAM-01 §3.2) |
| Consuming crates/services | `services/nv-stx-console/`, `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-kms/`, `services/nv-stx-verifier/`, `providers/cp-023-admin/`, `providers/cp-018-authz/`, `providers/cp-019-tikv-metadata/`, `providers/cp-020-rack-telemetry/`, `providers/cp-021-s3/`, `providers/cp-005-backup/`, `providers/cp-022-kms-adapters/`, `providers/authn-reference/`, `plugins/*` (configuration descriptors and callbacks), `crates/nv-stx-auth/`, `crates/nv-stx-identity/`, `crates/nv-stx-package/`, `crates/nv-stx-extension/`, `crates/nv-stx-extension-api/`, `crates/nv-stx-console-proto/`, `crates/nv-stx-runtime/` (`supervisor` module, SEAM-19 §3.7), `crates/nv-stx-telemetry/`, `crates/nv-stx-config/`, `crates/nv-stx-errors/`, `crates/nv-stx-types/`, `crates/nv-stx-admission/`, `crates/nv-stx-topology/`, `crates/nv-stx-billing/`, `crates/nv-stx-backup/`, `crates/nv-stx-platform/`, `crates/nv-stx-testkit/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/`, `tests/scenarios/mgt/`. Crates and providers not in brief §4 (`nv-stx-package`, `nv-stx-extension-api`, `nv-stx-billing`, `nv-stx-backup`, `nv-stx-platform`, `providers/cp-005-backup/`, `providers/cp-022-kms-adapters/`, `providers/authn-reference/`) are SEAM-01 [PROPOSED] additions (SEAM-01 OD-WS-08); each consumer declares `seams-consumed = ["SEAM-17"]` |
| Machine-readable schemas | `schemas/errors/mgt.v1.toml` (`MGT_*` codes, domain `0x11`; kinds, retry and effect defaults approved by SEAM-20 §3.4), `schemas/records/mgmt/host-journal-mgt.v1.cddl` (MGT payloads of SEAM-19 journal records, §3.13) |
| Planned schemas (created with the code that first needs them) | `schemas/openapi/nv-stx-management.v1.openapi.json` (generated, committed), `schemas/openapi/nv-stx-dev.v1.openapi.json` (`/dev/v1`; exists since #1796), `schemas/openapi/route-registry.v1.json`, `schemas/openapi/coverage-manifest.v1.schema.json` and the release instance `schemas/openapi/coverage-manifest.json`, `schemas/openapi/capabilities.v1.schema.json`, `schemas/openapi/readiness.v1.schema.json`, `schemas/openapi/components/warning.v1.json` (§3.9; referenced by SEAM-16 and SEAM-23), `schemas/config/pcfg/descriptor-profile.v1.schema.json` and `schemas/config/pcfg/exact-number.v1.schema.json` (both exist since #1789), `schemas/rpc/mgmt/v1/dispatch.proto` (bodies of contract family `nv-stx.mgmt-handler.v1`, §3.2.1), `schemas/rpc/mgmt/v1/config-callback.proto`, `schemas/rpc/mgmt/v1/service-control.proto` (the complete SCC message set and its versioning, §3.21.1; SEAM-19 §3.7 owns only the socket path, direction, peer check and packetization), `schemas/records/mgmt/failpoints.v1.json`, `schemas/records/mgmt/repro-bundle.v1.schema.json`, golden fixtures under `schemas/openapi/fixtures/` and `schemas/config/pcfg/fixtures/` (all to be created; `schemas/config/pcfg/` and `schemas/rpc/mgmt/` are subdirectories this seam adds, OD-MGT-17) |
| Architecture sources | MVP §1 (L14, L18, L22-L28), §3 (L140-L146, L170-L173, L181-L256), §4 (L310-L347), §6 (L450-L466), §7 (L524, L564), §10 (L667, L678), §11 (L776-L810), §12 (L856-L868), §15 (L1015-L1081), §16 (L1091, L1157-L1195), §18 (L1282-L1362), §20 (L1414-L1552), §21 (L1554-L1585), §22-§23 (L1621-L1752); ADMIN §1-§10 (L11-L376); PCFG §1-§7 (L11-L213); DIST §2-§6 (L41-L155); PDE §2-§8 (L23-L171); MKT intro, §1, §3, §9, §11, §13, §16-§17 (L5-L774); CPD intro, §1-§7 (L5-L294); COV §0-§11 (L3-L251); CONF preamble, §1, §5.5-§5.6, §7, §12-§15 (L11-L641); NVI §2, §3, §6 (L39-L171); FPC §2-§7 (L32-L128); CHECK (L13-L100); FUTURE-FEATURES (L11-L124); FUTURE-AI-DATA-CENTER-PLAN (L19-L123); AI-DATA-FACTORY-FEATURE-GAPS §3.18 (L201) |

## 1 Purpose and boundary

### 1.1 What crosses this seam

This seam is the contract between every management client (`nv-stxctl` on the card and on workstations,
`nv-stx-console`, `nv-stx-plugin` and the PDK MCP adapter through the PDK console, generated SDKs, the later
graphical console) and the management host built into `nv-stx-agent` on every enabled card. It also covers
the host's own downstream management edges: dispatch to admitted product handlers (CP-023 and others) and
service control of the local `nv-stx-lb`, `nv-stx-storage` and `nv-stx-kms` processes. [ARCH] Remote console
and CLI clients reach each node through the management API and perform scoped KMS administration (MVP §3 L140,
L146). It owns:

1. Management endpoints and authority scopes: the direct node endpoint, the cluster endpoint, the local
   sockets (`agent.mgmt.local`, `agent.admin.local`, `agent.recovery.local`; listener rows are SEAM-12's), and the
   rule that the endpoint, never a header or body field, fixes a request's authority.
2. The route registry: reserved host routes, product-dispatched routes, reserved future routes, and the rule
   that nothing else (plugins, tenant packages, authentication providers) registers routes or listeners.
3. Common HTTP/JSON conventions: resource envelope, immutable IDs, revisions and ETags, `If-Match`,
   idempotency keys, cursors, asynchronous operations, problem documents and management error codes,
   informational warnings, desired versus effective state.
4. Management authentication routes (`/v1/auth/...`, `/v1/me`), session token shape and node bootstrap of
   the first node administrator. Principal model and authorization evaluation are SEAM-14.
5. Discovery and health: `/v1/openapi.json`, `/v1/capabilities`, `/v1/health`, `/v1/readiness` and the
   footprint fields.
6. The zero-plugin host route set and the MGT payloads of the host installation journal (which state each
   mutation persists and in which batch; framing, record types, budgets and replay are SEAM-19 §3.20).
7. Package upload/import, catalogue, system installations and node core upgrades (`artifact_kind=core`).
8. The plugin configuration engine (PCFG): descriptor profile, exact-number rules, configuration routes,
   partial-change semantics, default resolution, callback message shapes and limits.
9. Card-side enrollment and console-binding endpoints, and the set of node operations a console binding
   may invoke over the console channel. The channel itself and the console registry are SEAM-23.
10. Development mode: the read-only `DevelopmentModeView` projection, card-side `dev.*` operations and the
    `/dev/v1` schemas (served by the PDK console backend; card-side actions executed by `nv-stx-agent`). The
    state machine, its journal record and the local enable/disable path are SEAM-19 §3.21.
11. The minimal independently authenticated `/v1/recovery` API.
12. Route shapes and conventions for every product route family served at cluster authority: tenants,
    tenant and platform identities, namespaces, buckets, plugins and bindings, billing, identity providers,
    objects/metadata/search, Windows security, locks and retention, endpoints, secrets and destinations,
    jobs and processing, storage and topology, protection and maintenance, metadata health, ingress, transport,
    observability, configuration and upgrades, qualification, NVIDIA integrations, time, admission, keys,
    backup and restore, and the reserved future and confidential families (the complete list is the §3.20
    table). Semantics stay with the owning seam named there.
13. The management surfaces of `nv-stx-lb`, `nv-stx-storage` and `nv-stx-kms`: the complete supervisor-channel
    (SCC) message set (socket path, direction, peer check and packetization are SEAM-19 §3.7's), the readiness
    projection and KMS administration dispatch.
14. `nv-stxctl`: command grammar, local and remote modes, command groups, secret input, output and exit codes.
15. The OpenAPI documents, generated clients, the machine-readable API coverage manifest and its drift check.

### 1.2 Explicit non-goals

| Not owned here | Owner |
|---|---|
| Identity type encodings (`NodeId`, `TenantId`, `OperationId`, ...), `AuthorityScope`, `ScopedToken` envelope, generations | SEAM-02 (DM) |
| Principals, session/credential semantics, `LocalAccountAuthenticator`, `AuthenticationProvider` contract, role evaluation, permission decisions | SEAM-14 (AUZ) |
| Cluster-authority record bytes (tenant, idempotency, operation, admin records in TiKV) | SEAM-03 (MD) |
| Card management key, device evidence, admission results, mTLS certificates, development identity floors | SEAM-13 (ID) |
| Console registry, device authorizations, deployment jobs, channel framing, reconnect/backoff, artifact fanout | SEAM-23 (CON) |
| Package manifest, `PackageVerifier`, installation/binding resolution, hook catalogue, worker sandbox and worker RPC | SEAM-16 (EXT) |
| Artifact container, signature envelope, `ArtifactKind`, systemd units, on-card file paths and socket modes, config file precedence, development-mode state machine, `DevelopmentModeRecord` and its process effects, host-journal framing, record types, budgets and replay, supervisor-channel socket path, direction, peer check and packetization, privileged helper/updater, core-upgrade record and states, footprint measurement method | SEAM-19 (DEP) |
| Provider-process hosting and the `nvpv/1` channel that carries product dispatch to provider processes (dispatch to handlers statically linked into data services rides this seam's SCC, §3.2.1); installation state semantics | SEAM-16 (EXT) |
| Listener addresses, ports, interface binding, SNI names, HAProxy configuration | SEAM-12 (NET) |
| Audit event schema, ordering, log/metric/trace formats, 1 Hz/30 Hz streams | SEAM-18 (TEL) |
| Error taxonomy, retry classes, cross-seam code mapping | SEAM-20 (ERR) |
| Quota/limit semantics and reservation protocol behind `/limits` and `/usage` | SEAM-21 (ADM) |
| Writer-lock, retention and time-policy semantics behind their routes | SEAM-06 (LK) |
| S3 wire protocol; content of `N/s3-capabilities` | SEAM-07 (S3) |
| KMS administration semantics, unseal quorum, key state | SEAM-22 (KMS); client wire SEAM-15 (KEY) |
| Backup/restore semantics behind `N/backup-policies`, `N/backups`, `N/restores` | SEAM-24 (BAK) |
| Billing ledger, rating and invoice semantics behind `/billing/...` | SEAM-25 (BIL) |
| `SoftwareIntegrationDescriptor`, resource-ownership registry, NVIDIA adapter traits | SEAM-26 (NVP) |
| Inventory, topology tags, membership semantics behind `S/nodes`, `S/racks`, `S/membership` | SEAM-11 (TOP) |
| Graphical console UI, public marketplace portal | Later product work (MVP §21 L1574) |

### 1.3 Layering at a glance

```mermaid
flowchart LR
  subgraph Clients
    CTL[nv-stxctl local]
    CTLR[nv-stxctl remote / SDK / CI]
    CON[nv-stx-console<br/>production or PDK role]
    PDK[nv-stx-plugin / pdk-mcp / Claude Code]
  end
  subgraph Card["One BlueField card"]
    subgraph AG["nv-stx-agent (one resident process)"]
      LS[local sockets<br/>agent.mgmt.local, agent.admin.local,<br/>agent.recovery.local]
      NL[agent.mgmt<br/>authority_scope=node]
      CL[agent.mgmt.cluster<br/>authority_scope=cluster<br/>only when CP-023 is ready]
      CH[console channel endpoint<br/>SEAM-23 framing]
      R[router + route registry]
      B[built-in handlers:<br/>auth broker, discovery, packages,<br/>installations, upgrades, PCFG broker,<br/>enrollment, recovery, dev-mode gate]
      J[(host installation journal<br/>SEAM-19 framing)]
      D[product dispatcher]
      S[supervisor channel client]
    end
    P23[CP-023 provider process]
    LB[nv-stx-lb]
    ST[nv-stx-storage]
    KM[nv-stx-kms<br/>dedicated cards]
  end
  CTL --> LS --> R
  CTLR --> NL --> R
  CTLR --> CL --> R
  CON <-->|card-initiated mTLS| CH --> R
  PDK -->|/dev/v1| CON
  R --> B --> J
  R --> D -->|nvpv/1 mgmt-handler.v1| P23
  D -->|SCC ProductDispatch: CP-018/CP-019 in ST, CP-021 in LB| S
  B --> S -->|role-bound supervisor.sock| LB & ST & KM
  P23 -->|CP-019| TK[(TiKV/PD)]
```

### 1.4 Terms used in this document

| Term | Meaning |
|---|---|
| Node endpoint | HTTPS management listener of one card's `nv-stx-agent`, `authority_scope=node`, manages only that card's local installation state [ARCH] (ADMIN §1.1 L34) |
| Cluster endpoint | The same router on a card whose cluster product authority (CP-023 and its dependencies) is available, `authority_scope=cluster` [ARCH] (ADMIN §1.1 L34); listener mechanics [PROPOSED] (§3.1) |
| Console endpoint | `nv-stx-console`'s own API (registry, device authorizations, deployment jobs) (SEAM-23); it advertises its own authority scope [ARCH] (ADMIN §1.3 L68; DIST §6 L147); the wire value `console` is [PROPOSED] (OD-MGT-12) |
| PDK console API | The `/dev/v1` namespace served by the console backend in its PDK role [ARCH] (PDE §4 L78) |
| Local sockets | Unix-domain sockets of `nv-stx-agent` on the card (SEAM-12 listeners, SEAM-19 §3.9 modes): `agent.mgmt.local` carries the node routes and the local-only routes; `agent.admin.local` carries only development enable/disable; `agent.recovery.local` carries only `/v1/recovery` [PROPOSED] |
| Host journal | The bounded crash-safe local host installation journal [ARCH] (ADMIN §1.1 L36; MVP §20 L1418); format SEAM-19 §3.20 |
| Product dispatch | Bounded typed dispatch from the host router to an admitted product handler in another process [ARCH] (CPD §1 L45; MKT §3 L74); carried as `nvpv/1` `DISPATCH` frames (SEAM-16 §3.19.5) to provider processes, and as the SCC pair `ProductDispatch`/`ProductDispatchResult` to CP-018 and CP-019 in nv-stx-storage and CP-021 in nv-stx-lb (§3.2.1, §3.21.1) [PROPOSED] |
| Supervisor channel (SCC) | Local channel between `nv-stx-agent` and each role service (`nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`) for readiness, configuration generations, drain and stop, and for product dispatch to the handlers statically linked into nv-stx-storage and nv-stx-lb (§3.2.1); this seam owns its complete message set and versioning (§3.21.1); SEAM-19 §3.7 owns the socket path, direction, peer check and packetization [PROPOSED] |
| `S`, `T`, `N`, `B` | Notation only: `/v1/system`, `/v1/tenants/{tenant_id}`, `/v1/namespaces/{namespace_id}`, `N/buckets/{bucket_id}`; OpenAPI publishes expanded paths [ARCH] (ADMIN §9.1 L269; COV §1 L27) |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-agent` + built-in management host | Owner and server | Start and stay manageable with zero plugins [ARCH] (MVP §1 L14; ADMIN §1.1 L21); own management HTTPS, node authentication, package verification/inventory/lifecycle, generic schemas, discovery, bounded diagnostics/audit and the journal [ARCH] (MVP §20 L1416); bind only the configured management address or local transport [ARCH] (MVP §3 L185); report management-ready while data readiness is false [ARCH] (ADMIN §1.1 L42); fail mutations explicitly when local persistence fails [ARCH] (MVP §20 L1418) | Depend on CP-018/019/021/022/023, TiKV, data XFS, RDMA or a marketplace [ARCH] (ADMIN §1.1 L21); reinterpret a failed cluster request as a local mutation [ARCH] (ADMIN §1.1 L34); load native providers into its process [ARCH] (ADMIN §1.1 L44); approve its own attestation [ARCH] (MVP §3 L170); accept a development-mode change from any remote path [ARCH] (ADMIN §9.5 L332) |
| CP-023 provider process (`providers/cp-023-admin`) | Product handler for tenant/product administration and billing at cluster authority | Extend the same router and schemas through bounded typed dispatch [ARCH] (CPD §1 L45; MKT §3 L74); use CP-019, audit/outbox and durable jobs [ARCH] (MKT §9 L306); report its routes `feature_not_installed`/`provider_unavailable` when absent [ARCH] (MKT §9 L306) | Own host startup, node authentication or core package recovery [ARCH] (MKT §3 L129); bootstrap its own installer [ARCH] (MVP §23 L1728); store tenant data in the host journal [ARCH] (COV §4 L123) |
| Other product handlers (CP-018-backed authorization, CP-019 records, CP-020, CP-021, CP-005, FP-01..FP-04 later) | Supply semantics behind dispatched routes | Register only admitted operations declared in their signed package [ARCH] (FPC §3 L48; MKT §9 L464) | Register arbitrary URLs, sockets or listeners, or override `/v1/auth` [ARCH] (FPC §3 L48; MKT §9 L285) |
| `nv-stx-helper` / `nv-stx-updater` (SEAM-19 §3.6) | Privileged executors of route effects | Execute only typed `HelperRequest`s (`schemas/config/helper-request.v1.schema.json`) that `nv-stx-agent` queues after it has persisted the authorizing journal record, one request per route effect with `request_id` = the route's `operation_id`: system-installation activate/disable/remove → `InstallRelease`/`ActivateGeneration`/`UnitControl`; `S/storage-pools` provisioning → `ProvisionPool`/`MountPool`; `/v1/system/upgrades/{upgrade_id}/start` → updater `core-update` [PROPOSED]. The operation completes only from the helper result or, for `core-update`, from the post-restart loaded-digest reconcile [ARCH] (ADMIN §1.1 L38) | Run route effects that have no persisted journal record or accept requests from any writer other than the agent's queue [PROPOSED] (SEAM-19 §3.6); `nv-stx-agent` never runs these effects as root itself [PROPOSED] |
| `nv-stx-lb` | Managed service | Report per-role readiness and configuration generations over the supervisor channel (SEAM-19 §3.7) [PROPOSED]; answer `ProductDispatch(S3Adapter)` for its statically linked CP-021 over the SCC pair `ProductDispatch`/`ProductDispatchResult` (§3.2.1) [PROPOSED]; expose the restricted HAProxy readiness endpoint separate from public S3 [ARCH] (MVP §12 L858); disable TLS 0-RTT on management/control endpoints [ARCH] (MVP §12 L868) | Open a management HTTP listener of its own [PROPOSED] (resolves OD-RPC-13); report ready on TCP accept alone [ARCH] (MVP §12 L858) |
| `nv-stx-storage` | Managed service | Report readiness, storage discoveries, pool/capability state and drain progress over the supervisor channel [PROPOSED]; answer `ProductDispatch(Authorization)` and `ProductDispatch(Metadata)` for its statically linked CP-018 and CP-019 over the same SCC pair (§3.2.1) [PROPOSED]; keep readiness per role [ARCH] (MVP §3 L236) | Open a management HTTP listener; format or claim a device without an explicit provisioning policy [ARCH] (MVP §5 L367) |
| `nv-stx-kms` | Managed service on dedicated cards | Expose member/quorum/unseal/recovery status for the `keys` surface [ARCH] (MVP §15 L1075); accept administration only through authenticated scoped paths [ARCH] (MVP §3 L140) | Return secret key bytes or an unrestricted HSM handle [ARCH] (MVP §15 L1075); accept recovery secrets in CLI arguments or console responses [ARCH] (MVP §10 L678) |
| `nv-stx-console` | Client of node API over the channel; server of console routes and (PDK role) `/dev/v1` | Use the same published node operations as `nv-stxctl` [ARCH] (ADMIN §1.3 L58); carry only existing node API operations over the channel [ARCH] (ADMIN §1.3 L65); serve `/dev/v1` on the PDK console API [ARCH] (PDE §4 L78) | Carry arbitrary shell commands [ARCH] (ADMIN §1.3 L65); enable or disable development mode [ARCH] (ADMIN §9.5 L332); treat upload or lost connection as activation [ARCH] (ADMIN §1.1 L38); poll the storage database [ARCH] (MVP §15 L1029) |
| `nv-stx-verifier` | Issues admission decisions consumed by `S/admission/*` and readiness | Be the only source of acceptance verdicts [ARCH] (ADMIN §9.4 L314) | Accept a verdict submitted by an ordinary caller [ARCH] (ADMIN §9.4 L314) |
| Extension host and plugin workers | Run bounded configuration callbacks; descriptors read from admitted artifacts | Run callbacks under CPU/memory/time/output budgets with no mutation or permission grant [ARCH] (MKT §9 L318; CPD §6 L271) | Supply browser code, a web server or listener [ARCH] (MKT intro L9; CPD §2 L77); be required for descriptor inspection or teardown [ARCH] (PCFG §3 L79; CPD §4 L169) |
| `nv-stxctl` | CLI client: local login console and remote CLI | Use the same management API and rules as remote clients [ARCH] (MVP §3 L173; MVP §15 L1071); be generated from OpenAPI [ARCH] (ADMIN §3 L95); run `development enable/disable` and `console register` locally [ARCH] (ADMIN §9.5 L332; MVP §15 L1020), the former only over `agent.admin.local` as uid 0 [PROPOSED] (SEAM-19 OD-DEP-13) | Hold private CLI-only state needed to manage a plugin [ARCH] (MKT §9 L298); accept recovery secrets or enrollment authorizations as command-line arguments [ARCH] (MVP §10 L678; DIST §3 L90), extended to every secret-valued input [PROPOSED] |
| `nv-stx-plugin`, PDK MCP adapter, Claude Code skills | Clients of `/dev/v1` and the ordinary API through the PDK console | Call the same versioned operations [ARCH] (MVP §20 L1534; ADMIN §9.5 L338); report `NOT_AVAILABLE` when an interface is missing [ARCH] (DIST §3 L94) | Enable development mode [ARCH] (PDE §3 L56); scrape CLI text instead of machine calls [ARCH] (MKT §17 L764) |
| HAProxy | Reads `nv-stx-lb` readiness | Receive narrowly scoped status only [ARCH] (COV §2 L69) | See management routes or S3 object data [ARCH] (COV §2 L69) |
| TiKV/PD | Store cluster-authority records through CP-019 | Be the cluster authority for product records [ARCH] (MKT §16 L712; COV §2 L56; ADMIN §1.1 L36); product account records stay in CP-019 metadata [ARCH] (ADMIN §3.1 L110) | Be reachable through any management route [ARCH] (ADMIN §1 L15; ADMIN §9.3 L300) |
| External identity providers | Back admitted `AuthenticationProvider` packages | Be reached only through the broker [ARCH] (ADMIN §3.1 L118) | Replace host login/recovery routes [ARCH] (MVP §20 L1426) |
| NVIDIA platform software | Projected state through adapters | Appear only as projected node `/capabilities` and `/services` state [ARCH] (ADMIN §9.7 L358) | Be driven through a generic vendor-command proxy [ARCH] (ADMIN §9.3 L307) |

## 3 Contract

### 3.1 Endpoints, authority scopes and listeners

[ARCH] The direct node endpoint reports `authority_scope=node` and the immutable `node_id`; sessions,
resource references, operations and cursors bind that authority and target; it manages local installation
state only (ADMIN §1.1 L34; PDE §2 L29; COV §3 L79). When CP-023 and its authorities are available, the
cluster endpoint extends the same API contracts with explicit cluster authority (ADMIN §1.1 L34; MKT §9
L283). Node and console endpoints advertise their distinct authority scope; equal route prefixes do not make
their records or grants interchangeable (ADMIN §1.3 L68; DIST §6 L147). Node-endpoint mutations also check the
local installation/configuration generation (ADMIN §1.1 L34). Bootstrap/claim credentials permit only their
declared enrollment and node-management actions; cluster, tenant or customer-data credentials are issued only
through admitted product authority (ADMIN §1.1 L34; PDE §2 L29). [PROPOSED] Every node-endpoint mutation carries
the expected `installation_generation` (a field in the request body of installation/configuration mutations, or
the `If-Match` revision of the node desired configuration) and fails with `revision_conflict` when it differs.
Which server answers each `/v1/system/...` route that both the node and the console define, and how a client
selects the console authority, is OD-MGT-31; the console's own routes are listed in SEAM-23.

Endpoint names are SEAM-12 listener-registry names (SEAM-12 §3.3); SEAM-12 owns ports, addresses and planes and
SEAM-19 §3.9 owns socket paths, owners and modes. This seam fixes which route classes each endpoint serves.

| Endpoint (SEAM-12 listener) | ID | Process | Authority | Transport | Enabled when | Route classes served |
|---|---|---|---|---|---|---|
| `agent.mgmt` | 0x0001 | `nv-stx-agent` | `node`, `node_id` = this card | HTTPS (TLS 1.3, no 0-RTT) on the configured management address only | Core enabled [ARCH] (MVP §3 L185) | Built-in host routes (§3.12), node subresources, `/v1/recovery` only if `recovery_https = true` (§3.19) |
| `agent.mgmt.cluster` | 0x0007 (SEAM-12 §3.3, port 7445; OD-MGT-01) | `nv-stx-agent` | `cluster`, `cluster_id` | HTTPS (TLS 1.3, no 0-RTT) | CP-023 installed, cluster association present, cluster authority reachable [ARCH basis] (ADMIN §1.1 L34) [PROPOSED] gating | Same OpenAPI operations marked `x-nv-stx-authority: cluster`, product-dispatched families (§3.20) |
| `agent.mgmt.local` | 0x0002 | `nv-stx-agent` | `node` | `AF_UNIX` stream, HTTP/1.1, `/run/nv-stx/agent/mgmt.sock`, `nvstx-agent:nvstx-admin` 0660 (SEAM-19 §3.9) | Core enabled | Node routes for users authenticated by local login (group membership does not authenticate); `LocalOnly` routes (`/local/v1/*` except development enable/disable) only for a peer with uid 0, mapped to `node-root` (§3.10.4) [PROPOSED] |
| `agent.admin.local` | 0x0006 | `nv-stx-agent` | `node` | `AF_UNIX` stream, HTTP/1.1, `/run/nv-stx/agent/admin.sock`, owner `nvstx-agent`, mode 0600 (SEAM-19 §3.9, §3.21) | Core enabled | Only `POST /local/v1/development/enable` and `/disable`, `POST /local/v1/core/update` (#1473, §3.15 "Local start") and `POST /local/v1/trust/reprovision` (#1249, S6-R27), each accepted only when `SO_PEERCRED.uid == 0` (the last two also only with the agent in the initial pid namespace) (SEAM-19 §3.21, OD-DEP-13; SEAM-12 0x0006) [ARCH] local-only rule (ADMIN §9.5 L332); [PROPOSED] socket |
| `agent.recovery.local` | 0x0003 | `nv-stx-agent` | `node` (recovery audience) | `AF_UNIX` stream, HTTP/1.1, `/run/nv-stx/agent/recovery.sock`, `nvstx-agent:nvstx-recovery` 0660 (SEAM-19 §3.9); group membership authenticates nothing, a recovery session is required | Core enabled | Only the `Recovery` route class (§3.19), authenticated by the recovery identity [ARCH] authenticated local transport (ADMIN §9.4 L320) |
| `console-channel` | none (outbound; SEAM-12 §3.5 egress) | `nv-stx-agent` (client side of a card-initiated connection) | `node` (requests arrive from the bound console) | mTLS outbound from the card, framing SEAM-23 | Console binding exists and channel explicitly enabled [ARCH] (ADMIN §1.1 L29; ADMIN §1.2 L54) | Node routes whose `channel_group` is in the binding's effective set (§3.17.4); `dev.*` card operations in development mode (§3.18) |
| `console.api` | 0x0050 | `nv-stx-console` | `console` | HTTPS | Console deployed | Console routes (SEAM-23); `/dev/v1` in PDK role (§3.18.5) |
| `lb.readiness` | 0x0012 | `nv-stx-lb` | none (status only) | TCP, TLS 1.3 mTLS (SEAM-12) | lb role assigned | Minimal per-pool readiness for HAProxy [ARCH] (MVP §12 L858) |

Authority selection rules:

1. [PROPOSED] The listener that accepted the request fixes `authority_scope`; no request header, path
   segment, query parameter or body field can select or change it. [ARCH] basis: an arbitrary route ID,
   tenant header or field cannot confer the super administrator role (ADMIN §2 L85) and administrative scope
   never follows an unverified route/header (MVP §15 L1045).
2. [PROPOSED] Every access token carries exactly one audience, whose text form maps one-to-one onto the
   SEAM-14 §3.7 `Audience` variant: `nv-stx-mgmt:node:<node_id>` (`NodeMgmt`), `nv-stx-mgmt:cluster:<cluster_id>`
   (`ClusterMgmt`), `nv-stx-mgmt:console:<console_id>` (`ConsoleMgmt`, issued only by `nv-stx-console` on its own
   API, SEAM-23 §3.22) or `nv-stx-recovery:node:<node_id>` (`Recovery`). No route of this seam issues a token with
   SEAM-14's `Audience::Dev`: development authority on a card is carried only by `DevBinding`
   over the console channel (§3.18.4; `DebugGrant` is retired by operator ruling q78 (9 November 2026); never reused), and SEAM-14 is asked to retire that variant (shared decision OD-AUZ-18).
   (0.16) Two refusals come before any handler runs, and they are kept apart [PROPOSED]:
   - A request for a route that the accepting endpoint's authority does not serve is refused with kind
     `misdirected` (`MGT_AUTHORITY_MISMATCH`, 421). An example is a cluster-only route on the node listener.
   - A token whose audience does not equal the accepting endpoint's authority is not a credential at that endpoint.
     It is refused with kind `unauthenticated` (SEAM-14 `AUZ_TOKEN_INVALID`, 401), exactly as an unknown token is,
     so the answer does not reveal that the token is valid elsewhere (SEAM-14 §3.7).
   [ARCH] basis: node-maintenance sessions have a distinct issuer/audience and cannot become cluster/tenant
   sessions (ADMIN §3.1 L116).
3. [ARCH] A node's inventory is never presented as a complete cluster inventory, and an unavailable cluster
   request is never reinterpreted as a successful local mutation (ADMIN §1.1 L34; CPD §1 L45; COV §3 L79).
   [PROPOSED] Operations exist on both endpoints with the same path (for example
   `/v1/system/plugin-installations`); the node endpoint answers with this card's local installations and
   `authority_scope=node`, and the cluster endpoint answers with cluster records and `authority_scope=cluster`.
4. [PROPOSED] Whether `agent.mgmt` and `agent.mgmt.cluster` are separate ports or one port distinguished by TLS
   server name is OD-MGT-01; either way the endpoint, not the request, fixes the authority, and SEAM-12 assigns
   ports and names.
5. [ARCH] TLS/authentication and bounded pre-authentication queues apply even on a private management
   interface (MVP §3 L185); TLS 0-RTT early data is disabled on all management/control endpoints and
   application work runs only after the handshake completes (MVP §12 L868; CHECK L86).
6. [ARCH] No wildcard bind fallback and no automatic firewall changes (MVP §3 L185; ADMIN §1.2 L50). An
   unsupported network configuration reports an explicit actionable failure without modifying existing
   workloads (ADMIN §1.2 L50).
7. [ARCH] The default unenrolled empty core opens no outbound connection and produces no unsolicited
   external traffic (ADMIN §1.2 L54; ADMIN §1.3 L74; MVP §3 L200).

### 3.2 Route registry and dispatch inside `nv-stx-agent`

[ARCH] Plugin-specific listeners/handlers cannot replace the host's authentication, package-management or
recovery routes (ADMIN §1.1 L40). CP-023 and other admitted product handlers extend the common router
through bounded typed dispatch, not native loading into the recovery host (MKT §3 L74; CPD §1 L45). Tenant
installation never registers arbitrary server routes or listeners (ADMIN §9.6 L350; FPC §3 L48). Installing
a package never creates a new control plane (FPC §2 L36). Plugins provide declarative metadata and bounded
callbacks, not independent servers (MKT §9 L310).

[PROPOSED] Every route the host can serve is a row of one static, versioned registry compiled into
`nv-stx-mgmt-api` and published as `schemas/openapi/route-registry.v1.json`. A product package can only
*activate* rows reserved for its provider role; it cannot add rows. Adding a row is a seam change (§13).

```rust
// crates/nv-stx-mgmt-api/src/route.rs
pub const SEAM_VERSION: &str = "0.1";

/// Stable, append-only operation identifier, e.g. "system.plugin_installations.create".
/// Also the OpenAPI operationId and the coverage-manifest key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperationName(pub &'static str);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteClass {
    /// Served by the built-in host with zero plugins (§3.12). Never dispatchable, never overridable.
    Builtin,
    /// Served only on agent.mgmt.local to `node-root` (uid 0), except development enable/disable,
    /// which only agent.admin.local serves (§3.1, §3.10.4, §3.18.2).
    LocalOnly,
    /// Recovery surface (§3.19); independent identity.
    Recovery,
    /// Served by an admitted product handler for the given provider role; the host authenticates,
    /// binds authority/scope, enforces budgets and relays. Absent handler => feature_not_installed.
    ProductDispatch(ProviderRole),
    /// Reserved future family (FP-01..FP-04, confidential, marketplace). Always returns
    /// unsupported_feature until the owning stage ships (COV §6 L155).
    Reserved { stage: Stage },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderRole { ProductAdmin /* CP-023 */,
                        Authorization /* CP-018 in nv-stx-storage; SCC ProductDispatch, §3.2.1 */,
                        Metadata /* CP-019 in nv-stx-storage; SCC ProductDispatch */,
                        RackTelemetry /* CP-020 */, TelemetryExport /* CP-006 */,
                        S3Adapter /* CP-021 in nv-stx-lb; SCC ProductDispatch */,
                        Backup /* CP-005 */, KmsAdmin /* nv-stx-kms: member-local routes relayed over the KMS card's SCC;
                        cluster routes CP-023 → KMS card agent.mgmt → SCC (§3.21.3) */,
                        ServiceOperation /* FP-01, later */ }

#[derive(Clone, Copy, Debug)]
pub struct RouteSpec {
    pub operation: OperationName,
    pub method: http::Method,
    pub path_template: &'static str,          // full expanded path, e.g. "/v1/system/upgrades/{upgrade_id}/start"
    pub authorities: AuthoritySet,            // {node, cluster} subsets; recovery and local are separate classes
    pub class: RouteClass,
    pub action: ActionSelector,               // SEAM-14 permission action(s), grammar `<plane>:<Name>` (below)
    pub roles: &'static [&'static str],       // node roles the caller must hold, any one; empty = none (below)
    pub body: BodyKind,                       // None | Json{max_bytes} | ConfigPatch | Chunk{max_bytes}
    pub idempotency: IdempotencyRule,         // Required | Optional | NotApplicable
    pub revision: RevisionRule,               // IfMatchRequired | None
    pub async_kind: Option<OperationKind>,    // Some => returns 202 + operation
    pub feature: &'static str,                // stable feature ID, e.g. "API-B24" (coverage manifest)
    pub channel_delegable: bool,              // may a console binding invoke it over the channel (§3.17.4)
    pub channel_group: Option<ActionGroup>,   // SEAM-23 §3.5.3 group code; Some iff channel_delegable and the
                                              // action is Fixed (ByArtifactKind carries the group per kind)
    pub page_bounds: Option<PageBounds>,      // route-specific page_size bounds (§3.5); None = 1..=500
    pub dev_only: bool,                       // requires development mode + current-epoch grant (§3.18)
}

/// A SEAM-14 `ActionId` string (`<plane>:<Name>`, SEAM-14 §3.9). nv-stx-mgmt-api is L1 and cannot link the L2
/// crate nv-stx-auth (SEAM-01 §3.3), so the registry holds the string; `xtask codegen` checks the grammar and
/// writes every value into SEAM-14's `schemas/records/auz/actions.v1.json`, and the agent converts it to
/// `nv_stx_auth::ActionId` at L4, so the route registry and the action catalogue cannot drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ActionName(pub &'static str);

#[derive(Clone, Copy, Debug)]
pub enum ActionSelector {
    /// One action, always "mgmt:" + operation, e.g. "mgmt:system.upgrades.start" (generated, never hand-written).
    Fixed(ActionName),
    /// Body-discriminated: the upload reservation's immutable `artifact_kind` selects the action and, for
    /// channel-delegable routes, the SEAM-23 group; chunk, inspect, complete and abort of the same session
    /// inherit the session's kind (§3.14.2). Published as one `x-nv-stx-action`/`x-nv-stx-channel-group` entry per kind.
    ByArtifactKind(&'static [(ArtifactKind, ActionName, Option<ActionGroup>)]), // one row per SEAM-19 kind
}

pub static ROUTES: &[RouteSpec] = &[ /* generated from schemas/openapi/route-registry.v1.json */ ];
```

[PROPOSED] `RouteSpec.roles` as built (#1370 and #1377, S0.7 WP-M0-07 task 7; `crates/nv-stx-mgmt-api/src/route.rs`,
`services/nv-stx-agent/src/mgmt/session.rs`):
- **The column.** `roles` is the action/resource matrix's role column: the SEAM-14 node roles a caller must hold, any
  one of them. Empty means no role beyond the route's own rule (any verified session, the login entry point or the
  local root peer). The claim's restricted host-maintenance session never satisfies a role. `GET /v1/openapi` publishes
  it per operation as `x-nv-stx-roles`.
- **Reserved rows.** A `Reserved` row has no handler, so the router applies its `roles` column before the planned 501:
  a caller without the role gets 403 `AUZ_DENIED` and learns nothing of the family. Exactly `node.admin` is the
  host's node-admin check, and any other role is refused (fail closed). The registry generator admits only
  `node.admin`, each role once (`tools/xtask/src/route_registry.rs` `NODE_ROLES`).
  `system.upgrades.list` (`GET /v1/system/upgrades`, Reserved until M1, roles `["node.admin"]`) lists 403 among its
  problems (401, 403, 501, 503).

```rust
```

[PROPOSED] Operation-name spelling: lowercase segments joined by `.`. A hyphenated path segment is written with
underscores (`plugin-installations` → `system.plugin_installations.*`, `backup-policies` →
`namespaces.backup_policies.*`). Path parameters never appear. The last segment is the verb: `list`, `get`, `create`,
`update`, `delete`, or an action sub-route's own name such as `start` or `fence_evidence`. No operation name contains
a hyphen, so no `mgmt:` `ActionId` does either (SEAM-14 §3.9, OD-AUZ-09). The row in `route-registry.v1.json` is
final; consumer seams quote the generated IDs and never define a `mgmt:` ID that has no registry row.

(0.16) [PROPOSED] **MGT operation codes.** These fill field 10 `action` of every `mgt.*` audit event (SEAM-18 §3.5;
requested by SEAM-18 0.10 §13).
- **Assignment.** Every registry row carries a `u32` `audit_code`. It is assigned when the row is added, never
  reused or renumbered, and never 0 (proto3 cannot tell 0 from absent; SEAM-18 §3.5 "Presence").
- **`unrouted`.** Code 1 is reserved for `unrouted`: a request that matched no compiled row, recorded by
  `mgt.local_only.refused` (§3.10.4).
- **The name.** An event's `details.operation_name` is the row's operation name, and `route_registry_version` is
  the registry's version.
- **The `/local/v1/` spelling.** Operation names keep the `local.` prefix, so they never collide with a `/v1/` route
  of the same path.
- **Delivery.** The codes are published in `route-registry.v1.json` as `audit_code`. S4c-2 adds
  `RouteSpec.audit_code` with the compiled registry.

  | `audit_code` | Operation | Route |
  |---|---|---|
  | 1 | `unrouted` | none: no compiled row matched |
  | 2 | `local.node.claim` | `POST /local/v1/node/claim` (§3.10.5) |
  | 3 | `local.node.claim_info` | `POST /local/v1/node/claim-info` (§3.10.5) |
  | 4 | `package.upload` | `POST /v1/system/plugin-packages/uploads` and its session routes (chunks, `complete`, `DELETE` of a session; §3.14.2): the `action` of the J1 `ext.package.verified` / `ext.package.rejected` / `ext.package.upload_aborted` records (SEAM-18 kinds 0x00080001-0x00080003, SEAM-16) |
  | 5 | `local.development.enable` | `POST /local/v1/development/enable` (agent.admin.local; in code since #1027) |
  | 6 | `local.development.disable` | `POST /local/v1/development/disable` (agent.admin.local) |
  | 7 | retired, never assigned | none |
  | 8 | `auth.sessions.create` | `POST /v1/auth/sessions` |
  | 9 | `auth.sessions.delete_current` | `DELETE /v1/auth/sessions/current` |
  | 10 | `system.console_bindings.create` | `POST /v1/system/console-bindings` (#1103) |
  | 11 | `system.trust.update` | `PUT /v1/system/trust` (#1230) |
  | 12 | `local.trust.reprovision` | `POST /local/v1/trust/reprovision` (agent.admin.local; #1249) |
  | 13 | `system.console_bindings.revoke` | console (C1, nv-stx4) |
  | 14 | `system.console_bindings.delete` | console |
  | 15 | `console.enrollment_grants.create` | console |
  | 16 | `console.enrollment_grants.revoke` | console |
  | 17 | `console.enrollment_grants.redeem` | console (consumed and mismatch) |
  | 18 | `system.console_bindings.update_delegation` | console |
  | 19 | `auth.sessions.expire` | none: a session's expiry (sweep or first refused use) |
  | 20 | `me.login_credentials.change` | `POST /v1/me/login-credentials` |
  | 21 | `system.registered_devices.desired_state.update` | `PUT /v1/system/registered-devices/{device_id}/desired-state` |
  | 22 | `core.enable` | none: the offline `nv-stxctl core enable` (SEAM-19), no API route |
  | 23 | `dev.sessions.start` | `POST /dev/v1/sessions/{ds}/start` (PDK console; `con.dev_session.started`; #1303 via combined B 6685fa674) |
  | 24 | `dev.sessions.invalidate` | none: the PDK console's epoch fence on a card's HELLO (`con.dev_session.invalidated`, system actor; #1303) |

  [PROPOSED] (SEAM-17 owner ruling, lane nv-stx3, 8 November 2026; the full register) Codes 13-21 are assigned to
  in-flight PRs; whoever merges second renumbers and updates this row. Codes are append-only and never reused.
  Finding: main's `core_audit.rs` writes `ACTION_CORE_ENABLE = 1` for `dep.core.enabled`, which collides with 1
  `unrouted`; core.enable takes 22, and the one-line code change (with a test that pins the action) is owed by lane
  nv-stx3. Records already journalled keep their bytes, and a reader tells them apart by kind (`dep.core.enabled`
  against `mgt.local_only.refused`).

  Later rows take the next free code in the order they are added (§13). The other `LocalOnly` routes (`GET
  /local/v1/development`, `POST /local/v1/audit/external-evidence`, `POST /local/v1/recovery/policy`) get theirs
  when their operation names are written. Until then they are not compiled rows, and S4c-2 serves none of them.

  [PROPOSED] (#1321, lane nv-stx3) The finding above is closed: code 22 `core.enable` is the `action` of the
  `dep.core.enabled` event as built (it was 1, which is `unrouted`; `ACTION_CORE_ENABLE`,
  `services/nv-stx-agent/src/mgmt/core_audit.rs`, with a test that pins it). The next free code is 25.

  [PROPOSED] (SEAM-17 owner rulings, lane nv-stx3, 9-10 November 2026; as built on main) **The register past 24.**
  These are the codes main's code writes in field 10 `action` (constants cited; the four agent rows are also
  `audit_code`s in `route-registry.v1.json`):

  | `audit_code` | Operation | Route |
  |---|---|---|
  | 25 | `system.plugin_installations.create` | `POST /v1/system/plugin-installations` (agent; `mgmt/installations.rs` `ACTION_PLUGIN_INSTALLATION`). See the note below the table |
  | 25 | `console.administrators.role_change` | console: `POST /v1/system/console-administrators` with a role and `PATCH …/{principal_id}` (`con.admin.role_changed` 0x000B000E; console `api/audit.rs` `ACTION_ADMINISTRATORS_ROLE_CHANGE`) |
  | 28 | `console.trust.update` | console: `PUT /v1/system/trust`, the console's own trust policy in its store (interim string kind `con.trust.changed` on the `0xC00C` path; `api/trust.rs` `AUDIT_TRUST_CHANGED_ACTION`) |
  | 29 | `console.device_groups.change` | console: `/v1/system/device-groups` create, rename and delete (`con.device_group.changed` 0x000B0012; `api/groups.rs`) |
  | 34 | `console.package_sources.change` | console: `/v1/system/package-sources` create, update and delete (`con.source.changed` 0x000B0013; `api/sources.rs`) |
  | 36 | `console.package_cache.evict` | console: `DELETE /v1/system/package-cache/{digest}` (interim `con.package.evicted` on the `0xC00C` path; `api/cache_evict.rs`) |
  | 37 | the console's package import (operation name owed) | console: an import under `/v1/system/plugin-packages` that reached the dial step (interim `con.package.imported` on the `0xC00C` path; `api/import.rs` `AUDIT_PACKAGE_IMPORTED_ACTION`) |
  | 38 | `local.recovery.policy.update` | `POST /local/v1/recovery/policy` (agent.mgmt.local; `mgmt/claim_audit.rs`) |
  | 39 | `system.accounts.create` | `POST /v1/system/accounts` (`mgt.account.created`; `mgmt/accounts.rs`) |
  | 40 | `system.accounts.disable` | `POST /v1/system/accounts/{principal_id}/disable` (`mgt.account.disabled`; `mgmt/accounts.rs`) |
  | 55 | `recovery.sessions.create` | `POST /v1/recovery/sessions` (`recovery/login.rs` `ACTION_RECOVERY_SESSION_CREATE`) |
  | 56 | `system.device_authorizations.create` | console: `POST /v1/system/device-authorizations` (anonymous; only a create the pre-authentication budget admitted) |
  | 57 | `system.device_authorizations.approve` | console: `POST /v1/system/device-authorizations/{dz}/approve` |
  | 58 | `system.device_authorizations.deny` | console: `POST /v1/system/device-authorizations/{dz}/deny` |
  | 59 | `system.device_authorizations.redeem` | console: `POST /v1/system/device-authorizations/{dz}/redeem` (anonymous) |
  | 60 | `system.registered_devices.update` | console: `PATCH /v1/system/registered-devices/{device_id}` |
  | 61 | `system.deployment_jobs.create` | console: `POST /v1/system/deployment-jobs` |
  | 62 | `dev.sessions.create` | PDK console: `POST /dev/v1/sessions` |
  | 63 | `dev.sessions.stop` | `POST /dev/v1/sessions/{ds}/stop` |
  | 64 | `dev.sessions.os_actions.create` | `POST /dev/v1/sessions/{ds}/os-actions` |
  | 65 | `dev.sessions.builds.create` | `POST /dev/v1/sessions/{ds}/builds` |
  | 66 | `dev.sessions.builds.cancel` | `POST /dev/v1/sessions/{ds}/builds/{seq}/cancel` |
  | 67 | `dev.sessions.artifacts.create` | `POST /dev/v1/sessions/{ds}/artifacts` |
  | 68 | `dev.sessions.bundles.create` | `POST /dev/v1/sessions/{ds}/bundles` |
  | 69 | `dev.sessions.core_bootstraps.create` | `POST /dev/v1/sessions/{ds}/core-bootstraps` |
  | 70 | `console.store.recover` | none: the console store's recovery after a reboot under an earlier boot's poison marker (`con.store.recovered`), system-originated like 19 and 22 |

  Codes 56-70 name console write routes that had no registered operation name, so the names were assigned, not
  copied. They are path-derived in the style of 21 and 23, and a route nested under `/dev/v1/sessions/{ds}/` keeps
  `sessions` in its name. They were ruled as 40-54 on 9 November 2026 and renumbered to 56-70 on 10 November before
  merge, because 39 and 40 went to `system.accounts.*` and 55 to `recovery.sessions.create` (console `api/audit.rs`
  `ACTION_DEVICE_AUTHORIZATIONS_CREATE` ff.). Code 70 has no route: SEAM-18's codec refuses `action` 0 except on a
  `.denied` kind with `action_zero = "pre-parse-denial"`, so a system-originated event takes a code with route `none`.
  The SEAM-18 kinds these codes go with are SEAM-18 §3.6's console C1 rows.

  A code the console shares with the card registry names the same operation. The console's `PUT /v1/system/trust`
  (28) changes the console's own trust policy in its store, and the card's (11, `system.trust.update`) changes the
  card's journal: they are two operations with two codes.

  Finding (main as built): 25 is written by both the agent's `system.plugin_installations.create` and the console's
  `console.administrators.role_change`. Records of the two are told apart by kind (`ext.installation.*`
  0x00080004-0x00080006 against `con.admin.role_changed`). The owner ruling of 10 November 2026 keeps 25 for the
  console and moves `system.plugin_installations.create` to 73; that move is not on main yet, and its row lands with
  the code. No code on main writes 26, 27, 30-33, 35 or 41-54. Codes from 71 up are assigned to open PRs (lanes
  nv-stx3 and nv-stx4) and land here when their code merges.

  [PROPOSED] (#1908 103face8e, S2.2 tasks 5b, 5c and 5d-a; #1909 4259febd2, the revoke; lane nv-stx4 and nv-stx6,
  nv-stx3's rulings as owner) **The installation codes as built.** Each is the `audit_code` of its
  `route-registry.v1.json` row and the `action` the agent writes (`mgmt/installations.rs` `ACTION_PLUGIN_INSTALLATION_*`,
  `mgmt/package/staged_remove.rs` `ACTION_STAGED_DELETE`):

  | `audit_code` | Operation | Route |
  |---|---|---|
  | 74 | `system.plugin_installations.update` | `PATCH /v1/system/plugin-installations/{installation_id}` (`ext.installation.disabled` / `ext.installation.enabled`) |
  | 75 | `system.plugin_packages.staged.delete` | `DELETE /v1/system/plugin-packages/staged/{artifact_digest}` (`ext.package.staged_removed`) |
  | 76 | `system.plugin_installations.delete` | `DELETE /v1/system/plugin-installations/{installation_id}` (`ext.installation.removed`) |
  | 77 | `system.plugin_installations.revoke` | `POST /v1/system/plugin-installations/{installation_id}/revoke` (`ext.installation.revoked`) |

  `system.plugin_installations.get` (`GET …/{installation_id}`) is a read and has no `audit_code`.

  [PROPOSED] (#2045 e63fb825a and #2128, lanes nv-stx3 and nv-stx4, nv-stx3's rulings as owner; as built on main)
  **Service upgrades and development-session resets.**

  | `audit_code` | Operation | Route |
  |---|---|---|
  | 85 | `system.service_upgrades.create` | `POST /v1/system/service-upgrades` (`dep.upgrade.planned`; agent `mgmt/package/service_upgrades.rs`; registry row in `generated/routes.rs`) |
  | 86 | `system.service_upgrades.start` | `POST /v1/system/service-upgrades/{upgrade_id}/start` (`dep.upgrade.started`) |
  | 89 | `dev.sessions.reset` | PDK console: `POST /dev/v1/sessions/{ds}/reset` (`con.dev_session.operation` op 10; console `api/audit.rs` `ACTION_DEV_SESSIONS_RESET`) |
  | 90 | `dev.sessions.reseed` | PDK console: `POST /dev/v1/sessions/{ds}/reseed` (`con.dev_session.operation` op 11; `ACTION_DEV_SESSIONS_RESEED`) |

  The service-upgrade view (`GET …/{upgrade_id}`) is a read and has no `audit_code`. The list and `/cancel` rows are
  reserved (`ERR_FEATURE_PLANNED`) and have none either.

Reserved prefixes [PROPOSED]: `/v1/auth/`, `/v1/me`, `/v1/recovery`, `/v1/openapi.json`, `/v1/capabilities`,
`/v1/health`, `/v1/readiness`, `/v1/operations`, `/v1/system/plugin-packages`, `/v1/system/plugin-installations`,
`/v1/system/upgrades`, `/v1/system/enrollment-claims`, `/v1/system/console-bindings`, `/local/v1/` are
`Builtin`, `LocalOnly` or `Recovery` and can never be `ProductDispatch`. Route matching is exact on the
template; the literal `uploads` segment is matched before `{package_id}` [ARCH] (ADMIN §5.2 L200).

[ARCH] The routes and operations in ADMIN are themselves proposals to implement and freeze in the API
specification during M0; ADMIN is normative for administrative scope, resource limits, billing and API
conventions (ADMIN §1 L13), and wins management route and schema conflicts with MKT (MKT intro L5; CPD intro
L5). Route names that this document tags [ARCH] are therefore architecture-stated proposals that the M0 freeze
of `route-registry.v1.json` makes binding; names tagged [PROPOSED] are this seam's additions. The writer-lock
route and header names in particular are stated by the architecture as proposed nv-stx extensions, not AWS or
Cloudian names (MVP §7 L564; OD-MGT-34).

#### 3.2.1 Product dispatch message

[PROPOSED] Product dispatch is contract family `nv-stx.mgmt-handler.v1`. To a handler that runs as a provider process
(CP-023, CP-005, CP-006, CP-020, authentication providers) it is carried as `nvpv/1` `DISPATCH`/`DISPATCH_RESULT`
frames (SEAM-16 §3.19.5) on the provider unit's socket (SEAM-16 OD-EXT-27): `providers/<cp>/nvpv.sock` (SEAM-12
0x0062) for a provider the agent hosts, such as CP-023, and `provider-mgmt/<cp>/mgmt.sock` (SEAM-12 0x0063) for a
handler hosted by nv-stx-lb or nv-stx-storage (§3.20). To a handler statically linked into a data service (CP-018 and
CP-019 in nv-stx-storage, CP-021 in nv-stx-lb; SEAM-01 §3.6) it is carried by the SCC pair defined at the end of this
section. `DispatchRequest`/`DispatchResponse` in `schemas/rpc/mgmt/v1/dispatch.proto` are the family's bodies on both
transports. A body travels whole in its `DISPATCH`/`DISPATCH_RESULT` frame up to the `nvpv/1` session `max_body`
negotiated in `HELLO_ACK` (default 256 KiB, SEAM-16 §3.19.5). A larger body, up to the family `body_bound` of
`nv-stx.mgmt-handler.v1` (1 MiB request, the §3.3 default route bound, and 4 MiB response, the cap below; SEAM-16
§3.19.2), is sent with flag `BODY_FOLLOWS` set, an empty `body` and `body_total` in the dispatch header, followed by
`nvpv/1` `0x13 DATA` frames of at most `max_body` bytes. Each frame consumes one frame of the stream's `CREDIT`
window, and the last carries `END_STREAM` (SEAM-16 §3.19.5; CT-EXT-78; OD-MGT-29 closed (d)). A `body_total` above
`body_bound` is answered with kind `limit_exceeded` (`ERR_LIMIT_EXCEEDED`) and the stream is cancelled before any
credit is granted; a byte count different from `body_total` at `END_STREAM` is a `protocol_violation`.
`max_control_body` belongs to the worker channel `nvwk/1` (SEAM-16 §3.12), which product dispatch does not use. The
codec is `nv-stx-extension-api::provider_channel`; `nv-stx-agent` links `nv-stx-extension-api`, not `nv-stx-rpc`
(OD-MGT-02, OD-MGT-29 resolved). One request is one `DISPATCH` exchange. The host never forwards the client's bearer
token, cookies or TLS state to the handler; it forwards a typed, already authenticated context.

```rust
// crates/nv-stx-mgmt-api/src/dispatch.rs (protobuf-generated types; field numbers in the .proto)
pub struct DispatchRequest {
    pub request_id: RequestId,                // SEAM-02 kind 0x0016
    pub operation: String,                    // OperationName, must belong to the handler's ProviderRole
    pub authority: AuthorityScope,            // Cluster(cluster_id) for product routes
    pub principal: PrincipalContext,          // SEAM-14; derived by the broker, never from the request body
    pub target_chain: Vec<ScopeRef>,          // parsed path IDs, e.g. [Tenant(tn_..), Namespace(ns_..)]
    pub path_params: Vec<(String, String)>,
    pub query: Vec<(String, String)>,         // already length-bounded
    pub if_match: Option<u64>,                // parsed revision
    pub idempotency: Option<IdempotencyBinding>, // §3.6
    pub body: Vec<u8>,                        // JSON bytes, <= RouteSpec max
    pub deadline_unix_ms: u64,
    pub trace: TraceContext,                  // SEAM-18
    pub development_epoch: DevelopmentEpoch,  // SEAM-02; §3.18; previews/deferred applies bind it (PCFG §3 L58)
}

pub struct DispatchResponse {
    pub status: u16,                          // 200, 201, 202, 204 or a problem status
    pub body: Vec<u8>,                        // JSON resource / page / problem document
    pub etag_revision: Option<u64>,
    pub location: Option<String>,             // must be under the same authority prefix
    pub operation_id: Option<OperationId>,
    pub audit_ref: Option<AuditRef>,          // required for any committed mutation (INV-MGT-12)
    pub warnings: Vec<Warning>,               // §3.9
}
```

Host-side checks on every dispatch [PROPOSED]: operation belongs to the handler's admitted role; response
size ≤ 4 MiB (pages) or the route's declared bound; `location` stays under the request's authority; a 2xx
mutation carries `audit_ref`; problem documents carry an `ErrorKind` `code` and a registered `detail_code`
(§3.8); deadline enforced (default 30 s, then `provider_unavailable` and the host records the outcome as
unknown for idempotent replay). A handler
crash fails the in-flight request with `provider_unavailable` and leaves every built-in route serving [ARCH]
(ADMIN §1.1 L44; COV §3 L83).

**Dispatch to handlers statically linked into data services.** [ARCH] Product handlers extend the router through
bounded typed dispatch across the host process boundary (CPD §1 L45; MKT §3 L74), and the host does not depend on
CP-018, CP-019 or CP-021 (ADMIN §1.1 L21). [PROPOSED] CP-018 and CP-019 are linked into nv-stx-storage and CP-021 into
nv-stx-lb (SEAM-01 §3.6), so none of them has a provider unit, an `nvpv/1` socket or a listener of its own. The agent
reaches them over the SCC of the local role service (§3.21.1; socket, peer check, instance token and packetization are
SEAM-19 §3.7's). It never uses `nvpv/1`, `nvrpc/1` (OD-MGT-02) or `storage.broker.local` for this.
`storage.broker.local` (SEAM-12 0x0026) carries only typed `InfraCatalog`/`AdminDomain` calls and metadata health,
never a `DispatchRequest`.

| `ProviderRole` | Handler | Transport |
|---|---|---|
| `ProductAdmin`, `TelemetryExport`, `RackTelemetry`, `Backup` | CP-023, CP-006, CP-020, CP-005 provider processes | `nvpv/1` `DISPATCH`/`DISPATCH_RESULT` (above). A provider hosted by a data service uses its second session with the agent (§3.20) |
| `Authorization` (wire `authorization`), `Metadata` (wire `metadata`) | CP-018, CP-019 in the local nv-stx-storage | SCC `ProductDispatch`/`ProductDispatchResult` |
| `S3Adapter` (wire `s3_adapter`) | CP-021 in the local nv-stx-lb | SCC `ProductDispatch`/`ProductDispatchResult` |
| `KmsAdmin` | CP-022 inside nv-stx-kms | SCC `KmsAdmin`/`KmsAdminResult` (§3.21.3), unchanged |
| `ServiceOperation` | FP-01 (later) | Decided with FP-01 |

Rules [PROPOSED]:

1. `ProductDispatch { request_id, role, part, last, fragment }` (agent → role) and
   `ProductDispatchResult { request_id, part, last, fragment }` (role → agent) carry the unchanged protobuf encoding
   of `DispatchRequest` and `DispatchResponse`, the same bytes `nvpv/1` carries. The sender splits the encoding into
   consecutive `fragment`s, numbered from `part` 0, so that each message fits one SCC packet (≤ 64 KiB, SEAM-19 §3.7).
   The receiver concatenates the parts in order and decodes only after `last`, as for SEAM-26 `AdviceSetUpdate`.
   `request_id` (SEAM-02 `RequestId`) equals `DispatchRequest.request_id`. `role` is the `ProviderRole` wire name.
2. The encoded total is bounded by the route's request bound (default 1 MiB, §3.3) or the 4 MiB response cap above,
   each plus 64 KiB for the non-body fields. Each of the following fails only that dispatch, with kind
   `limit_exceeded` or `protocol_violation`: a total above the bound; a missing, repeated or out-of-order `part`; a
   part for an unknown or closed `request_id`. The SCC session and other dispatches continue.
3. Dispatches interleave on one SCC session by `request_id`. The host keeps at most 32 open dispatches per role
   session and answers further requests `provider_unavailable`. The deadline and the host-side checks above apply
   unchanged. Parts that arrive after the deadline are discarded, and the outcome is recorded as unknown for
   idempotent replay.
4. A role advertises a handler in `HelloAck.capabilities` as `mgmt-handler.v1:<role>` only while that handler is
   linked and configured. nv-stx-storage advertises `authorization` and `metadata`. nv-stx-lb advertises `s3_adapter`
   only, never `authorization`, although it links CP-018. The agent dispatches a role only to a local session that
   advertised it. A handler installed in the cluster but not advertised by a local role session answers
   `provider_unavailable`, and one installed nowhere answers `feature_not_installed` (§6). Reaching such a handler on
   another card is OD-MGT-19; until that is decided, this dispatch is card-local.
5. SEAM-14's cluster-authority evaluation uses this pair with `role = authorization` and the host-internal operation
   `internal.auz.evaluate`. That evaluation is `handle` step 4 (`effective_permission`, `may_grant`) and the minting
   of the cluster-op `KmsAdminAssertion` (SEAM-14 §3.20, §3.20.1). `internal.auz.evaluate` is not a route: it has no
   `RouteSpec`, OpenAPI operation, coverage-manifest entry or SEAM-14 action. Only the host's broker sends it, and the
   host never accepts it as a client operation. Its request and result bodies are SEAM-14's
   (`schemas/rpc/auz/authz-decision.v1.json`).

[PROPOSED] (#1192, lane nv-stx3) **Registry format v1:**

- `{schema, registry_version, routes}` at the top level, plus `path_params`;
- per row, `audit_code` and a documentation-only `openapi` block;
- `request_schema` and `response_schema`;
- `components.v1.json`, which also holds `info` and `servers`.

[PROPOSED] (#1192, lane nv-stx3) **Two operationId renames** to §3.2's spelling (above).

[PROPOSED] (#1192, lane nv-stx3) **Uploads use `Fixed` actions**, because the code selects nothing by `artifact_kind`. `ByArtifactKind`, `Recovery`, `ProductDispatch` and `ConfigPatch` stay out until a row needs them.

[PROPOSED] (#1192, lane nv-stx3) **Channel delegation:** channel_delegable is false on every row until the channel delegation slice.

[PROPOSED] (#1192, lane nv-stx3) **Reserved rows** document 501 `ERR_FEATURE_PLANNED`.

[PROPOSED] (#1192, lane nv-stx3) **The review's MED-1, LOW-1 and LOW-2:** the matching rule, async 202 with no operation, and the optional audit_code.

[PROPOSED] (#1193, lane nv-stx3) **§3.2:** the router matches the path without its query; the two behaviour changes above.

### 3.3 Common HTTP conventions

| Aspect | Rule | Tag |
|---|---|---|
| Versioning | All routes under `/v1`; a breaking change creates `/v2` routes alongside `/v1` (§5) | [ARCH] versioned API (ADMIN §1 L11); [PROPOSED] mechanism |
| Encoding | `application/json; charset=utf-8`; problem responses `application/problem+json` (RFC 9457 shape, §3.8); chunk uploads `application/octet-stream` | [ARCH] HTTPS/JSON (ADMIN §1 L11); [PROPOSED] media types |
| Numbers | JSON numbers are parsed and re-emitted as exact tokens; never round-tripped through `f64` in host, CLI or SDK | [ARCH] exact decimal handling (MVP §15 L1059; PCFG §2 L48) |
| Request body bound | Default 1 MiB per JSON request; `PATCH .../config` 256 KiB; upload chunk 8 MiB (§3.27) | [PROPOSED] |
| Required headers | `Authorization: Bearer <token>` (except §3.10 pre-auth routes); `If-Match` on mutations of existing resources; `Idempotency-Key` on create/action/job POSTs | [ARCH] (ADMIN §3 L100); [PROPOSED] header names |
| Response headers | `ETag: "r<revision>"`, `nv-stx-request-id`, `Location` for 201/202, `Retry-After` for 429/503, `Idempotent-Replayed: true` on an idempotent replay (SEAM-20 §3.16; on SEAM-23's channel header allowlist), `nv-stx-authority: node:<node_id>` or `cluster:<cluster_id>` (informational echo, never input) | [PROPOSED] |
| Methods | `GET` collections/details; `POST` creation and declared actions (`.../{id}/start`, `/cancel`, `/revoke`); `PATCH` versioned configuration/desired-state changes; `DELETE` authorised removal where defined | [ARCH] (MKT §9 L298; ADMIN §5 L172) |
| Status fields | Never writable by PATCH; state transitions use explicit action endpoints | [ARCH] (ADMIN §4 L134) |
| Exact verbs | OpenAPI enumerates exact verbs and grants per route; no universal CRUD inferred | [ARCH] (ADMIN §4 L134; COV §6 L157) |
| Object keys | Never in URL paths; `POST N/objects/resolve` returns an opaque `object_ref` | [ARCH] (ADMIN §9.1 L271; COV §1 L27) |
| Full paths | Suffix routes belong to their parent path; specs and SDKs publish complete paths | [ARCH] (ADMIN §4 L154) |
| Cookies | Card endpoints issue and accept no cookies; non-browser clients use `Authorization: Bearer`. Browser streams use "an authenticated same-origin session or authorized fetch stream, without credentials in URLs"; whether the cluster endpoint accepts a cookie-backed same-origin session for the later browser console, or the console origin proxies with bearer tokens, is OD-MGT-28 | [ARCH] for streams (MVP §16 L1157); [PROPOSED] no cookies on card endpoints |
| CORS | Not enabled on card endpoints; console telemetry origin checks are a separate API from S3 CORS | [ARCH] separation (AI-DATA-FACTORY-FEATURE-GAPS §3.18 L201); [PROPOSED] off on cards |

### 3.4 Resource model

[ARCH] Every resource has an immutable ID, parent IDs, revision/ETag, lifecycle state and timestamps;
names are aliases, not reusable authority; create/update schemas whitelist writable fields and server-owned
fields cannot be mass-assigned (ADMIN §3 L98; MKT §9 L281). Configuration resources report desired state
separately from effective state, observed generation and failure reason (ADMIN §3 L103; MVP §15 L1047).

```rust
// crates/nv-stx-mgmt-api/src/meta.rs
#[derive(Serialize, Deserialize)]
pub struct ResourceMeta {
    pub id: String,                       // SEAM-02 text form, e.g. "op_2f...", "in_9c..."; immutable
    pub kind: ResourceKind,               // "plugin_installation", "upload_session", ... (0.8: was &'static str)
    pub parents: Vec<ParentRef>,          // full chain, outermost first; empty for a root resource
    pub authority_scope: AuthorityScopeWire, // "node" | "cluster" | "console"
    pub authority_id: String,             // node_id / cluster_id / console_id
    pub revision: Revision,               // u64 >= 1, JSON decimal string; strictly increasing; ETag "r<revision>"
    pub lifecycle_state: String,          // resource-specific enum, documented per schema
    pub created_at: Rfc3339Millis,
    pub updated_at: Rfc3339Millis,
    pub display_name: Option<String>,     // alias only; never used for authorization (INV-MGT-08)
    pub links: Vec<Link>,                 // self, operations, config-schema, status ...
    pub permitted_actions: Vec<String>,   // caller-specific; informational, re-checked on use
}

pub struct ResourceKind(String);          // ^[a-z][a-z0-9_]{0,63}$
pub struct ParentRef { pub kind: ResourceKind, pub id: String }
pub enum AuthorityScopeWire { Node, Cluster, Console } // JSON "node" | "cluster" | "console"
pub struct Rfc3339Millis(String);         // exactly YYYY-MM-DDTHH:MM:SS.sssZ
pub struct Link { pub rel: String, pub href: String }
pub struct Revision(NonZeroU64);          // JSON "17"; ETag "r17"

/// Desired versus effective state for configurable resources (ADMIN §3 L103; PCFG §4 L95).
#[derive(Serialize, Deserialize)]
pub struct Convergence {
    pub desired_generation: u64,          // ConfigGeneration (SEAM-02) committed durably
    pub observed_generation: u64,         // highest generation any executor has acknowledged seeing
    pub effective_generation: u64,        // generation every required executor runs
    pub state: ConvergenceState,          // converged | rolling_out | failed | stale | not_applicable
    pub failure: Option<Problem>,
    pub executors: Vec<ExecutorStatus>,   // per worker/node: id, observed, effective, state, as_of, reason
}
```

The `ResourceMeta` member types (0.8). Before 0.8 the sketch left `ParentRef`, `AuthorityScopeWire`, `Rfc3339Millis`
and `Link` undefined, and its `kind: &'static str` could not be read back from JSON. `Problem` in `Convergence` is the
SEAM-20 §3.21 document model (§3.8), defined in `nv-stx-errors` and re-exported by `nv-stx-mgmt-api`.

| Type | Definition | Tag |
|---|---|---|
| `ResourceKind` | Newtype over `String` matching `^[a-z][a-z0-9_]{0,63}$` (for example `plugin_installation`, `upload_session`, `core_upgrade`). Any other value is refused on read and cannot be constructed. The type accepts kinds it does not know; each resource's schema fixes its own `kind` value | [PROPOSED] |
| `ParentRef` | `{ "kind": ResourceKind, "id": string }`. `id` is the parent's SEAM-02 text form. `parents` lists the full chain, outermost first, and is empty for a root resource | [PROPOSED] |
| `AuthorityScopeWire` | The JSON form of the SEAM-02 `AuthorityScope` variant (SEAM-02 §3.6): `"node"`, `"cluster"` or `"console"`. Any other value is refused, never mapped to a default. `authority_id` carries the scope's ID | [PROPOSED] |
| `Rfc3339Millis` | Newtype over `String`, exactly `YYYY-MM-DDTHH:MM:SS.sssZ`: UTC `Z` (never an offset), exactly three fraction digits, a real calendar date (leap years included), and hour, minute and second in range (no leap second `60`). Any other value is refused on read. Servers build it from Unix milliseconds with a pure civil-date conversion, with no clock read inside the type; the time source is the timestamp rule below | [PROPOSED] |
| `Link` | `{ "rel": string, "href": string }`. `rel` matches `^[a-z][a-z0-9-]{0,31}$`; the registered values are `self`, `parent`, `operations`, `status`, `config-schema` and `events`. `href` is an absolute path on the authority that served the resource: it starts with one `/` and has no scheme or host, no `//`, no `.` or `..` segment, no `\`, `?`, `#` or control character, and at most 2,048 bytes. A link never points at another authority (INV-MGT-03) | [PROPOSED] |
| `Revision` | `u64`, at least 1, strictly increasing per resource. In JSON it is a decimal string with no sign and no leading zeros, like every SEAM-02 generation (SEAM-02 §3.16 text forms; INV-DM-22). A JSON number is refused. The ETag is `"r<revision>"` (§3.3) | [PROPOSED] |

Response types tolerate unknown members on read, so an older client reads a newer server's additive members (§5
"Response schemas"). Servers never emit a member outside the resource's schema. [PROPOSED]

[PROPOSED] (#1321, lane nv-stx3) As built, the response views of `nv-stx-mgmt-api`'s `trust`, `ownership` and
`topology` modules ignore unknown members at every nesting level, and each view pins the members it emits
(`MEMBERS` consts). Request types keep `deny_unknown_fields`, and the trust `PUT` body is still parsed strictly by
`TrustPolicy::from_json`. The `FeatureStatus` (§3.11) and `NodeConfigView` (§3.22) decoders still refuse unknown
members.

Rules:

| Rule | Tag |
|---|---|
| Read-after-write returns committed desired state; convergence is observed through `/status`, operations and reliable events | [ARCH] (ADMIN §3 L103) |
| Clients show incomplete or failed rollout instead of reporting configuration effective prematurely | [ARCH] (ADMIN §3 L103) |
| Cluster-wide availability is never advertised from one successful node; per-executor generation and status are reported | [ARCH] (DIST §5 L134) |
| `unknown`, `stale`, `unsupported`, `unqualified` are distinct from `absent` and `healthy`; live state carries source, observation time and freshness | [ARCH] (ADMIN §9.7 L360) |
| Timestamps are RFC 3339 UTC with millisecond precision, stamped by the authority's time source (SEAM-06); on the fsp01 card the clock is unsynchronised after reboot, so every development record also carries the host-set time-quality flag from SEAM-06 | [PROPOSED] |
| IDs in bodies, filters, cursors and referenced destinations must resolve under the same authorised parent chain | [ARCH] (ADMIN §4 L154; COV §6 L157) |
| `ResourceMeta` is flattened into every resource object: its members sit at the top level of the resource's JSON, and a sketch's `meta.id` is Rust field access, not JSON nesting. A resource schema never declares a member whose name is a `ResourceMeta` member (`id`, `kind`, `parents`, `authority_scope`, `authority_id`, `revision`, `lifecycle_state`, `created_at`, `updated_at`, `display_name`, `links`, `permitted_actions`); a collision is a schema error | [PROPOSED] (nv-stx owner ruling Q1 of 2 November 2026, slice 3b) |

### 3.5 Lists, filters and cursors

[ARCH] Collections support bounded page size, opaque scope/query-bound cursors, deterministic ordering and
documented filters; every collection has list and single-resource GET; search, counts, facets, error details
and continuation tokens enforce the same scope as reads; a tenant caller cannot enumerate another tenant
through existence checks or guessed IDs (ADMIN §3 L99; MVP §15 L1047). Cursors are scope/principal/filter
bound with stable ordering and documented snapshot/expiry (MKT §9 L302).

| Parameter / field | Type | Default / bound | Tag |
|---|---|---|---|
| `page_size` | integer | default 100, maximum 500; larger values rejected with kind `validation_failed` (`MGT_FIELD_INVALID`), not clamped. Route-specific bounds declared in `RouteSpec.page_bounds` override the default: `POST /v1/search` uses SEAM-03 §3.11 `SearchQuery.page_size` 1..=1000; `/dev/v1` trace, log and event queries use the SEAM-18 bound (≤ 10,000 records per page), declared in the `/dev/v1` OpenAPI document | [PROPOSED] |
| `cursor` | string (ScopedToken kind 5, base64url) | absent on first page | [PROPOSED] |
| `order_by` | enum per collection | documented per collection; ties broken by immutable `id` | [PROPOSED] |
| filters | typed query parameters declared per collection | unknown filter → kind `validation_failed` | [PROPOSED] |
| response | `{"items":[...], "next_cursor": string\|null, "page_size": n, "as_of": ts}` | no `total` unless the collection declares `x-nv-stx-countable` and the count is scope-filtered | [PROPOSED] |

[PROPOSED] Cursor encoding: the SEAM-02 `ScopedToken` envelope with `token_kind = 5` (management cursor),
`authority_scope`/`authority_id` of the endpoint, `tenant_id`/`namespace_id`/`bucket_id` of the target parent
(all-zero for system- or node-scope collections), `scope_generation` = the caller's policy generation at issue
and `expires_at_ms` = issue + 1 h. Payload layout:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | `route_index` (u16, index into the route registry version named by the next field) |
| 2 | 2 | `registry_version` (u16) |
| 4 | 32 | `query_fingerprint` = SHA-256 over canonical `(operation, path params, sorted filters, order_by)` |
| 36 | 16 | `principal_digest` = first 16 bytes of SHA-256 over the `PrincipalId` bytes and session issuer |
| 52 | 8 | `snapshot_hint` (u64; collection-defined, e.g. journal sequence or MD read timestamp; 0 = none) |
| 60 | 2 | `resume_len` (u16, ≤ 1024) |
| 62 | n | `resume_key` (collection-defined last-seen sort key) |

Verification failures of any kind return kind `invalid_argument` with `detail_code` `MGT_INVALID_CURSOR` (400)
and no further detail [PROPOSED], consistent
with the SEAM-02 rule that token failures disclose nothing about foreign scopes. A cursor is not a grant:
each page re-evaluates authorization [ARCH] (MKT §9 L302).

### 3.6 Mutations: revisions, idempotency and durable acceptance

[ARCH] Mutations use `If-Match`/expected revision where a resource exists and idempotency keys for
create/action/job requests; idempotency records bind actor scope, target, operation and request body; a
repeated request recovers the same result while a changed body conflicts; persist the operation outcome and
audit/outbox transition before acknowledging durable acceptance (ADMIN §3 L100; MKT §9 L302; MVP §15 L1047).

[PROPOSED] Wire rules (the key format, binding digest, record and replay protocol are SEAM-20 §3.16; this
seam applies them to its routes):

| Rule | Detail |
|---|---|
| ETag | Strong, `"r<revision>"`, revision a decimal u64 |
| `If-Match` | Required on `PATCH`, `DELETE` and actions on existing resources; missing → 428 kind `precondition_required` (`ERR_PRECONDITION_REQUIRED`); mismatch → 412 kind `revision_conflict` (`ERR_REVISION_CONFLICT`) with the current revision in the problem document only if the caller may read the resource |
| `Idempotency-Key` | 16-128 bytes of `[A-Za-z0-9._~-]` (SEAM-20 §3.16); required on create/action/job POSTs (`RouteSpec.idempotency = Required`); missing → 400 kind `invalid_argument` (`ERR_IDEMPOTENCY_KEY_REQUIRED`); malformed → `ERR_IDEMPOTENCY_KEY_INVALID` |
| Binding | `IdempotencyBinding = (authority_scope, authority_id, principal_id, operation, canonical target path, key)`; the compared value is SEAM-20 §3.16 `binding_digest` (SHA-256 over `"nv-stx/idem/v1"` and the DM-CBE/1 tuple of authority scope and ID, actor scope, actor, operation, target, `If-Match`, pinned schema digest and the RFC 8785 JCS body digest; raw-byte digest for non-JSON bodies) |
| Replay | Same binding and same `binding_digest` → the stored status, body, ETag and `Location` are returned with header `Idempotent-Replayed: true`; a different `binding_digest` → 409 kind `idempotency_conflict` (`ERR_IDEMPOTENCY_KEY_REUSED`), nothing executed; concurrent first requests with the same key → exactly one atomic write wins and the loser re-reads and replays the winner's result (SEAM-20 §3.16), so there is no "in progress" response |
| Retention | Per SEAM-20 §3.16 and OD-ERR-06: default 24 h after the terminal outcome, configurable 1 h-7 d; configuring less than the client retry window is rejected; the operation record outlives its idempotency record |
| Storage | Node authority: `IdempotencyRecord`, SEAM-19 journal type `0x0042` (§3.13). Cluster authority: written in the same transaction as the mutation and its audit/outbox, and a transaction carries exactly one scope (SEAM-03 §3.3), so namespace-scoped mutations (`N/...`, `B/...`) write the namespace-domain `0x0B` `Idempotency` record (SEAM-03 §3.4.4) and tenant- or system-scoped mutations the administrative-domain `0x0B` `AdminIdempotency` record (SEAM-03 §3.4.6) |

Ordering (one mutation at node authority) [PROPOSED; ordering rule ARCH (ADMIN §3 L100)]:

```mermaid
sequenceDiagram
  participant C as Client
  participant R as Router
  participant A as Auth broker (SEAM-14)
  participant H as Handler
  participant J as Host journal
  C->>R: POST /v1/system/plugin-installations (Idempotency-Key, body)
  R->>A: validate token, audience = node:<node_id>, action permission
  A-->>R: PrincipalContext (policy generation g)
  R->>J: lookup IdempotencyRecord(binding)
  alt replay with same digest
    J-->>R: stored outcome
    R-->>C: stored status + Idempotent-Replayed: true
  else new
    R->>H: execute (revalidate authority at commit)
    H->>J: one SEAM-19 batch {mutation records, Operation, IdempotencyRecord, AuditRecord}; fdatasync
    J-->>H: durable at sequence s
    H-->>R: 201/202 + ETag + Location
    R-->>C: response
  end
```

If the journal append fails, nothing is acknowledged; read-only diagnosis stays available [ARCH] (ADMIN §1.1 L36;
MVP §3 L206). (0.15) Which error depends on whether the batch can have reached the file [PROPOSED] (SEAM-20
INV-ERR-13; nv-stx ruling, 4 November 2026):
- refused before the batch's first `write()` (state budget refused, journal `ReadOnly` or damaged, journal not
  openable): 503 kind `resource_exhausted` (`MGT_LOCAL_PERSIST_FAILED`, effect `none`);
- the `write()` or `fdatasync()` itself failed: the batch may or may not be durable, so the response is SEAM-20
  `ERR_OUTCOME_UNKNOWN` (kind `outcome_unknown`, effect `unknown`, retry `reconcile`) with a
  `ReconcileRef::Operation`, and the restart replay decides the outcome. The store stays refused until that replay.
- (0.16) **How the host tells these apart.** The host classifies by the source of the refusal, never by its text
  [PROPOSED]:
  - Only a refusal returned by the host-journal writer for this batch is `MGT_LOCAL_PERSIST_FAILED`: the journal
    `ReadOnly` or damaged, the state budget, the journal lock, or a batch the writer rejected before writing.
  - The writer's own failed `write()` or `fdatasync()` is `ERR_OUTCOME_UNKNOWN`.
  - A dependency that fails before the batch is built is never `MGT_LOCAL_PERSIST_FAILED`. Examples are the key
    store or the node realm read. It is rendered with the owner's code, such as SEAM-14 `AUZ_DEPENDENCY_UNAVAILABLE`
    (kind `dependency_unavailable`, 503), with effect `none`.
  - The audit share's reserve tier at the floor is `TEL_AUDIT_RESERVE_FULL` (SEAM-18 §3.9), checked before any side
    effect.

An administrator is never told a
committed action was rolled back because the client cancelled [ARCH] (ADMIN §3 L101).

### 3.7 Long-running operations

[ARCH] Long-running install, drain, revoke, quota reconciliation, export, upgrade or recovery work returns an
operation ID and `202 Accepted`; `GET /v1/operations/{operation_id}` exposes scoped progress, affected
resources, warnings, effective generation, errors and result links; list operations and request
cancellation only where supported; acceptance is not completion; an operation ID never grants access to
another scope (ADMIN §3 L101; MKT §9 L294; COV §6 L157).

```rust
// crates/nv-stx-mgmt-api/src/operation.rs
pub struct Operation {
    pub meta: ResourceMeta,                 // id: OperationId (SEAM-02 kind 0x0017, prefix "op")
    pub kind: OperationKind,
    pub state: OperationState,
    pub target: ResourceRef,                // the resource the operation acts on
    pub affected: Vec<ResourceRef>,
    pub initiated_by: PrincipalRef,         // redacted per caller visibility
    pub origin: Origin,                     // http_node | http_cluster | local_socket | console_channel | recovery
    pub idempotency_key: Option<String>,
    pub progress: Progress,                 // phase: String, completed: u64, total: Option<u64>, unit: Unit
    pub cancellable: bool,                  // false once an unsafe boundary is crossed
    pub unsafe_boundary: Option<String>,    // e.g. "core_replacement_started"
    pub effective_generation: Option<u64>,
    pub warnings: Vec<Warning>,
    pub error: Option<Problem>,
    pub result_links: Vec<Link>,
    pub development_epoch: DevelopmentEpoch, // SEAM-02; epoch at acceptance (§3.18)
    pub started_at: Option<Rfc3339Millis>, pub finished_at: Option<Rfc3339Millis>,
}

pub enum OperationKind { UploadComplete, Install, Configure, Enable, Disable, Revoke, Remove, Drain,
    CoreUpgrade, EnrollmentClaim, ConsoleBindingRenew, ConsoleBindingRevoke, ServiceAction,
    StorageProvision, QuotaReconcile, Export, Recovery, SupportBundle, DevSessionAction, Product(u16) }

pub enum OperationState { Queued, Running, Cancelling, AwaitingReconciliation,
                          Succeeded, Failed, Cancelled }
```

```mermaid
stateDiagram-v2
  [*] --> Queued
  Queued --> Running
  Queued --> Cancelled: cancel accepted
  Running --> Cancelling: cancel requested and cancellable
  Cancelling --> Cancelled: work stopped before unsafe boundary
  Cancelling --> Succeeded: already committed (no implied rollback)
  Running --> Succeeded
  Running --> Failed
  Running --> AwaitingReconciliation: host restart, lost vendor/console response
  AwaitingReconciliation --> Succeeded: actual loaded digest / generation proves completion
  AwaitingReconciliation --> Failed: proven not applied
  AwaitingReconciliation --> Running: safe to resume by stable ID
  Succeeded --> [*]
  Failed --> [*]
  Cancelled --> [*]
```

| Rule | Tag |
|---|---|
| `POST /v1/operations/{operation_id}/cancel` exists only for kinds that declare cancellation; otherwise 409 kind `state_conflict` (`ERR_OPERATION_NOT_CANCELLABLE`) | [ARCH] cancellation only where supported (ADMIN §3 L101); [PROPOSED] route |
| Cancellable kinds: `UploadComplete` (until verification starts), `Install`, `Configure` and `Enable` (until the new generation is activated), `Drain`, `CoreUpgrade` (until `installing`, §3.15), `QuotaReconcile`, `Export`, `SupportBundle`, `DevSessionAction`, `ServiceAction` (until the supervisor acts). Never cancellable: `Disable`, `Revoke`, `Remove` (teardown must finish or report failure), `EnrollmentClaim` and `ConsoleBindingRevoke` once the credential change is journaled, `Recovery` once started, `StorageProvision` once a device write began; `Product(_)` kinds declare their own set | [PROPOSED] |
| After restart, every non-terminal operation enters `AwaitingReconciliation`; the host inspects actual loaded digests and generations before resuming or retrying [ARCH] (ADMIN §1.1 L38; ADMIN §9.5 L342; CPD intro L27) | [ARCH] |
| Timeout or connection loss to an external owner means an uncertain outcome to reconcile, never permission to repeat a flash/reset [ARCH] (ADMIN §9.7 L366) | [ARCH] |
| Node-authority operations live in the journal (`Operation`, SEAM-19 type `0x0040`); terminal ones are retained for at least 7 days or the last 1 024, whichever is larger, within the state budget | [PROPOSED] |
| Cluster-authority operations live in the MD admin-domain `Operation` family `0x0A` defined by SEAM-03 §3.4.6 (tenant or system scope). A namespace-scoped mutation answered with 202 cannot write that record in its own transaction (one scope per transaction, SEAM-03 §3.3), so it is two-step (OD-MGT-35): (1) an administrative-domain transaction writes the `Operation` in state `Queued` under the namespace's tenant; (2) the namespace transaction commits the mutation, the namespace-domain `Idempotency` record (holding the `operation_id`) and audit/outbox; 202 is returned only after (2). A `Queued` operation whose step (2) never committed is reconciled to `Failed` with `effect = none`; a retry with the same key then starts both steps again with a new operation | [PROPOSED] |

[PROPOSED] (#1210, lane nv-stx3) **SEAM-17 §3.7:**

- `GET /v1/operations` and `/{operation_id}` are served at node authority: node.admin sees all, others see their own, anything else gets the concealed 404, at most 100, and cursors come later.
- The upload complete's 202 carries `operation_id` and `Location`.
- The 0x0040 rev 1 record is journalled in the same batch as the 0x0031 Completing record.
- Compaction of 0x0040 is a residual.

[PROPOSED] (#1217, lane nv-stx3) **SEAM-17 §3.7:**

- A corrupt operation (S6-R18 amended): node.admin or the initiator get 500 `ERR_INTERNAL`, others the concealed 404; it is unlisted and never reconciled, appended to or replaced by a new mint.
- An unreadable store (S6-R18b): operations routes give 500 to every session until restart.
- An `async_kind` row may answer 202 without an operation when its operation cannot be created. `Location` is then absent.

### 3.8 Errors, feature states and problem documents

[ARCH] Return stable machine-readable error codes, a request ID and scoped details; distinguish
authentication/authorization, revision conflict, parent-limit violation, insufficient shared capacity,
missing selected plugin, incompatible runtime ABI, unsupported feature and temporarily unavailable authority;
redact foreign resources and secret settings (ADMIN §3 L102). Known uninstalled functions return
`feature_not_installed`; configured functions with failed/missing dependencies return `provider_unavailable`
or `dependency_unavailable`; never return success, an empty tenant list or an empty object list as a
substitute for unavailable authority (ADMIN §1.1 L42; PCFG §1 L15; PDE §2 L33; COV §3 L83).

[PROPOSED] Management problem documents use SEAM-20 §3.21 unchanged: RFC 9457 `application/problem+json`,
schema `schemas/errors/problem.v1.schema.json`, the same shape on `agent.mgmt`, `agent.mgmt.cluster`, the local
sockets, the console channel (SEAM-23 carries it as the response body) and CP-023 routes. This resolves SEAM-20
OD-ERR-19 with its option (a): `code` is the closed `ErrorKind` public code and the registered code goes in
`detail_code`.

| Member | Rule (SEAM-20 §3.21 is normative) |
|---|---|
| `type` | `urn:nv-stx:problem:<kind public code>` |
| `title` | Fixed per kind |
| `status` | HTTP status from SEAM-20's per-kind table, unless the registered code declares an `http` override |
| `code` | `ErrorKind` public code (closed vocabulary, SEAM-20 §3.3); one exception: metadata quorum loss behind a configured function uses `code = dependency_unavailable` with `detail_code = MD_QUORUM_UNAVAILABLE` (SEAM-20 OD-ERR-18) |
| `detail_code` | Registered code name (`MGT_*`, `ERR_*` or another seam's), omitted when it would disclose foreign state |
| `detail` | Rendered registry template for the audience |
| `request_id` | `rq_` text form of SEAM-02 `RequestId` |
| `retry` | `{class, after_ms?}`; `class` is the SEAM-20 `RetryClass` |
| `effect` | `none` \| `unknown` \| `partial` \| `committed` |
| `reconcile` | `{kind, id}` when `effect = unknown` (own-scope operation, idempotency, upload or job) |
| `operation_id` | When an asynchronous operation is involved; never grants access to another scope |
| `field_errors[]` | `{code, field_id, pointer, schema_digest, constraint, correction}` for kind `validation_failed` |
| `partial` | `PartialOutcome` summary when `effect = partial` |
| `params` | Registered parameters for the audience; feature details go here (for example `params.missing = [{feature_id, provider_role}]`, `params.reasons[]` for development entry). As built, a refusal over the console channel carries its code only: `console/dispatch.rs` `response` maps `Answer::RefusedWith(code, params)` to the code and drops `params` (L390), so `params` reach only direct HTTP callers [PROPOSED] |

No other top-level members are emitted: there is no `errors[]`, `hint`, `retry_after_ms`, `missing` or top-level
`authority_scope` (the endpoint's authority is in the `nv-stx-authority` response header, §3.3). Example:

```json
{
  "type": "urn:nv-stx:problem:feature_not_installed",
  "title": "Feature not installed",
  "status": 501,
  "code": "feature_not_installed",
  "detail_code": "ERR_FEATURE_NOT_INSTALLED",
  "detail": "Tenant administration requires the product administration provider.",
  "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz",
  "retry": {"class": "after_change"},
  "effect": "none",
  "params": {"missing": [{"feature_id": "API-B04", "provider_role": "product_admin"}]}
}
```

Field errors carry `code`, `field_id`, `pointer` (JSON Pointer), `schema_digest`, `constraint` and a safe
`correction`, never the submitted secret or a foreign ID [ARCH] (PCFG §4 L93).

`MGT_*` codes [PROPOSED] (`schemas/errors/mgt.v1.toml`, domain `0x11`, SEAM-20 §3.4 fragment format; this seam
proposes names and meanings, SEAM-20 approves kind, retry and effect; ordinals are assigned in this order):

| Ordinal | Code | Kind | HTTP | Retry | Meaning | Source |
|---|---|---|---|---|---|---|
| 1 | `MGT_LOCAL_PERSIST_FAILED` | `resource_exhausted` | 503 | `after_change` | The host journal refused the batch holding the mutation or its audit record before writing it (journal `ReadOnly` or damaged, state budget full, journal not openable); nothing written, nothing acknowledged. (0.15) A failed `write()` or `fdatasync()` is SEAM-20 `ERR_OUTCOME_UNKNOWN` instead (§3.6) | [ARCH] (ADMIN §1.1 L36; MVP §3 L206) |
| 2 | `MGT_MODE_ENTRY_REJECTED` | `state_conflict` | 409 | `after_change` | Development entry preconditions unmet; `params.reasons[]` names each failed check (§3.18.2); nothing discarded or migrated | [ARCH] (PDE §3 L58; MVP §3 L252) |
| 3 | `MGT_FIELD_INVALID` | `validation_failed` | 422 | `no` | One or more fields failed schema or semantic validation; details in `field_errors[]` | [ARCH] (PCFG §4 L93) |
| 4 | `MGT_FIELD_NOT_INTEGER` | `validation_failed` | 422 | `no` | Field-error code: a fraction or non-integer token for an `integer` field | [ARCH] (PCFG §2 L29) |
| 5 | `MGT_PATCH_PATH_INVALID` | `validation_failed` | 422 | `no` | Duplicate, overlapping, out-of-schema or protected path in a configuration change list | [ARCH] (PCFG §4 L87) |
| 6 | `MGT_SESSION_EXPIRED` | - | - | - | **Retired before first use** (31 Oct 2026): it duplicated SEAM-14's `AUZ_TOKEN_EXPIRED`, which the auth broker raises; the ordinal is never reused | - |
| 7 | `MGT_INVALID_CURSOR` | `invalid_argument` | 400 | `no` | Cursor failed verification for any reason; no further detail | [ARCH] scope-bound cursors (MKT §9 L302) |
| 8 | `MGT_AUTHORITY_MISMATCH` | `misdirected` | 421 | `no` | The route is not served at the accepting endpoint's authority (§3.1 rule 2). Since 0.16, a token bound to another audience is SEAM-14 `AUZ_TOKEN_INVALID` (401) instead | [PROPOSED]; basis (ADMIN §3.1 L116) |
| 9 | `MGT_LOCAL_ONLY_OPERATION` | `permission_denied` | 403 | `no` | A `LocalOnly` route requested on a TCP listener, over the console channel or by a non-root peer | [ARCH] (ADMIN §9.5 L332; COV §3 L81) |
| 10 | `MGT_DEV_MODE_REQUIRED` | `state_conflict` | 409 | `no` | Operation needs locally enabled development mode | [ARCH] (ADMIN §9.5 L330) |
| 11 | `MGT_UPLOAD_RANGE_CONFLICT` | `state_conflict` | 409 | `no` | Chunk overlaps a received range with different bytes | [ARCH] (ADMIN §5.2 L202) |
| 12 | `MGT_UPLOAD_EXPIRED` | `state_conflict` | 409 | `no` | Upload session expired; the client starts a new upload | [ARCH] bounded sessions (ADMIN §5.2 L200) |
| 13 | `MGT_VALIDATION_UNAVAILABLE` | `dependency_unavailable` | 503 | `backoff` | Dynamic options or semantic validation need an absent, failed or over-budget provider; never an accepted value | [ARCH] (ADMIN §1.1 L40; MKT §9 L318) |
| 14 | `MGT_DESCRIPTOR_PROFILE_UNSUPPORTED` | `unsupported_feature` | 501 | `no` | A management request names a configuration `descriptor_version` or profile the node does not serve; a descriptor outside the admitted profile is refused at admission as SEAM-16 `EXT_PACKAGE_REJECTED` `descriptor_invalid` instead (R2, §3.16.2, §3.16.3) | [ARCH] (PCFG §2 L23) |
| 15 | `MGT_OPERATION_NOT_APPROVABLE` | `state_conflict` | 409 | `no` | `POST /v1/operations/{operation_id}/approve` or `/reject` on an operation whose kind declares no approval step, or that is no longer awaiting approval (§3.20) | [PROPOSED] |
| 16 | `MGT_TRANSPORT_PROFILE_NOT_FOR_NODE` | `validation_failed` | 422 | `no` | Field-error code: the SEAM-09 `generic` transport profile on a node that is not `generic-host` (§3.20 "Transport profiles", 0.7) | [PROPOSED] (SEAM-09 OD-TR-19 (a); SEAM-19 INV-DEP-58) |
| 17 | `MGT_TRANSPORT_PROFILE_BYPASSES_RDMA` | `validation_failed` | 422 | `no` | Field-error code: a relay-only transport profile (`compat-only`, `generic`) on a node with an admitted RDMA provider (§3.20, 0.7) | [ARCH] no bypass of an admitted RDMA path (MVP §12 L942); refusal mechanism [PROPOSED] (OD-TR-19 (a)) |
| 18 | `MGT_TRANSPORT_PROFILE_CONFLICT` | `state_conflict` | 409 | `after_change` | Admitting or enabling a `RemoteBulkTransport` provider on a node configured with a relay-only profile; `params.node_id`, `params.profile` (§3.20, 0.7) | [ARCH] (MVP §12 L942); mechanism [PROPOSED] (OD-TR-19 (a)) |

Former catalogue names map onto kinds and registered codes as follows (no former name is emitted on the wire):

| Former name | Kind (`code`) | `detail_code` |
|---|---|---|
| `authentication_failed` | `unauthenticated` | `AUZ_LOGIN_FAILED` (SEAM-14 §6; message identical whether or not the user exists [ARCH] (ADMIN §3.1 L126)) |
| `authentication_required` (missing or invalid bearer) | `unauthenticated` | `AUZ_TOKEN_INVALID` (SEAM-14 §6) |
| `session_expired` | `unauthenticated` | `AUZ_TOKEN_EXPIRED`, or `AUZ_SESSION_REVOKED` when revoked (SEAM-14 §6) |
| `authority_mismatch` | `misdirected` (421) | `MGT_AUTHORITY_MISMATCH` |
| `permission_denied` | `permission_denied` | `AUZ_DENIED` (foreign scope: `ERR_CONCEALED_DENIED`) |
| `local_only_operation` | `permission_denied` | `MGT_LOCAL_ONLY_OPERATION` |
| `not_found` | `not_found` | owner's code; foreign scope renders as `ERR_CONCEALED_NOT_FOUND` [ARCH] indistinguishable (ADMIN §3 L99) |
| `invalid_cursor` | `invalid_argument` | `MGT_INVALID_CURSOR` |
| `validation_failed` | `validation_failed` | `MGT_FIELD_INVALID` |
| `idempotency_key_required` | `invalid_argument` | `ERR_IDEMPOTENCY_KEY_REQUIRED` |
| `idempotency_conflict` | `idempotency_conflict` | `ERR_IDEMPOTENCY_KEY_REUSED` |
| `idempotency_in_progress` | removed (§3.6: the concurrent loser replays the winner's result) | - |
| `revision_required` | `precondition_required` (428) | `ERR_PRECONDITION_REQUIRED` |
| `revision_conflict` | `revision_conflict` (412) | `ERR_REVISION_CONFLICT` |
| `state_conflict` | `state_conflict` | owner's code |
| `parent_limit_exceeded` | `parent_limit_exceeded` | `ADM_PARENT_LIMIT` |
| `insufficient_shared_capacity` | `insufficient_capacity` | `ADM_INSUFFICIENT_SHARED_CAPACITY` (SEAM-21 §6.1) |
| `missing_selected_plugin` | `plugin_missing` (503) | `EXT_PROVIDER_MISSING` (SEAM-20 §3.6) |
| `incompatible_runtime_abi` | `runtime_abi_incompatible` (409) | `EXT_ABI_INCOMPATIBLE` (activation time, SEAM-16 §6.1) or SEAM-19 `DEP_TARGET_MISMATCH`/`DEP_ABI_INCOMPATIBLE` (verification steps 5-6, SEAM-16 V6-V7; kind seeded in SEAM-20 §3.6) |
| `artifact_verification_failed` | the kind SEAM-20 §3.6 registers for the code raised: a SEAM-19 §3.15 verification code, or `validation_failed` for SEAM-16's `EXT_PACKAGE_REJECTED` (extension checks V8-V12 inside step 8) | for example `DEP_ARTIFACT_DIGEST_MISMATCH`, `DEP_SIGNATURE_REQUIRED`, `DEP_PROVENANCE_INVALID`, `DEP_TARGET_MISMATCH`, `DEP_DEV_ONLY_ARTIFACT`, `EXT_PACKAGE_REJECTED` (subcode as a detail param) |
| `unsupported_feature` | `unsupported_feature` | `ERR_UNSUPPORTED` or `ERR_FEATURE_PLANNED` |
| `feature_not_installed` | `feature_not_installed` | `ERR_FEATURE_NOT_INSTALLED` (owner codes such as `BIL_NOT_INSTALLED` where registered) |
| `provider_unavailable` | `provider_unavailable` | `ERR_PROVIDER_UNAVAILABLE` |
| `dependency_unavailable` | `dependency_unavailable` | `ERR_DEPENDENCY_UNAVAILABLE` |
| `authority_unavailable` | `authority_unavailable` | `ERR_CLUSTER_AUTHORITY_UNAVAILABLE` |
| `validation_unavailable` | `dependency_unavailable` | `MGT_VALIDATION_UNAVAILABLE` |
| `persistence_unavailable` | `resource_exhausted` | `MGT_LOCAL_PERSIST_FAILED` |
| `state_budget_exhausted` | `resource_exhausted` (503) | `TEL_AUDIT_RESERVE_FULL` (audit reserve tier, SEAM-18 §3.9) or `MGT_LOCAL_PERSIST_FAILED` (state budget) |
| `rate_limited` | `overloaded` (429) | `ADM_RATE_LIMITED`; `ADM_PREAUTH_BUDGET` (SEAM-21 §6.1) when a management pre-authentication budget (§3.27 pre-auth rows) is exhausted at the HTTP stage; at the connection and handshake stages SEAM-12 `PreAuthGate` raises the same code and closes the connection or fails the handshake, with no problem document |
| `request_too_large` | `limit_exceeded` (413) | `ERR_LIMIT_EXCEEDED` |
| `development_mode_required` | `state_conflict` | `MGT_DEV_MODE_REQUIRED` |
| `development_entry_refused` | `state_conflict` | `MGT_MODE_ENTRY_REJECTED` |
| `mode_epoch_stale` | `fenced` | `DEP_MODE_EPOCH_STALE` (card) or `CON_MODE_EPOCH_STALE` (channel) |
| `upload_range_conflict` | `state_conflict` | `MGT_UPLOAD_RANGE_CONFLICT` |
| `upload_expired` | `state_conflict` | `MGT_UPLOAD_EXPIRED` |
| `operation_not_cancellable` | `state_conflict` | `ERR_OPERATION_NOT_CANCELLABLE` (SEAM-19 `DEP_UNSAFE_BOUNDARY_PASSED` for a core upgrade past `installing`) |

[ARCH] Feature states reported by discovery are `planned`, `implemented-unqualified`, `qualified`,
`disabled`, `unavailable` and `failed` (COV §3 L75); a published future route is not an implemented
capability and installed-but-unselected optional transforms stay distinct from failed selected providers
(COV §3 L75). [PROPOSED] Mapping: a request to a feature in state `planned` returns kind `unsupported_feature`
(`ERR_FEATURE_PLANNED`); `implemented-unqualified` executes in development mode with the unqualified status
visible and outside development mode returns `unsupported_feature` (`ERR_FEATURE_UNQUALIFIED`, 501) per SEAM-20
OD-ERR-17; `disabled` returns `unsupported_feature` (`ERR_FEATURE_DISABLED`, 501, retry `after_change`) per SEAM-20
OD-ERR-11; a known function whose provider is not installed returns `feature_not_installed` (ADMIN §1.1 L42);
`unavailable` returns `provider_unavailable`/`dependency_unavailable`/`authority_unavailable` by cause, with
metadata quorum loss as `dependency_unavailable` (`MD_QUORUM_UNAVAILABLE`, OD-ERR-18); `failed` returns
`provider_unavailable`.

[PROPOSED] (#1103, lane nv-stx3) **§3.8 / SEAM-20 INV-ERR-13, finding.** An Io append failure maps to `ERR_OUTCOME_UNKNOWN` (effect unknown).
`Problem::check` refuses effect=unknown without `reconcile`, so nothing is rendered and the connection closes.
package.rs's Io path has the same gap. It stays until 0x0042 gives a reconcile identity (an open SEAM-17/SEAM-20
residual).

[PROPOSED] (SEAM-17 owner ruling, lane nv-stx3, 8 November 2026; interim rule, the residual stays open until 0x0042)
Until the 0x0042 reconcile record exists, a mutation whose journal append fails after the point of no return answers
`ERR_OUTCOME_UNKNOWN` with no `reconcile` reference. The client re-reads the resource (GET, or the operation) before
any retry, and a retry with the same Idempotency-Key never applies twice. 0x0042 adds the reference, and the residual
closes then. (Code today still closes the connection without a body, as the finding above says, so this answer is owed.)

[PROPOSED] (#1874, INV-MGT-07/-10, lane nv-stx3; on main at 682dea928) **§3.6, durable node-local idempotency as
built.** `PUT /v1/system/trust` and `POST /v1/system/console-bindings` record and replay through the `0x0042`
`IdempotencyRecord`s of the host journal, the one store (`services/nv-stx-agent/src/mgmt/idempotency.rs`, called
from `mgmt/package.rs` and `mgmt/console.rs`). The binding is SEAM-20 §3.16's digest; the record goes in the
mutation's batch, re-checked under the append's lock, and only a committed outcome is recorded. A replay answers the
recorded status, body and entity tag with `Idempotent-Replayed: true`; a body over 1 KiB is recorded as its SHA-256
and re-rendered from its resource link, and a rendering that is unavailable or differs is
`ERR_IDEMPOTENCY_STORE_UNAVAILABLE`, never a second execution. The capacity is 1,024 unexpired records or 1 MiB,
then `MGT_LOCAL_PERSIST_FAILED` with nothing run. Retention runs on the boot clock (SEAM-20 §3.16); the payload gains
the optional keys `? 18 boot_id` and `? 19 boottime_ns` (`schemas/records/mgmt/host-journal-mgt.v1.cddl`). Other
node-authority mutation routes do not use it yet.

### 3.9 Warnings

[ARCH] Every plugin and provider update, replacement, reconfiguration, disable or removal returns the same
structured informational warning to API and CLI clients, with no confirmation step and no historical
compatibility check (MVP §20 L1452-L1458; ADMIN §3 L104; ADMIN §5 L180; MKT §9 L477). The exact text is
(MVP §20 L1456):

> Changing, disabling or removing this plugin may make existing data, backups or plugin state unusable and may interrupt services. You are responsible for compatibility, migration and recovery. nv-stx does not preserve compatibility with the previous plugin or configuration.

```rust
// crates/nv-stx-mgmt-api/src/warning.rs
pub struct Warning {
    pub code: &'static str,
    pub text: String,
    pub refs: Vec<ResourceRef>,
    pub change: Option<ChangeKind>,           // update | replace | reconfigure | disable | remove
    pub subject: Option<WarningSubject>,      // {kind: system-installation | tenant-installation |
                                              //  provider-selection | binding, id, release_digest}
}

pub const PLUGIN_CHANGE_WARNING_CODE: &str = "plugin_change_compatibility";
// SEAM-17 INV-MGT-21: text is byte-identical to MVP §20 L1456; a golden fixture pins it.
pub const PLUGIN_CHANGE_WARNING_TEXT: &str = "Changing, disabling or removing this plugin may make existing \
data, backups or plugin state unusable and may interrupt services. You are responsible for compatibility, \
migration and recovery. nv-stx does not preserve compatibility with the previous plugin or configuration.";
```

[PROPOSED] `change` and `subject` are required when `code = plugin_change_compatibility` and absent otherwise;
the wire schema is `schemas/openapi/components/warning.v1.json`, which SEAM-16 §3.23 and SEAM-23 (job records)
reference instead of a second shape (this matches SEAM-16's `{code, text, change, subject}` and adds `refs`).

[PROPOSED] Other warning codes: `single_node_development` (§3.11), `development_artifact` (unsigned
development admission), `rollout_incomplete`, `estimate_not_measured` (footprint targets versus measurements),
`encryption_change_requires_new_bucket`, and two added in 0.16 (§3.10.5):
- `secret_not_replayed`: a replay on a secret-bearing route omits the secret;
- `login_required`: the claim consume is durable but no session was issued.

Warnings never gate a request; they are carried on the 2xx response
and on the resulting operation.

### 3.10 Authentication routes, sessions and node bootstrap

SEAM-14 owns principals, the broker's verification logic, `LocalAccountAuthenticator`, `AuthenticationProvider`
and authorization decisions. This seam owns the HTTP surface, token wire shape and bootstrap sequence.

[ARCH] The core authentication broker owns the `/v1/auth` facade and nv-stx session issuance, refresh and
revocation (ADMIN §3.1 L118). Local-account login is `POST /v1/auth/sessions`, with refresh, current-session
inspection and logout/revocation; `GET /v1/me` returns identity, memberships and effective administrative
scopes (ADMIN §3 L96). Users change their own credential through `/v1/me/login-credentials`; administrators
issue scoped single-use expiring credential resets (ADMIN §3 L97). Mechanism-specific schemas are published
through the broker, never by arbitrary plugin route registration (ADMIN §3.1 L123; MKT §9 L285).
Administrative credentials are distinct from S3 credentials (ADMIN §3 L96; ADMIN §3.1 L128).

#### 3.10.1 Route set

| Method and path | Auth | Authority | Purpose | Tag |
|---|---|---|---|---|
| `GET /v1/auth/methods` | none (pre-auth budget) | node, cluster, recovery | Configured public login choices only; never user existence or private tenant inventory | [ARCH] method discovery (ADMIN §3.1 L123, L126); [PROPOSED] path |
| `POST /v1/auth/sessions` | credential in body | node, cluster | Local-account login (`mechanism: "local"`) | [ARCH] (ADMIN §3 L96) |
| `POST /v1/auth/challenges` | none | node, cluster | Begin a provider mechanism; broker selects provider instance, binds realm/audience/nonce | [ARCH] challenge operation (ADMIN §3.1 L114, L123); [PROPOSED] path |
| `POST /v1/auth/challenges/{challenge_id}/complete` | challenge binding | node, cluster | Complete; partial MFA cannot create a session; `challenge_id` is the SEAM-14 `LoginTransactionId` text form `lt_...` (0x00D5), distinct from SEAM-13's attestation `ChallengeId` (`ac`) | [ARCH] complete operation (ADMIN §3.1 L114, L123); [PROPOSED] path |
| `GET`/`POST /v1/auth/callbacks/{provider_instance_id}` | protocol-specific | cluster | Approved callback operations with origin/replay checks | [ARCH] callback operations (ADMIN §3.1 L123); [PROPOSED] path |
| `POST /v1/auth/sessions/refresh` | refresh token | node, cluster | Rotate access + refresh tokens; rechecks account/role state | [ARCH] refresh (ADMIN §3 L96; ADMIN §3.1 L118); [PROPOSED] path |
| `GET /v1/auth/sessions/current`, `DELETE /v1/auth/sessions/current` | session | node, cluster | Inspect, logout | [ARCH] current-session inspection and logout (ADMIN §3 L96); [PROPOSED] paths |
| `GET /v1/me`, `GET /v1/me/sessions`, `DELETE /v1/me/sessions/{session_id}` | session | node, cluster | Identity, memberships, effective scopes, own sessions | [ARCH] `/v1/me` and own-session listing/revocation (ADMIN §3 L96-L97); [PROPOSED] `/v1/me/sessions` paths |
| `POST /v1/me/login-credentials` | session + current credential | node, cluster | Change own credential | [ARCH] (ADMIN §3 L97) |
| `GET`/`POST /v1/system/users`, item `GET`/`PATCH`/`DELETE`, `/credentials`, `/sessions`, `/credential-resets` | session | node (node-local users), cluster (platform users, CP-023) | Local users and platform identities | [ARCH] (ADMIN §3.1 L124; ADMIN §4 L139) |
| `/v1/system/identity-providers`, `/v1/tenants/{tenant_id}/identity-providers` (+ PCFG item routes) | session | node/cluster; tenant routes cluster only | Provider configuration through the PCFG engine | [ARCH] (ADMIN §3.1 L122; PCFG §3 L62) |

#### 3.10.2 Token wire shape

[PROPOSED] Tokens are opaque, random and server-side, so revocation takes effect on the next request without
waiting for expiry. [ARCH] basis: short-lived access tokens and revocable sessions (ADMIN §3 L97); revocation
of a provider invalidates its sessions even when the external logout is unavailable (ADMIN §3.1 L118).

| Token | Text form | Lifetime (default, configurable) | Stored as |
|---|---|---|---|
| Access | `nvx1a_` + base64url(32 random bytes) | 15 min | SHA-256 in the session record |
| Refresh | `nvx1r_` + base64url(32 random bytes), rotated on every use | Session lifetime: node 30 min idle / 8 h absolute (absolute ≤ 12 h); cluster 60 min idle / 12 h absolute (absolute ≤ 24 h); values owned by the SEAM-14 §3.7 lifetime table (shared decision OD-AUZ-14) | SHA-256 |
| Service-account | `nvx1s_` + base64url(32 random bytes) | per credential expiry; shown once at creation | SHA-256 + credential generation [ARCH] secrets returned once (ADMIN §3 L97) |
| Recovery | `nvx1v_` + base64url(32 random bytes) | 10 min, not refreshable | SHA-256 in a recovery session record (§3.19) |
| Claim secret (0.16) | `nvx1c_` + base64url(32 random bytes) (§3.10.5; SEAM-14 OD-AUZ-31) | OD-MGT-37; replaced by every local `claim-info` | Its `secret_hash` only (`0x8023` key 2, §3.10.3, §3.13.1) |

```rust
// crates/nv-stx-mgmt-api/src/auth.rs (wire records; semantics in nv-stx-auth / SEAM-14)
pub struct SessionView {
    pub session_id: String,              // SEAM-02 CredentialId text form ("cr_...")
    pub principal: PrincipalRef,
    pub issuer: String,                  // "nv-stx-node:<node_id>" | "nv-stx-cluster:<cluster_id>" |
                                         // "nv-stx-console:<console_id>" (console API, SEAM-23 §3.22) | provider issuer
    pub audience: String,                // §3.1 rule 2 text form of the SEAM-14 `Audience`
    pub mechanism: String,               // "local" | provider mechanism id
    pub assurance: Vec<String>,          // factors
    pub created_at: Rfc3339Millis, pub access_expires_at: Rfc3339Millis, pub refresh_expires_at: Rfc3339Millis,
    pub policy_generation: u64,          // rechecked on use and refresh (ADMIN §2 L89)
    pub restricted_host_maintenance: bool, // bootstrap/claim sessions (ADMIN §1.1 L46)
}
pub struct LoginRequest { pub mechanism: String, pub username: String, pub password: SecretString }
pub struct LoginResponse { pub access_token: SecretString, pub refresh_token: SecretString, pub session: SessionView }
```

[ARCH] Password verifiers are stored under the qualified password policy, never plaintext; credentials,
assertion bodies and refresh secrets are redacted from logs and traces (ADMIN §3.1 L126). Host local-password
and recovery secrets are never forwarded to an external provider or to the console (ADMIN §3.1 L114; MVP §15
L1023; ADMIN §1.3 L58).

#### 3.10.3 First node administrator (bootstrap)

[ARCH] No default shared password; node administration is bootstrapped through the built-in fingerprint/claim
and management TLS path (ADMIN §1.1 L25; ADMIN §3 L97); unique identity/claim material is generated on
activation, not shipped as factory credentials (MVP §3 L185; MVP §15 L1017); fingerprint/claim validation
grants a restricted host-maintenance session, not production attestation (ADMIN §1.1 L46); bootstrap
credentials authorize host installation work only (PDE §2 L29; PCFG §3 L56).

[PROPOSED] On first activation the host generates the card management key (SEAM-13), a self-signed management
TLS certificate over that key and one `EnrollmentClaim` of kind `node_activation` (§3.17.1). (0.16) The secret
is never at rest: the journal holds only its `secret_hash` (`0x8023` key 2, §3.13.1), and no file holds the
secret. `sudo nv-stxctl node claim-info` renews it (§3.10.5): it writes a new `secret_generation`, returns the new
secret once, and invalidates every earlier one. It never shows a stored secret. Two equivalent paths create the
first node administrator:

| Path | Steps | Authentication |
|---|---|---|
| Local | `sudo nv-stxctl node claim --admin <username>` prompts twice for the password on the TTY (or `--password-fd N`); the CLI calls `POST /local/v1/node/claim` on `agent.mgmt.local` | uid-0 peer credential on `agent.mgmt.local` (`node-root`) |
| Remote (provisioning) | Operator obtains the claim ID, a freshly renewed secret and the SPKI SHA-256 fingerprint from a local `sudo nv-stxctl node claim-info`. That call invalidates every earlier secret, including any copied into a provisioning record, and no provisioning record holds a secret at rest (0.16). The remote consume route ships with WP-D0-05 S4e; `nv-stxctl --endpoint https://<addr> --pin sha256:<fp> node claim --claim-id <id> --claim-secret-fd N --admin <username>` calls `POST /v1/system/enrollment-claims/{claim_id}/consume` | Claim secret (pre-auth, rate-limited, single use) + pinned TLS identity |

Both paths consume the claim atomically, create the node-admin account in the journal, issue a
`restricted_host_maintenance` session and append an audit record. A second consume returns `not_found`
(SEAM-14 `AUZ_BOOTSTRAP_CLOSED`). Losing the claim secret before use is recovered locally by
`sudo nv-stxctl node claim-info`, which issues a new secret and invalidates the old one (0.16, §3.10.5; the earlier
`node claim --renew` verb is withdrawn and never shipped). Consumed claims are never reset or renewed, whether by
provider removal or by corrupt state [ARCH] (ADMIN §1.1 L36).

#### 3.10.4 Local sockets and the `node-root` principal

[ARCH] An authenticated local/SSH login console runs `nv-stxctl` with role-based access, session auditing and
a controlled break-glass path; local operations use the same validation, quorum, authorization and audit
rules as remote operations (MVP §15 L1071; ADMIN §3 L106).

[PROPOSED] The three local sockets (SEAM-12 0x0002, 0x0006, 0x0003; paths, owners and modes SEAM-19 §3.9):

| Socket | Who can connect | Authentication | Serves |
|---|---|---|---|
| `agent.mgmt.local` (`agent/mgmt.sock`, `nvstx-agent:nvstx-admin` 0660) | root and members of `nvstx-admin` | (1) a normal access token from local login (same rules as remote; group membership alone authenticates nothing, SEAM-19 §3.4); (2) `SO_PEERCRED` uid 0 maps to `node-root` | Node routes; `LocalOnly` routes for `node-root` only |
| `agent.admin.local` (`agent/admin.sock`, owner `nvstx-agent`, 0600) | root | `SO_PEERCRED` uid 0 only | Only `POST /local/v1/development/enable` and `/disable` (SEAM-19 §3.21, OD-DEP-13); since #1473 also `POST /local/v1/core/update` (§3.15 "Local start") |
| `agent.recovery.local` (`agent/recovery.sock`, `nvstx-agent:nvstx-recovery` 0660, SEAM-19 §3.9) | root and members of `nvstx-recovery`; group membership authenticates nothing | Recovery session (§3.19) only; the peer uid confers nothing | Only the `Recovery` route class |

`node-root` is the built-in principal with the node-administrator role at node authority only. The audit record
captures the peer uid/gid/pid, the login uid (`/proc/<pid>/loginuid`) and, when present, `SUDO_USER` passed by
the CLI as an informational field. (0.16) The CLI sends it as the request header `x-nv-stx-sudo-user` on
`agent.mgmt.local` only: at most 32 bytes of the login-name characters, otherwise dropped. It is recorded as a hint
and never authenticates, authorizes or names the actor. `node-root` is never accepted for cluster-authority operations, tenant routes
or `/v1/recovery` without the recovery identity (§3.19). [ARCH] basis: cluster and tenant operations require their
real authorities; local maintenance cannot replace quorum (MVP §20 L1420).

Local-only routes (`RouteClass::LocalOnly`) on `agent.mgmt.local`, `node-root` only: `POST /local/v1/node/claim`,
`POST /local/v1/node/claim-info` (0.16: it renews, so it is a mutation, §3.10.5), `GET /local/v1/development` (read-only `DevelopmentModeView` with precondition
evaluation and history), `POST /local/v1/audit/external-evidence` (§3.18.7) and `POST /local/v1/recovery/policy`
(§3.19). `development enable|disable` are accepted only on `agent.admin.local` (SEAM-12 0x0006, SEAM-19 OD-DEP-13,
uid 0); they do not exist on `agent.mgmt.local`, any TCP listener, the console channel, `/dev/v1` or MCP. A request
for a local-only path on any TCP listener or over the console channel, or from a non-root peer, is rejected with
kind `permission_denied` (`MGT_LOCAL_ONLY_OPERATION`) and audited [ARCH] (ADMIN §9.5 L332; PDE §3 L56; COV §3
L81).

(0.16) [PROPOSED] **The route side of refusal folding** (SEAM-18 §3.7 "Refusal folding"). A local-only refusal is
audited as `mgt.local_only.refused`, with these rules:
- **Folding.** Refusals are folded per key: the peer uid on `agent.mgmt.local`, SEAM-12's `SourceKey` (IPv4 /32,
  IPv6 /64) on a TCP listener, and the console binding over the channel. So no transport can fill the audit share
  one refusal at a time. Each key gets at most one record per 60 s window on the monotonic clock:
  - The first refusal of a window is written at once, before its 403. Its `suppressed` counts the refusals of the
    key's previous window that were folded but not yet recorded (0 for a fresh key).
  - The later refusals of the window are counted in memory and carried into the key's next record. A clean stop
    writes one last record for every key with a non-zero count.
  - A crash loses at most the in-memory count since a key's last record. The record already written proves the
    refusals happened; this is the one bounded loss (SEAM-18 0.11 §3.7 "Refusal folding").
  - The fold table is bounded: at most 1,024 keys per transport. A key whose window has ended with nothing
    outstanding is dropped. When the table is full, a refusal from a new key folds into that transport's single
    overflow key, still counted. So a transport writes at most 1,025 records per 60 s, however many sources it
    sees. A key with a count still outstanding stays until its next refusal or a clean stop, so once 1,024 such
    keys fill the table, later sources share the overflow key: a full table loses attribution, never a count or
    the bound.
- **The `route` field.** It is the matched registry row's `path_template` (§3.2), never the raw request path or
  query string. A request that matched no compiled row records the fixed token `unrouted`.
- **claim-info (1.0, #1038).** A non-root claim-info refusal is `mgt.local_only.refused` with action 3
  (`local.node.claim_info`) and `route` `/local/v1/node/claim-info`, folded per uid in that route's own fold
  [PROPOSED].
- **The `transport` field.** It is `local_socket` for a non-root peer on `agent.mgmt.local`, `tcp_listener` for a
  local-only path on a TCP listener, and `console_channel` for one over the channel.
- **The refusal comes first.** It is decided before any handler runs and before the request body is read. A refused
  request therefore costs no hash, journal write or session issue beyond its own audit record (S4 gate S4-9).

#### 3.10.5 The local claim routes (0.16)

[PROPOSED] (WP-D0-05 S4c; nv-stx rulings P1, P9 and P12 and nv-stx7's P5, 4 November 2026.) Both routes are
`RouteClass::LocalOnly` on `agent.mgmt.local` (SEAM-12 0x0002), for `node-root` only. Each takes SEAM-14's
`ClaimProof::LocalRoot` (SEAM-14 §3.19 S4-1; no second proof type is defined here), built only from the accepted socket's `SO_PEERCRED` uid 0 and never from a header, body field or
group membership (§3.10.4). Claim-info's renewal takes the same proof as consume. Both are mutations: the claim
change, the `Operation` (`0x0040`), the `IdempotencyRecord` (`0x0042`) and the audit record (`0x0100`) are written
in one batch with one `fdatasync` before any 2xx (§3.13.1 batch rule, INV-MGT-07). The consume's batch also holds
the first administrator's `LocalAccountVerifier` (`0x8060`, SEAM-14 §3.19) and the claim's consumed state (`0x8023`). Both routes are
`RouteSpec.idempotency = Required` [ARCH] (ADMIN §3 L100; §3.6): a missing `Idempotency-Key` is 400
`ERR_IDEMPOTENCY_KEY_REQUIRED` and a malformed one 400 `ERR_IDEMPOTENCY_KEY_INVALID`, answered before any hash or
journal write. `nv-stxctl` mints one key per invocation and reuses it on every retry (SEAM-20 INV-ERR-14).

**Framing on `agent.mgmt.local`.** This is a bounded first-party HTTP/1.1 reader (P1):
- **Head and body.** `httparse` reads the request head. The body is framed by `Content-Length` only. The head is at
  most 64 KiB and the body at most 16 KiB.
- **One request per connection.** The connection closes after the response.
- **Deadline.** The whole request must arrive within 10 s of accept.
- **Connections.** The listener holds at most 16 concurrent connections. A non-root uid holds at most 4 of them,
  and non-root peers together at most 15, so 1 slot is always free for uid 0 and members of `nvstx-admin` cannot
  lock root out of the claim with slow requests. The key is SEAM-12's
  `SourceKey::UnixUid`, and a connection over the cap is closed at accept with nothing rendered. These values are
  [PROPOSED] here; if SEAM-21 §3.16 names this class's budgets, the owner's values win (SEAM-12 §3.7).
- **No attempt budget, and no 429.** Neither route has an attempt budget or answers 429. The caller is proven by
  `SO_PEERCRED` uid 0, not by a secret someone could guess, and SEAM-14 §3.5.1 never throttles `node-root`.
  §3.17.1's consume budget (5 attempts per claim, 30 per source per hour) applies only to `POST
  /v1/system/enrollment-claims/{claim_id}/consume`, whose claim secret can be guessed. Here a malformed or mistyped
  body counts as no attempt and never burns the claim. The only pre-authentication limit is the connection cap
  above: it closes an over-cap connection at accept and renders nothing, and it keeps one slot for uid 0, so other
  uids cannot starve root. INV-MGT-30's attempt budget is the remote consume's; these routes take no secret to
  guess, so they add no attempt surface.
- **Refusals.** Each answers before any handler runs and allocates no more than the caps. The framing refusals
  below apply to every peer on every route of `agent.mgmt.local` (INV-MGT-57). On the two `LocalOnly` claim routes
  the order is fixed (CT-MGT-77):
  1. **Head refusals, for every peer.** The head is read within its cap. A head over 64 KiB, or a malformed request
     line or header, is refused as listed below, whatever the peer's uid.
  2. **A non-root peer** whose head parsed and matched a claim route gets 403 `MGT_LOCAL_ONLY_OPERATION` (§3.10.4).
  3. **The remaining refusals** below, and every route-level refusal, are reached on a claim route by uid 0 only.

  The listener's other routes (an `nvstx-admin` member after local login, CT-MGT-67) skip step 2 and get every
  refusal below. The refusals are:
  - `Transfer-Encoding` present (chunked or any other), an `Expect` header, a `POST` with no `Content-Length`
    (both routes require it; claim-info sends `Content-Length: 0`), a malformed request line or header, or any byte
    already received after the declared body when the body has been read, before the handler runs (a pipelined
    request): 400 `ERR_MALFORMED_MESSAGE`. Bytes that arrive once the handler has started are never read; the
    connection closes after the response, so a durable consume is never answered 400;
  - a head over 64 KiB: 400 `ERR_LIMIT_EXCEEDED`;
  - a declared or received body over 16 KiB: 413 `ERR_LIMIT_EXCEEDED`;
  - an expired deadline: the connection is closed and nothing is rendered (the `PreAuthGate` precedent, SEAM-20
    §3.21), never a 408.

**`POST /local/v1/node/claim`** consumes the `node_activation` claim and creates the first node administrator.
- **Request.** `{"admin": <username>, "password": <text>}`. The password travels only in the body. `nv-stxctl` reads
  it from the TTY, typed twice with no echo, or from `--password-fd N`, and never from an argument (INV-MGT-37).
- **Response.** `201 {"account_id": <PrincipalId>, "session": <session> | null, "warnings": [...]}`:
  - `session` is a §3.10.2 `LoginResponse`: an access token, a refresh token and a `SessionView` whose
    `restricted_host_maintenance` is `true`. That flag is the wire form of SEAM-14 §3.7's `restriction =
    HostMaintenance`. The session is minted at the credential generation the consume batch wrote
    (`CredentialGeneration::FIRST`, SEAM-14 §3.7 equality; S4 gate S4-8).
  - If the session issue fails after the consume is durable, the answer is still 201, with `session: null` and the
    warning `login_required`. The consume is never reported as failed, and no error invites a retry (nv-stx7's P5).
- **Refusals.**

  | When | Status | Kind | `detail_code` |
  |---|---|---|---|
  | Peer uid is not 0, on any transport | 403 | `permission_denied` | `MGT_LOCAL_ONLY_OPERATION` (audited, folded §3.10.4) |
  | No `Idempotency-Key`, or a malformed one | 400 | `invalid_argument` | `ERR_IDEMPOTENCY_KEY_REQUIRED`, `ERR_IDEMPOTENCY_KEY_INVALID` |
  | The body is not one JSON object with exactly the members `admin` and `password` | 400 | `protocol_violation` | `ERR_MALFORMED_MESSAGE` |
  | `admin` breaks the login-name rule, or `password` breaks the new-password rule (SEAM-14 §3.4: 15-256 bytes of UTF-8) | 422 | `validation_failed` | `MGT_FIELD_INVALID`, naming the field and never echoing its value |
  | The same key with a different body: a non-secret member differs, or the password fails the recorded verifier (see "Binding digest" below) | 409 | `idempotency_conflict` | `ERR_IDEMPOTENCY_KEY_REUSED`; nothing runs |
  | Claim consumed, unknown or closed (one answer for all three) | 404 | `not_found` | `AUZ_BOOTSTRAP_CLOSED` (SEAM-14 §6) |
  | The journal refused the batch before writing it | 503 | `resource_exhausted` | `MGT_LOCAL_PERSIST_FAILED` (§3.6) |
  | The batch's `write()` or `fdatasync()` failed | 500 | `outcome_unknown` | `ERR_OUTCOME_UNKNOWN` with `ReconcileRef::Operation` |
  | The host-journal audit share is at its `mutation-floor` | 503 | `resource_exhausted` | `TEL_AUDIT_RESERVE_FULL` (SEAM-18 §3.9; registered by SEAM-18 in `tel.v1.toml`, S4c-1) |
  | A dependency failed before the batch (key store, realm read) | 503 | `dependency_unavailable` | `AUZ_DEPENDENCY_UNAVAILABLE` (§3.6) |

  There is no "in progress" answer. A concurrent consume with the same `Idempotency-Key` replays the winner's
  record. One with a different key gets `AUZ_BOOTSTRAP_CLOSED` once the winner's batch is durable.
- **Audit.** The consume is SEAM-14's `mgt.session.bootstrap_consumed` (SEAM-18 kind 0x00070001).

**`POST /local/v1/node/claim-info`** renews the claim secret (P9). It has no request body.
- **Response.** `200 {"claim_id": <EnrollmentClaimId>, "secret": <text>, "secret_generation": <decimal string>,
  "spki_sha256": <hex>}`.
- **Effect.** The secret is new and returned once. The batch writes the claim with the next `secret_generation`, and
  every earlier secret stops verifying. A consumed claim is never renewed or reopened: the answer is 404
  `AUZ_BOOTSTRAP_CLOSED`, and nothing is written ([ARCH] ADMIN §1.1 L36; the `0x8023` fold treats `consumed` →
  `open` as corruption, §3.13.1).
- **Other refusals.** The same as consume: the non-root, idempotency-key, persist, outcome-unknown, audit reserve
  and dependency rows, plus 400 `ERR_MALFORMED_MESSAGE` for a non-empty body.
- **Audit.** `mgt.claim.renewed` (SEAM-18 kind 0x00070002), with `MgtClaimRenewed` `{claim_id, secret_generation}`.
  The secret itself is never recorded.
- **`spki_sha256` (1.0, #1038).** `spki_sha256` is the lowercase hex SHA-256 of the node's MK certificate's
  SubjectPublicKeyInfo. It is stable across restarts, unlike the per-start MTK leaf. A host without it answers
  `AUZ_DEPENDENCY_UNAVAILABLE` before renewing, so no secret is burnt. The 200 carries `cache-control: no-store`
  [PROPOSED].

**Secret-bearing routes** (P12; SEAM-20 §3.16 as narrowed in SEAM-20 0.26). `POST /local/v1/node/claim` (its
session's access and refresh tokens) and `POST /local/v1/node/claim-info` (its claim secret) are the routes this seam
names secret-bearing.
- **What the record holds.** Their `0x0042` `IdempotencyRecord` stores the result as `{http_status, resource_id}`
  only, with no body. Their `0x0040` `Operation` holds no token or secret either. The `0x0040` and `0x0042`
  payload CDDL lands in `host-journal-mgt.v1.cddl` with their codec and independent reference vectors in S4c-2,
  following the S4b precedent for `0x8023`.
- **Binding digest.** No fast digest of a secret input is stored either. A SHA-256 of a body holding the password
  would be an unsalted, offline-guessable hash at rest, bypassing secure password storage ([ARCH] ADMIN §3.1 L110:
  the only stored form of a password is the `LocalAccountVerifier` under the qualified policy, SEAM-14 §3.4). So the
  claim route's `body_digest`, one member of SEAM-20 §3.16's binding tuple, is computed over the body with
  `password` removed before JCS canonicalization; claim-info has no body. A changed body still conflicts [ARCH]
  (ADMIN §3 L100): on a replay, the supplied `password` is checked against the account's current `0x8060`
  `LocalAccountVerifier` (the one the consume batch wrote, unless the password has changed since), under one of
  SEAM-14 §3.4's hash permits. A mismatch is 409 `ERR_IDEMPOTENCY_KEY_REUSED`, like any
  changed body, and nothing runs. A replay whose account or verifier no longer exists fails closed with the same 409,
  never a re-run (this seam's rule for the secret-bearing routes). This adds nothing at rest.
- **Replay.** A replay with the same key, the same non-secret body and a matching password answers the recorded
  status and resource ID, with no secret field, after the same scope check as any replay (SEAM-20 §3.16). It carries the warning
  `secret_not_replayed` (§3.9 `Warning`; `change` and `subject` absent). A replayed consume is
  `201 {"account_id": <recorded resource_id>, "warnings": [secret_not_replayed]}`, with `session` omitted: only a
  fresh consume whose session issue failed carries `session: null` with `login_required`. A replayed claim-info is
  `200 {"claim_id": <recorded resource_id>, "warnings": [secret_not_replayed]}`.
- **The CLI's handling.** After a replay, the CLI tells the operator to log in with the password (claim) or to run
  `claim-info` again (claim-info).
- **The scan.** After a consume and a claim-info, the journal file's raw bytes must not contain the issued access
  token, refresh token or claim secret, nor the `binding_digest` the record would hold had `password` been kept in
  the body. The scan is run against a planted marker written through the same record path, which it must find, and
  it must find the digest computed with `password` removed (CT-MGT-78).

**The claim secret's text form** (spelling owned here; it satisfies SEAM-17's half of SEAM-14 OD-AUZ-31's default
(a), which stays open there). It is `nvx1c_` + base64url(32
random bytes), in the §3.10.2 `nvx1` family, so secret scanners match it. The parser refuses the bare form. S4c-2
changes `token::issue_claim_secret`, its vectors and the DENY test together.

**The claim lifetime** (SEAM-14 OD-AUZ-32) is OD-MGT-37. A local consume uses no secret, so the lifetime binds only
the remote consume (S4e).

### 3.11 Discovery, health, readiness and footprint

[ARCH] Discovery and health are `GET /v1/openapi.json`, `/v1/capabilities`, `/v1/health` and `/v1/readiness`,
with explicit host, management and per-feature states, installed count and missing dependencies (ADMIN §1.1
L26). `/v1/capabilities` is not permission to invoke (ADMIN §3 L95). `/v1/capabilities` and
`/v1/openapi.json` expose only the supported scope and stage (COV §6 L155). An empty healthy host reports
management readiness true and data-service readiness false/unconfigured, never looks ready to HAProxy and
never restart-loops on missing optional capabilities (ADMIN §1.1 L42; MVP §20 L1420; COV §3 L77). Profile/
status APIs and the CLI display single-node development limitations (MVP §3 L232). Readiness and restart
state are kept per role (MVP §3 L236).

| Route | Auth | Content | Tag |
|---|---|---|---|
| `GET /v1/health` | session (any session valid for this listener's authority); `{"status":"pass"\|"fail"}` for every session, component detail only with the read permission for it; a run harness uses a read-only service account (SEAM-14 `system.read-only`, credentials outside the repository) | Liveness of the serving host only; the harness checks it before and after each run | [ARCH] health endpoint checked by the harness (MVP §18 L1282); [ARCH] TLS and authentication still apply on a private management interface (MVP §3 L185); [PROPOSED] authenticated form (OD-MGT-27 (b)) |
| `GET /v1/readiness` | session | `Readiness` (below) | [ARCH] (ADMIN §1.1 L26, L42) |
| `GET /v1/capabilities` | session | `Capabilities` (below), caller-visible only | [ARCH] (ADMIN §3 L95) |
| `GET /v1/openapi.json` | session | OpenAPI 3.1 document for this authority and release (§3.25) | [ARCH] (ADMIN §3 L95); [PROPOSED] auth |
| `GET /v1/system/health` | session | Health inventory: node authority = this card's roles/services/dependencies; cluster authority = per-node aggregate with staleness | [ARCH] route (ADMIN §4 L138); [PROPOSED] split (OD-MGT-04) |

[PROPOSED] (OD-MGT-27 (b)) Every discovery and health route above needs a session, `/v1/health` included. The only
management requests accepted without a session are the §3.10.1 authentication entry points, each under its own
pre-authentication budget. Before any local account exists (an enabled, unclaimed core), a run harness gates on the
agent unit's service state, read over its existing operator session, and on a completed TLS handshake with
`agent.mgmt`; it never relies on an unauthenticated route. An unauthenticated `GET /v1/health` gets the §3.8
`authentication_required` problem (kind `unauthenticated`, 401, `AUZ_TOKEN_INVALID`) and no pass/fail body
(CT-MGT-70).

```json
{
  "authority_scope": "node",
  "node_id": "nd_01j...",
  "as_of": "2026-10-31T09:12:44.120Z",
  "management": {"ready": true, "listeners": ["agent.mgmt", "agent.mgmt.local", "agent.admin.local", "agent.recovery.local"]},
  "data": {"ready": false, "state": "unconfigured", "reasons": ["no_storage_profile_installed"]},
  "roles": [
    {"role": "lb", "assigned": false, "ready": false},
    {"role": "storage", "assigned": false, "ready": false},
    {"role": "kms", "assigned": false, "ready": false}
  ],
  "features": [
    {"feature_id": "API-B24", "state": "implemented-unqualified", "stage": "M0"},
    {"feature_id": "API-B04", "state": "unavailable", "stage": "M1", "code": "feature_not_installed", "missing": [{"provider_role": "product_admin"}]}
  ],
  "installed_count": 0,
  "admission": {"production_eligible": false, "reason": "not_admitted", "source": "nv-stx-verifier"},
  "development": {"mode": "production", "development_epoch": "1", "transition": null, "verification_policy": "production_signed"},
  "profile": {"name": "single_node_development", "single_node_development": ["no_node_failure_tolerance", "no_independent_successor", "single_publisher", "no_production_durability", "direct_ingress_without_haproxy"]},
  "ha": "none",
  "journal": {"state": "writable", "used_bytes": 412311, "budget_bytes": 16777216}
}
```

[PROPOSED] (#1387, lane nv-stx3) API-B04's member of `features` follows the hosted CP-023 provider (role
`product_admin`; `host_facts` from the supervisor's `ProviderState`). When CP-023 is not hosted the member is
`unavailable` with `feature_not_installed`. When it is hosted but down, the member is `unavailable` with
`provider_unavailable`, `missing` names `product_admin`, and it is never reported as served or not installed. When
it is running, the member has the row's own state, `planned` (API-B04 has no rows yet), with no `code` and no
`missing`.

[PROPOSED] (#2110 ee5d1620e, lane nv-stx3; SEAM-17 owner ruling, 13 November 2026) **Installed count.**
`installed_count` counts the hostable provider instances whose deciding `0x8032` record (`provider_run::Fold::deciding`,
the rule the run set and the stop set use) is `active`, with desired state enabled or disabled. A disabled
installation counts as installed. `activating`, `failed`, `removed` and `revoked` do not, and a replaced installation
never counts beside its successor (`mgmt/installations.rs` `installed_count`). Only providers install on a node, so
this is the plugin and provider count. Without a packages store the count is 0. `GET /v1/readiness`, the node view and
the support bundle's `readiness.json` carry it as an integer. When a `0x8032` record does not decode, they answer 500
`ERR_INTERNAL`, never an invented number (INV-MGT-04; `mgmt/session.rs` `readiness`). The readiness member of `POST
/v1/recovery/resume` is the one exception: there `installed_count` is required with type `["integer","null"]`, and it
is `null` when the fold fails, never 0 for an unknown count. The same response's `providers` section is then
`unavailable` (`nv_stx_mgmt_api::discovery::Readiness<C>`, `ResumeReadiness`; `session.rs` `resume_readiness_body`).

[PROPOSED] (SEAM-17 owner rulings, nv-stx, 22 November 2026; as built by #3812, merge 2ded11d8b1) **Single-node
profile.** A node that runs single-node reports the profile `single_node_development` in every mode, production
included, because its limitations are facts of the topology, not of the mode. The example above is a production node
and still carries it. `profile.name` is `single_node_development`, and `profile.single_node_development` lists the
limitations from MVP §3 L232 as stable codes, in this order: `no_node_failure_tolerance`, `no_independent_successor`,
`single_publisher`, `no_production_durability`, `direct_ingress_without_haproxy`
(`nv_stx_mgmt_api::discovery::SINGLE_NODE_LIMITATIONS` and `ProfileSummary::single_node_development`,
`crates/nv-stx-mgmt-api/src/discovery.rs:456-495`); the list is `null` for any other profile. Readiness never reports HA
for this profile [ARCH] (MVP §11 L762): its `ha` member is `none` (`HA_NONE`, `discovery.rs:468`), mapped from the
SEAM-11 `HaClaim` of the node's rack pool (`nv_stx_topology::node_rack_pool`, which builds only `HaClaim::None`). Any
other claim is logged at ERROR and `ha` is omitted, never reported. `profile` and `ha` are additive members
(`READINESS_MEMBERS`, `discovery.rs:321-332`): omitted when absent, and a view without them still decodes. The agent
serves one card, so it sets both unconditionally in `readiness_with`, which `GET /v1/readiness`, the node view, the
support bundle's `readiness.json` and the readiness member of `POST /v1/recovery/resume` share
(`services/nv-stx-agent/src/mgmt/session.rs:1173-1176`, `ha_word` `:1183-1199`).

On fsp01 the list also owes `data_disk_host_exported_nvmeof_not_qualified` (brief §6; MVP §1 constraint 3). That code
is emitted only from a host fact the agent is given, never guessed. Main gives the agent no such fact and does not emit
the code; the input is a follow-up.

```rust
// crates/nv-stx-mgmt-api/src/discovery.rs
pub struct Capabilities {
    pub authority_scope: AuthorityScopeWire, pub authority_id: String,
    pub core: CoreBuild,                       // version, source revision, build profile, lock digest (SEAM-01 §3.16)
    pub api_versions: Vec<String>,             // ["v1"]
    pub descriptor_versions: Vec<String>,      // PCFG descriptor versions accepted (PCFG §2 L23)
    pub registry_version: u16,                 // route registry version (§3.2)
    pub features: Vec<FeatureStatus>,          // caller-visible only
    pub admitted_provider_types: Vec<String>,
    pub verification_policy: VerificationPolicyView, // production_signed | development_unsigned_allowed{development_epoch}
    pub development: DevelopmentModeView,      // read-only (§3.18.3)
    pub limits: PublishedLimits,               // protocol limits, configured quotas, resource limits, tested capacities kept separate (MVP §8 L584)
}
pub struct FeatureStatus {
    pub feature_id: String,                    // coverage-manifest key
    pub state: FeatureState,                   // planned | implemented-unqualified | qualified | disabled | unavailable | failed
    pub stage: String,                         // "M1", ...
    pub observed_versions: Vec<String>,
    pub missing: Vec<MissingDependency>,
    pub source: Option<String>, pub observed_at: Option<Rfc3339Millis>, // freshness for live state (ADMIN §9.7 L360)
}
```

[PROPOSED] (#1345, lane nv-stx3; rulings S4-R1..R7) **`FeatureStatus` as built** (`nv_stx_mgmt_api::discovery`):
- **Members.** `feature_id`, `state`, `stage` (the manifest's), `code` (`Option<UnavailableCode>`) and `missing`.
  `observed_versions`, `source` and `observed_at` are not built yet.
- **`code`.** One of `feature_not_installed`, `provider_unavailable`, `dependency_unavailable` and
  `authority_unavailable`. The last is cluster authority only and is never produced at node authority.
- **`missing`.** Each entry is a `MissingDependency`: `{"provider_role": ProviderRole}` (§3.2's roles, snake_case)
  or `{"dependency": HostDependency}`. The only `HostDependency` is `packages_store`, behind the five
  `system.plugin_packages.uploads.*` operations and `system.trust.update`.
- **Consistency (R1).** `state` is `unavailable` exactly when `code` is present, and exactly when `missing` is
  non-empty. The decoder and the producer's `check()` both enforce it.
- **Precedence (R5).** `code` is the first cause in the order `feature_not_installed`, `provider_unavailable`,
  `dependency_unavailable`. `missing` lists every cause, roles first. `unavailable` overrides `planned` and
  `implemented-unqualified`.
- **Served document (R6).** An `unavailable` feature's operations stay in the served OpenAPI document. Only
  `planned` features and `Reserved` rows are dropped.

[PROPOSED] (#1356, lane nv-stx3) **`VerificationPolicyView` JSON** in `GET /v1/system/config` (§3.22) is an object
tagged by `mode`: `{"mode":"production_signed"}` or `{"mode":"development_unsigned_allowed","development_epoch":"<decimal>"}`.
`development_epoch` is a canonical decimal string of at least 1 and appears only with `development_unsigned_allowed`.
Unknown members are refused. The agent's development-mode status (`DevelopmentModeView`, §3.18.3) still carries
`verification_policy` as a bare string (`"production_signed"` | `"development_unsigned_allowed"`), as the example
above does; the two forms are not reconciled yet.

#### 3.11.1 Footprint fields

[ARCH] Node inventory, `/v1/system/config`, `/v1/health`, `/v1/readiness` and `/v1/operations` expose core
version, supported platform, activation/profile, uncompressed installed delta, RSS/PSS, cgroup charge,
CPU/wakeups, write/network bytes, state/log/package-cache occupancy, configured limits and active-operation
peaks; reported measurements, unavailable counters and proposed targets are distinct; reads are on demand or
through an explicitly configured low-rate subscription and need no CP-020, 30 Hz collector, DOCA or monitoring
database (ADMIN §1.2 L52; COV §3 L85). Measurement method is SEAM-19; this seam fixes the wire shape
[PROPOSED]:

```rust
pub enum Measured<T> { Measured { value: T, interval_s: u32, method: String, as_of: Rfc3339Millis },
                       Unavailable { reason: String } }
pub struct Footprint {
    pub state: FootprintState,                  // absent | dormant | enabled_empty | active_management | enrolled_maintenance (MVP §18 L1358)
    pub installed_incremental_bytes: Measured<u64>,
    pub rss_bytes: Measured<u64>, pub pss_bytes: Measured<u64>, pub cgroup_charged_bytes: Measured<u64>,
    pub cpu_core_fraction_30min: Measured<Decimal>,   // CPU-seconds / elapsed seconds (MVP §3 L198)
    pub wakeups_per_s: Measured<Decimal>, pub written_bytes_per_day: Measured<u64>,
    pub network_bytes: Measured<u64>,
    pub state_bytes: Measured<u64>, pub log_bytes: Measured<u64>, pub package_cache_bytes: Measured<u64>,
    pub peaks: Vec<OperationPeak>,
    pub targets: Vec<ProposedTarget>,           // labelled "proposed target", never mixed with measurements
}
```

**The JSON form of `Measured<T>`** [PROPOSED; SEAM-17 0.17]. It is an internally tagged object; the code lives in
`nv-stx-mgmt-api::footprint`.
- A measurement: `{"status": "measured", "value": <T>, "interval_s": <u32>, "method": <string>, "as_of":
  <Rfc3339Millis>}`.
- No measurement: `{"status": "unavailable", "reason": <string>}`.
- Rules:
  - `method` and `reason` are non-empty.
  - `interval_s` is at least 1; `0` is refused. It is the length of the window the value belongs to. A reading taken
    at one instant (a gauge such as `memory.current`) carries the window it was taken in, with `as_of` at that
    window's end.
  - `as_of` is §3.4's `Rfc3339Millis` (L489): exactly `YYYY-MM-DDTHH:MM:SS.sssZ`, UTC.
  - Any other `status`, a missing member or an unknown member is refused.
  - The type has no default value, so no serialization path produces a measured `0` for a failed read (INV-MGT-44).
- **The `T`s 0.17 allows, and the JSON form of each `value`.** The form depends on the type, never on the value:
  - `u64`: always a canonical decimal string (no sign, no leading zero, `"0"` allowed, at most `u64::MAX`), as §3.15
    carries the expected generations and SEAM-02 §3.8 carries 64-bit values. A JSON number is refused, and so are
    `"05"`, `"-1"`, `"+1"`, `""` and any value above `u64::MAX`.
  - `u32`, `u16` and `u8`: a JSON integer within the type's range.
  - `Decimal` (the `Footprint` view's ratios): §3.16's `ExactDecimal` in its canonical string form
    (§3.16's `parse_canonical`), never a JSON number. Its `MeasuredValue` impl lands with `ExactDecimal`'s code,
    which is not built yet; until then only the integer `T`s exist in `nv-stx-mgmt-api::footprint`.
  - There is no float `T` in 0.17. Adding one needs a new seam version.
- **OD-MGT-38, closed in draft (b), SEAM-17 owner ruling, 5 November 2026:** every `u64` `value` is a decimal string,
  whatever its size. Option (a) is recorded and rejected: a JSON integer, with a measurement above 2^53 - 1 reported
  as `unavailable` (`exceeds-json-integer`). It hides a real measurement, and its form would depend on the value.

[PROPOSED] (#1193, lane nv-stx3) **§3.11:**

- `Capabilities`, `FeatureStatus` and `Readiness` are served in the trimmed v1 form (S6-R4). The other fields are absent until their sources exist.
- Readiness lists `agent.mgmt` and `agent.mgmt.local`, plus `agent.admin.local` when DevMode is present.

[PROPOSED] (#1206, lane nv-stx3) **SEAM-17 §3.11:** `GET /v1/system/health` at node authority is served as `discovery.system_health.get`, with the trimmed v1 `SystemHealth` (S6-R10).

[PROPOSED] (#1210, lane nv-stx3) **SEAM-17 §3.11:** the health inventory's overall status is the worst over the service components and the assigned roles (XO ruling).

### 3.12 Zero-plugin host route set

[ARCH] With zero plugins the host authenticates a node administrator, serves its API, verifies packages under
the active production or explicitly enabled development policy and configures/starts admitted providers; it
needs only its qualified OS, networking and writable host state storage (ADMIN §1.1 L21; MVP §1 L14; CPD §1
L35; MKT §1 L27; COV §3 L79). The always-available set below is `RouteClass::Builtin` and served at node
authority by `nv-stx-agent` with no provider installed. Operation names are [PROPOSED]; paths named verbatim by
the cited architecture lines are [ARCH], and the remaining path segments (package `/admission` and `/revoke`,
node `/resource-policy` and `/reservations`, `/v1/system/logs`, `/v1/system/diagnostics`,
`/v1/system/support-bundles`, `/v1/events`, `/v1/system/service-upgrades`, operation `/approve` and `/reject`,
node `/network-config/firewall-expectations`) are [PROPOSED] names for operations the architecture requires.

| Group | Method and path | Operation name | Notes |
|---|---|---|---|
| Auth | §3.10.1 routes | `auth.*`, `me.*`, `system.users.*` | Node-local users only at node authority |
| Discovery | `GET /v1/openapi.json`, `/v1/capabilities`, `/v1/health`, `/v1/readiness`, `/v1/system/health` | `discovery.*` | §3.11 |
| Operations | `GET /v1/operations`, `GET /v1/operations/{operation_id}`, `POST /v1/operations/{operation_id}/cancel`; `POST /v1/operations/{operation_id}/approve` and `/reject` (only for operation kinds that declare an approval step, initially SEAM-26 `platform.enforcement-proposal`, OD-NVP-07; others → `MGT_OPERATION_NOT_APPROVABLE`) | `operations.list/get/cancel/approve/reject` | §3.7; approve/reject semantics NVP (SEAM-26 §3.26); never channel-delegable |
| Catalogue | `GET /v1/plugin-catalog`, `/{package_id}`, `/{package_id}/releases`, `/{package_id}/releases/{release_id}`, release `/config-schema`, `/capabilities`, `/hooks` | `catalog.*` | Backed by admitted local/bundled metadata; never fetches from an unavailable registry [ARCH] (ADMIN §1.1 L27; ADMIN §5 L162) |
| Packages | `GET`/`POST /v1/system/plugin-packages`, item `GET`, `/admission`, `/revoke`; uploads §3.14.2 | `system.plugin_packages.*` | §3.14 |
| Installations | `GET`/`POST /v1/system/plugin-installations`, item `GET`/`PATCH`/`DELETE`, `/revoke`, `/status`, `/health`, `/jobs`; PCFG routes §3.16.5; collection `POST .../config-preview` | `system.plugin_installations.*` | Node-local installations at node authority |
| Core upgrade | `GET`/`POST /v1/system/upgrades`, item `GET`, `/start`, `/cancel` | `system.upgrades.*` | §3.15 |
| Role and provider upgrades | `GET`/`POST /v1/system/service-upgrades`, item `GET`, `/start`, `/cancel` | `system.service_upgrades.*` | Applies staged `data-service`, `kms-service`, `management-service`, `native-dependency`, `third-party-runtime` and `profile` artifacts (§3.14.2) on this node with the per-node mechanics of SEAM-19 §3.19 (drain, `InstallRelease`/`ActivateGeneration` through the helper, readiness gate, resume); same plan/start/cancel shape and unsafe-boundary rule as §3.15; `core` and `plugin`/`provider` kinds are refused (`validation_failed`); channel group 4 `core_upgrade` (requested from SEAM-23 §3.5.3) |
| Trust | `GET /v1/system/trust`, `PUT /v1/system/trust` (`If-Match`, `Idempotency-Key`) | `system.trust.get`, `system.trust.update` | Node package-trust policy and console expected-trust: SEAM-19 record `0x8011` `TrustPolicy`, changed in one journal batch with its audit record; `PUT` uses its own action `mgmt:system.trust.update`, separately authorized and audited [ARCH] (DIST §4 L121; ADMIN §4 L140); `GET` is channel group 1 `observe`; `PUT` is never channel-delegable, so a console cannot widen the trust it is checked against [PROPOSED]; cluster and console authorities serve their own `S/trust` (§3.20; SEAM-23 §3.22) |
| Enrollment | `/v1/system/enrollment-claims`, `/v1/system/console-bindings` (including `POST` registration) | `system.enrollment_claims.*`, `system.console_bindings.*` | §3.17 |
| Node | `GET /v1/system/nodes/{node_id}` (self only), `/roles`, `/services`, `POST .../services/{service}/start`, `/drain`, `/restart`, `/capabilities`, `/network-config`, `GET /network-config/firewall-expectations` (document per SEAM-12 §3.17, channel group 1 `observe`), `/topology`, `/storage-discoveries`, `/accelerators`, `GET`/`PATCH /resource-policy`, `GET /reservations`, `GET`/`PUT`/`PATCH /resource-ownership` and `GET`/`PUT /platform-baseline` (bodies SEAM-26, §3.20) | `system.nodes.*` | [ARCH] node routes (ADMIN §9.3 L295-L302; ADMIN §1.2 L54); `{node_id}` other than self → `not_found` at node authority. [PROPOSED] Served since #1260 (S1.6 S6j): `GET .../resource-ownership` (`system.nodes.resource_ownership.get`) with the authority of `/roles` (self only; another or malformed `node_id` gets the concealed 404; then `node.admin`; never channel-delegable), and 503 `ERR_DEPENDENCY_UNAVAILABLE` when no ownership registry is attached, never an empty list. The body is SEAM-26 §3.26's view v1, and the CLI is `node ownership list`. CT-MGT-35 counts 25 |
| Configuration | `GET /v1/system/config`, `POST /v1/system/config/export`, `/validate`, `/apply` | `system.config.*` | Node-local desired configuration (§3.22) [ARCH] (ADMIN §9.3 L305) |
| Evidence | `GET /v1/system/audit`, `GET /v1/system/logs`, `GET /v1/system/diagnostics`, `POST /v1/system/support-bundles`, `GET /v1/events` | `system.audit.*`, `system.logs.*`, `events.subscribe` | Node-scoped, bounded [ARCH] (ADMIN §1.1 L31; ADMIN §3 L104). [PROPOSED] Served since #1310 (S1.6 S6m, rulings S6m-R1..R8): `GET /v1/system/audit` (`system.audit.list`) on agent.mgmt, node.admin, not channel-delegable in v1, with query v1 `page_size` 1..=500 (default 100) and `cursor`; any other parameter gets 422 `MGT_FIELD_INVALID`; every bad cursor gets the identical 400 `MGT_INVALID_CURSOR`. CT-MGT-35 counts 28. The CLI is `system audit list` |
| Recovery | `/v1/recovery/...` | `recovery.*` | §3.19 |
| Local-only | `/local/v1/...` | `local.*` | §3.10.4, §3.18 |

[ARCH] Static package-schema inspection and structural configuration validation work before provider
activation; dynamic options or semantic validation that need absent providers report unavailable/pending and
never fabricate choices (ADMIN §1.1 L40; MKT §9 L310; PCFG §1 L13). Removing a broken provider is a built-in
lifecycle operation that never depends on its callbacks (ADMIN §1.1 L40). Missing tenant services report
unsupported; installed services with missing dependencies report unavailable (PCFG §1 L15; PDE §2 L33).

[PROPOSED] (#1201, lane nv-stx3) **SEAM-17 §3.12, Node group:** `GET /v1/system/nodes/{node_id}` is served as `system.nodes.get`, self only (another ID gets not_found), with the trimmed v1 `NodeView` (S6-R7). The route is already in the table at L1346.

[PROPOSED] (#1206, lane nv-stx3) **SEAM-17 §3.12, Node group:** `/roles` is served as `system.nodes.roles.list` and `/services` as `system.nodes.services.list`. Both are self only and need node.admin (S6-R11). (#1591, WP-D3-21 slice 3) The empty host's `/services` list has six entries: `nv-stx-agent`, `nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`, `nv-stx-provider@cp-023` and, sixth, `nv-stx-provider@cp-020` (unit `nv-stx-provider@cp-020.service`). Each provider entry takes its state from its own supervisor only (CP-023's session, CP-020's management session), `not_installed` when node.toml does not host it, so one provider down fails only its own entry (INV-MGT-06; SEAM-19 §3.10).

[PROPOSED] (#1222, lane nv-stx3) **SEAM-17 §3.12, Trust:** `GET /v1/system/trust` at node authority is served as `system.trust.get`, with node.admin and the trimmed v1 `TrustView`: it shows the verifier's own policy; KeyView carries fingerprints, never key bytes; `source` is operator, builtin or none; `ETag` is the generation. The record `0x8011` and the `PUT` follow in the next slice (S6-R20).

[PROPOSED] (#2166 df1ea123f, lane nv-stx3, F3 of #2150; SEAM-17 and SEAM-19 owner conditions, 13 November 2026)
**SEAM-17 §3.12, Trust: the trust timestamp.** `PUT /v1/system/trust` accepts a changed `freshness` block only together
with the trust-root-signed timestamp of that block (SEAM-19 §3.15). It arrives in the request header
`X-Nv-Stx-Trust-Timestamp` (`nv_stx_mgmt_api::trust::TRUST_TIMESTAMP_HEADER`) as the unpadded base64url of the DSSE
`application/vnd.nv-stx.trust-timestamp.v1+json` envelope. The body stays the bare `TrustPolicy`, so `GET`, `ETag` and
`If-Match` are unchanged.
- **Size.** The header value is at most 16 KiB (`MAX_TRUST_TIMESTAMP_HEADER_BYTES`), checked before any base64 or
  JSON work.
- **What must hold.** When the body's `freshness` differs from the stored one, the envelope must:
  - verify against the STORED policy's roots (`nv_stx_package::trust::verify_trust_timestamp`);
  - carry a block equal to the body's `freshness`;
  - carry a `sequence` above the stored one, else `DEP_ROLLBACK_REFUSED`.
- **Refusals.** A header that is missing, repeated, oversized, undecodable, unverifiable or different is the field
  problem `freshness`. Nothing is journalled, and the log never carries the envelope bytes.
- **Unchanged freshness.** It needs no header. A header sent anyway must still verify and equal.
- **Rotation.** A trust-root rotation is two PUTs: the new roots with `freshness` unchanged, then the new root's
  timestamp.
- **Clock.** With trusted time, `issued_at_s` may be at most 300 s ahead (`MAX_ISSUED_AHEAD_S`). The agent has no
  SEAM-06 trusted time today, so it skips only that bound and logs a WARN with `f.clk = "unqualified"`. The signature
  and the strictly-greater sequence always apply.
- **Idempotency.** The `Idempotency-Key`'s body digest also covers the decoded envelope: SHA-256 over the domain tag
  `nv-stx/mgt/trust-put/v1`, the body digest and the envelope's SHA-256. So the same key and body with another
  envelope, or with none, is `ERR_IDEMPOTENCY_KEY_REUSED`, never a replay. Without a header the digest is the plain
  body digest, as before (`mgmt/package.rs` `trust_put_digest`, `check_trust_timestamp`).
- **Audit.** `mgt.trust.updated` gains the optional fields 6 `freshness_sequence` and 7 `timestamp_sha256`.
- **Registry.** The route declares the optional request header and a 422. It stays non-delegable.
- **CLI.** `nv-stxctl trust update … --timestamp <envelope file>` sends the header.

[PROPOSED] (operator ruling M1, 13 November 2026) **The model this rule gives.** Trust-root rotation is
node-admin authorised: the two-step PUT that replaces the roots is a node-admin action, as setting the trust policy
already is. The trust timestamp guards against replay and rollback of an older trust snapshot. It does not guard
against a hostile node admin, who can rotate to roots of their own and sign their own freshness. Cross-signed rotation,
where the old roots sign the new ones, is a recorded future hardening item with no code today (SEAM-19 §3.15).

[PROPOSED] (#2128 e052064e6 and #2138 298ebb150, lane nv-stx3; SEAM-17 owner rulings, 13 November 2026) **SEAM-17
§3.12, Role and provider upgrades: who, and the warning.**
- **Who.** `/v1/system/service-upgrades` serves `native-dependency` only, as `InstallRelease` with the result
  `installed`; every other kind is refused as SEAM-19 §3.19 states. (Since then it also serves `data-service` and, from
  OQ-D0-17 (B) slice 3, `third-party-runtime`; §3.14.2 lists the served kinds.) Two callers are allowed:
  - an unrestricted `node.admin` session on `agent.mgmt`, which sees and starts every service upgrade;
  - a console channel request that passed SEAM-23 §3.12 as the binding's console delegate under channel group 4
    `core_upgrade`.
- **What the delegate may do.** The plan, the start and the view are `channel_delegable` in that group; the list and
  `/cancel` stay non-delegable. The delegate sees and starts only an upgrade its own binding planned (the operation's
  `initiated_by`). Another principal's upgrade (a node administrator's or another binding's), an unknown one, and a
  corrupt one it may not see all answer the same concealed 404 `ERR_CONCEALED_NOT_FOUND` (INV-MGT-09;
  `mgmt/package/service_upgrades.rs` `visible`, `corrupt_answer`; `mgmt/console/dispatch.rs`). The delegate's plan has
  origin `console_channel`.
- **The warning.** A service upgrade is a plugin/provider change, so the plan's 201 and the start's 202, and their
  replays, carry `installation::plugin_change_warning()` (the MVP §20 L1456 text) with no confirmation step
  (INV-MGT-21). The view carries none, and the list and cancel are not served.

[PROPOSED] (#1499, S0.7 WP-M0-07 task 7, lane nv-stx; on main at 37db58636) **SEAM-17 §3.12, Auth: node-local
accounts.** `GET /v1/system/accounts` (`system.accounts.list`), `POST /v1/system/accounts` (`system.accounts.create`,
audit code 39) and `POST /v1/system/accounts/{principal_id}/disable` (`system.accounts.disable`, audit code 40) are
`Builtin` rows, node authority, node.admin only; the claim's restricted host-maintenance session is refused, as on
every other node.admin route. A node administrator grants only `node.operator` and `node.read-only` (SEAM-14 §3.19).
Each create or disable is one batch of its `0x8060` record and its J1 record (`mgt.account.created` 0x0007000D or
`mgt.account.disabled` 0x0007000E, SEAM-18 §3.6); `Idempotency-Key` is required on both
(`services/nv-stx-agent/src/mgmt/accounts.rs`). A disabled account's sessions stop at their next use: a session whose
account is no longer active answers 403 `AUZ_PRINCIPAL_INACTIVE` on `agent.mgmt`, never a 401
(`mgmt/session.rs`). §3.24.1 verbs: `nv-stxctl accounts list`, `accounts create --login <l> --roles <r>[,<r>]
--password-file <f> [--idempotency-key <k>]` (the password only from a 0600 file the caller owns, never argv) and
`accounts disable <principal_id> [--idempotency-key <k>]` (`tools/nv-stxctl/src/remote.rs` L63-66). The route still
requires the header; since #1991 (WP-D1-14 task 3) `nv-stxctl` generates a key when `--idempotency-key` is absent, and
a failure ends with that key and the command that replays it.

[PROPOSED] (#1328, lane nv-stx3) **SEAM-17 §3.12, Evidence: the audit read window.** `GET /v1/system/audit` reads
only its page window: it asks the store for `page_size` + 1 records above the cursor's position
(`JournalBootstrapStore::audit_records`), never the whole history.
- **Locks.** The store's locks are held only briefly: to check that the journal is settled, to list the `audit-`
  files that can hold a record above the position (with the list's generation), and to copy at most that many live
  records. The files are read outside the locks, so a writer never waits for the history.
- **Recheck.** The locks are then taken again: the journal must still be settled and the list's generation
  unchanged.
- **Retry.** A listed file that vanished, was renamed or is unreadable, or a list that changed, means one retry from
  the start. A second miss is 503 `ERR_DEPENDENCY_UNAVAILABLE`, never a short or empty page.
- **Unchanged.** The page, `next_cursor` and unreadable items are as before.
- **OpenAPI.** A row with `RouteSpec.page_bounds` declares the `page_size` (integer, minimum, maximum and default
  from its bounds) and `cursor` query parameters in the generated document (§3.5); `system.audit.list` declares
  1..=500, default 100.

### 3.13 Host installation journal

[ARCH] A bounded, crash-safe local host journal holds package artifacts/digests, trust and node credentials,
consumed claims, cluster association, installation/configuration generations, local operations and audit, in
the ordinary OS state area with atomic persistence and resource bounds; it holds no customer objects,
namespace catalogue, billing ledger or substitute quorum; it is never merged into customer metadata; enrolled
security/admission/revocation floors survive provider removal and missing/corrupt state; failure to persist a
mutation/audit record rejects that mutation while read-only diagnosis continues (ADMIN §1.1 L36; MVP §20 L1418;
PCFG §1 L15; COV §3 L79; MKT §16 L712). State compaction cannot discard required security records or
acknowledge unaudited mutations (MVP §3 L206). Default core-owned mutable state budget is at most 16 MiB
(MVP §3 L197, proposed engineering target). The file location, filesystem and fsync policy of the state area
are SEAM-19; the MGT payload schemas and the content of each mutation batch are this seam.

#### 3.13.1 Format ownership and record mapping

File layout, frame header, record-type numbering, payload encoding (deterministic CBOR), batch framing,
compaction and replay are SEAM-19 §3.20. This seam owns only the payload schemas of the records below whose
payload owner is MGT, published as `schemas/records/mgmt/host-journal-mgt.v1.cddl` (integer keys,
`payload_version = 1`); for the other rows it names the SEAM-19 record that holds the management state and that
record's payload owner [PROPOSED]. Every type below is registered in SEAM-19 §3.20, whose record names and payload-owner
column are copied here unchanged; a disagreement about an owner goes through SEAM-19's change protocol, never a divergence here.

| Management record | SEAM-19 type | Critical | Payload owner | Content (MGT view) | Security floor (never compacted away) |
|---|---|---|---|---|---|
| `NodeIdentity` | `0x8010` `NodeIdentityRef` | yes | ID (SEAM-13) | `node_id`, management public key reference, key generation, activation time | yes |
| `TrustAnchor` | `0x8011` `TrustPolicy` | yes | DEP | Package-trust roots, console expected-trust, revocation lists with generation | yes |
| `LocalAccount` | `0x8060` `LocalAccountVerifier` | yes | AUZ (SEAM-14) | Username, password verifier (qualified KDF output), roles at node authority, state, credential generation | verifier: replaced, never logged |
| `Session` | `0x0061` `SessionRevocation` | no | AUZ (SEAM-14) | Token hashes, principal, issuer, audience, expiries, generation; revocations | no (expired ones compacted) |
| `EnrollmentClaim` (pending, all kinds) | `0x8023` `EnrollmentClaim` | yes | MGT / CON | Kind (code per §3.17.1: 1 `console_pairing`, 2 `transfer`, 3 `reauthorization`, 4 `node_activation`, 5 `cluster_join`), secret hash, expiry, state, consumer identity ((0.15) payload v1 below: the `node_activation` body holds claim ID, secret hash and generation, state, consumer, revision and the node realm, and no expiry until payload version 2); for console claims the sealed `device_code`, `request_nonce` and request ID (SEAM-23 §3.4.2), carried as a sub-map whose CDDL SEAM-23 contributes in `host-journal-con.v1.cddl` and which `host-journal-mgt.v1.cddl` references; a consumed `node_activation` or `cluster_join` claim stays here with `state = consumed`, a consumed console claim moves to `0x8020` | consumed claims: yes [ARCH] (DIST §2.1 L51) |
| Consumed `console_pairing`/`transfer`/`reauthorization` claim | `0x8020` `ConsumedClaim` | yes | CON (SEAM-23 §3.5.1) | Claim ID, kind, consumption binding | yes |
| `ConsoleBinding` | `0x8021` `ConsoleBinding` | yes | CON (SEAM-23 §3.5.1) | Console identity, binding and credential generations, delegated groups, card ceiling, channel flag, state | revocation history: yes |
| `ClusterAssociation` | `0x0022` `ClusterAssociation` | no | TOP / CON | `cluster_id`, association generation, cluster authority endpoints | yes |
| `StagedArtifact` | `0x8030` `VerificationRecord` + staged state | yes | DEP | `artifact_kind`, release identity, size, verification result, signature/provenance status, `development_epoch` at acceptance | no (removed with the artifact) |
| `UploadSession` | `0x0031` `UploadProgress` | no | DEP / CON | Expected digest/size, received ranges, expiry, authority binding | no |
| `Installation` | `0x8032` `InstallationRecord` | yes | DEP / EXT | Package/release/digest, desired/effective state (SEAM-16 §3.7.2), generation, revocation floor | revocations: yes |
| `InstallationConfig` | `0x8033` `LocalConfigGeneration` | yes | DEP / MGT | Materialized desired configuration (secrets as references only), schema digest, per-field source | no (older generations compacted once superseded and effective) |
| `Operation` | `0x0040` `OperationRecord` | no | MGT | §3.7 | no (retention §3.7) |
| `IdempotencyRecord` | `0x0042` `IdempotencyRecord` | no | MGT / ERR (record fields SEAM-20 §3.16) | Key, `binding_digest`, state, operation ID, stored result, audit reference | no (retention §3.6) |
| `ExternalEvidence` | `0x0043` `ExternalEvidence` | no | MGT / TEL | Bounded body of one SSH/OS evidence item imported after a core outage (§3.18.7); the authoritative record is the `dev.os_action.reconciled` audit event (`0x0100`), which carries this body's SHA-256 [ARCH] (ADMIN §3 L106) | as the referencing audit event |
| `AuditRecord` | `0x0100` `AuditRecord` (audit segments) | no | TEL (SEAM-18 §3.5) | Node-local audit event | until exported or retention policy, never silently (§6.3) |
| `DevelopmentMode` | `0x8050` `DevelopmentModeTransition` | yes | DEP (SEAM-19 §3.21) | Read here only; this seam writes nothing to it | full history: yes [ARCH] (PDE §3 L60) |
| `DebugGrant` (retired by operator ruling q78 (9 November 2026); never reused), dev-session grants | `0x0051` `DevelopmentGrant` (record number kept) | no | MGT / CON | Grant ID (retired kind), session, target build, capabilities, `development_epoch`, expiry (§3.18.4) | no |
| `LocalResourcePolicy` | `0x8070` `ResourcePolicy` | yes | DEP / ADM | Revision-checked local resource/queue/cache/log policy (ADMIN §1.2 L54) | no |
| `CoreUpgrade` | `0x8041` `CoreUpgrade` | yes | DEP (SEAM-19 §3.18) | §3.15 projection | until terminal + retention |
| `RecoveryPolicy` | `0x8012` `RecoveryPolicy` | yes | MGT / AUZ | Recovery identity public keys (algorithm profile SEAM-13), policy generation, allowed operations | yes |
| `NodeDesiredConfig` | `0x8081` `NodeDesiredConfig` | yes | MGT | Node-scope desired configuration document digest and body (§3.22) | latest effective: yes |
| Revocation floors | folded into SEAM-13 `IdentityFloors` `0x8013` (new in SEAM-19) for identity/admission floors, CON `0x8021` `revoked_credential_floor` for console credentials, and `0x8032` (`Revoked { floor }`) for installations | yes | ID / CON / DEP | Highest revoked generation per credential, binding and package | yes |

The batch rule (SEAM-19 adopts it) [PROPOSED; ARCH ordering (ADMIN §3 L100)]: a node-authority mutation is one
SEAM-19 batch (`batch_start` … `batch_end`) containing the changed records, its `Operation`, its
`IdempotencyRecord` and its `AuditRecord`, acknowledged after one `fdatasync`; a batch without `batch_end` at
replay time is discarded as a whole. Group commit may combine batches arriving within 5 ms [PROPOSED].

(0.15) [PROPOSED] **The `0x8023` `EnrollmentClaim` payload, version 1** (`host-journal-mgt.v1.cddl`; WP-D0-05 S4b).
This seam defines every byte of it: the envelope and the kind-4 `node_activation` body.
- **Envelope** `enrollment-claim-v1 = {1: kind, 2: body}`. `kind` is the §3.17.1 code, 1..5; any other kind is
  refused. A kind-4 body must decode as `node-activation-claim-v1`. Bodies of kinds 1, 2, 3 and 5 are well-formed
  nvstx-dcbor-v1 items that the node-activation reader does not interpret. Their CDDL comes with their slices (the
  console sub-map from SEAM-23's `host-journal-con.v1.cddl`).
- **Kind-4 body** `node-activation-claim-v1`:

  | Key | Field | Rule |
  |---|---|---|
  | 1 | `claim_id` | 16-byte `EnrollmentClaimId` |
  | 2 | `secret_hash` | SHA-256 (32 bytes) of the secret's text; never the secret |
  | 3 | `secret_generation` | uint ≥ 1 |
  | 4 | `state` | 1 open, 2 consumed |
  | 5 | `consumed_by` | 16-byte `PrincipalId`, present exactly when the state is consumed |
  | 6 | `rev` | uint ≥ 1 |
  | 7 | `realm` | the node realm's 16-byte `RealmId` |

  The node realm is written once, with the claim, and reused at every start, never minted again (SEAM-14 §3.19).
  There is no expiry field yet: the claim lifetime is open (S4 gate S4-4) and arrives as payload version 2.
- **Common rules.** Integer keys and `payload_version = 1`; an unknown key or an unknown version is refused.
- **Codec.** `nv_stx_auth::node::journal`. The crate that owns SEAM-14's `ActivationClaim` implements this seam's
  bytes, so it consumes SEAM-17 here. Golden vectors come from the independent reference
  `tools/fixture-ref/auz_host_journal_ref.py`.
- **Fold.** A reader folds `0x8023` kind-4 records in journal order, and the latest is the claim. These are
  corruption, never "latest wins", and leave the store refused (`MGT_LOCAL_PERSIST_FAILED` for mutations, never an
  unclaimed node) [ARCH] (ADMIN §1.1 L36):
  - a second `claim_id` or a changed `realm`;
  - a `rev` that does not increase;
  - `consumed` followed by `open`.

  A consume writes the consumed claim and the first administrator's `0x8060` in one batch.

[PROPOSED] Forbidden content, enforced by a schema lint on `host-journal-mgt.v1.cddl` and on the decoded journal:
tenant, namespace or bucket records, object names, product local-user records, billing records, secret values or
plaintext key material. (0.16) That includes session tokens and claim secrets in any `0x0040` or `0x0042` result:
on the secret-bearing routes of §3.10.5 the `0x0042` result is `{http_status, resource_id}` only (INV-MGT-56).
[ARCH] basis (ADMIN §1.1 L36; CPD §1 L41; MKT §1 L33; MKT §9 L306).

Subsections 3.13.2 (record framing) and 3.13.3 (record types) of the first draft are retired: framing is SEAM-19
§3.20 and the record mapping is §3.13.1.

[PROPOSED] (#1210, lane nv-stx3) **SEAM-17 §3.13.1:** the `0x0040 OperationRecord` payload v1 (keys 1-12, code tables, fold rules) per S6-R13, published in host-journal-mgt.v1.cddl. Owner nv-stx3.

#### 3.13.4 Budget and reserves

| Item | Default | Rule | Tag |
|---|---|---|---|
| Total state budget | 16 MiB | Identity, configuration, journal, audit, logs | [ARCH] target (MVP §3 L197) |
| Budget split, reserves and compaction | per SEAM-19 §3.20 | Budget split per SEAM-19 §3.20; audit reserve tiers per SEAM-18 §3.9. Recovery, `LocalOnly` and teardown (disable/revoke/remove) batches may use the reserve so an operator can always remove a broken provider; no mutation is ever acknowledged unaudited (MVP §3 L206); permitted reads and administrator recovery access continue when audited mutations are refused (MVP §16 L1195) | [ARCH] reserve capacity for diagnosis/recovery (MVP §3 L204, L206); split [PROPOSED] by SEAM-19 (closes the MVP §16 L1195 open point for node scope; OD-MGT-09) |
| Package staging and cache | separate budget, default 2 GiB, reported separately | Not counted in the 16 MiB | [ARCH] separately bounded (MVP §3 L197; DIST §4 L119); 2 GiB default [PROPOSED] (SEAM-19 `staging_budget_bytes`) |

#### 3.13.5 Replay and corruption

[PROPOSED] Replay follows SEAM-19 §3.20: a torn final frame is truncated and an incomplete batch discarded; any
other corruption (CRC mismatch before the tail, sequence gap, unknown critical record type) puts the journal in
SEAM-19's `ReadOnly` state: the management listener serves discovery, readiness, logs and diagnostics; every
mutation returns kind `resource_exhausted` (`MGT_LOCAL_PERSIST_FAILED`); `/v1/recovery` stays available. The host
never treats a missing or corrupt journal as an unclaimed node [ARCH] (ADMIN §1.1 L36): if `NodeIdentity` cannot
be read but the card management key exists (SEAM-13), the host refuses to create a new activation claim and
requires recovery.

### 3.14 Packages, uploads, catalogue and system installations

SEAM-16 owns the package manifest, `PackageVerifier` semantics, installation/binding resolution and worker
execution; SEAM-19 owns the artifact container and signature envelope. This seam owns the routes, resource
projections, upload sub-protocol and lifecycle state exposed to clients.

#### 3.14.1 Catalogue and package resources

[ARCH] Package availability, installations and activation are separate resources; a package can be available
but uninstalled, installed but inactive, selected with `none` for an optional capability, or configured but
failing; listing never activates anything (ADMIN §5 L158; MVP §15 L1035; DIST §5 L127-L134; CPD §6 L255).
Upload or registration creates no installation or activation (MKT §9 L296; ADMIN §5.2 L200). Built-in package
discovery and private/offline installation work without a public marketplace account (MKT §9 L298).

Inventory projection (common to catalogue, packages and installations) [ARCH] fields (ADMIN §5 L174; MKT §9
L300); field names [PROPOSED]:

| Field | Type | Notes |
|---|---|---|
| `package_id`, `release_id`, `version` | string | Immutable release identity |
| `artifact_digest` | `sha256:<64 lowercase hex>` | Whole-artifact digest (SEAM-19 §3.14 `artifact_digest`) |
| `artifact_kind` | SEAM-19 `ArtifactKind` (OD-DEP-09): `core`, `data-service`, `kms-service`, `management-service`, `provider`, `plugin`, `native-dependency`, `third-party-runtime`, `profile` (`debug-tool`: retired kind (q78), refused at staging; a reservation naming it is 501 `ERR_UNSUPPORTED`; never reused) | §3.14.2 permission table; §3.15 for `core` |
| `publisher`, `trust_class`, `execution_class` | string | From the verified manifest (SEAM-16) |
| `supported_scopes` | array of `system`, `tenant`, `namespace`, `bucket` | Package admission decides [ARCH] (PCFG §3 L54) |
| `api_version`, `abi_version`, `sdk_version`, `target` | string | CPU/OS/BSP/ABI target |
| `signature_status` | `verified` \| `not_required_development` \| `invalid` \| `missing` | [ARCH] values for development (PDE §3 L62; DIST §2.1 L53) |
| `provenance_status` | `verified` \| `unverified` \| `invalid` | [ARCH] (PDE §3 L62) |
| `admission` | `{state, reason, generation, development_epoch}` | |
| `config_schema` | link + `schema_digest` | §3.16 |
| `capabilities`, `hooks` | arrays | Declared |
| `entitlement`, `license` | object | Informational at node authority |
| `installation_scope`, `desired_version`, `effective_version`, `state`, `reason` | | Installations only |
| `bindings_visible` | array | Caller-visible current bindings only; never a historical dependency scan [ARCH] (ADMIN §5 L174) |
| `limits`, `resource_use`, `permitted_actions` | | |

`POST /v1/system/plugin-packages` at node authority [PROPOSED] registers an already staged artifact (body:
`{"staged_artifact_digest": "sha256:..."}`) or an offline signed bundle that was uploaded through §3.14.2; it
never fetches from a URL. On the console authority the same path requests an import from a configured registry
(ADMIN §5.2 L198; SEAM-23). Tenant private packages use `/v1/tenants/{tenant_id}/plugin-packages` at cluster
authority (ADMIN §5 L163), dispatched to CP-023.

#### 3.14.2 Upload sessions

[ARCH] `POST /v1/system/plugin-packages/uploads` reserves a bounded session with expected digest, total size,
immutable release identity and expiry; `GET .../uploads/{upload_id}` returns progress/received ranges;
`PUT .../{upload_id}/chunks/{offset}` transfers bounded chunks with checked offsets, lengths and chunk digests;
`POST .../{upload_id}/complete` verifies the full artifact and creates or resolves the immutable staged record;
`DELETE .../{upload_id}` aborts and reclaims staging; the same contract serves console import, card receipt and
direct offline CLI upload; completion means verified staging under the current mode policy only; an unsigned
development upload and its activation bind the same node identity, console binding and development epoch; a
mode change invalidates stale acceptance (ADMIN §5.2 L200; DIST §6 L149). Per-session and aggregate byte,
concurrency, time and disk limits, conflicting-chunk rejection, idempotent identical retries, durable resume
after restart and no execution of a partial package (ADMIN §5.2 L202; DIST §4 L117).

```rust
// crates/nv-stx-mgmt-api/src/package.rs
pub struct UploadReservation {
    pub artifact_kind: ArtifactKind,          // SEAM-19 ArtifactKind (OD-DEP-09); immutable for the session (OD-MGT-05)
    pub release: ReleaseIdentity,             // package_id, release_id, version
    pub expected_digest: Sha256Digest,
    pub total_size: u64,                      // bytes
    pub expires_in_s: Option<u32>,            // default 86_400, max 604_800
}
pub struct UploadSession {
    pub meta: ResourceMeta,                   // id "pu_..." (SEAM-16 PackageUploadId, SEAM-02 0x004E; OD-MGT-18)
    pub reservation: UploadReservation,
    pub state: UploadState,                   // Open | Completing | Verified | Failed | Aborted | Expired
    pub received: Vec<ByteRange>,             // merged, verified ranges
    pub max_chunk_bytes: u32,                 // 8 MiB default
    pub bound_to: UploadBinding,              // authority, principal, console binding (if via channel), development_epoch
    pub expires_at: Rfc3339Millis,
    pub verification: Option<VerificationResult>, // signature_status, provenance_status, target/ABI result
}
```

| Step | Request | Rule [PROPOSED unless tagged] |
|---|---|---|
| Reserve | `POST .../uploads` + `Idempotency-Key`; body `UploadReservation` | The permission action and channel group depend on `artifact_kind` (table below); `total_size` ≤ 2 GiB (§3.27); reserved bytes count against the staging budget at reservation time. Refusals as built (#1405): a single `total_size` above the whole effective staging budget can never fit and is 413 `ERR_LIMIT_EXCEEDED`. An aggregate refusal is the transient `ERR_RESERVE_EXHAUSTED` (kind `resource_exhausted`, retry `after_change`) at its registry status. It covers the sum of open and completing reservations plus this one exceeding the budget, and the host already holding 32 sessions. Either refusal journals and creates nothing. Reconciling this with SEAM-19 §6 `DEP_STAGING_BUDGET_EXHAUSTED` is owed until SEAM-19 classifies that code. As built (#915, commit 34aa2ea071), one verification stages at a time, so the staging budget is also the aggregate one: a Complete of an `Open` session (current mode and epoch, no chunk write in flight) while another session on the host is `Completing` is refused with `ERR_RESERVE_EXHAUSTED` (retry `after_change`), before the coverage check and before any operation or journal write. A repeated Complete of the session that is itself completing still answers its 202 and operation (`services/nv-stx-agent/src/mgmt/package.rs` `complete`, L4140-4145, L4159-4162 and L4207-4213 at 3bda878b50). As built (#3805, commit 833ed6c00a; `reserve_exhausted`, `package.rs` L1014-1020), every `ERR_RESERVE_EXHAUSTED` refusal of a package upload carries `params.budget`, naming the budget that decided it: `sessions` (32 sessions held), `staging_bytes` (the reserved sum), `journal_floor` (less than 256 KiB left in the journal's state share, or the share unreported; reserve L3836-3877) or `busy` (the one-verification Complete refusal). Registry-level params are not registered yet: `err.v1.toml` refuses a `params` list until SEAM-20 §3.9's `schemas/errors/detail-keys.v1.toml` exists (`tools/xtask/src/errors_registry.rs` L960-965) [PROPOSED] |
| Chunk | `PUT .../uploads/{upload_id}/chunks/{offset}`; headers `Content-Length`, `nv-stx-chunk-sha256: <hex>` | `offset + len ≤ total_size`; `len ≤ max_chunk_bytes`; digest checked before the range is recorded; identical overlapping bytes → 200 (idempotent); different bytes → 409 kind `state_conflict` (`MGT_UPLOAD_RANGE_CONFLICT`); at most 4 concurrent chunk writes per session |
| Inspect | `GET .../uploads/{upload_id}` | Returns `received` ranges so a client resumes by digest and offset [ARCH] (MVP §15 L1033) |
| Complete | `POST .../uploads/{upload_id}/complete` + `Idempotency-Key` | 202 + operation; requires full coverage; verifies whole-artifact digest, then layout/extraction safety, target/ABI, signatures/provenance under the current mode policy [ARCH] (DIST §4 L117-L121); result is a `StagedArtifact` record, nothing is installed |
| Abort | `DELETE .../uploads/{upload_id}` | Reclaims staging; an expired session is reclaimed by the host within one compaction cycle |
| Mode change | Any development enable/disable | Every `Open`/`Completing` session bound to the old epoch becomes `Failed` with kind `fenced` (`DEP_MODE_EPOCH_STALE`); verified unsigned artifacts become ineligible [ARCH] (ADMIN §5.2 L200; PDE §3 L68) |
| Expiry | `expires_at` passed | Further chunk or complete requests fail with kind `state_conflict` (`MGT_UPLOAD_EXPIRED`); the client starts a new session |

[PROPOSED] `nv-stxctl plugins upload` (§3.24.2) derives its two `Idempotency-Key`s from the uploaded bytes instead
of drawing random ones (§3.24.1). A retried run therefore replays the same reservation and completion rather than
opening a second session.
- **The keys.** Reserve is `ik_nvstxctl_r_<digest 32 hex>_<stream sha256 32 hex>_<size>` and complete is
  `ik_nvstxctl_c_…` of the same form. They are built from `UploadBytes {digest, total_size, stream_sha256}`: the first
  32 hex digits of `expected_digest`, the first 32 hex digits of the whole stream's SHA-256, and the decimal
  `total_size`. That is at most 90 bytes, inside SEAM-20 §3.14's 16-128
  (`nv_stx_mgmt_api::package::reserve_idempotency_key`, `complete_idempotency_key`; #988, revised by #2152
  1a44537ec).
- **Why the stream hash.** The artifact digest covers the manifest only. The signed, unsigned and differently signed
  builds of one release share it, so a digest-only key replayed the earlier upload's session for another build: a
  wrong-key build was reported as the signed one's result (S4.26 findings F1 and F2). The stream hash tells those
  builds apart.

Permission action, channel group and permitted consumers per `artifact_kind` [PROPOSED] (enumeration SEAM-19
OD-DEP-09). The uploads routes use `ActionSelector::ByArtifactKind` (§3.2): the reservation's kind selects the SEAM-14
action (grammar `mgmt:<operation>.<kind class>`, written to SEAM-14's `actions.v1.json` by codegen) and the SEAM-23
§3.5.3 channel group (`core` → 4 `core_upgrade`; every other kind → 2 `packages`); chunk, inspect, complete and abort
inherit the session's kind:

| `artifact_kind` | Reserve action (SEAM-14) | May be referenced by |
|---|---|---|
| `core` | `mgmt:system.plugin_packages.uploads.create.core` | `/v1/system/upgrades` only (§3.15) |
| `plugin`, `provider` | `mgmt:system.plugin_packages.uploads.create.plugin` | `/v1/system/plugin-packages` registration and `/plugin-installations` |
| `data-service`, `kms-service`, `management-service`, `native-dependency`, `third-party-runtime`, `profile` | `mgmt:system.plugin_packages.uploads.create.service` | `/v1/system/service-upgrades` (§3.12; mechanics SEAM-19 §3.19) |
| `debug-tool` (retired kind (q78); the reserve answers 501 `ERR_UNSUPPORTED`) | `mgmt:system.plugin_packages.uploads.create.debug_tool`: retired by operator ruling q78 (9 November 2026); not served; never reused | nothing |

Only `plugin` and `provider` may be referenced by `/plugin-installations`; `core` only by `/upgrades`; the others
only by `/v1/system/service-upgrades` (SEAM-19 §3.19 role upgrades). A reference from any other route fails with kind `validation_failed`
[ARCH] for `core` (ADMIN §1.1 L30; PDE §8 L167); [PROPOSED] for the other kinds.

Which of those kinds `/v1/system/service-upgrades` serves today [PROPOSED] (code-first, as built on main):
`native-dependency` (ends `installed`), `data-service` (ends `activated`, storage admission) and `third-party-runtime`
(ends `activated`: one TiKV store or PD member rolled, OQ-D0-17 (B) slices 1-3).
- The route answers `kms-service`, `management-service` and `profile` `unsupported_feature`
  (the agent's `kind_refusal`, `service_upgrades.rs:258`). Such an artifact can be staged but not applied, from node
  authority or the console alike.
- A `third-party-runtime` plan passes the kind check and goes to SEAM-19 §3.19 step (2)'s quorum gate
  (`services/nv-stx-agent/src/mgmt/package/service_upgrades.rs:279`, `tpr_gate`). Not quorum-safe or unknown is 409
  `DEP_ROLL_QUORUM_UNSAFE` with nothing journalled. Quorum-safe is 201 with the upgrade `planned`, journalled like
  every served kind.
- Its start is 202, and then the roll runs on the card's worker (SEAM-19 §3.19). Beyond every kind's start refusals,
  it is refused with `ERR_FAILED_PREREQUISITE` before any journal write in two cases: the kept manifest names no single
  member, or another `third-party-runtime` upgrade on the node is `running` or `awaiting_reconciliation`
  (`service_upgrades.rs:1002`).
- Its view is `planned`, `installing` (`running` or `awaiting_reconciliation`), `activated` (rolled, ready and
  resumed) or `failed` with the operation's code. It is never `installed`: `ServiceUpgradeView::check` refuses that
  state for any kind but `native-dependency` (`crates/nv-stx-mgmt-api/src/service_upgrade.rs:164`;
  `service_upgrades.rs:512`).
- The route is channel-delegable in group `core_upgrade` (§3.12). For every served kind, a SEAM-23 `ServiceUpgrade`
  job (§3.18.1) applies the artifact over the channel as the binding's console delegate. This closes OQ-D0-17
  (DEV-0 plan §10) for `data-service` and `third-party-runtime`.

```mermaid
stateDiagram-v2
  [*] --> Open: reserve
  Open --> Open: chunk accepted
  Open --> Completing: complete (all ranges present)
  Completing --> Verified: digest + policy checks pass
  Completing --> Failed: any check fails (inspectable outcome)
  Open --> Aborted: DELETE
  Open --> Expired: expires_at passed
  Open --> Failed: mode epoch changed
  Verified --> [*]
  Failed --> [*]
  Aborted --> [*]
  Expired --> [*]
```

[PROPOSED] (#1126, lane nv-stx3) §3.14.2 `UploadSession` sketch, `verification` comment (today L1532): `// signature_status, provenance_status,
abi_basis, target/ABI result`, and a new `VerificationResult` field row:

| Field | Type | Notes |
|---|---|---|
| `abi_basis` | string, `platform_release` | The inventory SEAM-19 §3.15 step 6 checked the artifact's `abi` keys against. Upload completion is inert staging, so it is always `platform_release`, the host ABIs the nv-stx release defines; installation re-checks against the installed host (SEAM-19 §3.15 "ABI basis"). Served only, derived from the staging policy at every read (also for a session resumed after a restart); never in the `0x8030` record. `installed_host` is reserved for an installation view [PROPOSED] (ADMIN §5.2 L200) |

OpenAPI: `schemas/openapi/nv-stx-management.v1.openapi.json` `VerificationResult` gains the required property
`abi_basis` (enum `["platform_release"]`), already in the code PR.

#### 3.14.3 System installations at node authority

[ARCH] `/v1/system/plugin-installations` and item routes provide configuration, enable, disable, revoke,
remove and status, with immutable configuration descriptors under production signatures or the local
development exception, ABI checks and bounded supervisor operations (ADMIN §1.1 L28; ADMIN §5 L164; MKT §9
L290). POST creates, GET lists/reads, PATCH with revision changes pinned release/configuration/desired state,
DELETE removes with documented drain/cancel parameters; revocation is distinct from disable and a revoked
release cannot restart by replaying an old enable (ADMIN §5 L172). Configuration/status distinguish staged,
waiting-for-dependencies, active, failed and removed (ADMIN §1.1 L36). Disable/revoke/remove never depend on
callbacks, valid settings or a present release (ADMIN §5.1 L192; PCFG §3 L79; MKT §9 L324).

```rust
pub struct InstallationCreate {
    pub release: ReleaseRef,                  // package_id + release_id + artifact_digest (pinned; no "latest")
    pub desired_state: DesiredState,          // Enabled | Disabled
    pub initial_config: Option<ConfigChanges>,// validated as a complete candidate before commit (PCFG §3 L77)
    pub resources: Option<serde_json::Value>, // admitted resource selection (schema per provider role)
}
pub struct InstallationPatch {                // all optional; If-Match required
    pub release: Option<ReleaseRef>,          // validated against the proposed release's schema (PCFG §3 L77)
    pub desired_state: Option<DesiredState>,
    pub config: Option<ConfigChanges>,
}
pub struct RevokeRequest { pub reason: String, pub mode: TeardownMode /* Drain{deadline_s} | Cancel */ }
// DELETE ?teardown=drain&deadline_s=300  or  ?teardown=cancel
```

State semantics are SEAM-16 §3.7.2; this section defines only the route bodies. [PROPOSED] Installation
responses carry the projection `effective_state` ∈ `staged | waiting_for_dependencies | active | failed |
revoked | removed` of SEAM-16 `EffectiveInstallState`; `revoked` carries `revocation_floor` and `reason`;
`waiting_for_dependencies` carries `missing[]`; `failed` carries `reason`. Transitions are exactly SEAM-16's:

| From → to | Trigger |
|---|---|
| `staged` → `waiting_for_dependencies` / `active` | `desired_state = enabled`; dependencies or executors not ready / ready |
| `waiting_for_dependencies` → `active` | dependencies ready on eligible executors |
| `active` → `staged` | `desired_state = disabled`, after drain or cancel completes |
| `active` → `failed` | crash loop, admission loss, provider failure |
| `failed` → `active` | explicit retry or a new generation only (never an automatic restart of a failed installation) |
| `active` / `staged` → `revoked` | `POST .../revoke` (immediate fence) |
| `revoked` → `staged` | a higher authority re-admits through a new admission generation only |
| `staged` / `failed` / `revoked` → `removed` | `DELETE`; an `active` installation is first drained or cancelled to `staged` by the same `DELETE` (`?teardown=drain` or `?teardown=cancel`) |

[PROPOSED] Every mutating response on installations (create, PATCH of release/config/desired state, revoke,
DELETE) carries `PLUGIN_CHANGE_WARNING` (§3.9) and creates an operation when it changes runtime state. A
selected provider that is missing makes the dependent operation fail with kind `plugin_missing`
(`EXT_PROVIDER_MISSING`); it never becomes `none` [ARCH] (ADMIN §5 L180).

[PROPOSED] **As built on main** (#1908 103face8e, S2.2 tasks 5b, 5c, 5d-a; #1909 4259febd2, the revoke; #1940
9341ef8a0, M3; #1969 e9839f185, 5d-b-3; #1934 c256f0b74, the `teardown` query in OpenAPI). The routes are node
authority, `Builtin`, role `node.admin`, feature `API-B29`, `channel_delegable`; the mutations are in channel group
`installations`, and the view and `GET /v1/operations/{operation_id}` in `observe` (`route-registry.v1.json`
L1437-L1750). Over the channel a binding's delegate reads and changes only an installation its own binding created,
and reads only operations it initiated; ownership is checked before the installation is read, and any other ID is the
concealed 404 (INV-MGT-09; `services/nv-stx-agent/src/mgmt/installations.rs` L53-L58). Every mutation answers only
after its host-journal batch's `fdatasync` (INV-MGT-07). Types: `crates/nv-stx-mgmt-api/src/installation.rs`.

- **PATCH** `…/{installation_id}` (`system.plugin_installations.update`): body `InstallationPatch` ≤ 16 KiB,
  `desired_state` `enabled` or `disabled` required; `removed`, `release` and `config` are `ERR_UNSUPPORTED`; any other
  value `MGT_FIELD_INVALID` (installation.rs L183-L199). `Idempotency-Key` and exactly one `If-Match` = the revision
  ETag `"r<n>"`, `n` the number of the installation's `0x8032` records: none is 428, stale 412. While an install is
  pending, 409 `DEP_GENERATION_CONFLICT`. An enable is refused on a revoked (`DEP_ARTIFACT_REVOKED`), failed
  (`ERR_UNSUPPORTED`) or removed or replaced installation (`ERR_FAILED_PREREQUISITE`) and needs its release still
  staged and eligible; a disable of a revoked installation is `DEP_ARTIFACT_REVOKED`. The state it already has
  journals nothing. Otherwise one batch: the `0x8032` record with the new desired state (effective state unchanged),
  the `plugin_installation` operation already `succeeded`, and the audit record (action 74). The 202
  `InstallationAccepted` carries the new `revision`. The provider set then stops or starts the instance's unit
  (agent installations.rs L903-L926, L688-L691).
- **GET** `…/{installation_id}` (`system.plugin_installations.get`): 200 `InstallationView` {`installation_id`,
  `target_instance`, `artifact_digest`, `generation`, `state` (effective), `desired_state` (`removed` derived from a
  removal), `revision`, `dep_code?`, `state_reason?`, `revocation_floor?`, `reason?`} with `ETag` `"r<n>"`.
  `state_reason` is `pending_unit_edge` while desired is disabled and the record still `active`, and
  `release_kept_reclaim_pending` once removed (installation.rs L366-L400; agent installations.rs L1135-L1180).
- **Staged DELETE** `/v1/system/plugin-packages/staged/{artifact_digest}` (`system.plugin_packages.staged.delete`):
  no body, no `If-Match`, `Idempotency-Key` required (same key and digest replays the 204, another digest
  `ERR_IDEMPOTENCY_KEY_REUSED`). 409 `EXT_PACKAGE_REFERENCED` while an installation in any state but `removed` pins
  the digest, an upload of it is `open` or `completing`, a provider runs from its release, or (a `core` artifact) it is
  the running core or named by an unsettled upgrade; the problem's `installations` param names a bounded list, a
  delegate's only its own. One batch: `0x8030` payload v2 `removed` and `ext.package.staged_removed` (action 75); the
  204 follows, then the tree is removed (`mgmt/package/staged_remove.rs` L1-L29).
- **DELETE** `…/{installation_id}[?teardown=drain|cancel]` (`system.plugin_installations.delete`): `teardown` at most
  once, default `drain`, anything else 422 `MGT_FIELD_INVALID`; over the channel no query is delegable, so always
  `drain`. `Idempotency-Key` required; a key the principal used on another operation of the installation, its revoke
  included, is `ERR_IDEMPOTENCY_KEY_REUSED` with nothing written. Removable: `failed` or `revoked` with no provider
  session up from its release, or `active`, desired enabled or disabled (5d-b-3 reverses 5d-a's 409 for an active
  installation), with nothing pending; otherwise 409 `EXT_INSTALLATION_ACTIVE`. One batch: the `0x8032` v3 `removed`
  record, for `drain` with a session up its `plugin_installation` operation (`running`), and `ext.installation.removed`
  (action 76). The answer is 200 `InstallationRemoved` {`installation_id`, `state` `removed`, `prior_state`,
  `teardown`, `state_reason` `release_kept_reclaim_pending`, `revision`, `operation?`, `warnings`}; `operation` is
  present only for a drain. The drain sends `SHUTDOWN`, waits up to 10 s (`REVOKE_DRAIN_GRACE`), then the helper's
  Stop; the operation's terminal rev, alone in its batch, is `succeeded`, or `failed` with `EXT_PROVIDER_STOP_FORCED`
  in `error_detail_code` when the provider was stopped without closing its session in time, or
  `awaiting_reconciliation` when the Stop is not known to have run. The forced stop is recorded only in that rev: the
  removal record and `ext.installation.removed` are the request-time batch, never rewritten (XO ruling R1, 12 November
  2026). `cancel` stops at once, with no operation. Release files stay (agent installations.rs L59-L82, L1300-L1312,
  L1330-L1345; `mgmt/providers.rs` L633; registry L1684-L1687).
- **Revoke** `POST …/{installation_id}/revoke` (`system.plugin_installations.revoke`): body `RevokeRequest` {`reason`
  required, 1..256 bytes of UTF-8 without a Unicode Cc or Cf character and not shaped like a token or key; `mode`
  `drain` (default) or `cancel`}; unknown members, `deadline_s` included, are 422 (installation.rs L276-L330).
  Only an `active` installation is revoked; anything else is 409 `EXT_INSTALLATION_ACTIVE`, and a kept manifest
  without a readable `security_version` is `DEP_MANIFEST_UNKNOWN_REQUIRED`, with nothing written. One batch: the
  `0x8032` v4 `revoked` record (floor, reason), the operation already `succeeded`, and `ext.installation.revoked`
  (action 77, with the mode, never the reason). The 202 is `InstallationRevoked` {`installation_id`, `state`,
  `prior_state`, `revocation_floor`, `operation`, `revision`, `warnings`}. The mode is then handed to the provider set
  in process only: `drain` sends `SHUTDOWN` and waits up to 10 s before the Stop, `cancel` (or no mode after a restart)
  stops at once (agent installations.rs L83-L104).
- **A create while a revoke or removal drain is pending** on the instance first stops that provider (waiting up to
  5 s, `PREEMPT_WAIT`); if the Stop does not execute, the create is refused `EXT_REVOKE_STOP_PENDING` with nothing
  journalled, and a cut-short removal drain's operation records the stop as forced (agent installations.rs
  L370-L383; `mgmt/providers.rs` L636).

### 3.15 Core upgrades

[ARCH] Core upgrade is node-scoped `/v1/system/upgrades` with `artifact_kind=core`, staged artifact digest,
expected core/mode generation and operation status; built-in, with no CP provider, TiKV or S3 dependency;
core artifacts never use `/plugin-installations` (ADMIN §1.1 L30; PDE §2 L27; COV §2 L60; PDE §8 L167). `POST
/v1/system/upgrades` validates and creates a plan against an already staged immutable core artifact; `GET`
exposes status; `POST /{upgrade_id}/start` begins; `POST /{upgrade_id}/cancel` only before an unsafe boundary;
checks cover target identity, CPU/BSP/ABI, expected core/configuration/mode generations, active signature
policy, resources and required drain; a lazily launched trusted host updater replaces and restarts the core
through OS supervision; node/console identity, revocation floors and durable development mode are preserved;
interrupted operations reconcile by stable IDs and actual loaded digests; the console never treats an upload
or lost connection as activation (ADMIN §1.1 L38; DIST §2.2 L71). Core upgrade is its own privileged operation
(MVP §3 L242).

[PROPOSED] SEAM-19 §3.18 owns the updater, the on-card record (journal type `0x8041` `CoreUpgrade`) and the state
set; this section is the management projection of that record. The resource identifier is the record's
`upgrade_id: OperationId` (SEAM-02 kind 0x0017): `POST /v1/system/upgrades` creates the `CoreUpgrade` operation
in state `planned`, so `{upgrade_id}` in the routes is that operation ID and no separate upgrade ID kind exists
(OD-MGT-18).

```rust
// crates/nv-stx-mgmt-api/src/upgrade.rs
pub struct UpgradePlanRequest {
    pub artifact_kind: ArtifactKind,          // SEAM-02 §3.7c (0.9); must be Core; anything else -> kind validation_failed
    pub staged_artifact_digest: ArtifactDigest, // SEAM-02 §3.7b; the staged artifact's identity (0.9)
    pub expected_core_generation: u64,        // current loaded core generation
    pub expected_config_generation: ConfigGeneration, // node desired-config generation (SEAM-02 §3.8; 0.9)
    pub expected_development_epoch: DevelopmentEpoch, // SEAM-02; §3.18
    pub drain: DrainPolicy,                   // Required{deadline_s} | NotRequired (validated against roles)
}
pub struct UpgradeView {
    pub meta: ResourceMeta,                   // meta.id = upgrade_id
    pub upgrade_id: OperationId,              // SEAM-19 CoreUpgrade.upgrade_id
    pub request: UpgradePlanRequest,
    pub state: CoreUpgradeState,              // SEAM-19 §3.18; wire values below
    pub unsafe_boundary_passed: bool,
    pub checks: Vec<PlanCheck>,               // name, result, detail: target_identity, cpu_bsp_abi, generations, signature_policy, resources, drain
    pub from_digest: ArtifactDigest, pub to_digest: ArtifactDigest, // SEAM-02 §3.7b (Q4)
    pub loaded_digest_after_restart: Option<ArtifactDigest>,
    pub failure: Option<Problem>,             // for failed_before_boundary / failed_after_boundary (SEAM-19 DepCode as detail_code)
    pub signature_status: String, pub provenance_status: String, // development artifacts labelled (PDE §3 L62)
}
```

`state` wire values (SEAM-19 `CoreUpgradeState`, snake case): `planned`, `started`, `draining`, `installing`,
`restarting`, `committing`, `completed`, `cancelled`, `failed_before_boundary`, `activation_uncertain`,
`failed_after_boundary`, `reverted_uncommitted`, `superseded_by_loaded` (q134, #3905). `installing` is the unsafe
boundary. `activation_uncertain` and `failed_after_boundary` are not terminal: the agent settles them by itself at
start (q134, XO 22 November 2026; `CoreUpgradeState::is_terminal` reads SEAM-19's one list,
`nv_stx_config::upgrade_record::StateCode::is_settled`; `crates/nv-stx-mgmt-api/src/upgrade.rs` L103-111).

Request and check JSON [PROPOSED] (0.9; nv-stx owner ruling D-B of 2 November 2026). Every object below refuses
unknown fields.

- `artifact_kind` is SEAM-02 §3.7c's text form. Any value other than `"core"` is kind `validation_failed`.
  `staged_artifact_digest` is SEAM-02 §3.7b's `"sha256:"` + 64 lowercase hex.
- The three expected values travel as decimal strings, never JSON numbers (SEAM-02 INV-DM-22):
  - `expected_config_generation` is SEAM-02's `ConfigGeneration`.
  - `expected_development_epoch` is `DevelopmentEpoch`.
  - `expected_core_generation` is SEAM-19's journal `core_generation` (a `u64`, not a DM generation). It is carried
    the same way, in canonical decimal: no sign, no leading zero, and `"0"` allowed.
- `drain` is an internally tagged object:
  - `{"mode": "required", "deadline_s": <u32>}`, where `deadline_s` is at least 1. `0` is kind `validation_failed`
    with field error `drain.deadline_s`.
  - `{"mode": "not_required"}`.
  - Any other `mode` is refused.
- A `PlanCheck` is `{"name": <string>, "result": "pass" | "fail", "detail"?: <string>}`.
  - `name` takes one of `target_identity`, `cpu_bsp_abi`, `generations`, `signature_policy`, `resources`, `drain`.
    The set is append-only: a client MUST tolerate an unknown `name`, and the server never sends a name outside it.
  - `result` is a closed set.
  - `detail` is at most 1024 UTF-8 bytes. It never carries a secret (INV-MGT-13), and it is omitted when empty.

Plan-check evaluation [PROPOSED] (0.12; nv-stx owner rulings Q1-Q8 of 2 November 2026, slice 4b).

**What the checks cover.** The six checks partition SEAM-19 §3.15's verification steps 1-14 exactly. That table
defines each step and its code; this one only assigns them. So all six pass if and only if the staged core verifies
under the node's current mode. Step 15 (persist) is not a plan check.

<!-- plan-check-partition:start -->
| Check | SEAM-19 §3.15 steps | Also | `detail` on fail |
|---|---|---|---|
| `target_identity` | 1, 2, 3, 4 | `artifact_kind` is `core` | the step's code, or `artifact_kind` |
| `cpu_bsp_abi` | 5, 6, 7, 9 | | the step's code |
| `generations` | none | all three expected values equal the node's current ones | each differing field, with both values |
| `signature_policy` | 10, 11, 12, 13, 14 | a development acceptance is valid only at the request's `development_epoch` | the step's code, else `DEP_MODE_EPOCH_STALE` |
| `resources` | 8 | none (SEAM-19 defines no disk-space check) | the step's code |
| `drain` | none | `not_required` fails while any data role (lb, storage, kms) runs; `required` passes | the running data roles |
<!-- plan-check-partition:end -->

**How the checks are evaluated.**
- **Steps run under the node's persisted mode only,** never a mode from the request (SEAM-19 INV-DEP-14).
- **Inputs are typed per-step outcomes.** The verifier's result enters the evaluator as one outcome per step: pass,
  fail with its code, or not run. Because each failure stops verification, every step after the first failure is
  not run.
- **Pass needs every step to pass.** A not-run step fails its check with "not evaluated", so the evaluation fails
  closed.
- **Home:** the evaluator is the pure `nv-stx-mgmt-api::upgrade::plan_checks`, which returns all six checks in the
  order above. The agent supplies the facts.

**What a fail does.**
- **At POST:** any failing check refuses `POST /v1/system/upgrades` as `validation_failed`, with all six checks in
  the problem, and no operation is created. The problem member that carries them is settled with the route,
  registered under SEAM-20.
- **At `/start`:** all six are re-evaluated. A newly failing check moves the operation to `failed_before_boundary`,
  and the view's `checks` carries the six.

The view [PROPOSED] (nv-stx owner rulings Q1-Q4 of 2 November 2026, slice 3b). `UpgradeView` follows §3.4's flattened
`ResourceMeta`, and reads tolerantly as a response type. A server never sends a view that breaks these rules, and a
client may report one that does:

- `meta.kind` is `"core_upgrade"`, `meta.id` is `upgrade_id`'s text form, and `meta.lifecycle_state` is `state`'s wire
  value.
- `unsafe_boundary_passed` equals whether `state` is at or past `installing`, and `request.artifact_kind` is `core`.
- `failure` is present in exactly three states: `failed_before_boundary`, `failed_after_boundary` and
  `activation_uncertain`.
  - For `activation_uncertain` it is an `outcome_unknown` problem (its `code` is `outcome_unknown`; another kind with
    `effect: "unknown"`, such as `internal`, is not this outcome, 0.11) with `effect: "unknown"` and `reconcile` of
    `{"kind": "operation", "id": <upgrade_id>}` (SEAM-20 §3.17). It is never reported as success or failure.
  - It is absent in every other state.
- `from_digest`, `to_digest` and `loaded_digest_after_restart` are SEAM-02 §3.7b `ArtifactDigest`s (SEAM-19's
  `artifact_digest`). `loaded_digest_after_restart` is omitted until the new core reports it.

| Transition | Trigger | Rule |
|---|---|---|
| (none) → `planned` | `POST /v1/system/upgrades` + `Idempotency-Key` | All checks evaluated; any failure → 422 with `checks`; `expected_*` mismatch → kind `revision_conflict`; development artifact outside development mode → kind of SEAM-19 `DEP_DEV_ONLY_ARTIFACT` [ARCH] (ADMIN §9.5 L344) |
| `planned` → `started` | `POST .../{upgrade_id}/start` + `Idempotency-Key` | Rechecks generations, `expected_development_epoch` and policy at start; journals `started` |
| `started` → `draining` | drain required | Roles drained over the supervisor channel (`Drain { kind: Upgrade, stage: Full }`, complete on `DrainProgress { state: Drained }` from every role, §3.21.1) |
| `started` / `draining` → `installing` | drain complete or not required; updater request `core-update` queued after the journal record (§2, SEAM-19 §3.6) | **Unsafe boundary**: the updater step journal records `installing` before the payload is installed; `cancel` now fails with kind `state_conflict` (`ERR_OPERATION_NOT_CANCELLABLE`; SEAM-19 `DEP_UNSAFE_BOUNDARY_PASSED`) |
| `installing` → `restarting` | updater restarts `nv-stx-agent` through OS supervision (SEAM-19 §3.18) | The management API is unavailable until the new core is management-ready |
| `restarting` → `committing` | new core starts | The new core reads record `0x8041` and compares its actual loaded digest with `to_digest` |
| `committing` → `completed` | loaded digest equals `to_digest` and the core is management-ready | `core_generation` + 1; the operation succeeds with the loaded digest reported |
| `restarting` / `committing` → `activation_uncertain` | no readiness within SEAM-19 `health_gate_s` and not committed, or the outcome cannot be established | Reported, never treated as success; reconciled by stable ID and loaded digest; no automatic rollback promise [ARCH] (DIST §5 L140; DIST §2.2 L71) |
| `restarting` / `committing` → `failed_after_boundary` | loaded digest differs from `to_digest`, or the new core fails | Explicit failure/recovery status with the actual loaded digest [ARCH] (DIST §5 L140) |
| `planned` / `started` / `draining` → `failed_before_boundary` | a recheck or the drain fails before `installing` | Drained roles resume |
| `planned` / `started` / `draining` → `cancelled` | `POST .../cancel` | Drained roles resume |
| `activation_uncertain` / `failed_after_boundary` → `reverted_uncommitted` | the agent itself at start, with no operator step (q134, which supersedes SEAM-19 OD-DEP-03's operator request for these two states; #3905, commit a06fd7ccd4): the loaded digest is `from_digest`, either already or after the agent's own reinstall of `from_artifact` through the updater path (SEAM-19 §3.18.2 R8) | Refused below the anti-rollback floor [ARCH] (MVP §18 L1321) |
| `activation_uncertain` / `failed_after_boundary` → `completed` | the agent at start: the loaded digest is `to_digest` and this process's `committing` gate is ready (R8 (a)) | [PROPOSED] (q134; `upgrade::reconcile`) |
| `activation_uncertain` / `failed_after_boundary` → `superseded_by_loaded` | the agent at start: `from_digest`'s artifact is gone and the loaded core verifies as an accepted signed core (SEAM-19 §3.18.2 R8) | [PROPOSED] (q134; `upgrade::supersede`) |

**Reconciliation after a restart** (0.13). "Reconciled by stable ID and loaded digest" in the rows above is SEAM-19
§3.18.2's table, implemented by `upgrade::reconcile`. It takes:
- the record's state, `to_digest` and `from_digest`;
- the loaded digest (`Loaded::Known` or `Loaded::Unknown`);
- whether the updater is active, and whether its journal reached "installed";
- the `committing` gate (`Gate::Ready`, `Expired` or `Pending`).

It returns one of:
- `Defer`;
- `NoOp`;
- `Resolve { events, state, dep_code, loaded }`. Its events are a path this table allows, and they end in `state`;
- `Revert` (q134, #3905): only for `activation_uncertain` and `failed_after_boundary`, the agent reinstalls
  `from_digest`'s kept artifact; when that artifact is gone, `upgrade::supersede` gives `superseded_by_loaded` for a
  loaded core that verifies, else `NoOp`.

The function makes no transition outside this table. Since q134 (#3905) it settles `activation_uncertain` and
`failed_after_boundary` by SEAM-19 §3.18.2's R8: L == `to` with a ready gate completes, with a pending gate it
defers, L == `from` is `reverted_uncommitted`, and anything else returns `Revert`, the agent's own reinstall of
`from_digest` (`crates/nv-stx-mgmt-api/src/upgrade.rs` `reconcile`, the R8 arm L336-357).

(0.14) The `committing` gate input comes from `upgrade::committing_gate(started_ms, now_ms, health_gate_s, ready)`,
which follows SEAM-19 §3.18.2's gate rule (INV-DEP-64):
- the start belongs to the agent process that entered `committing`, and is never persisted;
- no start, a clock that ran backwards, or the deadline passed gives `Expired`;
- readiness within the gate gives `Ready`;
- otherwise the gate is `Pending`.

**Local start (WP-D1-03, #1473)** [PROPOSED]. `agent.admin.local` serves `POST /local/v1/core/update`
`{"artifact"}`, root-only (uid 0 in the initial pid namespace), answering 202
`{upgrade_id, journal_seq, state, request}`; the CLI is `nv-stxctl core update --artifact`. It runs SEAM-19 §3.18's
`PackageHost::start_core_update`. Its `audit_code` is owed: a refused peer is audited `unrouted` (1).

### 3.16 Configuration engine (PCFG)

#### 3.16.1 Ownership

[ARCH] Every system provider, product-service plugin and tenant processing plugin exposes a versioned
configuration descriptor through the shared management API, sufficient for a console to build forms without
plugin-specific console code; configless plugins publish an empty object schema (PCFG §1 L11; MVP §15 L1057;
MKT intro L9; CPD intro L9). The built-in host broker loads static schemas from verified local artifacts
without a running plugin or marketplace (PCFG §1 L13; CPD §4 L167). System installations, tenant
installations, namespace provider selections and bucket bindings share one configuration engine (MVP §15 L1059;
ADMIN §5.1 L188; MKT §9 L312).

[ARCH] Delivery: M0 contract, M1 management API, SDK and local form preview; the production console consumes the
same contract later (PCFG header L7). Choice responses validate selected IDs even when absent from the current
page, and a configured value that is no longer eligible is shown as unavailable without being silently cleared
(PCFG §5 L105).

[PROPOSED] Split: this seam owns the descriptor profile (`schemas/config/pcfg/`), the pure validation engine
(`nv-stx-mgmt-api::pcfg`), the broker routes and callback message shapes. SEAM-16 embeds the descriptor in the
package manifest, admits it and runs callbacks in its sandboxed preview worker. SEAM-19/SEAM-23 sign and
deliver it. This resolves the ownership gap recorded by the readers (OD-MGT-06 confirms).

#### 3.16.2 Release descriptor

[ARCH] The release descriptor contains `descriptor_version`, `schema_version`, `schema_digest`,
package/release/digest identity, supported scopes and one schema per supported scope; stable field IDs map to
JSON Pointers; registration rejects unknown required descriptor features; callbacks and their input/output
schemas are declared (PCFG §2 L23). Schema identity/version/digest, UI metadata and callback code bind to the
signed immutable release (MKT §9 L316; CPD §4 L167).

```rust
// crates/nv-stx-mgmt-api/src/pcfg/descriptor.rs
pub struct ReleaseDescriptor {
    pub descriptor_version: String,           // "1"
    pub schema_version: String,               // author-controlled
    pub schema_digest: Sha256Digest,          // SHA-256 over the JCS (RFC 8785) bytes of the whole `scopes` array (R1 below) [PROPOSED]
    pub package_id: String,                   // packed form: must equal the artifact manifest's, else refused
    pub release_id: String,                   // registered form only: filled from the verified release (0.7)
    pub artifact_digest: Sha256Digest,        // registered form only: filled from the verified release (0.7)
    pub required_features: Vec<String>,       // descriptor features the broker must support, e.g. "x-nv-stx-step"
    pub scopes: Vec<ScopeSchema>,             // one per supported scope
    pub fields: Vec<FieldDescriptor>,
    pub callbacks: Vec<CallbackDecl>,         // validate | options; input/output schema digests
    pub configless: bool,                     // true => every scope schema is {"type":"object","additionalProperties":false}
}
pub struct ScopeSchema { pub scope: ConfigScope, pub schema: serde_json::Value /* JSON Schema 2020-12 */ }
pub enum ConfigScope { System, TenantInstallation, NamespaceProvider, BucketBinding }

pub struct FieldDescriptor {
    pub field_id: String,                     // stable; [a-z][a-z0-9_.]{0,63}; never reused for another meaning
    pub scope: ConfigScope,
    pub pointer: String,                      // JSON Pointer into that scope's schema instance
    pub requested_actions: FieldActions,      // view / edit / reset requested by the author; broker intersects (PCFG §2 L36)
    pub sensitivity: Sensitivity,             // Plain | SecretReference
    pub application: Application,             // HotReload | WorkerRestart | ServiceRestart | CreationOnly
    pub drain_required: bool, pub impact: Option<String>,
    pub unit: Option<UnitDecl>,               // wire unit, display unit, exact conversion factor (decimal string)
    pub presentation: Presentation,           // title, description, examples, group, order, advanced, widget hint
    pub options_resolver: Option<String>,     // name of a declared options callback
    pub removable_override: bool,             // whether `unset` is allowed
}
pub enum Widget { Toggle, Select, NumericInput, Slider, SecretReferencePicker, Text, TextArea, List, Group }
```

**Packed form and registered form** [PROPOSED] (0.7; owner ruling of 2 November 2026 on nv-stx4's WP-D1-06 task 4
Q5). The descriptor file packed inside an artifact (SEAM-16 §3.4 manifest `config` (`descriptor_path`), pinned by the artifact
digest) cannot carry the artifact digest: that digest is computed over the manifest that lists the descriptor.

- **Packed form.** It omits `release_id` and `artifact_digest`. If either is present, the release is refused at
  admission (`EXT_PACKAGE_REJECTED`, subcode `descriptor_invalid`; R2 below). It may carry `package_id`, and then it
  must equal the artifact manifest's, or it is refused the same way.
- **Registered form.** The `ReleaseDescriptor` registered at import or install takes `package_id`, `release_id`
  and `artifact_digest` from the verified release (SEAM-19 §3.15 verification). It never takes them from the
  author.
- **Binding.** The binding the [ARCH] rule above requires (PCFG §2 L23; MKT §9 L316; CPD §4 L167) holds. The
  descriptor's bytes are pinned by the artifact digest, and the identity is attached by the verifier, never
  self-declared.

**As built: the SEAM-17 owner's rulings R1-R5** [PROPOSED] (nv-stx3, SEAM-17 owner, 10 November 2026; contracts
follow code: `nv_stx_mgmt_api::pcfg`, the SEAM-16 V9 admission lint that `nv-stx-package` verify calls). R1 and R2
are here; R3-R5 are in §3.16.3, §3.16.4 and §3.16.8.

- **R1 `schema_digest`.** SHA-256 over the JCS (RFC 8785) bytes of the whole `scopes` array, so the scope names and
  their order are covered, not the scope schemas alone. Its JSON form is `sha256:` followed by 64 lowercase hex
  digits. V9 refuses a descriptor whose `schema_digest` is not the manifest's `config.schema_sha256` or not that
  SHA-256 (`EXT_PACKAGE_REJECTED`, subcode `schema_digest_mismatch`; `pcfg::admit_packed_descriptor`).
- **R2 refusal codes, by where the check runs.** At admission (SEAM-19 §3.15 step 8, SEAM-16 §3.6 V9) a descriptor
  outside the admitted profile is `EXT_PACKAGE_REJECTED` with subcode `descriptor_invalid` (`pcfg::Refusal`).
  `MGT_DESCRIPTOR_PROFILE_UNSUPPORTED` is a management request that names a `descriptor_version` or profile the node
  does not serve. `MGT_FIELD_INVALID` is a value that fails an admitted descriptor (configuration validate or apply,
  `PATCH P/config`).
- **Accepted as written.** `ConfigScope` and `Sensitivity` travel in snake_case (`system`, `tenant_installation`,
  `namespace_provider`, `bucket_binding`; `plain`, `secret_reference`); the exact-number `kind` is `integer` or
  `decimal`; the digest form is `sha256:` + lowercase hex.

#### 3.16.3 Supported schema keywords and nv-stx extensions

[ARCH] Pinned JSON Schema 2020-12 for structural validation plus a documented nv-stx profile;
`default`/`readOnly`/`writeOnly` annotations do not by themselves apply values or enforce authorization (PCFG
§2 L21); unknown formats are never treated as enforced (PCFG §2 L32); `$ref` resolves only within the pinned
bundle or pinned platform schemas, with no runtime URL fetching (PCFG §5 L111); no plugin JavaScript, HTML or
executable expressions (PCFG §5 L111; MKT §9 L322).

[PROPOSED] Admission accepts only these keywords; any other keyword makes admission fail with
`EXT_PACKAGE_REJECTED`, subcode `descriptor_invalid` (R2, §3.16.2; `MGT_DESCRIPTOR_PROFILE_UNSUPPORTED` is only a
management request naming a `descriptor_version` or profile the node does not serve), so no assertion is silently
ignored (stricter than, and consistent with, "registration rejects unknown required descriptor features", PCFG §2
L23). As built (R4, R5; SEAM-17 owner ruling, 10 November 2026; `nv_stx_mgmt_api::pcfg`): `$schema` is allowed only
on a scope's root schema; the scopes are listed in the fixed order `system`, `tenant_installation`,
`namespace_provider`, `bucket_binding`, each at most once; and every `x-nv-stx-*` keyword (`x-nv-stx-step`,
`x-nv-stx-exact-number`) is refused at admission: it is not admitted until the exact-arithmetic engine ships
(INV-MGT-19, §3.16.4), and the engine slice lifts both:

| Category | Keywords |
|---|---|
| Core | `$schema` (must equal `https://json-schema.org/draft/2020-12/schema`), `$id` (bundle-relative), `$ref` (`#...` or pinned platform IDs `urn:nv-stx:pcfg:*`), `$defs`, `$comment` |
| Structure | `type`, `properties`, `required`, `additionalProperties` (must be present on every object: `false` or a schema), `items`, `prefixItems`, `minItems`, `maxItems`, `uniqueItems`, `minProperties`, `maxProperties` |
| Choices | `enum`, `const`, `oneOf` (each branch a `const` with `title`), `anyOf` (structure only) |
| Conditions | `allOf`, `if`, `then`, `else`, `dependentRequired` |
| Strings | `minLength`, `maxLength` (required on every string), `pattern` (≤ 256 bytes, compiled with a linear-time engine), `format` from the admitted list |
| Numbers | `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `x-nv-stx-step`, `x-nv-stx-exact-number` |
| Annotations | `title`, `description`, `examples`, `default`, `readOnly`, `writeOnly`, `deprecated` (plain text only) |

Admitted formats [PROPOSED]: `date-time`, `duration`, `uuid`, `ipv4`, `ipv6`, `hostname`, `nv-stx-id`
(SEAM-02 text form), `nv-stx-secret-ref`. Each is validated by the broker; adding one is a profile change.

Field-level descriptor rules the engine enforces [ARCH] (PCFG §2 L27-L40; MKT §9 L314; ADMIN §5.1 L184):

| Element | Rule | Source |
|---|---|---|
| Types | `string`, `integer`, `number`, `boolean`, `object`, `array` and explicit nullable unions where allowed; no silent conversion of strings to numbers or booleans, or of empty strings to `null` | PCFG §2 L27 |
| Presence and defaults | Required/optional, a valid default if any, explicit `null` support and whether a local override can be removed; absence, `null`, `""`, `0` and `false` are distinct | PCFG §2 L28 |
| Whole numbers and decimals | Inclusive/exclusive bounds, exact increment and origin, precision/wire representation; whole-number controls reject fractions (§3.16.4) | PCFG §2 L29 |
| Finite choices | `enum`, `const` or disjoint `oneOf` branches each with `const` and `title`; labels never replace stable wire values | PCFG §2 L30; MKT §9 L314 |
| Dynamic choices | A named brokered options resolver with dependency field IDs, single/multiple selection, pagination/search contract and validity rules; never an arbitrary plugin-provided URL | PCFG §2 L31 |
| Text | Length bounds, bounded supported patterns, documented format and normalization; unknown formats are never treated as enforced | PCFG §2 L32 |
| Lists and nested objects | Typed items/properties, list length, uniqueness, required child fields and an explicit extra-property policy; SDK templates reject undeclared settings by default | PCFG §2 L33 |
| Conditionals | `if`/`then`/`else`, `dependentRequired` and supported composition; a bounded semantic callback for rules that cannot be declared | PCFG §2 L34 |
| Units | Canonical wire unit, display unit and exact conversion (bytes shown as MiB, ms shown as s); display conversion cannot change range or increment | PCFG §2 L35 |
| Scope and rights | System, tenant-installation, namespace provider/product or bucket-binding location, requested field actions and sensitivity; the broker returns effective view/edit/reset rights after intersecting parent grants and policy | PCFG §2 L36 |
| Presentation | Plain-text title, help, examples, group, order, advanced flag, approved widget hints (toggle, select, numeric input, slider, secret-reference picker) | PCFG §2 L37 |
| Application behaviour | `hot_reload`, `worker_restart`, `service_restart` or `creation_only`, with required safe drain and expected impact; framework rules may narrow what a plugin declares | PCFG §2 L38 |
| Hidden and disabled controls | Presentation only: never waive validation or permission checks, and hidden fields are never silently cleared | PCFG §2 L40 |
| Configless packages | Publish the SDK-generated empty object schema and reject undeclared settings; the configuration contract is never omitted | MKT intro L9; MKT §9 L322; MKT §9 L491 |
| Config versus data schema | A package's configuration schema is distinct from any data schema it applies to uploaded content | CPD §3 L133 |
| Optional transforms | Configuration APIs never make encryption, compression or deduplication mandatory; their absence or explicit `none` is a valid state | PCFG §1 L17 |

#### 3.16.4 Exact numeric rules

[ARCH] `integer` for whole numbers, `number` for decimals; `multipleOf` is a lattice based at zero;
`x-nv-stx-step: {"size": "<decimal>", "base": "<decimal>"}` asserts `(value - base) / size` is an integer,
`size > 0`, integral size/base for integer fields; when both apply both constraints hold; contradictory or
unusable controls are rejected at admission; tokens are preserved and validated with exact decimal/rational
arithmetic, never binary floating-point remainder, never rounding a submitted value; integers outside the
JavaScript safe range or high-precision decimals use a string wire value with `x-nv-stx-exact-number`
(`kind`, optional canonical-string bounds, inclusivity, optional `step`/`step_base`); canonical strings have no
exponent, leading plus, redundant zeros or negative zero; ordinary numeric fields never use a string-or-number
union (PCFG §2 L44-L50; MKT §9 L314).

[PROPOSED] Engine:

```rust
// crates/nv-stx-mgmt-api/src/pcfg/exact.rs
/// value = numerator / 10^scale, numerator arbitrary precision; parsed from the original JSON token text.
pub struct ExactDecimal { numerator: num_bigint::BigInt, scale: u32 }

pub const MAX_NUMERIC_TOKEN_CHARS: usize = 64;      // per field; a descriptor may lower it
pub const MAX_SCALE: u32 = 38;

/// Canonical exact-number string: -?(0|[1-9][0-9]*)(\.[0-9]*[1-9])? and not "-0".
pub fn parse_canonical(s: &str) -> Result<ExactDecimal, NumError>;
/// JSON token: same grammar plus JSON exponent form for ordinary `number` fields (exponents expanded exactly).
pub fn parse_json_token(tok: &str) -> Result<ExactDecimal, NumError>;

/// (value - base) / size is an integer  <=>  (value - base) mod size == 0 on a common scale.
pub fn on_step(value: &ExactDecimal, base: &ExactDecimal, size: &ExactDecimal) -> bool {
    let s = value.scale.max(base.scale).max(size.scale);
    let (v, b, z) = (value.rescale(s), base.rescale(s), size.rescale(s));   // exact integer rescale
    ((v - b) % z).is_zero()
}
pub fn is_multiple_of(value: &ExactDecimal, m: &ExactDecimal) -> bool { on_step(value, &ExactDecimal::zero(), m) }
```

Golden cases (from PCFG §7 L208 and §6 L189): `0.85` with `multipleOf 0.05` → accept; `0.3` with
`x-nv-stx-step {size 0.2, base 0.1}` → accept; `0.83` with `multipleOf 0.05` → reject; `3.5` for an `integer`
field → reject (`type`); `"18446744073709551617"` with `x-nv-stx-exact-number {kind: integer}` → accept and
round-trip byte-identical through SDK, CLI and server; `"1e3"` or `"+1"` or `"01"` or `"-0"` as an exact-number
string → reject; with a tenant ceiling narrowing `batch_size` to 128, `129` → `parent_limit_exceeded` with the
effective ceiling shown in `GET P/config-schema` [ARCH] (PCFG §6 L173, L189); mode `turbo` outside the enum →
reject.

**R5, exact numbers as built** [PROPOSED] (SEAM-17 owner ruling, nv-stx3, 10 November 2026): the engine above is not
yet built. Until the exact-arithmetic engine ships, every `x-nv-stx-*` keyword, `x-nv-stx-step` and
`x-nv-stx-exact-number` included, is refused at admission (`EXT_PACKAGE_REJECTED`, `descriptor_invalid`;
`nv_stx_mgmt_api::pcfg`), so no descriptor depends on exact arithmetic that does not run (INV-MGT-19). The slice that
ships the engine lifts both. The golden cases above that use them are the engine's, not admission's today.

#### 3.16.5 Configuration routes

`P` is an item path and `C` its collection [ARCH] (PCFG §3 L54): `/v1/system/plugin-installations/{installation_id}`,
`/v1/tenants/{tenant_id}/plugin-installations/{installation_id}`,
`/v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings/{binding_id}`,
`/v1/namespaces/{namespace_id}/provider-selections/{selection_id}`, plus identity-provider items (PCFG §3 L62)
and namespace-owned product settings through descriptor/preview links on their canonical resource (PCFG §3 L60).

| Route | Contract | Authority | Tag |
|---|---|---|---|
| `GET /v1/plugin-catalog/{package_id}/releases/{release_id}/config-schema` | Immutable release descriptor with digest and ETag; no tenant values, choices, secrets or topology | node, cluster | [ARCH] (PCFG §3 L68) |
| `POST C/config-preview` | `mode: describe \| options \| validate`, proposed release/digest, optional draft and field query; creates nothing | node (system), cluster (all) | [ARCH] (PCFG §3 L69; ADMIN §5.1 L192) |
| `GET P/config-schema` | Caller-scoped effective descriptor: pinned identity, field view/edit/reset rights, parent ceilings, eligible capabilities, actions, policy generation, options links; narrowed, never widened | as P | [ARCH] (PCFG §3 L70) |
| `GET P/config` | Configured, resolved desired and effective values, per-field source, revision, desired/observed generation, rollout status; secrets as set/unset + permitted reference metadata | as P | [ARCH] (PCFG §3 L71) |
| `POST P/config-options/{field_id}/queries` | Read-only paginated dynamic choices with bounded draft dependencies | as P | [ARCH] (PCFG §3 L72) |
| `POST P/validate` | Validate draft/patch against pinned schema and current authority; field errors, warnings, effective preview, application impact | as P | [ARCH] (PCFG §3 L73) |
| `PATCH P/config` | Typed partial changes with `If-Match`, pinned `schema_digest`/`schema_version`, `Idempotency-Key`; persists desired generation + audit atomically; returns convergence or operation | as P | [ARCH] (PCFG §3 L74) |
| `GET P/status` | Rollout progress, per-worker observed generation, restart/drain state, effective configuration, failure reason | as P | [ARCH] (PCFG §3 L75) |

Node-authority configuration commits go to the host journal; product/tenant commits go to the installed
product backend; these are distinct record scopes [ARCH] (PCFG §3 L56). Host package/install routes and static
descriptors stay available after CP-023 removal or metadata failure [ARCH] (PCFG §3 L56).

#### 3.16.6 Partial change semantics and validation pipeline

[ARCH] `PATCH P/config` takes a `changes` array of `set`/`unset` operations by JSON Pointer; duplicate or
overlapping paths, out-of-schema paths, protected fields and unsupported operations are rejected; omitted fields
(including hidden ones) are unchanged; `null` means null only where permitted; secrets use the same operations
with scoped references and never a redacted placeholder; defaults resolve from authorized scope templates then
pinned package defaults, with explicit local values winning, materialized with source and template generation;
no default contains a secret; `unset` materializes the current template/default or leaves an optional field
absent; parent template changes never silently rewrite materialized settings (PCFG §4 L87-L89).

Example body [ARCH] (PCFG §6 L180); `schema_version` and the schema digest belong to the immutable release
descriptor, outside the JSON Schema body (PCFG §6 L115), and the request also carries `If-Match` and an
`Idempotency-Key` (PCFG §6 L189):

```json
{
  "schema_version": "1",
  "schema_digest": "sha256:<pinned-schema-digest>",
  "changes": [
    {"op": "set", "path": "/batch_size", "value": 128},
    {"op": "set", "path": "/threshold", "value": 0.85},
    {"op": "unset", "path": "/metadata_prefix"}
  ]
}
```

Pipeline, in order [ARCH] steps (PCFG §4 L91; ADMIN §5.1 L188; MKT §9 L316-L318); ordering [PROPOSED]:

1. Authenticate; resolve target `P` under the caller's authorized parent chain; check resource-level action.
2. Check `If-Match`, `schema_digest` equals the installation's pinned digest (mismatch → kind `revision_conflict`
   with `params.reason = "schema_digest_mismatch"`), idempotency binding.
3. Reject malformed change lists (duplicates, overlaps, unknown pointers, `set` of a redacted placeholder).
4. Check each changed field's effective `edit`/`reset` right (field-level authorization).
5. Merge into the complete server-held state; inaccessible fields are preserved.
6. Apply current parent ceilings (narrowed constraints) and resolve defaults for newly required fields.
7. Validate the complete candidate against the pinned schema with the exact-number engine.
8. Invoke the optional bounded semantic callback (§3.16.7); unavailable → kind `dependency_unavailable`
   (`MGT_VALIDATION_UNAVAILABLE`), never accept.
9. Recheck referenced resources, quota generations, capability grants and dynamic-choice eligibility at commit.
10. Persist desired generation, `InstallationConfig`, audit (redacted diff) and idempotency record in one batch
    (node) or one transaction (cluster); return 200 with `Convergence` or 202 with an operation; attach
    `PLUGIN_CHANGE_WARNING`.

Teardown (disable, revoke, remove, drain/cancel) skips steps 3-9 entirely [ARCH] (PCFG §3 L79). Create and
parent PATCH run the same pipeline on the initial/combined candidate [ARCH] (PCFG §3 L77).

#### 3.16.7 Callback messages

[ARCH] Validation/choice callbacks run under CPU/memory/time/output budgets with approved read capabilities;
they cannot mutate configuration, grant permissions, fetch arbitrary network resources or execute code
through a schema reference (MKT §9 L318); preview and semantic validation are side-effect-free (PCFG §4 L91);
callbacks execute bounded qualified Rust workers on the selected card (PDE §4 L91; PCFG §3 L81); the broker
derives the prospective scope from the authorized parent, never from plugin context (PCFG §3 L81); choice
responses are paginated and bound to scope, schema, dependency fingerprint and policy generation (PCFG §5
L105); on a development card previews/callbacks bind the mode epoch (PCFG §3 L58).

`schemas/rpc/mgmt/v1/config-callback.proto` [PROPOSED], carried over SEAM-16 worker RPC:

```rust
pub struct ConfigCallbackRequest {
    pub kind: CallbackKind,                   // Validate | Options
    pub release_digest: Sha256Digest, pub schema_digest: Sha256Digest,
    pub scope: DerivedScope,                  // broker-derived: authority plus the tenant/namespace/bucket IDs of the target's parent chain (absent levels omitted)
    pub policy_generation: u64, pub development_epoch: DevelopmentEpoch, // SEAM-02
    pub field_id: Option<String>,             // Options: the field being resolved
    pub dependencies: Vec<(String, serde_json::Value)>, // only declared dependency field IDs, ≤ 16 KiB total
    pub candidate: Option<serde_json::Value>, // Validate: full candidate with secrets replaced by reference IDs
    pub search: Option<String>,               // ≤ 128 chars
    pub cursor: Option<String>, pub page_size: u16, // ≤ 200
}
pub struct ConfigCallbackResponse {
    pub field_errors: Vec<FieldError>,
    pub warnings: Vec<Warning>,
    pub options: Vec<OptionItem>,             // value (stable wire value), label, available, reason
    pub next_cursor: Option<String>,
    pub options_revision: Option<u64>,
}
```

| Budget (per invocation) | Default | Tag |
|---|---|---|
| CPU time | 200 ms | [PROPOSED] |
| Wall time | 2 s | [PROPOSED] |
| Memory | 64 MiB | [PROPOSED] |
| Output | 256 KiB | [PROPOSED] |
| Concurrent callbacks per card | 4 | [PROPOSED] |
| Network | none, except declared read capabilities granted through the broker | [ARCH] (MKT §9 L318) |

Exceeding a budget returns kind `dependency_unavailable` (`MGT_VALIDATION_UNAVAILABLE`) for that request and is
counted; repeated budget
violations by one release are reported in its `/health` [PROPOSED].

[PROPOSED] **As built** (#1933 73fb8b65f, WP-D2-02 task 3, lane nv-stx6): `schemas/rpc/mgmt/v1/config-callback.proto`
(package `nvstx.mgmt.v1`) is the wire form of the sketch above, carried in `nvwk/1` `INVOKE` /`INVOKE_RESULT`
(SEAM-16 `HookInput.config_callback` and `HookResult.config_callback`, both field 6) under callback code 0x0100
`config.validate` or 0x0101 `config.options` (proto L4-L9):

| Message | Fields |
|---|---|
| `CallbackKind` | 0 unspecified (refused), 1 `VALIDATE`, 2 `OPTIONS` |
| `DerivedScope` | 1 `authority` (SEAM-02 `AuthorityScope` ordinal, 0 not stated), 2 `tenant_id`, 3 `namespace_id`, 4 `bucket_id` (16 bytes or empty) |
| `Dependency` | 1 `field_id`, 2 `value_json` (JSON text) |
| `ConfigCallbackRequest` | 1 `kind`, 2 `release_digest` (32 B), 3 `schema_digest` (32 B, empty in local development), 4 `scope`, 5 `policy_generation`, 6 `development_epoch` (0 not stated), 7 `field_id` (OPTIONS), 8 `dependencies`, 9 `candidate_json` (not sent yet), 10 `search`, 11 `cursor`, 12 `page_size` (1..200), 13 `candidate_values` (VALIDATE: each field's value as JSON text) |
| `Verdict` | 0 unspecified (refused, never read as valid), 1 `VERDICT_VALID`, 2 `VERDICT_INVALID` |
| `FieldError` | 1 `field_id`, 2 `code`, 3 `message` |
| `OptionItem` | 1 `value`, 2 `label`, 3 `available`, 4 `reason` |
| `ConfigCallbackResponse` | 1 `field_errors`, 2 `verdict`, 3 `options`, 4 `next_cursor` (empty = last page), 5 `options_revision` (0 not stated) |

Interim bounds (proto L16-L29), checked by the broker on the answer: OPTIONS, `search` ≤ 128 characters, `field_id`
1..128 bytes, dependencies ≤ 16 KiB, at most `page_size` options with distinct values, `value` and `label` 1..256
bytes without control characters, `reason` ≤ 256 bytes, `next_cursor` ≤ 512 printable ASCII bytes, the answer ≤ 256
KiB, no verdict and no `field_errors`. VALIDATE, 1..64 distinct `candidate_values` (≤ 32 KiB in all, none named by a
dependency); the answer is `VERDICT_VALID` with no `field_errors`, or `VERDICT_INVALID` with 1..64 of them
(`field_id` 1..128 bytes, `message` 1..256 bytes, `code` 1..64 bytes of `[A-Za-z0-9_.-]`, (`field_id`, `code`)
distinct), and no options content. Any other answer is refused, never read as valid. Callback `warnings` are not on
the wire yet (they take a later field number).

#### 3.16.8 Caching and limits

[ARCH] Effective descriptors, configuration and options are private scoped responses that never use a shared
public cache; cache keys bind tenant/namespace/resource, caller authorization generation, release/schema digest
and parent-policy generation; authorization is checked before a cached result is returned (PCFG §3 L83;
ADMIN §5.1 L186). Schemas compile outside the S3/RDMA data path; workers receive validated configuration pinned
to a generation (MVP §15 L1061; PCFG §5 L111).

| Limit [PROPOSED] | Default |
|---|---|
| Descriptor (all scopes) size | 256 KiB |
| Schema nodes per descriptor: every schema object across all scopes, roots included, so at most 512 fields (R3; `pcfg::MAX_SCHEMA_NODES`) | 512 |
| Schema nesting depth | 16 |
| `title` and `description` length (R4; `pcfg::MAX_TEXT_BYTES`) | 1 024 bytes |
| `enum` values per schema (R4; `pcfg::MAX_ENUM_VALUES`) | 64 |
| `$ref` resolutions per validation | 1 024 |
| String field `maxLength` ceiling | 65 536 |
| Array `maxItems` ceiling | 4 096 |
| Compiled schema cache per card | 32 MiB, LRU, keyed by `schema_digest` |

R3 and R4 (SEAM-17 owner ruling, nv-stx3, 10 November 2026) make the schema-node, text and `enum` limits above, with
§3.16.3's root-only `$schema` and fixed scope order, normative: they are what admission enforces today
(`nv_stx_mgmt_api::pcfg`), and one past a limit is `EXT_PACKAGE_REJECTED`, `descriptor_invalid` (R2). The open
profile questions for the M0 freeze are OD-MGT-39..44 (§12).

### 3.17 Card-side enrollment and console bindings

SEAM-23 owns the console side (device authorizations, registered devices, deployment jobs, channel framing,
reconnect) and SEAM-13 owns key material and proof of possession. This seam owns the card-side resources and
which node operations a binding may invoke.

#### 3.17.1 Enrollment claims

[ARCH] Node `/v1/system/enrollment-claims` creates, inspects and cancels bounded claims (ADMIN §1.3 L62);
the operating catalogue lists `S/enrollment-claims` with inspect/consume/renew (ADMIN §9.3 L295); claims are
single-use, expire and can be renewed safely, with shared per-source/device/code attempt budgets (MVP §18
L1340; CHECK L66).

[PROPOSED] One resource with a `kind`, reconciling both verb lists (OD-MGT-03); claim IDs are SEAM-02
`EnrollmentClaimId` (`nc`, 0x001B). The kind codes are one registry for record `0x8023` and SEAM-23's record `0x8020`:
codes 1-3 are SEAM-23's consumed-claim kinds (SEAM-23 §3.5.1, OD-CON-18) and codes 4-5 are added here:

| Code | Kind | Created by | Consumed by | Effect of consume |
|---|---|---|---|---|
| 4 | `node_activation` | Host at first activation; renewed locally | Local `node claim` or remote consume with the claim secret | Creates the first node administrator (§3.10.3) |
| 1 | `console_pairing` | Node administrator: `POST /v1/system/console-bindings` (`console register`, §3.17.2) | The card, after a successful SEAM-23 §3.4.4 redeem | Moves the pending `ConsoleBinding` (SEAM-19 record `0x8021`, journaled with this claim by `POST /v1/system/console-bindings`, §3.17.2) to `active` and sets the keys SEAM-23 §3.5.1 reserves for non-pending records (console ID, binding and credential generations, credential chain, delegated actions); (0.20) [PROPOSED] (SEAM-23 OD-CON-29, closed in draft) it sets every one of them except `binding_generation`, which is the card's reservation (binding floor + 1), already in the pending record as key 6: the delivered value must equal it, otherwise `CON_OWNER_CONFLICT`, refused alone (SEAM-23 §3.4.4; SEAM-13 §3.16 rule 1), and the active frame carries no key 22 or 23: the clamp map stays on the reservation frame (SEAM-23 §3.5.1); the same journal batch moves the claim from `0x8023` to `ConsumedClaim` (`0x8020`) and writes the `IdentityFloors` (`0x8013`) update and the audit record, `fdatasync`ed before success is reported (SEAM-23 §3.4.4, §3.5.1, §3.5.2). It never creates a second `0x8021` record |
| 2 | `transfer` | Node administrator (`console transfer`, SEAM-23 §3.7.1) or an accepted owner-initiated offer (SEAM-23 §3.7.2) | The card, on redeem success at the new console | Writes the new binding and revokes the old binding in one batch; (0.20) [PROPOSED] the new binding's `binding_generation` is the card's reservation, binding floor + 1, accepted by the console (SEAM-23 §3.4.2; OD-CON-29), never old + 1: its pending `0x8021` carries it from the transfer's create, and redeem moves that record to `active` as for kind 1 |
| 3 | `reauthorization` | Node administrator (`console renew`, SEAM-23 §3.6.3) | The card, on redeem success at the same console | Same console, same `binding_generation`, `credential_generation` + 1; (0.20) reserves nothing, and a binding a held `ConsoleBinding` entry covers is refused (SEAM-23 §3.6.3; SEAM-13 §3.16 rule 2) |
| 5 | `cluster_join` | Node administrator | Cluster authority (SEAM-11/SEAM-13) | Records `ClusterAssociation`; never grants production roles by itself |

| Verb | Route | Authority / caller |
|---|---|---|
| create | `POST /v1/system/enrollment-claims` (`kind = cluster_join`, target identity, expiry ≤ 1 h); `console_pairing` claims are created only by `POST /v1/system/console-bindings` (§3.17.2), `transfer` claims by `/{binding_id}/transfer`, and `node_activation` claims only by the host | node administrator |
| list / get | `GET /v1/system/enrollment-claims`, `/{claim_id}` | node administrator; secrets never returned |
| cancel | `POST /{claim_id}/cancel` | node administrator |
| renew | `POST /{claim_id}/renew` | node administrator; issues a new secret and invalidates the old one |
| consume | `POST /{claim_id}/consume` | `node_activation` (claim secret) and `cluster_join` (cluster authority proof) only; pre-auth budget: 5 attempts per claim, 30 per source per hour [PROPOSED]. `console_pairing`, `transfer` and `reauthorization` claims are consumed internally by the card on redeem success and are never consumed through this route |

#### 3.17.2 Console bindings

[ARCH] `/v1/system/console-bindings` lists/creates binding records with item GET/DELETE, `/status`,
`/credentials/renew` and `/credentials/revoke`; removal/revocation fences that binding without removing local
recovery access; one active console owner per node by default; rebinding needs local authority or an
existing-owner transfer; registration grants only explicitly delegated management actions and cannot mint
production service credentials, tenant grants or data keys (ADMIN §1.3 L62, L68; DIST §3 L96; MVP §15 L1025).

```rust
pub struct ConsoleBindingView {
    pub meta: ResourceMeta,                   // id "cb_..." (SEAM-02 ConsoleBindingId, 0x001A)
    pub console_id: Option<ConsoleId>,        // SEAM-02 0x00C0 "cs_..."; None while pending
    pub console_identity: ConsoleIdentityRef, // expected TLS identity / SPKI pin (SEAM-13)
    pub console_url: String,
    pub console_role: Option<ConsoleRole>,    // production | pdk (SEAM-23 §3.1); None while pending
    pub binding_generation: Option<u64>, pub credential_generation: Option<u64>, // None while pending
    pub delegation_revision: Option<u64>,     // SEAM-23 §3.5.3; None while pending
    pub credential_not_after: Option<Rfc3339Millis>, // console credential expiry (SEAM-23 §3.4.4); None while pending
    pub delegated_actions: Vec<ActionGroup>,  // effective set (SEAM-23 §3.5.3 codes, §3.17.4); empty while pending
    pub card_ceiling: Vec<ActionGroup>,       // card-side ceiling chosen locally
    pub channel: ChannelState,                // disabled | connecting | connected | backoff | revoked | credential_expired (SEAM-23 §3.14.4)
    pub last_contact_at: Option<Rfc3339Millis>,
    pub state: BindingState,                  // pending | active | transferring | revoked | removed
}
```

| Action | Route | Rule |
|---|---|---|
| Register (create) | `POST /v1/system/console-bindings` + `Idempotency-Key`; body `{console_url, expected_trust (SEAM-23 `console-pin`: provisioned trust or the CA file's SHA-256, plus an optional SPKI SHA-256 pin), requested_groups, channel_enabled (default true)}` | Node administrator on `agent.mgmt.local` (`node-root` for `sudo nv-stxctl console register`) or the direct node endpoint, never over the channel; creates the `ConsoleBinding` (`0x8021`) in state `pending` (SEAM-23 §3.5.1 pending form) and its `console_pairing` `EnrollmentClaim` (`0x8023`) in one journal batch, starts the SEAM-23 §3.4 device-authorization request and returns 202 with the `EnrollmentClaim` operation; the binding becomes `active` only when the card persists the redeemed credential [ARCH] create (ADMIN §1.3 L62; DIST §3 L80-L90); [PROPOSED] body and flow. (0.20) [PROPOSED] (SEAM-23 OD-CON-29) The pending batch carries the card's reservation (SEAM-23 §3.4.1, §3.5.1). Before it, the route refuses synchronously, with nothing journalled and nothing sent, in SEAM-23 §3.4.1's order: `DM_GENERATION_OVERFLOW` (binding floor = `u64::MAX`), `ID_REVOCATION_FEED_STALE` (after a restart, before the first verified revocation-feed snapshot, unless the card has no feed at all) and `CON_CLAMP_MAP_FULL` (the clamp map the reservation must write would hold more than 64 entries after settled entries are pruned; a map of exactly 64 that the reservation does not grow succeeds). These are the local route's answers SEAM-13 0.32 §3.16 rule 1 assigns to SEAM-23 and this seam. No new MGT code: each is the `detail_code` of a SEAM-20 §3.21 problem document with its kind's status |
| Inspect | `GET /v1/system/console-bindings`, `/{binding_id}`, `/{binding_id}/status` | node administrator |
| Renew credential | `POST /{binding_id}/credentials/renew` | Proves current binding authority and key possession (SEAM-13) |
| Revoke credential | `POST /{binding_id}/credentials/revoke` | Fences queued commands and refresh; works with the console offline [ARCH] (ADMIN §1.3 L74) |
| Transfer | `POST /{binding_id}/transfer` (body: new console identity, current-owner authorization or local `node-root`); creates a `transfer` claim (§3.17.1) | [ARCH] transfer requires owner workflow or local recovery (DIST §3 L96); [PROPOSED] route. (0.20) [PROPOSED] (SEAM-23 OD-CON-29) The transfer's create reserves like a pairing (SEAM-23 §3.7.1), with the same three synchronous refusals as Register, before any journal write |
| Channel enable / disable | `POST /{binding_id}/channel/enable`, `POST /{binding_id}/channel/disable` (+ `Idempotency-Key`) | Node authority on `agent.mgmt.local` only, never over the channel; disable closes the channel and stops reconnecting [ARCH] explicit channel enablement (ADMIN §1.2 L54); [PROPOSED] route |
| Card ceiling | `PATCH /{binding_id}/ceiling`, body `{"allow": [ActionGroup], "deny": [ActionGroup]}`, `If-Match` | Local authority only (`agent.mgmt.local`), never over the channel; narrowing applies at once and increments `delegation_revision`; widening also needs the console administrator's `PATCH` (SEAM-23 §3.5.3) [PROPOSED] |
| Unregister | `DELETE /{binding_id}` | Removes the management relationship only; never erases data, leaves the cluster or removes providers [ARCH] (DIST §3 L96) |

[PROPOSED] (#1664, WP-D1-01 S2.1, lanes nv-stx4 and nv-stx3; on main at f65aba775) **§3.17.2 Unregister as built.**
`DELETE /v1/system/console-bindings/{binding_id}` is the registry row `system.console_bindings.delete`, `RouteClass::LocalOnly`,
node authority only, `audit_code` 14, no body and no `Idempotency-Key` (`IdempotencyRule::NotApplicable`). It is served
only to node-root (uid 0) on `agent.mgmt.local`; the network listener conceals it like every `LocalOnly` row, and the
console channel refuses it (SEAM-23 §3.12 check 6: not `channel_delegable`). Answers
(`services/nv-stx-agent/src/mgmt/console.rs` `ConsoleHost::unregister`):
- an `active` or `revoked` binding: 204 after one batch of the `0x8021` frame at `removed` (every other key kept, so
  key 6 stays in the floor) and its J1 `con.binding.removed` record, one `fdatasync`;
- an already `removed` binding: 204 with no state batch and one audit-only `con.binding.removed` with `unchanged`; its
  audit failure is logged and never changes the answer. The repeat answers 204, not the current view (review LOW-4);
- a `pending` or `transferring` binding: 409 `ERR_OPERATION_NOT_CANCELLABLE`, nothing journalled (no cancelled-claim
  state and no transfer route exist on main yet);
- a malformed or unknown ID: the concealed 404.

§3.13.1: the unregister batch is the teardown class (SEAM-13 §3.3 item 8), so a card at the audit mutation floor can
still leave its console. §3.24.2: the verb is `sudo nv-stxctl console unregister <cb_…> [--socket <path>]`, sent to
`agent.mgmt.local`. Not yet as built (review MED-2): a non-root caller's 403 is not audited as `mgt.local_only.refused`
with action 14.

[PROPOSED] (#1103, lane nv-stx3) **§3.17.2 / §3.23, audit_code.** audit_code 10 = `system.console_bindings.create`, the next free row
after 9 as `console_audit.rs` assigns it. Code 7 is unaccounted for in the current table and stays unused until the
SEAM-17 owner assigns or retires it (open).

[PROPOSED] (SEAM-17 owner ruling, lane nv-stx3, 8 November 2026) audit_code 7 is retired and never assigned; codes are
append-only and never reused. The next free code is the register's (22 at 8 Nov 2026: 12 local.trust.reprovision,
13-18 console bindings and grants, 19 auth.sessions.expire, 20 me.login_credentials.change, 21
system.registered_devices.desired_state.update).

[PROPOSED] (#1254, WP-D1-01 C1a; #1287, T5; on main through #1316 at 6685fa674) The console's audit codes as built
(`services/nv-stx-console/src/api/audit.rs`): 13 `system.console_bindings.revoke` (`con.binding.revoked`), 14
`system.console_bindings.delete` (`con.binding.admin_removed`), 15 `console.enrollment_grants.create`, 16
`console.enrollment_grants.revoke`, 17 `console.enrollment_grants.redeem` (both `grant_consumed` and
`grant_mismatch`), 18 `system.console_bindings.update_delegation` (`con.delegation.updated`, which used 10 before) and
21 `system.registered_devices.desired_state.update` (`con.desired_state.updated`).

[PROPOSED] (#1103, lane nv-stx3) **§3.17.2, slice-1 interim (R2).**

- The batch is 0x8021 + 0x8023 + 0x0100 only. There is no 0x0040 Operation and no 0x0042 IdempotencyRecord until
  their CDDL lands (S4c-2).
- Idempotency-Key is required and checked before the body (400 `ERR_IDEMPOTENCY_KEY_REQUIRED`/`_INVALID`, before
  413). Replays are matched in process memory (at most 1024 entries):
  - the same key and body get the same 202 plus `Idempotent-Replayed: true`;
  - a different body gets 409 `ERR_IDEMPOTENCY_KEY_REUSED`;
  - a restart forgets the keys (residual).
- The 202 body is `{binding_id "cb_…", claim_id "nc_…", binding_generation "<decimal>", state "pending"}`, with no
  Location.
- The route is served only on agent.mgmt, to an unrestricted node.admin session. On agent.mgmt.cluster it gets
  503 `AUZ_DEPENDENCY_UNAVAILABLE` before the bearer, like every route there today.
- OpenAPI: operation `system.console_bindings.create`, coverage row API-P14 implemented-unqualified (slice-1 scope
  in the row's notes).

[PROPOSED] (#1103, lane nv-stx3) **§3.17.2, body refusals (R4).** R4 says "the SEAM-20 validation problem the other /v1 routes use"
(the slice plan's test line said 400 for every bad body), and the code follows the other routes:

- a parse failure or an unknown member is 400 `ERR_MALFORMED_MESSAGE`;
- an invalid value is 422 `MGT_FIELD_INVALID`, with the constraint naming `console_url`, `expected_trust` or
  `requested_groups`.

Two more points:

- The URL host grammar is [A-Za-z0-9.-]. IPv6 literals are refused (residual).
- An optional port of 1-65535 is accepted and is not part of console_identity.

[PROPOSED] (SEAM-17 owner ruling, lane nv-stx3, 8 November 2026; closes the plan conflict) Body refusals follow
SEAM-20's validation problem on every route: a body that does not parse, or has an unknown member, is 400
`ERR_MALFORMED_MESSAGE`; a member whose value is invalid is 422 `MGT_FIELD_INVALID` with `field` (its registry
status). A route never hand-sets a status for a registered code.

[PROPOSED] (#1153, lane nv-stx3) **SEAM-17 §3.17.2:**

- the item route `GET /v1/system/console-bindings/{id}` with the flat interim view (node.admin, concealed 404, binding_generation shown while pending, channel "disabled", `enrollment {claim_id, state, cause}`);
- the fourth register refusal: `CON_OWNER_CONFLICT` while a binding is Active or Transferring.

[PROPOSED] (#1171, lane nv-stx3) **SEAM-17:** the console-bindings view's `channel` values.

#### 3.17.3 `nv-stxctl console register`

[ARCH] `sudo nv-stxctl console register --url https://console.example.com` authenticates the expected
console TLS identity, creates a short-lived node-bound request and displays verification URL, user code,
console identity and card fingerprint; the device polling credential is never displayed or logged; the card
persists the binding and credential generation before reporting success; local passwords are never sent;
pre-authentication budgets and no-0-RTT rules hold; an unattended authorization comes through a protected
input/file descriptor (MVP §15 L1020-L1023; DIST §3 L80-L90).

```mermaid
sequenceDiagram
  participant O as Operator (sudo on card)
  participant X as nv-stxctl
  participant A as nv-stx-agent (agent.mgmt.local)
  participant C as nv-stx-console (SEAM-23)
  O->>X: sudo nv-stxctl console register --url https://console.example.com [--ca-file F] [--expect-console-spki H] [--allow G,…] [--no-channel] [--authorization-fd N]
  X->>A: POST /v1/system/console-bindings {console_url, expected_trust, requested_groups, channel_enabled} + Idempotency-Key (node-root)
  A->>A: journal batch: ConsoleBinding (pending) 0x8021 + EnrollmentClaim (console_pairing) 0x8023 + Operation + audit; fdatasync
  A->>C: TLS to console_url, verify expected trust (no insecure bypass)
  A->>C: device-authorization request: node identity, nonce, proof-of-possession CSR (SEAM-13/23)
  C-->>A: verification URL, user code, console identity (polling secret kept by A)
  A-->>X: 202 + operation (claim pending) with display fields
  X-->>O: verification URL, user code, console identity, card fingerprint
  Note over C: authorized console administrator approves (browser or /approve API)
  A->>C: poll with device credential (bounded backoff, expiry)
  C-->>A: scoped credential bound to card key and exact console
  A->>A: journal batch: ConsoleBinding 0x8021 pending → active + credential generation + ConsumedClaim 0x8020 + IdentityFloors 0x8013 + audit; fdatasync
  A-->>X: operation succeeded (binding id)
  A->>C: open authenticated outbound channel (SEAM-23)
```

[PROPOSED] (#1122, lane nv-stx3) **The register response. [PROPOSED]** `RegisterConsoleAccepted` (202) has twelve fields:

- from slice 1: `binding_id`, `claim_id`, `binding_generation` (decimal text), `state` (`pending`);
- new: `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in`, `console_id`,
  `console_identity`, `console_role` and `fingerprint` (the card's `nvfp1:` MK fingerprint).

There is no `device_code` member in any form (SEAM-23 INV-CON-05). Update the OpenAPI schema (done in code) and
the §3.17.3 table to match.

[PROPOSED] (#1122, lane nv-stx3) **The contact is synchronous (§3.17.3 order). [PROPOSED]**

1. Batch 1 (0x8021 pending + 0x8023 claim at state 1 rev 1 + J1 `con.binding.requested`) is fdatasynced.
2. The card POSTs SEAM-23 §3.4.2's create.
3. The card checks the 201 and seals.
4. Batch 2 (0x8023 rev 2 at state 2, with keys 6 and 7) is fdatasynced.
5. Only then does the route answer 202.

[PROPOSED] (#1122, lane nv-stx3) **Refusals after batch 1. [PROPOSED]**

- The route answers the problem document.
- The reservation stays: the binding floor is raised, so g is never reused.
- The refusal is remembered under the `Idempotency-Key`, and a replay with the same key and body answers the same
  problem.
- A refusal before batch 1 is not remembered (nothing changed).

[PROPOSED] (#1122, lane nv-stx3) **Serialization. [PROPOSED]** Registers on one host run one at a time under an async mutex, so a duplicate key
waits and then replays the remembered answer or 202.

[PROPOSED] (#1122, lane nv-stx3) **Body (G2).** A missing `expected_trust.ca_sha256` is 422 `MGT_FIELD_INVALID` naming `expected_trust`, with
nothing journalled.

#### 3.17.4 Operations a console binding may invoke over the channel

[ARCH] The channel carries the existing node API operations with node identity, binding generation, action
scope, request ID, expiry and replay protection, never arbitrary shell commands; cluster operations
masquerading as local maintenance are rejected (ADMIN §1.3 L65; DIST §4 L115). [PROPOSED] Requests arriving over
the channel enter the same router with `origin = console_channel` after SEAM-23 has verified the frame binding;
`RouteSpec.channel_delegable` and its `channel_group` (published as `x-nv-stx-channel-group`, §3.25) decide what may
run: the group must be in the binding's effective set `delegated_actions` (SEAM-23 §3.5.3 codes: 1 `observe`,
2 `packages`, 3 `installations`, 4 `core_upgrade`, 5 `node_config`, 6 `service_ops`, 7 `dev`, 8 `transfer`):

| Delegable over the channel | Never over the channel |
|---|---|
| Discovery, readiness, capabilities, operations, logs/audit/diagnostics queries | `/local/v1/*` (development enable/disable, node claim) |
| Package uploads, staging, registration; system installations (create/patch/revoke/delete) and their PCFG routes | `/v1/recovery/*` |
| Core upgrades (`/v1/system/upgrades`) | Console-binding transfer to another console, except the owner-initiated `con.transfer.offer` when group 8 was opted in locally at registration (SEAM-23 §3.7.2); recovery-policy changes; binding ceiling and channel enable/disable |
| Node configuration validate/apply (group 5 `node_config`; configuration export is inspection, group 1 `observe`, as SEAM-23 §3.5.3 lists it); service start/drain/restart; topology tag updates | Local account creation for `node-root`-only roles, password resets of node-local users; `PUT /v1/system/trust`; console-binding registration; operation approve/reject |
| `dev.*` card operations when development mode is enabled and the session grant matches (§3.18.4) | Any cluster-authority route (the channel is node authority) |

### 3.18 Development mode and the `/dev/v1` API

SEAM-19 §3.21 owns the development-mode state machine, `DevelopmentModeRecord` (journal 0x8050), epoch
persistence and the local enable/disable path; this seam owns the read-only `DevelopmentModeView` projection,
card-side `dev.*` operations and the `/dev/v1` schemas. SEAM-19 also owns the process and filesystem effects of
development mode (unsigned-artifact eligibility on disk, workspace layout); SEAM-13 owns
development identity floors and re-admission; SEAM-23 owns channel framing and reconnect.

#### 3.18.1 Architecture rules

[ARCH] Only the privileged card-local commands `sudo nv-stxctl development enable` and
`sudo nv-stxctl development disable` change development mode, through the core's authenticated local control
boundary; an authorized administrator may run them over a privileged SSH session; the remote console,
management PATCH, plugin configuration, `/dev/v1`, tenant settings, plugin manifests, downloaded packages and
MCP tools have no enable/disable capability (ADMIN §9.5 L332; MVP §3 L244-L250; PDE §3 L56; DIST §2.1 L51;
MKT §11 L525; COV §3 L81; PCFG §7 L197). Mode and epoch are read-only host control metadata, never plugin
settings (PCFG §3 L58). Entry requires a dedicated, drained, non-production card with an assigned disposable
data area and is refused while production membership, customer credentials, key leases, active work, attached
customer data or unsafe outstanding DMA remain; it never erases or migrates customer state (MVP §3 L252; PDE
§3 L58; DIST §2.1 L51; CPD intro L25). The mode and its transition generation persist durably and survive
reboots, core restarts/upgrades, package removal, lost connections and workspace resets; a new mode
generation revokes prior developer sessions (PDE §3 L60). Disable closes debugging and unsigned admission,
fences sessions and queued work, and enters a production-ineligible recovery state; a local status bit or an
unsigned core's self-report cannot establish a return to production (MVP §3 L256; DIST §2.1 L65; PDE §3 L68).

#### 3.18.2 Local control routes

Routes and bodies are [PROPOSED]; the local-only rule is [ARCH] (ADMIN §9.5 L332). `development enable|disable`
are accepted only on `agent.admin.local` (SEAM-12 0x0006, SEAM-19 OD-DEP-13, uid 0); the state machine they drive is
SEAM-19 §3.21. They do not exist on `agent.mgmt.local`, any TCP listener, the console channel, `/dev/v1` or MCP.

| Route | Socket and caller | Body | Result |
|---|---|---|---|
| `POST /local/v1/development/enable` | `agent.admin.local`, `SO_PEERCRED.uid == 0` | `{"disposable_data_area": "<pool or path reference>", "reason": "<text ≤ 256>"}` | 202 + operation; on success `mode = development`, `development_epoch` + 1 (persisted at `EnteringDevelopment → Development`, SEAM-19 §3.21) |
| `POST /local/v1/development/disable` | `agent.admin.local`, `SO_PEERCRED.uid == 0` | `{"reason": "<text ≤ 256>"}` | 202 + operation; `development_epoch` + 1 persisted at `Development → Disabling`, before fencing; on success `mode = production_ineligible` |
| `GET /local/v1/development` | `agent.mgmt.local`, `node-root` (read-only) | none | `DevelopmentModeView` plus precondition evaluation and the mode history |

[PROPOSED] Disable as built (#1056, lane nv-stx3):
- The answer is 202 with the `DevelopmentModeView`. Its transition step names are SEAM-19 §3.21's six: `fence_roles`,
  `stop_debug_attachments` (retired effect (q78): the name stays as a no-op; never reused), `revoke_development_capabilities`, `drain_transfers`, `detach_disposable_data` and
  `mark_unsigned_ineligible`.
- An upload completed under a stale (mode, epoch) is 409 `DEP_MODE_EPOCH_STALE`, with nothing staged.
- The agent's `STATUS=` text reads "agent.mgmt serving (local password login at POST /v1/auth/sessions; any other
  well-formed request without a valid session bearer is 401)".
- Open item, not a rule (#1060): whether `DevelopmentModeView` gains `trust_domain` and `root_fingerprint`. Today the
  development root's domain and fingerprint are only logged.

[PROPOSED] Entry preconditions (SEAM-19 §3.21 checks them; this seam reports them), each named in
`params.reasons[]` of a kind `state_conflict` (`MGT_MODE_ENTRY_REJECTED`) problem:

| Check | Evidence source | Seam |
|---|---|---|
| `dedicated_card` | `/etc/nv-stx/node.toml` `[development] dedicated_card = true`, the local operator's declaration | DEP (SEAM-19 §3.21) |
| `dedicated_target` | No `ClusterAssociation` with an active production profile, or the association is marked development | TOP |
| `no_production_membership` | Membership state reported by the cluster authority or absent | TOP |
| `no_customer_credentials` | No active customer service credentials or namespace grants on this node | AUZ / ID |
| `no_key_leases` | `Readiness.lease_count` reported by local services over the supervisor channel is zero | KEY |
| `no_active_work` | Supervisor channel `Readiness.in_flight_work`: no in-flight requests, jobs or uploads for production namespaces | RPC / EXT |
| `no_attached_customer_data` | No customer pool attached; `disposable_data_area` is assigned and not a customer pool | PF / TOP |
| `no_unsafe_dma` | Supervisor channel `Readiness.outstanding_registered_buffers` is zero and no role is `FencePending` | TR |
| `transition_not_allowed` | (1.0, #1027) The current mode does not allow the transition: enable from `Disabling`, or disable outside `Development` | DEP (SEAM-19 §3.21) |

All checks must pass in one evaluation. [ARCH] The operator first drains and fences production work and
credentials through the ordinary production maintenance/drain workflow, then residual production credentials,
service-role grants and key leases are fenced; production service admission and key release are denied; the mode
transition and a fresh development epoch are persisted; only then are unsigned code or debug capabilities
accepted (ADMIN §9.5 L336; PDE §3 L58). [PROPOSED] The host performs the residual fencing step itself inside the
`EnteringDevelopment` state and refuses (state unchanged) if any fence cannot be confirmed.

#### 3.18.3 Read-only projection of the SEAM-19 mode record

```rust
// crates/nv-stx-mgmt-api/src/devmode.rs
// Mode values are SEAM-19 `NodeMode` (§3.21; type home per SEAM-19, which SEAM-13 cites as
// nv_stx_config::devmode::NodeMode); wire values snake_case:
// production | entering_development | development | disabling | production_ineligible

pub struct DevelopmentModeView {          // read-only on every surface; projected from SEAM-19 record 0x8050
    pub mode: NodeMode,
    pub development_epoch: DevelopmentEpoch, // SEAM-02 Generation (NonZeroU64); 1 = never entered (SEAM-19 §3.21);
                                          // +1 at every enable and every disable; JSON: decimal string with
                                          // x-nv-stx-exact-number (SEAM-02 §3.8), never a number
    pub transition: Option<TransitionView>, // in-progress step and remaining cleanup (DMA, sessions)
    pub production_eligible: bool,        // false from first enable until SEAM-19 requalification completes
    pub reentry_requirements: Vec<ReentryRequirement>, // verified_core_restored, unsigned_artifacts_removed,
                                          // credentials_rotated, fresh_admission (each with state and evidence ref)
    pub verification_policy: VerificationPolicyView, // production_signed | development_unsigned_allowed
    // `active_debug_grants: u32` retired: removed from the view by operator ruling q78 (9 November 2026); never reused
    // (row kept here so the numbering of the view reads unchanged)
    pub history: Vec<ModeTransitionRecord>, // bounded tail; full history in the journal
}
```

SEAM-19 §3.21 state diagram (copied for reference; SEAM-19 is normative):

```mermaid
stateDiagram-v2
  [*] --> Production
  Production --> EnteringDevelopment: local root CLI "development enable" + preconditions
  EnteringDevelopment --> Development: production admission/key release denied, epoch+1 persisted
  EnteringDevelopment --> Production: precondition re-check failed (nothing erased)
  Development --> Disabling: local root CLI "development disable" (epoch+1 persisted first)
  Disabling --> ProductionIneligible: debug/test stopped, sessions revoked, transfers fenced, unsigned ineligible
  ProductionIneligible --> Production: requalification complete + fresh independent admission
  ProductionIneligible --> EnteringDevelopment: local root CLI "development enable"
```

[ARCH] Remote clients see mode, transition state, epoch, (active debugging grants: retired by operator ruling q78
(9 November 2026); never reused) and production re-entry
requirements through node `/capabilities`, `/services`, `/v1/readiness` and read-only `/v1/system/config`
fields (ADMIN §9.5 L332). [PROPOSED] The `ProductionIneligible → Production` transition happens only with fresh
verifier admission: SEAM-19 executes it only when the host holds a fresh admission result for this node and role
set from `nv-stx-verifier` (SEAM-13) that postdates the latest disable; the host cannot set
`production_eligible = true` by itself (MVP §3 L170; DIST §2.1 L65). The counter is `development_epoch`
(SEAM-02 `DevelopmentEpoch`) on every wire and record, as SEAM-19 OD-DEP-12 decides; OD-MGT-10 is closed.

#### 3.18.4 Card-side development operations

[ARCH] The core exposes development capability discovery, detailed logging/tracing and state analysis
over the normal registered-device channel; all requests, buffered commands, artifact
admissions, debug handles and sessions bind node identity, console authority, mode epoch and expiry; mode
changes invalidate stale work; TLS,
authentication, budgets and audit stay mandatory; the built-in core contains only capability gates and dispatch
hooks, while debug workers, symbols and tools load only for explicit sessions (DIST §2.1 L55; ADMIN §9.5 L336-
L338; PCFG §7 L197; MKT §17 L768).

[PROPOSED] Card-side development operations are channel-only (`channel_delegable = true`, `dev_only = true`);
any TCP listener returns `not_found` for them. Every request carries a `DevBinding`:

```rust
pub struct DevBinding {
    pub node_id: NodeId, pub binding_generation: NonZeroU64, pub principal: PrincipalId, // SEAM-02 0x000F (T6 ruling)
    pub dev_session_id: DevSessionId,         // SEAM-02 0x001D "ds_..."; PDK session ID (D)
    pub development_epoch: DevelopmentEpoch,  // must equal the current epoch, else kind fenced (CON_MODE_EPOCH_STALE, SEAM-23 §3.12 check 8)
    pub grant_id: Option<Id128>,              // untyped: its kind DebugGrantId (SEAM-02 0x001E "db_...") is retired by operator ruling q78 (9 November 2026); never reused
    pub ttl_ms: u32,                          // 1 000-900 000 (≤ 15 min); relative: the card computes a monotonic
                                              // deadline at receipt (SEAM-23 §3.11.1 key 12, INV-CON-42; SEAM-14
                                              // OD-AUZ-05), so a wrong card wall clock never decides expiry
}
// `DebugGrant`: retired wire type by operator ruling q78 (9 November 2026); never reused.
```

| Operation name | Effect | Grant needed |
|---|---|---|
| `dev.capabilities.get` | Which debug/trace/fault capabilities exist on this card build | none |
| `dev.grants.create` / `list` / `revoke` | retired by operator ruling q78 (9 November 2026); not served; never reused | retired |
| `dev.traces.query` / `subscribe`, `dev.logs.query` / `subscribe` | Bounded causal traces and detailed logs (TEL formats) | session |
| `dev.requests.explain`, `dev.jobs.explain` | Card-side evidence for `D/requests/{id}/explanation`, `D/jobs/{id}/explanation` | session |
| `dev.state.snapshot` | Bounded card state snapshot (generations, digests, journal summary) | session |
| `dev.processes.list` | The card's provider and plugin processes (planned; not in this build's `DEV_OPS`) | session |
| `dev.processes.attach` / `detach` / `pause` / `resume` | retired by operator ruling q78 (9 November 2026); not served; never reused | retired |
| `dev.profiles.start` / `stop`, `dev.dumps.capture` / `list` / `fetch` | Profiling and controlled dumps in the authorized artifact store | not implemented; its authority is decided when it is |
| `dev.faults.arm` / `list` / `disarm` | Named failpoints (§3.18.6) on owned resources | session + ownership of every affected resource [ARCH] (PDE §4 L88) |
| `dev.workspace.reset` / `reseed` | Replace the disposable workspace; preserves identity, binding, revocation floors [ARCH] (PDE §2 L37) | session |
| `dev.bundles.capture` | Card-side contribution to a reproduction bundle | session |

[PROPOSED] As built (#1313 T6c and #1316 T6d, WP-D1-01, lane nv-stx4; on main through combined B 6685fa674; nv-stx3's
rulings of 8 November 2026; `services/nv-stx-agent/src/mgmt/console/dev.rs`, `nv-stx-console-proto` `envelope.rs`):
- **One table.** The card's `DEV_OPS` is the one list of the `dev.*` operations it serves.
  - The SEAM-23 §3.12 checks dispatch only a listed op, in group `dev`.
  - `dev.capabilities.get` answers exactly the table's names.
  - The reads `dev.capabilities.get` and `dev.state.snapshot` need no grant and are not audited.
- **`dev.capabilities.get`** answers dCBOR `{1: [* tstr] ops, 2: [* uint] debug, 3: [* tstr] faults}`. Each list is
  strictly ascending, and every op starts with `dev.`.
- **`dev.state.snapshot`** answers `{1 binding_generation ≥ 1, 2 credential_generation ≥ 1, 3 delegation_revision,
  4 key_epoch, 5 mode (SEAM-19 code 0-4), 6 development_epoch ≥ 1, 7 journal_high_seq, ? 8 loaded_core (32-byte
  SHA-256)}`: the binding as the journal holds it at the request, plus the mode and epoch that check 8 just read.
  - The decoder refuses a zero generation or epoch, a mode outside 0-4 and a digest that is not 32 bytes.
  - `DevBinding.grant_id` is an untyped `Option<Id128>` in code, as the sketch above shows, because its kind
    `DebugGrantId` is retired (q78).

#### 3.18.5 `/dev/v1` on the PDK console API

[ARCH] `/dev/v1` is the development operation namespace on the PDK console API, not a card listener; `D`
abbreviates `/dev/v1/sessions/{session_id}`; API-driven card actions become capability-checked frames on the
enrolled channel; normal package/install, node upgrade, tenant/bucket and S3 operations keep their production
schemas; exact extension schemas are frozen in M0 and published for CLI/MCP/generated clients; all operations
return stable IDs, structured errors and bounded progress; long operations are asynchronous, cancellable where
supported, durable across reconnect and reuse revision/idempotency rules; transfer success is not installation,
activation or a passing test (PDE §4 L78-L91; DIST §2.1 L55; COV §5 L136). `nv-stx-plugin` and the thin MCP
adapter use the same operations (ADMIN §9.5 L338; MVP §20 L1532-L1534; CPD §6 L267).

| Family | Routes [ARCH] (PDE §4 L82-L89) | Card operations used [PROPOSED] |
|---|---|---|
| Session lifecycle | `POST`/`GET /dev/v1/sessions`, `GET D`, `POST D/start`, `D/stop`, `D/reset`, `D/reseed` | `dev.capabilities.get`, `dev.workspace.*`, readiness |
| Build/artifacts | `D/builds` create/list/detail/cancel, `D/artifacts` | none (off-card) |
| Deployment/configuration | `D/deployments`: `POST D/deployments` (create), `GET D/deployments` (list), `GET D/deployments/{deployment_id}` (item) (provisional names, SEAM-17 owner ruling, 10 November 2026) | Ordinary upload, installation, PCFG and `/v1/system/upgrades` operations (§3.14-§3.16) |
| Workloads/tests | `D/runs` submit/list/detail/cancel | Health gates before and after (§3.11), S3 traffic outside this seam |
| Causal inspection | `D/requests/{request_id}/explanation`, `D/jobs/{job_id}/explanation`, trace/log/event queries `GET D/traces`, `GET D/logs`, `GET D/events` (provisional names, SEAM-17 owner ruling, 10 November 2026) | `dev.requests.explain`, `dev.jobs.explain`, `dev.traces.*`, `dev.logs.*` |
| Debug sessions | `D/debug-sessions`: retired by operator ruling q78 (9 November 2026); never reused (was create/list/detail/attach/stop) | `dev.grants.*` and `dev.processes.attach`/`detach`/`pause`/`resume` retired; `dev.profiles.*`, `dev.dumps.*` stay |
| OS actions [PROPOSED] (served; SEAM-17 owner ruling, 10 November 2026) | `POST D/os-actions`, `GET D/os-actions` | None: PDK console only. The bodies are SEAM-23 §3.20.4 `OsActionRecord`s (`os_action`, console store family 0xC006), each durable before the 201 and numbered 1, 2, … in the session |
| Failure control | `D/faults` create/list/detail/remove | `dev.faults.*` |
| Reproduction/export | `D/checkpoints`, `D/bundles` create/list/detail/restore/export | `dev.bundles.capture`, `dev.workspace.*` |
| Core bootstrap records [PROPOSED] (#1227, lane nv-stx4) | `POST D/core-bootstraps`, `GET D/core-bootstraps`, `GET D/core-bootstraps/{seq}` | None: PDK console only, for a live dev session with its `core_bootstraps` operation (SEAM-23 §3.19 "Bootstrap record", family 0xC00A) |

[PROPOSED] As built (#1303 T6b, #1313 T6c, #1316 T6d, WP-D1-01, lane nv-stx4; on main through combined B 6685fa674;
`services/nv-stx-console/src/api/dev.rs`). Only a `pdk` console serves these; any other role answers the concealed 404.
- **Planned rows** (SEAM-17 owner ruling, nv-stx3, 10 November 2026). A planned `/dev/v1` row answers an
  authenticated PDK administrator `unsupported_feature` (INV-MGT-34). The concealed 404 is only for an unknown path
  or another principal's (or an unknown) session ID. As built (#1798): every operation that
  `nv-stx-dev.v1.openapi.json` marks with `x-nv-stx-stage` is a planned row (`api/dev.rs` `planned_rows`, read once
  from the document), and the console router answers it 501 `ERR_FEATURE_PLANNED` (`unsupported_feature`) after the
  session (401), action (403) and owner (concealed 404) checks (`api.rs`, the INV-MGT-34 site). An unknown path stays
  the concealed 404, and the retired `D/debug-sessions` family is unknown, not planned. `D/faults`
  (create/list/detail/remove, stage `DEV-1`) stays a planned 501 row until its executor slice: a records-only
  `D/faults` would be a silent no-op (SEAM-17/SEAM-23 owner ruling, nv-stx3 with nv-stx4, 11 November 2026). No
  console store family is allocated for faults (`0xC018` decodes as unknown, console test `tests/dev.rs`).
- **`D/os-actions`** (served, `api/dev.rs` `os_actions`): `POST` records one SSH/OS action the tooling reports in the
  session, `inspect` or `restart` of a discovered unit on one of the session's pinned cards (another card is
  `CON_TARGET_MISMATCH`); `GET` lists the session's records. The bodies are SEAM-23 §3.20.4 `OsActionRecord`s
  (console store family 0xC006). A missing or expired session is the concealed 404.
- **`POST D/start`** answers 200 with the session view. Its per-card admission, the epoch pins and the
  `con.dev_session.started` record (audit code 23) are SEAM-23 §3.20.1's.
- **`GET D/cards/{node_id}/capabilities`** and **`GET D/cards/{node_id}/state`** check, in order:
  1. The caller owns the live session, it is `active`, and it pins the card. Otherwise the answer is the concealed 404.
  2. The card has a live channel. Otherwise the answer is `CON_CHANNEL_DISCONNECTED`.

  The console then sends `dev.capabilities.get` or `dev.state.snapshot` with key 14: the card, its binding generation,
  the caller, the session, the pinned epoch, no grant and `ttl_ms` 5 000. The outcomes are:
  - a card refusal passes through with the card's code;
  - no answer within the TTL is `CON_REQUEST_EXPIRED`.

  These are reads, so there is no C1 record.
- **JSON.**
  - `/capabilities` is `{ops, debug, faults}`.
  - `/state` is `{binding_generation, credential_generation, delegation_revision, key_epoch, mode, development_epoch,
    journal_high_seq, loaded_core}`. Every u64 is a decimal string, `mode` is the SEAM-19 `NodeMode` name, and
    `loaded_core` is `sha256:<hex>` or `null` (the card does not report its loaded core yet).

Session pin [ARCH] fields (PDE §4 L76; DIST §2.1 L55); shape [PROPOSED]:

```rust
// crates/nv-stx-mgmt-api/src/dev/session.rs  (feature "dev")
pub struct DevSession {
    pub session_id: DevSessionId,             // SEAM-02 0x001D "ds_..."
    pub cards: Vec<NodeId>,                   // exact registered cards
    pub development_epochs: Vec<(NodeId, DevelopmentEpoch)>, // pinned at session start; mismatch => session invalid
    pub workspace: WorkspaceRef,              // disposable workspace identity and reset generation
    pub permitted_operations: Vec<String>,    // subset of /dev/v1 and dev.* names
    pub external_test_endpoints: Vec<String>,
    pub ssh_recovery: Option<SshRecoveryScope>, // card host identity pin, account, allowed actions (inspect, restart)
    pub state: DevSessionState,               // created | active | stopping | stopped | invalidated
    pub created_at: Rfc3339Millis, pub expires_at: Rfc3339Millis,
}
pub enum RunOutcome { Pass, ProductFailure, HarnessFailure, Unsupported, NoData } // PDE §6 L133; SEAM-01 §3.20
```

[PROPOSED] COV's test-runner vocabulary `valid / failed / NO DATA` (COV §2 L62) maps to `Pass`, `ProductFailure`,
and `NoData` or `HarnessFailure`: a harness failure carries NO DATA weight and is never counted as *failed* (MVP §18
L1289; SEAM-01 OD-WS-17 closed in draft at (a), SEAM-01 0.12), while `D/runs` still reports `HarnessFailure` and
`NoData` as separate classes (PDE §6 L133). `Unsupported` is reported separately and never counted as a pass
[PROPOSED; SEAM-17 0.5, which corrects 0.4's "`ProductFailure` or `HarnessFailure`" → *failed*].

#### 3.18.6 Failpoint registry and reproduction bundles

[ARCH] Named faults delay hooks, kill workers, interrupt channels, exhaust budgets, withhold destinations,
reorder controlled events or crash at publication phases; they affect only owned resources with bounded
triggers/lifetime/cleanup (PDE §6 L131; PDE §4 L88). Reproduction bundles include source/build/package/symbol
digests, actual cards/firmware/BSP/storage/fabric, configuration generations, fixtures, workload order/seed,
faults, mode/session grants, traces and capture permissions; consistent snapshots use real quiescing; other
captures are labelled crash-consistent; restore goes only into an owned disposable workspace with fresh/fenced
identities (PDE §6 L135; PDE §4 L89; MVP §20 L1536). Test and fault-injection APIs stay outside general
production administration (MVP §18 L1346; COV §3 L91).

[PROPOSED] Failpoint names are `<domain>.<step>.<point>` where `domain` is the owning seam's lowercase code
(SEAM-05 §3.29), for example `io.w6.before_commit`, `mgt.journal.after_persist_before_reply`,
`con.channel.drop_mid_op`; they are registered in `schemas/records/mgmt/failpoints.v1.json`. Failpoint code is
compiled only with the `dev-failpoints` Cargo feature, and such builds carry `development_only = true` (SEAM-19
§3.14), so production admission rejects them; points are armed only through `dev.faults.arm` in development mode,
and a build without them rejects arming with kind `unsupported_feature`. Each owning seam names its points; this
seam owns the registry format and the arming API.

| Fault field | Type | Rule |
|---|---|---|
| `failpoint` | string | Must exist in the registry for the loaded build digest |
| `target` | `{node_id, service, instance}` | Must be owned by the session |
| `action` | `delay{ms}` \| `error{code}` \| `kill_process` \| `drop_connection` \| `exhaust_budget{resource}` \| `withhold_destination` \| `reorder{window}` \| `crash` | |
| `trigger` | `always` \| `nth{n}` \| `probability{p (exact decimal), seed}` \| `after{ms}` | Seeded for reproducibility |
| `lifetime` | `{max_hits, expires_ms}` | Bounded; ≤ 1 h |
| `cleanup` | `auto` \| `on_session_stop` | Disarmed on session stop, mode change or core restart |

`schemas/records/mgmt/repro-bundle.v1.schema.json` [PROPOSED] fields: `bundle_id`, `session_id`, `cards[]`
(node ID, SKU, firmware, BSP, DOCA, storage attachment and its qualification label), `artifacts[]` (kind,
digest, signature/provenance status), `config_generations[]`, `fixtures[]`, `workload {order, seed}`,
`faults[]`, `development_epochs[]`, `grants[]`, `traces[]` (refs), `capture_classification`, `consistency`
(`consistent` \| `crash_consistent`), `outcome` (`RunOutcome`), `created_at`.

#### 3.18.7 Core outage and reconciliation

[ARCH] Pausing, crashing or restarting the core may drop its console connection and make its APIs unavailable;
the console reports disconnected/stale; within an already granted session the operator or Claude Code uses
authenticated SSH and OS supervision to inspect and restart the discovered unit without another approval per
restart; after reconnect revalidate node identity, binding, mode/epoch and session authority and inspect the
durable operation journal and effective generations before retrying; SSH/OS actions are reconciled into host
audit with their original source and timestamps; missing responses are never reported as success and committed
mutations are never reissued blindly (ADMIN §9.5 L340-L342; ADMIN §3 L106; PDE §2 L27; PCFG §7 L199; DIST §2.1
L59). [PROPOSED] Reconciliation uses `GET /v1/operations?state=awaiting_reconciliation`, the `CoreUpgrade`
record and `POST /local/v1/audit/external-evidence` (local-only, `node-root`). That route admits each evidence item
into host audit through SEAM-18 `AuditAdmission::admit` as one `dev.os_action.reconciled` event (record `0x0100`,
path J1), with `source = Reconciled{original_source: os | ssh, original_time, importer}`, `origin_flags` set as
SEAM-18 §3.5 field 24 defines and the dev session in `details`; its journal sequence is the import order and is
never backdated (SEAM-18 §3.7, INV-TEL-39). A bulky evidence body is stored bounded in SEAM-19 record `0x0043`
`ExternalEvidence` and the audit event carries its SHA-256, so the evidence is sealed, sequenced and exported with
the node audit stream; evidence never changes installation state.

### 3.19 Recovery API (`/v1/recovery`)

[ARCH] The built-in host always supplies an independently authenticated minimal `/v1/recovery` contract usable
when normal quorum or CP-023 is unavailable; it uses an independently provisioned recovery identity and
authenticated local transport or explicitly configured recovery HTTPS; it inspects evidence, imports signed
release/configuration or recovery bundles, restores qualified control/KMS state and resumes ordinary APIs; it
can restore an operator-supplied admitted provider without duplicating tenant/business state or overriding
quorum; it is a small surface of the always-running host, not a second daemon, and its specification records
exactly which operations work without quorum/provider services; it never requires a shell-only procedure,
accepts unauthenticated takeover or bypasses retention/fencing; tenant identities cannot authenticate through
the node recovery role; break-glass cannot bypass retention or invent a cluster epoch (MVP §15 L1029, L1071;
ADMIN §1.1 L32, L34; ADMIN §9.4 L320-L322; MKT §9 L283; CPD §1 L49).

[PROPOSED] Recovery identity: one or more recovery public keys (algorithm profile from SEAM-13) held in the
`RecoveryPolicy` journal record (SEAM-19 `0x8012`), provisioned locally (`POST /local/v1/recovery/policy` on
`agent.mgmt.local`, `node-root`) or by
the provisioning profile at activation. A recovery session uses challenge/response: `POST
/v1/recovery/challenges` returns a 32-byte nonce bound to `node_id` and audience `nv-stx-recovery:node:<node_id>`;
`POST /v1/recovery/sessions` submits the signature and returns a `nvx1v_` token (§3.10.2).

| Operation | Route | Works with quorum/CP-019/CP-023 absent | Effect bounds |
|---|---|---|---|
| Status | `GET /v1/recovery` | yes | Lists which recovery operations are currently possible and why |
| Evidence | `GET /v1/recovery/evidence` | yes | Journal state, identity, floors, provider/install states, pending operations, last admission |
| Import bundle | `POST /v1/recovery/bundles` (`staged_artifact_digest` from §3.14.2) | yes | Verifies signed release/configuration/recovery bundle; stages only |
| Reinstall provider | `POST /v1/recovery/providers` (`release`, `staged_artifact_digest`) | yes | Installs an operator-supplied admitted provider (e.g. CP-019, CP-023) at node authority; no tenant state written |
| Restore control state | `POST /v1/recovery/control-state` | yes, by definition | Shape only; semantics and eligibility SEAM-24 (control) and SEAM-22 (KMS) |
| Journal rebuild | `POST /v1/recovery/journal/rebuild` | yes | From the last valid snapshot and readable frames; never resets identity or floors. As built (#2062, S2.18): on `agent.recovery.local` only for a journal that is `ReadOnly(AfterIoError)`. `apply: false` answers the plan unaudited (`not_needed`, `rebuildable` or `not_rebuildable` with its reason). `apply: true` cuts, verifies and reopens per SEAM-19 §3.20 "In-place rebuild", and writes one `mgt.recovery.journal_rebuilt` record (action 88) as the first append; on a writable journal it answers `not_needed`. A refusal is 503 `MGT_LOCAL_PERSIST_FAILED`; `TEL_AUDIT_RESERVE_FULL` for an apply at the audit share's `recovery-floor`; `ERR_OUTCOME_UNKNOWN` when the record's own write failed; `ERR_DEPENDENCY_UNAVAILABLE` when the recovery host has no journal; `ERR_MALFORMED_MESSAGE` for a body that does not parse. No Idempotency-Key: a second apply finds the journal writable (`services/nv-stx-agent/src/recovery/journal_rebuild.rs`) |
| Resume | `POST /v1/recovery/resume` | n/a | Re-evaluates readiness; ordinary APIs resume when their authorities are present |

Transport: `agent.recovery.local` (SEAM-12 0x0003); on `agent.mgmt` only when `recovery_https = true`, in
which case that listener serves the `Recovery` route class (no second TCP listener; OD-MGT-07, SEAM-12 OD-NET-05). `node-root` alone
cannot call recovery routes; a recovery session is required.

### 3.20 Product route families at cluster authority

[ARCH] The full versioned administrative API is mandatory in M1 (MVP §1 L28; MVP §15 L1029; MKT §9 L281);
CP-023 extends the built-in router with tenant/product administration and billing (MVP §20 L1478; CPD intro
L9; COV §3 L79); every supported administrative function is documented and usable through API/CLI without
direct database access or a private console endpoint (MVP §15 L1029; ADMIN §1 L15; COV §1 L11). Management
bucket operations use the same canonical bucket authority as S3 (ADMIN §1 L15; ADMIN §4 L146).

This seam fixes their paths, conventions (§3.3-§3.9) and dispatch; each row's semantics belong to the named
seam. All rows are `ProductDispatch` at cluster authority unless noted. [PROPOSED] A provider process hosted by a data
service (`nv-stx-provider@cp-005` beside nv-stx-storage, `nv-stx-provider@cp-020` beside nv-stx-lb) serves a second
`nvpv/1` session, for `nv-stx.mgmt-handler.v1` only, on its management socket
`/run/nv-stx/provider-mgmt/<cp>/mgmt.sock` (SEAM-12 0x0063 `ext.provider.mgmt.local`, `SO_PEERCRED` = `nvstx-agent`;
SEAM-19 §3.5, §3.9), to which the local nv-stx-agent connects (SEAM-16 §3.19.5, OD-EXT-27), so the agent dispatches to
it exactly as to CP-023 (§3.2.1). Handlers statically linked into a data service (CP-018 and CP-019 in nv-stx-storage,
CP-021 in nv-stx-lb) have no such session. The agent reaches them over the SCC pair
`ProductDispatch`/`ProductDispatchResult` of the local role service (§3.2.1, §3.21.1; cross-card reach is OD-MGT-19).

| Family | Routes | Semantic owner | Served by | Stage |
|---|---|---|---|---|
| Tenants | `/v1/tenants`, `T`, `T/config`, `T/limits`, `T/usage`, `T/namespaces` [ARCH] (ADMIN §4 L141-L142) | DM (lifecycle), ADM (limits) | CP-023 | M1 |
| Tenant identities | `T/users`, `T/service-accounts`, `T/groups`, `T/roles`, `T/role-bindings`, user `/limits` `/usage` `/credentials` `/sessions` [ARCH] (ADMIN §4 L143-L144) | AUZ | CP-023 + broker | M1 |
| Platform identities and security | `S/users`, `S/service-accounts`, `S/roles`, `S/role-bindings`, `S/trust`, `S/certificates` [ARCH] (ADMIN §4 L139-L140). `S/trust` is split by authority [PROPOSED]: node authority serves the card's own package-trust policy as a `Builtin` route (§3.12, SEAM-19 record `0x8011`); cluster authority serves cluster trust here; console authority serves its own (SEAM-23 §3.22) | AUZ, ID, DEP (node trust) | broker + CP-023 (cluster); agent (node) | M1 (node trust M0) |
| Namespaces | `POST T/namespaces` with an immutable `NamespaceSecurityProfile` (no PATCH changes trust class) [ARCH] (COV §9 L219); `N`, `N/config`, `N/memberships`, `N/limits`, `N/usage` [ARCH] (ADMIN §4 L145) | DM, ADM | CP-023 | M1 |
| Buckets | `N/buckets`, `B`, `B/config`, `B/limits`, `B/usage`, `B/policy`, `B/ownership`, `B/transform-profile` [ARCH] (ADMIN §4 L146-L147) | DM, MD, IO | CP-023 → kernel authority | M1 |
| Plugins (tenant and bucket) | `T/plugin-packages`, `T/plugin-installations`, `N/plugin-policy`, `N/provider-selections`, `B/plugin-bindings` + PCFG routes, `/status` `/health` `/metrics` `/events` `/jobs` `/revoke` [ARCH] (ADMIN §5 L162-L170) | EXT | CP-023 + extension host | M1 |
| Billing | `S/billing/plans`, `/rate-plans`, `/rate-plans/{rate_plan_id}/versions`; `T/billing/account`, `/plan-assignment`, `/contacts`, `/entitlements`, `/usage`, `/usage-exports`, `/reconciliations`, `/invoices`, `/invoices/{invoice_id}/finalize`, `/adjustments`, `/credit-notes`, `/payment-records`, `/exports` [ARCH] (ADMIN §7 L226-L231). [PROPOSED] additions requested by SEAM-25 §3.25: `S/billing/meters` (GET list/item, `/{meter_id}/versions` GET/POST, `/{meter_id}/versions/{version}` PATCH, `/{meter_id}/versions/{version}/activate`), `S/billing/settings` (GET, PATCH), `S/billing/integrations` (`Reserved`), `T/billing/allocations` and `T/billing/reports` (`Reserved`, FF-013), and the action routes `S/billing/plans/{plan_id}/publish` and `/retire`, `S/billing/rate-plans/{rate_plan_id}/versions/{version}/activate` and `/retire`, `T/billing/account/close` and `/reopen`, `T/billing/reconciliations/{reconciliation_id}/accept`, `T/billing/invoices/{invoice_id}/recalculate` and `/discard`, `T/billing/usage-exports/{export_id}/content`, `T/billing/exports/{export_id}/content`. Tenant statements: a period projection `GET T/billing/account?period=YYYY-MM` with its own response schema `BillingStatement`, or a separate `T/billing/statements` read route, open as SEAM-25 OD-BIL-21 (default: the projection) | BIL | CP-023 | M1 (FF-013 rows reserved) |
| Identity providers | `S/identity-providers`, `T/identity-providers` [ARCH] (ADMIN §3.1 L122) | AUZ | broker | M1 |
| Objects, metadata, search | `POST N/objects/resolve`, `N/objects/{object_ref}/metadata`, `POST /v1/search`, `B/metadata-indexes` [ARCH] (ADMIN §9.1 L271; §9.2 L278-L279) | MD, S3 | CP-019 via dispatch | M1 |
| Windows security | object `/security-descriptor`, `N/folder-security`, `N/identity-mappings` [ARCH] (ADMIN §9.2 L280) | AUZ (CP-018) | CP-018 | M1 initial, M2 full |
| Locks and retention | `N/writer-lock-policy`, `B/writer-lock-policy`, `B/prefix-lock-policies`, `N/writer-locks` + actions [ARCH] (ADMIN §9.2 L281) | LK | in-process guards (OD-LK-16) | M1 |
| Endpoints and S3 access | `N/s3-capabilities`, `N/endpoints`, identity `/s3-credentials` [ARCH] (ADMIN §9.2 L277, L282); expanded paths [PROPOSED] (ADMIN §4 L154 requires complete paths): `/v1/tenants/{tenant_id}/users/{user_id}/s3-credentials` and `/v1/tenants/{tenant_id}/service-accounts/{service_account_id}/s3-credentials` (create with `namespace_id` in the body, list filtered by `namespace_id`), item `/{credential_id}`, actions `/rotate` and `/revoke`; each credential is bound to one namespace (SEAM-14) | S3, NET, AUZ | CP-021 / broker | M1 |
| Bucket lifecycle, notifications, inventory | Standard S3 bucket configuration APIs plus `B/lifecycle`, `B/notifications`, `B/inventory-configurations` views/mutations for declared product extensions; no successful configuration while the required selected handler is unavailable [ARCH] (ADMIN §9.2 L283) | S3, EXT | CP-021 + extension host | M1 |
| Secrets and destinations | `N/secret-references`, `S/secret-references`, `N/destinations`, `N/delivery-policies` [ARCH] (ADMIN §9.2 L284-L285) | KEY (custody), EXT | CP-023 | M1 |
| Jobs and processing | `N/jobs`, `N/schedules`, `N/objects/{object_ref}/processing`, `/processing/dispositions`, `/representations`, `/lineage` [ARCH] (ADMIN §9.2 L286-L287; MKT §9 L342-L346) | EXT, IO | extension host | M1 foundation, M2 complete |
| Storage and topology | node `/storage-discoveries`, `S/storage-pools`, `S/sites`, `S/racks`, `S/servers`, node `/topology`, `S/membership`, `S/nodes` [ARCH] (ADMIN §9.3 L296-L297; ADMIN §4 L138). Read-only segment/manifest integrity inspection [ARCH] (ADMIN §9.4 L319; SEAM-04 §3.20), paths [PROPOSED]: `POST S/storage-pools/{pool_id}/inspections` (202 + operation), `GET .../inspections`, `/{inspection_id}` at node or cluster authority, infrastructure scope (counts and states only), served by the agent through `DiagnosticsQuery` to the local nv-stx-storage; `POST N/storage-inspections` (+ list/item) at cluster authority with the namespace INSPECT scope; never payload bytes, keys or another namespace's entries | PF, TOP | CP-013/CP-014 + agents | M1 |
| Node inventory reports | `POST /v1/system/nodes/{node_id}/inventory-reports`: body SEAM-11 `NodeInventoryReport` (`node-inventory-report.v1`); cluster authority; the caller must be the node's own `svc` agent identity (SEAM-13) for that `node_id`; `Idempotency-Key` required [PROPOSED] (requested by SEAM-11 §3.5) | TOP | CP-023 → CP-019 `InfraCatalog` | M1 |
| Protection and maintenance | `N/protection-policies`, `B/protection-policy`, `N/placement-policy`, `S/maintenance-policies`, `S/maintenance-jobs` [ARCH] (ADMIN §9.3 L298-L299) | TOP, IO | CP-012/013/016/017 | M1 essential, M2 advanced |
| Metadata health | `S/metadata/health`, `/topology`, `/gc-status`, `/maintenance-policies`, `N/reclamation-status` [ARCH] (ADMIN §9.3 L300) | MD | CP-019 | M1 |
| Ingress and routing | `S/ingress-groups` + members, `/routing-policy`, `/capacity`, `/health`, `/frontend-config`, `/routing-diagnostics` [ARCH] (ADMIN §9.3 L301) | TOP, NET, RPC | CP-023 + agents | M1 |
| Transport | `S/transport-profiles`, node `/accelerators` [ARCH] (ADMIN §9.3 L302); the configuration-time profile check below (0.7) | TR, FFI | agents | M1 |
| Observability | `S/observability/config`, `N/observability/config`, `/logs`, `/metrics`, `/traces`, `/alerts`, support bundles, `S/audit`, `T/audit`, `N/observability/racks/snapshot` and `/stream`, `S/observability/racks` [ARCH] (ADMIN §9.3 L303-L304; MVP §16 L1157); fast-session tickets `POST N/observability/racks/sessions` [PROPOSED] (SEAM-18 §3.22; resolves SEAM-18 OD-TEL-19 for this path) | TEL | CP-006 (`ProductDispatch(TelemetryExport)`)/CP-020 (`ProductDispatch(RackTelemetry)`) | M1 |
| Configuration and upgrades | `S/config` export/validate/apply, `S/upgrades` cluster rollout [ARCH] (ADMIN §9.3 L305) | DEP, CON | CP-023 | M1 |
| Qualification | `S/qualification-manifests`, `/{manifest_id}/artifacts` [ARCH] (ADMIN §9.3 L306; COV §2 L34) | MGT (route, feature-state gating), NVP (platform rows), DEP | agent + CP-023 | M0 format, M1 inspection, M3 qualification |
| NVIDIA integrations | system installations + node `/capabilities`, `/services` projections [ARCH] (ADMIN §9.3 L307; §9.7 L358-L368). [PROPOSED] node-authority routes requested by SEAM-26 §3.26 (OD-NVP-03, closed in draft at (a) by SEAM-26 0.4; confirmed by this seam's owner on #265): `/v1/system/nodes/{node_id}/resource-ownership` (GET; PUT/PATCH with `If-Match` and `Idempotency-Key`) and `/v1/system/nodes/{node_id}/platform-baseline` (GET/PUT), `Builtin` at node authority, served by the agent; enforcement proposals approved or rejected through `POST /v1/operations/{operation_id}/approve` and `/reject` (§3.12) | NVP | agents | per integration |
| Time | `S/time-policy`, `S/time-status`, `S/time-verifications` and scoped retention-expiry-blocked status [ARCH] (ADMIN §9.4 L313); the latter as `GET N/retention-status` [PROPOSED] (SEAM-06 §3.15.5) | LK | agents + CP-023 | M1 |
| Admission | `S/admission/policies`, `/reference-sets`, `/evidence-challenges`, `/verifications`, `/decisions`, `/revocations`, `/v1/system/admission` [ARCH] (ADMIN §9.4 L314; COV §9 L221) | ID | cluster endpoint stores policy; `nv-stx-verifier` decides (OD-MGT-11) | M1 |
| Keys | `S/key-providers`, KMS member/status/quorum views, `N/keys`, `N/key-policies` + actions [ARCH] (ADMIN §9.4 L315; ADMIN §4 L150) | KMS, KEY | §3.21.3 | M1 where used |
| System recovery status | `GET /v1/system/recovery` [ARCH] route (ADMIN §4 L140): cluster-authority read-only recovery status (quorum, provider, KMS and per-node recovery state, with links to `S/recovery-plans` and each node's `/v1/recovery`); not an alias of `/v1/recovery`, which the drift check forbids (COV §1 L27) [PROPOSED] (OD-MGT-36) | MGT, BAK | CP-023 + agents | M1 |
| Backup and restore | `N/backup-policies`, `N/backups`, `N/restores`, `S/recovery-plans` [ARCH] (ADMIN §9.4 L317-L319). [PROPOSED] action sub-routes requested by SEAM-24 §3.18: `N/backup-policies/{policy_id}/pause`, `/resume`, `/status`; `N/backups/{checkpoint_id}/verify`, `/inventory`, `/export`; `N/restores/{restore_id}/validate`, `/start`, `/promote`, `/abort`, `/reconcile-protection`, `/fence-evidence`; and `N/imports` (POST, GET list/item). These names resolve SEAM-24 OD-BAK-16. Operation names [PROPOSED] (§3.2 spelling): `namespaces.backup_policies.{list,get,create,update,delete,pause,resume,status}`, `namespaces.backups.{list,get,create,verify,inventory,export}`, `namespaces.restores.{list,get,create,validate,start,promote,abort,reconcile_protection,fence_evidence}`, `namespaces.imports.{list,get,create}`. Each uses `ActionSelector::Fixed` = `mgmt:` + the name (SEAM-24 §3.18.1 mirrors these IDs; SEAM-14 §3.9 sets `separation_of_duties` on `.promote` and `.fence_evidence`) | BAK, TOP | CP-005 | M1 initial, M2 PITR |
| Future families | `N/vector-indexes`, `N/vector-queries`, `N/rag-queries`, `N/context-caches`, `N/datasets`, `N/dataset-preparations`, `N/resource-reservations` [ARCH] (ADMIN §9.6 L352; MKT §9 L469) | EXT (FP-01..FP-04) | `Reserved` → `unsupported_feature` | FF/A stages |
| Confidential families | `N/confidential/admissions` and others [ARCH] (COV §9 L221) | future | `Reserved` | C-stages |

**Billing documents, as built** [PROPOSED] (S4.20: P3 #4059 b79c81929d, P4a #4069 02f849d9d0, P4b1 #4091 68a806c6e1,
P4b2 #4107 f8c6ef1881; SEAM-17 owner reads OK with high=0; semantics SEAM-25 §3.13, §3.17, §3.18, §3.25). Thirteen
`route-registry.v1.json` rows under `/v1/tenants/{tenant_id}/billing` (`schemas/openapi/route-registry.v1.json:3280-3650`),
each `ProductDispatch(ProductAdmin)` (CP-023 reading and writing its own records through storage's `records.read` and
`records.commit`, ROUTE origin), cluster authority only (on `agent.mgmt` 421 `MGT_AUTHORITY_MISMATCH` before any
handler), not channel-delegable, feature API-B25. Every row is held only by `system.super-admin` today
(`schemas/records/auz/roles-builtin.v1.json:69-81`; `system.billing-admin` is later): a system principal without it is
403 `AUZ_DENIED`, a tenant-home principal is 403 `AUZ_DENIED` on its own tenant and the concealed 404 on another's,
nothing sent. The agent's target is the path tenant plus the body's or the `namespace_id` query word's namespace; an
object of another tenant or namespace is the concealed 404.

| Route (below `T/billing`) | Operation | `audit_code` | Success | Preconditions |
|---|---|---|---|---|
| `POST /invoices` | `tenants.billing.invoices.create` | 164 | 201 | `Idempotency-Key` |
| `GET /invoices/{invoice_id}` | `tenants.billing.invoices.get` | none | 200, ETag `r<revision>` (a finalized invoice's revision plus its document count × 2^32, #4091) | |
| `POST /invoices/{invoice_id}/finalize` | `tenants.billing.invoices.finalize` | 165 | 200 (synchronous) | `If-Match`, `Idempotency-Key` |
| `POST /invoices/{invoice_id}/discard` | `tenants.billing.invoices.discard` (#4091) | 172 | 200 (synchronous) | `If-Match`, `Idempotency-Key` |
| `POST /credit-notes` | `tenants.billing.credit_notes.create` | 166 | 201 | `Idempotency-Key` |
| `GET /credit-notes/{credit_note_id}` | `tenants.billing.credit_notes.get` | none | 200, no ETag (insert-only); `invoice_id` query word required (#4091) | |
| `POST /payment-records` | `tenants.billing.payment_records.create` | 167 | 201 | `Idempotency-Key` |
| `GET /payment-records/{payment_record_id}` | `tenants.billing.payment_records.get` | none | 200, no ETag (insert-only); `invoice_id` query word required (#4091) | |
| `POST /adjustments` | `tenants.billing.adjustments.create` | 168 | 201 | `Idempotency-Key` |
| `GET /adjustments/{adjustment_id}` | `tenants.billing.adjustments.get` | none | 200, no ETag (insert-only); `invoice_id` query word required | |
| `POST /reconciliations` | `tenants.billing.reconciliations.create` | 169 | 200 (synchronous), ETag `"r1"` | `Idempotency-Key` |
| `GET /reconciliations/{reconciliation_id}` | `tenants.billing.reconciliations.get` | none | 200, ETag `"r1"`, `"r2"` once accepted | |
| `POST /reconciliations/{reconciliation_id}/accept` | `tenants.billing.reconciliations.accept` | 170 | 200 | `If-Match` (`"r1"`), `Idempotency-Key` |

A missing `If-Match` is 428 and a stale one 412; a same-key replay answers the first answer. Each mutation writes its
record, its T1 audit event and the actor's idempotency record in one transaction. The answers of a finalize and a
discard carry the ETag the invoice's GET answers, folded (#4107, closing #4091's L3;
`providers/cp-023-admin/src/billing/invoice_route.rs:406-434`). Where main differs from SEAM-25: finalize and
reconciliations create answer a synchronous 200 where SEAM-25 §3.25 says 202 with an operation (MINOR, SEAM-25 owner).
`GET /billing/usage` (`tenants.billing.usage.get`) is an earlier row and not restated here.

**Transport profiles: the configuration-time refusal (SEAM-09 OD-TR-19 (a), XO ruling R-J)** [PROPOSED] (0.7).
[ARCH] Remote internal bulk must not bypass an available, qualified and admitted RDMA path (MVP §12 L942). A
relay-only profile (`compat-only`, `generic`) on such a node could only be refused request by request
(`ProfileBypassesRdma`). It is therefore refused when it is configured, by the one check SEAM-09 owns,
`nv_stx_transport::check_profile_config(profile, &NodeTransportFacts)` (SEAM-09 0.4). This seam calls it and never
re-implements it.

- **Edge 1, setting a profile.**
  - Any mutation that sets or changes the transport profile a node runs runs the check for every node the change
    covers. That includes `S/transport-profiles` at system scope and a scoped profile selection (ADMIN §9.3 L302,
    "scoped profile validation/selection").
  - If any node is refused, the whole change is refused before any state changes (`effect = none`, never applied
    in part). The response is kind `validation_failed` (422), `detail_code` `MGT_FIELD_INVALID`, with one
    `field_errors[]` entry per refused node.
  - Each entry carries the profile field's `field_id` and `pointer`, `params.node_id`, and the field-error code:
    - `MGT_TRANSPORT_PROFILE_NOT_FOR_NODE` for `generic` on a node that is not `generic-host`
      (`ProfileConfigError::GenericOnBluefield`);
    - `MGT_TRANSPORT_PROFILE_BYPASSES_RDMA` for a relay-only profile on a node with an admitted RDMA provider
      (`BypassesAdmittedRdma`).
- **Edge 2, admitting a provider.**
  - Admitting or enabling a `RemoteBulkTransport` provider on a node runs the same check with the facts as they
    would be after admission. That means `system.plugin_installations.create` and the item `PATCH` that enables
    an installation on `/v1/system/plugin-installations/{installation_id}` (§3.14.3, which lists enable among the
    item routes; operation names per §3.2).
  - If the node's configured profile is relay-only, the admission is refused with kind `state_conflict` (409),
    `MGT_TRANSPORT_PROFILE_CONFLICT`, `params.node_id` and `params.profile`: change the profile first, then admit.
  - Removing or disabling a provider never conflicts.
- **Facts come from authority, never the request.**
  - `generic_host_node` is the node's single deployment profile (SEAM-19 INV-DEP-58; the §3.28.2 `PlatformFacts`
    host class).
  - `admitted_rdma_provider` is the node's installation state: an admitted, enabled `RemoteBulkTransport`
    installation. It is never taken from a capability report.
  - Unreadable or unavailable facts fail closed with kind `dependency_unavailable`, `MGT_VALIDATION_UNAVAILABLE`.
    They are never read as "no provider".
- **One atomic step.**
  - Each edge reads the facts, runs the check and commits against the node's configuration revision in one step:
    one host-journal batch at node authority, or one CP-019 transaction with the revision guard at cluster
    authority.
  - A concurrent change to the other edge makes the later commit fail with `revision_conflict`
    (`ERR_REVISION_CONFLICT`, 412) and re-check. So a profile and a provider admitted at the same time never both
    commit on stale facts.
- **Defence in depth and stage.**
  - SEAM-09's per-request `ProfileBypassesRdma` stays.
  - The route code is M1, so the call site is not implemented yet. Until it is, no configuration names `generic`
    (SEAM-09 §3.19; §3.29).
  - **Disclosure.** `params.node_id`, `params.profile` and the per-node entries are returned only to a caller
    authorized at system scope. A scoped (tenant or namespace) caller gets one `field_errors[]` entry with the field
    code and no node ID, node count, provider kind or inventory detail (INV-MGT-09: errors never disclose another scope).

### 3.21 Management surfaces of `nv-stx-lb`, `nv-stx-storage` and `nv-stx-kms`

[ARCH] COV exposes service control through node `/roles`, `/services`, `/capabilities`, desired/effective
configuration and service start/drain/restart (COV §2 L33); `nv-stx-agent` owns declarative configuration,
service lifecycle, updates and diagnostics (MVP §3 L170); the management supervisor runs separately from native
provider processes (ADMIN §1.1 L44); readiness is per role (MVP §3 L236).

#### 3.21.1 Supervisor channel (SCC): message set

[PROPOSED] `nv-stx-lb`, `nv-stx-storage` and `nv-stx-kms` open no management HTTP listener. This seam owns the complete
supervisor-channel (SCC) message set and its versioning, in `schemas/rpc/mgmt/v1/service-control.proto` (versioned by
directory, SEAM-01 §3.18 case (b)); the generated types live in `nv-stx-mgmt-api` and `nv-stx-runtime::supervisor`
implements both ends. SEAM-19 §3.7 owns the socket path, the direction, the peer check and the packetization: the
role binds `/run/nv-stx/supervisor/<role>/supervisor.sock` and nv-stx-agent connects (SEAM-12 listener 0x0005
`svc.supervisor`; SEAM-12 OD-NET-21 option (1a)); `SOCK_SEQPACKET`, exactly one protobuf message per packet,
≤ 64 KiB, with no `nvrpc/1` framing (SEAM-01 gives `nv-stx-agent` no `nv-stx-rpc` edge, OD-MGT-02). Peer binding:
`SO_PEERCRED` is checked both ways (the role expects uid `nvstx-agent`, the agent expects the role account) and the
role proves the current launch: the agent generates a fresh per-launch `instance_token` for every start or restart
and places it in the unit's environment (through the helper's `UnitControl`, SEAM-19 §3.6); after the agent's
`Hello`, the role returns that token in `HelloAck`, and the agent refuses to manage a role whose token differs, so a
stale or foreign process with the right uid is never managed as the current launch (SEAM-19 §3.7). Communication is
event-driven: roles push `Readiness` on change, never on a fixed poll [ARCH] basis (MVP §3 L187).

Base messages (defined here; the first draft's `ServiceHello`, `StatusReport` and `Shutdown`, which SEAM-19 §3.7 still
names, are renamed `Hello`/`HelloAck`, `Readiness` and `PrepareStop`):

| Message (direction) | Use |
|---|---|
| `Hello { protocol }` (agent → role) / `HelloAck { protocol, role, pid, instance_token, loaded_artifact_digest, release_version, capabilities }` (role → agent) | Session start and launch proof; the major of `protocol` must match (§5) |
| `Readiness` (role → agent) | Per-role readiness for `/v1/readiness`, node `/services` and development preconditions (§3.18.2), with the fields `lease_count`, `outstanding_registered_buffers`, `in_flight_work` (u32/u64 counters for `no_key_leases`, `no_unsafe_dma`, `no_active_work`) |
| `ApplyConfig` (agent → role) / `ConfigApplied` (role → agent) | Desired → effective configuration generation (§3.22) |
| `Drain { kind: Upgrade \| Maintenance \| ScaleIn \| ModeChange \| Enforcement, stage: StopAdmissions \| Full }` / `Resume` (agent → role) | Drain for upgrade, maintenance, scale-in, mode change or an executed SEAM-26 §3.20 `DrainServiceInstance` proposal (`Enforcement`). `StopAdmissions` refuses new work (SEAM-21 INV-ADM-57) and keeps admitted work, capabilities and registrations, so planned maintenance stops admissions before its safety check [ARCH] (NVI §4 L146; SEAM-26 §3.17 phase 2); `Full` stops admissions if not yet stopped, finishes admitted work within the role's bounded drain interval, reconciles or cancels the rest, revokes capabilities and drains or fences DMA [ARCH] (MVP §12 L860); `Resume` returns the role to ordinary admission from either stage. Field names, values and the two stages [PROPOSED] |
| `DrainProgress { state: Draining \| Drained, dma_fenced: bool, unresolved: [ResourceRef] }` (role → agent) | Pushed when a stage is reached and on every change, never polled [ARCH] event-driven waits (MVP §3 L187). `Draining`: new admissions are refused and the drain is not complete (the answer to `StopAdmissions`). `Drained`: only after a `Full` drain has revoked capabilities and drained or fenced DMA, and then always with `dma_fenced = true` and an empty `unresolved` [ARCH] (MVP §12 L860; CPD §4 L155); while anything is outstanding, including after the drain bound (SEAM-19 `DEP_DRAIN_TIMEOUT`), the role reports `Draining` with `dma_fenced` and `unresolved` stating what remains, never empty-claimed (the `StopReady` rule); a role that holds no registered memory (nv-stx-kms) reports `dma_fenced = true`. The agent treats a role as drained only on `Drained` with `dma_fenced = true` and nothing `unresolved` (SEAM-26 §3.17 phase 4). Fields [PROPOSED] |
| `PrepareStop { deadline_ms }` (agent → role) / `StopReady { dma_fenced: bool, unresolved: [ResourceRef] }` (role → agent) | Orderly stop before the supervisor stops the unit (SEAM-19 §3.11, §3.13); `StopReady` only after capabilities are revoked and DMA is drained or fenced, never empty-claimed |
| `FenceEpoch { development_epoch }` (agent → role) | Development disable sequence: reject work bound to older epochs (SEAM-19 §3.21) |
| `StatusQuery` (agent → role) / `FootprintReport` (role → agent) | On-request `Footprint` subset for the role (§3.11.1); the only footprint pair (the first draft's `ResourceSample` is withdrawn) |

Management additions [PROPOSED]:

| Message (direction) | Fields | Purpose |
|---|---|---|
| `CapabilityReport` (role → agent) | SEAM-10/SEAM-09 capability and transport reports | node `/accelerators`, `S/transport-profiles` |
| `StorageDiscoveryReport` (role → agent) | SEAM-04 `StorageDiscovery` records | node `/storage-discoveries` |
| `DiagnosticsQuery` (agent → role) / `DiagnosticsResult` (role → agent) | bounded query kind, limits / redacted result | `/v1/system/diagnostics`, storage inspections (§3.20) |
| `KmsAdmin` (agent → kms) / `KmsAdminResult` (kms → agent) | SEAM-22 §3.19 `KmsAdminRequest`/`KmsAdminResult` unchanged, including the SEAM-14 `authorization_assertion` attached by the dispatching authority (§3.21.3); the relaying agent adds no authority | §3.21.3 |
| `ProductDispatch` (agent → nv-stx-lb, nv-stx-storage) / `ProductDispatchResult` (role → agent) | `request_id` (SEAM-02 `RequestId`, equal to `DispatchRequest.request_id`); `role` (request only: `ProviderRole` wire name `authorization` or `metadata` for nv-stx-storage, `s3_adapter` for nv-stx-lb); `part` (u32 from 0); `last` (bool); `fragment` (bytes: the next slice of the protobuf encoding of `DispatchRequest` / `DispatchResponse`, `schemas/rpc/mgmt/v1/dispatch.proto`) | Product dispatch to CP-018/CP-019 in nv-stx-storage and CP-021 in nv-stx-lb, including SEAM-14's `internal.auz.evaluate`; part, bound and advertisement rules in §3.2.1 |
| `DevControl` (agent → role) / `DevControlResult` (role → agent) | dev operation, `DevBinding`, target / result | §3.18.4, only in development mode |

Platform additions (SEAM-26 §3.6, added through this seam's change protocol; fields exactly as SEAM-26 §3.6 sketches
them with their protobuf field numbers; the payload types are SEAM-26's and SEAM-02's) [PROPOSED]:

| Message (direction) | Fields | Purpose |
|---|---|---|
| `OwnershipView` (agent → lb, storage, kms) | `registry_generation: u64`, `entries: [OwnerRefEntry]` (only records with a delegation to this role); `OwnerRefEntry { kind, resource, owner, generation, delegation_id, delegation_version, rights, quota, state: Active \| Revoking }` | Ownership and delegation view for local guards, sent on `Hello` and on every relevant change (SEAM-26 §3.6-§3.7) |
| `OwnershipRelease` (role → agent) | `kind`, `resource`, `delegation_id`, `delegation_version`, `dma_fenced: bool`, `unresolved: [string]`, never empty-claimed (the `StopReady` rule) | Release of a revoked delegation after drain, grant revocation and DMA fence (SEAM-26 §3.7) |
| `AdviceSetUpdate` (agent → lb, storage) | `advice_generation: u64` (strictly increasing per node), `envelopes: [bytes]` (canonical CBOR of each validated `AdviceEnvelope`; the full set, not a delta), `part: u32`, `last: bool` (a set above one 64 KiB message is split and applied only after `last`) | Validated active advice set for the local kernel (SEAM-26 §3.19) |
| `ClockQualityBatch` (agent → storage, and lb where it runs its own evaluator) | `observations: [bytes]` (DM-CBE `ClockQualityObservation`, SEAM-02 §3.7a), ≤ 256 per message | Forwarded to every local SEAM-06 time evaluator (SEAM-26 §3.14, §3.22) |
| `ProposalRevalidate` (agent → role) | `proposal_id: bytes` (16-byte `EnforcementProposalId`), `proposal: bytes` (canonical CBOR `EnforcementProposal`) | Kernel revalidation of a validated proposal (SEAM-26 §3.20) |
| `ProposalExecute` (agent → role) | `proposal_id`, `ownership_generation: u64`, `policy_generation: u64` | Execute a revalidated proposal whose executor is this role's kernel or CP-015 (SEAM-26 §3.20) |
| `ProposalOutcome` (role → agent) | `proposal_id`, `outcome: Revalidated \| Rejected \| Executed \| Failed \| Uncertain`, `reason: string` (SEAM-20 code name when `Rejected` or `Failed`), `unresolved: [string]`, never empty-claimed | Answer to `ProposalRevalidate` or `ProposalExecute` (SEAM-26 §3.20) |

Further seams add messages to this schema only through this seam's change protocol. Start, stop and restart are
executed through the OS supervisor (SEAM-19); drain and configuration go through the SCC first [PROPOSED].

#### 3.21.2 Readiness for HAProxy

[ARCH] `nv-stx-lb` exposes a restricted management readiness/agent endpoint for HAProxy, separate from public
S3, with minimal per-pool status; readiness covers namespace/TLS configuration, valid service generation,
required authority/dependencies and admitted transport capacity, not TCP accept alone; before scale-in or
maintenance the member is marked draining in desired state so HAProxy stops selecting it; an empty node never
appears ready to HAProxy (MVP §12 L858-L860; ADMIN §1.1 L42; COV §2 L69). [PROPOSED] This seam supplies the
readiness predicate (`ready = all role conditions above && !draining && admission_ok`) and the rule that the
endpoint carries no management data; SEAM-12 owns the listener (`lb.readiness`, 0x0012) and the HAProxy
health/agent-check encoding,
qualified in M0 against the pinned HAProxy release.

#### 3.21.3 KMS administration

[ARCH] The `keys` API/CLI exposes `nv-stx-kms` member enrollment/placement, quorum/readiness, independent
unseal/recovery status, trust/custody profile, namespace provider enrollment, references, PQ profiles, trust
roots, algorithm/key versions, cache leases, rotation/rewrap status, revocation and protected recovery tests;
shows negotiated transport and hardware custody separately; never returns secret key bytes or an unrestricted
HSM handle; profile changes use the signed, versioned policy and audit path (MVP §15 L1075). Remote console and
CLI clients perform scoped KMS administration (MVP §3 L140). Recovery/unseal uses an administrator approval
quorum and never exposes recovery secrets in CLI arguments, logs or console responses (MVP §10 L678). Key
administration is separate from storage/platform operations, and KMS site/rack/server/power identities are
registered through enrollment (MVP §10 L667). Key administration uses scoped key authority through CP-022 inside
the `nv-stx-kms` boundary, with no root export, and is absent when no configured consumer needs it (COV §2 L46;
MVP §20 L1477). Destructive root operations keep scoped authorization, audit, retained-data/backup dependency
checks and protected administrative approval (MVP §10 L667). A classical-authentication deployment keeps the
narrower `hybrid-kms` label; algorithm conformance, protocol protection, authentication and custody are reported
as separate properties (MVP §10 L728).

[PROPOSED] (OD-MGT-08; SEAM-22 §3.19 and OD-KMS-01, resolved): `nvkms/1` never carries administration (SEAM-15
OD-KEY-21) and there is no `nvkms-admin/1`; every `KmsAdmin` request reaches `nv-stx-kms` only through a KMS card's
`agent.mgmt` and that card's SCC (`KmsAdmin`/`KmsAdminResult`, §3.21.1). Two paths:

1. **Member-local routes** (`S/kms/members/{member_id}/...` below) are served by the `nv-stx-agent` on that dedicated KMS
   card at node authority as `ProductDispatch(KmsAdmin)`; the agent's broker attaches the SEAM-14 KMS authorization
   assertion and relays the request over the local SCC.
2. **Cluster routes** (`S/kms/*` fleet routes, `S/key-providers`, `N/key-providers`, `N/keys`, `N/key-policies` and their
   actions) are served at cluster authority as `ProductDispatch(KmsAdmin)`: CP-023 on the cluster-authority card
   checks the tenant/namespace scope, attaches the SEAM-14 KMS authorization assertion (audience `kms:<authority_id>`,
   bound to the op digest, SEAM-22 §3.19) and sends the typed `KmsAdminRequest` to a KMS card's `agent.mgmt` over TLS
   1.3 mTLS authenticated with CP-023's provider service identity (`svc` leaf `plugin-worker/q/cp-023`, SEAM-13
   §3.13.1; SEAM-12 E-23), on the route `POST /v1/system/kms/admin-requests` (node authority on KMS cards only; body
   and result are the SEAM-22 protobuf envelope; accepted only from that identity, never with a user session and never
   over the console channel). That agent relays it unchanged over its SCC; `KMS_NOT_LEADER` with a leader hint makes
   CP-023 retry at the leader card's `agent.mgmt` (SEAM-22 §3.19, §6).

In both paths `nv-stx-kms` verifies the assertion itself and never accepts a role from the relay alone; the relaying
agent adds no authority [PROPOSED] (SEAM-22 §3.19; basis [ARCH] a requester cannot approve itself, MVP §3 L274). CP-023
fronts the scope check but is never the key authority, which stays inside `nv-stx-kms` (COV §2 L46). Unseal and
recovery-test shares use only the member-local path; shares are submitted one per authenticated approver session and
read by `nv-stxctl keys unseal-share submit --share-fd N` from a descriptor or TTY.

Route registry rows [PROPOSED; families ARCH (ADMIN §4 L150; §9.4 L315)]; actions are path segments (`/rotate`), not
SEAM-22's draft `:rotate` spelling, and op codes are SEAM-22 §3.19's:

| Route | Methods | Path | SEAM-22 op |
|---|---|---|---|
| `S/kms/members/{member_id}/status` | GET | member-local | `GetMemberStatus` |
| `S/kms/members/{member_id}/unseal-shares` | POST, DELETE (abort) | member-local | `SubmitUnsealShare`, `AbortCeremony` |
| `S/kms/members/{member_id}/share-delivery` | POST | member-local | `ReceiveOfficerShare` |
| `S/kms/members/{member_id}/recovery-tests` | POST | member-local | `RunRecoveryTest`/`SubmitRecoveryTestShare` |
| `S/kms/members/{member_id}/seal` | POST | member-local | `SealMember` |
| `S/kms/authority` | POST | member-local (genesis on the first member) | `InitAuthority` |
| `S/kms/members` | GET, POST; item DELETE | cluster | `GetFleetStatus`, `AddMember`, `RemoveMember` |
| `S/kms/quorum` | GET | cluster | `GetFleetStatus` |
| `S/kms/quorum/transfer` | POST | cluster | `TransferLeadership` |
| `S/kms/policy` | PUT (`If-Match`) | cluster | `SetAuthorityPolicy` |
| `S/kms/state-key/rotate` | POST | cluster | `RotateStateKey` |
| `S/kms/officers` | PUT (`If-Match`) | cluster | `ChangeOfficerSet` |
| `S/kms/backups` | GET, POST; item GET; `/{backup_id}/content` GET (stream) | cluster | `CreateBackup`/`ListBackups`/`VerifyBackup`, `ExportBackup` |
| `S/kms/approvals`, `N/keys/approvals` | GET; item `/approve`, `/reject` POST | cluster | `ListApprovals`/`Approve`/`Reject` |
| `S/key-providers` | GET, POST; item GET, DELETE; `/{provider_id}/transport` GET | cluster | `AdmitCustodyProvider`, `GetProviderCapabilities`, `DisableCustodyProvider`, `GetTransportReport` |
| `N/key-providers` | GET, POST | cluster | `EnrollNamespaceProvider` |
| `N/key-policies` | GET, PUT (`If-Match`) | cluster | `PutKeyPolicy`/`GetKeyPolicy` |
| `N/keys` | GET, POST; item GET | cluster | `ListKeys`/`GetKey`/`GetKeyDomain`, `GenerateKey` |
| `N/keys/{key_id}/rotate`, `/revoke`, `/retire`, `/recover`, `/reinstate`, `/destroy`, `/cancel-destroy`, `/rewrap` | POST (`Idempotency-Key`) | cluster | `RotateKey`, `RevokeKey`, `RetireKey`, `RecoverKey`, `ReinstateKey`, `RequestKeyDestruction`, `CancelKeyDestruction`, `StartRewrapCampaign`/`GetRewrapStatus` |
| `N/keys/leases` | GET; `/revoke` POST | cluster | `ListLeases`/`RevokeLeases` |
| `/v1/system/kms/admin-requests` | POST | KMS-card relay hop (path 2) | any cluster op |

`RestoreAuthority` runs through `/v1/recovery` (§3.19) and `ImportNamespaceSection` through SEAM-24 restore; neither
has a route here.

Bundle verification (S4.14 slice 1, #1619) [PROPOSED]: `nv-stx-kms backup verify --in BUNDLE --ausk-public PUBKEY` is
local to the service binary, with no management route. Its stdout is one line, `backup verify authority=<hex>
backup_id=<hex> recovery_generation=N sections=N signatures=ecdsa-p384-sha384 verdict=VERIFIED` or `backup verify
verdict=REFUSED reason=<kind>` (a SEAM-22 §3.21 `RefusalKind` string), with the detail on stderr; exit codes are
SEAM-20 §3.26's.

Bundle export (S4.14 slice 2, #1641) [PROPOSED]: `nv-stx-kms backup export --state DIR --out FILE --share-fd N
[--share-fd N ...]` is also local to the service binary, with no management route. Shares come only from the
inherited descriptors that `--share-fd` names, never from an argument (SEAM-22 INV-KMS-13). Its stdout is one line,
`backup export ... verdict=EXPORTED` or `backup export verdict=REFUSED reason=<kind>` (a SEAM-22 §3.21
`ExportRefusalKind` string). Exit codes are SEAM-20 §3.26's. This is not the `nv-stxctl keys backup export` route
verb of SEAM-22 §3.21's destination (a).

### 3.22 Desired configuration documents

[ARCH] After enrollment the agent receives signed, versioned desired state covering networking,
tenant/namespace lifecycle, endpoints, shared pool and service assignments, storage and lock policies, keys,
identity, certificates, backup, observability, updates and site/rack/server/power tags; secrets use protected
references; changes keep an audit record and a previewable diff; reapplying earlier settings is a new change
that cannot weaken retention or revive fenced ownership (MVP §15 L1027). `S/config` supports export, validate
and apply with revision; node/service desired/effective views exist (ADMIN §9.3 L305). Topology tags are
accepted at enrollment and later updates are audited (MVP §11 L776).

[PROPOSED] The node-scope document (the subset a node authority can hold; tenant/namespace sections live only at
cluster authority):

```rust
pub struct NodeDesiredConfig {
    pub node_id: NodeId,
    pub generation: u64,                       // ConfigGeneration
    pub base_generation: u64,                  // expected current generation (revision check)
    pub issuer: ConfigIssuer,                  // NodeAdmin(principal) | Console(binding_id) | Cluster(cluster_id)
    pub signature: Option<DetachedSignature>,  // required when issuer is Console or Cluster (SEAM-13 algorithms),
                                               // over JCS (RFC 8785) bytes of the document without this field
    pub network: Option<NodeNetworkConfig>,    // SEAM-12 §3.2: every plane binding, collapses, listener overrides (NET owns values)
    pub roles: Option<Vec<RoleAssignment>>,    // SEAM-11 §3.8 `DeploymentRole` (Ingress, Storage, MetadataStore,
                                               // MetadataCoordinator, Kms, ...), namespace assignments by reference
    pub services: Option<Vec<ServiceDesired>>, // enabled/drained per service
    pub topology_tags: Option<TopologyTags>,   // instance_id label, site, rack, server, power-domain (MVP §11 L783-L788)
    pub observability: Option<NodeObservability>,
    pub certificates: Option<Vec<CertificateRef>>, // references, never private keys
    pub resource_policy: Option<LocalResourcePolicy>,
    pub console_channel: Option<ChannelPolicy>,    // explicit enablement, refresh intervals
    pub upgrade_policy: Option<UpgradePolicy>,
}
```

| Route | Behaviour |
|---|---|
| `GET /v1/system/config` | Current desired document, effective generation per section, read-only `development`, `footprint` and `verification_policy` fields |
| `POST /v1/system/config/export` | Redacted document (secret references only) |
| `POST /v1/system/config/validate` | Body: candidate; returns field errors and a redacted diff against the current desired document; no side effects |
| `POST /v1/system/config/apply` | `If-Match` on the current generation, `Idempotency-Key`; persists (`NodeDesiredConfig`, SEAM-19 journal type `0x8081`, §3.13.1), then converges sections through the supervisor channel (`ApplyConfig`); returns `Convergence` or an operation |
| `PUT /v1/system/config/webhook-files/{webhook_file_name}` | [PROPOSED] (as built, #3953; CP-001 / S4.23 T2 (b) P1; operator and XO ruling: webhook CA and key delivery is a product route). `system.config.webhook_files.put`, `Builtin`, node authority only, not channel-delegable, feature API-B24, `audit_code` 162, body JSON at most 98,304 bytes (`schemas/openapi/route-registry.v1.json:429-445`). Guard order (`services/nv-stx-agent/src/mgmt/session.rs:2992-3010`): an unrestricted `node.admin` session (401, 403) before the body is read, `Idempotency-Key` required (400), no query (422), the name `[a-z0-9][a-z0-9._-]{0,63}`, never percent-decoded (else 422 `MGT_FIELD_INVALID` on `name`), the body bound (413), a replay of the same principal and key (the first `200`; another name or body is 409 `ERR_IDEMPOTENCY_KEY_REUSED`), then the body `{kind: "key" \| "trust_anchor", content_b64}` (padded standard base64; a key 24-64 bytes; trust anchors at most 65,536 bytes of PEM certificates that `tls.external` accepts as anchors; else 422 on `kind` or `content_b64`, never the value). Then the content is staged for the helper, one `fdatasync`ed host-journal batch of the SEAM-19 `0x0045` `WebhookFileDelivery` record and its J1 `dep.storage.webhook_file_installed` record (SEAM-18 `0x000A000E`), then the helper's `install_webhook_file` bound to that record writes `<name>.key` or `<name>-ca.pem` in `/var/lib/nv-stx/services/storage/webhook`, 0600, the storage account's; the caller never names a path. The answer `WebhookFileDelivered` is the name, kind, path, SHA-256 and length; the content is never logged, audited or answered (INV-MGT-13) (`services/nv-stx-agent/src/mgmt/webhook_files.rs:1-20`; `crates/nv-stx-mgmt-api/src/webhook_files.rs:1-14`) |

[PROPOSED] (#1356, lane nv-stx3; rulings S5c-R1..R7) **`GET /v1/system/config` as built** (`system.config.get`,
`Builtin`, node authority only, not channel-delegable, feature API-B24; view `NodeConfigView` v1 in
`nv_stx_mgmt_api::config`).
- **Access.** An unrestricted `node.admin` session. No session gets 401 `AUZ_TOKEN_INVALID`, and the restricted
  claim session gets 403 `AUZ_DENIED`, as for footprint.
- **Body.** Exactly these members: `node_id`, `authority_scope` (`node`), `generation`, `desired`, `development`,
  `verification_policy` and `footprint`. `sections[]` and `provider_view[]` are not sent yet.
  - `development` is the same projection `/v1/readiness` carries (`mode`, `development_epoch`).
  - `verification_policy` is §3.11's object form, from the package verifier's own admission mode.
  - `footprint` is exactly the `GET /v1/system/footprint` body. A footprint failure answers the same 503
    `ERR_DEPENDENCY_UNAVAILABLE`.
- **`generation` and `desired` while nothing is applied.** `generation` is `"0"` and `desired` is JSON `null`, never
  `{}`. Until apply persists `NodeDesiredConfig` (`0x8081`), these are the only values the route sends.
  - The wire type is not SEAM-02's `ConfigGeneration`, which is `NonZeroU64` and cannot hold 0. It is
    `nv_stx_mgmt_api::config::DesiredGeneration`, a `u64` that admits 0 (`NO_DESIRED_GENERATION`), carried as a
    canonical decimal string (`"05"`, `"-1"` and a JSON number are refused).
  - `desired` decodes from `null` only.
  - Once apply exists, an unreadable journal must answer 503 `ERR_DEPENDENCY_UNAVAILABLE`, never `"0"`
    (INV-MGT-04).
  - Whether `ConfigGeneration` gains a 0 for "none" or the member becomes nullable is still to be decided.
- **Decoding** is strict: an unknown member is refused.
- **CLI.** `nv-stxctl config show` prints a key/value table, and the body unchanged with `--output json` (§3.24.2).

A section the node cannot apply (e.g. a role whose provider is absent) is reported in `Convergence.failure`;
the committed desired generation is never silently reverted [ARCH] (PCFG §4 L95).

[ARCH] Management displays installed providers separately from active bucket pipelines, including explicit
`none`, source-record decoding requirements and actual encryption coverage; an unused transform or data-KMS
service is not reported unhealthy, while a missing selected provider is an error (MVP §15 L1027; COV §3 L75).
The product records and reports which material is encrypted and which is plaintext (MVP §10 L649). One
enrollment/configuration workflow selects LB, storage and KMS roles and their namespace assignments (MVP §3
L218); topology tags are validated against operator-maintained physical inventory and software cannot prove a
mislabeled server's location (MVP §11 L793). [PROPOSED] `roles[]` in `NodeDesiredConfig` is that workflow's node
section; `GET /v1/system/config` returns `provider_view[]` entries
`{role, installed: bool, selected: bool, state, encryption_coverage}` built from installations and selections,
and a role with `selected=false` never contributes `unhealthy` to readiness.

### 3.23 Audit, events and observability routes

[ARCH] Every administrative mutation is audited, including rejected privilege escalation, with old/new
revisions, actor/service identity, target scope, effective permissions, idempotency/operation ID and outcome;
diffs redact credentials, secret configuration and customer content (ADMIN §3 L104-L106; MVP §15 L1047). Scoped
audit queries and reliable administrative event subscriptions with cursors, replay/reset rules and current
authorization exist and are not the best-effort 30 Hz stream (ADMIN §3 L104). System audit omits customer
payloads; customer drill-down requires explicit namespace scope (ADMIN §4 L152). Exporters, diagnostics, search
results, metrics and support bundles enforce scope (MVP §16 L1091).

SEAM-18 owns the audit event envelope (`nvstx.audit.v1`, SEAM-18 §3.5) and ordering; management records use
the `mgt.*` kinds of SEAM-18 §3.6. This seam supplies the management values and maps them onto the envelope
fields [PROPOSED]:

| Management value | SEAM-18 §3.5 envelope field |
|---|---|
| `operation` (operation name) + `route_registry_version` | field 10 `action` (MGT operation code from the route registry, §3.2); the name and registry version in `details` |
| `origin` (`http_node` \| `http_cluster` \| `local_socket` \| `console_channel` \| `recovery`) | `details.origin` of the `mgt.*` kinds; `recovery` also sets `origin_flags` bit1 (recovery-role) |
| `actor` (`PrincipalRef`, session ID, issuer; for `node-root`: peer uid, login uid, `SUDO_USER` hint) | field 8 `actor` |
| `authority` (scope and ID) + `target` (full parent chain) | field 9 `target` |
| `action`, `policy_generation`, `decision` (permission evaluated, SEAM-14) | field 18 `effective_permissions` |
| `old_revision`, `new_revision` | field 16 `revisions` |
| `redacted_diff` | field 17 `diff` |
| `idempotency_key` | field 15 `idempotency_digest` (SHA-256 over actor and key); the raw key is never stored |
| `operation_id`, `request_id` | fields 14 and 12 |
| `outcome` | field 11: `committed` → `succeeded`; `accepted_async` → `succeeded` with `operation_id` set and `details.accepted_async = true`; `rejected{code}` → `denied{reason}` for an authorization rejection, otherwise `failed{error_code}` with the registered `detail_code` (§3.8) |
| `development_epoch` | field 21 `mode`: `ModeStamp{development{epoch, signature_policy}}`, or `production` |
| `signature_status` (artifact admissions) | `details` |

(0.16) [PROPOSED] **The `mgt.*` kinds this seam owns, and their `details`** (SEAM-18 §3.6 rows; requested by SEAM-18
0.10 §13):

| Kind | Code | Written by | `details` |
|---|---|---|---|
| `mgt.claim.renewed` | 0x00070002 | `POST /local/v1/node/claim-info` (§3.10.5) | `MgtClaimRenewed` {1 `common`, 2 `claim_id`, 3 `secret_generation`}; the secret is never recorded |
| `mgt.local_only.refused` | 0x00070003 | every local-only refusal, folded per key: peer uid, TCP `SourceKey` or console binding (§3.10.4) | `MgtLocalOnlyRefused` {1 `common`, 2 `route`, 3 `transport`, 4 `suppressed`} |

- **`MgtCommon`.** This seam owns it, and every `mgt.*` member carries it as field 1. Its fields are 1 `origin`
  (`MgtOrigin`: `http_node` 1, `http_cluster` 2, `local_socket` 3, `console_channel` 4, `recovery` 5,
  `http_console` 6, the console's own `console.api` on its C1 store (#1254)), 2
  `operation_name` (1-64 bytes, the §3.2 name), 3 `route_registry_version` and 4 `accepted_async`.
- **Where the bytes live.** The members' bytes are SEAM-18 0.10's, held in `schemas/telemetry/audit-event.v1.proto`.
  S4c-2 moves them to this seam's `schemas/telemetry/mgt-audit-details.v1.proto` (header `x-nv-stx-seam: SEAM-17`)
  with no change to any byte or member number (SEAM-18 §3.5 "Owners").
- **The claim consume.** It is SEAM-14's `mgt.session.bootstrap_consumed` (0x00070001, `MgtBootstrapConsumed`), not
  a kind of this seam.
- **The `action` field.** Field 10 `action` of each of these events is the route's `audit_code` (§3.2).

| Route | Authority | Content | Tag |
|---|---|---|---|
| `GET /v1/system/audit` | node, cluster | Filtered audit records (node: host journal; cluster: CP-019/TEL store); bounded export as an operation | [ARCH] (ADMIN §4 L152) |
| `GET /v1/tenants/{tenant_id}/audit` | cluster | Tenant-scoped audit | [ARCH] (ADMIN §4 L152) |
| `GET /v1/system/metrics` | node | Operation `system.metrics.get`, `Builtin`, `node.admin`: the text exposition format of SEAM-18 §3.29, system scope only; not channel-delegable in v1. The namespace-scoped `/metrics` stays planned with the cluster endpoint; the registry row lands with the code | [PROPOSED] (1.0, lane nv-stx3) |
| `GET /v1/events` | node, cluster | Server-Sent Events of administrative events visible to the caller; `Last-Event-ID` resumes; an expired position yields one `reset` event then a fresh stream; authorization re-evaluated per event | [ARCH] reliable subscriptions (ADMIN §3 L104); [PROPOSED] route and SSE |
| `GET N/observability/racks/snapshot`, `/stream` and `S/observability/racks` | cluster (namespace scope) | Route registration and authentication only; content, cursors and replay are SEAM-18 | [ARCH] (MVP §16 L1157-L1175) |

[ARCH] Observability streams use an authenticated same-origin session or authorized fetch stream, never
credentials in URLs (MVP §16 L1157). Snapshot and reliable assignment updates are the only discovery of rack
publisher endpoints; the console never scans nodes (MVP §16 L1157).

### 3.24 `nv-stxctl`

[ARCH] `nv-stxctl` is the local authenticated login console and the remote CLI using the same management API
(MVP §3 L173; MVP §22 L1621); CLI bindings are generated from OpenAPI (ADMIN §3 L95); console, CLI, automation
and SDK use the same API and enforcement (MKT §9 L281; ADMIN §1 L15); no private CLI-only state may be required
(MKT §9 L298); proposed command groups are `plugins`, `providers`, `jobs`, `cluster`, `node`, `tenant`,
`namespace`, `pool`, `bucket`, `user`, `group`, `role`, `service-account`, `limits`, `billing`, `usage`,
`identity`, `acl`, `locks`, `retention`, `keys`, `backup`, `repair`, `metrics`, `diagnostics`, `upgrade`
(MVP §15 L1077) plus `attestation` (MVP §15 L1073); the CLI exposes device evidence, software authorization
and service identity separately (MVP §3 L280) and single-node limitations (MVP §3 L232).

#### 3.24.1 Grammar and modes

```
nv-stxctl [--local | --endpoint <https-url> [--pin sha256:<spki-hex>] [--ca-file <path>]]
          [--authority node|cluster|console] [--profile <name>] [--output table|json|yaml]
          [--wait[=<seconds>]] [--idempotency-key <key>]
          <group> <verb> [<args>...]
```

| Rule | Tag |
|---|---|
| With no `--endpoint` and running on a card, the CLI uses `agent.mgmt.local`; `development enable\|disable` always use `agent.admin.local`, `recovery` commands `agent.recovery.local`, and `core enable\|disable` no socket (§3.24.2); on a workstation it uses the profile's endpoint | [PROPOSED] |
| `--authority` selects which authority's OpenAPI document and endpoint the command targets: `node` (a card's `agent.mgmt`), `cluster` (`agent.mgmt.cluster`) or `console` (the console API, SEAM-23 OD-CON-12); the endpoint, not the flag, fixes the authority on the wire (§3.1 rule 1) | [PROPOSED] |
| Profiles live in `$XDG_CONFIG_HOME/nv-stxctl/config.toml` (endpoint, pin, CA file, default output); tokens live in `$XDG_STATE_HOME/nv-stxctl/` with mode 0600 and are never written to the profile file | [PROPOSED] |
| `--output json` prints the API response body unchanged (exact numeric tokens preserved; `serde_json` with arbitrary precision) | [ARCH] exact values (PCFG §2 L50); [PROPOSED] mechanism |
| Every create/action command sends an `Idempotency-Key`; the CLI generates one (`ik_` + 26-character Crockford base32 of 16 random bytes, SEAM-20 §3.16) unless supplied, prints it on failure and reuses it with `--retry` | [PROPOSED] |
| `--wait` polls `GET /v1/operations/{id}` with backoff until terminal or timeout; a timeout exits 17 (SEAM-20 §3.26), not 0 | [PROPOSED] |
| Secrets (passwords, claim secrets, enrollment authorizations, unseal shares, recovery keys) are read only from a TTY without echo or from `--<name>-fd <N>` / `--<name>-file <path>` (file must be 0600); a secret-looking argument is rejected | [ARCH] for recovery secrets and enrollment authorizations (MVP §10 L678; DIST §3 L90); [PROPOSED] for the other secrets and the flags |
| Warnings (§3.9) are printed to stderr verbatim; there is no confirmation prompt for plugin changes | [ARCH] (MVP §20 L1454) |
| Uploads resume by digest and offset after interruption (`nv-stxctl plugins upload --resume <upload_id>`) | [ARCH] (MVP §15 L1033) |

[PROPOSED] (#1156, lane nv-stx3) **SEAM-17 §3.24.1 (nv-stxctl grammar):** `console bindings show <binding_id>` gives `GET /v1/system/console-bindings/{binding_id}`. It takes canonical `cb_` IDs only, and node administrators only (the route's gate).

[PROPOSED] (#1201, lane nv-stx3) **SEAM-17 §3.24.1:** the global `--output table|json`, where json prints the body unchanged. `yaml` is refused as a usage error, exit 2 per SEAM-20 §3.26 (S6-R9 as amended).

[PROPOSED] (#1206, lane nv-stx3) **SEAM-17 §3.24.1:** the verbs `system health show`, `node roles` and `node services` (S6-R12).

[PROPOSED] (#1217, lane nv-stx3) **SEAM-17 §3.24.1:** the verbs `operations list` and `operations show <op_id>`.

[PROPOSED] (#1222, lane nv-stx3) **SEAM-17 §3.24.1:** the verb `trust show` (S6-R21).

[PROPOSED] (#1492 ebd125aed, lane nv-stx) **SEAM-17 §3.24.1:** the verb `me show` (`GET /v1/me`, operation `me.get`; S0.7 WP-M0-07 task 7). The table is the caller's own row of the role matrix, as key/value rows `PRINCIPAL`, `LOGIN`, `AUDIENCE`, `ROLES`, `RESTRICTED`, `SESSION` and `EXPIRES` (`tools/nv-stxctl/src/remote.rs` `me_table`). `CLI_CALLS` carries `me show` → `me.get`.

[PROPOSED] (#1337, lane nv-stx3; rulings S7-R1..R7; OD-MGT-31 (a)) **SEAM-17 §3.24.1, profiles as built**
(`tools/nv-stxctl/src/profile.rs`).
- **The file.** `$XDG_CONFIG_HOME/nv-stxctl/config.toml`, else `$HOME/.config/nv-stxctl/config.toml` (an unset or
  relative XDG variable is ignored). It holds `version = 1`, an optional `default_profile`, and `[profiles.<name>]`
  tables, `<name>` matching `[a-z0-9][a-z0-9_-]{0,31}`.
  - **Members.** `authority` (`node`, `console` or `cluster`, required), `endpoint` (an https URL, required),
    `ca_file` (an absolute path, required for `node`) and `output` (`table` or `json`, optional).
  - **Strict parsing (R1).** An unknown key, member or version, a bad name, a non-https endpoint, a relative
    `ca_file` or a key named like a token, secret or password is a usage error. The error names the key, never its
    value. The file never holds a token.
- **Selection (R2).** `--profile <name>`, else `default_profile`, else none, which is the flags-only behaviour of
  before. `--endpoint`, `--ca-file` and `--output` override the profile's values one by one.
- **The token (R3).** With a profile and no `--token-file`, the token is `$XDG_STATE_HOME/nv-stxctl/<name>.token`,
  else `$HOME/.local/state/nv-stxctl/<name>.token`. The CLI never writes it.
  - **File checks.** It must be a regular file (lstat, then open and a same dev/inode check; never a symlink or a
    FIFO), with no group or other access (0600 or stricter), and owned by the caller. The existing `--token-file`
    gets the same checks.
  - **Where it goes.** The profile's token is sent only to the profile's own endpoint under its own CA. An explicit
    `--endpoint` or `--ca-file` retargets the command, and then no profile token is sent unless `--token-file`
    names one.
- **`--authority` (R4).** It defaults to the profile's authority, else `node`. A flag that differs from the
  profile's is a usage error, because the endpoint fixes the authority on the wire. As merged in #1337, only `node`
  is served, and `console` and `cluster` are refused before any connection. main has since served `console` (the
  WP-D1-14 slice stacked on #1337: a `pin` member, required for `console`, in place of `ca_file`), and `cluster` is
  still refused before any connection.
- **Local verbs (R5).** `core`, `development`, `trust reprovision` and `node claim|claim-info` refuse `--profile`.
- **The verbs (R6).** `profile list` (NAME, AUTHORITY, ENDPOINT, DEFAULT) and `profile show [<name>]` (the resolved
  values and the token path with whether it exists, never the token), with `--output json`.
- **Exit codes (R7).** Every refusal here is a usage error, exit 2 (SEAM-20 §3.26). No secret is on argv or printed.

[PROPOSED] (#1356, lane nv-stx3) **SEAM-17 §3.24.1:** the verb `config show` (`GET /v1/system/config`, §3.22).
§3.24.2's `config get` is this verb.

[PROPOSED] (S2.19 slice 3, #2535) **SEAM-17 §3.24.1, `system observability apply` as built**
(`tools/nv-stxctl/src/remote/declarative.rs`). Under `--output agent` it reads `GET /v1/system/observability/config`
first and skips the write only when the stored document is proven equal to the file's. A sink's `endpoint` is class
S3 (SEAM-18 §3.2) and is never served, so each one is listed in `unverifiable` and the document is written
(`comparable` L113-126, `compare` L168-176): a document with at least one sink always writes, and only an empty
`sinks` list equal to the stored one answers `{"changed":false,…}`. The node compares no bodies: a `PUT` under a new
`Idempotency-Key` writes the next generation and its audit record even for an identical document, so a re-apply is a
node no-op only as an `Idempotency-Key` replay of the same body (INV-MGT-10; `services/nv-stx-agent/src/mgmt/
observability_store.rs` `update` L378-383). The store holds the last 64 answers in memory (`REPLAYS`, L50), so a
replay does not survive an agent restart.

#### 3.24.2 Command groups

| Group | Verbs (examples) | API family |
|---|---|---|
| `login`, `logout`, `me` | `login [--mechanism]`, `logout`, `me show`, `me password` | `/v1/auth/*`, `/v1/me*` |
| `node` | `claim`, `claim-info`, `show`, `roles`, `services`, `service start\|drain\|restart`, `tags get\|set`, `footprint`, `resource-policy get\|set` | §3.10.3, §3.12 node routes |
| `development` | `enable`, `disable` (local only, uid 0, `agent.admin.local`), `status` (local, `agent.mgmt.local`) | §3.18.2 |
| `console` (card side) | `register --url`, `status`, `renew` (re-authorization claim), `transfer --url`, `allow <groups>`, `deny <groups>`, `channel enable\|disable`, `credentials renew\|revoke`, `revoke`, `unregister` | §3.17; SEAM-23 §3.23 |
| `console` (console authority, `--authority console`) | `devices list\|show\|revoke\|remove\|desired-state`, `authorizations approve\|deny`, `sources`, `packages import\|upload\|import-dir\|cache`, `deploy`, `jobs list\|show\|devices\|cancel\|retry\|pause\|resume` | SEAM-23 §3.22-§3.23 |
| `plugins` | `catalog`, `upload <file.nvx> [--resume <upload_id>]`, `uploads show <upload_id>`, `uploads delete <upload_id>`, `import-dir <dir>` ((#1613) [PROPOSED]: a card-direct offline bundle over the `system.plugin_packages.uploads.*` routes, pins first and the profile last, the trust envelope not sent, one JSON summary, exit 0 / 15 partial / the failed upload's exit; SEAM-23 §3.16), `register`, `install`, `show`, `config get\|set\|unset\|validate\|schema\|options`, `enable`, `disable`, `revoke`, `remove`, `jobs`, `bind` (bucket bindings) | §3.14, §3.16, §3.20 |
| `providers` | `list`, `show`, `select`, `replace` | system installations, `N/provider-selections` |
| `upgrade` | `plan`, `start`, `cancel`, `status` | §3.15, `S/upgrades` |
| `config` | `show` (#1356; written `get` before it was built), `export`, `validate`, `apply`; (#3953) `apply --merge <path>` reads the applied document, merges the file into it (services by name) and applies it under the generation read, and `webhook-file put <webhook_file_name> --kind key\|trust-anchor --file <path>` serves `system.config.webhook_files.put`, printing the path, SHA-256 and length, never the content (`tools/nv-stxctl/src/commands/table.rs:628-672`) | §3.22 |
| `operations` | `list`, `show`, `cancel`, `wait` | §3.7 |
| `capabilities`, `health`, `readiness` | `show` | §3.11 |
| `recovery` | `status`, `login`, `evidence`, `import`, `reinstall-provider`, `resume`, `policy set` | §3.19 |
| `cluster`, `tenant`, `namespace`, `pool`, `bucket`, `user`, `group`, `role`, `service-account`, `limits`, `usage`, `billing`, `identity`, `acl`, `locks`, `retention`, `keys`, `attestation`, `backup`, `repair`, `metrics`, `diagnostics`, `jobs` | generated verbs per operation | §3.20 families |
| `audit`, `events` | `query`, `export`, `follow` | §3.23 |
| `node ownership` | `list`, `show`, `assign`, `release`, `transfer`, `delegate`, `revoke`, `resolve` (SEAM-26 §3.26 verbs) | node `/resource-ownership` (§3.20) |
| `platform` | `baseline show\|declare\|measure`, `integrations`, `matrix list\|show\|binding`, `maintenance plan\|start\|status\|reconcile`, `proposals list\|approve\|reject` (SEAM-26 §3.26 verbs) | node `/platform-baseline`, system installations, `S/qualification-manifests`, `S/maintenance-jobs`, `/v1/operations` |
| `backup import` | `create`, `show` (SEAM-24 §3.18) | `N/imports` |
| `core` (local only) | `enable`, `disable` (`sudo`, uid 0; SEAM-19 §3.16 effects) | none: local/offline class (below) |
| `time` | `status`, `policy`, `verify` (SEAM-06 §3.15.5 spellings) | `S/time-status`, `S/time-policy`, `S/time-verifications`, `N/retention-status` |
| `network` | `check` (SEAM-12 §3.17) | node `/network-config/firewall-expectations`, compared with the sockets observed locally |
| `storage` | `inspect` (SEAM-04 §3.20) | `S/storage-pools/{pool_id}/inspections`, `N/storage-inspections` |
| `keys` (hand-written verbs) | `unseal-share submit --share-fd N`, `officer receive-share --out-fd N` (SEAM-22 §3.14) | `S/kms/members/{member_id}/unseal-shares`, `/share-delivery` |
| `attestation` (offline verb) | `bootstrap` on an offline workstation (SEAM-13) | none: local/offline class (below) |
| `backup restore` | `create`, `show`, `validate`, `start`, `promote`, `abort`, `reconcile`, `evidence` (SEAM-24 §3.18); `backup restore evidence` calls the fence-evidence route | `N/restores`, `N/restores/{restore_id}/fence-evidence` |

[PROPOSED] Every OpenAPI operation carries `x-nv-stxctl: {group, verb}`; `cargo xtask codegen` generates the
command, flags and help from it. Hand-written commands are limited to: `login` (TTY/fd handling), `node claim`, `node claim-info` (0.16:
prints the renewed secret once; 1.0, #1038: `sudo nv-stxctl node claim-info [--socket <path>]` prints `claim_id`,
`secret`, `secret_generation` and `spki_sha256` once),
`development *`, `console register` (orchestrates registration + display + wait), `plugins upload` (chunking,
resume), `recovery login` (signing with a local key), `keys unseal-share submit`, `keys officer receive-share`
(writes the share only to a descriptor or a 0600 file, never the terminal), `network check` (local socket
comparison). Each still calls only documented operations; the coverage drift check (§3.26) fails if a CLI command
reaches an undocumented route.

[PROPOSED] `plugins upload` (WP-D0-07 S1.7 PR-3, #988) derives the §3.14.2 reservation only from the artifact,
never from flags: `expected_digest` is `sha256:` + the SHA-256 of the `manifest.json` entry
(`schemas/formats/artifact-container.v1.md` §3); `artifact_kind`, name, version and `release_id` are the manifest's;
`total_size` is the file's length. `--resume <upload_id>` reads the session, requires its digest and size to be the
file's, and plans the chunks to send from the server's `received` ranges, never from local state. `plugins uploads
show` and `plugins uploads delete` are `GET` and `DELETE .../uploads/{upload_id}`.

[PROPOSED] (#3841, commit 79441fd3df; S2.19's test-clock row) `nv-stxctl console dev sessions test-clock get <ds>
<nd>` and `test-clock set <ds> <nd> --file <script.json>` serve the dev OpenAPI operations
`dev.sessions.cards.test_clock.get` and `.set` (`GET`/`PUT /dev/v1/sessions/{ds}/cards/{nd}/test-clock`), so the
coverage contract's `/dev/v1` allowlist is empty (`tools/nv-stxctl/src/commands/table.rs` L3614-3646;
`commands/contract.rs` L201). `set` reads `--file`, given exactly once: a regular file of at most 64 KiB holding
exactly the console's `TestClockView` form, read and checked before any connection (else exit 2, nothing sent), and
sends the script re-serialized from the checked members; the card owns the script bounds and refuses one outside
them with `MGT_FIELD_INVALID`. A lost `set` answer exits 12 (`outcome_unknown`): the card may have installed the
script, so read it back with `test-clock get` (`console/dev_sessions.rs` L52-59, `test_clock_body` L537-572,
`set_test_clock` L841-876).

[PROPOSED] Local/offline commands call no management API and are exempt from the route drift check, but each is
listed in the coverage manifest under `interface_class = development-recovery` with its owning seam: `sudo nv-stxctl
core enable|disable` (the agent is not running when the core is dormant, so these run as root on the card: `enable`
validates `node.toml`, then enables and starts `nv-stx-agent.service` and the helper/updater path units; `disable`
refuses while roles are running, otherwise stops and disables those units and keeps state; SEAM-19 §3.16 owns the
effects) and `nv-stxctl attestation bootstrap` (an offline workstation ceremony, SEAM-13). They are outside OpenAPI
generation because no route backs them.

#### 3.24.3 Exit codes

[PROPOSED] `nv-stxctl` exit codes are mapped by `ErrorKind` (the problem document's `code`, §3.8) and `effect`,
exactly as SEAM-20 §3.26 defines them (`schemas/errors/cli-exit-codes.v1.toml`, SEAM-20 OD-ERR-15); this seam adds
no codes of its own. Copied for reference (SEAM-20 is normative):

| Exit | Meaning | Kinds |
|---|---|---|
| 0 | Completed successfully (a `202` is not completion) | — |
| 1 | Internal or unexpected error | `internal` |
| 2 | Usage or request invalid | `invalid_argument`, `validation_failed`, `limit_exceeded`, `payload_invalid`, `protocol_violation`, `misdirected` |
| 3 | Not authenticated | `unauthenticated` |
| 4 | Permission denied | `permission_denied` (including `MGT_LOCAL_ONLY_OPERATION`) |
| 5 | Not found | `not_found` |
| 6 | Conflict | `already_exists`, `revision_conflict`, `precondition_required`, `state_conflict`, `lock_conflict`, `idempotency_conflict`, `retention_protected`, `fenced`, `stale_generation` |
| 7 | Limit, quota or capacity | `quota_exceeded`, `parent_limit_exceeded`, `insufficient_capacity` |
| 8 | Gate decision | `gate_rejected`, `gate_indeterminate`, `not_released` |
| 9 | Not supported or not installed | `unsupported_feature`, `feature_not_installed`, `plugin_missing`, `runtime_abi_incompatible` |
| 10 | Unavailable, retry later | `provider_unavailable`, `dependency_unavailable`, `authority_unavailable`, `quorum_unavailable`, `key_unavailable`, `freshness_unavailable`, `device_lost`, `not_ready` |
| 11 | Overloaded or exhausted | `overloaded`, `resource_exhausted` (including `MGT_LOCAL_PERSIST_FAILED`, `TEL_AUDIT_RESERVE_FULL`) |
| 12 | Outcome unknown: reconcile before retrying (lost response, operation `awaiting_reconciliation`); the CLI prints the operation ID and never reissues the mutation automatically [ARCH] (PCFG §7 L199) | `outcome_unknown`; any kind with `effect = unknown` |
| 13 | Deadline, cancellation or transport failure with nothing done | `deadline_exceeded`, `transport_failure` and `cancelled` with `effect = none` |
| 14 | Integrity failure | `integrity_failure` |
| 15 | Partially succeeded | `effect = partial` |
| 17 | Accepted, not complete (`--no-wait`, or `--wait` timed out) | — |

[PROPOSED] `plugins upload` (#988) exits 0 only when the session is `verified`; a `failed` session exits by its
failure code's `ErrorKind` (1 when the code is unregistered); a problem document exits by its kind and effect; 17
when the poll deadline (300 s) passes while the session is still `completing`; 12 when a mutation was sent and no
answer came (never 13, which means nothing was done).

[PROPOSED] (#1193, lane nv-stx3) **§3.24:** CLI rows for `capabilities show`, `readiness show` and `api get <path>`.

[PROPOSED] (#1491, S0.7 WP-M0-07 task 7, lane nv-stx; on main at 8b070d1a7) **§3.24.1:** `nv-stxctl api matrix` prints
the node's action/role matrix read from `GET /v1/openapi.json` (operation `discovery.openapi.get`): one row per
operation with OPERATION, METHOD, PATH, ACTION (`x-nv-stx-action`) and ROLES (`x-nv-stx-roles`, `-` for none)
(`tools/nv-stxctl/src/remote.rs`). The coverage manifest's discovery entry lists it in `cli_commands` (review L3).

### 3.25 OpenAPI documents and generated clients

[ARCH] `GET /v1/openapi.json` publishes operation IDs, request/response schemas, authentication, action/scope
requirements, pagination, errors and examples for every advertised operation; clients and CLI bindings are
generated from it (ADMIN §3 L95; MVP §15 L1047); M1 publishes versioned OpenAPI/JSON schemas, role/permission
and error documentation, CLI parity, generated management SDKs and positive/negative conformance fixtures, and
SDK delivery does not wait for later worker integrations (MKT §9 L304; MKT §16 L720).

[PROPOSED] Rules:

| Rule | Detail |
|---|---|
| Format | OpenAPI 3.1 (its schema dialect is JSON Schema 2020-12, the same pin as PCFG) |
| Source of truth | Rust types in `nv-stx-mgmt-api` + the route registry generate `schemas/openapi/nv-stx-management.v1.openapi.json`; the file is committed and `xtask codegen --check` fails on drift (SEAM-01 §3.17) |
| Extensions | `x-nv-stx-authority` (`[node, cluster]`), `x-nv-stx-route-class`, `x-nv-stx-action`, `x-nv-stx-feature`, `x-nv-stx-stage`, `x-nv-stx-idempotency`, `x-nv-stx-async` (operation kind), `x-nv-stx-channel-delegable`, `x-nv-stx-channel-group` (one SEAM-23 §3.5.3 action-group name and code per channel-delegable operation: `observe` 1, `packages` 2, `installations` 3, `core_upgrade` 4, `node_config` 5, `service_ops` 6, `dev` 7, `transfer` 8), `x-nv-stx-dev-only`, `x-nv-stxctl`, `x-nv-stx-countable`, `x-nv-stx-seam` (semantic owner) |
| Served document | The host serves the committed document filtered to its authority and to operations whose feature state is not `planned`; reserved routes appear only in `/v1/capabilities` as `planned` [ARCH] basis (COV §6 L155) |
| `/dev/v1` | Separate document `schemas/openapi/nv-stx-dev.v1.openapi.json` served by the PDK console |
| Errors | Every operation lists its possible error kinds and registered `detail_code`s (§3.8); responses use `schemas/errors/problem.v1.schema.json` (SEAM-20 §3.21) |
| Clients | Rust client in `nv-stx-mgmt-api` feature `client` (used by `nv-stxctl`, `nv-stx-plugin`, `nv-stx-pdk-mcp`, `nv-stx-console`); other languages generated later from the same file |
| Examples | Each operation has at least one success and one failure example taken from golden fixtures |

[PROPOSED] (#1192, lane nv-stx3) **OpenAPI extensions:** `x-nv-stx-authority` is an array, and `x-nv-stx-listener` is kept.

[PROPOSED] (#1193, lane nv-stx3) **§3.25:** the served document drops Reserved, staged and planned operations and empty paths. LocalOnly rows are still listed (an open residual, #1193 review LOW-4).

[PROPOSED] (SEAM-17 owner ruling, lane nv-stx3, 8 November 2026; code owed) LocalOnly registry rows
(agent.mgmt.local, agent.admin.local) are not part of the network OpenAPI document; the registry keeps them, and
codegen excludes them from `nv-stx-management.v1.openapi.json`. Until that codegen change lands (owed, lane nv-stx3),
they appear there marked LocalOnly; an open residual, #1193 LOW-4.

[PROPOSED] (#1321, lane nv-stx3) The codegen change has landed, closing #1193 LOW-4. `xtask` codegen puts no
`local_only` row in `nv-stx-management.v1.openapi.json`; on main the only such row is `local.node.claim`
(`POST /local/v1/node/claim`). The route registry and the coverage manifest keep the row. §3.26 rule 1 still covers
LocalOnly rows, through a document of their own, and rule 3 requires every LocalOnly row to be absent from the
network document. The `localRoot` security scheme stays in the document with no operation.

[PROPOSED] (#1217, lane nv-stx3) **SEAM-17 §3.25:** the registry `success.headers` (documented response headers).

[PROPOSED] (#1505, S0.7 WP-M0-07 task 7, lane nv-stx; on main at 5b8dee251) **§3.25 extension
`x-nv-stx-max-body-bytes`:** every operation whose registry row takes a body (`Json { max_bytes }` or
`Chunk { max_bytes }`) publishes its request-body bound, the registry's `max_bytes` exactly, which the host enforces
(413 above it); a bodiless row publishes none (`tools/xtask/src/route_registry.rs`, test
`a_body_row_publishes_its_body_bound`).

### 3.26 API coverage manifest and drift check

[ARCH] A machine-readable API coverage manifest is published with the OpenAPI description and protocol/SDK
versions; it maps stable feature IDs to operation IDs, event schemas, S3 compatibility entries, internal/provider
contract versions and tests; a drift check rejects undocumented console/CLI calls, missing operations/tests,
stale aliases, unauthorized scope projections and features advertised before qualification; every stage
inherits this gate; deferred interfaces are listed planned/unavailable (ADMIN §10 L372-L376; MVP §21 L1576; COV
§2 L66; COV §3 L73; COV §5 L150; CPD §6 L244).

`schemas/openapi/coverage-manifest.v1.schema.json` [PROPOSED]:

```json
{
  "manifest_version": 1,
  "release": {"core_version": "0.1.0", "source_revision": "<git sha>", "openapi_digest": "sha256:...", "dev_openapi_digest": "sha256:..."},
  "features": [
    {
      "feature_id": "API-B24",
      "title": "Zero-plugin host administration",
      "interface_class": "public-management",
      "requirement_refs": ["MVP §20 L1416", "ADMIN §1.1 L21"],
      "owner": {"seam": "SEAM-17", "provider": null},
      "stage": "M0",
      "state": "implemented-unqualified",
      "operations": ["discovery.capabilities.get", "system.plugin_installations.create"],
      "event_schemas": [],
      "s3_entries": [],
      "provider_contracts": [],
      "cli_commands": ["nv-stxctl plugins install"],
      "tests": ["CT-MGT-01", "CT-MGT-02"],
      "evidence": [{"run_record": "evidence/runs/<id>.json", "outcome": "PASS", "card": "fsp01-bf3", "labels": ["development_storage"]}]
    }
  ]
}
```

`interface_class` values follow COV's classes [ARCH] (COV §1 L20-L23; MKT intro L7; MVP §4 L318, which requires
the register to distinguish standard wire, management, streaming, typed-provider and local development/recovery
APIs): `public-management`, `standard-wire`, `streaming`, `typed-provider`, `development-recovery`.

Drift check `cargo xtask coverage-check` [PROPOSED] fails when:

1. An OpenAPI operation is not listed under any feature, or a listed operation does not exist.
2. A CLI command or console call reaches an operation that is not in the OpenAPI document.
3. A route in the compiled registry is absent from the OpenAPI document or vice versa.
4. A feature's state in `/v1/capabilities` (checked on a real card run) exceeds its manifest state.
5. A feature is `qualified` without `PASS` evidence for every listed test at its stage; `Unsupported` or
   `NoData` never satisfy it.
6. Two paths serve the same resource (stale alias) [ARCH] (COV §1 L27).
7. A cluster-only operation is advertised at node authority or a node operation projects tenant data.

[PROPOSED] (#1193, lane nv-stx3) **§3.26 rule 2:** CLI call sites come from nv-stxctl's CLI_CALLS table. Console call sites are not covered yet.

[PROPOSED] (#1201, lane nv-stx3) **SEAM-17 coverage:** API-B01 carries `system.nodes.get`.

[PROPOSED] (#1345, lane nv-stx3; ruling S4-R2) **§3.26 `owner.provider`.**
- **The value.** `owner.provider` is `null` or a §3.2 `ProviderRole` in snake_case (API-B04 names `product_admin`).
- **What it drives.** Discovery lists a feature that names a role even when none of its operations is a registry
  row. When the role is not installed, its §3.11 member is `unavailable` with `feature_not_installed`; when the role
  is installed but down, `provider_unavailable`.
- **An unknown role.** It is a discovery error (`features_of` returns `DiscoveryError`), so
  `GET /v1/capabilities` answers 500 `ERR_INTERNAL` rather than an incomplete list. A unit test runs discovery over
  the compiled manifest (API-B04 is `feature_not_installed` on the zero-plugin host). `coverage-manifest.v1.schema.json` (`"provider": string | null`) and `cargo xtask
  coverage-check` do not check the role yet.

### 3.27 Defaults and limits

All values are [PROPOSED] engineering defaults for the M0 freeze unless tagged; they are configurable within
bounds through the node resource policy and are measured on real cards before being published as tested
capacities [ARCH] framing (MVP §1; MVP §8 L584).

| Item | Default | Bound |
|---|---|---|
| Startup to secure local management readiness | target ≤ 3 s | [ARCH] target (MVP §3 L201) |
| Pre-auth concurrent TLS handshakes per listener | 32 | 8-256 |
| Pre-auth requests per source per minute (`/v1/auth/*`, claim consume) | 30 | 5-600 |
| Concurrent authenticated requests per principal | 16 | 1-256 |
| Management work queue depth (node) | 64 | reserves 4 slots for recovery/teardown [ARCH] reserve (MVP §3 L204) |
| JSON request body | 1 MiB | 64 KiB-16 MiB |
| `PATCH .../config` body | 256 KiB | |
| Upload chunk | 8 MiB | 64 KiB-8 MiB (`max_chunk_bytes` is the hard upper bound; SEAM-19 §8, SEAM-23 §8) |
| Artifact size per upload | 2 GiB (= SEAM-16 §3.30 package maximum; SEAM-23 `source.max_artifact_bytes`) | ≤ staging budget (SEAM-19 `staging_budget_bytes`, default 2 GiB) |
| Concurrent upload sessions per node | 4 | 1-32 |
| Upload session expiry | 24 h | 1 h-7 d |
| Page size | 100 | 1-500 |
| Cursor lifetime | 1 h | 5 min-24 h |
| Access token / node session lifetime | 15 min / 30 min idle, 8 h absolute | absolute ≤ 12 h; values owned by SEAM-14 §3.7 (OD-AUZ-14) |
| `Idempotency-Key` length | 16-128 bytes (SEAM-20 §3.16) | |
| Idempotency retention | 24 h | 1 h-7 d (SEAM-20 OD-ERR-06); never below the client retry window |
| Operation retention (node) | 7 d or last 1 024 | |
| Dispatch deadline to a product handler | 30 s | 1-300 s |
| Dispatch response size | 4 MiB | |
| Configuration callback budgets | §3.16.7 | |
| Host state budget | 16 MiB | [ARCH] target (MVP §3 L197) |
| Recovery / audit reserves | budget split per SEAM-19 §3.20; audit reserve tiers per SEAM-18 §3.9 | |
| Dev binding `ttl_ms` | 15 min | 1 s-15 min, monotonic from receipt (§3.18.4) |
| Debug grant lifetime | retired by operator ruling q78 (9 November 2026); never reused (was 8 h) | retired |
| Failpoint lifetime | ≤ 1 h | |
| Supervisor-channel message | ≤ 64 KiB, one per packet (§3.21.1; packetization SEAM-19 §3.7) | |
| Dispatch body per `nvpv/1` frame | `max_body` negotiated in `HELLO_ACK`, default 256 KiB (SEAM-16 §3.19.5); larger bodies, up to the family `body_bound` (1 MiB request / 4 MiB response), as `BODY_FOLLOWS` + `DATA` frames per §3.2.1 | |

### 3.28 Further architecture rules carried by this seam

The rules below are stated by the architecture and reach the management surface. Each row is [ARCH] with its
citation; where this seam adds a mechanism it is tagged [PROPOSED] in the row. Semantics stay with the seam named
in §3.20 or §11; this seam guarantees that its routes, schemas, CLI and errors do not contradict them.

#### 3.28.1 Zero-plugin host, packaging and readiness

| Rule | Citation |
|---|---|
| One signed ARM64 core-only package contains the minimal Rust host, the small CLI (`nv-stxctl`), mandatory runtime dependencies and a service/configuration manifest; installation is one supported package-manager/provisioning operation on a qualified OS, followed by explicit enable/claim through the existing API/CLI (§3.10.3). It requires no container stack, BSP reflash, DOCA, TiKV, plugins, embedded console or SDK (`bluefield` profile; `generic-host`: §3.29) | MVP §3 L183; CPD §1 L37 |
| Dormant preinstallation has no process, listener, job or traffic; once enabled the host supplies its secure API and local users without waiting for a plugin; enrollment, external integrations and provider activation remain explicit actions | MVP §3 L185; MKT §1 L31 |
| An enabled empty host serves secured management only on its configured management interface and does not alter firmware/NIC/switch state or initialize DPDK, hugepages, RDMA/pinned buffers, the GPU or object-storage probing | MKT §1 L31; MVP §3 L189 |
| No NVIDIA integration is required for zero-plugin local management, and no privileged adapter grants tenant hardware authority | MVP §3 L214 |
| The host boots with no plugins and has no tenant/cluster metadata authority and no local quorum fallback; it stores only bounded host identity/configuration, verified artifacts/installation state and host audit/recovery records | MKT §3 L113; CPD §1 L43 |
| Provider roles required by functional storage profiles have supported packages in the signed distribution; available artifacts are not installations and startup never auto-installs them. An administrator explicitly installs/configures an admitted profile through the host API; data readiness then requires that profile's actual providers and authority. A selected profile installs its admitted defaults, but the host starts and stays manageable without any profile | MKT §3 L82; CPD §1 L47; MVP §20 L1483 |
| A healthy empty host is management-ready with object/data capabilities unavailable; provider-dependent tenant, object, billing and cluster-authority operations stay unavailable until their admitted dependencies are ready; removing required providers may make the data profile unavailable while the host keeps running | CPD §1 L43, L47 |
| The host's minimal node-management/authentication/package/schema/audit path is permanent and independent of product providers; the router, node authentication, generic schema/package handling and journal are not a duplicate S3 engine, Windows ACL evaluator, tenant database or billing implementation | CPD §2 L67, L79 |
| Host capability discovery and local package inventory/install/configuration/lifecycle are permanent parts of the common API; CP-023 adds tenant/product inventory, roles, hierarchical limits and billing on the same router; provider failure never removes node-local recovery/package management or substitutes local for cluster authority | CPD §2 L75 |
| TLS and local authentication are mandatory in both production and development modes; artifact signature verification is mandatory in production | CPD §1 L37 |
| Empty-host work needs no data disk, TiKV or provider | PDE §2 L25 |
| The PDK reports five separate states: core installed, card registered, development mode enabled, development channel authenticated, selected data stack ready. [PROPOSED] `/v1/readiness` carries the card-side inputs (`installed_count`, `console_binding.state`, `development.mode`, `data.ready`) so the PDK computes these states without private calls | PDE §2 L31 |
| The small kernel owns identity binding, capability ceilings, generation checks, durable administrative transitions, budget reservations and audit/outbox ordering; installed services extend the API (CP-018 policy evaluation, CP-019 scoped metadata, CP-023 tenant/product administration and billing); never create a database, filesystem, daemon or deployment per tenant, namespace, user or billing account | ADMIN §1 L17; CPD §2 L79 |
| Standard S3 and other selected wire protocols stay authoritative for their operations; management resources orchestrate the same canonical state and never invent a second object API; public S3 operations use the bound S3 namespace endpoint, not a second management endpoint | ADMIN §9 L265; COV §6 L157 |
| The management API does not claim to implement the AWS IAM, Organizations, Billing or marketplace APIs | ADMIN §1 L15 |

#### 3.28.2 Authentication, identity and attestation projections

| Rule | Citation |
|---|---|
| The built-in `LocalAccountAuthenticator` keeps local node login/recovery usable with zero plugins; external mechanisms are admitted `AuthenticationProvider` plugins | MVP §1 L18; FPC §2 L32; COV §3 L89 |
| Product local-user records live in CP-019 and are managed through CP-023; the node journal holds only node-local accounts and is never a tenant fallback | FPC §2 L32; COV §3 L89; CPD §1 L41 |
| System realms are configured at `/v1/system/identity-providers` by system administrators; tenant realms at `/v1/tenants/{tenant_id}/identity-providers` by tenant administrators, approved providers only; the host broker maps identities and creates/fences sessions and the `/v1/auth` routes are reserved to it | FPC §2 L34; MKT §4 L148 |
| The broker pins realm/provider/generation before dispatch and owns audience binding, challenge/state/nonce/CSRF, replay control, session issuance, lifetimes, revocation and final principal binding | CPD §2 L85; MKT §9 L422 |
| Superadmins admit privileged authentication code; tenant administrators configure approved providers only in their own realm; bucket owners cannot enable a tenant login provider through a bucket binding; node recovery cannot choose another tenant issuer, create cluster roles or reactivate a revoked cluster provider | CPD §2 L87 |
| A failed external provider fails its selected flow closed; no retry against another provider or a same-named local account; disabling/removing/revoking a provider fences pending exchanges and revokes its sessions without disabling built-in node login | CPD §2 L89; MVP §18 L1356 |
| The framework/CP-018 identity workstream builds `AuthenticationProvider` and the M1 reference plugin on the shared host facade, configuration and session broker; external authentication protocols are never embedded in the zero-plugin host and login-provider choice is not coupled to the ACL evaluator; CP workstreams run in parallel (framework/tooling, CP-001..004, CP-005, CP-006/020, CP-009..012, CP-013..017, CP-018/019, CP-021/022, CP-023) | CPD §5 L234, L236 |
| Human administration, workload identities and emergency local CLI access remain distinct identity paths; no tenant code mints authority or registers authentication routes; device attestation and KMS leases stay distinct from workload credentials | FUTURE-AI-DATA-CENTER-PLAN §8 L123; FUTURE-FEATURES §FF-001 L60 |
| Three claim types stay separate in policy, APIs and audit: hardware-measured evidence, administrator-authorized software/configuration and runtime observations; an agent-reported executable hash is never presented as a hardware measurement. [PROPOSED] `S/admission/*` and node attestation views carry a `claim_class` field on every claim, with the `nv_stx_types::ClaimClass` wire names `hardware_measured`, `administrator_authorized`, `runtime_observed` (SEAM-02 §3.7; the same values as SEAM-18 §3.5 field 19) | MVP §3 L262 |
| Evidence coverage, admission decisions, expiry/revocation and administrator changes are audited, and the actual trust profile is exposed through the CLI, management API, reliable telemetry and recovery procedures; the `attestation` command group exposes inventory, coverage, admitted roles, generations, last verification, expiry, revocation/quarantine reasons and safe recovery | MVP §3 L270; MVP §15 L1073 |
| A replacement BlueField is enrolled and its fresh NVIDIA evidence validated against approved references before its desired configuration is recovered from the surviving quorum; operational identity and key leases follow role admission (`bluefield` profile; `generic-host`: §3.29) | MVP §17 L1202; ADMIN §9.4 L319 |

#### 3.28.3 Roles, namespaces and isolation

| Rule | Citation |
|---|---|
| Role table: superadmin manages system configuration, tenants, tenant limits, billing and system plugins and exclusively admits privileged provider code; a tenant administrator installs a pinned release and approves its capability ceiling, execution placements and entitlement (result: an available pinned release with a capability ceiling); a user with a bucket-creation grant creates an owned bucket within namespace and tenant/user limits; a bucket owner or delegated bucket administrator enables/disables/configures a binding (result: a versioned desired state and a narrowed grant) | MKT §4 L135-L150; CPD §1 L51, L53; MVP §1 L24, L28 |
| Required product-service plugins and native providers (CP-005, CP-006, CP-009 to CP-023) have a separate protected product/namespace administration lifecycle and are not bucket-owner plugins; required backup is not a bucket-owner-disableable export plugin | MVP §1 L24; CPD §1 L53; MVP §14 L999 |
| Product-service plugin class (external `AuthenticationProvider`, S3 protocol/credential adapters, Windows ACL evaluator, metadata/index/query, placement/pool and repair/GC planners, backup/telemetry, product administration/billing) is signed, qualified and admitted by the superadmin; bucket processing plugins are installed by tenant administrators and bound by bucket owners | MKT §3 L79; MVP §20 L1444 |
| Privileged system configuration stays separate from tenant installation and bucket binding | MVP §20 L1542; MVP §20 L1552 |
| Platform, tenant, namespace, security/retention and data-access roles are separate; a platform administrator manages infrastructure without object-read rights; tenant administration grants only explicitly delegated namespace operations | MVP §6 L452 |
| Namespace isolation is an invariant administrators cannot disable; no management setting, role or route toggles it (INV-MGT-48) | MVP §6 L413 |
| `ListBuckets`, object/version listing, search, counts, facets, notifications, jobs and management queries return only authorized resources in the selected namespace; administrative rights over two namespaces create no data-sharing relationship | MVP §6 L450 |
| Logical mutations, key revocation and namespace deletion never alter another namespace; exports, diagnostics, audit streams, backups and restores are namespace-only; cross-namespace attempts on management endpoints fail without disclosing foreign names, contents or metadata | MVP §18 L1297-L1300; MVP §16 L1091 |
| One qualified shared TiKV/PD deployment serves all namespace domains through CP-019; namespace creation never starts another database/PD quorum; logical ownership and policy are provisioned at creation while segments, buffers, workers and caches are allocated on demand; operator policy defines shared pool eligibility, residency, service budgets and security class, never a namespace-specific filesystem, database or service | MVP §6 L385, L440, L442 |
| Namespace creation order: logical namespace, policy, credentials and scoped service assignments exist before the endpoint is published; suspension denies new access and fences capabilities; deletion also drains work, expires credentials and schedules retention-aware reclamation; locked versions, required recovery records and key versions block destructive teardown until their protection ends; retired IDs stay tombstoned | MVP §6 L464 |
| A namespace restores from its own authenticated recovery artifacts, keeping ownership and retention state and issuing a new access/fencing generation | MVP §6 L466 |
| Super administrators set tenant ceilings/reservations, tenant administrators assign namespace/user limits, bucket owners set bucket limits within parent and owner allocations; `/limits` and `/usage` expose configured/effective limits, consumption, reservations, burst allowance and over-limit state | MVP §6 L456; ADMIN §6 L210 |
| A limits/usage response returns configured ceiling, inherited effective ceiling, reservation, burst policy, consumed/reserved/staged usage, remaining admissible capacity, throttling reason and generation; it distinguishes disabled limits, unlimited-within-parent and zero without sentinel numbers, and exposes only dimensions the implementation enforces (others fail explicitly). [PROPOSED] wire shape: `{"state": "limited"\|"disabled"\|"unlimited_within_parent", "ceiling": <exact-number string or null>, ...}` with `null` only when `state` is not `limited` | ADMIN §6 L210 |
| Concurrent tenant/user/bucket limit changes and reservations can never bypass parent ceilings; no list count, cursor, error, log or billing export leaks another scope; each denied case is paired with a permitted same-resource case | CPD §6 L269; MKT §9 L302 |
| Catalog access is privileged and never gives tenant-visible namespace enumeration; namespace clients and administrators never receive raw database, block-device or cross-namespace management access | MVP §6 L424 |
| Segment files are an internal format; no management route exposes file or block read/write; import/export uses the object API or an explicit future ingestion tool | MVP §5 L379; ADMIN §9.3 L296 |
| Least privilege: an EC API does not let a tenant overwrite parity, a GC API does not let a client advance the shared safe point | COV §1 L25; ADMIN §9.3 L300 |

#### 3.28.4 Plugin and binding lifecycle

| Rule | Citation |
|---|---|
| Tenant installation, card deployment and bucket activation are three distinct operations; registering, staging, installing and enabling bucket bindings stay separate; physical availability, system-provider installation, tenant installation and bucket-owner activation are distinct states | MKT intro L17; CPD intro L17; MVP §23 L1744; MVP §15 L1035 |
| Installing never activates all buckets or silently activates any bucket; distribution cannot activate a bucket or widen authority (INV-MGT-49) | MVP §1 L24; MVP §15 L1035, L1053; MKT §9 L291 |
| Package authors declare required bundles and optional features; bucket owners select valid configurations; each hook subscription has its own mode, limits and failure policy; enabling validates the complete required hook bundle atomically | MVP §20 L1509; MKT §6 L218; MVP §15 L1079 |
| Disabling a binding commits a new generation, stops new dispatch and explicitly drains or cancels existing work; disabling does not erase retained output, audit records, findings, quarantine state or Object Lock (INV-MGT-50) | MVP §20 L1511; MKT §4 L161, L165 |
| Each binding records `desired_state` separately from `effective_state`; an enabled binding can be suspended because its package was revoked or its execution profile is unavailable, and both states and the reason are displayed; re-enabling creates a new generation with an explicit choice of future-events-only or authorised catch-up/reprocessing | MKT §4 L159, L161 |
| An update needing more rights must be installed/approved by the tenant administrator and explicitly selected by the bucket owner; no silent `latest` upgrades; an update produces a new immutable processing revision showing changed hooks, permissions, models, schema and limits | MKT §4 L165; MKT §13 L665; MVP §15 L1079 |
| Before activation the product shows the selected execution path, measured costs, limits and failure behaviour; the `plugins` API previews capabilities, selected hooks, output destinations, budgets and processing cost; bucket owners see the processing contract of a security plugin; processing state is exposed through the management API under normal privacy rules | MKT §1 L52; MVP §15 L1079; MKT §7 L251, L261 |
| A system revoke is inherited by affected tenant installations and bucket bindings; a child cannot re-enable a revoked parent; a higher authority re-admits only through an explicit new generation (INV-MGT-51) | ADMIN §5 L172; MVP §15 L1053 |
| The `providers` API manages signed product profiles, runtime API/ABI compatibility, admitted digests and authorised replacement with safe draining/cancellation; plugin/provider management never exposes root keys, device handles or a bucket-level off switch for required services | MVP §15 L1079 |
| Tenant shared libraries are never injected into `nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms` or `nv-stx-agent`; sandboxed workers use versioned RPC and scoped broker handles with default-deny OS capabilities | MKT §5 L173 |
| The runtime capability surface is callable only by admitted workers/services and is never an unauthenticated management endpoint; worker claim/heartbeat/checkpoint/result RPC is service-authorized and separate from owner job control; generic bucket APIs never return RDMA maps or rkeys | MKT §9 L390, L414; MKT §10 L507 |
| Privileged provider admission is a superadmin-controlled signed deployment/profile operation through the management API, never authority granted by a tenant processing binding; unconfigured optional providers do not prevent readiness | MKT §9 L418 |
| Every plugin change in every class (bucket plugins, product-service modules, data-path providers, compression, encryption, system services) carries the §3.9 warning with no extra confirmation, and the authorised administrator or bucket owner owns the consequences; there are no historical compatibility scans, automatic migration/rollback, legacy implementations or history-based blockers | MKT §3 L127; MKT §9 L418, L477; CPD §1 L57; MVP §10 L659; MVP §18 L1337, L1342 |
| Workflow/event APIs expose scoped definitions/revisions, subscriptions, graph validation, schedules, runs, attempts, checkpoints, dead letters, delivery receipts, replay ranges, cancellation and output links; status includes authorization/validation blockers, destination lag and indeterminate outcomes | MKT §10 L507; COV §5 L134 |
| CP-003 supplies the separate resumable job API for millions of operations on the shared job/lease primitives (not AWS Batch Operations); CP-001 configures bindings, selectors, `N/destinations`, `N/delivery-policies` and replay through `N/jobs` | MVP §7 L522; COV §4 L101 |
| A future virtual view is a separately addressed read-only S3 representation or a versioned product API, never an M1 placeholder endpoint | MKT §8 L271; MKT §9 L344 |

Illustrative request bodies [ARCH] (MKT §9 L348-L384); field names follow the architecture's example and are
frozen in M0 with the route registry [PROPOSED]:

```json
// POST /v1/tenants/{tenant_id}/plugin-installations   (references only, never secret values)
{
  "package": "registry.example/nv-stx/ocr@sha256:<release-digest>",
  "allowed_hooks": ["object.committed", "job.requested"],
  "capability_ceiling": ["source.read", "derived.create", "state.private"],
  "allowed_execution_profiles": ["external-approved-worker"],
  "allowed_destination_profiles": ["tenant-private-derived-data"],
  "automatic_bucket_activation": false
}
```

```json
// POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings   (bucket owner)
{
  "installation_id": "installation-ocr-3",
  "release_digest": "sha256:<release-digest>",
  "desired_state": "enabled",
  "subscriptions": [
    {"hook": "object.committed", "mode": "asynchronous", "failure_policy": "retry-then-dead-letter"}
  ],
  "selectors": {"prefix": "documents/"},
  "input_policy": "released-versions-only",
  "output": {"destination_grant": "grant-private-ocr-output"},
  "config": {"languages": ["en"], "extract_tables": true},
  "limits": {"max_concurrency": 4, "max_output_ratio": 8},
  "replay_policy": "future-events-only"
}
```

Rules on these bodies: `automatic_bucket_activation` is always `false` (installation never activates a bucket);
`desired_state` is set only on bindings, never by installation; to disable, the owner sends `PATCH` with
`If-Match`, `{"desired_state": "disabled", "teardown": "drain" | "cancel"}`; system/tenant/user and namespace
ceilings cap `limits` (the example values are not defaults); each subscription carries its own mode,
required/optional status, deadline, budget and failure policy within the hook's allowed semantics [ARCH] (MKT §9
L357, L384). Unknown fields are rejected (§5).

#### 3.28.5 Retention, locks, backup and restore through management

| Rule | Citation |
|---|---|
| For COMPLIANCE-mode protection, no product API, CLI, administrator or break-glass action may remove active protection, change its mode, shorten retention or delete the protected version (INV-MGT-47) | MVP §7 L545; MVP §15 L1071 |
| Every version deletion, bulk delete, lifecycle expiry, namespace teardown, GC decision and destructive administration path checks current protection through the same concurrency protocol as retention updates (SEAM-06) | MVP §7 L550 |
| The strict retention profile restricts system-level administrative access, trusted boot/update paths, clock changes and key-destruction operations so an API bypass cannot be replaced by a shell/format/key-delete shortcut; nv-stx deliberately excludes the destructive administration escape that Cloudian documents for its Compatible mode | MVP §7 L554 |
| Writer-lock acquire, inspect, heartbeat, release and administrative break are versioned operations under the namespace management API; all entry points (direct endpoints, RDMA, bulk jobs, local CLI, future file gateways) obey the same lock/fence checks; an orphaned lock is resolved by recovering its owner's operation or by an explicit break with scoped authority, a new fencing counter and an audit event | MVP §7 L564, L568, L570; ADMIN §9.2 L281 |
| Namespace backup/export/restore uses scoped logical records; a whole shared-database snapshot is infrastructure recovery material and is never supplied to a tenant as its backup; shared infrastructure snapshots stay privileged | MVP §6 L434; MVP §14 L1001; ADMIN §9.4 L318 |
| When the latest protection state is uncertain, restore runs under a conservative protective hold and expiry/GC/destructive administration stay prohibited until reconciliation proves protection; an earlier snapshot cannot justify removing a later hold | MVP §14 L1013 |
| Restore re-applies saved bindings/jobs under current revocation floors using operator-supplied plugins and reports missing or incompatible implementations explicitly | MVP §18 L1331; MVP §14 L999 |
| Separate runbooks exist for drive failure, DPU failure, complete-server loss, partition and whole-site loss; a returning old node stays quarantined until membership and storage generations reconcile (exposed through `S/recovery-plans` status, SEAM-24) | MVP §17 L1208 |

#### 3.28.6 Encryption, profiles and keys

| Rule | Citation |
|---|---|
| The product records and reports which material is encrypted and which is plaintext; truthful `none` modes are reported | MVP §10 L649; MVP §18 L1342 |
| The bucket encryption profile is fixed at creation; cross-profile re-encryption uses an ordinary copy into a new bucket with the console/API/CLI warning; the copy neither deletes retained originals nor promises to copy all history; same-provider key rotation is a separate operation | MVP §22 L1657; MVP §18 L1337; PCFG §4 L97 |
| A baseline deployment accepts only profiles it implements; configuring a future confidential profile fails clearly (`unsupported_feature`) until its release gates pass | MVP §4 L333 |
| Profile conversion is a migration, not a toggle: namespace/profile identity is immutable and any trust-class change is an operator-directed copy/import into a newly created namespace; the destination admission/import boundary is defined now; no automatic conversion, historical-provider compatibility or cutover manager | MVP §4 L339, L347; CONF §1.2 L46 |
| Profile identity, claim coverage and capability negotiation are exposed in enrollment, configuration, CLI, telemetry and backup/restore from M1; policy checks for administrative operations and export destinations are centralized; baseline administrators stay trusted with their documented rights | MVP §4 L345 |
| The `keys` surface is defined in §3.21.3; PQC negotiation and claim coverage are inspected through key-provider capability and negotiated-profile diagnostics | MVP §15 L1075; COV §2 L47 |

#### 3.28.7 Topology, ingress and telemetry configuration

| Rule | Citation |
|---|---|
| Inventory records validated hardware/rack roles (compute, storage, networking, mixed), the actual DPU SKU and the containing tray/chassis; roles describe inventory, only admitted services confer eligibility | MVP §11 L778 |
| Topology tags `site`, `rack`, `server`, `power-domain` are validated against operator-maintained physical inventory; software cannot prove a mislabeled server's location; missing or uncertain tags exclude an instance from rack-protected placement | MVP §11 L793 |
| Never claim that data EC provides service availability when a rack outage destroys required database, PD or infrastructure quorum; a node-only protection policy is labelled as such; per-rack capacity, fragment counts, under-protected stripes, quorum risk and rebuild progress are exposed through console, CLI and telemetry; tags feed rack-loss constraints, quorum placement and protected repair | MVP §11 L806, L808, L810; MVP §22 L1628 |
| Ingress groups are managed as versioned desired state (group/namespace identity, rack-pool keys, topology and generation, admitted members, instance generations, failure policy, per-rack minimum/desired/maximum members, capacity targets, weights, drain status); membership changes are persisted and reconciled into every HAProxy frontend after restart; transient HAProxy runtime changes are not durable desired state | MVP §12 L856 |
| Replacing an `nv-stx-lb` member reconstructs its configuration from desired state and warms caches without copying a predecessor's filesystem; colocated storage/database roles keep their own stateful recovery | MVP §12 L852 |
| `nv-stx-lb` supports remote certificate rotation and measured TLS offload without per-namespace daemons | MVP §12 L866; MVP §15 L1077 |
| The locality preference and the PUT rack-local preference/cost band are configurable through audited versioned configuration and observable, with the selection reason exposed; ownership is never a mandatory routing rule; no affinity toggle | MVP §12 L895, L910; MVP §15 L1077; ADMIN §9.3 L301 |
| Telemetry caches/connections are disposable; desired telemetry assignments remain in the management authority; no fast 30 Hz frame can change storage authority, configuration or audit history | MVP §12 L824; MVP §16 L1155 |
| The platform infrastructure role may use a separate privileged endpoint (`S/observability/racks`) for physical rack/link inventory and hardware totals, with no object names, namespace-attributed traffic or customer metadata; shared NIC totals are never apportioned to namespaces | MVP §16 L1181; ADMIN §9.3 L304 |
| Both stream contracts (1 Hz reliable, 30 Hz best-effort) and a CLI consumer are required in the MVP (`nv-stxctl metrics follow` [PROPOSED]); the graphical console is separately scheduled | MVP §16 L1183 |
| Services expose role-specific readiness; the combined profile supports direct development ingress, honest single-node status and namespace admission limits; TLS early data offered through any ingress member never runs hooks, mutations or other effects before handshake completion on management requests | MVP §18 L1317, L1305 |

#### 3.28.8 Objects, metadata, search and descriptors

| Rule | Citation |
|---|---|
| S3 user metadata, object tags and system metadata are supported; richer editable JSON metadata is a separate record family referenced by object version, selectively indexed, with large values paged or stored as protected blobs | MVP §7 L513, L526 |
| Arbitrary metadata search is `POST /v1/search` with one verified namespace context, declared typed indexes, keyset pagination and resource budgets; authorization is rechecked before returning results, counts or facets; `/v1/search` stays metadata search and is not replaced by vector/RAG routes | MVP §7 L524; MVP §20 L1548 |
| The Windows descriptor service offers SDDL import/export and a native administrative API; unsupported descriptor forms are rejected losslessly, never stripped | MVP §13 L979, L991 |
| Internal chunking, encryption, EC and I/O algorithms stay typed provider calls with scoped management/status APIs (no per-chunk REST hop); native transfer authority is brokered through bounded grants and completion leases, never REST-exposed rkeys; internal algorithms use versioned provider contracts and qualification artifacts, not management CRUD; there is no customer-facing CRUD for compression/EC algorithms | CPD §5 L202; COV §11 L251; COV §8 L210; CONF preamble L11 |
| Quarantine, workflow replay, derived representations/lineage, publisher vetting and local developer operations get callable contracts alongside their implementation even when they are not CP packages; each feature surface publishes its authorization, versioning, pagination, state transitions, errors and operation/event semantics without approval steps, historical scans, migrations or removal blockers | CPD §5 L202; MKT §9 L328, L340 |
| Feature surfaces beyond installation: hook discovery/configuration and resolved-pipeline inspection; event delivery and workflow control with replays that recheck current grants; validation/quarantine dispositions that cannot forge a verdict; derived objects/lineage with per-use authorization; native/RDMA status with no generic raw pointer, MR or rkey; a public local developer machine API (scaffold/build/test/dev/pack, form preview, fixtures, traces, evidence export) whose CLI is a client; M4 marketplace publisher APIs, with private/offline package APIs already in M1 | MKT §9 L332-L338 |
| `SoftwareIntegrationDescriptor` exposes compatibility, deployment, resource ownership and evidence of NVIDIA adapters through the current configuration/capability APIs; it records product, artifact digest/license, vendor/API schema version, source date, supported SKU/BSP/kernel/firmware/DOCA, placement, standalone/DPF profile, dependencies, privileges, owned resources, incompatibilities, measured budget, actual TLS/RDMA/inspection coverage, source cadence and evidence, and keeps installed, running, admitted, qualified, healthy and effective states separate | MVP §20 L1540; NVI §3 L127; CPD §4 L177 |
| Every NVIDIA adapter exposes the signed configuration description (types, allowed values, limits/steps, resource selectors, secret references, defaults, field permissions, validation/status); integration admission is a system operation never acquired through a tenant bucket binding | NVI §3 L136; MKT §9 L454 |
| Capability reporting keeps the per-service DPF matrix (DPF 26.8.0: BF3 HBN/SNAP GA; BF4 HBN/DTS Beta; BF4 Weave/XPlane Tech Preview; BF4 SNAP, Firefly, Argus unsupported) and never collapses it into a generic "BF4 supported" flag; a platform matrix row links to its test evidence before the console advertises it as qualified. These vendor facts are as stated by NVI and are re-qualified in M0 against the pinned release | NVI §2 L39; NVI §6 L166 |
| A DOCA Management Service (DMS, Alpha) adapter is optional, allowlisted, pinned to the actual CLI/model schema and initially read-only, with no arbitrary command forwarding; disruptive platform operations go through the chosen platform owner and existing maintenance jobs; `PlatformLifecycleAdapter` translates DPF/management-service/BMC operations into admitted readiness, drain and recovery work while node/cluster authority stays authoritative and recovery package APIs stay usable without it. Exact DMS interfaces: qualify in M0 (dev card runs `dmsd` with DOCA 3.5.0098 since 1 November 2026, operator decision D26) | NVI §2 L79; MKT §9 L450; CPD §4 L179 |
| Empty-host boot, install and recovery work with every NVIDIA adapter absent; then installation/configuration through public APIs; no invisible SDK load, collector start, firmware change or namespace dependency | NVI §6 L171 |

#### 3.28.9 Reserved future families

| Rule | Citation |
|---|---|
| Four reserved provider families extend existing broker/catalog/job/resource/transfer interfaces: FP-01 `ServiceOperationProvider`, FP-02 `DerivedIndexProvider`/`RetrievalPipeline`, FP-03 `ContextCacheProvider`, FP-04 `DatasetPreparationProvider` | MVP §20 L1546; CPD §7 L287-L290 |
| FP-01 builds on the built-in router/schema engine, CP-023 configuration/discovery and the existing broker/provider ABI; shared dispatch admits defined methods only; tenant code cannot register routes or listeners or widen credentials; superadmin admission governs privileged handlers and the product route registry | CPD §7 L287; MKT §9 L464; FPC §3 L48 |
| Reserved routes (`N/vector-indexes`, `N/vector-queries`, `N/rag-queries`, `N/context-caches` with typed lookup/stage/publish/range/pin/evict operations, `N/datasets`, `N/dataset-preparations`, `N/resource-reservations`) are not working M1 endpoints; payloads use the selected S3/client/native transport, never mandatory JSON | MVP §20 L1548, L1550; CPD §7 L288-L292; FPC §4.3 L80; FPC §5 L86; FPC §6 L108; FUTURE-FEATURES §FF-012 L124; FUTURE-AI-DATA-CENTER-PLAN §6 L80, §7 L103 |
| FP profiles use the signed configuration descriptor API; every operation gets discovery, list/detail, configuration, lifecycle, status, metrics, errors, cancellation and SDK coverage; installing a package never creates a new control plane; bulk work uses async jobs and hot paths use typed calls (no per-token/per-chunk management RPC, no TiKV transaction per cache byte, no JSON tensors) | FPC §2 L36, L42 |
| FP routes are registered in the versioned API specification and mapped to provider operations; they use scoped cursors, bounded pages/streams and stable operation IDs for reconnect, cancel and tracing; index readiness states are `building`, `catching_up`, `ready`, `degraded`, `incomplete`, `failed` | FPC §3 L52; FPC §4.1 L66 |
| Advanced chargeback (FF-013) reuses the authoritative usage ledger and export API; the Terraform provider (FF-014) wraps canonical routes with no duplicate authority or custom CRUD endpoint; anomaly containment (FF-020) needs a separate explicit authorized management action | FPC §7 L128; COV §6 L176, L182 |
| During M0/M1 baseline owners document extension points and readiness fixtures against implemented primitives and never claim an unimplemented vector/RAG/cache/scheduler feature passes; reserved methods report unsupported until their stage; rebuild/reindex are explicit operations, not automatic migration | CPD §7 L294; MVP §20 L1552; ADMIN §9.6 L354 |
| The administrative management API (role-scoped management, basic billing) is baseline M1; future routes are reserved design contracts; an advertised future feature must pass the API release gate (schemas, lifecycle/status, permissions, failure behaviour, generated clients/CLI, conformance evidence); reserved AI routes are not operational M1 promises | FUTURE-FEATURES intro L11, L15; FUTURE-AI-DATA-CENTER-PLAN §1 L19 |
| Management actions require authenticated TLS, explicit target scope and audit; administrative authority gives no raw cross-namespace data access and no WORM bypass | FUTURE-AI-DATA-CENTER-PLAN §3 L48 |

#### 3.28.10 Future confidential profile (C-stages; not M1)

| Rule | Citation |
|---|---|
| Confidential policy, challenge/verification, admission, endpoint proof, key authority, freshness, recovery, imports, export/telemetry grants and C0-C8 evidence are stage-bound extensions to existing admin, S3 and provider contracts, registered in API-COVERAGE; each advertised capability needs complete schemas, actor/scope, lifecycle/status, error/recovery and conformance evidence | CONF preamble L11 |
| The confidential profile releases only after its own gates and never imposes its changes on ordinary namespaces; the trust class is immutable for the namespace lifetime; profile/capability status is advertised in discovery, CLI and APIs and unknown mandatory capabilities are rejected; capability gaps stay visible; the graphical console is not a prerequisite | CONF §1 L27; CONF §1.2 L46, L56; CONF §1.4 L80; CONF §1.1 L40 |
| Customer evidence bundles contain admitted hardware/runtime profile, firmware security state, measurements, measured configuration, namespace and role, policy generation, freshness challenge and recipient key; an independent verification CLI and machine-readable evidence API are provided (a console badge is insufficient) | CONF §5.5 L231, L235 |
| The baseline admin hierarchy is reused with authenticated TLS, protected credentials, explicit scope and audit; an owner-controlled authority sits above it, so a platform superadmin cannot self-authorize plaintext access, replace trust roots, change key-release policy or override owner-approved execution; no role gets raw cross-namespace access or bypasses Object Lock; remote deployment, rack tagging, drain, replacement and configuration stay available | CONF §5.6 L241, L243; CONF §15.1 L617 |
| CP-023 billing reuse defines permitted accounting fields and owner-authorized aggregates and discloses no contents, names or private index state; no unrestricted shell, debugger, profiler, guest command, memory dump or plaintext log destination in confidential production; `nv-stxctl` splits into an opaque infrastructure CLI and a customer-scoped API CLI; the console sees only what its role may decrypt | CONF §5.6 L245, L247; CONF §12 L425, L433 |
| PQ key establishment, peer authentication, stored-key protection, record signatures and hardware attestation are reported as separate properties; unanchored state is never presented as strictly current | CONF §7 L322; CONF §13.3 L503 |
| C0: every advertised capability has a pinned version and evidence source and unresolved ones stay disabled; C1: the profile/API/format matrix exists before confidential data is written, and a changed encryption provider uses a new bucket while a changed trust class uses a new namespace; C6: the API/CLI exposes actual profile, evidence coverage, freshness and algorithm claims, the same tenant-install/bucket-enable API carries confidential-admission status, unavailable-artifact errors never widen grants, and there is no automatic downgrade, provider break-glass plaintext recovery or post-cutover rollback | CONF §14 L529, L535, L585, L587, L589 |
| Each confidential capability is registered with its exact runtime and boundary; namespace creation records owner-approved trust roots, leakage, endpoint, freshness, recovery and client/destination policy; development mode cannot satisfy the profile; provider changes are warning-only and failures surface as ordinary errors; the M3-to-C1 handoff records API/format versions, fixtures, performance, inventory and extension interfaces | CONF §15.1 L613, L615, L621; CONF §15.3 L637; CONF §15.4 L641 |

#### 3.28.11 Developer environment rules

| Rule | Citation |
|---|---|
| The PDK requires an actual dedicated BF3/BF4 (owned or exclusive remote access) running native ARM64 nv-stx services, shared XFS, TiKV/PD, plugin runtime and S3/management APIs; a laptop runtime, VM, emulated card, in-memory database or alternate object engine is never an integration target (`bluefield` profile; `generic-host`: §3.29) | MVP §1 L22; PDE §1 L11; MKT intro L11; CPD intro L11 |
| The PDK deploys core and plugins through the production enrollment and management framework, acts as the registered console and reuses core-upgrade, upload, installation, configuration and status operations; it provides no alternate installer, direct database control plane or permanent debug service; development extensions exist only for an enrolled card in locally enabled development mode; only admission policy and enabled diagnostics differ from production | MVP §1 L22; MVP §20 L1532; PDE §1 L15; DIST §2 L41; DIST §2.2 L73; ADMIN §9.5 L328; CPD intro L21 |
| Development mode accepts unsigned debug builds through the same upload/install/upgrade operations and records the bypass, while hashes, bounds, compatibility and authentication stay enforced; it never waives TLS, caller authorization, target/digest/ABI checks, budgets or scope; production keeps signed artifacts, admitted provenance, device/service admission and restricted diagnostics | MVP §4 L310; MKT §1 L23; PDE §1 L17 |
| Unsigned core debug builds become eligible only after the privileged local development command and install through the enrolled core-upgrade operation; the operator enables development with the card CLI before unsigned remote updates or debug sessions are accepted | ADMIN §9.5 L330; DIST §2.2 L69; MVP §18 L1335 |
| Developer tools (`nv-stx-plugin`) automate build/test/pack/deploy without signing while development mode is active; independent authors need card access but no public registry membership; templates generate typed interfaces, configuration schemas (empty when there are no settings), fixtures and capability declarations, and authors implement handlers and bounded callbacks, not a web server | MVP §4 L314; MKT §11 L511, L533 |
| `nv-stx-plugin new <name> --template rust-multi-hook`, `test`, `dev`, `pack` are the CLI verbs; `dev` attaches only to an authorized registered BF3/BF4 in explicit development mode and may deploy an empty core or a selected storage profile and create disposable synthetic tenants/buckets through the same management APIs, never auto-installing hidden providers; the PDK creates authorized disposable identities on the target and needs no production account (`bluefield` profile; `generic-host`: §3.29) | MKT §11 L536, L543, L551 |
| A versioned PDK machine API exposes scaffold, build, test, target lifecycle, deployment, fixtures, trace/log collection, debug/fault controls, analysis and repeatable bundles; the CLI and thin MCP adapter use it; remote tools ride the registered console connection; SSH core recovery uses existing OS access with no public debugger port and no hidden path around management authority; configuration forms are previewed locally while scope, choices, callbacks and enforcement run on the card | MKT §11 L545, L551; CPD §2 L76; PDE §4 L72, L74; PDE §8 L177 |
| The thin MCP client reaches the PDK backend over stdio or an authenticated local connection; development capabilities extend the channel only while the card's mode and session generation allow them | PDE §4 L74 |
| One supported `dev` workflow checks prerequisites, installs the selected real stack, seeds synthetic fixtures and exposes test/debug tools, headless before any GUI; missing hardware, storage or resources is an explicit prerequisite failure, never a workstation fallback | PDE §4 L93 |
| `/nv-dev-core` deploys the core and authorizes both the selected development SSH public key and the exact matching console enrollment key under existing bootstrap and console-administrator authority, including the privileged local development-enable command over authenticated SSH; it adds no remote mode-enable API | PDE §4 L99; DIST §3 L92-L94; ADMIN §1.3 L70 |
| A core restart is a new process: the live stack and registers are lost; record the outage and missing diagnostics, keep operation identities and, after reconnect, inspect health, loaded digest, configuration, mode epoch and durable operation status | PDE §5 L115; CPD intro L27 |
| Scoped fault controls (processes, deadlines, cancellation, stale leases, destination outages) run through the authenticated development API; CI repeatable bundles drive the card through the PDK API and record source/build/profile/topology/seed/results with explicit status | MKT §11 L585, L590 |
| First-party teams use the same SDK, console/card framework and diagnostics as independent developers; undocumented privileged hooks or database edits are API defects to fix | PDE §7 L153 |
| Build order: first the physical-card zero-plugin host, authenticated API and package installation/restart loop; then the CP-014/019/021/013/018/023 storage slice with audit and safe cleanup; plugin integration runs on a dedicated card with real XFS/TiKV and the published S3/management/plugin paths, offline unit work being supplementary | MVP §20 L1530; MVP §23 L1720; MKT §11 L592; CPD §5 L187, L193-L195 |
| The card-local privileged CLI enables unsigned builds and full remote debugging/tracing over the existing authenticated channel; after a dropped development connection and SSH/OS-supervised restart, the card reconnects and reconciles recorded operations | MVP §23 L1752 |
| After bootstrap, core iterations, providers and plugins use the registered console's authenticated transfer, package, configuration and operation interfaces; development mode is enabled on the card by `sudo nv-stxctl development enable`; disabling enters a production-ineligible requalification state that stops debug/deploy work, drains/fences operations, revokes development credentials, removes unsigned state and restores qualified signed core/providers/configuration/OS (SEAM-19 `ProductionIneligible`, §3.18.3) | MKT §11 L517, L522, L529 |

#### 3.28.12 Distribution, coverage and acceptance anchors

| Rule | Citation |
|---|---|
| Delivery pipeline: Rust crate/workspace, build/test (production signs, development may stay unsigned), marketplace or enterprise registry, console download/verification/bounded cache, authenticated per-card transfer through built-in core APIs, independent card verification and staging, authorized installation/activation, then tenant installation and bucket bindings; each bundle binds hook/provider/API versions and the complete configuration descriptor including field rights and constraints | DIST §4 L107; DIST §2 L33 |
| The console downloads selected releases, verifies release/build evidence and deploys to registered cards; each card independently verifies before staging/activation; operators register a card by logging into it and running the enrollment CLI | MKT §13 L628; CPD §2 L74 |
| The built-in host implements only its bounded enrollment/channel/receive/verify/lifecycle functions; marketplace browsing, registry access, build workers, fleet inventory and rollout aggregation stay in the console backend or product services | DIST §6 L151 |
| ADMIN defines operations and scopes; API-COVERAGE tracks release coverage; card-scoped `/v1/system/enrollment-claims` and `/v1/system/console-bindings` start/inspect/cancel enrollment, inspect bindings, renew/revoke credentials, unregister and transfer | DIST §6 L144, L146 |
| Per-card rollout states are `desired`, `downloading`, `verified/staged`, `installing`, `waiting`, `active`, `failed`, `cancelled`; the node projects its local state into these names, and the transition graph is owned by SEAM-23 (OD-MGT-33) | DIST §5 L138; ADMIN §1.3 L66 |
| Public marketplace portal APIs (publisher enrolment, submissions, releases, evidence, review, publication/deprecation/withdrawal, revocation feeds, entitlements, exports) are M4 role-scoped APIs with idempotency, ETags and scoped events; private registration, inspection, trust/admission and offline installation are M1 | MKT §13 L648; COV §5 L138-L140 |
| API coverage register entries are audited design contracts, not implemented APIs or passing tests; MVP defines behaviour and stages, ADMIN the authority, conventions and canonical routes, and COV defers to them for route names; MKT owns hooks, sandboxing, distribution and developer tooling | COV L3; COV §1 L13; COV §4 L97; CPD intro L5; MKT intro L5 |
| Each CP workstream delivers discovery, configuration, invocation/use, status, lifecycle and event/error contracts in the same release as its functionality; no console, CLI or first-party package is the only caller able to perform a supported action; administrative REST, S3, RPC/native provider contracts, telemetry streams and the local developer machine API stay distinct and never grant tenants raw key, database or device access | CPD intro L7; MKT intro L7 |
| The API coverage axis requires OpenAPI/CLI parity and full lifecycle/failure tests with no undocumented console/shell-only function and no unsupported future feature advertised as operational; the register and manifest prevent console-only features, unsafe raw-authority exposure, duplicate canonical state and unqualified support claims | MVP §18 L1258; MVP §23 L1712 |
| Full system/tenant/bucket administration, complete plugin inventory/lifecycle, hierarchical limits and native billing are M1 requirements; the register maps baseline, provider, future AI and confidential capabilities to interfaces and stage gates; every plugin change is warning-only; TLS 0-RTT stays disabled for S3 and management/control requests; trusted baseline administration stays distinct from the later confidential layer | CHECK L13, L15, L25, L29, L100 |
| Requirement-coverage anchors for this seam: full admin API (MVP §22 L1662), console-ready configuration APIs (API-P11, MVP §22 L1664), zero-plugin operation (MVP §22 L1667), NVIDIA integration management (API-P13, MVP §22 L1670), console distribution (API-P14, MVP §22 L1672), tenant-install/bucket-enable with separate product-provider lifecycle (MVP §22 L1652), CP-023 outside the small kernel (MVP §23 L1708) | MVP §22 L1652-L1672; MVP §23 L1708 |
| Register rows owned or projected here: API-B03 enrollment/local users/providers, API-B04 tenants/namespaces/endpoints, API-B05 limits/usage, API-B06 storage pools, API-B07 metadata health, API-B08 `s3-capabilities`, API-B09 metadata/search, API-B10 upload/commit status, API-B11 retention/locks, API-B12 Windows security, API-B13 transform profiles with `none`, API-B14 KMS custody, API-B15 PQC negotiation, API-B16 admission, API-B17 protection policy, API-B18 topology, API-B19 ingress, API-B20 transport profiles, API-B21/B22 backup/restore, API-B23 maintenance, API-B25 billing, API-B26 observability exports, API-B27 rack telemetry, API-B29 plugin framework, API-B31 versioning, API-B32 secret references and external endpoints, API-B33 console as an API client, API-B35 trusted time; API-P02..P14 as listed in COV §5 | COV §2 L35-L67; COV §5 L132-L148 |
| All CP-009/010/011 combinations, including physically absent packages, keep documented API/configuration states | COV §4 L125 |
| Confidential register rows that reuse MGT routes: API-C01 namespace creation with immutable profile, API-C07 freshness, API-C10 recovery through canonical `/v1/recovery`, API-C14 qualification manifests; C0 imports evidence through `S/qualification-manifests`; C7/C8 advertise only the accepted profile with authorization, error, lifecycle and conformance evidence for every operation | COV §9 L219, L225, L228, L232; COV §10 L239, L246, L247 |
| M1 billing (CP-023): billing is a core administrative capability that does not wait for the marketplace or graphical console; tenant administrators cannot edit metered totals, system prices, credits or payment state without an explicit granted billing action and edit only delegated contact fields; finalization persists a metering watermark and immutable inputs, and missing source intervals block unqualified finalization; M1 covers account/plan/rate administration, base meters, scoped usage, invoice drafts/finalization, adjustments and exports/payment references; no payment-card secrets are stored; rating runs outside the I/O path with explicit currency/precision and pinned prices (semantics SEAM-25) | ADMIN §7 L222, L237, L241; MVP §15 L1065, L1067; CPD §4 L163; COV §2 L57 |
| M1 administrative acceptance includes the full real-card PDK loop (bootstrap, register, enable, build, upload, install, configure, test, breakpoint, trace, analyze, fix, redeploy, disable) through API/CLI and the Claude Code/MCP path; development-mode acceptance rejects remote enablement and active production targets; authentication acceptance pairs valid logins with wrong issuer/subject/realm, audience, nonce/CSRF, replay and stale-generation cases; distribution acceptance covers interrupted upload/install/core-update recovery and explicit requalification; plugin-management acceptance races, warning checks and API-COVERAGE entries per MKT §17 items 11 and 21-30 | ADMIN §9.5 L346; CPD §6 L259, L263; DIST §6 L153, L155; MKT §17 L751, L761-L770; MKT §16 L724-L727 |

### 3.29 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). The profiles, host classes, "BlueField exists" definition and install-time match
are defined once in SEAM-19 §3.28; this subsection only says how this seam's statements read in each profile.
Nothing here relaxes a `bluefield` rule. [ARCH] Until the operator decides D35.2, `generic-host` is for development
and test only (MVP §24 L1776).

**What does not change.** [ARCH] The management model already fits a generic host: a node is one host running
`nv-stx-agent` with its built-in management host, and every node route is keyed by `{node_id}` with no
card-specific path (§3.12). The agent/console split is unchanged: `nv-stx-console` stays on `mgmt-host` (SEAM-19
§3.1, §3.28.1), and the channel, enrollment, development mode and recovery rules apply as written, reading "card" as
"node" (MVP §24 L1773).

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §1.3 diagram, "One BlueField card" | As written | One generic-host node, with the same processes |
| §3.28.1 "One signed ARM64 core-only package" | As written: `aarch64-unknown-linux-gnu` | One signed core-only package per (profile, architecture): `generic-host` on `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`, with no DOCA, NVIDIA shim or native provider (SEAM-19 §3.28.2). Installing a package of the other profile is refused at SEAM-19 §3.28.2 step 5 with `DEP_TARGET_MISMATCH`, and `/v1/system/upgrades` surfaces that refusal unchanged [PROPOSED, D35 item 2] |
| §3.20 node `/accelerators` | As written | Reports no accelerators: a generic host has no CP-015, DOCA engine or NVIDIA adapter (MVP §24 L1775) |
| §3.20 `S/transport-profiles` | As written | Offers only the profiles SEAM-09 defines for `generic-host`. The SEAM-09 OD-TR-19 configuration-time refusal is specified in §3.20 "Transport profiles" (0.7; R-J): both edges run SEAM-09's `check_profile_config`. The SEAM-09 `generic` profile becomes selectable once that call site is implemented (M1 route code); until then no configuration names `generic` [PROPOSED, D35 item 2] |
| §3.28.2 replacement enrollment with "fresh NVIDIA evidence" | As written | No NVIDIA evidence exists; a replacement generic node is admitted only as `DevelopmentNone` until D35.2 (SEAM-13 §3.27, OD-ID-26) [ARCH] (MVP §24 L1776) |
| §3.28.8 NVIDIA adapter `SoftwareIntegrationDescriptor` and the optional DMS adapter | As written | Not present: no SEAM-26 NVIDIA adapter runs on a generic host (SEAM-19 §3.28.1) |
| §3.28.11 "The PDK requires an actual dedicated BF3/BF4 ... a VM ... is never an integration target" | As written: card PDK evidence is unchanged | PDK use on a generic host is allowed for development, and its results are generic-host evidence only, never card or BlueField PDK evidence [ARCH] (MVP §24 L1777) |
| §3.28.11 `nv-stx-plugin dev` "attaches only to an authorized registered BF3/BF4" | As written | May also attach to an authorized registered generic-host node in explicit development mode; the results are generic-host evidence only [ARCH] (MVP §24 L1777) |
| §3.18.6 repro-bundle `cards[]` (SKU, firmware, BSP, DOCA) | As written | One entry per node; how a generic host fills the card-only fields is settled with the bundle code [PROPOSED, D35 item 2] |
| §9 stage rows (M3 footprint qualification "on each BF3/BF4 platform") and real-card CT-MGT rows (CT-MGT-01 "the real ARM64 core" included) | As written | Card rows are unchanged, and BlueField `NOT_AVAILABLE` rows stay open (D35.5). A work package re-targeted to generic hosts adds a generic-host row; its card row stays as a deferred card re-run. Each row is satisfied only by evidence of its own class [ARCH] (MVP §24 L1777, L1779) |

**Status** [ARCH] (MVP §24 L1780): a `generic-host` node is not deployable, and records no generic-host evidence,
until SEAM-19 §3.28's item-2 rules exist. The rules above tagged `[PROPOSED, D35 item 2]` are not implemented yet.

## 4 Invariants

Each enforcement point carries `// SEAM-17 INV-MGT-NN: <reason>`.

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-MGT-01 | Every `Builtin` route works on an enabled card with zero installed plugins and no TiKV/PD, data disk, data-KMS, RDMA device or reachable marketplace; no dummy provider or startup auto-install exists | [ARCH] (ADMIN §1.1 L21; MVP §20 L1418; COV §3 L77; CPD §1 L35) | CT-MGT-01 |
| INV-MGT-02 | An empty healthy host reports management ready and data readiness false/unconfigured, never appears ready to HAProxy and never restart-loops on missing optional capabilities | [ARCH] (ADMIN §1.1 L42; MVP §20 L1420) | CT-MGT-02 |
| INV-MGT-03 | The accepting endpoint fixes `authority_scope`. A route the endpoint's authority does not serve is rejected with kind `misdirected` (`MGT_AUTHORITY_MISMATCH`). A token whose audience differs is not a credential there and is rejected with kind `unauthenticated` (`AUZ_TOKEN_INVALID`), the same as an unknown token (0.16). No header, path or body field selects authority; `node-root` is never accepted at cluster authority | [PROPOSED]; basis [ARCH] (ADMIN §2 L85; ADMIN §3.1 L116; MVP §20 L1420) | CT-MGT-03 |
| INV-MGT-04 | An unavailable cluster request never becomes a node-local mutation, an empty tenant/object list or any other success | [ARCH] (ADMIN §1.1 L34, L42; PDE §2 L33; PCFG §3 L56) | CT-MGT-04 |
| INV-MGT-05 | Only rows of the compiled route registry are served; plugins, tenant packages and authentication providers cannot register routes or listeners; reserved host prefixes are never `ProductDispatch` | [ARCH] (ADMIN §1.1 L40; ADMIN §9.6 L350; FPC §3 L48; MKT §9 L285) | CT-MGT-05 |
| INV-MGT-06 | Product handlers and native providers run outside the `nv-stx-agent` process; a handler crash or removal fails only its routes (`provider_unavailable`/`feature_not_installed`) while built-in routes keep serving | [ARCH] (ADMIN §1.1 L44; CPD §1 L45; COV §3 L83; MKT §9 L306) | CT-MGT-06 |
| INV-MGT-07 | No 2xx is returned for a mutation before its outcome, audit record and idempotency record are durable (journal `fdatasync` or cluster transaction with audit/outbox) | [ARCH] (ADMIN §3 L100; ADMIN §1.1 L36; MVP §20 L1418) | CT-MGT-07 |
| INV-MGT-08 | Display names never authorize; every ID in a path, body, filter, cursor or referenced destination resolves under the caller's authorized parent chain | [ARCH] (ADMIN §3 L98; ADMIN §4 L154; MKT §9 L281; COV §6 L157) | CT-MGT-08 |
| INV-MGT-09 | Absent and invisible resources are indistinguishable (`not_found`); counts, facets, cursors, errors, logs, operations and exports never disclose another scope; cursors are bound to scope, principal and filter and fail identically | [ARCH] (ADMIN §3 L99; MVP §15 L1047; MVP §18 L1298; CPD §6 L269); cursor layout [PROPOSED] | CT-MGT-09 |
| INV-MGT-10 | A repeated request with the same idempotency binding and body returns the stored outcome; a different body returns `idempotency_conflict` and executes nothing | [ARCH] (ADMIN §3 L100; MKT §9 L302) | CT-MGT-10 |
| INV-MGT-11 | Mutations of existing resources require `If-Match`; a stale revision never applies | [ARCH] (ADMIN §3 L100; MKT §9 L302) | CT-MGT-11 |
| INV-MGT-12 | Every committed mutation and every rejected privilege escalation has a SEAM-18 audit record carrying the §3.23 values | [ARCH] (ADMIN §3 L106) | CT-MGT-12 |
| INV-MGT-13 | No secret value appears in any response, list, discovery document, schema default, preview, option, diff, audit record, error, log, trace or cache; generated API secrets are shown once | [ARCH] (ADMIN §3 L97; ADMIN §8 L254; PCFG §5 L107; ADMIN §9.2 L284) | CT-MGT-13 |
| INV-MGT-14 | Lifecycle/status fields are not writable through PATCH; transitions use explicit actions; server-owned fields cannot be mass-assigned | [ARCH] (ADMIN §4 L134; ADMIN §3 L98) | CT-MGT-14 |
| INV-MGT-15 | Upload completion means verified staging only; a partial or unverified artifact is never executable; no upload installs or activates anything | [ARCH] (ADMIN §5.2 L200-L202; DIST §4 L117; MKT §9 L296) | CT-MGT-15 |
| INV-MGT-16 | Core artifacts are never installed through `/plugin-installations`, and plugin artifacts never through `/v1/system/upgrades` | [ARCH] (ADMIN §1.1 L30; PDE §2 L27; PDE §8 L167) | CT-MGT-16 |
| INV-MGT-17 | A core upgrade can be cancelled only before the `installing` boundary (SEAM-19 `CoreUpgradeState`); after restart it completes or fails by comparing the actual loaded digest, never by assuming success from upload or lost connection | [ARCH] (ADMIN §1.1 L38; DIST §2.2 L71) | CT-MGT-17 |
| INV-MGT-18 | Disable, revoke, remove and drain/cancel never depend on plugin callbacks, valid stored configuration, a healthy worker or a present release | [ARCH] (PCFG §3 L79; ADMIN §5.1 L192; MKT §9 L324; CPD §4 L169) | CT-MGT-18 |
| INV-MGT-19 | Numeric configuration is validated with exact arithmetic on the original token; no floating-point remainder, rounding or string/number union | [ARCH] (PCFG §2 L44-L50; MKT §9 L314) | CT-MGT-19 |
| INV-MGT-20 | A configuration PATCH preserves omitted and inaccessible fields, distinguishes `null`, `unset` and absence, and rejects duplicate, overlapping, protected or out-of-schema paths | [ARCH] (PCFG §4 L87; ADMIN §5.1 L188) | CT-MGT-20 |
| INV-MGT-21 | Every plugin/provider change response carries the warning text byte-identical to MVP §20 L1456, with no confirmation step and no historical compatibility check | [ARCH] (MVP §20 L1452-L1458; ADMIN §5 L180) | CT-MGT-21 |
| INV-MGT-22 | A missing selected provider fails the dependent operation with kind `plugin_missing` (`EXT_PROVIDER_MISSING`); it never silently becomes `none` | [ARCH] (ADMIN §5 L180; MVP §15 L1027) | CT-MGT-22 |
| INV-MGT-23 | Development mode changes only through `POST /local/v1/development/enable` or `/disable` from a uid-0 peer on `agent.admin.local` (SEAM-19 §3.21, OD-DEP-13); the verbs do not exist on `agent.mgmt.local`; every remote attempt (HTTPS, channel, `/dev/v1`, config PATCH, plugin setting) is rejected and audited | [ARCH] (ADMIN §9.5 L332; PDE §3 L56; COV §3 L81; PCFG §3 L58) | CT-MGT-23 |
| INV-MGT-24 | Development entry happens only when every precondition passes in one evaluation; refusal leaves customer state, roles and data untouched | [ARCH] (MVP §3 L252; PDE §3 L58; DIST §2.1 L51) | CT-MGT-24 |
| INV-MGT-25 | `development_epoch` (SEAM-19 §3.21) increases on every enable and disable and persists across restart, upgrade, package removal and workspace reset; sessions, uploads, previews, queued commands and grants bound to an older epoch are rejected | [ARCH] (PDE §3 L60; DIST §2.1 L55; ADMIN §5.2 L200; PCFG §7 L201) | CT-MGT-25 |
| INV-MGT-26 | After any development enable, `production_eligible` stays false until verified production artifacts are restored, exposed credentials rotated and a fresh admission result from `nv-stx-verifier` postdates the last disable; the host cannot set it alone | [ARCH] (MVP §3 L256; DIST §2.1 L65; PDE §3 L68; MVP §3 L170) | CT-MGT-26 |
| INV-MGT-27 | Unsigned or development-only artifacts are accepted only while development mode is enabled and are labelled `signature_status=not_required_development`, `provenance_status=unverified`; production policy rejects them | [ARCH] (PDE §3 L62; DIST §2.1 L53; ADMIN §9.5 L344) | CT-MGT-27 |
| INV-MGT-28 | The console channel carries only registry operations that are `channel_delegable` and whose `channel_group` is in the binding's effective set; it never carries local-only, recovery or cluster-authority operations or shell commands | [ARCH] (ADMIN §1.3 L65; DIST §4 L115); [PROPOSED] delegable set | CT-MGT-28 |
| INV-MGT-29 | Revoking or removing a console binding works with the console offline, fences queued commands and refresh, and never removes local recovery access or resets enrollment floors | [ARCH] (ADMIN §1.3 L62, L68, L74; DIST §3 L96) | CT-MGT-29 |
| INV-MGT-30 | Enrollment claims are single-use, expiring and attempt-budgeted; consumed claims and revocation floors survive provider removal and corrupt or missing state | [ARCH] (MVP §18 L1340; CHECK L66; ADMIN §1.1 L36; DIST §2.1 L51) | CT-MGT-30 |
| INV-MGT-31 | The host journal never holds tenant, namespace, bucket, billing, product local-user or customer-object records, or secret values | [ARCH] (ADMIN §1.1 L36; PCFG §1 L15; CPD §1 L41; MKT §16 L712) | CT-MGT-31 |
| INV-MGT-32 | A journal persistence failure fails the mutation explicitly while read-only diagnostics continue; a corrupt journal never turns an enrolled node into an unclaimed one; compaction never drops security-floor records, unexported audit or non-terminal operations | [ARCH] (ADMIN §1.1 L36; MVP §3 L206; MVP §20 L1418) | CT-MGT-32 |
| INV-MGT-33 | `/v1/recovery` requires the independent recovery identity; tenant identities and `node-root` alone cannot use it; it never bypasses retention or fencing, overrides quorum or invents a cluster epoch | [ARCH] (ADMIN §1.1 L34; ADMIN §9.4 L320; MVP §15 L1071; CPD §1 L49) | CT-MGT-33 |
| INV-MGT-34 | Planned or reserved features return `unsupported_feature` and are never advertised as operational in `/v1/capabilities` or the served OpenAPI document | [ARCH] (COV §6 L155; MKT §9 L469; CPD §6 L244; ADMIN §10 L376) | CT-MGT-34 |
| INV-MGT-35 | Every served operation maps to a coverage-manifest feature with tests; every CLI command and console call uses only documented operations | [ARCH] (ADMIN §10 L374; MVP §21 L1576; COV §5 L150) | CT-MGT-35 |
| INV-MGT-36 | Management listeners bind only configured addresses, never wildcard; TLS 0-RTT is disabled; the unenrolled empty core sends no unsolicited traffic | [ARCH] (MVP §3 L185, L200; MVP §12 L868; ADMIN §1.2 L54) | CT-MGT-36 |
| INV-MGT-37 | `nv-stxctl` never accepts recovery secrets or enrollment authorizations as command-line arguments; the rule extends to every secret-valued input | [ARCH] (MVP §10 L678; DIST §3 L90) for recovery secrets and enrollment authorizations; [PROPOSED] extension to every secret | CT-MGT-37 |
| INV-MGT-38 | The same configuration input yields the same authoritative result through form preview, generated SDK, CLI and direct API; parent create/PATCH cannot bypass the engine | [ARCH] (CPD §6 L271-L273; PCFG §3 L77; MKT §9 L322) | CT-MGT-38 |
| INV-MGT-39 | Configuration callbacks are side-effect-free, budgeted and receive only broker-derived scope and declared dependencies; failure returns kind `dependency_unavailable` (`MGT_VALIDATION_UNAVAILABLE`), never an accepted value | [ARCH] (MKT §9 L318; PCFG §4 L91; PCFG §3 L81) | CT-MGT-39 |
| INV-MGT-40 | Committed desired state is never silently reverted; effective state and per-executor status are reported separately; aggregate completion never hides partial failure | [ARCH] (PCFG §4 L95; ADMIN §1.3 L66; DIST §5 L134) | CT-MGT-40 |
| INV-MGT-41 | A single-card development profile reports its limitations and never reports HA | [ARCH] (MVP §3 L232; MVP §11 L762) | CT-MGT-41 |
| INV-MGT-42 | `nv-stx-lb`, `nv-stx-storage` and `nv-stx-kms` open no management HTTP listener; the HAProxy readiness endpoint carries no management data and no S3 object data | [PROPOSED]; basis [ARCH] (COV §2 L69; MVP §12 L858) | CT-MGT-42 |
| INV-MGT-43 | No KMS or key route returns secret key bytes, unrestricted HSM handles or root material | [ARCH] (MVP §15 L1075; ADMIN §4 L150; COV §9 L223) | CT-MGT-43 |
| INV-MGT-44 | Footprint fields keep measured values, unavailable counters and proposed targets distinct | [ARCH] (ADMIN §1.2 L52; COV §3 L85) | CT-MGT-44 |
| INV-MGT-45 | Current authority and limits are rechecked when a queued action or job executes, not only at submission | [ARCH] (MKT §9 L302; ADMIN §2 L89) | CT-MGT-45 |
| INV-MGT-46 | Management credentials never act as S3 or object-read credentials, raw database or device grants | [ARCH] (ADMIN §2 L87; MVP §15 L1045; ADMIN §3.1 L128) | CT-MGT-46 |
| INV-MGT-47 | No management route, CLI command, administrator role, local `node-root` action or `/v1/recovery` operation removes active COMPLIANCE protection, changes its mode, shortens retention or deletes a protected version; every destructive management path checks current protection through the SEAM-06 protocol | [ARCH] (MVP §7 L545, L550, L554; MVP §15 L1071; ADMIN §3 L106) | CT-MGT-54 |
| INV-MGT-48 | Namespace isolation cannot be disabled by any management setting; management queries return only authorized resources in the selected namespace; namespace deletion, key revocation and logical mutations never change another namespace | [ARCH] (MVP §6 L413, L450; MVP §18 L1297-L1300) | CT-MGT-55 |
| INV-MGT-49 | Package upload, registration, distribution and installation never activate a bucket binding or widen authority; `automatic_bucket_activation` is always `false` | [ARCH] (MVP §1 L24; MVP §15 L1035, L1053; MKT §9 L291, L296, L357) | CT-MGT-56 |
| INV-MGT-50 | Disabling a binding commits a new generation, stops new dispatch and requires an explicit `drain` or `cancel` choice; it never erases retained output, audit, findings, quarantine state or Object Lock | [ARCH] (MVP §20 L1511; MKT §4 L161, L165; MKT §9 L384) | CT-MGT-57 |
| INV-MGT-51 | A system revocation fences every descendant tenant installation and bucket binding; a child cannot re-enable a revoked parent; re-admission needs an explicit new generation by a higher authority | [ARCH] (ADMIN §5 L172; MVP §15 L1053) | CT-MGT-58 |
| INV-MGT-52 | An installed but unselected optional transform or data-KMS service never makes readiness unhealthy; installed providers are shown separately from active bucket pipelines with explicit `none` and actual encryption coverage | [ARCH] (MVP §15 L1027; COV §3 L75; MKT §9 L418) | CT-MGT-59 |
| INV-MGT-53 | Admission and attestation views keep hardware-measured evidence, administrator-authorized software/configuration and runtime observations as separate claim types, and the CLI shows device evidence, software authorization and service identity separately | [ARCH] (MVP §3 L262, L280; MVP §15 L1073) | CT-MGT-60 |
| INV-MGT-54 | A restore through management re-applies saved bindings and jobs only under current revocation floors and a conservative protective hold when protection is uncertain; missing or incompatible implementations are reported explicitly | [ARCH] (MVP §14 L1013; MVP §18 L1331) | CT-MGT-61 |
| INV-MGT-55 | Plugin/provider management never exposes root keys, device handles or a bucket-level off switch for required services; required backup cannot be disabled by a bucket owner | [ARCH] (MVP §15 L1079; MVP §14 L999; CPD §1 L53) | CT-MGT-62 |
| INV-MGT-56 | (0.16) A secret-bearing route (§3.10.5) never writes a session token, a claim secret or a digest of a secret input at rest. Its `0x0042` result is `{http_status, resource_id}` only, its `body_digest` is computed with the secret input members (the claim's `password`) removed, a replay checks the supplied password against the account's `LocalAccountVerifier` and conflicts (409) on a mismatch, its `0x0040` carries neither, and a replay answers the status with the `secret_not_replayed` warning and no secret field | [PROPOSED]; basis [ARCH] secrets returned once (ADMIN §3 L97; ADMIN §1.1 L36) | CT-MGT-78 |
| INV-MGT-57 | (0.16) `agent.mgmt.local` reads bounded HTTP/1.1 only (§3.10.5): a `Content-Length` body of at most 16 KiB, a head of at most 64 KiB, no `Transfer-Encoding` or `Expect`, one request per connection, a 10 s deadline, and at most 16 concurrent connections, of which a non-root uid holds at most 4 and non-root peers together at most 15. Anything else is refused before any handler runs, with no allocation above the caps | [PROPOSED] (nv-stx ruling P1, 4 November 2026) | CT-MGT-76 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Seam version | `nv-stx-mgmt-api::SEAM_VERSION` equals this document's version; a change to any §3 contract bumps it | [PROPOSED] (brief §4) |
| HTTP API | All routes under `/v1`; additive changes only within `v1` (new operations, new optional response fields, new error codes, new enum values documented as open). A breaking change creates `/v2` operations served alongside `/v1` for at least one release stage | [ARCH] versioned API (ADMIN §1 L11); [PROPOSED] policy |
| Management API ABI | `nv-stx-mgmt-api::MGMT_API_ABI` (`"1.0"`) is the agent's installed `mgmt_api` ABI: the `major.minor` that SEAM-19 §3.14 manifest `abi.mgmt_api` is compared against at §3.15 step 6. The agent serves `api_versions` `"v1"` with it. It is separate from `SEAM_VERSION`, so a document bump never changes which artifacts a node admits | [PROPOSED] (XO ruling, WP-D0-07 S1.7 PR-1) |
| Request schemas | Writable fields are whitelisted; unknown request fields → `validation_failed` | [ARCH] whitelist (ADMIN §3 L98) |
| Response schemas | Clients ignore unknown response fields and treat unknown error codes by HTTP status class | [PROPOSED] |
| Operation names, error codes, feature IDs | Append-only; never reused with another meaning; retired entries stay listed as `retired` | [PROPOSED] (brief §3 append-only rule) |
| Route registry | `registry_version` (u16) increments on any row change; `/v1/capabilities` publishes it; cursors carry it | [PROPOSED] |
| PCFG descriptor | `descriptor_version` and `required_features`; registration rejects unknown required features; clients discover supported versions through `/v1/capabilities` | [ARCH] (PCFG §2 L23) |
| Host journal | Framing, record-type numbering and unknown-critical handling are SEAM-19 §3.20 (an unknown critical type makes the journal `ReadOnly`); MGT payloads carry `payload_version` and add fields only as optional integer keys; a core upgrade that introduces new critical record types records the new journal format in its `CoreUpgrade` record (`0x8041`) and never claims rollback compatibility | [PROPOSED]; no rollback promise [ARCH] (DIST §5 L140) |
| Dispatch and supervisor protocols | Dispatch: `nvpv/1` `HELLO`/`HELLO_ACK` negotiates family versions and limits (SEAM-16 §3.19.5); a provider with no common `nv-stx.mgmt-handler` version is not routed to. On the SCC, a role service offers its statically linked handlers as `HelloAck.capabilities` entries `mgmt-handler.v1:<role>`, and the agent routes a `ProviderRole` only to a local role session that offered a common version (§3.2.1). Supervisor channel: `Hello.protocol` major must match (§3.21.1; SEAM-19 §3.7 refuses to manage the role, `DEP_SUPERVISOR_INCOMPATIBLE`); a role with no common version is not reported ready | [PROPOSED] |
| `/dev/v1` | Frozen in M0 and published for CLI/MCP/generated clients; PDK tools discover card capabilities and report `NOT_AVAILABLE` instead of inventing requests | [ARCH] (PDE §4 L78; DIST §3 L94) |
| CLI and host skew | `nv-stxctl` reads `/v1/capabilities.registry_version`; a command whose operation the host lacks exits 9 (SEAM-20 §3.26) with kind `unsupported_feature` | [PROPOSED] |
| Coverage manifest | `manifest_version`; one instance per release | [PROPOSED] |
| Plugin changes | No compatibility layer between old and new plugin configuration; warning only | [ARCH] (MVP §20 L1452-L1458) |

## 6 Failure semantics

### 6.1 Error mapping and retries

Management errors are SEAM-20 problem documents (§3.8): clients classify by the `ErrorKind` in `code` and follow
`retry.class` (SEAM-20 §3.10-§3.12). [PROPOSED] Client retry rules (SDK and `nv-stxctl`):

| Situation | Client behaviour |
|---|---|
| `GET` failure with 5xx or transport error | Retry with exponential backoff (base 200 ms, factor 2, cap 10 s, full jitter), at most 5 attempts |
| Mutation with an `Idempotency-Key` and transport failure or 5xx | Retry with the same key and identical body; a stored outcome returns with `Idempotent-Replayed: true` |
| Mutation without a key (only `PATCH` with `If-Match`) | Re-read the resource; reapply only if the revision is unchanged |
| `429`, `503` with `Retry-After` | Wait at least `Retry-After` |
| Operation in `awaiting_reconciliation` or lost response for a non-idempotent action | Never reissue; read the operation and the resource [ARCH] (PCFG §7 L199) |
| Kinds `revision_conflict`, `idempotency_conflict`, `fenced` (for example `DEP_MODE_EPOCH_STALE`) | No automatic retry |

### 6.2 Host persistence and budget exhaustion

[ARCH] If the host cannot safely persist a mutation or its audit record it rejects the mutation and keeps
read-only diagnosis; exhausted state/reserves make affected mutations fail explicitly; reserve capacity for
diagnosis and recovery (ADMIN §1.1 L36; MVP §3 L204-L206). [PROPOSED] Failures map to kind `resource_exhausted`
with `detail_code` `MGT_LOCAL_PERSIST_FAILED` (refused before the first write: SEAM-19 journal state `ReadOnly`,
state budget full; (0.15) a failed `write()` or `fdatasync()` is SEAM-20 `ERR_OUTCOME_UNKNOWN`, §3.6) or
`TEL_AUDIT_RESERVE_FULL` (audit reserve tier reached, SEAM-18 §3.9); recovery, local-only and teardown batches
use the reserve (SEAM-19 §3.20) so an operator can always remove a broken provider or reduce state.

### 6.3 Audit reserve

[ARCH] An explicit behaviour is required when the audit reserve fills, for example rejecting audited mutations
while preserving permitted reads and administrator recovery access (MVP §16 L1195). [PROPOSED] Node authority:
exactly that (§3.13.4, tiers per SEAM-18 §3.9); cluster authority: SEAM-18 defines the spool and CP-023 returns
kind `resource_exhausted` (`TEL_AUDIT_RESERVE_FULL`) for audited mutations when TEL reports the reserve full
(OD-MGT-09).

### 6.4 Provider and dependency failures

| Failure | Result | Tag |
|---|---|---|
| Product handler absent (never installed) | `feature_not_installed` | [ARCH] (ADMIN §1.1 L42) |
| Handler installed but crashed, timed out or fail-stopped | `provider_unavailable`; in-flight idempotent requests can be retried; the host keeps serving built-in routes | [ARCH] (ADMIN §1.1 L44) |
| Handler running but CP-019 cluster authority unreachable | `authority_unavailable`; metadata quorum lost behind a configured function: `dependency_unavailable` with `detail_code = MD_QUORUM_UNAVAILABLE` (SEAM-20 OD-ERR-18) | [ARCH] (ADMIN §3 L102; ADMIN §1.1 L42; COV §3 L91) |
| Dynamic option or semantic validator unavailable | kind `dependency_unavailable` (`MGT_VALIDATION_UNAVAILABLE`); static descriptor inspection and teardown still work | [ARCH] (ADMIN §1.1 L40; PCFG §3 L79) |
| Optional adapter (NVIDIA integration) failed | Host management keeps working; data readiness reports the failed owner honestly | [ARCH] (ADMIN §9.7 L368; NVI §3 L138) |
| External identity provider down | That mechanism fails with an explicit error; local node login still works; no fallback to a same-named local account | [ARCH] (ADMIN §3.1 L118, L126) |

### 6.5 Restart and crash recovery

[ARCH] Restart recovery uses stable IDs and actual loaded digests; uploads resume by digest and offset;
interrupted operations reconcile; development mode is durable (ADMIN §1.1 L38; MVP §15 L1033; PDE §3 L60).
[PROPOSED] On start the host: (1) replays the journal (SEAM-19 §3.20; §3.13.5); (2) moves every non-terminal
operation to `AwaitingReconciliation`; (3) re-verifies `Verified` upload sessions' staged files by digest and marks
missing ones `Failed`; (4) moves any `CoreUpgrade` (`0x8041`) past `installing` to `committing` and then
`completed`, `activation_uncertain` or `failed_after_boundary` by digest comparison (SEAM-19 §3.18); (5) connects to
each installed role's supervisor socket and waits for a `HelloAck` carrying the current launch's `instance_token` and
for `Readiness` before reporting the role ready; (6) reopens the console channel only if a binding is active and the channel is enabled. Steps 1-4 complete before management readiness is reported.

### 6.6 Console channel loss

[ARCH] Console disconnection pauses new distribution work and preserves durable per-card status; disconnect
fences expired commands and allows idempotent reconciliation; it never grants indefinite offline management
authority; admitted workloads continue under their existing leases (ADMIN §1.3 L74; DIST §4 L123). Pausing or
crashing the core may drop the channel; the console reports disconnected/stale (ADMIN §9.5 L340). [PROPOSED] A
channel request whose `expires_at` passed while disconnected is rejected by the card on reconnect; the console
re-reads the operation before deciding.

### 6.7 Partial failure

[ARCH] Aggregate completion cannot conceal partial failure; cluster-wide availability is never advertised from
one node (ADMIN §1.3 L66; DIST §5 L134). [PROPOSED] Cluster-authority operations that touch several nodes report
`executors[]` with per-node state and a terminal state of `failed` if any required executor failed, with the
successful subset listed.

### 6.8 Clock problems

The fsp01 card's clock is more than a year behind after reboot until set from the host (brief §6).
[PROPOSED] Session, claim, upload and cursor expiry on the card use the SEAM-06 time source; when SEAM-06 reports
the time as untrusted, the host refuses to issue new claims or long-lived credentials (`dependency_unavailable`,
detail `time_untrusted`) but keeps local login with access-token lifetimes measured on the monotonic clock.
Development evidence records the time-quality flag.

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Authority comes from the endpoint and the authenticated session; administrative scope never follows an unverified route or header; the actor is derived from authenticated identity, the complete parent chain is validated and authority is rechecked at commit | [ARCH] (MVP §15 L1045; ADMIN §2 L85) |
| Node and console endpoints are distinct authorities; equal prefixes do not make records or grants interchangeable | [ARCH] (ADMIN §1.3 L68; DIST §6 L147) |
| Management credentials are not object-read credentials or raw database/device grants; super administrators cannot bypass Object Lock, widen plugin capability beyond admitted permissions, invent shared namespace references or expose non-exportable keys | [ARCH] (ADMIN §2 L87; MVP §15 L1045) |
| Namespace clients and administrators never receive raw database, block-device or cross-namespace management access; catalog access never provides tenant-visible namespace enumeration | [ARCH] (MVP §6 L424; ADMIN §9.3 L300) |
| Global inventory only for granted system administrators; tenant callers cannot enumerate other tenants | [ARCH] (ADMIN §3 L99) |
| Reject self-escalation, unknown role fields, forged ownership, cross-tenant nested IDs and capability increases above parent policy | [ARCH] (ADMIN §2 L91) |
| Pre-authentication budgets bound handshakes, login attempts and claim consumption; error messages never reveal user existence | [ARCH] (MVP §3 L185; ADMIN §3.1 L126; CHECK L66) |
| Pinned TLS identity for unenrolled nodes; no insecure TLS bypass in the normal registration route | [ARCH] (ADMIN §1.1 L25; DIST §3 L83) |
| Local node passwords and recovery secrets never leave the card or reach the console | [ARCH] (MVP §15 L1023; ADMIN §1.3 L58) |
| Package code cannot inject JavaScript or HTML into the console origin; forms render from declarative metadata with trusted components | [ARCH] (MKT §9 L304, L322; PCFG §5 L111) |
| Schemas and descriptions are untrusted input after signature verification; bounded patterns and references; no runtime URL fetching | [ARCH] (PCFG §5 L111) |
| Tenant templates are scope-neutral and cannot carry namespace-owned secret or resource handles to another namespace | [ARCH] (PCFG §5 L103; MKT §9 L320) |
| Private scoped responses never use a shared cache; cache keys bind scope, authorization generation and digests | [ARCH] (PCFG §3 L83) |
| No generic REST raw pointer, MR, rkey, device or database authority; no vendor-command proxy | [ARCH] (MKT §9 L336; ADMIN §9.3 L307) |
| `agent.mgmt.local` is `nvstx-agent:nvstx-admin` 0660 and group membership authenticates nothing (local login or a uid-0 peer as `node-root` does); `agent.admin.local` accepts only uid 0 and only development enable/disable; `agent.recovery.local` accepts only a recovery session; `node-root` is node authority only and audited with login identity | [PROPOSED] (SEAM-19 §3.9, §3.21; SEAM-12 0x0002, 0x0006, 0x0003) |
| Development captures may contain disposable test secrets; they are access-controlled artifacts with disclosed classification and never uploaded externally by default | [ARCH] (ADMIN §9.5 L338; PDE §5 L123) |
| No resident debug relay, second listener or public debugger port | [ARCH] (ADMIN §9.5 L340; DIST §2.1 L61) |
| Card-local development mode cannot satisfy a confidential profile; owner key release and production admission reject it | [ARCH] (CONF §15.1 L621) |
| Future confidential profile: shared administration APIs enforce infrastructure versus owner separation, including against platform super administrators | [ARCH] (CONF §5.6 L243; CONF §15.1 L617) |
| Break-glass is an audited recovery capability, not a retention bypass or unlogged root API | [ARCH] (ADMIN §3 L106; MVP §15 L1071) |
| Every development request and grant binds node identity, console binding, principal, mode epoch, target build and expiry | [ARCH] (ADMIN §9.5 L336) |

What must never cross this seam: secret values (any direction), customer object payloads, raw database
transactions, device handles or rkeys, shell commands over the channel, tenant data into the host journal, node
credentials to the console, cluster authority derived from node state.

## 8 Performance and resource budgets

| Budget | Value | Tag |
|---|---|---|
| Installed core runtime (agent + CLI + libraries) | ≤ 64 MiB uncompressed incremental | [ARCH] proposed target (MVP §3 L195) |
| Enabled-empty memory | ≤ 64 MiB RSS, ≤ 128 MiB cgroup charge | [ARCH] proposed target (MVP §3 L196) |
| Core-owned mutable state | ≤ 16 MiB | [ARCH] proposed target (MVP §3 L197) |
| Idle CPU | ≤ 0.1% of one Arm core over 30 min | [ARCH] proposed target (MVP §3 L198) |
| Idle wakeups / writes | ≤ 1/s average; ≤ 1 MiB/day core-attributable writes | [ARCH] proposed target (MVP §3 L199) |
| Startup to secure local management readiness | ≤ 3 s | [ARCH] proposed target (MVP §3 L201) |
| Event-driven operation | No busy loops, periodic full scans or warm worker pools for absent plugins; lazy API/schema materialization | [ARCH] (MVP §3 L187) |
| No per-request schema overhead; no per-plugin web server | Compiled schemas cached by digest; workers receive configuration pinned to a generation | [ARCH] (MVP §23 L1716; MVP §15 L1061) |
| Management work under S3 load | Separate bounded management queues; quorum, audit, repair and recovery progress retained | [ARCH] (ADMIN §8 L256) |
| Discovery `GET` latency on an idle card | p99 ≤ 50 ms | [PROPOSED] |
| Node `PATCH .../config` without callbacks | p99 ≤ 200 ms including `fdatasync` | [PROPOSED]; measured in DEV-0 on fsp01 boot NVMe |
| Product dispatch overhead (host side) | ≤ 5 ms p99 added to handler time | [PROPOSED] |
| Upload throughput | Bounded by staging disk and TLS; verification streams, never buffers whole artifacts | [ARCH] stream verification (MVP §3 L204) |
| Callback budgets | §3.16.7 | [PROPOSED] |

All proposed numbers are acceptance criteria to be measured on the real card, not achieved results [ARCH]
framing (MVP §1).

## 9 Stage applicability

Stage definitions follow MVP §21 (L1558-L1584) and PDE §7 (L143-L151). The development card is the single fsp01
BF3 B3220 (brief §6): one card, DPU mode, Secure Boot on, no time sync after reboot, no gdb/lldb installed, data
disk exported from the host over NVMe-oF (development-only, not qualification storage).

| Stage | Frozen | Built | Qualified / evidence | Provable on the single fsp01 BF3 | Needs more hardware |
|---|---|---|---|---|---|
| **M0** | Route registry v1 and OpenAPI v1 for the zero-plugin host; card-side enrollment/console-binding contract with SEAM-23 (console enrollment contract freeze [ARCH] MVP §21 L1566); action/resource matrix and API schemas [ARCH] (ADMIN §8 L245); PCFG descriptor profile, keywords, formats, numeric representations, field actions, callback limits, route/error schemas [ARCH] (PCFG §7 L203); `/dev/v1` extension schemas [ARCH] (PDE §4 L78); journal payload schemas (`host-journal-mgt.v1.cddl`, framing SEAM-19); `MGT_*` error fragment (`mgt.v1.toml`); coverage-manifest format and register [ARCH] (COV §2 L66); qualification-manifest evidence format [ARCH] (COV §2 L34); role/limit/API schemas and CP-023 ledger/rating identities (with SEAM-25) [ARCH] (CPD §6 L248) | Zero-plugin host proof: listeners, node claim, local login, discovery/readiness, journal, upload/verify/install of a signed package, static PCFG [ARCH] (CPD §6 L248; COV §2 L56; PCFG §7 L203). The host is built by DEV-0 and proven by M0 on the DEV-0 increment (WP-D0-12 run records, consumed by WP-M0-20 task 1), so the M0 exit may rely on that increment: operator decision, 31 October 2026 (D17) | Golden fixtures for cursors, problem documents, warning text, exact numbers, journal payloads; first measurement of absent/dormant/enabled-empty footprint method; build order: zero-plugin host, authenticated API and package install/restart loop before any storage slice [ARCH] (MVP §20 L1530; CPD §5 L187) | All of the zero-plugin proof; footprint method on BF3, with the card's resident kubelet, OVS, DMS and XLIO load (≈2.0 GB baseline RAM, brief §6) reported as declared platform baseline, not hidden (MVP §3 L214); startup-time measurement; the BF3 is not a qualified OS image for nv-stx yet, so results are feasibility evidence (MVP §3 L181) | BF4 SKU for the BF4 half of the footprint and enrollment feasibility [ARCH] (MVP §21 L1570) |
| **DEV-0** | - | Actual core on a physical card with zero plugins; management verified; local development enable; PDK registration over the actual channel; unsigned plugin transferred through the package API and rejected outside the mode; CP-014/019/021/013/018/023 slices installed through the same API; first cluster endpoint with the CP-023 slice; restart recovery of journal and operations; instrumentation from the empty host [ARCH] (MVP §21 L1560; PDE §7 L145) | CT-MGT-01..07, 15-16, 23-25, 27, 31-32, 69 on the real card with the five-outcome taxonomy; CT-MGT-26 only its local half (the flag cannot be cleared locally), since a real `nv-stx-verifier` admission is DEV-4; CT-MGT-07's failpoint is compiled into a development test build and armed locally because the `D/faults` API arrives in DEV-1 | Yes for the management foundation (PDE §8 L161 needs no TiKV, data disk or CP provider); the CP-014/019 slices run on `/mnt/kingston1tb`, the fsp01 host's NVMe exported over NVMe-oF/RDMA, which does not meet MVP §1 constraint 3, so storage-backed results are development-only and labelled `data_disk_host_exported_nvmeof_not_qualified`; single-member TiKV/PD only; clock set from host before runs | A card that owns its data disk for qualifying storage-backed results; BF4 parity later |
| **DEV-1** | - | `/dev/v1` sessions, deployments, runs, causal inspection, faults, bundles; `nv-stxctl`, `nv-stx-plugin` and `pdk-mcp`; unsigned core debug upgrade through `/v1/system/upgrades`; SSH/OS recovery and reconciliation; Claude Code `/nv-dev-*` report `NOT_AVAILABLE` truthfully [ARCH] (MVP §21 L1561; PDE §7 L146; PDE §4 L97) | CT-MGT-17, 25, 28, 39, 47-50 real-card | Yes | None |
| **DEV-2** | - | CP-007/CP-008 configured through PCFG (enum, bounds, increments, scoped choices) and bound through bucket bindings at cluster authority; agent build-deploy-diagnose-fix loop through published tooling [ARCH] (MVP §21 L1562; PDE §7 L147; CPD §3 L133) | CT-MGT-18-22, 38, 56-59 real-card; CT-MGT-60 golden fixtures; repeatable evidence bundle | Yes | None |
| **DEV-3** | Contract changes rerun real consumers [ARCH] (MVP §21 L1563) | Management surfaces of remaining providers at their M1/M2 scope (backup, billing, telemetry, keys where KMS is used, identity providers) | Route-family conformance per §3.20 row; CT-MGT-54, 55, 61, 62 real-card; CT-MGT-68 single-card half with a development KMS | Yes for single-card behaviour; a colocated development KMS process is allowed [ARCH] (MVP §3 L224) but never qualifies as a dedicated key boundary (MVP §3 L236) | Dedicated KMS production topology (normally three KMS cards) for KMS administration claims [ARCH] (MVP §3 L228) |
| **DEV-4** | - | Cluster endpoint served by several agents; per-node rollout status; console fanout with partial failure; HAProxy readiness integration; CP-023 dispatch failover; production re-entry after development disable with fresh verifier admission [ARCH] (MVP §21 L1564; PDE §7 L149) | CT-MGT-40, 42, 51-53 multi-card | No | At least 3-4 cards, HAProxy tier, verifier deployment, fabric |
| **M1** | API frozen for M1 features; ADMIN's proposed routes become the frozen M1 OpenAPI (ADMIN §1 L13); full administrative API and CLI in M1, extended capability qualification through M2/M3, graphical console later (ADMIN front-matter L7); PCFG acceptance items 1-7 (PCFG §7 L207-L213) | Full OpenAPI/CLI administration and coverage manifest for every M1 feature, independent minimal recovery API, super/tenant/bucket role hierarchy, hierarchical limits, complete plugin inventories/lifecycle, CP-023 basic billing [ARCH] (MVP §21 L1571); headless console registry/distribution and card registration/receive/verify APIs [ARCH] (MVP §21 L1566); PCFG APIs, CLI, rollout events and local preview [ARCH] (PCFG §7 L203); DEV-1/DEV-2 tooling evidence [ARCH] (MVP §21 L1566) | ADMIN §8 evidence 1-10 [ARCH] (ADMIN §8 L249-L259); MVP §18 items 35-44 [ARCH] (MVP §18 L1344-L1362); all CT-MGT at their level | Zero-plugin host, PCFG, development loop, recovery API and BF3 footprint; single-node administration of tenants/buckets only as development evidence (host-exported data disk, one failure domain, no HA claim, MVP §11 L762) | BF4 single-node and 3-4-node BF4 replicated profile with separate/combined roles and HAProxy ingress [ARCH] (MVP §21 L1571); a dedicated KMS fleet; a separate host or card for the headless `nv-stx-console`; a deployed `nv-stx-verifier` for production re-entry |
| **M2** | Additive `/v1` operations for M2 features | Management surfaces for EC protection policies, full Windows ACL routes, continuous backup/PITR, `pqc-authenticated-kms` profile administration, advanced maintenance, quarantine/composition [ARCH] (MVP §21 L1572) | Route-family conformance for each M2 feature; coverage manifest moves them to `qualified` only with evidence | Single-card parts only | Multi-rack EC and KMS interoperability tests |
| **M3** | - | Rolling upgrades through cluster `S/upgrades`, signed offline updates, operator-supplied plugin restore through `/v1/recovery`, 8-64-node administration [ARCH] (MVP §21 L1573) | Footprint qualification on each BF3/BF4 platform (MVP §18 L1358); management under foreground S3 load (ADMIN §8 L256); compatibility manifest and runbooks | BF3 footprint results reported separately (MVP §21 L1573) | 8-64-node clusters, BF4 production profiles |

## 10 Conformance tests

Levels: unit, golden-fixture, real-card, multi-card (brief §5). Real-card tests run through `D/runs` on a
registered card with health gates before and after [ARCH] (MVP §18 L1280-L1289); unit or VM results never
satisfy them [ARCH] (PCFG §7 L201).

| ID | What | Level |
|---|---|---|
| CT-MGT-01 | Boot the real ARM64 core with an empty plugin directory and no TiKV/data disk/KMS/RDMA/marketplace; every `Builtin` route answers; `installed_count = 0`; no dummy provider | real-card |
| CT-MGT-02 | Empty host: readiness `management.ready = true`, `data.ready = false`; HAProxy readiness endpoint absent or not ready; no restart loop over 30 min | real-card |
| CT-MGT-03 | Each case is audited:<br>- a node token on the cluster listener, or a cluster token on the node listener, is kind `unauthenticated` (`AUZ_TOKEN_INVALID`), the same answer as for an unknown token (0.16);<br>- a cluster-only route on the node listener is kind `misdirected` (`MGT_AUTHORITY_MISMATCH`);<br>- a forged authority header changes nothing;<br>- `node-root` against a cluster route is `permission_denied`. | real-card |
| CT-MGT-04 | Remove CP-023 and stop CP-019 after configuration: tenant routes return `feature_not_installed`/`authority_unavailable`, never an empty list or a journal write; node routes keep working | real-card |
| CT-MGT-05 | A package manifest declaring an unregistered route or a reserved prefix is rejected at admission; an authentication provider cannot override `/v1/auth/*` | unit + real-card |
| CT-MGT-06 | Kill the CP-023 process during a request: that request fails `provider_unavailable`, discovery and package routes keep answering, idempotent retry after restart returns the stored outcome | real-card |
| CT-MGT-07 | Inject `mgt.journal.after_append_before_fsync` and `mgt.journal.after_persist_before_reply` crashes: no acknowledged mutation is lost; an unacknowledged one is either absent or present with its audit record, never one without the other | real-card |
| CT-MGT-08 | Display-name reuse and renamed resources never grant access; foreign IDs in bodies, filters and destinations rejected | unit + real-card |
| CT-MGT-09 | Cross-tenant IDs at every nested level, cursor replay across principals/filters/scopes, error and count leaks: all kind `not_found` or `invalid_argument` (`MGT_INVALID_CURSOR`) with identical shape | golden-fixture + multi-tenant real-card |
| CT-MGT-10 | Same key + body replays with `Idempotent-Replayed: true`; same key + different body kind `idempotency_conflict` (`ERR_IDEMPOTENCY_KEY_REUSED`); concurrent duplicates: exactly one executes and the other replays its result; keys shorter than 16 bytes rejected | unit + real-card |
| CT-MGT-11 | Missing `If-Match` → 428; stale → 412; concurrent PATCH race leaves exactly one winner | unit + real-card |
| CT-MGT-12 | Every mutating operation in the registry produces a SEAM-18 audit envelope carrying the §3.23 values (raw idempotency key absent, `idempotency_digest` present); rejected escalation audited | real-card |
| CT-MGT-13 | Secret-bearing fixtures: scan every response, diff, audit record, log line, trace and error for secret bytes; none found | real-card |
| CT-MGT-14 | PATCH attempts on status, owner, usage and effective-permission fields rejected | unit |
| CT-MGT-15 | Interrupted upload resumes by offset; conflicting chunk rejected; tampered digest/signature/layout/target rejected; completion never installs | real-card |
| CT-MGT-16 | Core artifact submitted to `/plugin-installations` and plugin artifact to `/v1/system/upgrades` both rejected | real-card |
| CT-MGT-17 | Core upgrade: cancel before and after `installing`; kill the updater mid-installation; states follow SEAM-19 `CoreUpgradeState`; reconcile by loaded digest; console reconnects through the same binding | real-card |
| CT-MGT-18 | Disable/revoke/remove with a missing release, invalid stored config and a crashing callback all succeed | real-card |
| CT-MGT-19 | Exact-number golden cases of §3.16.4 through server, SDK, CLI `--output json` and the local form preview | golden-fixture |
| CT-MGT-20 | PATCH preservation of hidden fields, `null` versus `unset`, duplicate/overlapping paths, protected fields | unit + golden-fixture |
| CT-MGT-21 | Warning text byte-compare against MVP §20 L1456 on every plugin/provider change route; no confirmation prompt in CLI | golden-fixture |
| CT-MGT-22 | Remove a selected provider: dependent operations fail kind `plugin_missing` (`EXT_PROVIDER_MISSING`); nothing becomes `none` | real-card |
| CT-MGT-23 | Development enable/disable attempted over HTTPS, channel, `/dev/v1`, config PATCH and plugin setting: all rejected and audited; the verbs are absent on `agent.mgmt.local` and refused on `agent.admin.local` for a non-root peer; local `sudo nv-stxctl development enable` over `agent.admin.local` succeeds | real-card |
| CT-MGT-24 | Development entry with an active role, a key lease, outstanding registered buffers or customer pool: refused with reasons; state unchanged | real-card |
| CT-MGT-25 | Epoch increments on enable and disable and survives reboot, core upgrade, package removal and workspace reset; stale uploads, previews, queued commands and grants rejected | real-card |
| CT-MGT-26 | After disable, readiness stays production-ineligible; clearing the flag locally does not change it; only a fresh verifier admission after restoration does | real-card (verifier fixture) + multi-card |
| CT-MGT-27 | Unsigned artifact accepted only in development mode with the required labels; rejected in production mode | real-card |
| CT-MGT-28 | Channel requests outside the delegated set, local-only and recovery routes, cluster routes and shell-like payloads rejected; cross-card replay rejected | real-card |
| CT-MGT-29 | Revoke the console binding with the console offline: queued commands fenced, local recovery still usable, floors unchanged | real-card |
| CT-MGT-30 | Claim replay, expiry, attempt-budget exhaustion and renewal; consumed claims survive provider removal and journal corruption | real-card |
| CT-MGT-31 | Lint `host-journal-mgt.v1.cddl` and a populated journal for forbidden record content | unit + real-card |
| CT-MGT-32 | Fill the state budget and the audit reserve: mutations fail explicitly, reads and recovery work, teardown uses the reserve; corrupt a mid-journal frame: SEAM-19 journal state `ReadOnly`, mutations fail `MGT_LOCAL_PERSIST_FAILED`, never unclaimed | real-card |
| CT-MGT-33 | Recovery with quorum and CP-023 absent: status, evidence, bundle import, provider reinstall, resume; tenant identity and `node-root` alone rejected | real-card |
| CT-MGT-34 | Reserved routes (`N/vector-queries` and others) return `unsupported_feature`; absent from the served OpenAPI; `planned` in capabilities | unit + real-card |
| CT-MGT-35 | `xtask coverage-check` passes on the release; seeded drift (undocumented CLI call, unmapped operation, alias) fails | unit |
| CT-MGT-36 | Listener binds only the configured address; 0-RTT refused; packet capture of the unenrolled empty core for 30 min shows no unsolicited traffic | real-card |
| CT-MGT-37 | Secret-looking CLI arguments rejected; fd/TTY paths work | unit |
| CT-MGT-38 | Same configuration input through preview, SDK, CLI, direct API, create and parent PATCH: identical results | golden-fixture + real-card |
| CT-MGT-39 | Over-budget, side-effecting and network-calling callbacks are stopped and yield kind `dependency_unavailable` (`MGT_VALIDATION_UNAVAILABLE`); scope is broker-derived | real-card |
| CT-MGT-40 | Partial rollout across executors reports per-executor state; aggregate shows failure; desired generation not reverted | multi-card |
| CT-MGT-41 | Single-card profile readiness lists the limitation codes and never reports HA | real-card |
| CT-MGT-42 | Port scan of lb/storage/kms processes shows no management listener; HAProxy endpoint returns only readiness | real-card (+ multi-card with HAProxy) |
| CT-MGT-43 | KMS administration routes never return key bytes or HSM handles; unseal shares only via fd/TTY | real-card (development KMS) + multi-card |
| CT-MGT-44 | Footprint fields show measured, unavailable and target values distinctly on BF3 | real-card |
| CT-MGT-45 | Revoke a role between submission and execution of a queued action: execution denied | real-card |
| CT-MGT-46 | A management token presented to S3 or used for object reads is rejected | real-card |
| CT-MGT-47 | `/dev/v1` session pins: wrong card, wrong mode epoch, stale grant, partial upload detected | real-card |
| CT-MGT-48 | Retired (q78); never reused | retired (q78) |
| CT-MGT-49 | Failpoint arming only in development builds and mode; seeded triggers reproduce; disarm on stop/restart | real-card |
| CT-MGT-50 | Pause/crash the core: console reports stale, SSH/OS recovery restarts the discovered unit, reconnect reconciles operations and imports external evidence | real-card |
| CT-MGT-51 | Cluster endpoint served by two agents: failover keeps idempotency and audit; cursors from one agent work on the other | multi-card |
| CT-MGT-52 | Console fanout to several cards with one failure: per-card states correct; no false cluster readiness | multi-card |
| CT-MGT-53 | ADMIN §8 evidence 1 and 3 table-driven role matrix through API and CLI for every published operation | multi-card |
| CT-MGT-54 | With a COMPLIANCE-protected version: attempt delete, retention shortening and mode change through every management route, `nv-stxctl`, `node-root` and `/v1/recovery`; all rejected and audited; a paired permitted operation on an unprotected version succeeds | real-card |
| CT-MGT-55 | Two namespaces in one tenant: list, search, count, job, diagnostics and audit queries from one never reveal the other; deleting one and revoking its keys leaves the other byte-identical in management views | real-card |
| CT-MGT-56 | Upload, register, distribute and install a package with `automatic_bucket_activation: true` (rejected) and `false`; no bucket binding exists afterwards on any bucket; tenant install is exercised separately from bucket activation (MVP §18 L1327) | real-card |
| CT-MGT-57 | Disable a binding with in-flight jobs using `drain` and then `cancel`; missing choice → `validation_failed`; new dispatch stops at the committed generation; retained output and audit records remain | real-card |
| CT-MGT-58 | Revoke a system installation: dependent tenant installations and bucket bindings report the inherited revocation; a tenant re-enable attempt fails; a new admission generation re-enables | real-card |
| CT-MGT-59 | Install compression and encryption providers without selecting them: readiness stays healthy; select one and remove its package: dependent operations fail kind `plugin_missing` | real-card |
| CT-MGT-60 | Admission and attestation responses label every claim with its `claim_class` (`hardware_measured`, `administrator_authorized`, `runtime_observed`); an agent-reported hash is never labelled `hardware_measured` | golden-fixture + real-card (verifier fixture) |
| CT-MGT-61 | Restore a namespace whose backup predates a revocation and a legal hold: revoked bindings stay revoked, the protective hold applies, a missing plugin is reported by name | real-card (BAK slice) |
| CT-MGT-62 | Plugin/provider list/detail/config/status responses scanned for key material and device handles; no bucket-level route can disable required backup | unit + real-card |
| CT-MGT-63 | Upload reservation per SEAM-19 `artifact_kind`: each kind requires its permission action (§3.14.2); a reservation naming the retired kind `debug-tool` (q78) is 501 `ERR_UNSUPPORTED`; a `data-service` artifact referenced by `/plugin-installations` and a `plugin` artifact referenced by `/v1/system/upgrades` are both rejected | real-card |
| CT-MGT-64 | Supervisor channel: each role binds its `supervisor.sock` and the agent connects; a wrong peer uid is rejected in both directions and a `HelloAck` carrying a stale or foreign `instance_token` is refused by the agent; every `service-control.proto` message (base messages, management additions and SEAM-26 platform additions, including `StatusQuery`/`FootprintReport`, `DiagnosticsQuery`/`DiagnosticsResult`, `KmsAdmin`/`KmsAdminResult`, `ProductDispatch`/`ProductDispatchResult`) round-trips as one protobuf message per packet ≤ 64 KiB with no `nvrpc/1` framing; a role answers `Drain {stage: StopAdmissions}` with `DrainProgress {state: Draining}` while it keeps admitted work, and `Drain {stage: Full}` with `DrainProgress {state: Drained}` only once `dma_fenced = true` and `unresolved` is empty; a role holding a live registration at the drain bound reports `Draining` with `dma_fenced = false` and a non-empty `unresolved`, and the agent never counts it as drained; `ProductDispatch`/`ProductDispatchResult` move a 1 MiB `DispatchRequest` and a 4 MiB `DispatchResponse` as ordered parts that each fit one packet, decoded only after `last`; a missing, repeated or out-of-order part, or an over-bound total, fails only that dispatch; a role not advertised as `mgmt-handler.v1:<role>` in `HelloAck.capabilities` is never dispatched to (`provider_unavailable`), and nv-stx-lb never receives `authorization` | real-card |
| CT-MGT-65 | Every problem document from host, CP-023 and the console channel validates against `schemas/errors/problem.v1.schema.json`: `code` is an `ErrorKind`, `detail_code` is registered, no `errors[]`, `hint`, `retry_after_ms` or `missing` member; `Idempotent-Replayed` survives the SEAM-23 header allowlist | golden-fixture + real-card |
| CT-MGT-66 | A channel request whose `x-nv-stx-channel-group` is outside the binding's effective set is rejected; `PATCH .../ceiling` and channel enable/disable are refused over the channel and accepted locally; an expired console credential projects `channel = credential_expired` | real-card |
| CT-MGT-67 | Local sockets: `agent.admin.local` accepts only uid 0 and only development enable/disable; `agent.mgmt.local` serves an `nvstx-admin` member only after local login and has no development enable/disable route; `agent.recovery.local` accepts only a recovery session | real-card |
| CT-MGT-68 | KMS administration: a cluster key route reaches `nv-stx-kms` only as CP-023 → `POST /v1/system/kms/admin-requests` on a KMS card's `agent.mgmt` → SCC `KmsAdmin`; a request without a valid SEAM-14 assertion, or from any identity other than CP-023's provider identity, is rejected; `KMS_NOT_LEADER` is retried at the leader; `kms.client` carries no administration | real-card (development KMS) + multi-card |
| CT-MGT-69 | Node trust route: `PUT /v1/system/trust` without `If-Match` → 428, with a stale revision → 412; a committed change writes record `0x8011` and its audit record in one batch; the same `PUT` over the console channel is refused while `GET` succeeds in group `observe` | real-card |
| CT-MGT-70 | Authenticated health (OD-MGT-27 (b)): an unauthenticated `GET /v1/health` on `agent.mgmt` gets the §3.8 `authentication_required` problem (kind `unauthenticated`, 401) with no pass/fail body, while the same request with a `system.read-only` session gets `{"status":"pass"}`; an expired session is refused like no session | unit + real-card |
| CT-MGT-71 | Core-upgrade plan request JSON (§3.15, 0.9). **PRESERVE:** `UpgradePlanRequest`, `DrainPolicy` and `PlanCheck` round-trip against literal fixtures copied from the §3.15 text. Both `drain` forms and every registered check `name` are accepted. A client accepts an unknown check `name`. **DENY:** each of these is refused: an unknown field in each object, `deadline_s = 0` (field error `drain.deadline_s`), an unknown `mode`, an unknown `result`, a `detail` over 1024 bytes, and a non-`core` `artifact_kind` (`validation_failed`). **Falsification:** accepting `deadline_s = 0`, or dropping `deny_unknown_fields`, fails it | unit |
| CT-MGT-72 | Core-upgrade view (§3.15 view rules, §3.4 flattened `ResourceMeta`). **PRESERVE:** literal views in `planned`, `installing`, `completed` (with `loaded_digest_after_restart`), `failed_before_boundary`, `failed_after_boundary` (each with a problem) and `activation_uncertain` (with its `outcome_unknown` problem) decode, pass the view rules and round-trip byte-identically. An unknown member is ignored on read and not re-emitted. **Collision (§3.4):** with every optional member present, the serialized view holds every `ResourceMeta` member and each of the view's own 11 fields as a distinct key. **DENY:** each rule is refused on its own: wrong `kind`, `id` ≠ `upgrade_id`, `lifecycle_state` ≠ `state`, a wrong `unsafe_boundary_passed`, a non-core request, a `failure` in `planned`, a failed state without `failure`, and an `activation_uncertain` whose problem is not `unknown`, reconciles another operation, or has `effect: unknown` with a `code` other than `outcome_unknown` (an `internal` problem, 0.11). A malformed digest, an unknown `state` and a numeric `revision` are refused at decode. **Falsification:** dropping the `id` or boundary rule fails it | unit |
| CT-MGT-73 | Core-upgrade plan checks (§3.15 plan-check evaluation, 0.12). **Oracle:** the `plan-check-partition` table parsed from this document (exactly six rows, in order) equals the evaluator's table, and steps 1-14 each appear once. **PRESERVE:** a verified core (every step passes, equal generations, `not_required` with no data role running) gives six passes, in order, with no detail; a development acceptance at the request's epoch passes; `required` with data roles running passes. **DENY:** for every step k, k failing with the steps after it not run fails the check holding k with its code, passes every check wholly before k, and fails every later step-backed check as not evaluated; each differing generation is named with both values; a development acceptance at a stale epoch is `DEP_MODE_EPOCH_STALE`; `not_required` with lb, storage or kms running names them; a non-core kind fails `target_identity`; the all-pass predicate refuses an extra, missing, duplicated or reordered check; a detail never exceeds 1024 bytes. **Falsification:** dropping step 9 from `cpu_bsp_abi`, ignoring kms in `drain`, ignoring the epoch, or treating not run as pass fails it | unit |
| CT-MGT-74 | Core-upgrade reconciliation after a restart (§3.15, SEAM-19 §3.18.2 and INV-DEP-63; this test is also SEAM-19's CT-DEP-77). **Oracle:** SEAM-19's `reconcile-table`, applied by the test's own first-match matcher to all 576 input combinations, equals `upgrade::reconcile`. Every resolved path replays through `next`. **DENY:** one or more per row, including an expired gate never completing and an active updater never resolving. **PRESERVE:** the ready path to `committing`, then to `completed`. **Falsification:** reordering R2 after R3, or completing on an expired gate, fails it | unit |
| CT-MGT-75 | The `committing` gate across agent restarts (§3.15, SEAM-19 §3.18.2 and INV-DEP-64; this test is also SEAM-19's CT-DEP-78). **Crash loop:** after process 1 enters `committing` and crashes, every later process (no start), ready or not, reconciles to `activation_uncertain`, never `Defer` and never `completed`. **Boundaries:** ready at elapsed 0 and at exactly the gate gives `Ready`; one millisecond later gives `Expired`; not ready at the gate gives `Pending`; a clock that ran backwards gives `Expired`. A grid equals a second formulation. **PRESERVE:** ready within the gate completes. **Falsification:** no start giving `Pending` or `Ready` fails it | unit |
| CT-MGT-76 | (0.16) Local framing (INV-MGT-57, S4 gate S4-10). Each of these is refused with its §3.10.5 code: an oversize head (64 KiB + 1), an oversize body (16 KiB + 1, declared and actual), a `POST` with no `Content-Length`, `Transfer-Encoding: chunked`, an `Expect: 100-continue` header, a byte after the declared body, and a slow sender past 10 s (closed, nothing rendered). No allocation exceeds the caps. **PRESERVE:** a request at exactly each cap is served | unit |
| CT-MGT-77 | (0.16) Local-only refusal (§3.10.4, S4 gate S4-9). A uid-1000 peer on `agent.mgmt.local` gets 403 `MGT_LOCAL_ONLY_OPERATION` for both claim routes before any handler, hash or journal write. 100 refusals within 60 s give exactly one `mgt.local_only.refused` record, written at the first with `suppressed = 0` and `route` = the path template; the next refusal after the window gives the second record, with `suppressed = 99`; an unmatched path records `unrouted`. Two TCP sources (different `SourceKey`s) fold apart. **Order:** a uid-1000 peer with a malformed request line gets 400 `ERR_MALFORMED_MESSAGE` and with a 64 KiB + 1 head 400 `ERR_LIMIT_EXCEEDED`, while a uid-1000 peer with a well-formed head but no `Idempotency-Key` gets 403 `MGT_LOCAL_ONLY_OPERATION`; a uid-0 request with no `Idempotency-Key` gets 400 `ERR_IDEMPOTENCY_KEY_REQUIRED` and writes nothing. A fifth concurrent connection from one non-root uid is closed at accept, and with 15 non-root connections open (four uids) a sixteenth non-root one is closed while a uid-0 connection is still accepted. With the fold table full (1,024 keys), a refusal from a new TCP source is counted under the overflow key. **PRESERVE:** a uid-0 peer is served. A real-socket half runs as root on the builder, or reports NoData | unit + builder |
| CT-MGT-78 | (0.16) No secret at rest (INV-MGT-56, S4 gate S4-11). After a consume and a claim-info, the journal file's raw bytes contain neither the issued access token, the refresh token, the claim secret nor the `binding_digest` computed with `password` kept in the body. **PRESERVE:** the same scan finds a planted marker written through the same record path and the `binding_digest` computed with `password` removed. A replay with the same `Idempotency-Key` and password answers the recorded status with `secret_not_replayed` and no secret field, and a consume replay omits `session`. **DENY (ADMIN §3 L100):** a replay with the same key and a different password answers 409 `ERR_IDEMPOTENCY_KEY_REUSED`, and the account's verifier is unchanged; a replay after the account's verifier is removed also answers 409 and nothing runs | unit |
| CT-MGT-79 | (0.16) Claim routes (§3.10.5). Consume yields 201, a restricted session at `CredentialGeneration::FIRST` (S4 gate S4-8), and `mgt.session.bootstrap_consumed` in the same batch; a second consume is 404 `AUZ_BOOTSTRAP_CLOSED`. A session-issue failure after the durable consume gives 201 `session: null` with `login_required`. **No attempt budget:** 50 uid-0 consumes with a malformed body or a field that breaks §3.10.5's rules get 400 or 422, never 429, and a following valid consume still yields 201. Claim-info renews: the new secret verifies and the old one does not, with `mgt.claim.renewed`; after a consume it is 404 and writes nothing. Each journal refusal maps per §3.6 (503, 500 with `ReconcileRef::Operation`, or `TEL_AUDIT_RESERVE_FULL`) | unit |

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 WS | Owns crate layering; `nv-stx-mgmt-api` is L1 with feature `client` and `dev`; `nv-stx-agent` links `nv-stx-extension-api` for the `nvpv/1` codec, not `nv-stx-rpc` (OD-MGT-02 resolved); `nv-stx-lb` and `nv-stx-storage` link `nv-stx-mgmt-api` for the SCC types and the `dispatch` bodies of `ProductDispatch` (§3.2.1); services and tools own no seam (SEAM-01 §3.2), so `nv-stx-agent` and `nv-stxctl` list SEAM-17 under `seams-consumed`; codegen and coverage xtasks | `SEAM_VERSION`, evidence `Outcome`, `xtask codegen`, schema directory rules |
| SEAM-02 DM | Identity types, `AuthorityScope`, `ScopedToken` (kinds 2 and 5 are MGT payloads), generations including `ConfigGeneration`, `DevelopmentEpoch`; MGT ID kinds `cb` 0x001A, `nc` 0x001B, `ds` 0x001D, `db` 0x001E; upload sessions use EXT `PackageUploadId` (`pu`, 0x004E); upgrades use `OperationId` (OD-MGT-18); `AuthorityScope::Console` (wire value 3) already in SEAM-02 §3.6 (OD-MGT-12 resolved); `DevelopmentEpoch` is a `NonZeroU64` generation, first value 1, a decimal string in JSON (SEAM-02 §3.8) | `NodeId`, `TenantId`, `OperationId`, `CredentialId`, `ConsoleId`, `DevelopmentEpoch` |
| SEAM-03 MD | Cluster-authority records behind dispatched routes; administrative-domain families `0x0A` Operation and `0x0B` AdminIdempotency (tenant/system mutations) and namespace-domain `0x0B` Idempotency (namespace mutations), one scope per transaction (§3.6, §3.7, OD-MGT-35); `/v1/search` (`SearchQuery.page_size` 1..=1000), `N/objects/resolve`, `S/metadata/*` execution | idempotency binding, operation record |
| SEAM-04 PF | `StorageDiscovery`, pool lifecycle behind node `/storage-discoveries` and `S/storage-pools`; segment/manifest inspection behind `S/storage-pools/{pool_id}/inspections` and `N/storage-inspections`, CLI `storage inspect` (SEAM-04 §3.20) | discovery records |
| SEAM-05 IO | Upload/commit status, dispositions, maintenance and protection status behind §3.20 routes | status projections |
| SEAM-06 LK | Writer-lock, lock-policy and time routes, `N/retention-status` and the `time` CLI group (SEAM-06 §3.15.5); trusted time for expiries (§6.8); OD-LK-16 | `lock_ref`, time quality |
| SEAM-07 S3 | `N/s3-capabilities` body, compatibility manifest publication; S3 readiness reported by MGT | capabilities schema |
| SEAM-08 RPC | OD-RPC-13 resolved here (no lb/storage/kms management listeners; the local supervisor channel is SEAM-19 §3.7); neither product dispatch nor the supervisor channel uses `nvrpc/1` | — |
| SEAM-09 TR | Transport reports behind `S/transport-profiles`, node `/accelerators`; outstanding-buffer counts for development entry | `TransportCapabilityReport` |
| SEAM-10 FFI | Capability reports projected by node `/accelerators`, `S/qualification-manifests` | `CapabilityReport` |
| SEAM-11 TOP | Inventory, tags, membership, roles (`DeploymentRole`, SEAM-11 §3.8, used in `NodeDesiredConfig.roles` and OD-MGT-19) behind `S/nodes`, `S/racks`, `S/membership`; route `POST /v1/system/nodes/{node_id}/inventory-reports` for `NodeInventoryReport` (§3.20); development precondition `no_production_membership` | `TopologyTags`, roles, `NodeInventoryReport` |
| SEAM-12 NET | Listener registry rows used here: `agent.mgmt` 0x0001, `agent.mgmt.local` 0x0002, `agent.recovery.local` 0x0003, `svc.supervisor` 0x0005, `agent.admin.local` 0x0006, `agent.mgmt.cluster` 0x0007 (port 7445), `ext.provider.mgmt.local` 0x0063 (agent session to handlers hosted by a data service, §3.20), `lb.readiness` 0x0012, `console.api` 0x0050; ports, addresses, SNI names; HAProxy readiness encoding; no-wildcard rule; cluster endpoint DNS name plus optional management VIP (OD-NET-13); firewall-expectations document (§3.17 there) served at node `/network-config/firewall-expectations`, CLI `network check`; cluster desired state (E-21, §3.22) and the CP-023 → KMS-card `agent.mgmt` hop (E-23, §3.21.3) are dialled by `nv-stx-provider@cp-023` with its `svc` leaf `plugin-worker/q/cp-023` (SEAM-13 §3.13.1); `NodeNetworkConfig` carried in `NodeDesiredConfig.network` (§3.22); OD-NET-21 option (1a) adopted (OD-MGT-01, OD-MGT-07, OD-MGT-14) | listener names and IDs, `NodeNetworkConfig` |
| SEAM-13 ID | Management key, TLS identity pin, console credential binding, recovery-key algorithms, admission results for production eligibility; `IdentityFloors` journal record `0x8013` holds the identity revocation floors this seam no longer records separately (§3.13.1); `svc` agent identity for inventory reports | fingerprints, admission generation, `IdentityFloors` |
| SEAM-14 AUZ | Principals, sessions, broker, provider contract, role evaluation and the session lifetime table (§3.7; OD-AUZ-14 shared with OD-MGT-20); the request and result bodies of the host-internal dispatch operation `internal.auz.evaluate` (cluster `effective_permission`, `may_grant` and cluster-op `KmsAdminAssertion`), carried to CP-018 in nv-stx-storage over SCC `ProductDispatch` (§3.2.1); `Audience` variants and their text forms (§3.1 rule 2; OD-AUZ-18, including the requested retirement of `Audience::Dev`); `ActionId` grammar, with every `RouteSpec` action written to `actions.v1.json`; AUZ error codes used in §3.8 (`AUZ_LOGIN_FAILED`, `AUZ_TOKEN_INVALID`, `AUZ_TOKEN_EXPIRED`, `AUZ_SESSION_REVOKED`); `LoginTransactionId` as `challenge_id`; S3 credential paths (§3.20); MGT owns the routes and token wire shape (OD-MGT-13, OD-MGT-20) | `PrincipalContext`, actions, `internal.auz.evaluate` |
| SEAM-15 KEY | `nvkms/1` carries no administration and the agent never opens it (OD-KEY-19, OD-KEY-21); key administration is SEAM-22 `KmsAdmin` (§3.21.3); lease counts for development entry | `Readiness.lease_count` |
| SEAM-16 EXT | Package manifest, verifier, installation/binding semantics (`EffectiveInstallState`, §3.7.2, projected in §3.14.3), callback execution in sandboxed workers, provider hosting and the `nvpv/1` channel that carries contract family `nv-stx.mgmt-handler.v1` (§3.19.5; on `provider-mgmt/<cp>/mgmt.sock`, SEAM-12 0x0063, for handlers hosted by a data service, OD-EXT-27; `max_body` default 256 KiB, and `BODY_FOLLOWS` + `DATA` 0x13 frames up to the family `body_bound` of 1 MiB request / 4 MiB response, §3.19.2; OD-MGT-29 closed (d)); EXT codes `EXT_PROVIDER_MISSING`, `EXT_ABI_INCOMPATIBLE` and `EXT_PACKAGE_REJECTED` (§3.8); references the warning schema `schemas/openapi/components/warning.v1.json`; `PackageUploadId`; consumes the PCFG profile (OD-MGT-06) | `ReleaseDescriptor`, callback messages, `DispatchRequest`/`DispatchResponse` bodies |
| SEAM-18 TEL | Audit envelope (§3.5) and ordering, `mgt.*` kinds, events, observability streams and fast-session tickets (`N/observability/racks/sessions`, OD-TEL-19), sensitivity classes for captures; audit reserve tiers (§3.9, OD-MGT-09); SSH/OS evidence imported as `dev.os_action.reconciled` through `AuditAdmission::admit` (§3.18.7, INV-TEL-39); `claim_class` values (field 19) | §3.23 mapping onto envelope fields |
| SEAM-19 DEP | State paths and socket modes (§3.9), systemd units, helper and updater (§3.6; helper request schema `schemas/config/helper-request.v1.schema.json`), supervisor channel socket path, direction, peer check and packetization (§3.7; this seam owns the complete SCC message set in `schemas/rpc/mgmt/v1/service-control.proto`, §3.21.1), package lifecycle `core enable` / `core disable` effects (§3.16; local CLI class §3.24.2), role upgrades behind `/v1/system/service-upgrades` (§3.19), trust policy record `0x8011` behind node `/v1/system/trust`, `ArtifactKind` (OD-DEP-09), core-upgrade record and `CoreUpgradeState` (§3.18, `0x8041`), host-journal format and record types (§3.20; MGT payloads in `host-journal-mgt.v1.cddl`; names and payload owners of `0x8012`, `0x8023`, `0x0042`, `0x0043`, `0x8081` as registered there), staging budget `staging_budget_bytes`, development-mode state machine and `DevelopmentModeRecord` (§3.21, `0x8050`), footprint measurement; one resident agent process (OD-MGT-30 with SEAM-19 OD-DEP-18, closed: operator decision, 31 October 2026 (D16)) | `NodeMode`, `CoreUpgradeState`, `ArtifactKind`, `HelperRequest`, supervisor messages |
| SEAM-20 ERR | `ErrorKind`, problem document (§3.21), idempotency key, binding digest, replay and retention (§3.16, OD-ERR-06), feature-state mapping (OD-ERR-11, OD-ERR-17), quorum-loss `code` exception (OD-ERR-18), CLI exit codes (§3.26); approves kinds of the `MGT_*` fragment `schemas/errors/mgt.v1.toml` (domain 0x11; ordinal 6 retired, ordinal 15 added); OD-ERR-19 resolved by §3.8 | problem document, `MGT_*` codes, `binding_digest` |
| SEAM-21 ADM | Semantics of `/limits`, `/usage`, reservations | limit response fields |
| SEAM-22 KMS | KMS administration semantics, unseal quorum, member state; `KmsAdmin` reaches nv-stx-kms only through a KMS card's `agent.mgmt` and SCC, cluster ops via CP-023 and `/v1/system/kms/admin-requests`, `KMS_NOT_LEADER` retry (§3.19 and OD-KMS-01 there; OD-MGT-08) | `KmsAdminRequest`/`KmsAdminResult` |
| SEAM-23 CON | Console registry, device authorizations, deployment jobs, channel framing and capability-checked frame envelope (OD-MGT-32), rollout state graph (OD-MGT-33), console-route base URL (OD-MGT-31); hosts `/dev/v1` (OD-MGT-16); journal payloads `0x8020`/`0x8021`; action groups and `x-nv-stx-channel-group` (§3.5.3); claim kinds `transfer` and `reauthorization` and the shared claim-kind codes (§3.17.1); registration through `POST /v1/system/console-bindings` (§3.17.2, SEAM-23 §3.23); `DevBinding.ttl_ms` (INV-CON-42); console session audience and issuer (§3.1 rule 2); `ChannelState` `credential_expired`; `--authority console` CLI (OD-CON-12); owner-initiated transfer (OD-CON-14) | action groups, claim kinds, `DevBinding` |
| SEAM-24 BAK | Backup/restore semantics behind `N/backup-policies`, `N/backups`, `N/restores`, `N/imports` and their action sub-routes (§3.20; OD-BAK-16 resolved); `/v1/recovery` control-state restore | restore operations |
| SEAM-25 BIL | Billing semantics behind `/billing/*` routes, including the meters, settings, reserved and action routes of SEAM-25 §3.25 (§3.20); tenant statements open as OD-BIL-21 | billing resources |
| SEAM-26 NVP | `SoftwareIntegrationDescriptor`, platform matrix rows for `S/qualification-manifests`, node `/capabilities` and `/services` projections, node `/resource-ownership` and `/platform-baseline` bodies (OD-NVP-03), `node ownership` and `platform` CLI groups; enforcement-proposal approve/reject on `/v1/operations` (§3.12); SCC platform additions `OwnershipView`, `OwnershipRelease`, `AdviceSetUpdate`, `ClockQualityBatch`, `ProposalRevalidate`, `ProposalExecute` and `ProposalOutcome` in this seam's `service-control.proto` (§3.21.1); maintenance phases 2 and 4 use `Drain`/`DrainProgress` (SEAM-26 §3.17) | integration states, ownership records |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-MGT-01 | How are the node and cluster endpoints separated? | (a) distinct ports (`agent.mgmt` 0x0001 and `agent.mgmt.cluster` 0x0007); (b) one port, distinct TLS server names; (c) one port with an authority header | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; SEAM-12 already registers both listeners. The recorded default: (a) distinct SEAM-12 listeners on distinct ports; SEAM-12 implements it with `agent.mgmt.cluster` 0x0007 on port 7445 and publishes the cluster endpoint as a DNS name over the `agent.mgmt.cluster` addresses plus an optional management VIP (SEAM-12 §3.3, OD-NET-13); (c) is excluded because a header cannot select authority | M0 with SEAM-12 |
| OD-MGT-02 | Product dispatch and the SCC reused SEAM-08's `nvrpc/1` frame, but SEAM-01's `nv-stx-agent` dependency list omits `nv-stx-rpc` | (a) allow `nv-stx-agent` to depend on `nv-stx-rpc`; (b) move the frame codec into a small shared crate; (c) separate framing | **Resolved** (cross-seam audit, 31 Oct 2026): the agent links `nv-stx-extension-api` (`nvpv/1` codec, SEAM-16 §3.19.5), not `nv-stx-rpc`; the supervisor channel uses SEAM-19's `nv-stx-runtime::supervisor` | Closed |
| OD-MGT-03 | Enrollment-claim verbs differ between ADMIN §1.3 L62 (create/inspect/cancel) and §9.3 L295 (inspect/consume/renew) | (a) one resource with `kind` and the union of verbs; (b) two resources | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; SEAM-23 OD-CON-18 and SEAM-13 OD-ID-11 carry the same answer and close with WP-M0-08. The recorded default: (a) as §3.17.1 | M0 with SEAM-23, SEAM-13 |
| OD-MGT-04 | Relationship of `/v1/health`, `/v1/readiness` and `/v1/system/health` | (a) as §3.11: first two describe the serving host, the third is a health inventory at the endpoint's authority; (b) drop one | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a) | M0 |
| OD-MGT-05 | Upload route for core artifacts (ADMIN names only `/v1/system/plugin-packages/uploads`; ADMIN §1.1 L38 says core upload reuses the machinery with `artifact_kind=core`), and the full `artifact_kind` enumeration (only `core` is named, PDE §2 L27) | (a) same route with immutable `artifact_kind` from SEAM-19 OD-DEP-09 and a per-kind permission action (§3.14.2); a `bootstrap` kind is not added because bootstrap happens before any API exists (ADMIN §9.5 L330); (b) `/v1/system/core-artifacts/uploads` | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; the pointers SEAM-19 OD-DEP-24 and SEAM-23 OD-CON-21 follow it and close with WP-M0-08. The recorded default: (a): the architecture says to reuse the machinery, and uploads are not installations | M0 with SEAM-19, SEAM-23 |
| OD-MGT-06 | Owner of the PCFG descriptor profile and engine | (a) MGT owns profile, engine, routes; EXT consumes; (b) EXT owns | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a) as §3.16.1 | M0 with SEAM-16 |
| OD-MGT-07 | "Explicitly configured recovery HTTPS access": separate listener or the node listener | (a) `agent.mgmt`, recovery route class enabled by local config; (b) separate listener | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; SEAM-12 OD-NET-05 carries the same answer and closes in the WP-M0-07 NET pass, and the pointer SEAM-19 OD-DEP-25 follows it. The recorded default: (a): consistent with the no-second-listener rule for development (ADMIN §9.5 L338), the footprint budget and SEAM-12 OD-NET-05; local recovery always uses `agent.recovery.local` | M0 with SEAM-12 |
| OD-MGT-08 | Where KMS administration terminates | (a) as §3.21.3: the agent on a KMS card relays member-local routes to nv-stx-kms over its SCC (`KmsAdmin`); cluster key routes are dispatched as `ProductDispatch(KmsAdmin)`, CP-023 checks scope, attaches the SEAM-14 assertion and sends them to a KMS card's `agent.mgmt` (`/v1/system/kms/admin-requests`, CP-023 provider identity `plugin-worker/q/cp-023` per SEAM-13 §3.13.1, SEAM-12 E-23), whose agent relays them over its SCC, with `KMS_NOT_LEADER` retried at the leader (SEAM-22 §3.19, OD-KMS-01); `nvkms/1` never carries administration (SEAM-15 OD-KEY-21); (b) nv-stx-kms serves HTTPS itself; (c) everything through CP-023 | Interim (M0 freeze, 6 November 2026): (a); (b) adds a competing HTTP authority and a listener (COV §4 L123; MKT intro L9); (c) contradicts "scoped key authority through CP-022" (COV §2 L46) | M0 with SEAM-22, SEAM-15 |
| OD-MGT-09 | Behaviour when the audit reserve fills (MVP §16 L1195) | (a) reject audited mutations except recovery/teardown; (b) block all mutations; (c) overwrite oldest exported audit | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a) | M0 with SEAM-18 |
| OD-MGT-10 | Mode counter name (PDE "mode generation" vs DIST "mode epoch") and type | (a) wire `mode_epoch`; (b) `mode_generation`; (c) `development_epoch` | **Closed** in favour of SEAM-19 OD-DEP-12: `development_epoch` (SEAM-02 `DevelopmentEpoch`) on every wire, record and audit field, no alias | Closed |
| OD-MGT-11 | Who serves `S/admission/*` and `/v1/system/admission` | (a) cluster endpoint stores policy and relays verification requests; `nv-stx-verifier` alone decides; node endpoint shows its own status read-only; (b) verifier serves its own HTTPS | Interim (M0 freeze, 6 November 2026): (a) | M0 with SEAM-13 |
| OD-MGT-12 | `AuthorityScope` in SEAM-02 had `Node` and `Cluster` only, but console endpoints advertise their own scope | (a) add `Console(ConsoleId)` and `ScopedToken` authority byte 3; (b) treat console as cluster | **Resolved** (a), 31 Oct 2026: SEAM-02 §3.6 defines `AuthorityScope::Console(ConsoleId)` (wire value 3, `ConsoleId` 0x00C0); the token audience text form is `nv-stx-mgmt:console:<console_id>` (§3.1 rule 2; SEAM-14 OD-AUZ-18) | Closed |
| OD-MGT-13 | Is the uid-0 peer credential on `agent.mgmt.local` enough for node-scope administration? | (a) yes, mapped to `node-root`, audited with login identity; (b) also require a node-admin password | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a): sudo is the architecture's local authority for `development enable` and `console register`; `development enable/disable` themselves go to `agent.admin.local` | M0 with SEAM-14 |
| OD-MGT-14 | Do lb/storage/kms expose management listeners (OD-RPC-13)? | (a) no; supervisor channel only; (b) per-service HTTPS | **Resolved** (a) with SEAM-12 OD-NET-21 option (1a): the role binds `supervisor/<role>/supervisor.sock`, the agent connects (SEAM-19 §3.7; §3.21.1) | Closed |
| OD-MGT-15 | Which process terminates FP-01 service operations (`N/vector-queries`, `N/rag-queries`, `N/context-caches`, `N/datasets`, `N/resource-reservations`)? | (a) control resources on the cluster endpoint, payload-scale operations in `nv-stx-lb`; (b) all in the agent | (a), decided when the owning FF stage ships; registry keeps them `Reserved` until then | Owning FF/A stage |
| OD-MGT-16 | `/dev/v1` hosting and schema ownership | (a) served by `nv-stx-console` in PDK role (CON), schemas owned here; (b) CON owns both | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a) as PDE §4 L78 places it on the PDK console API | M0 with SEAM-23 |
| OD-MGT-17 | Schema directories `schemas/config/pcfg/` and `schemas/rpc/mgmt/` versus SEAM-19's configuration schemas | (a) as named; SEAM-19's `schemas/config/` files are node-bootstrap, effective-config, resource-preset, presets, supervision-profile, helper-request and platform-bom, and per-role configuration schemas ship inside role releases (SEAM-19 §3.10), not in a shared directory; (b) `schemas/pcfg/` | **Closed (1 November 2026, WP-M0-07 Gate A): (a).** The recorded default: (a) | M0 with SEAM-01, SEAM-19 |
| OD-MGT-18 | SEAM-02 ID kinds for MGT resources | The first draft asked for `ul`, `cb`, `nc`, `ug`, `ds`, `dg`; `ul` duplicated SEAM-16 `PackageUploadId` and SEAM-02's Rust name `UploadId`, `dg` collided with SEAM-16's former `dg`, and `ug` duplicated SEAM-19's `upgrade_id: OperationId` | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended**; SEAM-02 has retired `ug` 0x001C (§3.2), so the condition is met. The recorded default: Upload sessions use SEAM-16 `PackageUploadId` (`pu_`, 0x004E) for every `artifact_kind`, including `core`; no `ul`. Core upgrades use `OperationId` (SEAM-19 §3.18), so this seam uses no `UpgradeId`; SEAM-02 can retire its `ug` row 0x001C. Kinds used: `ConsoleBindingId` `cb` 0x001A, `EnrollmentClaimId` `nc` 0x001B, `DevSessionId` `ds` 0x001D, `DebugGrantId` `db` 0x001E (retired by operator ruling q78 (9 November 2026); never reused; as registered in SEAM-02 §3.2; `xg` is EXT 0x0049 `EgressGrantId`) | M0 with SEAM-02 |
| OD-MGT-19 | Which cards serve `agent.mgmt.cluster`, and how such a card reaches CP-018/CP-019 (linked into nv-stx-storage) and CP-021 (linked into nv-stx-lb) when it does not run that role service itself. §3.2.1 SCC dispatch is card-local, but SEAM-19 §3.3 and SEAM-11 §3.8 allow `ClusterManagement` on `prod-storage` (no lb), `prod-ingress` (no storage) and `mgmt-services` (neither) | Selection: (a) cards assigned the cluster-management-authority role of SEAM-11 §3.8 `DeploymentRole` (requested from SEAM-11 as `ClusterManagement`; the existing `Management` role is implicit on every enabled node and does not select them); (b) every card with CP-023 installed. Cross-card reach: (i) relay: the cluster-authority agent sends the unchanged `DispatchRequest` to a data card's `agent.mgmt`, whose agent forwards it over its own SCC `ProductDispatch` and adds no authority (the §3.21.3 path-2 pattern of `KmsAdmin`); (ii) placement: `ClusterManagement` only on cards that run both nv-stx-storage and nv-stx-lb | (a) with (i); HA by the DNS name plus optional management VIP of SEAM-12 OD-NET-13. The relay route, its accepted client identity and its SEAM-12 E-row are settled with SEAM-12 and SEAM-13. Until then, dispatch to CP-018, CP-019 and CP-021 is card-local only (§3.2.1). `dev-combined` and `prod-combined` serve the whole cluster API. A `ClusterManagement` card without a local nv-stx-storage answers `provider_unavailable` for every cluster route that needs SEAM-14 cluster evaluation and for the `Metadata` routes. One without a local nv-stx-lb answers `provider_unavailable` for the `S3Adapter` routes | M1 with SEAM-11, SEAM-12, SEAM-13 |
| OD-MGT-20 | Token format | (a) opaque random tokens with server-side records; (b) signed self-contained tokens | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; SEAM-14 OD-AUZ-14 carries the same answer and closes in the WP-M0-07 AUZ pass. The recorded default: (a): immediate revocation, small state; the same decision as SEAM-14 OD-AUZ-14, which also fixes the one session lifetime table (§3.10.2 follows it) | M0 with SEAM-14 |
| OD-MGT-21 | Failpoint registry ownership and build gating | (a) MGT owns registry format and arming API, each owning seam names its points (`<domain>.<step>.<point>`, SEAM-05 §3.29), the `dev-failpoints` Cargo feature compiles them in (SEAM-01) and such builds carry `development_only = true` (SEAM-19 §3.14) | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; SEAM-01 registers the `dev-failpoints` feature in the PR that first implements it. The recorded default: (a) | M0 with SEAM-01, SEAM-05, SEAM-19, SEAM-20 |
| OD-MGT-22 | Reproduction bundle schema ownership | (a) MGT owns `repro-bundle.v1`, TEL supplies sensitivity classes; (b) TEL owns | Interim (M0 freeze, 6 November 2026): (a) | M0 with SEAM-18 |
| OD-MGT-23 | Qualification-manifest, capability-manifest and supported profile/API/format matrix ownership (shared by agent, harness, console, release process and the confidential evidence ledger; COV §2 L34, L62; CONF §14 L535) | (a) MGT owns `S/qualification-manifests`, the capability projection in `/v1/capabilities` and feature-state gating; the record format reuses SEAM-01 run records; NVP supplies platform rows; ID supplies evidence references; (b) a new evidence seam | Interim (M0 freeze, 6 November 2026): (a) | M0 with SEAM-01, SEAM-13, SEAM-26 |
| OD-MGT-24 | Catalogue on cards versus the console | (a) card serves admitted local/bundled catalogue; console serves registry-backed catalogue (CON) with the same schema | (a) | M1 with SEAM-23 |
| OD-MGT-25 | Arbitrary-precision arithmetic for exact numbers | (a) `num-bigint` with a 64-character token cap; (b) fixed `i128` with scale cap | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; the PR that adds `num-bigint` shows it passes SEAM-01's dependency policy (INV-WS-38, `deny.toml`). The recorded default: (a), subject to SEAM-01 dependency policy | M0 with SEAM-01 |
| OD-MGT-26 | Must node desired configuration be signed when applied by an authenticated node administrator? | (a) signature required only for console- or cluster-issued documents; (b) always | Interim (M0 freeze, 6 November 2026): (a); the session is the authentication for direct applies | M0 with SEAM-13, SEAM-23 |
| OD-MGT-27 | Unauthenticated `/v1/health` minimal form; tension with "TLS/authentication and bounded pre-authentication queues still apply on a private management interface" (MVP §3 L185) | (a) allowed over TLS only, returns pass/fail only, within the pre-auth budget; (b) always authenticated | **Closed (1 November 2026, WP-M0-07 Gate A): (b)**, the 0.2 choice: no unauthenticated route (CT-MGT-70). The recorded default: (b) (changed in 0.2 from (a)): `/v1/health` needs a session; a run harness uses a read-only service account (SEAM-14 `system.read-only`), and before any local account exists it gates on the agent unit's state and a completed TLS handshake, never on an unauthenticated route (§3.11; CT-MGT-70). Reason: MVP §3 L185 says TLS and authentication "still apply on a private management interface", and MVP §18 L1282 needs only that the health endpoint answers before a run, which an authenticated read satisfies. (a) only if the M0 review records why MVP §3 L185 permits an unauthenticated route | M0 |
| OD-MGT-28 | Browser sessions for the later graphical console: "an authenticated same-origin session or authorized fetch stream" (MVP §16 L1157) | (a) card endpoints never accept cookies; the console origin holds the browser session and calls cards/cluster with bearer tokens or fetch streams; (b) the cluster endpoint accepts a same-origin cookie session with CSRF tokens | (a); the graphical console is later work (MVP §21 L1574) and (a) keeps CSRF surface off cards | Before the graphical console design |
| OD-MGT-29 | Dispatch bodies larger than one control frame | (a) `BodyChunk` `EVENT` frames on an `nvrpc/1` stream; (b) a separate `SOCK_STREAM` socket; (c) cap management bodies at 1 MiB; (d) `nvpv/1` `DATA` frames under `CREDIT` flow control | **Resolved** (d), 31 Oct 2026: product dispatch runs on `nvpv/1`; bodies up to the `HELLO_ACK` `max_body` (default 256 KiB) travel whole; larger bodies, up to the family `body_bound` (1 MiB request / 4 MiB response for `nv-stx.mgmt-handler.v1`, SEAM-16 §3.19.2), travel as `BODY_FOLLOWS` plus `nvpv/1` `0x13 DATA` frames under `CREDIT`, with `body_total` in the dispatch header (SEAM-16 §3.19.5, CT-EXT-78); above `body_bound` the receiver answers `limit_exceeded` (`ERR_LIMIT_EXCEEDED`); `max_control_body` belongs to `nvwk/1` and is not used (§3.2.1) | Closed |
| OD-MGT-30 | Are `nv-stx-agent` (MVP §3 service table L170) and the "built-in management host"/"small resident management agent" (MVP §3 L181, §20 L1416) one binary and one process? | (a) one process `services/nv-stx-agent` (brief §4), with product handlers and native providers in separate processes; (b) two processes, host and agent | **Closed: operator decision, 31 October 2026 (D16)**, the architecture-owner ruling on M0 Q-14: (a) one process `services/nv-stx-agent` with its built-in management host, product handlers and native providers in separate processes; interpretation, MVP text unchanged. Basis of the default: MVP §3 L187 requires one supervised resident host process when enabled and idle, and ADMIN §1.1 L44 only separates loadable native providers. SEAM-19 OD-DEP-18 records the same decision | M0 with SEAM-19; closed 31 October 2026 (D16) |
| OD-MGT-31 | Node and console routes share `/v1/system/...` and are told apart only by advertised authority (ADMIN §1.3 L68; DIST §6 L147; COV §5 L144): which server answers which route, and how a client selects the console authority | (a) console routes are served only on the console's own base URL with `authority_scope=console`; cards return `not_found` for `device-authorizations`, `registered-devices` and `deployment-jobs`; a route both define (`/v1/plugin-catalog`, `/v1/system/plugin-packages`) is distinguished by endpoint and the `x-nv-stx-authority` OpenAPI extension; (b) a path prefix such as `/v1/console/...` | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; SEAM-23 OD-CON-05 carries the same answer and closes with WP-M0-08. The recorded default: (a) keeps the architecture's paths; `nv-stxctl` profiles name the endpoint and therefore the authority | M0 with SEAM-23 |
| OD-MGT-32 | Envelope of the "capability-checked frames" that carry node operations and `/dev/v1` actions over the card channel (PDE §4 L78) | (a) SEAM-23 owns frame types, multiplexing IDs and the capability field; MGT supplies the operation name, `RouteSpec.channel_delegable`/`dev_only` and `DevBinding`; (b) MGT owns the envelope | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**; `DevBinding` already uses SEAM-23's relative `ttl_ms` (§3.18.4). The recorded default: (a) | M0 with SEAM-23 |
| OD-MGT-33 | Transition graph of the per-card rollout states (`desired`, `downloading`, `verified/staged`, `installing`, `waiting`, `active`, `failed`, `cancelled`, DIST §5 L138), the meaning of `waiting` and retry edges | (a) SEAM-23 owns the graph; the node reports its local `Operation`/installation state and the console maps it; (b) MGT defines it | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**, consistent with SEAM-23 OD-CON-06 (WP-M0-08). The recorded default: (a) | M0 with SEAM-23 |
| OD-MGT-34 | Final names of the writer-lock routes and header (`/v1/namespaces/{id}/writer-locks`, `x-nv-stx-lock-token` are stated as proposed nv-stx extensions, MVP §7 L564) | (a) keep the ADMIN names (`N/writer-locks`, `N/writer-lock-policy`, `B/writer-lock-policy`, `B/prefix-lock-policies`) and `x-nv-stx-lock-token`; (b) rename at the freeze | Interim (M0 freeze, 6 November 2026): (a) | M0 with SEAM-06, SEAM-07 |
| OD-MGT-35 | Ordering of a cluster `Operation` record (admin-domain family `0x0A`, tenant or system scope only) with a namespace-scoped mutation answered 202, when one transaction carries exactly one scope (SEAM-03 §3.3) | (a) two-step: admin-domain `Operation` written `Queued` first, then the namespace transaction with mutation, namespace `Idempotency` record (holding `operation_id`) and audit; orphans reconciled to `Failed`/`effect = none`; (b) SEAM-03 adds a namespace-domain `Operation` family so both commit in one transaction | Interim (M0 freeze, 6 November 2026): (a) as §3.7, because it needs no new record family; (b) if SEAM-03 prefers one-transaction acknowledgement | M0 with SEAM-03 |
| OD-MGT-36 | How ADMIN's `/v1/system/recovery` (ADMIN §4 L140) relates to `/v1/recovery` and `S/recovery-plans` | (a) alias of `/v1/recovery`; (b) alias of `S/recovery-plans`; (c) a cluster-authority read-only recovery-status route linking both | Interim (M0 freeze, 6 November 2026): (c) as §3.20: (a) and (b) are aliases two paths would serve, which the drift check forbids (COV §1 L27), and `/v1/recovery` is node-scoped with its own identity | M0 with SEAM-24 |
| OD-MGT-37 | (0.16) The `node_activation` claim secret's lifetime (SEAM-14 OD-AUZ-32; §3.10.5). A local consume uses no secret, so the lifetime binds only the remote consume (S4e) | (a) no expiry; local `claim-info` is the recovery from a leaked secret; (b) a lifetime bound to the boot on the monotonic clock: a secret is valid for a fixed time after its generation within the boot that issued it, and a reboot expires every open secret, which a local `claim-info` replaces; (c) a wall-clock expiry checked only under trusted time | (b), as SEAM-14 recommends: it keeps the expiry off the untrusted card clock (SEAM-14 OD-AUZ-05) and meets MVP §18 L1340's expired-code check. The value (24 h proposed) and the `0x8023` field are payload version 2, decided before S4e ships. An expired secret is refused like a consumed claim (`AUZ_BOOTSTRAP_CLOSED`) | DEV-0, before WP-D0-05 S4e (owner nv-stx) |
| OD-MGT-38 | How a `u64` `Measured<T>` value travels in JSON (§3.11.1) | (a) a JSON integer, with a value above 2^53 - 1 reported as `unavailable` with reason `exceeds-json-integer`; (b) every `u64` `value` is a canonical decimal string, whatever its size, as §3.15's generations and SEAM-02 §3.8's 64-bit values are | Closed in draft (b), SEAM-17 owner ruling, 5 November 2026: (a) hides a real measurement and makes the form depend on the value | M0 (closed in draft; SEAM-17 0.17) |
| OD-MGT-39 | Which `Widget` values a descriptor may use (§3.16.2 lists nine; PCFG §2 L37 approves five widget hints) | (a) only the five approved: `Toggle`, `Select`, `NumericInput`, `Slider`, `SecretReferencePicker`; `Text`, `TextArea`, `List` and `Group` refused; (b) all nine | Interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026): (a) | M0 freeze |
| OD-MGT-40 | Whether an optional descriptor or configuration member may carry JSON `null` to mean unset (§3.16.2, §3.16.6) | (a) no: an unset optional member is absent, never `null`; (b) `null` accepted as unset | Interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026): (a), absent = unset (INV-MGT-20) | M0 freeze |
| OD-MGT-41 | What `additionalProperties` may hold (§3.16.3 Structure row: `false` or a schema) | (a) `false` only; (b) `false` or a schema | Interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026): (a), as `nv_stx_mgmt_api::pcfg` admits today | M0 freeze |
| OD-MGT-42 | The least number of scopes a descriptor lists (§3.16.2 `scopes`) | (a) at least 1 (a configless descriptor too); (b) 0 allowed | Interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026): (a), at least 1 scope (`pcfg`: 1-4) | M0 freeze |
| OD-MGT-43 | Whether `x-nv-stx-step`'s `size` and `base` must be canonical exact-number strings (§3.16.4) | (a) canonical only (no exponent, leading plus, redundant zeros or negative zero); (b) any decimal token | Interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026): (a); moot until the engine ships (R5, §3.16.4) | M0 freeze |
| OD-MGT-44 | The unit of §3.16.3's `pattern` length bound (≤ 256) | (a) UTF-8 bytes; (b) characters | Interim (M0 freeze default, SEAM-17 owner ruling 10 November 2026): (a), bytes | M0 freeze |

## 13 Change protocol

A change to this seam is one commit set that updates, together:

1. This document (version, changelog, affected §3 subsections, invariants, tests, source trace).
2. `crates/nv-stx-mgmt-api/` (`SEAM_VERSION`, types, route registry, error codes, PCFG engine, `dev` module) and the
   `[package.metadata.nv-stx]` `seams-owned`/`seams-consumed` entries of every crate in the header table.
3. Generated artifacts via `cargo xtask codegen`: `schemas/openapi/*.openapi.json`, `schemas/openapi/route-registry.v1.json`,
   the generated client and `tools/nv-stxctl/` commands; `cargo xtask codegen --check` must pass.
4. `schemas/errors/mgt.v1.toml`, `schemas/config/pcfg/*`, `schemas/rpc/mgmt/v1/*`,
   `schemas/records/mgmt/*` (including `host-journal-mgt.v1.cddl`), `schemas/openapi/components/warning.v1.json`
   and their golden fixtures, including `schemas/rpc/mgmt/v1/service-control.proto` (the complete SCC message set,
   owned here); SEAM-19 §3.7 (socket path, direction, peer check, packetization), SEAM-26 §3.6 (its platform additions
   `OwnershipView`, `OwnershipRelease`, `AdviceSetUpdate`, `ClockQualityBatch`, `ProposalRevalidate`,
   `ProposalExecute`, `ProposalOutcome`) and SEAM-26 §3.17 (maintenance phases 2 and 4 on `Drain`/`DrainProgress`)
   change in the same commit series when a message they depend on changes.
5. `services/nv-stx-agent/src/mgmt/` and `tools/nv-stxctl/` enforcement points, each tagged
   `// SEAM-17 INV-MGT-NN: <reason>` (both crates list SEAM-17 under `seams-consumed`, SEAM-01 §3.2).
6. `schemas/openapi/coverage-manifest.json`; `cargo xtask coverage-check` must pass.
7. Neighbour seam rows that reference the changed contract (§11), through their own change protocol.

Consumers to re-run when the contract changes: `services/nv-stx-console` (production and PDK roles),
`providers/cp-023-admin` and every product handler, `services/nv-stx-lb`, `services/nv-stx-storage`,
`services/nv-stx-kms` (supervisor channel), `tools/nv-stx-plugin`, `tools/pdk-mcp`, the Claude Code development entry points
(`.claude/NV-STX-DEV-TOOLS.md`, `.claude/skills/nv-stx-dev-*/SKILL.md`) and the real-card scenarios under
`tests/scenarios/mgt/` [ARCH] contract changes rerun real consumers (MVP §21 L1563; PDE §7 L148). The guarding
skill `.claude/skills/nv-stx-seam-management-api/SKILL.md` and the router skill `nv-stx-seams` enforce this list.

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Zero-plugin host supplies API/CLI discovery, node administration, package lifecycle, status/logs/recovery | MVP §1 L14; MVP §20 L1416-L1420; ADMIN §1.1 L21-L32; CPD §1 L35; MKT §1 L27; COV §3 L77 |
| Host independent of CP-018/019/021/022/023, TiKV, data XFS, RDMA, marketplace | ADMIN §1.1 L21; MVP §20 L1418; MKT §3 L74; PCFG §1 L13; COV §3 L77 |
| Node endpoint `authority_scope=node`, `node_id`; cluster endpoint extends the same API; no local reinterpretation | ADMIN §1.1 L34; MKT §9 L283; CPD §1 L45; PDE §2 L29; COV §3 L79 |
| Node and console endpoints advertise distinct authority | ADMIN §1.3 L68; DIST §6 L147 |
| Management readiness separate from data readiness; error codes `feature_not_installed`, `provider_unavailable`, `dependency_unavailable` | ADMIN §1.1 L42; MVP §20 L1420; PCFG §1 L15; PDE §2 L33 |
| Host journal content, bounds and failure behaviour | ADMIN §1.1 L36; MVP §20 L1418; MVP §3 L197, L206; PCFG §1 L15; MKT §16 L712 |
| Management supervisor separate from provider processes | ADMIN §1.1 L44; MVP §20 L1416; COV §3 L83 |
| Plugin listeners cannot replace host routes; bounded typed dispatch | ADMIN §1.1 L40; MKT §3 L74; CPD §1 L45; FPC §3 L48 |
| Bind configured interface only; TLS/auth and pre-auth queues; no 0-RTT | MVP §3 L185; MVP §12 L868; CHECK L86 |
| `/v1/health` authenticated; harness health gate before and after each run (OD-MGT-27 (b), CT-MGT-70) | MVP §3 L185; MVP §18 L1282 |
| Footprint targets and fields | MVP §3 L195-L206; ADMIN §1.2 L52-L54; COV §3 L85; MVP §18 L1358 |
| Common API conventions: OpenAPI, capabilities, sessions, IDs, revisions, cursors, idempotency, operations, errors, desired/effective, audit | ADMIN §3 L95-L106; MVP §15 L1047; MKT §9 L298-L304 |
| Authentication facade, local users, providers | ADMIN §3.1 L110-L130; MVP §20 L1424-L1428; MKT §9 L285, L422-L436; PCFG §3 L62-L64 |
| First node administrator bootstrap, no shared password | ADMIN §1.1 L25, L46; ADMIN §3 L97; MVP §3 L185; MVP §15 L1017 |
| Route inventory | ADMIN §4 L134-L154; ADMIN §9.1-§9.4 L269-L324 |
| Plugin administration, catalogue, installations, warning | ADMIN §5 L158-L180; MVP §15 L1049-L1053; MKT §9 L289-L300 |
| Upload sessions | ADMIN §5.2 L196-L202; DIST §4 L117; DIST §6 L149 |
| Core upgrade | ADMIN §1.1 L30, L38; PDE §2 L27; COV §2 L60; MVP §3 L242 |
| PCFG contract | PCFG §1-§7 L11-L213; ADMIN §5.1 L184-L192; MVP §15 L1055-L1061; MKT §9 L310-L324; CPD §4 L167-L169 |
| Enrollment and console bindings | ADMIN §1.3 L58-L74; MVP §15 L1017-L1025; DIST §3 L77-L96; CHECK L66 |
| Channel carries node API operations only | ADMIN §1.3 L65; DIST §4 L115 |
| Development mode local-only control | ADMIN §9.5 L332; MVP §3 L244-L256; PDE §3 L49-L68; DIST §2.1 L45-L65; MKT §11 L525; COV §3 L81; PCFG §7 L197 |
| `/dev/v1` | PDE §4 L78-L91; ADMIN §9.5 L338; DIST §2.1 L55; COV §5 L136 |
| Failpoints, bundles, outcomes | PDE §4 L88-L89; PDE §6 L131-L135; MVP §20 L1536 |
| Core outage, SSH/OS recovery, reconciliation | ADMIN §9.5 L340-L342; ADMIN §3 L106; PDE §2 L27; PCFG §7 L199 |
| Recovery API | MVP §15 L1029, L1071; ADMIN §1.1 L32; ADMIN §9.4 L320-L322 |
| Full administrative API in M1; no console-only or database path | MVP §1 L28; MVP §15 L1029; ADMIN §1 L15; ADMIN §8 L245; COV §1 L11 |
| Role hierarchy | MVP §15 L1041-L1045; ADMIN §2 L80-L91 |
| HAProxy readiness endpoint | MVP §12 L858-L860; COV §2 L69 |
| KMS administration | MVP §15 L1075; MVP §3 L140; MVP §10 L667, L678 |
| Desired state | MVP §15 L1027; ADMIN §9.3 L305; MVP §11 L776 |
| `nv-stxctl` | MVP §3 L173; MVP §15 L1071-L1077; ADMIN §3 L95; MKT §9 L298 |
| Coverage manifest and drift check | ADMIN §10 L372-L376; MVP §21 L1576; COV §2 L66; COV §3 L73; COV §5 L150; CPD §6 L244 |
| Reserved future routes | ADMIN §9.6 L352; MKT §9 L469; FPC §4.3 L80; COV §6 L155 |
| Single-node development limitations | MVP §3 L232; MVP §11 L762 |
| Stage gates | MVP §21 L1558-L1580; PDE §7 L143-L151; PCFG §7 L203; CPD §6 L248-L253 |
| Acceptance evidence | ADMIN §8 L249-L259; MVP §18 L1344-L1362; PDE §8 L161-L169; MKT §17 L761-L774 |
| Route names are architecture proposals frozen in M0; ADMIN normative over MKT | ADMIN §1 L13; MKT intro L5; CPD intro L5 |
| Node-endpoint mutations check local installation/configuration generation; bootstrap credentials limited | ADMIN §1.1 L34; PDE §2 L29 |
| Core-only package, explicit enable/claim, empty host leaves hardware untouched, no NVIDIA dependency | MVP §3 L183-L189, L214; MKT §1 L31; CPD §1 L37 |
| Profiles install explicitly; available artifacts are not installations; data readiness follows real providers | MKT §3 L82, L113; CPD §1 L43-L47; CPD §2 L67-L79; MVP §20 L1483 |
| Authentication providers, realms, broker ownership, failure behaviour | MVP §1 L18; CPD §2 L85-L89; FPC §2 L32-L34; MKT §4 L148; COV §3 L89 |
| Claim types, trust profile exposure, replacement enrollment | MVP §3 L262, L270, L280; MVP §15 L1073; MVP §17 L1202 |
| Role table and product-provider lifecycle | MVP §1 L24, L28; MKT §3 L79; MKT §4 L135-L150; CPD §1 L51-L53; MVP §20 L1444, L1542 |
| Namespace isolation, lifecycle, restore and limits | MVP §6 L385-L466; MVP §18 L1297-L1300; ADMIN §6 L210; CPD §6 L269 |
| Binding lifecycle, inherited revocation, warnings across plugin classes | MVP §20 L1509-L1511; MKT §4 L159-L165; MKT §6 L218; ADMIN §5 L172; MVP §15 L1079; MKT §9 L348-L418; MVP §10 L659 |
| Retention, locks, backup and restore rules on management paths | MVP §7 L545-L570; MVP §6 L434; MVP §14 L999-L1013; MVP §17 L1208; MVP §18 L1331 |
| Encryption reporting and profile identity | MVP §10 L649; MVP §4 L333-L347; MVP §22 L1657; MVP §18 L1337-L1342 |
| Topology, ingress and telemetry configuration | MVP §11 L778-L810; MVP §12 L824-L910; MVP §16 L1155, L1181-L1183; MVP §18 L1305, L1317 |
| Objects, metadata, descriptors, NVIDIA integration management | MVP §7 L513-L526; MVP §13 L979, L991; CPD §5 L202; MKT §9 L328-L340, L450-L454; NVI §2 L39, L79; NVI §3 L127-L138; NVI §6 L166-L171 |
| Reserved future families | MVP §20 L1546-L1552; CPD §7 L287-L294; FPC §2-§7 L36-L128; FUTURE-FEATURES L11-L124; FUTURE-AI-DATA-CENTER-PLAN L19-L123 |
| Future confidential profile | CONF preamble L11; CONF §1 L27-L80; CONF §5.5-§5.6 L231-L247; CONF §7 L322; CONF §12 L425-L433; CONF §13.3 L503; CONF §14 L529-L589; CONF §15 L613-L641 |
| Developer environment | MVP §1 L22; MVP §4 L310-L314; MVP §20 L1530-L1536; MVP §23 L1720, L1752; PDE §1 L11-L17; PDE §4 L72-L99; PDE §5 L115; PDE §7 L153; MKT §11 L511-L592; DIST §2 L41; DIST §2.2 L69-L73; ADMIN §9.5 L328-L346 |
| Distribution pipeline, coverage register and acceptance anchors | DIST §2 L33; DIST §4 L107; DIST §5 L138; DIST §6 L144-L155; MKT §13 L628-L665; COV §0-§10 L3-L247; CHECK L13-L100; MVP §18 L1258; MVP §22 L1652-L1672; MVP §23 L1708-L1744 |
| Billing administration anchors | ADMIN §7 L222-L241; MVP §15 L1065-L1067; CPD §4 L163; COV §2 L57 |
| Cluster product records through CP-019; host state never substitutes | MKT §16 L712; COV §2 L56; ADMIN §1.1 L36 |
| Trust-policy changes use their own separately authorized route | DIST §4 L121; ADMIN §4 L140 |
| System recovery route named by ADMIN | ADMIN §4 L140 |
| (0.16) Local claim routes (§3.10.5): local-only and audited; idempotency keys on the consume and the renewal; secrets returned once and never at rest, a secret input never digested; the claim yields a restricted host-maintenance session; consumed claims never reopen | ADMIN §9.5 L332, PDE §3 L56, COV §3 L81 (local-only, as §3.10.4); ADMIN §3 L100, L97; ADMIN §3.1 L110 (secure password storage); ADMIN §1.1 L36, L46 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-17/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | initial draft for the M0 freeze. |
| 0.1 | 31 October 2026 | (verification pass): corrected citation and tag errors (auth route paths, console authority value, KMS key authority via CP-022, OD-MGT-08 citation, development-entry fencing order, descriptor keyword error code); added node-generation checks, dispatch body framing, cookie/browser-session decision, PCFG field-rule table, provider-display rules, §3.28 coverage of further architecture rules, INV-MGT-47..55, CT-MGT-54..62 and OD-MGT-28..34; made the stage table explicit about what the single fsp01 BF3 (host-exported NVMe-oF data disk, one card, no BF4, no verifier) can and cannot prove. IDs were appended, none renumbered. |
| 0.1 | 31 October 2026 | cross-seam audit fixes (version unchanged, still draft; no ID renumbered). Endpoints use SEAM-12 listener names and IDs (`agent.mgmt`, `agent.mgmt.cluster` requested as 0x0007, `agent.mgmt.local`, `agent.admin.local`, `agent.recovery.local`, `lb.readiness`) with SEAM-19 socket modes; development enable/disable only on `agent.admin.local`; host journal reduced to MGT payloads mapped onto SEAM-19 §3.20 record types (`host-journal-mgt.v1.cddl`; new types `0x8023`, `0x0042`, `0x0043`, `0x8081` requested; revocation floors folded into SEAM-13 `IdentityFloors` 0x8013); the service control channel replaced by management messages on the SEAM-19 supervisor channel (role binds, agent connects; OD-MGT-14 resolved); product dispatch moved to `nvpv/1` family `nv-stx.mgmt-handler.v1` (OD-MGT-02, OD-MGT-29 resolved; `TelemetryExport` role added); development mode is a read-only projection of SEAM-19 `NodeMode` with `development_epoch` everywhere (OD-MGT-10 closed); core upgrade states are SEAM-19 `CoreUpgradeState` keyed by `OperationId`; `artifact_kind` is SEAM-19's enumeration with a per-kind permission table; installation states project SEAM-16 §3.7.2; problem documents, idempotency keys, replay header and exit codes follow SEAM-20 (§3.21, §3.16, §3.26; `MGT_*` codes in `schemas/errors/mgt.v1.toml`; OD-ERR-19 resolved); audit values mapped onto the SEAM-18 envelope; claim kinds `transfer`/`reauthorization`, binding channel and ceiling routes, `credential_expired`, `channel_group`/`x-nv-stx-channel-group` and `--authority` added for SEAM-23; `Warning` gains `change`/`subject`; failpoint naming follows SEAM-05 §3.29; billing, backup, NVIDIA-ownership and inventory-report routes and CLI groups added; ID kinds aligned with SEAM-02 (`pu`, `cb`, `nc`, `ds`, `db`); `nv-stx-helper`/`nv-stx-updater` party row added; seam tags follow SEAM-01 §3.2; CT-MGT-63..67 appended. |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: SCC message set, versioning and `service-control.proto` owned here with `instance_token` in `HelloAck`, one `StatusQuery`/`FootprintReport` pair and no `nvrpc/1` (SEAM-19 keeps socket path, direction, peer check, packetization); KMS administration path per SEAM-22 OD-KMS-01 (CP-023 → KMS-card `agent.mgmt` `/v1/system/kms/admin-requests` → SCC, assertion verified by nv-stx-kms, `KMS_NOT_LEADER` retry) with the SEAM-22 §3.19 route set; dispatch bodies use `nvpv/1` `max_body` (256 KiB) and OD-MGT-29 corrected; detail codes `AUZ_LOGIN_FAILED`/`AUZ_TOKEN_INVALID`/`AUZ_TOKEN_EXPIRED`, `ADM_INSUFFICIENT_SHARED_CAPACITY`, `EXT_PROVIDER_MISSING`, `EXT_ABI_INCOMPATIBLE`; `MGT_SESSION_EXPIRED` retired, `MGT_OPERATION_NOT_APPROVABLE` added; feature states per SEAM-20 OD-ERR-11/-17 and quorum `code` exception OD-ERR-18; idempotency retention per OD-ERR-06; namespace versus admin idempotency families and two-step namespace operations (OD-MGT-35); `DevelopmentEpoch` first value 1 as a JSON string; lowercase ID examples; `DevBinding.ttl_ms`; session lifetimes per SEAM-14 OD-AUZ-14; console audience/issuer and OD-MGT-12 closed; `RouteSpec.action` as `ActionSelector` with `mgmt:` + operation names and per-`artifact_kind` groups, config export in `observe`, `page_bounds`; journal rows named and owned as SEAM-19 §3.20; claim-kind codes; `challenge_id` = `LoginTransactionId`; external evidence imported as `dev.os_action.reconciled` audit; `claim_class`; routes added: node `/v1/system/trust`, `/v1/system/service-upgrades`, `POST /v1/system/console-bindings`, operation `/approve` `/reject`, `/network-config/firewall-expectations`, storage inspections, `N/retention-status`, `N/observability/racks/sessions`, expanded `/s3-credentials`, `GET /v1/system/recovery` (OD-MGT-36), OD-BIL-21 noted; CLI `core`, `time`, `network`, `storage`, `keys officer receive-share`, local/offline class; upload limits 2 GiB and 64 KiB-8 MiB chunks; stale "requested" markers removed (0x0007, `recovery.sock`), OD-MGT-01/-17/-19/-20 updated; citation and tag fixes (TiKV/PD row, staging default, INV-MGT-37); service names marked as [PROPOSED] decisions named by the product owner; CT-MGT-68..69 appended. |
| 0.1 | 31 October 2026 | SEAM-16 mirror: §3.2.1 adopts the SEAM-16 §3.19.5 large-body mechanism (`BODY_FOLLOWS` + `nvpv/1` `0x13 DATA` under `CREDIT`, `body_total`, family `body_bound` 1 MiB/4 MiB) and drops the 'no `DATA` frame' text and the interim refusal above `max_body`; OD-MGT-29 Closed (d); §3.8 `incompatible_runtime_abi` drops the target/ABI split-code clause and `artifact_verification_failed` adds `EXT_PACKAGE_REJECTED`; §3.27 and the §11 SEAM-16 row updated. |
| 0.1 | 31 October 2026 | (cross-seam adjudication with SEAM-14 OD-AUZ-09 and SEAM-24): §3.2 states the operation-name spelling (underscores for hyphenated path segments, no path parameters, verb last, never a hyphen); §3.20 Backup and restore row lists its operation names (`namespaces.backup_policies.*`, `namespaces.backups.*`, `namespaces.restores.*` including `reconcile_protection` and `fence_evidence`, `namespaces.imports.*`). |
| 0.1 | 31 October 2026 | SCC drain and platform messages: `Drain` gains `kind` (`Upgrade`, `Maintenance`, `ScaleIn`, `ModeChange`, `Enforcement`) and `stage` (`StopAdmissions`, `Full`); `DrainProgress` gains `state` (`Draining`, `Drained`), `dma_fenced` and `unresolved` under the `StopReady` never-empty-claimed rule, serving SEAM-26 §3.17 phases 2 and 4; the SEAM-26 §3.6 platform additions (`OwnershipView`, `OwnershipRelease`, `AdviceSetUpdate`, `ClockQualityBatch`, `ProposalRevalidate`, `ProposalExecute`, `ProposalOutcome`) are listed in §3.21.1; CT-MGT-64 extended; no ID renumbered. |
| 0.1 | 31 October 2026 | (ArtifactDigest text form): inventory `artifact_digest` is written `sha256:<64 lowercase hex>`, as in SEAM-19 §3.14. |
| 0.1 | 31 October 2026 | Round-1 adjudication (no ID renumbered): product dispatch to the statically linked CP-018/CP-019 (nv-stx-storage) and CP-021 (nv-stx-lb) is carried by the new SCC management additions `ProductDispatch`/`ProductDispatchResult`. These carry fragmented `dispatch.proto` bytes, advertised as `HelloAck.capabilities` `mgmt-handler.v1:<role>` (§3.2.1, §3.21.1, §5). SEAM-14 cluster evaluation uses the host-internal operation `internal.auz.evaluate`. Provider processes keep `nvpv/1`. OD-MGT-19 is extended to cross-card reach (default: relay over the data card's `agent.mgmt` and SCC; card-local until decided). CT-MGT-64 is extended. |
| 0.1 | 31 October 2026 | Console registration reconciled with SEAM-23. `console_pairing` claims are created only by `POST /v1/system/console-bindings` (SEAM-23 §3.4.1 and §3.23 now cite §3.17.2). `expected_trust` is glossed as the SEAM-23 `console-pin` (trust reference plus optional SPKI pin), and `channel_enabled` defaults to true. The §3.17.3 sequence carries `channel_enabled`, `Idempotency-Key`, the full flag set and the record numbers. `ConsoleBindingView` fields unknown while `pending` are `Option`. |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: SEAM-16 large-body mirror (OD-MGT-29 closed (d)) and §3.8 package-verification codes; operation-name spelling and backup/restore operation names (SEAM-14 OD-AUZ-09, SEAM-24); `provider-mgmt/<cp>/mgmt.sock` (SEAM-12 0x0063) for handlers hosted by a data service (§3.2.1, §3.20, §11); SCC `Drain`/`DrainProgress` fields and SEAM-26 platform additions; SCC `ProductDispatch` pair for CP-018/CP-019/CP-021 and OD-MGT-19 cross-card reach; console registration per SEAM-23; `artifact_digest` text form; `ADM_PREAUTH_BUDGET` for pre-authentication budget exhaustion (§3.8); CP-023 `svc` leaf `plugin-worker/q/cp-023` and SEAM-12 E-23 for the KMS hop (§3.21.3, §11, OD-MGT-08). No ID renumbered. |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2 (`console_pairing` consume effect): the §3.17.1 claim-kind row for code 1 now says that redeem moves the pending `ConsoleBinding` `0x8021` (journaled with its `console_pairing` `EnrollmentClaim` `0x8023` by `POST /v1/system/console-bindings`, §3.17.2) to `active`, in one batch with `ConsumedClaim` `0x8020`, the `IdentityFloors` `0x8013` update and audit. This matches §3.17.2, §3.17.3 and SEAM-23 §3.4.1, §3.5.1 and §3.5.2. The row no longer says that redeem creates the binding. No OD added, changed or closed; no ID renumbered. |
| 0.1 | 31 October 2026 | operator decisions D1-D23 recorded; OD-MGT-30 closed at (a), one process for `nv-stx-agent` and its built-in management host, interpretation, MVP text unchanged (operator decision, 31 October 2026 (D16); same decision as SEAM-19 OD-DEP-18), with the header services row and the §11 SEAM-19 row citing the closure; §9 M0 row amended to the M0 plan's reading: the zero-plugin host is built by DEV-0 and proven by M0 on the DEV-0 increment (WP-D0-12; WP-M0-20 task 1) (operator decision, 31 October 2026 (D17)). Version stays 0.1 (pre-freeze draft); no M0 §11 recommendation is routed to this seam; no ID added, renumbered or removed. |
| 0.2 | 1 November 2026 | ripple of SEAM-19 0.2 (the on-card debugger is GDB via the channel; operator answer, 1 November 2026, DEV-1 OQ-D1-05). §3.18.4: `dev.processes.attach` queues SEAM-19 `LaunchDebugger`; it opens a SEAM-23 §3.9.2 `REQUEST` stream on which `gdbserver` stdio travels as `DATA` frames under `WINDOW_UPDATE` (no new frame kind; OD-MGT-32 (a)); `detach`, grant expiry, a mode/epoch change or channel loss ends the stream and issues `StopDebugger`; the grant, not the `DevBinding` TTL, bounds the stream; the stdio relay is stream-scoped, binds no socket and holds no credential, so it is not a resident debug relay (INV-CON-38); audit before acknowledgement with the existing `dev.debug.attached`/`detached` kinds; `attach` needs the `Attach` capability; the live-core-stepping paragraph names GDB `gdbserver` from the same `debug-tool` artifact. SEAM-17 owner review (nv-stx3, #22) R1-R3 applied. No ID added, renumbered or retired; no route changed. |
| 0.3 | 1 November 2026 | (lane nv-stx3, from the WP-M0-14 Gate A/B default record R-1; rebased onto the 0.2 above): OD-MGT-27's recommended default changes from (a) to (b). `/v1/health` now needs a session (§3.11 table row and a new §3.11 rule for the window before any local account exists), because MVP §3 L185 keeps TLS and authentication on a private management interface and MVP §18 L1282 needs only an answering health endpoint. CT-MGT-70 is appended (both halves); a §14 trace row is added. OD-MGT-27 stays open (WP-M0-07 records it). No ID renumbered or removed. `seam-catalogue.toml` and the `nv-stx-mgmt-api` `SEAM_VERSION` constant move to 0.3 with this version; no schema file of SEAM-17 exists yet. |
| 0.3 | 1 November 2026 | (D25-D29 sweep, lane nv-stx as doc owner): the DMS qualification row names the D26 pin (DOCA 3.5.0098); session lifetimes and the 30-minute measurement windows are unchanged; version unchanged (editorial, no contract change). |
| 0.4 | 1 November 2026 | (WP-M0-07 Gate A pass, lane nv-stx; M0 stage plan Gate A table, D20): OD-MGT-01, -03, -04, -05, -06, -07, -09, -13, -16, -17, -18, -20, -21, -25, -27 ((b), as since 0.2), -31, -32 and -33 closed at their recorded defaults, each row keeping its default text as the record. The conditions in lane nv-stx3's note are met or carried: SEAM-02 has retired `ug` 0x001C (OD-MGT-18); `DevBinding` already uses SEAM-23's relative `ttl_ms` (OD-MGT-32); `num-bigint` adoption passes SEAM-01's dependency policy in the PR that adds it (OD-MGT-25); SEAM-01 registers `dev-failpoints` when it is first implemented (OD-MGT-21). Partner rows carrying the same answers close in their own passes: SEAM-23 OD-CON-05, -06, -18 and -21 and SEAM-13 OD-ID-11 (WP-M0-08), SEAM-12 OD-NET-05 and SEAM-14 OD-AUZ-14 (WP-M0-07), and the SEAM-19 pointers OD-DEP-24 and -25. OD-MGT-10 and -12 (closed in draft) are confirmed and OD-MGT-30 (closed, D16) is recorded, with their rows unchanged. No route, type, code, invariant or test changed. |
| 0.5 | 1 November 2026 | (lane nv-stx2, WP-M0-03 Gate A inputs; nv-stx owner review): §3.18.5's mapping of COV's `valid / failed / NO DATA` (COV §2 L62) counted `HarnessFailure` as *failed*, which is SEAM-01 OD-WS-17's rejected option (c) and contradicts MVP §18 L1289. It now maps `HarnessFailure` with `NoData` to NO DATA, never *failed*; `D/runs` still reports the two separately (PDE §6 L133), as SEAM-01 0.12 closes OD-WS-17 in draft at (a), the decision this seam co-decides (`D/runs`). `RunOutcome` and every route, code, invariant and test are unchanged. |
| 0.5 | 1 November 2026 | (SEAM-20 0.5 sync, lane nv-stx4 for the doc owner lane nv-stx): the §3.24.3 reference copy of the exit table follows SEAM-20 0.5. Row 12 now reads "`outcome_unknown`; any kind with `effect = unknown`", and row 13 names its three kinds. SEAM-20 is normative and this seam adds no codes, so the version is unchanged (editorial, no contract change). |
| 0.6 | 2 November 2026 | (D35 contract PR (a), lane nv-stx as doc owner): the `generic-host` deployment profile (operator directive D35; XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026; D35.2 pending with the operator). New §3.29 "Deployment profiles (D35)" cites MVP §24 and SEAM-19 §3.28. The signed core-only package becomes one per (profile, architecture), and SEAM-19 §3.28.2 refuses an install of the other profile. Card PDK evidence is unchanged, and PDK use on a generic host is generic-host evidence only. Routes stay keyed by `node_id`, the agent/console split is unchanged, and `/accelerators` reports none on a generic host. Same-line `bluefield` markers are on four §3.28 rows (the core-only package, replacement enrollment, the PDK target and `nv-stx-plugin dev`). No ID added. No BlueField rule is relaxed. The rules tagged "D35 item 2" (per-profile packages and the install refusal, the `generic` transport-profile gate behind OD-TR-19, the repro-bundle fields) are not implemented yet. |
| 0.7 | 2 November 2026 | (lane nv-stx as owner; the XO's queue item (2); MASTER_PLAN S0.7 and the §2 D35 track):<br>- **The OD-TR-19 configuration-time refusal** (SEAM-09 OD-TR-19 (a); XO ruling R-J, which makes it a hard precondition of SEAM-09's `generic` profile). It is a new paragraph after the §3.20 table, "Transport profiles".<br>- Both edges call SEAM-09 0.4's `check_profile_config`: setting a profile on `S/transport-profiles`, and admitting or enabling a `RemoteBulkTransport` provider through `/v1/system/plugin-installations`.<br>- The facts come from authority state: the node's one deployment profile (SEAM-19 INV-DEP-58) and its installation state. Unavailable facts fail closed with `MGT_VALIDATION_UNAVAILABLE`.<br>- Each edge is one atomic read, check and commit against the node configuration revision, so a concurrent change gets `revision_conflict`. A multi-node change is all or nothing.<br>- SEAM-09's per-request `ProfileBypassesRdma` stays as defence in depth.<br>- **The §6.1 MGT codes** append ordinals 16-18: `MGT_TRANSPORT_PROFILE_NOT_FOR_NODE` and `MGT_TRANSPORT_PROFILE_BYPASSES_RDMA` (field-error codes, `validation_failed`, 422) and `MGT_TRANSPORT_PROFILE_CONFLICT` (`state_conflict`, 409). SEAM-20 0.8 classifies them in its §3.6 MGT table.<br>- **§3.29.** The `S/transport-profiles` row points at the new paragraph. `generic` stays unconfigurable until the M1 route code implements the call site.<br>- **§3.16.2: the packed form of the release descriptor** (owner ruling of 2 November 2026 on nv-stx4's WP-D1-06 task 4 Q5). The descriptor packed in an artifact omits `release_id` and `artifact_digest`, which are circular with the artifact digest, and its `package_id` must equal the manifest's. The registered form takes all three from the verified release.<br>- **§3.20 NVIDIA-integrations row.** It records OD-NVP-03 as closed in draft at (a) by SEAM-26 0.4 (#265, merged), which I confirmed as owner on #265. The routes were already registered here.<br>- **Out of scope.**<br>- The OD-TR-19 row state in SEAM-09 §12 and the schedule is SEAM-09's owner's.<br>- The route code and `schemas/errors/mgt.v1.toml` come with the first code that raises MGT codes.<br>- No INV, CT or OD is added, renumbered or retired. Existing ordinals are unchanged. `nv-stx-mgmt-api` `SEAM_VERSION` moves to 0.7. |
| 0.8 | 2 November 2026 | (lane nv-stx3, WP-D0-06 slice 1, MASTER_PLAN §5 S1.6; reviewer nv-stx as seam owner): the §3.4 `ResourceMeta` member types are defined. nv-stx4's WP-D1-03 `UpgradeView` (§3.15) embeds `ResourceMeta` and `Problem` and was blocked on the four gaps.<br>- **Defined:** `ResourceKind` (a validated `String` newtype that replaces the sketch's `&'static str`, which could not deserialize), `ParentRef`, `AuthorityScopeWire`, `Rfc3339Millis` (exactly `YYYY-MM-DDTHH:MM:SS.sssZ`), `Link` (`rel` grammar and a same-authority absolute-path `href`) and `Revision`.<br>- **`revision` on the wire is a decimal string**, not a JSON number, following SEAM-02's generation text form (§3.16, INV-DM-22). The Rust value is still a `u64` of at least 1, and the ETag is unchanged (`"r<revision>"`). There is no code or fixture yet that used the number form.<br>- **Tolerant read** for response types restates the §5 "Response schemas" row at the type level: unknown members are ignored on read and never emitted.<br>- `Problem` in `Convergence` is the SEAM-20 §3.21 model, which SEAM-20 §3.1 places in `nv-stx-errors` (`map/problem.rs`). `nv-stx-mgmt-api` re-exports it, so there is no second definition and no SEAM-20 change. `nv-stx-mgmt-api` gains its edge to `nv-stx-errors` (L1 to L0) and lists SEAM-20 in `seams-consumed`.<br>- **Not in this slice:** `Convergence`, `ExecutorStatus`, the `problem.v1.schema.json` file and the management OpenAPI components. They come with the first route code.<br>- No INV, CT or OD is added, renumbered or retired. `nv-stx-mgmt-api` `SEAM_VERSION` moves to 0.8. |
| 0.9 | 2 November 2026 | (lane nv-stx4, WP-D1-03 task 2 slice 3a; nv-stx owner rulings D-A and D-B of 2 November 2026; drafted as 0.8 and renumbered after #355 took 0.8):<br>- **§3.15 request and check JSON.** The `UpgradePlanRequest` sketch's `drain` and `PlanCheck` comments become normative JSON.<br>- `drain` is internally tagged, `required` with `deadline_s ≥ 1` or `not_required`.<br>- A `PlanCheck` has an append-only `name` (clients tolerate unknown names), a closed `result` and an optional `detail` of at most 1024 bytes with no secret.<br>- Unknown fields are refused.<br>- **Types.** `artifact_kind` is SEAM-02 §3.7c's `ArtifactKind` (new in SEAM-02 0.15, the §3.7b precedent). `staged_artifact_digest` is SEAM-02 §3.7b's `ArtifactDigest`, in place of the sketch's `Sha256Digest`: the staged artifact's identity is SEAM-19's `artifact_digest`. `expected_config_generation` is `ConfigGeneration`.<br>- **Generation JSON form.** The three expected values travel as decimal strings (INV-DM-22). SEAM-19's `core_generation` counter is carried the same way, as canonical decimal. This is nv-stx4's reading of INV-DM-22 and the D-B rulings did not cover it, so it is flagged for the owner's review in the PR.<br>- **Added:** CT-MGT-71. No INV or OD is added, renumbered or retired.<br>- **Code.** `nv-stx-mgmt-api` gains an L0 edge to `nv-stx-types` (feature `serde`), and its `upgrade` module gains `UpgradePlanRequest`, `DrainPolicy` and `PlanCheck`. `SEAM_VERSION` moves to 0.9. `UpgradeView` follows in slice 3b, now that WP-D0-06's `ResourceMeta`/`Problem` are on main. |
| 0.10 | 2 November 2026 | (lane nv-stx4, WP-D1-03 task 2 slice 3b; nv-stx owner rulings Q1-Q4 of 2 November 2026):<br>- **§3.4.** A new rule: `ResourceMeta` is flattened into every resource object. A resource schema never declares a member named like a `ResourceMeta` member; a collision is a schema error.<br>- **§3.15 view rules.**<br>- `meta.kind = "core_upgrade"`, `meta.id` = `upgrade_id`, and `lifecycle_state` = `state`.<br>- `unsafe_boundary_passed` follows `state`, and the request is `core`.<br>- `failure` appears in exactly the two failed states and `activation_uncertain`. In `activation_uncertain` it is `outcome_unknown`, `effect: unknown`, reconciled by the operation.<br>- The three digests are `ArtifactDigest`.<br>- **Added:** CT-MGT-72. No INV or OD is added, renumbered or retired.<br>- **Code.** `nv-stx-mgmt-api::upgrade` gains `UpgradeView` (with `ResourceMeta` flattened), `CORE_UPGRADE_KIND`, `ViewInconsistent` and `UpgradeView::check()`. `SEAM_VERSION` moves to 0.10. |
| 0.11 | 2 November 2026 | (lane nv-stx4, WP-D1-03 task 2 slice 4a; nv-stx's follow-up from the #428 review):<br>- **§3.15:** an `activation_uncertain` failure must have the `code` `outcome_unknown`. Another kind with `effect: "unknown"`, such as `internal`, is not this outcome. The bullet already named the kind; 0.10's `check()` did not enforce it.<br>- **CT-MGT-72:** the DENY list adds an `activation_uncertain` whose problem has `effect: unknown` and a code other than `outcome_unknown`. No INV, CT or OD is added, renumbered or retired.<br>- **Code:** `UpgradeView::check()` compares the code with SEAM-20's generated `ErrorKind::OutcomeUnknown.public_code()`. `SEAM_VERSION` moves to 0.11. |
| 0.12 | 2 November 2026 | (lane nv-stx4, WP-D1-03 task 2 slice 4b; nv-stx owner rulings Q1-Q8 of 2 November 2026):<br>- **§3.15, plan-check evaluation.** The six checks partition SEAM-19 §3.15 steps 1-14 exactly; the table is marked `plan-check-partition`. Each check carries an extra rule:<br>- `artifact_kind` for `target_identity`;<br>- the three expected values for `generations`;<br>- the epoch for a development acceptance under `signature_policy`;<br>- running data roles against `not_required` for `drain`.<br>- **Evaluation:** per-step outcomes (pass, fail with its code, not run), with a not-run step failing closed. The persisted mode only.<br>- **What a fail does:** a failing check refuses POST, and a newly failing one at `/start` means `failed_before_boundary`. The problem member carrying the checks at POST is left to the route.<br>- **Added:** CT-MGT-73. No INV or OD is added, renumbered or retired. SEAM-19 §3.15 is cited, unchanged.<br>- **Code:** `nv-stx-mgmt-api::upgrade` gains `StepOutcome`, `PlanFacts`, `PLAN_CHECK_STEPS`, `plan_checks()` and `plan_passes()`. `SEAM_VERSION` moves to 0.12. |
| 0.13 | 3 November 2026 | (lane nv-stx4, WP-D1-03 task 4; with SEAM-19 0.25 in the same PR; renumbered at merge in merge order):<br>- **Why:** §3.15 said "reconciled by stable ID and loaded digest", and nothing defined the rule.<br>- **§3.15:** a "Reconciliation after a restart" paragraph names `upgrade::reconcile` and SEAM-19 §3.18.2's table.<br>- **Added:** CT-MGT-74. No INV or OD is added, renumbered or retired.<br>- **Code:** `nv-stx-mgmt-api::upgrade` gains `Loaded`, `Gate`, `ReconcileInputs`, `Reconciliation`, `reconcile()` and the three DEP code constants. `SEAM_VERSION` moves to 0.13. |
| 0.14 | 3 November 2026 | (lane nv-stx4, WP-D1-03 task 5; with SEAM-19 0.26 in the same PR; stacked on 0.13, renumbered at merge in merge order):<br>- **Why:** nv-stx's #492 review required that the `committing` gate survive an agent restart.<br>- **§3.15:** the reconciliation paragraph names `upgrade::committing_gate` and SEAM-19 §3.18.2's gate rule.<br>- **Added:** CT-MGT-75. No INV or OD is added, renumbered or retired.<br>- **Code:** `nv-stx-mgmt-api::upgrade` gains `committing_gate()`. `SEAM_VERSION` moves to 0.14. |
| 0.15 | 4 November 2026 | (lane nv-stx3, WP-D0-05 S4b; with SEAM-14 0.15 (nv-stx7), on whose PR it stacks; provisional, renumbered at merge in merge order):<br>- **Why:** S4b persists the node activation claim in the host journal, and nothing defined `0x8023`'s bytes. nv-stx ruled on 4 November 2026 that a failed `write()` or `fdatasync()` is an unknown outcome, not "nothing applied".<br>- **§3.13.1:** a new paragraph gives the `0x8023` payload, version 1. It has the envelope `{1: kind, 2: body}` and the kind-4 `node_activation` body (`claim_id`, `secret_hash`, `secret_generation`, `state`, `consumed_by`, `rev`, `realm`). It also names the fold rules that count as corruption, and the codec home, `nv_stx_auth::node::journal`. The owner column is unchanged and still copies SEAM-19.<br>- **New schema:** `schemas/records/mgmt/host-journal-mgt.v1.cddl`.<br>- **Persist failures (§3.6, the §3.8 `MGT_LOCAL_PERSIST_FAILED` row, §3.28):** the code now covers only a batch refused before its first write. A failed `write()` or `fdatasync()` is SEAM-20 `ERR_OUTCOME_UNKNOWN` with a `ReconcileRef::Operation` (SEAM-20 INV-ERR-13). The registered message ("nothing was applied") already says this.<br>- **IDs:** no INV, CT or OD is added, renumbered or retired.<br>- **Code:** `SEAM_VERSION` moves to 0.15. The codec lands in nv-stx-auth, whose `seams-consumed` gains SEAM-17. |
| 0.16 | 5 November 2026 | WP-D0-05 S4c-1, the local claim routes' contract. Drafted by lane nv-stx3 and HELD for nv-stx, the approver. It applies nv-stx's rulings P1, P9 and P12 and nv-stx7's P5 (4 November 2026), and the XO's ruling P6; P10's per-uid attempt budget was withdrawn in nv-stx's #650 review (M3). The version is XO-assigned (5 November 2026). It cites SEAM-18 0.10 (#626, on main) and goes with SEAM-20 0.26 and SEAM-18 0.11 (the S4c-1 nv-stx PR), whose §3.16 binding-digest and §3.7 folding text it relies on. No code changes: S4c-2 implements it.<br>**§3.10.5 (new), the two `LocalOnly` routes on `agent.mgmt.local`:**<br>- `POST /local/v1/node/claim` and `POST /local/v1/node/claim-info`. Claim-info was `GET` and becomes a mutation, because it renews. Both take SEAM-14's `ClaimProof::LocalRoot` (SEAM-14 §3.19 S4-1; no second proof type is defined here), and the renewal takes the same proof as the consume.<br>- Each route defines its request and response JSON, and every refusal uses a registered code (`MGT_LOCAL_ONLY_OPERATION`, `ERR_IDEMPOTENCY_KEY_REQUIRED`/`_INVALID`/`_REUSED`, `ERR_MALFORMED_MESSAGE`, `MGT_FIELD_INVALID`, `AUZ_BOOTSTRAP_CLOSED`, `MGT_LOCAL_PERSIST_FAILED`, `ERR_OUTCOME_UNKNOWN`, `TEL_AUDIT_RESERVE_FULL`, `AUZ_DEPENDENCY_UNAVAILABLE`). There is no "in progress" answer.<br>- Neither route has an attempt budget or answers 429: the caller is proven by `SO_PEERCRED` uid 0, SEAM-14 §3.5.1 never throttles `node-root`, and §3.17.1's consume budget belongs only to `POST /v1/system/enrollment-claims/{claim_id}/consume`. A mistyped body never burns the claim. The connection cap is the only pre-authentication limit.<br>- On the two claim routes the refusal order is fixed (the framing refusals apply to every peer on every route of the listener): head refusals (a head over 64 KiB, a malformed request line or header) answer 400 for every peer, then a non-root peer's 403 `MGT_LOCAL_ONLY_OPERATION`, and on the claim routes every other refusal is reached by uid 0 only (CT-MGT-77 pins both sides).<br>- A replay whose account or verifier no longer exists fails closed with 409 `ERR_IDEMPOTENCY_KEY_REUSED`, never a re-run (SEAM-17's rule; CT-MGT-78). CT-MGT-79 adds the no-attempt-budget case.<br>- `Idempotency-Key` is required on both routes ([ARCH] ADMIN §3 L100). The consume batch names the `LocalAccountVerifier` (`0x8060`) and the claim's consumed state.<br>- A replayed consume omits `session`; only a fresh consume whose session issue failed carries `session: null`.<br>- The consume's session is a `LoginResponse` whose `restricted_host_maintenance` is set, minted at `CredentialGeneration::FIRST`. A session failure after a durable consume gives 201 with `session: null` and the warning `login_required`.<br>- The bounded HTTP/1.1 framing is P1, with existing codes and no 408. It refuses `Expect` and pipelined bytes seen before the handler runs, and holds 16 connections at most: 4 per non-root uid and 15 for non-root peers together, so uid 0 always has one (INV-MGT-57).<br>- The two routes are named secret-bearing (P12): their `0x0042` result is `{http_status, resource_id}` only, and their `body_digest` is computed with the claim's `password` removed, so no fast password hash is at rest. A changed body still conflicts ([ARCH] ADMIN §3 L100): a replay checks the password against the account's `LocalAccountVerifier` and answers 409 on a mismatch. A matching replay carries `secret_not_replayed` (INV-MGT-56). The `0x0040`/`0x0042` CDDL lands with its codec in S4c-2.<br>- The claim secret's text form `nvx1c_` (spelling owned here) satisfies SEAM-17's half of SEAM-14 OD-AUZ-31's default (a), which stays open in SEAM-14. The lifetime is the new OD-MGT-37, default (b), a boot-bound monotonic lifetime (SEAM-14 OD-AUZ-32).<br>**§3.10.3:** the secret is never at rest; claim-info renews and shows a fresh secret. The withdrawn `node claim --renew` and the "root-only file" are gone. A provisioning record holds no secret.<br>**§3.10.4:** claim-info is `POST`, and the route side of SEAM-18 §3.7's refusal folding is added: one record per key per 60 s, written at the first refusal and carrying the previous window's count in `suppressed`, keyed by uid, TCP `SourceKey` or console binding, in a table of at most 1,024 keys per transport plus an overflow key, with a crash's bounded loss stated; `x-nv-stx-sudo-user` names the CLI's `SUDO_USER` hint; `route` is the path template or `unrouted`; the `transport` values; the refusal comes before any handler.<br>**§3.2:** MGT operation codes for audit field 10 (`audit_code`, append-only, never 0): 1 `unrouted`, 2 `local.node.claim`, 3 `local.node.claim_info` (SEAM-18 0.10 §13).<br>**§3.23:** the `mgt.claim.renewed` and `mgt.local_only.refused` rows and `MgtCommon`. Their bytes stay in SEAM-18's `audit-event.v1.proto` until S4c-2 moves them to `mgt-audit-details.v1.proto`, with no byte changed.<br>**§3.1 rule 2, §3.8 row 8, INV-MGT-03 and CT-MGT-03:** 421 `MGT_AUTHORITY_MISMATCH` now covers only a route not served at the endpoint's authority. A token bound to another audience is 401 `AUZ_TOKEN_INVALID`, like an unknown token. These are nv-stx7's #607 review asks; no code raised the old mapping.<br>**§3.6:** how the host tells a journal refusal from a dependency failure (`AUZ_DEPENDENCY_UNAVAILABLE`) and from an unknown outcome.<br>**§3.9:** the warnings `secret_not_replayed` and `login_required`.<br>**§3.13.1:** the forbidden content now includes tokens and claim secrets in `0x0040`/`0x0042` results.<br>**§3.10.2:** the `nvx1c_` claim-secret row. **§3.24.2:** `node claim-info` is hand-written. **§14:** a source-trace row for §3.10.5.<br>**New rows:** INV-MGT-56 and -57, CT-MGT-76..79 (the S4 gates S4-8, S4-9, S4-10 and S4-11), OD-MGT-37, registered in README §9 and the open-decision schedule.<br>**Owed to S4c-2:** the `MGT_AUTHORITY_MISMATCH` message text in `mgt.v1.toml` and the generated `mgt.rs`, and its retry reason after the 421/401 split, corrected with the code; the SEAM-12 §3.7 pre-authentication row for `agent.mgmt.local`, whose values SEAM-17 sets here; the operation names and `audit_code`s of the other `LocalOnly` routes. |
| 0.17 | 5 November 2026 | (lane nv-stx4, WP-D0-04 task 9; XO allocation of 5 November 2026; reviewed by nv-stx3, the SEAM-17 owner; merges after #650's 0.16, which holds OD-MGT-37):<br>- **§3.11.1, the JSON form of `Measured<T>`.** The section gave only the Rust shape. The wire form is now an internally tagged object: `{"status":"measured","value","interval_s","method","as_of"}` or `{"status":"unavailable","reason"}`. `method` and `reason` are non-empty, `interval_s` is at least 1, and `as_of` is §3.4's `Rfc3339Millis` (UTC, `Z`). An unknown `status`, a missing member or an unknown member is refused, and there is no default value (INV-MGT-44). Code home: `nv-stx-mgmt-api::footprint`.<br>- **The `T`s and their `value` forms:** `u64` is always a canonical decimal string (a JSON number, `"05"`, `"-1"`, `"+1"`, `""` and values above `u64::MAX` are refused); `u32`, `u16` and `u8` are JSON integers; `Decimal` is §3.16's `ExactDecimal` canonical string. There is no float `T`, so adding one needs a new version.<br>- **OD-MGT-38 (new), closed in draft (b), SEAM-17 owner ruling, 5 November 2026:** every `u64` value is a decimal string, whatever its size. Option (a), a JSON integer with `unavailable` above 2^53 - 1, is recorded and rejected.<br>- **Why:** SEAM-19 §3.23's `FootprintReport` (task 9) carries `Measured<T>` fields, and a wire contract cannot be left to a serde default.<br>- **Unchanged:** the Rust shape, `Footprint`'s fields, `FootprintState` and every route. |
| 0.20 | 5 November 2026 | SEAM-23 OD-CON-29's SEAM-17 half (lane nv-stx3; the XO's number 0.20 of 5 November 2026; with SEAM-23 0.6 and SEAM-20 0.28, stacked on #707, SEAM-13 0.32). Text only. **§3.17.1 kind 1 (`console_pairing`):** redeem sets the keys SEAM-23 §3.5.1 reserves for non-pending records except `binding_generation`, which is the card's reservation (binding floor + 1), already in the pending record as key 6; the delivered value must equal it, otherwise `CON_OWNER_CONFLICT`, refused alone (SEAM-23 §3.4.4; SEAM-13 0.32 §3.16 rule 1); the active frame carries no key 22 or 23: the clamp map stays on the reservation frame (SEAM-23 §3.5.1, nv-stx's LOW-B on #707). **Kind 2 (`transfer`):** `old + 1` is replaced by the card's reservation, binding floor + 1, accepted by the console (SEAM-23 §3.4.2), carried in the new binding's pending record from the transfer's create. **Kind 3 (`reauthorization`):** reserves nothing, and a binding a held `ConsoleBinding` entry covers is refused (SEAM-23 §3.6.3). **§3.17.2 Register and Transfer rows:** the synchronous refusals before the pending batch, nothing journalled or sent, in SEAM-23 §3.4.1's order: `DM_GENERATION_OVERFLOW` (binding floor = `u64::MAX`), `ID_REVOCATION_FEED_STALE` (after a restart, before the first verified feed snapshot, unless the card has no feed) and `CON_CLAMP_MAP_FULL` (the clamp map the reservation must write would hold more than 64 entries after settled entries are pruned; a map of exactly 64 that the reservation does not grow succeeds). No new MGT code: each is the `detail_code` of a SEAM-20 §3.21 problem document. No route, operation name, INV, CT or OD changed |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 8 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | `nv-stxctl plugins upload` as #988 (WP-D0-07 S1.7 PR-3) built it (notes from lane nv-stx3): §3.24.2 lists `plugins upload <file.nvx> [--resume <upload_id>]`, `uploads show` and `uploads delete` and says the reservation comes only from the artifact and a resume plans from the server's `received`; §3.14.2 names the digest-derived `Idempotency-Key`s `ik_nvstxctl_r_` / `ik_nvstxctl_c_` + the first 32 hex digits; §3.24.3 states the command's exits (17 at the 300 s poll deadline while `completing`, 12 for a sent mutation with no answer); clarified in place at 1.0, no route, code or exit code added |
| 1.0 | 7 November 2026 | §3.2 `audit_code` row 4 `package.upload`, the `action` of the J1 `ext.package.verified` / `ext.package.rejected` / `ext.package.upload_aborted` records since #1007 (owner text nv-stx4; XO ruling (a)); the next free code, clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.2 `audit_code` rows 8 `auth.sessions.create` (`POST /v1/auth/sessions`) and 9 `auth.sessions.delete_current` (`DELETE /v1/auth/sessions/current`), as #1015 built them (lane nv-stx4; S1.11); the next free codes after 4 (5 and 6 dev-mode and 7 are nv-stx3's); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.18.2 adds the development-mode refusal reason `transition_not_allowed` (enable from `Disabling`, or disable outside `Development`; DEP, SEAM-19 §3.21), as #1027 built it (lane nv-stx3, S1.7/S1.8); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.10.5 `claim-info`: `spki_sha256` is the lowercase hex SHA-256 of the MK certificate's SubjectPublicKeyInfo, a host without it answers `AUZ_DEPENDENCY_UNAVAILABLE` before renewing, and the 200 carries `cache-control: no-store`; §3.10.4 a non-root claim-info refusal is `mgt.local_only.refused` with action 3 in that route's own fold; §3.24 the CLI verb `sudo nv-stxctl node claim-info [--socket <path>]`, as #1038 built it (lane nv-stx4, S1.5/S1.11); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.18.2: disable answer, step names, stale-epoch 409 on upload complete, `STATUS=` text (#1056); open item on `DevelopmentModeView` `trust_domain`/`root_fingerprint` (#1060); clarified in place at 1.0 |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1103, #1122, #1126, #1153, #1156, #1171, #1192, #1193, #1201, #1206, #1210, #1217 and #1222 (route registry and OpenAPI, capabilities and readiness, node show, health, roles and services, operations, trust show, console-binding routes): §3.2, §3.7, §3.8, §3.11, §3.12, §3.13.1, §3.14.2, §3.17.2, §3.17.3, §3.24, §3.24.1, §3.25, §3.26. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | §3.2 the `audit_code` table holds the full register, 1-22 (SEAM-17 owner ruling, lane nv-stx3: 7 retired and never assigned, 13-21 assigned to in-flight PRs, 22 `core.enable`, whose code fix from 1 is owed); §3.18.5 the `core-bootstraps` routes of #1227 (lane nv-stx4; PDK console only). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1260 (S1.6 S6j, lane nv-stx3): §3.12's Node row records `GET /v1/system/nodes/{node_id}/resource-ownership` (`system.nodes.resource_ownership.get`) as served, with the authority of `/roles` and 503 when no registry is attached; body SEAM-26 §3.26 view v1; CLI `node ownership list`; CT-MGT-35 counts 25. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Lane nv-stx3's pilot row of merged #1310 (S1.6 S6m): §3.12 Evidence row, `GET /v1/system/audit` (`system.audit.list`) served on agent.mgmt, node.admin, not channel-delegable in v1, query v1 `page_size` 1..=500 (default 100) and `cursor`, 422 `MGT_FIELD_INVALID` for any other parameter, the identical 400 `MGT_INVALID_CURSOR` for every bad cursor; CT-MGT-35 counts 28; CLI `system audit list`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1387 (S1.18-1 follow-ups, lane nv-stx3) and #1405 (lane nv-stx3): §3.11, API-B04's capabilities member follows the hosted CP-023 provider: not hosted gives `feature_not_installed`, hosted but down `provider_unavailable` (naming `product_admin`), and running gives the row's own `planned`. §3.14 Reserve: an aggregate refusal (the reservation sum or the session count) is the transient `ERR_RESERVE_EXHAUSTED` (`after_change`), and a single reservation over the whole budget stays 413 `ERR_LIMIT_EXCEEDED`. Reconciling this with SEAM-19 §6 `DEP_STAGING_BUDGET_EXHAUSTED` is owed until SEAM-19 classifies it. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | Lane nv-stx3's rows of merged #1321, #1328, #1337, #1345 and #1356: §3.2 audit_code 22 `core.enable` as built, closing the register's finding (next free 25); §3.4 tolerant response views in `trust`/`ownership`/`topology`; §3.25 LocalOnly rows out of the network OpenAPI; §3.12 the audit read window (page window outside the store locks, one retry, then 503); §3.11 `FeatureStatus` `code` and `missing` (R1 consistency, R5 precedence) and the `VerificationPolicyView` object form; §3.26 `owner.provider` drives `feature_not_installed`; §3.22 `GET /v1/system/config` v1 body, with `generation` `"0"` carried by `DesiredGeneration` because `ConfigGeneration` is non-zero; §3.24.1 nv-stxctl profiles and the `config show` verb (§3.24.2 `config get` renamed). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Lane nv-stx3's row, as SEAM-17 owner: §3.23 `GET /v1/system/metrics`, operation `system.metrics.get`, node authority, `Builtin`, `node.admin`, the SEAM-18 §3.29 text exposition format at system scope only, not channel-delegable in v1. The namespace-scoped `/metrics` stays planned with the cluster endpoint, and the registry row lands with the code. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Operator ruling q78 (lane nv-stx docs row for merged #1627): debugger support removed completely; `DebugGrant`, `DevBinding.grant_id`, `DevelopmentModeView.active_debug_grants` (removed from the view), `dev.grants.*`, `dev.processes.attach`/`detach`/`pause`/`resume`, live core stepping and the `debug-tool` upload kind (reservation now 501 `ERR_UNSUPPORTED`) are retired in place (`stop_debug_attachments` stays as a no-op step name); each item retired in place and never reused. Leftovers removed (XO, adversary panel M0, 10 November 2026): the `DebugGrant` struct sketch, the `dev.processes.attach` → SEAM-19 `LaunchDebugger` mapping, the §3.18.4 debugger and attach-grant clauses, the live core stepping paragraph and the DEV-1 on-demand GDB evidence cell are deleted; the names stay only as one-line retired markers matching code: the permission action `mgmt:system.plugin_packages.uploads.create.debug_tool` (not served), the `debug-tool` upload kind (reservation 501 `ERR_UNSUPPORTED`), `dev.grants.*` and `dev.processes.attach`/`detach`/`pause`/`resume` (not served, not in `DEV_OPS`; `dev.processes.list` stays planned), `DebugGrant` (retired wire type), and CT-MGT-48 reads "Retired (q78)". Clarified in place at 1.0 |
| 1.0 | 9 November 2026 | Merged #1473 (WP-D1-03, lane nv-stx): §3.15 "Local start": `agent.admin.local` serves `POST /local/v1/core/update` `{"artifact"}`, root-only (uid 0 in the initial pid namespace), 202 `{upgrade_id, journal_seq, state, request}`, CLI `nv-stxctl core update --artifact`, running SEAM-19 §3.18's `PackageHost::start_core_update`; its `audit_code` is owed (a refused peer is audited `unrouted` 1). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1619 (S4.14 slice 1, lane nv-stx7): §3.21.3 records `nv-stx-kms backup verify --in BUNDLE --ausk-public PUBKEY`, local to the service binary with no management route, and its one-line stdout (`verdict=VERIFIED` with authority, backup_id, recovery_generation, sections and signatures, or `verdict=REFUSED reason=<kind>`), detail on stderr. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1473 (WP-D1-03) and #1249 (S1.6 S6i): §3.1's `agent.admin.local` row lists every route main serves there: development enable and disable, `POST /local/v1/core/update` and `POST /local/v1/trust/reprovision`, each uid 0 only, the last two also only with the agent in the initial pid namespace (`services/nv-stx-agent/src/mgmt/admin.rs`). c6 had added the core update route to §3.10's socket row only. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1641 (S4.14 task 7 slice 2, lane nv-stx7): §3.21.3 records `nv-stx-kms backup export --state DIR --out FILE --share-fd N...` as a local verb of the service binary with no management route. Shares come only from inherited descriptors, the result is one stdout line (`verdict=EXPORTED` or `verdict=REFUSED reason=<kind>`) and the exits are SEAM-20 §3.26's. It is distinct from the `nv-stxctl keys backup export` route verb. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1254 (WP-D1-01 C1a) and #1287 (T5), on main through #1316 (6685fa674): §3.23 `MgtCommon.origin` gains `http_console` 6 (the console's own `console.api`, C1); §3.17.2 names the console's audit codes as built: 13 `system.console_bindings.revoke`, 14 `system.console_bindings.delete`, 15 `console.enrollment_grants.create`, 16 `console.enrollment_grants.revoke`, 17 `console.enrollment_grants.redeem` (consumed and mismatch), 18 `system.console_bindings.update_delegation` (`con.delegation.updated`, was 10), 21 `system.registered_devices.desired_state.update`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1370 (e73372a3c) and #1377 (6e3ded850), S0.7 WP-M0-07 task 7: §3.2 `RouteSpec` gains `roles`, the node roles a caller must hold (any one; empty = the route's own rule; the restricted host-maintenance session never satisfies one), published per operation as OpenAPI `x-nv-stx-roles`; the registry generator admits only `node.admin`, each once. A `Reserved` row applies its roles before the planned 501 (`session::require_roles`: `node.admin` is the host's node-admin check, any other role refused), so a caller without the role gets 403 `AUZ_DENIED`; `system.upgrades.list` problems gain 403 (401, 403, 501, 503). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | All via combined B 6685fa674, lane nv-stx4, except `me show`. §3.2 audit codes 23 `dev.sessions.start` and 24 `dev.sessions.invalidate` (#1303 T6b). §3.18.4: `DevBinding.principal` is `PrincipalId`, `binding_generation` is non-zero, and a stale epoch is `CON_MODE_EPOCH_STALE` (nv-stx3's T6 ruling of 8 November 2026). §3.18.4 also gains the as-built `DEV_OPS` table and the `dev.capabilities.get` / `dev.state.snapshot` bodies (#1313 T6c, #1316 T6d). §3.18.5: `D/start` and `D/cards/{node_id}/capabilities` and `/state` as built. §3.24.1: the verb `me show` (`me.get`; #1492 ebd125aed). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Merged #1591 (3e66f52d5, WP-D3-21 slice 3; lane nv-stx3's row of 9 November 2026): §3.12 Node group, the empty host's `/services` list gains its sixth entry `nv-stx-provider@cp-020` (`nv_stx_mgmt_api::node::CP020_PROVIDER_SERVICE`), whose state comes only from the agent's CP-020 management-session supervisor, `not_installed` when node.toml does not host it; each provider entry reads only its own supervisor (INV-MGT-06). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | SEAM-17 owner rulings R1-R5 on the PCFG profile (nv-stx3, 10 November 2026), placed as the as-built rule (`nv_stx_mgmt_api::pcfg`, the SEAM-16 V9 admission lint). R1 (§3.16.2): `schema_digest` is the SHA-256 of the JCS bytes of the whole `scopes` array (scope names and order covered), JSON form `sha256:` + 64 lowercase hex. R2 (§3.16.2, §3.16.3, §3.8 code 14): a descriptor outside the profile is refused at admission as `EXT_PACKAGE_REJECTED` `descriptor_invalid` (the packed form's `release_id`/`artifact_digest` too, formerly `MGT_FIELD_INVALID`); `MGT_DESCRIPTOR_PROFILE_UNSUPPORTED` is only a management request naming an unserved `descriptor_version` or profile; `MGT_FIELD_INVALID` is a value failing an admitted descriptor. R3 (§3.16.8): the 512 limit counts schema nodes across all scopes, roots included (so at most 512 fields). R4 (§3.16.3, §3.16.8): `title`/`description` ≤ 1,024 bytes, `enum` ≤ 64 values, the fixed scope order, `$schema` only at a scope's root, normative. R5 (§3.16.3, §3.16.4): every `x-nv-stx-*` keyword is refused at admission until the exact-arithmetic engine ships (INV-MGT-19); the engine slice lifts both. Accepted as written: snake_case `ConfigScope` and `Sensitivity` spellings, exact-number `kind` `integer`/`decimal`, the digest form. New OD-MGT-39..44 for the M0 freeze, each at its interim default (M0 freeze default, SEAM-17 owner ruling 10 November 2026): Widget only the five approved values; no `null` for optional members; `additionalProperties` `false` only; at least 1 scope; canonical step values; `pattern` length in bytes. `schemas/config/pcfg/*` follow after #1789 merges. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | SEAM-17 owner rulings on `/dev/v1` (nv-stx3, 10 November 2026; S0.7 task 4), §3.18.5. (1) `D/os-actions` `POST` and `GET` are served (`services/nv-stx-console/src/api/dev.rs` `os_actions`, on main); their bodies are SEAM-23 §3.20.4 `OsActionRecord`s (console store family 0xC006). (3) A planned `/dev/v1` row answers an authenticated PDK administrator `unsupported_feature` (INV-MGT-34); the concealed 404 is only for an unknown path or a foreign or unknown session ID. Not yet as built: main's console still answers a planned row with the concealed 404 (console follow-up). (5) Provisional names: `D/deployments` (`POST` create, `GET` list, `GET` item), `D/traces`, `D/logs`, `D/events`. The whole `D/debug-sessions` family (create/list/detail/attach/stop) is retired by q78, never reused (owner ruling (a), 10 November 2026, superseding ruling (5)'s attach-only retirement; the row reads as #1637 wrote it); CT-MGT-48 (debug grants, removed from code by #1627) is Retired (q78), never renumbered. The header's `nv-stx-dev.v1.openapi.json` and `schemas/config/pcfg/*` stay Planned until #1796 and #1789 merge. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Daily docs 20261110, rows for merged code. §3.17.2: the console unregister as built (#1664, f65aba775): `system.console_bindings.delete`, `LocalOnly`, node authority, `audit_code` 14, no body and no `Idempotency-Key`, node-root on `agent.mgmt.local` only; 204 for active, revoked and already-removed bindings, 409 `ERR_OPERATION_NOT_CANCELLABLE` for pending or transferring, the concealed 404 otherwise; the teardown batch class (§3.13.1); `console unregister` (§3.24.2). §3.24.2 `plugins import-dir <dir>` (#1613, c7baa7276). §3.24.1 `api matrix` (#1491, 8b070d1a7), with `nv-stxctl api matrix` added to the coverage manifest's discovery `cli_commands`. §3.25 `x-nv-stx-max-body-bytes` (#1505, 5b8dee251). Header: `nv-stx-dev.v1.openapi.json` and `schemas/config/pcfg/*` exist since #1796 and #1789. No ID or code changed; clarified in place at 1.0 [PROPOSED] |
| 1.0 | 11 November 2026 | §3.2 the `audit_code` register past 24 as main writes it (SEAM-17 owner rulings, lane nv-stx3, 9-10 November 2026): 25 (both the agent's `system.plugin_installations.create` and the console's `console.administrators.role_change`, recorded as a finding; the ruled move of the agent's row to 73 is not on main), 28 `console.trust.update`, 29 `console.device_groups.change`, 34 `console.package_sources.change`, 36 `console.package_cache.evict`, 37 the console's package import (name owed), 38 `local.recovery.policy.update`, 39/40 `system.accounts.create`/`.disable`, 55 `recovery.sessions.create`, and 56-70, the console C1 write routes of #1710 (folding #1721/#1727), ruled as 40-54 and renumbered before merge; the shared-code rule (console 28 against card 11). §3.18.5 planned `/dev/v1` rows as built by #1798 (501 `ERR_FEATURE_PLANNED` after the session, action and owner checks); `D/faults` stays a planned row and no console family is allocated for it (owner ruling, 11 November 2026). Codes 71 and up (open PRs) are not recorded. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | Merged #1499 (S0.7 WP-M0-07 task 7, lane nv-stx): §3.12 Auth, the node-local accounts routes as built (`system.accounts.list`, `.create` 39, `.disable` 40; node.admin only, restricted session refused, grants only `node.operator`/`node.read-only`, one batch of `0x8060` plus its J1 record, `Idempotency-Key` required), a disabled account's session answers 403 `AUZ_PRINCIPAL_INACTIVE` on `agent.mgmt`, and the §3.24.1 `nv-stxctl accounts list\|create\|disable` verbs (password from a 0600 file only). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | Merged #1874 (INV-MGT-07/-10, lane nv-stx3): §3.6 durable node-local idempotency as built for `PUT /v1/system/trust` and `POST /v1/system/console-bindings` through the host journal's `0x0042` records (binding digest, record in the mutation's batch, `Idempotent-Replayed` replay, bodies over 1 KiB re-rendered or `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`, capacity 1,024 records or 1 MiB then `MGT_LOCAL_PERSIST_FAILED`), boot-clock retention (SEAM-20 §3.16) and the optional payload keys 18 `boot_id` and 19 `boottime_ns`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 12 November 2026 | Merged #1908 (103face8e, S2.2 tasks 5b, 5c, 5d-a, lane nv-stx4), #1909 (4259febd2, the revoke, lane nv-stx6), #1940 (9341ef8a0, M3), #1969 (e9839f185, 5d-b-3), #1934 (c256f0b74) and #1933 (73fb8b65f, WP-D2-02 task 3): §3.2 audit_code rows 74 `system.plugin_installations.update`, 75 `system.plugin_packages.staged.delete`, 76 `system.plugin_installations.delete` and 77 `system.plugin_installations.revoke`; §3.14.3 "As built": PATCH `desired_state` (`If-Match` `"r<n>"`, 428/412, the provider set stops or starts the unit), the item GET (`InstallationView`, `state_reason`), the staged DELETE (`EXT_PACKAGE_REFERENCED`), the installation DELETE `?teardown=drain\|cancel` (an active installation is drained, then stopped; 200 `InstallationRemoved` with the drain's `operation`; a forced stop ends that operation `failed` `EXT_PROVIDER_STOP_FORCED`, while the removal record and `ext.installation.removed` stay the request-time batch, XO ruling R1; a revoke's key reused is `ERR_IDEMPOTENCY_KEY_REUSED`), the revoke (`RevokeRequest`, v4 record, mode in process only) and a create's preemption of a pending drain (`EXT_REVOKE_STOP_PENDING`); §3.16.7 `config-callback.proto` as built (every message and tag, the interim OPTIONS and VALIDATE bounds, an explicit verdict). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs rows for merged code (lane nv-stx). The §3.24.1 verbs `accounts create` and `accounts disable` take an optional `--idempotency-key`: since #1991 (WP-D1-14 task 3) `nv-stxctl` generates the key when absent and prints the key and its replay command on failure, while the route still requires the header. §3.19's "Journal rebuild" row describes `POST /v1/recovery/journal/rebuild` as built (#2062, S2.18): `ReadOnly(AfterIoError)` only, `apply: false` plans unaudited, `apply: true` cuts, verifies and reopens per SEAM-19 §3.20 and writes `mgt.recovery.journal_rebuilt` (action 88) as the first append, refusals are 503 `MGT_LOCAL_PERSIST_FAILED` or `ERR_OUTCOME_UNKNOWN`, and there is no Idempotency-Key. [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs rows for merged code. §3.2: `audit_code` 85 `system.service_upgrades.create` and 86 `system.service_upgrades.start` (#2045, #2128), 89 `dev.sessions.reset` and 90 `dev.sessions.reseed` (PDK console, `con.dev_session.operation` ops 10 and 11). §3.11: `installed_count` as built (#2110): hostable providers whose deciding `0x8032` record is `active` (enabled or disabled); an undecodable record is 500 `ERR_INTERNAL` on `GET /v1/readiness`, the node view and the support bundle, and `null` (`["integer","null"]`, required) in the `POST /v1/recovery/resume` readiness member. §3.12: `PUT /v1/system/trust` takes a changed `freshness` only with `X-Nv-Stx-Trust-Timestamp` (#2166: ≤ 16 KiB, verified against the stored roots, equal block, strictly greater sequence, two-step rotation, +300 s bound only on trusted time, envelope bound into the idempotency digest, `mgt.trust.updated` fields 6 and 7, 422 in the registry, `trust update --timestamp`), and the operator's M1 trust-model sentence; service upgrades: who (node.admin, or the binding's console delegate under group 4 for plan, start and view, own upgrades only, others the concealed 404) and the plugin-change warning on the plan's 201 and the start's 202 (#2128, #2138). §3.14.2: `nv-stxctl` upload keys bind the stream SHA-256 and size (#2152). No ID or code changed; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116b: SEAM-17 co-owner rulings of 16 November 2026 (nv-stx3; R17-R19 with nv-stx's concurrence as co-owner), recorded as rulings; each section's text follows its code when that merges. (R1, as amended by R16) `DispatchRequest` field 6 is `repeated PathParam path_params` (`PathParam{name=1;value=2}`, #2597) and field 7 `repeated PathParam query`; a path value is 1-128 bytes of visible ASCII 0x21..=0x7E (no space, no `/`), names `[a-z][a-z0-9_]{0,63}`, at most 8; query at most 16 entries, name 1-64 bytes, value at most 1024 bytes; any breach is the single `DispatchRefusal::PathParams`, 422 `MGT_FIELD_INVALID` naming the field and never the value; an inner hop answers `ERR_MALFORMED_MESSAGE` with a warn. (R2) Plugin installation view (#2624): for a caller that is not a node admin, `superseded_by` is present only when the successor was created by the caller's own binding (`created_by`, INV-MGT-09), otherwise absent (never null); a node admin always sees it. (R3) `current` means the run set's selection (`provider_run::selection`) names the installation; whether it runs is `state`/`desired_state`. (R4) A ProductDispatch row's registry `action` (`mgmt:<operation>`) may differ from the SEAM-14 action the role evaluates; the published `x-nv-stx-action` is then descriptive, not grantable. (R5) `GET /v1/system/diagnostics` (`system.diagnostics.get`, node authority, the policy of `system.footprint.get`): `{node_id, observed_unix_ms, components:[{name, kind, state, detail?}], truncated?}`, `kind` in service/role/health/provider/scc, sorted by (kind, name), at most 128 entries, each built by the code of its source route; a missing source reads `unavailable`, no source at all is 503; `detail` at most 256 printable bytes, never S3 or S5 class data; CLI `nv-stxctl system diagnostics show`. (R6) §3.21.1: `ScMessage.body` tag 10 `StorageDiscoveryQuery`, tag 11 `StorageDiscoveryReport` (at most 64 entries sorted by `mount_ref`, `truncated`, `observed_unix_ms`, `request_id`, `error`; one 64 KiB packet; entries mirror SEAM-04 `StorageDiscovery` from cp-014's read-only `discover_host`); route `GET /v1/system/nodes/{node_id}/storage-discoveries` with inventory's policy, 503 when storage is absent, slow (4 s), errs or is malformed, never an empty list. (R9) Tag 12 `NamespaceMetricsQuery` (agent to lb) and tag 13 `NamespaceMetricsReport` (lb to agent), each packet at most 64 KiB, `MAX_FAMILIES` 1024 and `MAX_SAMPLES` 4096 per snapshot, capability `ns-metrics.v1` in the lb HelloAck; pulled on demand, never polled; no snapshot is absent, never 0 (INV-TEL-15). (R17) `S/membership` (`GET /v1/system/membership`, `PUT /v1/system/membership/members/{node_id}`) is served at cluster authority as ProductDispatch{product_admin} via CP-023, target chain [Cluster], `ScopeKind::Cluster` (wire value per R21): the first system-scope cluster route; the cluster_dispatch system-principal refusal opens for this arm only. (R18, interim until SEAM-14 rules a cluster-admin role) a `PrincipalHome::System` session may dispatch it; CP-019 checks the Active system principal and the current `principal_state_generation` in the write's pessimistic transaction; a tenant principal is `AUZ_DENIED` with nothing sent. (R19, as amended 16 November 2026) The declare PUT has idempotency required (the 15 November structural rule: ProductDispatch mutations are keyed); CP-019 writes the AdminIdempotency 0x0B record at `AdminScope::System` in the same transaction as the change and its infra audit; a replay (same key and fingerprint) returns the stored answer before `If-Match` is checked; `If-Match` is required (`"r0"` = no record) and a stale tag is 412 with nothing written; a matching tag on a member already `DeclaredApi` is 200 unchanged with no revision bump, but still writes its 0x0B record and an audit event (INV-MGT-12). (R21) `ScopeKind` wire values: Bucket = 3 (#2685), System = 4 (#2675), Cluster = 5 (S/membership, S6.23 M9-2); the second PR to land takes every value already landed, and a value is never reused. Code: nv-stx6, nv-stx8, #2624, #2597, nv-stx3's diagnostics and storage-discoveries branches, nv-stx5's S6.23 M9. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116c: three SEAM-17 rows whose code is on main, recorded as built; section text follows in the seam document. (R24, nv-stx3 ruling of 16 November 2026, as amended the same day by the XO on #2696 review M1; code #2696, S1.6 task 5) §3.12 node routes gain `GET /v1/system/nodes/{node_id}/capabilities` (`system.nodes.capabilities.get`, action `mgmt:system.nodes.capabilities.get`, Builtin, node authority only, idempotency not_applicable, no audit code, roles node.admin, node.operator and node.read-only as `/services`), self only; the body `NodeCapabilities` is `{node_id, development {mode, development_epoch}, production_reentry, integrations}` with unknown members refused. `production_reentry` is exactly the local development view's `reentry_requirements` (`[{requirement, state}]`, state `met` or `pending`, one source through `DevMode::view`, never a second rule): the four §3.18.3 requirements once the node has entered development, `[]` for a node with no development state machine. `integrations` holds SEAM-26 §3.12 entries and is `[]` on main (no NVIDIA integration provider is hostable). With no packages store the route answers 503 `ERR_DEPENDENCY_UNAVAILABLE`, checked after the self-only and role guards so a refused caller never learns whether a store is attached; CLI `nv-stxctl node capabilities [<node_id>]`. (§3.6, SEAM-17 owner nv-stx's ruling (a) of 16 November 2026 for nv-stx5's S4.18 B3a; code #2597, stacked on #2458) A registry row may say `non_mutating: true` only on a POST; such a row has idempotency not_applicable, never answers 201 or 202, carries no Location header and no `async_kind`, reads no If-Match (revision none), and its success answer documents `Cache-Control: no-store`. The route-registry generator (`tools/xtask/src/route_registry.rs`) refuses any breach naming the row, and a plain POST with idempotency not_applicable and no `non_mutating` is still refused (test `s418_b3a_a_non_mutating_post_is_unkeyed_synchronous_and_no_store`). The first such row is `namespaces.backup_policies.verify` (`POST /v1/namespaces/{namespace_id}/backup-policies/{policy_id}/verify`, ProductDispatch(Backup), cluster authority, `audit_code` 99): no Idempotency-Key or If-Match is read, the answer is synchronous and no-store, and node and metadata state are unchanged by it. (§3.6 and INV-MGT-12, rulings of nv-stx8 and nv-stx of 14 November 2026 made method-based by the XO's ruling of 15 November 2026; code #2348, nv-stx7) A ProductDispatch row's method decides its keying: a POST, PUT, PATCH or DELETE is a mutation, which the agent's cluster relay keys, so it needs idempotency required and an `audit_code`; a GET is a read, never keyed (idempotency not_applicable), and may carry an `audit_code` (a read audit, as the S4.21 racks read with code 102). The rule is structural, with no exemption list, and the non_mutating POST above is the one exception (not_applicable). Builtin, LocalOnly and Recovery rows keep their declared idempotency, so non-GET rows with not_applicable remain there (for example `POST /v1/auth/sessions`). No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: SEAM-17 rows whose code is on main, recorded as built; section text follows in the seam document. (1) §3.18.6 (#2582): every `failpoints.v1.json` row has `armed_by`, `dev.faults.arm` or `bed-env`; the `bed-env` rows (nv-stx-storage `ext.hook.timeout`, `ext.worker.kill`, `ext.outbox.duplicate`) are armed by `NVSTX_BED_FAILPOINTS` at start, and the agent's table is tested against the `dev.faults.arm` rows only. (2) §3.21.1 (nv-stx3's R32/R32a, XO accepted; #2728): `CapabilityReport` is tag 14 and `CapabilityQuery` tag 15 (10 and 11 are storage discovery), capability `capability-report.v1`, `report_json` at most 61,440 bytes, explicit absent = empty `report_json` with `provider_generation` 0; route `GET /v1/system/nodes/{node_id}/accelerators` (node.admin, self only, API-B01), any unknown or malformed answer 503. (3) §3.21.1 (R9 as built with nv-stx3's R22; #2669, #2692): a namespace metrics snapshot is paged, each report packed to 56 KiB, at most 512 parts and 65,536 samples (the family bound equals it); every part carries `families_left_out` (9) and `samples_left_out` (10), and a non-zero count abandons the fetch. (4) §3.12 diagnostics (#2701): each kind keeps its source route's words: role `ready`/`not_ready`/`not_assigned`, health its inventory's, scc `connected`/`absent`, a missing source `unavailable`. (5) §3.10.4 (#2756): `GET /local/v1/readiness` on `agent.mgmt.local`, uid 0 only, a bodiless GET, the body of `GET /v1/readiness`. (6) §3.10 (#2765): `DELETE /v1/auth/sessions/current` is served at cluster authority (CP-019 revoke; J1 `mgt.session.revoked`, action 9, before the 204), and cluster login writes `mgt.session.created` (action 8) before its 201. (7) §3.21.3 (nv-stx's ruling C3, 16 November 2026; #2784): `GET /v1/system/kms/status` (`system.kms.status.get`, node authority, node.admin, node.operator, node.read-only, node.kms-officer, KMS card only) is the interim stand-in for `S/kms/members/{member_id}/status` to `GetMemberStatus` (subset): `state`, `held`, `threshold`. (8) §3.20 (XO ruling A, 17 November 2026; #2804): `namespaces.buckets.version_counts.get`, `search.query` (`non_mutating`) and `namespaces.buckets.metadata_indexes.list` are cluster-only ProductDispatch(Metadata); a node session gets 421 `MGT_AUTHORITY_MISMATCH`. (9) §3.14 (#2844): `GET /v1/system/plugin-packages/staged/{artifact_digest}` (`system.plugin_packages.staged.get`, node.admin, not channel-delegable) answers `StagedPackageView`/`StagedConfig` after re-checking the manifest digest, descriptor bytes and `schema_sha256`; a mismatch is 500. (10) §3.20 (nv-stx3; #2921): `GET /v1/namespaces/{namespace_id}/observability/metrics` (`namespaces.observability.metrics.get`), Builtin, cluster only, the racks reads' authorization; absent is the concealed 404, no snapshot 503, any query 422 `MGT_FIELD_INVALID`. (11) §3.20 (nv-stx3, 17 November 2026; #2923): on `tenants.limits.update` only the agent admits a system principal, idempotency bound to `ActorScope::System`; a tenant-home principal is `AUZ_DENIED` with nothing sent. (12) §3.18.4, §3.18.5 (#2956): `dev.processes.list` is served (no longer planned), console `GET D/cards/{node_id}/processes`. (13) §3.20 `/usage` (nv-stx3; #2986): a namespace view's `owners[]` lists only owners homed in the caller's tenant, each the sum of its buckets' levels with `counted`. (14) §3.14.2 (nv-stx3's R43, 18 November 2026; #3048): a chunk's 200 follows its bytes and the upload's `progress` file being durable; `0x0031` holds lifecycle records only; a restart uses the file only when it proves itself, else the journal; a received set past 256 ranges is `ERR_LIMIT_EXCEEDED` (directory layout in SEAM-19). (15) §3.2 (XO register, 16 November 2026; drain and remove nv-stx3's R28; #2703): `audit_code` 111 `membership.release`, 112 `membership.reconcile`, 113 `membership.declare`, 114 `membership.drain`, 115 `membership.remove`; `POST /v1/system/membership/members/{node_id}/drain` and `DELETE /v1/system/membership/members/{node_id}` take the declare's row shape (cluster, ProductDispatch(ProductAdmin), If-Match and Idempotency-Key required), and drain refuses the last Active member. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slice 1 (#3336). §3.14.2, recorded as built: `/v1/system/service-upgrades` no longer refuses `third-party-runtime` at `kind_refusal`. Its plan runs SEAM-19 §3.19 step (2)'s quorum gate instead (`tpr_gate`): not quorum-safe or unknown is 409 `DEP_ROLL_QUORUM_UNSAFE`, and quorum-safe is still 501 `unsupported_feature`. Nothing is journalled either way. `kms-service`, `management-service` and `profile` stay `unsupported_feature`. No ID or code changed. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slices 3-4 (#3375, slice 4), recorded as built. §3.14.2: `/v1/system/service-upgrades` serves `third-party-runtime`, which ends `activated` (one TiKV store or PD member rolled, SEAM-19 §3.19). The 501 for a quorum-safe plan goes: such a plan is 201 `planned` and journalled, while an unsafe or unknown one stays 409 `DEP_ROLL_QUORUM_UNSAFE` with nothing journalled. The start is 202, and before any write it is also refused with `ERR_FAILED_PREREQUISITE` for no single member, or for another `third-party-runtime` upgrade `running` or `awaiting_reconciliation` on the node. The view is `planned`, `installing`, `activated` or `failed`, never `installed` (`ServiceUpgradeView::check`). A SEAM-23 `ServiceUpgrade` job applies it over the channel, which closes OQ-D0-17 for `third-party-runtime`. §3.12's "who" paragraph notes the kinds served since. |
| 1.0 | 21 November 2026 | Docs (nv-stx8 owed lines): GET /v1/system/nodes/{node_id}/resource-ownership view rights gain the word `allocate` (`observe`, `use`, `allocate`, `own`), recorded as built by #2976 (S4.13 task 5; `schemas/openapi/components.v1.json` and the management OpenAPI regenerated). On development nodes the agent seeds one `fn/<bdf>` NetworkFunction record per RDMA function under `/sys/class/infiniband` (owner platform-os, Use delegated to nv-stx, `qualification_eligible` false) and `q/fn/<bdf>/rdma` QueueAllocation records with Observe only; they appear in this view. |
| 1.0 | 22 November 2026 | Daily docs 20261122, recorded as built: §3.24.2 (S2.19; the XO's ruling of 21 November 2026 closing S2.14's "generated verbs"). Main does not generate commands from an `x-nv-stxctl` OpenAPI extension, and no operation carries one. `nv-stxctl`'s commands are the hand-written typed table `COMMANDS` (`tools/nv-stxctl/src/commands/table.rs`). Each row gives the command's words, the registry, console, dev, local or S3 operations it reaches, its options with their value kinds, and its help. `nv-stxctl schema` prints the table as one deterministic document, and the node remote grammar is lexed from it (`commands/lex.rs`, #3685). The §3.24.2 / §3.26 coverage drift check is the coverage contract test (`commands/contract.rs`, `the_contract_holds`). It covers every operation of the route registry and the dev OpenAPI, every agent local path, and every S3 operation nv-stx-lb serves. Each has a command or an allowlist entry with a reason (`ServiceOnly`, `ApiCallOnly`, `S3DataPlane`, `PendingSlice`), never both, and an extra route, operation, path or S3 operation fails the test. Every network registry row is also reachable as `nv-stxctl api call <operation>` (S2.19 slice 1). The §3.24.2 group table stays the naming guide; a command's spelling is its `COMMANDS` row. |
| 1.0 | 22 November 2026 | Daily docs 20261122d, carried from #3055 (nv-stx7, 18 Nov) whose slot 1.0-36 was reused on main, recorded as built (owner rulings R40 and R43, nv-stx3, 18 November 2026; code #3044, #3048): (1) §3.11 readiness (R40): `ManagementReadiness` has an optional, advisory `clock` member that never changes `ready` and is omitted when the host has no observation or a time in it has no RFC 3339 form: `ClockReadiness {source, sync_state, observed_at, wall_high_water?, last_discontinuity? {at, delta_ms}, mgmt_leaf_not_after}`. `source` is `agent_observed`; `sync_state` is an open set whose v1 words are `suspect_behind`, `no_evidence` and `unknown` (never "synced"; a reader treats any other word as unknown) (`crates/nv-stx-mgmt-api/src/discovery.rs:332-376`, `:405`). The agent observes its own clock, with no kernel-clock edge (SEAM-01 INV-WS-09): the management leaf renewer's 30 s tick feeds a wall-against-monotonic step detector, and a step of more than 1 s becomes `last_discontinuity`, `delta_ms` signed and clamped to ±(2^53 − 1) (`services/nv-stx-agent/src/mgmt/leaf_renew.rs:43-45`, `:116`, `:209`); the wall clock is compared with the high-water mark in the agent's state directory (SEAM-19 1.0-44): more than 10 minutes below it is `suspect_behind`, otherwise `no_evidence`, and with no readable mark the observation is `unknown` and its reading becomes the mark (`services/nv-stx-agent/src/mgmt/clock_watch.rs:28-31`, `:116-125`). (2) §3.4 response views (R40): `Readiness`, `ManagementReadiness`, `DataReadiness`, `RoleReadiness`, `DevelopmentSummary`, `ClockReadiness` and `ClockDiscontinuity` ignore unknown members on decode, and the members the agent emits are pinned by `READINESS_MEMBERS`, `MANAGEMENT_MEMBERS`, `CLOCK_MEMBERS`, `DISCONTINUITY_MEMBERS`, `DATA_MEMBERS`, `ROLE_MEMBERS` and `DEVELOPMENT_MEMBERS` and a test of the encoded keys (`discovery.rs:321-393`, `:1442-1450`); `Capabilities`, the feature-status wire form and the health views still refuse unknown members (`discovery.rs:211`, `:303`, `:563`, `:575`, `:585`). (3) §3.14.2 chunks (R42 as superseded by R43), beyond 1.0-36 item (14): a chunk rewrites the progress file only when it grows the covered bytes (an identical re-send writes nothing), after its own bytes' `fdatasync` and under the sessions' lock, so a chunk still in flight is never in another chunk's `received`; a failed progress write answers `ERR_INTERNAL` and the chunk is not acknowledged (`services/nv-stx-agent/src/mgmt/package.rs:3773-3797`). After a restart a session's ranges are its journalled ranges merged with the progress file's when the file proves itself (a regular file of at most 4138 B, its digest bound to the upload, well formed, every range within `total_size` and the artifact file's length), otherwise the journalled ranges alone with one warning (`package.rs:3016-3028`, `:4587`). Complete reads the same received set: anything but exactly `[0, total_size)` is `MGT_UPLOAD_RANGE_CONFLICT` (`package.rs:3881`). No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 23 November 2026 | Daily docs 20261123, recorded as built. (1) §3.11 readiness (SEAM-17 owner rulings, nv-stx, 22 November 2026; #3812, merge 2ded11d8b1): the profile name is `single_node_development`, and its limitation list is `discovery::SINGLE_NODE_LIMITATIONS`. The readiness example gains `"ha": "none"` (`HA_NONE`, from the rack pool's `HaClaim::None`; any other claim is logged and `ha` is omitted). The profile is reported whenever the node runs single-node, in any mode, production included, because the limitations are facts of the topology. The production example now carries it instead of `empty-host`. `profile` and `ha` are additive members. `data_disk_host_exported_nvmeof_not_qualified` is emitted only from a host fact the agent is given; main does not emit it, and the input is owed as a follow-up. (2) §3.14 upload Reserve row (#915, commit 34aa2ea071; `mgmt/package.rs` `complete` L3808-3812, L3873-3875): one verification stages at a time. A Complete while another session on the host is `Completing` is refused with `ERR_RESERVE_EXHAUSTED` (retry `after_change`) before any operation or journal write. [PROPOSED] |
| 1.0 | 23 November 2026 | Daily docs 20261123b. (1) §3.14 upload Reserve row (#3805, commit 833ed6c00a; `mgmt/package.rs` `reserve_exhausted` L1014-1020): every `ERR_RESERVE_EXHAUSTED` refusal of a package upload carries `params.budget`: `sessions`, `staging_bytes`, `journal_floor` or `busy`. Registry-level params are not registered yet: `err.v1.toml` refuses `params` until SEAM-20 §3.9's `detail-keys.v1.toml` exists (`tools/xtask/src/errors_registry.rs` L960-965). The row's #915 citations move to main's lines. §3.8 `params`: over the console channel a refusal carries its code only (`console/dispatch.rs` L390 drops `params`). (2) §3.24.2 (#3841, commit 79441fd3df): `nv-stxctl console dev sessions test-clock get\|set <ds> <nd>` serve `dev.sessions.cards.test_clock.get\|set`; `set` reads `--file` (a regular file, at most 64 KiB, the `TestClockView` form), checked before any connection; a lost `set` answer exits 12. The `/dev/v1` coverage allowlist is empty. (3) §3.24.1: `system observability apply` writes every document with a sink, because a sink's `endpoint` is never served; a re-apply is a node no-op only as an `Idempotency-Key` replay of the same body (INV-MGT-10), and the 64-answer replay table is in memory. (4) §3.15 (q134, #3905, commit a06fd7ccd4): `activation_uncertain` and `failed_after_boundary` are not terminal, and the agent settles them by itself at start (SEAM-19 §3.18.2 R8). The `→ reverted_uncommitted` row is no longer an operator request (OD-DEP-03 superseded for these two states). New rows `→ completed` and `→ superseded_by_loaded`, the wire value `superseded_by_loaded`, and `reconcile`'s `Revert` result. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 24 November 2026 | Daily docs 20261124. Recorded as built. (1) §3.22 route `PUT /v1/system/config/webhook-files/{webhook_file_name}` (#3953, a1d9343c9c; CP-001 / S4.23 T2 (b) P1): `system.config.webhook_files.put`, `Builtin`, node authority, unrestricted `node.admin`, `Idempotency-Key` required, `audit_code` 162, feature API-B24; body `{kind, content_b64}` (a signing key of 24-64 bytes or PEM trust anchors of at most 64 KiB); one host-journal batch of the SEAM-19 `0x0045` record and its `dep.storage.webhook_file_installed` audit record, then the helper's `install_webhook_file`; the content is never logged, audited or answered (INV-MGT-13). (2) §3.24.2 `nv-stxctl config apply --merge` and `config webhook-file put` (#3953). (3) §3.20 "Billing documents, as built": thirteen cluster-only `ProductDispatch(ProductAdmin)` rows under `T/billing` for invoices (create 164, get, finalize 165, discard 172), credit notes (166), payment records (167), adjustments (168) and reconciliations (create 169, get, accept 170), held only by `system.super-admin` (S4.20 P3 #4059, P4a #4069, P4b1 #4091, P4b2 #4107); finalize and discard answers carry the GET's folded ETag (#4107, #4091 L3). Where main differs from SEAM-25 §3.25: finalize and reconciliations create answer a synchronous 200, not 202 (MINOR, SEAM-25 owner). No new INV, CT or OD. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
