# SEAM-07 External S3 protocol surface

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-07 / s3-api / S3 |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 31 October 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-s3-api/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-lb** (hosts the CP-021 adapter in process: TLS termination, pre-authentication budgets, SigV4, normalization, response rendering, cuObject control and completion); **nv-stx-storage** (executes normalized operations through the kernel, enforces gates and validates direct cuObject payloads at the data-serving worker); **nv-stx-agent** with its built-in management host (serves `N/s3-capabilities`, `N/endpoints`, `/s3-credentials`, readiness for HAProxy; installs CP-021; must start without it); **nv-stx-kms** (never on the raw S3 path; consulted by storage only for selected key-using features; future SSE headers); **nv-stx-console** (distributes the CP-021 package and the compatibility manifest; never an S3 request dependency; service name is a [PROPOSED] decision "named by product owner 31 Oct 2026", the architecture describes only the headless console function, MVP §15, §21; DIST); **nv-stx-verifier** (admits the devices and service identities that hold endpoint TLS keys; never per S3 operation; service name is a [PROPOSED] decision "named by product owner 31 Oct 2026", the architecture describes the device verifier and service-admission workers, MVP §3 L258-L283); **extension host and plugin workers** (CP-021 itself as a trusted product provider; CP-001..CP-004 bucket-configuration handlers; CP-007/CP-008 and other bucket packages through hooks after verification; FF-015/018/022/023 extend CP-021); **nv-stxctl** (credential, endpoint and capability administration through the management API); **nv-stx-plugin** and the **PDK MCP adapter** (real S3 scenarios, traces and conformance runs on the development card). Third parties: HAProxy, standard S3 clients/SDKs, cuObject client and NIXL OBJ backend, TiKV/PD (indirect, via CP-019), the pinned Cloudian HyperStore reference release, optional Tower inspection gateway |
| Owning crates | `crates/nv-stx-s3/` (the `ProtocolAdapter` trait and its S3 associated types, normalized operation model, operation IDs, S3 error codes, header constants, protocol limits, manifest types). Implementing provider, which owns no seam (SEAM-01 §3.2): `providers/cp-021-s3/` (CP-021: HTTP/XML parser, SigV4 verifier, body validators, response/error renderer, `ProtocolAdapter` implementation) |
| Consuming crates/services | `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-agent/`, `crates/nv-stx-kernel/`, `crates/nv-stx-object-io/`, `crates/nv-stx-rpc/`, `crates/nv-stx-auth/`, `crates/nv-stx-metadata/`, `crates/nv-stx-locks/`, `crates/nv-stx-errors/`, `crates/nv-stx-transport/`, `crates/nv-stx-net/`, `crates/nv-stx-identity/`, `crates/nv-stx-admission/`, `crates/nv-stx-telemetry/`, `crates/nv-stx-mgmt-api/`, `crates/nv-stx-extension/`, `crates/nv-stx-plugin-sdk/`, `crates/nv-stx-testkit/`, `providers/cp-015-nvidia-transport/`, `providers/cp-018-authz/`, `providers/cp-019-tikv-metadata/`, `providers/cp-023-admin/`, CP-001..CP-004 and CP-007/CP-008 packages under `plugins/`, `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/`, `tests/scenarios/s3/` |
| Machine-readable schemas | `schemas/s3/normalized-operation.v1.cddl` (0.3: the §3.9.1 wire form), `schemas/s3/client-matrix.v1.toml` (the CT-S3-29 client reference matrix, §9 M0, #1011), `schemas/errors/s3.v1.toml` (nv-stx S3-domain codes, domain `0x07`, prefix `S3`, SEAM-20 §3.4; §3.23) |
| Planned schemas (created with the code that first needs them) | `schemas/s3/compatibility-manifest.v1.schema.json`, `schemas/s3/compatibility-manifest.json` (the published instance), `schemas/s3/normalized-operation.v1.schema.json`, `schemas/s3/s3-capabilities.v1.schema.json` (body of `GET N/s3-capabilities`), `schemas/errors/s3-error-codes.v1.json` (the S3 wire catalogue of §3.23; the taxonomy mapping is co-owned with SEAM-20), golden fixtures under `schemas/s3/fixtures/{sigv4,xml,keys}/` (continuation-token fixtures live with SEAM-02/SEAM-03, §3.13) (all to be created; the `schemas/s3/` folder is proposed, see OD-S3-19) |
| Architecture sources | MVP §1 (L10, L50), §2 (L52-L77), §3 (L80, L86-L177, L218, L258-L283), §4 (L288, L328-L341), §5 (L373), §6 (L411-L500), §7 (L502-L573), §8 (L574-L585), §9 (L586-L614), §10 (L655, L722, L730), §12 (L816-L974), §13 (L975-L994), §14 (L1003), §15 (L1061, L1067), §16 (L1083-L1195), §18 (L1231-L1360), §19 (L1370, L1406), §20 (L1420-L1552), §21 (L1554-L1585), §22 (L1593-L1633), §23 (L1676-L1720); ADMIN §1-§3.1 (L15-L128), §4 (L146-L147), §7 (L239), §9 (L265-L283), §10 (L374-L376); MKT intro (L7), §1-§13 (L27-L628), §16 (L730), §17 (L745-L747); CPD intro (L7), §1-§7 (L51-L292); PDE §2-§7 (L35-L145); DIST §4 (L123); PCFG §5 (L101); COV §1-§10 (L19-L246); CONF preamble (L11), §1-§15 (L19-L633); NVI §2, §5, §6 (L29, L97, L152, L175); FPC §1-§3, §7 (L15, L42, L48, L125-L140); FUTURE-FEATURES §FF-009, §FF-018, §FF-023 (L108, L164, L192-L194); FUTURE-AI-DATA-CENTER-PLAN §4 (L60); AI-DATA-FACTORY-FEATURE-GAPS §3.1 (L67); CHECK §H2, §Recommendations M1, §Amendments Applied (L60-L93), §Local Anchor Table L155, §External Anchor Table (L202-L239) |

## 1 Purpose and boundary

### 1.1 What crosses this seam

This seam is the contract between external S3 clients and nv-stx, and between the S3 protocol adapter
(CP-021) and the kernel. It owns:

1. The supported S3 operation set for the MVP, with HTTP methods, selectors, request and response
   headers, XML bodies and status codes.
2. Namespace endpoint resolution from TLS SNI, HTTP authority and request path (path-style and
   virtual-hosted), and the binding checks between endpoint, credential and service identity.
3. The SigV4 verification boundary: header-signed, presigned and streaming (chunked and trailer)
   requests, with the inputs CP-021 needs from SEAM-14 and SEAM-06.
4. Pre-authentication admission and parser bounds at the S3 listener.
5. LIST semantics (ordering, pagination, continuation tokens), DeleteObjects, multipart, COPY,
   conditional requests, ranges, ETags and checksums, versioning, Object Lock headers, the nv-stx
   writer-lock request header and the cuObject control headers `x-amz-rdma-token` / `x-amz-rdma-reply`.
6. Protocol limits (MVP §8) and the precise S3 error returned when one is exceeded.
7. The S3 error code catalogue and the XML error document.
8. The normalized operation model (`NormalizedOperation`) that CP-021 submits to the kernel, and the
   typed outcome it renders back to the wire.
9. The operation-by-operation compatibility manifest format and the content of `GET N/s3-capabilities`.
10. The CP-021 provider boundary: what is replaceable product code and what stays kernel-owned.

Scope statements [ARCH]: the MVP targets general-purpose S3 semantics and does not claim every AWS service
attached to S3 (MVP §7 L504). S3 is one of five interface audiences with distinct surfaces (administrative
HTTPS, S3 operations, typed RPC/provider contracts, scoped streams, local developer machine interface) that
must not be merged (MKT intro L7; CPD intro L7); its class is the "standard wire API" with an
operation/field compatibility manifest and client conformance (COV §1 L19). Public S3 operations use the
bound S3 namespace endpoint, never a second management endpoint for the same object operation (COV §6 L157;
ADMIN §9 L265).

### 1.2 Explicit non-goals

| Not owned here | Owner |
|---|---|
| Identity types, `RequestContext`, bucket/key/version/upload ID types and name validation | SEAM-02 (DM) |
| Byte-level metadata key encoding, record schemas (object head/version, upload, endpoint registry records), ordered scan engine | SEAM-03 (MD) |
| Write/read/publication protocol, multipart assembly, COPY execution, crash states | SEAM-05 (IO) |
| Writer-lock record, token format, Object Lock retention semantics, fencing, trusted time | SEAM-06 (LK) |
| LB to storage message envelope and codec that carries `NormalizedOperation` and the final-validation permit | SEAM-08 (RPC) |
| Relay windows, local IPC, RDMA, cuObject descriptor handling and DMA fencing | SEAM-09 (TR) |
| HAProxy configuration, listener ports, interface binding, DNS, certificate placement | SEAM-12 (NET) |
| `EndpointIdentity`, endpoint certificates and private keys, service mTLS | SEAM-13 (ID) |
| Access-key records, secret custody, principal mapping, authorization evaluation (CP-018) | SEAM-14 (AUZ) |
| Hook catalogue | SEAM-16 (EXT) |
| Management routes (`N/s3-capabilities`, `N/endpoints`, `/s3-credentials`, `N/writer-locks`) | SEAM-17 (MGT) |
| Error taxonomy identifiers and retry classes | SEAM-20 (ERR) |
| Quotas, fairness, post-authentication admission and overload policy | SEAM-21 (ADM) |
| AWS IAM/STS emulation, Access Points, S3 Express, S3 Tables/Metadata/annotations, Select, AWS Batch Operations control APIs | Separate compatibility work [ARCH] (MVP §7 L518, L526); FF-001, FF-015 |
| Richer editable JSON metadata (`GET/PATCH N/objects/{object_ref}/metadata`) and arbitrary metadata search (`POST /v1/search`); S3 user metadata, tags and system metadata stay here with canonical S3 semantics | SEAM-17 (routes), SEAM-03 (indexes) [ARCH] (MVP §7 L513, L524; ADMIN §9.2 L278) |
| Representation discovery/materialization API (`GET/POST N/objects/{object_ref}/representations`); materialized content is read through ordinary S3 GET/HEAD/range here | SEAM-17, SEAM-16 [ARCH] (MKT §9 L344; COV §5 L133) |
| Interactive retrieval, RAG orchestration, inference KV-cache and CMX/context-cache services: typed non-S3 operations, never disguised as S3 PUT/GET or per-application content hooks; S3 compatibility does not establish CMX compatibility | FPC / SEAM-16 [ARCH] (MKT §9 L460; FPC §1 L15; CPD §7 L292; MVP §19 L1406) |
| File protocols (SMB/NFS gateways, Windows file handles, NTFS streams); internal XFS segment files are never exposed | FF-009 [ARCH] (MVP §13 L987; FUTURE-FEATURES §FF-009 L108) |
| Checkpoint serialization (FF-003 SDKs publish shards/manifests through canonical S3 operations here; no separate admin CRUD endpoint) | FF-003 [ARCH] (COV §6 L165; FUTURE-AI-DATA-CENTER-PLAN §4 L60) |

### 1.3 Layering at a glance

```mermaid
flowchart LR
  C[S3 client / SDK] -->|TCP, TLS ciphertext| H[HAProxy mode tcp<br/>round robin, no TLS termination]
  G[cuObject client] -->|HTTPS control| H
  H --> L
  subgraph L[nv-stx-lb process]
    T[TLS termination<br/>SNI, no 0-RTT] --> P[CP-021 parser<br/>pre-auth budgets]
    P --> V[SigV4 verifier<br/>endpoint binding]
    V --> N[NormalizedOperation]
    N --> K1[LB-side kernel admission<br/>RequestContext, CP-018, gates, worker choice]
    R[CP-021 renderer<br/>XML, headers, errors]
  end
  K1 -->|SEAM-08 Dispatch + capabilities| S[nv-stx-storage<br/>W1 quota/staging reservation, kernel,<br/>object-io, CP-019/014/013/015]
  S -->|typed outcome| R
  S -.->|direct cuObject RDMA payload, SEAM-09| G
  R --> C
```

## 2 Parties and responsibilities

| Party | Role on this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-lb` | Hosts the S3 listener and CP-021 in process; produces `NormalizedOperation`; renders responses | Terminate client TLS; refuse 0-RTT; enforce pre-auth budgets; resolve the endpoint binding per request; verify SigV4 against original bytes; issue the final-validation permit only after full body validation; coordinate cuObject control and completion; stream responses; perform graceful HTTP drain [ARCH] (MVP §12 L864-L874, L954, L860) | Authorize from a connection-local default namespace; rewrite a signed host; normalize keys; keep durable multipart, lock or quota state; redirect clients to owners; hold raw client secret keys beyond what SEAM-14 grants [ARCH] (MVP §12 L866, L874, L852, L930) |
| `nv-stx-storage` | Executes normalized operations through the kernel; data-serving worker for relayed and direct paths | Revalidate scoped capabilities and current authority; run enabled gates at the data-serving worker; validate direct cuObject payloads completely; return typed outcomes that never claim success before durable publication [ARCH] (MVP §9 L596-L597, L613; §12 L954; MKT §12 L610) | Parse S3 HTTP/XML or verify SigV4 itself [PROPOSED]; treat an empty control body as proof of a valid RDMA payload [ARCH] (MVP §12 L954) |
| `nv-stx-agent` + built-in management host | Management surface for S3 configuration and discovery | Serve `GET N/s3-capabilities` with this seam's schema; manage endpoints and S3 credentials through MGT routes; report S3 readiness false until CP-021 and its dependencies are ready; expose the HAProxy readiness endpoint separately from public S3 [ARCH] (ADMIN §9.2 L277, L282; ADMIN §1.1 L42; MVP §12 L858) | Depend on CP-021 to start; serve object bodies; turn a management token into an S3 credential [ARCH] (ADMIN §1.1 L21; ADMIN §9.1 L271; ADMIN §2 L87) |
| `nv-stx-kms` | Not on the raw S3 path | Stay off the no-transform path; when a selected encrypted bucket needs a lease that is unavailable, the failure surfaces as an explicit S3 error [ARCH] (FUTURE-FEATURES §FF-023 L194; MVP §12 L969) | Receive a payload KMS call from a raw (no-transform) object operation; be required to run when no KMS-dependent feature is configured [ARCH] (CPD §4 L162; MVP §18 test 34 L1342) |
| `nv-stx-console` (name [PROPOSED] decision "named by product owner 31 Oct 2026") | Distributes the CP-021 package and the compatibility manifest artifact | Deliver signed provider artifacts and the manifest through the normal signed distribution channel [PROPOSED] | Be an S3 request dependency; console disconnection never stops admitted S3 work and there is no per-GET console dependency [ARCH] (DIST §4 L123) |
| `nv-stx-verifier` (name [PROPOSED] decision "named by product owner 31 Oct 2026") | Admits devices and service identities that run nv-stx-lb and storage workers | Validate device evidence and service-key ownership and mark service/role/namespace bindings [ARCH] (MVP §3 L274); endpoint TLS keys are loaded only on members whose admission and service authorization are current [PROPOSED] | Be consulted per S3 operation [ARCH] (MVP §3 L278); depend on the data-KMS service for TLS/service identity [ARCH] (MVP §3 L274) |
| Extension host and plugin workers | CP-021 is a trusted product provider; bucket packages hook in after verification | Accept hook invocations only after CP-021 verification and kernel binding; keep `head.admit`/`list.admit` bounded; CP-001..CP-004 handlers own lifecycle/notification/inventory work [ARCH] (MKT §6 L192, L214; MVP §7 L530) | Register S3 routes or listeners, override S3 methods, substitute an authentication verdict, or grant permission with a `Continue` result [ARCH] (FPC §3 L48; CPD §4 L161; MVP §20 L1492) |
| `nv-stxctl` | CLI over the management API | Create/list/rotate/revoke S3 credentials, manage endpoints and aliases, display `s3-capabilities` and the compatibility manifest [PROPOSED] | Act as an alternate S3 data path; regular object bodies go through S3 [ARCH] (ADMIN §9.1 L271) |
| `nv-stx-plugin` and PDK MCP adapter | Developer tooling on the physical card | Drive real S3 workloads through `D/runs`; report unsupported S3 features honestly; show traces from authentication to the final S3 response [ARCH] (PDE §4 L85; PDE §5 L121; PDE §6 L129) | Use a second permissive S3 implementation in development mode [ARCH] (PDE §3 L64) |
| HAProxy (third party) | TCP front end | Forward the original TLS stream with `mode tcp`, `balance roundrobin`; optional PROXY protocol from approved frontends only [ARCH] (MVP §12 L828) | Terminate customer TLS, use stickiness, alter the signed request, or supply namespace authority [ARCH] (MVP §12 L828-L830) |
| Standard S3 clients and SDKs | Callers | Sign requests with SigV4 for the namespace endpoint [ARCH] (MVP §6 L448); follow ordinary S3 pagination [ARCH] (MVP §7 L520) | Expect RDMA because a plugin was enabled; ordinary HTTP S3 clients never acquire RDMA that way [ARCH] (MKT §12 L614) |
| cuObject client / NIXL OBJ backend | Accelerated callers | Use HTTPS control with the cuObject extension headers [ARCH] (MVP §2 L59, L64) | Expect plaintext when a confidential profile stores ciphertext without a qualified path [ARCH] (CONF §6 L304) |
| TiKV/PD | Indirect, via CP-019 | Back ordered listing, conditional checks and publication [ARCH] (MVP §7 L504) | Be reachable by CP-021 directly [ARCH] (MVP §12 L880) |
| Cloudian HyperStore reference release | Conformance reference for Object Lock | Be pinned with its client matrix in M0 [ARCH] (MVP §7 L540; MVP §23 L1680) | (n/a) |
| Tower or other inspection gateway (optional profile) | Separately qualified ingress profile | Preserve SigV4 semantics, streaming, multipart, range and presigned behaviour [ARCH] (MVP §12 L876; NVI §5 L152) | Replace the client's SigV4 verification or namespace authorization [ARCH] (NVI §5 L152) |

## 3 Contract

### 3.1 Crate split and code ownership

| Item | Location | Tag |
|---|---|---|
| S3 parsing, SigV4, XML and response semantics are CP-021 product-provider code; the kernel keeps verified-context admission, canonical operations, scoped authority and the commit result | `providers/cp-021-s3/` | [ARCH] (MVP §20 L1466) |
| Protocol parsing and response formatting are replaceable; authorization, operation identity, mutation guards and durability acknowledgments are not replaceable by tenant code | CP-021 vs `nv-stx-kernel` | [ARCH] (MVP §7 L504) |
| Pure types shared by nv-stx-lb, nv-stx-storage, kernel, management host and tests: `S3OperationId`, `NormalizedOperation`, `OperationOutcome`, `S3ErrorCode`, header constants, limits, manifest types, and the SigV4 call-contract types of §3.6.4 (`SigningKeyProvider`, `SigningKeyGrant`, `SigningKeyError`, `CredentialRestrictionView`, `EndpointBindingRef`, `AccessKeyId`, `SigV4Date`, `SigningRegion`) | `crates/nv-stx-s3/` (`#![forbid(unsafe_code)]`, no I/O) | [PROPOSED] |
| `EndpointAliasBinding` (§3.5): name, field list and semantics owned here; struct declared beside its only producer `project()` | `crates/nv-stx-net/src/endpoint.rs` (SEAM-12 §3.8.6); not in `nv-stx-s3`, which has no edge to `nv-stx-net` (SEAM-01 §3.3) | [PROPOSED] |
| CP-021 runs in process inside nv-stx-lb as a trusted provider with direct typed calls; no RPC per request to a separate parser process | `services/nv-stx-lb/` | [ARCH] trusted data-path providers use direct typed calls (MVP §3 L177); [PROPOSED] placement |
| Direct namespace endpoints are served by an nv-stx-lb listener on that node (combined or ingress role), not by an S3 parser inside nv-stx-storage | `services/nv-stx-lb/` | [ARCH] direct endpoints remain supported (MVP §3 L80); [PROPOSED] placement |
| The `ProtocolAdapter` trait and its S3 associated types are this seam's | `crates/nv-stx-s3/` | [ARCH] contract family (MVP §20 L1492); trait shape [PROPOSED]; greenfield (CHECK L155) |
| CP-021 belongs to the product-service plugin class (S3 protocol/credential adapters): a signed, qualified module admitted only by the superadmin, behind a qualified product-plugin interface from the first implementation | `providers/cp-021-s3/` package | [ARCH] (MKT §3 L79; MKT §1 L35) |
| The object engine (kernel) owns final S3 publication and mandatory guards; there are no tenant `dlopen` hooks into the S3 path | `nv-stx-kernel` | [ARCH] (MKT §3 L114) |
| CP-021 handlers contain no commit protocol of their own; later stronger freshness (SEAM-06 `FreshnessProvider`) plugs in beneath kernel publication and never adds a second commit protocol inside the S3 handlers | CP-021 vs `nv-stx-kernel`/`nv-stx-locks` | [ARCH] (MVP §4 L341) |
| The FP-01 `ServiceOperationProvider` gateway for future typed services is not an S3 extension point: CP-021 owns S3-specific mapping, and tenant code cannot register routes/listeners or widen credentials | `crates/nv-stx-extension/` | [ARCH] (CPD §7 L287; FPC §3 L48) |

`Cargo.toml` tags [PROPOSED]:

```toml
# crates/nv-stx-s3/Cargo.toml
[package.metadata.nv-stx]
seams-owned    = ["SEAM-07"]
seams-consumed = ["SEAM-02", "SEAM-06", "SEAM-14", "SEAM-20"]   # SEAM-06: TrustedTime over the listed edge
                                                                 #   nv-stx-s3 -> nv-stx-locks; SEAM-14: data
                                                                 #   mirrored in CredentialRestrictionView, no crate edge

# providers/cp-021-s3/Cargo.toml
[package.metadata.nv-stx]
seams-owned    = []          # providers implement; SEAM-01 §3.2
seams-consumed = ["SEAM-07", "SEAM-02", "SEAM-06", "SEAM-12", "SEAM-13", "SEAM-14", "SEAM-16", "SEAM-18", "SEAM-20", "SEAM-21"]
```

The `ProtocolAdapter` trait lives in `nv-stx-s3`, so CP-021 depends on contract crates only and never on
`nv-stx-extension`, which SEAM-01 §3.3 forbids for providers [PROPOSED]. `nv-stx-s3` itself depends only on
`nv-stx-types` and `nv-stx-errors` (L0) plus the one listed same-layer edge `nv-stx-s3` → `nv-stx-locks` for
SEAM-06 `TrustedTime`/`QualifiedNow` (SEAM-01 §3.3); it never depends on `nv-stx-auth`, `nv-stx-net` or
`nv-stx-identity`, and no L2 crate depends on it (an `nv-stx-metadata` → `nv-stx-s3` edge would close the cycle
s3 → locks → metadata → s3) [PROPOSED]. Both crates export
`pub const SEAM_VERSION: &str = "0.1";`. Enforcement points carry
`// SEAM-07 INV-S3-NN: <reason>` comments [PROPOSED].

### 3.2 Ingress pipeline and request state machine

Order of work for one request on nv-stx-lb [ARCH unless marked]:

1. TCP accept under the pre-authentication connection budget (MVP §7 L504).
2. TLS handshake: SNI selects the endpoint certificate; early data refused (MVP §12 L868).
3. Request head parse under bounded header/URL limits (MVP §7 L504).
4. Endpoint resolution from SNI + authority + path (MVP §6 L446-L448; §12 L866).
5. SigV4 verification against the original method, host, path, query and signed headers (MVP §12 L874).
6. LB-side kernel admission: `RequestContext` derived from authenticated namespace authority, CP-018
   policy, bounded `put.admit`/`head.admit`/`list.admit` gates (SEAM-16), worker selection and execution
   credits (SEAM-08 §3.11-§3.12) (MVP §4 L333; §9 L592; MKT §6 L192, L214). nv-stx-lb reserves no quota
   and opens no metadata write transaction (SEAM-05 INV-IO-43).

   6b. SEAM-08 `Dispatch`; the storage worker performs W1 (SEAM-05): quota and staging reservation
   (SEAM-21 §3.7), `CommitId` and generation allocation, pinned `WriteContext`; then it returns
   `Accepted`, or FAILED with the ADM/IO error before any window [PROPOSED; SEAM-05 §3.8, SEAM-08 §3.9].
7. Only now is an expensive body accepted: `100 Continue` is sent only after `Accepted`; a W1 failure is
   rendered from the `Dispatch` error (for example `403 QuotaExceeded`) without reading the body [PROPOSED;
   follows "run enabled bounded put.admit hooks before receiving expensive content" (MVP §9 L592)].
8. Body streaming with incremental framing, signature and checksum validation; relay windows to the
   execution worker (MVP §12 L947).
9. Final-validation permit after the complete body validates (MVP §12 L954).
10. Kernel outcome; response rendered and streamed (MVP §9 L597, L611).

```mermaid
stateDiagram-v2
  [*] --> Accepted: TCP accept (pre-auth connection budget)
  Accepted --> Handshaking: ClientHello
  Handshaking --> Closed: no SNI / unknown alias / budget / deadline
  Handshaking --> Ready: handshake complete (0-RTT refused)
  Ready --> HeadParsing: first request byte
  HeadParsing --> ErrorResponse: malformed / over limit / header deadline
  HeadParsing --> Verifying: head complete
  Verifying --> ErrorResponse: binding, SigV4, admission or W1 failure
  Verifying --> Admitted: evidence accepted, RequestContext derived, gates pass, (body ops) Dispatch Accepted after W1
  Admitted --> ControlBody: XML control operation
  Admitted --> BodyStreaming: PUT / UploadPart body
  Admitted --> Dispatched: no body
  ControlBody --> Dispatched: envelope parsed within bounds
  BodyStreaming --> Validated: framing, length, chunk signatures, checksums, trailers OK (permit issued)
  BodyStreaming --> Aborted: invalid body (staging abandoned, never published)
  Validated --> Dispatched
  Dispatched --> Responding: typed outcome
  Responding --> Ready: keep-alive
  Responding --> Closed: drain, or failure after first response byte (terminate)
  Aborted --> Closed
  ErrorResponse --> Ready: body fully consumed or none
  ErrorResponse --> Closed: body not consumable within bounds
```

Interim front end (0.7, WP-D0-16 P5-3d-2, up to "authenticated and authorized"; [PROPOSED]):

- **The operation gate.** Right after the head parses, an operation outside the served set (GetObject and PutObject
  until P5-3d-4) is `501 NotImplemented` (`S3_OPERATION_UNSUPPORTED`, INV-S3-22). That happens before the time
  precheck, any credential or policy lookup and `verify`, so no credential is looked up and nothing about the key or
  bucket is learned.
- **Keep-alive.** The connection stays open after a response only when all of these hold: the head parsed, its
  body is framed by length (none, or `Content-Length`) and was read to exactly that length, and the client sent no
  `Connection: close`. A response to a head that failed to parse, to a chunked request (`Transfer-Encoding:
  chunked`), or to a request whose body was not read to its end (refused before the body, or failed part way) says
  `Connection: close` and the connection closes, so unread body bytes are never read as the next head (D36 XO order,
  6 November 2026: a relayed PUT whose body was fully read keeps its connection; no ID or version change). Pipelined heads are
  answered in order, one at a time. Each gets its own `RequestId` and is read under the head phase's held-bytes
  bound, never only the first (§3.3).
- **An SNI the leaf covers but no endpoint alias matches.** Until nv-stx-net's certificate resolver and the
  endpoint directory share one source (SEAM-12 `endpoint::project()`), such a handshake completes and every request on
  it gets a rendered `421` (`NET_MISDIRECTED`) and a close. The diagram's "Handshaking → Closed: unknown alias" is the
  target; this is the interim divergence. There is never a default namespace (§3.5).

Response states [ARCH] (MVP §12 L971; MKT §8 L275): `NoBytesSent -> HeadersSent -> BodyStreaming ->
Complete | Terminated`. Any decision that could deny the response (whole-object gate, authorization,
release state) completes in `NoBytesSent`. After `HeadersSent` the only failure outcome is
termination (HTTP/1.1 connection close before `Content-Length` is reached; HTTP/2 `RST_STREAM` if
HTTP/2 is enabled) [PROPOSED mechanism].

### 3.3 Pre-authentication admission and parser bounds

[ARCH] (MVP §7 L504; CHECK §H2 L64-L68; CPD §6 L242): before authentication, enforce bounded connection,
TLS-handshake, signature-verification and request-parser queues with aggregate and per-source budgets;
do not assign capacity from an unauthenticated tenant header; bound headers, control/XML envelopes,
parser depth and allocations; disable XML external entities; use idle/progress deadlines that still
allow bounded streaming of the full advertised object size; never consume reserved quorum, audit, KMS
or admitted-workload resources. These are transport/parser budgets, not stored-object limits.

Source identity for per-source budgets is the TCP peer address, or the PROXY-protocol source address
only on a listener explicitly configured to trust approved frontends [PROPOSED; the architecture allows
PROXY metadata from approved frontends for source-address audit (MVP §12 L828), and using it to key
pre-auth budgets is this seam's extension]. It is never namespace or authentication authority [ARCH]
(MVP §12 L828). HTTP `X-Forwarded-For`/`Forwarded` headers sent inside the client's TLS stream are never a
source identity for budgets or authority [PROPOSED; ARCH untrusted forwarded headers select nothing
(MVP §12 L874)].

The budget model (`PreAuthBudgets`, `SourceKey`, `PenaltyPolicy` in `crates/nv-stx-admission/src/preauth.rs`) is
SEAM-21's (SEAM-21 §3.16); this seam owns the S3 listener's values below (SEAM-21 §1), and exhaustion of any of
them raises SEAM-21 `ADM_PREAUTH_BUDGET` (kind `overloaded`, S3 `503 SlowDown`, §3.23) [PROPOSED]. The exception
(0.4): the three protocol-limit rows "ClientHello declared length", "Client bytes before the handshake completes" and
"Encrypted client bytes before the handshake completes" are not budgets that run out under load. They close with no
alert and carry no error code (below), so a malformed client never enters the overload signals. SEAM-21 §3.16's rule
reads with this exception (its owner is notified; SEAM-21 is not changed here).

Proposed defaults (all [PROPOSED]; calibrate on BF3 in M0 and on BF4 before M1; configuration keys owned
by SEAM-19; per-member values):

| Budget | Default | Unit | Exceeded behaviour |
|---|---|---|---|
| Unauthenticated connections, aggregate | 8,192 | connections | Refuse accept (TCP RST); counted |
| Unauthenticated connections per source | 4,096 | connections | Refuse accept; the default, configurable 1-8,192 by `net.listeners.lb_s3.max_connections_per_source` |
| TLS handshakes in progress, aggregate | 2 x CPU cores reserved for TLS | handshakes | Queue up to 1,024 then refuse |
| New handshakes per source | 100/s, burst 200 | handshakes | Refuse |
| TLS handshake deadline | 10 | s | Close |
| ClientHello declared length | 16,384 | bytes | Close with no alert (TCP RST), before any byte of the message beyond its record reaches the TLS stack; logged `client_hello_too_long`; no error code. Holds for every plaintext handshake message, the ClientHello after a HelloRetryRequest included |
| Client bytes before the handshake completes | 33,800 = 2 × (ClientHello cap + 4) + 1,024 | bytes | Close with no alert (TCP RST); logged `handshake_bytes`; no error code |
| Encrypted client bytes before the handshake completes | 1,024 | bytes | Close with no alert (TCP RST); logged `handshake_bytes`; no error code |
| Request head read deadline (first byte to end of headers) | 30 | s | `400 RequestTimeout` or close |
| Request line + target length | 16 | KiB | `400` / `414` style S3 error `InvalidURI` [PROPOSED code] |
| Header block total | 16 | KiB | `400 RequestHeaderSectionTooLarge` [PROPOSED code; OD-S3-26] |
| Header count | 100 | headers | same |
| Single header value | 8 | KiB | same |
| SigV4 verifications queued, aggregate | 4,096 | requests | `503 SlowDown` |
| Signature failures per source | 20 per 60 s, then 30 s penalty | failures | `503 SlowDown` (not `403`, so as not to confirm key validity) |
| Control (XML) envelope, default | 64 | KiB | `400 MaxMessageLengthExceeded` |
| Control envelope, `DeleteObjects`, `CompleteMultipartUpload` | 8 | MiB | same |
| XML nesting depth | 32 | levels | `400 MalformedXML` |
| XML element count per document | 70,000 | elements | `400 MalformedXML` |
| XML DTD / external entity / processing instruction | rejected | - | `400 MalformedXML` [ARCH no external entities] |
| Idle keep-alive between requests | 60 | s | Close |
| Requests per connection | 10,000 | requests | The last response carries `Connection: close`, then close (0.7; 100 until 7 November 2026, when a c32 64 KiB GET reconnected, with a full TLS handshake, every 100 requests) |
| Body progress deadline | 60 s without any new body byte | s | `400 RequestTimeout`, staging abandoned |
| Total body duration | no cap while progress continues and length ≤ declared | - | [ARCH] full advertised object size streams (MVP §7 L504) |
| Pre-auth memory per connection, lb-owned | 36 | KiB | Close |
| Pre-auth memory per connection, TLS stack | 60 | KiB | Close. A plaintext first flight split into several messages, and a post-handshake handshake message during the head read: bounded by construction; TLS heap share not measured (0.5: the held-bytes bound in the handshake and head phases, next row) |
| rustls receive-buffer use before the SigV4 verdict (handshake and head read) | < 28,672 (`used`; keeps the buffer in the 32 KiB capacity class: 32,768 − 4,096, std's doubling step from rustls's 4,096 read size; derived) | bytes | Close with no alert (TCP RST); logged `handshake_bytes` (handshake) or `head_held_bytes` (head read); no error code [PROPOSED, 0.5]. Bounds the receive buffer's use only; the TLS heap total is construction only, unmeasured |
| Pre-auth memory per connection, total | 96 | KiB | Close |

**The ClientHello cap and the memory rows (0.4) [PROPOSED; calibrate on BF3 in M0].**

*The cap.*
- nv-stx-lb reads the first 9 bytes of the TLS stream itself (after the PROXY v2 header on `lb.s3.proxied`), inside
  the handshake deadline: the record header and the handshake header of the first record. It hands them to the TLS
  stack unchanged only if all of these hold:
  - the record type is 22 (handshake);
  - the legacy record version is 0x0301..=0x0303;
  - the record holds at least the 4-byte handshake header;
  - the handshake type is 1 (ClientHello);
  - the declared length is at most 16,384 (2^14, one TLS plaintext record).
- Any other first record is closed with no alert (a TCP reset) and logged as a pre-auth refusal under its reason:
  `client_hello_too_long`, `not_handshake`, `record_version`, `split_header` or `not_client_hello` (counted once the
  SEAM-18 metric row exists; today a log line only).
  - No reason carries an error code. The cap is a protocol limit, like "Header block total", not a budget that runs
    out under load: `ADM_PREAUTH_BUDGET` is kind `overloaded`, which tells a caller to retry, and would mix a
    malformed client into the overload signals. Nothing is rendered in any case.
- Why the check runs first: the TLS stack (rustls) joins a handshake message of up to 0xffff bytes across records
  before it can refuse it. Without the cap, a ClientHello declaring 0xfff0 bytes held 103,328 requested bytes. With
  the cap, a first ClientHello over it reaches no byte of the TLS stack.
- Headroom: a post-quantum ClientHello (X25519MLKEM768 plus a classical share) is about 1.5-2 KiB, and stays under
  about 6 KiB with ECH and a large PSK ticket. That is under the cap by a factor of more than 2.5 (INV-S3-09). A
  resuming ClientHello counts its PSK extension against the cap: a client padded to the cap that adds a PSK is
  refused `client_hello_too_long`.

*The handshake-phase rows (0.4, nv-stx's ruling of 5 November 2026, options (A) and (A′)).* The first-record check
alone left two ways to make rustls join a large message before authentication: the second ClientHello after a
HelloRetryRequest (a first ClientHello whose only key share is for a group `tls.s3` does not offer), which is
plaintext and was joined to 0xffff bytes (measured 100,478 TLS-stack bytes), and the client's encrypted second
flight. Until rustls reports the handshake complete, nv-stx-lb follows the client's records itself (`Replay` in
`serve/hello.rs`) and hands rustls at most the rest of the record it is reading:
- **Client bytes before the handshake completes**: 2 × (cap + 4) + 1,024, derived from the cap in code (never a second
  literal): two ClientHellos at the cap, each with its handshake header, plus room for record headers, the
  ChangeCipherSpec and the client Finished. A legitimate HelloRetryRequest handshake with both ClientHellos at the cap
  sends about 32,806 bytes.
- **Every plaintext handshake message** declares at most the cap (refused `client_hello_too_long` in the read after
  the record carrying its header).
- **Encrypted client bytes before the handshake completes**: 1,024. `tls.s3` asks for no client certificate, so a
  client's encrypted flight is its Finished alone (74 bytes as a TLS 1.3 record with SHA-384). It is decided on each
  record's header, before rustls is handed the body. Early data counts under it. `tls.s3` accepts no 0-RTT
  (`max_early_data_size = 0`; INV-S3-04, SEAM-12 INV-NET-06), and no early data is ever processed. rustls skips
  rejected early data, so a client whose early data fits within the allowance beside its Finished (about 950 bytes)
  falls back to 1-RTT. More than that is refused `handshake_bytes`.
- Why per message and not only in total: rustls's receive buffer grows by `resize(used + 4,096)`, and the vector
  doubles from 32 KiB to 64 KiB once a partial message passes 28,672 bytes. Measured with the total budget alone, a
  second ClientHello declaring 28,600 bytes held 51,366 TLS-stack bytes and one declaring 29,000 held 100,518. The
  two per-message bounds keep any one partial message at most the cap plus its header. What rustls holds at once,
  across messages and records, is bounded by the held-bytes row (0.5, below).
- The budget ends when rustls reports the handshake complete. After a whole encrypted record (the Finished) the next
  read yields once, so tokio-rustls's handshake loop stops there and a request pipelined behind the Finished stays in
  the socket, never in rustls, until the handshake is complete.

*The held-bytes bound (0.5, [PROPOSED]; owner's ruling of 5 November 2026, fix (1), on 0.4's two open items).* From
the first record until the head is read, nv-stx-lb follows the client's records (`Replay` in `serve/hello.rs`, its
handshake phase and then its head phase) and bounds what rustls holds, with one tracker (`serve/held.rs`) created for
the handshake and handed over to the head read:
- **Record-granular reads in both phases.** rustls is handed at most the rest of the record it is reading. The head
  is read from rustls one plaintext chunk at a time, and each take is reported before rustls reads again. Once the
  head is complete the head phase ends; in P5-3d-0 no TLS read follows it.
- **The charge.** Every byte rustls is handed is charged: a record header before it is handed, the body on its
  header's declared length, before any of it is handed. A charge that would reach 28,672 is refused: the connection is
  closed with no alert (TCP RST), nothing rendered, no error code (a protocol limit, like the other handshake rows),
  logged `handshake_bytes` in the handshake (the owner's fix (1) names that label) and `head_held_bytes` in the head
  read. The handshake rows above keep their own bounds and order: whichever fires first refuses.
- **The resets, and why each is exact.** The charge resets at the next read at a record boundary after a record that
  armed it. rustls processes every complete record after each read (`read_tls` is followed by
  `process_new_packets`), and nothing after that record was handed.
  - Head read: plaintext taken arms it. rustls reads only while no plaintext is unread, so the plaintext came from the
    record the last read completed; its bytes were discarded and no handshake message is open (rustls refuses
    application data inside a partial handshake message).
  - Handshake: a record that leaves no plaintext handshake message open arms it iff it is a ChangeCipherSpec, or a
    handshake record that ended before nv-stx-lb saw its server write an encrypted (type-23) record. Until that
    write, rustls has no handshake decrypter: `tls.s3` sends no 0.5-RTT data, so the server's whole flight is written
    before rustls reads again, and the TLS 1.3 server installs the decrypter in the step that queues its encrypted
    flight. So rustls processed the record in plaintext, every message in it completed and was discarded, or the
    connection failed. A ChangeCipherSpec with no message open makes rustls discard everything up to its end.
    nv-stx-lb learns of the server's encrypted write by following its own output's record headers over the bytes the
    socket accepted; it parses no client byte for this.
  - Never armed: a record that leaves a message open, an encrypted record (its messages are not visible), an alert,
    and a handshake record after the server's encrypted write. The last two matter because of trial decryption: for a
    ClientHello that offers early data without a usable PSK, rustls drops records it cannot decrypt but keeps them in
    its buffer, so a plaintext boundary there may hide bytes rustls still holds. That hazard is a HYPOTHESIS from
    reading the rustls 0.23.46 source, not measured (no client that sends it is used, per the ruling below); the rule
    closes it by construction.
  - The handoff at the end of the handshake carries the charge and resets nothing: an encrypted Finished record may
    also carry the start of a message rustls joins. Carrying is exact or over.
- **No overhead credit.** A handshake message joined across records keeps every fragment's header and tag in rustls's
  buffer until it completes, so any per-record credit under-counts by exactly what the client controls. The resets
  remove the drift a credit would remove, without knowing the inner content type.
- **The bound, derived (never a literal).** 28,672 = 32,768 − 4,096. rustls 0.23.46 grows its receive buffer to
  `min(allow_max, used + 4,096)` before each read (`msgs/deframer/buffers.rs` L218-L249; 4,096 is its `READ_SIZE`).
  32,768 is not a rustls constant: it is the capacity class std's amortized `Vec` growth reaches from the
  `shrink_to(4,096)` at `used` = 0 (4,096 → 8,192 → 16,384 → 32,768), which doubles to 65,536 only when `used` >
  28,672. Between resets `used` counts only bytes handed since rustls last held none, so at every read `used` ≤ 28,671
  and the buffer stays in the 32 KiB class. #608's handshake bracket is the empirical second source: a second
  ClientHello declaring 28,600 bytes held 51,366 TLS-stack bytes, one declaring 29,000 held 100,518.
- **What the row bounds.** The receive buffer's use (`used`) only. The TLS heap is that buffer's capacity, plus
  rustls's copy of the received plaintext (≤ 16,384) and its connection state: under the 60 KiB TLS-stack row by
  construction only, unmeasured for the layouts this row exists for.
- **PRESERVE.** Every window (the bytes charged between two resets) of at most 28,671 bytes is admitted.
  - Handshake: a first flight's window is one ClientHello's records, 16,388 + 5k bytes for a ClientHello at the cap in
    k records. As clients frame it (16,384 + 4, k = 2) that is 16,398, the legitimate maximum; any framing of up to
    2,456 records is admitted (28,668), 2,457 is refused on its last record (28,673). Each ClientHello after a
    HelloRetryRequest is its own window, and the encrypted Finished (74 bytes with SHA-384) is carried into the head
    read.
  - Head read: the largest TLS 1.3 record is 5 + 16,385 + 16 = 16,406 bytes. Every stream is admitted in which no
    record exceeds that and the records without plaintext before each plaintext record total at most 28,671 − 16,406 =
    12,265 bytes (12,266 is refused on the plaintext record's header). The first window after a handshake carries the
    encrypted Finished, so there the limit is 12,265 minus the Finished: 12,191 with SHA-384 (74 bytes), 12,207 with
    SHA-256 (58). The unpadded worst case of empty records and KeyUpdates (32 × 22 + 32 × 27 = 1,568, then 16,406) is
    inside it.
- **Refused by design (unsupported streams, outside INV-S3-09's scope).** INV-S3-09 ([ARCH], MVP §7 L504) protects a
  supported object stream within the protocol limits. None of these is a supported stream: no supported client sends
  it. They are not exceptions to INV-S3-09 or SEAM-21 INV-ADM-22, and neither is changed. The classification is the
  SEAM-07 owner's (lane nv-stx8, 5 November 2026, Q8, Q9 and Q12; Q8 restated after nv-stx's review). SEAM-21 is not
  edited; its owner (nv-stx) adds a pointer at SEAM-21's next revision.
  - Head read (Q8): held bytes plus the next record's header and declared body reaching 28,672. For a 16,406-byte
    record, that means a run without plaintext of at least 12,266 bytes before it (12,192 in the first window with
    SHA-384, 12,208 with SHA-256): padded empty records, or empty records and KeyUpdates alternating, which RFC 8446
    allows and rustls accepts without bound. The record refused on its header may carry plaintext, which with
    pipelining can be the start of an object body. So Q8 rests on "no supported client sends it" alone.
  - Handshake (Q9): a window of 28,672 bytes or more, such as a ClientHello split into 2,457 records or more, or a
    split message whose last record carries trailing bytes past 28,671 (rustls would refuse those itself, but only
    after holding them). It carries no object-stream byte, since it comes before the handshake completes.
  - Handshake, after the server's encrypted flight (Q12): 28,672 bytes or more of records with no ChangeCipherSpec
    among them. No legitimate flight sends more than its ChangeCipherSpec and an encrypted Finished there. It carries
    no object-stream byte either.
- **Rests on.** rustls 0.23.46 and tokio-rustls 0.26.6 source facts (reads only while `wants_read`; `read_tls` is
  followed by `process_new_packets`; deferred discard while a message is joined; application data refused inside a
  partial handshake message; the growth rule; the empty-fragment and KeyUpdate counters; the plaintext copy; the
  decrypter installed with the encrypted flight; trial decryption) and std's `Vec` growth at the pinned toolchain.
  `serve::held_tests::held_bytes_bound_holds_for_these_rustls_versions` fails on any change to the three pins until
  they are re-read, and on `tls.s3` enabling 0.5-RTT data (`send_half_rtt_data`) or early data
  (`max_early_data_size`).
- **Still open, not covered here.** P5-3d's body phase, if the SigV4 verdict moves after the head; the SEAM-18 metric
  row for the refusal labels (`handshake_bytes` and `head_held_bytes` are logged, and counted once the row exists).

*Proof routes, and what the rows do not cover.*
- **Measured** (`serve::tests::a_connection_stays_under_the_pre_auth_memory_bounds`,
  `the_handshake_budget_holds_at_its_edge_with_a_pipelined_request`): (vii) a HelloRetryRequest then a second
  ClientHello declaring 0xfff0, refused `client_hello_too_long` with 26,862 TLS-stack bytes; (viii) a legitimate
  HelloRetryRequest handshake with both ClientHellos at the cap, answered, TLS stack 57,214 (both release, with the
  0.5 held-bytes bound in place); a legitimate handshake
  re-framed to 33,796 bytes (4 under the budget) with its request pipelined, answered, and the same at 33,801,
  refused `handshake_bytes`.
- **Construction** (unit tests at the edge, both halves, no end-to-end measurement): the encrypted second flight,
  bounded by the 1,024-byte check on each record header.
- **Construction, unit-level, not a wire measurement (0.5)**: both former open items are bounded by the held-bytes
  row above, by construction. The evidence is unit tests on nv-stx-lb's own accounting (route (1) of the operator's
  ruling of 5 November 2026, 09:04 AEDT; the XO's final ruling on Q1 and Q2 and its Q10 conditions, 5 November 2026):
  - the tracker on plain integers (`serve::held::tests::held_bytes_*`): the edges at 28,671/28,672 in both phases,
    the 12,265- and 12,191-byte head windows, the split, trailing-bytes, fragmentation (2,456/2,457 records) and
    legitimate first-flight layouts, the handoff that carries the Finished, and the arming rule (a handshake record
    after the server's encrypted write does not arm, before it does; a ChangeCipherSpec arms; an alert never does);
  - the head read with no TLS (`serve::held_tests::head_held_bytes_r1_*`, `_r2_*`);
  - the wiring, with standard rustls clients that frame every record themselves, over a real socket, and the bound
    lowered through the test-only `Limits.held_below` (`serve::held_tests::held_bytes_w_hs*`, `_v_hs*`,
    `head_held_bytes_w1_*`, `_w3_*`, `_c1_*`): the standard ClientHello refused on its record header with 5 bytes
    handed and completing one byte above; #608's cap-sized ClientHello, which rustls frames as 16,384 + 4, refused on
    its second record's header at 16,398 and answered at 16,399; the server-write flag false at every ClientHello
    read, after a HelloRetryRequest too, and true at the Finished; the head refused on its record header at a lowered
    bound and answered at 28,672.
  - #608's measured cases (vi) and (viii) and its pipelined-edge test still pass with the bound in place.

  No test sends a post-handshake handshake message, a split first flight with trailing bytes, trial-decrypted
  records, or any crafted record, to rustls (operator ruling, 5 November 2026, 09:04 AEDT: no crafted-record client
  and no record-crafting tool in any form): the wire items are NOT RUN, never a pass. That the row bounds rustls's
  receive buffer rests on the source facts and toolchain named under "The held-bytes bound" (cited, re-read on any
  upgrade). The row bounds the receive buffer's use only; the TLS heap total for these layouts is construction only,
  unmeasured. The 0.4 formula (ciphertext in minus plaintext out, less per-record overhead) is not used: it
  under-counts a joined message.
- **Construction, unit-level: the split-message first flight (0.5; was "Not proven", /check-your-plan of 5 November
  2026)**. The hazard, a HYPOTHESIS from reading the rustls 0.23.46 source, never measured: rustls joins a handshake
  message until its last record is whole and checks alignment only after it (`server/hs.rs` L730-L731), and
  nv-stx-lb hands a record's whole body once its header is read. So a split ClientHello whose last record carries
  trailing bytes could make rustls hold more than 28,672 bytes at once and double its buffer, within the 33,800-byte
  total. The fix is the owner's (1): the held-bytes bound decided on each record header in the handshake phase,
  refused `handshake_bytes` with TCP RST and no alert. The record-layout rule stays rejected: it constrains the
  encoding, not the memory. The proof is by construction with the unit tests above (the split, trailing-bytes, edge
  and fragmentation layouts at the tracker tier; the standard client refused on its header and completing one byte
  above; #608's split ClientHello refused at 16,398 and answered at 16,399), with (vi) and (viii) measured as before.
  What is not measured: the TLS heap share for these layouts.

*What the memory rows measure.* Requested bytes through the Rust global allocator on the connection's thread, from
accept to the SigV4 verdict (to the response, until SigV4 exists). They are upper bounds from accept to the end of
the handshake, plus the head read's own buffers; a split first flight and a post-handshake handshake message during
the head read are bounded by the held-bytes row (0.5), by construction, and their heap share is not measured. SEAM-21's `PreAuthBudgets.per_connection_memory` is the total row.
- The rows do not include aws-lc's C heap or the kernel's socket buffers. Those are not measured, and the figures
  are never read as RSS.
- **lb-owned** is what nv-stx-lb allocates: the head buffer (`HEAD_MAX`, 32,772 bytes), the parser and the
  connection's task.
- **TLS stack** is everything allocated inside calls into rustls, its boxed connection state included.

*How the numbers were set.* Each share is a measurement attributed to its owner, never total minus a guess.
- The method is SEAM-01 0.59 `nv_stx_alloc_count::attribute` (CT-WS-56), test
  `serve::tests::a_connection_stays_under_the_pre_auth_memory_bounds`.
- Worst cases measured on 5 November 2026 (release build), with the handshake-phase rows and the held-bytes bound in
  both phases (0.5) in place: lb-owned 33,852; TLS stack 58,514, at a ClientHello of exactly the cap; total 85,530 (a
  `HEAD_MAX` head). Before 0.5 the TLS figure was 58,466: the held-bytes tracker sits in the TLS side's state.
- The TLS row is the 0.4 worst case rounded up to the next 4 KiB; the margin is now 2,926 bytes, so a larger
  certificate chain or a rustls upgrade is re-measured against it.
- The lb-owned row drops to a new measurement when the head is parsed without the lb's own copy, and is never raised
  back.

*Aggregate.* 8,192 unauthenticated connections × 96 KiB is 768 MiB of Rust heap, inside nv-stx-lb's 2 GiB preset
(SEAM-19 §3.8 preset table, `nv-stx-lb` row). That figure holds only where the rows hold. It excludes aws-lc's C heap
and the kernel's buffers. Both former open items (the split-message first flight and the post-handshake message) are
bounded by construction since 0.5, not measured. Without that bound, the estimate was about 8,192 × ~134 KB ≈ 1.10 GB
(about 1,047 MiB: a ~100 KB TLS share beside the lb-owned head buffer, up to 33,852 measured), not 820 MB. That is
still inside the preset, and is an estimate, not a measurement. Before 0.4 it was 512 MiB (64 KiB per connection). No SEAM-19 configuration
key carries these values.

The 8 MiB envelope covers 10,000 `<Part>` entries with checksums and 1,000 XML-escaped 1,024-byte keys
[PROPOSED sizing]. After authentication, namespace quotas and fairness apply (SEAM-21) [ARCH] (MVP §7 L504).

### 3.4 TLS and HTTP transport rules

| Rule | Tag |
|---|---|
| nv-stx-lb terminates client TLS; HAProxy forwards the original TLS stream unchanged | [ARCH] (MVP §12 L828, L864) |
| TLS 0-RTT early data is disabled on all S3 endpoints including GET, HEAD and LIST; application work starts only after the handshake completes | [ARCH] (MVP §12 L868; CHECK §Recommendations M1 L86) |
| Ordinary TLS session resumption within the namespace is supported; tickets may be instance-local; cross-namespace resumption and connection coalescing are not enabled | [ARCH] (MVP §12 L854, L866, L868) |
| Certificates, private keys, session tickets, cache entries and buffers are bound to the endpoint/namespace policy; certificate coverage of several aliases is not authorization to another namespace | [ARCH] (MVP §12 L866) |
| SNI is required; a ClientHello without SNI is refused | [PROPOSED] (no connection-local default namespace, MVP §12 L866; OD-S3-17) |
| TLS 1.3 preferred; TLS 1.2 permitted with AEAD suites only; floor configurable per endpoint | [PROPOSED] (OD-S3-05) |
| ALPN offers `http/1.1` in M1; HTTP/2 only after per-stream authority checks are qualified | [PROPOSED] (OD-S3-04); [ARCH] multiplexed authority must be validated (MVP §12 L866) |
| HTTP authority (`Host`, or `:authority` per stream) must match the SNI host name, case-insensitively, port excluded; otherwise `421 Misdirected Request` | [PROPOSED] |
| Draining member: close HTTP/1.1 keep-alive after the completed response (`Connection: close`), or send HTTP/2 GOAWAY if HTTP/2 is enabled | [ARCH] (MVP §12 L860) |
| `Expect: 100-continue` answered only after authentication, LB-side admission and the storage worker's `Accepted` after W1 (§3.2 steps 6-7) | [PROPOSED] |
| Remote certificate rotation without per-namespace daemons | [ARCH] (MVP §12 L866) |
| TLS certificates cover the actual endpoint name served (path-style host, or virtual-hosted bucket label under a covering wildcard); where wildcard coverage is insufficient for dotted bucket names, those buckets are reached path-style | [ARCH] (MVP §6 L448) |
| TLS, authentication, integrity and logical namespace isolation are required on every S3 endpoint independently of payload transformations, in the baseline and the confidential profile | [ARCH] (CONF §1 L19) |
| KMS PQ claims cover key management only; they do not make ordinary S3 client TLS post-quantum. The S3 endpoint TLS versions and key-exchange groups actually offered are pinned per release in the compatibility manifest `tls` entry | [ARCH] (MVP §10 L730, L722); [PROPOSED] manifest field (§3.25) |
| No benchmark-control endpoint is ever exposed on the S3 listener or in the production payload path | [ARCH] (COV §10 L246) |

### 3.5 Endpoint and namespace resolution

[ARCH] (MVP §6 L446-L448): namespace-specific endpoints, e.g. path-style
`https://prod.acme.s3.example.com/models/checkpoint.bin` and virtual-hosted
`https://models.prod.acme.s3.example.com/checkpoint.bin`. The endpoint registry binds aliases to
immutable tenant/namespace IDs. Bucket-name uniqueness is local to a namespace. Credentials are
namespace-bound; credential, endpoint binding and namespace service identity must agree; unsigned scope
headers, URL rewrites, guessed IDs or forwarded-host fields cannot change the namespace; presigned URLs
have the same binding.

`EndpointAliasBinding`, the per-alias endpoint projection consumed by CP-021 (record family and storage owned
by MD; the `EndpointRecord` it projects, its lifecycle and its only producer
`nv_stx_net::endpoint::project(&EndpointRecord) -> Vec<EndpointAliasBinding>` by NET, SEAM-12 §3.8.6;
`EndpointIdentity` by ID; management by MGT). This seam owns its name, field list and semantics [PROPOSED]. The
struct is declared in `crates/nv-stx-net/src/endpoint.rs` beside `project()`, because `nv-stx-s3` has no
same-layer edge to `nv-stx-net` or `nv-stx-identity` (SEAM-01 §3.3); CP-021 and nv-stx-lb consume it from
`nv-stx-net` [PROPOSED]. It is not SEAM-02's `EndpointBinding`, the `(EndpointId, EndpointGeneration)` pair
carried in `RequestContext.endpoint` and `EndpointBindingRef.binding` (§3.6.4); a resolved alias supplies that
pair as `(endpoint_id, generation)`. Field list [PROPOSED]:

| Field | Type | Notes |
|---|---|---|
| `endpoint_id` | `EndpointId` (DM) | Immutable |
| `generation` | `EndpointGeneration` (SEAM-02 §3.8; semantics NET) | Bumped on alias, certificate or style change; retired generations stay tombstoned [ARCH] (MVP §6 L464) |
| `tenant_id`, `namespace_id` | DM IDs | Immutable binding target [ARCH] (MVP §6 L446) |
| `alias` | lower-case ASCII DNS name (A-labels), ≤ 253 bytes | e.g. `prod.acme.s3.example.com`; registry lookup is authoritative, labels are not parsed into tenant/namespace names [PROPOSED] |
| `styles` | bitset `{path, virtual}` | Both enabled by default [ARCH both styles] (MVP §7 L508) |
| `signing_region` | ASCII, ≤ 32 bytes | Default `us-east-1` [PROPOSED] (OD-S3-06) |
| `tls_identity` | `EndpointIdentityRef` (ID) | Certificate/key handle; never key material in this record |
| `state` | `EndpointState` (SEAM-12 §3.8.1): `Pending \| Active \| Suspended \| Retired` | Only `Active` serves [PROPOSED]; an endpoint is published only after namespace, policy, credentials and service assignments exist, suspension denies new access and fences capabilities, retired endpoint generations stay tombstoned [ARCH] (MVP §6 L464); `Pending` also covers the confidential "not yet available" state [ARCH] (CONF §15.1 L615) |
| `security_profile` | `(NamespaceProfileId, ProfileVersion)` (SEAM-02 §3.9; the same pair as SEAM-12 §3.8.1 `EndpointRecord.security_profile` and SEAM-03 `NamespaceDescriptor.security_profile`) | A baseline nv-stx-lb must not terminate a confidential profile's endpoint [ARCH] (CONF §1.2 L56); the profile ID/version is what the trusted context carries [ARCH] (MVP §4 L333; CONF §1.2 L48) |
| `direct_node` | `Option<NodeId>` | Set for a direct-node alias; still namespace-bound [ARCH] (MVP §12 L874) |

Resolution algorithm [PROPOSED; implements the ARCH rules above]:

```text
resolve(listener, sni, authority, raw_target) -> Result<(EndpointAliasBinding, AddressedTarget), S3Error>
 1. sni_host := lowercase(sni); reject handshake if absent (OD-S3-17).
 2. At handshake: binding_set := registry entries on this listener whose alias == sni_host or
    whose alias is the longest proper suffix of sni_host (virtual-hosted); select the certificate
    of that endpoint. Unknown -> handshake failure (no default certificate for unknown names).
 3. Per request: host := lowercase(authority without ":port"). host must equal sni_host, else 421.
 4. ep := entry with alias == host            -> path-style:  /<bucket>[/<key>]
       else entry with longest alias suffix A where host == <label> "." A
                                               -> virtual-hosted: bucket := <label>, /<key>
       else NoSuchBucket-free failure: 421 (host not served by this endpoint).
 5. ep.state must be Active; Suspended -> 403 AccessDenied; Pending/Retired -> 421.
 6. ep.security_profile must be implemented by this member, else 421 (never terminate a stronger
    profile on a baseline member, CONF §1.2 L56).
 7. Namespace context := (ep.tenant_id, ep.namespace_id, ep.generation). Nothing in headers, query,
    PROXY data or path can change it.
 8. After SigV4 (§3.6): credential.namespace_id == ep.namespace_id AND this member's admitted service
    identity holds an assignment for ep.namespace_id; otherwise 403 AccessDenied with no detail about
    the other namespace.
```

Rules:

- **Interim note for step 4 [PROPOSED] (0.6):** virtual-hosted requests are answered 501
  S3_OPERATION_UNSUPPORTED until P5-3d-2 (the lb's endpoint binding, which also supplies the endpoint's
  `styles` bitset) serves them; a style the endpoint does not enable is then 421. Until then CP-021 still runs
  step 3 (`Host` == SNI, else 421) before addressing, never classifies a virtual-hosted request from its path,
  and answers a host that is neither the alias nor `<label>.<alias>` with one dot-free label 421 (CT-S3-49).
  (0.7) P5-3d-2 leaves this unchanged. Its bed endpoint directory (next item) has no `styles` field, so
  virtual-hosted requests stay 501 until the endpoint subscription supplies the bitset.
- **The lb's endpoint directory before SEAM-12's endpoint subscription [PROPOSED] (0.7; SEAM-03 OD-MD-29).** On the
  bed (a `bed-file-identity` build with a `dev-<id>` trust domain), nv-stx-lb reads its alias bindings from the
  optional `identity.files.endpoints` fixture (`nv-stx.lb-endpoints.v1`). The load is refused on any other trust
  domain. Without the file the directory is empty and every request is 421 (§3.2 interim).
  - **Fields:** `alias`, `endpoint`, `generation`, `tenant`, `namespace`, `signing_region` and `state`, plus the
    advisory envelope generations. All are non-zero.
  - **Missing fields:** it carries a subset of SEAM-12 §3.8.1's: no `styles`, `security_profile`, `exposure`,
    `tls_identity` or port. So step 6 (`security_profile` → 421) is not enforced by the interim, and only the bed
    runs it.
  - **Matching:** steps 2 and 4 in that order, over every entry and never in file order. An SNI equal to an alias
    selects that binding; only if none is equal, one non-empty first label is stripped and the rest must equal an
    alias exactly. So `x.bed.invalid`, itself an alias, is never captured by `bed.invalid` listed before it. The
    namespace comes from that binding only (INV-S3-01).
  - **Production:** it waits for `endpoint::project()` over the endpoint subscription.
- A virtual-hosted bucket label must be a single DNS label; dotted bucket names use path-style where
  wildcard certificate coverage is insufficient [ARCH] (MVP §6 L448).
- A host that is not an ASCII A-label name is rejected [PROPOSED].
- `X-Forwarded-Host`, `Forwarded`, `X-Forwarded-For` and any unsigned scope header are ignored for
  authority [ARCH] (MVP §6 L448; §12 L874).
- Where bucket or tenant names are confidential, operators use opaque namespace host names and path-style
  addressing; SigV4 behaviour is unchanged [ARCH] (CONF §5.5 L237).
- Changing an alias never recycles an old identity generation and preserves signed-request behaviour
  [ARCH] (ADMIN §9.2 L282).
- Endpoint aliases, certificates and status are managed through `N/endpoints`, and S3 credentials through
  scoped `/s3-credentials` create/list/rotate/revoke with effective-scope discovery, without unsigned
  namespace overrides [ARCH] (ADMIN §9.2 L282; COV §2 L36).
- Extension point, not MVP: an optional locality-aware HTTPS client may later obtain a short-lived opaque
  eligible-endpoint hint from an authenticated namespace route resolver and sign a fresh request for that
  approved namespace endpoint; it needs explicit SDK integration and is never assumed for standard clients,
  which keep the load-balancer response path [ARCH] (MVP §12 L924, L930). The hint is sensitive namespace
  metadata and never authority [ARCH] (MVP §12 L882).

### 3.6 SigV4 verification boundary

#### 3.6.1 Supported authentication forms

| Form | Wire marker | MVP status | Tag |
|---|---|---|---|
| Header SigV4 | `Authorization: AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...` + `x-amz-date` + `x-amz-content-sha256` | Supported | [ARCH] SigV4 (MVP §7 L508) |
| Presigned SigV4 | Query `X-Amz-Algorithm=AWS4-HMAC-SHA256`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`, `X-Amz-SignedHeaders`, `X-Amz-Signature` | Supported, reusable until expiry | [ARCH] (MVP §7 L508; §18 test 9 L1305) |
| Streaming signed payload | `x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, `Content-Encoding: aws-chunked`, `x-amz-decoded-content-length` | Supported | [ARCH] streaming signatures (MVP §18 L1305) |
| Streaming with trailer | `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER` + `x-amz-trailer` | Supported (current SDK default checksum path); served since 6 November 2026 with the CRC32, CRC32C and SHA256 trailer checksums | [ARCH] trailers (MVP §12 L954); [PROPOSED] wire form below; the OD-S3-15 DEV-1 timing overridden for the trailer (XO, 2026-11-06 18:4x, pilot integrate-first) |
| Unsigned payload | `x-amz-content-sha256: UNSIGNED-PAYLOAD` | Supported over TLS | [PROPOSED] |
| SigV4A (ECDSA multi-region) | `AWS4-ECDSA-P256-SHA256` | Rejected `400 InvalidRequest` | [PROPOSED] |
| SigV2 | `Authorization: AWS ...` | Rejected `400 InvalidRequest` | [PROPOSED] |
| Anonymous | no signature | Rejected `403 AccessDenied` | [PROPOSED] (namespace-bound credentials only, MVP §6 L448; OD-S3-07) |

Until its §9 stage (DEV-1), presigned query authentication, "Supported" above, is refused explicitly, before any
credential or key lookup, and never verified as another form [PROPOSED, 0.2] ([ARCH] explicit unsupported, MVP §7
L530; INV-S3-22): it answers `501 NotImplemented` with `S3_PRESIGNED_NOT_IMPLEMENTED` (§3.23 ordinal 34). When its
stage ships, the code stops being raised; the ordinal stays registered and is never reused or renamed.

The two trailer modes were refused the same way (`501 NotImplemented`, `S3_PAYLOAD_MODE_NOT_IMPLEMENTED`, ordinal 33)
until 6 November 2026, when the XO overrode OD-S3-15's DEV-1 timing for them (XO, 2026-11-06 18:4x, pilot
integrate-first: a stock aws-cli `put-object` sends `STREAMING-UNSIGNED-PAYLOAD-TRAILER` by default, so default PUTs
must work). Ordinal 33 is no longer raised for them; it stays registered and is never reused or renamed. The served
trailer form [PROPOSED], after the AWS SigV4 streaming-trailer form:

- **Chunks.** `STREAMING-UNSIGNED-PAYLOAD-TRAILER`: `<hex size>\r\n<data>\r\n`, no chunk extension (one is
  `S3_CHUNK_FRAMING_INVALID`). `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`: `<hex size>;chunk-signature=<64 lowercase
  hex>\r\n<data>\r\n`, each chunk signed exactly as `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`'s, the final chunk of size 0
  included.
- **Trailer.** After the final chunk: exactly one `x-amz-checksum-<alg>:<base64>\r\n` line (lowercase name, 1-64
  base64 bytes), then, signed mode only, `x-amz-trailer-signature:<64 lowercase hex>\r\n`, then `\r\n`. A missing,
  repeated, reordered or unknown line, or a signature line in unsigned mode, is `S3_CHUNK_FRAMING_INVALID`.
- **Trailer signature** (signed mode). HMAC-SHA256 under the request's `kSigning` of `AWS4-HMAC-SHA256-TRAILER\n` +
  `<x-amz-date>\n` + `<credential scope>\n` + `<final chunk's signature, hex>\n` + `hex(SHA-256("<name>:<value>\n"))`;
  a mismatch is `S3_CHUNK_SIGNATURE_MISMATCH` (`403 SignatureDoesNotMatch`).
- **Headers.** `x-amz-trailer` is required in a trailer mode, exactly once, and names one served algorithm
  (`x-amz-checksum-crc32`, `-crc32c` or `-sha256`); SHA1, CRC64NVME or a list is `501` `S3_HEADER_UNSUPPORTED`, and so
  is `x-amz-trailer` without a trailer mode; missing or repeated in a trailer mode is `S3_CHUNK_FRAMING_INVALID`. The
  trailer line must carry the declared name (else `S3_CHUNK_FRAMING_INVALID`). `x-amz-sdk-checksum-algorithm` is
  accepted only when it names the same algorithm; any other value stays `501` (the OD-MD-33 interim).
- **Checksum.** The value is canonical standard base64 (else `S3_CHUNK_FRAMING_INVALID`) of the checksum over the
  decoded bytes (CRC-32/ISO-HDLC and CRC-32C as 4 big-endian bytes, SHA-256 as 32), compared before the permit
  (INV-S3-20); a mismatch is `S3_CHECKSUM_MISMATCH` (`400 BadDigest`) and nothing is published. The checksum is
  validated, never stored (SEAM-03 OD-MD-33 (a)), so a GET with `x-amz-checksum-mode: ENABLED` returns none.
- **HTTP framing.** The aws-chunked body comes either with `Content-Length` (its wire length) or, as botocore sends
  every trailer PUT (captured from aws-cli 1.46.3 on 6 November 2026), with `Transfer-Encoding: chunked`, `Expect:
  100-continue` and no `Content-Length`. CP-021 removes the HTTP/1.1 chunked framing first (RFC 9112 §7.1: chunk
  extensions ignored; a trailer field is `400` `ERR_MALFORMED_MESSAGE`, never dropped; lines at most 256 bytes) and
  decodes the aws-chunked content inside the chunk data. The body ends at the last HTTP chunk, which the validator
  reports through `BodyValidator::is_done` (§3.9); nothing past it is consumed, and the connection closes after the
  response (§3.2). `Transfer-Encoding: chunked` without a streaming payload mode stays `S3_MISSING_CONTENT_LENGTH`.
- **Permit.** The lb's permit for such a body sets SEAM-05 `TRAILER` and `CHECKSUMS` with `FRAMING`, `LENGTH` and,
  signed, `STREAM_SIGNATURE`. One validator serves every operation that relays an aws-chunked body (PutObject, and
  UploadPart once served), keyed on the verified payload mode.
| STS session token | `x-amz-security-token` | Rejected `400 InvalidRequest` until FF-001 | [ARCH] STS out of MVP (MVP §7 L518; COV §6 L163); FF-001 temporary credentials will revalidate authorization through the existing request context and cache verification only within an explicit revocation policy (AI-DATA-FACTORY-FEATURE-GAPS §3.1 L67); [PROPOSED] code |
| Browser POST policy | `POST` form upload | Rejected until FF-018 | [ARCH] FF-018 (COV §6 L180) |

Exact SigV4 canonicalization, chunk and trailer string-to-sign formats follow the AWS SigV4
specification; the exact revision and SDK golden vectors are pinned in M0 [PROPOSED].

#### 3.6.2 Canonical request rules

| Rule | Tag |
|---|---|
| Build the canonical request from the original method, host, path, query and signed headers as received; never normalize object keys or rewrite the host | [ARCH] (MVP §12 L874) |
| `host` must be among `SignedHeaders`; SigV4 includes the host in canonical signed headers | [ARCH] (MVP §6 L448) |
| No dot-segment removal, no merging of repeated slashes, no Unicode normalization, single percent-decoding for the key; canonical URI encoding per the S3 rule pinned in M0 | [ARCH] duplicate slashes and encoded keys must verify (MVP §18 L1305); [PROPOSED] mechanism |
| Credential scope `AKID/yyyymmdd/region/s3/aws4_request`; service must be `s3`; region must equal the endpoint's `signing_region`; scope date must equal the date part of `x-amz-date` | [PROPOSED] (OD-S3-06) |
| Every nv-stx extension header that carries authority (writer-lock token, processing-state opt-in) must be in `SignedHeaders`; unsigned copies are rejected, not ignored | [ARCH] lock header (MVP §7 L564); [PROPOSED] generalization |
| `x-amz-rdma-token` and `x-amz-rdma-reply` handling (signed or not, direction, encoding) is fixed by the M0 cuObject qualification | [PROPOSED] (OD-S3-24) |

#### 3.6.3 Time

| Rule | Tag |
|---|---|
| Request time `x-amz-date` (or `X-Amz-Date`) must be within ±15 min of trusted time: accepted only if `x-amz-date ≥ QualifiedNow.upper − 900 s` and `x-amz-date ≤ QualifiedNow.lower + 900 s`, so the check holds for every instant in the qualified interval | [PROPOSED] |
| Presigned `X-Amz-Expires` in 1..=604,800 s; expiry measured from `X-Amz-Date`; the URL is expired once `QualifiedNow.upper ≥ X-Amz-Date + X-Amz-Expires` (the protective side of the interval, as SEAM-06's expiry rule) | [PROPOSED] |
| Trusted time comes from SEAM-06 `TrustedTime` (§3.15.4 there); skew and presigned-expiry checks use `QualifiedNow.lower` and `upper` (SEAM-06 §3.15.4); `TrustedTime::now()` returning `Err(TimeUnavailable)` makes the member S3-not-ready and new requests get `503 ServiceUnavailable` (kind `freshness_unavailable`). The system realtime clock is never a source (SEAM-06 §3.15.4 rule 8), with the one named bed exception in the next row. nv-stx-lb members verify SigV4, so they need a `TrustedTime` service; SEAM-06 OD-LK-08's default places a `time::Evaluator` in nv-stx-lb as well as nv-stx-storage, reading the time records through SEAM-03 §3.16 `ReadTimeState` (OD-S3-23). `nv-stx-s3` names the trait through the listed edge `nv-stx-s3` → `nv-stx-locks` (SEAM-01 §3.3) | [PROPOSED] (OD-S3-23); [ARCH] authenticated bounded-error time (MVP §7 L552) |
| (0.7) **The bed exception, never a relaxation (SEAM-06 OD-LK-25).** Until SEAM-06's `TrustedClock` producer exists, nv-stx-lb has exactly one `QualifiedNow` producer: the host realtime clock widened by ±1 s (`clock = "system-bed"`, logged once at start). It runs only where both hold: a `bed-file-identity` build, and an admission-signers file naming a `dev-<id>` trust domain. It serves exactly two head-time uses that read the same interval: this subsection's skew check, and head-time credential validity (§3.9 binding check 3, `not_after_ms <= upper` refuses; and the lb grant cache, which never serves a cached grant at or past its `not_after_ms` measured against `upper`, §3.6.4). Both only refuse (credential validity at or past `upper`) and never extend anything; it never decides a lease, retention, Object Lock, a writer lock or a publication guard. A host clock error moves credential expiry on the bed by at most that error. Any other trust domain refuses it at start (`LbConfigError::BedClock`, rule `DEP_CONFIG_INVALID`, the SEAM-19 §6 name not yet registered in SEAM-20; a `tracing::error!` naming OD-LK-25 and the refused domain). The lb then exits 78 and `lb.s3` is never bound. A build without the feature has no producer, and the front end answers `503` (`AUZ_TIME_UNTRUSTED`); nothing falls back to the system clock. Host clock sync is a hard dependency of the exception (SEAM-06 §3.15.6, XO ruling of 5 November 2026): the bed refuses to serve unless chrony or ntp reports synced with an offset under 500 ms, checked at launch and periodically, refusing on loss of sync; that precheck is owned by the P5-3d-5 bed launcher, not by nv-stx-lb. Without it, on a host whose clock is wrong, every request is `403 RequestTimeTooSkewed` | [PROPOSED] (SEAM-06 OD-LK-25) |

#### 3.6.4 Inputs from SEAM-14

CP-021 never receives a raw secret it does not need [PROPOSED]; MVP §12 L874 [ARCH] forbids distributing
raw client secret keys to workers. Proposed call contract (types in `crates/nv-stx-s3/src/sigv4.rs`, built from
`nv-stx-types` and `nv-stx-errors` only; implemented in `services/nv-stx-lb/`; consumed by CP-021) [PROPOSED]:

```rust
// crates/nv-stx-s3/src/sigv4.rs  (sketch)
/// SEAM-07 owns the call contract and its types. nv-stx-lb implements it as an adapter over SEAM-14's
/// `CredentialAuthority::derive`, so nv-stx-auth never depends on nv-stx-s3 and nv-stx-s3 never on nv-stx-auth.
pub trait SigningKeyProvider: Send + Sync {
    /// Returns the SigV4 derived signing key kSigning for (akid, date, region, "s3"),
    /// only if the access key is active, bound to `endpoint.scope.namespace`, and not revoked.
    fn signing_key(
        &self,
        endpoint: &EndpointBindingRef,
        akid: &AccessKeyId,
        date: SigV4Date,          // yyyymmdd from the credential scope
        region: &SigningRegion,
    ) -> Result<SigningKeyGrant, SigningKeyError>;
}

/// The endpoint a request arrived on (§3.5). Plain SEAM-02 data defined here; SEAM-12 and SEAM-14 define no such type.
pub struct EndpointBindingRef {
    pub binding: nv_stx_types::EndpointBinding,      // EndpointId (0x0015) + EndpointGeneration
    pub scope: nv_stx_types::NamespaceScope,         // tenant + namespace
}

pub struct SigningKeyGrant {
    pub k_signing: zeroize::Zeroizing<[u8; 32]>,     // HMAC-SHA256 output; never logged
    pub credential: nv_stx_types::CredentialRef,     // CredentialId + CredentialGeneration (SEAM-02)
    pub principal: nv_stx_types::PrincipalId,        // owner of the credential
    pub namespace_id: NamespaceId,                   // must equal endpoint.scope.namespace
    pub restriction: Option<CredentialRestrictionView>,
    pub not_after_ms: u64,                           // min(credential expiry, end of the SigV4 scope date
                                                     //   + 7 days + 15 min), so presigned URLs verify
                                                     //   for their full X-Amz-Expires
}

/// Field-for-field copy of SEAM-14 `CredentialRestriction` (SEAM-14 §3.8, credential record); narrows only.
pub struct CredentialRestrictionView {
    pub buckets: Vec<nv_stx_types::BucketId>,        // ≤ 64
    pub actions: Vec<Box<str>>,                      // ≤ 64, SEAM-14 `ActionId` text, e.g. "s3:GetObject"
}

/// S3-owned error of the call contract. It carries the registered SEAM-20 code the adapter received
/// (`AUZ_CREDENTIAL_UNKNOWN`, `AUZ_CREDENTIAL_REVOKED`, `AUZ_NAMESPACE_MISMATCH`, or an availability code);
/// CP-021 renders it through SEAM-20 §3.20 and §3.23 like any other `NvStxError`.
pub struct SigningKeyError(pub nv_stx_errors::NvStxError);

pub struct AccessKeyId(Box<str>);    // ASCII, ≤ 128 bytes, as received in the credential scope
pub struct SigV4Date([u8; 8]);       // ASCII yyyymmdd
pub struct SigningRegion(Box<str>);  // ASCII, ≤ 32 bytes (§3.5 `signing_region`)
```

This is the single definition. The implementation is an adapter in `services/nv-stx-lb/`, whose artifact links
both `nv-stx-s3` and `nv-stx-auth` (SEAM-01 §3.6), over SEAM-14's `CredentialAuthority::derive`, reached through
the SEAM-03 §3.16 `LookupCredential` operation of the CP-019 adapter channel (SEAM-08 C2 method 4): it builds each `SigningKeyGrant`
field for field from the SEAM-03 `CredentialAnswer` that nv-stx-storage fills from SEAM-14's `DerivedSigningKey`
(SEAM-14 §3.8), and maps a failed lookup's registered SEAM-14 code (carried as a SEAM-20 `ErrorStatus`) to a
`SigningKeyError` carrying the same registered code. Crates that cannot depend on
`nv-stx-s3` (`nv-stx-auth`, `nv-stx-metadata`) carry the access key ID, date, region and grant fields as plain
values with the same bounds [PROPOSED]. The 7-day term covers the 604,800 s presigned maximum (§3.6.3), which
crosses scope dates; the 15-minute term covers the ±900 s skew window [PROPOSED]. The kernel checks that the
request falls inside `restriction` (SEAM-14 binding check 6).

The grant cache is namespace-keyed, bounded and checks credential generation and revocation within the
SEAM-14 revocation window [ARCH] (MVP §6 L440; ADMIN §3.1 L128) [PROPOSED mechanism]. (0.7) It also follows SEAM-14
§3.8's ring-outage concealment rule ("No recency oracle during a ring outage", SEAM-14 0.10; INV-AUZ-41): the lb's
provider never serves a cached grant whose `not_after_ms` is at or before the request's `QualifiedNow.upper`. Such an
entry is evicted and looked up afresh. Otherwise, in a ring outage, a badly signed probe on a cached expired key
would get `403` where an uncached key gets `503`, which would tell the prober the key existed. CT-S3-50 pins both
halves [PROPOSED]. CP-021 keeps SigV4 and
presigned verification itself, and authentication providers cannot issue roles/grants or override host
routes (COV §2 L35); external identity-provider calls are never per-chunk or per-RDMA-transfer
operations [ARCH] (MVP §20 L1428; ADMIN §3.1 L128). S3 credentials are issued only from approved identities
and downscoped grants; a management or OIDC token is never automatically an S3 credential [ARCH]
(ADMIN §3.1 L128).

#### 3.6.5 Output: verified request evidence

```rust
/// Produced only by the admitted CP-021 module; accepted by the kernel only from the configured
/// trusted adapter (MVP §20 L1492). Evidence is not authority: the kernel derives RequestContext.
pub struct VerifiedRequestEvidence {
    pub adapter: AdapterIdentity,           // CP-021 package digest + instance generation (EXT)
    pub endpoint: EndpointBindingRef,       // §3.6.4: EndpointBinding + NamespaceScope (SEAM-02 types)
    pub credential: CredentialRef,          // nv_stx_types::CredentialRef: CredentialId + CredentialGeneration
    pub principal: PrincipalId,             // from the SigningKeyGrant
    pub auth_form: AuthForm,                // Header | Presigned { expires_at: UnixMillis }
    pub payload: PayloadMode,               // SignedSha256([u8;32]) | Unsigned
                                            // | Streaming { chunk_signed: bool, trailer: bool }
    pub signed_headers: SignedHeaderSet,    // lower-case, sorted, deduplicated
    pub request_time: UnixMillis,
    pub sni_host: DnsName,
    pub authority: DnsName,
    pub addressing: AddressingStyle,        // Path | Virtual
    pub transport: IngressTransport,        // Https { tls: TlsVersion, resumed: bool }
    pub source: SourceAddr,                 // audit and pre-auth budgets only, never authority
}
```

### 3.7 Object keys, bucket names and URL handling

| Rule | Tag |
|---|---|
| Object keys are preserved exactly: case, Unicode encoding (NFC and NFD are different keys), repeated slashes, trailing slashes | [ARCH] (MVP §7 L528) |
| Keys are never interpreted as filesystem paths; no inode per object | [ARCH] (MVP §7 L528; §5 L373) |
| Key length ≤ 1,024 bytes after a single percent-decoding, measured on the UTF-8 bytes; folder prefixes count; exceeded -> `400 KeyTooLongError` | [ARCH] limit (MVP §8 L580); [PROPOSED] error code |
| Keys must be valid UTF-8; invalid sequences -> `400 InvalidArgument`; empty key is not an object | [PROPOSED] |
| Keys containing XML 1.0-forbidden code points are accepted; see OD-S3-14 for unencoded listings | [PROPOSED] |
| `%2F` in the path decodes to `/` inside the key; `+` in the path is a literal plus | [PROPOSED] (pin with SDK vectors in M0) |
| Bucket name validation rules (length, characters, IP-form rejection) are owned by SEAM-02; names are namespace-scoped aliases of immutable bucket IDs | [ARCH] aliases (MVP §6 L411, L446) |
| Management APIs never carry arbitrary keys in URL paths; they use `POST N/objects/resolve` with lossless key encoding | [ARCH] (ADMIN §9.1 L271) |
| Key byte order is the S3 byte order used for listing | [ARCH] (MVP §6 L492) |

### 3.8 Operation catalogue (MVP compatibility manifest v1 draft)

Numeric IDs are stable, append-only and appear in audit, metrics, RPC and the manifest [PROPOSED].
`S3OperationId` is the data-operation range of SEAM-02 `OperationCode` (`RequestContext.operation`,
`CapabilityBinding.operation`, SEAM-09 descriptor `operation`): `0x0000` is invalid; `0x0001`-`0x7FFF` are S3
data operations owned here; `0x8000`-`0xFFFF` are reserved for SEAM-17 management operations [PROPOSED;
SEAM-02 §3.13 names S3 and MGT as the registry owners]. Routing class follows MVP §12 L964-L967 [ARCH]: **D** = data path (GET/range, PUT/upload-part:
locality/load scheduling), **M** = metadata path (HEAD, LIST, search, retention and lock operations: healthy
low-queue metadata path), **C** = commit path (multipart complete, DELETE, COPY/UploadPartCopy:
authoritative commit, writer fencing, source locality only within the namespace). Stage column: first
internal stage that must exercise the operation on the card / public contract stage.

| ID | Operation | HTTP and selector | Class | Stage | Notes |
|---|---|---|---|---|---|
| 1 | ListBuckets | `GET /` (endpoint host) | M | DEV-0 / M1 | Only authorized buckets of the selected namespace [ARCH] (MVP §6 L450) |
| 2 | CreateBucket | `PUT /{b}` | C | DEV-0 / M1 | `x-amz-bucket-object-lock-enabled: true` creates a lock-enabled, versioned bucket [ARCH] (MVP §7 L540, L548); the bucket gets an immutable creation-time encryption profile, including explicit `none` [ARCH] (MVP §9 L590; MVP §4 L333), taken from the namespace's configured default for S3-created buckets [PROPOSED] (OD-S3-28); the creating principal becomes owner and S3 and management share the canonical bucket state [ARCH] (ADMIN §4 L146; ADMIN §1 L15); LocationConstraint must be absent or equal `signing_region` [PROPOSED] |
| 3 | DeleteBucket | `DELETE /{b}` | C | DEV-0 / M1 | `409 BucketNotEmpty` while versions, markers or uploads exist [PROPOSED] |
| 4 | HeadBucket | `HEAD /{b}` | M | DEV-0 / M1 | Returns `x-amz-bucket-region` = `signing_region` [PROPOSED] |
| 5 | GetBucketLocation | `GET /{b}?location` | M | DEV-1 / M1 | [PROPOSED] |
| 6 | GetBucketVersioning | `GET /{b}?versioning` | M | DEV-1 / M1 | [ARCH] versioning ops (MVP §7 L509). [ARCH] (#1043, #1586) S3-visible versioning is a SEAM-16 `nv-stx.version-lifecycle.v1` provider (MVP §7 L509; operator directive of 3 November 2026, "object versioning and lifecycle are plugins"): with none installed every bucket is unversioned and this answers the empty `VersioningConfiguration` (no `Status`), decided as `s3:GetBucketVersioning` on the bucket target |
| 7 | PutBucketVersioning | `PUT /{b}?versioning` | C | DEV-1 / M1 | `Suspended` rejected on a lock-enabled bucket [ARCH] (MVP §7 L548) with `409 InvalidBucketState` [PROPOSED code]; MFA delete unsupported [PROPOSED]. [PROPOSED] (#1586) Served as a unary SEAM-08 `Bucket` target (`BucketTarget.op` 5, `op` = this ID, a one-byte state, 2 `Enabled` or 3 `Suspended`), decided as `s3:PutBucketVersioning` on the bucket target; storage's node provider admits the change against the `BucketRecord` read for update and SEAM-03 stores it in `BucketRecord.versioning`. With no provider installed it is `ERR_FEATURE_NOT_INSTALLED` (`501 NotImplemented`), with one that is unavailable `ERR_PROVIDER_UNAVAILABLE` (`503`), both before anything is read; no build installs one until the SEAM-05 publication coupling exists. The body is one `VersioningConfiguration` of at most 1 KiB (`Status` required; `MfaDelete` `Enabled` and the `x-amz-mfa` header are `501`, never ignored); success is `200` with no body |
| 8 | PutBucketPolicy | `PUT /{b}?policy` | M | DEV-0 / M1 | Stores the SEAM-14 §3.13 policy document as bucket metadata; the core never evaluates it, only a selected CP-018 authorization plugin does (operator D38, XO ruling D38.1; SEAM-14 §3.11.1); body checksum as DeleteObjects (`x-amz-checksum-*`, CRC64NVME included) [PROPOSED] (WP-D0-17 PR-2) |
| 9 | GetBucketPolicy | `GET /{b}?policy` | M | DEV-0 / M1 | Returns the stored document byte for byte [PROPOSED] (WP-D0-17 PR-2) |
| 10 | ListObjectsV2 | `GET /{b}?list-type=2` | M | DEV-0 / M1 | §3.13 [ARCH] (MVP §7 L520) |
| 11 | ListObjects (v1) | `GET /{b}` | M | DEV-1 / M1 | Compatibility listing [ARCH] (MVP §7 L512) |
| 12 | ListObjectVersions | `GET /{b}?versions` | M | DEV-3 / M1 | Versions and delete markers [ARCH] (MVP §7 L512). Served (1.0, #1043, WP-D3-02 task 7) over the C2 ListObjects head scan while every bucket is Unversioned: each visible head is its key's one version (VersionId `null`, IsLatest true, Owner the bucket owner); ObjectVersionOrder `0x19` is not read; `version-id-marker` only with a `key-marker` (malformed is `DM_INVALID_ID` 400); an empty truncated page is continued at most 10 calls / 2 s, then 503 `S3_LIST_SCAN_BUDGET_EXHAUSTED` (OD-S3-27) [PROPOSED] |
| 13 | DeleteBucketPolicy | `DELETE /{b}?policy` | M | DEV-0 / M1 | Removes the stored document; with no authorization plugin selected the bucket stays owner-only (private, fail closed) [ARCH] (MVP §13 L977) [PROPOSED code] (WP-D0-17 PR-2) |
| 20 | PutObject | `PUT /{b}/{k}` | D | DEV-0 / M1 | §3.11, §3.21; rack-local ingestion preference [ARCH] (MVP §12 L906) |
| 21 | GetObject | `GET /{b}/{k}` | D | DEV-0 / M1 | Ranges, `partNumber`, `versionId`, response-header overrides |
| 22 | HeadObject | `HEAD /{b}/{k}` | M | DEV-0 / M1 | |
| 23 | DeleteObject | `DELETE /{b}/{k}` | C | DEV-0 / M1 | Delete marker or version delete, Object Lock checks (LK) |
| 24 | DeleteObjects | `POST /{b}?delete` | C | DEV-1 / M1 | §3.14 |
| 25 | CopyObject | `PUT /{b}/{k}` + `x-amz-copy-source` | C | DEV-1 / M1 | §3.16 |
| 26 | GetObjectTagging | `GET /{b}/{k}?tagging` | M | DEV-3 / M1 | [ARCH] tags (MVP §7 L513). [PROPOSED] (#1050) Served (S4.6, pilot): the current version only, with an empty `TagSet` until tags are stored. It is decided as `s3:GetObjectTagging`. A PUT or COPY that would store tags (`x-amz-tagging`, a `REPLACE` tagging directive) is refused 501, and PutObjectTagging is not served |
| 27 | PutObjectTagging | `PUT /{b}/{k}?tagging` | C | DEV-3 / M1 | `mutation.admit` applies [ARCH] (MKT §6 L210) |
| 28 | DeleteObjectTagging | `DELETE /{b}/{k}?tagging` | C | DEV-3 / M1 | |
| 30 | CreateMultipartUpload | `POST /{b}/{k}?uploads` | C | DEV-0 / M1 | Pins processing profile [ARCH] (MKT §6 L237) |
| 31 | UploadPart | `PUT /{b}/{k}?partNumber&uploadId` | D | DEV-0 / M1 | Per-upload server affinity: the part goes to the storage server holding the upload [ARCH] (MVP §12 L916, q182) |
| 32 | UploadPartCopy | `PUT ...?partNumber&uploadId` + `x-amz-copy-source` | C | DEV-1 / M1 | Same namespace only [ARCH] (MVP §6 L450). [PROPOSED] (#1063) Served (S4.6, pilot): the source range (or the whole source with no range) is read and written as the part. Both sides are decided separately (`s3:GetObject` on the source, the upload's `s3:PutObject` on the destination) under the pilot `COPY_LIMIT` (256 MiB). The only source condition served is `x-amz-copy-source-if-match`, checked against the pinned source; every other `x-amz-copy-source-*` condition is 501. A bad `x-amz-copy-source-range` is ordinal 42 (§3.23) |
| 33 | CompleteMultipartUpload | `POST /{b}/{k}?uploadId` | C | DEV-0 / M1 | Validates ordered whole candidate [ARCH] (MVP §9 L599) |
| 34 | AbortMultipartUpload | `DELETE /{b}/{k}?uploadId` | C | DEV-0 / M1 | |
| 35 | ListParts | `GET /{b}/{k}?uploadId` | M | DEV-1 / M1 | `max-parts` ≤ 1,000 [PROPOSED] |
| 36 | ListMultipartUploads | `GET /{b}?uploads` | M | DEV-1 / M1 | `max-uploads` ≤ 1,000 [PROPOSED] |
| 40 | PutObjectLockConfiguration | `PUT /{b}?object-lock` | M | DEV-3 / M1 core, M2 full | [ARCH] six baseline ops (MVP §7 L540, L515) |
| 41 | GetObjectLockConfiguration | `GET /{b}?object-lock` | M | DEV-3 / M1, M2 | |
| 42 | PutObjectRetention | `PUT /{b}/{k}?retention` | M | DEV-3 / M1, M2 | |
| 43 | GetObjectRetention | `GET /{b}/{k}?retention` | M | DEV-3 / M1, M2 | |
| 44 | PutObjectLegalHold | `PUT /{b}/{k}?legal-hold` | M | DEV-3 / M1, M2 | |
| 45 | GetObjectLegalHold | `GET /{b}/{k}?legal-hold` | M | DEV-3 / M1, M2 | |
| 50 | PutBucketLifecycleConfiguration | `PUT /{b}?lifecycle` | M | DEV-3 / M1-M2 | Handler-bound, CP-004 (§3.18) [ARCH] (MVP §7 L516, L530) |
| 51 | GetBucketLifecycleConfiguration | `GET /{b}?lifecycle` | M | DEV-3 / M1-M2 | |
| 52 | DeleteBucketLifecycle | `DELETE /{b}?lifecycle` | M | DEV-3 / M1-M2 | |
| 53 | PutBucketNotificationConfiguration | `PUT /{b}?notification` | M | DEV-3 / M1-M2 | Handler-bound, CP-001; only matrix-listed fields [ARCH] (CPD §3 L99) |
| 54 | GetBucketNotificationConfiguration | `GET /{b}?notification` | M | DEV-3 / M1-M2 | |
| 55 | CreateTenantPrincipal | `POST /?x-nv-stx-principals` (service root) | C | DEV-0 pilot (S1.14 task 3) | An nv-stx S3-surface extension (XO ruling of 7 November 2026): SigV4, namespace owner only (OD-AUZ-30); append-only inside INV-S3-43's `0x0001`-`0x7FFF` range, not `0x8001`. Storage mints the principal and its credential; the new secret appears only in the owner-authorised 2xx body (INV-S3-39) [PROPOSED] (lane nv-stx5, #1020) |
| 56 | CreateDestinationGrant | `POST /{b}?x-nv-stx-destination-grants=<release digest>` | C | DEV-2 pilot (WP-D2-05 task 2) | An nv-stx S3-surface extension, SigV4, the bucket owner only (SEAM-14 §3.16; a bucket policy never grants it): the bucket's owner grants one extension release, named by its digest (exactly 64 lowercase hex digits, else 400 `InvalidArgument`, `DM_NON_CANONICAL_TEXT`), the right to write derived output into the bucket. Storage mints the `gt_` grant ID; the answer is 200 with `<CreateDestinationGrantResult><GrantId>gt_…</GrantId></CreateDestinationGrantResult>` [PROPOSED] (#1682) |
| 57 | RevokeDestinationGrant | `DELETE /{b}?x-nv-stx-destination-grant=<gt_…>` | C | DEV-2 pilot (WP-D2-05 task 2) | Its revoke, likewise the bucket owner's alone; the value is a canonical `DestinationGrantId` (else 400 `InvalidArgument`, `DM_INVALID_ID`). 204; a grant that is absent or of another bucket is concealed as `NoSuchKey`; a grant already revoked answers 204 with nothing written [PROPOSED] (#1682) |

[PROPOSED] **Internal operation codes held in the S3 range** (as built; INV-S3-43; pilot allocations of SEAM-14 owner
nv-stx7). These `OperationCode`s name the storage kernel's internal contexts only. None is an `S3OperationId`
(`S3OperationId::from_code` answers none: the highest assigned code is 71, `crates/nv-stx-s3/src/op.rs:230`), no
manifest entry or handler names one, the kernel's `mint_request_context` and `revalidate` refuse every one
(`crates/nv-stx-kernel/src/authority.rs:480-487`, `:1218-1225`), and each is held and never assigned to an S3
operation. Each has one minter in `nv-stx-kernel::authority` (kernel `op::*` equals `nv-stx-metadata`'s `OP_*`,
`crates/nv-stx-metadata/src/authority.rs:756-791`):

| Code | Kernel `op::` | Minter | Metadata scope it opens |
|---|---|---|---|
| `0x7F01` | `PARITY_SCRUB` | `mint_scrub_context` | the maintenance scope only; `from_verified` refuses it (changelog row of 16 November 2026) |
| `0x7F02` | `AUDIT_SEAL` | `mint_audit_seal_context` | `NamespaceAuditSeal` only |
| `0x7F03` | `SCRUB_OPEN` | `mint_scrub_open_context` | `ParityScrub` only |
| `0x7F04` | `KEY_REWRAP` | `mint_rewrap_context` | the `ObjectIo` request scope, for one version's SupersedingEnvelope `0x26` writes |
| `0x7F05` | `EXPORT_READ` | `mint_export_read_context` (S4.18 T5-1b, #3697 bd112264bd): this storage instance's admitted identity, access Read, one bucket the live view answers for the namespace, deadline at most 30 s (`crates/nv-stx-kernel/src/authority.rs:1562`, `:1587`) | the `ObjectIo` request scope, read-only by enforcement (SEAM-03 §3.21); every object-io write, delete and publication path refuses it with `ERR_CONCEALED_DENIED` (`crates/nv-stx-object-io/src/pipeline/engine.rs:309`) |

Not in the MVP manifest; answered with an explicit error, never a silent no-op [ARCH] (MVP §20 L1420;
MVP §7 L518) [PROPOSED codes]:

| Family | Response | Future owner |
|---|---|---|
| Bucket/object ACL APIs (`?acl`), grant headers, canned ACLs other than `private` | `501 NotImplemented` (OD-S3-08) | Windows ACLs are a namespace-private security-descriptor service separate from the S3 grant ACL model [ARCH] (MVP §13 L979); CP-018 mapping later |
| Bucket policy (`?policy`, `?policyStatus`) | `501 NotImplemented` | Management `/buckets/{bucket_id}/policy` is canonical (ADMIN §4 L147) |
| CORS (`?cors`, `OPTIONS`), browser `POST` | `501 NotImplemented` | FF-018: a CP-021 protocol-provider extension with no new content callback; CORS never replaces authentication or namespace authorization [ARCH] (FPC §7 L133; FUTURE-FEATURES §FF-018 L164) |
| Bucket encryption (`?encryption`), SSE request headers | `501 NotImplemented`; never a false SSE response header [ARCH] (FUTURE-FEATURES §FF-023 L192) | FF-023: CP-021 plus selected CP-011/CP-022 providers with an S3 header/key-reference matrix; S3 compatibility never mutates an existing bucket's immutable encryption profile (changes use a new bucket and copy); foreign-namespace keys are rejected and an unavailable requested encryption capability fails explicitly [ARCH] (FPC §7 L138; COV §6 L185; FUTURE-FEATURES §FF-023 L194) |
| Public access block, ownership controls | `501 NotImplemented` | FF-022: unsupported modes fail explicitly and can never bypass namespace isolation, Windows access enforcement or inherited administrative restrictions [ARCH] (COV §6 L184) |
| `SelectObjectContent` | `501 NotImplemented` | FF-015: CP-021 adapter plus an admitted query-execution provider using FP-01 bounded query/cancel/resources and the standard S3 event-stream contract [ARCH] (FPC §7 L130; COV §6 L177) |
| Inventory configuration (`?inventory`) | `501 NotImplemented` (CP-002 uses its management API and JSON Lines output in M1, CPD §3 L103) | FF-017 (COV §6 L179) |
| Bucket logging (`?logging`) | `501 NotImplemented` | FF-024 (COV §6 L186) |
| Bucket tagging, website, replication, accelerate, request payment, analytics, metrics, intelligent tiering, `RestoreObject`, `GetObjectAttributes`, `GetObjectTorrent`, `WriteGetObjectResponse`, Access Points, S3 Express `CreateSession`, S3 Tables | `501 NotImplemented` | Separate compatibility work |

S3 operation to kernel canonical operation family [PROPOSED; canonical operation semantics owned by
SEAM-05/SEAM-03/SEAM-06]:

| S3 operations | Kernel family | Owner seams |
|---|---|---|
| PutObject, UploadPart, CompleteMultipartUpload, CopyObject, UploadPartCopy, PutObjectTagging, metadata-replacing copy | Stage + validate + guarded publish | IO, MD, LK |
| GetObject, HeadObject | Resolve version + authorize + read pin | IO, MD |
| DeleteObject, DeleteObjects | Guarded delete / delete marker per key | IO, LK |
| List*, Get*Configuration, Get*Retention/LegalHold, GetObjectTagging | Scoped catalog query | MD |
| Put*Retention/LegalHold, PutObjectLockConfiguration | Guarded protection update | LK, MD |
| Create/Delete/Head bucket, versioning | Bucket catalog transaction (shared with management API) | MD; [ARCH] same canonical state (ADMIN §4 L146) |
| Lifecycle/notification configuration | Canonical bucket configuration + handler binding check | EXT, MD |

Authorization mapping [ARCH] (MVP §13 L987; MVP §9 L592): every operation is authorized by CP-018 against
the published operation-to-rights mapping (GET/read-data, HEAD/read-attributes, LIST/list-directory,
PUT/create-or-replace, DELETE/delete or parent delete-child, security/ownership changes); the action name
column of the manifest (§3.25, `operations[].rights`) records which right each `S3OperationId` needs, and
the table itself is owned by SEAM-14 [PROPOSED split]. Ordinary S3 metadata, list and tag operations keep
their canonical S3 semantics regardless of rich-metadata or search features [ARCH] (MVP §7 L524).

### 3.9 Normalized operation model

`NormalizedOperation` is the S3-normalized submission CP-021 makes to the kernel [ARCH] (CPD §4 L161;
MVP §7 L504). It carries evidence and parsed arguments, never trusted authority: the kernel derives the
`RequestContext` (SEAM-02) from current namespace authority [ARCH] (MVP §4 L333). It travels LB to storage
inside the SEAM-08 envelope, except the process-local `deadline` (tag 14), whose remaining budget crosses
only as `Envelope.budget_ms`. Logical schema with stable field tags for any tagged codec [PROPOSED]:

| Tag | Field | Type | Req | Notes |
|---|---|---|---|---|
| 1 | `schema_version` | `u16` | yes | `1` for SEAM-07 v0.1 |
| 2 | `op` | `S3OperationId` (`u16`) | yes | §3.8 |
| 3 | `request_id` | `RequestId` (16 bytes) | yes | Its bytes equal the TEL root trace ID; rendered on the wire as its canonical SEAM-02 `rq_` text (§3.22) |
| 4 | `evidence` | `VerifiedRequestEvidence` | yes | §3.6.5 |
| 5 | `bucket` | `Option<BucketName>` | per op | Namespace-local alias; kernel resolves to `BucketId` |
| 6 | `key` | `Option<ObjectKey>` | per op | Exact bytes, ≤ 1,024 |
| 7 | `version` | `VersionSelector` | per op | `Current \| Null \| Public(PublicVersionId)` |
| 8 | `args` | `OperationArgs` | yes | Per-operation typed arguments |
| 9 | `conditions` | `Conditions` | no | §3.11 |
| 10 | `body` | `BodyPlan` | yes | §3.21 |
| 11 | `lock` | `LockRequest` | no | Object Lock headers, bypass flag, writer-lock token (§3.17) |
| 12 | `extensions` | `Extensions` | no | cuObject control, processing-state opt-in |
| 13 | `required_capabilities` | `Vec<CapabilityId>` | no | Unknown required capability -> reject, never strip [ARCH] (MVP §4 L333) |
| 14 | `deadline` | `nv_stx_errors::Deadline` (process-local monotonic) | yes | never serialised; on the SEAM-08 wire the remaining budget is carried only by `Envelope.budget_ms` (SEAM-08 §3.4, SEAM-20 §3.13), and `normalized-operation.v1.schema.json` marks tag 14 reserved/not encoded (SEAM-20 OD-ERR-07 decided (a)) |

```rust
// crates/nv-stx-s3/src/op.rs  (sketch; serde derives omitted)
pub const SEAM_VERSION: &str = "0.1";
pub const NORMALIZED_OP_SCHEMA: u16 = 1;
/// S3 data range of SEAM-02 `OperationCode`; 0x8000..=0xFFFF is reserved for SEAM-17 management ops.
pub const S3_OPERATION_CODE_RANGE: core::ops::RangeInclusive<u16> = 0x0001..=0x7FFF;

#[non_exhaustive]
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum S3OperationId {
    ListBuckets = 1, CreateBucket = 2, DeleteBucket = 3, HeadBucket = 4, GetBucketLocation = 5,
    GetBucketVersioning = 6, PutBucketVersioning = 7,
    ListObjectsV2 = 10, ListObjects = 11, ListObjectVersions = 12,
    PutObject = 20, GetObject = 21, HeadObject = 22, DeleteObject = 23, DeleteObjects = 24,
    CopyObject = 25, GetObjectTagging = 26, PutObjectTagging = 27, DeleteObjectTagging = 28,
    CreateMultipartUpload = 30, UploadPart = 31, UploadPartCopy = 32,
    CompleteMultipartUpload = 33, AbortMultipartUpload = 34, ListParts = 35, ListMultipartUploads = 36,
    PutObjectLockConfiguration = 40, GetObjectLockConfiguration = 41,
    PutObjectRetention = 42, GetObjectRetention = 43, PutObjectLegalHold = 44, GetObjectLegalHold = 45,
    PutBucketLifecycleConfiguration = 50, GetBucketLifecycleConfiguration = 51, DeleteBucketLifecycle = 52,
    PutBucketNotificationConfiguration = 53, GetBucketNotificationConfiguration = 54,
}

pub struct NormalizedOperation {
    pub schema_version: u16,
    pub op: S3OperationId,
    pub request_id: RequestId,
    pub evidence: VerifiedRequestEvidence,
    pub bucket: Option<BucketName>,
    pub key: Option<ObjectKey>,
    pub version: VersionSelector,
    pub args: OperationArgs,
    pub conditions: Conditions,
    pub body: BodyPlan,
    pub lock: LockRequest,
    pub extensions: Extensions,
    pub required_capabilities: Vec<CapabilityId>,
    pub deadline: Deadline,                      // nv_stx_errors::Deadline; never serialised (tag 14)
}

pub enum VersionSelector { Current, Null, Public(PublicVersionId) }

#[non_exhaustive]
pub enum OperationArgs {
    None,
    CreateBucket { object_lock_enabled: bool, location: Option<SigningRegion> },
    PutBucketVersioning { status: VersioningStatus },          // Enabled | Suspended
    ListObjectsV2(ListV2Args),
    ListObjectsV1 { prefix: KeyPrefix, delimiter: Option<Delimiter>, marker: Option<ObjectKey>,
                    max_keys: u16, encoding_url: bool },
    ListObjectVersions { prefix: KeyPrefix, delimiter: Option<Delimiter>, key_marker: Option<ObjectKey>,
                         version_id_marker: Option<PublicVersionId>, max_keys: u16, encoding_url: bool },
    PutObject(PutArgs),
    GetObject(GetArgs),
    HeadObject(GetArgs),
    DeleteObject { bypass_governance: bool },
    DeleteObjects { quiet: bool, entries: BoundedVec<DeleteEntry, 1000>, bypass_governance: bool },
    CopyObject(CopyArgs),
    PutObjectTagging { tags: TagSet },
    CreateMultipartUpload(PutArgs),                             // metadata, tags, lock, checksum algorithm
    UploadPart { upload_id: UploadId, part_number: PartNumber, content_length: u64,
                 checksum: ChecksumRequest },
    UploadPartCopy { upload_id: UploadId, part_number: PartNumber, source: CopySource,
                     source_range: Option<ByteRange>, source_conditions: Conditions },
    CompleteMultipartUpload { upload_id: UploadId, parts: BoundedVec<CompletedPart, 10_000>,
                              checksum: ChecksumRequest },
    AbortMultipartUpload { upload_id: UploadId },
    ListParts { upload_id: UploadId, max_parts: u16, part_number_marker: Option<PartNumber> },
    ListMultipartUploads { prefix: KeyPrefix, delimiter: Option<Delimiter>, key_marker: Option<ObjectKey>,
                           upload_id_marker: Option<UploadId>, max_uploads: u16, encoding_url: bool },
    PutObjectLockConfiguration(ObjectLockConfiguration),
    PutObjectRetention { retention: RetentionRequest, bypass_governance: bool },
    PutObjectLegalHold { status: LegalHoldStatus },             // On | Off
    PutBucketConfiguration { kind: BucketConfigKind, document: CanonicalConfigDoc },
}

pub struct ListV2Args {
    pub prefix: KeyPrefix,                       // exact bytes, may be empty
    pub delimiter: Option<Delimiter>,            // any non-empty UTF-8 string, ≤ 1,024 bytes [PROPOSED]
    pub max_keys: u16,                           // clamped to 1..=1000
    pub continuation: Option<SealedToken>,       // §3.13
    pub start_after: Option<ObjectKey>,
    pub fetch_owner: bool,
    pub encoding_url: bool,
}

pub struct PutArgs {
    pub content_length: u64,                     // declared logical length (decoded length for aws-chunked)
    pub content_md5: Option<[u8; 16]>,
    pub checksum: ChecksumRequest,
    pub system_metadata: SystemMetadata,         // Content-Type, Cache-Control, Content-Disposition,
                                                 // Content-Encoding (minus aws-chunked), Content-Language, Expires
    pub user_metadata: UserMetadata,             // x-amz-meta-*, ≤ 2,048 bytes total
    pub tagging: Option<TagSet>,
    pub storage_class: StorageClass,             // Standard only in MVP
}

pub struct GetArgs {
    pub range: Option<RangeSpec>,                // single range only
    pub part_number: Option<PartNumber>,
    pub response_overrides: ResponseOverrides,   // response-content-type, -content-language, -expires,
                                                 // -cache-control, -content-disposition,
                                                 // -content-encoding; signed requests only
    pub checksum_mode: bool,                     // x-amz-checksum-mode: ENABLED
    pub representation: Option<RepresentationSelector>, // derived view, §3.19
}

pub struct Conditions {
    pub if_match: Option<EtagList>,
    pub if_none_match: Option<EtagListOrAny>,
    pub if_modified_since: Option<HttpDate>,
    pub if_unmodified_since: Option<HttpDate>,
}

pub enum RangeSpec { FromTo(u64, u64), From(u64), Suffix(u64) }
```

`OperationOutcome` (returned by the kernel, rendered by CP-021) [PROPOSED]:

```rust
#[non_exhaustive]
pub enum OperationOutcome {
    ObjectWritten { etag: ETag, version_id: Option<PublicVersionId>, checksums: ChecksumSet,
                    publication: PublicationProfile },
    ObjectHead(ObjectHead),                       // length, etag, last_modified, metadata, lock state,
                                                  // processing state, parts count
    ObjectBody { head: ObjectHead, range: Option<ContentRange>, stream: ResponseStreamHandle },
    Deleted { version_id: Option<PublicVersionId>, delete_marker: bool },
    DeleteResults(BoundedVec<DeleteResult, 1000>), // per-key Deleted | Error(S3ErrorCode, msg)
    ListPage(ListPage),
    UploadCreated { upload_id: UploadId },
    PartWritten { etag: ETag, checksums: ChecksumSet },
    UploadCompleted { etag: ETag, version_id: Option<PublicVersionId>, checksums: ChecksumSet },
    Copied { etag: ETag, last_modified: HttpDate, version_id: Option<PublicVersionId>,
             source_version_id: Option<PublicVersionId> },
    Config(CanonicalConfigDoc),
    Buckets(BoundedVec<BucketEntry, 10_000>),
    Empty,                                        // 200/204 with no body
    Failed(NvStxError),                           // SEAM-20 error; CP-021 maps via §3.23
}
```

`ProtocolAdapter` trait family (owned by this seam in `nv-stx-s3`, SEAM-01 §3.4; SEAM-16 lists its S3 binding
`S3ProtocolAdapter` as extension point `nv-stx.protocol.s3.v1`, static in nv-stx-lb) [ARCH] contract family
(MVP §20 L1492); shape [PROPOSED] (0.6, implemented in `crates/nv-stx-s3/src/adapter.rs`; CP-021's
implementation is `Cp021Adapter` in `providers/cp-021-s3/src/adapter.rs`):

```rust
// crates/nv-stx-s3/src/adapter.rs (0.6; doc comments abridged)
/// The family: what every protocol adapter reports about itself.
pub trait ProtocolAdapter: Send + Sync {
    fn adapter_digest(&self) -> ArtifactDigest;   // SEAM-19 digest of the lb artifact, given at construction
    fn instance_generation(&self) -> NonZeroU64;  // SEAM-16
}

/// The S3 binding. nv-stx-lb holds the statically linked CP-021 (the concrete `Cp021Adapter` since 0.7);
/// the trait stays object safe.
pub trait S3ProtocolAdapter: ProtocolAdapter {
    fn parse_head<'a>(&self, conn: &ConnectionContext<'_>, head: &'a [u8])
        -> Result<ParsedRequest<'a>, S3Error>;
    fn precheck_time(&self, req: &ParsedRequest<'_>, now: &QualifiedNow) -> Result<(), S3Error>;
    fn verify(&self, req: &ParsedRequest<'_>, conn: &ConnectionContext<'_>,
              keys: &dyn SigningKeyProvider, now: &QualifiedNow)
        -> Result<VerifiedRequestEvidence, S3Error>;
    fn normalize(&self, req: &ParsedRequest<'_>, ev: &VerifiedRequestEvidence)
        -> Result<NormalizedOperation, S3Error>;
    fn body_validator(&self, req: &ParsedRequest<'_>, ev: &VerifiedRequestEvidence,
                      keys: &dyn SigningKeyProvider) -> Result<Box<dyn BodyValidator>, S3Error>;
    fn normalize_control(&self, req: &ParsedRequest<'_>, ev: &VerifiedRequestEvidence, control: &[u8])
        -> Result<NormalizedOperation, S3Error> { /* default: 501 S3_OPERATION_UNSUPPORTED */ }
    fn render_error(&self, err: &S3Error, target: ErrorTarget, request_id: &RequestId) -> S3Response;
}

pub enum EndpointStateView { Pending, Active, Suspended, Retired }   // SEAM-12 §3.8.1, value for value

pub struct ConnectionContext<'a> {
    pub sni_host: &'a [u8],                // lower-case SNI
    pub endpoint_alias: &'a [u8],          // the alias the lb's SNI/authority binding matched
    pub endpoint: EndpointBindingRef,      // §3.6.4
    pub signing_region: &'a SigningRegion, // the endpoint's region, beside the ref
    pub state: EndpointStateView,          // read by the lb per request
    pub transport: TransportFacts,
    pub source: SourceAddr,
    pub request_id: RequestId,             // minted by the lb (SEAM-18)
}

pub struct ParsedRequest<'a> { /* private; built by an adapter only (#[doc(hidden)] ParsedRequest::new) */ }
// Accessors: method, raw_path, raw_query, headers (wire order), header, authority, framing
// (None | Length(u64) | Chunked), expect_continue, keep_alive, op (S3OperationId), bucket, key,
// addressing, access_key_id, date, region, request_id, version_selected.

pub struct ErrorTarget { pub head_only: bool, pub op: Option<S3OperationId>, pub version_selected: bool }
pub struct S3Error(NvStxError);            // carries the SEAM-20 code (§3.23)
pub struct S3Response { pub status: u16, pub headers: Vec<(&'static str, String)>, pub body: Vec<u8> }

pub trait BodyValidator: Send {
    /// Decode the next wire bytes into `out`; `consumed` never passes the declared wire length.
    fn feed(&mut self, wire: &[u8], out: &mut [u8]) -> Result<Fed /* { consumed, produced } */, S3Error>;
    /// The body reached the end its own framing gives (an HTTP-chunked body with no Content-Length, §3.6.1); the
    /// relay stops reading then. Default `false`: a Content-Length body is bounded by the relay.
    fn is_done(&self) -> bool { false }
    /// Succeeds only if the framing, the length, every chunk signature and the signed digest validated.
    fn finish(self: Box<Self>) -> Result<FinalValidation, S3Error>;
}

pub struct FinalValidation {
    pub decoded_length: u64,
    pub received_digest: [u8; 32],         // SHA-256 of decoded bytes, bound into the permit
}
```

Rules [PROPOSED] (0.6):

- **Shape.** The methods are lifetime-generic instead of the earlier sketch's eight associated types: a parsed
  request that borrows the head would need a generic associated type, which is not dyn-compatible. Success
  rendering (`OperationOutcome` → `S3Response`) arrives with P5-3d-3 and -4 as an additive method.
  `FinalValidation.content_md5` arrives with C3 (W13) and `checksums: ChecksumSet` when OD-MD-33 closes, each an
  additive minor version.
- **Trust.** `adapter_digest()` is reporting, not enforcement. What makes CP-021 the "configured trusted module"
  (MVP §20 L1492) is the static link (SEAM-16, "Static in nv-stx-lb"): no other adapter exists. The value is the
  SEAM-19 `ArtifactDigest` of the lb's build record, passed in at construction; the kernel (P5-3d-3,
  `mint_request_context`) compares the evidence's `adapter_digest` with its own configured value, never with the
  adapter's claim. Evidence is not authority (MVP §4 L333).
- **Order, with every step of `parse_head` and `precheck_time` before any lookup.** Neither takes a key
  provider, so the order is a fact of the signatures. The lb bounds the head (`HEAD_MAX`) before `parse_head`,
  which then runs, in this order:
  1. the HTTP head parse;
  2. `Host` == SNI, else 421 `NET_MISDIRECTED` (§3.5 step 3);
  3. the endpoint state: `Suspended` → 403 `S3_ENDPOINT_SUSPENDED`, `Pending`/`Retired` → 421 (§3.5 step 5);
  4. `parse_authorization` in its existing order (§3.6.1): presigned 501, trailer mode 501, unsupported form
     400, anonymous 403, malformed 400, unsigned `x-nv-stx-*` 400;
  5. the scope checks: service `s3`, region == `conn.signing_region`, scope date == the `x-amz-date` day, each
     400 `S3_AUTH_HEADER_MALFORMED`;
  6. the addressing (§3.5 step 4 and its interim note);
  7. `classify`: anything not served → 501 `S3_OPERATION_UNSUPPORTED`.

  `precheck_time` applies the ±15 min bound on both sides of the qualified interval (§3.6.3), so a skewed
  request costs no grant lookup; `verify` checks it again through the same function. The lb then fetches the
  grant (`grant_for`, §3.6.4) and calls `verify`, which reads the signing key synchronously from that cache and
  parses the `Authorization` again from the same stored head.
- **Time.** `verify` and `precheck_time` take SEAM-06 `nv_stx_locks::time::QualifiedNow` (§3.6.3), over the
  listed edge nv-stx-s3 → nv-stx-locks (SEAM-01 §3.3), not a `&dyn TrustedTime`. Grant expiry is SEAM-14 binding
  check 3 (§3.8), decided once, at the head, in `verify`. A grant whose `not_after_ms <= QualifiedNow.upper` (the
  protective side) is refused as `AUZ_CREDENTIAL_REVOKED`, which renders exactly as an unknown key. `not_after_ms` is
  a validity bound, not a deadline (SEAM-14 §3.8 L834), so a body that outlives it is not refused for that.
  Withdrawal during the body (revoke, disable, an expiry change) bumps `Credential(c)` and is caught by G2 at
  publication (SEAM-14 INV-AUZ-28). For that, the kernel's `mint_request_context` (P5-3d-3) binds
  `Credential(evidence.credential)` at `evidence.credential_generation` into the request's `PolicyGuardSet`
  [PROPOSED].
- **Body.** `body_validator` fetches the grant again, after the decision, and refuses fail closed when it no longer
  matches the evidence:
  - another namespace is `AUZ_NAMESPACE_MISMATCH` (binding check 2), checked first, so a foreign grant never reads as
    a retryable change;
  - another credential or generation is `AUZ_POLICY_CHANGED` (SEAM-14 §3.12 and §6: a guard change after the
    decision; 503, refresh and retry). Binding check 3's `AUZ_CREDENTIAL_REVOKED` is the head-time answer; after
    the decision the §6 row applies;
  - another principal under the same credential and generation cannot happen by contract, and is refused the same
    way as defence in depth;
  - a refusal from the provider passes through unchanged.

  The validator's codes:
  - a body ending short of the decoded length is `S3_INCOMPLETE_BODY`;
  - a well-formed chunk signature that does not verify is `S3_CHUNK_SIGNATURE_MISMATCH`;
  - malformed aws-chunked framing is `S3_CHUNK_FRAMING_INVALID` (§3.23 ordinal 36): an over-long chunk header, a
    bad size or extension, a chunk-signature value that is not 64 lower-case hex, a missing CRLF, bytes after the
    final chunk, or a decoded total over the declared length;
  - trailer mode stays `S3_PAYLOAD_MODE_NOT_IMPLEMENTED`.
- **Control bodies.** `normalize` takes no control body. Operations that need one (the bounded XML envelope,
  §3.3) arrive by overriding `normalize_control`, whose default answers 501, so `normalize`'s signature never
  changes.
- **Errors.** `S3Error` wraps the SEAM-20 `NvStxError`. `render_error` takes the S3 code, status and
  `Retry-After` rule from SEAM-20 §3.20 (`nv_stx_errors::map::s3::to_s3`), under the resource that
  `ErrorTarget::resource()` picks with an exhaustive match over `S3OperationId`:
  - ListBuckets → `Service`;
  - bucket operations, DeleteObjects and ListMultipartUploads → `Bucket`;
  - Get/Head with `versionId` → `Version`;
  - other object operations and CreateMultipartUpload → `Object`;
  - operations naming an `uploadId` → `Upload`;
  - Object Lock configuration and setting → their own resources;
  - a request that failed before classification → `Service`.

  `Retry-After` is `ceil(hint_ms / 1000)` clamped to 1..=3600. `Always` without a hint sends 1; `WhenHintKnown`
  without a hint, and `Never`, send none. The document is §3.22's; `head_only` drops the body.
- **Redaction (INV-S3-39).** `ConnectionContext`, `ParsedRequest` and `S3Error` implement `Debug` by hand and
  show shapes only: lengths, the operation ID, the registered code name.

#### 3.9.1 Wire form v1 (0.3)

[PROPOSED] (D36 D5, lane nv-stx7; consumer nv-stx8's `Dispatch.op`, SEAM-08 §3.28)
`nv_stx_s3::wire::{encode_operation, decode_operation}` carry `NormalizedOperation` between nv-stx-lb (which encodes)
and the storage exec server (which decodes). Schema: `schemas/s3/normalized-operation.v1.cddl`. CT-S3-48.

- **Encoding.** A SEAM-02 §3.16b `nvstx-dcbor-v1` map whose integer keys are the §3.9 tags, at most 16 384 bytes (the
  `Dispatch.op` bound). The limit is checked before any parsing, and tag 14 is never encoded.
- **S2b-2 subset.** `op` 20 PutObject (single shot) and 21 GetObject (whole or one range). Any other registered §3.9
  code is refused `UnsupportedOperation`, and an unregistered one `Malformed`.
- **Keys:**
  - 1 `schema_version` = 1;
  - 2 `op`;
  - 3 `request_id`: bstr 16;
  - 4 `evidence` (below);
  - 5 `bucket`: text under the S3 bucket rules, 3-63 bytes of `[a-z0-9.-]` with alphanumeric ends. SEAM-02 has no
    `BucketName` type yet; this switches to it when one exists;
  - 6 `key`: bstr, a SEAM-02 `ObjectKey` (1-1,024 bytes, UTF-8), byte-exact and never normalised (INV-S3-10,
    SEAM-08 INV-RPC-20);
  - 7 `version`: 1 `Current`, 2 `Null`, or `[3, text]` with the SEAM-02 versioned token text;
  - 8 `args`: `[op, map]`, where the op equals key 2.
    - PutObject `{1 content_length, ?2 content_md5 bstr 16, ?3 content_type printable ASCII ≤ 256, ?4 user_metadata
      [[name, value], …]}`: names are lower-case tokens of at most 128 bytes in strictly ascending order; values are
      printable ASCII and may be empty, as S3 accepts; names plus values total at most 2,048 bytes (INV-S3-36).
    - GetObject `{?1 range: [1, first, last] | [2, first] | [3, suffix ≥ 1]}`, with `first ≤ last`;
  - 10 `body`: PutObject `[1, declared_length]`, equal to `content_length`; GetObject `0`;
  - 13 `required_capabilities`: at most 16 non-zero SEAM-02 `compact_code`s in ascending order.
  - **One encoding per operation.** An optional array (key 13, PutObject `user_metadata`) is absent when it has no
    elements. A present but empty array is refused (`Malformed`), so the same operation never has two encodings.
  - Keys 9 (`conditions`), 11 (`lock`) and 12 (`extensions`) are reserved, and refused (`UnsupportedField`) until a
    later version defines them.
- **`evidence`** (§3.6.5):
  - 1 `[ArtifactDigest bstr 32, instance_generation ≥ 1]`;
  - 2 `[EndpointId, EndpointGeneration ≥ 1, TenantId, NamespaceId]`;
  - 3 `[CredentialId, CredentialGeneration ≥ 1]`;
  - 4 `PrincipalId`;
  - 5 `1` header or `[2, expires_at_ms]` presigned;
  - 6 `[1, sha256 bstr 32]` signed, `2` unsigned, or `[3, chunk_signed, trailer]` streaming;
  - 7 signed header names: at most 64 lower-case tokens, strictly ascending, including `host`;
  - 8 `request_time_ms`;
  - 9 `sni_host`;
  - 10 `authority`;
  - 11 addressing: `1` path, `2` virtual;
  - 12 `[1 = TLS 1.3, resumed]` (any other TLS version is `UnsupportedField`, INV-S3-06);
  - 13 `[IPv4 bstr 4 | IPv6 bstr 16, port]`.

  No identifier is all zero and no generation is 0 (SEAM-02 INV-DM-24, INV-DM-22).
- **Fail closed and symmetric.** Every key known, required keys present, and every value typed and bounded. The
  arguments and body must match the operation. The encoder applies the same rules, so nv-stx-lb never sends an
  operation the storage refuses. `Debug` renders no bucket name, key, host or metadata value (INV-S3-39).
- **Evidence is not authority.** The decoded evidence is what CP-021 verified. Storage derives the `RequestContext`
  from the capability and the session, never from these fields (§3.9; MVP §4 L333; INV-S3-01).
- **Forward compatibility.** An unknown key is refused, never ignored: ignoring it could drop meaning, for example an
  unknown `conditions` tag would make a conditional write unconditional, against §5's rule that an older kernel
  "never strips fields". So §5's "new optional fields use new tags" works as follows:
  - a sender emits a new tag only after the receiver has advertised it in the SEAM-08 HELLO feature bits, or behind a
    `required_capabilities` entry that an older kernel rejects;
  - `schema_version` 2 is reserved for a change to an existing tag's meaning.

### 3.10 Header catalogue

Request headers recognised in v1 [PROPOSED unless tagged]. Header handling outside this table
[PROPOSED]: an AWS header listed in the manifest's `fields.rejected[]` set for the operation (for example
`x-amz-server-side-encryption*`, `x-amz-grant-*`, `x-amz-website-redirect-location`,
`x-amz-mfa`) returns `501 NotImplemented` naming the header, never a silent
success [ARCH] explicit unsupported result (MVP §20 L1420); any other unrecognised header is ignored for
semantics, still covered by SigV4 if signed, and counted in the bounded metric
`nvstx_s3_ignored_headers_total{op}` (SEAM-18 `op` label; no header-name label), registered as a row of
SEAM-18's `schemas/telemetry/metrics.v1.toml` with `owner_seam = SEAM-07` (SEAM-18 §3.11, INV-TEL-47).

| Header | Operations | Semantics |
|---|---|---|
| `Authorization`, `x-amz-date`, `x-amz-content-sha256`, `x-amz-decoded-content-length`, `x-amz-trailer` | all / bodies | §3.6 |
| `Content-Length` | bodies | Required except `aws-chunked` with `x-amz-decoded-content-length`; missing -> `411 MissingContentLength` |
| `Content-MD5` | PutObject, UploadPart, DeleteObjects, lock-bearing PUTs | Validated; mismatch `400 BadDigest`, malformed `400 InvalidDigest` |
| `x-amz-checksum-{crc32,crc32c,sha1,sha256,crc64nvme}`, `x-amz-sdk-checksum-algorithm`, `x-amz-checksum-type` | PUT, UploadPart, Complete | Algorithm set fixed in M0 manifest (OD-S3-15); stored separately from ETag and chunk digests [ARCH] (MVP §7 L528) |
| `x-amz-checksum-mode: ENABLED` | GET, HEAD | Return stored checksums |
| `Range` | GET | §3.11 |
| `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` | GET, HEAD, PUT, Complete | §3.11 |
| `x-amz-copy-source`, `x-amz-copy-source-range`, `x-amz-copy-source-if-*` | CopyObject, UploadPartCopy | §3.16 |
| `x-amz-metadata-directive`, `x-amz-tagging-directive` | CopyObject | `COPY` (default) or `REPLACE` |
| `x-amz-meta-*` | PUT, Create, Copy(REPLACE) | ≤ 2,048 bytes total (names without prefix + values) [ARCH] (MVP §7 L526); exceeded `400 MetadataTooLarge` |
| `Content-Type`, `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires` | PUT, Create, Copy(REPLACE) | Stored as system metadata; `aws-chunked` stripped from stored `Content-Encoding` |
| `x-amz-tagging` | PUT, Create | URL-encoded tag set; AWS-compatible limits (10 tags, key ≤ 128 chars, value ≤ 256 chars) [PROPOSED] (OD-S3-25) |
| `x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`, `x-amz-object-lock-legal-hold` | PUT, Create, Copy | §3.17 |
| `x-amz-bypass-governance-retention` | DELETE, DeleteObjects, PutObjectRetention | Only the literal `true` counts [ARCH] (MVP §7 L544) |
| `x-amz-bucket-object-lock-enabled` | CreateBucket | §3.8 |
| `x-amz-storage-class` | PUT, Create, Copy | Absent or `STANDARD`; other values `400 InvalidStorageClass` [PROPOSED]; no invented tiers [ARCH] (CPD §3 L115) |
| `x-amz-expected-bucket-owner`, `x-amz-source-expected-bucket-owner` | all bucket-scoped | Compared with the bucket owner principal ID; mismatch `403 AccessDenied` |
| `x-amz-acl` | CreateBucket, PUT | `private` accepted (matches actual semantics); others `501 NotImplemented` (OD-S3-08) |
| `x-amz-grant-*` | any | `501 NotImplemented` |
| `x-amz-server-side-encryption*` | any | `501 NotImplemented` until FF-023 [ARCH] no false SSE claims (FUTURE-FEATURES §FF-023 L192) |
| `x-amz-request-payer` | any | Accepted, no effect, documented in manifest |
| `x-amz-security-token` | any | Rejected until FF-001 |
| `x-amz-rdma-token`, `x-amz-rdma-reply` | GET, PUT, UploadPart, range GET | cuObject control headers [ARCH] (MVP §2 L64); which of the two the client sends and which nv-stx returns, their encoding and whether they are signed are not stated by the architecture: qualify in M0 against `libcuobjserver` 2.0 / DOCA 3.5.0098 on fsp01 (D26; OD-S3-24); §3.20 |
| `x-nv-stx-lock-token` | mutations | Proposed nv-stx writer-lock extension; must be signed [ARCH] (MVP §7 L564); name OD-S3-02 |
| `x-nv-stx-processing-state` | GET, HEAD (opt-in request), responses | Proposed extension for publication/quarantine state [ARCH] documented extension required (MKT §7 L261); name OD-S3-02. As a request header it must be signed like every `x-nv-stx-*` header (INV-S3-25, 0.2) |
| `Expect: 100-continue` | bodies | §3.4 |
| `X-Forwarded-*`, `Forwarded` | any | Ignored for authority [ARCH] (MVP §6 L448) |

Response headers emitted [PROPOSED]: `x-amz-request-id`, `x-amz-id-2` (once the SEAM-13 member secret exists, §3.22),
`ETag`, `Last-Modified`,
`Content-Length`, `Content-Range`, `Accept-Ranges: bytes`, `x-amz-version-id`, `x-amz-delete-marker`,
`x-amz-checksum-*` (when requested), `x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`,
`x-amz-object-lock-legal-hold` (when the caller may read them), `x-amz-mp-parts-count`,
`x-amz-tagging-count`, `x-amz-meta-*`, stored system metadata, `x-amz-bucket-region` (HeadBucket),
`x-nv-stx-processing-state` (§3.19), `x-nv-stx-error-code` on errors that carry a SEAM-20 machine code
(name shared with SEAM-06 OD-LK-02; OD-S3-02), `Retry-After` on `503` and on `409 OperationAborted`. Never
emitted: node names, internal generation IDs (other than as the opaque SEAM-02 encoding inside a `Versioned`
`PublicVersionId`, §3.12), chunk locations, placement hints, RDMA tokens or descriptors,
foreign namespace data [ARCH] hints never appear in public responses and logs redact secrets, key material
and raw RDMA/lock capabilities (MVP §12 L882; §16 L1089) [PROPOSED list].

Stored user metadata on GET and HEAD (Q7) [PROPOSED] (0.6; `cp_021_s3::adapter::render_user_metadata`,
CT-S3-49):

| Rule | Detail |
|---|---|
| A name is rendered only if it is an RFC 9110 token | `tchar` = `!#$%&'*+-.^_`` ` ``|~`, DIGIT, ALPHA; the header is `x-amz-meta-<name>` |
| A value is rendered only if it matches the RFC 9110 field-value grammar | VCHAR, obs-text, and SP or HTAB inside only; no leading or trailing whitespace, no CR, LF, NUL or other control byte |
| Any other entry is omitted and counted | The response gains `x-amz-missing-meta: <n>` when `n` is non-zero |
| The GET never fails on stored metadata, and bytes are never escaped or rewritten | Stricter than "no CR, LF or NUL", so no proxy on the path can fail the response |

### 3.11 Conditional requests, ranges and validators

**Conditional requests** [ARCH supported and checked transactionally at publication (MVP §7 L510;
§6 L498; §9 L601)]; evaluation order [PROPOSED, RFC 9110 order]:

| Operation | Precedence | Failure |
|---|---|---|
| GET, HEAD | `If-Match`, then `If-Unmodified-Since` (ignored when `If-Match` present); `If-None-Match`, then `If-Modified-Since` (ignored when `If-None-Match` present) | `412 PreconditionFailed`; `304 Not Modified` for GET/HEAD `If-None-Match`/`If-Modified-Since` |
| PutObject, CompleteMultipartUpload, CopyObject (destination) | `If-None-Match: *` (create only if absent) and `If-Match: <etag>` (replace only that version) | `412 PreconditionFailed`; a concurrent conflicting conditional write `409 ConditionalRequestConflict` |

Destination conditions are evaluated inside the kernel's guarded publication transaction, not at the LB
[ARCH] (MVP §6 L498; §9 L596). A routing cache hit or miss never decides a condition [ARCH] (MVP §12 L882).

**Ranges** [ARCH byte ranges (MVP §7 L510)]: one range per request in `bytes=a-b`, `bytes=a-` or
`bytes=-n`; `206 Partial Content` with `Content-Range`; unsatisfiable `416 InvalidRange`; `b` beyond the
end is clamped; multi-range requests per OD-S3-13 [PROPOSED]. `partNumber=N` on GET/HEAD returns part `N`
of a multipart object with `x-amz-mp-parts-count` [PROPOSED]. A range resolves one pinned version for the
whole response [ARCH] (MVP §12 L964). A range on a derived representation applies to the output bytes;
unsupported range/transform combinations are rejected explicitly [ARCH] (MKT §8 L273).

**ETag** [ARCH: never return a deduplication digest as the ETag without implementing the selected S3 ETag
semantics (MVP §7 L528); the multipart ETag is not a universal content hash (MKT §7 L263)]. Selected
semantics [PROPOSED]:

| Object kind | ETag value |
|---|---|
| Single PUT | `"` + lower-case hex MD5 of the logical object bytes + `"` |
| Multipart | `"` + hex MD5 of the concatenated 16-byte binary MD5s of the parts in order + `-` + part count + `"` |
| CopyObject result | Pinned (7 November 2026, owner nv-stx8): CopyObjectResult.ETag and the copy's HEAD ETag are the MD5 of the copied content, in single-part form, for any source; a multipart source's '-N' ETag is not kept. This matches MinIO RELEASE.2025-10-15, and aws-cli v2, the CRT client and boto3 accept it (OD-S3-20) |
| Derived representation | Its own ETag over output bytes [ARCH] (MVP §9 L607; MKT §8 L271) |

MD5 is computed over decoded logical bytes during validation (`FinalValidation.content_md5`) by nv-stx-lb
for relayed bodies and by the execution worker for direct cuObject bodies [PROPOSED]. MD5 is a
compatibility validator here, not a security control [PROPOSED].

**Checksums** [ARCH separate full-object/part checksums and internal chunk digests (MVP §7 L528)]:
`x-amz-checksum-*` values are validated over decoded bytes before the permit (§3.21), stored per version
and per part with their type (full-object or composite), and returned with `x-amz-checksum-mode`
[PROPOSED]. A checksum mismatch is `400 BadDigest`, for `Content-MD5` (`S3_CONTENT_MD5_MISMATCH`) and for
`x-amz-checksum-*` (`S3_CHECKSUM_MISMATCH`, AWS's own answer; it was `400 InvalidRequest` before 6 November 2026)
[PROPOSED]. Interim since 6 November 2026 (§3.6.1): only the aws-chunked trailer checksum (CRC32, CRC32C, SHA256) is
served; it is validated and not stored (SEAM-03 OD-MD-33 (a)), and a header `x-amz-checksum-*` stays `501`.

### 3.12 Versioning and delete markers

| Rule | Tag |
|---|---|
| Bucket versioning states `Unversioned` (never enabled), `Enabled`, `Suspended` | [PROPOSED] (AWS states) |
| The S3-visible versioning behaviour of this section (the bucket versioning state and API, retained noncurrent versions, non-`null` public version IDs, delete markers) is a SEAM-16 `nv-stx.version-lifecycle.v1` provider, never core; core keeps the internal generation (MVP §6 L494). Core still serves ListObjectVersions, listing each key's current head as its one `null`, latest version (§3.8 row 12); a provider adds the noncurrent versions and delete markers. With no provider installed a bucket is unversioned: an overwrite supersedes, GetBucketVersioning reports unversioned and PutBucketVersioning is `501` (§3.8 rows 6-7) | [ARCH] (MVP §6 L494, §7 L509; operator directive of 3 November 2026) |
| Every publication, including overwrites in unversioned/suspended buckets, gets a fresh internal generation; the public `versionId` (may be `null`) is an alias resolved with the exact key, not an internal identity | [ARCH] (MVP §6 L494) |
| Public version IDs are resolved to internal generations before internal capabilities are created | [ARCH] (MVP §9 L613) |
| Internal generations are never exposed as historical S3 versions where the API does not permit it | [ARCH] (MVP §6 L494) |
| Public version ID format is owned by SEAM-02 (§3.4 there, OD-DM-02 (a)): `null`, or `1` followed by the 26-character base32 of the internal generation (27 ASCII characters, URL-safe); SEAM-03 decodes it for one point read (OD-MD-05 closed), with no alias index. This is safe because resolution is scoped to the exact key under the request's own namespace and bucket (a token copied from elsewhere yields `404 NoSuchVersion`) and internal code never keys anything by it; CP-021 treats it as an opaque string | [PROPOSED] (SEAM-02 OD-DM-02) |
| DELETE without `versionId` in `Enabled` creates a delete marker (`x-amz-delete-marker: true`, `x-amz-version-id` of the marker); in `Suspended` it creates a `null` delete marker replacing the `null` version | [PROPOSED] (AWS semantics; Object Lock rules in LK) |
| GET/HEAD of a key whose current version is a delete marker: `404 NoSuchKey` with `x-amz-delete-marker: true`; GET of a delete marker by `versionId`: `405 MethodNotAllowed` | [PROPOSED] |
| Unknown `versionId` for an existing key: `404 NoSuchVersion`; malformed: `400 InvalidArgument` | [PROPOSED] |
| Object Lock buckets keep versioning `Enabled`; suspension is rejected | [ARCH] (MVP §7 L548) |
| Successful mutations are visible to subsequent GET/HEAD/LIST on any node | [ARCH] (MVP §6 L500) |
| The public-version-to-internal-generation mapping, length, checksums, metadata, manifest root and retention state live in MD's version record keyed `(tenant-id, namespace-id, bucket-id, object-key, internal-generation-id)`; CP-021 never decodes a `PublicVersionId` and never emits an internal generation in any other form | [ARCH] record (MVP §6 L474); [PROPOSED] visibility rule |
| A non-`null` public version ID, once issued for a key, is never reissued for different content in that bucket (`null` is the S3 alias that unversioned/suspended overwrites legitimately reuse); downstream consumers (backup, future vector export) rely on stable version IDs | [ARCH] stable version IDs (MVP §22 L1622); [PROPOSED] non-reissue rule |
| (#1705, the warp-mixed fix; XO and SEAM-07 owner, 10 November 2026; as built) GET and HEAD accept exactly one query parameter `versionId` whose value is the literal `null` as received (case-sensitive, never decoded: `Null`, `NULL`, an empty value or `%6Eull` keep the not-served answer; `providers/cp-021-s3/src/op.rs`). Such a request is authorised as `s3:GetObjectVersion` (`services/nv-stx-lb/src/pipeline/authz.rs`). It resolves the current version only on a bucket that was never versioned; a versioned or suspended bucket answers the not-served refusal before the head is read (SEAM-03 §3.16 item (f)). A write to a never-versioned bucket answers no `x-amz-version-id` (`services/nv-stx-storage/src/exec/put.rs`, `committed_outcome`). Other `versionId` values stay unserved until the version-lifecycle provider exists | [PROPOSED] |

### 3.13 LIST semantics and continuation tokens

**Common rules** [ARCH] (MVP §7 L520; §13 L993; §6 L450, L492; §18 L1264):

- ListObjectsV2 returns at most 1,000 entries per page, ordered by key in S3 byte order, with prefix and
  delimiter semantics. `max-keys` above 1,000 is clamped to 1,000; `max-keys=0` returns an empty,
  non-truncated page [PROPOSED].
- Ordinary S3 pagination only; no bulk response of millions of names.
- Each page is internally consistent; a sequence of pages is not a frozen snapshot under concurrent writes.
  Snapshot inventory is CP-002 with core-issued scoped cursors, not ListObjectsV2.
- Output is authorization-aware and restricted to the selected namespace; counts and names of hidden
  entries never leak.
- Delimiter listing uses prefix range skipping or a transactionally maintained child-prefix index; a folder
  with millions of descendants is not enumerated descendant by descendant.
- Common prefixes count toward `max-keys` [PROPOSED; AWS behaviour].
- A page may hold fewer than `max-keys` entries with `IsTruncated=true` when the per-page scan budget is
  exhausted (restricted ACLs); clients follow `IsTruncated` [PROPOSED].
- `encoding-type=url` percent-encodes `Key`, `Prefix`, `Delimiter`, `StartAfter` and `CommonPrefixes` in the
  response [PROPOSED].
- `fetch-owner=true` returns the owner principal's opaque ID; display name only if the namespace policy
  permits [PROPOSED].
- Quarantined (pending/denied) versions are listed, never silently omitted [ARCH] (MKT §7 L261).
- ListObjectsV2 and typed search use CP-019/CP-021 and never require the CP-002 package [ARCH] (CPD §3 L105).

**ListObjects v1 and ListObjectVersions markers** are client-visible keys (`marker`, `key-marker`,
`version-id-marker`). `NextMarker` / `NextKeyMarker` are always the last *returned* key or common prefix,
never a scanned but hidden key [PROPOSED; ARCH no name leakage (MVP §13 L993)]. Scan-budget exhaustion
before any visible entry is handled per OD-S3-27.

**ListObjectsV2 continuation token** [ARCH: authenticated, opaque, query fingerprint + resume position,
bound to principal/query, current authorization revalidated, not replayable across namespaces
(MVP §7 L520; §13 L993; §6 L450)].

Format ownership [PROPOSED; resolves a cross-seam overlap, OD-S3-30]: the binary token is the SEAM-02
namespace-bound scoped-token envelope (`token_kind = 1`, list continuation; SEAM-02 §3.14) carrying the
SEAM-03 continuation payload (SEAM-03 §3.10). The CP-019 metadata adapter seals and opens it; CP-021 and
nv-stx-lb treat it as opaque bytes and never hold the sealing key. This seam does not define a third byte
layout (an earlier draft of this section did; it is withdrawn). `schemas/s3/continuation-token.v1.json`
is therefore not created; fixtures live with SEAM-02/SEAM-03.

S3 wire requirements on that token [PROPOSED unless tagged]:

| Requirement | Rule |
|---|---|
| Scope binding | Tenant, namespace and bucket ID bind the token [ARCH] (MVP §6 L450); bucket IDs are immutable and never recycled, so a bucket deleted and recreated under the same name gets a new ID and old tokens fail [ARCH] immutable IDs (MVP §6 L411) |
| Principal binding | The caller's principal must equal the issuing principal [ARCH] (MVP §13 L993) |
| Authorization | Current authorization is re-evaluated on every page; an authorization generation inside the token is diagnostic only [ARCH] (MVP §13 L993) |
| Query fingerprint inputs | List kind (`ListObjectsV2`), `prefix`, `delimiter`, `encoding-type`, `fetch-owner`; excludes `continuation-token`, `max-keys` and `start-after` (AWS ignores `start-after` once a token is present, and some SDK paginators drop it on later pages) |
| Resume position | Strictly after a key or strictly after a common prefix; may be a hidden key because it is sealed, never echoed in clear |
| Lifetime | Set by SEAM-03 (currently proposed 24 h, OD-S3-30) |
| Length on the wire | ≤ SEAM-02 envelope maximum (payload ≤ 2,048 bytes, i.e. ≤ 2,892 base64url characters); CP-021 rejects a `continuation-token` parameter longer than 4,096 characters before any metadata call |
| Sealing key use | Per-namespace key from a service credential root, never from nv-stx-kms [ARCH] TLS/service identity and raw-object I/O work without the data-KMS service (MVP §3 L274; §18 test 34 L1342; CPD §4 L162); with random 96-bit AES-GCM nonces a key generation is retired before 2^32 seals (NIST SP 800-38D invocation bound), and the previous generation is honoured for one token lifetime (OD-S3-09) |
| Failure | Any failure (tamper, truncation, other namespace/bucket/principal, changed query, expired, retired key) returns `400 InvalidArgument` ("The continuation token provided is incorrect") without saying which check failed [ARCH] no disclosure (MVP §18 test 2 L1298); SEAM-03 `MD_TOKEN_INVALID` maps here |
| `start-after` | Ignored when a valid token is present (AWS behaviour) |

### 3.14 DeleteObjects

| Rule | Tag |
|---|---|
| Up to 1,000 keys per request; more -> `400 MalformedXML` | [ARCH] limit (MVP §7 L522); [PROPOSED] code |
| Not atomic across keys; per-key result (`Deleted` with `VersionId`/`DeleteMarker`/`DeleteMarkerVersionId`, or `Error` with `Code`/`Message`/`Key`/`VersionId`); `Quiet=true` returns errors only | [ARCH] per-object result (MVP §7 L522); [PROPOSED] XML |
| Per-object authorization and retention checks; governance bypass needs permission and the header | [ARCH] (MVP §7 L522, L544) |
| Batched internally with bounded work queues; idempotent retries (deleting an absent key reports `Deleted`) | [ARCH] (MVP §7 L522); [PROPOSED] absent-key result |
| Works without any bucket job binding; CP-003 neither redefines it nor claims AWS Batch Operations | [ARCH] (MVP §7 L522; CPD §3 L111) |
| `Content-MD5` or an `x-amz-checksum-*` header is required on the request body | [PROPOSED] (AWS rule) |
| Duplicate entries in one request are processed once and reported once | [PROPOSED] |
| Each entry runs under its own budget: the request's remaining budget at batch start (never the batch's remainder), so a 1,000-key batch completes | [PROPOSED] (#1102) |

### 3.15 Multipart upload

| Rule | Tag |
|---|---|
| Initiate, upload part, upload-part-copy, list parts/uploads, complete and abort; any LB receives any step, and the upload's steps run on the storage server holding it (next row) | [ARCH] (MVP §7 L511, amended by q182) |
| Per-upload server affinity: CreateMultipartUpload and every later step (UploadPart, Complete, Abort, UploadPartCopy's part write) run on the storage server holding the upload, whichever LB receives them (no client stickiness, INV-S3-28 holds). As built, in a pool of several targets that is target 0's node until an upload can name its own node (E4b-2), with no PUT preference for Create; a retryable `503` when membership routes nothing to it. UploadPartCopy reads its source on the source's holder | [ARCH] (MVP §12 L916, amended by operator ruling q182, 22 November 2026) |
| Parts, completion and later requests may reach different LB members; no LB-local multipart state | [ARCH] (MVP §12 L830; §18 test 13 L1309) |
| Part numbers 1..=10,000; non-final part 5 MiB..=5 GiB; final part ≥ 0 bytes, ≤ 5 GiB | [ARCH] (MVP §8 L578) |
| Part size violations: over 5 GiB at UploadPart `400 EntityTooLarge`; under 5 MiB (non-final) detected at Complete `400 EntityTooSmall` | [PROPOSED] (AWS timing) |
| Complete: part list ascending (`400 InvalidPartOrder`), each part exists with matching ETag/checksum (`400 InvalidPart`), total ≤ 50,000 GiB | [ARCH] max (MVP §8 L578); [PROPOSED] codes |
| Each part is durably staged and independently retryable; retrying a part number replaces it | [ARCH] (MVP §9 L599); [PROPOSED] replace |
| The processing profile is pinned at initiation; final publication rechecks current security and revocations; completion validates the ordered whole candidate | [ARCH] (MKT §6 L237; MVP §9 L599) |
| Upload IDs are opaque, ≥ 128 bits of entropy, URL-safe, ≤ 1,024 bytes, format owned by SEAM-02; looked up only inside the selected namespace and bucket (MD record key `(tenant-id, namespace-id, bucket-id, upload-id, part-number)`), so replay elsewhere yields `404 NoSuchUpload` | [ARCH] no replay (MVP §6 L450); record key (MVP §6 L478); [PROPOSED] properties |
| An ambiguous completion is reconciled by upload/commit identity, never blindly re-executed | [ARCH] (MVP §12 L971; §9 L597) |
| Completion does not gather payloads into one rack | [ARCH] (MVP §12 L916) |
| `UploadPart`/`UploadPartCopy` may collect reusable evidence, but `CompleteMultipartUpload` validates the actual ordered file; per-part results never establish whole-file archive/parser coverage. Part hooks see out-of-order and replaced parts and cannot publish the assembled object | [ARCH] (MKT §6 L237, L198) |
| Multipart state lives only in the metadata authority, so initiation, parts and completion through different nv-stx-lb members, with no cookies, source-IP persistence or multipart affinity, must succeed | [ARCH] (MVP §12 L830; §18 test 13 L1309; §22 L1633) |
| Completion, like PUT/COPY publication, re-checks active writer-lock state, the current namespace epoch, matching owner/session and the current fencing counter; staging cannot publish after ownership is lost or orphaned | [ARCH] (MVP §7 L568) |
| Response headers are held until the completion outcome is known (no `200` followed by an error body) | [PROPOSED] (OD-S3-11) |
| Incomplete-upload cleanup is CP-004 lifecycle or explicit abort; abort reclaims only unreferenced staging | [ARCH] (CPD §3 L115; MVP §9 L599) |

### 3.16 COPY and metadata replacement

| Rule | Tag |
|---|---|
| `x-amz-copy-source: /{bucket}/{key}[?versionId=...]` (URL-encoded) resolves both buckets inside the selected namespace; any other form (ARN, foreign endpoint alias, namespace ID) is rejected `400 InvalidArgument` | [ARCH] (MVP §6 L450; §7 L528); [PROPOSED] code |
| Source-read and destination-write permissions are evaluated separately | [ARCH] (MVP §7 L528) |
| COPY passes the destination PUT gates; `mutation.admit` cannot weaken Object Lock | [ARCH] (MKT §6 L210) |
| Copy-to-self with `x-amz-metadata-directive: REPLACE` is the S3 metadata replacement path (copy-to-replace semantics) | [ARCH] (MVP §7 L526) |
| COPY between encryption profiles decodes the source's recorded transforms and applies the destination's; no envelope or dedup reuse across profiles | [ARCH] (MVP §9 L590; MKT §9 L483) |
| CopyObject source ≤ 5 GiB; larger objects use UploadPartCopy. Pilot: CopyObject gathers the source whole and refuses a source over 256 MiB with 501 (COPY_LIMIT), so the 5 GiB limit is not reachable yet | [PROPOSED] (OD-S3-20) |
| A quarantined/pending source cannot be a COPY source | [ARCH] (MKT §7 L259) |
| No native cross-namespace copy, clone or reference operation exists | [ARCH] (MVP §6 L450; §18 test 4 L1300) |
| Server-side copy may prefer source locality only within the namespace | [ARCH] (MVP §12 L967) |
| Encryption changes use a new bucket in the same namespace and an ordinary COPY; this adds no native cross-namespace COPY. A cross-profile copy does not transfer other versions, ACL history, multipart sessions or backups | [ARCH] (MVP §10 L655; MKT §3 L127; MKT §9 L485) |
| COPY, metadata replacement, browser POST (future), restore, replication promotion and administrative import enter the same final publication gates as PUT | [ARCH] (MKT §6 L237; MVP §9 L599) |
| The destination's Windows security descriptor follows the documented inheritance behaviour for copies and moves (rules owned by SEAM-14) | [ARCH] (MVP §13 L985) |

### 3.17 Object Lock and the writer-lock extension on the wire

Semantics (retention modes, legal hold, time policy, fencing, lock records) are SEAM-06. This seam owns
the wire mapping.

| Rule | Tag |
|---|---|
| Six operations: Put/GetObjectLockConfiguration, Put/GetObjectRetention, Put/GetObjectLegalHold | [ARCH] (MVP §7 L540) |
| Lock-enabled bucket creation; default mode/duration; explicit per-version retain-until; legal hold `ON`/`OFF`; applicable upload/HEAD/GET headers, permissions and checksum rules | [ARCH] (MVP §7 L540) |
| `GOVERNANCE` bypass requires the operation permission, `s3:BypassGovernanceRetention`, and `x-amz-bypass-governance-retention: true` | [ARCH] (MVP §7 L544) |
| `COMPLIANCE` retention can be extended, never shortened or removed by any API | [ARCH] (MVP §7 L545) |
| Unsupported fields outside the verified Cloudian baseline (current AWS event/variable-retention fields) are rejected explicitly | [ARCH] (MVP §7 L556) |
| Each operation is validated against the pinned HyperStore release and ordinary clients | [ARCH] (MVP §7 L540) |
| `x-amz-object-lock-retain-until-date` uses ISO 8601 UTC; mode without date or date without mode `400 InvalidArgument`; lock headers on a non-lock bucket `400 InvalidRequest`; `Content-MD5` or checksum required with lock headers | [PROPOSED] (pin codes against Cloudian matrix, OD-S3-21) |
| Lock state headers on GET/HEAD only when the caller holds the read-retention/read-legal-hold permission | [PROPOSED] |
| Writer-lock token travels in `x-nv-stx-lock-token` (proposed name), included in `SignedHeaders`; opaque to CP-021; validated by the kernel against current owner/session/fencing | [ARCH] (MVP §7 L564) |
| Mutations by a client without the extension, on a key locked by another session, are rejected with a documented retryable S3-compatible conflict; the lock is never ignored | [ARCH] (MVP §7 L564) |
| Proposed conflict response: `409 OperationAborted`, `Retry-After`, `x-nv-stx-lock-state: held` | [PROPOSED] (OD-S3-03) |
| Lock acquire/inspect/heartbeat/release/break are management API operations (`N/writer-locks`), not S3 wire operations | [ARCH] (MVP §7 L564; ADMIN §9.2 L281) |
| Same checks on every entry point: direct endpoints, RDMA, bulk jobs, local CLI and future file gateways; a writer lock never authorizes bypassing WORM retention, ACLs or namespace ownership | [ARCH] (MVP §7 L568) |
| Standard S3 clients get per-operation transactional serialization only; a persistent edit session requires the nv-stx writer-lock extension | [ARCH] (MVP §7 L564) |
| Global S3 locking = Cloudian-compatible retention/holds plus global writer exclusion through the explicitly identified nv-stx extension with namespace-scoped quorum/fencing; file-protocol global locking (Cloudian Connect for Files style) is a distinct, non-S3 semantic and is not offered on this surface | [ARCH] (MVP §22 L1627; CHECK §External Anchor Table L239) |
| Object Lock and writer fences keep identical operation semantics in the confidential profile | [ARCH] (COV §9 L224; CONF §8 L326) |

### 3.18 Bucket configuration handled by CP-001..CP-004

| Rule | Tag |
|---|---|
| Lifecycle, notification and inventory/bulk-job orchestration live in CP-001..CP-004, not in CP-021 or the kernel | [ARCH] (MVP §7 L530) |
| The kernel keeps one canonical bucket configuration with compatible API/error semantics; management views (`B/lifecycle`, `B/notifications`) edit the same state | [ARCH] (MVP §7 L530; ADMIN §9.2 L283) |
| An authorized S3 configuration request may activate an already tenant-installed handler for that bucket only; it cannot install code, activate other buckets or widen rights | [ARCH] (MVP §7 L530; CPD §1 L51) |
| Missing required handler -> explicit `501 NotImplemented` (not installed) or `503 ServiceUnavailable` (installed, unavailable); never a successful configuration that does nothing | [ARCH] explicit result (MVP §7 L530); [PROPOSED] codes |
| Lifecycle actions limited to the manifest set (initially object/noncurrent-version expiry and incomplete-multipart cleanup); storage-class transitions need an implemented destination profile | [ARCH] (CPD §3 L115) |
| Notification compatibility only for fields in the published operation matrix; CP-001 is not SNS/SQS/EventBridge | [ARCH] (CPD §3 L99) |
| Core S3 operations work with every bucket package disabled | [ARCH] (MVP §20 L1483; §18 test 27 L1329) |
| The kernel retains canonical bucket configuration, stable scoped cursors, job fences and guarded object mutations for CP-001..CP-004; a bucket plugin cannot replace CP-018/CP-021 authorization or a required storage provider | [ARCH] (MVP §20 L1479; §18 test 26 L1327) |
| CP-004 is reached through S3-supported lifecycle configuration plus the matching bucket-binding API; it proposes bounded candidates and every deletion is a guarded canonical mutation after a current eligibility/time/retention check | [ARCH] (COV §4 L104) |
| Product ACL/delete/retention events that standard S3 notifications cannot represent keep the versioned nv-stx event schema (FF-004) | [ARCH] (COV §6 L166) |

### 3.19 Publication profiles, quarantine and derived representations on the wire

| Rule | Tag |
|---|---|
| S3 success only under the declared durable publication/processing profile | [ARCH] (MVP §9 L597) |
| Profiles: validate-before-publication (published and readable), store-then-quarantine (durable, pending/denied release state), observe-asynchronously (published, not malware prevention) | [ARCH] (MKT §7 L255-L257) |
| PUT/Complete responses under store-then-quarantine carry `x-nv-stx-processing-state: pending` | [PROPOSED] |
| HEAD of a pending/denied version returns `200` with `x-nv-stx-processing-state`; GET, ranges, COPY source reads and cuObject reads return `403 InvalidObjectState` with message naming the release state | [PROPOSED] (OD-S3-12); [ARCH] reads blocked, HEAD/LIST disclosure must be specified (MKT §7 L259-L261) |
| Ordinary GET returns the accepted logical bytes; byte-changing output is a materialized object or an explicitly addressed representation with its own length, checksum, ETag, HEAD and range semantics | [ARCH] (MVP §9 L607; MKT §1 L46) |
| Materialized outputs are read with ordinary S3 GET/HEAD/range; a dynamic view is not an M1 placeholder endpoint | [ARCH] (MKT §9 L344) |
| A response header is never sent before a whole-object gate finishes | [ARCH] (MKT §8 L275) |
| `get.inspect` cannot retract bytes already emitted and asynchronous hooks cannot deny a completed operation; a whole-object gate needs a prior valid receipt or full staging before the first response byte | [ARCH] (MKT §6 L206, L220) |
| Materialized outputs are ordinary objects in a granted output prefix/bucket of the same namespace with a core-enforced dependency policy: every GET, COPY, search or accelerated read requires current source-dependency and output authorization, including the source's release/quarantine state | [ARCH] (MKT §8 L269; MKT §9 L335; CPD §3 L141) |
| A derived view's caches never mix entries across principals or policy generations; a dynamic view's computation, output-size negotiation and staging count against the request budget | [ARCH] (MKT §8 L271; MKT §12 L608) |
| Untrusted `Content-Type` or tags cannot exempt an object from a required gate | [ARCH] (MKT §9 L384) |

### 3.20 cuObject accelerated profile

Facts stated by the architecture [ARCH] (MVP §2 L59-L68; §12 L923-L930, L942-L954; MKT §12 L610-L614):

- cuObject separates HTTP(S) control from RDMA payload; uses `x-amz-rdma-token` and `x-amz-rdma-reply`;
  Dynamic Connection transport over RoCEv2 or InfiniBand; clients must support the extension.
- Accelerated operations: GET, PUT, upload-part and range reads. LIST and search stay metadata operations.
- Server 2.0.0 on ARM64; 1 GiB per GET/PUT library call; ten scatter/gather entries per operation; client
  registration limit 4 GiB minus 64 KiB. These are integration constraints, not object-size limits.
- nv-stx-lb terminates control HTTPS, authorizes and coordinates; one selected execution worker per request
  initially moves payload directly to/from client memory; final HTTP completion is at the gateway.
- Success only after all authorized payload transfers complete; PUT also needs the full durability and
  publication protocol.
- The control request and its registrations stay alive for the whole offload; a copied token does not
  extend the descriptor lifetime.
- For PUT, the destination worker is resolved before RDMA starts; the worker validates the complete payload
  under the LB's request authority; an empty HTTP control body proves nothing.
- Authorization and gates are enforced at the data-serving worker before usable transfer authority is
  issued; an LB-only check is insufficient.
- Until multi-registration sequencing passes qualification, parts too large for one registration use
  HTTPS, preserving the full object-size contract; capping part size is not acceptable (MVP §8 L582).
- A profile that requires RDMA rejects unsupported paths; HTTPS is used only when policy permits; never a
  silent downgrade (MVP §12 L958; MKT §9 L414).
- HTTPS and direct cuObject results are reported separately (MVP §16 L1103).
- Direct cuObject payloads bypass both proxy tiers, but their HTTP control and completion still traverse
  HAProxy and nv-stx-lb (MVP §12 L836).
- Ordinary HTTP S3 clients never acquire RDMA because a plugin is enabled; generic bucket APIs never return
  RDMA memory maps or rkeys (MKT §12 L614; MKT §9 L414).
- Long-lived transfer capability policy is rechecked at bounded intervals and revoked transfers are fenced
  without reusing live buffers (MKT §6 L245).
- A dynamic GET transform with a different or unknown output length is not automatically compatible with
  cuObject's negotiated client buffers; materialized, validated outputs may use the accelerated read path once
  their representation and transport profile are qualified (MKT §8 L275).
- Confidential phase: the NVIDIA CVM threat model excludes GPUDirect RDMA, so direct plaintext
  cuObject/GPUDirect transfer is enabled only with a qualified protected endpoint, assigned device and complete
  confidential I/O path; each transfer capability is bound to namespace, operation, request, object version and
  range (CONF §3.4 L138; §6 L296-L306).

This seam's rules [PROPOSED]:

| Rule | Detail |
|---|---|
| Detection | A request carrying the cuObject request header identified by the M0 qualification (OD-S3-24; expected to be one of `x-amz-rdma-token`/`x-amz-rdma-reply`, direction not stated by the architecture) on GetObject, PutObject or UploadPart selects `BodyPlan::CuObject`; on any other operation (including LIST and search, which stay metadata operations [ARCH] (MVP §2 L64)) `400 InvalidRequest` |
| Opaque handling | CP-021 treats both headers as opaque bytes, bounded at a provisional 4 KiB each until M0 measures the real descriptor size, passes them to SEAM-09 through the kernel, never logs or caches them as routing hints [ARCH no raw client tokens as placement hints (MVP §12 L952); logs redact raw RDMA capabilities (MVP §16 L1089)] |
| Encoding, direction, signing and lifetime | Qualified in M0 against `libcuobjserver` 2.0 on the fsp01 BF3 (DOCA 3.5.0098, D26); recorded in the manifest; not invented here (OD-S3-24) |
| Ranges | Range must lie inside the authorized descriptor; violation `416 InvalidRange` (§3.23) before any transfer |
| Mandatory acceleration unavailable | `503 ServiceUnavailable` with `x-nv-stx-error-code: TR_PATH_UNAVAILABLE`; never an HTTPS body on a request that asked for RDMA unless the client contract negotiated it |
| Part or range larger than one client registration (multi-registration unqualified) | Answered before any RDMA with `501 NotImplemented` and `x-nv-stx-error-code: TR_REQUIRES_HTTPS` (listed in the manifest), so the client resends that part as an ordinary HTTPS UploadPart or GET; the part is never capped and never reported as accelerated (SEAM-09 INV-TR-44, OD-TR-16) |
| Before qualification | Direct cuObject/NIXL acceleration is an M2 qualification (MVP §21 L1572; COV §4 L115: M1 relay, M2 direct/native). Until a release's manifest marks `accelerated: cuObject` as qualified for an operation, a request selecting cuObject gets `501 NotImplemented`, never a silent HTTPS body (OD-S3-29) |
| Transport change after partial RDMA | Never; the operation fails and must be retried after the old DMA is completed or fenced [ARCH] (MVP §12 L958, L971) |
| Confidential profile | Never return ciphertext to an unmodified cuObject client expecting plaintext [ARCH] (CONF §6 L304) |

### 3.21 Body relay, final-validation permit and response streaming

| Rule | Tag |
|---|---|
| Body bytes move in bounded windows; no buffering of an entire object to route or verify it | [ARCH] (MVP §12 L952) |
| nv-stx-lb validates framing, exact length, every streaming chunk signature, checksums and final trailers before issuing the final-validation permit | [ARCH] (MVP §12 L954) |
| The permit binds namespace, upload/part/commit ID, execution generation, actual length and a digest of the received bytes (`FinalValidation.received_digest`); message shape is SEAM-08 | [ARCH] (MVP §12 L954) |
| Receiving the expected number of windows is not validation; the worker matches its stream against the permit | [ARCH] (MVP §12 L954) |
| Invalid body: abandon staging, never publish, even if windows reached a worker | [ARCH] (MVP §12 L952) |
| Fewer bytes than declared -> `400 IncompleteBody`; more -> `400 InvalidRequest` (framing) | [PROPOSED] |
| `x-amz-decoded-content-length` must equal the sum of decoded chunk sizes | [PROPOSED] |
| (#1115) For `UNSIGNED-PAYLOAD` and `STREAMING-UNSIGNED-PAYLOAD-TRAILER` with no SHA-256 checksum, on a session that negotiated SEAM-08 bit 18 (`permit.crc32c`), CP-021's validator takes a running CRC-32C of the decoded bytes in place of their SHA-256, and the permit carries digest alg 2. Storage refuses alg 2 unless the forwarded evidence is eligible, matches it against the combine of the window CRC-32Cs it verified, and still records its own SHA-256 as `payload_sha256`. PutObject only; UploadPart keeps SHA-256. A wrong CRC32C trailer under this validator stays `S3_CHECKSUM_MISMATCH` (400 BadDigest) | [PROPOSED] (operator q44 R-F, 7 November 2026; #1115) |
| Local IPC and remote RDMA preserve identical authorization, checksum, framing, permit and publication rules; local handoff is not durability | [ARCH] (MVP §12 L938) |
| GET responses are streamed from namespace-private relay windows; an in-flight read never switches version | [ARCH] (MVP §9 L611; §6 L494) |
| After response bytes have started, never restart or splice another version; recover verified chunks of the same version or terminate | [ARCH] (MVP §12 L971) |

### 3.22 Response format, request IDs and error documents

| Item | Value | Tag |
|---|---|---|
| XML namespace | `http://s3.amazonaws.com/doc/2006-03-01/` | [PROPOSED] (AWS API version) |
| Content type | `application/xml` for XML bodies | [PROPOSED] |
| Error document | `<?xml version="1.0" encoding="UTF-8"?><Error><Code/><Message/><Resource/><RequestId/><HostId/></Error>` plus operation-specific fields (e.g. `Key`, `VersionId`, `UploadId`) only for the caller's own namespace | [PROPOSED] |
| HEAD errors | Status only, no body | [PROPOSED] |
| `x-amz-request-id` | The canonical SEAM-02 text form of the request's `RequestId` (kind 0x0016: `rq_` + 26 lowercase Crockford base32 characters, 29 characters; SEAM-02 §3.2), whose 16 bytes are the TEL root trace ID (SEAM-18 §3.13); the same spelling as the log `req` field and the XML `<RequestId>`; present on every response including errors | [PROPOSED]; [ARCH] request IDs (MVP §7 L508) |
| `x-amz-id-2` | base64 of HMAC-SHA256(member secret, request_id) truncated to 24 bytes; lets support correlate the member without revealing node names. Emitted once the SEAM-13 member secret exists; until then absent (0.4). While it is absent, no response carries `x-amz-id-2` and the XML `<HostId/>` of a non-HEAD error body is empty, and `x-amz-request-id` and `<RequestId>` are still always present. Neither `x-amz-id-2` nor `HostId` is ever derived from a substitute for the member secret: not the request ID alone, not a node name, not a hard-coded key | [PROPOSED] |
| `Message` | Fixed per code plus safe detail; never contains foreign names, internal IDs, node names, paths or secrets. Since 0.6 it is the registered code's own template (`CodeEntry::message()`, SEAM-20 §3.20), with no per-code or per-domain special case in CP-021. Placeholder fail-safe: a template that contains `{` (a `{param}` placeholder, whose `SafeDetail` renderer is a later SEAM-20 slice) renders the kind's title (`ErrorKind::title()`) instead and logs `warn!`, so no placeholder or parameter value ever reaches the client. Every response mapped to `InternalError` (500) renders the `ERR_INTERNAL` template "Internal error." whatever the code, with `<RequestId>` and nothing else: no registered-code name, no resource, no detail; the renderer logs it at `error!` with the SEAM-18 `err.*` fields | [ARCH] no disclosure (MVP §18 test 2 L1298); [PROPOSED] text |
| `Resource` | The request path as sent by this caller. Until P5-3d-3 renders it, `<Resource/>` stays empty (0.6) | [PROPOSED] |
| nv-stx detail | `x-nv-stx-error-code` response header (shared name with SEAM-06 OD-LK-02) and, in XML error bodies, an optional `<NvStxDetail>` element, both carrying a registered `ErrorCode` name (SEAM-20 §3.4, for example `TR_PATH_UNAVAILABLE` or `S3_LIST_SCAN_BUDGET_EXHAUSTED`), never free-form text, only when the manifest lists that code; never the two credential codes `AUZ_CREDENTIAL_UNKNOWN` and `AUZ_CREDENTIAL_REVOKED` (SEAM-14 §6), the two binding codes `AUZ_NAMESPACE_MISMATCH` and `AUZ_SERVICE_NOT_ASSIGNED` (INV-S3-03; SEAM-14 §6 "no foreign detail") nor an `ERR_CONCEALED_*` name, checked by `exposure::check_exposable` (`nv_stx_s3::exposure`, 0.6; `check_manifest_codes` for a manifest's list). CP-021 emits the header, never the element, for the codes in its exposed list (today `IO_PUBLISH_CONFLICT`), pending OD-S3-02's manifest; every listed code passes `check_exposable` (1.0, #1025) | [PROPOSED] (OD-S3-02) |
| Missing bucket on an object operation (interim, 0.6; 0.7) | An absent bucket on an object operation renders the operation's resource (`NoSuchKey`). OD-S3-22's default is 404 `NoSuchBucket`. (0.7) P5-3d-2 supplies the bucket-existence fact: `ReadPolicyState`'s absent bucket becomes `ERR_CONCEALED_NOT_FOUND`. It keeps this interim rendering, because `ErrorTarget`'s resource follows the operation and has no bucket override. The change that adds a bucket-resource target to nv-stx-s3 and CP-021 flips it. A bucket of another namespace is absent from this namespace's lookup, so its response is byte-identical to an absent bucket's except `x-amz-request-id` (INV-S3-03, INV-S3-14). CT-S3-49 pins the rendering and CT-S3-50 the foreign-bucket identity | [PROPOSED] |

### 3.23 S3 error catalogue

The S3 code and HTTP status are this seam's. The "SEAM-20 kind" column lists the closed `ErrorKind` values
(SEAM-20 §3.3) that SEAM-20 §3.20 maps to each code, by kind default or by per-code override (§3.6 there);
this seam does not classify errors itself. Retry classes are SEAM-20's (§3.10 there); the guidance column is
non-normative client advice only [PROPOSED throughout, AWS-compatible codes; confirm against the client
matrix in M0].

| S3 code | HTTP | When | SEAM-20 kind | Client guidance (non-normative; retry class per SEAM-20) |
|---|---|---|---|---|
| `AccessDenied` | 403 | Authorization denied; expired presigned URL; suspended endpoint; namespace mismatch; expected-owner mismatch; compliance retention violation; required gate rejected or indeterminate (§3.19); required writer-lock token missing (SEAM-06) | `permission_denied` \| `unauthenticated` \| `retention_protected` \| `precondition_required` \| `gate_rejected` \| `gate_indeterminate` | do not retry unchanged |
| `AuthorizationHeaderMalformed` | 400 | Bad credential scope, wrong region/service | `invalid_argument` | fix the request |
| `BadDigest` | 400 | `Content-MD5` or `x-amz-checksum-*` mismatch | `payload_invalid` | resend the body |
| `BucketAlreadyExists` | 409 | Name owned by another principal in the namespace | `already_exists` | choose another name |
| `BucketAlreadyOwnedByYou` | 409 | Same owner recreates | `already_exists` | none needed |
| `BucketNotEmpty` | 409 | DeleteBucket with versions/markers/uploads | `state_conflict` | empty the bucket first |
| `ConditionalRequestConflict` | 409 | Concurrent conditional write lost the race | `revision_conflict` | re-evaluate the condition, then retry |
| `EntityTooLarge` | 400 | Single PUT, part or copy above its protocol limit | `limit_exceeded` | use multipart / UploadPartCopy |
| `EntityTooSmall` | 400 | Non-final part < 5 MiB at Complete | `limit_exceeded` | re-upload the part |
| `IllegalVersioningConfigurationException` | 400 | Malformed versioning document | `invalid_argument` (per-code override `S3_VERSIONING_CONFIG_INVALID`) | fix the document |
| `IncompleteBody` | 400 | Body shorter than declared | `payload_invalid` | resend the whole body |
| `InternalError` | 500 | Unexpected internal failure; stored-data integrity failure with no usable source; outcome still unknown after reconciliation (never 200) | `internal` \| `integrity_failure` \| `outcome_unknown` | retry; a mutation retry reconciles by commit/upload identity (§6) |
| `InvalidAccessKeyId` | 403 | Unknown or revoked access key | `unauthenticated` | use a valid credential |
| `InvalidArgument` | 400 | Bad parameter, bad continuation token, cross-namespace copy source, malformed version ID; a documented limit without a more precise S3 code (for example `ERR_LIMIT_EXCEEDED`, `MD_BOUND_EXCEEDED`) | `invalid_argument` \| `validation_failed` \| `limit_exceeded` (kind default, SEAM-20 §3.20) | fix the request; restart a listing |
| `InvalidBucketName` | 400 | Fails SEAM-02 name rules | `invalid_argument` | fix the name |
| `InvalidBucketState` | 409 | Suspend versioning on a lock bucket; lock config on non-lock bucket where AWS uses it | `state_conflict` | do not retry unchanged |
| `InvalidDigest` | 400 | Malformed `Content-MD5` | `invalid_argument` | fix the header |
| `InvalidLocationConstraint` | 400 | LocationConstraint ≠ endpoint region | `invalid_argument` | fix the request |
| `InvalidObjectState` | 403 | Read of a pending/denied (quarantined) version | `not_released` | retry after release (pending); never (denied) |
| `InvalidPart` | 400 | Complete names a missing part or wrong ETag | `invalid_argument` | fix the part list |
| `InvalidPartOrder` | 400 | Parts not ascending | `invalid_argument` | fix the part list |
| `InvalidRange` | 416 | Unsatisfiable range; range outside RDMA descriptor | `invalid_argument` | fix the range |
| `InvalidRequest` | 400 | Unsupported combination (SigV4A, SigV2, lock headers on non-lock bucket, RDMA headers on wrong op, checksum mismatch) | `invalid_argument` \| `unsupported_feature` (manifest-listed combinations) \| `state_conflict` \| `payload_invalid` (checksum mismatch) \| `protocol_violation` | fix the request |
| `InvalidStorageClass` | 400 | Storage class other than `STANDARD` | `invalid_argument` | use `STANDARD` |
| `InvalidURI` | 400 | Request target unparseable or over the URL bound | `invalid_argument` | fix the request |
| `KeyTooLongError` | 400 | Key > 1,024 bytes | `limit_exceeded` | shorten the key |
| `MalformedPolicy` | 400 | PutBucketPolicy document outside the SEAM-14 §3.13 grammar or its 20 KiB bound | `invalid_argument` (per-code override `S3_POLICY_MALFORMED`) | fix the document |
| `MalformedXML` | 400 | XML parse failure, DTD/entity, depth/element bound, > 1,000 delete entries | `invalid_argument` \| `validation_failed` | fix the document |
| `MaxMessageLengthExceeded` | 400 | Control envelope over its bound | `limit_exceeded` | split the request |
| `MetadataTooLarge` | 400 | User metadata > 2,048 bytes | `limit_exceeded` | reduce metadata |
| `MethodNotAllowed` | 405 | GET of a delete marker by version; method not valid for resource | `invalid_argument` \| `state_conflict` | do not retry unchanged |
| `MissingContentLength` | 411 | Body without length | `invalid_argument` | send `Content-Length` |
| `MissingRequestBodyError` | 400 | Empty body where XML required | `invalid_argument` | send the body |
| `NoSuchBucket` | 404 | Bucket name not present in this namespace | `not_found` | none |
| `NoSuchKey` | 404 | Key absent or current version is a delete marker (authoritative lookup only) | `not_found` | none |
| `NoSuchUpload` | 404 | Upload ID unknown in this namespace/bucket | `not_found` | none |
| `NoSuchVersion` | 404 | Version ID unknown for the key | `not_found` | none |
| `ObjectLockConfigurationNotFoundError` | 404 | GetObjectLockConfiguration on a bucket without one | `not_found` | none |
| `NoSuchObjectLockConfiguration` | 404 | GetObjectRetention/LegalHold where none is set | `not_found` | none |
| `NotImplemented` | 501 | Operation, header or mode not in the manifest; handler not installed; cuObject request before qualification (OD-S3-29); part or range larger than one client registration (`TR_REQUIRES_HTTPS`, §3.20) | `unsupported_feature` \| `feature_not_installed` | for `TR_REQUIRES_HTTPS` resend over HTTPS; otherwise do not retry until the manifest changes |
| `NotModified` | 304 | Conditional GET/HEAD (no body) | none: a conditional result rendered by CP-021, not an `NvStxError` | use the cached copy |
| `OperationAborted` | 409 | Writer lock held by another session (OD-S3-03); stale or fenced writer token (`LK_FENCED`, not retryable) | `lock_conflict` \| `fenced` | `lock_conflict`: retry after `Retry-After`; `fenced`: do not retry with the same token |
| `PreconditionFailed` | 412 | Conditional request failed | `revision_conflict` | re-read, then decide |
| `QuotaExceeded` | 403 | Namespace/bucket/user quota (nv-stx extension code, OD-S3-10) | `quota_exceeded` \| `parent_limit_exceeded` | retry only after quota or usage changes |
| `RequestHeaderSectionTooLarge` | 400 | Header block over bound (OD-S3-26) | `limit_exceeded` | shrink the headers |
| `RequestTimeout` | 400 | Body progress or head deadline expired | `deadline_exceeded` (per-code override for client progress/idle deadlines) | resend |
| `RequestTimeTooSkewed` | 403 | `x-amz-date` outside ±15 min | `unauthenticated` | retry after fixing the client clock |
| `ServiceUnavailable` | 503 | Metadata quorum loss, required provider/handler unavailable, expired key lease, trusted time unavailable (§3.6.3), audit reserve full (OD-S3-16), accelerated path required but unavailable | the availability kinds `provider_unavailable`, `dependency_unavailable`, `authority_unavailable`, `quorum_unavailable`, `key_unavailable`, `freshness_unavailable`, `device_lost`, `not_ready`, `resource_exhausted` (`overloaded` is `SlowDown`); also `plugin_missing`, `runtime_abi_incompatible`, `insufficient_capacity`, `stale_generation`, server-budget `deadline_exceeded`, drain `cancelled`, server-instance `fenced`, `transport_failure` after reselection (SEAM-20 §3.20) | retry with backoff, honouring `Retry-After` when present |
| `SignatureDoesNotMatch` | 403 | SigV4 mismatch (header, presigned, chunk or trailer) | `unauthenticated` \| `payload_invalid` (chunk/trailer signature) | do not retry unchanged |
| `SlowDown` | 503 | Admission/overload, pre-auth queue full, signature-failure penalty, LIST scan budget exhausted (OD-S3-27) | `overloaded` | retry after `Retry-After` |
| `TooManyBuckets` | 400 | Configured bucket-count quota reached (only when explicitly configured) | `quota_exceeded` | retry only after the quota changes |
| `XAmzContentSHA256Mismatch` | 400 | Signed payload hash mismatch | `payload_invalid` | resend the body |
| `MisdirectedRequest` (HTTP 421) | 421 | Authority ≠ SNI, unknown host, endpoint not served by this member | `misdirected` | retry on a new connection to the correct endpoint |

**nv-stx S3-domain codes** (`schemas/errors/s3.v1.toml`, domain `0x07`, prefix `S3`, SEAM-20 §3.4)
[PROPOSED; SEAM-20 approves kind, retry and effect defaults]. CP-021 raises these before the kernel (parser,
SigV4, protocol limits) as `S3Error` values that carry a registered code, so they cross crate boundaries as
registered codes (SEAM-20 INV-ERR-02). Ordinals are assigned append-only in this order; each entry's `s3` column
is the rendering that selects the §3.23 code; the fragment carries it as a per-code `s3` field where it differs from
the kind's SEAM-20 §3.20 default (see the note after the table). Codes other seams own are not duplicated: endpoint
misdirection uses `NET_MISDIRECTED`, transport refusals `TR_*`, credential checks after verification `AUZ_*`,
lock conflicts `LK_*`, continuation tokens `MD_TOKEN_INVALID`, and pre-authentication budget exhaustion SEAM-21
`ADM_PREAUTH_BUDGET` (SEAM-21 §6.1; kind `overloaded`, S3 `503 SlowDown`), because the budget mechanism is
SEAM-21's `PreAuthBudgets` in `nv-stx-admission` while this seam keeps the values (§3.3; SEAM-21 §1).

| Ordinal | Code | Kind | `s3` override | Raised when |
|---|---|---|---|---|
| 1 | `S3_URI_INVALID` | `invalid_argument` | `InvalidURI` | Request target unparseable or over 16 KiB (§3.3) |
| 2 | `S3_HEADER_SECTION_TOO_LARGE` | `limit_exceeded` | `RequestHeaderSectionTooLarge` | Header block, count or single value over bound (§3.3) |
| 3 | `S3_XML_MALFORMED` | `invalid_argument` | `MalformedXML` | XML parse failure, DTD/entity/PI, depth or element bound, > 1,000 delete entries |
| 4 | `S3_CONTROL_TOO_LARGE` | `limit_exceeded` | `MaxMessageLengthExceeded` | Control envelope over its bound (§3.3) |
| 5 | `S3_MISSING_CONTENT_LENGTH` | `invalid_argument` | `MissingContentLength` | Body without `Content-Length` or decoded length |
| 6 | `S3_MISSING_BODY` | `invalid_argument` | `MissingRequestBodyError` | Empty body where XML is required |
| 7 | `S3_DIGEST_MALFORMED` | `invalid_argument` | `InvalidDigest` | Malformed `Content-MD5` |
| 8 | `S3_KEY_TOO_LONG` | `limit_exceeded` | `KeyTooLongError` | Key > 1,024 bytes after decoding (§3.7) |
| 9 | `S3_KEY_INVALID` | `invalid_argument` | `InvalidArgument` | Key not valid UTF-8 (§3.7) |
| 10 | `S3_METADATA_TOO_LARGE` | `limit_exceeded` | `MetadataTooLarge` | User metadata > 2,048 bytes |
| 11 | `S3_ENTITY_TOO_LARGE` | `limit_exceeded` | `EntityTooLarge` | Declared single PUT, part or copy source above its limit (§3.24) |
| 12 | `S3_STORAGE_CLASS_INVALID` | `invalid_argument` | `InvalidStorageClass` | `x-amz-storage-class` other than `STANDARD` |
| 13 | `S3_VERSIONING_CONFIG_INVALID` | `invalid_argument` | `IllegalVersioningConfigurationException` | Malformed versioning document |
| 14 | `S3_AUTH_HEADER_MALFORMED` | `invalid_argument` | `AuthorizationHeaderMalformed` | Bad credential scope, wrong region or service (§3.6.2) |
| 15 | `S3_AUTH_FORM_UNSUPPORTED` | `unsupported_feature` | `InvalidRequest` | SigV4A, SigV2, STS session token before FF-001 (§3.6.1) |
| 16 | `S3_ANONYMOUS_REJECTED` | `unauthenticated` | `AccessDenied` | Unsigned request (OD-S3-07) |
| 17 | `S3_SIGNATURE_MISMATCH` | `unauthenticated` | `SignatureDoesNotMatch` | Header or presigned signature mismatch |
| 18 | `S3_CHUNK_SIGNATURE_MISMATCH` | `payload_invalid` | `SignatureDoesNotMatch` | Streaming chunk or trailer signature mismatch |
| 19 | `S3_REQUEST_TIME_SKEWED` | `unauthenticated` | `RequestTimeTooSkewed` | `x-amz-date` outside the skew window (§3.6.3) |
| 20 | `S3_PRESIGNED_EXPIRED` | `unauthenticated` | `AccessDenied` | Presigned URL expired against `QualifiedNow.upper` (§3.6.3) |
| 21 | `S3_CONTENT_SHA256_MISMATCH` | `payload_invalid` | `XAmzContentSHA256Mismatch` | Signed payload hash mismatch |
| 22 | `S3_CONTENT_MD5_MISMATCH` | `payload_invalid` | `BadDigest` | `Content-MD5` mismatch |
| 23 | `S3_CHECKSUM_MISMATCH` | `payload_invalid` | `BadDigest` | `x-amz-checksum-*` mismatch (§3.11; `BadDigest` since 6 November 2026, was `InvalidRequest`) |
| 24 | `S3_INCOMPLETE_BODY` | `payload_invalid` | `IncompleteBody` | Fewer bytes than declared (§3.21) |
| 25 | `S3_BODY_PROGRESS_TIMEOUT` | `deadline_exceeded` | `RequestTimeout` | Head read or body progress deadline expired (§3.3) |
| 26 | `S3_ENDPOINT_SUSPENDED` | `permission_denied` | `AccessDenied` | Endpoint `Suspended` (§3.5 step 5) |
| 27 | `S3_HEADER_UNSUPPORTED` | `unsupported_feature` | `NotImplemented` | Header in the manifest's `fields.rejected[]` (§3.10) |
| 28 | `S3_OPERATION_UNSUPPORTED` | `unsupported_feature` | `NotImplemented` | Operation family not in the manifest (§3.8) |
| 29 | `S3_RDMA_WRONG_OPERATION` | `invalid_argument` | `InvalidRequest` | cuObject control header on an operation that is not accelerated (§3.20) |
| 30 | `S3_CUOBJECT_NOT_QUALIFIED` | `unsupported_feature` | `NotImplemented` | cuObject-selecting request before the manifest marks it qualified (OD-S3-29) |
| 31 | `S3_PREAUTH_BUDGET_EXHAUSTED` | - | - | **Retired** before first use (ordinal kept, never reused): pre-authentication budget exhaustion, including a full SigV4 queue and the signature-failure penalty (§3.3), raises SEAM-21 `ADM_PREAUTH_BUDGET` (kind `overloaded`, S3 `SlowDown`) |
| 32 | `S3_LIST_SCAN_BUDGET_EXHAUSTED` | `overloaded` | `SlowDown` | ListObjects v1 / ListObjectVersions hard scan budget exhausted before a visible entry (OD-S3-27) |
| 33 | `S3_PAYLOAD_MODE_NOT_IMPLEMENTED` | `unsupported_feature` | `NotImplemented` | A `STREAMING-*-TRAILER` payload mode before DEV-1 (§3.6.1, OD-S3-15) (0.2); since 6 November 2026 (§3.6.1, XO ruling) no longer raised for the trailer modes, only for trailer lines after the final chunk of a `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` body |
| 34 | `S3_PRESIGNED_NOT_IMPLEMENTED` | `unsupported_feature` | `NotImplemented` | Presigned query authentication before DEV-1 (§3.6.1, §9) (0.2) |
| 35 | `S3_AUTHORITY_HEADER_UNSIGNED` | `invalid_argument` | `InvalidRequest` | An `x-nv-stx-*` request header absent from `SignedHeaders`, refused at Authorization parse time before any credential or key lookup (INV-S3-25) (0.2) |
| 36 | `S3_CHUNK_FRAMING_INVALID` | `payload_invalid` | `InvalidRequest` | Malformed `aws-chunked` framing: an over-long chunk header, a bad chunk size or extension, a chunk-signature value that is not 64 lower-case hex, a missing CRLF, bytes after the final chunk, or a decoded total over the declared length (§3.9) (0.6) |
| 37 | `S3_PART_ORDER_INVALID` | `invalid_argument` | `InvalidPartOrder` | A `CompleteMultipartUpload` part list not strictly ascending by part number (§3.15) (pilot multipart, XO brief 6 November 2026) |
| 38 | `S3_PART_INVALID` | `invalid_argument` | `InvalidPart` | A completion names a part that is missing or whose ETag does not match (§3.15) (pilot multipart) |
| 39 | `S3_PART_TOO_SMALL` | `limit_exceeded` | `EntityTooSmall` | A non-final part under 5 MiB at completion (§3.15) (pilot multipart) |
| 40 | `S3_LOCATION_CONSTRAINT_INVALID` | `invalid_argument` | `InvalidLocationConstraint` | A CreateBucket `CreateBucketConfiguration` whose `LocationConstraint` is present and differs from the endpoint's `signing_region` (§3.8 row 2, OD-S3-06) (0.8) |
| 41 | `S3_POLICY_MALFORMED` | `invalid_argument` | `MalformedPolicy` | A PutBucketPolicy document outside the SEAM-14 §3.13 `nv-stx-bucket-policy/1` grammar, or empty or over its 20 KiB bound (WP-D0-17 PR-2) |
| 42 | `S3_COPY_SOURCE_RANGE_INVALID` | `invalid_argument` | `InvalidArgument` (400) | An UploadPartCopy `x-amz-copy-source-range` that is malformed, repeated, or outside the source object, as on AWS (#1066) |

Ordinals 37-39 are raised where the fact is known: 37 by CP-021's completion-document parser, 38 and 39 by the storage
completion that reads the parts. An unknown or foreign upload ID is the concealed not-found, rendered `NoSuchUpload`
by resource (§3.22), never a code of its own.

Ordinal 36 (0.6) carries no `s3` field: `payload_invalid`'s SEAM-20 §3.20 default is `InvalidRequest` 400. A
well-formed chunk signature that does not verify stays 18, and a body ending short of the decoded length stays 24.

**OD-MD-33 interim for PutObject (0.6) [PROPOSED].** Until OD-MD-33 closes and the object record stores them,
`normalize` refuses a PutObject carrying `x-amz-checksum-*`, `x-amz-sdk-checksum-algorithm`, `Cache-Control`,
`Content-Disposition`, `Content-Language`, `Expires`, or a `Content-Encoding` that still names a coding once
`aws-chunked` is removed, with ordinal 27 `S3_HEADER_UNSUPPORTED` (501 `NotImplemented`), never storing a
header it would then drop (INV-S3-22). `aws-chunked` alone is accepted. The same refusal covers the conditional
headers (`If-*`) and a `Range` other than one byte-range spec, which the 0.3 operation model cannot carry.
`x-amz-checksum-mode: ENABLED` on GetObject is accepted and returns no checksum, which is true while this interim
refuses every checksum on PutObject. The change that stores checksums makes every GET-serving member return them,
or refuse `x-amz-checksum-mode` with 501, before any member stores one (a required capability or a version floor
across a rolling upgrade), so a GET never silently omits a stored checksum (INV-S3-22).

**Other §3.10 headers in 0.6 [PROPOSED].** `normalize` also refuses, never ignores, the §3.10 headers this version
does not serve:
- on PutObject, with ordinal 27 (501):
  - `x-amz-server-side-encryption*` (§3.10, until FF-023);
  - `x-amz-grant-*`, and an `x-amz-acl` other than `private` (OD-S3-08; `private` is accepted);
  - the three Object Lock headers (§3.17) and `x-amz-tagging` (OD-S3-25), which the 0.3 operation model cannot carry;
  - `x-amz-website-redirect-location` and `x-amz-mfa` (`fields.rejected[]`);
  - `x-amz-expected-bucket-owner` and `x-amz-source-expected-bucket-owner`, until a later P5-3d slice compares them
    with the bucket owner (a mismatch is then 403). Since 0.7 the lb's `ReadPolicyState` answer carries
    `bucket_owner` (P5-3d-2), but nothing compares it with the header yet, so the headers stay 501;
- on PutObject, an `x-amz-storage-class` other than `STANDARD`, with ordinal 12 `S3_STORAGE_CLASS_INVALID`
  (`400 InvalidStorageClass`, §3.10);
- on GetObject, with ordinal 27 (501): `x-amz-server-side-encryption*` (SSE-C included), `x-amz-grant-*` and the two
  expected-owner headers, which §3.10 lists for any operation;
- on PutObject and GetObject, `x-amz-rdma-token` and `x-amz-rdma-reply` with ordinal 30 `S3_CUOBJECT_NOT_QUALIFIED`
  (501, §3.20 "Before qualification", INV-S3-33: never a silent HTTPS body);
- a signed `x-nv-stx-lock-token` on PutObject and a signed `x-nv-stx-processing-state` on GetObject with ordinal 27
  (501): the 0.3 model has no field to carry either to the kernel (§3.17, §3.19).

A PutObject carrying several refused headers gets one code by precedence, not by header order: cuObject (501
`S3_CUOBJECT_NOT_QUALIFIED`), then a named-header refusal (501 `S3_HEADER_UNSUPPORTED`: the OD-MD-33 interim, the
conditionals and the headers listed above), then a storage class other than `STANDARD` (400), then the
user-metadata checks, then (0.7) the length (`S3_MISSING_CONTENT_LENGTH`, `MissingContentLength`: no
`Content-Length`, or for `aws-chunked` no decoded length), then `Content-MD5` (`S3_DIGEST_MALFORMED`,
`InvalidDigest`), then `Content-Type` (`S3_HEADER_UNSUPPORTED`, 501, for a repeated or non-printable value). This is
CP-021's `put_args` order.

Each refusal is a CT-S3-49 DENY paired with the same request without the header.

Ordinals 33-35 (0.2) were ruled by the SEAM-20 owner on 2 November 2026. Each is non-retryable (`retry = no`,
`effect = none`). No existing code has exactly their meaning: 27 is a rejected header, not a payload-mode value; 15
means forms nv-stx never takes and renders 400. 35 is a malformed request refused before authentication, so it is
400-class (`InvalidRequest`), not 403: the refusal reveals nothing about any credential, bucket or object.

**The `s3` override column and the fragment (0.4).** `schemas/errors/s3.v1.toml` registers every row above (name,
ordinal, kind, retry, effect, message; ordinal 31 as `reserved`). This table's `s3` column is the source. The fragment
carries an `s3` field only where the column differs from the kind's SEAM-20 §3.20 default, so ordinals 9, 16, 20, 23,
26, 27, 28, 30, 32, 33 and 34 carry none. There is no copy anywhere else:
- SEAM-20's `errors-registry` generator reads the catalogue table above from this document. It accepts a fragment's
  `s3` only as a catalogue code of status 400-599 whose "SEAM-20 kind" column lists the code's kind.
- `ct_err_04_s3_overrides` compares every row's effective rendering (the fragment's `s3`, else the kind default) with
  this column, read from this document (SEAM-20 0.24).
- `nv_stx_errors::map::s3::to_s3` renders it. CP-021's `SigV4Error::s3_error` is checked against this same column by
  `ct_s3_02`, until C2's renderer replaces it with `to_s3`.

### 3.24 Protocol limits

| Limit | Value | Kind | Tag |
|---|---|---|---|
| Objects and logical folders per bucket/namespace | no application limit; admission of independent namespaces follows measured resource capacity | - | [ARCH] (MVP §8 L576; §22 L1624) |
| Object key | 1,024 bytes (UTF-8, after decoding) | protocol | [ARCH] (MVP §8 L580) |
| User metadata | 2,048 bytes | protocol | [ARCH] (MVP §7 L526) |
| Multipart parts | 10,000 | protocol | [ARCH] (MVP §8 L578) |
| Part size | 5,242,880 ..= 5,368,709,120 bytes (final part may be smaller) | protocol | [ARCH] (MVP §8 L578) |
| Maximum object | 50,000 GiB = 53,687,091,200,000 bytes (≈ 48.8 TiB) | protocol | [ARCH] (MVP §8 L578; CHECK §External Anchor Table L221) |
| Single PUT | 5 GiB = 5,368,709,120 bytes | protocol | [PROPOSED] (OD-S3-01); [ARCH] separate limit exists (MVP §8 L578) |
| CopyObject source | 5 GiB. Pilot: CopyObject gathers the source whole and refuses a source over 256 MiB with 501 (COPY_LIMIT), so the 5 GiB limit is not reachable yet | protocol | [PROPOSED] (OD-S3-20) |
| ListObjectsV2 / v1 / versions page | 1,000 entries | protocol | [ARCH] ListObjectsV2 (MVP §7 L520; CHECK §External Anchor Table L230); [PROPOSED] same bound for v1 and versions |
| ListParts / ListMultipartUploads page | 1,000 entries | protocol | [PROPOSED] |
| DeleteObjects | 1,000 keys | protocol | [ARCH] (MVP §7 L522; CHECK §External Anchor Table L231) |
| Tags per object | 10; key ≤ 128 chars; value ≤ 256 chars | protocol | [PROPOSED] (OD-S3-25) |
| Presigned expiry | 1 ..= 604,800 s | protocol | [PROPOSED] |
| Clock skew | ±900 s | protocol | [PROPOSED] |
| Continuation token lifetime | per SEAM-03 (proposed 24 h) | protocol | [PROPOSED] (OD-S3-30) |
| `continuation-token` parameter length | 4,096 characters | protocol | [PROPOSED] (§3.13) |
| Pre-auth budgets | §3.3 | transport/parser, not object limits | [ARCH] (MVP §7 L504) |
| Chunk size and wire-transfer window size | independent tunables; never coupled to multipart part size | internal | [ARCH] (MVP §18 L1231) |
| Vendor scanner restrictions, optional-package limits, worker address-space/array limits | never inherited as S3 object-size or object-count limits | - | [ARCH] (MKT §7 L265; CPD §7 L281; MKT §6 L224) |

All lengths and offsets use checked `u64` arithmetic; segment, chunk, database value and NVIDIA call
limits never become object limits; any request beyond a documented protocol limit gets a precise S3 error,
never truncation, overflow or partial success [ARCH] (MVP §8 L582-L584). Protocol limits, configurable
quotas, resource limits and tested capacities are published separately [ARCH] (MVP §8 L584).

```rust
// crates/nv-stx-s3/src/limits.rs
pub const MAX_KEY_BYTES: usize = 1024;                               // [ARCH] MVP §8 L580
pub const MAX_USER_METADATA_BYTES: usize = 2048;                     // [ARCH] MVP §7 L526
pub const MAX_PARTS: u16 = 10_000;                                   // [ARCH] MVP §8 L578
pub const MIN_PART_BYTES: u64 = 5 * 1024 * 1024;                     // [ARCH]
pub const MAX_PART_BYTES: u64 = 5 * 1024 * 1024 * 1024;              // [ARCH]
pub const MAX_OBJECT_BYTES: u64 = 50_000 * 1024 * 1024 * 1024;       // [ARCH] 53_687_091_200_000
pub const MAX_SINGLE_PUT_BYTES: u64 = 5 * 1024 * 1024 * 1024;        // [PROPOSED] OD-S3-01
pub const MAX_LIST_ENTRIES: u16 = 1000;                              // [ARCH] MVP §7 L520
pub const MAX_DELETE_OBJECTS: usize = 1000;                          // [ARCH] MVP §7 L522
pub const MAX_PRESIGN_EXPIRES_S: u32 = 604_800;                      // [PROPOSED]
pub const MAX_CLOCK_SKEW_S: u32 = 900;                               // [PROPOSED]
```

### 3.25 Compatibility manifest and `N/s3-capabilities`

[ARCH]: publish an operation-by-operation compatibility manifest and run client conformance tests
(MVP §7 L504); CP-021 publishes the S3 API and cuObject extension matrix plus endpoint/credential/TLS
configuration (COV §4 L121); `GET N/s3-capabilities` advertises supported operations/fields, protocol
limits, effective quotas and tested capacity separately (ADMIN §9.2 L277); the coverage manifest maps
feature IDs to S3 compatibility entries and tests (ADMIN §10 L374; COV §3 L73); unsupported features are
never advertised as operational (MVP §18 L1258).

Ownership [PROPOSED; OD-S3-18]: SEAM-07 owns the manifest format and versioning; SEAM-15/SEAM-22 contribute
TLS group pins (the architecture requires the exact TLS group/wire specification to be pinned in the
compatibility manifest [ARCH] (MVP §10 L722)); SEAM-17 publishes it through discovery; the console
distributes it with the CP-021 release. The manifest also carries the namespace `s3-capabilities` SDK
linkage for API-B08 [ARCH] (COV §2 L40) and the API-B20 transport-profile/actual-path diagnostics fields
[ARCH] (COV §2 L52). Profile and capability status is advertised explicitly in discovery, `nv-stxctl` and
APIs, and unknown or unsupported mandatory capabilities are rejected [ARCH] (CONF §1.2 L56).

Manifest entry schema (`schemas/s3/compatibility-manifest.v1.schema.json`) [PROPOSED]:

| Field | Type | Notes |
|---|---|---|
| `manifest_version` | semver string | Bumped per §5 |
| `api_version` | `"2006-03-01"` | S3 wire API |
| `adapter` | `{package: "cp-021-s3", version, digest}` | Implementation the manifest describes |
| `operations[]` | array | One per `S3OperationId` and per rejected family |
| `operations[].id` / `.name` | `u16` / string | §3.8; `id` in `0x0001`-`0x7FFF`, the S3 data range of SEAM-02 `OperationCode` (`0x8000`-`0xFFFF` reserved for SEAM-17 management operations) |
| `operations[].http` | `{method, selector}` | e.g. `{"PUT", "/{b}/{k}?partNumber&uploadId"}` |
| `operations[].status` | `supported \| partial \| handler-bound \| unsupported` | `unsupported` entries state the returned code |
| `operations[].stage` | `M1 \| M2 \| M3 \| FF-nnn` | Public stage |
| `operations[].fields` | `{supported[], accepted_no_effect[], rejected[{name, code}]}` | Header, query and XML element coverage |
| `operations[].limits` | map | Applicable §3.24 values |
| `operations[].routing_class` | `D \| M \| C` | §3.8 |
| `operations[].accelerated` | `none \| cuObject` + qualification state | §3.20; a `cuObject` entry lists the nv-stx codes it may return in `x-nv-stx-error-code`: `TR_REQUIRES_HTTPS` (part or range larger than one client registration) and `TR_PATH_UNAVAILABLE` |
| `operations[].hooks` | hook IDs | Cross-reference to SEAM-16 |
| `operations[].rights` | operation-to-rights entries | Windows/CP-018 rights needed (§3.8 authorization mapping; table owned by SEAM-14) |
| `operations[].reference` | `{aws_doc, cloudian_release?}` | Reference semantics pinned |
| `operations[].feature_ids` | e.g. `["API-B08"]` | COV register link |
| `operations[].tests` | `CT-S3-nn` and suite case IDs | Evidence link |
| `auth` | `{forms[], payload_modes[], checksum_algorithms[], max_presign_s, skew_s}` | §3.6 |
| `tls` | `{versions[], groups[], early_data: false, alpn[]}` | Group pins from KEY/KMS |
| `deviations[]` | `{id, description, affected_ops[]}` | Documented differences from AWS |

`GET N/s3-capabilities` body (`schemas/s3/s3-capabilities.v1.schema.json`) [PROPOSED]: authorized endpoint
aliases with addressing styles, signing region and state; manifest version and digest; auth/payload/checksum
modes; protocol limits; effective quotas (from SEAM-21) as a separate object; tested capacities as a separate
object; cuObject profile availability for this namespace; publication profile per bucket only on request.
Discovery never returns private TLS keys [ARCH] (COV §9 L222).

### 3.26 Readiness and the absence of CP-021

| Rule | Tag |
|---|---|
| The zero-plugin host is valid: management ready, S3 capability absent; the S3 listener may be absent without CP-021 | [ARCH] (COV §3 L77; ADMIN §1.1 L42) |
| When the S3 listener is present its wire errors stay protocol-correct; configured functions with missing dependencies are explicit `503 ServiceUnavailable`, never success, an empty bucket list or an empty object list | [ARCH] (ADMIN §1.1 L42) |
| HAProxy readiness uses a restricted management endpoint covering namespace/TLS configuration, service generation, required authority/dependencies and transport capacity; TCP accept is insufficient; fail closed when authority is invalid | [ARCH] (MVP §12 L858) |
| S3 readiness of a member additionally requires: CP-021 admitted; SEAM-06 `TrustedTime::now()` returns `Ok(QualifiedNow)` (§3.6.3); endpoint certificates loaded for its assignments; CP-019 adapter reachable | [PROPOSED] |
| Management stays ready while S3 is unavailable until its qualified providers exist; no hidden or dummy provider | [ARCH] (MVP §18 L1354) |

### 3.27 Sequences

Standard client PUT, relayed (HTTPS) [ARCH flow (MVP §9 L592-L597; §12 L947, L954)]:

```mermaid
sequenceDiagram
  participant C as S3 client
  participant H as HAProxy (tcp)
  participant L as nv-stx-lb (CP-021)
  participant K as LB-side kernel admission (in process: RequestContext, CP-018, gates)
  participant W as execution worker (nv-stx-storage kernel + IO engine)
  C->>H: TCP + TLS ClientHello (SNI)
  H->>L: forward unchanged
  L->>L: handshake (no 0-RTT), endpoint by SNI
  C->>L: PUT /b/k (SigV4, Expect: 100-continue)
  L->>L: pre-auth budgets, parse, resolve endpoint, verify SigV4
  L->>K: NormalizedOperation(PutObject) admit
  K-->>L: RequestContext, put.admit passed, worker chosen (CP-013), credits (SEAM-08 §3.11-§3.12)
  L->>W: Dispatch(PutObject, context, capability, credit) (SEAM-08)
  W->>W: W1 reserve (SEAM-05): quota/staging via CP-019 txn (SEAM-21 §3.7), CommitId + generation, pin WriteContext
  W-->>L: Accepted(exec, staging windows)
  L-->>C: 100 Continue
  loop bounded windows
    C->>L: body bytes
    L->>L: chunk signature, MD5, checksums
    L->>W: relay window (SEAM-09 RDMA or local IPC)
  end
  L->>L: trailer verified, FinalValidation
  L->>W: final-validation permit (SEAM-08)
  W->>W: durable records, receipts, guarded publish via CP-019 (SEAM-05 W4-W6)
  W-->>L: Completed(Committed{etag, version_id}) -> OperationOutcome::ObjectWritten
  L-->>C: 200 OK, ETag, x-amz-version-id, x-amz-request-id (rq_ text of the RequestId)
```

A W1 failure (for example `ADM_QUOTA_EXCEEDED`) returns from `Dispatch` before `Accepted`; nv-stx-lb renders
it (`403 QuotaExceeded`) without sending `100 Continue` or reading the body (§3.2 step 7).

cuObject GET [ARCH flow (MVP §12 L923, L926-L928; MKT §12 L610)]:

```mermaid
sequenceDiagram
  participant G as cuObject client
  participant L as nv-stx-lb (CP-021)
  participant K as LB-side kernel admission (in process)
  participant W as execution worker (nv-stx-storage, CP-015)
  G->>L: GET /b/k + cuObject control header(s), mapping per OD-S3-24 (HTTPS control via HAProxy)
  L->>L: SigV4, endpoint binding
  L->>K: NormalizedOperation(GetObject, BodyPlan::CuObject)
  K-->>L: pinned version, scoped capability, worker
  L->>W: dispatch with capability and descriptor reference (SEAM-08)
  W->>W: get.admit gates, range inside descriptor, release state
  W-->>G: RDMA writes into registered client memory (SEAM-09)
  W-->>L: all transfers complete
  L-->>G: HTTP completion response
```

Multipart across members [ARCH (MVP §12 L830; §18 test 13 L1309)]:

```mermaid
sequenceDiagram
  participant C as S3 client
  participant L1 as nv-stx-lb member 1
  participant L2 as nv-stx-lb member 2
  participant W as nv-stx-storage worker (selected per request, SEAM-08 Dispatch)
  participant M as metadata authority (CP-019)
  C->>L1: POST ?uploads
  L1->>W: Dispatch(Metadata: CreateMultipartUpload)
  W->>M: create upload record (CP-019 transaction)
  W-->>L1: UploadCreated
  L1-->>C: UploadId
  C->>L2: PUT ?partNumber=1&uploadId (new TCP connection)
  L2->>W: Dispatch(Part{upload_id, 1}) (W1 for the part)
  W->>M: lookup upload in this namespace/bucket, stage and record part 1
  W-->>L2: PartStaged
  L2-->>C: ETag part 1
  C->>L1: PUT ?partNumber=2&uploadId
  L1->>W: Dispatch(Part{upload_id, 2}) (worker chosen independently)
  W->>M: stage and record part 2
  W-->>L1: PartStaged
  L1-->>C: ETag part 2
  C->>L2: POST ?uploadId (Complete, ordered list)
  L2->>W: Dispatch(Complete{upload_id})
  W->>M: validate parts, ordered candidate, guarded publish
  W-->>L2: Completed(Committed)
  L2-->>C: 200 Complete result
```

nv-stx-lb's CP-019 adapter is limited to SEAM-03 §3.16's closed set (`ResolveRead`, `PageWindow`,
`SubscribeInvalidations`, `LookupCredential`, `ReadPolicyState`, `LookupLimits`, `ReadTimeState` and the
write-only `AppendMeterCheckpoint`; SEAM-03 INV-MD-34). The LB writes nothing to the metadata authority except
`AppendMeterCheckpoint` (SEAM-03 OD-MD-22, INV-MD-61); object, upload, lock and quota mutations never go through
the adapter, and multipart steps run through `Dispatch` to a storage metadata or commit path (SEAM-08 §3.15;
SEAM-05 INV-IO-43) [PROPOSED].

ListObjectsV2 with continuation [ARCH (MVP §7 L520; §12 L965; §13 L993)]:

```mermaid
sequenceDiagram
  participant C as S3 client
  participant L as nv-stx-lb (CP-021)
  participant M as nv-stx-storage metadata path (CP-019 broker) via SEAM-08 Dispatch(Metadata)
  C->>L: GET /b?list-type=2&prefix=p/&delimiter=/
  L->>M: Dispatch(Metadata ListObjectsV2): scoped ordered scan (≤ 1,000 visible, scan budget)
  M-->>L: entries, common prefixes, sealed token T (CP-019 seals; LB never holds the key)
  L-->>C: page + NextContinuationToken = T
  C->>L: GET ...&continuation-token=T
  L->>M: opaque token T + current query, principal, namespace, bucket
  M->>M: open T (SEAM-02 envelope, SEAM-03 payload): scope, principal, fingerprint, expiry
  M->>M: resume after position under current authorization
  M-->>L: next page
  L-->>C: page (IsTruncated=false)
```

## 4 Invariants

| ID | Invariant | Tag |
|---|---|---|
| INV-S3-01 | The namespace of every request is derived only from the endpoint binding selected by SNI/authority and confirmed by the authenticated credential; no header, query parameter, PROXY data, path component or routing hint can change it | [ARCH] (MVP §6 L448; §4 L333; §12 L874) |
| INV-S3-02 | SigV4 is verified over the original method, host, path, query and signed headers; `host` is signed; keys are never normalized and the signed host is never rewritten | [ARCH] (MVP §12 L874; §6 L448) |
| INV-S3-03 | Credential namespace, endpoint namespace and the serving member's namespace assignment must all agree, else `403` without detail | [ARCH] (MVP §6 L448) |
| INV-S3-04 | TLS 0-RTT is refused on every S3 endpoint; no hook, audit-bearing work or mutation runs before the handshake completes | [ARCH] (MVP §12 L868; §18 test 9 L1305) |
| INV-S3-05 | SNI and HTTP authority are validated on every request, including multiplexed ones; there is no connection-local mutable default namespace | [ARCH] (MVP §12 L866) |
| INV-S3-06 | No TLS resumption or connection coalescing crosses namespaces | [ARCH] (MVP §12 L866) |
| INV-S3-07 | Pre-authentication connection, handshake, signature and parser queues are bounded in aggregate and per source, and never keyed by an unauthenticated tenant header | [ARCH] (MVP §7 L504) |
| INV-S3-08 | XML DTDs and external entities are rejected; parser depth, element count and allocation are bounded | [ARCH] (MVP §7 L504) |
| INV-S3-09 | No pre-auth, envelope or idle/progress limit rejects a supported object stream within the protocol limits | [ARCH] (MVP §7 L504; §18 test 33 L1340) |
| INV-S3-10 | Object keys round-trip byte-exactly (case, Unicode form, repeated and trailing slashes) and are ≤ 1,024 bytes | [ARCH] (MVP §7 L528; §8 L580) |
| INV-S3-11 | A request beyond a protocol limit gets a precise S3 error; no truncation, overflow or partial success; lengths use checked `u64` | [ARCH] (MVP §8 L582-L584) |
| INV-S3-12 | ListObjectsV2 pages hold ≤ 1,000 entries in key byte order; continuation tokens are authenticated, opaque, fingerprinted and bound to namespace, bucket and principal | [ARCH] (MVP §7 L520; §13 L993) |
| INV-S3-13 | Continuation tokens, upload IDs, lock tokens and version IDs from one namespace are never accepted in another | [ARCH] (MVP §6 L450) |
| INV-S3-14 | ListBuckets, LIST output, markers, tokens, counts and error bodies reveal nothing about buckets, keys or versions the caller may not see, nor anything about another namespace | [ARCH] (MVP §6 L450; §13 L993; §18 test 2 L1298) |
| INV-S3-15 | DeleteObjects handles ≤ 1,000 keys, reports per key, checks authorization and retention per object, is not atomic and needs no job binding | [ARCH] (MVP §7 L522) |
| INV-S3-16 | COPY and UploadPartCopy resolve source and destination inside the selected namespace, authorize source read and destination write separately, and pass destination PUT gates | [ARCH] (MVP §6 L450; §7 L528; MKT §6 L210) |
| INV-S3-17 | The S3 ETag is never a deduplication or internal chunk digest; ETag, S3 checksums and internal digests are separate fields | [ARCH] (MVP §7 L528) |
| INV-S3-18 | S3 success is sent only after the declared durable publication profile completes; cuObject success only after every authorized transfer completes (and publication for PUT) | [ARCH] (MVP §9 L597; §12 L926) |
| INV-S3-19 | After the first response byte, the response never switches or splices object versions; failure terminates the response | [ARCH] (MVP §12 L971) |
| INV-S3-20 | A relayed upload's final-validation permit is issued only after framing, length, every chunk signature, checksums and trailers validate | [ARCH] (MVP §12 L954) |
| INV-S3-21 | A direct cuObject upload is validated completely by the execution worker; an empty HTTP control body is never treated as payload proof | [ARCH] (MVP §12 L954) |
| INV-S3-22 | A missing capability, provider or handler yields an explicit `501`/`503`, never fake success and never an empty list substituted for unavailable authority | [ARCH] (MVP §20 L1420; ADMIN §1.1 L42; MVP §7 L530) |
| INV-S3-23 | Object Lock fields outside the verified reference baseline are rejected explicitly | [ARCH] (MVP §7 L556) |
| INV-S3-24 | A lock-enabled bucket keeps versioning enabled; suspension or disabling Object Lock is rejected | [ARCH] (MVP §7 L548) |
| INV-S3-25 | The writer-lock token header is honoured only when signed; a mutation conflicting with another session's lock is rejected with the documented retryable response even if the client lacks the extension. Since 0.2, the same holds for every `x-nv-stx-*` request header: one absent from `SignedHeaders` refuses the whole request with `S3_AUTHORITY_HEADER_UNSIGNED` (`400 InvalidRequest`, §3.23 ordinal 35) at Authorization parse time, before any credential or key lookup, and is never ignored or honoured | [ARCH] (MVP §7 L564), lock token; [PROPOSED] (0.2), every other `x-nv-stx-*` header |
| INV-S3-26 | Governance bypass requires both `s3:BypassGovernanceRetention` permission and the literal header `true` | [ARCH] (MVP §7 L544) |
| INV-S3-27 | No multipart, lock, quota or publication state is held only in an nv-stx-lb member | [ARCH] (MVP §12 L852, L830) |
| INV-S3-28 | No sticky sessions, no redirects to owners, no rewriting of presigned URLs | [ARCH] (MVP §12 L830, L930) |
| INV-S3-29 | Tenant or plugin code cannot register S3 routes or listeners, override S3 methods, substitute CP-021's authentication verdict, or grant permission through a `Continue` result | [ARCH] (FPC §3 L48; CPD §4 L161; MVP §20 L1492) |
| INV-S3-30 | A management or OIDC token is never an S3 credential; CP-021 never issues management sessions or roles | [ARCH] (ADMIN §3.1 L128; MKT §9 L434) |
| INV-S3-31 | The raw (no-transform) S3 path makes no payload KMS call, no console/marketplace/Internet call and no hardware attestation per operation | [ARCH] (MVP §3 L278; FUTURE-FEATURES §FF-023 L194; MKT §13 L628; DIST §4 L123) |
| INV-S3-32 | Public version IDs are resolved to internal generations before capabilities are created and are never used alone as cache or read-pin keys | [ARCH] (MVP §9 L613; §12 L882) |
| INV-S3-33 | When mandatory accelerated or confidential transport is unavailable the request is rejected or queued, never silently downgraded | [ARCH] (MKT §9 L414; MVP §12 L958) |
| INV-S3-34 | Ordinary GET returns the accepted logical bytes; derived output is separately addressed with its own validators; unsupported range/transform combinations are rejected | [ARCH] (MVP §9 L607; MKT §8 L273) |
| INV-S3-35 | Quarantined versions are not silently omitted from LIST and never read successfully before release | [ARCH] (MKT §7 L259-L261) |
| INV-S3-36 | User metadata stays ≤ 2 KiB with copy-to-replace semantics | [ARCH] (MVP §7 L526) |
| INV-S3-37 | cuObject call/registration/SG limits and record/AEAD limits never become object or part size limits | [ARCH] (MVP §8 L582; MKT §12 L614; NVI §2 L97; CONF §5.2 L198) |
| INV-S3-38 | A routing-cache hit never replaces authorization or head resolution, and a cache miss never produces `NoSuchKey` | [ARCH] (MVP §12 L882) |
| INV-S3-39 | Responses, headers and logs never contain secrets, signing keys, RDMA tokens, internal generation IDs (other than as the opaque SEAM-02 encoding inside a `Versioned` `PublicVersionId`), node names or chunk locations, except the one-time issuance body of CreateTenantPrincipal: its new secret appears only in that owner-authorised 2xx body, with `Cache-Control: no-store`, and never in headers, errors, logs, audit rows, traces or the mirror row | [PROPOSED]; [ARCH] log redaction of secrets, key material and raw RDMA/lock capabilities (MVP §16 L1089) and no hints in public responses (MVP §12 L882) |
| INV-S3-40 | Every response, including errors and `304`, carries `x-amz-request-id` = the canonical SEAM-02 `rq_` text of the request's `RequestId`, whose 16 bytes are the TEL root trace ID; no other spelling (for example hex) is emitted | [PROPOSED] |
| INV-S3-41 | PROXY-protocol metadata is accepted only on listeners configured for approved frontends and is never namespace or authentication authority; HTTP forwarded headers are never authority | [ARCH] (MVP §12 L828, L874); [PROPOSED] its use for pre-auth source budgets (§3.3) |
| INV-S3-42 | One protocol implementation and one set of checks serve direct endpoints, load-balanced, HTTPS, local IPC and accelerated requests | [ARCH] (MKT §6 L192; MVP §4 L288; COV §3 L91) |
| INV-S3-43 | `S3OperationId` numeric values and manifest operation IDs are append-only and lie in `0x0001`-`0x7FFF`, the S3 data range of SEAM-02 `OperationCode`; `0x0000` is never used and `0x8000`-`0xFFFF` stays reserved for SEAM-17 management operations | [PROPOSED] |
| INV-S3-44 | A baseline nv-stx-lb never terminates TLS for an endpoint whose security profile it does not implement (confidential namespaces) | [ARCH] (CONF §1.2 L50-L56; §15.1 L615) |
| INV-S3-45 | Moving LB/storage roles between approved DPUs or between local IPC and remote RDMA does not change S3 behaviour | [ARCH] (MVP §3 L218; §12 L938) |
| INV-S3-46 | CP-021 contains no commit protocol; publication, fencing and freshness checks happen only in the kernel path, so later freshness extensions cannot bypass atomic publication | [ARCH] (MVP §4 L341; MKT §3 L114) |
| INV-S3-47 | The S3 contract (operations, wire formats, errors, limits) is identical on Arm64 and x86_64 builds of the same release | [ARCH] (CONF §7 L316) |
| INV-S3-48 | No management route is a second object API: object bodies are read and written only through S3 or the qualified accelerated protocol, and management bucket operations use the same canonical bucket authority, quota and retention checks | [ARCH] (ADMIN §1 L15; §9 L265; §9.1 L271; COV §6 L157) |
| INV-S3-49 | Unselected optional services and disabled bucket packages add no invocation, callback or per-request lookup to ordinary S3 requests | [ARCH] (MVP §20 L1552; FPC §2 L42; MKT §12 L600) |
| INV-S3-50 | Loss or congestion of the best-effort 30 Hz telemetry channel never makes S3 unavailable and never starves S3 work | [ARCH] (MVP §16 L1173, L1193) |
| INV-S3-51 | No S3 request waits for an Internet, marketplace, console or external billing call | [ARCH] (MKT §13 L628; MVP §15 L1067; ADMIN §7 L239; DIST §4 L123) |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Seam version | `SEAM_VERSION` in `nv-stx-s3` and `cp-021-s3` equals this document's version; bumps follow §13 | [PROPOSED] |
| S3 wire API | Fixed at `2006-03-01`; compatibility grows by adding manifest entries, never by changing a supported entry's semantics | [PROPOSED] |
| Compatibility manifest | semver: major = removal or semantic change of a supported entry; minor = new supported entry/field; patch = documentation, test links | [PROPOSED] |
| `NormalizedOperation` | `schema_version` u16; new optional fields use new tags; a new required capability is expressed in `required_capabilities`; an older kernel rejects unknown required capabilities or profiles and never strips fields or selects a weaker implementation; tag 14 `deadline` is process-local and reserved/not encoded in `normalized-operation.v1.schema.json` (SEAM-20 OD-ERR-07 decided (a)) | [ARCH] (MVP §4 L333); [PROPOSED] mechanism |
| `S3OperationId` | Append-only `u16`; unknown ID at the kernel -> `501 NotImplemented` | [PROPOSED] |
| Continuation token | SEAM-02 `envelope_version` and SEAM-03 payload version; during a rolling upgrade every CP-019 adapter accepts tokens of the previous and current versions; a member that cannot open a token returns `400 InvalidArgument` and the client restarts the listing | [PROPOSED]; [ARCH] rolling upgrades in M3 (MVP §21 L1573) |
| Token sealing keys | Key generation in the SEAM-02 envelope; previous generation honoured for one token lifetime; custody per OD-S3-09 | [PROPOSED] |
| nv-stx extension headers | Prefix `x-nv-stx-`; names frozen at M0 (OD-S3-02); a later semantic change gets a new header name | [PROPOSED] |
| CP-021 replacement | Another admitted product provider may replace CP-021 only behind the same `NormalizedOperation`/`OperationOutcome` contract and manifest; operators own compatibility under the warning-only plugin policy | [ARCH] replaceable (MVP §7 L504; §23 L1690) |
| Profile identity | A baseline deployment accepts only implemented profiles; a confidential profile fails clearly until its gates pass | [ARCH] (MVP §4 L333) |
| Confidential next phase | Confidential policy, endpoint proof, freshness and C0-C8 evidence are stage-bound extensions to this S3 contract, registered in API-COVERAGE, not new baseline M1 requirements; the same S3 engine and formats are used, S3 parsing and request semantics stay shared while `EndpointIdentity` supplies owner-approved protected endpoint identities, and no confidential-runtime gate is added to a baseline release | [ARCH] (CONF preamble L11; MVP §4 L328; MVP §21 L1576; CONF §1 L21; CONF §1.3 L74) |
| PDK and development mode | Package/install, tenant/bucket and S3 operations keep their canonical production schemas when driven by the PDK; development mode is not a second permissive S3 implementation | [ARCH] (PDE §4 L78; PDE §3 L64) |
| Mixed versions in the 1+N group | Members of different versions may serve the same namespace; behaviour visible to clients is that of the lower manifest version until all members are upgraded | [PROPOSED] |

## 6 Failure semantics

Errors are carried as SEAM-20 errors inside the kernel and mapped to §3.23 codes by CP-021 [PROPOSED].

| Failure | S3 result | Retry guidance | Tag |
|---|---|---|---|
| Pre-auth budget exhausted | TCP refuse, or `503 SlowDown` with `Retry-After` | Client backoff | [ARCH] budgets (MVP §7 L504) |
| Post-auth overload, worker declines after one alternate candidate | `503 SlowDown` | Retryable; never consume all memory | [ARCH] (MVP §12 L896; §18 L1237) |
| Metadata quorum loss | Mutations `503 ServiceUnavailable`; reads needing fresh authorization/namespace state also `503` unless a lease policy establishes validity | Retryable | [ARCH] (MVP §6 L500) |
| Expired key lease, lost namespace authority | `503 ServiceUnavailable`; never fall back to raw or stale authority | Retryable after recovery | [ARCH] (MVP §12 L969) |
| Placement-hint or estimator failure | No client-visible error; ordinary authorized serving with fallback routing | - | [ARCH] (MVP §12 L969) |
| Stale location | Refresh and bounded alternate source for the same pinned version; not `NoSuchKey` | - | [ARCH] (MVP §12 L969) |
| Failure after response bytes started | Terminate the response (connection close / stream reset) | Client retries the request | [ARCH] (MVP §12 L971) |
| LB member dies mid-request | Connection lost; another member serves the client's retry using committed upload/operation identities | Retry; permits, TLS state and registrations are not inherited | [ARCH] (MVP §12 L854) |
| Ambiguous commit (permit delivered, outcome unknown) | Kernel reconciles the same commit ID; client retry of PUT/Complete resolves to the committed version or a fresh attempt, never a duplicate publication | Retry is safe | [ARCH] (MVP §12 L954, L971; §9 L597) |
| Invalid body, bad trailer, lost permit | `400`/`403` per §3.23; staging abandoned, nothing published | Client retries whole PUT/part | [ARCH] (MVP §12 L952-L954; §18 test 12 L1308) |
| Writer lock held by another session | `409 OperationAborted` (OD-S3-03) | Retry after `Retry-After` | [ARCH] retryable conflict (MVP §7 L564) |
| Stale or fenced writer token (`LK_FENCED`) | `409 OperationAborted` with `x-nv-stx-error-code: LK_FENCED` | Not retryable with the same token | [ARCH] staging cannot publish after ownership is lost (MVP §7 L568); [PROPOSED] mapping (SEAM-20 §3.20) |
| Required processing handler missing/unavailable | `501` / `503`, never success | - | [ARCH] (MVP §7 L530) |
| Required accelerated path unavailable | `503 ServiceUnavailable` + `x-nv-stx-error-code: TR_PATH_UNAVAILABLE`; no silent HTTPS fallback | Client may choose HTTPS explicitly | [ARCH] (MVP §12 L958) |
| Trusted time unavailable (`TrustedTime::now()` returns `Err(TimeUnavailable)`) | Member not S3-ready; new requests `503 ServiceUnavailable` (kind `freshness_unavailable`) | Retry elsewhere | [PROPOSED] (OD-S3-23; SEAM-06 §3.15.3) |
| Audit reserve full | Audited mutations `503 ServiceUnavailable`; permitted reads continue | Retryable | [ARCH] behaviour must be defined (MVP §16 L1195); [PROPOSED] mapping (OD-S3-16) |
| External billing outage | No effect on S3 | - | [ARCH] (MVP §15 L1067; ADMIN §7 L239) |
| Console disconnection | No effect on admitted S3 work | - | [ARCH] (DIST §4 L123) |
| Device admission or service authorization expires | Member drains, fences DMA, reports not ready; new connections go elsewhere | Client reconnects | [ARCH] (MVP §3 L278) |
| DeleteObjects partial failure | `200` with per-key `Error` entries | Retry failed keys | [ARCH] (MVP §7 L522) |
| Crash between persistence and publication vs after commit before response | First: nothing visible, staging reclaimed; second: version visible, client retry reconciles | Both verified with real S3 | [ARCH] (PDE §6 L131; MVP §9 L601) |

Deadlines [PROPOSED]: Every `NormalizedOperation` carries a monotonic `Deadline` set when the request head
completes, plus the per-operation budget from SEAM-20 §3.13 (configured in SEAM-19); body-bearing operations
extend it with progress. It crosses processes only as SEAM-08 `budget_ms`. The wall-clock request head time is
kept only as a log field. (SEAM-20 OD-ERR-07 decided (a); SEAM-08 INV-RPC-27; SEAM-20 INV-ERR-19.) SEAM-20
defines propagation and cancellation. Cancellation never frees buffers still reachable by DMA [ARCH]
(MVP §12 L928; MKT §12 L612).

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Namespace authority comes only from the endpoint registry and authenticated credential (INV-S3-01, -03) | [ARCH] (MVP §6 L448) |
| Two namespaces may hold the same bucket and key names with different bytes and permissions without collision or discovery | [ARCH] (MVP §6 L411, L446) |
| Application object/response/authentication cache entries (including signing-key grants, token keys, placement summaries) are namespace-keyed and never satisfy another namespace | [ARCH] (MVP §6 L440) |
| TLS keys, sessions, tickets and relay buffers are namespace-private; certificate coverage is not authorization | [ARCH] (MVP §12 L866; §22 L1630) |
| No native cross-namespace COPY, clone, alias, mount or shared bucket | [ARCH] (MVP §6 L450; CONF §15.3 L633) |
| CORS (future) never substitutes for identity or namespace authorization | [ARCH] (COV §6 L180; FUTURE-FEATURES §FF-018 L164) |
| Public access controls (future) cannot bypass namespace isolation or Windows access enforcement | [ARCH] (COV §6 L184) |
| Security findings from an inspection gateway may add a denial but never supply grants; a proxy's workload context never replaces SigV4 | [ARCH] (MVP §12 L876; NVI §5 L152) |
| Untrusted content-type or tags cannot exempt an object from a required gate | [ARCH] (MKT §9 L384) |
| Generic bucket APIs never return RDMA memory maps or rkeys | [ARCH] (MKT §9 L414) |
| Knowing a chunk address, holding an old cuObject token or reaching a storage node directly cannot bypass readiness, release or authorization guards | [ARCH] (MKT §6 L247) |
| Administrative rights are not object-data rights | [ARCH] (ADMIN §2 L87) |
| Logs: request ID, operation, outcome, namespace IDs; object names only under namespace privacy policy; never secrets, signatures, signing keys, RDMA tokens or lock tokens | [ARCH] (MVP §16 L1089); [PROPOSED] specifics |
| Signature-failure responses do not distinguish "unknown key" from "wrong signature" beyond the standard S3 codes, and per-source penalties prevent key probing | [PROPOSED] |
| Confidential (next phase): same S3 engine; protected LB terminates TLS, validates the original request and authorizes inside confidential execution; baseline LB never receives confidential keys; no automatic downgrade or post-cutover rollback into an ordinary namespace; a trust-class change needs a new namespace identity, never native cross-namespace COPY | [ARCH] (CONF §1 L21; §5.1 L177; §5.2 L191; §1.2 L50; §14 C6 L589; §15.3 L633) |
| TLS on the control request does not encrypt cuObject RDMA payload; fabric policy (SEAM-09) governs it | [ARCH] (CONF §6 L294; MKT §12 L616) |
| Configuration resolvers (console forms, option providers) cannot choose a tenant/namespace, read object contents or invoke S3 data processing | [ARCH] (PCFG §5 L101) |
| Internal XFS segment files are never exposed through S3 or any file protocol | [ARCH] (FUTURE-FEATURES §FF-009 L108) |
| Endpoint discovery returns only authorized endpoints and profile coverage, never private TLS keys; standard S3 wire behaviour is unchanged after verified TLS setup | [ARCH] (COV §9 L222) |
| Standard S3 SDK compatibility in the confidential profile comes from customer-controlled certificate/trust policy or a verification gateway/SDK extension; DNS and certificate issuance must not let an excluded provider substitute an endpoint, and `EndpointIdentity` prevents provider-controlled certificate substitution | [ARCH] (CONF §5.5 L235; CONF §1.3 L69) |
| Confidential next phase on the wire: range reads use independently authenticated records/chunking, never unauthenticated partial decryption; unqualified plaintext RDMA is prohibited for NVIDIA S3 extensions; strict readers need current witness-authorized read/fencing state or a proven lease before serving GET, LIST or authorization decisions (an old signed receipt is not currency); confidential adapters reuse this seam's S3, lock and transport-lifetime code | [ARCH] (CONF §5.2 L198; §11 L392; §12 L424; §8 L332; §14 C4 L569; §14 C1 L535) |
| Protocol and credential adapters only parse bounded requests and produce canonical request/principal evidence; namespace/service authority validates endpoint, credential scope, expiry and the admitted verifier before deriving the trusted context | [ARCH] (MKT §9 L423) |

What must never cross this seam outward: other namespaces' names, counts or metadata; internal generation
IDs (other than the opaque SEAM-02 encoding inside a `Versioned` `PublicVersionId`, §3.12); chunk/segment handles; node or rack identities; key material; raw RDMA descriptors. What must never
cross inward as authority: tenant/namespace headers, forwarded host fields, PROXY data, route hints, plugin
verdicts [ARCH] (MVP §6 L448; §12 L874, L882; MVP §20 L1492).

## 8 Performance and resource budgets

Numbers below are proposed engineering acceptance criteria, not achieved benchmarks [ARCH framing]
(MVP §1 L50).

| Item | Value | Tag |
|---|---|---|
| Indexed LIST page of 1,000 results | provisional p99 < 100 ms on the NVMe metadata profile at declared concurrency; cold-cache and restricted-ACL cases reported separately | [ARCH] (MVP §18 L1264) |
| Large result sets | Multiple pages; time proportional to output | [ARCH] (MVP §18 L1264) |
| Per-request external calls | None to Internet, console, marketplace, attestation or KMS on the raw path | [ARCH] (MVP §3 L278; MKT §13 L628) |
| No enabled bucket binding | Cached empty plan; no worker RPC, body copy or marketplace lookup | [ARCH] (MKT §12 L600) |
| HEAD/LIST hooks | Bounded; no per-object scripts in million-object listings | [ARCH] (MVP §20 L1507) |
| Config schema processing | Outside the S3/RDMA data path | [ARCH] (MVP §15 L1061; §18 L1348) |
| SigV4 cost | One `kSigning` derivation per (access key, date, region) per member, cached; per request one SHA-256 of the canonical request and one HMAC; payload SHA-256 only for signed payloads | [PROPOSED] |
| Body hashing | MD5 (ETag) is sequential per object/part; plus optional checksum; both on Arm cores at the validating party; measure cycles/byte on BF3 in M0 and add them to the nv-stx-lb TLS/relay CPU budget in the SEAM-19 resource presets and the SEAM-21 admission credits; risk for direct cuObject PUT throughput. nv-stx-lb ETag hashing (MD5, md-5 0.11.0): 2.22 ns per byte ingested on the BF3 A78AE (one core-second per 451 MB), sequential per object or part, so one PUT or UploadPart stream that the lb hashes is bounded at about 450 MB/s on BF3. The aggregate MD5 cost is 2.22 core-seconds per GB of PUT body, on top of TLS and relay (m0-crypto-bench-1, #982). The BF4 figure is release-gate, NOT_AVAILABLE (D8). | [PROPOSED] (OD-S3-20) |
| Continuation token seal/open | One AES-256-GCM seal or open over ≤ 2,048 bytes per page, in the CP-019 adapter, not in nv-stx-lb | [PROPOSED] |
| Pre-auth budgets | §3.3 defaults; flood must not starve an authorized workload or quorum/audit/key reserves | [ARCH] (MVP §18 test 33 L1340) |
| Separate reporting | HTTPS vs direct cuObject results; upload-relay bytes vs replica/EC bytes | [ARCH] (MVP §16 L1103) |
| LB metrics | TLS handshake/resumption rate and CPU, relay-buffer pressure, route-decision latency, transport fallback, admission refusal (bounded labels, no per-object series) | [ARCH] (MVP §16 L1099) |
| Single-connection ceiling | One TLS connection stays on one member; aggregate throughput needs many connections; measure both | [ARCH] (MVP §12 L832; §18 test 14 L1310) |
| Plugin impact | The existing S3/RDMA fast path is preserved only when plugins are disabled, metadata-only or asynchronous; full-object synchronous scanning or transformation is reported as an added cost, never hidden | [ARCH] (MKT §1 L52) |
| Telemetry | Best-effort 30 Hz channel congestion degrades shards explicitly and never starves S3 (INV-S3-50) | [ARCH] (MVP §16 L1173, L1193) |
| Correctness floor | At every performance level: no acknowledged data loss within the fault model, no unauthorized byte/name/metadata disclosure, no stale-buffer DMA, no visible partial object | [ARCH] (MVP §18 L1266) |
| Qualification matrix | Clients: standard SDKs/CLI, qualified cuObject client, qualified NIXL engine, Rubin client when available; sizes: empty, 4 KiB, 64 KiB, 1 MiB, 16 MiB, 64 MiB, multi-GiB, multipart boundaries, protocol maximum; requests: GET/PUT, range, conditional, multipart, copy, delete, LIST/prefix/delimiter, indexed search; ten-million-object LIST/search | [ARCH] (MVP §18 L1244-L1247; §22 L1602; CONF §13.4 L511) |

## 9 Stage applicability

Stage definitions per MVP §21 (L1554-L1585) and PDE §7 (L139-L155). "fsp01" is the single development
BlueField-3 B3220 (16 x A78AE, 32 GB, DOCA 3.5.0098, Ubuntu 24.04.4 since 1 November 2026 (operator decision D26),
host-exported NVMe-oF XFS, p0/p1 cabled
back to back, no switch, no time sync after reboot). Results on fsp01 are development evidence only; its
data disk does not meet MVP §1 constraint 3 (L48) and must be labelled so. Plugin and provider integration
runs the actual core on a dedicated physical card through the published S3/management/plugin paths;
offline unit work is supplementary [ARCH] (MVP §23 L1720; PDE §7 L141).

| Stage | Frozen / built / qualified for this seam | Provable on fsp01 | Needs more hardware |
|---|---|---|---|
| **M0** | Freeze: `NormalizedOperation` schema v1, `S3OperationId` table, S3 error catalogue and its SEAM-20 mapping, the S3 requirements on the continuation token (§3.13; byte format frozen by SEAM-02/SEAM-03, OD-S3-30), endpoint resolution rules, pre-auth budget model, manifest schema v1, extension header names (OD-S3-02), single-PUT limit (OD-S3-01). Pin: SigV4 spec revision and golden vectors, client reference matrix (AWS CLI/SDK versions, candidate public S3 conformance suite), Cloudian HyperStore release (MVP §23 L1680). Qualify: cuObject header mapping (OD-S3-24). Measure: TLS handshake, SigV4, MD5/checksum costs on Arm. Stop/go inputs from this seam: a supported cuObject/DOCA package must be obtainable, otherwise the architecture is revised (MVP §21 L1582) | TLS/SigV4/MD5 micro-benchmarks on A78AE cores; cuObject header/token mapping against `libcuobjserver` 2.0 (the lab has only shown the server running with a GPU-less verbs client, not the S3 header path); golden SigV4 vectors. Not provable on fsp01: the M0 stop/go item "access local disks without host services" (MVP §21 L1582), because its data disk is the fsp01 host's NVMe exported to the card over NVMe-oF/RDMA, which fails MVP §1 constraint 3 (L48) | BF4 measurements; a card that owns its data NVMe; qualified cuObject client platform (client must not be required on BF3, MVP §2 L68) |
| **DEV-0** | CP-021 SigV4/S3 subset installed through the package API onto the zero-plugin host: ListBuckets, Create/Delete/HeadBucket, Put/Get/Head/DeleteObject, ListObjectsV2, basic multipart (create, part, complete, abort); error XML; request IDs; TLS without 0-RTT; single endpoint SNI/Host binding; S3 readiness false before CP-021 is installed and after dependency loss; restart recovery (PDE §7 L145; MVP §21 L1560); real CP-018 authorization and real durability receipts, no allow-all authorization or fake receipts (CPD §5 L194); S3 instrumentation from the empty host; full-stack resource fit including nv-stx-lb TLS/SigV4 CPU (PDE §7 L145) | All of it, combined lb+storage with local IPC, as development evidence only (XFS sits on the host-exported NVMe-oF disk); admit SEAM-06's `development_test_clock` source (development mode only) or an authenticated time source reachable from the card; setting the system realtime clock does not qualify time (SEAM-06 §3.15.4 rule 8); verify that with no admitted source the member stays S3-not-ready; the resource-fit figure must subtract the resident kubelet/OVS/DMS/XLIO load (≈2.0 GB idle) | Fit evidence on a card without that resident load, and on BF4 |
| **DEV-1** | Real S3 scenarios through PDK `D/runs`; causal traces from TLS handshake to S3 response; presigned URLs, ranges, conditional requests, CopyObject, UploadPartCopy, ListObjects v1, ListParts/Uploads, DeleteObjects, versioning; streaming and trailer checksums with current SDK defaults; pre-auth flood scenarios at reduced intensity | Standard clients on the fsp01 host over the SF link (192.168.98.x, per SEAM-12); HAProxy on the host for functional TCP-forwarding tests; two nv-stx-lb processes on one card for functional multipart-across-members; floods with a `card-guard` heartbeat timeout, pulling back only on a throttle signal (D25) | Independent failure domains for any HA claim |
| **DEV-2** | CP-007/CP-008 through real S3 PUT/multipart/COPY; publication profiles and `x-nv-stx-processing-state`; quarantine read blocking; derived outputs read with S3 GET/HEAD/range | All functional behaviour | - |
| **DEV-3** | Object Lock six operations (core enforcement), writer-lock header, ListObjectVersions, tagging, CP-001/CP-004 handler-bound configuration, CP-018 authorization parity on every operation, restricted-ACL LIST budgets | All functional behaviour on one card | Lock partition/stale-owner tests across nodes |
| **DEV-4** | Multi-card: 1+1 and 1+2 ingress behind HAProxy without stickiness; multipart and early-data replay across members; cross-namespace attacks across members; remote RDMA relay parity; direct cuObject with a qualified client; Cloudian reference matrix | Only single-card subsets | ≥ 2 cards (BF3/BF4), a switch, qualified cuObject client host, HAProxy pair |
| **M1** | API-B08 M1 supported contract: §3.8 operations at M1 stage; TLS/SigV4 validation evidence (MVP §21 L1571); 1+1 ingress; Object Lock core enforcement with Cloudian/S3 lock-semantics tests (MVP §21 L1571); same-name namespace isolation; local IPC and remote RDMA relay parity; cuObject listed as not yet qualified (OD-S3-29; direct cuObject is M2); manifest and `N/s3-capabilities` published for M1 features; kernel critical path validates canonical S3 operations before protected customer data is stored (MVP §21 L1584) | Functional runs of the combined single-node development profile only. Not M1 exit evidence: M1 requires "no host storage process" (MVP §21 L1571) and fsp01's data disk is served by the host over NVMe-oF; no BF4 | 3-4-node BF4 replicated profile; 1+1 ingress across independent nodes; a BF3/BF4 that owns its data NVMe for the combined single-node profile |
| **M2** | Full Object Lock conformance against the Cloudian matrix; direct cuObject/NIXL qualification; multi-descriptor and cross-namespace RDMA tests; direct-worker completion and failure tests (MVP §21 L1572); multipart/COPY/direct-path parity, all-required-receipts, stale-policy and cancellation correctness (MKT §16 L730); CP-001..CP-004 complete; compatibility qualification (API-B08 M2) | Functional regression subsets | Multi-card RDMA fabric, qualified cuObject clients |
| **M3** | Supported compatibility manifest and runbooks published; 8-64 nodes; rack ingress scale-out; rolling upgrades with mixed members (token and manifest compatibility); Rubin clients over S3/cuObject/NIXL (MVP §19 L1370); sustained performance | BF3 development results reported separately | 8-64 BF4 nodes, multiple racks, Rubin clients |

Stage note (0.4) [PROPOSED]: `x-amz-id-2` and a non-empty `HostId` (§3.22) start at the stage in which SEAM-13 defines
the member secret that keys them. Until then every response, from the first DEV-0 response on (the WP-D0-16 bed
nv-stx-lb's not-ready `503` included), carries `x-amz-request-id` and `<RequestId>` with the same minted `RequestId`
text, no `x-amz-id-2` and an empty `<HostId/>`. Clients and conformance tests must not require `x-amz-id-2` before
that stage.

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-S3-01 | SigV4 golden vectors: header, presigned, streaming chunk chain, trailer; positive and one-bit-flip negatives | golden-fixture |
| CT-S3-02 | Canonical request from raw path: duplicate slashes, trailing slash, `%2F`, `+`, NFC vs NFD keys, 1,024 vs 1,025 bytes | unit, real-card |
| CT-S3-03 | Endpoint resolution table: path vs virtual, dotted bucket, port in Host, case, unknown alias, suspended/pending/retired endpoint, profile not implemented | unit |
| CT-S3-04 | Forged scope: unsigned scope header, `X-Forwarded-Host`, PROXY header from unapproved source, wrong credential/endpoint pair, modified signed host, replayed presigned URL in another namespace -> denied without disclosure (MVP §18 test 2) | real-card |
| CT-S3-05 | Authority mismatch: Host ≠ SNI on HTTP/1.1, and authority switch on a reused connection -> `421`; certificate rotation without dropping service; no cross-namespace session-ticket resumption or coalescing; cross-scope cache collisions (MVP §18 test 9 L1305; §18 L1295) | real-card |
| CT-S3-06 | 0-RTT offered and replayed for GET/PUT/LIST: no hook, audit or mutation before handshake; full and resumed handshakes and reusable presigned URLs succeed (paired positive) | real-card; multi-card for cross-member replay |
| CT-S3-07 | Pre-auth flood (MVP §18 test 33): malformed XML/headers, slow streams, invalid signatures, alongside an authorized workload and a full-size large-object stream | real-card (bounded on fsp01); multi-card across members |
| CT-S3-08 | XML attacks: DTD, external entity, entity expansion, depth 33, element bound, oversize envelope -> `MalformedXML`/`MaxMessageLengthExceeded` with bounded memory | unit, fuzz |
| CT-S3-09 | Fuzzing of request head parser, `aws-chunked` decoder, trailer parser, XML codec, token opener | unit (fuzz, sanitizers off-card) |
| CT-S3-10 | Limit boundaries: key, metadata, part sizes, 10,000/10,001 parts, single PUT ±1 byte, maximum-object arithmetic without overflow | unit; real-card for sizes the card can hold |
| CT-S3-11 | LIST: key order, prefix/delimiter, common prefixes counted, `max-keys` clamp and zero, `encoding-type=url`, page consistency under concurrent writes | real-card |
| CT-S3-12 | Continuation tokens: tamper, truncate, cross-namespace, cross-bucket, recreated bucket, other principal, changed query, expired, retired key generation -> `400 InvalidArgument` | unit, real-card |
| CT-S3-13 | Restricted-ACL listing: no hidden names or counts via entries, tokens, markers or error bodies; short pages with `IsTruncated` | real-card |
| CT-S3-14 | DeleteObjects: 1,000 and 1,001 keys, Quiet, mixed retention/authorization outcomes, duplicate entries, idempotent retry | real-card |
| CT-S3-15 | Multipart across LB members with no affinity; restart a member with empty caches mid-upload (MVP §18 test 13) | real-card (two processes, functional); multi-card |
| CT-S3-16 | COPY/UploadPartCopy: same-namespace only, separate source/destination authorization, quarantined source refused, cross-profile copy writes independent records (MVP §18 test 31) | real-card |
| CT-S3-17 | ETag and checksums: single-part MD5, multipart MD5-of-MD5s-N, deduplicated objects keep S3 ETag semantics, each checksum algorithm full and composite | golden-fixture, real-card |
| CT-S3-18 | Conditional requests matrix for GET/HEAD/PUT/Complete/Copy, including concurrent conditional writers -> exactly one wins | real-card |
| CT-S3-19 | Ranges: suffix, open, clamped end, unsatisfiable, multi-range per OD-S3-13, `partNumber`, range on derived representation | real-card |
| CT-S3-20 | Versioning: `null` versions, suspended, delete markers, unknown version, overwrite racing range reads and cached routing (MVP §18 test 11) | real-card |
| CT-S3-21 | Object Lock six operations and headers against the pinned Cloudian/S3 matrix (MVP §18 test 6) | real-card (M1 core); reference run (M2) |
| CT-S3-22 | Writer-lock header: unsigned header rejected; conflict response for non-extension clients; stale token cannot publish; pause/partition an owner, fail its gateway during multipart completion, break the orphaned lock, resume the stale owner (MVP §18 test 7 L1303) | real-card; multi-card for partitions |
| CT-S3-23 | cuObject GET/PUT/UploadPart/range: authorization parity, success only after all transfers, descriptor bounds, required-RDMA rejection, no transport change after partial RDMA (MVP §18 test 12) | real-card server-side feasibility; multi-card with qualified client |
| CT-S3-24 | Invalid final upload signatures/trailers, lost validation permit, short body -> nothing published | real-card |
| CT-S3-25 | Failure after first response byte: connection terminated, no spliced version | real-card (fault injection) |
| CT-S3-26 | Publication profiles: store-then-quarantine PUT response, HEAD state header, GET/COPY/cuObject blocked, LIST shows the object | real-card (DEV-2) |
| CT-S3-27 | Handler-bound configuration: not installed -> `501`; installed but unavailable -> `503`; activation limited to the bucket; no-op success impossible | real-card (DEV-3) |
| CT-S3-28 | Zero-plugin host and dependency loss: listener absent or not ready; `503` instead of empty lists | real-card (DEV-0) |
| CT-S3-29 | Standard client conformance: AWS CLI v2, boto3, AWS SDK for Rust/Java/Go (versions pinned in M0) and a selected public S3 conformance suite, run against the manifest | real-card |
| CT-S3-30 | Manifest parity: every supported entry has a handler and a passing test; every unsupported entry returns its declared code; no undocumented operation answers success | unit (generated), real-card |
| CT-S3-31 | `N/s3-capabilities` scoping: only authorized endpoints, no private keys, limits/quotas/tested capacity separated | real-card |
| CT-S3-32 | Error documents: XML shape, request ID present in the canonical `rq_` form and equal to `x-amz-request-id`, no foreign or internal identifiers | golden-fixture |
| CT-S3-33 | Ambiguous outcomes: kill nv-stx-lb after permit, kill storage after commit before response; client retries reconcile without duplicates (PDE §6 L131) | real-card |
| CT-S3-34 | Same-name isolation: two tenants x two namespaces with identical bucket/key names and contents (MVP §18 test 1) | real-card |
| CT-S3-35 | HAProxy 1+N without stickiness; per-request worker changes on one TLS connection; graceful drain closes keep-alive (MVP §18 tests 13-14) | multi-card; functional subset on fsp01 |
| CT-S3-36 | Clock: skewed `x-amz-date` rejected against `QualifiedNow.lower`/`upper`; presigned expiry; no admitted SEAM-06 time source (fsp01 after reboot) or a scripted `development_test_clock` outage -> member not S3-ready and `503`; setting the realtime clock alone does not make it ready | real-card |
| CT-S3-37 | Path parity HTTPS vs local IPC vs remote RDMA for the same S3 contract (COV §3 L91; MVP §18 test 21) | real-card (local); multi-card (remote) |
| CT-S3-38 | Section 4 adapter substitution: identical S3/multipart/range semantics through test adapters; unknown required profile rejected (MVP §18 test 25) | real-card |
| CT-S3-39 | Bucket packages disabled: DELETE/LIST/GET and safety checks unaffected (MVP §18 test 27) | real-card |
| CT-S3-40 | No external call on the raw path: with nv-stx-kms absent and console disconnected, raw S3 operations succeed (MVP §18 test 34 L1342; DIST §4 L123) | real-card |
| CT-S3-41 | Standard-versus-management entry-point parity: bucket create/delete/config through S3 and through `/v1/namespaces/{id}/buckets` reach the same canonical state, quota and retention checks; cross-tenant/namespace denial, replay/failover and effective-versus-desired state (MVP §18 test 36 L1346; ADMIN §10 L376; ADMIN §1 L15) | real-card |
| CT-S3-42 | Object-size and client qualification matrix: empty, 4 KiB, 64 KiB, 1 MiB, 16 MiB, 64 MiB, multi-GiB, every multipart boundary and protocol-maximum arithmetic; standard SDKs/CLI now, qualified cuObject/NIXL clients when available; ten-million-object LIST/search (MVP §18 L1244-L1247; §22 L1602; CONF §13.4 L511) | real-card (sizes the fsp01 disk holds); multi-card |
| CT-S3-43 | Real multi-hook scenario runner and stream/multipart fuzzer against the card's S3: PUT through actual S3, authorization, XFS/TiKV, streaming, validation, commit and GET with causal IDs; vary windows, offsets, retries, missing/duplicate/replaced parts and ranges (MKT §11 L583-L584, L587) | real-card |
| CT-S3-44 | Crash/retry correctness: original bytes, checksums, ETags, ranges, conditional requests, COPY, multipart assembly and retained versions stay correct through crashes and retries; quarantine, binding revocation and core ACLs hold on HTTPS, direct endpoints, every accelerated path, exports and derived processing (MKT §17 L745, L747) | real-card; multi-card for accelerated paths |
| CT-S3-45 | Telemetry isolation: drop or congest the 30 Hz fast channel while running S3 load; S3 stays available and unstarved (MVP §16 L1173, L1193) | real-card |
| CT-S3-46 | CP-021 physical-card integration: combined load, ownership collisions, restart/drain, stale observations, namespace-sensitive logs, TLS/SigV4 behaviour and actual RDMA coverage; NVIDIA integration TLS/SigV4 compatibility and truthful inspection coverage (CPD §4 L183; MVP §18 test 43 L1360; NVI §6 L175; CHECK §Follow-up L29) | real-card; multi-card for RDMA |
| CT-S3-47 | INV-S3-25 for every `x-nv-stx-*` header (0.2), both halves on one signed request: with an `x-nv-stx-*` header outside `SignedHeaders`, Authorization parsing itself refuses with `S3_AUTHORITY_HEADER_UNSIGNED` (`400 InvalidRequest`) and no credential lookup happens; the same request with the header listed in `SignedHeaders` (and signed) parses and verifies. Also: every CP-021 refusal's registered code name and S3 code/HTTP status equal this document's §3.23 rows and `schemas/errors/s3.v1.toml` (read from both files, never from the code under test). Since 0.6 the INV-S3-25 pair also runs through the trait (`S3ProtocolAdapter::parse_head`, CT-S3-49): the unsigned header is refused before any key provider is reachable, and the signed one verifies | unit |
| CT-S3-48 | (0.3) `NormalizedOperation` wire form v1 (§3.9.1; INV-S3-10, INV-S3-22, INV-S3-36, INV-S3-39; SEAM-08 INV-RPC-20; SEAM-02 INV-DM-24). Oracle: `crates/nv-stx-s3/tests/vectors/normalized-operation-v1.txt`, written by the independent `tools/fixture-ref/s3_operation_ref.py` (its own deterministic-CBOR encoder; `--check` reproduces it). **PRESERVE:** an unsigned PUT, a signed PUT with MD5, content-type, metadata and required capabilities, a whole GET, GET ranges of all three forms (one with a versioned selector and one with `null`), a non-ASCII UTF-8 key byte-exact, a virtual-hosted IPv6 presigned streaming PUT, a metadata entry with an empty value (as S3 accepts), a 1,024-byte key and 2,048 bytes of metadata all decode, and our encoder reproduces each byte for byte. **DENY:** version 2, unknown key 15, key 14 present, reserved key 9, a non-map, op 22 (`UnsupportedOperation`) and 999, arguments of another op, a PUT body length unlike `content_length`, a GET with a relay body, an all-zero request or principal ID, a zero endpoint generation, an empty, invalid-UTF-8 or 1,025-byte key, an upper-case or too-short bucket, unsorted, host-less or upper-case signed headers, a backwards range, suffix 0, unsorted metadata or more than 2,048 bytes of it, a present but empty `required_capabilities` or metadata array (one encoding per operation), TLS 1.2, `null` as versioned text, more than 16,384 bytes, every truncation; the encoder refuses the same; `Debug` shows no bucket, key, host or metadata value. **Falsification (run):** dropping the body/args pairing accepts a PUT body length unlike `content_length`; sorting unsorted signed headers instead of refusing them accepts the unsorted case; accepting any TLS version accepts TLS 1.2; accepting an empty optional array accepts both empty-array cases | unit / golden-vector |
| CT-S3-49 | (0.6) The protocol adapter through the trait (§3.9; §3.5 step 4 interim; §3.10 Q7; §3.22; §3.23 ordinal 36; INV-S3-02, INV-S3-14, INV-S3-22, INV-S3-25, INV-S3-39, INV-S3-40). `providers/cp-021-s3/tests/ct_s3_49_adapter.rs` plus the in-crate units of `cp_021_s3::adapter` and `nv_stx_s3::exposure`. Oracles: the AWS aws-chunked example and a header-signed variant signed by the independent `nv_stx_scenarios::sigv4` signer; RFC 9110 token and field-value sets written as literals; this document's §3.23 through SEAM-20's mapping. **PRESERVE:** the example and the header-signed variant verify and normalize; `Host` equal to SNI (port and case aside); path-style addressing gives bucket and key from the path; an `Active` endpoint; a signed request; an in-scope region, service and date; ±14 min with a narrow qualified interval; GetObject; a plain PUT and `aws-chunked` alone; the example body decodes into the caller's slots with the signed digest and consumes exactly its wire length; well-formed framing; the same grant generation; a token name with a VCHAR/SP value renders byte-exact; every non-500 registered code's `<Message>` equals its template; `NoSuchVersion` with `versionId`; a `Bucket`-scoped `not_found` renders `NoSuchBucket`; a GET error carries the §3.22 body with `x-amz-request-id` equal to `<RequestId>` and no `x-amz-id-2`; `TR_REQUIRES_HTTPS` and `LK_FENCED` are exposable; `x-amz-checksum-mode: ENABLED` on GetObject normalizes like the GET without it, while a checksum on PutObject is 501. **DENY:** a flipped signature (403 `SignatureDoesNotMatch`); `Host` ≠ SNI (421); virtual-hosted `mybucket.<alias>` + `/a/b` (501, never bucket `a`, until P5-3d-2); a host that is neither the alias nor one label under it (421); `Suspended` (403), `Pending` and `Retired` (421); presigned (501, not 403); no `Authorization` (403); an unsigned `x-nv-stx-*` (400); a region, service or date out of scope (400 `AuthorizationHeaderMalformed`); ±16 min and two wide intervals (`RequestTimeTooSkewed`); DeleteObject and `normalize_control` (501); each OD-MD-33 header (501); SSE (PUT and SSE-C on GET), grants, an ACL other than `private`, the Object Lock headers, `x-amz-tagging`, `x-amz-website-redirect-location`, `x-amz-mfa` and the expected-owner headers (501), and a storage class other than `STANDARD` (400 `InvalidStorageClass`), each against the same request without it (`private` and `STANDARD` PRESERVE); a grant answered for another namespace (`AUZ_NAMESPACE_MISMATCH`, only after a valid signature) and a re-fetched grant naming another credential or principal (`AUZ_POLICY_CHANGED`, 503) or another namespace (`AUZ_NAMESPACE_MISMATCH`, 403, also when the generation changed too); a refused re-fetch passes its code through; a grant at or past its `not_after_ms` on the protective side (`AUZ_CREDENTIAL_REVOKED`, rendered byte for byte as an unknown key), against one valid past `upper`; a PutObject with two refused headers gets the precedence code in either order (cuObject over a named-header 501, a named-header 501 over a storage class, a storage class over a metadata refusal); `x-amz-rdma-token`/`x-amz-rdma-reply` on PUT and GET (501 `S3_CUOBJECT_NOT_QUALIFIED`); a signed `x-nv-stx-lock-token` on PUT and `x-nv-stx-processing-state` on GET (501); six malformed framings including an upper-case and a 63-character chunk signature (`S3_CHUNK_FRAMING_INVALID`, 400 `InvalidRequest`); a flipped chunk byte, one byte short, a decoded total under the declared one, a wrong signed SHA-256; wire bytes past the body are not consumed; a changed grant generation (`AUZ_POLICY_CHANGED`, 503); five invalid metadata entries omitted with `x-amz-missing-meta: 5`; a placeholder template renders the kind title; a 500 from `MD_KEY_MALFORMED` or `MD_AMBIGUOUS_COMMIT` renders only "Internal error." and the request ID; `NoSuchKey` without `versionId`; an absent bucket on GetObject renders `NoSuchKey` until P5-3d-2 (§3.22 interim); a HEAD error has no body; `Debug` shows no path, header value or access key ID; `AUZ_CREDENTIAL_UNKNOWN`, `AUZ_CREDENTIAL_REVOKED`, `AUZ_NAMESPACE_MISMATCH`, `AUZ_SERVICE_NOT_ASSIGNED` and an `ERR_CONCEALED_*` name are refused alone and inside a list. `Retry-After`: `Always` without a hint sends 1, a 2,500 ms hint sends 3, `WhenHintKnown` without a hint and `Never` with a hint send none. Unknown and revoked keys render byte-identical documents except `<RequestId>`, both from the renderer and through `verify` with a refusing provider (since SEAM-14 0.21's template parity) | unit |
| CT-S3-50 | (0.7) The lb's S3 front end up to "authenticated and authorized" (WP-D0-16 P5-3d-2: §3.2 interim, §3.3 "Requests per connection", §3.5 bed directory, §3.6.3 bed exception, §3.6.4, §3.22 missing bucket; INV-S3-01, INV-S3-03, INV-S3-05, INV-S3-07, INV-S3-14, INV-S3-22, INV-S3-25, INV-S3-39, INV-S3-40; SEAM-14 INV-AUZ-41). `services/nv-stx-lb/src/pipeline/tests.rs` (`ct_s3_50_*` and the unit tests beside them), `signing.rs` `ct_s3_50_a_cached_grant_past_not_after_is_never_served`, `config/tests.rs` `od_lk_25_the_bed_clock_is_refused_outside_a_dev_trust_domain_on_the_start_path`, `tests/lb_ready.rs` `cp021_*` (the real binary), and CP-021's `ct_s3_49_verify_refuses_a_scope_other_than_the_authorizations`. The pipeline runs on a real storage session against the in-process acceptor, whose META answers come from a storage double built on SEAM-03's own encoders and keyed by the envelope's namespace. Connection rules run over real rustls. Oracles: requests signed by the independent `nv_stx_scenarios::sigv4` signer; this document's §3.23 codes as literals; byte comparison of two rendered responses. Each pair is on one fixture. **DENY / PRESERVE:** a wrong signature 403 `SignatureDoesNotMatch` / the right one authorized (the 503 `DEP_NOT_READY`); unknown and revoked keys 403 `InvalidAccessKeyId`, byte-identical except the request ID / an active key authorized; no `Authorization` 403 `AccessDenied` with no lookup / signed authorized; an unsigned `x-nv-stx-*` 400 with no `LookupCredential` / signed authorized; `Host` ≠ SNI 421 / equal authorized; an SNI no alias matches 421 with no lookup / the alias authorized; ±16 min `RequestTimeTooSkewed` with no lookup / ±14 min authorized; no clock 503 / the bed clock authorized; DeleteObject 501 with no lookup / GetObject authorized; a non-owner 403 `AccessDenied` / the owner authorized; another namespace's bucket byte-identical to an absent bucket except the request ID, and every recorded envelope carries the bound namespace even when the path names a bucket that exists only in the other (virtual-hosted is 501 in this slice, so no Host label reaches it) / own bucket authorized; `AUZ_SERVICE_NOT_ASSIGNED` twice 403 after exactly 2 `ReadPolicyState` / once then OK authorized after exactly 2; a selected provider and an answer without field 6 503, never owner-only, and the mapping of `SelectionMissing` (503) and `SelectionInvalid` (500) / explicit none decides owner-only; a body (`Content-Length` > 0, or chunked), `Connection: close` and a parse failure close after the response / two body-less GETs pipelined in one record and a third sequential request are answered in order, each with its own id; a second head over the held-bytes bound closes with nothing rendered / under it served; idle past the deadline closes with nothing rendered / inside it served; the request cap's next request is never served and its last response says `Connection: close` / the requests before it keep the connection; HEAD gets no body and keeps the connection; a cached grant at `not_after_ms` is never served (C2 down: the outage's 503) / 1 ms before it is; a grant aging past 5 s between the fetch and `verify` still verifies; a mismatch refetches once and verifies with the refetched grant, or renders the refetch's refusal; `verify` refuses a scope other than the `Authorization`'s with no lookup / the matching scope is looked up once; at start, a non-dev trust domain refuses the bed clock (78, the OD-LK-25 error log, the variant and its rule, never bound) / the dev bed builds it and starts; on the real binary, a wrong secret 403 with no `ReadPolicyState` / the owner's signed request authorized; without the endpoint fixture 421 / with it the unsigned 403. **Falsification (run):** each rule's mutant in a detached scratch tree (the verification manifest's list) | unit / integration |

Every negative test is paired with a positive operation on the same fixture, and harness failures are
reported as NO DATA, not as product passes or failures [ARCH] (MVP §18 L1284-L1291).

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Places `nv-stx-s3` and `cp-021-s3` in the layering DAG | Crate paths, seam tags, `schemas/s3/` folder (OD-S3-19); `nv-stx-s3` depends on L0 plus the one listed same-layer edge `nv-stx-s3` → `nv-stx-locks` (SEAM-01 §3.3); no edge to or from `nv-stx-auth`; the `SigningKeyProvider` adapter lives in the nv-stx-lb artifact (§3.1, §3.6.4) |
| SEAM-02 domain-model (DM) | Supplies identity types and `RequestContext` | `BucketName`, `ObjectKey`, `PublicVersionId` (format `null` / `1` + base32 of the generation, OD-DM-02, §3.12), `UploadId`, `PartNumber`, `EndpointBinding` (`EndpointId` + `EndpointGeneration`, SEAM-02 §3.13; carried in `EndpointBindingRef`), `EndpointGeneration`, `NamespaceProfileId` and `ProfileVersion` (typing `EndpointAliasBinding`, §3.5), `NamespaceScope`, `CredentialRef`, `PrincipalId`, `RequestId` (canonical `rq_` text in `x-amz-request-id`, §3.22), bucket name rules; `OperationCode` (S3 data range `0x0001`-`0x7FFF` = `S3OperationId`, §3.8) |
| SEAM-03 metadata-store (MD) | Stores endpoint, bucket, version, upload, tag and lock records; executes ordered scans; decodes `PublicVersionId` for one point read | Key byte order, scan resume positions, CP-019 LB adapter closed set (§3.16 there; `LookupCredential` (C2 method 4) carries the access key ID, date and region and returns the §3.6.4 grant fields as SEAM-03 `CredentialAnswer`, all as plain values with this seam's bounds, mapped into `SigningKeyGrant` in nv-stx-lb, `ReadTimeState` feeds the LB `TrustedTime`, `AppendMeterCheckpoint` is the LB's only write) |
| SEAM-04 persistence-format (PF) | Indirect | Representation tags behind GET; none on the wire |
| SEAM-05 object-io-protocol (IO) | Executes S3 mutations and reads | Publication profiles, multipart assembly, COPY, crash states |
| SEAM-06 locking-fencing (LK) | Owns Object Lock and writer-lock semantics and trusted time | Lock headers, lock token, `TrustedTime` / `QualifiedNow` / `TimeUnavailable` (§3.15.4 there), retention checks; `TrustedTime` placement on nv-stx-lb (OD-S3-23, OD-LK-08) |
| SEAM-08 lb-storage-rpc (RPC) | Carries `NormalizedOperation`, outcomes and the final-validation permit; `Dispatch` to the storage worker that performs W1 before `Accepted` (§3.2 step 6b) | Field tags of §3.9 (tag 14 not encoded; remaining budget in `Envelope.budget_ms`); (0.3) `Dispatch.op` carries the §3.9.1 wire form, ≤ 16,384 bytes, and a new tag is sent only after the peer advertises it in HELLO; permit binding fields |
| SEAM-09 data-transport (TR) | Moves bodies and cuObject payloads | `BodyPlan`, relay windows, descriptor validation, no silent fallback; descriptor `operation` is a SEAM-02 `OperationCode`; `TR_REQUIRES_HTTPS` / `TR_PATH_UNAVAILABLE` on the wire (§3.20) |
| SEAM-10 native-ffi (FFI) | Indirect via CP-015 | cuObject server calls |
| SEAM-11 cluster-topology (TOP) | Worker choice for D/M/C routing classes | Rack-local PUT preference, placement hints |
| SEAM-12 network-topology (NET) | Listeners, ports, HAProxy, DNS, SNI placement; endpoint registry and the only producer of `EndpointAliasBinding` | S3 front-end plane, readiness endpoint, PROXY protocol listeners; `nv_stx_net::endpoint::project(&EndpointRecord) -> Vec<EndpointAliasBinding>` and `EndpointState` (§3.5; SEAM-12 §3.8.6) |
| SEAM-13 service-identity (ID) | Endpoint certificates and LB service identity; the member secret that keys `x-amz-id-2` and `HostId` (§3.22, 0.4: both absent until SEAM-13 defines it) | `EndpointIdentity`, service namespace assignments |
| SEAM-14 authn-authz (AUZ) | Access keys, principals, CP-018 decisions | `SigningKeyProvider`, `SigningKeyGrant`, `SigningKeyError` (single definition in §3.6.4, in `nv-stx-s3`; implemented in nv-stx-lb as an adapter over SEAM-14's `CredentialAuthority::derive`, so `nv-stx-auth` never depends on `nv-stx-s3`), `CredentialRestrictionView` mirrors SEAM-14 `CredentialRestriction`, `AUZ_*` codes carried in `SigningKeyError`, S3 action names (e.g. `s3:BypassGovernanceRetention`) |
| SEAM-15 key-provider (KEY) | Not on the raw path; future SSE | TLS group pins for the manifest |
| SEAM-16 plugin-extension (EXT) | Hooks after verification; lists the `ProtocolAdapter` extension point `nv-stx.protocol.s3.v1` (trait owned here, §3.9); CP-021 package | `put.admit`, `head.admit`, `list.admit`, `get.admit`, `mutation.admit` positions |
| SEAM-17 management-api (MGT) | Publishes `N/s3-capabilities`, `N/endpoints`, `/s3-credentials`, `N/writer-locks` | `s3-capabilities` body schema, manifest publication; management `OperationCode` range `0x8000`-`0xFFFF` (reserved by §3.8) |
| SEAM-18 telemetry-audit (TEL) | Request IDs, audit of S3 access, LB metrics | `x-amz-request-id` = canonical `rq_` text of the `RequestId`, whose bytes are the root trace ID (SEAM-18 §3.13); redaction rules; S3 metric rows in `metrics.v1.toml` with `owner_seam = SEAM-07` and the `op` label (e.g. `nvstx_s3_ignored_headers_total`) |
| SEAM-19 deployment-runtime (DEP) | Configuration of budgets, listeners, packaging of CP-021 | Config keys for §3.3 |
| SEAM-20 errors-retries (ERR) | Taxonomy and retry classes | §3.23 "SEAM-20 kind" column (from SEAM-20 §3.20), S3-domain fragment `schemas/errors/s3.v1.toml` (domain `0x07`), `Deadline` / `budget_ms` (OD-ERR-07 decided (a)) |
| SEAM-21 admission-quotas (ADM) | Post-auth admission, quotas, `SlowDown`; quota reservation at W1 in nv-stx-storage (SEAM-21 §3.7), never at nv-stx-lb; owns the pre-authentication budget model, this seam owns the S3 listener's values (§3.3; SEAM-21 §1, §3.16) | `QuotaExceeded`, `TooManyBuckets`, `Retry-After`; `ADM_PREAUTH_BUDGET` → `503 SlowDown` (§3.23; S3-domain ordinal 31 retired) |
| SEAM-22 kms-service (KMS) | None on the raw path | TLS/PQ pins in manifest only |
| SEAM-23 console-distribution (CON) | Distributes CP-021 and the manifest | Never an S3 request dependency |
| SEAM-24 backup-recovery (BAK) | Restored namespaces get new access/fencing generations; old tokens and credentials are dead [ARCH] (MVP §18 test 4 L1300) | A third-party S3 backup destination is allowed only after its scoped access, representation/encryption mode, retention and recovery behaviour are qualified [ARCH] (MVP §14 L1003) |
| SEAM-25 billing-metering (BIL) | Consumes S3 request/outcome events for metering | Operation IDs as meter dimensions; billing outage never blocks S3 |
| SEAM-26 nvidia-platform (NVP) | Tower inspection profile, `EnforcementProposal` denials | Inspection coverage reporting; cannot replace SigV4 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-S3-01 | Single PUT maximum (MVP §8 L578 says it is a separate protocol limit without a value) | (a) 5 GiB as AWS; (b) larger | Interim (M0 freeze, 6 November 2026): (a) 5 GiB = 5,368,709,120 bytes; `400 EntityTooLarge` above | M0 freeze |
| OD-S3-02 | Final names of nv-stx extensions: `x-nv-stx-lock-token`, `x-nv-stx-processing-state`, `x-nv-stx-lock-state`, `x-nv-stx-error-code` (also proposed by SEAM-06 OD-LK-02), management `/v1/namespaces/{id}/writer-locks` (MVP §7 L564 marks the lock names proposed nv-stx extensions, not AWS or Cloudian names) | Keep / rename | Interim (M0 freeze, 6 November 2026): Keep the proposed names; freeze at M0 with SEAM-06/SEAM-17/SEAM-20 | M0 |
| OD-S3-03 | Retryable conflict response for a held writer lock | (a) `409 OperationAborted` + `Retry-After`; (b) `503 SlowDown` | Interim (M0 freeze, 6 November 2026): (a); check SDK retry behaviour in the M0 client matrix and document it | M0 |
| OD-S3-04 | HTTP/2 on S3 listeners | (a) HTTP/1.1 only in M1; (b) HTTP/2 in M1 | (a); add HTTP/2 after per-stream authority, GOAWAY drain and flow-control budgets are qualified | M1 planning |
| OD-S3-05 | TLS version floor | (a) TLS 1.3 only; (b) 1.3 + 1.2 AEAD | Interim (M0 freeze, 6 November 2026): (b) per-endpoint configurable, default allowing 1.2 AEAD for SDK compatibility | M0 |
| OD-S3-06 | Signing region | (a) per-endpoint configured region, default `us-east-1`; (b) accept any region | Interim (M0 freeze, 6 November 2026): (a); `GetBucketLocation`/`x-amz-bucket-region` return it | M0 |
| OD-S3-07 | Anonymous (unsigned) requests | Reject / allow by policy | Interim (M0 freeze, 6 November 2026): Reject in MVP; revisit with FF-022 | M0 |
| OD-S3-08 | S3 grant-ACL APIs and canned ACL headers | (a) `501` except `x-amz-acl: private`; (b) synthesized read-only ACL views | (a); synthesized views risk misrepresenting CP-018 decisions | M1 planning |
| OD-S3-09 | Custody of the per-namespace LIST-token sealing key | (a) HKDF per namespace from a deployment token root provisioned with CP-019's service credentials, held only by the CP-019 adapter (SEAM-03 OD-MD-18); (b) protected MD record distributed to admitted LB members; (c) nv-stx-kms | Interim (M0 freeze, 6 November 2026): (a), aligned with SEAM-03 and SEAM-02 OD-DM-08: nv-stx-lb never needs the key because tokens are opened by the CP-019 adapter; (b) widens key exposure; (c) is excluded because the raw path must work without the data-KMS service (MVP §3 L274; §18 test 34 L1342) | M0 with SEAM-02/SEAM-03/SEAM-13 |
| OD-S3-10 | Quota-exceeded wire code | (a) `403 QuotaExceeded` (nv-stx extension code, listed in manifest); (b) `403 AccessDenied` | Interim (M0 freeze, 6 November 2026): (a) | M0 with SEAM-21 |
| OD-S3-11 | CompleteMultipartUpload keep-alive (`200` then error body) | Use / avoid | Avoid in M1; hold headers until outcome; revisit if long completion gates exceed SDK timeouts | M1 |
| OD-S3-12 | Wire behaviour for pending/denied versions | HEAD 200 + header and GET 403 `InvalidObjectState`; or HEAD 403 | HEAD 200 + `x-nv-stx-processing-state`; GET/COPY/cuObject 403 `InvalidObjectState` | DEV-2 |
| OD-S3-13 | Multi-range `Range` headers | Reject `501`; ignore and return full object | Interim (M0 freeze, 6 November 2026): Reject with `501 NotImplemented` until the reference client matrix says otherwise | M0 |
| OD-S3-14 | Keys containing XML 1.0-forbidden characters in unencoded listings | Reject on PUT; reject unencoded LIST page; emit as is | Interim (M0 freeze, 6 November 2026): Accept on PUT; an unencoded listing page that would contain such a key returns `400 InvalidArgument` asking for `encoding-type=url`; listed as a manifest deviation | M0 |
| OD-S3-15 | Checksum algorithm set and trailer support timing | Subset now, rest later | Interim (M0 freeze, 6 November 2026): CRC32, CRC32C, SHA1, SHA256, CRC64NVME plus `STREAMING-UNSIGNED-PAYLOAD-TRAILER` by DEV-1, because current SDKs send trailer checksums by default (verify in the M0 matrix). **Trailer timing overridden** (XO, 2026-11-06 18:4x, pilot integrate-first): both trailer modes are served now with CRC32, CRC32C and SHA256 (§3.6.1), validated and not stored (SEAM-03 OD-MD-33 (a)); SHA1, CRC64NVME, header checksums and the stored set stay open | M0 (algorithm set); trailer timing: decided by the XO ruling |
| OD-S3-16 | Wire result when the audit reserve fills (shared with SEAM-18) | `503` for audited mutations; block all | Interim (M0 freeze, 6 November 2026): `503 ServiceUnavailable` for audited mutations; permitted reads continue | M0 with SEAM-18 |
| OD-S3-17 | Clients without SNI (IP-literal access) | Reject; per-listener single-namespace default | Interim (M0 freeze, 6 November 2026): Reject; direct-node access uses a registered alias | M0 |
| OD-S3-18 | Compatibility manifest ownership and publication point; the architecture requires the manifest (MVP §7 L504) and the TLS group/wire pin in it (MVP §10 L722) but names no single owner | As in §3.25 | Interim (M0 freeze, 6 November 2026): S3 owns format/versioning; KEY/KMS contribute TLS pins; MGT publishes through discovery; CON distributes | M0 |
| OD-S3-19 | Location of S3 machine-readable schemas | `schemas/s3/` (new) vs existing subfolders | Interim (M0 freeze, 6 November 2026): `schemas/s3/`; SEAM-01 to confirm | M0 |
| OD-S3-20 | CopyObject ETag semantics, CopyObject source size limit, and MD5 cost on BF4 | Reference-matrix behaviour | Interim (M0 freeze, 6 November 2026; BF3 measurement 7 November 2026, WP-M0-10): Pin against the client matrix; 5 GiB CopyObject limit; enter the BF3 MD5 figure below in the nv-stx-lb TLS/relay CPU budget of the SEAM-19 resource presets and SEAM-21 admission credits, and the BF4 figure when a BF4 is available. MD5 is not in `aws-lc-rs` 1.18.2 (WP-M0-10 fact A8) and comes from `md-5` 0.11.0; on the fsp01 BF3 A78AE it runs at 450.9 MB/s per core, 2.22 ns per byte (1 MiB median 2.33 ms; 4 KiB 443.6 MB/s), sequential per object or part, with the RFC 1321 known answers passing on the card. In cycles per byte that is 2.22 times the core clock in GHz; the run record carries no clock (`cpufreq` is not exposed on the card). | M0 |
| OD-S3-21 | Exact Object Lock error codes and messages | AWS vs Cloudian divergences | Interim (M0 freeze, 6 November 2026): Follow the pinned Cloudian release where it differs, documented as deviations | M0 / M2 |
| OD-S3-22 | Response to a request whose bucket is unknown in this namespace vs exists without permission | `404 NoSuchBucket` vs `403` | Interim (M0 freeze, 6 November 2026): `404` for absent, `403` for present without permission (names are namespace-local, so no cross-namespace disclosure) | M0 |
| OD-S3-23 | Trusted-time unavailability at the S3 listener, and placement of the TrustedTime service on nv-stx-lb per SEAM-06 OD-LK-08 (SigV4 skew and presigned expiry are checked in nv-stx-lb; SEAM-06's OD-LK-08 default now places an evaluator in nv-stx-lb as well as nv-stx-storage, which matches option (a), and SEAM-03 §3.16 `ReadTimeState` serves it the time records) | Not ready + `503`; accept with warning. Placement: (a) a SEAM-06 `time::Evaluator` instance in every nv-stx-lb; (b) nv-stx-lb reads the co-located storage evaluator over local IPC; (c) remote query to a storage member | Interim (M0 freeze, 6 November 2026): Not ready + `503` (`TrustedTime::now()` = `Err(TimeUnavailable)`, kind `freshness_unavailable`); placement (a), because ingress-only LB cards have no storage service; on fsp01 admit SEAM-06's `development_test_clock` source (development mode only) or an authenticated source reachable from the card, since setting the system realtime clock does not qualify time (SEAM-06 §3.15.4 rule 8) | M0 with SEAM-06 |
| OD-S3-24 | cuObject header mapping, signing and lifetime; multi-registration part sequencing (MVP §22 L1593) | Qualify | Interim (M0 freeze, 6 November 2026): Qualify the server side with `libcuobjserver` 2.0 on fsp01 (DOCA 3.5.0098, D26) in M0, then on BF4; fsp01 has only a GPU-less verbs client and one card, so end-to-end header/descriptor qualification also needs a qualified cuObject client platform (MVP §2 L68); until multi-registration sequencing passes, large parts use HTTPS (MVP §8 L582) | M0 / M2 |
| OD-S3-25 | Object tag limits | AWS (10 / 128 / 256) | Interim (M0 freeze, 6 November 2026): AWS-compatible | M0 |
| OD-S3-26 | Error code for an oversize header block | `400 RequestHeaderSectionTooLarge` vs `400 InvalidRequest` vs HTTP `431` | Interim (M0 freeze, 6 November 2026): `400 RequestHeaderSectionTooLarge`; confirm in M0 that the pinned AWS error-code list and client matrix carry this code, otherwise list it as a manifest deviation | M0 |
| OD-S3-27 | ListObjects v1 / ListObjectVersions when the scan budget is exhausted before any visible entry (markers are client-visible keys) | Keep scanning; `503 SlowDown`; opaque markers | Continue scanning up to a hard budget of 100,000 examined keys or 2 s (10 x the SEAM-03 per-page budget of 10,000 keys / 200 ms), then `503 SlowDown` with `x-nv-stx-error-code: S3_LIST_SCAN_BUDGET_EXHAUSTED` (kind `overloaded`, §3.23); recommend ListObjectsV2 for sparse-ACL buckets | DEV-3 |
| OD-S3-28 | Where an S3 `CreateBucket` (which carries no nv-stx profile field) gets the bucket's immutable creation-time encryption/transform profile; the architecture fixes that the profile is chosen at creation, may be `none` and is immutable (MVP §9 L590; COV §6 L185) but not its source for S3-created buckets | (a) namespace-configured default for S3-created buckets; (b) always `none`, other profiles only via the management API; (c) reject S3 CreateBucket when the namespace requires an explicit choice | Interim (M0 freeze, 6 November 2026): (a), with the default defined and changed only through the management API (SEAM-17/SEAM-02) and reported in `N/s3-capabilities`; never inferred from SSE headers before FF-023 | M0 with SEAM-02/SEAM-17 |
| OD-S3-29 | S3 behaviour for cuObject-selecting requests before direct cuObject is qualified (M2) | (a) `501 NotImplemented`; (b) serve over HTTPS when the client contract negotiates it; (c) `503 ServiceUnavailable` | Interim (M0 freeze, 6 November 2026): (a) until the release manifest marks the operation `accelerated: cuObject` qualified; (b) only for a compatibility profile explicitly configured and visible in metrics (MVP §12 L958) | M0 (record), M2 (qualify) |
| OD-S3-30 | Continuation-token format ownership and lifetime: SEAM-02 §3.14 defines a shared scoped-token envelope, SEAM-03 §3.10 a continuation payload with 24 h lifetime, and the first draft of this seam a third layout with 7 days | (a) SEAM-02 envelope + SEAM-03 payload, SEAM-07 owns only S3 wire requirements (§3.13); (b) S3-owned layout | Interim (M0 freeze, 6 November 2026): (a); lifetime per SEAM-03 (24 h) unless the M0 client matrix shows SDK paginators holding tokens longer; the fingerprint excludes `start-after` (§3.13) and SEAM-03 must adopt that | M0 with SEAM-02/SEAM-03 |

## 13 Change protocol

A change to this seam updates, in the same change set (see router skill `nv-stx-seams` and guarding skill
`.claude/skills/nv-stx-seam-s3-api/SKILL.md`):

1. This document: bump Version, add a Changelog row, keep IDs append-only (retired items marked "Retired").
2. `crates/nv-stx-s3/` (`SEAM_VERSION`, `ProtocolAdapter` and `S3ProtocolAdapter`, `S3OperationId`,
   `S3ErrorCode`, header constants, limits) and `providers/cp-021-s3/` (`SEAM_VERSION`, parser, verifier,
   renderer).
3. `schemas/s3/*` (manifest schema and instance, normalized-operation schema, `s3-capabilities` schema,
   fixtures), `schemas/errors/s3-error-codes.v1.json` (S3 wire catalogue) and `schemas/errors/s3.v1.toml`
   (nv-stx S3-domain codes, domain `0x07`, prefix `S3`, §3.23; validated by SEAM-20's registry schema).
   A change to the §3.13 token requirements also changes the SEAM-02 envelope / SEAM-03 payload schemas and
   fixtures through those seams' change protocols.
4. Neighbour artefacts when touched: SEAM-08 envelope (if `NormalizedOperation` or the permit changes),
   SEAM-20 mapping (if an S3 code, an S3-domain code or a kind assignment changes), SEAM-17 OpenAPI for
   `N/s3-capabilities`, SEAM-06 for lock headers and `TrustedTime` use, SEAM-14 for the `CredentialAuthority`
   result that the nv-stx-lb `SigningKeyProvider` adapter maps into `SigningKeyGrant`, for `CredentialRestriction`
   (mirrored by `CredentialRestrictionView`) and the operation-to-rights table, SEAM-01 for `nv-stx-s3` crate
   edges, SEAM-02 for the `OperationCode` range, `RequestId` text form and `PublicVersionId` format,
   SEAM-02/SEAM-03 for continuation-token requirements (OD-S3-30), SEAM-18 for S3 metric rows in
   `metrics.v1.toml` (`owner_seam = SEAM-07`), SEAM-21 for pre-authentication budget values and
   `ADM_PREAUTH_BUDGET`.
5. Conformance tests `CT-S3-*` and `tests/scenarios/s3/`; rerun real consumers (CP-007/CP-008 and the S3
   conformance suite are standing regression consumers [ARCH] (MVP §18 L1270)).
6. Every enforcement point keeps its `// SEAM-07 INV-S3-NN:` comment; a grep for `SEAM-07` must find the
   code for each invariant touched.
7. API-COVERAGE register rows (API-B08, B10, B11, B20) are revised through their own change process; this
   programme does not edit the plan documents.

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| LB terminates client TLS, storage-aware load-aware scheduling; HTTPS for standard clients, RDMA for cuObject | MVP §1 L10 |
| cuObject: HTTP(S) control remains; headers `x-amz-rdma-token`/`x-amz-rdma-reply`; accelerated GET/PUT/upload-part/range; LIST/search metadata | MVP §2 L59, L64 |
| cuObject server/client limits are integration constraints | MVP §2 L66-L68 |
| Direct namespace endpoints remain supported | MVP §3 L80 |
| HAProxy forwards encrypted connections; LB terminates TLS, authenticates S3, picks worker per request | MVP §3 L155, L162 |
| Trusted providers use direct typed calls inside admitted services | MVP §3 L177 |
| Moving roles does not change S3 behaviour | MVP §3 L218 |
| No Internet request or attestation per S3 operation | MVP §3 L278 |
| `EndpointIdentity`; S3 parsing shared across phases | MVP §4 L328 |
| Trusted RequestContext from namespace authority; reject unknown required profiles | MVP §4 L333 |
| No second commit protocol in S3 handlers | MVP §4 L341 |
| Namespace-keyed application caches | MVP §6 L440 |
| Namespace endpoints, registry, local bucket names | MVP §6 L446 |
| SigV4 against original host/path; binding agreement; presigned binding; path-style for dotted names | MVP §6 L448 |
| Scoped listing; tokens/upload IDs not replayable; same-namespace COPY only | MVP §6 L450 |
| Retired endpoint generations tombstoned | MVP §6 L464 |
| Exact key byte order; range-sharded listing | MVP §6 L492 |
| Public versionId is an alias; fresh internal generation per publication | MVP §6 L494 |
| Conditional writes in shared guard | MVP §6 L498 |
| Read-after-write on any node; quorum-loss behaviour | MVP §6 L500 |
| CP-021 adapter; manifest; pre-auth budgets; XML bounds; replaceable parsing | MVP §7 L504 |
| Operation groups and out-of-scope AWS families | MVP §7 L506-L518 |
| ListObjectsV2 1,000, ordering, opaque tokens, per-page consistency | MVP §7 L520 |
| DeleteObjects 1,000, per-object result, non-atomic | MVP §7 L522 |
| Ordinary metadata/list/tag semantics retained | MVP §7 L524 |
| User metadata 2 KiB, copy-to-replace | MVP §7 L526 |
| Exact names; COPY permissions; ETag not a dedup digest | MVP §7 L528 |
| Lifecycle/notification/inventory in CP-001..CP-004; handler activation rules | MVP §7 L530 |
| Six Object Lock operations; Cloudian validation | MVP §7 L540 |
| GOVERNANCE/COMPLIANCE/legal hold behaviour | MVP §7 L544-L546 |
| Versioning required for lock buckets | MVP §7 L548 |
| Unsupported lock fields rejected | MVP §7 L556 |
| Writer-lock extension header, signed, retryable conflict | MVP §7 L564 |
| All entry points obey lock checks | MVP §7 L568 |
| No object/folder count limit | MVP §8 L576 |
| Multipart limits; single PUT separate | MVP §8 L578 |
| 1,024-byte key | MVP §8 L580 |
| Checked arithmetic; cuObject limits not object limits; HTTPS for large parts until qualified | MVP §8 L582 |
| Precise error beyond limits; publish limits separately | MVP §8 L584 |
| Write protocol steps, publication profiles, multipart, crash states | MVP §9 L590-L601 |
| Ordinary GET bytes; derived representations | MVP §9 L607 |
| LB streams HTTPS response; direct accelerated transfer | MVP §9 L611 |
| Capabilities after version alias resolution | MVP §9 L613 |
| HAProxy mode tcp, roundrobin, PROXY protocol not authority | MVP §12 L828 |
| No sticky sessions; multipart across members | MVP §12 L830 |
| Connection stays on its member | MVP §12 L832 |
| cuObject payload bypasses proxy tiers, control does not | MVP §12 L836 |
| Stateless LB members | MVP §12 L852-L854 |
| HAProxy readiness endpoint | MVP §12 L858 |
| Graceful drain (keep-alive close, GOAWAY) | MVP §12 L860 |
| LB terminates TLS per request scheduling | MVP §12 L864 |
| Namespace-bound TLS state; SNI/authority per request; no cross-namespace resumption | MVP §12 L866 |
| 0-RTT disabled | MVP §12 L868 |
| SigV4 after TLS; preserve original request; no host rewrite | MVP §12 L874 |
| Inspection gateway profile | MVP §12 L876 |
| Routing hints never authority; miss never NoSuchKey | MVP §12 L882 |
| One alternate candidate then retryable overload | MVP §12 L896 |
| Rack-local PUT preference; cuObject PUT destination before RDMA; per-upload server affinity for multipart (q182) | MVP §12 L906, L912, L916 |
| Delivery paths; gateway split; descriptor lifetime; no redirects | MVP §12 L922-L930 |
| Same-DPU parity | MVP §12 L938 |
| cuObject for client RDMA; transfer table | MVP §12 L942-L949 |
| Relay windows, no whole-object buffering | MVP §12 L952 |
| Final-validation permit; direct upload validation | MVP §12 L954 |
| Explicit fallback only; no transport change after partial RDMA | MVP §12 L958 |
| Routing per operation class | MVP §12 L964-L967 |
| Degraded behaviour, stale location | MVP §12 L969 |
| No splice after first byte; ambiguous retry reconciliation | MVP §12 L971 |
| Operation-to-rights mapping; authorization-aware LIST; token binding | MVP §13 L987, L993 |
| Third-party S3 backup destination qualification | MVP §14 L1003 |
| Schemas outside the data path | MVP §15 L1061 |
| Billing outage not an S3 dependency | MVP §15 L1067 |
| Log fields and redaction | MVP §16 L1089 |
| LB metrics | MVP §16 L1099 |
| HTTPS vs cuObject reported separately | MVP §16 L1103 |
| Audit reserve behaviour to be defined | MVP §16 L1195 |
| Overload returns retryable errors | MVP §18 L1237 |
| Qualification axes (clients, sizes, requests) | MVP §18 L1244-L1247 |
| LIST p99 target; pagination | MVP §18 L1264 |
| Correctness at every performance level | MVP §18 L1266 |
| S3 conformance suite as regression consumer | MVP §18 L1270 |
| Mandatory tests 1, 2, 4, 6, 7, 9, 11-14, 21, 25, 27, 33 | MVP §18 L1295-L1340 |
| Missing capabilities explicit | MVP §20 L1420 |
| CP-021 keeps SigV4; identity calls not per chunk | MVP §20 L1428 |
| Extraction table: S3 to CP-021, kernel keeps admission/commit | MVP §20 L1466 |
| Core S3 independent of bucket packages | MVP §20 L1483 |
| `ProtocolAdapter`; tenant `Continue` never grants | MVP §20 L1492 |
| Hook subset; bounded HEAD/LIST | MVP §20 L1507 |
| Checks at data-serving worker; segmentation not object limit | MVP §20 L1524 |
| Unselected services add no S3 callback | MVP §20 L1552 |
| Stage definitions and exit evidence (TLS/SigV4 M1; RDMA M2) | MVP §21 L1560-L1573 |
| Kernel validates canonical S3 operations before protected data | MVP §21 L1584 |
| cuObject mapping resolved in M0 | MVP §22 L1593 |
| Cloudian reference matrix pin | MVP §23 L1680 |
| Management bucket operations share canonical authority | ADMIN §1 L15; §4 L146 |
| Host independent of CP-021 | ADMIN §1.1 L21 |
| S3 listener absent without CP-021; no empty list substitutes | ADMIN §1.1 L42 |
| Admin rights are not data rights | ADMIN §2 L87 |
| Admin credentials distinct from S3 credentials | ADMIN §3 L96 |
| CP-021 is the SigV4/presigned plugin; caches avoid IdP round trips | ADMIN §3.1 L128 |
| No arbitrary keys in management URLs; bodies via S3 | ADMIN §9.1 L271 |
| `N/s3-capabilities`; endpoints; credentials; writer locks; handler-bound config | ADMIN §9.2 L277-L283 |
| Coverage manifest links S3 entries and tests | ADMIN §10 L374; COV §3 L73 |
| Healthy empty host; data functions unavailable | MKT §1 L27 |
| Ordinary reads return accepted bytes | MKT §1 L46 |
| Policy before payload; bodies out of plugin RPC | MKT §2 L63 |
| Pipeline identical across entry points | MKT §6 L192 |
| Hook semantics (`get.admit`, `mutation.admit`, `head.admit`/`list.admit`) | MKT §6 L203-L214 |
| PUT sequence and multipart pinning | MKT §6 L232-L237 |
| Guards cannot be bypassed by tokens or addresses | MKT §6 L247 |
| Publication modes; quarantine; multipart ETag | MKT §7 L255-L263 |
| Derived views; ranges; no header before gate | MKT §8 L269-L275 |
| Representations read via S3 | MKT §9 L344 |
| No silent transport downgrade; no rkeys | MKT §9 L414 |
| Protocol adapter evidence; CP-021 not a session issuer | MKT §9 L423, L434 |
| TLS inspection preserves CP-021 semantics | MKT §9 L456 |
| Data-serving endpoint enforcement; segmented transfers | MKT §12 L610, L614 |
| No marketplace call per S3 request | MKT §13 L628 |
| CP-021 workstream definition and tests | CPD §4 L161 |
| CP-021 release gate includes pre-auth limits | CPD §6 L242 |
| CP-001 not SNS/SQS; CP-002 not required for LIST; CP-003 does not redefine DeleteObjects; CP-004 action set | CPD §3 L99-L115 |
| Plugins cannot register routes or override S3 | FPC §3 L48 |
| FF-015/018/022/023 extend CP-021 | FPC §7 L130-L138; COV §6 L177-L185 |
| No false SSE claims; KMS not a raw-path dependency | FUTURE-FEATURES §FF-023 L192-L194 |
| CORS never replaces authorization | FUTURE-FEATURES §FF-018 L164 |
| Dev mode is not a second permissive S3 | PDE §3 L64 |
| `D/runs` real S3 workloads; scenarios; crash distinctions | PDE §4 L85; §6 L129-L131 |
| DEV-0 installs real CP-021 slice | PDE §7 L145 |
| No per-GET console dependency | DIST §4 L123 |
| Zero-plugin host valid; path parity tests | COV §3 L77, L91 |
| Discovery never returns private TLS keys | COV §9 L222 |
| Inspection profile qualification; proxy context never replaces SigV4 | NVI §5 L152 |
| Confidential: same S3 engine; no baseline terminator; opaque host names; no ciphertext to unmodified cuObject clients | CONF §1 L21; §1.2 L56; §5.5 L235-L237; §6 L304; MVP §21 L1576 |
| Pre-auth abuse budgets and Test 33 | CHECK §H2 L64-L68 |
| 0-RTT default-disabled | CHECK §Recommendations M1 L86 |
| General-purpose S3 only; five interface audiences; standard wire API class | MVP §7 L504; MKT intro L7; CPD intro L7; COV §1 L19 |
| No second commit protocol in S3 handlers | MVP §4 L341 |
| Object version and multipart record keys | MVP §6 L474, L478 |
| Encryption change via new bucket adds no cross-namespace COPY; KMS PQ does not upgrade S3 TLS; TLS group pin in manifest | MVP §10 L655, L730, L722 |
| Windows ACLs separate from S3 grant ACLs; descriptor inheritance on copy | MVP §13 L979, L985 |
| Telemetry congestion/loss never starves or stops S3 | MVP §16 L1173, L1193 |
| Chunk size independent of part size and wire window | MVP §18 L1231 |
| CMX not implied by S3 compatibility | MVP §19 L1406 |
| Kernel retains canonical bucket config, cursors, job fences | MVP §20 L1479 |
| M0 stop/go; data disk ownership | MVP §21 L1582; §1 L48 |
| Stable version IDs for downstream export; no unusual limits; global S3 locks; no sticky sessions | MVP §22 L1622, L1624, L1627, L1633 |
| Bucket owner on create; policy route | ADMIN §4 L146-L147 |
| Standard-versus-management parity tests | ADMIN §10 L376; MVP §18 test 36 L1346 |
| CP-021 plugin class; kernel owns publication; no tenant dlopen | MKT §1 L35; §3 L79, L114 |
| Derived outputs: dependency policy, cache isolation, budgets, cuObject length caveat | MKT §8 L269-L275; §9 L335; §12 L608 |
| Ordinary HTTP clients never acquire RDMA via plugins | MKT §12 L614 |
| Test runners and acceptance 5/7 | MKT §11 L583-L587; §17 L745-L747 |
| FP-01 is not an S3 extension point | CPD §7 L287 |
| PDK keeps canonical schemas | PDE §4 L78 |
| Resolvers cannot invoke S3 processing | PCFG §5 L101 |
| CP-004 lifecycle binding; FF-004 events; FF-003 checkpoints; FF-015/017/022/023/024 | COV §4 L104; §6 L165-L186 |
| No benchmark-control endpoint in the payload path | COV §10 L246 |
| Confidential stage-bound extensions; Arm64/x86_64 parity; CVM excludes GPUDirect; transfer capability binding | CONF preamble L11; §7 L316; §3.4 L138; §6 L296-L306 |
| ProtocolAdapter is a proposed greenfield contract; external anchors for limits and file-protocol locking | CHECK §Local Anchor Table L155; §External Anchor Table L221, L230, L231, L239 |
| Internal XFS segment files never exposed | FUTURE-FEATURES §FF-009 L108 |
| Checkpoint publication and temporary credentials | FUTURE-AI-DATA-CENTER-PLAN §4 L60; AI-DATA-FACTORY-FEATURE-GAPS §3.1 L67 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-07/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze |
| 0.1 | 31 October 2026 | Verification pass (version unchanged, still pre-freeze): corrected citations (log redaction L1089, raw-path KMS independence MVP §3 L274 / §18 test 34 instead of ADMIN §3 L96, CHECK anchor L155, cuObject hint rule L952, M0 stop/go L1582); retagged PROXY-based budgets and per-list-kind page limits; removed invented cuObject header direction; withdrew this seam's own continuation-token byte layout in favour of SEAM-02/SEAM-03 (OD-S3-30); made the stage table honest about fsp01 (host-exported NVMe-oF disk cannot give M0 disk-ownership or M1 "no host storage process" evidence); added coverage rows, INV-S3-46..51, CT-S3-41..46, OD-S3-28..30 |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (version unchanged, still pre-freeze): `NormalizedOperation.deadline` (tag 14) is a process-local monotonic `nv_stx_errors::Deadline`, never serialised, carried across processes only as SEAM-08 `budget_ms` (SEAM-20 OD-ERR-07 decided (a)); SEAM-06 `TrustedTime`/`QualifiedNow` replaces the undefined `TrustedClock`, the fsp01 DEV-0 plan uses `development_test_clock` or an authenticated source instead of setting the realtime clock, and OD-S3-23 adds `TrustedTime` placement on nv-stx-lb (OD-LK-08); §3.23 uses SEAM-20 kinds and non-normative client guidance, adds `OperationAborted` for fenced tokens and `InternalError` for integrity failure and unknown outcomes, registers CP-021's own codes in `schemas/errors/s3.v1.toml` (domain `0x07`), and extension headers carry registered code names (`S3_LIST_SCAN_BUDGET_EXHAUSTED`, `TR_PATH_UNAVAILABLE`, `TR_REQUIRES_HTTPS`); quota/staging reservation moved to W1 in the storage worker after SEAM-08 `Dispatch`, with `100 Continue` only after `Accepted`, and the PUT, multipart and LIST sequences route metadata writes through `Dispatch`; `SigningKeyGrant` gains `restriction` and `not_after_ms` (end of scope date + 7 days + 15 min) as the single definition SEAM-14 references; `S3OperationId` is the `0x0001`-`0x7FFF` data range of SEAM-02 `OperationCode`, `0x8000`-`0xFFFF` reserved for SEAM-17; `ProtocolAdapter` is owned here in `nv-stx-s3` with a trait sketch, and `cp-021-s3` owns no seam |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `x-amz-request-id` and XML `<RequestId>` carry the canonical SEAM-02 `rq_` text of the `RequestId` (bytes = TEL root trace ID) instead of hex (§3.9 tag 3, §3.22, INV-S3-40, CT-S3-32, PUT sequence); S3-domain ordinal 31 `S3_PREAUTH_BUDGET_EXHAUSTED` retired before first use in favour of SEAM-21 `ADM_PREAUTH_BUDGET`, with the budget model credited to SEAM-21 and the values kept here (§3.3, §3.23); `InvalidArgument` row adds kind `limit_exceeded` (SEAM-20 §3.20 default); the nv-stx-lb CP-019 adapter sentence lists SEAM-03 §3.16's closed set (`ResolveRead`, `PageWindow`, `SubscribeInvalidations`, `LookupCredential`, `ReadPolicyState`, `LookupLimits`, `ReadTimeState`, write-only `AppendMeterCheckpoint`) instead of a four-operation list and "never writes" (§3.27); `nv-stx-s3` crate edges: `SigningKeyProvider` returns the S3-owned `SigningKeyError`, `SigningKeyGrant` uses SEAM-02 `CredentialRef` plus `principal` and the S3-owned `CredentialRestrictionView`, `EndpointBindingRef` is defined here from SEAM-02 `EndpointBinding`/`NamespaceScope`, `TrustedTime` comes over the SEAM-01-listed edge `nv-stx-s3` → `nv-stx-locks`, and the provider is an adapter in nv-stx-lb over SEAM-14's `CredentialAuthority::derive` so `nv-stx-auth` never depends on `nv-stx-s3` (§3.1 Cargo sketch `seams-consumed`, §3.6.4, §3.6.5, §3.9, §11, §13); ignored-header metric renamed `nvstx_s3_ignored_headers_total{op}` and registered in SEAM-18 `metrics.v1.yaml` (§3.10); public version ID format follows SEAM-02 OD-DM-02 (a) (`null` or `1` + 26-character base32 of the generation, decoded by SEAM-03), with §3.10, §3.12, INV-S3-39 and §7 qualified accordingly; §3.6.3 and OD-S3-23 context updated to SEAM-06's current OD-LK-08 default (evaluator in nv-stx-lb too; OD-S3-23 default unchanged) |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): the per-alias endpoint projection of §3.5 is named `EndpointAliasBinding` (formerly `EndpointBinding`, a name that now belongs only to SEAM-02's `(EndpointId, EndpointGeneration)` pair used in `EndpointBindingRef`); its `generation` is `EndpointGeneration`, its `state` SEAM-12 `EndpointState` and its `security_profile` `(NamespaceProfileId, ProfileVersion)` (replacing the undefined `NamespaceSecurityProfileRef`); the struct is declared in `nv_stx_net::endpoint` beside its only producer `project()` (SEAM-12 §3.8.6; no `nv-stx-s3` ↔ `nv-stx-net` edge, SEAM-01 §3.3); `resolve` returns `(EndpointAliasBinding, AddressedTarget)`; §3.1 and §11 updated |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: §3.6.4 adapter builds `SigningKeyGrant` from the SEAM-03 `CredentialAnswer` (filled by nv-stx-storage from SEAM-14 `DerivedSigningKey`) and maps a failed lookup's registered SEAM-14 code, carried as a SEAM-20 `ErrorStatus`, into `SigningKeyError`; §11 SEAM-03 row: `LookupCredential` (C2 method 4) takes access key ID, date and region and returns `CredentialAnswer` as plain values with this seam's bounds; `EndpointAliasBinding` rename and typing (§3.1, §3.5, §11, row above); no OD, INV or CT ID changed |
| 0.1 | 31 October 2026 | Citation correction (no contract change): three references to a SEAM-21 subsection 1.2 now cite SEAM-21 §1, which has no numbered subsections |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): `libcuobjserver` qualification and the §9 fsp01 description name the D26 pin (DOCA 3.5.0098, Ubuntu 24.04.4); the §9 DEV-1 flood note follows D25 (`card-guard` heartbeat, throttle-signal pull-back); version unchanged (editorial, no contract change) |
| 0.2 | 2 November 2026 | WP-D0-16 P1b (lane nv-stx8, held for review; reviewer nv-stx, SEAM-20 owner). Three new S3-domain codes ruled by the SEAM-20 owner: §3.23 ordinal 33 `S3_PAYLOAD_MODE_NOT_IMPLEMENTED` and 34 `S3_PRESIGNED_NOT_IMPLEMENTED` (`unsupported_feature`, `501 NotImplemented`: the trailer modes and presigned authentication before DEV-1, refused before any lookup, §3.6.1), and 35 `S3_AUTHORITY_HEADER_UNSIGNED` (`invalid_argument`, `400 InvalidRequest`), all non-retryable. INV-S3-25 is widened from the writer-lock token ([ARCH] unchanged) to every `x-nv-stx-*` request header [PROPOSED]: an unsigned one refuses the request at Authorization parse time with code 35, before any credential lookup (the `x-nv-stx-processing-state` row of §3.10 says so too). New CT-S3-47 (both halves, plus the code and status pins read from this section and the fragment). `schemas/errors/s3.v1.toml` is created (domain `0x07`, ordinals 1-30 and 32-35, ordinal 31 `reserved`, kinds as §3.23, retry and effect each kind's default); it carries no per-code `s3` field yet because the SEAM-20 generator refuses one until §3.20's table is registered, so this section's `s3` column stays the source (note under the §3.23 table). `crates/nv-stx-s3` `SEAM_VERSION` 0.2; CP-021's `SigV4Error` renders 33, 34 and 35 |
| 0.3 | 3 November 2026 | D36 D5 (lane nv-stx7, routed by the XO on 3 November 2026; consumer nv-stx8's `Dispatch.op`, SEAM-08 0.5 §3.28). **§3.9.1, the `NormalizedOperation` wire form v1:** a `nvstx-dcbor-v1` map keyed by the §3.9 tags, ≤ 16,384 bytes, tag 14 never encoded, covering the S2b-2 subset: PutObject single shot and GetObject with one range. The decoder fails closed and the encoder holds the same rules. The key is byte-exact. Evidence is not authority. An unknown key is refused, so new tags are sent only behind a SEAM-08 feature bit or a required capability (§5 "new optional fields use new tags" made precise). One encoding per operation: an empty optional array is absent, never present and empty (nv-stx8's consumer review). New code `nv_stx_s3::{op, wire}`, with the edge `nv-stx-s3` → `nv-stx-dcbor` (L2 → L1). **Added:** CT-S3-48 (oracle `tools/fixture-ref/s3_operation_ref.py`), `schemas/s3/normalized-operation.v1.cddl`. No INV, OD, error code, operation ID or [ARCH] statement changed |
| 0.4 | 4 November 2026 | WP-D0-16 P5-3d-0 (lane nv-stx8; accepted by nv-stx as the SEAM-07 owner; XO's revised ruling of 4 November 2026 that the bed nv-stx-lb's not-ready `503` carries a real minted `RequestId`). **§3.22 `x-amz-id-2` row:** the header is emitted once the SEAM-13 member secret exists and is absent until then; while absent, the XML `<HostId/>` of a non-HEAD error body is empty, `x-amz-request-id` and `<RequestId>` stay present on every response (INV-S3-40 unchanged), and neither value is ever derived from a substitute (the request ID alone, a node name, a hard-coded key). §3.10's emitted-header list points at that condition, §9 gains a stage note, and the §11 SEAM-13 row names the member secret as a dependency. Narrow and [PROPOSED]; no INV, CT, OD, error code, operation ID, schema shape or [ARCH] statement changed (SEAM-13 is named as the future owner of the member secret, with no change to it). **§3.3 pre-authentication memory (nv-stx's SEAM-07 ruling of 5 November 2026, XO position (c)), [PROPOSED].** (1) New row "ClientHello declared length", 16,384 bytes: nv-stx-lb checks the first record's 9 header bytes before any byte reaches the TLS stack, because rustls joins a message of up to 0xffff bytes before it can refuse it (without the cap, a 0xfff0 ClientHello held 103,328 requested bytes); a refused record is closed with no alert (TCP RST) and logged under its reason (counted once the SEAM-18 metric exists), with no error code (a protocol limit, not a budget); the first 9 bytes are the TLS stream's, after the PROXY v2 header on `lb.s3.proxied`; a resuming ClientHello counts its PSK against the cap. (1a) Handshake-phase rows (nv-stx's ruling of 5 November 2026 on the gates' HelloRetryRequest finding, options (A) and (A′)): "Client bytes before the handshake completes", 33,800 = 2 × (cap + 4) + 1,024, derived from the cap; the cap now holds for every plaintext handshake message (the post-HRR ClientHello, which was joined to 0xffff, 100,478 TLS-stack bytes); "Encrypted client bytes before the handshake completes", 1,024 (no client auth on `tls.s3`; early data counts under it; rustls skips small rejected early data, so only more than about 950 bytes is refused; INV-S3-04, INV-NET-06). The three rows are protocol limits, an explicit exception to the `ADM_PREAUTH_BUDGET` rule (SEAM-21 §3.16 reads with it; its owner notified). Per-message bounds because rustls's receive buffer doubles to 64 KiB once a partial message passes 28,672 bytes (measured: 51,366 at 28,600 declared, 100,518 at 29,000). Refusals `client_hello_too_long` and `handshake_bytes`, TCP RST, no code. Proof routes stated: measured for the HRR cases and the 33,796/33,801-byte edge with a pipelined request; construction for the encrypted second flight; a post-handshake handshake message during the head read is an open NO DATA follow-up (lane nv-stx8), not bounded by these rows, measurement-blocked with its route pending the operator; and the TLS row is not proven for a plaintext first flight whose messages are split across records (an open, unmeasured hypothesis, expected ~100 KB, noted on the TLS-stack row; follow-up owned by lane nv-stx8, with the owner's fix (1): a held-bytes bound below 28,672 derived from rustls's growth step and read reserve; a record-layout rule rejected). The 768 MiB aggregate excludes both open items and aws-lc's heap. (2) The single "Pre-auth memory per connection" row (64 KiB) becomes three: lb-owned 36 KiB, TLS stack 60 KiB, total 96 KiB. Each is a measured, owner-attributed figure (SEAM-01 0.59 `attribute`; worst cases 33,852, 58,466 and 85,486 bytes; the TLS margin is 2,974). The scope is the Rust global allocator from accept to the SigV4 verdict, an upper bound to the end of the handshake plus the head read's own buffers; aws-lc's C heap and the kernel's buffers are named as unmeasured, and the figures are never RSS; SEAM-21's `per_connection_memory` is the total row. The aggregate is 768 MiB, inside the lb's 2 GiB preset (SEAM-19 §3.8 unchanged; no configuration key carries the value). The lb-owned row drops when the head is parsed without the lb's own copy, and is never raised back. No INV, CT, OD or error code changed. The version stamps are derived by `cargo xtask seam-stamp` in the train's stamp PR (SEAM-01 0.57) |
| 0.4 | 5 November 2026 | C2a (lane nv-stx8, with SEAM-20 0.24; nv-stx's ruling as SEAM-07 owner of 5 November 2026 that C2a carries this text so that no stale window opens; number assigned by the XO, whichever of C2a, #608 and C2 merges first takes 0.4 and the others renumber at rebase). §3.23's "The `s3` override column and the fragment" note: `schemas/errors/s3.v1.toml` now carries a per-code `s3` field wherever the column differs from the kind's SEAM-20 §3.20 default (23 codes; ordinals 9, 16, 20, 23, 26, 27, 28, 30, 32, 33, 34 carry none). The column stays the one source: the SEAM-20 generator reads the catalogue from this document and `ct_err_04_s3_overrides` compares every row's effective rendering with it. `nv_stx_errors::map::s3::to_s3` renders it; CP-021's `SigV4Error::s3_error` stays checked against the same column by `ct_s3_02` until C2's renderer replaces it. No code, ordinal, kind, S3 code, status, INV, CT or OD changed |
| 0.5 | 5 November 2026 | WP-D0-16 P5-3d-0 follow-up of #608 (lane nv-stx8, SEAM-07 owner; operator ruling of 5 November 2026, 09:04 AEDT, route (1); the XO's final ruling on Q1 and Q2 and its Q10 conditions, 5 November 2026; the owner's fix (1)). **§3.3 new [PROPOSED] row "rustls receive-buffer use before the SigV4 verdict (handshake and head read)", < 28,672 bytes** (`used`; 32,768 − 4,096: the 32 KiB capacity class of std's amortized `Vec` growth from rustls's 4,096-byte read size, derived, never a literal). From the first record until the head is read, nv-stx-lb keeps reads record-granular and charges every byte handed to rustls (headers before they are handed, bodies on their header, no per-record overhead credit) with one tracker, created for the handshake and handed over to the head read with what it holds (never reset at the handoff). Resets: in the head read, at the first record boundary after plaintext was taken; in the handshake, after a record that leaves no handshake message open and is a ChangeCipherSpec, or a handshake record that ended before nv-stx-lb saw its server write an encrypted record (followed over its own output). Alerts, encrypted records and handshake records after that write never reset: the trial-decryption hazard this closes is a HYPOTHESIS from reading the rustls 0.23.46 source, not measured. A charge that would reach the bound is closed with no alert (TCP RST), nothing rendered, no error code, logged `handshake_bytes` (handshake, the owner's fix (1)) or `head_held_bytes` (head read). PRESERVE: a first flight's window of 16,398 as clients frame a ClientHello at the cap, any framing of up to 2,456 records; up to 12,265 bytes without plaintext before a 16,406-byte head record (12,191 in the first window with SHA-384's 74-byte Finished, 12,207 with SHA-256's 58). Refused by design, classified by the SEAM-07 owner as unsupported streams outside INV-S3-09's scope: no supported client sends them, and none is an exception to INV-S3-09 or SEAM-21 INV-ADM-22. Q8 (head read) is held bytes plus the next record's header and body reaching 28,672, for example a run of 12,266 or more without plaintext before a 16,406-byte record, which may carry plaintext. Q9 is a handshake window of 28,672 or more. Q12 is records after the server's encrypted flight with no ChangeCipherSpec. SEAM-21 is not edited; its owner adds a pointer at its next revision. The row bounds the receive buffer's use only; the TLS heap total is construction only, unmeasured. 0.4's two open items, the post-handshake handshake message during the head read ("Not bounded") and the split-message plaintext first flight ("Not proven", #608's HIGH-1, a hypothesis from source), become "Construction, unit-level, not a wire measurement": the evidence is unit tests on nv-stx-lb's own accounting (the tracker on plain integers; the head read with no TLS; standard rustls clients over a real socket at a lowered test-only `Limits.held_below`, #608's case (vi) configuration reused under a drift guard); no test sends crafted records to rustls, and the wire items are NOT RUN. The TLS-stack row's note becomes "bounded by construction; TLS heap share not measured". It rests on rustls 0.23.46 / tokio-rustls 0.26.6 source facts and the pinned toolchain's `Vec` growth, guarded by a version-pin test that also asserts `tls.s3`'s `send_half_rtt_data` false and `max_early_data_size` 0. The measured figures are re-taken with the bound in place (TLS worst case 58,514, margin 2,926); the aggregate text now says ≈ 1.10 GB without the bound (an estimate), not 820 MB. Still open: P5-3d's body phase, the SEAM-18 metric row. No INV, CT, OD, error code, operation ID, configuration key or [ARCH] statement changed. The version stamps are derived by `cargo xtask seam-stamp` in the train's stamp PR (SEAM-01 0.57) |
| 0.6 | 5 November 2026 | C2 (lane nv-stx8, held for review; reviewer nv-stx as SEAM-07 and SEAM-20 owner; owner rulings Q-f, Q-g and D8b of 5 November 2026; the version is fixed at the rebase that ends the draft). **§3.9:** the `ProtocolAdapter` sketch is replaced by the implemented family: `ProtocolAdapter` (`adapter_digest`, `instance_generation`) and the object-safe `S3ProtocolAdapter` (`parse_head`, `precheck_time`, `verify`, `normalize`, `body_validator`, `normalize_control` defaulting to 501, `render_error`), with `ConnectionContext`, `ParsedRequest`, `ErrorTarget`, `S3Error`, `S3Response`, `BodyValidator` (`feed` → `Fed`, `finish` → `FinalValidation { decoded_length, received_digest }`); time is SEAM-06 `QualifiedNow`, not `&dyn TrustedTime`; the rules fix the pre-lookup order, the trust note (the static link, not the adapter's own digest, makes it the configured module), the grant re-fetch and its body codes (another namespace `AUZ_NAMESPACE_MISMATCH` first, another credential, generation or principal `AUZ_POLICY_CHANGED`), the head-only expiry rule (binding check 3, `not_after_ms <= QualifiedNow.upper` → `AUZ_CREDENTIAL_REVOKED`; after the decision G2 at publication, once P5-3d-3's `mint_request_context` binds `Credential(c)`), and the exhaustive operation → `S3Resource` map. CP-021 implements it as `Cp021Adapter`. **§3.5:** step 4 interim note, virtual-hosted is 501 until P5-3d-2. **§3.10:** the Q7 rule for stored `x-amz-meta-*` on GET (token names, RFC 9110 field-values, others omitted and counted in `x-amz-missing-meta`). **§3.22:** `<Message>` is the registry template with the placeholder fail-safe, every `InternalError` renders "Internal error."; `<Resource/>` empty until P5-3d-3; the nv-stx detail never carries the two SEAM-14 credential codes, the two binding codes `AUZ_NAMESPACE_MISMATCH` and `AUZ_SERVICE_NOT_ASSIGNED`, or an `ERR_CONCEALED_*` name, checked by `nv_stx_s3::exposure::check_exposable`; the interim `NoSuchKey` for an absent bucket on an object operation until P5-3d-2. **§3.23:** new ordinal 36 `S3_CHUNK_FRAMING_INVALID` (`payload_invalid`, `InvalidRequest`, no `s3` field; registered in `schemas/errors/s3.v1.toml`) and the OD-MD-33 interim for PutObject (ordinal 27, 501), plus the other §3.10 headers 0.6 does not serve (SSE, grants, a non-`private` ACL, Object Lock, tagging, website redirect, MFA, expected owner: 501; a storage class other than `STANDARD`: 400); the cuObject headers `x-amz-rdma-token`/`x-amz-rdma-reply` are 501 `S3_CUOBJECT_NOT_QUALIFIED` before qualification, and a signed `x-nv-stx-lock-token` (PUT) or `x-nv-stx-processing-state` (GET) is 501 until the operation model carries it; a PutObject with several refused headers gets one code by precedence, not header order (cuObject, named-header 501, storage class, user metadata); `x-amz-checksum-mode` on GetObject is an accepted no-op while no checksum is stored, and the change that stores checksums gates it first. **§10:** new CT-S3-49; CT-S3-47 also runs through the trait. Dependent text: SEAM-01 (`QualifiedNow` for the nv-stx-s3 → nv-stx-locks edge), SEAM-16 (the `nv-stx.protocol.s3.v1` row names `S3ProtocolAdapter`). No INV, OD, S3 operation ID or wire field changed |
| 0.7 | 5 November 2026 | WP-D0-16 P5-3d-2, the lb's S3 front end up to "authenticated and authorized" (lane nv-stx8, the owner; DRAFT on the #652 + #673 base; the version is fixed at the rebase that ends the draft). Text for the interims the slice implements; no ID, code or ordinal is added, retired or renumbered except CT-S3-50; no [ARCH] statement changes. **§3.2:** the interim front-end note: (1) the operation gate after `parse_head` (501 `S3_OPERATION_UNSUPPORTED` before the time precheck, any lookup or `verify`; INV-S3-22); (2) keep-alive only for a parsed, body-less request without `Connection: close`, with pipelined heads answered in order, each with its own `RequestId` and under the head phase's held-bytes bound; (3) an SNI the leaf covers but no alias matches is a rendered post-handshake 421 until the certificate resolver and the directory share one source (the diagram's handshake close is the target). **§3.3:** a new row, "Requests per connection" (100; the last response carries `Connection: close`). **§3.5:** the step 4 interim note still holds after P5-3d-2 (virtual-hosted stays 501: the bed directory has no `styles`), and a new rule for the lb's bed endpoint directory (`identity.files.endpoints`, `nv-stx.lb-endpoints.v1`, dev trust domain only, SEAM-03 OD-MD-29; a subset of SEAM-12 §3.8.1's fields, so step 6 is not enforced by the interim; matching is step 2, an exact alias over every entry, before step 4, one label under an alias, never file order: fix round 1, CYW HIGH-1). **§3.6.3:** "the system realtime clock is never a source" keeps its rule and names its one bed exception in a new row: SEAM-06 OD-LK-25's `system-bed` producer, only in a `bed-file-identity` build on a `dev-<id>` trust domain and only for two head-time uses that read the same interval (the skew check, and head-time credential validity: §3.9 binding check 3 and the lb grant cache's `not_after_ms` bound; both only refuse, credential validity at or past `upper`, never extend anything, and never decide a lease, retention, Object Lock, writer lock or publication guard; a host clock error moves bed credential expiry by at most that error; fix round 1, SECURITY MED-1, XO GO of 5 November 2026), with host clock sync a hard dependency enforced by the P5-3d-5 bed launcher (SEAM-06 §3.15.6), refused at start on any other trust domain (`LbConfigError::BedClock`, the unregistered SEAM-19 §6 name `DEP_CONFIG_INVALID`, an error log naming OD-LK-25; exit 78, nothing bound), and no fallback (no producer is 503 `AUZ_TIME_UNTRUSTED`). **§3.6.4:** a pointer to SEAM-14 §3.8's ring-outage concealment rule (SEAM-14 0.10, INV-AUZ-41): the lb's provider never serves a cached grant past `not_after_ms` (#673 review, nv-stx7 LOW-2). **§3.22:** the "Missing bucket" interim row now says what is true: P5-3d-2 supplies the bucket fact (`ERR_CONCEALED_NOT_FOUND`) but keeps the operation's `NoSuchKey`, because `ErrorTarget` has no bucket resource; a foreign namespace's bucket answers as an absent one. **§3.23:** the PutObject precedence sentence continues past the user-metadata checks in CP-021's `put_args` order: the length (`S3_MISSING_CONTENT_LENGTH`), `Content-MD5` (`S3_DIGEST_MALFORMED`), `Content-Type` (`S3_HEADER_UNSUPPORTED`) (#673 review, nv-stx LOW-2). **§3.9 "Body" (#673 rev7 review, nv-stx's SEAM-20 §3.20 note):** this slice calls no `body_validator`, so CP-021's direct 503 on a changed grant stands; P5-3d-3, which wires the body, decides whether the lb refreshes once internally first and states it here (the §3.9 text itself is #673's and is not edited by this change). **§3.23 (deferral):** `x-amz-expected-bucket-owner` and `x-amz-source-expected-bucket-owner` stay 501: P5-3d-2 supplies `bucket_owner` in the `ReadPolicyState` answer but does not compare it with the header; a later P5-3d slice does (a mismatch then 403). **§3.9 (the adapter's holder):** "nv-stx-lb holds CP-021 as `Box<dyn S3ProtocolAdapter>`" becomes "holds the statically linked CP-021 (the concrete `Cp021Adapter` since 0.7; the trait stays object safe)", in the §3.9 sketch, the s3-api skill and the `nv-stx-s3` `adapter` module doc. CT-S3-49's "until P5-3d-2" phrases (virtual-hosted, absent bucket) are read through the §3.5 and §3.22 notes above; the row itself is #673's and is not edited here. **§10:** CT-S3-50, the front end's both-halves test (pipeline units over a real session and storage double, the connection loop over real rustls, the start path, the real binary, and CP-021's `verify` scope check, SECURITY low-2 of #673). **§3.9 binding check 6 at the lb (fix round 3, the SEAM-14 owner's review of #701, MED-3):** the lb carries the restriction of the grant `verify` accepted (the first fetch, or the refetch after a mismatch; never fetched again) to the decision and, after `ReadPolicyState` answers the bucket (an absent or foreign bucket still answers as absent first, INV-S3-14) and before the evaluator, refuses `AUZ_DENIED` (403 `AccessDenied`, byte for byte the evaluator's deny) unless, for every (answered `bucket_id`, SEAM-14 §3.10 action text) pair the request touches (one for Get/Head/Put; a COPY's two, source read and destination write, owed with the copy slice), the bucket is in the restriction's buckets and the action in its actions; `None` is the only "unrestricted", an empty list matches nothing, an empty pair set refuses, an operation with no answered bucket matches nothing on the bucket axis, and the check runs in the lb's pipeline, never inside an evaluator, so no evaluator can widen it (SEAM-14 owner ruling; the §3.11.1 sentence is the SEAM-14 owner's to write). Owed, not done in #701: (a) a pipeline-level DENY for a restricted key on ListBuckets, owed to the slice that opens ListBuckets past the op gate (until then the op gate answers it 501 before any lookup, and only the unit test covers the bucket-less case); (b) a PRESERVE where a restricted key does a GET on its own bucket and action and gets real bytes, owed to P5-3d-3b's data path (#701 asserts the authorized 503 `DEP_NOT_READY`, byte for byte the unrestricted owner's). **§3.6.4 (the `LookupCredential` answer's integrity, fix round 3e, the SEAM-14 owner's revised ruling on G2, with the SEAM-03 owner's agreement; it replaces the 3b/3d clause, which answered 503 `AUZ_DEPENDENCY_UNAVAILABLE`):** the lb's provider asks C2 under the endpoint's namespace, so an answer naming another namespace is the peer breaking the SEAM-03 contract (INV-MD-34) and not SEAM-14 binding check 2. Before anything is taken from the answer or cached, the lb answers it **exactly as an unknown key**: 403 `InvalidAccessKeyId` (`AUZ_CREDENTIAL_UNKNOWN`), byte for byte a real unknown key's response on the same endpoint (status, code, body and headers) but for `x-amz-request-id`, on both paths: the grant cache's own check, and the live META path, where SEAM-03's decoder refuses the answer first. Any other answer than a miss's would tell a client that the key exists in another tenant's namespace (SEAM-14 INV-AUZ-41; INV-S3-14). Nothing is cached, positively or negatively: the key's entry is evicted as an unknown credential's, and the next request looks up again, so a repaired peer serves it. The fault is classified by its cause, never by a count: no number of faults switches it to a 503. The alarm: one error-level "peer contract violation" line (never the access key ID or key material), rate-limited to once per (endpoint namespace, `path`) per 60 s on the provider's boottime clock (a bounded in-memory map of 1,024 keys, the key logged longest ago evicted first; the limiter never waits: it does no I/O and takes its map without blocking (on contention no line is logged and the occurrence is counted only in the per-path counter: the key's entry is untouched, so the occurrence never reaches the key's `suppressed`; fix round 3g, the SEAM-18 owner's ruling. This is the rule of the interim log line only. The A1 admission rule of SEAM-18 0.16 (lane nv-stx7; not yet on main) differs: there a held dedupe set reads as not holding the key, so an unseen key is never suppressed, and when the kind-2 event replaces this line, contention gives a repeat event, never a dropped one; the limiter's `None` is never carried into the A1 producer); the one logged line per window is emitted on the request path, so the SEAM-18 subscriber the lb installs must be non-blocking, and until it exists nothing is written), with fields `path`, `endpoint_namespace` and `suppressed` on both paths, `answer_namespace` on the cache path (`path` = `cache`) and `rule` on the META path (`path` = `meta`); every occurrence is counted per path in process, the suppressed ones too, and no metric is exported. On the META path the lb classifies a decode refusal as a namespace refusal only by the pinned SEAM-03 rule string (`FOREIGN_NAMESPACE_REJECT`, test `a_foreign_namespace_answer_is_rejected_by_its_namespace_rule`), an interim until SEAM-03 gives its decode refusals a typed discriminator. Every other SEAM-03 decode refusal stays 503 `AUZ_DEPENDENCY_UNAVAILABLE` with no alarm: such refusals are peer-protocol faults, CP-019 refuses a malformed stored record on its own side and answers it as unknown (SEAM-14 0.28 site 2), so a well-behaved peer never sends one. Residuals, not claimed closed: the faulty path's latency differs from a true miss's (the response bytes are identical; nothing beyond them is claimed indistinguishable), and the refetch path's 1 s outcome reuse (SEAM-14 §3.8) applies to it as to any unknown-key refetch; and a double fault, a peer that both answers across namespaces and sends an answer outside its SEAM-03 shape, is answered 503 (the shape is checked before the namespace, in SEAM-03's decoder and in the lb's own check), so only under that double fault does a key that exists in another namespace answer differently from one that exists nowhere (a peer that breaks the namespace contract alone answers 403 for both); closing it needs the namespace compared first in SEAM-03's decoder: owed by nv-stx (the SEAM-03 owner), a typed decode-refusal discriminator that checks the namespace before the shape, before the lb runs against a non-bed CP-019 and at the latest by the M0 freeze, and the lb then replaces its rule-string match with it (fix round 3f, F9; until then the test `a_malformed_own_namespace_meta_answer_stays_a_503_with_no_alarm` pins that only the namespace refusal is classified as foreign); and, within one namespace only, a peer that sends a malformed answer for a key that exists in the endpoint's own namespace makes that key answer 503 before any signature check while an absent key answers 403 (a single peer fault, never cross-tenant, and the client must already hold the access key ID; the same class as the OD-AUZ-29 ring-outage residual; owed to SEAM-03 (lane nv-stx), design open: a narrow existence signal, never cross-tenant, needing a non-conforming peer; the SEAM-03 owner settles it in §3.16). Each logged line carries `suppressed`, the occurrences of its (endpoint namespace, `path`) key suppressed since the key's last line (0 on its first line), so the limiter only rate-limits and never samples (SEAM-18 §3.4: WARN and above are rate-limited with an explicit `suppressed` count; fix round 3f, the SEAM-18 owner's review); a contended occurrence that logs no line is a rate-limit outcome counted in the per-path counter, not sampling (SEAM-18 §3.4: "WARN and above are not sampled, only rate-limited with an explicit `suppressed` count record"; the SEAM-18 owner ruled, comment 6662465283, that a contended drop counted per path is that rate limit, not sampling; the record of the contended count is owed to SEAM-18 0.16's kind and counter; fix round 3g); a key whose window has passed but which is still in the map reports its accumulated count on its next line (the expired keys are swept only when the map is full). Three counts stay only in the per-path in-process counter and reach no line: an evicted or swept key's (when the map is full, a new key drops the keys whose window has passed first, then the key logged longest ago; the dropped key's next line starts again at 0), a key's count when no later event of that key arrives (nothing is flushed on stop), and every contended occurrence (on contention even a key's first occurrence logs no line, so a key that never recurs then logs none at all); the SEAM-18 0.16 kind and counter below will carry them. SEAM-14 0.28 states the principle (a key-independent fault is 503 for every key; a per-record fault is the unknown-key answer plus the alarm), and this code is its site 3 (#716). Owed to SEAM-18 0.16 (lane nv-stx7; not yet on main; nv-stx3 owns SEAM-18), never in code before it: the isolation kind `auz.peer.namespace_mismatch` (decoder_rule 1 = credential_answer_namespace, the META path; 2 = grant_namespace, the cache path) and the counter `nvstx_auth_peer_namespace_mismatch_total{path}`; SEAM-18 0.16 bounds kind 2 at 16 events per path per 60 s window plus one overflow event, which the slice that emits the kind adds on top of this limiter. Owed to the lb: assertions of each path's log field set ({`path`, `endpoint_namespace`, `answer_namespace`, `suppressed`} on the cache path, {`path`, `endpoint_namespace`, `rule`, `suppressed`} on the META path) once nv-stx-lb has a shared tracing capture layer (today only `config/tests.rs`'s module-private `StartLog`, used for the start path; the 3e and 3f tests assert the limiter's answer, the `suppressed` value it returns and the counts), with the next P5-3d slice. CP-021's binding check 2 still runs after the signature, as defence in depth, unchanged. **§3.9 (`ReadPolicyState` refusals, fix round 3, MED-2):** a second `MD_GUARD_KEY_UNKNOWN` (the one refresh also refused) renders as the evaluator's 403: the lb answers `AUZ_DENIED` (403 `AccessDenied`, byte for byte the evaluator's deny but for the request id), never a 503 carrying the MD code, which SEAM-03 §6 keeps off the client (the refresh rereads `ReadPolicyState` only, never `LookupCredential`); the lb logs the mapping at warn level with `err.code` and `err.kind`. **§3.2 the P5-3d-3a pipeline order (lane nv-stx8; WP-D0-16 P5-3d-3a, with SEAM-14 0.26):** after `verify` accepts the signature, the lb reads `ReadPolicyState` twice: #1 discovers the bucket ID only, the lb computes the object's policy stripe from it (SEAM-03 §3.8), and #2 names exactly `NsPolicy{stripe}`, `BucketPolicy(id)`, `Credential(c)`, `PrincipalMirror(p)` and `TenantMirror`; a bucket ID or namespace authority view in #2 that differs from #1's is `AUZ_POLICY_CHANGED`, one retry in total per request redoes both reads, so a request makes at most 4 `ReadPolicyState` calls and 2 on the happy path, and a bucket absent in either read answers `ERR_CONCEALED_NOT_FOUND` alike; then `Credential(c)` read at a generation other than the evidence's `CredentialGeneration`, ahead or behind, is `AUZ_POLICY_CHANGED`; then binding check 6 (above); then the kernel's `S3AuthorityInput::bind` → the evaluator → the kernel's `accept_decision` → `AuthenticatedNamespaceAuthority::from_s3`; 3a mints nothing (no request context, no capability; the lb calls no issuer before P5-3d-3b), and `from_s3` refuses `PrincipalFactsMissing` while SEAM-03's `CredentialAnswer` carries no principal kind or home, so the authorized request's 503 `DEP_NOT_READY` comes only after `verify` (a wrong signature is still 403, INV-AUZ-41; tests `inv_auz_41_the_not_ready_503_comes_only_after_verify_accepts_the_signature`, `ct_s3_50_an_owner_get_reaching_from_s3_is_503_not_ready_with_no_context_minted`, `g3_a_policy_change_between_the_reads_is_decided_on_the_second_read`, `g3_a_bucket_id_or_view_changed_once_is_served_and_twice_refused`, `g3_a_missing_bucket_answers_identically_whichever_read_finds_it`, `ct_auz_26_lb_credential_read_ahead_or_behind_is_policy_changed`, `p5_3d_3a_the_lb_calls_no_capability_issuer_before_3b`) |
| 0.8 | 6 November 2026 | Bucket ops PR1 (lane nv-stx3, XO-approved plan `bucket-ops-plan.md`; pilot rule 3, stamped by the daily docs PR). **§3.23:** new ordinal 40 `S3_LOCATION_CONSTRAINT_INVALID` (`invalid_argument`, `InvalidLocationConstraint` 400; registered in `schemas/errors/s3.v1.toml`), raised when a CreateBucket `CreateBucketConfiguration` carries a `LocationConstraint` other than the endpoint's `signing_region` (§3.8 row 2, OD-S3-06's default); ordinals 37-39 are #758's. **§3.9:** `SuccessOutcome` gains `ListBuckets { document }` (`200`, the `ListAllMyBucketsResult` CP-021 builds with `list_buckets_document`), `CreateBucket { location }` (`200`, `Location: /{bucket}`) and `DeleteBucket` (`204`, no body); CP-021 gains the op gate's oracles `create_bucket_args` (no CreateBucket header this version cannot honour: a lock-enabled bucket is `ERR_FEATURE_NOT_INSTALLED` 501 before authorization (SEAM-14 §3.11.1), an ACL other than `private`, grants, SSE, ownership controls and the conditionals are 501), `create_bucket_config` (an empty body, or exactly a `CreateBucketConfiguration` with at most one `LocationConstraint`, at most 1,024 bytes, no DTD, processing instruction other than the XML declaration, comment, CDATA or entity reference: `S3_XML_MALFORMED` otherwise), `delete_bucket_args` and `list_buckets_args` (no body, no query, no refused header). Nothing is served by the lb until PR3 (the op gate still answers 501). No INV, OD or S3 operation ID changes |
| 0.8 | 6 November 2026 | aws-chunked trailer checksums (lane nv-stx3; pilot rule 3, stamped by the daily docs PR). **XO ruling (2026-11-06 18:4x, pilot integrate-first):** OD-S3-15's DEV-1 timing is overridden for the two trailer modes, because a stock aws-cli `put-object` sends `STREAMING-UNSIGNED-PAYLOAD-TRAILER` by default and got 501. **§3.6.1:** `STREAMING-UNSIGNED-PAYLOAD-TRAILER` and `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` are served, with the wire form written out (unsigned chunks carry no extension; one `x-amz-checksum-<alg>` trailer line, then for signed chunks `x-amz-trailer-signature` over `AWS4-HMAC-SHA256-TRAILER\n<date>\n<scope>\n<final chunk signature>\n<hex(SHA-256("name:value\n"))>`), the `x-amz-trailer` and `x-amz-sdk-checksum-algorithm` rules, the CRC32/CRC32C/SHA256 compare before the permit, and the permit's `TRAILER` and `CHECKSUMS` bits; ordinal 33 `S3_PAYLOAD_MODE_NOT_IMPLEMENTED` is no longer raised for them (registered, never reused). **§3.6.1 HTTP framing (found on the b1 bed: botocore sends every trailer PUT with `Transfer-Encoding: chunked`, `Expect: 100-continue` and no `Content-Length`):** CP-021 removes the HTTP/1.1 chunked framing under the aws-chunked decoder (extensions ignored, a trailer field `400` `ERR_MALFORMED_MESSAGE`); the body ends at the last HTTP chunk. **§3.9:** `BodyValidator` gains the provided method `is_done` (default `false`), true once an HTTP-chunked body reached its framed end, so the relay stops reading. **§3.11 and §3.23:** `S3_CHECKSUM_MISMATCH` (ordinal 23) renders `400 BadDigest` (was `400 InvalidRequest`; `s3 = "BadDigest"` in `schemas/errors/s3.v1.toml`, an override SEAM-20 §3.21's `payload_invalid` row already lists); the trailer checksum is validated and not stored (SEAM-03 OD-MD-33 (a)), and a header `x-amz-checksum-*` stays 501. **§12 OD-S3-15:** the trailer timing is decided by the ruling; the algorithm set (SHA1, CRC64NVME), header checksums and storage stay open. No INV, CT or S3 operation ID changes |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 25 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | §3.8 catalogue rows 8 PutBucketPolicy, 9 GetBucketPolicy and 13 DeleteBucketPolicy, the `S3OperationId` codes `nv_stx_s3::op` carries since WP-D0-17 PR-2 (owner text nv-stx8, SEAM-07 owner; operator D38, XO ruling D38.1); clarified in place at 1.0, no ID renumbered |
| 1.0 | 7 November 2026 | OD-S3-20 stays open with an updated interim that records the BF3 MD5 figure (`md-5` 0.11.0, 2.22 ns per byte per A78AE core; WP-M0-10, lane nv-stx7, evidence `m0-crypto-bench-1`, #982), and §8 "Body hashing" carries the nv-stx-lb ETag-hashing budget entry (owner text nv-stx8 via nv-stx7); the client-matrix pin, 5 GiB and BF4 stay owed; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | Header: the machine-readable schemas row names `schemas/s3/client-matrix.v1.toml`, the CT-S3-29 client reference matrix that #1011 added (§9 M0; lane nv-stx); clarified in place at 1.0, no wire change |
| 1.0 | 7 November 2026 | §3.8 catalogue row 55 CreateTenantPrincipal (`POST /?x-nv-stx-principals`, service root, SigV4, namespace owner only, OD-AUZ-30; append-only inside INV-S3-43's range) and the INV-S3-39 exception for its one-time issuance body (owner-authorised 2xx body only, `Cache-Control: no-store`; never headers, errors, logs, audit rows, traces or the mirror row), as #1020 built it (lane nv-stx5; S1.14 task 3 XO rulings of 7 November 2026); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | OD-S3-20 "CopyObject result" pinned (owner nv-stx8, measured on b1 against MinIO RELEASE.2025-10-15 with aws-cli v2, the CRT client and boto3): CopyObjectResult.ETag and the copy's HEAD ETag are the MD5 of the copied content in single-part form for any source; the two 5 GiB CopyObject source rows gain the pilot sentence (the source is gathered whole and one over 256 MiB is refused with 501, `COPY_LIMIT`), still [PROPOSED]; the OD-S3-20 row stays open for the BF4 MD5 figure only; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.22 "nv-stx detail" row: CP-021 emits the `x-nv-stx-error-code` header, never the `<NvStxDetail>` element, for the codes in its exposed list (today `IO_PUBLISH_CONFLICT`), pending OD-S3-02's manifest, and every listed code passes `check_exposable` (INV-S3-14), as #1025 built it (lane nv-stx7); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.8 row 12 ListObjectVersions is served over the C2 ListObjects head scan while every bucket is Unversioned (each head is its key's one version, VersionId `null`, IsLatest true; `version-id-marker` only with a `key-marker`; an empty truncated page is continued at most 10 calls / 2 s, then 503 `S3_LIST_SCAN_BUDGET_EXHAUSTED`, OD-S3-27), as #1043 built it (WP-D3-02 task 7); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | 1.0 clarifications (pilot, rows from #1100, #1102, #1050, #1063, #1066, #1115; owner nv-stx8): §3.3 requests per connection 10,000; §3.14 DeleteObjects per-entry budget; §3.8/§3.15 GetObjectTagging and UploadPartCopy served (S4.6 pilot); §3.23 ordinal 42 `S3_COPY_SOURCE_RANGE_INVALID`; §3.21 the CRC-32C permit digest for unsigned PutObject under SEAM-08 bit 18; clarified in place at 1.0 |
| 1.0 | 9 November 2026 | 1.0 clarifications (pilot, rows from #1586; owner nv-stx8): §3.8 rows 6-7 and a §3.12 row: S3-visible versioning is the SEAM-16 `nv-stx.version-lifecycle.v1` provider (operator directive of 3 November 2026; MVP §6 L494, §7 L509 amended); PutBucketVersioning is a SEAM-08 `Bucket` target (op 5) the node's provider decides, 501 with none installed and 503 with one unavailable; clarified in place at 1.0 |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. §3.10's ignored-headers counter, §11's SEAM-18 row and §13 name SEAM-18's `schemas/telemetry/metrics.v1.toml`; history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1682 (WP-D2-05 task 2 PR-2): §3.8 catalogue rows 56 `CreateDestinationGrant` (`POST /{b}?x-nv-stx-destination-grants=<64 lowercase hex release digest>`, 200 `CreateDestinationGrantResult` with the storage-minted `gt_` ID) and 57 `RevokeDestinationGrant` (`DELETE /{b}?x-nv-stx-destination-grant=<gt_…>`, 204; absent or another bucket's grant concealed as `NoSuchKey`; idempotent), bucket owner only, append-only inside INV-S3-43's range. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | Merged #1705 (the warp-mixed fix; XO and SEAM-07 owner, 10 November 2026): §3.12 GET/HEAD accept only the literal `versionId=null` (case-sensitive, never decoded), authorised as `s3:GetObjectVersion`, resolving the current version only on a never-versioned bucket (SEAM-03 §3.16 item (f)); a write to a never-versioned bucket answers no `x-amz-version-id`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116c: §3.9 internal operation row, recorded as built (SEAM-14 owner nv-stx7's pilot allocation of 16 November 2026 on #2670; code on main through the R1 fold #2698). `PARITY_SCRUB` = `OperationCode(0x7F01)` (kernel `op::PARITY_SCRUB`, metadata `OP_PARITY_SCRUB`) is an internal operation with no `S3OperationId`: `S3OperationId::from_code(0x7F01)` is none, no manifest entry or handler names it, and the lb's issuer never admits it. It is the operation of the storage kernel's scrub context only (`mint_scrub_context`, nv-stx-storage, access Read, no bucket); every request-scope mint and revalidation refuses it, and the metadata request scope (`from_verified`) refuses it with `MD_SCOPE_VIOLATION`. The value lies in the `0x0001`-`0x7FFF` range INV-S3-43 gives `S3OperationId`, so `0x7F01` is held and is never assigned to an S3 operation. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: SEAM-07 rows whose code is on main, recorded as built; section text follows in the seam document. (1) §3.10 and §3.11 (q143 = B PR 2, Rob's ruling of 16 November 2026; SEAM-07 owner nv-stx; code #2800): CP-021 accepts `x-amz-checksum-sha256` on a whole PutObject with a single-shot body (`UNSIGNED-PAYLOAD` or a signed payload) (`put_checksum_sha256`, `providers/cp-021-s3/src/adapter.rs:643`). The header must be in SignedHeaders, else `403 SignatureDoesNotMatch` (SigV4 `SignedHeaderMissing`) before any body byte; its value must be standard base64 of exactly 32 bytes, and a value that is not, or the header sent twice, is `S3_DIGEST_MALFORMED` (`400 InvalidDigest`) before any body byte. The body validator compares it once with the SHA-256 it computes for the permit (a signed payload checks `x-amz-content-sha256` first); a mismatch is `S3_CHECKSUM_MISMATCH` (`400 BadDigest`) with no final validation, so no permit is issued and nothing is published (INV-S3-20). The signed header keeps the permit digest SHA-256 (outside SEAM-08 `crc32c_digest_eligible`), so storage computes and records the whole SHA-256; `body_validator_crc32c` refuses a request carrying it. `x-amz-sdk-checksum-algorithm: SHA256` beside the header is accepted. The value is validated, never stored (SEAM-03 OD-MD-33 (a)). (2) §3.23, the OD-MD-33 interim narrowed (same ruling and code): it no longer covers a signed `x-amz-checksum-sha256` on a whole single-shot PutObject. Every other `x-amz-checksum-*` header, this header on UploadPart, CopyObject, UploadPartCopy, CreateMultipartUpload, an aws-chunked (`STREAMING-*`) request or a cuObject PUT, `x-amz-sdk-checksum-algorithm` with any value other than `SHA256`, and `SHA256` without the header stay `501` (INV-S3-22). Tests: CT-S3-49 (`providers/cp-021-s3/tests/ct_s3_49_adapter.rs`). (3) §3.9 internal operation row (SEAM-14/SEAM-15 owner nv-stx7's pilot allocation of 17 November 2026, condition 1; code #2894, S4.12b part (b)): `SCRUB_OPEN` = `OperationCode(0x7F03)` (kernel `op::SCRUB_OPEN`, `crates/nv-stx-kernel/src/authority.rs:187`; metadata `OP_SCRUB_OPEN`) is an internal operation with no `S3OperationId` (`S3OperationId::from_code(0x7F03)` is none). It is the operation of `mint_scrub_open_context` only (kernel feature `scrub-open-mint`), the storage scrub's open of one sealed stripe member of the context's bucket before repair; `mint_request_context` and `revalidate` refuse it, and the metadata scope opens only its read-only `ParityScrub` purpose for it. As with `0x7F01` (1.0-14), `0x7F03` is held in the INV-S3-43 range and never assigned to an S3 operation; the kernel comment notes `0x7F02` as held by #2873, which is not on main. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 22 November 2026 | Operator ruling q182 (22 November 2026, 22:13 AEDT: "Accept per-upload server affinity"), standalone docs PR: the [ARCH] multipart routing line MVP §12 L916 (and MVP §7 L511, §12 L830) is amended to the shipped design, and this seam's rows citing it follow. CreateMultipartUpload and every later step of the upload (UploadPart, Complete, Abort, and UploadPartCopy's part write) run on the storage server holding the upload, whichever LB receives them; parts are not routed one by one. As built, in a pool of several targets that server is target 0's node until an upload can name its own node (E4b-2): Create takes target 0's least-loaded session that accepts new writes (lb `pick_create`, no PUT preference), later steps keep target 0's node even when it is Joining or Draining (`pick_upload_step`), and when membership routes nothing there the step is a retryable 503, never another server; UploadPartCopy reads its source on the source's holder. No code change. Rows changed: §3.8 catalogue row 31 UploadPart; the §3.15 rows "Initiate … any node handles any step" and the multipart routing row; the MVP §12 cross-reference row. INV-S3-28 (no sticky client sessions) is unchanged: the affinity is lb-to-storage, and any LB may receive any step. Closes the S5.14 PR2a product-gap MINOR as "spec amended to match" (no A/B owed). |
| 1.0 | 23 November 2026 | Daily docs 20261123b. (1) Recorded as built: §3.8 gains the table of internal operation codes held in the S3 range (INV-S3-43), none an `S3OperationId`, each refused by the kernel's `mint_request_context` and `revalidate`, each with one kernel minter: `0x7F01` `PARITY_SCRUB` (already recorded 16 November 2026), `0x7F02` `AUDIT_SEAL`, `0x7F03` `SCRUB_OPEN`, `0x7F04` `KEY_REWRAP` (rows the code marked owed), and `0x7F05` `EXPORT_READ`, the namespace export's per-object read context (`mint_export_read_context`, access Read, deadline at most 30 s; read-only in the metadata gate and refused by every object-io write, delete and publication path), by S4.18 T5-1b #3697 (bd112264bd; SEAM-14 owner nv-stx7's C1-C7 and the SEAM-03 owner's C1-C6 of 21 November 2026). No new INV, CT or OD. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
