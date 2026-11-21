# SEAM-21 Admission, quotas, fairness and backpressure

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-21 / admission-quotas / ADM |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 31 October 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-admission-quotas/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-lb** (pre-authentication budgets on the S3 listener, post-authentication rate and concurrency admission, execution-credit reservation at the chosen worker, bounded dispatch queues and relay-window backpressure toward clients, `503 SlowDown` rendering; hosts the CP-020 rack telemetry publisher under its own budget; holds only disposable rate shares and credits, never quota authority). **nv-stx-storage** (hosts `nv-stx-kernel::resources::admission`: durable quota reservations, conversion of reservations to committed usage inside the publication transaction, escrow shards, grant acceptance and extension within the tenant envelope, execution-credit pools, staging/registered-memory budgets, weighted fair queues for disk, accelerator, metadata-scan, compaction, repair and backup work, worker pools and job fair share, pool high-water gate, load-report credit export). **nv-stx-agent** with its built-in management host (the management router that carries `/limits` and `/usage` routes and dispatches tenant/product handlers to CP-023 through bounded typed dispatch; separate bounded management work queues and recovery reserve; node-local resource policy; pre-authentication budgets on the management listener; install/upload session budgets; card-side quota/resource checks before staging or activating a package). **CP-023 product-provider process** (`providers/cp-023-admin`, supervised as `nv-stx-provider@cp-023` outside the host's failure boundary and reached through the agent's router, never loaded into the recovery host [ARCH] (CPD §1 L45; MKT §3 L74); answers `/limits` and `/usage` at tenant, namespace, user/service-account and bucket scope; applies tenant/principal envelopes and namespace grants under infrastructure authority; runs quota reconciliation operations; consumes ADM counters for basic metering). **nv-stx-kms** (bounded HSM queues, in-flight requests, lease prefetch and reconnect rates, per-namespace key-operation limits and the unwrap-budget throttle; its control traffic belongs to a protected reserve class that pre-authentication abuse elsewhere cannot consume). **nv-stx-console** (holds the shared per-source/per-device/per-code enrollment attempt budgets because it validates the codes; bounded artifact fan-out; per-console telemetry session ceilings are enforced by publishers; never a quota authority) (name: [PROPOSED] decision, named by product owner 31 Oct 2026). **nv-stx-verifier** (bounded evidence-validation queues and per-source/per-node challenge budgets on its listener; part of the protected control reserve) (name: [PROPOSED] decision, named by product owner 31 Oct 2026). **Extension host and plugin workers** (lazy worker allocation from shared capacity, bounded warm pool, per-worker CPU/memory/process/output/time limits, per-binding and per-namespace queue, scratch, registered-memory and outbox bounds, processing-quota reservation at PUT admission, `throttle-source`/`report-lag` backlog policy). **nv-stxctl** (`limits` and `usage` command groups over the management API; prints tri-state limits; honours `Retry-After`). **nv-stx-plugin** and the **PDK MCP adapter** (quota scenarios, trace explanations that include the quota reservation, separately disclosed development budget envelope; no database edits). Third parties: **TiKV/PD** (store the quota, grant and usage records behind CP-019; are themselves a budgeted shared service), **HAProxy** (connection-level round robin and readiness weights only; never assigns capacity), **NVIDIA DOCA/NIXL/cuObject** (accelerator and RDMA queue depths and registered memory that ADM budgets), **external HSM/KMS** (bounded queue and unwrap rate), **identity providers** (bounded login/challenge rates), **telemetry, backup and billing destinations** (failing sinks cannot exhaust foreground resources) |
| Owning crates | `crates/nv-stx-admission/` (pure L2 library: dimension registry, scopes, limit encoding and effective-ceiling rules, attribution vectors, escrow-shard arithmetic, reservation and grant state machines, token buckets and concurrency shares, budget pools and reserve classes, deficit-round-robin fair queues, pre-authentication budget model, capacity/guarantee arithmetic, throttle aggregation, admission decisions and reason codes); co-owner `crates/nv-stx-kernel/` module `resources::admission` (the impure guard: executes reservations, `commit_reservation` (SEAM-05 guard G10 and effect E8), releases, grant acceptance/extension and reconciliation through `MetadataAuthority`/`InfraCatalog`) |
| Consuming crates/services | `services/nv-stx-lb/`, `services/nv-stx-storage/`, `services/nv-stx-agent/`, `services/nv-stx-kms/`, `services/nv-stx-console/`, `services/nv-stx-verifier/`; `crates/nv-stx-object-io/` (W1 reserve, W6 commit), `crates/nv-stx-rpc/` (credit classes, `DECLINED_OVERLOAD`, `RESOURCE_EXHAUSTED`), `crates/nv-stx-transport/` (registered-memory and window budgets), `crates/nv-stx-extension/` (worker pool, job fair share, backlog policy), `crates/nv-stx-metadata/` (record bytes), `crates/nv-stx-topology/` (consumes `AdmittedDemand`), `crates/nv-stx-s3/` (overload and quota error rendering), `crates/nv-stx-mgmt-api/` (limits/usage document types), `crates/nv-stx-telemetry/` (admission metrics, audit/metering gates), `crates/nv-stx-config/` (presets and tunables), `crates/nv-stx-testkit/`; providers `providers/cp-005-backup/`, `providers/cp-013-placement/`, `providers/cp-019-tikv-metadata/`, `providers/cp-020-rack-telemetry/`, `providers/cp-021-s3/`, `providers/cp-023-admin/`; tools `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/` |
| Machine-readable schemas | `schemas/errors/adm.v1.toml` (ADM codes to SEAM-20 classes and S3/management/RPC mappings), Record value bodies are `schemas/records/md/*.proto` (SEAM-03 owns the bytes) |
| Planned schemas (created with the code that first needs them) | `schemas/records/adm/dimensions.v1.toml` (dimension registry), `schemas/records/adm/scope-kinds.v1.toml`, `schemas/records/adm/reason-codes.v1.toml`, `schemas/records/adm/fixtures/` (golden escrow, reservation, grant and attribution scenarios, and `source-key/v1/`, the `SourceKey` encoding shared with SEAM-12), `schemas/openapi/fragments/limits-usage.v1.yaml` (shared with SEAM-17), `schemas/config/admission.v1.schema.json` (tunables and pool specs, shared with SEAM-19), the `owner_seam = SEAM-21` rows of `schemas/telemetry/metrics.v1.toml` (SEAM-18's single metric registry, §3.23), All to be created |
| Architecture sources | MVP §1 (L28, L34, L50), §3 (L82, L172, L177, L181, L185-L187, L204-L206, L212, L214, L230-L236), §4 (L312, L333), §5 (L359, L363, L369), §6 (L387, L391, L405, L424-L442, L456-L460, L481, L500), §7 (L504, L522, L524, L568), §8 (L576, L584), §9 (L590, L592), §10 (L641, L740), §11 (L764, L770), §12 (L822-L858, L872, L892-L914, L930, L938, L952, L956), §13 (L993), §14 (L1009), §15 (L1023, L1043, L1053, L1059, L1067, L1077), §16 (L1087, L1101, L1143, L1167-L1177, L1195), §17 (L1204), §18 (L1212-L1237 incl. L1214-L1225, L1262, L1295-L1319, L1340, L1364), §19 (L1394), §20 (L1438, L1476, L1478, L1509, L1550), §21 (L1556-L1584), §22 (L1624, L1625, L1641, L1662), §23 (L1680, L1690, L1696, L1700); ADMIN §1 (L11-L17), §1.2 (L54), §1.3 (L72), §2 (L81-L91), §3 (L98, L102), §3.1 (L126), §4 (L142-L147), §5 (L165-L167), §5.1 (L188), §5.2 (L202), §6 (L204-L218), §7 (L228-L241), §8 (L245-L256), §9.2 (L277, L286), §9.5 (L344), §9.6 (L352); MKT §1 (L29), §3 (L74, L88, L117, L123), §4 (L137-L155), §5 (L188), §6 (L201, L212, L226, L230), §7 (L261), §9 (L300-L302, L318, L379-L384, L412, L467), §10 (L501), §12 (L602-L622), §13 (L669), §16 (L714-L726), §17 (L750-L776); CPD §intro (L31), §1 (L37, L45, L53, L63), §2 (L70), §3 (L99), §4 (L153, L163), §6 (L242, L248, L257, L261, L269, L277), §7 (L290); PDE §3 (L62), §5 (L109, L121), §6 (L129), §7 (L139-L155), §8 (L157, L171); DIST §1 (L19), §2.1 (L63), §4 (L117-L121), §5 (L136); PCFG §2 (L48), §3 (L70-L81), §4 (L91, L95), §5 (L101), §6 (L173), §7 (L209); COV §2 (L33, L37, L51, L57), §4 (L123-L125), §6 (L167, L175), §8 (L206, L209), §9 (L230), §11 (L251); CONF §1.2 (L54, L56), §5.1 (L181), §5.4 (L225), §5.6 (L245), §10 (L361-L376), §13.4 (L513); NVI §2 (L55), §4 (L144, L146), §6 (L172); FPC §1 (L24), §2 (L42), §6 (L108), §7 (L128); FUTURE-FEATURES §FF-005 (L84), §Shared requirements (L206, L210); FUTURE-AI-DATA-CENTER-PLAN §6 (L80-L97), §9 (L129); CHECK Preamble (L13, L25), H2 (L60-L68) |

## 1 Purpose and boundary

This seam decides **whether a unit of work may start, how much of the shared fleet it may hold while it runs, who
is charged for it, and what happens when something is full**. The architecture pools every physical and service
resource across namespaces and forbids a per-namespace dedicated-resource option [ARCH] (MVP §6 L438-L442;
MVP §23 L1680, L1700), so fairness, quotas and protected reserves are the only things that stop one tenant, one
flood or one failing sink from starving the rest. ADM is the contract for five kinds of admission:

1. **Administrative quotas on stored quantities** (bytes, objects, buckets, uploads): hierarchical ceilings,
   guaranteed reservations and burst, reservation before work, conversion to committed usage at publication,
   fenced grants from the infrastructure authority, usage counters, reconciliation, over-limit state and
   ownership transfer [ARCH] (MVP §6 L456-L460; ADMIN §6 L204-L218).
2. **Rate and concurrency admission** after authentication: request rate, request concurrency, ingress and egress
   byte rates per namespace, bucket and actor [ARCH] dimensions (ADMIN §6 L210), applied only after identity is
   established [ARCH] (MVP §7 L504); enforcement at nv-stx-lb [PROPOSED] (§3.11).
3. **Local resource budgets and fairness**: bounded pools with protected reserve classes for quorum, audit,
   repair, recovery and control traffic, weighted fair queuing across namespaces, execution-credit policy,
   worker pools, buffer pools and background-work budgets [ARCH] (MVP §6 L460; MVP §18 L1237).
4. **Overload and backpressure**: the pre-authentication budget model, bounded queues on every hop, nv-stx-lb to
   nv-stx-storage backpressure, retryable overload responses, and throttle signals from backup, processing,
   metering, audit, outbox and pool capacity [ARCH] (MVP §7 L504; MVP §12 L896, L938, L952; ADMIN §7 L239).
5. **Capacity admission**: guaranteed reservations against real capacity, the physical pool gate, namespace
   admission (density) on a card, admitted ingress demand against surviving capacity, and consumption of the
   resource presets [ARCH] (MVP §3 L230-L234; MVP §5 L369; MVP §12 L822, L834).

**What crosses this seam**

| # | Crossing | From | To | Carried |
|---|---|---|---|---|
| 1 | Limits configuration | nv-stxctl, console, any API client via nv-stx-agent/CP-023 | infrastructure catalog (envelopes, grants) and namespace domain (bucket limits) | `LimitTerms` per dimension, tri-state ceilings, generations |
| 2 | Budget grants | infrastructure authority (kernel admission library in the CP-023 provider process behind the nv-stx-agent router; extension in nv-stx-storage; OD-ADM-21) | namespace authority (kernel in nv-stx-storage) | `BudgetGrant` then `GrantInstance` (two transactions) |
| 3 | Durable reservations | nv-stx-storage kernel at W1 | CP-019 (namespace domain) | `QuotaReservation`, escrow shard deltas |
| 4 | Commit conversion | publication transaction (SEAM-05 G10/E8) | usage counter shards | reserved to committed, frees, metering evidence |
| 5 | Rate/concurrency shares | limits generation + ingress view (SEAM-11) | every nv-stx-lb member | per-member token-bucket parameters |
| 6 | Execution credits policy | nv-stx-storage pools | nv-stx-lb via SEAM-08 `ReserveCredits`/load reports | per-class, per-authorized-namespace availability |
| 7 | Overload decisions | any admission point | client (S3 or management) | reason code, SEAM-20 class, `Retry-After` |
| 8 | Throttle signals | BAK, EXT, BIL, TEL, MD outbox, KMS, PF pools | admission state of a namespace or bucket | `ThrottleSignal` |
| 9 | Capacity inputs | DEP presets, PF `CapacityReport`, TOP calculator | ADM pools, physical gate, namespace admission | `ResourceEnvelope`, capacity, `AdmittedDemand` |
| 10 | Usage and reconciliation inputs | ADM counters and outbox evidence | SEAM-25 BIL, `/usage` | values for SEAM-25 `MeteringEvidence` v1 bodies (OD-BIL-18), reconciliation generations |

**Explicit non-goals** (owned by a neighbour; this document states only the interface):

| Topic | Owner |
|---|---|
| Byte encoding of keys and values for `QuotaReservation` (`0x60`), `UsageCounterShard` (`0x61`), `GrantInstance` (`0x62`), `UsageReconciliation` (`0x63`), `BudgetGrant` (infra `0x0A`), `LimitsConfig` (admin `0x09`); transactions; snapshot leases | SEAM-03 MD |
| Identity types, `RequestContext`, generation newtypes | SEAM-02 DM |
| Publication ordering, crash states, position of G10/E8 in the guard set | SEAM-05 IO |
| `ReserveCredits`/`ReleaseCredits` wire messages, `LoadReport` fields, `RpcStatus` | SEAM-08 RPC |
| Registered-buffer and window lifecycle, DMA fencing, transfer flow control | SEAM-09 TR |
| Pre-authentication budget **values** and parser/envelope limits of the S3 listener; S3 error XML | SEAM-07 S3 |
| Surviving-capacity calculator, `CapacityVector`, ingress desired state, placement | SEAM-11 TOP |
| Preset values, cgroup rendering, static whole-stack fit at render time | SEAM-19 DEP |
| Audit reserve tiers and "audit reserve full" behaviour; metric naming rules, label domains and the metric registry (ADM proposes its `nvstx_adm_*` rows, §3.23); 1 Hz/30 Hz channel semantics | SEAM-18 TEL |
| Route paths, problem documents, management error-code catalogue, operation records | SEAM-17 MGT |
| Authorization evaluation of who may PATCH a limit (ADM states the field rules) | SEAM-14 AUZ |
| Sandbox mechanics, hook subscription budgets, job claiming | SEAM-16 EXT |
| KMS server queues and HSM adapter; client lease prefetch | SEAM-22 KMS, SEAM-15 KEY |
| Meters, the `metering.evidence` payload (`MeteringEvidence` v1, SEAM-25 OD-BIL-18), LB counter checkpoints, ledger, rating, invoices (ADM supplies counter values) | SEAM-25 BIL |
| RPO policy and lag measurement (ADM implements the throttle) | SEAM-24 BAK |
| Enrollment ceremony, claim codes and the values of their attempt budgets (ADM supplies the shared attempt-budget primitive) | SEAM-23 CON (console enrollment), SEAM-17 MGT (local claims), SEAM-13 ID |
| Error taxonomy and retry classes (ADM proposes `ADM_*` codes) | SEAM-20 ERR |
| Ownership of NIC queues, VFs and accelerator capacity among platform services | SEAM-26 NVP |

## 2 Parties and responsibilities

| Party | Role | Must | Must not |
|---|---|---|---|
| nv-stx-lb (CP-021 in process) | Pre-auth and post-auth admission point; credit client | Enforce bounded connection, TLS-handshake, signature-verification and parser queues with aggregate and per-source budgets [ARCH] (MVP §7 L504); apply namespace quotas only after identity is established [ARCH] (MVP §7 L504); reserve execution credits at the chosen worker before dispatch, try at most one alternate, then bounded local admission or a retryable overload response [ARCH] (MVP §12 L896); keep bounded per-role queues so a slow local storage process cannot exhaust ingress memory [ARCH] (MVP §12 L938); apply backpressure to producer and client through bounded window credits [ARCH] (MVP §12 L952) | Assign capacity from an unauthenticated tenant header [ARCH] (MVP §7 L504); be the sole durable authority for quotas or admission grants [ARCH] (MVP §12 L852); hold a reservation ledger [ARCH] (FPC §6 L108); buffer an entire object to route or verify it [ARCH] (MVP §12 L952) |
| nv-stx-lb: CP-020 rack telemetry publisher | Budgeted co-resident service | Run under an isolated resource budget alongside S3 roles [ARCH] (MVP §3 L172); enforce per-publisher and per-console frame-byte, session, private-memory and network ceilings with storage/quorum and reliable-delivery reserves intact [ARCH] (MVP §16 L1173) | Starve the reliable channel or S3 under congestion [ARCH] (MVP §16 L1173) |
| nv-stx-storage: kernel `resources::admission` | Namespace authority for reservations and usage | Reserve quota and staging capacity at W1 [ARCH] (MVP §9 L592); reserve before accepting work through transactional reservations or bounded fenced per-node allocations [ARCH] (MVP §6 L458); satisfy all applicable constraints in one coherent reservation [ARCH] (ADMIN §6 L214); verify quota in core code immediately before the metadata commit, with no plugin RPC inside the TiKV transaction [ARCH] (MKT §6 L201); convert the reservation inside the publication transaction (G10/E8, SEAM-05) [PROPOSED] | Debit layers independently or leave partial grants after a crash [ARCH] (ADMIN §6 L214); run a cross-namespace customer transaction [ARCH] (MVP §6 L458); release a reservation still used by an unfenced writer [ARCH] (MVP §6 L458) |
| nv-stx-storage: execution worker, extension host, CP-013/CP-014 | Credit pools, fair queues, worker and job budgets | Expose per-class and per-namespace credit availability only for namespaces the subscriber may see [ARCH] (MVP §12 L898); apply weighted fairness to disk/network bandwidth, IOPS, hashing/compression, registered memory, RDMA contexts, metadata scans, compaction, repair and backup [ARCH] (MVP §6 L460); allocate workers lazily with bounded warm pools [ARCH] (MVP §6 L428) | Queue indefinitely for a local resource when an eligible remote route exists [ARCH] (MVP §12 L908); keep an idle worker per namespace [ARCH] (MKT §3 L117) |
| nv-stx-agent: built-in management host | Management admission; node-local resource policy | Keep separate bounded management work queues that cannot stall quorum, audit, repair or recovery [ARCH] (ADMIN §8 L256); reserve host management resources separately from provider work [ARCH] (CPD §1 L45); expose revision-checked local resource/queue/cache/log policy, current reservations and rejection/defer reasons [ARCH] (ADMIN §1.2 L54); bounded pre-authentication queues on the management interface [ARCH] (MVP §3 L185); check quota, capabilities and available resources on the card before staging or activating any package, in development mode too [ARCH] (PCFG §3 L81; DIST §4 L121; ADMIN §1.3 L72); launch schema helpers and install workers only on demand under separate bounded budgets and defer or reject API/install bursts when those budgets are unavailable [ARCH] (CPD §1 L37; MKT §1 L29) | Let a local limit change allocate cluster capacity or cut below the minimum for secure login, durable state and recovery [ARCH] (ADMIN §1.2 L54) |
| CP-023 product-provider process (`nv-stx-provider@cp-023`, behind the nv-stx-agent router) | Limits/usage API; infrastructure grant service | Serve GET/PATCH `/limits` and GET `/usage` at tenant, namespace, user/service-account and bucket scope [ARCH] (ADMIN §6 L210); extend the router only through bounded typed dispatch with management resources reserved independently [ARCH] (CPD §1 L45; MKT §3 L74); issue tenant/user/namespace grants under infrastructure quorum [ARCH] rule (MVP §6 L458), executed in this process [PROPOSED] (OD-ADM-21); initiate reconciliation [ARCH] (ADMIN §7 L228); use existing authority/CP-019/audit/outbox/counters with atomic limit reservations [ARCH] (COV §4 L123) | PATCH raw usage totals [ARCH] (ADMIN §7 L228); keep a second bucket or quota database or a competing HTTP authority [ARCH] (ADMIN §1 L15; COV §4 L123); silently allocate capacity on a plan change [ARCH] (ADMIN §7 L235); be a host boot prerequisite; when removed or failing, its product APIs report unavailable [ARCH] (CPD §4 L163); [PROPOSED] admission within accepted grants then continues and limit changes fail as SEAM-20 §3.19 classifies a failed or removed provider (`ERR_PROVIDER_UNAVAILABLE` or `ERR_FEATURE_NOT_INSTALLED`) |
| nv-stx-kms | Budgeted key authority | Bound HSM queues, in-flight requests, secret memory, lease prefetch and reconnect rates; stagger renewals [ARCH] (MVP §10 L740); throttle when the pre-wrapped DEK unwrap budget is exhausted [ARCH] (MVP §10 L641); measure per-namespace rate limits and fence/clear key-cache entries before reuse [ARCH] (CONF §5.4 L225; a confidential-layer rule adopted for the baseline KMS budget [PROPOSED]) | Assume unlimited HSM throughput [ARCH] (MVP §10 L641); fall back to classical negotiation, export a software root key or cache indefinitely when the HSM is unavailable [ARCH] (MVP §10 L740) |
| nv-stx-console (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Enrollment code authority; distribution | Hold shared per-source/device/code attempt budgets, atomic single use and bounded retries [ARCH] (CHECK H2 L66; MVP §15 L1023); stream artifacts in bounded resumable chunks under card staging quotas and deadlines [ARCH] (DIST §4 L117); chunk size, queue bounds and per-card staging quota values are unspecified in the plans and owned by SEAM-23 | Act as a quota or usage authority; poll storage for usage (it reads MGT APIs) [PROPOSED] |
| nv-stx-verifier (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Budgeted control service | Bound evidence queues and per-source/per-node challenge rates (values SEAM-13) [PROPOSED]; run in the protected `Control` reserve class [PROPOSED] | Be starved by pre-authentication floods on other listeners [PROPOSED]; basis: abuse limiting must not consume reserved quorum, audit, KMS and admitted-workload resources (MVP §7 L504), with device admission in the release gate (MVP §18 L1364) |
| Plugin workers | Budgeted untrusted execution | Run under CPU, memory, process, output, time and broker-operation limits [ARCH] (MVP §4 L312; MKT §5 L188); stay within binding limits capped by system/tenant/user/namespace ceilings [ARCH] (MKT §9 L384) | Grant themselves capacity [ARCH] (FUTURE-FEATURES §FF-005 L84); submit billable usage for another account [ARCH] (ADMIN §7 L233) |
| nv-stxctl | CLI client | Expose `limits` and `usage` command groups through the documented API [ARCH] (MVP §15 L1077; ADMIN §1 L15); honour `Retry-After` [PROPOSED] | Edit TiKV or usage records directly [ARCH] (ADMIN §1 L15) |
| nv-stx-plugin and PDK MCP adapter | Developer tooling | Provide quota scenarios [ARCH] (PDE §6 L129); show quota reservation in trace explanations [ARCH] (PDE §5 L121); report the development budget envelope separately [ARCH] (PDE §8 L171) | Edit the database directly or alter outcomes to make tests pass [ARCH] (PDE §7 L147, L153; PDE §5 L121); disable quota or resource-limit checks in development mode [ARCH] (ADMIN §1.3 L72; ADMIN §9.5 L344; PDE §3 L62) |
| CP-013 placement | Capacity-aware proposals | Propose allocations, capacity management, rack-local routing and rebalancing targets from shared admitted inventory, accounting for namespace capacity grants, fairness and repair reserves without reserving a mount/device per namespace [ARCH] (CPD §4 L153); allocate from usable free bytes, protected reserves, device performance, wear, current load and placement policy [ARCH] (MVP §5 L363) | Commit a placement itself: the kernel validates ownership, approved domains, generations and required protection before committing [ARCH] (CPD §4 L153); the kernel's physical gate (§3.17.2) is [PROPOSED] |
| CP-005 backup | Throttle source | Expose actual recovery lag; request throttling under the declared RPO policy [ARCH] (MVP §14 L1009; MVP §6 L405) | Drop required protection to free space [ARCH] (MVP §6 L405) |
| CP-019 broker | Record store executor | Bound point operations, scans, counts, transactions and jobs; bound per-namespace work and database-wide background pressure [ARCH] (MVP §6 L387, L391) | Let a small namespace monopolize the shared metadata service [ARCH] (MVP §6 L391) |
| TiKV/PD (third party) | Shared transactional store | Serialize conflicting transactional writes to the same escrow shard key [PROPOSED]: the transaction mode and conflict behaviour of the pinned client/server are not stated in the plans, so qualify in M0 (MVP §6 L387 "pin the actual client/server facility in M0") | Be treated as the quota authority by itself; be reached by anything but CP-019 [ARCH] (MVP §6 L387) |
| HAProxy (third party) | TCP frontend | Use bounded weights and readiness with hysteresis rather than flapping the pool [ARCH] (MVP §12 L858) | Configure sticky sessions, cookies, source-IP persistence or multipart affinity [ARCH] (MVP §1 L34; MVP §18 L1309); assign capacity from a tenant header [ARCH] (MVP §7 L504); hold TiKV credentials, object keys or chunk placement [ARCH] (MVP §12 L828) |
| NVIDIA DOCA/NIXL/cuObject (third party) | Queues and registered memory being budgeted | Bounded accelerator/RDMA queues are budgeted [ARCH] (MVP §3 L234; MVP §19 L1394); which DOCA/NIXL/cuObject calls expose queue depth, completion and registered-memory limits is not stated in the plans: qualify in M0 against DOCA 3.5.0098 on the dev card (D26) [PROPOSED] | Have unbounded plugin logic run from a DOCA progress/completion callback [ARCH] (MKT §12 L610) |
| External HSM/KMS, identity providers | Rate-bounded dependencies | Be called under bounded queues and rate limits [ARCH] (MVP §10 L740; ADMIN §3.1 L126) | Disable healthy local node authentication or host package management when an external login fails [ARCH] (ADMIN §3.1 L126); hold `Recovery`/`Control` floor capacity while slow (calls wait in `Foreground`/`Background` pools) [PROPOSED] |
| Telemetry, backup and billing destinations | Optional sinks | Be fed through bounded spools [ARCH] (MVP §16 L1195; ADMIN §7 L239) | Exhaust foreground S3 resources when failing [ARCH] (CPD §3 L99); become a synchronous S3 or key-release dependency [ARCH] (ADMIN §7 L239; MVP §15 L1067) |

## 3 Contract

### 3.1 Vocabulary

| Term | Meaning | Tag |
|---|---|---|
| Ceiling | Administrative usage limit of a scope and dimension; may overcommit an elastic pool | [ARCH] (MVP §6 L438; ADMIN §6 L216) |
| Guaranteed reservation | Physical capacity promised to a scope; with failure/repair/metadata headroom it must fit real capacity; never overcommitted | [ARCH] (MVP §6 L438; ADMIN §6 L216) |
| Burst | Best-effort use above the guarantee up to the ceiling; reclaimed only by completion, cancellation or namespace-owned relocation | [ARCH] (MVP §6 L438) |
| Dimension | One measured quantity with a fixed unit (§3.4) | [ARCH] list (ADMIN §6 L210); codes [PROPOSED] |
| Envelope | Enforced ceiling/guarantee of a tenant or principal, held in the infrastructure catalog as an opaque budget allocation | [ARCH] catalog content (MVP §6 L424); record [PROPOSED] |
| Grant | Bounded, fenced budget issued by the infrastructure authority to one namespace, or to one `(tenant, user, namespace)` | [ARCH] (MVP §6 L458; ADMIN §6 L214) |
| Escrow shard | One of `S` counter records of a `(scope, dimension)` that holds a slice (allowance) of the scope's constraint; reservations change exactly one shard | [PROPOSED] (mechanism for MVP §6 L458 "bounded, fenced per-node allocations" and SEAM-03 §3.13 sharding) |
| Reservation | Durable claim on stock dimensions made before costly work, converted or released exactly once | [ARCH] (MVP §6 L458) |
| Node allocation | An escrow shard leased to one nv-stx-storage instance for in-memory reservations (optional mode N, §3.7.6) | [ARCH] option (MVP §6 L458); design [PROPOSED] |
| Rate share | The part of a namespace/bucket/actor rate or concurrency ceiling one nv-stx-lb member may admit; disposable soft state | [PROPOSED] |
| Credit | A capacity reservation at an execution worker for one operation (SEAM-08) | [ARCH] (MVP §12 L896) |
| Reserve class | Priority class of a local budget with a protected floor (§3.12) | [ARCH] reserves (MVP §6 L460; MVP §18 L1237); classes [PROPOSED] |
| Over-limit | State of a scope whose usage exceeds its (lowered) ceiling; blocks net growth only | [ARCH] (ADMIN §6 L216) |

### 3.2 Crate layout and seam tags

```text
crates/nv-stx-admission/            L2, #![forbid(unsafe_code)], no I/O
  Cargo.toml                        [package.metadata.nv-stx]
                                      seams-owned    = ["SEAM-21"]
                                      seams-consumed = ["SEAM-02", "SEAM-11", "SEAM-18", "SEAM-19", "SEAM-20"]
  src/lib.rs                        pub const SEAM_VERSION: &str = "0.1";
  src/dims.rs                       DimensionCode, registry generated from schemas/records/adm/dimensions.v1.toml
  src/scope.rs                      QuotaScope, ScopeKind codes, constraint chains
  src/limits.rs                     LimitValue, LimitTerms, BurstPolicy, effective ceiling, PATCH validation rules
  src/attribution.rs                ChargeVector per operation (pure, §3.6)
  src/escrow.rs                     shard check / reserve / commit / rebalance plans (pure arithmetic)
  src/reservation.rs                ReservationRecord semantics and state machine
  src/grant.rs                      envelope, grant and grant-instance state machines, grant sizing policy
  src/reconcile.rs                  drift computation
  src/rate.rs                       TokenBucket, ConcurrencyGauge, share computation, Retry-After
  src/budget.rs                     ReserveClass, PoolSpec, BudgetPool, Permit (RAII)
  src/fair.rs                       ServiceClass, deficit-round-robin FairQueue
  src/preauth.rs                    PreAuthBudgets, SourceKey, PenaltyPolicy, ClaimAttemptBudget
  src/capacity.rs                   CapacityTerms, PhysicalGate, NamespaceAdmission, AdmittedDemand producer
  src/throttle.rs                   ThrottleSignal aggregation per scope
  src/decision.rs                   AdmissionDecision, ReasonCode, AdmError
crates/nv-stx-kernel/src/resources/admission/     co-owner (impure; uses MetadataAuthority / InfraCatalog)
  mod.rs                            AdmissionGuard: reserve, commit_reservation, release, admit_local, sweep
  grants.rs                         issue (CP-023 process), accept and extend (storage), reclaim, two-step recovery
  reconcile.rs                      QuotaReconcile job body (snapshot lease, bounded scan, fenced correction)
```

[PROPOSED] Same-layer edge `nv-stx-admission → nv-stx-topology` (for `CapacityVector`/`AdmittedDemand`), listed in
`schemas/workspace/layers.toml` (OD-ADM-12). `nv-stx-admission` does not depend on `nv-stx-metadata`: record
schemas stay in MD and the kernel maps them to the plain structs here. No edge exists between `nv-stx-net` and
`nv-stx-admission` in either direction (SEAM-01 OD-WS-19 (a); §3.16). Enforcement points carry
`// SEAM-21 INV-ADM-NN: <reason>`.

### 3.3 Scopes and hierarchy

[ARCH] The resource hierarchy is `system shared capacity -> tenant -> namespace -> bucket`; a user or
service-account budget is an additional accounting constraint, not a storage parent; one user's allowance can
cover owned buckets across that user's granted namespaces in the tenant (ADMIN §6 L206; MVP §6 L456).

```mermaid
flowchart TB
  SYS["System shared capacity (real pools, reserves)"] --> T["Tenant envelope"]
  T --> N1["Namespace grant (ns A)"]
  T --> N2["Namespace grant (ns B)"]
  N1 --> B1["Bucket limits"]
  N1 --> B2["Bucket limits"]
  T --> P["Principal envelope (user or service account)"]
  P --> PA["Principal grant in ns A"]
  P --> PB["Principal grant in ns B"]
  PA -. "orthogonal constraint on owned buckets / actor activity" .-> B1
```

```rust
// crates/nv-stx-admission/src/scope.rs   [PROPOSED]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum QuotaScope {
    Tenant(TenantId),
    Namespace(NamespaceScope),
    Bucket(BucketScope),
    /// Tenant-wide allowance of one user or service account (infrastructure envelope).
    Principal { tenant: TenantId, principal: PrincipalId, kind: PrincipalBudgetKind },
    /// That allowance's grant inside one namespace (namespace domain).
    PrincipalInNamespace { ns: NamespaceScope, principal: PrincipalId },
}
#[repr(u8)] pub enum PrincipalBudgetKind { User = 1, ServiceAccount = 2 }
```

`scope_kind` codes used inside SEAM-03 keys (`schemas/records/adm/scope-kinds.v1.toml`, append-only) [PROPOSED]:

| Code | Scope | `scope_id` in MD keys | Enforced record lives in |
|---|---|---|---|
| `0x00` | invalid | - | - |
| `0x01` | System capacity (no configurable ceiling; real capacity from PF/TOP) | all-zero | infrastructure (guarantee ledger, §3.8) |
| `0x02` | Tenant | `tenant_id` | infrastructure `BudgetGrant` kind `TenantEnvelope` |
| `0x03` | Namespace | `namespace_id` | infrastructure `NamespaceGrant` + namespace `GrantInstance` |
| `0x04` | Bucket | `bucket_id` | namespace domain (bucket limits document, OD-ADM-10) |
| `0x05` | Principal | `principal_id` | infrastructure `BudgetGrant` kind `PrincipalEnvelope` |
| `0x06` | PrincipalInNamespace | `principal_id` (namespace implied by key prefix) | infrastructure `PrincipalNamespaceGrant` + namespace `GrantInstance` |

Constraint chain for a request [PROPOSED]: an owner-attributed charge on bucket `b` in namespace `n` of tenant `t`
must fit `Bucket(b)`, the namespace grant of `n` (which fits `Tenant(t)`), and `PrincipalInNamespace(n, owner)`
(which fits `Principal(t, owner)`). An actor-attributed charge fits `Bucket(b)`, `Namespace(n)` and
`PrincipalInNamespace(n, actor)`. Tenant and principal envelopes are enforced through their grants, so no
reservation ever touches another namespace's records [ARCH] (MVP §6 L458; ADMIN §6 L214).

### 3.4 Dimension registry

[ARCH] Basic dimensions: logical live/retained/staged bytes, objects and buckets, metadata/index bytes, request
rate/concurrency, ingress/egress, plugin jobs/CPU/memory/scratch, registered memory, background work and allowed
privilege/resource classes; only dimensions the implementation actually enforces are exposed, unsupported ones
fail explicitly (ADMIN §6 L210). [ARCH] Object/bucket counts are enforced only when explicitly configured, and
concurrent uploads and background jobs are budgeted (MVP §6 L456). Codes, units and enforcement points are
[PROPOSED]; `schemas/records/adm/dimensions.v1.toml` is the machine-readable form; codes are append-only.

| Code | Name | Unit | Kind | Charged to | Scopes | Enforced at | M1 state |
|---|---|---|---|---|---|---|---|
| `0x0001` | `logical_live_bytes` | bytes | stock | owner chain | T, N, B, P | kernel reservation (W1) / commit (W6) | enforced as component (OD-ADM-04) |
| `0x0002` | `logical_retained_bytes` | bytes | stock | owner chain | T, N, B, P | commit (version becomes noncurrent) | enforced as component |
| `0x0003` | `logical_staged_bytes` | bytes | stock | owner chain | T, N, B, P | W1 for parts, commit of part | enforced as component |
| `0x0004` | `logical_total_bytes` | bytes | stock, composite `0x0001+0x0002+0x0003` | owner chain | T, N, B, P | W1 | **enforced (default storage ceiling)** |
| `0x0005` | `object_count` | objects | stock, opt-in | owner chain | T, N, B, P | W1 / commit | enforced when configured |
| `0x0006` | `bucket_count` | buckets | stock, opt-in | owner chain | T, N, P | CreateBucket | enforced when configured |
| `0x0007` | `metadata_index_bytes` | bytes | stock | owner chain | T, N, B, P | W1 estimate, commit actual | enforced |
| `0x0008` | `multipart_uploads` | in-progress uploads | stock | owner chain and actor | N, B, P | CreateMultipartUpload | enforced |
| `0x0009` | `active_writer_locks` | locks | stock | owner chain | N, B | LK acquire (SEAM-06) | reported only in M1 (OD-ADM-19) |
| `0x0010` | `request_rate` | requests/s | flow | actor and chain | N, B, P | nv-stx-lb token bucket | enforced |
| `0x0011` | `request_concurrency` | requests | concurrency | actor and chain | N, B, P | nv-stx-lb gauge | enforced |
| `0x0012` | `ingress_rate` | bytes/s | flow | actor and chain | N, B, P | nv-stx-lb pacing | enforced |
| `0x0013` | `egress_rate` | bytes/s | flow | actor and chain | N, B, P | nv-stx-lb pacing | enforced |
| `0x0020` | `plugin_jobs` | concurrent jobs/invocations | concurrency | invoking or delegated principal and chain | N, B, P | extension host dispatch/claim | enforced |
| `0x0021` | `plugin_cpu` | millicores (sum of active `cpu.max`) | concurrency | as `0x0020` | N, B, P | worker spawn | enforced |
| `0x0022` | `plugin_memory_bytes` | bytes (sum of active `memory.max`) | concurrency | as `0x0020` | N, B, P | worker spawn | enforced |
| `0x0023` | `plugin_scratch_bytes` | bytes | concurrency | as `0x0020` | N, B, P | broker scratch grant | enforced |
| `0x0024` | `registered_memory_bytes` | bytes | concurrency | namespace chain | N | kernel buffer broker (SEAM-09) | enforced |
| `0x0025` | `background_jobs` | concurrent jobs | concurrency | namespace/bucket chain | N, B | job coordinator, maintenance planners | enforced |
| `0x0030` | `allowed_classes` | set of class codes (privilege/resource/service classes) | class | - | T, N, B | admission of provider/worker/transport class | enforced |
| `0x0100` | `physical_bytes` | bytes incl. replicas, fragments, metadata, staging | report only | - | T, N, B | PF/MD measurement | published separately from logical usage [ARCH] (MVP §6 L456; ADMIN §6 L212); not a tenant-settable ceiling [PROPOSED] (physical capacity is protected by the guarantee ledger and physical gate, §3.17) |
| `0x0101` | `request_count` | requests | counter | actor and chain | N, B, P | nv-stx-lb SEAM-25 `MeterCounterSet` (§3.9.4) | reporting projection of SEAM-25 `requests.*` (`0x0010`-`0x0014`) for `/usage` |
| `0x0102` | `ingress_bytes` | bytes | counter | actor and chain | N, B, P | as `0x0101` | reporting projection of SEAM-25 `transfer.client_ingress` (`0x0021`) |
| `0x0103` | `egress_bytes` | bytes | counter | actor and chain | N, B, P | as `0x0101` | reporting projection of SEAM-25 `transfer.client_egress` (`0x0020`) |

Scope letters: T tenant, N namespace (and namespace grant), B bucket, P principal (envelope and per-namespace grant).
Each registry row also carries `enforcement ∈ {enforced, reported_only, unsupported}` per profile and stage; a PATCH
that sets a ceiling on a dimension that is not `enforced` fails with `ADM_DIMENSION_UNSUPPORTED` [ARCH] (ADMIN §6
L210). Internal service dimensions that are not tenant-settable in M1 (KMS key operations per namespace, metadata
scan budget per request, telemetry sessions) use the same registry with codes `0x0200`-`0x02FF` and
`tenant_settable = false` [PROPOSED].

### 3.5 Limit encoding, capacity terms and authority

[ARCH] Distinguish disabled limits, unlimited-within-parent and zero; avoid ambiguous numeric sentinel values
(ADMIN §6 L210).

```rust
// crates/nv-stx-admission/src/limits.rs   [PROPOSED]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LimitValue {
    /// This scope neither counts nor enforces the dimension; ancestors still enforce through their own counters.
    Disabled,
    /// Counted here; bounded only by the effective ceilings of ancestors and orthogonal principal constraints.
    UnlimitedWithinParent,
    /// Counted and enforced here. `Max(0)` means nothing may be admitted.
    Max(u64),
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BurstPolicy { None, UpToCeiling, Max(u64) }       // best effort above `guaranteed`
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LimitTerms {
    pub ceiling: LimitValue,     // administrative; may overcommit
    pub guaranteed: u64,         // physical guarantee (stock bytes) or minimum share (flow/concurrency); 0 = none
    pub burst: BurstPolicy,
}
pub struct LimitsDocument {
    pub scope: QuotaScope,
    pub configured_generation: LimitsGeneration,    // newtype requested for SEAM-02 §3.8 (OD-ADM-11)
    pub enforced_generation: LimitsGeneration,
    pub etag: Etag,
    pub terms: BTreeMap<DimensionCode, LimitTerms>, // absent key = registry default (below), guaranteed 0, burst None
}
```

JSON form (shared with SEAM-17; every `u64` is a decimal string as for SEAM-02 generations) [PROPOSED]:

```json
{"dimension": "logical_total_bytes",
 "ceiling": {"mode": "max", "value": "1099511627776"},
 "guaranteed": "0",
 "burst": {"mode": "up_to_ceiling"}}
```

`mode` ∈ `disabled`, `unlimited_within_parent`, `max`; `value` present only with `max`. Binary record form: tag `u8`
(`1` Disabled, `2` UnlimitedWithinParent, `3` Max) followed by `u64` only for `3`; tag `0` is invalid [PROPOSED].
A dimension absent from a document takes the registry default: `Disabled` for the opt-in counts `object_count` and
`bucket_count` (counted only when explicitly configured [ARCH] (MVP §6 L456)), `UnlimitedWithinParent` for every
other dimension [PROPOSED].

**Effective ceiling** [PROPOSED] for scope `s` and dimension `d`:

```text
eff(s, d) = min over a in ancestors_or_self(s) of  v(a, d)
  where v = value for Max(value), +inf for UnlimitedWithinParent and Disabled
ancestors(Bucket)    = Bucket, Namespace(grant), Tenant(envelope)
ancestors(Namespace) = Namespace(grant), Tenant(envelope)
ancestors(PrincipalInNamespace) = PrincipalInNamespace(grant), Principal(envelope)
remaining_admissible(s, d) = max(0, min over constraints c in chain(request) of (eff(c, d) - committed(c, d) - reserved(c, d)))
```

**Who may set what** [ARCH] (ADMIN §2 L81-L85; ADMIN §6 L208; ADMIN §4 L142-L147; MVP §6 L456):

| Field | Super administrator | Tenant administrator | User / bucket owner | Rule |
|---|---|---|---|---|
| Tenant ceiling, guaranteed reservation, burst policy, `allowed_classes` | set | read own | - | tenant admin cannot change own platform ceiling [ARCH] (ADMIN §2 L85) |
| Namespace ceilings | set | set within tenant envelope | read | [ARCH] (ADMIN §4 L142) |
| User/service-account ceilings | set | set within tenant envelope | read own, never raise [ARCH] (ADMIN §4 L144) | |
| Bucket limits | set | set for descendant buckets in own tenant [ARCH] (ADMIN §6 L208) | set up to current owner/namespace/tenant ceilings, lower, or change eligible burst [ARCH] (ADMIN §6 L208) | owner cannot change tenant/user limits [ARCH] (ADMIN §2 L85) |
| Inherited floors and mandatory protection | - | cannot weaken | cannot weaken | [ARCH] (ADMIN §6 L208) |

**PATCH validation** [PROPOSED; ARCH basis ADMIN §5.1 L188, MKT §9 L302, CPD §6 L269]: typed `set`/`unset` per dimension
through the shared validation/apply engine; `If-Match` required; the complete candidate is validated at commit
against current parent effective ceilings and generations (a preview never authorizes a later write, PCFG §4 L91);
a `Max` above the current effective parent ceiling fails `ADM_PARENT_LIMIT`; a guarantee that does not fit the
parent's remaining guarantee or real capacity fails `ADM_INSUFFICIENT_SHARED_CAPACITY` (§3.17.1); setting a value
below current usage is allowed and produces over-limit (§3.10).

### 3.6 Attribution and per-operation charges

[ARCH] Stored, staged and retained data is charged to its bucket and owner account, namespace and tenant;
request/concurrency/egress/processing activity to the authenticated actor where defined and to its bucket,
namespace and tenant; the attribution rule per dimension is published; delegated writes cannot evade an owner's
storage ceiling; deduplication does not waive logical charges; user deletion does not erase consumed ownership
charges (ADMIN §6 L212; MVP §6 L458). Retained versions and staging are charged explicitly; data reduction does not
bypass logical quotas (MVP §6 L456).

Per-operation charge vectors [PROPOSED] (`L` = logical length, `M` = metadata/index bytes of the version, `old`
= the version being replaced; owner = bucket owner; actor = authenticated principal):

| Operation | Reserved at W1 (owner chain) | Applied at commit | Actor charges |
|---|---|---|---|
| PutObject, new key | live `+L`, total `+L`, objects `+1` (if tracked), metadata `+M` | same | request, ingress bytes |
| PutObject, unversioned or null-version overwrite | live/total `+L`, metadata `+M` | live/total `+L - L_old`, metadata `+M - M_old` | request, ingress |
| PutObject, versioning enabled | live/total `+L`, objects `+1`, metadata `+M` | live `+L - L_old`, retained `+L_old`, total `+L`, objects `+1`, metadata `+M` | request, ingress |
| DeleteObject creating a delete marker | none (capacity-neutral) | live `-L_cur`, retained `+L_cur`, metadata `+marker` | request |
| DeleteObject unversioned, or permanent version deletion permitted by retention | none | live or retained `-L`, total `-L`, objects `-1`, metadata `-M` | request |
| CreateMultipartUpload | `multipart_uploads +1` | same | request; actor `multipart_uploads +1` |
| UploadPart (and replacement of part `p`) | staged/total `+P` | staged/total `+P - P_old` | request, ingress |
| CompleteMultipartUpload | live component `+Σselected` (total unchanged) | staged `-Σall parts`, live `+Σselected`, total `-Σunselected`, uploads `-1`, objects `+1` | request |
| AbortMultipartUpload, upload expiry | none | staged/total `-Σparts`, uploads `-1` | request |
| CopyObject, UploadPartCopy | destination as PUT/UploadPart with full `L`, even for metadata-only reuse or dedup [ARCH] (MVP §9 L590; ADMIN §6 L212) | as PUT | request (source read is internal, not egress) |
| Tag or user-metadata change | metadata `+ΔM` when `ΔM > 0` | `ΔM` | request |
| Lifecycle expiry, retention-permitted cleanup | none | as delete | system actor |
| Plugin derived output (`finish_output` proposal published by the core) | as PUT into the output bucket, charged to that bucket's owner; the core rechecks quotas [ARCH] (MKT §9 L412) | as PUT | invoking/delegated principal: `plugin_jobs` |
| GET, HEAD, LIST, search | no stock reservation | none | request, concurrency, egress; metadata scan budget |
| CreateBucket | `bucket_count +1` (if tracked); the bucket is created only within the approved namespace and tenant/user limits [ARCH] (MKT §4 L149) | same | request |

Objects under Object Lock remain charged; no quota action deletes or shortens retention [ARCH] (ADMIN §6 L216;
SEAM-06 INV-LK-46). `object_count` counts stored versions including noncurrent versions and excludes delete markers
[PROPOSED] (OD-ADM-13).

### 3.7 Reservation protocol

#### 3.7.1 Rules

| Rule | Tag |
|---|---|
| Quota is reserved before work is accepted, using transactional reservations or bounded, fenced per-node allocations | [ARCH] (MVP §6 L458) |
| One coherent reservation covers every applicable constraint (bucket, namespace grant, owner grant, actor grant, staging) in one CP-019 transaction; layers are never debited independently; no partial grant survives a crash | [ARCH] (ADMIN §6 L214) |
| Concurrent gateways, multipart uploads and jobs cannot spend the same capacity twice; claim, complete, abort, timeout and recovery are idempotent accounting transitions | [ARCH] (ADMIN §6 L214) |
| Input, staging and processing quotas are reserved at PUT admission; metadata gates run before expensive receipt where possible | [ARCH] (MKT §6 L230; MVP §9 L592) |
| A reservation lives for one request's admission-to-commit window; long-lived consumption (multipart parts, uploads) is committed usage, not an open reservation | [PROPOSED] |
| Durable expiry times use the physical part of the PD timestamp oracle as SEAM-03 does for leases (SEAM-03 OD-MD-16; the exact client accessor is qualified in M0), never the card's wall clock; local token buckets use the monotonic clock | [PROPOSED]; the TiKV/PD timestamp API is not described in the plans (qualify in M0); the fsp01 BF3 boots more than a year behind (brief §6) |

#### 3.7.2 Escrow shards

[PROPOSED] Every `(scope, dimension)` that is counted at that scope has `S` shard records (`UsageCounterShard`,
SEAM-03 family `0x61`, default `S = 8`, range 1..=64, fixed at creation). Value fields (bytes in SEAM-03):

| Field | Type | Meaning |
|---|---|---|
| `allowance` | u64 | Escrow slice of the scope's constraint for this shard; `u64::MAX` when the scope has no finite constraint (counting only) |
| `committed` | i64 | Committed usage attributed to this shard; may be negative on one shard (frees land on any shard); the scope total is `Σ committed` |
| `reserved` | u64 | Open reservations on this shard |
| `holder` | optional `{ instance: ServiceInstanceRef, lease_epoch: u64, expires_tso_ms: u64 }` | Set only for a node allocation (mode N) |
| `fence` | u64 | Incremented on lease revocation, reclaim and rebalance |
| `constraint_generation` | u64 | Generation of the grant or bucket limits that sized `allowance` |
| `updated_tso_ms` | u64 | Last write |

Shard invariants:

```text
for every shard i:          committed_i + reserved_i <= allowance_i      (except over-limit after a lowering, §3.10)
for every (scope, d):       Σ_i allowance_i <= constraint(scope, d)      (grant amount, or bucket ceiling)
=> Σ_i (committed_i + reserved_i) <= constraint(scope, d)
```

Every reservation, commit, release, rebalance and fence **writes** the shard record it depends on, so the
transaction layer's conflict handling serializes competing spenders of the same slice; a read-only check is never
used as a guard (write skew) [PROPOSED]. That the pinned TiKV client/transaction mode aborts or serializes two
transactions writing the same key is a vendor property to qualify in M0 (MVP §6 L387), with CT-ADM-04/05 as the
evidence; if it does not hold, this design changes before M0 freeze. Shard choice: `i = u16::from_be_bytes(reservation_id[0..2]) % S`, so retries of the
same reservation land on the same shard.

**Rebalance** [PROPOSED]: when shard `i` lacks room but `Σ_j (allowance_j - committed_j - reserved_j) >= amount`, the
reserver runs a transaction that reads and writes all `S` shards, sets `allowance_j = committed_j + reserved_j +
slack_j` with the total slack split evenly (remainder to the requesting shard), increments each `fence`, and then
applies the reservation. At most 3 attempts on conflict; then `ADM_OVERLOADED` (retryable). A shard leased as a node
allocation (§3.7.6) takes part in a rebalance only after its lease is revoked.

#### 3.7.3 Kernel API

```rust
// crates/nv-stx-kernel/src/resources/admission/mod.rs   [PROPOSED]
pub struct AdmissionGuard<'k> { /* &MetadataAuthority, constraint cache keyed by generations, pools, throttles */ }

impl AdmissionGuard<'_> {
    /// W1. One CP-019 namespace transaction over every constraint in the chain.
    pub async fn reserve(&self, ctx: &RequestContext, req: &ReservationRequest)
        -> Result<ReservationHandle, AdmError>;
    /// W6, inside the publication transaction (SEAM-05 G10 + E8). Uses the reserved amounts as actual.
    pub fn commit_reservation(&self, tx: &mut PublicationTxn, id: ReservationId) -> Result<(), AdmError>;
    /// W6 variant when actual differs (metadata bytes, frees, versioned moves). Rechecks headroom for any increase.
    pub fn commit_reservation_adjusted(&self, tx: &mut PublicationTxn, id: ReservationId,
                                       actual: &ChargeVector) -> Result<(), AdmError>;
    /// Abort, failure or expiry. Requires evidence that the holder is fenced. Idempotent: unknown id => Ok.
    pub async fn release(&self, id: ReservationId, fenced: FenceEvidence) -> Result<(), AdmError>;
    /// Non-durable admission: pools, credits, fair queues, throttles. Released on drop.
    pub fn admit_local(&self, ctx: &RequestContext, op: OpClass, class: ReserveClass, cost: &LocalCost)
        -> Result<LocalPermit, AdmError>;
}

pub struct ReservationRequest {
    pub kind: ReservationKind,
    pub anchor: ReservationAnchor,          // CommitId | (UploadId, part, PartGeneration) | (JobId, fence) | OperationId
    pub owner: PrincipalId,                 // charge target for owner-attributed dimensions
    pub actor: PrincipalId,                 // charge target for actor-attributed dimensions
    pub charges: ChargeVector,              // positive stock amounts to reserve (§3.6)
    pub growth: bool,                       // true when the worst-case net stock delta is > 0 on any dimension (§3.10)
    pub class: GuaranteeClass,              // Guaranteed if within the scope's guarantee, else Burst (§3.17)
    pub holder: HolderRef,                  // staging lease, upload lease or job lease (SEAM-05/16)
    pub ttl_ms: u32,                        // request deadline + grace, capped (§3.22)
}
pub type ChargeVector = smallvec::SmallVec<[(DimensionCode, i64); 8]>;

#[repr(u8)]
pub enum ReservationKind { PutObject = 1, CopyObject = 2, CreateMultipartUpload = 3, UploadPart = 4,
    UploadPartCopy = 5, CompleteMultipartUpload = 6, CreateBucket = 7, MetadataUpdate = 8, PluginOutput = 9,
    Job = 10, OwnershipTransfer = 11, Restore = 12, IndexBuild = 13, NodeAllocation = 14 }
```

`QuotaReservation` (SEAM-03 family `0x60`, keyed under the narrowest scope: bucket for object operations,
namespace otherwise) [PROPOSED]:

| Field | Type | Notes |
|---|---|---|
| `reservation_id` | `ReservationId` (SEAM-02 kind `0x00B0`, text prefix `qr`) | OD-ADM-11 |
| `kind`, `anchor` | u8, typed anchor | Idempotency: a repeated `reserve` with the same anchor returns the existing record |
| `owner`, `actor` | `PrincipalId` | |
| `entries[]` | ≤ 16 × `{ scope_kind: u8, scope_id: id128, dimension: u16, shard: u16, amount: u64 }` | Exactly the shards debited, so commit/release reverse them exactly |
| `generations` | `{ bucket: BucketGeneration, limits: [(scope, LimitsGeneration)], grants: [(GrantId, GrantGeneration, fence)] }` | Revalidated at commit |
| `holder` | `HolderRef` + lease generation | Fencing evidence for release |
| `class` | `Guaranteed` or `Burst` | Physical gate accounting |
| `created_tso_ms`, `expires_tso_ms` | u64 | |
| `state` | `Reserved` | Committed and released records are deleted (below) |

#### 3.7.4 State machine

```mermaid
stateDiagram-v2
  [*] --> Requested
  Requested --> Rejected: constraint, over-limit, class, throttle or capacity check fails (no record written)
  Requested --> Reserved: one txn debits every shard and writes QuotaReservation
  Reserved --> Committed: publication txn (G10/E8) converts reserved to committed and deletes the record
  Reserved --> Released: abort/failure after holder fenced, txn reverses entries and deletes the record
  Reserved --> Expired: expires_tso passed (sweeper)
  Expired --> Released: holder fenced (SEAM-05 candidate abandoned, job fence advanced, or lease revoked)
  Rejected --> [*]
  Committed --> [*]
  Released --> [*]
```

[PROPOSED] Deleting the record at commit is safe because an ambiguous publication is resolved by reconciling the
`CommitId` (SEAM-05): if the version exists, E8 already ran in the same transaction; if the candidate was
abandoned, the reservation is still `Reserved` and is released. A release never runs while the holder can still
publish [ARCH] (MVP §6 L458): for a PUT the CAS abandonment marker on the candidate's exclusion key (SEAM-05 G13) is
the fence evidence.

#### 3.7.5 Algorithm (mode T, default)

```text
reserve(ctx, req):
  if req.growth and any scope in chain(req) is over_limit:          -> Err(ADM_OVER_LIMIT)
     // growth = worst-case net delta > 0 on some stock dimension (§3.10); a net-reducing overwrite is not growth
  if throttle(scope).stops(req):                                    -> Err(reason of the signal)          (§3.19)
  if req needs a class not in allowed_classes:                      -> Err(ADM_CLASS_NOT_ALLOWED)
  physical_gate.check(ns, req.physical_estimate(), req.class)?                                             (§3.17.2)
  txn (CP-019, namespace domain of ctx.scope only):
    validate generations of bucket limits and grant instances; mismatch -> refresh cache, retry (at most 2, then ADM_OVERLOADED)
    for each (scope, d, amount) in constraint_entries(req):            // e.g. Bucket, NamespaceGrant, OwnerGrant
       s = read_for_update(shard(scope, d, i))
       if s.fence advanced or s.holder is set (leased): refresh / choose an unleased shard
       if s.committed + s.reserved + amount > s.allowance:
           if total_slack(scope, d) >= amount: rebalance(scope, d) within this txn
           else: abort txn -> Err(ADM_QUOTA_EXCEEDED { scope_kind, dimension })   // no partial debit
       s.reserved += amount; write s
    write QuotaReservation
  commit  -> Ok(handle)

commit_reservation(tx, id):                     // inside the publication transaction
  r = tx.read(QuotaReservation id); require r.state == Reserved and r.holder matches the executor lease
  for each entry e: shard.reserved -= e.amount; shard.committed += actual(e); write shard
  apply frees and moves from the commit (§3.6); deltas > reserved recheck headroom on the same shard
  tx.delete(QuotaReservation id); hand the committed deltas to the SEAM-05 E6 metering.evidence event (§3.9.3)
```

[PROPOSED] The extra metadata transaction per small PUT that mode T costs is measured in M0 together with OD-IO-03.

#### 3.7.6 Node allocations (mode N, optional)

[ARCH] Bounded, fenced per-node allocations are a permitted alternative (MVP §6 L458). [PROPOSED] design, enabled
per profile only after M0 measurement (OD-ADM-02):

1. An nv-stx-storage instance leases up to `k` (default 4) unleased shards of a constraint by writing `holder =
   {instance, lease_epoch, expires_tso_ms}` (TTL 30 s, renew every 10 s; the holder stops using the lease once its
   monotonic time since the renewal request exceeds TTL − 10 s, as for SEAM-03 snapshot leases).
2. Reservations against a leased shard are held in the instance's memory (bounded per shard by its `allowance`),
   with no transaction at W1.
3. The publication transaction writes the leased shard (`committed += actual`) and checks `holder` and `fence`;
   a revoked or reassigned lease therefore conflicts or fails G10, so a stale instance cannot spend [ARCH] (ADMIN §6
   L214).
4. Revocation writes `holder = None, fence += 1`. If the holder crashed, its in-memory reservations disappear with
   it; its staged candidates are abandoned by SEAM-05 lease expiry; nothing durable needs releasing.
5. Mode N is limited to single-request writes whose staged data is bounded (default ≤ 16 MiB); multipart parts,
   COPY of large objects, jobs and ownership transfers always use mode T.

### 3.8 Budget grants and envelopes

#### 3.8.1 Records

[ARCH] The infrastructure authority allocates fenced namespace budgets whose sum cannot exceed the tenant limit;
increasing or transferring grants requires infrastructure quorum; for users spanning namespaces it issues bounded
fenced grants keyed by `(tenant_id, user_id, namespace_id)` whose total fits the user ceiling; budget authority
stays separate from customer transactions (MVP §6 L458; ADMIN §6 L214). [ARCH] The catalog holds only opaque budget
allocations, never names (MVP §6 L424). [ARCH] Do not assume cross-authority atomicity because both use shared TiKV
(FUTURE-AI-DATA-CENTER-PLAN §6 L91).

`BudgetGrant` (SEAM-03 infrastructure family `0x0A`, key `tenant_id, grant_kind, namespace_id, user_id`) carries
these kinds [PROPOSED] (OD-ADM-10):

| `grant_kind` | Name | `tenant_id` | `namespace_id` | `user_id` | Purpose |
|---|---|---|---|---|---|
| `0x00` | `SystemGuaranteeLedger` | all-zero | all-zero | all-zero | `Σ` of every tenant's physical guarantee per dimension; serializes guarantee changes |
| `0x01` | `NamespaceGrant` | tenant | namespace | all-zero | Namespace budget within the tenant envelope |
| `0x02` | `PrincipalNamespaceGrant` | tenant | namespace | principal | User/service-account budget in one namespace |
| `0x03` | `TenantEnvelope` | tenant | all-zero | all-zero | Enforced tenant ceilings, guarantees, burst, `allowed_classes` |
| `0x04` | `PrincipalEnvelope` | tenant | all-zero | principal | Enforced user/service-account allowance |
| `0x05` | reserved: `ResourceReservationGrant` (FF-005/ADC-003, §3.21) | | | | Not used in the baseline |

All budget records of one tenant share the prefix `01 10 0A tenant_id`, so one bounded prefix read in one
infrastructure transaction sees the envelope and every grant that must fit it [PROPOSED].

`BudgetGrant` value fields [PROPOSED; SEAM-03 lists `limit_bytes/ops`, `grant_generation`, `fence`, `state`]:

| Field | Type | Notes |
|---|---|---|
| `grant_id` | `GrantId` (SEAM-02 kind `0x00B1`, prefix `qg`) | OD-ADM-11 |
| `amounts[]` | `{ dimension: u16, amount: LimitValue }` | Grants use `Max` or `UnlimitedWithinParent` (envelopes may also use `Disabled`) |
| `guaranteed[]` | `{ dimension: u16, bytes: u64 }` | Envelopes and namespace grants only |
| `burst`, `allowed_classes`, `service_class` | as §3.5, §3.13 | Envelopes |
| `grant_generation` | u64 (`GrantGeneration`, newtype requested for SEAM-02 §3.8, OD-ADM-11) | Advances on every amount change |
| `fence` | u64 | Advances before any reclaim |
| `state` | `Issued`, `Accepted`, `Reclaiming`, `Reclaimed` | SEAM-03 states |
| `pending[]` | target amounts while `Reclaiming` | |
| `source_generation` | `LimitsGeneration` of the configured document applied | |
| `issued_tso_ms`, `accepted_tso_ms` | u64 | |

`GrantInstance` (namespace family `0x62`, key `grant_kind, grant_id`): `grant_generation`, `fence`, `amounts[]`,
`state ∈ {Active, Shrinking, Fenced, Released}`, `accepted_tso_ms` [PROPOSED]. The escrow shards of the
`Namespace` or `PrincipalInNamespace` scope are sized from the active instance: `Σ allowance = amount`.

#### 3.8.2 Issue, extend and reclaim

```mermaid
sequenceDiagram
  autonumber
  participant A as CP-023 provider process (kernel admission library; reached via the nv-stx-agent router)
  participant I as CP-019 infrastructure domain
  participant S as nv-stx-storage kernel (namespace authority)
  participant N as CP-019 namespace domain
  A->>I: txn: read TenantEnvelope + all grants of tenant, check Σ ≤ envelope, write grant (Issued, gen g, fence f)
  I-->>A: commit ok (infrastructure quorum)
  A->>S: accept_grant(grant_id, g, f)  (or reconciler finds Issued without instance)
  S->>N: txn: write GrantInstance(g, f, Active), resize escrow shards (Σ allowance = amount)
  N-->>S: commit ok
  S->>I: txn: grant state Accepted if gen g and fence f unchanged
  Note over A,N: Two transactions in two authorities, no cross-authority atomicity is assumed
```

| Step | Rule | Tag |
|---|---|---|
| Issue / increase | Infrastructure transaction checks `Σ NamespaceGrant ≤ TenantEnvelope` and `Σ PrincipalNamespaceGrant(t, u, *) ≤ PrincipalEnvelope(t, u)` per dimension; an `Issued` grant already counts against the envelope | [ARCH] sum rule (MVP §6 L458); counting [PROPOSED] |
| Accept | Namespace transaction writes the instance and resizes escrow; the infrastructure grant becomes `Accepted` only after the namespace commit is observed | [PROPOSED] (SEAM-03 §3.13) |
| Extend | For a namespace or principal without its own `Max` ceiling, grants are issued in chunks (`usage + chunk`) and extended when remaining headroom falls below 25 % of a chunk | [PROPOSED] (OD-ADM-08) |
| Who extends | nv-stx-storage kernel, only within the current envelope; envelope changes and reclaims stay with the CP-023 provider process. `budget.extend` is a SEAM-14 scoped capability: `CapKind` `BudgetExtend` (code 12, allocated in SEAM-14 §3.15; issuer → holder: nv-stx-storage kernel → its in-process CP-019 broker `InfraCatalog`, value form as for `StoreScope`), minted only for a namespace the instance is assigned to under its SEAM-13 admitted storage role, bound to tenant, namespace, `grant_id`, `grant_generation` and `fence`, with the single op "extend this grant"; the infrastructure transaction still checks `Σ grants ≤ envelope` | [PROPOSED] (OD-ADM-09, OD-ADM-21); scope from peer identity plus a kernel-issued capability (SEAM-03 §3.3) |
| Reclaim / decrease | Infrastructure marks `Reclaiming` with `pending` and `fence + 1`; the namespace transaction fences the instance (`Shrinking`, escrow `fence + 1`), waits until open reservations against the freed part are committed or released, writes the smaller amount (never below committed + reserved), then infrastructure records `Accepted` with the new amount and returns the difference to the envelope | [ARCH] never reclaim before the consumer is fenced and reservations reconciled (MVP §6 L458) |
| Transfer between namespaces | Decrease on the source (above), then increase on the target; never one cross-namespace transaction | [ARCH] (ADMIN §6 L214) |
| Catalog unavailable | Only operations with a still-valid signed routing/configuration generation and a healthy namespace authority continue, and budget allocation changes need the infrastructure quorum [ARCH] (MVP §6 L426). Consequence [PROPOSED]: admission continues within already-accepted grants; extension and envelope changes fail with `MD_CATALOG_UNAVAILABLE` propagated from CP-019 (SEAM-20 §3.6, kind `authority_unavailable`) | [ARCH] + [PROPOSED] |
| Recovery | A reconciler completes `Issued` grants without instances, and `Reclaiming` grants whose namespace already shrank; an unresolved `Issued` grant keeps counting against the envelope (conservative) | [PROPOSED] |

```mermaid
stateDiagram-v2
  [*] --> Issued: infra txn (sum fits envelope)
  Issued --> Accepted: namespace instance written, observed
  Accepted --> Issued: increase (new generation)
  Accepted --> Reclaiming: decrease or revoke (fence + 1)
  Reclaiming --> Accepted: namespace shrank, smaller amount recorded
  Reclaiming --> Reclaimed: amount 0 and instance Released
  Reclaimed --> [*]
```

#### 3.8.3 Configured versus enforced limits

[PROPOSED] (OD-ADM-10): the configured document (ETag, reason, actor, history) of a tenant, principal or namespace
scope lives in the administrative domain (`LimitsConfig`, SEAM-03 admin `0x09`); the enforced numbers live in the
envelope or grant above; bucket limits live in the namespace domain (same authority as bucket reservations).
Apply order is enforced-first: the operation validates and writes the envelope/grant in the authoritative
transaction, then writes the configured document with the same generation; a reconciler rewrites a missing or
older configured document from the enforced record (enforced wins). `/limits` reports both generations and
`apply_state ∈ {applied, pending, failed}`; a failed apply is reported, never silently reverted [ARCH] (PCFG §4
L95). [PROPOSED] The transaction that commits enforced limits for a namespace, bucket or principal-in-namespace
scope emits the SEAM-03 outbox class `limits.changed { scope, limits_generation }` into that namespace's outbox
(SEAM-03 §3.6.6 emitters, §3.12), which nv-stx-lb receives on `SubscribeInvalidations` (SEAM-03 §3.16; §3.11).

### 3.9 Usage counters, reconciliation and metering evidence

#### 3.9.1 Counters

[ARCH] Quota and usage records are namespace-scoped reservations, tenant allocation grants, committed use and
reconciliation generations (MVP §6 L481). Committed usage is `Σ committed` over the escrow shards of a scope;
reserved is `Σ reserved`; tenant and principal totals are aggregated by CP-023 from their namespaces' counters for
reporting (enforcement is through grants) [PROPOSED].

#### 3.9.2 Reconciliation

| Step | Rule | Tag |
|---|---|---|
| Trigger | Scheduled (default daily), after node-allocation revocation, after a crash-recovery sweep, or on operator request through a `QuotaReconcile` operation (SEAM-17) | [PROPOSED] |
| Snapshot | Open a CP-019 snapshot lease at `T`; scan authoritative records of the scope (versions, uploads/parts, bucket records, index entries) under a job scan budget; read every counter shard at the same `T` | [PROPOSED]; leases (SEAM-03 §3.14) |
| Drift | `drift(d) = computed(d) − Σ committed(d)` at `T`; independent of later changes | [PROPOSED] |
| Correction | One fenced transaction adds `drift` to shard 0's `committed`, writes `UsageReconciliation` (`reconciliation_generation + 1`, `snapshot_ts`, `drift[]`, `status`, `job_id`) and emits a `metering.evidence` event with the SEAM-25 `ReconcileDelta` body (§3.9.3; CP-023 applies it as a linked `UsageCorrection` proposal, SEAM-25 OD-BIL-18 (a)). If a positive drift makes `Σ committed + Σ reserved` exceed the scope's constraint, the same transaction rebalances allowances (§3.7.2) and marks the scope over-limit (§3.10); a correction never deletes data or cancels admitted work | [PROPOSED]; over-limit semantics [ARCH] (ADMIN §6 L216) |
| Expired reservations | Release only those whose holder is fenced | [ARCH] (MVP §6 L458) |
| Never | PATCH raw usage totals; correction is only by reconciliation | [ARCH] (ADMIN §7 L228) |

#### 3.9.3 Metering evidence

[ARCH] Metering derives from authoritative durable lifecycle/outbox events and acknowledged scoped counters with
stable IDs, explicit units/attribution and sequence watermarks; 30 Hz UDP and the reliable live view are not a
ledger (MVP §15 L1067; ADMIN §7 L233; COV §9 L230). [PROPOSED] Every committed stock change carries a
`metering.evidence` outbox event (SEAM-03 event class) in the same transaction. The payload is SEAM-25
`MeteringEvidence` v1 (`schemas/records/bil/metering-evidence.v1.proto`); ADM supplies the values and BIL owns the
bytes (SEAM-25 OD-BIL-18, default (a)). ADM defines no payload of its own:

| ADM cause | SEAM-25 body | Appended by | ADM supplies |
|---|---|---|---|
| Commit and lifecycle (publication, delete, Complete/Abort, expiry, permanent deletion) | `LifecycleDelta` (SEAM-25 §3.8) | SEAM-05 effect E6 in the same transaction; E8 (`commit_reservation`, §3.7.5) hands it the committed deltas | owner, actor and the level deltas, mapped to meters by the SEAM-25 §3.8 transition table |
| Ownership transfer (§3.10) | `AttributionTransfer` (SEAM-25 §3.21) | the kernel transfer transaction | current level per storage meter, read from the escrow counters in that transaction |
| Quota reconciliation (§3.9.2) | `ReconcileDelta`, which SEAM-25 adds under OD-BIL-18 (a) | the reconciliation correction transaction | drift per dimension, `QuotaReconciliationId`, reconciliation generation, snapshot time |

| Rule | Tag |
|---|---|
| Event time is SEAM-25 `effective_ms` with `time_quality` (trusted time at transaction begin, SEAM-25's default), replacing ADM's earlier `at_tso_ms`; whether a TiKV/PD commit timestamp may serve instead stays open under SEAM-25 OD-BIL-17 | [PROPOSED] (SEAM-25 OD-BIL-17) |
| Deduplication is by source position, `(namespace, partition)` plus `commit_order` (SEAM-25 §3.11); the outbox envelope's `event_id` is SEAM-03's CSPRNG `OutboxEventId` (SEAM-03 §3.6.6), so no ID is derived from `CommitId` or a dimension (SEAM-02 §3.2) | [PROPOSED] |
| Payloads carry opaque IDs only, no object names, keys or content | [ARCH] (MKT §13 L669) |

#### 3.9.4 Request and byte counters from nv-stx-lb

[PROPOSED] Each nv-stx-lb instance counts requests and client bytes in a SEAM-25 `MeterCounterSet` (meters
`requests.*` `0x0010`-`0x0014` and `transfer.client_*` `0x0020`-`0x0021`, keyed by `SeriesKey`, attribution per
SEAM-25 §3.7) under a source epoch (new epoch on every restart). ADM dimensions `request_count`, `ingress_bytes` and
`egress_bytes` (`0x0101`-`0x0103`) are reporting projections of those series for `/usage`, not a second counter set.
The durable path, its interval and the checkpoint shape are SEAM-25's: SEAM-25 §3.10 proposes a write-only
`AppendMeterCheckpoint` on the CP-019 LB adapter at a `CHECKPOINT_PERIOD_MS` (60 s) cut (OD-BIL-02); ADM only
requires that every checkpoint carries `(boot_epoch, seq)` and is acknowledged before the LB forgets it, and that the
LB keeps at most SEAM-25 `MAX_UNACKED_CHECKPOINTS` sealed checkpoints (default 16) or `MAX_UNACKED_AGE_MS` (15 min)
per namespace, then enters `StopBillable` (SEAM-25 §3.9, §3.22; OD-BIL-19 (a); OD-ADM-17 follows OD-BIL-02 and
OD-BIL-19). Unacknowledged deltas lost in a crash appear as a recorded gap
(last acknowledged sequence, new epoch), never as silent loss [ARCH] (ADMIN §7 L233 "record gaps"). A missing
interval stays visible and blocks unqualified invoice finalization [ARCH] (ADMIN §7 L237). Intake rules and estimates
are SEAM-25.

### 3.10 Over-limit, ceiling changes and ownership transfer

| Rule | Tag |
|---|---|
| Lowering a ceiling below used plus outstanding committed reservations marks the scope over-limit and blocks additional net growth, without deleting objects, invalidating admitted durable work or evading retention | [ARCH] (ADMIN §6 L216; MVP §6 L458) |
| An over-limit scope keeps management/recovery access and capacity-reducing operations (delete, abort, lifecycle expiry, permitted version deletion) under their ordinary guards | [ARCH] (ADMIN §6 L216) |
| While over-limit, a reservation whose worst-case net delta is positive on any stock dimension of an over-limit scope fails with `ADM_OVER_LIMIT`. An operation whose net delta is ≤ 0 on every such dimension (delete, abort, lifecycle expiry, an unversioned or null-version overwrite with `L ≤ L_old` and `M ≤ M_old` known at W1) is admitted and reserves `max(0, delta)` = 0 on the over-limit scopes; `commit_reservation_adjusted` recomputes the delta against the version actually replaced and fails G10 (`IO_QUOTA`) if it became positive (for example the current version changed between W1 and commit). In a versioning-enabled bucket an overwrite always adds retained bytes and is growth | [PROPOSED] (OD-ADM-06); basis: only net growth is blocked and capacity-reducing operations stay available [ARCH] (ADMIN §6 L216; MVP §6 L458) |
| Open reservations admitted before the change are honoured; escrow allowance is reduced to `max(committed + reserved, new slice)` per shard | [PROPOSED] |
| Future rate/concurrency admission uses the new generation; reclaiming a resource in use needs an explicit drain/fence | [ARCH] (ADMIN §6 L216) |
| Deleting or suspending a user revokes access and fences work; buckets, retained objects and consumed charges remain; ownership reassignment is explicit | [ARCH] (ADMIN §2 L91; ADMIN §6 L212) |
| Billing suspension is an explicit policy transition; it never deletes data, revokes keys for license expiry or bypasses Object Lock | [ARCH] (ADMIN §7 L239) |
| A plan change reconciles effective resource grants explicitly; it never silently allocates capacity or broadens plugin privileges; limits are enforced independently of payment integrations | [ARCH] (ADMIN §7 L235; CONF §5.6 L245) |

```mermaid
stateDiagram-v2
  [*] --> WithinLimit
  WithinLimit --> OverLimit: ceiling lowered below committed + reserved
  OverLimit --> WithinLimit: usage reduced or ceiling raised (new generation)
  OverLimit --> OverLimit: growth rejected, reductions admitted
```

**Ownership transfer** [ARCH] (ADMIN §6 L218; ADMIN §4 L147): bucket ownership transfer and user-account reassignment
reserve the target budget and reconcile outstanding work before atomically changing attribution; data is never
temporarily uncharged, double-billed or moved across namespaces; if the target lacks capacity the result is an
explicit allocation conflict; billing attribution changes at a recorded boundary.

```mermaid
sequenceDiagram
  autonumber
  participant C as Client (nv-stxctl / API)
  participant A as nv-stx-agent router → CP-023 provider process
  participant S as nv-stx-storage kernel
  participant N as CP-019 namespace domain
  C->>A: POST bucket ownership (If-Match, idempotency key)
  A->>S: begin transfer (bucket, from X, to Y), operation id
  S->>N: txn: bucket state transfer_pending (BucketGeneration +1), new reservations on the bucket wait
  S->>S: drain open reservations on the bucket (bounded, default 60 s) or fence their holders
  S->>N: txn: move owner-attributed committed usage X to Y (Y headroom checked), set owner Y, emit metering.evidence(AttributionTransfer)
  alt Y lacks room in its namespace grant
    S->>A: ADM_TRANSFER_TARGET_CAPACITY (optionally extend Y's grant from its envelope, then retry once)
    A-->>C: 409 insufficient_capacity (ADM_TRANSFER_TARGET_CAPACITY)
  else committed
    A-->>C: 200 operation succeeded
  end
```

Multipart uploads in progress on the bucket stay charged to the bucket owner at the moment of each commit; their
staged bytes move with the bucket in the same transaction [PROPOSED].

### 3.11 Rate and concurrency admission at nv-stx-lb

[ARCH] Namespace quotas apply after identity is established (MVP §7 L504); no load-balancer member is the sole
durable authority for quotas or admission grants (MVP §12 L852); scheduling is local without a consensus transaction
per route (MVP §12 L898). [PROPOSED] design:

```rust
// crates/nv-stx-admission/src/rate.rs   [PROPOSED]
pub struct TokenBucket { rate_milli_per_s: u64, burst_milli: u64, tokens_milli: u64, last: std::time::Instant }
pub struct ConcurrencyGauge { limit: u32, active: u32 }
pub struct ShareInputs {
    pub ceiling: LimitTerms,                 // from the limits generation
    pub limits_generation: LimitsGeneration,
    pub view_generation: IngressRevision,    // SEAM-11 ingress view
    pub my_weight: u16, pub total_ready_weight: u32,
}
pub fn share(i: &ShareInputs) -> Share;      // deterministic; identical on every member for the same inputs
```

| Rule | Tag |
|---|---|
| Each member admits `share = floor(ceiling_milli × w_self / Σ w_ready)` milli-requests (or bytes) per second of a rate, and `floor(ceiling × w_self / Σ w_ready)` of a concurrency limit, for every namespace, bucket and actor key with a `Max` ceiling, so `Σ shares ≤ ceiling` always holds (the rounding remainder stays unallocated). When a concurrency ceiling is smaller than the number of ready members, the `ceiling` members ranked first by `hash(key, member_id)` get one slot each and the others admit none for that key (their requests get `503 SlowDown`; HAProxy round robin sends the retry elsewhere) | [PROPOSED] (OD-ADM-05) |
| When the ingress view or limits generation changes, a member uses `min(old_share, new_share)` for `share_transition_ms` (default 10 s) so the sum of shares never exceeds the ceiling during propagation | [PROPOSED] |
| Burst per member defaults to one second of its rate share | [PROPOSED] |
| A member obtains effective rate/concurrency terms for a namespace, bucket or actor through the private CP-019 metadata adapter (SEAM-03 §3.16 `LookupLimits`), caches them with their generation in a bounded namespace-keyed cache, and refreshes on the SEAM-03 `limits.changed { scope, limits_generation }` invalidation (emitted by the §3.8.3 apply transaction, delivered on `SubscribeInvalidations`) or on a generation mismatch; until terms are loaded it admits only under the namespace-level share | [PROPOSED]; bounded namespace-keyed caches [ARCH] (MVP §6 L440; MVP §12 L866) |
| Token buckets live in a bounded LRU per member (default 65,536 keys); a recreated bucket starts at half its burst | [PROPOSED] |
| Byte-rate dimensions pace instead of failing mid-stream: admission requires tokens for the first window; afterwards the member stops reading (ingress) or sending (egress) until tokens return, always faster than the idle/progress deadline (SEAM-07) so a paced stream is never cut | [PROPOSED]; [ARCH] full advertised object size must stream (MVP §7 L504) |
| Retry-After for rate rejections is `ceil(deficit / rate)` clamped to 1..30 s with ±20 % jitter; it reveals nothing about other scopes | [PROPOSED] |
| Rate state is disposable: a restarted or replaced member starts conservatively and needs no copied state | [ARCH] (MVP §12 L852; MVP §18 L1309) |

### 3.12 Local budgets and reserve classes

[ARCH] Reserve resources for quorum, repair, audit and control traffic under overload; admission control returns
clear retryable errors rather than consuming all memory (MVP §18 L1237). [ARCH] Protect quorum/audit/repair reserves
(MVP §6 L460); reserve capacity for diagnosis/recovery; reject or defer before exhaustion (MVP §3 L204).

```rust
// crates/nv-stx-admission/src/budget.rs   [PROPOSED]
#[repr(u8)]
pub enum ReserveClass {
    Quorum = 0,     // TiKV/PD raft progress, metadata commit of admitted work
    Audit = 1,      // mandatory audit capture and spool (tiers owned by SEAM-18)
    Repair = 2,     // rebuild, re-protection, scrub that restores policy
    Recovery = 3,   // management login, recovery API, diagnostics, teardown
    Control = 4,    // KMS lease renewal, verifier/admission, HAProxy readiness, credit/load control
    Foreground = 5, // admitted client S3 and management work
    Background = 6, // compaction, GC, inventory, reindex, backup readers, plugin jobs
    PreAuth = 7,    // unauthenticated connection/handshake/parser/signature work
    BestEffort = 8, // optional telemetry mirrors, warm caches, prefetch
}
pub struct PoolSpec { pub resource: ResourceKind, pub capacity: u64, pub floors: [u64; 9], pub caps: [u64; 9] }
pub struct BudgetPool { /* atomics per class */ }
impl BudgetPool {
    pub fn try_acquire(&self, class: ReserveClass, ns: Option<NamespaceScope>, n: u64) -> Result<Permit, AdmError>;
}
pub struct Permit { /* returns units on drop; optionally carries an OwnershipGeneration for buffer reuse */ }
pub enum ResourceKind { MemoryBytes, RegisteredMemoryBytes, QueueSlots, CpuTasks, DiskIops, DiskBytesPerS,
                        NicBytesPerS, AcceleratorQueueSlots, MetadataTxnSlots, KmsInFlight, WorkerSlots }
```

Acquisition rule [PROPOSED]: `shared = capacity − Σ floors`; class `c` may hold `used_c ≤ cap_c`; the part above its
floor, `over_c = max(0, used_c − floor_c)`, draws from `shared`, and `Σ over_c ≤ shared`. Floors of `Quorum`,
`Audit`, `Repair`, `Recovery` and `Control` are therefore never usable by another class; `PreAuth` has floor 0.
Initial floors and caps (percent of each pool, measured and revised in M0) [PROPOSED]:

| Class | Floor | Cap | Notes |
|---|---|---|---|
| Quorum | 5 % | 30 % | TiKV/PD processes also have their own cgroup limits (SEAM-19) |
| Audit | 5 % | 20 % | |
| Repair | 10 % | 40 % | Separate from the 20 % disk repair reserve (§3.17) |
| Recovery | 2 % (never below the secure-login/state minimum) | 20 % | [ARCH] (ADMIN §1.2 L54) |
| Control | 3 % | 20 % | |
| Foreground | 0 % (uses shared) | 85 % | per-namespace fair share inside (§3.13) |
| Background | 0 % | 40 % | |
| PreAuth | 0 % | 10 % | [ARCH] cannot consume reserved resources (MVP §7 L504) |
| BestEffort | 0 % | 15 % | dropped first |

Pool capacities come from the process's `ResourceEnvelope` rendered by SEAM-19 presets (cgroup memory, CPU,
`LimitMEMLOCK`, queue counts); ADM never raises them [ARCH] (MVP §3 L204 "raise a limit only through an explicit
reported configuration change").

Native budgets that SEAM-10 assigns to ADM (SEAM-10 §3.6, §3.10, §6) [PROPOSED; values qualify in M0]:

- **`RegisteredMemoryBytes` pool:** quarantined native memory (SEAM-10 §3.10, §6) counts against the owning
  service's pool; `quarantine_limit = min(64 MiB, 25 % of that service's registered-memory budget)`. Above it, new
  registrations fail `FFI_RESOURCE_EXHAUSTED` and the provider reports not ready.
- **`AcceleratorQueueSlots` pool:** per-engine `max_outstanding` 256 (clamped to the discovered limit) and the shim
  handle-table limits `max_regions` 4096, `max_engines` 32, `max_keys` 1024, `max_peers` 256
  (`nvstx_ctx_config_t`); values rendered by SEAM-19 presets. Reaching `max_outstanding` returns
  `NVSTX_E_QUEUE_FULL` → `FFI_QUEUE_FULL` (kind `overloaded`), which ADM propagates as backpressure (§3.15).

Memory held in quarantine is never released early to make room: it leaves the pool only after the SEAM-10 release
conditions (process exit plus qualified driver cleanup, or a vendor-documented device reset observed by the shim, qualify in M0) [ARCH] (MVP §4 L292; MKT §5
L188).

### 3.13 Weighted fairness

[ARCH] Weighted fairness and bounded budgets apply to disk/network bandwidth, IOPS, hashing/compression,
registered memory, RDMA contexts, metadata scans, compaction, repair and backup (MVP §6 L460); a small namespace
cannot monopolize the shared metadata service (MVP §6 L391); exhaustion in one namespace cannot consume another's
reserved capacity (MVP §6 L458).

```rust
// crates/nv-stx-admission/src/fair.rs   [PROPOSED]
pub struct ServiceClass { pub weight: u16 /* 1..=1000, default 100 */, pub min_share_permille: u16,
                          pub queue_limit: u32 /* per namespace */ }
pub struct FairQueue<T> { /* per-namespace bounded FIFO; deficit round robin, quantum = base × weight / 100 */ }
impl<T: Costed> FairQueue<T> {
    pub fn enqueue(&mut self, ns: NamespaceScope, item: T) -> Result<(), AdmError>;  // full => ADM_OVERLOADED
    pub fn dequeue(&mut self) -> Option<(NamespaceScope, T)>;
}
```

| Applied to | Cost unit | Location | Tag |
|---|---|---|---|
| Execution credits per class | operations, plus staging bytes for Write | nv-stx-storage worker | [ARCH] credits (MVP §12 L896); DRR [PROPOSED] |
| Disk submission per pool | IOPS and bytes | CP-014 under kernel | [ARCH] (MVP §6 L460) |
| Accelerator queues (compress, crypto, EC) | bytes | nv-stx-storage / nv-stx-lb | [ARCH] (MVP §6 L460) |
| Metadata scans (LIST, search, inventory) | keys scanned | CP-019 broker | [ARCH] (MVP §6 L387, L391) |
| Compaction, GC, repair, backup readers | bytes and IOPS | maintenance planners | [ARCH] (MVP §6 L460; MVP §17 L1204) |
| Job claims (plugin and background) | jobs | extension host (SEAM-16 §3.18.2) | [ARCH] fairness (MKT §3 L118) |
| Registered memory and RDMA contexts | bytes, contexts | kernel buffer broker | [ARCH] (MVP §6 L460) |

Dequeuing happens on executor tasks, never inside a DOCA progress/completion callback [ARCH] (MKT §12 L610).
A namespace with `min_share_permille > 0` (from a guarantee) is served first up to that share when it has work; the
rest is shared by weight. Default `ServiceClass` is equal weight; weights are part of the tenant envelope and
namespace grant [PROPOSED].

### 3.14 Execution-credit policy

SEAM-08 owns the wire (`ReserveCredits`, `CreditGrant`, `DECLINED_OVERLOAD`, `credits_free` in `LoadReport`, classes
`Read`, `Write`, `Meta`, `PeerStage`, `PeerFetch`, grant TTL 2 s). ADM owns the policy [PROPOSED]:

| Item | Rule |
|---|---|
| Pool per class | Sized from the preset; a credit counts one in-flight operation, and `Write`/`PeerStage` also hold staging bytes from the staging pool |
| Partition | Per-namespace guaranteed minimum (from `min_share_permille`) plus DRR over the remainder among namespaces with waiting work |
| Decline | A namespace above its fair share while others wait, or a class at cap, gets `DECLINED_OVERLOAD`; the LB tries at most one alternate, then bounded local admission or a retryable overload response [ARCH] (MVP §12 L896) |
| Export | `credits_free` per class and per namespace the subscribing LB is authorized for; other namespaces never appear [ARCH] (MVP §12 L898) |
| Stale load | A report older than one second never makes a worker look idle [ARCH] (MVP §12 L892; one-second staleness as initial tunable MVP §12 L898) |
| Reserved share | `Meta` credits and the publication-path C4 messages (`StageProtected`, `StageStatus`, as SEAM-08 §3.12 names them) draw from `credits.meta_reserved_pct` (default 20 %, range 5..50) of each worker's credits, which `Read`/`Write` admission cannot consume (SEAM-08 INV-RPC-36); key in `schemas/config/admission.v1.schema.json` [PROPOSED]; the reserve itself implements MVP §3 L234 [ARCH] |
| Internal work | Repair, backup and maintenance use `Background`/`Repair` pools, not client credits |

### 3.15 Backpressure chain and overload responses

```mermaid
flowchart LR
  C[Client] -->|TCP| H[HAProxy]
  H --> PA["nv-stx-lb pre-auth budgets"]
  PA --> RA["post-auth rate / concurrency shares"]
  RA --> DQ["bounded dispatch queue per namespace"]
  DQ --> CR["credits at chosen worker (1 alternate)"]
  CR --> W["nv-stx-storage executor: staging, transform, protection, commit"]
  W -. "window credits / RESOURCE_EXHAUSTED" .-> DQ
  DQ -. "stop reading socket (bounded) / 503 SlowDown" .-> C
```

| Stage | Bound (default) | When full | Upstream effect | Tag |
|---|---|---|---|---|
| Pre-auth accept, handshake, signature, parser | SEAM-07 §3.3 values | refuse accept or `503 SlowDown` | client | [ARCH] budgets (MVP §7 L504) |
| Post-auth rate / concurrency share | §3.11 | `503 SlowDown` + `Retry-After` | client | [PROPOSED] |
| LB dispatch queue | 64 per namespace, 1,024 per member | `503 SlowDown` | client | [ARCH] bounded per-role queues (MVP §12 L938); values [PROPOSED] |
| Worker credits | per class | decline → one alternate → local admission or `SlowDown` | LB | [ARCH] (MVP §12 L896) |
| Relay windows | SEAM-09 §3.9 (1 MiB windows, 8 initial window credits, OD-TR-02); relay windows ≈128 MiB within the 320 MiB registered target of SEAM-09 §8 | stop reading the client socket within the progress deadline | client TCP | [ARCH] (MVP §12 L952) |
| Staging bytes per namespace and per node | node: `staging_bytes` of the nv-stx-storage preset (SEAM-19); namespace: at most 50 % of the node pool plus its guaranteed share [PROPOSED] | `Write` credit decline | LB | [ARCH] (MVP §12 L908, L914) |
| Accelerator / DOCA queues | depth from the selected profile's declared accelerator budget (MVP §3 L212); actual DOCA queue limits qualify in M0 on DOCA 3.5.0098 (D26) | wait at most 50 ms [PROPOSED], then `RESOURCE_EXHAUSTED` | LB | [ARCH] (MVP §18 L1231) |
| Peer protection writes | `PeerStage` credits | bounded wait; if the policy cannot be met anywhere, fail admission | client | [ARCH] (MVP §12 L914) |
| Metadata commit slots | `MetadataTxnSlots` pool | `Meta` credit decline | LB | [ARCH] (MVP §3 L234) |
| Namespace outbox bytes | SEAM-03 | `MD_OUTBOX_BACKPRESSURE` → `SlowDown` | client | [ARCH] (MKT §12 L622) |
| Metering spool reserve | SEAM-25 | stop billable admission | client | [ARCH] (ADMIN §7 L239) |
| Audit reserve | SEAM-18 tiers | the `AuditReserve` throttle (§3.19) raises SEAM-18's `TEL_AUDIT_RESERVE_FULL` for audited mutations (kind `resource_exhausted`; S3 `503 ServiceUnavailable`; management per SEAM-20 §3.21) | client | [ARCH] an explicit behaviour is required (MVP §16 L1195); rejecting audited mutations is the architecture's example ("such as"), adopted [PROPOSED] with SEAM-18 OD-TEL-03 |
| Processing backlog (`throttle-source`) | per-binding backlog bound (SEAM-16 §3.18.6) | `SlowDown` on new writes to the bucket | client | [ARCH] (MKT §12 L622) |
| Backup lag (throttle policy) | RPO policy | lower namespace write share | client | [ARCH] (MVP §14 L1009) |
| Pool high-water | PF | stop allocation; reject writes before repair ability is lost | client | [ARCH] (MVP §5 L369) |

[ARCH] Disk I/O, verification, crypto, decompression and network transfer are pipelined with backpressure at every
stage (MVP §18 L1231). [ARCH] Never queue indefinitely for a local worker when an eligible remote route exists
(MVP §12 L908).

### 3.16 Pre-authentication admission model

[ARCH] Before authentication, enforce bounded connection, TLS-handshake, signature-verification and request-parser
queues with aggregate and per-source budgets; bound headers, envelopes, parser depth and allocations; disable XML
external-entity resolution; use
idle/progress deadlines while allowing bounded streaming of the full advertised object size; limit abuse without
consuming reserved quorum, audit, KMS and admitted-workload resources; these are not stored-object size limits
(MVP §7 L504; CHECK H2 L66). [ARCH] TLS/authentication and bounded pre-authentication queues also apply on a private
management interface (MVP §3 L185).

```rust
// crates/nv-stx-admission/src/preauth.rs   [PROPOSED]
pub struct AggregateAndPerSource<T> { pub aggregate: T, pub per_source: T }
pub struct PreAuthBudgets {
    pub connections: AggregateAndPerSource<u32>,
    pub handshakes_in_progress: AggregateAndPerSource<u32>,
    pub handshake_rate: AggregateAndPerSource<RateSpec>,
    pub signature_verifications_queued: AggregateAndPerSource<u32>,
    pub signature_failures: PenaltyPolicy,          // failures per window, then penalty duration
    pub parser_bytes_in_flight: AggregateAndPerSource<u64>,
    pub per_connection_memory: u64,
    pub deadlines: PreAuthDeadlines,                // handshake, head read, idle keep-alive, body progress
    pub source_table_entries: u32,                  // bounded LRU of per-source state
}
pub enum SourceKey { V4([u8; 4]), V6Prefix64([u8; 8]), UnixUid(u32), ProxyDeclared(Box<SourceKey>) }   // OD-ADM-16; encoding shared with SEAM-12 PreAuthGate (SEAM-01 OD-WS-19 (a))
/// Shape only: values belong to the code authority's seam (SEAM-17 §3.17.1 local claims, SEAM-23 §3.4.6 console enrollment).
pub struct ClaimAttemptBudget { pub per_code: u16, pub per_source: Vec<RateSpec>, pub per_device: Vec<RateSpec> }
```

`UnixUid` keys local Unix-socket listeners by the peer's UID. `ProxyDeclared` is accepted only from an allowlisted
HAProxy frontend (SEAM-12). Per-source state is keyed by the declared address, and the frontend's own budget is
separate. The inner key of `ProxyDeclared` is `V4` or `V6Prefix64`, never another `ProxyDeclared` [PROPOSED].

[PROPOSED] (SEAM-01 OD-WS-19 (a)): SEAM-21 owns the pre-authentication budget model (`PreAuthBudgets`, `SourceKey`)
and each listener's seam owns its values (table below); `nv-stx-net` does not import `nv-stx-admission`, and no
crate edge exists in either direction. The service binaries
map `PreAuthBudgets` into SEAM-12's gate-side plain types (`PreAuthGate`, `ListenerAcceptPolicy`) at configuration
time. SEAM-12 and SEAM-21 share one `SourceKey` byte encoding: tag `u8` (`1` `V4` + 4 bytes, `2` `V6Prefix64` + 8
bytes, `3` `UnixUid` + `u32` big-endian, `4` `ProxyDeclared` + an inner key of tag `1` or `2`; tag `0` and any other
nesting are invalid). One golden fixture, `schemas/records/adm/fixtures/source-key/v1/`, pins it for both crates
(OD-ADM-16, CT-ADM-58).

| Listener | Budget values owned by | Reserve class | Tag |
|---|---|---|---|
| S3 (nv-stx-lb, CP-021) | SEAM-07 §3.3 | `PreAuth` | [ARCH] (MVP §7 L504) |
| Management (nv-stx-agent), local login | SEAM-17 | `PreAuth`; login challenges bounded [ARCH] (ADMIN §3.1 L126) | [ARCH] (MVP §3 L185) |
| KMS client listener (nv-stx-kms) | SEAM-22 | `PreAuth`, with `Control` reserved for admitted lease renewal | [PROPOSED] |
| Verifier (nv-stx-verifier) | SEAM-13 | `PreAuth` | [PROPOSED] |
| Console registration and enrollment (nv-stx-console) | SEAM-23 | `PreAuth` | [ARCH] (CHECK H2 L66) |
| CP-020 WebTransport session setup | SEAM-18 | `PreAuth` then `BestEffort` | [PROPOSED] |

| Rule | Tag |
|---|---|
| The source key comes from the TCP peer, or from a PROXY-protocol header only when sent by an approved frontend; it is used only for budgets and audit, never for authority | [ARCH] (SEAM-07 INV-S3-41 from MVP §12 L828); key form [PROPOSED] |
| When the per-source table is full, new sources are admitted under aggregate budgets only; state for a source is never shared with a namespace | [PROPOSED] |
| Claim and enrollment attempt budgets are held by the authority that validates the code (nv-stx-console for console enrollment, nv-stx-agent for local claims), so attempts spread across ingress members draw from one budget; a code is atomically single-use | [ARCH] shared budgets (MVP §18 L1340; MVP §15 L1023); placement [PROPOSED] |
| Claim and enrollment attempt budget values are not ADM's; ADM supplies only the `ClaimAttemptBudget` shape. Local claims: SEAM-17 §3.17.1 (5 attempts per claim, 30 per source per hour). Console enrollment: SEAM-23 §3.4.6 (creates per source 10 per minute and 60 per hour, creates per `node_id` 20 per day, failed approvals 3 per authorization) | [PROPOSED] (values owned by SEAM-17 and SEAM-23, as the listener table above states) |
| No pre-auth, envelope or idle/progress limit rejects a supported object stream within protocol limits | [ARCH] (MVP §18 L1340; SEAM-07 INV-S3-09) |
| Exhaustion of any pre-authentication budget raises `ADM_PREAUTH_BUDGET` (§6.1). At the connection and handshake stages of every listener, SEAM-12 `PreAuthGate` raises it and closes the connection or fails the TLS handshake, with nothing rendered. At a listener's parser, signature or request stage, the listener's seam raises it (S3 `503 SlowDown`, SEAM-07 §3.3; management `429`, SEAM-17 §3.27). No listener seam registers its own code for this condition, and the code constant comes from `nv-stx-errors`, so it adds no crate edge (SEAM-01 OD-WS-19 (a)) | [PROPOSED] |

### 3.17 Capacity admission

#### 3.17.1 Guarantees against real capacity

[ARCH] Guaranteed reservations plus required failure/repair/metadata headroom must fit real capacity; a super
administrator cannot manufacture bytes by editing a quota; thin provisioning and elastic quotas create no physical
capacity, and accounting includes replicas, fragments, metadata, staging and retained versions (MVP §6 L438;
ADMIN §6 L216; MVP §5 L369). [ARCH] Start with a 20 % planning repair reserve, replaced by a topology capacity model,
counted once for the full admitted workload (MVP §5 L369).

```text
guaranteed_physical(t) = Σ_d∈bytes guaranteed(t, d) × protection_factor(policy(t)) × (1 + framing_overhead)
admit change  iff  Σ_t guaranteed_physical(t) + repair_reserve + metadata_headroom + failure_headroom
                   <= usable_capacity(surviving the declared failure envelope)
protection_factor: 3.0 for three replicas (MVP §11 L772); ≈1.5 for 4+2 EC before framing/alignment (CONF §10 L363; M2);
data reduction is assumed to be 1.0
```

[PROPOSED] The check runs in the infrastructure transaction that changes a tenant guarantee and updates the
`SystemGuaranteeLedger`; capacity inputs are PF `CapacityReport` per pool and the SEAM-11 failure envelope; failure
gives `ADM_INSUFFICIENT_SHARED_CAPACITY` (management `409 insufficient_capacity`, §6.1). Guarantees assume no
data reduction (OD-ADM-14).

#### 3.17.2 Physical gate on writes

```rust
// crates/nv-stx-admission/src/capacity.rs   [PROPOSED]
pub enum GuaranteeClass { Guaranteed, Burst }
pub struct PhysicalGate { /* per pool: usable, free, repair_reserve, guarantees_outstanding */ }
impl PhysicalGate {
    /// Burst needs free − bytes ≥ guarantees_outstanding + repair_reserve + high_water_margin.
    /// Guaranteed needs bytes ≤ G_ns − U_ns, or the burst condition.
    pub fn check(&self, ns: NamespaceScope, physical_bytes: u64, class: GuaranteeClass) -> Result<(), AdmError>;
}
```

| Rule | Tag |
|---|---|
| Unallocated capacity serves admitted workloads; live allocations and guaranteed reservations are never taken from another namespace | [ARCH] (MVP §5 L363) |
| At high-water: stop new allocation to that pool, rebalance gradually, reject writes before losing the ability to repair | [ARCH] (MVP §5 L369) |
| If the protection policy cannot be satisfied anywhere, fail admission rather than weaken it; insufficient healthy domains cause admission failure | [ARCH] (MVP §12 L914; MVP §11 L770) |
| In the three-node profile after one node loss, strict three-copy new writes pause until capacity returns | [ARCH] (MVP §11 L764) |
| Physical exhaustion is not a quota error: S3 `503 ServiceUnavailable` with detail `insufficient_capacity` | [PROPOSED] |

#### 3.17.3 Namespace admission on a card and in a cluster

[ARCH] Start with one namespace and bounded concurrency/cache sizes; admit additional namespaces only when their
incremental data, key, worker and active device-resource budgets fit alongside shared deployment overhead
(MVP §3 L230). [ARCH] Namespace creation allocates no private database, volume, permanent worker, node/device or idle
VF/protection domain; active contexts are allocated on demand (MKT §17 L758; MVP §12 L856). [ARCH] M1 exit evidence
includes same-name namespace isolation where admitted and safe admission rejection otherwise (MVP §21 L1571).

```rust
// [PROPOSED]
pub struct ResourceVector { pub memory: u64, pub registered_memory: u64, pub cpu_millicores: u32,
                            pub queue_slots: u32, pub key_scopes: u32, pub worker_slots: u16, pub device_contexts: u16 }
pub struct NamespaceAdmission {
    pub dormant_cost: ResourceVector,        // records, cache entries; measured in M0
    pub active_context_cost: ResourceVector, // first active worker/key/device context; allocated lazily
}
pub enum NamespaceAdmissionResult { Admitted { generation: u64 }, Rejected { shortfall: Vec<(ResourceKind, u64)> } }
```

[PROPOSED] Two checks: (1) at namespace creation, `Σ dormant_cost + shared deployment overhead ≤ envelope` of the
placement (the cluster, or the single card in development), otherwise creation fails
`ADM_NAMESPACE_ADMISSION_REJECTED` (management `409 insufficient_capacity`); (2) at activation of an active context,
the `active_context_cost` must fit the current pools, otherwise the request fails `ADM_ACTIVATION_DEFERRED` (kind
`overloaded`; S3 `503 SlowDown` with `Retry-After`) and the context is not created. The supported namespace count per SKU is published, not assumed [ARCH] (MVP §18 L1364).

#### 3.17.4 Admitted ingress demand

[ARCH] Admit the sum of all namespace demands against the shared pool's surviving capacity, with separate
per-namespace guarantees and burst limits; include collector/fan-out work and local shard takeover; for a homogeneous
rack pool `D_r ≤ (G_r − 1) × C_r`; test each limiting resource separately (MVP §12 L822, L824, L834). [PROPOSED] ADM
produces SEAM-11's `AdmittedDemand` per ingress group: per namespace the **guaranteed** demand vector (HTTPS bytes/s,
requests/s, handshakes/s, connections, relay buffer bytes), plus CP-020 collector/fan-out and takeover demand.
Burst is excluded from the surviving test and is served from spare capacity only (OD-ADM-22). Adding a namespace to a group or
raising its guarantee is rejected with `ADM_INSUFFICIENT_SHARED_CAPACITY` when the SEAM-11 calculator fails.

#### 3.17.5 Resource presets

SEAM-19 renders presets and performs the static whole-stack fit at render time; ADM consumes the resulting
`ResourceEnvelope` per process as pool capacities and performs runtime admission against it (OD-ADM-18) [PROPOSED].
[ARCH] Resource admission covers the sum of all colocated roles and dependencies, including development KMS
(MVP §3 L234); pre-existing vendor services stay in the platform baseline and are never disabled to fit
(NVI §2 L55; NVI §4 L144); combinations that cannot fit are rejected (NVI §4 L144).

### 3.18 Workers, jobs and processing budgets

| Rule | Tag |
|---|---|
| Workers launch lazily from shared capacity; warm instances, artifact validation, scratch and job queues are bounded; no resident process per package, bucket or namespace | [ARCH] (MVP §3 L177; MKT §16 L714; CPD §intro L31) |
| Each worker is bounded on CPU scheduling, wall time, cgroup memory, native and pinned allocations, broker-call duration, I/O, process and descriptor counts, output amplification and artifact loading | [ARCH] (MKT §5 L188) |
| A binding's requested limits (for example `max_concurrency`, `max_output_ratio`) are capped by system/tenant/user and namespace ceilings | [ARCH] (MKT §9 L379-L384) |
| Queues, scratch, outstanding input bytes, registered memory and outbox growth are bounded per binding and namespace; when processing falls behind, the declared backpressure/rejection policy applies before more required work; committed required jobs are never dropped | [ARCH] (MKT §12 L622) |
| Asynchronous processors commit a bounded outbox record and use separate queues and resource reservations | [ARCH] (MKT §12 L602) |
| Jobs and schedules use current authority, quotas and parent limits before effects; queued actions recheck limits at execution | [ARCH] (ADMIN §9.2 L286; MKT §9 L302; MKT §6 L212) |
| Each hook subscription has its own mode, limits and failure policy; output events have bounded fan-out and cycle prevention | [ARCH] (MVP §20 L1509; MKT §10 L501) |
| Dynamic GET representation computation and staging count against the request budget | [ARCH] (MKT §12 L608) |
| Validation/choice callbacks run under CPU/memory/time/output budgets | [ARCH] (MKT §9 L318; PCFG §3 L81) |
| Package upload sessions enforce per-session and aggregate byte/concurrency/time/disk limits; large artifacts use a separate staging budget | [ARCH] (ADMIN §5.2 L202; DIST §4 L119) |
| Development instrumentation, debuggers and dumps use a separately configured development budget | [ARCH] (DIST §2.1 L63; PDE §8 L171) |

`WorkerPoolSpec` [PROPOSED] carries SEAM-19's `WorkerPoolBudget` (SEAM-19 §3.8) under the same field names, with the
values SEAM-19 presets render: `max_workers`, `warm_workers` (pool-wide warm bound), `per_worker` (`WorkerLimits`:
`memory_max_bytes`, `cpu_quota_milli`, `pids_max`, `nofile_max`, `output_bytes`, `wall_ms`) and
`aggregate_memory_max_bytes`. ADM adds only admission fields SEAM-19 does not render: `warm_idle_ttl_s` (default 60),
`max_spawn_per_s` (default 4), per-worker `scratch_bytes`, and `max_warm_per_release` (default 2), a per-release cap
that must be ≤ `warm_workers`. The mapping is by field, without a crate edge to SEAM-19's crate. Each active worker is charged to `plugin_cpu`,
`plugin_memory_bytes` and `plugin_jobs` of its invoking/delegated principal and bucket chain at spawn or claim
(§3.4); the charges end when the worker exits and its DMA is fenced [PROPOSED]; outstanding grants and DMA are fenced
before buffers are reclaimed [ARCH] (MVP §4 L312; MKT §5 L188).

### 3.19 Throttle signals

```rust
// crates/nv-stx-admission/src/throttle.rs   [PROPOSED]
pub enum ThrottleSource { BackupLag, ProcessingBacklog, MeteringReserve, AuditReserve, OutboxBudget,
                          KmsUnwrapBudget, PoolHighWater }
pub enum ThrottleEffect { Advisory, ScaleWriteRate { permille: u16 }, ScaleUnwrapRate { permille: u16 },
                          StopGrowth, StopBillable, StopAudited }
pub struct ThrottleSignal { pub source: ThrottleSource, pub scope: QuotaScope, pub effect: ThrottleEffect,
                            pub reason: ReasonCode, pub generation: u64, pub since_tso_ms: u64 }
```

| Source (owner) | Effect | Still admitted | Tag |
|---|---|---|---|
| Backup lag beyond policy (BAK) | `ScaleWriteRate` on the namespace write share | reads, management | [ARCH] throttle, never drop protection (MVP §6 L405; MVP §14 L1009) |
| Processing backlog of a `throttle-source` binding (EXT) | `StopGrowth` on the bucket | reads, deletes | [ARCH] (MKT §12 L622); policy names SEAM-16 |
| Metering spool reserve full (BIL) | `StopBillable` | management/recovery, eligible reads | [ARCH] (ADMIN §7 L239) |
| Audit reserve tier reached (TEL) | `StopAudited`; audited mutations fail with SEAM-18's `TEL_AUDIT_RESERVE_FULL` (§6.1) | permitted reads, administrator recovery | [ARCH] explicit behaviour required, this one given as the example (MVP §16 L1195); adopted [PROPOSED]; tiers SEAM-18 (OD-TEL-03) |
| Namespace outbox budget full (MD) | `StopGrowth` | reads; management/recovery; deletes, aborts and management events within the reserved outbox headroom (default 10 % of the namespace outbox budget) | [ARCH] bounded outbox growth (MKT §12 L622); management/recovery preserved (ADMIN §7 L239); headroom [PROPOSED] (SEAM-25 OD-BIL-08) |
| KMS pre-wrapped DEK unwrap budget exhausted (KMS) | `ScaleUnwrapRate` on operations that need an HSM unwrap (cold reads) | warm reads, operations needing no unwrap | [ARCH] throttle (MVP §10 L641); effect shape [PROPOSED] |
| Pool high-water with no eligible pool (PF/TOP) | `StopGrowth` for the namespace | reads, deletes | [ARCH] (MVP §5 L369) |

[ARCH] Failure of an optional consumer never discards mandatory audit or starves quorum/repair resources, and a
failing sink cannot exhaust foreground S3 resources (MVP §16 L1087; CPD §3 L99). [PROPOSED] Optional telemetry
export and notification sinks are therefore not throttle sources: their spools drop or pause per their own policy.
A failing mandatory audit export is different: it fills the bounded audit spool (MVP §16 L1195) and reaches S3 only
through the `AuditReserve` source above.

### 3.20 Management content for `/limits`, `/usage` and node resource policy

[ARCH] Expose GET/PATCH `/limits` and GET `/usage` at tenant, namespace, user/service-account and bucket scope; return
configured ceiling, inherited effective ceiling, reservation, burst policy, current consumed/reserved/staged usage,
remaining admissible capacity, throttling reason and generation (ADMIN §6 L210); namespace and bucket views include
their system/tenant/user/bucket limit sources (MKT §9 L300). Route paths belong to SEAM-17 (ADMIN §4 L142-L147).
Document content [PROPOSED] (`schemas/openapi/fragments/limits-usage.v1.yaml`):

```json
{
  "scope": {"kind": "bucket", "tenant_id": "tn_...", "namespace_id": "ns_...", "bucket_id": "bk_..."},
  "configured_generation": "17", "enforced_generation": "17", "apply_state": "applied", "etag": "\"lim-17\"",
  "dimensions": [{
    "dimension": "logical_total_bytes", "unit": "bytes", "enforcement": "enforced",
    "configured": {"ceiling": {"mode": "max", "value": "1099511627776"}, "guaranteed": "0", "burst": {"mode": "none"}},
    "effective_ceiling": {"mode": "max", "value": "1099511627776", "source": "bucket"},
    "inherited": [{"scope": "namespace", "visible": true, "ceiling": {"mode": "max", "value": "5497558138880"}},
                  {"scope": "tenant", "visible": false}],
    "owner_constraint": {"principal_id": "pr_...", "remaining_admissible": "21474836480"},
    "usage": {"committed": "52428800", "reserved": "1048576",
              "breakdown": {"live": "41943040", "retained": "10485760", "staged": "0"}},
    "physical_bytes": "157286400",
    "remaining_admissible": "1098410000000",
    "over_limit": false, "throttling_reason": null
  }]
}
```

| Rule | Tag |
|---|---|
| Ancestor scopes the caller may not read appear as `visible: false`; only the effective value and its source kind are shown | [ARCH] no scope/error leakage (MKT §16 L726); form [PROPOSED] |
| Writable fields are whitelisted; usage, effective values and generations are server-owned and cannot be mass-assigned | [ARCH] (ADMIN §3 L98) |
| Protocol limits, configurable quotas, resource limits and tested capacities are published separately (`N/s3-capabilities`) | [ARCH] (MVP §8 L584; ADMIN §9.2 L277) |
| Shared pool/fleet capacity views exist [ARCH] (COV §2 L37); only a privileged operator inspects shared-fleet capacity/density/failure evidence, tenants read only permitted accounting [ARCH] (COV §8 L209); mapping that privilege to the super-administrator role [PROPOSED] | [ARCH] + [PROPOSED] |
| Node scope: a revision-checked local resource/queue/cache/log policy (pool specs per class), current reservations per class, and recent rejection/defer reasons (counts and last 64 by reason, no tenant names); a change cannot allocate cluster capacity or reduce `Recovery` below its minimum | [ARCH] (ADMIN §1.2 L54); shape [PROPOSED]; path SEAM-17 |
| `nv-stxctl limits get|set|unset` and `nv-stxctl usage get` render tri-state values literally (`disabled`, `unlimited-within-parent`, `0`) | [ARCH] command groups (MVP §15 L1077); rendering [PROPOSED] |

### 3.21 Future resource reservations (extension point)

[ARCH] `N/resource-reservations` and `N/dataset-preparations` are reserved (ADMIN §9.6 L352; COV §8 L206); a resource
reservation is granted by canonical shared authority, fits parent ceilings and real capacity, and carries
generation, expiry, renew/release and degradation status; plugin or LB memory is not the ledger; readiness is not a
reservation (FPC §6 L108; MVP §20 L1550); leases survive coordinator/LB failover and stale generations cannot consume
reclaimed grants (FUTURE-AI-DATA-CENTER-PLAN §6 L97); exact verbs and schemas are frozen before implementation, with
scheduler reservations at A2 (FUTURE-AI-DATA-CENTER-PLAN §6 L80). [PROPOSED] ADM reserves `grant_kind 0x05` and
`ReservationKind` codes `0x20`-`0x2F` and requires any future lease to reuse the escrow, fencing and
`GuaranteeClass` rules here; nothing is implemented in the baseline.

Inputs and rules the architecture already fixes for those future operations (exact verbs and wire schemas are not
frozen here):

| Operation or rule | Content | Tag |
|---|---|---|
| Prepare dataset | Authorized namespace/dataset revision, allowed site/rack set, working-set selection, byte budget, priority and expiry; returns a preparation ID and measured progress | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §6 L84) |
| Reserve job resources | Preparation/revision ID, job identity, requested read/IOPS budget, checkpoint size/burst/deadline objective, duration and service class; returns an admitted lease or an explicit rejection/best-effort offer | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §6 L85) |
| Renew, release, cancel | Reservation ID, generation and idempotency identity; reconciles resources, fences stale consumers and cancels unnecessary preparation | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §6 L87) |
| Authority | Reservation state and lease generations persist through namespace authority, never in nv-stx-lb, a scheduler adapter's memory or a best-effort telemetry stream; provider proposes plans, canonical authority grants; readiness alone is no reservation | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §6 L91; COV §8 L206; MKT §9 L467; CPD §7 L290) |
| Duplicates and expiry | Duplicate allocation is prevented after timeout, adapter restart or ambiguous renewal; expiry releases resources only after consumers are fenced and never discards retained objects or overrides Object Lock | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §6 L91) |
| Admission | Measured media, transform, metadata, NIC and rack-uplink budgets with repair/quorum/audit reserves; a grant never exceeds the caller's parent scope; rack locality preferential but a remote worker may win on measured load; best-effort and reserved classes published separately | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §6 L93) |
| Refusal | Admission separates readiness from reserved throughput and returns explicit refusal or degradation; a preparation package cannot grant itself capacity | [ARCH] (COV §6 L167; FUTURE-FEATURES §FF-005 L84) |

### 3.22 Tunables and defaults

All values are [PROPOSED] initial tunables (measured and revised in M0); `schemas/config/admission.v1.schema.json`.

| Key | Default | Range / rule |
|---|---|---|
| `escrow.shards` | 8 | 1..=64, fixed per `(scope, dimension)` at creation |
| `escrow.rebalance_retries` | 3 | 1..=8 |
| `reservation.ttl_grace_ms` | 60,000 over the request deadline | total ≤ 900,000 |
| `reservation.txn_budget_ms` | 200 | 50..=2,000 |
| `reservation.sweep_interval_ms`, `sweep_page` | 30,000, 1,000 | bounded by job budget |
| `node_alloc.enabled` | false | per profile (OD-ADM-02) |
| `node_alloc.lease_ttl_ms`, `renew_ms`, `shards_per_holder`, `max_staged_bytes` | 30,000, 10,000, 4, 16 MiB | |
| `grant.chunk_bytes` | max(1 GiB, 5 % of tenant ceiling) | OD-ADM-08 |
| `grant.extend_low_water_permille` | 250 | |
| `transfer.drain_timeout_ms` | 60,000 | |
| `rate.share_transition_ms` | 10,000 | ≥ 2 × ingress view propagation bound |
| `rate.burst_seconds` | 1 | 0.1..=10 |
| `rate.bucket_lru_entries` | 65,536 per member | |
| `retry_after.min_s`, `max_s`, `jitter_pct` | 1, 30, 20 | |
| `lb.dispatch_queue.per_namespace`, `per_member` | 64, 1,024 | |
| `fair.weight_default`, `fair.queue_limit_per_namespace` | 100, 256 | |
| SEAM-25 `CHECKPOINT_PERIOD_MS` (not an ADM key) | 60,000, owned by SEAM-25 §3.28 | OD-ADM-17; unacknowledged bound SEAM-25 `MAX_UNACKED_CHECKPOINTS` 16 / `MAX_UNACKED_AGE_MS` 900,000 (OD-BIL-19) |
| `reconcile.schedule` | daily | plus on demand |
| `preauth.*` | per listener seam (§3.16) | |
| `claim.*` | per owning seam: SEAM-17 §3.17.1 (local claims), SEAM-23 §3.4.6 (console enrollment) | ADM owns only the `ClaimAttemptBudget` shape (§3.16) |
| `admission.generation_refresh_retries` | 2 | 0..=4 |
| `staging.namespace_max_permille` | 500 of the node staging pool (plus the namespace's guaranteed share) | 100..=1000 |
| `accel.max_wait_ms` | 50 | 1..=1,000 |
| `credits.meta_reserved_pct` | 20 | 5..=50; reserved `Meta`/publication-path share (§3.14; SEAM-08 INV-RPC-36) |
| `ffi.quarantine_limit_bytes` | min(64 MiB, 25 % of the service's registered-memory budget) | per service; above it new registrations fail `FFI_RESOURCE_EXHAUSTED` (§3.12; SEAM-10 §6) |
| `ffi.engine.max_outstanding` | 256 | clamped to the discovered per-engine limit (SEAM-10 §3.6 `nvstx_engine_config_t`) |
| `ffi.ctx.max_regions`, `max_engines`, `max_keys`, `max_peers` | 4096, 32, 1024, 256 | rendered into `nvstx_ctx_config_t` by SEAM-19 presets (SEAM-10 §3.6) |

### 3.23 Observability obligations

[ARCH] Track provisioned versus used/reserved/burst capacity, idle overhead, per-namespace costs, fragmentation,
noisy-neighbour effects and correlated recovery cost (MVP §6 L440); alert before a tier or rack pool exhausts its
failure reserve (MVP §16 L1101); keep customer identifiers out of shared metrics (MVP §16 L1087). [PROPOSED] ADM emits
the metrics below. Each is a row of SEAM-18's single registry `schemas/telemetry/metrics.v1.toml` with
`owner_seam = SEAM-21`, so it compiles under SEAM-18 INV-TEL-47; naming rules, label keys and value domains are
SEAM-18 §3.11's (`tier` carries `ReserveClass`, `queue` the named pool or queue, `reason` the named enum). There is
no separate ADM metrics file. Namespace series appear only in that namespace's scoped export (SEAM-18 §3.11).

| Metric | Type | Labels | Scope | Content |
|---|---|---|---|---|
| `nvstx_adm_decisions_total` | counter | `reason` (ADM reason code), `tier` | ns / sys | Admission decisions by reason code and reserve class, including rate-limited requests |
| `nvstx_adm_reservation_duration_seconds` | histogram `latency_v1` | - | ns | Reservation latency |
| `nvstx_adm_reservation_conflicts_total` | counter | `reason` (`conflict`, `rebalance`, `generation_refresh`) | ns | Conflict and rebalance counts |
| `nvstx_adm_over_limit_scopes` | gauge | - | ns / sys | Over-limit scope count |
| `nvstx_adm_grant_duration_seconds` | histogram `latency_v1` | `stage` (`issue`, `accept`, `extend`, `reclaim`) | sys | Grant latency |
| `nvstx_adm_grant_reclaims_pending` | gauge | - | sys | Pending reclaims |
| `nvstx_adm_paced_bytes_total` | counter | `stage` (`ingress`, `egress`) | ns | Bytes held back by byte-rate pacing |
| `nvstx_adm_preauth_refusals_total` | counter | `service`, `reason` (pre-auth budget) | sys | Pre-auth refusals per budget |
| `nvstx_adm_pool_used_ratio` | gauge | `queue` (`ResourceKind`), `tier` | sys | Pool usage per class (0..1 of capacity) |
| `nvstx_adm_floor_breach_attempts_total` | counter | `queue` (`ResourceKind`), `tier` | sys | Acquisitions refused because they would enter another class's floor |
| `nvstx_adm_queue_depth`, `nvstx_adm_queue_wait_seconds` | gauge / histogram `latency_v1` | `queue` | ns | Fair-queue depth and wait |
| `nvstx_adm_credit_declines_total` | counter | `queue` (credit class) | ns / sys | Credit declines |
| `nvstx_adm_throttle_active` | gauge | `reason` (`ThrottleSource`) | ns | Active throttle signals |
| `nvstx_adm_reconcile_drift_bytes` | gauge | - | ns | Absolute drift of the last reconciliation, byte dimensions |
| `nvstx_adm_capacity_bytes` | gauge | `state` (`provisioned`, `guaranteed`, `used`, `reserved`, `burst`) | ns / sys | Provisioned versus used/reserved/burst capacity [ARCH] (MVP §6 L440) |
| `nvstx_adm_namespace_overhead_bytes` | gauge | `state` (`idle`, `active`) | sys | Idle and active per-namespace overhead [ARCH] (MVP §6 L440) |

Fragmentation and correlated recovery cost (MVP §6 L440) come from the SEAM-04 and storage metrics in SEAM-18 §3.12;
noisy-neighbour effects show in `nvstx_adm_queue_wait_seconds` and `nvstx_adm_credit_declines_total`.

### 3.24 Further architecture rules carried by this seam

These rules bind every ADM implementation even where §3.1-§3.23 do not restate them. The middle column names the ADM
mechanism that enforces or consumes each rule; that mapping is [PROPOSED], the rule itself is [ARCH].

| Area | Rule [ARCH] | ADM mechanism [PROPOSED] | Citation |
|---|---|---|---|
| Framing | All numerical targets are proposed engineering acceptance criteria, not achieved benchmarks or hardware guarantees; resource ceilings and thresholds are selected during P0/M0 against actual hardware | Every default in §3.22 and §8 inherits this status | MVP §1 L50; MKT §17 L776 |
| Card | The core must not commandeer resources used by the card's existing networking, storage or security workloads; a pre-existing OEM service such as DTS stays in the platform baseline and is not disabled to meet the footprint target | Pool capacities are rendered after the platform baseline is subtracted (§3.17.5) | MVP §3 L181, L214; NVI §2 L55 |
| Card | Optional native provider workers, model assets and extended schema/diagnostic work stay unloaded until an admitted operation needs them; heavy helpers are short-lived and budgeted; data-service workers use their own admitted budgets | `WorkerPoolSpec` (§3.18), `Background` class | MVP §3 L187 |
| Card | M0 publishes bounded active profiles for worst-case login/install/recovery and enrolled maintenance (CPU, memory, concurrency, write/network bytes, peak duration); idle footprint and active bursts have separate acceptance measurements; bursts may be deferred or rejected when their budgets are unavailable | `Recovery` and management pool specs; CT-ADM-51 | MVP §3 L204; MKT §1 L29; CPD §1 L37 |
| Card | Exhausted state or reserves make affected mutations fail explicitly while available read-only diagnostics stay | The `AuditReserve` throttle (§3.19) raises SEAM-18's `TEL_AUDIT_RESERVE_FULL` (kind `resource_exhausted`; S3 `503 ServiceUnavailable`; management per SEAM-20 §3.21); `Recovery` floor (INV-ADM-56) | MVP §3 L206 |
| Card | Each selected NVIDIA profile declares exact versions, placement, privileges and aggregate CPU/memory/hugepage/queue/accelerator budgets; a resource profile declares CPU/IRQ placement, ordinary and hugepage memory, registered/pinned memory, NIC queues/steering tables, accelerator capacity, device privileges and storage access | One `PoolSpec` per `ResourceKind` from those declarations; values qualify in M0 against DOCA 3.5.0098 on the dev card (D26) | MVP §3 L212; NVI §4 L144 |
| Card | The storage-node limit is 64; extra ingress/telemetry instances and dedicated KMS cards have separately declared resource/session limits | Separate KMS and CP-020 pools; no sharing of their floors | MVP §3 L82 |
| Card | On an embedded DPU, nv-stx runs with bounded CPU, RAM, pinned buffers, accelerator/RDMA queues and network bandwidth after reserved resources for mandatory networking/security/management functions | Embedded preset feeds the same pools | MVP §19 L1394 |
| Card | Planned maintenance stops new admissions, checks replica/EC/quorum and rack-survival constraints, drains or fences in-flight work, checkpoints progress, then lets the owner update | Drain state: new work `ADM_OVERLOADED` with `Retry-After`, readiness weight 0 (INV-ADM-57) | NVI §4 L146 |
| Card | Development mode still enforces package layout, ABI, declared capabilities, bounded staging, resource limits and quota checks | No development bypass anywhere in ADM (INV-ADM-54) | PDE §3 L62; ADMIN §1.3 L72; ADMIN §9.5 L344; DIST §4 L121 |
| Card | Profile acceptance uses physical BF3/BF4 co-resident measurements (S3 throughput/p99, forwarding, accelerator contention, CPU/memory/queues, management responsiveness, failure behaviour); off-card unit tests are supplementary (`bluefield` profile; `generic-host`: §3.25) | ADM budgets are accepted only from real-card runs (§9, §10) | NVI §6 L172 |
| Card | Deployment roles, combined development and the core-only resource profile are recorded in the capability manifest; admission for configured roles is product administration (CP-023) plus admission; M0 contracts, M1 development, M3 production profiles | Role budgets come from that manifest | COV §2 L33 |
| Metadata | Reject additional load when safe metadata capacity is unavailable; never move mandatory metadata execution off-DPU or waive isolation to make a profile fit (`bluefield` profile; `generic-host`: "off the node's execution domain", §3.25) | `MetadataTxnSlots` pool and namespace admission (§3.17.3) | MVP §6 L391 |
| Metadata | Where the NIC/provider cannot enforce exact active ranges, use brokered transfer or an enforceably scoped active resource loan and budget it honestly; no permanent VF/PD/registered-memory pool per inactive namespace | `registered_memory_bytes` dimension and `RegisteredMemoryBytes` pool | MVP §6 L430 |
| Metadata | A pooled path that fails isolation or service tests is fixed, given less admitted load, given more shared capacity or kept unqualified; isolation failure rejects the affected pooled profile | Namespace admission rejects; INV-ADM-51 | MVP §6 L432; MVP §18 L1299 |
| Capacity | Unused unreserved capacity may serve other eligible namespaces; a high quota does not confer ownership | `GuaranteeClass::Burst` (§3.17.2) | MVP §6 L438 |
| Capacity | Practical capacity is bounded by provisioned storage, database resources, protocol fields and configured quotas; there is no artificial object or folder count cap; admission of namespaces follows measured capacity | `object_count` is opt-in only (§3.5) | MVP §8 L576; MVP §22 L1624 |
| S3 | DeleteObjects (≤ 1,000 keys) uses per-object retention/authorization checks, bounded work queues and idempotent retries | Per-namespace `Foreground` queue; one request is one admission | MVP §7 L522 |
| S3 | `POST /v1/search` uses one verified namespace context, declared typed indexes, keyset pagination and resource budgets | Metadata scan budget (§3.13) | MVP §7 L524 |
| S3 | Staging proceeds only within authorized budgets and cannot publish after lock ownership is lost or orphaned | W1 reservation and G10 | MVP §7 L568 |
| S3 | Rejected or unreadable data still respects holds, retention, quotas and backup policy | Quarantine never releases a charge | MKT §7 L261 |
| Ingress | All members serve traffic; the failure reserve is spare aggregate capacity | `AdmittedDemand` (§3.17.4) | MVP §1 L34; MVP §12 L822 |
| Ingress | Across a namespace ingress group subtract the largest permitted member loss; for rack/site protection remove every member of each advertised failed-domain set; four members admit at most three members' capacity; membership minimums and the `f+1` rule do not replace capacity checks | Inputs to the SEAM-11 calculator | MVP §12 L834 |
| Ingress | HTTPS ciphertext traverses HAProxy and nv-stx-lb, so both tiers' NIC, CPU, memory and connection capacity count | `AdmittedDemand` carries connection and byte demand for the HAProxy tier to SEAM-11/12 | MVP §12 L836 |
| Ingress | The cross-rack group keeps promised capacity and namespace authority after the full advertised failure set; two balancers in one rack do not satisfy a one-rack-loss claim | Guarantee raise rejected with `ADM_INSUFFICIENT_SHARED_CAPACITY` | MVP §12 L846 |
| Ingress | A member is provisioned with namespace assignments, TLS/key references, scoped metadata access, quotas and bounded relay/device resource grants before serving; isolated active contexts are allocated on demand; automatic expansion uses only pre-enrolled eligible capacity and obeys rack reserves, namespace admission limits and cooldowns | Rate-share terms and pools loaded before readiness (§3.11) | MVP §12 L856 |
| Ingress | Capacity admission includes TLS CPU/memory, shared schedulers with namespace-accounted cache entries, registered relay buffers and enough eligible workers for the advertised balancing/failover policy | nv-stx-lb `PoolSpec` | MVP §12 L872 |
| Routing | Filter workers by namespace membership, fencing epoch, health, capability, topology, key availability, admission credits and memory budget before scoring load or locality | Credit export (§3.14) | MVP §12 L892; CONF §1.2 L56 |
| Routing | Rotating cursors, credit accounting, smoothing and a minimum improvement threshold prevent herding onto one apparently idle node; no forwarding chains | LB scheduler (SEAM-08) consumes credits | MVP §12 L896 |
| Routing | Offload does not remove source disk/NIC cost: prefer another healthy replica when a disk is hot and apply backpressure when all sources or fabric paths are saturated; a nonowner needs device admission, namespace/role authorization, key leases and scratch memory before selection | `PeerFetch` credits and scratch pool | MVP §12 L900 |
| Routing | PUT candidates are healthy same-rack workers plus eligible other-rack workers scored with transform queues, registered/staging memory, quota, writable pool capacity, repair reserves, target-device latency and protection fabric paths; if local admission declines, try the bounded remote alternative | `Write` credits and staging pool | MVP §12 L908, L910 |
| Routing | Processing uses chunk location, rack, decompression/crypto capacity, runtime availability and queue pressure, moving work when the saved compute delay exceeds transfer cost; the scheduler is charged for the full disk, fabric, transform and frontend path | Job credits (§3.13) | MKT §12 L618; CONF §5.1 L181 |
| Budgets | Benchmarks include encoded backend fetch bytes and expanded RDMA relay bytes; LB TLS/DRAM/NIC capacity stays in the throughput budget; pinned-memory, memory-bandwidth and encryption budgets are sized explicitly on LB DPUs | nv-stx-lb pools | MVP §12 L930, L956 |
| Management | Routing thresholds (PUT rack-local preference and cost band), cache/buffer budgets, admission limits and transport fallback profiles are audited versioned configuration; namespace operations include quota admission | `schemas/config/admission.v1.schema.json` and `/limits` generations | MVP §15 L1077; COV §2 L51 |
| Telemetry | A producer sends each fast batch once to its assigned publisher; warm-mirror copies count in the budget; rack measurements are not sent to every LB | CP-020 pool | MVP §16 L1143 |
| Telemetry | Both channels are qualified under storage load with resources reserved for reliable delivery; fast-channel degradation is reported, never relabelled as 30 Hz | Fast channel `BestEffort`; reliable channel inside the `Control` floor | MVP §16 L1167 |
| Telemetry | Channels have separate bounded queues, expiry rules and reservations; fast backlog initially two frames with old datagrams expired; drops, lag, loss/jitter and resource use are reported independently | CP-020 queues | MVP §16 L1177 |
| Telemetry | Export adapters, rack aggregation and 1 Hz/30 Hz publication belong to CP-006/CP-020; the kernel keeps mandatory audit/counter sources, bounded admission and authorised scope | ADM supplies counters and bounded admission only | MVP §20 L1476 |
| Plugins | Whole-stack admission budgets include active workers, bounded warm instances, artifact verification/loading, queues and pinned buffers; required active isolation resources are allocated before access is granted, never reserved idle per namespace | Worker pool and pools (§3.12, §3.18) | MKT §3 L123; CPD §1 L63 |
| Plugins | Pooled resource admission is a framework prerequisite alongside tenant installation, binding generations, capability grants and isolated active executor contexts | `nv-stx-admission` is built in DEV-0 (§9) | CPD §2 L70 |
| Plugins | Effective bucket-processing rights are the intersection of package approval, namespace profile, binding, invoking/delegated principal, ACLs, destination grants, retention and resource budgets | `plugin_*` dimensions in the constraint chain | MKT §4 L155 |
| Plugins | Tenant installations carry capability/resource/egress ceilings and namespace coverage set by the tenant administrator; bucket bindings set order and budgets within parent ceilings; a tenant ceiling may narrow a plugin field (example: batch size to 128) and the server shows and enforces it; constraints are narrowed, never widened | `allowed_classes` and binding limits (§3.18) | ADMIN §5 L165, L167; MVP §15 L1053; PCFG §3 L70; PCFG §6 L173 |
| Plugins | Apply revalidates field rights, parent limits and resource eligibility; preview neither applies settings nor reserves an indefinite authorization; while effective and desired generations differ, new admission follows the declared fail/hold behaviour and security revocation fences immediately | PATCH validation (§3.5); INV-ADM-55 | MVP §15 L1059; PCFG §3 L73; PCFG §4 L95 |
| Plugins | Input token length and numeric magnitude caps are configuration-validation limits, not object-size or file-count limits; resolvers run with bounded CPU, memory, query count, time and output and expose no direct TiKV, raw RDMA or unbounded network access | Management pool | PCFG §2 L48; PCFG §5 L101 |
| Plugins | Independent observers may run in parallel within quota | `plugin_jobs` | MKT §6 L226 |
| Plugins | Shared immutable code never merges tenant installation state, quotas, secrets or namespace data | Per-installation limit records | DIST §5 L136 |
| Plugins | Worker controls are qualified against the actual BF3/BF4 OS/BSP; the off-card build budget is separate from production execution | §9 | MKT §5 L188 |
| Plugins | Indexing/cache pressure uses shared CPU, memory, bandwidth, disk and job budgets and cannot starve foreground S3 or durability recovery | `Background` cap, `Repair` floor | FPC §2 L42 |
| Plugins | Every new feature provides per-namespace admission, fairness, backpressure and cancellation with audit/quorum/repair reserves; resources are allocated lazily and revoked, fenced, drained and cleared before reuse | Applies to every future `ReservationKind` and dimension | FUTURE-FEATURES §Shared requirements L206, L210 |
| Admin | The small kernel owns identity binding, capability ceilings, generation checks, durable administrative transitions, budget reservations and audit/outbox ordering; resource admission and bounded task/lease primitives are kernel functions; CP-023 keeps billing presentation/rating while the kernel keeps limit reservations | `nv-stx-kernel::resources::admission` | ADMIN §1 L17; MVP §20 L1438, L1478; CPD §4 L163 |
| Admin | Errors distinguish authentication/authorization, revision conflict, parent-limit violation, insufficient shared capacity, missing selected plugin, incompatible runtime ABI, unsupported feature and temporarily unavailable authority | §6.1 mapping | ADMIN §3 L102 |
| Admin | Quota delegation is super administrator → tenant → bucket with orthogonal owner/actor budgets, kernel grants and CP-019/CP-023 records; M1, scale M3 | §3.3, §3.8 | COV §2 L37 |
| Admin | Multi-tenancy (tenant/namespace/bucket hierarchy, administration and quotas), hierarchical accounting and the full admin API are mandatory in M1 | §9 M1 | MVP §22 L1625, L1662; CHECK Preamble L13 |
| Admin | Combined nv-stx-lb and nv-stx-storage on one BF3/BF4 requires full-stack admission | §3.17.5 | MVP §22 L1641 |
| Admin | Current authority, namespace isolation, runtime admission and safe resource lifetimes remain requirements despite warning-only plugin changes; shared-only infrastructure and safe active worker/device grants apply to every CP row | - | CHECK Preamble L25; COV §4 L125 |
| Admin | Each feature's release gate enumerates limits, streaming/backpressure, failure/cancellation and conformance evidence | §10 | COV §11 L251 |
| Admin | Qualification and economics records are not a second billing or resource-allocation engine; advanced chargeback reuses the authoritative usage ledger | No second ledger | COV §8 L209; FPC §7 L128 |
| Admin | External billing outages cannot invent usage or disable storage integrity, namespace or audit guards | `StopBillable` comes only from the metering reserve | CPD §6 L269 |
| Admin | Billing APIs (API-B25, CP-023, M1 baseline) and later billing connectors keep immutable finalized history and expose reconciliation without editing raw usage records | ADM counters and evidence are inputs only; no write path to totals (INV-ADM-45) | COV §2 L57; COV §6 L175 |
| Admin | Unauthenticated TLS/HTTP, malformed envelopes, signature failures and enrollment attempts can exhaust DPU CPU and queues before identity exists; the fix covers stateless ingress and preserves bounded streaming, namespace authority and storage-size requirements; CP-021's release gate includes pre-authentication admission and parser limits | §3.16 | CHECK H2 L64, L68; CPD §6 L242 |
| Measurement | Throughput is optimised and measured with the selected encryption, reduction, authorization and redundancy enabled | §8 | MVP §18 L1212 |
| Measurement | Every stage budget is normalised to useful client (logical) bytes including replication/parity and remote gateway traffic; raw wire, compressed physical and logical deduplicated bytes are different quantities | Metering units (§3.9); §8 | MVP §18 L1214; CONF §10 L363 |
| Measurement | Memory/DMA uses reusable bounded ciphertext pools, batched transfers, NUMA-aware placement and explicit private/shared buffer types | One `BudgetPool` per buffer type | CONF §10 L369 |
| Measurement | Capacity planning keeps an N+1 reserve, per-namespace QoS and quorum/audit/repair reserves | Guarantee arithmetic (§3.17.1) | CONF §13.4 L513 |
| Measurement | Measure active-key cache demand, lazy scope activation, per-namespace rate limits and shared KMS failure behaviour; fence and clear cache entries before reuse | `KmsInFlight` pool and `0x02xx` KMS dimension; applying this confidential-layer rule to the baseline KMS budget is [PROPOSED] | CONF §5.4 L225 |
| Measurement | Whole-stack demand includes scoped cache entries, active workers, registered memory, device contexts, active plugins, backup/repair, observability and payload keys only when used; no permanent database, worker, VF or card per namespace | Namespace admission vectors (§3.17.3) | FUTURE-AI-DATA-CENTER-PLAN §9 L129 |
| Measurement | Fixed shared-service and incremental namespace costs are measured; qualification proves broker/worker isolation, safe reuse, scoped restore, shared GC and fair capacity admission | §9 M3; CT-ADM-53 | MVP §23 L1680, L1700 |
| Measurement | Performance optimization cannot bypass isolation, device admission, key, lock or provider admission tests | §10 | MVP §18 L1364 |

### 3.25 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). The profiles, host classes, "BlueField exists" definition and install-time match
are defined once in SEAM-19 §3.28; this subsection only says how this seam's statements read in each profile.
Nothing here relaxes a `bluefield` rule. [ARCH] Until the operator decides D35.2, `generic-host` is for development
and test only (MVP §24 L1776).

The quota, reservation, escrow, grant, rate, fairness, reserve-class, pre-auth and backpressure rules of §3.1-§3.23
and every INV-ADM row apply unchanged on a generic host, reading "card" as "node". INV-ADM-54 (no development bypass)
holds on a generic host as on a card.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §3.24 "Profile acceptance uses physical BF3/BF4 co-resident measurements ...; off-card unit tests are supplementary" | Unchanged: this stays the BlueField acceptance, from real-card runs only | Generic-host acceptance is re-measured per host class (`generic-x86_64-nvme`, `generic-aarch64-nvme`, and the instance type on EC2). It is generic-host evidence, and its numbers are never compared with, or used to pass, a BlueField gate [ARCH] (MVP §24 L1777); per-class measurement [PROPOSED] |
| §3.24 "never move mandatory metadata execution off-DPU" | As written | Reads "never move mandatory metadata execution off the node's execution domain" (the host CPU, SEAM-19 §3.28.1), and never waive isolation to make a profile fit [ARCH] (MVP §24 L1773) |
| §2, §3.13, §3.15 and §3.24: NVIDIA DOCA/NIXL/cuObject queues, the `Accelerator / DOCA queues` budget, "never inside a DOCA progress/completion callback", "each selected NVIDIA profile declares ... accelerator budgets" | As written | The accelerator/DOCA queue pool is empty: a generic host has no CP-015, DOCA engine or NVIDIA profile, so nothing draws from it (MVP §24 L1775). Every other `PoolSpec` comes from the generic host's resource preset (SEAM-19 §3.28.4, OD-DEP-32) [PROPOSED] |
| §3.24 "On an embedded DPU, nv-stx runs with bounded CPU, RAM, pinned buffers ..." | As written | Not applicable. The node's own pools are bounded the same way by its preset |
| §3.24 "Combined nv-stx-lb and nv-stx-storage on one BF3/BF4 requires full-stack admission"; LB pinned-memory budgets "on LB DPUs" | As written | Reads "on one node" and "on lb nodes"; full-stack admission is still required |
| §3.24 worker controls "qualified against the actual BF3/BF4 OS/BSP" | As written | Qualified against the generic host's OS and kernel, as generic-host evidence [ARCH] (MVP §24 L1777) |
| §3.24 pre-auth floods "can exhaust DPU CPU and queues" | As written | Reads "the node's CPU and queues"; the pre-auth budgets are unchanged |
| §8 targets "on a BF3 A78AE core" and the fsp01 BF3 development defaults | As written: BlueField targets | Re-measured per host class; a generic-host number never stands in for a BF3 target [ARCH] (MVP §24 L1777) |
| §9 stage rows and real-card CT-ADM rows | As written | Card rows are unchanged, and BlueField `NOT_AVAILABLE` rows stay open (D35.5). A work package re-targeted to generic hosts adds a generic-host row; its card row stays as a deferred card re-run [ARCH] (MVP §24 L1777, L1779) |

**Status** [ARCH] (MVP §24 L1780): a `generic-host` node is not deployable, and records no generic-host evidence,
until SEAM-19 §3.28's item-2 rules exist. The generic preset and its host match (OD-DEP-32) are not implemented yet.

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-ADM-01 | Stock-dimension quota is reserved before costly work is accepted, through a transactional reservation or a fenced node allocation | [ARCH] (MVP §6 L458; MVP §9 L592) | CT-ADM-05, CT-ADM-07 |
| INV-ADM-02 | Every applicable layer (bucket, namespace grant, owner grant, actor grant, staging) is debited in one transaction; a crash never leaves a partial debit or partial grant | [ARCH] (ADMIN §6 L214) | CT-ADM-07 |
| INV-ADM-03 | Per escrow shard `committed + reserved ≤ allowance` and `Σ allowance ≤ constraint`; every spender writes the shard it depends on | [ARCH] no overspend (MVP §6 L458); mechanism [PROPOSED] | CT-ADM-04, CT-ADM-05, CT-ADM-06 |
| INV-ADM-04 | `Σ NamespaceGrant ≤ TenantEnvelope` and `Σ PrincipalNamespaceGrant(t,u,*) ≤ PrincipalEnvelope(t,u)` per dimension; grants change only in infrastructure-authority transactions | [ARCH] (MVP §6 L458; ADMIN §6 L214) | CT-ADM-16 |
| INV-ADM-05 | A grant is never reclaimed until its consumer is fenced and its outstanding reservations are reconciled | [ARCH] (MVP §6 L458) | CT-ADM-17 |
| INV-ADM-06 | A stale worker, executor, job or node-allocation holder cannot spend after revocation or reassignment | [ARCH] (ADMIN §6 L214) | CT-ADM-17, CT-ADM-07 |
| INV-ADM-07 | No customer transaction spans namespaces; grant delivery uses separate infrastructure and namespace transactions and assumes no cross-authority atomicity | [ARCH] (MVP §6 L458; FUTURE-AI-DATA-CENTER-PLAN §6 L91) | CT-ADM-18 |
| INV-ADM-08 | nv-stx-lb, plugin and adapter memory is never the reservation, quota or grant ledger; nv-stx-lb holds only disposable rate shares and credits | [ARCH] (MVP §12 L852; FPC §6 L108) | CT-ADM-21 |
| INV-ADM-09 | Claim, complete, abort, timeout, recovery and release are idempotent accounting transitions | [ARCH] (ADMIN §6 L214) | CT-ADM-07, CT-ADM-08 |
| INV-ADM-10 | Ceilings may overcommit; guaranteed reservations plus repair, metadata and failure headroom fit real capacity; editing a quota never creates bytes | [ARCH] (MVP §6 L438; ADMIN §6 L216) | CT-ADM-32 |
| INV-ADM-11 | Lowering a ceiling below usage marks over-limit and blocks net growth only; it never deletes data, withdraws admitted durable work or shortens retention; reductions and management/recovery continue | [ARCH] (ADMIN §6 L216; MVP §6 L458) | CT-ADM-13 |
| INV-ADM-12 | Retained versions and staging are charged; deduplication and compression never reduce logical charges; physical usage is published separately | [ARCH] (MVP §6 L456; ADMIN §6 L212) | CT-ADM-10, CT-ADM-11 |
| INV-ADM-13 | Stored/staged/retained bytes are charged to bucket, owner, namespace and tenant; request/egress/processing to actor and chain; changing the uploader never evades the owner's ceiling | [ARCH] (ADMIN §6 L212) | CT-ADM-12 |
| INV-ADM-14 | Deleting or suspending a user fences work and never releases consumed charges or deletes data | [ARCH] (ADMIN §2 L91; ADMIN §6 L212) | CT-ADM-15 |
| INV-ADM-15 | Ownership transfer reserves the target, reconciles outstanding work and changes attribution in one namespace transaction; data is never uncharged, double-charged or moved across namespaces; insufficient target capacity is an explicit conflict | [ARCH] (ADMIN §6 L218) | CT-ADM-14 |
| INV-ADM-16 | Limit encoding distinguishes `Disabled`, `UnlimitedWithinParent` and `Max(0)`; no numeric sentinel appears in records or APIs | [ARCH] (ADMIN §6 L210) | CT-ADM-01 |
| INV-ADM-17 | Only enforced dimensions accept ceilings; others fail explicitly | [ARCH] (ADMIN §6 L210) | CT-ADM-40 |
| INV-ADM-18 | Concurrent limit changes and reservations cannot let a child exceed its parent, through races or alternate endpoints | [ARCH] (MKT §9 L302; CPD §6 L269) | CT-ADM-03 |
| INV-ADM-19 | A user cannot raise their own parent allocation; a tenant administrator cannot change the tenant's platform ceiling; a bucket owner cannot change tenant or user limits | [ARCH] (ADMIN §2 L85; ADMIN §6 L208; ADMIN §4 L144) | CT-ADM-03 |
| INV-ADM-20 | Capacity is never assigned from an unauthenticated header; namespace quotas apply only after identity is established | [ARCH] (MVP §7 L504) | CT-ADM-24 |
| INV-ADM-21 | Pre-authentication work uses aggregate and per-source budgets in the `PreAuth` class and never consumes quorum, audit, KMS/control or admitted-workload reserves | [ARCH] (MVP §7 L504; MVP §18 L1340) | CT-ADM-23, CT-ADM-24 |
| INV-ADM-22 | No pre-auth, envelope, pacing or idle/progress limit rejects a supported object stream within protocol limits | [ARCH] (MVP §7 L504; MVP §18 L1340) | CT-ADM-24 |
| INV-ADM-23 | Claim/enrollment attempt budgets are shared across ingress members because the code authority holds them; codes are single-use | [ARCH] (MVP §18 L1340; CHECK H2 L66) | CT-ADM-25 |
| INV-ADM-24 | Floors of `Quorum`, `Audit`, `Repair`, `Recovery` and `Control` are never usable by other classes; overload yields retryable errors, never memory exhaustion | [ARCH] (MVP §6 L460; MVP §18 L1237) | CT-ADM-23 |
| INV-ADM-25 | Every queue, cache and per-source table on an admission path is bounded in entries and bytes | [ARCH] (MVP §6 L440; MVP §3 L187) | CT-ADM-23, CT-ADM-27 |
| INV-ADM-26 | Credits are reserved at the chosen worker before dispatch; after a decline at most one alternate is tried, then bounded local admission or a retryable overload; no forwarding chains | [ARCH] (MVP §12 L896) | CT-ADM-26 |
| INV-ADM-27 | Unknown or stale load never makes a worker appear idle | [ARCH] (MVP §12 L892) | CT-ADM-26 |
| INV-ADM-28 | A slow local storage process cannot exhaust nv-stx-lb memory; backpressure reaches the client through bounded windows and queues | [ARCH] (MVP §12 L938, L952) | CT-ADM-27 |
| INV-ADM-29 | No admission or routing step buffers an entire object | [ARCH] (MVP §12 L952) | CT-ADM-27 |
| INV-ADM-30 | Weighted fairness applies across namespaces to the listed shared resources; one namespace's exhaustion never consumes another's guaranteed or reserved capacity | [ARCH] (MVP §6 L458, L460) | CT-ADM-28 |
| INV-ADM-31 | Only qualified guarantees are advertised; an unmeetable guarantee is rejected or revised, never met with dedicated namespace resources | [ARCH] (MVP §6 L442, L460; MVP §23 L1680) | CT-ADM-32 |
| INV-ADM-32 | Namespace creation allocates no private database, volume, permanent worker, device or idle VF/protection domain | [ARCH] (MKT §17 L758; CPD §6 L277) | CT-ADM-29 |
| INV-ADM-33 | Additional namespaces are admitted only when incremental budgets fit with shared overhead; otherwise an explicit rejection | [ARCH] (MVP §3 L230; MVP §21 L1571) | CT-ADM-29 |
| INV-ADM-34 | Admitted guaranteed ingress demand of a group fits worst-case surviving capacity for every limiting resource | [ARCH] (MVP §12 L822, L834) | CT-ADM-39 |
| INV-ADM-35 | Unsatisfiable protection fails admission; protection is never weakened to admit | [ARCH] (MVP §11 L770; MVP §12 L914) | CT-ADM-31 |
| INV-ADM-36 | At pool high-water, new allocation stops and writes are rejected before repair ability is lost | [ARCH] (MVP §5 L369) | CT-ADM-30 |
| INV-ADM-37 | Required backup protection is never dropped to free space; lag throttles new work per policy | [ARCH] (MVP §6 L405; MVP §14 L1009) | CT-ADM-33 |
| INV-ADM-38 | When the metering reserve fills, billable admission stops rather than losing records; management/recovery and eligible reads continue | [ARCH] (ADMIN §7 L239) | CT-ADM-33 |
| INV-ADM-39 | A failing optional consumer or sink never discards mandatory audit or starves quorum, repair or foreground S3 | [ARCH] (MVP §16 L1087; CPD §3 L99; MKT §17 L750) | CT-ADM-34 |
| INV-ADM-40 | Authority and limits are rechecked when queued or deferred work executes; a preview never authorizes a later write | [ARCH] (MKT §9 L302; PCFG §4 L91; ADMIN §2 L89) | CT-ADM-37 |
| INV-ADM-41 | Limits rise only through explicit, audited, versioned configuration; a local limit change cannot allocate cluster capacity or cut below the secure-login/state/recovery minimum | [ARCH] (MVP §3 L204; ADMIN §1.2 L54) | CT-ADM-23 |
| INV-ADM-42 | Durable expiries use TSO time; local budgets use monotonic clocks; the card's wall clock never decides admission | [PROPOSED] | CT-ADM-22 |
| INV-ADM-43 | Decisions, reasons, `Retry-After`, credit exports and load reports never disclose another namespace's names, counts or usage | [ARCH] (MVP §12 L898; MKT §16 L726; MVP §13 L993) | CT-ADM-38 |
| INV-ADM-44 | Plan or payment state never silently allocates capacity; limits are enforced without payment integrations | [ARCH] (ADMIN §7 L235; CONF §5.6 L245) | CT-ADM-20 |
| INV-ADM-45 | Usage totals are never written directly; corrections happen only through fenced reconciliation with a new generation | [ARCH] (ADMIN §7 L228); quota counters [PROPOSED] | CT-ADM-20 |
| INV-ADM-46 | Overload gives explicit retryable errors with `Retry-After`; a quota violation gives an explicit non-retryable error; never truncation or partial success | [ARCH] retryable overload errors (MVP §18 L1237); precise error, never truncation or partial success, beyond protocol limits (MVP §8 L584); `Retry-After` and the non-retryable quota classification [PROPOSED] (SEAM-20 §3.6, §3.12, §3.20) | CT-ADM-26, CT-ADM-13 |
| INV-ADM-47 | Workers are allocated lazily from shared capacity with a bounded warm pool; no idle worker per namespace | [ARCH] (MKT §3 L117; MVP §6 L428) | CT-ADM-35 |
| INV-ADM-48 | Processing quotas are reserved at PUT admission before expensive receipt where possible; committed required jobs are never dropped | [ARCH] (MKT §6 L230; MKT §12 L622) | CT-ADM-36 |
| INV-ADM-49 | A guaranteed reservation is never fulfilled by taking another namespace's live allocation; burst is reclaimed only by completion, cancellation or namespace-owned relocation | [ARCH] (MVP §6 L438; MVP §5 L363) | CT-ADM-30 |
| INV-ADM-50 | Rate/concurrency changes affect future admission under the new generation; resources in use are reclaimed only by explicit drain/fence | [ARCH] (ADMIN §6 L216) | CT-ADM-21 |
| INV-ADM-51 | An isolation failure rejects the affected pooled profile; a failing pooled path is fixed, given less admitted load, given more shared capacity or kept unqualified, never given dedicated per-namespace infrastructure | [ARCH] (MVP §18 L1299; MVP §6 L432) | CT-ADM-44 |
| INV-ADM-52 | nv-stx-lb member failover, restart, removal or retagging causes no duplicate publication, unsafe DMA reuse, silent reserve violation or namespace crossover, and never silently violates local pool minimums or the group-wide failure reserve | [ARCH] (MVP §18 L1310, L1311) | CT-ADM-45 |
| INV-ADM-53 | Repair re-establishes the same protection policy from eligible shared free capacity without referencing another namespace's live data or violating reservations, and respects foreground workloads, repair reserves and device endurance | [ARCH] (MVP §18 L1304; MVP §17 L1204) | CT-ADM-46 |
| INV-ADM-54 | Development mode never bypasses quota, staging or resource-limit checks | [ARCH] (ADMIN §1.3 L72; ADMIN §9.5 L344; PDE §3 L62) | CT-ADM-47 |
| INV-ADM-55 | While effective and desired limit or binding generations differ, new admission follows the declared fail/hold behaviour; security revocation fences immediately; apply revalidates parent limits and resource eligibility | [ARCH] (PCFG §4 L95; MVP §15 L1059) | CT-ADM-48 |
| INV-ADM-56 | Exhausted state or reserves fail affected mutations explicitly while read-only diagnostics and administrator recovery stay available | [ARCH] (MVP §3 L206; MVP §16 L1195; ADMIN §7 L239) | CT-ADM-33, CT-ADM-23 |
| INV-ADM-57 | Planned maintenance stops new admissions before it drains or fences in-flight work | [ARCH] (NVI §4 L146) | CT-ADM-49 |
| INV-ADM-58 | DeleteObjects, search, jobs and exports run under bounded queues and a resource budget scoped to one verified namespace | [ARCH] (MVP §7 L522, L524; MVP §6 L387) | CT-ADM-50 |
| INV-ADM-59 | Optional workers, helpers and model assets stay unloaded until an admitted operation needs them; idle footprint and active burst budgets are measured and enforced separately | [ARCH] (MVP §3 L187, L204; CPD §1 L37; MKT §1 L29) | CT-ADM-51 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| `SEAM_VERSION` | `"0.1"` in `crates/nv-stx-admission`; bumped with this document | [PROPOSED] (brief §4) |
| Dimension codes, `scope_kind` codes, reason codes, `ReservationKind`, `grant_kind` | Append-only; retired codes are marked retired, never reused | [PROPOSED] |
| Records | Value schema versions are in the SEAM-03 value header; an unknown required field is rejected | [ARCH] compatibility protocol (MVP §4 L333); header SEAM-03 |
| Unknown dimension in a limits, grant or shard record | If the registry marks it `enforced` anywhere in the deployment, the reader fails closed (`ADM_DIMENSION_UNKNOWN`, retryable 503); a `reported_only` unknown dimension is ignored | [PROPOSED] |
| Enabling enforcement of a new dimension | (1) roll out code to every storage instance; (2) every instance advertises support in the CP-019 deployment descriptor's active capabilities; (3) the super administrator switches the registry state; (4) PATCH accepts ceilings. An old instance can therefore never ignore a new ceiling | [PROPOSED] |
| Escrow shard count change | One rebalance transaction writes all old and new shards | [PROPOSED] |
| Mode T and mode N | Coexist per shard (a shard is leased or not); switching a profile requires no migration | [PROPOSED] |
| `/limits`, `/usage` documents | Versioned with the SEAM-17 OpenAPI; new dimensions and enum values are additive; clients must treat unknown `mode` values as not settable | [PROPOSED] |
| Tunables and pool specs | Versioned in `schemas/config/admission.v1.schema.json` with SEAM-19 precedence | [PROPOSED] |

## 6 Failure semantics

### 6.1 Error codes

ADM codes are proposed for the SEAM-20 catalogue (`schemas/errors/adm.v1.toml`). S3 rendering is SEAM-07; route
paths are SEAM-17. The management column gives the HTTP status and the problem document `code`, which is the SEAM-20
`ErrorKind` public code (SEAM-20 §3.3, §3.21; OD-ERR-19); the `ADM_*` name travels in `detail_code`. The retry
column uses SEAM-20 `RetryClass` names (SEAM-20 §3.10) [PROPOSED].

| Code | Meaning | Retry (SEAM-20 RetryClass) | S3 | Management (status, SEAM-20 kind code) | RPC |
|---|---|---|---|---|---|
| `ADM_QUOTA_EXCEEDED` | A ceiling or grant cannot admit the amount | `after_change` | `403 QuotaExceeded` (OD-ADM-01; `TooManyBuckets` for `bucket_count`) | `409 quota_exceeded` | operation result |
| `ADM_OVER_LIMIT` | Scope over-limit after a lowering; growth blocked | `after_change` | `403 QuotaExceeded` detail `over_limit` | `409 quota_exceeded` | operation result |
| `ADM_PARENT_LIMIT` | PATCH value above the effective parent ceiling | `no` | - | `409 parent_limit_exceeded` | - |
| `ADM_INSUFFICIENT_SHARED_CAPACITY` | Guarantee or ingress demand does not fit real/surviving capacity | `after_change` | - | `409 insufficient_capacity` | - |
| `ADM_TRANSFER_TARGET_CAPACITY` | Ownership transfer target lacks room | `after_change` | - | `409 insufficient_capacity` | - |
| `ADM_RATE_LIMITED` | Rate or concurrency share exhausted | `backoff` (honour `Retry-After`) | `503 SlowDown` | `429 overloaded` (SEAM-20 per-code HTTP override) | - |
| `ADM_OVERLOADED` | Local pool, queue, credits or rebalance retries exhausted | `backoff` (honour `Retry-After`) | `503 SlowDown` | `503 overloaded` (OD-ADM-15) | `DECLINED_OVERLOAD` / `RESOURCE_EXHAUSTED` |
| `ADM_PREAUTH_BUDGET` | Pre-authentication budget exhausted, at the connection or handshake stage (SEAM-12 `PreAuthGate`) or at a listener's parser, signature or request stage (§3.16) | `backoff` | refuse (connection or handshake stage: TCP close or TLS handshake failure, nothing rendered), or `503 SlowDown` (parser or signature stage) | `429 overloaded` (HTTP stage; the connection or handshake stage refuses as in the S3 column) | - |
| `ADM_THROTTLED` | Throttle signal (backup lag, backlog, outbox, metering, KMS unwrap) | `backoff` (honour `Retry-After`) | `503 SlowDown` | `503 overloaded` | operation result |
| `ADM_CAPACITY_EXHAUSTED` | No eligible pool or protection placement | `backoff` (SEAM-20 §3.6 default) | `503 ServiceUnavailable` detail `insufficient_capacity` | `409 insufficient_capacity` | operation result |
| `ADM_AUTHORITY_UNAVAILABLE` | Namespace authority unavailable for a grant acceptance, extension or limits change; loss of the infrastructure catalog surfaces as `MD_CATALOG_UNAVAILABLE` from CP-019 (§6.2) | `backoff` | `503 ServiceUnavailable` | `503 authority_unavailable` | `AUTHORITY_UNAVAILABLE` |
| `ADM_RESERVATION_FENCED` | Holder fenced or reservation released before commit | `no` (abandon) | per SEAM-05 (`IO_QUOTA`) | - | `CONFLICT` |
| `ADM_STALE_GENERATION` | Limits/grant generation changed during admission; internal only | `refresh` (at most 2 internal refreshes, then `ADM_OVERLOADED`) | - | - (never surfaced; a PATCH `If-Match` mismatch raises `ERR_REVISION_CONFLICT` (412)) | `STALE_GENERATION` |
| `ADM_DIMENSION_UNSUPPORTED` | Dimension not enforced in this profile | `no` | - | `501 unsupported_feature` | - |
| `ADM_DIMENSION_UNKNOWN` | Record names a dimension this binary does not know but which is enforced | `after_change` (after upgrade) | `503 ServiceUnavailable` | `503 dependency_unavailable` | - |
| `ADM_CLASS_NOT_ALLOWED` | Requested privilege/resource/service class not in `allowed_classes` | `no` | `403 AccessDenied` | `403 permission_denied` | - |
| `ADM_NAMESPACE_ADMISSION_REJECTED` | Namespace does not fit at creation (§3.17.3 check 1) | `after_change` | - | `409 insufficient_capacity` | - |
| `ADM_ACTIVATION_DEFERRED` | Active context of an admitted namespace does not fit the current pools at activation (§3.17.3 check 2) | `backoff` (honour `Retry-After`) | `503 SlowDown` | `503 overloaded` | operation result |
| `ADM_LIMIT_ENCODING_INVALID` | Malformed tri-state or sentinel value | `no` | - | `422 validation_failed` | - |

ADM registers no audit-reserve code: the `AuditReserve` throttle (§3.19) raises SEAM-18's `TEL_AUDIT_RESERVE_FULL`
(kind `resource_exhausted`; S3 `503 ServiceUnavailable`; management per SEAM-20 §3.21), because audit-reserve
behaviour is SEAM-18's (§1 non-goals) [PROPOSED].

`Retry-After` is emitted for every retryable S3 `503` and management `429`/`503` from ADM, within 1..30 s with jitter
[PROPOSED]; it never encodes another scope's state.

### 6.2 Crash, partial failure and recovery

| Failure | State left | Recovery | Tag |
|---|---|---|---|
| Crash after W1 reservation, before data | `Reserved` record + staging lease | Lease expiry → SEAM-05 CAS abandonment (fence) → `release` (idempotent) | [ARCH] (MVP §9 L601; ADMIN §6 L214) |
| Crash between `DataDurable` and commit | as above | as above | [ARCH] (MVP §9 L601) |
| Ambiguous publication outcome | either committed (record deleted, usage applied) or `Reserved` | SEAM-05 reconcile by `CommitId`; release only when abandoned | [ARCH] (MVP §12 L954) |
| Mode N holder crash | leased shard; in-memory reservations gone | lease expires → revoke (`fence + 1`) → nothing to release; staged data abandoned by SEAM-05 | [PROPOSED] |
| Grant step 1 done, step 2 not | `Issued` grant, no instance | reconciler accepts or cancels; envelope remains conservatively charged | [PROPOSED] |
| Reclaim cannot reach the namespace | `Reclaiming` | amount stays with the namespace (safe); reported as `reclaim_pending` | [ARCH] fence first (MVP §6 L458) |
| Infrastructure catalog unavailable | - | admission within accepted grants continues [PROPOSED]; extension/PATCH fail with `MD_CATALOG_UNAVAILABLE` propagated from CP-019 (SEAM-20 §3.6) because budget changes need infrastructure quorum [ARCH] (MVP §6 L426); `ADM_AUTHORITY_UNAVAILABLE` stays for loss of namespace authority | [ARCH] + [PROPOSED] |
| Namespace authority (CP-019) quorum lost | - | no mutations; reads only under an explicit lease policy; admission fails closed | [ARCH] (MVP §6 L500) |
| Counter drift (bug, injected fault) | counters ≠ records | reconciliation (§3.9.2) | [PROPOSED] |
| nv-stx-lb restart or replacement | token buckets and gauges lost | start conservative (half burst, zero concurrency), recompute shares; counters gap recorded | [ARCH] stateless (MVP §12 L852; MVP §18 L1309) |
| nv-stx-storage restart | credits, pools, fair queues lost | rebuilt empty; outstanding permits and DMA fenced by SEAM-08/09 before buffers return to pools | [ARCH] (MVP §6 L428) |
| Reservation transaction conflicts | - | up to 3 retries with 1-8 ms jittered backoff, then `ADM_OVERLOADED` | [PROPOSED] |
| Deadline expiry during admission | - | admission stops at the request deadline (SEAM-20 propagation); no reservation is written after the deadline | [PROPOSED] |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Admission scope comes only from the kernel-minted `RequestContext` (authenticated endpoint, credential, principal); a caller-supplied tenant/namespace selector never selects quota or capacity | [ARCH] (MVP §7 L504; MVP §6 L387; MVP §4 L333) |
| Pre-authentication state is keyed by source only and never becomes namespace authority; PROXY metadata is trusted only from approved frontends | [ARCH] (MVP §12 L828) |
| Quotas and directory names are not a security boundary; XFS project quotas may bound use but isolation comes from the broker, handles and ownership | [ARCH] (MVP §5 L359) |
| Reservation, grant and usage records live in the namespace's own domain or the protected infrastructure catalog; the catalog holds opaque budget allocations only, never names | [ARCH] (MVP §6 L424, L481) |
| A stale holder cannot spend after revocation; buffers, worker slots and device resources are fenced, drained and cleared before another namespace's permit can use them | [ARCH] (ADMIN §6 L214; MVP §6 L428; MKT §3 L88) |
| Tenant code cannot grant itself capacity, submit billable usage for another account or treat a cache fill as reserved capacity | [ARCH] (FUTURE-FEATURES §FF-005 L84; ADMIN §7 L233; FPC §6 L108) |
| Tenant configuration cannot admit privileged provider code; users cannot exceed system/tenant/user ceilings; every denial test pairs with a permitted same-resource action | [ARCH] (MKT §17 L761) |
| Rejection reasons, `Retry-After`, credit exports and load reports carry no foreign names, counts or usage; restricted LIST scan budgets do not leak names or counts | [ARCH] (MVP §12 L898; MVP §13 L993; MKT §16 L726) |
| Billing exports carry approved aggregates only, never object names or content | [ARCH] (MKT §13 L669; ADMIN §7 L241; CONF §5.6 L245) |
| Every limit change, grant change, reconciliation correction and ownership transfer is audited with actor, target and reason | [ARCH] (ADMIN §2 L85; ADMIN §1 L17) |
| Shared trusted services and side channels remain inside the baseline trust boundary; fairness limits contention but logical isolation is not independent availability | [ARCH] (MVP §6 L432; CONF §1.2 L54; MKT §3 L88) |
| Separate scheduling pools and quotas for protected plaintext work and ordinary ciphertext work in the confidential layer | [ARCH] (CONF §1.2 L56); later stage |

## 8 Performance and resource budgets

[ARCH] Every number in the architecture is a proposed engineering acceptance criterion, not an achieved benchmark or
hardware guarantee (MVP §1 L50); every number below that is not cited is a [PROPOSED] starting value to measure in M0.

| Item | Statement | Tag |
|---|---|---|
| Throughput bound | achievable throughput ≤ min(media, PCIe, DRAM, transformation, metadata admission rate, fabric, gateway, client), each stage normalised to logical bytes/s under the same workload including replication/parity and remote gateway traffic | [ARCH] (MVP §18 L1214-L1219; CONF §10 L361-L363) |
| Registered memory | `registered memory budget ≥ concurrent windows × bytes per window + transformation scratch + repair reserve` | [ARCH] (MVP §18 L1221-L1222) |
| Measured with policy on | Throughput is measured with the selected encryption, reduction, authorization and redundancy enabled | [ARCH] (MVP §18 L1212) |
| Read path | GET/HEAD/LIST admission is local (rate shares, credits, pools); no TiKV transaction is added for admission | [PROPOSED]; [ARCH] no consensus per route (MVP §12 L898) |
| Small PUT | Mode T adds one CP-019 transaction (escrow shards of about 3 scopes × 2-3 dimensions plus the record); mode N adds none | [PROPOSED] (OD-ADM-02, OD-IO-03) |
| LB admission cost | Target ≤ 5 µs CPU per request for rate/concurrency/queue checks on a BF3 A78AE core | [PROPOSED]; measure in M0 |
| LB admission memory | ≤ 64 B per token bucket; ≤ 65,536 buckets per member (≈ 4 MiB) | [PROPOSED] |
| Lightweight core | Admission in the enabled-empty host must fit the MVP §3 targets (64 MiB RSS, 0.1 % of one core idle); no timers per dormant namespace | [ARCH] targets (MVP §3 L196-L199); [ARCH] no per-dormant-namespace timers (MVP §16 L1171) |
| Telemetry admission | Per-publisher and per-console ceilings; fast backlog initially two frames; 64-node unbatched example 1,920 fast samples and 64 reliable checkpoints per second per namespace | [ARCH] (MVP §16 L1171-L1177) |
| Budget arithmetic | 400 Gbit/s ≈ 50 GB/s before overhead; a 2 GB/s full-content processor needs at least 25 workers in the ideal case to match it; one full memory copy costs a read and a write; on ordinary BF4, 800 Gb/s = 100 GB/s and one extra full copy can generate 200 GB/s of DRAM traffic against the advertised 250 GB/s peak. Arithmetic illustrations, not benchmarks | [ARCH] (MKT §12 L620; CONF §10 L376; MVP §18 L1225) |
| Development debugging | Instrumentation, debuggers and dumps have a separately disclosed envelope and cannot establish production overhead | [ARCH] (PDE §8 L171; DIST §2.1 L63) |

Proposed admission defaults for the combined development profile on the fsp01 BF3 (B3220, 16 × Cortex-A78AE, 32 GB,
memlock ≈ 4 GB, no hugepages, ≈ 2.0 GB platform baseline in use) [PROPOSED; measure in DEV-0/M0; preset values are
SEAM-19]:

| Item | Value | Basis |
|---|---|---|
| Admitted namespaces at DEV-0 | 1; more only after measured incremental fit | [ARCH] (MVP §3 L230) |
| Platform baseline (kubelet + DTS pod, OVS, DMS, XLIO/VMA, rasdaemon) | counted in the card envelope, never reclaimed | brief §6; [ARCH] (MVP §3 L214; NVI §2 L55) |
| What the development fit must include | OS, native adapters, selected encryption/compression/dedup providers, disk buffers, audit reserve, reliable 1 Hz service, local 30 Hz publisher, required product plugins, isolated workers, on-demand development instrumentation and bounded job queues; plus development KMS when selected | [ARCH] (MVP §3 L230, L234) |
| Registered/pinned memory | target ≤ 320 MiB, cap 512 MiB across nv-stx-lb and nv-stx-storage | SEAM-09 §8 |
| Execution credits | Read 64, Write 32, Meta 128, PeerStage 0, PeerFetch 0 (single node) | |
| LB dispatch queue | 64 per namespace, 512 per member | |
| Plugin workers | at most 8 active, ≤ 2 warm, 256 MiB each, 2 GiB aggregate, CPUs 13-14 shared | SEAM-19 §3.8 starting preset (values owned there) |
| Background jobs | 2 concurrent | |
| Escrow shards | 8 | SEAM-03 §3.13 |
| Load tests | `card-guard` heartbeat timeout, pull back only on a throttle signal, temperatures recorded (card idles 84-91 °C); no run-length cap | operator decision, 1 November 2026 (D25) |

## 9 Stage applicability

| Stage | Frozen | Built | Qualified / evidence | Provable on the single fsp01 BF3? |
|---|---|---|---|---|
| **M0** Hardware and SDK feasibility | Dimension registry v1, scope-kind and reason codes, `LimitValue` encoding, record semantics with SEAM-03 (escrow shard, reservation, grant kinds), reservation and grant protocols, error mapping with SEAM-20/07/17, pre-auth budget model, reserve classes, tunables schema; role/limit/API schemas and CP-023 ledger identities (CPD §6 L248); action/resource matrix and API schemas (ADMIN §8 L245); scoped buffer/transfer API and per-profile resource ceilings (MVP §23 L1690); OD-ADM-01..22 decided or scheduled | `nv-stx-admission` pure crate with property tests; kernel guard prototype against the pinned TiKV client | "Whole-stack CPU/RAM/pinned-buffer/accelerator budgets for both development targets", "measured on-card resource presets", "telemetry/session budgets" and reviewed interface/schema ownership (MVP §21 L1566, L1570); bounded active profiles for login/install/recovery (MVP §3 L204); minimal-package footprint with ADM present (CPD §6 L261); admission overhead and mode T cost per small PUT measured (OD-ADM-02); TiKV conflict behaviour on shard keys and the PD timestamp accessor qualified (§3.7) | BF3 half: yes (B3220 combined profile, single-member TiKV/PD), but only as a development profile. **BF4 half: no**, needs a BF4 card. M0's stop/go test of DPU access to local disks without host services (MVP §21 L1582; PDE §8 L157) cannot be passed with the fsp01 data disk, which is the host's NVMe exported over NVMe-oF/RDMA; only the card's own boot NVMe (root ext4, ≈101 GB free) is DPU-owned. Physical-gate, high-water and repair-reserve measurements on the data disk are development evidence only (brief §6) |
| **DEV-0** Real foundation | - | Kernel `resources::admission` mode T for raw PUT/GET/HEAD/LIST/DELETE/multipart on real CP-019/CP-014/CP-021/CP-013/CP-018 slices; one namespace; reserve classes and pools in nv-stx-lb, nv-stx-storage and nv-stx-agent; pre-auth budgets on S3 and management listeners; `SlowDown` on overload; CP-023 management slice exposes `/limits`/`/usage` for the raw slice | Full-stack resource fit measured from the empty host (PDE §7 L145; MVP §21 L1560); restart recovery releases or commits every reservation | Yes, single card; physical-capacity results on the NVMe-oF disk are labelled development-only |
| **DEV-1** Developer environment | - | Trace explanations include the quota reservation (PDE §5 L121); PDK quota scenarios (PDE §6 L129); named faults at `io.w1.after_reserve`, commit and sweep; development budget envelope reported separately (PDE §8 L171) | Crash-between-reserve-and-commit and ambiguous-commit scenarios on the real card | Yes |
| **DEV-2** Reference plugin proof | - | Processing quotas reserved at PUT admission; CP-007/CP-008 workers under pool and plugin dimensions; `throttle-source` and `report-lag` backlog policies; required jobs never dropped | CP-007/CP-008 through the public SDK with real receipt/job paths (MVP §21 L1562) | Yes |
| **DEV-3** Parallel plugin work | - | CP-023 full limits/usage, tenant/principal envelopes and two-step grants (several namespaces on one card), ownership transfer, reconciliation, metering evidence to CP-023; CP-020 publisher budgets; CP-005 backup throttle; CP-013 fairness inputs | Contract changes rerun real consumers (MVP §21 L1563); ADMIN §8 evidence 5 subset on one card | Yes for single-card logic. Cross-node reservation races are not representative on one card |
| **DEV-4** Continuing qualification | - | Remote nv-stx-lb members with rate shares; credits across nodes; mode N if selected | Concurrent quota reservations through different nodes (MVP §18 test 5 L1301); pre-auth floods across ingress members (test 33 L1340); 1+1 LB restart with empty caches keeps quotas correct (test 13 L1309) | **No**: needs at least two real cards, and three to four BF4 for replicated storage (MVP §21 L1564; PDE §7 L149) |
| **M1** Minimal functional MVP | Minor additive versions only | Hierarchical limits and role-limit enforcement; enforced M1 dimension set (§3.4); full `/limits`/`/usage`; CP-023 basic metering reconciliation; separate bounded management queues | "super/tenant/bucket role hierarchy, hierarchical limits", "complete plugin inventories/lifecycle and CP-023 basic billing/metering", "same-name namespace isolation where admitted and safe admission rejection otherwise", "full-stack development fit" (MVP §21 L1571); limits and base billing at all three administrative levels (ADMIN §8 L245; MKT §16 L720); ADMIN §8 evidence 5 and 8 (L253, L256); MKT §16 L726 atomic limits; combined BF3 and BF4 single-DPU development (MVP §21 L1580); 1+1 ingress on multiple independent nodes (MVP §21 L1571) | Single-node items yes on BF3. ADMIN §8 evidence 5 "through multiple gateways" and 1+1 ingress need at least two cards (two processes on one card prove logic only). BF4 combined profile and 3-4 node replicated BF4 need more hardware |
| **M2** Complete storage and security | Protection factor 1.5 for EC in guarantees | Backup lag throttle and bounded backlog under failed destinations; EC-aware physical gate; per-namespace registered memory for direct RDMA; KMS unwrap throttle with HSM profiles | "qualified backup/telemetry providers and bounded backlog under failed destinations" (MVP §21 L1572); MKT §17 acceptance 10 (L750) | Failed-destination backlog: yes. EC (six independent nodes), direct cuObject and HSM custody: no |
| **M3** Production and scale | - | Rate-share policy re-evaluated under HAProxy connection skew (OD-ADM-05); surviving-capacity admission at scale; namespace density per SKU | "all supported plugin/provider profiles under 8–64-node load", "rack/load scheduling and execution-resource isolation" and measured namespace counts (MVP §21 L1573); shared-only qualification of fair capacity admission (MVP §23 L1700); many dormant plus active namespaces and noisy-neighbour tests (MVP §18 L1295; MKT §17 acceptance 18 L758); published namespace count per DPU SKU (MVP §18 L1364) | No: 8-64 node fleet |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-ADM-01 | `LimitValue` JSON and binary round trip; `Disabled`, `UnlimitedWithinParent`, `Max(0)` distinct; tag 0 and numeric sentinels rejected | golden-fixture |
| CT-ADM-02 | Effective-ceiling and remaining-admissible fixtures over bucket/namespace/tenant chains with owner and actor constraints | golden-fixture |
| CT-ADM-03 | PATCH authority and validation matrix: child above parent, user self-raise, tenant admin raising own ceiling, owner changing user limits all rejected; each paired with a permitted same-resource change; concurrent PATCH and reservations never exceed parents | unit + real-card |
| CT-ADM-04 | Property test: random interleavings of reserve/commit/release/rebalance/fence never exceed a constraint; `Σ allowance ≤ constraint` always | unit (property) |
| CT-ADM-05 | Two nv-stx-lb and two executor processes on one card race reservations on one bucket and one owner: no overspend, no lost update | real-card |
| CT-ADM-06 | Same race through different nodes and gateways (MVP §18 test 5) | multi-card |
| CT-ADM-07 | Crash at `io.w1.after_reserve`, before commit and during sweep: no partial debit, no leaked reservation after lease expiry, idempotent release | real-card |
| CT-ADM-08 | Ambiguous commit resolved by `CommitId`: usage applied exactly once | real-card |
| CT-ADM-09 | Multipart: staged charge per part, part replacement, complete converts and frees unselected parts, abort and expiry release | real-card |
| CT-ADM-10 | Versioned overwrite, delete marker, permanent version deletion, suspended versioning accounting fixtures | golden-fixture + real-card |
| CT-ADM-11 | COPY and UploadPartCopy charge full logical bytes with metadata-only reuse and dedup; `physical_bytes` reported separately | real-card |
| CT-ADM-12 | Delegated writer: storage charged to the bucket owner; requests and bytes to the actor | real-card |
| CT-ADM-13 | Lower a ceiling below usage: over-limit; growth rejected with `QuotaExceeded`; deletes, aborts, lifecycle and a smaller unversioned overwrite admitted; an overwrite that turns into growth before commit fails `IO_QUOTA`; retention untouched; management works | real-card |
| CT-ADM-14 | Ownership transfer: target without room → explicit conflict; success moves charges in one transaction; snapshot readers never see zero or two owners charged | real-card |
| CT-ADM-15 | Delete and suspend a user: work fenced, charges and buckets kept | real-card |
| CT-ADM-16 | Grant issuance races: `Σ grants ≤ envelope`; crash after step 1 completed by the reconciler | unit + real-card |
| CT-ADM-17 | Reclaim waits for fencing and reservation reconciliation; a stale grant instance or node-allocation holder cannot spend | real-card |
| CT-ADM-18 | User allowance across two namespaces: grants keyed `(tenant, user, namespace)` sum within the allowance; broker trace shows only single-namespace customer transactions | real-card |
| CT-ADM-19 | Infrastructure catalog unavailable: within-grant admission continues; extension returns 503; PATCH returns `authority_unavailable` with `detail_code` `MD_CATALOG_UNAVAILABLE` | real-card (fault) |
| CT-ADM-20 | Reconciliation corrects injected drift with a new generation; direct usage writes are rejected; plan change does not change grants | real-card |
| CT-ADM-21 | Rate shares: deterministic split, transition `min` rule, sum of shares ≤ ceiling across members; member restart starts conservative | unit + multi-card |
| CT-ADM-22 | Token buckets and `Retry-After` bounds/jitter; setting the card clock back a year changes no admission outcome | unit + real-card |
| CT-ADM-23 | Flood `Foreground`, `Background` and `PreAuth`: `Quorum`, `Audit`, `Repair`, `Recovery`, `Control` floors stay available; local login and recovery API respond; node policy cannot lower `Recovery` below its minimum | unit + real-card |
| CT-ADM-24 | MVP §18 test 33 subset: connection/handshake/signature/parser floods, malformed XML, slow streams with a concurrent authorized workload; a maximum supported object still streams | real-card (one LB) + multi-card (across members) |
| CT-ADM-25 | Claim attempts spread across ingress members consume one budget; single-use code; renewal | multi-card (mechanics with two LB processes on one card) |
| CT-ADM-26 | Credit decline: exactly one alternate, then `SlowDown`; stale load never idle (shared with CT-RPC-15/17) | unit + real-card |
| CT-ADM-27 | Paused local storage process: nv-stx-lb memory stays within bound; clients see backpressure; no whole-object buffering (shared with CT-RPC-26) | real-card |
| CT-ADM-28 | Fairness: one noisy namespace plus many small; small namespaces keep guaranteed credits and target p99 | unit (simulation) + real-card + multi-card (M3) |
| CT-ADM-29 | Namespace density: add namespaces until the incremental budget fails; explicit rejection; no per-namespace process, volume or database created | real-card |
| CT-ADM-30 | Physical gate with a small test pool: burst denied before guarantees; writes rejected before the repair reserve; guaranteed namespace still admitted within its guarantee | real-card |
| CT-ADM-31 | Three-copy policy on one node fails admission rather than storing fewer copies | real-card |
| CT-ADM-32 | Guarantee PATCH beyond capacity → `409 insufficient_capacity` (`ADM_INSUFFICIENT_SHARED_CAPACITY`); ledger serializes concurrent guarantee changes | unit + real-card |
| CT-ADM-33 | Throttle signals: backup lag scales writes and never drops protection; metering spool full stops billable work while reads continue; audit reserve gives 503 for audited mutations | real-card |
| CT-ADM-34 | Failing sink and failed telemetry consumer: S3 and repair stay within budgets (MKT §17 acceptance 10) | real-card |
| CT-ADM-35 | Worker budgets: CPU loop, memory, pids and descriptor exhaustion contained on the qualified ARM64 profile (CPD §6 L257); warm pool bounded; no idle per-namespace worker | real-card |
| CT-ADM-36 | Processing backlog: `throttle-source` gives `SlowDown`; `report-lag` does not; committed required jobs survive | real-card |
| CT-ADM-37 | Limit lowered between job submission and execution: job rechecks and fails explicitly | real-card |
| CT-ADM-38 | Decisions, reasons, `Retry-After`, credit exports and load reports reveal nothing about other namespaces | unit + real-card |
| CT-ADM-39 | `AdmittedDemand` fixtures with the SEAM-11 calculator (`D_r ≤ (G_r − 1)C_r`, rack sets); raising a guarantee that breaks it is rejected | golden-fixture + multi-card (M3) |
| CT-ADM-40 | Unknown enforced dimension fails closed; activation gate prevents an old instance from ignoring a new ceiling; unsupported dimension PATCH → 501 | golden-fixture + real-card |
| CT-ADM-41 | ADMIN §8 evidence 8: administrative bursts and billing close under S3 load keep quorum, audit, repair and recovery progress | real-card |
| CT-ADM-42 | `/limits` and `/usage` documents validate against the schema; invisible ancestors redacted; tri-state rendered by nv-stxctl | golden-fixture + real-card |
| CT-ADM-43 | KMS budgets: bounded HSM/software queue and in-flight, staggered renewal, unwrap throttle (with SEAM-15/22) | real-card (development KMS); HSM at M2 |
| CT-ADM-44 | Pooled-profile isolation (MVP §18 test 3 subset): a compromised namespace-constrained worker obtains no foreign records, memory or DMA; any failure marks the pooled profile rejected and no dedicated namespace infrastructure is offered | real-card (single-card subset) + multi-card |
| CT-ADM-45 | nv-stx-lb failover, empty-cache restart, removal and retagging (MVP §18 tests 13-15): no duplicate publication, unsafe DMA reuse, silent reserve violation or namespace crossover; a removal or retag that would break pool minimums or the group reserve is rejected | multi-card |
| CT-ADM-46 | Repair under load (MVP §18 test 8): rebuild uses eligible shared free capacity, honours reservations and the `Repair` floor, never weakens protection | multi-card |
| CT-ADM-47 | Development mode on: an unsigned package is still subject to quota, staging and resource-limit checks; an over-budget install or binding is rejected | real-card |
| CT-ADM-48 | Desired ≠ effective generation: admission follows the declared fail/hold policy; revocation fences immediately; a previously valid preview is rejected after a quota change (PCFG §7 acceptance 3 L209) | real-card |
| CT-ADM-49 | Maintenance drain: new admissions stop (`SlowDown`, readiness weight 0) before in-flight work is drained or fenced; readiness returns only after re-admission | real-card |
| CT-ADM-50 | One namespace floods 1,000-key DeleteObjects, search and export: bounded queues and budgets hold; another namespace keeps its targets (overload half of MVP §18 test 5) | real-card |
| CT-ADM-51 | Minimal package with ADM present meets the MVP §3 enabled-empty targets; login/install bursts are reported under their own limits and deferred or rejected when budgets are unavailable (CPD §6 L261) | real-card |
| CT-ADM-52 | Load axis (MVP §18 L1262): read/write mixes, many clients, hot keys, long-running streams and small-object floods through the admission chain; LB admission cost measured against §8 | real-card + multi-card |
| CT-ADM-53 | Pooling acceptance (MVP §18 L1295; MKT §17 acceptance 18 L758; CPD §6 L277): many dormant plus active namespaces, global pool exhaustion, physical versus logical accounting; publish idle-namespace overhead, active-worker density and fairness | real-card (one-card density) + multi-card (M3) |
| CT-ADM-54 | MKT §17 acceptance 22 (L762): race limit changes with stale ETags, retried idempotency keys, queued operations and revoked roles; atomic reservations hold; no foreign names or counts in errors, cursors, logs or job results | real-card |
| CT-ADM-55 | KMS renewal pressure for 64 nodes, handshake storms and whole-stack memory under co-hosting (MVP §18 test 22 L1319) | multi-card (M2/M3) |
| CT-ADM-56 | Combined-profile test 21 (MVP §18 L1317): whole-stack CPU/RAM/pinned-memory/queue budget under admitted load including metadata compaction and console fan-out; role-specific readiness, direct development ingress, honest single-node status and namespace admission limits | real-card (BF3 on fsp01); BF4 combined profile needs a BF4 |
| CT-ADM-57 | Embedded-BF4 ingress profile, only when selected (MVP §18 test 20 L1316): reserved-resource exhaustion and namespace/device isolation beside the mandatory networking/security functions; a failed coexistence gate leaves the shared ingress-only profile | multi-card (M3) |
| CT-ADM-58 | `SourceKey` encoding fixture `schemas/records/adm/fixtures/source-key/v1/` (shared with SEAM-12): `nv-stx-admission` and `nv-stx-net` encode and decode every case (`V4`, `V6Prefix64`, `UnixUid`, `ProxyDeclared` over `V4`/`V6Prefix64`) to identical bytes and reject tag 0 and nested `ProxyDeclared` | golden-fixture |

Real-card tests on fsp01 run with a `card-guard` heartbeat timeout and pull back only on a throttle signal (operator
decision, 1 November 2026 (D25)), and results on the host-exported NVMe-oF disk are labelled development-only. Tests that start two nv-stx-lb or executor processes on the
one card (CT-ADM-05, CT-ADM-25) exercise race logic only; they are never reported as "different nodes" or
"different gateways" evidence for MVP §18 test 5 or ADMIN §8 evidence 5, because extra processes on one card do not
create independent members (MVP §3 L232).

## 11 Related seams

| Seam | Relationship | Shared types and rules |
|---|---|---|
| SEAM-01 WS (`SEAM-01-workspace-crates.md`) | Crate placement, layer L2, same-layer edge to topology; no edge to or from `nv-stx-net` (OD-WS-19 (a)) | `nv-stx-admission`, `kernel::resources` |
| SEAM-02 DM (`SEAM-02-domain-model.md`) | Identity and generation types; ADM ID kinds in SEAM-02 §3.2 (OD-DM-20); generations requested for §3.8 | `NamespaceScope`, `BucketScope`, `PrincipalId`, `RequestContext`; `ReservationId` `0x00B0`, `GrantId` `0x00B1`, `QuotaReconciliationId` `0x00B2`; requested `LimitsGeneration`, `GrantGeneration`, `ReconciliationGeneration` (OD-ADM-11) |
| SEAM-03 MD (`SEAM-03-metadata-store.md`) | Stores every ADM record; transactions, snapshot leases, outbox; LB adapter `LookupLimits` (SEAM-08 C2 method 6), whose scopes, dimension codes and `LimitTerms` cross as SEAM-03 plain values and record-body bytes that nv-stx-lb converts to this seam's types (no `nv-stx-metadata` → `nv-stx-admission` edge, SEAM-03 §3.2) | families `0x60`-`0x63`, infra `0x0A`, admin `0x09`; `MD_OUTBOX_BACKPRESSURE`, `MD_CATALOG_UNAVAILABLE`; outbox class `limits.changed { scope, limits_generation }` emitted by ADM (§3.8.3); `OutboxEventId` |
| SEAM-04 PF (`SEAM-04-persistence-format.md`) | Pool capacity, high-water, physical usage | `CapacityReport`, `PF_POOL_READ_ONLY` |
| SEAM-05 IO (`SEAM-05-object-io-protocol.md`) | Reservation at W1, conversion at W6 | `ReservationId`, G10, E8, `IO_QUOTA`, staging lease as fence |
| SEAM-06 LK (`SEAM-06-locking-fencing.md`) | Lock-count dimension; quota never evades retention; grant generation as fence | INV-LK-46, quota grant generation |
| SEAM-07 S3 (`SEAM-07-s3-api.md`) | Pre-auth values; wire rendering | `SlowDown`, `QuotaExceeded` (OD-S3-10), `TooManyBuckets`, `Retry-After` |
| SEAM-08 RPC (`SEAM-08-lb-storage-rpc.md`) | Credits wire; load reports; reserved `Meta` share policy (§3.14) | credit classes, `DECLINED_OVERLOAD`, `RESOURCE_EXHAUSTED`, `credits_free`, `credits.meta_reserved_pct` (INV-RPC-36) |
| SEAM-09 TR (`SEAM-09-data-transport.md`) | Registered-memory and window budgets | §8 budget, `OwnershipGeneration` on permits |
| SEAM-10 FFI (`SEAM-10-native-ffi.md`) | Native queue depths, handle-table limits and registered memory budgets (final values set in §3.12, §3.22) | `NVSTX_E_QUEUE_FULL` → `FFI_QUEUE_FULL` and `FFI_RESOURCE_EXHAUSTED` (kind `overloaded`); quarantine limit; `max_outstanding`; `nvstx_ctx_config_t` limits |
| SEAM-11 TOP (`SEAM-11-cluster-topology.md`) | Surviving-capacity calculator consumes ADM demand | `AdmittedDemand`, `CapacityVector` |
| SEAM-12 NET (`SEAM-12-network-topology.md`) | Listeners that carry pre-auth budgets; HAProxy weights; `PreAuthGate` enforces ADM's budget values through gate-side plain types in `nv-stx-net`, with no crate edge in either direction (SEAM-01 OD-WS-19 (a)); `PreAuthGate` exhaustion raises `ADM_PREAUTH_BUDGET` (§6.1), and SEAM-12 registers no code of its own for it | listener registry, shared `SourceKey` byte encoding (`UnixUid`, `ProxyDeclared`) pinned by `schemas/records/adm/fixtures/source-key/v1/` (OD-ADM-16, CT-ADM-58) |
| SEAM-13 ID (`SEAM-13-service-identity.md`) | Verifier budgets; the admitted storage role and namespace assignment under which the kernel mints `budget.extend` | challenge rates |
| SEAM-14 AUZ (`SEAM-14-authn-authz.md`) | Who may PATCH which limit; principals; the `budget.extend` scoped capability (OD-ADM-09) | role hierarchy, scoped capabilities; `CapKind` `BudgetExtend` (12, allocated in SEAM-14 §3.15) |
| SEAM-15 KEY (`SEAM-15-key-provider.md`) | Lease prefetch, reconnect rates | staggering rules |
| SEAM-16 EXT (`SEAM-16-plugin-extension.md`) | Worker pools, job fair share, backlog policy, invocation budgets | `InvocationBudget`, `backlog_policy` |
| SEAM-17 MGT (`SEAM-17-management-api.md`) | Routes for `/limits`, `/usage`, node policy, `QuotaReconcile` operations; router dispatch to the CP-023 process (OD-ADM-21); audit-reserve problem (OD-ADM-20, OD-MGT-09); local-claim attempt budget values (§3.17.1 there) | problem `code` = SEAM-20 kind (`quota_exceeded`, `parent_limit_exceeded`, `insufficient_capacity`, `overloaded`, `resource_exhausted`) with the `ADM_*` name in `detail_code` (SEAM-20 §3.21, OD-ERR-19) |
| SEAM-18 TEL (`SEAM-18-telemetry-audit.md`) | Audit reserve tiers and the audit-reserve error, metric naming rules and registry, telemetry session ceilings | audit gate, `TEL_AUDIT_RESERVE_FULL` (raised through the `AuditReserve` throttle, §3.19), the `nvstx_adm_*` rows (`owner_seam = SEAM-21`) of `schemas/telemetry/metrics.v1.toml` (§3.23) |
| SEAM-19 DEP (`SEAM-19-deployment-runtime.md`) | Presets and static fit (§3.8 there); ADM consumes envelopes; CP-023 runs as `nv-stx-provider@cp-023` | `ResourceEnvelope` (type proposed here, values rendered by SEAM-19), preset names, `WorkerPoolBudget` fields and values inside `WorkerPoolSpec` (§3.18) |
| SEAM-20 ERR (`SEAM-20-errors-retries.md`) | Taxonomy and retry classes for `ADM_*` (kind and default retry fixed in SEAM-20 §3.6) | `schemas/errors/adm.v1.toml`; `MD_CATALOG_UNAVAILABLE` for budget changes during catalog loss |
| SEAM-22 KMS (`SEAM-22-kms-service.md`) | KMS-internal queues and per-namespace key-operation limits | `Control` reserve class |
| SEAM-23 CON (`SEAM-23-console-distribution.md`) | Enrollment attempt budget values (§3.4.6 there), distribution fan-out bounds | `ClaimAttemptBudget` (shape only) |
| SEAM-24 BAK (`SEAM-24-backup-recovery.md`) | Lag-driven throttle; restore reservations | `ThrottleSignal::BackupLag`, `ReservationKind::Restore` |
| SEAM-25 BIL (`SEAM-25-billing-metering.md`) | Owns the `metering.evidence` payload and LB counters; consumes ADM's values, reconciliation inputs; metering reserve; outbox headroom | `MeteringEvidence` v1 (`LifecycleDelta`, `AttributionTransfer`, `ReconcileDelta`; OD-BIL-18), `MeterCounterSet`, LB counter checkpoints (`AppendMeterCheckpoint`, `CHECKPOINT_PERIOD_MS`, `MAX_UNACKED_CHECKPOINTS`; OD-BIL-02, OD-BIL-19), outbox headroom (OD-BIL-08), event time (OD-BIL-17) |
| SEAM-26 NVP (`SEAM-26-nvidia-platform.md`) | Platform baseline and resource ownership feed the card envelope | aggregate card budget |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-ADM-01 | S3 wire code for quota exceeded and over-limit | (a) `403 QuotaExceeded` nv-stx extension code listed in the manifest; (b) `403 AccessDenied` | Interim (M0 freeze, 6 November 2026): (a), with detail `over_limit` when applicable; shared with OD-S3-10 | M0 with SEAM-07 |
| OD-ADM-02 | Reservation mode for small single-request PUTs | (a) mode T only; (b) mode N node allocations for writes ≤ 16 MiB | Interim (M0 freeze, 6 November 2026): (a) for DEV-0 and M1; adopt (b) per profile only if M0 shows the extra transaction dominates small-PUT latency; decide with OD-IO-03 | M0 measurement |
| OD-ADM-03 | Meaning of `Disabled` versus `UnlimitedWithinParent` (ADMIN §6 L210 names both without defining them) | (a) `Disabled` = not counted or enforced at this scope; (b) synonyms | Interim (M0 freeze, 6 November 2026): (a) | M0 with SEAM-17 |
| OD-ADM-04 | Storage ceiling composition | (a) one total ceiling (live + retained + staged) plus optional component ceilings; (b) components only | Interim (M0 freeze, 6 November 2026): (a) | M0 |
| OD-ADM-05 | Rate/concurrency shares across nv-stx-lb members | (a) deterministic weighted split; (b) leased adaptive shares from the namespace authority; (c) gossip | (a) for M1; evaluate (b) at M3 against HAProxy connection skew | M3 |
| OD-ADM-06 | Overwrites while over-limit | (a) reject every overwrite; (b) admit overwrites whose net delta is ≤ 0 on every over-limit scope, rechecked at commit (§3.10) | (b): (a) would block capacity-reducing writes that ADMIN §6 L216 says must stay available and would block more than "net growth" (MVP §6 L458). Changed from (a) during verification on 31 October 2026 | M1 |
| OD-ADM-07 | Escrow layout | (a) `S = 8` shards per `(scope, dimension)` (SEAM-03 key); (b) one vector record per `(scope, shard)` | Interim (M0 freeze, 6 November 2026): (a); measure conflict rates in M0; (b) needs a SEAM-03 change | M0 with SEAM-03 |
| OD-ADM-08 | Grant sizing when a namespace or principal has no own ceiling | (a) whole envelope to a single namespace; (b) chunked grants with extension | (b), chunk max(1 GiB, 5 % of the tenant ceiling), extend at 25 % remaining | M1 |
| OD-ADM-09 | Who may extend grants, and what `budget.extend` is | (a) the CP-023 provider process only; (b) nv-stx-storage kernel with a scoped `budget.extend` capability within the envelope, either (b1) a SEAM-14 `CapKind` `BudgetExtend` (code 12, allocated in SEAM-14 §3.15; storage kernel → its in-process CP-019 `InfraCatalog`, bound to tenant, namespace, `grant_id`, `grant_generation`, `fence`) or (b2) a SEAM-14 `ActionId` granted to the storage service principal | Interim (M0 freeze, 6 November 2026): (b) with (b1), for latency (§3.8.2); envelopes and reclaims stay (a); SEAM-14 §3.15 allocates code 12 citing this OD, and marks it Retired (never reused) if this OD closes on (a) or (b2) | M0 with SEAM-14 (SEAM-03 for the `InfraCatalog` check, SEAM-13 for the admitted role) |
| OD-ADM-10 | Record placement | Use `BudgetGrant` kinds `0x00`-`0x04` (system ledger with all-zero tenant, envelopes, grants); admin `LimitsConfig` as configured document; bucket limits as a namespace-domain bucket configuration kind | Interim (M0 freeze, 6 November 2026): As stated in §3.8; requires SEAM-03 additions | M0 with SEAM-03 |
| OD-ADM-11 | New ID kinds and generations | ID kinds in an ADM range; generation newtypes `LimitsGeneration`, `GrantGeneration`, `ReconciliationGeneration` | Interim (M0 freeze, 6 November 2026): ID kinds as recorded in SEAM-02 §3.2 (OD-DM-20): `0x00B0` `ReservationId` (`qr`), `0x00B1` `GrantId` (`qg`), `0x00B2` `QuotaReconciliationId` (`qc`; renamed because BIL `0x009A` is `ReconciliationId`). The three generations stay requested for the SEAM-02 §3.8 table. Changed from "`0x00A0`-`0x00AF`" (TEL's range) in the cross-seam reconciliation of 31 October 2026. Polish for SEAM-02: whether `GrantId` should become `BudgetGrantId`, to avoid confusion with `DestinationGrantId`, `EgressGrantId`, `EnrollmentGrantId` and `DebugGrantId` | M0 with SEAM-02 |
| OD-ADM-12 | Crate edge for capacity vectors | (a) `nv-stx-admission → nv-stx-topology` (types live in topology); (b) move the vector to `nv-stx-types` | Interim (M0 freeze, 6 November 2026): (a), listed in `layers.toml` | M0 with SEAM-01/11 |
| OD-ADM-13 | `object_count` semantics | (a) stored versions including noncurrent, excluding delete markers; (b) current objects only | (a) | M1 |
| OD-ADM-14 | Data reduction in guarantee arithmetic | (a) assume none; (b) measured ratio | (a), because reduction is not guaranteed | M1 |
| OD-ADM-15 | Management code for queue-full overload | (a) SEAM-20 kind `overloaded` (503) as the problem `code`; (b) a separate `rate_limited` (429) code | Interim (M0 freeze, 6 November 2026): (a), as SEAM-20 §3.3 and §3.21 define it; per-caller rate limits (`ADM_RATE_LIMITED`, `ADM_PREAUTH_BUDGET`) keep kind `overloaded` with the 429 HTTP override (§6.1) | M0 with SEAM-17/20 |
| OD-ADM-16 | Pre-auth source key granularity and its shared encoding | IPv4 /32 and IPv6 /64; coarser under attack; `UnixUid` for local Unix-socket listeners and `ProxyDeclared` for allowlisted HAProxy frontends (§3.16) | Interim (M0 freeze, 6 November 2026): /32 and /64; one byte encoding (§3.16) shared with SEAM-12 under SEAM-01 OD-WS-19 (a), pinned by the golden fixture `schemas/records/adm/fixtures/source-key/v1/` (CT-ADM-58) | M0 with SEAM-07 and SEAM-12 |
| OD-ADM-17 | LB counter checkpoint interval, unacknowledged bound and gap reporting | 10 s, 60 s, or SEAM-25's choice | Interim (M0 freeze, 6 November 2026): follow SEAM-25 OD-BIL-02 (`CHECKPOINT_PERIOD_MS` 60 s cut through `AppendMeterCheckpoint`) and OD-BIL-19 (a) (at most `MAX_UNACKED_CHECKPOINTS` 16 or `MAX_UNACKED_AGE_MS` 15 min per namespace, then `StopBillable`); gaps recorded per epoch. Changed from "10 s" during verification, and from "one unacknowledged interval" in the cross-seam reconciliation of 31 October 2026, to remove conflicts with SEAM-25 | M0 with SEAM-25 |
| OD-ADM-18 | Split of fit checking between DEP and ADM | (a) DEP static render-time fit, ADM runtime namespace/context admission; (b) all in one seam | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**, consistent with SEAM-26 §3.10 (`DEP_PRESET_UNFIT`, `NVP_INTEGRATION_UNFIT`). The recorded default: (a) | M0 with SEAM-19 |
| OD-ADM-19 | `active_writer_locks` and `background_jobs` semantics | concurrency counts versus time budgets | concurrency counts; `active_writer_locks` reported only in M1 | M1 with SEAM-06 |
| OD-ADM-20 | Management problem code when the audit reserve fills | (a) `507 state_budget_exhausted` at node and cluster authority (SEAM-17 §6.3, OD-MGT-09); (b) `503 audit_reserve_exhausted` (SEAM-18 `TEL_AUDIT_RESERVE_FULL`, SEAM-18 §6, SEAM-20 §3.6); (c) the SEAM-20 §3.21 problem document for kind `resource_exhausted` | Interim (M0 freeze, 6 November 2026): (c): Management problem per SEAM-20 §3.21 (`code = resource_exhausted`, `detail_code = TEL_AUDIT_RESERVE_FULL`); S3 `503 ServiceUnavailable` per SEAM-07 OD-S3-16. One kind covers "state or reserve full, mutation refused" (MVP §3 L206); `507` is not a SEAM-20 kind status (SEAM-20 maps `resource_exhausted` to 503). Changed from (a) in the cross-seam audit of 31 October 2026 | M0 with SEAM-17/18/20 |
| OD-ADM-21 | Which process executes infrastructure-domain grant and envelope transactions (the architecture names an "infrastructure authority" but no process, MVP §6 L458) | (a) the CP-023 provider process using the kernel admission library under an infrastructure capability; (b) any nv-stx-storage kernel with a `budget.issue` capability; (c) nv-stx-agent's built-in host | Interim (M0 freeze, 6 November 2026): (a): (c) would put tenant budget state into the recovery host, against CPD §1 L45 and COV §4 L123 ("no tenant data in the host installation journal"); storage keeps only `budget.extend` (OD-ADM-09) | M0 with SEAM-03/13/17 |
| OD-ADM-22 | What "the sum of all namespace demands" means in the surviving-capacity test (MVP §12 L822 names demands "with separate per-namespace guarantees and burst limits" but does not say whether burst counts) | (a) guaranteed demand only, burst served from spare capacity and shed first after a failure; (b) guarantees plus configured burst ceilings; (c) guarantees plus measured p99 burst use | (a), because burst is best effort and unreserved (MVP §6 L438) and (b) would make large ceilings consume failure reserve; §3.17.4 is written to (a) | M1 with SEAM-11 |

## 13 Change protocol

A change to this seam updates, in the same change set:

1. This document (bump `Version`, add a Changelog line; never renumber INV/OD/CT IDs; retire instead).
2. `schemas/records/adm/*` (dimension registry, scope kinds, reason codes, fixtures; old fixtures stay),
   `schemas/openapi/fragments/limits-usage.v1.yaml`, `schemas/config/admission.v1.schema.json`,
   `schemas/errors/adm.v1.toml`, the SEAM-21 rows of `schemas/telemetry/metrics.v1.toml` (with SEAM-18).
3. `crates/nv-stx-admission` (`SEAM_VERSION`, types, arithmetic) and `crates/nv-stx-kernel/src/resources/admission/`,
   plus every `// SEAM-21 INV-ADM-NN` enforcement point affected.
4. Consumers: `services/nv-stx-lb`, `services/nv-stx-storage`, `services/nv-stx-agent`, `services/nv-stx-kms`,
   `services/nv-stx-console`, `services/nv-stx-verifier`, `crates/nv-stx-object-io`, `crates/nv-stx-extension`,
   `crates/nv-stx-rpc`, `crates/nv-stx-transport`, `crates/nv-stx-topology`, `crates/nv-stx-mgmt-api`,
   `providers/cp-005-backup`, `providers/cp-013-placement`, `providers/cp-019-tikv-metadata`,
   `providers/cp-020-rack-telemetry`, `providers/cp-021-s3`, `providers/cp-023-admin`, `tools/nv-stxctl`,
   `tools/nv-stx-plugin`, `tools/pdk-mcp` (scenarios and trace explanations).
5. Record byte changes go through SEAM-03 (`schemas/records/md/`); ID kinds and generations through SEAM-02;
   `metering.evidence` payload changes through SEAM-25; `SourceKey` encoding changes with SEAM-12 (shared fixture);
   error classes through SEAM-20; preset values through SEAM-19; wire changes to credits through SEAM-08.
6. Neighbour seam documents in §11 when a shared type or rule changes, through their own change protocols.
7. `.claude/skills/nv-stx-seam-admission-quotas/SKILL.md` if rules or file lists change; the router skill
   `nv-stx-seams` routes edits here.
8. Rerun CT-ADM tests at the levels touched; any change to escrow, reservation or grant semantics reruns
   CT-ADM-04 to CT-ADM-08 and CT-ADM-16 to CT-ADM-18 on the real card.

## 14 Source trace

| Requirement/statement | Citation |
|---|---|
| Role hierarchy and who manages which limits | MVP §1 L28; ADMIN §1 L11; ADMIN §2 L81-L85; CPD §1 L53; CPD §4 L163 |
| Reserve surviving capacity while using every member | MVP §1 L34 |
| Numbers are proposed acceptance criteria | MVP §1 L50 |
| Separate limits for ingress, telemetry and KMS cards; 64 storage nodes | MVP §3 L82 |
| CP-020 publisher on an isolated budget | MVP §3 L172 |
| Bounded warm instances, validation, scratch and job queues | MVP §3 L177 |
| Core must not commandeer existing card resources | MVP §3 L181 |
| Bounded pre-auth queues on the management interface | MVP §3 L185 |
| Lazy workers, short-lived budgeted helpers | MVP §3 L187 |
| Active profiles; reserve for recovery; reject before exhaustion; explicit limit raise | MVP §3 L204 |
| Exhausted reserves fail mutations; diagnostics remain | MVP §3 L206 |
| Profile budgets for CPU/memory/hugepage/queue/accelerator | MVP §3 L212 |
| Start with one namespace; admit more when incremental budgets fit | MVP §3 L230 |
| Whole-stack admission of colocated roles; per-service limits and backpressure | MVP §3 L234 |
| Worker limits independent of Rust safety; lazy allocation | MVP §4 L312; MKT §3 L117; CPD §intro L31 |
| Quotas are not a security boundary | MVP §5 L359 |
| Allocation inputs; unallocated capacity shared; reservations protected | MVP §5 L363 |
| 20 % repair reserve; high-water behaviour; thin provisioning creates no capacity | MVP §5 L369 |
| Broker bounds on scans, transactions, jobs | MVP §6 L387 |
| Bound per-namespace and background pressure on metadata | MVP §6 L391 |
| Backup protection throttles, never dropped | MVP §6 L405 |
| Catalog holds opaque budget allocations | MVP §6 L424 |
| Budget changes need infrastructure quorum | MVP §6 L426 |
| Lazy workers, bounded warm pools; fence before reuse | MVP §6 L428 |
| Brokered transfer or scoped loan budgeted honestly | MVP §6 L430 |
| No dedicated per-namespace infrastructure as a workaround | MVP §6 L432 |
| Ceiling vs guarantee vs burst; reclaim rules | MVP §6 L438 |
| On-demand allocation; bounded caches; track costs and noisy neighbours | MVP §6 L440 |
| Advertise only qualified guarantees | MVP §6 L442 |
| Hierarchical budgets and dimensions; retained/staging charged | MVP §6 L456 |
| Reservation before work; grants; fencing; no overspend; attribution; lowering | MVP §6 L458 |
| Weighted fairness; protected reserves | MVP §6 L460 |
| Quota and usage record family | MVP §6 L481 |
| Quorum loss stops mutations | MVP §6 L500 |
| Pre-authentication budgets | MVP §7 L504; CHECK H2 L60-L68 |
| DeleteObjects bounded work queues | MVP §7 L522 |
| Search resource budgets | MVP §7 L524 |
| Staging only within authorized budgets | MVP §7 L568 |
| No artificial object limits; capacity bounded by quotas | MVP §8 L576 |
| Publish limits, quotas, resource limits, tested capacities separately | MVP §8 L584 |
| COPY obeys quota rules | MVP §9 L590 |
| Kernel reserves quota/staging at W1 | MVP §9 L592 |
| Unwrap budget throttle | MVP §10 L641 |
| Bounded HSM queues and staggered renewals | MVP §10 L740 |
| Three-copy writes pause after node loss | MVP §11 L764 |
| Insufficient domains fail admission | MVP §11 L770 |
| Sum of namespace demands against surviving capacity | MVP §12 L822 |
| Telemetry collector work in surviving budget | MVP §12 L824 |
| `D_r ≤ (G_r − 1) × C_r`; per-resource tests | MVP §12 L834 |
| Both HAProxy and nv-stx-lb capacity count | MVP §12 L836 |
| Statelessness of nv-stx-lb | MVP §12 L852 |
| Member provisioning with quotas and resource grants; on-demand contexts; expansion limits | MVP §12 L856 |
| Hysteresis and bounded weights | MVP §12 L858 |
| Capacity admission includes TLS, schedulers, relay buffers | MVP §12 L872 |
| Worker filter includes admission credits; stale telemetry | MVP §12 L892 |
| Credits before dispatch; one alternate; retryable overload | MVP §12 L896 |
| Load exports private; no consensus per route | MVP §12 L898 |
| Backpressure when sources saturated | MVP §12 L900 |
| PUT candidates include quota and reserves; no indefinite local queueing | MVP §12 L908, L910 |
| Incremental protected staging; fail admission rather than weaken | MVP §12 L914 |
| Bounded per-role queues | MVP §12 L938 |
| Window credits and backpressure; no whole-object buffering | MVP §12 L952 |
| Pinned-memory budgets on LB DPUs | MVP §12 L956 |
| Restricted LIST scan budget without leakage | MVP §13 L993 |
| Backup lag: alert or throttle | MVP §14 L1009 |
| Enrollment bounded retries, single use | MVP §15 L1023 |
| Metering from durable evidence | MVP §15 L1067; ADMIN §7 L233 |
| `limits`/`usage` command groups; admission limits as versioned configuration | MVP §15 L1077 |
| Optional consumer failure cannot starve reserves | MVP §16 L1087 |
| Alert before reserve exhaustion | MVP §16 L1101 |
| Telemetry budgets and ceilings | MVP §16 L1143, L1167-L1177 |
| Audit reserve full behaviour required | MVP §16 L1195 |
| Rebuild respects foreground and reserves | MVP §17 L1204 |
| Throughput and registered-memory formulas; pipelined backpressure; overload behaviour | MVP §18 L1212-L1237 |
| Pooling, quota race, isolation, LB restart, pre-auth flood tests | MVP §18 L1295-L1319, L1340 |
| Performance cannot bypass admission tests; namespace count per SKU | MVP §18 L1364 |
| Embedded profile bounded resources | MVP §19 L1394 |
| Kernel function: resource admission | MVP §20 L1438; ADMIN §1 L17 |
| CP-020/CP-023 split; kernel keeps limit reservations | MVP §20 L1476, L1478; CPD §4 L163 |
| Bounded fan-out; per-subscription limits | MVP §20 L1509 |
| Readiness separate from reserved capacity | MVP §20 L1550; FPC §6 L108 |
| Stage deliverables and exit evidence | MVP §21 L1556-L1584; PDE §7 L139-L154 |
| Requirement coverage rows | MVP §22 L1624, L1625, L1641, L1662 |
| No dedicated-resource option; per-profile ceilings; plan-check incorporation; shared-only decision | MVP §23 L1680, L1690, L1696, L1700 |
| One bucket authority; no second database | ADMIN §1 L15 |
| Node-local resource policy | ADMIN §1.2 L54 |
| Development keeps quota checks | ADMIN §1.3 L72; ADMIN §9.5 L344; PDE §3 L62 |
| Permission recheck; user deletion | ADMIN §2 L89, L91 |
| Mass-assignment ban; error classes | ADMIN §3 L98, L102 |
| Login rate limits | ADMIN §3.1 L126 |
| Tenant, user and bucket limit routes; transfer reserve | ADMIN §4 L142-L147 |
| Installation and binding ceilings | ADMIN §5 L165-L167 |
| Revalidation at commit | ADMIN §5.1 L188; PCFG §4 L91 |
| Upload session limits | ADMIN §5.2 L202; DIST §4 L117-L119 |
| Hierarchy, limits, attribution, reservation, overcommit, transfer | ADMIN §6 L204-L218 |
| Reconciliation, plan separation, metering reserve | ADMIN §7 L228-L241 |
| Acceptance evidence 5 and 8 | ADMIN §8 L253, L256 |
| Capabilities publish quotas separately; jobs apply parent limits | ADMIN §9.2 L277, L286 |
| Reserved reservation routes | ADMIN §9.6 L352; COV §8 L206 |
| Allocator reuse after fence and clear; noisy neighbours | MKT §3 L88 |
| Whole-stack admission budgets; no idle VF per namespace | MKT §3 L123; CPD §1 L63 |
| Effective processing rights include resource budgets | MKT §4 L155 |
| Worker bounds | MKT §5 L188; PDE §5 L109; DIST §1 L19 |
| Commit-check verifies quota in core only | MKT §6 L201 |
| Processing quotas at PUT step 1 | MKT §6 L230 |
| Limit sources in views; queued actions recheck; atomic limits | MKT §9 L300-L302 |
| Binding limits capped by ceilings | MKT §9 L379-L384 |
| Core recheck of quotas on plugin output | MKT §9 L412 |
| Processing queues and backpressure | MKT §12 L602-L622 |
| Billing never exports names | MKT §13 L669 |
| Lazy workers; M1 limits and billing | MKT §16 L714-L726 |
| Acceptance 10, 18, 22, 23 | MKT §17 L750-L763 |
| Failing sink cannot exhaust S3 | CPD §3 L99 |
| Host management resources reserved separately | CPD §1 L45 |
| CP-013 accounts for grants and reserves | CPD §4 L153 |
| Concurrent limit changes cannot bypass parents | CPD §6 L269 |
| Density and fairness measurements | CPD §6 L277 |
| Trace includes quota reservation; quota scenarios; dev envelope | PDE §5 L121; PDE §6 L129; PDE §8 L171 |
| Dev instrumentation budgets | DIST §2.1 L63 |
| Configuration numeric caps are not object limits | PCFG §2 L48 |
| Fail/hold admission while generations differ | PCFG §4 L95 |
| Bounded resolvers | PCFG §5 L101 |
| Coverage rows for limits, ingress and billing | COV §2 L33, L37, L51, L57 |
| UDP never billing authority | COV §9 L230 |
| Shared failure scope, separate pools for protected work | CONF §1.2 L54, L56 |
| Per-namespace KMS rate limits | CONF §5.4 L225 |
| Limits independent of payment | CONF §5.6 L245 |
| Byte bases differ | CONF §10 L361-L376 |
| N+1 reserve and QoS | CONF §13.4 L513 |
| Vendor collectors in baseline; reject unsafe combinations | NVI §2 L55; NVI §4 L144 |
| Maintenance stops new admissions first | NVI §4 L146 |
| Indexing/cache cannot starve foreground | FPC §2 L42 |
| No second metering authority | FPC §7 L128 |
| Package cannot grant itself capacity | FUTURE-FEATURES §FF-005 L84 |
| Per-namespace admission and fairness for every feature | FUTURE-FEATURES §Shared requirements L206, L210 |
| Reservation leases, no cross-authority atomicity, failover | FUTURE-AI-DATA-CENTER-PLAN §6 L80-L97 |
| No permanent per-namespace resources | FUTURE-AI-DATA-CENTER-PLAN §9 L129 |
| CP-023 is a provider process behind the host router (typed dispatch, independent management reserve) | CPD §1 L45; MKT §3 L74; COV §4 L123 |
| Catalog unavailability: only valid-generation operations continue; budget changes need quorum | MVP §6 L426 |
| Over-limit blocks net growth only; capacity-reducing operations stay available | ADMIN §6 L216; MVP §6 L458 |
| HAProxy: no sticky sessions, cookies, source-IP persistence or multipart affinity | MVP §1 L34; MVP §18 L1309 |
| PROXY metadata only from approved frontends; HAProxy holds no credentials or placement | MVP §12 L828 |
| DTS and other platform services stay in the baseline | MVP §3 L214; NVI §2 L55 |
| Extra processes on one card are not independent members | MVP §3 L232 |
| M0 stop/go: DPU access to local disks without host services | MVP §21 L1582; PDE §8 L157 |
| Missing metering intervals stay visible and block unqualified finalization | ADMIN §7 L237 |
| Fleet capacity views for privileged operators only | COV §8 L209 |
| 4+2 EC storage factor ≈ 1.5 | CONF §10 L363 |
| Throughput normalisation and link-rate illustrations | MVP §18 L1214-L1225 |
| Isolation failure rejects the pooled profile | MVP §18 L1299 |
| Repair re-establishes the same policy without violating reservations | MVP §18 L1304 |
| LB failover and member removal/retag keep reserves | MVP §18 L1310, L1311 |
| Embedded profile and combined-profile tests | MVP §18 L1316, L1317 |
| Load axis | MVP §18 L1262 |
| KMS renewal pressure | MVP §18 L1319 |
| M0 freezes role/limit/API schemas and CP-023 ledger identities | CPD §6 L248; ADMIN §8 L245 |
| Minimal-package qualification with ADM present | CPD §6 L261 |
| CP-021 release gate includes pre-auth admission | CPD §6 L242 |
| Future dataset preparation and reservation inputs | FUTURE-AI-DATA-CENTER-PLAN §6 L84-L93; COV §6 L167; CPD §7 L290; MKT §9 L467 |
| Per-feature release gate content | COV §11 L251 |
| Plan-check preamble: M1 administration, runtime admission and safe lifetimes | CHECK Preamble L13, L25 |
| Role manifest; billing API history; profile acceptance on physical cards | COV §2 L33, L57; COV §6 L175; NVI §6 L172 |
| Native executor exhaustion tests | CPD §6 L257 |
| Bucket creation within tenant/user limits | MKT §4 L149 |
| Further rules in §3.24 | citations in each §3.24 row |
| Dev-card facts (cores, memory, memlock, clock, thermal, NVMe-oF) | brief §6 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-21/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Verification pass: corrected citations (HAProxy affinity, CP-013 commit rule, KMS outage fallback, catalog unavailability, audit-reserve example, fleet views, physical usage, TSO and TiKV conflict claims now "qualify in M0"); CP-023 placed in its own provider process behind the nv-stx-agent router; over-limit rule aligned with ADMIN §6 L216 (OD-ADM-06 default changed); rate/concurrency share rounding fixed so shares never exceed the ceiling; dev plugin-worker values aligned with SEAM-19; added §3.24, INV-ADM-51..59, CT-ADM-44..57, OD-ADM-20..22; stage table made explicit about the fsp01 NVMe-oF disk and multi-gateway evidence |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (INV, OD and CT IDs unchanged; one error code added): §6.1 follows SEAM-20 (retry column uses `RetryClass` names; management column is status plus SEAM-20 kind code: quota and over-limit → `409 quota_exceeded`, capacity codes → `409 insufficient_capacity`, rate and pre-auth → `429 overloaded`, overload and throttle → `503 overloaded`); `ADM_AUDIT_RESERVE` withdrawn in favour of SEAM-18's `TEL_AUDIT_RESERVE_FULL` raised through the `AuditReserve` throttle (§3.15, §3.19, §3.24, §6.1); OD-ADM-20 cites `TEL_AUDIT_RESERVE_FULL` and now recommends the SEAM-20 §3.21 `resource_exhausted` problem with S3 `503 ServiceUnavailable`; `ADM_NAMESPACE_ADMISSION_REJECTED` kept for creation and new `ADM_ACTIVATION_DEFERRED` (`overloaded`, S3 `503 SlowDown`) for activation (§3.17.3); `ADM_STALE_GENERATION` internal only, PATCH `If-Match` mismatch is `ERR_REVISION_CONFLICT` (412); §3.10 transfer failure renders `409 insufficient_capacity`; OD-ADM-15 aligned with the SEAM-20 `overloaded` kind; SEAM-10 native budgets set (quarantine limit, `max_outstanding`, handle-table limits) in §3.12 and §3.22, §11 SEAM-10 row cites `NVSTX_E_QUEUE_FULL`/`FFI_QUEUE_FULL`/`FFI_RESOURCE_EXHAUSTED`; §3.15 relay row follows SEAM-09 §3.9 and §8; §3.14 adds the reserved `Meta` share (`credits.meta_reserved_pct`, SEAM-08 INV-RPC-36); `SourceKey` gains `UnixUid` and `ProxyDeclared` for SEAM-12 `PreAuthGate` (OD-ADM-16 decide-by now names SEAM-12); schema files renamed `schemas/errors/adm.v1.toml`, `schemas/config/admission.v1.schema.json`, `schemas/telemetry/adm-metrics.v1.toml` (SEAM-01 §3.18, SEAM-20 §3.4) |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: OD-ADM-11 and the field tables use SEAM-02's ADM kinds `0x00B0` `ReservationId`, `0x00B1` `GrantId`, `0x00B2` `QuotaReconciliationId` and mark the generations as requested for SEAM-02 §3.8; §3.9.3 drops ADM's own payload and derived `event_id` for SEAM-25 `MeteringEvidence` v1 (`LifecycleDelta`, `AttributionTransfer`, `ReconcileDelta`; OD-BIL-18 (a), `effective_ms` per OD-BIL-17, dedup by source position, `OutboxEventId`); §3.9.4 LB counters are a SEAM-25 `MeterCounterSet` with `MAX_UNACKED_CHECKPOINTS`/`MAX_UNACKED_AGE_MS` and `CHECKPOINT_PERIOD_MS` (OD-ADM-17 follows OD-BIL-02 and OD-BIL-19), dimensions `0x0101`-`0x0103` are reporting projections; §3.8.3 and §3.11 emit and consume SEAM-03 `limits.changed { scope, limits_generation }`; §3.16 states SEAM-01 OD-WS-19 (a) (no net/admission edge), defines the shared `SourceKey` encoding and fixture `schemas/records/adm/fixtures/source-key/v1/` (OD-ADM-16, new CT-ADM-58); claim budget values and the `claim.*` tunable defer to SEAM-17 §3.17.1 and SEAM-23 §3.4.6, `ClaimAttemptBudget` is shape only; §3.23 names the `nvstx_adm_*` metrics as `owner_seam = SEAM-21` rows of `schemas/telemetry/metrics.v1.yaml` (`adm-metrics.v1.toml` dropped); §3.18 `WorkerPoolSpec` uses SEAM-19 `WorkerPoolBudget` field names; §8 plugin pool on CPUs 13-14; `budget.extend` defined as requested SEAM-14 `CapKind` `BudgetExtend` (OD-ADM-09; §11 moved from SEAM-13 to SEAM-14); `ADM_CAPACITY_EXHAUSTED` retry `backoff`; catalog loss during budget changes is `MD_CATALOG_UNAVAILABLE`, failed CP-023 follows SEAM-20 §3.19; outbox-full throttle keeps the SEAM-25 OD-BIL-08 headroom; INV-ADM-46 tag narrowed to what MVP §18 L1237 and §8 L584 state; console/verifier names labelled as the product owner's [PROPOSED] decision |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID or code changed): §3.16 rule and §6.1 row state that `ADM_PREAUTH_BUDGET` is the one code for pre-authentication budget exhaustion, including at SEAM-12 `PreAuthGate` (connection and handshake stages, refuse with nothing rendered); SEAM-12's own code is retired |
| 0.1 | 31 October 2026 | Cross-seam adjudication (INV, OD and CT IDs unchanged): SEAM-14 §3.15 now allocates `CapKind` `BudgetExtend` = 12 (reserved range 13-255); §3.8.2 "Who extends", the §11 SEAM-14 row and OD-ADM-09 cite that allocation instead of requesting it; OD-ADM-09 stays open with default (b) with (b1) |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: §11 SEAM-03 row names `LookupLimits` as SEAM-08 C2 method 6 crossing as SEAM-03 plain values and record-body bytes (no `nv-stx-metadata` → `nv-stx-admission` edge); `ADM_PREAUTH_BUDGET` is the single pre-auth exhaustion code, raised by SEAM-12 `PreAuthGate` too (§3.16 rule, §6.1 row, §11 SEAM-12 row); `CapKind` `BudgetExtend` = 12 cited as allocated in SEAM-14 §3.15 (§3.8.2, §11 SEAM-14 row, OD-ADM-09 options and default text) |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): DOCA queue and pool qualification name the D26 pin (DOCA 3.5.0098); the §8 load-test row and §10 real-card note follow D25 (`card-guard` heartbeat, throttle-signal pull-back, no run cap); version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | WP-M0-07 Gate A pass (lane nv-stx; M0 stage plan Gate A table, D20): OD-ADM-18 (a) closed (DEP owns the static render-time fit, ADM the runtime namespace and context admission; consistent with SEAM-26 §3.10), its row keeping its default text. No dimension, code, invariant or test changed |
| 0.3 | 2 November 2026 | D35 contract PR (a), the `generic-host` deployment profile (operator directive D35; XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026; D35.2 pending with the operator). New §3.25 "Deployment profiles (D35)" cites MVP §24 and SEAM-19 §3.28. The physical BF3/BF4 co-resident measurements stay the BlueField acceptance. Generic-host acceptance is re-measured per host class, and generic numbers are never compared with BlueField gates. The accelerator/DOCA queue budget is an empty pool on a generic host. "Never move mandatory metadata off-DPU" reads "off the node's execution domain" there. Same-line `bluefield` markers are on the two §3.24 rows (profile acceptance and metadata placement). No dimension, code, ID, invariant or test added. No BlueField rule is relaxed. The generic preset and its host match (SEAM-19 OD-DEP-32), on which the generic pools depend, are not implemented yet |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 14 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. The header's schemas row, §3.23, §11's SEAM-18 row and §13 name SEAM-18's `schemas/telemetry/metrics.v1.toml`; history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.7.2 and §3.9.1, recorded as built by #2986 (S4.19 PR-A; SEAM-21 owner nv-stx8's yes of 18 November 2026, conditions (2)(a)-(c) and (3)-(6), with one deviation from (3)). R1, metering-gated counting: an unlimited bucket's usage counter is written only while storage `[billing] metering_enabled` is on (default off until CP-023 is installed). Then its publication, DELETE and Complete update the counter in the same transaction, spread over 8 shards (`METERED_SHARDS`, commit id % 8). Limited buckets count on shard 0 exactly as before, and with metering off the default PUT, DELETE and Complete paths gain no metadata read or write. There is no owner counter on the hot path: an owner's level is the sum of its buckets' levels, computed at read. A decrement reads the bucket's 8 shards locked and gives back at most what is counted. A sum it had to clamp, or found negative, is repaired to 0 with coverage dropped and a WARN, and a DELETE is never refused for the counters. This is the deviation: condition (3) refused Σ < 0 as corruption; `/usage` still reports a negative sum as uncounted. The fold: the transaction that makes a bucket limited folds shards 1..7 into shard 0 and seals them, so the limited path reads and writes shard 0 only; a negative sum folds to 0 with coverage dropped. `UsageCounterShard` v2 adds a signed per-shard committed (the scope sum stays ≥ 0), field 11 `coverage` and field 12 `sealed`. v1 still decodes, and a shard with no v2 field set is written as v1 bytes; a v1 binary refuses v2 values, so there is no rollback after the first v2 write (`crates/nv-stx-metadata/src/records/quota.rs:43`). |
| 1.0 | 21 November 2026 | Docs (nv-stx8 owed lines): §3.7.2 metered growth of one scope, recorded as built by #3080 (S4.19 metering-on follow-up; XO GO and SEAM-21 owner nv-stx8's ruling of 19 November 2026). While storage's metering switch is on, a positive net change of an UNLIMITED bucket (a PUT publication, a multipart Complete) writes ONE SEAM-03 UsageDelta `0x64` row, insert-if-absent, keyed `(scope_kind, scope_id, dimension, commit_id)` by the commit's own CommitId (`schema_id` 0x1507, a pilot allocation in SEAM-21's 0x15xx range, v1, `schemas/records/adm/usage-delta.v1.proto`), and reads or writes no UsageCounterShard `0x61` row, so two commits never write one key. A bucket's usage is the sum of its `0x61` shards and its `0x64` deltas, read in one transaction; storage's reclaimer folds the deltas into shard 0 (shard 0 += sum, rows deleted, one transaction), and `/usage`, the limits fold and DeleteBucket count or fold them. A delta is > 0 (0 or negative is `MD_VALUE_MALFORMED`); a negative net change (a DELETE, an unversioned overwrite by a smaller object) writes no delta: it stays the locked decrement over the 8 shards, its clamp summing the shards plus the deltas read locked. A delta read is bounded (16 pages of 256 rows): a bucket read short reports uncounted, and a limited bucket's admission refuses a partial sum with `ADM_RATE_LIMITED` (503 SlowDown), never admitting past the cap. The signed-delta change (#3431, m32fix) is recorded when it lands. |
<!-- nv-stx:seam-changelog end -->
