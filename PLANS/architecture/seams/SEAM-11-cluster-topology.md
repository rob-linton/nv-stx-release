# SEAM-11 Membership, inventory, rack topology and placement hints

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-11 / cluster-topology / TOP |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 31 October 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-cluster-topology/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-agent** with its built-in management host (collects and reports node hardware inventory, applies signed desired state carrying site/rack/server/power tags and role assignments, keeps per-role readiness and service lifecycle, serves node `/topology`, `/roles`, `/capabilities`, `/services`; with CP-023 present on a node assigned `ClusterManagement` (§3.8; SEAM-17 OD-MGT-19 (a)), hosts the cluster routes `S/sites`, `S/racks`, `S/servers`, `S/membership`, `S/ingress-groups`, `S/storage-pools`; hosts the optional NVP fleet/lifecycle adapters whose inventory is advice only). **nv-stx-lb** (member of rack-local `1+N` pools and namespace ingress groups; knows its own validated rack; runs the per-request candidate filter, the in-process CP-013 `RequestScorer`, the rack-local PUT preference and the namespace-private placement cache; serves the restricted readiness endpoint HAProxy consumes; its card hosts the CP-020 rack publisher as the `nv-stx-provider@cp-020` companion process (SEAM-19 §3.2), whose producer shards follow rack-pool membership). **nv-stx-storage** (execution worker whose identity, instance generation and topology appear in every routing decision; produces load reports; hosts the kernel placement/protection guard, the in-process CP-013 `PlacementPolicy`, CP-016 repair/rebalance planning and CP-014 pool discovery; storage cards host the TiKV/PD members whose voter placement this seam checks). **nv-stx-kms** (dedicated-card members registered with site/rack/server/power identities; member placement checked by this seam's quorum evaluator; never a routing or placement candidate). **nv-stx-console** (headless console and PDK backend: shows rack topology/placement views through the management API; uses rack tags and this seam's offline-safety check to form rollout groups; registration never confers membership). **nv-stx-verifier** (device admission is a precondition of every membership transition into service; validates device association against enrolled inventory; replacement cards get fresh admission). **Extension host and isolated plugin workers** (trusted in-process providers CP-013 placement/pool/scoring, CP-016 repair planning, CP-019 record storage; CP-020 publisher and 1 Hz baseline roles as the separate `nv-stx-provider@cp-020` process (SEAM-16 §3.19.3; SEAM-19 §3.2); tenant plugin workers never see inventory, but their runtime availability is a candidate-eligibility input). **nv-stxctl** (`cluster`, `node` and `pool` command groups: inspect/set tags, membership actions, ingress groups, validation and feasibility reports). **nv-stx-plugin** and **pdk-mcp** (real-card scenarios on the development card, physical inventory in reproduction bundles, honest single-node status, named topology faults). Third parties: HAProxy (consumes rendered frontend membership and readiness), TiKV/PD (stores the records; its voters are placed by this seam's rules), NVIDIA/OEM fleet systems (Mission Control, BCM, NetQ, UFM, DPF, BMC/Redfish) through SEAM-26 adapters, and the operator's physical inventory |
| Owning crates | `crates/nv-stx-topology` (identity semantics, inventory/tag/role/membership records, generation and epoch semantics (the types are SEAM-02 `TypedId` kinds and `Generation<K>` aliases in `nv-stx-types`), failure-domain model, protection-feasibility and quorum evaluators, ingress desired state and surviving-capacity calculator, offline-safety check, `PlacementPolicy`/`MaintenancePlanner`/`RequestScorer` traits, load model, LB placement cache, topology events). `providers/cp-013-placement` implements the CP-013 traits |
| Consuming crates/services | `services/nv-stx-agent` (inventory collector, desired-state applier, node and cluster topology routes), `services/nv-stx-lb` (route engine, placement cache, readiness endpoint, ingress membership), `services/nv-stx-storage` (kernel guard host, load producer, pool discovery), `services/nv-stx-kms` (member records only), `services/nv-stx-console` (views, rollout grouping), `services/nv-stx-verifier` (inventory association), `crates/nv-stx-kernel` (placement/protection/epoch guards), `crates/nv-stx-object-io` (pins placement generation, checks receipts), `crates/nv-stx-rpc` (carries instance refs, topology generations, load reports, hints), `crates/nv-stx-metadata` (stores the records in the infrastructure domain), `crates/nv-stx-encoded-store` (receipts carry topology/placement generations), `crates/nv-stx-mgmt-api`, `crates/nv-stx-telemetry`, `crates/nv-stx-admission`, `crates/nv-stx-config`, `crates/nv-stx-extension-api` / `crates/nv-stx-provider-sdk` (SEAM-01 L2 facade; re-export the provider traits for registration; providers at L5 cannot link the L4 `nv-stx-extension` host), `crates/nv-stx-types` (base ID kinds, generation aliases, `TopologyTags`, `ClaimClass`), `crates/nv-stx-identity` (admission references), `crates/nv-stx-net` (`ListenerRef`, `ReadinessState`), `crates/nv-stx-rpc` (`CandidateRole`), `providers/cp-013-placement`, `providers/cp-016-repair` (proposed name), `providers/cp-019-tikv-metadata`, `providers/cp-020-rack-telemetry`, `providers/cp-023-admin`, `tools/nv-stxctl`, `tools/nv-stx-plugin`, `tools/pdk-mcp`, `crates/nv-stx-testkit` |
| Machine-readable schemas | `schemas/records/top/fixtures/` (golden snapshots and expected reports) |
| Planned schemas (created with the code that first needs them) | `schemas/records/top/inventory.v1.schema.json`, `schemas/records/top/node-inventory-report.v1.schema.json`, `schemas/records/top/operator-inventory.v1.schema.json`, `schemas/records/top/membership.v1.schema.json`, `schemas/records/top/ingress-desired-state.v1.schema.json`, `schemas/records/top/frontend-membership-view.v1.schema.json`, `schemas/records/top/protection-policy.v1.schema.json`, `schemas/records/top/namespace-placement.v1.schema.json`, `schemas/records/top/reports.v1.schema.json` (validation, feasibility, surviving-capacity, offline-safety), `schemas/records/top/events.v1.schema.json`, `schemas/config/topology.v1.schema.json`, `schemas/errors/top.v1.toml` (`TOP_*` error codes, SEAM-20 §3.4 fragment) (all to be created) |
| Architecture sources | MVP header L6, L50; §1 (L10, L22, L34-L42); §3 (L80, L82, L128-L129, L155-L175, L189, L199, L212, L218-L236, L252, L256, L260-L262, L268, L274-L278); §4 (L333, L335); §5 (L353-L369); §6 (L385-L387, L424-L442, L466, L487-L500); §7 (L552, L572); §8 (L576); §9 (L592-L605, L611); §10 (L663, L667, L676, L740); §11 (L754-L814); §12 (L816-L973); §15 (L1017, L1023, L1027, L1035, L1071, L1077, L1081); §16 (L1087-L1147, L1151, L1163, L1165); §17 (L1199-L1208); §18 (L1234, L1243-L1254, L1304-L1331, L1364); §19 (L1370-L1408); §20 (L1418-L1420, L1473, L1497, L1536); §21 (L1560-L1582); §22 (L1600-L1639); §23 (L1678-L1684); ADMIN L26, L34, L58, L80, L138, L216, L269, L295-L301, L319, L322, L362, L366; COV L25, L33, L35, L38, L49-L54, L63, L69, L113; CPD L59, L115, L129, L152, L153, L156, L160, L179, L180, L187, L194, L198, L250, L251, L267; PDE L41-L42, L58, L64, L76, L88, L145-L149, L169; DIST L51, L63, L73, L85, L88, L96, L113, L115, L132, L136-L138; NVI L11, L39, L43, L73, L85, L101, L119, L131-L146, L156, L173; CONF L23, L50, L56, L66, L179-L183, L212, L243, L251, L255, L276, L363, L411, L445, L450, L513, L579, L613, L625; MKT L35, L74, L79, L84, L204, L222, L243, L426, L467, L513, L618, L624, L767; PCFG L54; FPC L96; FUTURE-FEATURES L84; FUTURE-AI-DATA-CENTER-PLAN L23, L50, L84, L93; AI-DATA-FACTORY-FEATURE-GAPS L262, L282; CHECK L9, L98-L99, L165, L217-L218, L227 |

## 1 Purpose and boundary

This seam is the single source of physical truth for the cluster: which BlueField cards and service
instances exist, where they physically are, which roles they hold, whether they are members in good
standing, which failure domains they share, and how that truth constrains durable placement, quorum
placement, ingress pools and per-request routing. It also defines the namespace-private placement-hint
cache inside `nv-stx-lb` and the meaning of worker load reports. It is the contract that CP-013 placement,
CP-016 repair and the kernel's protection guards all evaluate against.

The management boundary is a node/service-role boundary on shared infrastructure, not a service instance per
namespace [ARCH] (MKT L74). Optional future AI data-centre adapters (ADC-003/007/008) consume selected topology,
telemetry and fleet/lifecycle profiles from this seam; none of them is a core dependency [ARCH]
(FUTURE-AI-DATA-CENTER-PLAN L23).

**What crosses this seam**

| # | Item | Producer to consumer |
|---|---|---|
| 1 | Node hardware inventory report (card, SKU, execution mode, server/tray hints, NICs, discovered storage, claim class per field) | nv-stx-agent to cluster management authority (cluster management endpoint, SEAM-12 E-20; §3.5) |
| 2 | Topology tags `site`, `rack`, `server`, `power-domain` and their validation status | operator (enrollment, `S/servers`, operator inventory import) to infrastructure catalog to every service |
| 3 | Site, rack, server, dependency (ToR switch, uplink, power feed) records | operator / NVP fleet adapter (advice) to infrastructure catalog |
| 4 | Role assignments and per-role readiness | signed desired state (`NodeDesiredConfig`, SEAM-17 §3.22) to nv-stx-agent; readiness (SEAM-19 §3.11 model) from each service via its agent; CP-020 publisher and baseline roles run as the `nv-stx-provider@cp-020` process (SEAM-19 §3.2) |
| 5 | Membership state per node and per service instance; join/drain/remove/replace/rejoin | management authority (infrastructure quorum) to all services |
| 6 | Generations and epochs (semantics here, types SEAM-02 §3.8): topology generation, instance generation, node placement epoch, `ClusterEpoch` (the one authoritative epoch for new allocations), placement generation, ingress revision | catalog to kernel, lb, storage, receipts, hints, telemetry |
| 7 | Failure-domain model, protection-policy feasibility and quorum-placement evaluation | `nv-stx-topology` to kernel, CP-013, CP-016, management reports |
| 8 | `PlacementPolicy` / `MaintenancePlanner` proposals and kernel validation | CP-013/CP-016 to kernel |
| 9 | `RequestScorer` estimates, routing policy and rack-local PUT preference | CP-013 to nv-stx-lb route engine (in process) |
| 10 | Load model: meaning, freshness and conservative treatment of load reports | storage to lb (carried by SEAM-08) |
| 11 | Namespace-private placement cache: key, entry, bounds, invalidation, fallback | inside nv-stx-lb (hint content from SEAM-03, carried by SEAM-08) |
| 12 | Ingress desired state: rack pools, namespace ingress groups, weights, drain, capacity targets; frontend membership view | management authority to nv-stx-lb and HAProxy agents |
| 13 | Surviving-capacity, feasibility, topology-validation and offline-safety reports | `nv-stx-topology` to management API, console, rollouts, NVP lifecycle adapters |
| 14 | Topology events and hint invalidations | catalog to outbox (SEAM-03), infrastructure audit (SEAM-18), lb caches |

**Explicit non-goals (owned elsewhere)**

| Topic | Owner |
|---|---|
| Base ID declarations (`TypedId` kinds such as `NodeId`, `RackId` and the stable `ServerId`, and the kinds this seam requests: `SiteId`, `PowerDomainId`, `DependencyId`, `InstanceId`), labels (`SiteName`, `RackName`, `ServerName`, `PowerDomain`, `NodeLabel`), `ClaimClass` (declared in `nv-stx-types`, semantics SEAM-13), `TopologyTags`, the base `ServiceRole`, `Generation<K>` aliases (`TopologyGeneration`, `PlacementGeneration`, `ClusterEpoch` and the aliases this seam requests) and fencing-token base types | SEAM-02 DM (this seam owns their topology semantics and minting rules) |
| Claim classes (`ClaimClass`) and their registry | SEAM-13 ID (§3.7) |
| Per-role process readiness model (`RoleReadiness`, `RoleDesired`, `ProcessState`, `DataReady`) and deployment profile identifiers (`deployment.profile`) | SEAM-19 DEP (§3.11, §3.3) |
| Worker-selection records (`CandidateRole`, `SelectionReason`) | SEAM-08 RPC |
| Key bytes and value envelopes of the cluster routing state (SEAM-03 §3.4 infrastructure families `0x06`-`0x09`, `0x0B`, `0x0C`, `0x0E`, `0x1B`-`0x20`) and routing-hint (`0xA0`) record families; outbox format, `Frontier` and event classes (`routing.invalidate`); TiKV/PD placement-rule mechanics | SEAM-03 MD |
| Pool descriptor bytes, pool lifecycle state machine and on-disk layout | SEAM-04 PF (this seam consumes pool identity, media class, state and capacity) |
| Write/read/publication ordering, what a receipt means | SEAM-05 IO |
| Writer locks, Object Lock, lock generations, clock and time policy | SEAM-06 LK |
| RPC frames that carry load reports, hint queries and invalidations; the route engine's dispatch mechanics, credits | SEAM-08 RPC |
| Transport selection, reachability probes, `PathFacts` | SEAM-09 TR |
| Listener addresses, ports, `ListenerRef`, HAProxy configuration syntax, VIP/SNI, network planes; lb pool readiness evaluation (`ReadinessState`, §3.11.1), ingress slow start, drain bound and member weight bounds (§3.9) | SEAM-12 NET |
| Device evidence, service identity, admission results and their signatures | SEAM-13 ID |
| Who may edit tags or membership (RBAC), scoped capabilities | SEAM-14 AUZ |
| KMS consensus, state store and member recovery | SEAM-22 KMS (this seam checks KMS member placement only) |
| Route definitions, OpenAPI, CLI syntax, problem documents | SEAM-17 MGT |
| Metric names, audit event format, 1 Hz/30 Hz streams, telemetry producer-shard assignment descriptor | SEAM-18 TEL |
| Process model, resource presets, on-card paths, agent config file location | SEAM-19 DEP |
| Error taxonomy and S3/HTTP mapping | SEAM-20 ERR |
| Quotas, per-namespace guarantees and burst limits, credits, overload responses | SEAM-21 ADM |
| Console registration, rollout records and fanout | SEAM-23 CON |
| Restore/DR promotion fencing and backup destinations | SEAM-24 BAK |
| Resource ownership registry, vendor lifecycle/fleet adapters, qualification matrix | SEAM-26 NVP |

```mermaid
flowchart LR
  OP[Operator physical inventory] -->|import / edits| CAT
  NVP[NVP fleet adapters: Mission Control, BCM, NetQ, UFM, Redfish] -.->|advice only| CAT
  AG[nv-stx-agent on every card] -->|NodeInventoryReport| CAT[(Infrastructure catalog in shared TiKV/PD, infra quorum)]
  V[nv-stx-verifier] -->|device admission results| CAT
  CAT -->|signed desired state: tags, roles, ingress groups| AG
  CAT -->|TopologySnapshot + generations| K[Kernel guards in nv-stx-storage and nv-stx-lb]
  CAT -->|FrontendMembershipView| HA[HAProxy agents]
  CAT -->|events| OB[Outbox / infra audit]
  OB -->|hint invalidations| LB[nv-stx-lb placement cache]
  ST[nv-stx-storage workers] -->|load reports via SEAM-08| LB
  LB -->|RequestScorer in process| C13[CP-013]
  K -->|PlacementPolicy / MaintenancePlanner| C13
  K -->|MaintenancePlanner| C16[CP-016]
  CON[nv-stx-console] -->|reads views, offline-safety for rollouts| CAT
  CTL[nv-stxctl] -->|S/sites, S/racks, S/servers, S/membership, S/ingress-groups| CAT
```

## 2 Parties and responsibilities

The names `nv-stx-console` and `nv-stx-verifier` are a [PROPOSED] decision, named by product owner 31 Oct
2026; the architecture describes the headless console backend and the device verifier/admission workers
without naming them (MVP §3 L169; §21 L1570; DIST). `nv-stx-agent`, `nv-stx-lb`, `nv-stx-storage`,
`nv-stx-kms` and `nv-stxctl` are architecture names [ARCH] (MVP §3 L159-L173); `nv-stx-plugin` is named in
PDE and MKT §11; the `tools/pdk-mcp` path is proposed.

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-agent` + built-in management host | Inventory collector, desired-state applier, role lifecycle, node `/topology` view; cluster topology routes when CP-023 is present | Create the card's immutable `NodeId` and management key on first enabled core startup and keep it across development mode [ARCH] (MVP §15 L1017; DIST L85; PDE L58); report inventory with a claim class per field [ARCH] (MVP §3 L262); apply signed desired state including site/rack/server/power tags [ARCH] (MVP §15 L1027); keep readiness and restart state per role [ARCH] (MVP §3 L236); report only the local node as `authority_scope=node` [ARCH] (ADMIN L34) | Approve its own attestation [ARCH] (MVP §3 L170); probe, format or mount customer storage, scan the network or initialise vendor SDKs from the empty core [ARCH] (MVP §3 L189; NVI L138); present node inventory as complete cluster inventory or turn a failed cluster mutation into a local one [ARCH] (ADMIN L34); change membership through local maintenance [ARCH] (MVP §20 L1420) |
| `nv-stx-lb` | Ingress member; route engine consumer of topology, load and hints | Inherit its host's validated topology [ARCH] (MVP §11 L776); filter candidates before scoring and re-evaluate every request [ARCH] (MVP §12 L830, L892); treat unknown topology as not local and unknown load as not idle [ARCH] (MVP §12 L842, L892); keep the placement cache namespace-private and bounded [ARCH] (MVP §12 L882) | Use sticky affinity of any kind [ARCH] (MVP §12 L830); let a hint, cache hit or load value override eligibility, authorization or epochs [ARCH] (MVP §12 L882, L973); be the sole durable authority for any state [ARCH] (MVP §12 L852); hold authoritative reservations or dataset-preparation state in LB memory, or pin client sessions for them [ARCH] (MKT L467; FUTURE-AI-DATA-CENTER-PLAN L50) |
| `nv-stx-storage` (kernel + CP-013/CP-014/CP-016 in process) | Execution worker and placement authority host | Validate every placement/repair proposal against current topology, epochs, protection and pins before commit [ARCH] (MVP §20 L1497; CPD L153); reject writes under old epochs [ARCH] (MVP §12 L973); publish load reports [ARCH] (MVP §12 L898) | Accept a provider fallback to weaker protection [ARCH] (MVP §11 L756, L808); count two mounts or DPUs in one server as independent [ARCH] (MVP §5 L363; §11 L758) |
| `nv-stx-kms` | Dedicated-card member of the shared KMS fleet | Register site/rack/server/power identities through enrollment [ARCH] (MVP §10 L667); place members so one card/server supplies one voter [ARCH] (MVP §10 L676) | Be co-hosted with lb/storage in production placement [ARCH] separate production cards (MVP §1 L10), dedicated by default (MVP §3 L218; §10 L663, L667); colocated KMS is development only (MVP §3 L236); appear as a routing or placement candidate [PROPOSED] |
| `nv-stx-console` | Viewer and rollout scheduler | Use rack tags to schedule rollouts and check rack/EC/quorum before each rolling group [ARCH] (DIST L113, L138) | Treat registration as membership or production admission [ARCH] (ADMIN L58; DIST L88); treat rack tags as device-access authorization [ARCH] (DIST L113); make unregister remove the card from the cluster or erase its data [ARCH] (DIST L96) |
| `nv-stx-verifier` | Device admission authority | Validate evidence freshness, device association and service-key ownership against enrolled inventory [ARCH] (MVP §3 L274) | Let a probe timeout delete data or rewrite membership [ARCH] (MVP §3 L278) |
| Extension host: CP-013 provider | Placement, pool, tiering and request-scoring policy | Propose allocations, capacity management, rack-local routing and rebalancing from shared admitted inventory [ARCH] (CPD L153); run in process for routing [ARCH] (MVP §12 L818); be a signed, qualified product-service module admitted only by the super administrator [ARCH] (MKT L35, L79) | Commit placement; reserve a mount/device per namespace [ARCH] (CPD L153); override eligibility or force affinity [ARCH] (MVP §12 L818) |
| Extension host: CP-016 provider | Scrub/repair/rebalance planner | Plan through the same scoped placement interfaces [ARCH] (MVP §17 L1199) | Drop the last valid protection set or redefine rack identity [ARCH] (CPD L156) |
| `nv-stx-provider@cp-020` (CP-020 publisher and baseline roles; separate process on the nv-stx-lb card, SEAM-19 §3.2, OD-DEP-26; SEAM-16 §3.19.3 `link-mode process`) | Rack telemetry publisher (`RackTelemetryPublisher`) and reliable 1 Hz baseline/discovery service with its assignment planner (`TelemetryBaseline`) | Publisher: run as a resource-bounded companion to the TLS/S3 role, not inside request callbacks, and collect only producers in its own physical `(site, rack)` [ARCH] (MVP §16 L1141); implement the reliable 1 Hz and 30 Hz rack streams, discovery and takeover while CP-006 formats exports and alerts [ARCH] (CPD L129, L160). Baseline: provide the logically namespace-wide reliable 1 Hz baseline/discovery service with qualified failover on approved BlueFields; accept producer checkpoints without depending on any fast publisher being alive; keep its failover placement and checkpoint route free of sole dependency on one fast publisher; it may share an Ingress node only under its own resource budget [ARCH] (MVP §16 L1151); one active member per scope with a designated standby [PROPOSED] (SEAM-18 §3.15) | Bind S3 requests or ownership to an LB [ARCH] (MVP §12 L824); run collection or encoding in S3 request-processing callbacks [ARCH] (MVP §16 L1141); improvise an assignment owner [ARCH] (MVP §16 L1147) |
| Isolated plugin workers | Tenant code | Declare runtime requirements that feed eligibility [ARCH] (MKT L243; DIST L136) | Obtain raw TiKV/PD, pool/block or another namespace's allocation access [ARCH] (MVP §6 L387; §5 L353; ADMIN L296); receive physical inventory, topology or raw placement credentials [PROPOSED] (consistent with opaque handles, MVP §4 L335, and ADMIN L301) |
| `nv-stxctl` | Operator CLI over the management API | Expose node tag inspect/set and cluster/pool/ingress operations [ARCH] (MVP §15 L1077) | Use any channel other than the management API [ARCH] (MVP §3 L173) |
| `nv-stx-plugin`, `pdk-mcp` | Developer tooling on a real card | Record physical inventory in reproduction bundles [ARCH] (MVP §20 L1536); report single-card limits [ARCH] (PDE L41); verify the SSH host identity and intended card against the management inventory [ARCH] (PDE L76); report a missing capacity or hardware prerequisite instead of inventing capacity or substituting a mock [ARCH] (MKT L513) | Simulate multiple failure domains on one card [ARCH] (MVP §3 L232); treat a dead console as permission to select a different card [ARCH] (PDE L76); inject a physical topology fault without session ownership of every affected development resource [ARCH] (PDE L88) |
| HAProxy (third party) | TCP round-robin frontend | Know only approved endpoint membership and minimal health/capacity [ARCH] (MVP §12 L828) | Hold object placement, TiKV credentials or sticky tables [ARCH] (MVP §12 L828, L830) |
| TiKV/PD (third party) | Storage for records; quorum members | Be placed with the advertised failure-domain goal counted by physical member [ARCH] (MVP §11 L806) | Be presented as surviving a failure that removes its quorum [ARCH] (MVP §11 L806) |
| NVIDIA/OEM fleet and platform software (via SEAM-26) | External topology/health and lifecycle source | Supply validated rack/device relationships and fabric pressure as advice, with InfiniBand and Ethernet/RoCE capabilities kept separate and metrics at their real cadence [ARCH] (NVI L119); discover BMC inventory through Redfish service discovery and pinned schemas, never hard-coded paths [ARCH] (NVI L85); name exactly one fleet, network and storage owner per affected resource [ARCH] (ADMIN L366; NVI L142; CPD L179) | Own object placement or bypass nv-stx validation of topology changes [ARCH] (NVI L119); have its best-effort delivery acknowledge reliable rack state [ARCH] (CPD L180); seize an absent owner's role [ARCH] (NVI L131) |
| Operator physical inventory | Ground truth for tag validation | Be the reference tags are validated against [ARCH] (MVP §11 L793) | Be assumed correct by software beyond what it supplies [ARCH] (MVP §11 L793) |

## 3 Contract

### 3.1 Vocabulary

| Term | Meaning | Tag |
|---|---|---|
| Node | One BlueField processor (card) identified by `NodeId` and bound to device evidence; the unit of device admission | [PROPOSED] naming; device admission per card [ARCH] (MVP §3 L260) |
| Instance | One supervised service-role process on a node (`nv-stx-lb`, `nv-stx-storage`, `nv-stx-kms`, ...), identified by an immutable `InstanceId` | [ARCH] (MVP §11 L776) |
| Server | The physical host chassis or compute tray containing one or more nodes; all its nodes share its server ID | [ARCH] (MVP §11 L776) |
| Rack | Physical rack identified by `(site, rack)` | [ARCH] (MVP §11 L791) |
| Site | Data-centre scope of rack names | [ARCH] (MVP §11 L776) |
| Power domain | Optional label naming a known common power failure domain; never evidence of independence by itself | [ARCH] (MVP §11 L791) |
| Correlated dependency | Shared ToR switch, uplink, power feed, cooling or host-exported storage that can remove several domains at once | [ARCH] switch, uplink, power, cooling, fabric (MVP §12 L826, L846; §3 L82); host-exported storage [PROPOSED] (development cards only, §3.4) |
| Rack pool | The shared `1+N` set of admitted `nv-stx-lb` members in one `(site, rack)` | [ARCH] (MVP §12 L822, L840) |
| Ingress group | A namespace's logical selection of eligible members across rack pools | [ARCH] (MVP §12 L822) |
| Infrastructure catalog | Protected infrastructure domain in the shared TiKV/PD deployment holding membership, tags, placement and compatibility state | [ARCH] (MVP §6 L424-L426, L488) |
| Topology snapshot | Immutable, generation-stamped in-memory view of the catalog used by guards and scorers | [PROPOSED] |

### 3.2 Crate layout

```text
crates/nv-stx-topology/                 #![forbid(unsafe_code)]; no I/O except the in-memory cache
  Cargo.toml   [package.metadata.nv-stx]
               seams-owned    = ["SEAM-11"]
               seams-consumed = ["SEAM-02", "SEAM-03", "SEAM-04", "SEAM-08", "SEAM-09", "SEAM-12",
                                 "SEAM-13", "SEAM-19", "SEAM-20", "SEAM-21", "SEAM-26"]
               # SEAM-01 layering: nv-stx-topology is L2. It defines `PathCostSource` and takes
               # `AdmittedDemand` / `PageSummaryRef` / the SEAM-03 outbox frontier (§3.23) as plain input
               # structs so that it needs no same-layer edge to nv-stx-transport, nv-stx-admission or
               # nv-stx-metadata; the only
               # outgoing same-layer edges listed in SEAM-01 layers.toml are -> nv-stx-identity (admission
               # references) and -> nv-stx-net (ListenerRef, ReadinessState) [PROPOSED]
               # (OD-TOP-05); CandidateRole comes from L1 nv-stx-rpc; the SEAM-19 readiness record
               # types come from L1 nv-stx-config (nv_stx_config::readiness, re-exported by the L4
               # nv-stx-runtime; SEAM-01 §3.4) because nv-stx-runtime is L4 (OD-TOP-25 (a)).
               # CapacityVector and AdmittedDemand are defined here (§3.16) and consumed by
               # nv-stx-admission through the listed incoming edge nv-stx-admission -> nv-stx-topology
               # (SEAM-01 §3.3; SEAM-21 OD-ADM-12 (a)); nv-stx-topology has no edge to nv-stx-admission
  src/lib.rs         pub const SEAM_VERSION: &str = "0.5";
  src/ids.rs         InstanceRef shape, generation/epoch semantics (types in nv-stx-types, §3.3)
  src/inventory.rs   Site, Rack, Server, PowerDomain, Node, Instance, Dependency, PoolRef records
  src/report.rs      NodeInventoryReport, Claimed<T>, InventoryClaimSource (ClaimClass from nv-stx-types)
  src/tags.rs        TagStatus, validation of SEAM-02 TopologyTags against OperatorInventory
  src/roles.rs       DeploymentRole (0.5: re-exported from nv-stx-types, where SEAM-02 §3.7 declares it, because
                     L2 nv-stx-net needs it and nv-stx-topology -> nv-stx-net forbids the reverse edge),
                     HardwareRackRole, RoleAssignment, AssignmentDesired, profile matrix
  src/membership.rs  NodeLifecycle, InstanceMembership, HealthStatus (pure state machines)
  src/domains.rs     DomainLevel, Independence, domain resolution
  src/protection.rs  ProtectionPolicy, catalogue, feasibility evaluator (pure)
  src/quorum.rs      voter-placement evaluator (TiKV/PD, KMS, catalog)
  src/profile.rs     ClusterShape, HaClaim, limits
  src/ingress.rs     IngressDesiredState, RackPool, IngressGroup, CapacityVector, AdmittedDemand,
                     surviving-capacity calculator, FrontendMembershipView
  src/safety.rs      offline-safety check for drain, maintenance and rollout groups
  src/placement.rs   PlacementPolicy, MaintenancePlanner, ScopedInventory, AllocationProposal
  src/scoring.rs     RequestScorer, RoutingPolicy, CostInputs, Estimate, PUT preference
  src/load.rs        LoadView: freshness, smoothing, conservative weights
  src/hints.rs       PlacementCache (used by nv-stx-lb), key, entry, NamespaceHintPartition (plain SEAM-03
                     Frontier), invalidation
  src/events.rs      TopologyEvent
  src/snapshot.rs    TopologySnapshot
```

Enforcement points elsewhere carry `// SEAM-11 INV-TOP-NN: <reason>` comments; examples: the kernel
placement guard (`crates/nv-stx-kernel`), the LB route filter (`services/nv-stx-lb/src/route/`), receipt
checks in `crates/nv-stx-object-io`, the agent's tag applier (`services/nv-stx-agent`).

### 3.3 Identity types

Identity types, labels and generation counters are declared in `crates/nv-stx-types` (SEAM-02 §3.2, §3.3, §3.7,
§3.8) because many seams carry them; their topology meaning and minting rules are owned here. Name syntax
(the label grammar) is a SEAM-02 rule (brief §3: DM owns name validation rules); this seam applies it. This
seam declares no identity or generation newtype of its own. It uses SEAM-02 `NodeId`, `NodeLabel`,
`RackKey { site: SiteName, rack: RackName }`, `ServerName` (the server label in `TopologyTags.server`, formerly
SEAM-02's label type `ServerId`) and `PowerDomain`, and the SEAM-02 `TypedId` kinds `NodeId` (`nd`, 0x0010),
`RackId` (`rk`, 0x0014) and the stable `ServerId` (`sv`, 0x0027). The stable `SiteId` (`st`, 0x0028),
`PowerDomainId` (`pw`, 0x0029), `DependencyId` (`dp`, 0x002A) and per-role `InstanceId` (`is`, 0x002B) used in
§3.4 were requested by this seam (OD-TOP-24 option (b)) and are recorded in SEAM-02 §3.2 and declared, with
`InstanceRef`, in `nv-stx-types` (SEAM-02 §3.7) [PROPOSED]. The MVP `instance_id` (MVP §11 L783) is read as the per-card
`NodeLabel`, as in SEAM-02 OD-DM-05 and SEAM-19 `node.toml` (§3.10), following the OD-TOP-24 recommended
option (c); per-role instances carry an `InstanceId` without an operator name.

```rust
// Generations: SEAM-02 §3.8 `Generation<K>` aliases in nv-stx-types (NonZeroU64, first value 1, checked
// next(), JSON decimal string). Existing SEAM-02 rows used here:
//   TopologyGeneration, PlacementGeneration (per namespace),
//   ClusterEpoch ("one authoritative epoch for new allocations", MVP §12 L973)
// SEAM-02 `Generation<K>` aliases requested by this seam and recorded as SEAM-02 §3.8 rows (declared in
// nv-stx-types, never by this seam): InstanceGeneration, NodePlacementEpoch, IngressRevision, MembershipRevision
// SEAM-02 `TypedId` kinds (§3.2 there): NodeId (nd 0x0010), RackId (rk 0x0014), ServerId (sv 0x0027, stable;
// label ServerName), and, recorded at this seam's request (OD-TOP-24 (b)): SiteId (st 0x0028),
// PowerDomainId (pw 0x0029), DependencyId (dp 0x002A), InstanceId (is 0x002B)

// Declared in crates/nv-stx-types next to InstanceId (SEAM-02 §3.7), shape and semantics owned here, so
// that L1 nv-stx-rpc (SEAM-08) and nv-stx-identity (SEAM-13 HELLO transcript) can carry it without a
// dependency on nv-stx-topology
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InstanceRef { pub id: InstanceId, pub generation: InstanceGeneration }
// SEAM-08 uses `InstanceId`/`InstanceRef`; `WorkerInstanceId` is SEAM-16's plugin-worker kind 0x004A
// (one plugin worker process), never a service-role instance.
```

| Identity | Text form | Binary form | Minted by | Rule | Tag |
|---|---|---|---|---|---|
| `NodeId` | `nd_` + 26 Crockford base32 (SEAM-02 §3.2 canonical form) | 16 B random (SEAM-02 `TypedId`) | the card itself (`nv-stx-agent`) on first enabled core startup, together with its management key; never by the operator or the cluster authority; recorded in cluster inventory at enrollment | survives reboot, development-mode entry and exit, console loss and unregister; a replacement card has its own new `NodeId` | [ARCH] card creates its immutable identity (MVP §15 L1017; DIST L85), node endpoint reports it before any cluster authority exists (ADMIN L34), identity retained across development mode (MVP §3 L256; PDE L58; DIST L51); old identity fenced before a replacement is admitted (MVP §17 L1201) and replacement gets fresh admission (ADMIN L319); encoding SEAM-02 |
| `instance_id` = SEAM-02 `NodeLabel` | label, e.g. `bf-instance-017` | label bytes | operator, in `node.toml` (SEAM-19 §3.10) or enrollment desired state | one per card; immutable once registered; never reused within the inventory; bound 1:1 to the card's `NodeId` | [ARCH] immutable instance ID (MVP §11 L776, L783); per-card reading [PROPOSED] (OD-TOP-24 (c); SEAM-02 OD-DM-05) |
| `InstanceId` (SEAM-02 kind 0x002B `is`) | `is_` + 26 Crockford base32 (SEAM-02 §3.2 canonical form) | 16 B random | management authority when a role is first assigned to a card, one per `(NodeId, ServiceRole)` assignment (OD-TOP-24) | immutable; never reused after removal; no operator name (display = the node's `NodeLabel` plus the role) | [ARCH] immutable instance ID (MVP §11 L776); per-role form [PROPOSED] (OD-TOP-02, OD-TOP-24) |
| `site`, `rack`, `server`, `power-domain` labels | SEAM-02 `SiteName`, `RackName`, `ServerName`, `PowerDomain` | stored with stable `SiteId`/`RackId`/`ServerId`/`PowerDomainId` (SEAM-02 kinds `st` 0x0028, `rk` 0x0014, `sv` 0x0027, `pw` 0x0029) | operator | human-readable; rack scoped by site; server names unique in inventory | [ARCH] (MVP §11 L776, L791); stable IDs under names [ARCH] (MVP §16 L1111) |
| `RackKey` | `(site, rack)` | resolved to `(SiteId, RackId)` | derived | the physical rack-pool key | [ARCH] (MVP §12 L840) |

Label rules [PROPOSED] (SEAM-02 grammar for `SiteName`/`RackName`/`ServerName`/`PowerDomain`/`NodeLabel`):
ASCII `[a-z0-9]` at both ends and `[a-z0-9-]` inside, 1-63 bytes, lowercase only (so equality is byte
equality). All MVP examples (`melbourne-dc1`, `rack-07`, `storage-server-012`, `feed-a-b`,
`bf-instance-017`) are valid; operator inventory rows using `.` or `_` are rejected at import with the row
named in the validation report. Site names are unique in the inventory; rack
names are unique within a site and may repeat across sites [ARCH] (MVP §18 L1304); server names are unique
in the inventory [ARCH] (MVP §11 L791); node labels (`instance_id`) are unique in the inventory [PROPOSED]. A rename
changes the display alias only; the stable ID and attribution do not change [ARCH] (MVP §16 L1111).

### 3.4 Inventory records

The logical record types below are owned here; their key bytes and value envelopes in the infrastructure
domain are SEAM-03 (the "cluster routing state" of MVP §6 L488): each record row below names its SEAM-03 §3.4
infrastructure family tag (`MD 0xNN`), and the other TOP families there are `0x09` PlacementGeneration, `0x0B`
IngressGroup (shared with SEAM-12), `0x0C` AggregateHealth, `0x0E` ServiceAssignment and `0x11` TelemetryAssignment
(shared with SEAM-18). Infrastructure records have no outbox; every transaction that changes one of them also
advances RoutingGeneration `0x06` (SEAM-03 §3.4) [PROPOSED]. The infrastructure catalog holds no
namespace object data, object names, ACLs, key material or lock state [ARCH] (MVP §6 L424).

```mermaid
classDiagram
  Site "1" --> "*" Rack
  Rack "1" --> "*" Server
  Server "1" --> "*" Node : contains cards
  Node "1" --> "*" Instance : runs roles
  Node "1" --> "*" PoolRef : DPU-accessible pools (SEAM-04)
  Rack "*" --> "*" Dependency : ToR, uplink, power, cooling
  Server "*" --> "*" Dependency
  Server "*" --> "*" PowerDomain
```

| Record | Field | Type | Notes | Tag |
|---|---|---|---|---|
| `Site` (MD `0x1B`) | `site_id`, `name`, `revision` | `SiteId` (SEAM-02 `st`), `SiteName`, u64 | | [ARCH] site scope (MVP §11 L776) |
| `Rack` (MD `0x1C`) | `rack_id`, `site_id`, `name` | `RackId`, `SiteId`, `RackName` | unique `(site, name)` | [ARCH] (MVP §11 L791) |
| | `hardware_role` | `HardwareRackRole` | descriptive only | [ARCH] (MVP §11 L778) |
| | `approved_for` | set of `DeploymentRole` | racks a namespace may be served from are a subset of approved racks | [ARCH] unapproved racks never serve (MVP §12 L822); field [PROPOSED] |
| | `dependencies` | `Vec<DependencyId>` | ToR switches, uplinks, rack power feeds, cooling | [ARCH] (MVP §12 L826, L846) |
| `Server` (MD `0x1D`) | `server_id`, `name`, `rack_id` | `ServerId` (SEAM-02 stable kind `sv`), `ServerName`, `RackId` | | [ARCH] (MVP §11 L776) |
| | `kind` | `ServerKind` = `StorageServer`, `ComputeTray`, `InfrastructureNode`, `NetworkServicesNode`, `DedicatedKmsHost`, `Other` | a compute tray is a server-level failure domain | [ARCH] tray/server domains (MVP §12 L826); enum [PROPOSED] |
| | `chassis` | `Option<ChassisRef { model: String, serial: String, slot: Option<String> }>` | containing tray/chassis | [ARCH] (MVP §11 L778) |
| | `power_domains` | `Vec<PowerDomainId>` | known common power domains, with evidence ref | [ARCH] (MVP §11 L791) |
| | `operator_inventory_ref` | `Option<String>` | row in the imported operator inventory | [ARCH] validation source (MVP §11 L793) |
| `PowerDomain` (MD `0x1E`) | `power_domain_id`, `label`, `independence_evidence` | `PowerDomainId` (SEAM-02 `pw`), SEAM-02 `PowerDomain` label, `Option<String>` evidence reference | known common power failure domain referenced by `Server.power_domains`; without `independence_evidence` it never counts as independent of another | [ARCH] (MVP §11 L791); record [PROPOSED] |
| `Node` (MD `0x07`) | `node_id`, `label`, `server_id` | `NodeId`, `NodeLabel` (the MVP `instance_id`), `ServerId` | `server_id` absent until tags are valid | [PROPOSED] (OD-TOP-24 (c)) |
| | `dpu_class` | `DpuClass` = `Bf3Dpu`, `Bf4Dpu`, `VeraBf4StxProcessor`, `Unknown` | never inferred from product name (`bluefield` profile only: `DpuClass` stays DPU-only, OD-TOP-26 closed, §3.30) | [ARCH] distinct targets (NVI L11; MVP §19 L1404; CHECK L218); enum [PROPOSED] |
| | `host_class` | `Option<HostClass>` (SEAM-02 §3.7: `GenericX86_64Nvme`, `GenericAarch64Nvme`) | present exactly on a `generic-host` node, absent on `bluefield`; only from the node's declared SEAM-19 §3.28.1 host class (bound to its triple), never from a product, DMI or model string (INV-TOP-37's rule extended to hosts) [PROPOSED] (0.4, OD-TOP-26) | `generic-host` (MVP §24 L1773, L1775) |
| | `sku` | `{ part_number, psid, model_name }` strings | actual DPU SKU | [ARCH] (MVP §11 L778) |
| | `execution_mode` | `String` as reported (e.g. DPU mode) | | [ARCH] (MVP §18 L1316) |
| | `execution_domain` | `DpuArm` (`bluefield`); `HostCpu` (`generic-host` only, 0.4) | host CPU and switch control CPU are never runtimes (`bluefield` profile; a `generic-host` node runs on its own host CPU, §3.30, OD-TOP-26 closed). `HostCpu` on a `bluefield` node is refused: an x86 server hosting a BlueField never runs nv-stx in the `bluefield` profile (SEAM-19 §3.28.1) | [ARCH] server execution boundary is the BlueField processor (MVP §19 L1370, L1388; §3 L82; §12 L826); `generic-host` (MVP §24 L1775) |
| | `lifecycle` | `NodeLifecycle` (§3.9) | | [PROPOSED] |
| | `placement_epoch` | `NodePlacementEpoch` | fenceable | [ARCH] (MVP §17 L1201) |
| | `domain_changed_at` | `TopologyGeneration` | generation at which this node's server/rack/site/power binding last changed | [PROPOSED] (INV-TOP-41) |
| | `tag_status` | `TagStatus` (§3.6) | | [ARCH] (MVP §11 L793) |
| | `profile` | `NodeProfile` = `Production`, `DevelopmentOnly` | dev mode excludes production membership | [ARCH] (MVP §3 L252) |
| `Instance` (MD `0x20`) | `instance_id`, `node_id`, `role` | `InstanceId` (SEAM-02 `is`), `NodeId`, `DeploymentRole` | one per `(node, role)` assignment; display name = node `NodeLabel` + role | [ARCH] (MVP §11 L776); per-role form [PROPOSED] (OD-TOP-24) |
| | `generation` | `InstanceGeneration` | +1 on every process start, re-admission or role re-authorization | [ARCH] fence replaced instances (MVP §12 L973); trigger set [PROPOSED] |
| | `membership` | `InstanceMembership` (§3.9) | | [PROPOSED] |
| | `admission_ref` | SEAM-02 `AdmissionRef { admission, generation, service }` (SEAM-02 §3.13; SEAM-13 §3.3) | current service admission decision lineage and generation (device admission + role authorization) | [ARCH] (MVP §3 L268); type [PROPOSED] |
| | `endpoints` | `Vec<ListenerRef>` (SEAM-12 §3.3 `ListenerRef`) | | [PROPOSED] |
| `Dependency` (MD `0x1F`) | `dependency_id`, `kind`, `label`, `source`, `evidence_ref` | `DependencyId` (SEAM-02 `dp`); `DependencyKind` = `TorSwitch`, `Uplink`, `PowerFeed`, `Pdu`, `Cooling`, `FabricPlane`, `HostExportedStorage`, `Bmc`; `source` = `Operator`, `FleetAdapter`, `Observed` | correlated domains | [ARCH] record actual dependencies (MVP §3 L82; §12 L846); enum [PROPOSED] |
| `PoolRef` (MD `0x08` Pool, shared with SEAM-04) | `pool_id`, `node_id`, `media_class`, `state`, `capacity`, `qualification`, `fs_uuid`, `device_identity`, `controller_ref` | SEAM-04 types; `state` ∈ `discovered`, `approved`, `active`, `draining`, `retired`, plus `degraded`, `read-only`, `failed` | inventory view of CP-014 pools; registered by filesystem UUID and physical device identity, paths are configuration only; state authority per OD-PF-17 | [ARCH] pools record real device/server/rack failure domains (MVP §5 L363); UUID + device identity (MVP §5 L357); lifecycle states (MVP §5 L367); device/controller ownership and failure dependencies recorded (NVI L73) |

```rust
#[non_exhaustive]
pub enum HardwareRackRole { Compute, Storage, Networking, Mixed, Infrastructure }
// [ARCH] compute/storage/networking/mixed (MVP §11 L778); Infrastructure [PROPOSED] (MVP §3 L82 names
// infrastructure-services nodes)
```

Rules for the inventory:

- [ARCH] I/O-card counts, network interfaces and DPU counts are distinct; NICs are attributes of a node,
  never nodes (MVP §19 L1386).
- [ARCH] A GPU rack with client cache drives is not an nv-stx storage rack, and a switch is not an eligible
  publisher because it has a management CPU (MVP §11 L778). Ingress admission of a compute-tray DPU does
  not enroll that tray's cache/boot drives or add metadata voters (MVP §3 L82).
- [ARCH] Record actual rack/tray/power dependencies even when roles share existing hardware (MVP §3 L82).
- [ARCH] Hardware presence does not prove spare capacity or permission to install nv-stx (MVP §19 L1392).
- [ARCH] Ordinary BF4, Vera BF4 STX processors, compute trays and switch CPUs are distinct node classes; an
  STX rack's processor and drive topology is recorded as reported, never assumed (identical BF4 cards or a
  fixed tray/SSD count are not inferred) (CHECK L98; MVP §19 L1379; NVI L11). The OEM bill of materials,
  rack counts and placement are pinned per deployment, not assumed from a published rack type (MVP §19
  L1374; §23 L1678).
- [ARCH] Platform support status is recorded per service and DPF release (for example DPF 26.8.0 lists BF3
  HBN/SNAP GA, BF4 HBN/DTS Beta, BF4 SNAP unsupported); inventory and capability reports never collapse it into a
  generic "BF4 supported" flag, and standalone support and support under DPF are separate dimensions (NVI L11,
  L39). The matrix itself is SEAM-26; this seam stores only the reference.
- [ARCH] Confidential worker, metadata and KMS resources are declared and sized separately from the 64 bulk
  storage nodes (CONF L411); this seam only reserves the `ExecClass` field for them (§3.17).
- [PROPOSED] A development card whose data pool is host-exported storage (the fsp01 card's NVMe-oF disk)
  records a `HostExportedStorage` dependency on the host server; its pools are `DevelopmentOnly` (SEAM-04
  qualification field) and never count toward production protection.

### 3.5 Node inventory report (agent to management authority)

The agent reports what it can observe; the operator supplies what software cannot prove. Three claim types
stay separate in records, APIs and audit [ARCH] (MVP §3 L262).

```rust
use nv_stx_types::ClaimClass; // HardwareMeasured = 1, AdministratorAuthorized = 2, RuntimeObserved = 3; declared in SEAM-02,
                              // semantics SEAM-13 §3.7 (re-exported as nv_stx_identity::claims::ClaimClass)
// HardwareMeasured: backed by a verifier admission result; AdministratorAuthorized: operator tags, operator
// inventory, approved roles; RuntimeObserved: read by the agent or a provider on the running card
pub struct Claimed<T> { pub value: T, pub class: ClaimClass, pub source: InventoryClaimSource, pub observed_at: ObservedAt }
pub struct ObservedAt { pub boot_id: [u8; 16], pub monotonic_ns: u64, pub wall_clock_advisory: Option<u64> }

pub struct NodeInventoryReport {
    pub schema: &'static str,                     // "nv-stx.top.node-inventory-report/1"
    pub node_id: NodeId,
    pub report_seq: u64,                          // strictly increasing per node_id across boots
    pub content_digest: [u8; 32],                 // SHA-256 of the canonical body; unchanged digest = no-op
    pub agent_build: String,
    pub host: HostFacts,                          // OS, kernel, BSP/bf-release, page size, CPU model/count, RAM,
                                                  // observed machine architecture (`uname -m`, 0.4)
    pub dpu: Option<Claimed<DpuFacts>>,           // part number, PSID, firmware, execution mode, dpu_class;
                                                  // present exactly on a `bluefield` node (0.4, OD-TOP-26)
    pub host_class: Option<Claimed<HostClass>>,   // SEAM-02 §3.7; present exactly on a `generic-host` node (0.4)
    pub nics: Vec<Claimed<NicFacts>>,             // ports, link layer, speed; never counted as nodes
    pub storage_discoveries: Option<Vec<Claimed<StorageDiscovery>>>, // only after explicit discovery (SEAM-04)
    pub accelerators: Option<CapabilityReportRef>,// SEAM-10/09 report, only after a data service started
    pub chassis_hint: Option<Claimed<ChassisRef>>,// from a configured BMC/fleet adapter only (SEAM-26)
    pub roles_present: Vec<(ServiceRole, InstanceRef, nv_stx_config::readiness::RoleReadiness)>,
                                                  // SEAM-02 ServiceRole; SEAM-19 §3.11 readiness, homed in L1
                                                  // nv-stx-config and re-exported by nv-stx-runtime (OD-TOP-25 (a))
    pub resident_baseline: Option<ResidentBaseline>, // pre-existing platform services and their footprint
    pub development_mode: DevelopmentModeState,   // SEAM-17/19; production membership forbidden when enabled
}
```

| Rule | Tag |
|---|---|
| The empty core reports host facts only; storage discoveries, accelerator reports and BMC/fleet hints appear only after the explicit operation or adapter that produces them | [ARCH] (MVP §3 L189; NVI L138) |
| Profile shape (0.4, OD-TOP-26 closed (a) refined): a `bluefield` report carries `dpu` and no `host_class`; a `generic-host` report carries `host_class` and no `dpu`. Any other combination is refused (`TOP_REPORT_PROFILE_MISMATCH`, §6), as is a `host_class` whose architecture differs from the node's observed machine. No placeholder DPU facts are ever reported for a generic host, and BlueField interface naming (`p<N>` uplink, `pf<N>hpf`, `en…s<N>` sub-function, `oob_net`, `tmfifo_net`) classifies nothing on a generic host: its NICs are reported unclassified (`other`), still attributes of the node, never nodes. `host_class` is an `AdministratorAuthorized` claim (the node's declared profile), never `RuntimeObserved` or `HardwareMeasured`. On a generic host the instance-store or other data devices stay a SEAM-04 discovery, never inventory, and the empty-core rule above applies unchanged | [PROPOSED] (MVP §24 L1773, L1775) |
| Reports are sent on enrollment, on content change, on reconnect and on explicit refresh; no periodic resend; heartbeats, if enrolled, are a separate configured interval | [ARCH] idle and event-driven rules (MVP §3 L189, L199; §16 L1165); triggers [PROPOSED] |
| Report body ≤ 64 KiB canonical encoding; bounded vectors (≤ 64 NICs, ≤ 256 discoveries) | [PROPOSED] |
| `report_seq` lower than the stored value is ignored; equal seq with different digest is an alarm (`TOP_REPORT_CONFLICT`) | [PROPOSED] |
| `roles_present` carries the SEAM-19 per-role readiness record unchanged; this seam defines no second readiness type and derives selection eligibility from it (§3.9) | [PROPOSED] (SEAM-19 §3.11) |
| A report never changes tags, membership or roles; it only updates observations and may raise `Conflicting` tag status | [ARCH] tags validated against operator inventory (MVP §11 L793); membership needs quorum (MVP §6 L426) |
| An agent-reported executable hash is never shown as a hardware measurement | [ARCH] (MVP §3 L262) |
| Before CP-023 and the cluster authority exist, the report is readable only on the node (`/v1/capabilities`, node `/topology`) with `authority_scope=node` | [ARCH] (ADMIN L34; COV L33) |

Transport: the agent posts the report to the cluster management endpoint (SEAM-12 §3.15; SEAM-12 §3.5 egress
E-20: agent → `agent.mgmt.cluster`, 7445, of the management-authority nodes, which are the nodes assigned
`ClusterManagement`, §3.8) with its `svc` agent identity, SEAM-17 route
`POST /v1/system/nodes/{node_id}/inventory-reports` (§3.20 there); the management authority persists it through
CP-019 `InfraCatalog` (SEAM-03 §3.2). Desired state reaches nodes as signed `NodeDesiredConfig` applied on each
node's `agent.mgmt` (SEAM-12 §3.5 E-21: authority → `agent.mgmt`, 7443; SEAM-17 §3.22). Readiness reports in
§3.16 use the same E-20 path [PROPOSED]. The schema is `node-inventory-report.v1`.

### 3.6 Topology tags and validation

The MVP management configuration shape [ARCH] (MVP §11 L783-L788):

```yaml
instance_id: bf-instance-017
topology:
  site: melbourne-dc1
  rack: rack-07
  server: storage-server-012
  power-domain: feed-a-b
```

The MVP `instance_id` names the card: it is the per-card SEAM-02 `NodeLabel`, the same key SEAM-19 puts in
`/etc/nv-stx/node.toml` (SEAM-19 §3.10) [PROPOSED] (OD-TOP-24 option (c); SEAM-02 OD-DM-05).

[PROPOSED] Node-level desired-state form, equivalent for every role instance on the card (instances inherit
the node's tags; an instance-level `topology` that differs from its node's is rejected as `Conflicting`).
Each assigned role gets one `InstanceId` from the management authority (§3.3); the operator names only the
card:

```yaml
node:
  node_id: nd_0d6x3k9qv1n4h8t2r7m5w0yb6c   # created by the card at first enabled startup (MVP §15 L1017); operator never invents it
  instance_id: bf-instance-017             # per-card NodeLabel (MVP §11 L783; SEAM-19 node.toml)
  topology: { site: melbourne-dc1, rack: rack-07, server: storage-server-012, power-domain: feed-a-b }
  roles: [ingress, storage, metadata-store] # one InstanceId per (node, role), minted by the management authority
```

```rust
// TopologyTags is SEAM-02's: { site: SiteName, rack: RackName, server: ServerName,
//                              power_domain: Option<PowerDomain> } (crates/nv-stx-types/src/topology.rs)
pub enum TagStatus {
    Valid { validated_against: ValidationSource, at: TopologyGeneration },
    Missing { fields: TagFieldSet },         // site, rack or server absent
    Unvalidated,                             // supplied, no operator inventory row to check against
    Conflicting { sources: Vec<ConflictSource> }, // operator inventory, observed chassis, fleet advice disagree
}
pub enum ValidationSource { OperatorInventory { import_id: u64, row: String }, OperatorAttestation { actor: String } }
```

Sources of tags, in precedence order [PROPOSED] within [ARCH] rules: (1) operator edits through
`S/servers` and node `/topology` and the operator inventory import (authoritative, administrator
authorized); (2) tags in enrollment desired state (accepted at enrollment [ARCH] MVP §11 L776); (3) NVP fleet
adapter relationships (advice only; a disagreement makes the status `Conflicting`, never overwrites)
[ARCH] (NVI L119); (4) agent observations such as BMC chassis serial (evidence for conflict detection only).

Validation procedure:

1. All of `site`, `rack`, `server` present, else `Missing` [ARCH] (MVP §11 L793).
2. Labels valid and unique per §3.3 [PROPOSED].
3. The server row in the latest operator inventory places that server in that `(site, rack)`, and the
   node's identity (matched on card serial number; PSID and slot are corroborating fields only, because the
   PSID is shared by every card of one board SKU, e.g. MT_0000000884 on the B3220) is listed in that server, else
   `Unvalidated`; any disagreement between the operator row, observed chassis data or fleet advice gives
   `Conflicting` [ARCH] validate against operator inventory (MVP §11 L793); matching keys [PROPOSED].
4. `OperatorAttestation` (an explicit, audited super-administrator assertion without an inventory row) is
   allowed for development and lab profiles only [PROPOSED].
5. A commit of a valid change advances the topology generation and the node's `domain_changed_at`,
   emits `TopologyEvent::TagsChanged` and writes privileged infrastructure audit [ARCH] (MVP §16 L1091).

The software enforces supplied topology but cannot prove a mislabelled server's location [ARCH]
(MVP §11 L793); confidential-profile customers accept inventory trust or add independent placement evidence
[ARCH] (CONF L212, L445).

### 3.7 Operator inventory import

The architecture requires an operator-maintained physical inventory as the validation reference (MVP §11
L793) but specifies no format. This seam defines it [PROPOSED]; an NVP fleet adapter (NVI-16) may produce the
same document as advice (SEAM-26).

```json
{
  "schema": "nv-stx.top.operator-inventory/1",
  "import_label": "dc1-2026-10-31",
  "sites":   [{ "name": "melbourne-dc1" }],
  "racks":   [{ "site": "melbourne-dc1", "name": "rack-07", "hardware_role": "storage",
                "dependencies": ["tor-07a", "tor-07b", "pdu-07-a", "pdu-07-b"] }],
  "servers": [{ "name": "storage-server-012", "site": "melbourne-dc1", "rack": "rack-07",
                "kind": "storage-server", "chassis": { "model": "...", "serial": "SRV12345", "slot": null },
                "power_domains": ["feed-a-b"],
                "cards": [{ "serial": "MT2345X00001", "psid": "MT_0000000884", "slot": "pcie-3" }] }],
  "dependencies": [{ "id": "tor-07a", "kind": "tor-switch" }, { "id": "pdu-07-a", "kind": "power-feed",
                     "independence_evidence": "doc://power-audit-2026-09" }]
}
```

| Rule | Tag |
|---|---|
| Import is a privileged, audited, idempotent operation keyed by content digest; it produces a validation report and never changes membership | [PROPOSED]; audit [ARCH] (MVP §16 L1091) |
| A card listed in two servers, a server listed in two racks or a duplicate rack name within a site rejects the whole import | [PROPOSED] |
| Power independence is recorded only with `independence_evidence`; distinct strings alone are not evidence | [ARCH] (MVP §11 L791) |
| Every label in the document must satisfy the SEAM-02 grammar (§3.3); offending rows are named in the report and the import is rejected | [PROPOSED] (CT-TOP-53) |
| Import changes that move a validated node to another rack follow the physical-move procedure (§3.18) | [ARCH] (MVP §11 L810) |

### 3.8 Roles

```rust
#[non_exhaustive]
#[repr(u8)]                  // 0.5: the codes of the table below; declared in nv-stx-types (SEAM-02 §3.7)
pub enum DeploymentRole {
    Ingress,                 // nv-stx-lb
    Storage,                 // nv-stx-storage execution + persistence (counts toward the 64-node limit)
    MetadataStore,           // shared TiKV member
    MetadataCoordinator,     // shared PD member
    Kms,                     // nv-stx-kms member
    RackTelemetryPublisher,  // CP-020 publisher role: separate nv-stx-provider@cp-020 process, resource-bounded companion on an Ingress node (MVP §16 L1141; SEAM-18 §3.15; SEAM-19 OD-DEP-26)
    TelemetryBaseline,       // CP-020 baseline role: reliable 1 Hz baseline/discovery and assignment planner (nv-stx-provider@cp-020)
    Frontend,                // nv-stx-frontend: HAProxy hosted on a qualified BlueField (SEAM-19 §3.2)
    Verifier,                // nv-stx-verifier workers when hosted on an admitted card
    Management,              // nv-stx-agent; implicit on every enabled node; never selects the cluster authority
    ClusterManagement,       // assignable: hosts the cluster management authority, the nv-stx-agent router on
                             // `agent.mgmt.cluster` (SEAM-12 0x0007) with nv-stx-provider@cp-023; needs CP-023
                             // installed and a cluster association (SEAM-17 OD-MGT-19 (a))
}
pub struct RoleAssignment { pub node: NodeId, pub role: DeploymentRole, pub instance: Option<InstanceId>,
                            pub desired: AssignmentDesired /* Enabled | Disabled | Draining */, pub revision: u64 }
// Per-role readiness is SEAM-19 §3.11 `RoleReadiness` (process, data readiness, admission); lb pool readiness
// toward HAProxy is SEAM-12 §3.11.1 `ReadinessState`. This seam declares no readiness type of its own.
```

| Role rule | Tag |
|---|---|
| One enrollment/configuration workflow selects LB, storage and KMS roles and their namespace assignments | [ARCH] (MVP §3 L218) |
| Readiness and restart state are per role; an empty node is healthy for management while S3/storage readiness is false | [ARCH] (MVP §3 L236; §20 L1420) |
| Ingress-only nodes own no storage or metadata replicas; adding an ingress role creates no voter, replica or EC fragment | [ARCH] (MVP §1 L10; §12 L822) |
| `RackTelemetryPublisher` exists only on admitted `Ingress` nodes and collects only its own `(site, rack)`; it runs as the separate `nv-stx-provider@cp-020` process, a resource-bounded companion to the TLS/S3 role | [ARCH] (MVP §12 L824; §16 L1141); process form [PROPOSED] (SEAM-19 §3.2, OD-DEP-26; SEAM-16 §3.19.3) |
| `TelemetryBaseline` runs on approved BlueFields with qualified failover; its failover placement and checkpoint route never depend solely on one fast publisher; it may share an Ingress node under its own budget | [ARCH] (MVP §16 L1151) |
| `TelemetryBaseline`: one active member per scope with a designated standby | [PROPOSED] (SEAM-18 §3.15) |
| `Kms` is placed on dedicated cards in production; colocated KMS is development only and never a production key boundary | [ARCH] (MVP §3 L218, L236; §10 L663) |
| `Frontend` may run on qualified BlueFields (a `prod-frontend` card, HAProxy only) or be customer infrastructure; it is sized and counted in end-to-end claims | [ARCH] (MVP §3 L80; §12 L836); `prod-frontend` [PROPOSED] (SEAM-19 §3.3) |
| `MetadataCoordinator` (PD) on three approved DPUs initially, five for a two-failure control-plane target | [ARCH] (MVP §3 L168) |
| Moving roles between approved DPUs does not change S3 behaviour, formats, namespace identity or the metadata authority | [ARCH] (MVP §3 L218) |
| Removing `Storage` first drains/migrates data and metadata responsibilities; disabling `Ingress` drains its connections independently | [ARCH] (MVP §3 L218) |
| Co-hosted roles on one DPU count as one storage node and at most one independent ingress failure domain | [ARCH] (MVP §3 L234) |
| Embedded compute-tray DPUs may hold `Ingress` + `RackTelemetryPublisher` only; `Storage` there needs explicitly enrolled DPU-accessible storage and the complete resource gate | [ARCH] (MVP §19 L1370; §3 L82) |
| Packages deploy only to cards whose admitted roles may execute them | [ARCH] (DIST L136) |
| Role combinations outside the profile's qualified set (matrix below) are rejected (`TOP_ROLE_CONFLICT`) | [PROPOSED] |
| A functional production deployment selects one signed release/profile manifest, one enrollment workflow and one cluster configuration; installing the core alone does not install that functional profile, so a core-only node holds only `Management` | [ARCH] (MVP §3 L175); `Management`-only consequence [PROPOSED] |
| `ClusterManagement` is assigned explicitly, only to nodes with CP-023 installed and a cluster association; its nodes are the "management-authority nodes" that serve `agent.mgmt.cluster` (SEAM-12 0x0007, §3.15), receive E-20 reports and send E-21 desired state (SEAM-12 §3.5), and are listed by the cluster DNS name (SEAM-12 OD-NET-13); it adds no data, ingress or voter role; `Management` stays implicit on every enabled node and selects nothing; until SEAM-17 OD-MGT-19 settles cross-card reach (default: relay over a data card's `agent.mgmt` and SCC), such a node serves cluster routes that need CP-018/CP-019 only if it also runs nv-stx-storage, and `S3Adapter` routes only if it also runs nv-stx-lb. The routes that need CP-018 include every route behind SEAM-14 cluster evaluation. The reason is that SEAM-17 §3.2.1 dispatches to those statically linked handlers over the card-local SCC | [ARCH] the cluster endpoint exists when CP-023 and its authorities are available (ADMIN L34); role and selection [PROPOSED] (SEAM-17 OD-MGT-19 (a), whose open decision this role implements); card-local dispatch limit [PROPOSED] (SEAM-17 §3.2.1, OD-MGT-19) |
| Single-node development may expose the TLS/S3 endpoint directly without HAProxy; it has one publisher, one local baseline service, no independent successor and no production durability claim | [ARCH] (MVP §3 L232) |

**Codes and text forms** (0.5) [PROPOSED]. A `DeploymentRole` crosses a process, record or configuration
boundary only in one of these forms (INV-TOP-51):

| Code (`u8`) | `DeploymentRole` | Text form |
|---|---|---|
| 1 | `Ingress` | `ingress` |
| 2 | `Storage` | `storage` |
| 3 | `MetadataStore` | `metadata-store` |
| 4 | `MetadataCoordinator` | `metadata-coordinator` |
| 5 | `Kms` | `kms` |
| 6 | `RackTelemetryPublisher` | `rack-telemetry-publisher` |
| 7 | `TelemetryBaseline` | `telemetry-baseline` |
| 8 | `Frontend` | `frontend` |
| 9 | `Verifier` | `verifier` |
| 10 | `Management` | `management` |
| 11 | `ClusterManagement` | `cluster-management` |

- Codes follow the declaration order. They are append-only, and 0 is invalid. A retired role keeps its code and text
  form, and neither is ever reused.
- Text forms are lowercase kebab-case, like the profile IDs.
- An unknown code or text is refused, and is never mapped to another role, because a role enables listeners and
  counts toward placement (INV-TOP-50). Parsing accepts no case, spacing or alias variant.
- The type is declared in L0 `nv-stx-types` (SEAM-02 §3.7, 0.21) and re-exported by `nv-stx-topology::roles` (§3.2).
  Its first consumer, `nv-stx-net` (SEAM-12 `EnableCondition::RoleAssigned`), cannot depend on this crate, because
  the same-layer edge `nv-stx-topology → nv-stx-net` already exists (SEAM-01 §3.3). This seam still owns its meaning,
  codes and text forms.

Inventory `HardwareRackRole` is descriptive; only separately admitted services and storage devices confer
serving/placement eligibility [ARCH] (MVP §11 L778).

`DeploymentRole` is the deployment-role view used for placement and counting (the type was called
`ServiceRole` in earlier drafts; `ServiceRole` in this document now always means SEAM-02's process role). It
maps onto SEAM-02's base `ServiceRole` (used in `AdmissionRef`) [PROPOSED]:

| `DeploymentRole` | SEAM-02 `ServiceRole` |
|---|---|
| `Ingress` | `Lb` |
| `Storage` | `Storage` |
| `MetadataStore` | `MetadataTikv` |
| `MetadataCoordinator` | `MetadataPd` |
| `Kms` | `Kms` |
| `Verifier` | `Verifier` |
| `Management` | `Agent` |
| `ClusterManagement` | `Agent` (the router on `agent.mgmt.cluster`) plus the SEAM-13 product-service identity `plugin-worker/q/cp-023` of the `nv-stx-provider@cp-023` process (SEAM-13 §3.20 table); no `InstanceId` of its own, because SEAM-02 mints one per `(NodeId, ServiceRole)` and the node's `Agent` instance serves it (`RoleAssignment.instance = None`) |
| `RackTelemetryPublisher`, `TelemetryBaseline` | no process role of their own: both run in the `nv-stx-provider@cp-020` process, whose identity is the SEAM-13 product-service identity `plugin-worker/q/cp-020` (SEAM-13 §3.20 table) |
| `Frontend` | `Frontend` (SEAM-02 code 10, requested by SEAM-13 §3.12) for `nv-stx-frontend` on an admitted BlueField: `svc` leaf `frontend/q/<ingress-group-id>`, profile `frontend-client-v1`, accepted only on SEAM-12 `lb.readiness` (SEAM-13 INV-ID-48). Customer-managed HAProxy has no `ServiceRole`: its operator-issued certificate chains to a `frontend` trust anchor (SEAM-13 §3.20) |

**Deployment profiles and role-compatibility matrix.** Profile identifiers are the SEAM-19 §3.3
`deployment.profile` values (DEP owns configuration and process placement) [PROPOSED]; the role sets are
[ARCH] (MVP §3 L220-L234; §11 L762); the per-profile cell values are the [PROPOSED] rule set that
`TOP_ROLE_CONFLICT` enforces and must equal SEAM-19 §3.3 (a change updates both documents). `Management` is
implicit in every row. `ClusterManagement` is allowed exactly where SEAM-19 §3.3 places the CP-023 provider. SEAM-19 `console-host` is not an nv-stx card and has no row. Cluster compositions
(`dev-cluster`, `prod-mixed`) are cluster shapes in §3.14, not node profiles.

| Profile (`ProfileId` = SEAM-19 `deployment.profile`) | Card class (SEAM-19 §3.1) | Roles allowed on one node | Counted as | Source |
|---|---|---|---|---|
| `empty-core` | any nv-stx card | `Management` only (core installed, no functional profile) | no data, ingress or voter role | MVP §3 L175; SEAM-19 §3.3 |
| `dev-combined` (former `dev-single`) | `dev-card`: one qualified BF3 or BF4 | `Ingress` + `Storage` + `MetadataStore` + `MetadataCoordinator` + `RackTelemetryPublisher` + `TelemetryBaseline` (local) + `ClusterManagement` (single-node cluster authority with CP-023, OD-TOP-09); optional `Verifier` for functional tests only, never deciding for its own card | one storage node, one ingress domain, one voter per group, `HaClaim::None` | MVP §3 L230, L232, L236; §11 L762; Verifier per SEAM-19 OD-DEP-15, SEAM-13 OD-ID-07 |
| `dev-combined-kms` (former `dev-single` with development `Kms`) | `dev-card` | as `dev-combined` plus a development `Kms` (separate process; never a production key boundary) | as `dev-combined` | MVP §3 L230, L236; §10 L674 |
| `prod-storage` (former `prod-separate`, storage side) | `storage-card` (qualified BF4) | `Storage` + assigned `MetadataStore`/`MetadataCoordinator`; optional `TelemetryBaseline`; optional `Verifier` when no KMS fleet exists (SEAM-13 OD-ID-07; SEAM-19 OD-DEP-15); optional `ClusterManagement` | per role | MVP §3 L225 |
| `prod-ingress` (former `prod-separate`, ingress side) | `ingress-card` (qualified BF4) | `Ingress` + `RackTelemetryPublisher`; optional `TelemetryBaseline`; optional `ClusterManagement` | one ingress domain; never a voter, storage node or execution candidate | MVP §3 L225; §12 L908 |
| `prod-combined` | `storage-card` | `Ingress` + `RackTelemetryPublisher` + `Storage` (+ assigned metadata members); optional `TelemetryBaseline`; optional `Verifier` when no KMS fleet exists (SEAM-13 OD-ID-07; SEAM-19 OD-DEP-15); optional `ClusterManagement` | one storage node and at most one ingress domain; joint-loss budget | MVP §3 L226, L234, L236 |
| `prod-embedded-ingress` | `embedded-ingress` (admitted BF4 in a compute or infrastructure tray) | `Ingress` + `RackTelemetryPublisher` only; `Storage` needs explicitly enrolled DPU-accessible storage and the full resource gate | never a voter, never storage | MVP §3 L82; §19 L1370 |
| `kms-dedicated` (former `prod-kms`) | `kms-card` (dedicated BF3 or BF4) | `Kms` (+ optional `Verifier`) only | one KMS voter | MVP §1 L10; §3 L218, L274; §10 L663 |
| `mgmt-services` | `mgmt-card` | `Verifier`; optional `ClusterManagement` (the `nv-stx-provider@cp-023` process behind the agent router, SEAM-17 OD-MGT-19 (a)) | no data, ingress or voter role | MVP §3 L260, L274; card class SEAM-19 §3.1 (OD-DEP-15) |
| `prod-frontend` | `frontend-card` | `Frontend` (HAProxy) only; the tier may instead be customer infrastructure off-cluster | sized in end-to-end claims; no nv-stx data role | MVP §3 L80, L155; §12 L836 |

### 3.9 Membership and health

Membership is durable state committed by the infrastructure quorum [ARCH] (MVP §6 L426; §12 L973). Health is a
local observation and never changes membership by itself [ARCH] (MVP §3 L278).

**Node lifecycle** (per card)

```mermaid
stateDiagram-v2
  [*] --> Activated: first enabled core startup creates NodeId + management key (MVP §15 L1017)
  Activated --> Registered: console registration (management trust only, ADMIN L58)
  Activated --> Enrolled: node enrollment claim consumed directly (ADMIN L295)
  Registered --> Enrolled: cluster enrollment claim consumed; NodeId recorded in inventory
  Enrolled --> Admitted: verifier admission valid (SEAM-13)
  Admitted --> Member: infra quorum commits membership; tags status recorded
  Member --> Draining: drain requested; offline-safety check passed (3.15)
  Draining --> Member: drain cancelled
  Draining --> Removed: all roles drained; responsibilities migrated
  Member --> Fenced: failure declared or replacement started; placement_epoch fenced
  Draining --> Fenced
  Fenced --> Quarantined: old card returns with stale generations
  Quarantined --> Member: explicit reconciliation + fresh admission
  Fenced --> Removed: explicit operator removal; old identity retired (INV-TOP-49)
  Activated --> Development: local development enable on a fresh card (DEV-0, MVP §21 L1560)
  Registered --> Development: local development enable (no production membership)
  Admitted --> Development: local development enable (no production membership)
  Removed --> Development: drained former production card (PDE L58)
  Development --> Enrolled: development disable + fresh admission path (MVP §3 L256)
  Removed --> [*]
```

| Transition | Guard | Tag |
|---|---|---|
| `[*] -> Activated` | first enabled core startup creates the immutable identity and management key in local protected storage; a dormant preload has no `NodeId` yet; the node endpoint then reports `authority_scope=node` with that `node_id` | [ARCH] (MVP §15 L1017; DIST L85; ADMIN L34) |
| `Activated -> Enrolled` without console | allowed through `S/enrollment-claims` when the cluster authority exists; console registration is never a prerequisite for, nor a grant of, membership | [ARCH] separate paths (ADMIN L58, L295; DIST L88); direct transition [PROPOSED] |
| `Registered -> Enrolled` | registration grants no membership; enrollment binds authenticated enrollment and device evidence before operational access | [ARCH] (MVP §15 L1023; ADMIN L58; ADMIN L295) |
| `Enrolled -> Admitted` | current verifier result for the device; no requester self-approval | [ARCH] (MVP §3 L274) |
| `Admitted -> Member` | infra quorum available; `profile = Production`; storage-node limit respected | [ARCH] (MVP §6 L426; §8 L576) |
| any `-> Development` | no production membership, customer credentials, key leases or storage responsibilities active; refuse rather than erase | [ARCH] (MVP §3 L252; PDE L58; DIST L51) |
| `Member -> Fenced` | failure detection removes it from allocation/endpoint health and fences identity and placement epoch before any replacement is admitted | [ARCH] (MVP §17 L1201) |
| `Fenced -> Quarantined -> Member` | returning old node stays quarantined until membership and storage generations are reconciled; fresh admission | [ARCH] (MVP §17 L1208; §12 L973) |
| `Fenced -> Removed` | replacement card has its own `NodeId` and fresh admission; replacement media have new identities; removing a voter-bearing node is an explicit operator action, never automatic | [ARCH] fresh admission (MVP §17 L1202; ADMIN L319), new media identities (MVP §17 L1203), timeout never rewrites membership (MVP §3 L278); explicit-action rule [PROPOSED] |
| `Member -> Fenced` on expired authorization | role authorization or device admission expired: drain/fence the role including outstanding RDMA while preserving stored replicas and quorum consistency | [ARCH] (MVP §3 L278) |
| any `-> Member` after update or replacement | updated or replacement devices are re-admitted before service resumes; verifier/collateral loss or reference expiry preserves quorum and stored data while fencing ineligible execution | [ARCH] (MVP §3 L278; §18 L1323) |
| `Development -> Enrolled` | `development disable` enters a production-ineligible state; restore verified production state, disable debug access, rotate exposed credentials and re-admit identities/roles before production readiness | [ARCH] (MVP §3 L256; PDE L149) |

**Instance membership** (per role instance)

```rust
pub enum InstanceMembership {
    Declared,        // in desired state; not yet provisioned
    Provisioning,    // namespace assignments, TLS/key refs, scoped metadata access, quotas, grants delivered
    Joining,         // metadata/control and required RDMA reachability being validated
    Active,          // eligible for selection (subject to health and per-request filters)
    Draining { deadline_ms: u64 },
    Drained,
    Fenced { at_generation: InstanceGeneration },
    Removed,
}
pub enum HealthStatus { Ready, Degraded { reason: DegradedReason }, NotReady { reason: NotReadyReason },
                        Suspect { since: ObservedAt }, Unknown /* stale or never reported */ }
```

| Rule | Tag |
|---|---|
| Ingress members are provisioned with authorized namespace assignments, TLS/key references, scoped metadata access, quotas and bounded relay/device grants before serving | [ARCH] (MVP §12 L856) |
| `Joining -> Active` only after metadata/control and required RDMA reachability validate; ingress then enters frontend rotation with bounded slow-start weight | [ARCH] (MVP §12 L856) |
| Readiness covers namespace/TLS configuration, valid service generation, required authority/dependencies and admitted transport capacity; a TCP accept is insufficient | [ARCH] (MVP §12 L858) |
| Readiness uses thresholds and hysteresis; saturation lowers weight/admission, failure removes from selection; invalid authority fails closed | [ARCH] (MVP §12 L858) |
| `Suspect` and `Unknown` exclude the instance from new selection; they never delete data, rewrite membership or reduce replicas | [ARCH] (MVP §3 L278; CONF L276) |
| An instance is removed from selection when its required namespace services cannot meet policy, not only when its port closes | [ARCH] (MVP §12 L864) |
| A restart yields a new `InstanceGeneration`; messages and writes with the old generation are rejected | [ARCH] (MVP §12 L973); trigger [PROPOSED] |
| Only eligible ready executors receive work; partial rollout never reports false cluster readiness | [ARCH] (MVP §15 L1035) |
| Debug stalls on a development node do not stop NIC DMA, physical I/O, cluster leases or retention clocks; a paused instance becomes `Suspect`/`NotReady` and is never reported as drained | [ARCH] (DIST L63; MVP §3 L252) |
| Selection eligibility = instance `Active` and SEAM-19 `RoleReadiness` ready (`data_ready = Ready`, `admission = Admitted` at the current admission generation, process not `Draining`) and current `InstanceGeneration` and node `Member` and (for rack-aware policies) `TagStatus::Valid` | [ARCH] composition of MVP §12 L840, L892, L900; formula [PROPOSED] |

```rust
// crates/nv-stx-topology/src/membership.rs: the formula above as a pure function over the SEAM-19 record
pub fn selection_eligible(m: &InstanceMembership, r: &RoleReadiness /* SEAM-19 §3.11 */,
                          generation_current: bool, node: &NodeLifecycle, tags: &TagStatus,
                          rack_aware: bool) -> bool;
```

Readiness defaults [PROPOSED]: for nv-stx-lb pool readiness the SEAM-12 §3.11.1 evaluator applies: evaluation
every 1 000 ms; transient conditions fall after 2 and rise after 3 evaluations; authority failures fail
closed immediately. `membership.suspect_after_ms` 5 000 stays here (`Suspect` after 5 000 ms without a valid
report).

### 3.10 Generations and epochs

Every row is a SEAM-02 §3.8 `Generation<K>` alias (NonZeroU64, first value 1, checked `next()`, JSON decimal
string): `TopologyGeneration`, `PlacementGeneration` and `ClusterEpoch` are existing SEAM-02 rows;
`InstanceGeneration`, `NodePlacementEpoch`, `IngressRevision` and `MembershipRevision` are SEAM-02 rows recorded
at this seam's request, declared in `nv-stx-types` [PROPOSED]. This seam owns the semantics in the table.

| Name | Scope | Advanced by | Carried in | Checked by | Tag |
|---|---|---|---|---|---|
| `TopologyGeneration` | cluster, monotonic | any committed change to site/rack/server/dependency records or to a node's server binding or tags | membership records, routing hints, protection receipts, telemetry samples, feasibility reports | kernel at publication and replacement; lb cache; telemetry attribution | [ARCH] stored with membership and hints (MVP §12 L840), receipts (MVP §11 L810), telemetry (MVP §16 L1135); scope [PROPOSED] |
| `domain_changed_at` | per node | set to the new `TopologyGeneration` when that node's domain binding changes | node record | receipt and hint validity (INV-TOP-41) | [PROPOSED] |
| `InstanceGeneration` (SEAM-02 §3.8 row, recorded for TOP) | per instance | process start, re-admission, role re-authorization | SEAM-08 HELLO, load reports, `ExecutionRef`, hints' holders | rpc acceptor, kernel | [ARCH] (MVP §12 L973) |
| `NodePlacementEpoch` (SEAM-02 §3.8 row, recorded for TOP) | per node | fencing on failure, replacement or quarantine exit | allocation slots, durability receipts | kernel and CP-014 before write | [ARCH] (MVP §17 L1201) |
| `ClusterEpoch` (SEAM-02) | cluster, monotonic | infra quorum on any membership change that alters allocation eligibility | allocation proposals | kernel placement guard | [ARCH] one authoritative epoch for new allocations (MVP §12 L973) |
| `PlacementGeneration` | per namespace (logical domain) | change of namespace placement policy, approved domain set or eligible pool set | pinned at write step 1, hints, receipts | kernel at publication | [ARCH] pinned (MVP §9 L592), in hints (MVP §12 L882), receipts (MVP §11 L810), authoritative in the database (MVP §6 L500) |
| `IngressRevision` (SEAM-02 §3.8 row, recorded for TOP) | ingress desired state | any desired-state change | frontend membership view, lb config | lb, HAProxy agents | [ARCH] versioned desired state (MVP §12 L856) |
| `MembershipRevision` (SEAM-02 §3.8 row, recorded for TOP) | cluster | any membership transition | snapshots | consumers to detect staleness | [PROPOSED] |

Rules:

- [ARCH] Namespace and lock generations for data authority are separate from the one authoritative epoch
  for new allocations, `ClusterEpoch` (MVP §12 L973); lock generations are SEAM-06.
- [PROPOSED] A receipt or hint stamped with topology generation `G` remains valid for a set of nodes `S` iff
  every node in `S` has `domain_changed_at <= G`, is still `Member`, and its instance generation and
  placement epoch match. This avoids invalidating everything on unrelated topology edits while still
  invalidating anything that touched a moved node (MVP §11 L810).
- [PROPOSED] Wall-clock time is never the ordering key for topology changes; ordering uses generations and
  timestamps are advisory. Rationale: card clocks may be untrustworthy (the fsp01 card boots more than a year
  behind) and the architecture already treats uncertain clocks as unsafe for expiry decisions (MVP §7 L552);
  clock policy is SEAM-06.

### 3.11 Failure-domain model

```rust
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DomainLevel { Pool, Node, Server, Rack, Site }   // protection policies use Server, Rack or Site
pub enum Independence { Independent, SameDomain, Unknown }
pub fn independence(a: NodeId, b: NodeId, level: DomainLevel, s: &TopologySnapshot) -> Independence;
pub fn correlated(a: NodeId, b: NodeId, kinds: DependencyKindSet, s: &TopologySnapshot) -> bool;
```

| Rule | Tag |
|---|---|
| Two mounts/pools on one server never count as independent replicas | [ARCH] (MVP §5 L363) |
| Multiple DPU instances in the same physical server are one server failure domain; the lowest independent level for protection is `Server` | [ARCH] (MVP §11 L758) |
| Separate allocation directories on one filesystem are not separate failure domains; a pool failure affects every resident namespace | [ARCH] (MVP §5 L361) |
| `Unknown` (any tag not `Valid`) is treated as `SameDomain` for counting protection and excludes the node from rack-protected policies | [ARCH] (MVP §11 L793) |
| Rack/site protection needs explicit rack placement rules; node counts alone never establish rack tolerance | [ARCH] (MVP §11 L758) |
| Power independence counts only with operator evidence; label strings alone never do | [ARCH] (MVP §11 L791) |
| Shared ToR switch, uplink or power feed are correlated domains in ingress and placement claims that cover them | [ARCH] (MVP §12 L846) |
| Processes on one card never create independent failure domains | [ARCH] (MVP §3 L223, L232; CPD L267) |
| Labels alone do not establish physical independence; multi-card evidence records shared power, switch, storage and rack dependencies | [ARCH] (PDE L42) |

### 3.12 Protection policies and feasibility

```rust
pub enum ProtectionScheme { Replicas { copies: u8 }, Ec { k: u8, m: u8 } }
pub enum PolicyLabel { SingleDomainDevelopment, NodeOnly, RackAware, SiteAware }
pub struct ProtectionPolicy {
    pub id: ProtectionPolicyId,          // e.g. "ec4p2-rack1"
    pub revision: u32,
    pub scheme: ProtectionScheme,
    pub domain: DomainLevel,             // Server | Rack | Site
    pub tolerated_failures: u8,          // f: simultaneous domain losses advertised at `domain`
    pub min_distinct_domains: u8,        // at `domain`
    pub max_slots_per_domain: u8,        // at `domain`
    pub label: PolicyLabel,
    pub recommended_rebuild_domains: u16,// advisory; reported, not enforced
}
pub struct ProtectionPolicyRef { pub id: ProtectionPolicyId, pub revision: u32 } // used by SEAM-04 receipts
```

Catalogue v1 (append-only):

| `id` | Scheme | `domain` | f | min distinct | max per domain | Label | Source | Tag |
|---|---|---|---|---|---|---|---|---|
| `local-dev` | Replicas{1..n} on one node | Node | 0 | 1 | n | SingleDomainDevelopment | one-node development profile; never HA | [ARCH] (MVP §11 L762) |
| `replica3-server1` | Replicas{3} | Server | 1 | 3 | 1 | NodeOnly | three/four-plus node profiles | [ARCH] (MVP §11 L764-L765) |
| `replica3-rack1` | Replicas{3} | Rack | 1 | 3 | 1 | RackAware | three servers across three racks | [ARCH] (MVP §11 L799) |
| `ec4p2-server2` | Ec{4,2} | Server | 2 | 6 | 1 | NodeOnly | six independent servers | [ARCH] (MVP §11 L800) |
| `ec4p2-rack1` | Ec{4,2} | Rack | 1 | 3 | 2 | RackAware | ≥ 3 racks, ≤ 2 fragments per rack | [ARCH] (MVP §11 L801) |
| `ec4p2-rack2` | Ec{4,2} | Rack | 2 | 6 | 1 | RackAware | six racks, one fragment each | [ARCH] (MVP §11 L802) |

All non-dev policies additionally require every slot on a distinct server [ARCH] (MVP §11 L799-L802).

**Feasibility evaluator** (pure, deterministic; `crates/nv-stx-topology/src/protection.rs`) [ARCH]
algorithmic rule (MVP §11 L795); procedure [PROPOSED]:

```text
check(policy, slots[], snapshot) -> FeasibilityReport
  1. resolve each slot -> (pool, node, server, rack, site); reject if any node not Member/Active,
     pool not active (SEAM-04 state), epoch stale, or (policy.domain >= Rack and tag_status != Valid)
  2. require distinct servers for all slots (non-dev policies)
  3. count c[d] per domain d at policy.domain; require |{d}| >= min_distinct, max c[d] <= max_per
  4. loss = sum of the f largest c[d]
       Ec{k,m}:        require loss <= m                    ("any advertised set removes at most m")
       Replicas{n}:    require n - loss >= 1                ("surviving data")
  5. metadata check (separate, 3.13): the shared TiKV/PD voters serving this namespace's domain and the
     infrastructure catalog survive the same advertised failure class -> Pass | Fail | NotEvaluated
  6. return { data: Pass|Fail(reasons), metadata: ..., per_domain_counts, worst_case_sets, topology_generation }
```

| Rule | Tag |
|---|---|
| Data redundancy and metadata quorum are reported separately; three copies never imply a three-voter group tolerates two losses | [ARCH] (MVP §11 L768) |
| Allocation, replica creation, EC encoding, compaction migration, rebalance and repair all evaluate before committing authoritative placement | [ARCH] (MVP §11 L808) |
| If required racks or capacity are unavailable: reject new protected allocation, or report existing data under-protected; never fall back silently to same-rack placement while reporting full protection | [ARCH] (MVP §11 L770, L808) |
| A node-only policy is labelled `NodeOnly` in every API and report | [ARCH] (MVP §11 L808) |
| A fresh 4+2 stripe is acknowledged only after all six fragments are durable on independent nodes and publication succeeds | [ARCH] (MVP §11 L770) |
| Node join never requires re-encoding the whole cluster; existing objects keep recorded locations; rebalance is bounded and within approved domains | [ARCH] (MVP §11 L772; §12 L973) |
| Repair re-establishes the same policy from eligible shared free capacity without touching another namespace's live data or reservations | [ARCH] (MVP §18 L1304) |
| Rebuild headroom recommendations (not hard requirements): 4+2 one-rack is recommended with ≥ 4 racks holding 8 eligible servers and free capacity distributed so six fragments fit across ≥ 3 surviving racks after one rack fails; 8 nodes concentrated in 3 racks is not automatically sufficient; 4+2 two-rack ordinarily plans 8 racks (one fragment per rack); EC tier recommends ≥ 8 eligible nodes/capacity domains; capacity, network reachability and metadata placement must also pass; reported as `recommended_rebuild_domains`, never as a guarantee | [ARCH] (MVP §11 L804, L766) |
| DOCA EC acceleration only computes parity/reconstruction on buffers; stripe layout, placement, durable acknowledgment, scrubbing, recovery scheduling and membership fencing are nv-stx's; the accelerator owns neither rack placement nor commit durability | [ARCH] (MVP §11 L770; NVI L101) |
| CP-012 supplies EC when selected, CP-013 proposes independent destinations, CP-016 plans scrub/repair/rebalance; the kernel enforces counts/domains, topology generations and receipts at publication and replacement | [ARCH] (MVP §9 L594; §11 L756) |
| EC is M2 (rack-aware DOCA 4+2); M1 uses the declared replicated protection profile | [ARCH] (MVP §21 L1571-L1572; CPD L152) |

### 3.13 Quorum placement (TiKV/PD, KMS, infrastructure catalog)

```rust
pub enum VoterGroupKind { TikvStores, PdMembers, KmsMembers, InfraCatalog }
pub struct VoterGroup { pub kind: VoterGroupKind, pub members: Vec<NodeId> }
pub fn quorum_survives(g: &VoterGroup, level: DomainLevel, f: u8, s: &TopologySnapshot) -> QuorumReport;
// majority = n/2 + 1; independent voters = distinct servers; survive iff n - sum(top f domain counts) >= majority
```

| Rule | Tag |
|---|---|
| Voters are counted by physical member, not per namespace; a card/server supplies one independent voter per group regardless of process or namespace count | [ARCH] (MVP §11 L806; §10 L676) |
| Five voters with one-rack tolerance: no rack holds more than two; two-rack tolerance: any two racks together hold at most two | [ARCH] (MVP §11 L806) |
| KMS: three members for one-member loss, spread over three racks for one-rack loss where those racks exist; five members for two losses; placement and backend survival are separate checks | [ARCH] (MVP §10 L676; §18 L1321) |
| PD: three members initially, five for a two-failure control-plane target; each record has a small replica group | [ARCH] (MVP §3 L168; §6 L385) |
| Qualify quorum and rack/site placement of the shared deployment; account for correlated loss when customer metadata and catalog share it | [ARCH] (MVP §6 L426) |
| Redundancy counts apply separately to each namespace's approved placement and to the actual shared TiKV/PD failure domains | [ARCH] (MVP §11 L758) |
| The global writer-lock authority spans the qualified cluster including the racks/sites in its quorum; an asynchronous backup cluster is not a second lock authority; multi-cluster writes need a separate authority design | [ARCH] (MVP §7 L572; FUTURE-FEATURES L84; AI-DATA-FACTORY-FEATURE-GAPS L262) |
| Majority and survival formula in `quorum_survives` (majority = ⌊n/2⌋ + 1; voters counted per distinct server; survive iff `n - (sum of the f largest per-domain counts) >= majority`) | [PROPOSED] (implements MVP §11 L806) |
| Never claim data EC provides availability when a rack outage destroys database, PD or infrastructure quorum | [ARCH] (MVP §11 L806) |
| How the topology is expressed to TiKV/PD (region replica placement constraints) is CP-019/SEAM-03; the mechanism is qualified in M0 against the pinned TiKV/PD release; this seam only evaluates the resulting placement | [PROPOSED] |

### 3.14 Cluster shapes and limits

| `ClusterShape` | Data | Metadata | Consequence | `HaClaim` | Tag |
|---|---|---|---|---|---|
| `OneNodeDevelopment` | local copies on one BF3/BF4, combined services | single-member TiKV/PD with logical namespace/infrastructure domains; one ingress, one publisher | one physical failure domain; no successor | `None` (status and CLI say so) | [ARCH] (MVP §11 L762; §3 L232) |
| `TwoNodeExperimental` | experimental only | no ordinary 3-member quorum | not production HA | `None` | [ARCH] (MVP §11 L763) |
| `ThreeNode` | 3 copies on distinct nodes | 3 TiKV replicas, 3 PD | one node loss readable when quorum permits; strict 3-copy writes pause | `NodeLoss(1)` for reads only, after qualification; new protected writes report paused | [ARCH] (MVP §11 L764) |
| `FourPlus` | 3 copies on 3 healthy nodes | 3 replicas/PD initially | spare restores write protection after one loss | `NodeLoss(1)` | [ARCH] (MVP §11 L765) |
| `EcTier` | 4+2 on 6 distinct nodes | 5 replicas, 5 PD | ≥ 8 eligible domains recommended | per policy | [ARCH] (MVP §11 L766) |

Cluster compositions (how node profiles of §3.8 combine; moved here from the §3.8 profile matrix, because
they describe a cluster, not one node):

| Composition | Nodes | Consequence | `HaClaim` | Tag |
|---|---|---|---|---|
| `dev-cluster` | several actual BF3/BF4 cards with real fabric/storage links, each in a development profile (`dev-combined`, `dev-combined-kms`) | one domain per physical card/server; no production claim | `None` | [ARCH] (MVP §3 L223); identifier [PROPOSED] |
| `prod-mixed` | BF4 cluster whose nodes each use one of `prod-storage`, `prod-ingress` or `prod-combined` | counted per node; HA/protection still needs multiple independent nodes/racks; placement changes are remotely managed and create no affinity | per shape and policy | [ARCH] (MVP §3 L226-L227); identifier [PROPOSED] |

| Limit | Value | Tag |
|---|---|---|
| Storage nodes (instances with `Storage` role on distinct cards) | ≤ 64 per cluster | [ARCH] (MVP header L6; §8 L576; §19 L1400; FUTURE-FEATURES L84) |
| Ingress-only DPUs, admitted compute clients, dedicated KMS cards | not counted against 64; separately declared limits | [ARCH] (MVP §3 L82; §19 L1400) |
| Qualification sizes | 1, 3, 4, 8, 16, 32, 64 nodes | [ARCH] (MVP §18 L1249) |
| Initial production storage/ingress pools | BF4 only; BF3 is development; mixed generations need separate qualification | [ARCH] (MVP §19 L1408; CPD L59) |
| Declared limits for ingress instances and KMS members | to be measured; placeholder 256 ingress instances and 5 KMS members per cluster | [PROPOSED] (OD-TOP-10) |

The `HaClaim` column is this seam's [PROPOSED] encoding; the shape rows themselves are [ARCH].

`HaClaim` is computed from the shape, the namespace's policy feasibility, the quorum report and the ingress
surviving-capacity report; any `Fail` or `NotEvaluated` yields no HA claim for that dimension [PROPOSED]
composition of [ARCH] MVP §11 L768, L806 and §12 L864.

| HA / availability rule | Tag |
|---|---|
| A 24x7 target requires redundant switches/power paths, storage power-loss protection, a healthy quorum, rolling maintenance and spare capacity; `HaClaim` reports `None` for the 24x7 dimension unless the inventory records redundant switch and power dependencies (with evidence, §3.7) and the offline-safety check passes for a one-node rolling group | [ARCH] prerequisites (MVP §11 L814); evaluation [PROPOSED] |
| The provisional service-availability target is 99.99% for the qualified production profile, to be measured; no achieved SLA or durability nines are asserted; durability is modelled from measured device failure, latent error, repair window and correlated-failure data | [ARCH] (MVP §11 L814); recording location OD-TOP-17 |
| Combined production and mixed placement still need multiple independent nodes/racks for HA/protection; placement changes are remotely managed and create no affinity | [ARCH] (MVP §3 L226-L227) |
| The first MVP is never represented as the full production specification: EC, continuous recovery, full BF4/Rubin production qualification and 64-node operations are later gates | [ARCH] (MVP §1 L42; §21 L1580) |

### 3.15 Offline-safety check (drain, maintenance, rollout groups)

One function answers "can this set of nodes/instances be unavailable at once?" for drains, scale-in, rolling
upgrades, console rollout groups and NVP planned maintenance [PROPOSED]; each caller is required by the
architecture to make this check: drain/scale-in (MVP §12 L860), appliance updates one node at a time with
spare capacity/quorum checks (MVP §15 L1081), rolling groups with rack/EC/quorum checks (DIST L138), planned
maintenance (NVI L43, L146; MVP §3 L212).

```rust
pub struct OfflineSet { pub nodes: Vec<NodeId>, pub instances: Vec<InstanceId>, pub reason: OfflineReason }
pub struct SafetyReport {
    pub topology_generation: TopologyGeneration,
    pub protection: Vec<(ProtectionPolicyRef, Verdict)>,  // existing data stays at least as protected as advertised
    pub quorum: Vec<(VoterGroupKind, Verdict)>,
    pub ingress: SurvivingCapacityReport,                  // 3.16
    pub storage_capacity: Verdict,                         // repair reserve and high-water still met
    pub verdict: Verdict,                                  // Safe | Unsafe(reasons) | Unknown(reasons)
}
pub fn offline_safety(set: &OfflineSet, s: &TopologySnapshot, demand: &AdmittedDemand) -> SafetyReport;
```

`Unknown` is treated as `Unsafe` [ARCH] conservative handling of uncertain domains (MVP §11 L793). Emergency
external containment is handled as a node failure, never as a fabricated successful drain [ARCH] (MVP §3
L212; NVI L146).

### 3.16 Ingress pools, groups and surviving capacity

```rust
pub struct CapacityVector {          // per member, measured; units fixed
    pub https_bytes_per_s: u64, pub requests_per_s: u32, pub tls_handshakes_per_s: u32,
    pub connections: u32, pub relay_buffer_bytes: u64, pub telemetry_collector_units: u32,
}
// Plain input struct defined here; produced by SEAM-21 §3.17.4 in nv-stx-admission through the edge
// nv-stx-admission -> nv-stx-topology (SEAM-21 OD-ADM-12 (a)); consumed by the calculator below and offline_safety
pub struct AdmittedDemand {
    pub group_id: IngressGroupId,
    pub guaranteed: Vec<(OpaqueNamespaceRef, CapacityVector)>, // guaranteed demand only; burst excluded (SEAM-21)
    pub telemetry: CapacityVector,           // CP-020 collector/fan-out and local shard takeover demand
}
pub struct IngressMember {
    pub instance: InstanceRef, pub endpoint: ListenerRef /* SEAM-12 §3.3 */,
    pub weight: u16 /* 25..=256, default 100, max/min ≤ 4: SEAM-12 §3.9 */, pub drain: DrainStatus,
    pub measured_capacity: CapacityVector,   // slow start is SEAM-12 §3.9 `slow_start_s`, not a member field
}
pub struct RackPool {
    pub key: RackKey, pub rack_id: RackId, pub members: Vec<IngressMember>,
    pub min_members: u8, pub desired_members: u8, pub max_members: u8,     // production min >= 2 (1+N, N>=1)
    pub capacity_target: CapacityVector, pub correlated: Vec<DependencyId>,
}
pub struct IngressGroup {
    pub group_id: IngressGroupId,           // opaque; separate from physical tags
    pub namespaces: Vec<OpaqueNamespaceRef>,
    pub rack_pools: Vec<RackKey>,           // approved racks only
    pub failure_policy: IngressFailurePolicy,
    pub capacity_target: CapacityVector,
}
pub struct IngressFailurePolicy {
    pub member_losses: u8,                  // f at member/server level; production one-failure profile: 1
    pub rack_losses: u8,                    // 0 unless a rack-loss claim is advertised
    pub site_losses: u8,                    // 0 unless a site-loss claim is advertised
    pub include_correlated: DependencyKindSet, // e.g. {TorSwitch, Uplink, PowerFeed}
}
pub struct IngressDesiredState {
    pub revision: IngressRevision, pub topology_generation: TopologyGeneration,
    pub rack_pools: Vec<RackPool>, pub groups: Vec<IngressGroup>,
    pub autoscale: Option<AutoscalePolicy>,  // disabled by default
}
```

| Rule | Tag |
|---|---|
| Default deployment: `1+N` active members per participating rack, `G_r = 1 + N_r`, `N_r >= 1` for production, shared across admitted namespace endpoints | [ARCH] (MVP §12 L822) |
| A namespace's ingress group references members of shared rack pools; no separate physical or process pool per namespace | [ARCH] (MVP §12 L822; §1 L34) |
| Racks may use different member counts according to measured capacity; all members serve normal traffic and spare aggregate capacity is the failure reserve; several members on one physical server give no server-failure tolerance; ingress scales independently of storage and metadata | [ARCH] (MVP §12 L822; §1 L34) |
| A live TCP/TLS connection stays on its member (protocol state, not stickiness); requests on it may still choose different workers; aggregate throughput is qualified with enough independent client connections and skew is inspected, never assumed uniform | [ARCH] (MVP §12 L832) |
| Desired state holds group/namespace identity, rack-pool keys, validated topology and generation, member IDs/endpoints, instance generations, failure policy, per-rack min/desired/max, capacity targets, weights and drain status; it lives in the infrastructure catalog without object data | [ARCH] (MVP §12 L856) |
| Valid site/rack/server tags are required to admit a member to a rack-aware production pool; missing/conflicting tags reject admission | [ARCH] (MVP §12 L840) |
| Equal weights by default; bounded capacity weights for heterogeneous members (bounds SEAM-12 §3.9); no affinity | [ARCH] (MVP §12 L832) |
| Membership/config changes persist and are reconciled into every frontend after restart | [ARCH] (MVP §12 L856) |
| Automatic expansion, if enabled, uses only pre-enrolled eligible capacity, rack reserves, namespace admission limits and cooldowns | [ARCH] (MVP §12 L856) |
| One-failure production profile needs at least two independent instances; an `f`-failure claim needs placement across ≥ `f+1` independent domains with usable surviving resources | [ARCH] (MVP §12 L864) |
| Two balancers in one rack never satisfy a one-rack-loss claim | [ARCH] (MVP §12 L846) |
| Collector/fan-out work and local telemetry shard takeover are part of each rack pool's surviving-capacity budget | [ARCH] (MVP §12 L824) |

**Surviving-capacity calculator** [ARCH] rules (MVP §12 L834); generalisation [PROPOSED]:

```text
for each resource dimension x in CapacityVector:
  rack pool r, one-member promise:   D_r[x] <= sum_i C_i[x] - max_i C_i[x]
      (homogeneous case reduces to D_r <= (G_r - 1) * C_r, MVP §12 L834)
  group g: for each advertised failure set S in
      { every single member (and every k-member set up to member_losses),
        every set of rack_losses racks, every set of site_losses sites,
        every correlated dependency in include_correlated (all members sharing it) }:
      surviving[x] = sum of C_i[x] for members not in S (colocated roles use measured shared capacity)
      require surviving[x] >= admitted demand of all namespaces in g [x]
  report worst S per x, shortfall, and the independent-domain count (must be >= f + 1)
```

Membership minimums and the `f+1` rule are necessary but never replace the capacity check [ARCH] (MVP §12
L834). Admitted demand and per-namespace guarantees/burst limits are SEAM-21; this calculator consumes them as
the `AdmittedDemand` struct above (type here, values SEAM-21) [PROPOSED].
Enumerated sets are bounded: `C(R, rack_losses)` with `R ≤ 64` racks gives at most 2 016 sets for two-rack
loss; member-loss sets are not enumerated, because for each dimension `x` the worst `k`-member set is the
`k` members with the largest `C_i[x]` (sorted once per dimension) [PROPOSED]. Frontend (HAProxy) capacity is
a separate tier: its loss is benchmarked separately from nv-stx member loss and both tiers' NIC, CPU, memory
and connection capacity count for standard HTTPS [ARCH] (MVP §12 L836); this calculator covers the nv-stx
tier and takes the frontend tier's qualified capacity as an input bound.

**Frontend membership view** handed to HAProxy agents [ARCH] content limits (MVP §12 L828; COV L69); shape
[PROPOSED]; rendering into HAProxy configuration is SEAM-12:

| Field | Type | Notes |
|---|---|---|
| `view_generation` | `IngressRevision` (SEAM-02 §3.8 alias; JSON decimal string) | |
| `backends[]` | `{ endpoint_group: OpaqueRef, members: [{ endpoint: ListenerRef, weight: u16, state: ReadinessState }] }`, `ReadinessState` = SEAM-12 §3.11.1 `Ready` \| `Draining` \| `NotReady` \| `Maintenance` | every ready member active, none `backup` (MVP §12 L828); `state` is an nv-stx value, its mapping onto HAProxy server/runtime settings is SEAM-12 and is qualified in M0 against the pinned HAProxy release (OD-NET-03) |
| `readiness_endpoint` | per member `lb.readiness` listener (SEAM-12 §3.3 0x0012, protocol §3.11.1) | separate from public S3 (MVP §12 L858) |
| excluded | object keys, placement, TiKV credentials, namespace names beyond opaque refs | [ARCH] (MVP §12 L828, L870) |

**Join and drain sequences**

```mermaid
sequenceDiagram
  participant Op as Operator / nv-stxctl
  participant MA as Management authority (CP-023, infra quorum)
  participant AG as nv-stx-agent (target card)
  participant LB as nv-stx-lb instance
  participant HA as HAProxy agents
  Op->>MA: S/ingress-groups member join (rack pool r)
  MA->>MA: tags Valid? device admitted? role authorized? (INV-TOP-04, -45)
  MA->>AG: signed NodeDesiredConfig rev+1 on agent.mgmt (SEAM-12 E-21; SEAM-17 §3.22): role Ingress, namespace assignments, TLS/key refs, grants
  AG->>LB: start/configure (supervisor channel, SEAM-19 §3.7); LB reports Joining
  LB->>LB: validate metadata/control + required RDMA reachability
  LB-->>AG: RoleReadiness ready (SEAM-19 §3.11; SEAM-12 §3.11.1 conditions)
  AG-->>MA: readiness report (SEAM-12 E-20)
  MA->>HA: FrontendMembershipView gen+1, member weight ramps over slow start (SEAM-12 §3.9)
  Note over LB: Active: every request re-scored, no affinity
  Op->>MA: member drain
  MA->>MA: offline_safety({member}) and pool/group minimums + reserve
  alt unsafe
    MA-->>Op: TOP_DRAIN_VIOLATES_POLICY (add capacity first)
  else safe
    MA->>HA: member state Draining (SEAM-12 ReadinessState; no new connections)
    MA->>AG: NodeDesiredConfig: Ingress Draining{deadline from SEAM-12 drain_bound_s} (SEAM-12 E-21)
    AG->>LB: Drain (supervisor channel)
    LB->>LB: close keep-alive after responses / HTTP/2 GOAWAY; finish admitted work
    LB->>LB: revoke capabilities, drain/fence DMA, release TLS/NIC buffers
    LB-->>AG: DrainProgress {Drained, dma_fenced=true, unresolved=[]} (SEAM-17 §3.21.1)
    AG-->>MA: Drained (SEAM-12 E-20)
  end
```

[ARCH] Never assume a frontend drain empties persistent connections; replacement capacity becomes ready
before removal when needed to preserve the reserve (MVP §12 L860). Slow start (60 s) and drain bound (120 s
default, 900 s maximum) are SEAM-12 §3.9 values; after the drain bound remaining operations are
reconciled/cancelled safely (SEAM-12 §3.11.3).

### 3.17 Namespace placement policy

```rust
pub struct NamespacePlacement {
    pub namespace: OpaqueNamespaceRef,
    pub generation: PlacementGeneration,
    pub default_policy: ProtectionPolicyRef,
    pub approved_racks: RackSelector,           // All | Only(Vec<RackKey>) | Sites(Vec<SiteName>)
    pub residency: Option<ResidencyRule>,       // see §3.29
    pub media_tiers: Vec<MediaClass>,           // SEAM-04 classes allowed for this namespace
    pub security_execution_class: ExecClass,    // Baseline; confidential classes reserved (CONF)
    pub ingress_group: Option<IngressGroupId>,
}
```

| Rule | Tag |
|---|---|
| Operator policy defines shared pool eligibility, residency, service budgets and security execution class; never a namespace-specific filesystem, database, service instance, node or device | [ARCH] (MVP §6 L442; §5 L361; MKT L84) |
| Namespace identity and policy stay independent of physical placement; relocation uses verified copy, generation change, fencing and guards before release | [ARCH] (MVP §6 L442) |
| Logical placement decisions remain with namespace authority; the physical inventory uses opaque handles and capacity/topology | [ARCH] (MVP §4 L335) |
| Never serve a namespace from an unapproved rack | [ARCH] (MVP §12 L822) |
| A namespace provider selection is configuration for a shared provider, never a dedicated instance | [ARCH] (PCFG L54) |
| The shared service fleet is scaled and placed by aggregate capacity, topology and security execution class | [ARCH] (MVP §5 L361) |
| `media_tiers` lists only media classes with an actually implemented destination profile; a lifecycle storage-class transition to an unimplemented tier is rejected | [ARCH] (CPD L115) |
| A tenant administrator never chooses hardware privileges through placement; the authorized placement service arranges artifact availability for tenant installs | [ARCH] (DIST L132, L136) |
| Dataset preparation inputs may narrow the allowed site/rack set but never widen `approved_racks`; rack locality stays preferential and a remote worker can win on measured load | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN L84, L93) |
| `N/placement-policy`, `N/protection-policies`, `B/protection-policy` expose replica count, coding profile, domain constraints, eligibility/reserve and under-protection; conversion publishes verified replacement protection before releasing old records | [ARCH] (ADMIN L298) |

### 3.18 Topology changes, physical moves and tag corrections

```mermaid
sequenceDiagram
  participant Op as Operator / nv-stxctl
  participant MA as Management authority (infra quorum)
  participant AU as Infrastructure audit (SEAM-18)
  participant LB as nv-stx-lb members
  participant K as Kernel + CP-013/CP-016
  participant T as CP-020 / telemetry
  Op->>MA: node /topology set (or operator inventory import)
  MA->>MA: validate (3.6); compute TopologyGeneration G+1; node.domain_changed_at = G+1
  MA->>AU: TopologyEdited{node, old, new, G+1, actor}
  MA-->>LB: TopologyEvent::TagsChanged{node, G+1}
  LB->>LB: drop locality/capacity assumptions for the node's instances; exclude from new selection until revalidated
  MA-->>K: re-evaluate stripes/quorums touching the node (feasibility at G+1)
  K->>K: drain unsafe new allocations; schedule protected migration; report under-protected data
  MA-->>T: split/fence measurement interval at the boundary; reassign producer to new rack publisher
  Note over MA,LB: instance re-admitted to rack-aware pools only after revalidation
```

| Rule | Tag |
|---|---|
| A tag correction or physical move immediately triggers re-evaluation of affected stripes and quorums, drains unsafe new allocations and schedules protected migration | [ARCH] (MVP §11 L810) |
| The obsolete rack label is never counted after the hardware moves; relabelling never manufactures redundancy | [ARCH] (MVP §11 L810; ADMIN L297) |
| Moves/corrections invalidate locality/capacity assumptions, remove unsafe new selection and require revalidation before re-admission; existing operations follow safe-drain rules | [ARCH] (MVP §12 L840) |
| Removing or retagging an ingress member must not silently violate local pool minimums or group failure reserve | [ARCH] (MVP §18 L1311) |
| Telemetry keeps historical attribution: split at the boundary or flag ambiguous; never rewrite history into the new rack | [ARCH] (MVP §16 L1135, L1147) |
| Topology edits re-evaluate protection; they never manufacture fault independence; immutable device/server identities, fail-domain evidence and epochs are preserved | [ARCH] (ADMIN L297) |
| A compute-tray DPU stays tagged in its compute rack even when serving an STX/storage rack; never relabel to improve routing scores | [ARCH] (MVP §19 L1400) |

### 3.19 Failure, fencing, replacement and rejoin

| Step | This seam's obligation | Tag |
|---|---|---|
| Detect | `Suspect` from health; declaration of failure is an explicit, quorum-committed transition by the management authority (operator or configured policy). An automatic policy may only fence (remove from allocation and endpoint health, advance epochs); it never removes TiKV/PD/KMS voters, deletes data or retires the `NodeId` | [ARCH] detect, remove from allocation/endpoint health and fence (MVP §17 L1201); a timed-out probe never deletes data or rewrites database membership (MVP §3 L278); declaration path [PROPOSED] (OD-TOP-07) |
| Fence | remove from allocation and endpoint health; advance `NodePlacementEpoch`; bump `ClusterEpoch`; mark instances `Fenced`; LB caches drop holders; writes under old epochs rejected | [ARCH] (MVP §17 L1201; §12 L969, L973) |
| Replace | new card: `Registered -> Enrolled -> Admitted` with new `NodeId`; desired configuration recovered from the surviving quorum; operational identity/key leases only after role admission | [ARCH] (MVP §17 L1202) |
| Media | replacement media registered with new identities; reused media verified before adoption | [ARCH] (MVP §17 L1203) |
| Rebuild | CP-016 plans resumable tasks prioritising least protected and most referenced data, respecting foreground load, repair reserves and endurance; same placement interfaces | [ARCH] (MVP §17 L1199, L1204) |
| Return to allocation | only after final scrub and confirmation of protection/quorum and backup continuity | [ARCH] (MVP §17 L1206) |
| Old node returns | `Quarantined` until membership and storage generations reconcile | [ARCH] (MVP §17 L1208) |
| Partition | partitioned nodes cannot redefine the cluster or grant writer ownership; isolated members fail closed if they lose required authority | [ARCH] (MVP §12 L973, L846) |
| Catalog unavailable | only operations under a still-valid signed routing/configuration generation and a healthy namespace authority continue; membership/placement changes wait for quorum | [ARCH] (MVP §6 L426) |
| Combined production DPU loss | ingress, storage/transform, telemetry publisher and metadata members are removed together; budgets model the joint event | [ARCH] (MVP §3 L236; §18 L1317) |
| Embedded DPU restart | affects compute client connectivity and ingress together; drain and fence accordingly | [ARCH] (MVP §19 L1398) |
| Local storage failure on a combined node | ingress may choose eligible remote workers only while namespace authority and required metadata stay healthy; a single-node development installation becomes unavailable when those are lost | [ARCH] (MVP §3 L236) |
| Verifier/collateral loss, cached reference expiry, device restart/replacement | preserve quorum and stored data while fencing ineligible execution; no membership rewrite | [ARCH] (MVP §18 L1323) |
| Provider replacement (CP-013/CP-016 swap) | preserves namespace isolation, current topology/protection and safe GC/repair/backup pins | [ARCH] (MVP §18 L1331) |
| Confidential worker replacement | ciphertext is rebuilt on ordinary BlueField workers; replacement confidential workers are re-enrolled, old identities fenced and keys released only after fresh owner approval | [ARCH] (CONF L251) |
| Rolling upgrade of a quorum member | pre-admit the new member, drain the old, preserve quorum and current fencing, then fresh evidence/authorization for the replacement | [ARCH] (CONF L625; MVP §15 L1081) |

Separate runbooks exist for drive failure, DPU failure, complete-server loss, partition and whole-site loss
[ARCH] (MVP §17 L1208); an API cannot act on an unpowered card, so runbooks name BMC/hardware dependencies
[ARCH] (ADMIN L322; COV L69).

### 3.20 Placement and maintenance proposals (CP-013 / CP-016 boundary)

The traits live in `nv-stx-topology` because their arguments are topology types; `nv-stx-extension-api`
re-exports them for provider registration (OD-TOP-05). They are the MVP §20 `PlacementPolicy` /
`MaintenancePlanner` contract family [ARCH] (MVP §20 L1497; CHECK L165).

```rust
pub struct ScopedInventory<'a> {        // opaque, scoped: no paths, no foreign allocations, no object data
    pub snapshot: &'a TopologySnapshot,
    pub pools: &'a [PoolCapacityView],  // OpaquePoolRef, node, media class, usable/free/reserved/live bytes,
                                        // device latency, wear, current load, state
    pub namespace_grants: &'a NamespaceGrantView, // this namespace's grants only
    pub cluster_epoch: ClusterEpoch,    // SEAM-02: the one authoritative epoch for new allocations
}
pub struct AllocationRequest {
    pub namespace: OpaqueNamespaceRef, pub placement_generation: PlacementGeneration,
    pub policy: ProtectionPolicyRef, pub slot_bytes: u64, pub slots: u8,
    pub class: WriteClass,              // ActiveIngest | Manifest | Segment | Repair | Migration
    pub preferred_media: MediaClass, pub ingest_worker: Option<InstanceRef>, pub exclude: Vec<NodeId>,
}
pub struct SlotTarget { pub index: u8, pub node: NodeId, pub instance: InstanceRef,
                        pub pool: OpaquePoolRef, pub node_epoch: NodePlacementEpoch }
pub struct AllocationProposal { pub slots: Vec<SlotTarget>, pub topology_generation: TopologyGeneration,
                                pub cluster_epoch: ClusterEpoch, pub rationale: ProposalRationale }

pub trait PlacementPolicy: Send + Sync {
    fn propose_allocation(&self, req: &AllocationRequest, inv: &ScopedInventory<'_>)
        -> Result<AllocationProposal, PlacementError>;
    fn propose_relocation(&self, req: &RelocationRequest, inv: &ScopedInventory<'_>)
        -> Result<AllocationProposal, PlacementError>;
}
pub trait MaintenancePlanner: Send + Sync {          // CP-016 (repair/rebalance); CP-017 uses the same shape
    fn plan(&self, scope: &MaintenanceScope, inv: &ScopedInventory<'_>) -> Result<Vec<MaintenanceTask>, PlacementError>;
}
/// Implemented in crates/nv-stx-kernel; never by a provider.
pub trait PlacementGuard {
    fn validate(&self, p: &AllocationProposal, req: &AllocationRequest, now: &TopologySnapshot,
                ns: &NamespacePlacement) -> Result<ValidatedPlacement, PlacementReject>;
}
```

Kernel validation (all must pass; failure rejects, never weakens) [ARCH] (MVP §20 L1497; CPD L153; MVP §11
L756):

| # | Check |
|---|---|
| 1 | `cluster_epoch` and `topology_generation` current (or compatible per INV-TOP-41); every `node_epoch` current |
| 2 | every target node `Member`, instance `Active` + `Ready`, current admission; pool `active` (not draining/read-only/failed) |
| 3 | `check(policy, slots)` passes (§3.12), including distinct servers and metadata-quorum verdict |
| 4 | targets are within `approved_racks`, residency, media tiers and security execution class of the namespace |
| 5 | capacity: target pools below high-water; cluster repair reserve preserved; namespace grants/reservations respected (SEAM-21) |
| 6 | no other namespace's allocation or live data referenced |

Allocation inputs and capacity rules:

| Rule | Tag |
|---|---|
| Inputs: usable free bytes, protected reserves, device performance, wear, current load, placement policy | [ARCH] (MVP §5 L363) |
| Order: choose independent nodes/failure domains first, then an eligible allocation in a pool on each node | [ARCH] (MVP §5 L363) |
| NVMe for metadata WAL/SST, manifests, active ingestion and latency-sensitive data; HDD for larger sequential segments and colder data | [ARCH] (MVP §5 L365) |
| Repair reserve sized for the correlated failure envelope plus rebuild concurrency and compaction room; start at 20% planning reserve, then a topology capacity model; count a shared reserve once | [ARCH] (MVP §5 L369) |
| At high-water: stop new allocation to that pool, rebalance gradually, reject writes before losing the ability to repair | [ARCH] (MVP §5 L369) |
| Defaults: pool high-water 80% of usable bytes, low-water (resume) 75%; cluster rejects new protected writes when free capacity in eligible domains falls below the repair reserve | [PROPOSED] (OD-TOP-11) |
| Unallocated capacity is available to admitted workloads; live allocations and guaranteed reservations are never taken from another namespace; a quota edit cannot create bytes | [ARCH] (MVP §5 L363; ADMIN L216) |
| Planners propose from scoped snapshots; the kernel validates ownership, failure-domain/durability, pins/retention and final authority | [ARCH] (MKT L426; ADMIN L299) |
| Relocation reuses repair/drain machinery; no plugin migration framework | [ARCH] (MVP §6 L442) |
| Future context-cache payloads (FP-03) use CP-013 placement proposals within canonical resource authority, not a parallel placement path | [ARCH] (FPC L96; NVI L134) |
| Maintenance jobs (`S/maintenance-jobs`) proposed by CP-013/016/017 are checked by the kernel for generation, pins and protection; API cancellation never drops the last valid copy or reclaims a live buffer early | [ARCH] (ADMIN L299) |
| Write step 1 pins the bucket pipeline, provider profile and authorisation generations with upload identity, writer fence and `PlacementGeneration`; step 2 selects the ingestion worker through CP-013 with the rack-local PUT policy (§3.21) and required hook/provider capabilities; the `AllocationRequest.placement_generation` is that pinned value | [ARCH] (MVP §9 L592-L593); field binding [PROPOSED] |
| Capacity accounting counts every replica, fragment, metadata, staging and retained version; 4+2 EC consumes about 1.5 times the encoded (post-transform) data size before framing/alignment, three replicas consume 3 times | [ARCH] (MVP §5 L369; CONF L363); replica factor [PROPOSED] arithmetic |
| A cluster-level reserve is counted once against its full admitted workload, never per dormant namespace; elastic quotas and thin provisioning create no physical capacity | [ARCH] (MVP §5 L369; ADMIN L216) |

### 3.21 Request scoring and routing policy (CP-013 boundary in nv-stx-lb)

The route engine and its dispatch mechanics are SEAM-08 §3.11; this seam owns the scorer trait, the policy
parameters and the cost-model inputs. CP-013 supplies the scorer in process; there is no tenant-worker RPC
per routing decision [ARCH] (MVP §12 L818).

```rust
pub enum OpKind { Get, RangeGet, Head, List, Search, Lock, Retention, Put, UploadPart, CompleteMultipart,
                  Delete, Copy, UploadPartCopy }
pub struct Candidate { pub worker: InstanceRef, pub node: NodeId, pub rack: Option<RackKey> /* None = unknown */,
                       pub role: CandidateRole /* nv_stx_rpc::route::CandidateRole, SEAM-08 */,
                       pub useful_local_encoded_bytes: u64, pub load: LoadView }
pub struct CostInputs<'a> {
    pub op: OpKind, pub ingress_rack: Option<RackKey>, pub logical_bytes: u64,
    pub pages: &'a [PageSummaryRef],       // from the authoritative lookup (SEAM-03/08)
    pub paths: &'a dyn PathCostSource,     // SEAM-09 PathFacts + measured RTT/uplink congestion
    pub transport_profile: TransportProfileRef,
    pub direct_client: Option<ClientPathRef>, // cuObject: score the client-to-worker RDMA path
}
pub struct Estimate {
    pub worker: InstanceRef,
    pub completion_us: u64,                // GET: time to complete response; PUT: time to durable success
    pub parts: CostParts,                  // queue, source, fabric (per leg), transform, egress, protection, publish
    pub used_unknown_inputs: bool,         // unknown topology/load present -> conservative values were used
}
pub trait RequestScorer: Send + Sync {
    fn estimate(&self, inputs: &CostInputs<'_>, candidates: &[Candidate]) -> Vec<Estimate>;
}
pub struct RoutingPolicy {                 // values shared with SEAM-08 §3.25 keys route.*, load.*, hints.*
    pub mode: RouteMode,                   // RoundRobin | LocalityOnly | LocalityLoad
    pub max_candidates: u8,                // 8
    pub read_max_data_holders: u8,         // 4
    pub read_max_idle_nonowners: u8,       // 2 (one inside, one outside the ingress rack when available)
    pub near_best_band_pct: u8,            // 10
    pub put_rack_local_preference: bool,   // true
    pub min_improvement_pct: u8,           // anti-herding threshold
    pub load_ewma_alpha_permille: u16,
}
```

| Rule | Tag |
|---|---|
| The kernel filters candidates first: namespace membership/authorization, current fencing epoch, health, codec/crypto/EC/RDMA capability, allowed topology, key availability, admission credits, memory budget, required bindings/provider versions and plugin runtime; the namespace's required capability set before load/locality | [ARCH] (MVP §12 L818, L892; CONF L56; MKT L243) |
| An idle worker outside the approved placement/security domain is never a candidate; namespace authority, residency and admitted security class outrank locality or idle capacity | [ARCH] (MVP §12 L872) |
| Every candidate and RDMA peer passes the same admission check; a nonowner needs current device admission, namespace/role authorization, key leases and scratch memory | [ARCH] (MVP §12 L900) |
| Plugin latency/backlog may influence cost but never eligibility or affinity | [ARCH] (MVP §12 L818) |
| Read candidates: ≤ 4 useful data holders, 2 underutilised eligible nonowners, the colocated execution role if present; dedupe; cap 8; rotate idle sampling inside/outside the ingress rack | [ARCH] (MVP §12 L893) |
| Estimates include queue delay, source disk/cache latency, encoded bytes per fabric path, reconstruction, decrypt/decompress rates, worker capacity, client egress, rack boundaries, shared uplink contention and the logical-byte return hop, modelled with measured stage rates and pipeline overlap | [ARCH] (MVP §12 L894) |
| Source-to-worker and worker-to-LB paths are scored separately; unknown topology is not zero-cost local traffic | [ARCH] (MVP §12 L842) |
| The selected ingress member delegates directly to the chosen worker; no mandatory second load-balancer hop in the destination rack; a top-of-rack deployment does not imply all chunks are local | [ARCH] (MVP §12 L844) |
| Replicated bytes are counted once per useful replica; healthy EC scores only the needed data fragments; a parity-only node is not a full owner; degraded reads account for reconstruction fan-in | [ARCH] (MVP §12 L902) |
| Choose by round robin among candidates within 10% of the best estimate, weighted by bounded available capacity; locality preference configurable and observable; ownership never mandatory | [ARCH] (MVP §12 L895) |
| Independent rotating cursors, credit accounting, smoothing and a minimum improvement threshold prevent herding | [ARCH] (MVP §12 L896) |
| HEAD, LIST, search, retention and lock operations pick a healthy low-queue metadata path; chunk ownership gives no benefit; ordered listing and authoritative locks are preserved; a LIST is never fanned out to all 64 nodes over a hashed listing index | [ARCH] (MVP §12 L965; §6 L492) |
| GET and range GET resolve a consistent authorized version, prefer useful local data under the cost policy and pin that version through the response; reads use this scheduler to pick a worker with the required provider/hook profile | [ARCH] (MVP §12 L964; §9 L605) |
| Prefer chunk locality when beneficial and idle execution workers when offload wins; scheduling comparisons include TLS termination and backend RDMA relay costs and choose nonowner offload only when the full path benefits; the scheduler never requires offload when every path is saturated | [ARCH] (MVP §1 L10; §18 L1234, L1306) |
| `get.prepare` hook prefetch/placement hints are advisory; core locality, load and security policy stay authoritative | [ARCH] (MKT L204) |
| A low-load ordinary BlueField worker is eligible for ciphertext operations only, never for decryption because it is idle; the scheduler is charged for the entire disk, fabric, transform and frontend path | [ARCH] (CONF L181) |
| COPY/upload-part-copy may prefer source locality inside the namespace; no blind local-upload rule | [ARCH] (MVP §12 L916, L967) |
| Locality/load routing becomes the default only after workload profiles meet baseline targets; plain round robin and locality-only stay selectable for comparison | [ARCH] (MVP §18 L1306, L1364); default mode `RoundRobin` until then [PROPOSED] (OD-RPC-14) |
| No read preference relaxes Section 11 placement guarantees | [ARCH] (MVP §12 L902) |
| Anti-herding defaults: switch away from the round-robin choice only when the estimate improves by ≥ 5% and ≥ 200 µs; EWMA α = 0.3 on load inputs | [PROPOSED] (OD-TOP-12) |

**Rack-local PUT preference** (PutObject including overwrite, UploadPart) [ARCH] (MVP §1 L38; §12 L906-L916):

| Condition | Decision | Tag |
|---|---|---|
| Eligible same-`(site, rack)` ingestion workers exist and at least one is within the 10% band of the best time-to-durable-success | capacity-weighted round robin among those same-rack workers | [ARCH] (MVP §12 L910) |
| No same-rack worker in the band | best eligible remote worker | [ARCH] (MVP §12 L910) |
| Local saturation, missing staging/target capacity, key/codec constraints, rack/fabric degradation, or a materially faster remote protected-write path | remote worker; record reason | [ARCH] (MVP §12 L910) |
| Unknown or stale local measurements | never treated as available local capacity | [ARCH] (MVP §12 L910) |
| Local admission declines | one bounded remote alternative under the retry rules; never queue indefinitely for local | [ARCH] (MVP §12 L908, L910) |
| Receiving LB is ingress-only and has no admitted same-namespace execution role | it is not a candidate | [ARCH] (MVP §12 L908) |
| Compute-only rack (no eligible worker) | best eligible remote worker; no invented local target; no durability reduction | [ARCH] (MVP §12 L826; §19 L1400) |
| Direct cuObject PUT | score the actual client-to-worker RDMA path; a same-rack control endpoint is not proof | [ARCH] (MVP §12 L912) |
| Each multipart part | per-upload server affinity: Create and every later step (UploadPart, Complete, Abort, UploadPartCopy's part write) run on the storage server holding the upload, never routed per part. As built, in a pool of several targets that is target 0's node until an upload can name its own node (E4b-2): Create takes target 0's least-loaded session that accepts new writes (lb `pick_create`, no PUT preference); later steps use target 0's node even when Joining or Draining (`pick_upload_step`, `Need::Holder`); when membership routes nothing there, a retryable 503 (`DEP_NOT_READY`, `Reselect`), never another server. A single-target pool uses any session | [ARCH] (MVP §12 L916, amended by operator ruling q182, 22 November 2026) |
| Durable placement | independent of ingestion: a local worker stores locally only when the allocator permits; no extra local copy; no dedup chunk moved for routing; success only after full cross-rack protection | [ARCH] (MVP §12 L914; §1 L38) |

The selection reason is exposed (SEAM-08 `SelectionReason`; SEAM-18 metrics) [ARCH] (MVP §12 L910).
Rack-local PUT preference applies only when an eligible ingestion worker is present in the rack [ARCH]
(MVP §19 L1400). Whether the PUT preference stays active while `route.mode = round_robin` (the default
before §18 evidence) is OD-TOP-23; the recommended default keeps it active because MVP §12 L906 states it as
the default.

### 3.22 Load model

Load reports are produced by every `nv-stx-storage` worker and carried by SEAM-08 §3.21. Their meaning:

| Rule | Tag |
|---|---|
| Publish roughly every 250 ms; a report older than 1 000 ms is stale; both are initial tunables to benchmark against DPU overhead | [ARCH] (MVP §12 L898) |
| Tracked inputs: source disk queues, CPU and DOCA queues, transform throughput, memory/buffer availability, NIC/fabric congestion, key-cache readiness, in-flight work, repair reservations | [ARCH] (MVP §12 L898) |
| Stale or missing reports never make a worker look idle: use the last value inflated by a staleness penalty, or probe before admission | [ARCH] (MVP §12 L892); penalty [PROPOSED]: treat stale as `max(last, 90th percentile of fresh peers)` |
| The LB adds its own outstanding reserved credits to a worker's reported in-flight work until the next report reflects them | [PROPOSED] credit accounting (MVP §12 L896) |
| Only namespace service metrics and opaque infrastructure capacity grants are exported; another namespace's object activity stays private | [ARCH] (MVP §12 L898) |
| Scheduling is local; no consensus transaction per route | [ARCH] (MVP §12 L898) |
| The 250 ms load cadence is a control contract separate from 1 Hz/30 Hz telemetry | [ARCH] (MVP §16 L1163) |
| Load reports, routing hints and telemetry never change membership, epochs or writer authority | [ARCH] (MVP §12 L973) |
| External fabric pressure from NVP fleet adapters is timestamped advice with its real cadence | [ARCH] (NVI L119) |

### 3.23 Placement hints and the LB placement cache

Hint content (the routing-hint record family) is SEAM-03; the query and invalidation messages are SEAM-08
§3.20. This seam owns the cache inside `nv-stx-lb` (`nv_stx_topology::hints::PlacementCache`).

```rust
pub struct PlacementCacheKey {
    pub tenant: TenantId, pub namespace: NamespaceId, pub bucket: BucketId,
    pub key: ExactObjectKey,              // exact S3 key bytes; compared byte-for-byte
    pub generation: InternalGenerationId, // immutable internal generation, never public versionId alone
    pub page: PageIndex,                  // range/page
}
pub struct PlacementCacheEntry {
    pub holders: SmallVec<[HolderHint; 4]>, // InstanceRef, useful local encoded bytes, Replica|EcData|EcParity
    pub layout: LayoutSummary,              // codec / EC layout
    pub placement_generation: PlacementGeneration,
    pub topology_generation: TopologyGeneration,
    pub expires_at_mono_ns: u64,            // local monotonic fill time + min(LbReadPlan.ttl_ms, hints.max_ttl_ms)
    pub confidence: u8,                     // 0..=100
}
pub struct NamespaceHintPartition {         // the cache partition of one namespace assigned to this LB member
    pub namespace: NamespaceId,
    pub frontier: Vec<(u16, u64)>,          // SEAM-03 §3.12 `Frontier` in plain form: (outbox partition, `commit_order`
                                            // reached by SubscribeInvalidations { namespace, from }); nv-stx-lb maps it
                                            // at the C2 boundary, so nv-stx-topology needs no edge to nv-stx-metadata
    pub bytes: u64,                         // accounted against hints.cache_bytes_per_namespace
}
```

| Rule | Tag |
|---|---|
| Bounded, in-memory, namespace-private; key is `(tenant, namespace, bucket, exact key, immutable internal generation, range/page)`; never keyed by public `versionId` alone; successive `null` versions never conflated | [ARCH] (MVP §12 L882; §6 L494) |
| Values: candidate worker IDs, expected useful local encoded bytes, codec/EC layout, placement generation, expiry, confidence | [ARCH] (MVP §12 L882) |
| No key material, plaintext, ACL grants or raw RDMA descriptors; never in the shared catalog, public responses or another namespace's cache | [ARCH] (MVP §12 L882; §12 L952) |
| A hit never substitutes for current authorization, head resolution or a valid metadata lease; a miss never proves `NoSuchKey` | [ARCH] (MVP §12 L882) |
| The cache is consulted after authoritative version resolution; routing reuses the GET's own manifest lookup; no second TiKV lookup solely for routing; batch per bounded streaming window | [ARCH] (MVP §12 L884) |
| Small top-candidate summaries per page plus optional hot-object summaries; never an object-by-64-node table or a full manifest scan before the first byte | [ARCH] (MVP §12 L884) |
| Invalidations from committed publication, relocation, repair and namespace/membership changes arrive via the private outbox; coalesced, refreshed lazily; outbox gaps, reconnects and expiry invalidate or trigger bounded refresh | [ARCH] (MVP §12 L886) |
| The cache consumes SEAM-03 class `routing.invalidate` from SEAM-08 `SubscribeInvalidations` (C2 method 3); `limits.changed` arrives on the same stream for SEAM-21 LB limit terms and never touches this cache | [PROPOSED] (SEAM-03 §3.16; SEAM-08 §3.20; SEAM-21 §3.11) |
| Gap detection is per SEAM-03 outbox partition: `commit_order` is gap-free per partition (SEAM-03 §3.12), and each SEAM-03 `InvalidationDelivery::Batch` carries the `Frontier` it starts from (`from`) and the one it reached (`reached`), so delivered events need not be consecutive; a gap is a batch whose `from` for any partition differs from `NamespaceHintPartition.frontier` for that partition, or `ResetRequired { resume_from }`, which the adapter also sends for the SEAM-03 §3.12 `MD_FEED_GAP` condition | [ARCH] gaps invalidate (MVP §12 L886); mechanism [PROPOSED] |
| Validity at use: holder instance generation current, holder `Active`, holder node `domain_changed_at <= entry.topology_generation`, not expired; otherwise treat as a miss | [PROPOSED] (INV-TOP-41) |
| On an outbox gap in any partition of a namespace's frontier, or on reconnect, drop that namespace's cache partition and resubscribe from the frontier the adapter returns (`ResetRequired.resume_from`, or the last `reached` after a reconnect) | [PROPOSED] |
| On miss, stale hint or index lag: use current authoritative metadata, else health/load-aware round robin; fallback never bypasses authorization/quorum or invents a placement; recheck fragment identities, generations and checksums before use | [ARCH] (MVP §12 L886) |
| Per-namespace memory accounting; default 8 MiB per namespace partition (SEAM-08 key `hints.cache_bytes_per_namespace`); global cap per LB process 64 MiB on the BF3 development profile and measured for BF4; entries evicted LRU within a partition, partitions above their fair share evicted first | [ARCH] namespace-accounted bounded caches (MVP §12 L872, L866); values [PROPOSED] |
| Entry TTL = min(server `ttl_ms` (SEAM-03 `LbReadPlan.ttl_ms`, relative to the response; no absolute time crosses the adapter), `hints.max_ttl_ms` 60 000), converted to the LB's monotonic clock at receipt | [PROPOSED] (SEAM-03 §3.16; SEAM-08 INV-RPC-27) |
| LB restart starts with an empty cache; correctness unaffected | [ARCH] (MVP §18 L1309) |
| Confidential profile: hints outside the boundary carry only opaque storage references and bounded capabilities | [ARCH] (CONF L179; CONF L66) |
| Cache hits, vendor metadata and network addresses never bypass namespace identity or current source authority | [ARCH] (NVI L156; MVP §6 L426) |
| Hints are produced only by the CP-019 metadata adapter from verified authority; no separate location store exists; the LB has no raw TiKV/PD credential | [ARCH] (MVP §12 L880; §3 L128-L129) |

### 3.24 Embedded and compute-tray ingress profile

| Rule | Tag |
|---|---|
| Ingress and its rack telemetry publisher may run on an admitted BF4 in a compute or infrastructure tray, on the DPU Arm domain only | [ARCH] (MVP §3 L82; §1 L36) |
| Never on NVLink or Spectrum switch control CPUs, nor on the host Vera CPU | [ARCH] (MVP §12 L826; §3 L82; CHECK L217) |
| `1+N` members on distinct qualified tray/server domains; shared rack power, cooling and fabric dependencies modelled | [ARCH] (MVP §12 L826; §19 L1398) |
| Inventory records actual rack/tray/DPU SKUs and enabled Arm execution modes, the operator/OEM-supported install and upgrade path, approved OS/BSP/firmware/DOCA and the resources reserved for mandatory networking/security functions before admission; the owner of flow rules, port configuration and device lifecycle is named first | [ARCH] (MVP §18 L1316; §19 L1392, L1394) |
| Tray cache/boot drives are not enrolled as storage; no metadata voters added | [ARCH] (MVP §3 L82) |
| Installed compute-tray DPUs are possible ingress/telemetry hosts subject to admission; a DPU-equipped network-services node is conditional until its bill of materials is established | [ARCH] (MVP §19 L1378, L1388) |
| Physical rack truth is preserved (§3.18) | [ARCH] (MVP §19 L1400) |

### 3.25 Management surfaces (routes are SEAM-17; bodies defined here)

| Route (ADMIN expansions `S = /v1/system`, `N = /v1/namespaces/{namespace_id}`) | TOP body / action | Authority | Stage | Tag |
|---|---|---|---|---|
| node `/topology`, `/roles`, `/capabilities`, `/services` | local node view (`authority_scope=node`), role readiness, service start/drain/restart | node administrator | M0 contract, DEV-0 | [ARCH] (ADMIN L34, L295; COV L33) |
| `/v1/system/nodes`, `/v1/system/racks` | cluster inventory and rack summaries | super administrator | M1 | [ARCH] routes and authority (ADMIN L138, L80); M1 stage (COV L50; MVP §21 L1571) |
| `S/sites`, `S/racks`, `S/servers` | site/rack/server CRUD, tag edits, validation reports, operator inventory import (proposed sub-resource) | super administrator | M1 rack tags | [ARCH] (ADMIN L297; COV L50); import [PROPOSED] |
| `S/membership` | join/drain/remove/replace actions; `SafetyReport`; topology validation reports | super administrator | M1 | [ARCH] route and actions (ADMIN L297); M1 stage (COV L50; MVP §21 L1571) |
| `S/storage-pools` | pool list/detail/config with allocation/health; failure-domain view | super administrator; CP-013/014 | M1 | [ARCH] (ADMIN L296; COV L38, L113) |
| `S/ingress-groups` (+ `/routing-policy`, `/capacity`, `/health`, `/frontend-config`, `/routing-diagnostics`) | `IngressDesiredState`, `SurvivingCapacityReport`, `FrontendMembershipView`, scoped routing explanations; no affinity toggle | super administrator; delegated namespace overrides | M1 replicated/rack routing; M2 EC-aware; M3 scale | [ARCH] (ADMIN L301; COV L51) |
| `N/placement-policy`, `N/protection-policies`, `B/protection-policy` | `NamespacePlacement`, `ProtectionPolicyRef`, `FeasibilityReport`, under-protection | namespace delegates within admitted infrastructure | M1 replicas; M2 EC | [ARCH] (ADMIN L298; COV L49) |
| API-B18 reports | placement feasibility/reserve, affected protection/quorum status, re-evaluation jobs | system inventory authority | M1 tags; M2 EC placement; M3 failure scale | [ARCH] (COV L50) |
| `S/recovery-plans`, node replacement | replacement enrollment and member jobs | explicit recovery authority | M1 basic | [ARCH] (ADMIN L319; COV L54) |
| `nv-stxctl` groups `cluster`, `node`, `pool` | e.g. `nv-stxctl node tags get\|set` (SEAM-17 §3.24.2 grammar), `nv-stxctl cluster membership drain <instance>`, `nv-stxctl cluster topology validate`, `nv-stxctl cluster ingress-group capacity <group>` | as above | M1 | [ARCH] groups (MVP §15 L1077); verbs [PROPOSED] |

[ARCH] The node endpoint never presents node inventory as the complete cluster inventory and never turns an
unavailable cluster request into a local mutation (ADMIN L34). [ARCH] Read/write placement, epochs and
receipt creation are not exposed as management operations (COV L25).

### 3.26 Topology events

```rust
#[non_exhaustive]
pub enum TopologyEvent {
    TagsChanged { node: NodeId, generation: TopologyGeneration },
    NodeMoved { node: NodeId, from: RackKey, to: RackKey, generation: TopologyGeneration },
    MembershipChanged { instance: InstanceRef, from: InstanceMembershipTag, to: InstanceMembershipTag,
                        revision: MembershipRevision },
    InstanceFenced { instance: InstanceRef, node_epoch: NodePlacementEpoch },
    ClusterEpochAdvanced { epoch: ClusterEpoch },
    PoolStateChanged { pool: OpaquePoolRef, state: PoolStateTag },
    IngressRevisionChanged { revision: IngressRevision },
    ProtectionReevaluation { scope: ReevaluationScope, generation: TopologyGeneration },
}
```

| Sink | Content | Tag |
|---|---|---|
| Privileged infrastructure audit (SEAM-18) | enrollment/removal and every topology edit with actor and old/new values | [ARCH] (MVP §16 L1091) |
| Namespace outboxes (SEAM-03) | scoped hint invalidations as SEAM-03 class `routing.invalidate` (emitted by the kernel, SEAM-03 §3.6.6), only to namespaces whose placements reference affected nodes, without other namespaces' data | [ARCH] (MVP §12 L886); class name [PROPOSED] (SEAM-03) |
| Management event stream to agents/lb | revision numbers only; consumers fetch the new snapshot; infrastructure records have no outbox, and the same transaction advances RoutingGeneration `0x06` (SEAM-03 §3.4) | [PROPOSED] |
| Cluster routing logs | only minimum opaque routing/health information, no object names or payloads | [ARCH] (MVP §16 L1089) |

### 3.27 Telemetry obligations (names and streams are SEAM-18)

| Measure | Tag |
|---|---|
| Per-rack capacity, fragment counts, under-protected stripes, quorum risk and rebuild progress through console, CLI and telemetry | [ARCH] (MVP §11 L810) |
| Per-rack pool and cross-rack group desired/ready/draining counts, validated topology generation, connection/byte skew, worst-case surviving capacity, reserve shortfall, join/drain duration, cold-cache recovery; alert before a tier or pool exhausts its reserve | [ARCH] (MVP §16 L1101) |
| Local vs remote-rack worker choices, encoded inter-rack fetch bytes, expanded relay bytes, uplink congestion; PUT local-selection/remote-override reasons | [ARCH] (MVP §16 L1101, L1103) |
| Placement-cache hit/staleness, route-decision latency, predicted vs actual completion (namespace-private) | [ARCH] (MVP §16 L1099) |
| Live views "Rack topology and service placement" and "Data protection placement" are built from this seam's snapshot and committed placement aggregates; every frame carries topology generation; names are display aliases | [ARCH] (MVP §16 L1111, L1115-L1116, L1123) |
| Placement aggregates come from committed allocation/publication/reclamation/migration events plus periodic reconciliation against namespace-private metadata and physical inventory; never a scan of every manifest per refresh; staging and migration copies are distinguished from committed protected data; incomplete totals are marked | [ARCH] (MVP §16 L1123; §18 L1313) |
| Source and destination topology generations are attached at measurement time; a rack-pair matrix describes endpoint traffic and is separate from mapped physical-link utilization; redundant paths are never inferred from rack names | [ARCH] (MVP §16 L1135) |
| Topology is event-driven; capacity/placement fields carry their own as-of time | [ARCH] (MVP §16 L1165) |
| Rack-pair cardinality ≤ R×R per fixed dimension set | [ARCH] (MVP §16 L1137) |

The CP-020 producer-shard assignment descriptor (namespace scope, site/rack IDs, topology generation, shard
IDs, publisher endpoints, successors) is SEAM-18; it is derived from this seam's rack-pool membership and
topology generation [ARCH] (MVP §16 L1143-L1147). The inputs this seam guarantees to that derivation [ARCH]
(MVP §16 L1141-L1147; CPD L160): the set of admitted, `Active` `Ingress` members per `(site, rack)` (one
logical producer shard per active rack-local LB, whole producer streams assigned by a stable capacity-aware
mapping); the designated same-rack successor for each member in production (none in `dev-combined`); and a
`TopologyEvent` on every membership, drain, failure or topology change, which is when assignments change. It
also supplies the approved BlueFields assigned `TelemetryBaseline`, placed so that neither the baseline's
failover nor the checkpoint route depends solely on one fast publisher [ARCH] (MVP §16 L1151), with one active
member per scope and a designated standby [PROPOSED] (SEAM-18 §3.15). Both CP-020 roles run in the
`nv-stx-provider@cp-020` process, a resource-bounded companion on the card (MVP §16 L1141; SEAM-19 §3.2,
OD-DEP-26), not inside the nv-stx-lb process. If
the assignment authority or every publisher in a rack is unavailable, no new owner is improvised (SEAM-18
falls back to the one-second baseline). Vendor best-effort telemetry never acknowledges reliable rack state
[ARCH] (CPD L180).

### 3.28 Tunables

All are versioned audited configuration delivered by the agent [ARCH] (MVP §15 L1077). Schema:
`schemas/config/topology.v1.schema.json`; `route.*`, `load.*`, `hints.cache_bytes_per_namespace` share
values with SEAM-08 §3.25 (meaning owned here).

| Key | Default | Bounds | Tag |
|---|---|---|---|
| `topology.require_valid_tags_for_rack_policy` | true | fixed | [ARCH] (MVP §11 L793) |
| `membership.readiness.check_interval_ms` / `fail_threshold` / `recover_threshold` | 1 000 / 2 / 3 | 250..10 000 / 1..10 / 1..20 | [PROPOSED]; equal to the SEAM-12 §3.11.1 evaluator values for nv-stx-lb pool readiness (transient conditions only; authority failures fail closed immediately) |
| `membership.suspect_after_ms` | 5 000 | 1 000..60 000 | [PROPOSED] |
| Ingress slow start, drain bound and member weights (`slow_start_s`, `drain_bound_s`, weights) | NET-owned (SEAM-12 §3.9) | NET-owned (SEAM-12 §3.9) | not keys of this seam |
| `ingress.autoscale.enabled` / `cooldown_s` | false / 600 | | [ARCH] optional (MVP §12 L856); values [PROPOSED] |
| `pool.high_water_pct` / `pool.low_water_pct` | 80 / 75 | 50..95 | [PROPOSED] |
| `cluster.repair_reserve_pct` | 20 (planning) | replaced by capacity model | [ARCH] (MVP §5 L369) |
| `route.mode` | `round_robin` until §18 evidence | `round_robin`, `locality_only`, `locality_load` | [ARCH] gate (MVP §18 L1364); default value [PROPOSED] (OD-RPC-14) |
| `route.max_candidates` / `read_max_data_holders` / `read_max_idle_nonowners` | 8 / 4 / 2 | tuning values | [ARCH] (MVP §12 L893) |
| `route.near_best_band_pct` | 10 | 0..100 | [ARCH] (MVP §12 L895, L910) |
| `route.put.rack_local_preference` | true | | [ARCH] (MVP §12 L906; §15 L1077) |
| `route.min_improvement_pct` / `route.min_improvement_us` | 5 / 200 | | [PROPOSED] |
| `load.interval_ms` / `load.stale_after_ms` | 250 / 1 000 | initial tunables | [ARCH] (MVP §12 L898) |
| `load.ewma_alpha_permille` | 300 | 50..1 000 | [PROPOSED] |
| `hints.cache_bytes_per_namespace` / `hints.cache_bytes_total` / `hints.max_ttl_ms` | 8 MiB / 64 MiB (BF3 dev) / 60 000 | bounded | [ARCH] bounded (MVP §12 L882); values [PROPOSED] |
| `limits.max_storage_nodes` | 64 | fixed for this product version | [ARCH] (MVP §8 L576) |

### 3.29 Supporting types (closing names used above)

All [PROPOSED] unless a row cites the architecture. Enums are `#[non_exhaustive]`; unknown values received
from a newer peer are treated as the most conservative value listed first.

```rust
// Inventory provenance; distinct from SEAM-13's `ClaimSource` (evidence-claim source) by name and purpose
pub enum InventoryClaimSource { Verifier { admission_ref: AdmissionRef }, OperatorInventory { import_id: u64 },
                       OperatorEdit { actor: PrincipalRef }, AgentProbe { probe: &'static str },
                       FleetAdapter { adapter: AdapterRef, as_of_unix_ms: u64 } }   // claim classes: MVP §3 L262
// No readiness-component struct here: the MVP §12 L858 readiness content (namespace/TLS configuration,
// service generation, authority/dependencies, admitted transport capacity) is evaluated by SEAM-12 §3.11.1
// (`ReadinessInputs`) for lb pools and reported per role through SEAM-19 §3.11 `RoleReadiness`.
pub enum NotReadyReason { ConfigPending, GenerationStale, AdmissionMissing, AuthorityUnreachable,
                          DependencyMissing, TransportUnavailable, Draining, DevelopmentMode }
pub enum DegradedReason { Saturated, PartialTransport, PoolDegraded, ReserveLow }  // lowers weight, never removes
pub enum DrainStatus { None, Draining { since: ObservedAt, deadline_ms: u64 }, Drained }
pub struct AutoscalePolicy { pub enabled: bool /* false */, pub cooldown_s: u32 /* 600 */,
                             pub max_add_per_rack: u8 /* 1 */, pub pre_enrolled_only: bool /* always true, MVP §12 L856 */ }
pub enum ResidencyRule { Sites(Vec<SiteName>), Racks(Vec<RackKey>) }   // intersected with approved_racks
pub enum ExecClass { Baseline /* only value accepted by a baseline build */, Reserved(u16) /* CONF; rejected */ }
// uses nv_stx_rpc::route::CandidateRole { DataHolder, Nonowner, Colocated, SameRackIngest, RemoteIngest,
//      MetadataPath } (SEAM-08 owns worker selection); this seam declares no candidate-role enum
pub enum OfflineReason { Drain, ScaleIn, RollingUpgrade { group: u32 }, PlannedMaintenance { owner_task: String },
                         RolloutGroup { rollout_id: String } }
pub enum Verdict { Safe, Unsafe(Vec<ReasonCode>), Unknown(Vec<ReasonCode>) }  // Unknown handled as Unsafe
pub enum HaClaim { None, NodeLoss(u8), RackLoss(u8), SiteLoss(u8) }
pub struct LoadView {                      // fields carried by SEAM-08 load reports (MVP §12 L898)
    pub worker: InstanceRef, pub seq: u64, pub age_ms: u32, pub stale: bool,
    pub source_disk_queue: u32, pub cpu_queue: u32, pub doca_queue: u32, pub transform_bytes_per_s: u64,
    pub free_buffer_bytes: u64, pub nic_congestion_permille: u16, pub key_ready: bool,
    pub in_flight: u32, pub repair_reserved_bytes: u64,
}
pub struct MaintenanceScope { pub kind: MaintenanceKind /* Repair | Rebalance | Scrub | Drain */,
                              pub nodes: Vec<NodeId>, pub namespace: Option<OpaqueNamespaceRef>,
                              pub budget_bytes_per_s: u64, pub topology_generation: TopologyGeneration }
pub struct MaintenanceTask { pub task_id: u64, pub from: Vec<SlotTarget>, pub to: AllocationProposal,
                             pub priority: u8 /* least-protected, most-referenced first: MVP §17 L1204 */ }
pub struct RelocationRequest { pub base: AllocationRequest, pub current: Vec<SlotTarget>,
                               pub reason: RelocationReason /* Drain | Rebalance | TagCorrection | Repair */ }
```

### 3.30 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). SEAM-19 §3.28 defines the profiles, the host classes `generic-x86_64-nvme` and
`generic-aarch64-nvme`, and when "a BlueField exists"; this subsection does not redefine them. It lists how each
BlueField-only statement of this seam reads in `generic-host`. Every `bluefield` rule stays as written: the generic
profile adds rules and never relaxes one.

- **Status** [ARCH] (MVP §24 L1780). A `generic-host` node is not deployable, and records no generic-host evidence,
  until D35 item 2 lands (SEAM-19 §3.28). Until the operator decides D35.2, `generic-host` is for development and
  test only (MVP §24 L1776).
- **A node is one generic host** [ARCH] (MVP §24 L1773). In `generic-host` a node is one plain Linux host, x86_64 or
  aarch64, with directly attached NVMe and no BlueField. Every nv-stx role runs as the same separate processes on
  its own CPU. A node runs exactly one profile, and a cluster's nodes all run one profile (SEAM-19 §3.28.1,
  INV-DEP-58).

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §1 ("which BlueField cards ... exist") and §3.1 "Node: one BlueField processor (card)" | As written | A node is one generic host. Its `NodeId` is minted by the node on first enabled startup, as before (INV-TOP-47 unchanged). Until D35.2 it is admitted only for development (SEAM-13 OD-ID-26) [ARCH] (MVP §24 L1773, L1776) |
| §3.4 `Node.dpu_class` | As written (marked) | No `DpuClass` value describes a generic host, and none is added: `DpuClass` stays DPU-only. The node carries `host_class` (SEAM-02 `HostClass`) instead, and its report has no `dpu` (0.4, OD-TOP-26 closed) [PROPOSED] |
| §3.4 `sku` and `execution_mode` (DPU SKU, PSID, DPU mode) | As written | No DPU SKU, PSID or DPU mode exists, and none is fabricated: the report omits `dpu` (§3.5). The node reports host facts instead: host class (SEAM-19 §3.28.1), CPU model and, on EC2, the instance type [PROPOSED] |
| §3.4 `execution_domain` `DpuArm` only; INV-TOP-21; CT-TOP-21 | As written (marked) | The node's own host CPU is the execution domain [ARCH] (MVP §24 L1773, L1775; SEAM-19 INV-DEP-39). Its value is `HostCpu` (0.4, OD-TOP-26 closed), valid only in `generic-host`. A switch control CPU is never a runtime in either profile |
| §3.4 inventory rules on DPU counts, BF4 and Vera BF4 STX classes, DPF platform support, compute-tray DPUs; INV-TOP-37 | As written | No DPU count exists. NICs stay node attributes, never nodes (INV-TOP-37's NIC half applies unchanged) |
| §3.4 host-exported development pool (fsp01 NVMe-oF) | As written | Data pools and TiKV/PD state are on the host's own NVMe (SEAM-04 OD-PF-23; SEAM-19 §3.28.1). On EC2 they are on instance store only, labelled ephemeral (MVP §24 L1778; SEAM-19 INV-DEP-60) |
| §3.8 profile matrix: card classes `dev-card`, `storage-card`, `ingress-card`, `embedded-ingress`, `kms-card`, `mgmt-card`, `frontend-card` | As written | Card class reads host class. Until D35.2, only the development profiles (`empty-core`, `dev-combined`, `dev-combined-kms`) apply to a generic node; the `prod-*`, `kms-dedicated`, `mgmt-services` and `prod-frontend` rows are `bluefield` only [PROPOSED] (MVP §24 L1776) |
| §3.9 `Joining -> Active` "after ... required RDMA reachability validate" | As written | No RDMA reachability is required under SEAM-09's `generic` transport profile (SEAM-09 §3.19). Every other readiness check applies unchanged |
| §3.11 failure-domain model; INV-TOP-05, INV-TOP-06 | As written | As before, reading "host" for "DPU". `Server` is the lowest independent level, and co-hosted roles on one host count as one storage node and at most one ingress failure domain. On a virtual instance the physical server is not observable, so a result across virtual instances carries the `virtualized-host` limitation and is never reported as physical server independence [PROPOSED] |
| §3.6 rack and power tags on EC2 | As written | An operator may map a `rack` tag to an EC2 placement-group partition or an availability zone [PROPOSED]. Such a tag is a logical label recorded with its EC2 source, and every report built on it names that source. It is never claimed as a physical rack, ToR, uplink or power domain, and it never supplies `independence_evidence` (INV-TOP-04 and INV-TOP-07 unchanged). What EC2 exposes about placement is qualified in phase 0 |
| §3.14 shapes `OneNodeDevelopment` ("one BF3/BF4") and `dev-cluster` ("several actual BF3/BF4 cards") | As written | Read "one generic host" and "several generic hosts". `HaClaim` rules apply unchanged (INV-TOP-33) |
| §3.14 limit "Initial production storage/ingress pools: BF4 only" | Unchanged | Not relaxed. No production pool exists in `generic-host` while D35.2 is pending (MVP §24 L1776) |
| §3.24 embedded and compute-tray ingress profile; §3.19 combined and embedded DPU loss rows; INV-TOP-36; OD-TOP-20 | As written | No subject: a generic host has no DPU |
| §3.21 scoring inputs (RDMA capability, direct cuObject path) and "ordinary BlueField worker" ciphertext rule | As written | No RDMA or cuObject capability is present, and the eligibility filter is unchanged. The ciphertext-only rule for a low-load worker applies to every worker |
| §8 budgets on one BF3 Arm core and the 64 MiB BF3 cache cap | As written | Measured per host class (SEAM-19 §3.28.1). A generic figure never stands in for a BlueField figure |
| §9 stage table and fsp01 table; INV-TOP-48; CT-TOP-50 | As written; card rows unchanged | INV-TOP-48 holds unchanged. A generic-host result is labelled generic-host evidence (MVP §24 L1777) and never satisfies a card, multi-card or BlueField row, and those rows stay open (MVP §24 L1779; SEAM-19 INV-DEP-61). A virtual EC2 instance is a VM, so its results never qualify quorum survival or independent failure domains |

## 4 Invariants

| ID | Invariant | Tag | Tests |
|---|---|---|---|
| INV-TOP-01 | Every nv-stx-storage and nv-stx-lb instance has an immutable `InstanceId`; an ID is never reused after removal | [ARCH] immutable (MVP §11 L776); no reuse [PROPOSED] | CT-TOP-01 |
| INV-TOP-02 | Rack identity is `(site, rack)`; rack names may repeat across sites; server identity is unique in the inventory; names are display aliases over stable IDs | [ARCH] (MVP §11 L791; §16 L1111; §18 L1304) | CT-TOP-02 |
| INV-TOP-03 | All nodes in one server share its server ID; instances inherit their node's validated topology; a logical group label never makes a remote member rack-local | [ARCH] (MVP §11 L776) | CT-TOP-03 |
| INV-TOP-04 | Missing, unvalidated or conflicting tags exclude the instance from rack-protected placement and rack-aware production ingress pools and are never counted as distinct domains | [ARCH] (MVP §11 L793; §12 L840) | CT-TOP-04 |
| INV-TOP-05 | Two pools on one server, or several DPUs/instances in one server, never count as independent replicas, fragments or voters | [ARCH] (MVP §5 L363; §11 L758; §10 L676) | CT-TOP-05 |
| INV-TOP-06 | Co-hosted roles on one DPU count as one storage node and at most one ingress failure domain | [ARCH] (MVP §3 L234) | CT-TOP-06 |
| INV-TOP-07 | Distinct power-domain strings are not evidence of independent power | [ARCH] (MVP §11 L791) | CT-TOP-07 |
| INV-TOP-08 | For an EC stripe with `m` parity fragments, loss of any advertised failure-domain set removes at most `m` fragments, computed from current placement | [ARCH] (MVP §11 L795) | CT-TOP-08 |
| INV-TOP-09 | A replica policy leaves at least one copy after the advertised failure set, and metadata/PD quorum survival is checked separately | [ARCH] (MVP §11 L795) | CT-TOP-09 |
| INV-TOP-10 | Data protection and metadata quorum are reported separately; data EC never implies availability when quorum is lost | [ARCH] (MVP §11 L768, L806) | CT-TOP-10 |
| INV-TOP-11 | Insufficient domains or capacity reject new protected allocation or report under-protection; no silent fallback; node-only policies are labelled | [ARCH] (MVP §11 L756, L770, L808) | CT-TOP-11 |
| INV-TOP-12 | Providers only propose; the kernel validates topology generation, epochs, protection, pins, reachability and namespace eligibility before committing any placement, relocation, repair or route plan | [ARCH] (MVP §20 L1497; CPD L153; MKT L426) | CT-TOP-12 |
| INV-TOP-13 | Topology and placement generations are persisted with protection receipts; a move or correction re-evaluates affected stripes/quorums; an obsolete label is never counted; relabelling never manufactures redundancy | [ARCH] (MVP §11 L810; ADMIN L297) | CT-TOP-13 |
| INV-TOP-14 | Membership, tags and placement generations live in quorum-controlled infrastructure state; membership/placement/budget changes need the infrastructure quorum; partitioned nodes cannot redefine the cluster | [ARCH] (MVP §6 L426; §12 L973) | CT-TOP-14 |
| INV-TOP-15 | There is one authoritative epoch for new allocations (`ClusterEpoch`, SEAM-02); removed/replaced instances are fenced; writes under old epochs are rejected; rejoin requires reconciliation; returning old nodes are quarantined | [ARCH] (MVP §12 L973; §17 L1208) | CT-TOP-15 |
| INV-TOP-16 | A probe timeout or evidence-collector timeout never deletes data, removes replicas or rewrites membership | [ARCH] (MVP §3 L278; CONF L276) | CT-TOP-16 |
| INV-TOP-17 | Replacement cards get fresh admission and replacement media get new identities; copied state never inherits authority; a replacement card is a different `NodeId` from the fenced card | [ARCH] fresh admission and no inherited authority (MVP §17 L1202; ADMIN L319), new media identities (MVP §17 L1203); distinct `NodeId` [PROPOSED] (follows from MVP §15 L1017 card-created identity and §17 L1201 fencing) | CT-TOP-17 |
| INV-TOP-18 | At most 64 storage nodes; ingress-only DPUs, compute clients and KMS cards are not counted | [ARCH] (MVP §8 L576; §19 L1400) | CT-TOP-18 |
| INV-TOP-19 | Adding an ingress role creates no voter, replica or fragment; ingress-only and embedded ingress nodes enroll no storage and no voters | [ARCH] (MVP §12 L822; §3 L82) | CT-TOP-19 |
| INV-TOP-20 | Inventory hardware roles are descriptive; only admitted services and devices confer eligibility | [ARCH] (MVP §11 L778) | CT-TOP-20 |
| INV-TOP-21 | No nv-stx role runs on a switch control CPU or host CPU; only DPU Arm execution domains (`bluefield` profile; a `generic-host` node runs its roles on its own host CPU and never mixes profiles, §3.30) | [ARCH] (MVP §3 L82; §12 L826; §19 L1370, L1388; MVP §24 L1775) | CT-TOP-21 |
| INV-TOP-22 | Production rack pools have `G_r = 1 + N_r`, `N_r >= 1`; admitted demand fits worst-case surviving capacity per resource; one-failure profile has ≥ 2 independent instances; an `f`-failure claim spans ≥ `f+1` independent domains | [ARCH] (MVP §12 L822, L834, L864) | CT-TOP-22 |
| INV-TOP-23 | Scale-in, drain and maintenance are proven safe before they start; replacement capacity is ready first when the reserve requires it | [ARCH] (MVP §12 L860; §15 L1081; NVI L146) | CT-TOP-23 |
| INV-TOP-24 | Ingress membership/configuration changes are durable desired state reconciled into every frontend after restart; runtime-only changes are not desired state | [ARCH] (MVP §12 L856) | CT-TOP-24 |
| INV-TOP-25 | No sticky affinity at either tier, except a multipart upload's per-upload server affinity (its steps run on the storage server holding the upload; MVP §12 L916, q182); every other request is re-scored; caches are disposable; no scheduler is authoritative; no leader on the request path | [ARCH] (MVP §12 L830, L852, L870) | CT-TOP-25 |
| INV-TOP-26 | Eligibility filtering (authorization, admission, health, epoch, capability set, security class, approved topology) precedes scoring; locality and load never override it; no namespace is served from an unapproved rack | [ARCH] (MVP §12 L822, L872, L892, L900; CONF L56) | CT-TOP-26 |
| INV-TOP-27 | Unknown or stale load never makes a worker look idle; unknown topology is never zero-cost local | [ARCH] (MVP §12 L842, L892, L910) | CT-TOP-27 |
| INV-TOP-28 | Rack-local PUT preference is soft and never changes durable placement: no extra local copy, no PUT preference for multipart (an upload's steps run on the server holding it, q182), compute-only racks route remotely, success only after full cross-rack protection | [ARCH] (MVP §12 L906-L916; §1 L38) | CT-TOP-28 |
| INV-TOP-29 | The LB placement cache is namespace-private and bounded, keyed by exact identity and internal generation, holds no keys/plaintext/ACLs/RDMA descriptors; a hit never replaces authorization/head/lease and a miss never proves `NoSuchKey` | [ARCH] (MVP §12 L882) | CT-TOP-29 |
| INV-TOP-30 | Hint or load-estimator failure is loss of an optimization only; fallback never bypasses authorization/quorum or invents placement | [ARCH] (MVP §12 L886, L969) | CT-TOP-30 |
| INV-TOP-31 | Routing hints and load telemetry never change membership, epochs or writer authority | [ARCH] (MVP §12 L973) | CT-TOP-31 |
| INV-TOP-32 | Enrollment, removal and every topology edit are recorded in privileged infrastructure audit | [ARCH] (MVP §16 L1091) | CT-TOP-32 |
| INV-TOP-33 | The one-node development profile is never advertised as HA; status APIs and CLI show its limits; extra processes on one card never fabricate replicas, EC domains or voters | [ARCH] (MVP §3 L232; §11 L762) | CT-TOP-33 |
| INV-TOP-34 | Development mode cannot coexist with production membership, customer credentials, key leases or storage responsibilities; entry is refused, never forced by erasing state | [ARCH] (MVP §3 L252; PDE L58; DIST L51) | CT-TOP-34 |
| INV-TOP-35 | A node endpoint never presents its inventory as complete cluster inventory and never reinterprets an unavailable cluster mutation as local | [ARCH] (ADMIN L34) | CT-TOP-35 |
| INV-TOP-36 | A compute-tray DPU stays tagged in its physical compute rack | [ARCH] (MVP §19 L1400) | CT-TOP-36 |
| INV-TOP-37 | Inventory keeps DPU counts distinct from I/O cards and NICs, and BF3 DPU, BF4 DPU and Vera BF4 STX processor distinct; no capability is inherited by product name | [ARCH] (MVP §19 L1386; NVI L11; CONF L23) | CT-TOP-37 |
| INV-TOP-38 | KMS members: one voter per physical card/server; three members across three racks for a one-rack target where racks exist | [ARCH] (MVP §10 L676) | CT-TOP-38 |
| INV-TOP-39 | TiKV/PD voters are counted per physical member; five voters with one-rack tolerance put ≤ 2 in any rack; two-rack tolerance puts ≤ 2 in any two racks | [ARCH] (MVP §11 L806) | CT-TOP-39 |
| INV-TOP-40 | Rack tags guide rollout scheduling but never authorize device access; rolling groups pass rack/EC/quorum checks | [ARCH] (DIST L113, L138) | CT-TOP-40 |
| INV-TOP-41 | A receipt or hint stamped with topology generation `G` is valid only while every referenced node has `domain_changed_at <= G`, is `Member`, and has current instance generation and placement epoch | [PROPOSED] | CT-TOP-41 |
| INV-TOP-42 | Inventory fields carry their claim class; runtime observations are never presented as hardware-measured | [ARCH] (MVP §3 L262) | CT-TOP-42 |
| INV-TOP-43 | The empty core performs no storage probing, network scans, vendor polling or SDK initialisation to build inventory | [ARCH] (MVP §3 L189; NVI L138) | CT-TOP-43 |
| INV-TOP-44 | Readiness is per role; an empty node is management-healthy while storage/S3 readiness is false; a TCP accept is not readiness | [ARCH] (MVP §3 L236; §20 L1420; §12 L858) | CT-TOP-44 |
| INV-TOP-45 | Device admission and role authorization precede `Active`; console registration confers neither | [ARCH] (MVP §15 L1023; ADMIN L58; COV L35) | CT-TOP-45 |
| INV-TOP-46 | The feasibility, quorum, surviving-capacity and offline-safety evaluators are pure and deterministic: the same snapshot and inputs give the same report | [PROPOSED] | CT-TOP-46 |
| INV-TOP-47 | `NodeId` is created by the card on first enabled startup, is immutable, and survives reboot, development-mode entry/exit, console loss and unregister; neither the operator nor the cluster authority assigns it | [ARCH] (MVP §15 L1017; DIST L85, L96; ADMIN L34; PDE L58) | CT-TOP-49 |
| INV-TOP-48 | Single-card, VM or hardware-free evidence is never reported as qualifying multi-card RDMA, quorum survival, independent failure domains or plugin integration; such reports are labelled with the hardware they ran on | [ARCH] (MVP §1 L22; §20 L1536; PDE L41, L169; DIST L73; MKT L513, L767; CPD L198, L267) | CT-TOP-50 |
| INV-TOP-49 | Automatic failure handling only fences (allocation/endpoint removal and epoch advance); removal of TiKV/PD/KMS voters, retirement of a `NodeId` or deletion of data needs an explicit, audited operator action | [ARCH] fence on detection (MVP §17 L1201), no membership rewrite on timeout (MVP §3 L278); explicit-action rule [PROPOSED] | CT-TOP-51 |
| INV-TOP-50 | Every role combination on a node belongs to the profile matrix of §3.8; an ingress-only or embedded-ingress node never hosts a voter or enrolled storage | [ARCH] (MVP §3 L82, L218-L234; §12 L822); matrix [PROPOSED] | CT-TOP-52 |
| INV-TOP-51 | A `DeploymentRole` crosses a process, record or configuration boundary only as its §3.8 code or text form. An unknown code or text, and any case, spacing or alias variant, is refused and never mapped to another role (0.5) | [PROPOSED] | CT-TOP-56 |

## 5 Versioning and compatibility

| Rule | Tag |
|---|---|
| `crates/nv-stx-topology` exports `pub const SEAM_VERSION: &str = "0.1";` equal to this document's version | [PROPOSED] brief convention |
| Every record schema carries `schema` (`nv-stx.top.<name>/<major>`); readers reject an unknown major and ignore unknown optional fields; a field marked required in a newer minor that the reader does not know rejects the record | [ARCH] unknown required rejects (MVP §4 L333; COV L63); naming [PROPOSED] |
| The protection-policy catalogue is append-only; a policy's semantics never change in place; a change is a new `revision` with conversion through the normal verified-replacement path | [ARCH] conversion rules (ADMIN L298); append-only [PROPOSED] |
| `TopologyGeneration`, `ClusterEpoch`, `MembershipRevision`, `IngressRevision` are monotonic forever; restore/DR never rewinds them (restore issues new fencing generations) | [ARCH] restore issues new generations (MVP §6 L466); monotonic rule [PROPOSED] |
| Rolling upgrades: mixed builds are admitted to `Active` only when their `SEAM_VERSION` pair is listed in the signed release's compatibility manifest; a record major change ships readers for both majors one release before writers switch, so a one-node-at-a-time rolling upgrade never needs a stop-the-cluster step; a pair outside the manifest is refused admission | [ARCH] one node at a time with qualified release combinations (MVP §15 L1081); compatibility-protocol upgrades (MVP §21 L1578); mechanism [PROPOSED] |
| The LB placement cache is disposable: a format change needs no migration; restart clears it | [ARCH] (MVP §12 L852) |
| Confidential phase: `ExecClass` and capability-set fields are reserved now; a baseline build rejects unknown required execution classes | [ARCH] (MVP §4 L333; CONF L50, L56; MVP §21 L1576) |
| Fixtures in `schemas/records/top/fixtures/` are never edited; new behaviour adds new fixtures | [PROPOSED] |

## 6 Failure semantics

Error codes are SEAM-20 `TOP_*` codes (family `0x0B`, SEAM-20 §3.4), declared in the fragment
`schemas/errors/top.v1.toml`; their S3/HTTP and problem-document mappings are owned there. The Kind (SEAM-20 §3.3
`ErrorKind`) and Retry (SEAM-20 §3.10 `RetryClass`) columns are this seam's [PROPOSED] classification for SEAM-20
§3.6, which registers the final values and wins on any difference (its seed rows `TOP_INSUFFICIENT_DOMAINS` and
`TOP_MEMBER_UNSAFE` match). Infrastructure-quorum (catalog) loss has no TOP code: a membership, placement or budget
change without infrastructure quorum fails with SEAM-03 `MD_CATALOG_UNAVAILABLE` (`authority_unavailable`,
`backoff`), propagated unchanged (SEAM-03 §6; SEAM-20 §3.6, CT-ERR-50).

| Code | Raised when | Kind | Retry | Required behaviour | Tag |
|---|---|---|---|---|---|
| `TOP_TAGS_MISSING` | site/rack/server absent for a rack-aware admission | `state_conflict` | `after_change` (operator supplies tags) | exclude from rack policy; report | [ARCH] (MVP §11 L793) |
| `TOP_TAGS_UNVALIDATED` / `TOP_TAGS_CONFLICT` | no inventory row / sources disagree | `state_conflict` | `after_change` (operator inventory row or correction) | same as missing for protection | [ARCH] (MVP §11 L793; §12 L840) |
| `TOP_GENERATION_STALE` | proposal, receipt, hint or message references a superseded generation for an affected node | `stale_generation` | `refresh` | refetch snapshot; never write under it | [ARCH] (MVP §11 L756; §12 L973) |
| `TOP_INSTANCE_FENCED` | instance generation or node epoch fenced | `fenced` | `reselect` (never the fenced instance) | reselect; quarantine on rejoin | [ARCH] (MVP §12 L973) |
| `TOP_INSUFFICIENT_DOMAINS` | policy infeasible with healthy eligible domains | `insufficient_capacity` | `after_change` (domains or capacity added) | admission failure, never weaker placement | [ARCH] (MVP §11 L770, L808) |
| `TOP_CAPACITY_RESERVE` | allocation would breach high-water or repair reserve | `insufficient_capacity` | `after_change` (capacity added, freed or repaired) | stop allocation to pool; reject writes before repair ability is lost | [ARCH] (MVP §5 L369) |
| `TOP_INFRA_QUORUM_UNAVAILABLE` | Retired before first use: a membership/placement change without infrastructure quorum fails with SEAM-03 `MD_CATALOG_UNAVAILABLE` (propagated unchanged) | — | — | only still-valid signed generations continue | [ARCH] (MVP §6 L426) |
| `TOP_DRAIN_VIOLATES_POLICY` | offline-safety check fails | `insufficient_capacity` | `after_change` (add capacity or a replacement first) | refuse; no override that silently breaks reserve | [ARCH] (MVP §12 L860; §18 L1311) |
| `TOP_ROLE_CONFLICT` | role combination not allowed for the profile (e.g. production KMS co-hosted, voter on embedded ingress) | `validation_failed` | `no` | reject | [ARCH] (MVP §3 L82, L218) |
| `TOP_DEV_MODE_CONFLICT` | development entry with production membership active | `state_conflict` | `after_change` (after drain/removal) | refuse; never erase | [ARCH] (MVP §3 L252) |
| `TOP_STORAGE_NODE_LIMIT` | 65th storage node | `limit_exceeded` | `no` | reject join | [ARCH] (MVP §8 L576) |
| `TOP_NOT_ADMITTED` | device admission or role authorization missing/expired | `fenced` | `after_change` (after re-admission) | drain/fence including outstanding RDMA; keep replicas | [ARCH] (MVP §3 L278) |
| `TOP_REPORT_CONFLICT` | inventory report seq/digest inconsistency | `state_conflict` | `no` | alarm; keep previous observations | [PROPOSED] |
| `TOP_INVENTORY_INCOMPLETE` | a node-scoped view asked to answer a cluster question | `authority_unavailable` | `no` (ask the cluster endpoint) | answer with explicit incompleteness | [ARCH] (ADMIN L34) |
| `TOP_MEMBER_UNSAFE` | a moved or retagged member (or one whose tags became missing/conflicting) is removed from new selection | `not_ready` | `reselect` | exclude from new selection until revalidated; existing operations follow the safe-drain rules | [ARCH] (MVP §12 L840) |
| `TOP_REPORT_PROFILE_MISMATCH` | an inventory report whose shape does not match its profile (§3.5: `dpu` and `host_class` both or neither present, a `host_class` whose architecture differs from the observed machine, or `HostCpu` on a `bluefield` node) (0.4) | `validation_failed` | `no` | reject the report; keep previous observations | [PROPOSED] (OD-TOP-26) |

| Situation | Behaviour | Tag |
|---|---|---|
| Placement-hint service or load estimator fails | serve with authoritative metadata and fallback round robin | [ARCH] (MVP §12 L969) |
| Metadata quorum loss, expired key lease, lost namespace authority | security/consistency failure, not a reason to fall back | [ARCH] (MVP §12 L969) |
| Whole-rack loss | rack pool, storage, metadata and fabric paths removed; group must keep promised capacity and authority; telemetry shows missing, not zero | [ARCH] (MVP §12 L846; §16 L1147) |
| Catalog unavailable | operations under still-valid signed routing generations continue; membership, placement and budget changes fail with SEAM-03 `MD_CATALOG_UNAVAILABLE` | [ARCH] (MVP §6 L426) |
| Console unavailable | cluster keeps serving already-authorized work; topology unaffected | [ARCH] (MVP §3 L80) |
| Crash during a membership transition | the transition is a single quorum transaction; on restart the agent and services reload the committed revision; partial local state is reconciled to it | [PROPOSED] |
| Fleet adapter outage | no ownership transfer and no repeated firmware operation; topology advice ages out at its own `as_of` | [ARCH] no ownership transfer (NVI L119); ageing [PROPOSED] |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| The infrastructure catalog holds only protected ownership, endpoint routing, placement, opaque budgets and aggregate health; no object names, user metadata, ACLs, key material or lock state; access is privileged and never offers tenant-visible namespace enumeration | [ARCH] (MVP §6 L424) |
| A cached route never grants object access or bypasses current namespace authority | [ARCH] (MVP §6 L426) |
| Hints are sensitive namespace metadata; never in shared catalog, public responses or another namespace's cache; application cache entries never serve another namespace | [ARCH] (MVP §12 L882; §6 L440) |
| A shared pool never authorizes access to another namespace's allocation; `ScopedInventory` carries only the requesting namespace's grants and opaque handles | [ARCH] (MVP §5 L353; §4 L335) |
| Tenant administrators never choose hardware privileges through placement; tenant APIs see filtered service impact only, without global fabric inventory | [ARCH] (DIST L136; ADMIN L362) |
| HAProxy and readiness agents receive only endpoint membership, weights and generations; no object data, credentials or placement | [ARCH] (MVP §12 L828; COV L69) |
| Routing diagnostics use opaque, scope-authorized object references; no affinity toggle; no raw placement credentials | [ARCH] (ADMIN L301) |
| Topology/membership edits require super-administrator or delegated infrastructure authority (SEAM-14) and are audited | [ARCH] (ADMIN L80; MVP §16 L1091) |
| Local maintenance cannot replace quorum or change membership; break-glass cannot invent a replacement cluster epoch | [ARCH] (MVP §20 L1420; §15 L1071) |
| A raw IP, guessed route hint or untrusted forwarded header never selects a privileged namespace | [ARCH] (MVP §12 L874) |
| Direct node addresses remain entry points but, for a confidential namespace, must relay to an approved endpoint or host an admitted confidential service | [ARCH] (CONF L183) |
| Global routing and metering use opaque or permitted aggregates; no feature silently downgrades a namespace's profile | [ARCH] (AI-DATA-FACTORY-FEATURE-GAPS L282) |
| Baseline workers are never eligible plaintext workers for confidential namespaces; capability set is checked before load/locality | [ARCH] (CONF L50, L56; MVP §21 L1576) |
| Ciphertext-only ordinary workers need not be TEEs but keep baseline identity, isolation and device-admission checks and are untrusted for plaintext; mixed deployments never send confidential traffic or secrets to them; failed admission never deletes retained replicas or creates a false independent failure domain | [ARCH] (CONF L255, L579) |
| Remote deployment, rack tagging, drain, replacement and configuration remain available through the enforced management APIs for confidential namespaces; a platform super administrator still cannot self-authorize plaintext access | [ARCH] (CONF L243) |
| Telemetry and logs: only opaque routing/health in cluster routing logs; no customer identifiers in shared metrics | [ARCH] (MVP §16 L1087, L1089) |
| Topology tags are operator assertions; attestation does not prove geography or power independence | [ARCH] (CONF L212) |

## 8 Performance and resource budgets

| Item | Budget | Tag |
|---|---|---|
| Scoring path | in process; no RPC per route; no consensus per route; no TiKV lookup solely for routing | [ARCH] (MVP §12 L818, L884, L898) |
| Route decision with 8 candidates (filter + estimate + choose) | p99 ≤ 50 µs on one BF3 Arm core (shared target with SEAM-08) | [PROPOSED] |
| Feasibility check for ≤ 6 slots | ≤ 20 µs; allocation-free on the hot path | [PROPOSED] |
| `TopologySnapshot` at 64 storage + 256 ingress + 5 KMS nodes | ≤ 1 MiB in memory; swapped atomically (`Arc`) on revision change | [PROPOSED] |
| Snapshot distribution | on revision change only; no periodic full resend | [ARCH] event-driven topology (MVP §16 L1165) |
| Node inventory report | ≤ 64 KiB; event-driven | [PROPOSED]; idle rules [ARCH] (MVP §3 L189, L199) |
| Surviving-capacity calculation | management path only; ≤ 2 016 failure sets for 64 racks and two-rack loss | [PROPOSED] |
| Load-report fan-in | ≤ 512 B × 4 Hz per worker per subscribing LB (SEAM-08) | [PROPOSED] |
| LB placement cache | 8 MiB per namespace partition, 64 MiB total on BF3 development; BF4 values measured in M0 | [PROPOSED] |
| Rebuild work | respects foreground workloads, repair reserves and device endurance | [ARCH] (MVP §17 L1204) |
| KMS lease renewals | staggered across up to 64 storage nodes and admitted LB instances; this seam supplies the member counts and instance identities that the KMS client uses to stagger | [ARCH] (MVP §10 L740); input role [PROPOSED] |
| Capacity reserve | preserve an N+1 capacity reserve, per-namespace QoS and quorum/audit/repair reserves in planning reports | [ARCH] (CONF L513; MVP §5 L369) |
| Benchmark honesty | no speedup claim from owner locality alone or from benchmarks omitting frontend capacity, uplinks, skew, TLS and relay | [ARCH] (MVP §23 L1684) |
| Framing | all numbers are proposed engineering acceptance criteria, not achieved benchmarks | [ARCH] (MVP L50) |

## 9 Stage applicability

| Stage | Frozen | Built | Qualified / evidence | Tag |
|---|---|---|---|---|
| M0 | Identity semantics, inventory/report/tag/role/membership schemas, generation and epoch rules, failure-domain model, protection catalogue v1 and feasibility algorithm, quorum evaluator, `PlacementPolicy`/`MaintenancePlanner`/`RequestScorer` traits, placement-cache key, ingress desired-state and frontend-view schemas, profile/role matrix (§3.8); every OD-TOP item whose "Decide by" is M0 closed | pure evaluators with golden fixtures; agent inventory collector prototype on the dev card | Architecture M0 deliverable/exit: "physical inventory and rack telemetry" on BF3 and BF4, remote RDMA, DPU-owned shared XFS pools, exact SKU/OS/BSP matrix, reviewed interface/schema ownership, optional embedded-BF4 placement feasibility (MVP §21 L1570); pin the OEM rack/tray bill of materials (MVP §23 L1678). M0 is stop/go: failure to access local disks without host services forces an architecture revision (MVP §21 L1582). fsp01 supplies BF3 single-card inventory evidence only; BF4 inventory, remote RDMA and DPU-owned data-pool evidence need other hardware (see table below) | Stage scope [ARCH] (MVP §21 L1566, L1570, L1582); TOP freeze list and built items [PROPOSED] |
| DEV-0 | | agent inventory on the physical card with zero plugins; node `/topology`, `/roles`, `/capabilities`; per-role readiness; single-member membership (OD-TOP-09); CP-013 allocation slice choosing one local pool (on fsp01 that pool is the host-exported NVMe-oF disk, recorded `DevelopmentOnly`) | full-stack resource fit including pre-existing resident services (PDE L145); honest one-node status (MVP §3 L232) | Stage scope [ARCH] (MVP §21 L1560; PDE L145; CPD L187, L194); TOP items [PROPOSED] |
| DEV-1 | | `nv-stxctl node tags get\|set` (SEAM-17 §3.24.2) and cluster views via the PDK channel; route decision traces; named topology faults (tag edit, stale load, hint loss) owned by the session (PDE L88) | traces and repeatable scenarios on the card | Stage scope [ARCH] (MVP §21 L1561; PDE L146); TOP items [PROPOSED] |
| DEV-2 | | plugin runtime availability as a candidate-eligibility input; pending bindings exclude unready nodes | CP-007/CP-008 run with correlated hooks without affinity (MKT L222) | Stage scope [ARCH] (MVP §21 L1562; PDE L147; DIST L136); TOP items [PROPOSED] |
| DEV-3 | | full CP-013 scorer and allocator, CP-016 planner, CP-020 assignment from rack pools, at their M1/M2 scope | contract changes rerun real consumers; unavailable capabilities need suitable actual hardware (PDE L148) | Stage scope [ARCH] (MVP §21 L1563; PDE L148); TOP items [PROPOSED] |
| DEV-4 | | multi-card membership join/drain/fence/replace; server-distinct replicas; remote routing; TiKV/PD/KMS voter placement; restore verified production state, disable debug access and re-admit identities/roles before production qualification | multi-card failure tests (MVP §18 tests 8, 11, 13-15, 21, 23); labels alone are not independence (PDE L42); production gates use production trust and non-debug builds (PDE L169). Not possible on fsp01 alone | Stage scope [ARCH] (MVP §21 L1564; PDE L149); TOP items [PROPOSED] |
| M1 | minor bumps only | rack tags (COV L50); 3-4 node BF4 replicated storage with topology-aware replicas; separate and combined roles; production-profile rack-tagged `1+N` ingress behind HAProxy without sticky sessions; replicated/rack routing (COV L51); scoped telemetry takeover; replicated protection only (CPD L152) | "1+1 ingress and topology-aware replicas on multiple independent nodes; local/remote routing", independent protection domains (MVP §21 L1571, L1580) | Deliverables and evidence [ARCH]; "minor bumps only" [PROPOSED] |
| M2 | catalogue adds EC entries in use | rack-aware DOCA 4+2 EC placement; EC-aware routing; automatic shared pools with private logical allocations; advanced CP-013/CP-016 (CPD L250) | "rack-loss/repair and quorum tests" (MVP §21 L1572) | Deliverables and evidence [ARCH]; catalogue rule [PROPOSED] |
| M3 | | 8-64 nodes, rack ingress scale-out, mixed placement, optional embedded-BF4 profile, published namespace counts and topology per SKU (CPD L251) | whole-rack/ToR/uplink ingress loss, surviving ingress/storage/quorum capacity, combined-role DPU loss (MVP §21 L1573; §18 L1364) | [ARCH] |

**What the single fsp01 BF3 can and cannot prove** (B3220, PSID MT_0000000884, DOCA 3.5.0098, Ubuntu 24.04.4,
32 GB; operator decision, 1 November 2026 (D26))

| Provable on fsp01 (label as single-card development evidence) | Needs more hardware |
|---|---|
| Agent inventory report from a real card: DPU class, part number/PSID, firmware 32.50.1002 (D26), BSP, execution mode, NICs (`p0`/`p1`, `oob_net0`, SF) counted as NICs not nodes; claim classes; no probing from the empty core (CT-TOP-42, -43) | Any independent failure domain, replica, EC domain or voter claim (MVP §3 L232; PDE L41) |
| Tag validation with a lab operator inventory (`site: lab-fsp`, `rack: lab-rack-01`, `server: fsp01`) and conflicting-source detection | Rack, ToR, uplink, power or whole-rack loss (MVP §18 tests 8, 15) |
| `OneNodeDevelopment` shape with `HaClaim::None` shown by API and CLI (CT-TOP-33) | `1+N` ingress behind HAProxy, cross-rack routing, surviving-capacity validation under real load (MVP §21 L1580) |
| Per-role readiness of combined lb + storage (+ dev KMS) on one card; restart gives a new instance generation; stale-generation rejection (CT-TOP-44, -15 local half) | Remote RDMA, remote candidates, cross-node protection writes (PDE L42) |
| Development pool on `/mnt/kingston1tb` recorded with a `HostExportedStorage` dependency on fsp01 and `DevelopmentOnly` qualification (it fails MVP §1 constraint 3 for qualification) | Production pool qualification on DPU-owned NVMe/HDD (MVP §5 L355) |
| Development-mode refusal while production membership exists (CT-TOP-34) | TiKV/PD/KMS three-member placement and quorum survival (MVP §18 test 23) |
| Placement cache behaviour against one local worker; hint invalidation via outbox; fallback round robin when hints are disabled | Multi-node hint invalidation on relocation/repair; locality vs offload comparisons at 8-64 nodes (MVP §18 test 10) |
| Pure evaluators run as unit/golden tests off card and on card; these are code evidence, not hardware qualification | BF4 profiles, mixed generations, embedded compute-tray profile (MVP §19 L1408; §18 test 20) |
| Topology ordering by generation while the card clock is untrusted (it boots more than a year behind) | Any BF4 inventory, BF4 resource fit or BF3-plus-BF4 M0 matrix entry (no BF4 card exists in the lab) |
| Inventory records the card-owned boot NVMe (behind the BF3 SoC's own PCIe bridges) as DPU-accessible, and the pre-existing resident services (kubelet, OVS, DMS, XLIO) in `resident_baseline` | A DPU-owned *data* pool: the only data disk is the fsp01 host's NVMe exported over NVMe-oF/RDMA, which fails MVP §1 constraint 3 and the M0 local-disk stop/go check (MVP §21 L1582); qualification needs DPU-owned NVMe/HDD |
| One-card storage/processing scenarios on real XFS and TiKV/PD with restarts (they qualify only those single-card scenarios) | Anything a VM, emulated service, host-side metadata or synthetic hardware run would claim: those never satisfy integration (MKT L767; MVP §1 L22) |

Thermal note: fsp01 scenarios carry a `card-guard` heartbeat timeout and pull back only on a throttle signal, with
temperatures recorded and no run-length cap (operator decision, 1 November 2026 (D25)); a run interrupted by the
card's SSD dropping off the bus is reported as a harness/platform outcome, not a topology result.

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-TOP-01 | Instance IDs immutable; reuse after removal rejected (a role re-assigned after removal gets a new `InstanceId`); the card's `NodeLabel` (`instance_id`) and `NodeId` stay bound | unit + golden-fixture |
| CT-TOP-02 | Rack-name reuse across sites; duplicate rack in one site rejected; server-name uniqueness; rename keeps stable ID and attribution | unit + golden-fixture |
| CT-TOP-03 | Instance-level topology differing from its node rejected; a logical group label cannot make a remote member rack-local | unit |
| CT-TOP-04 | Missing/unvalidated/conflicting tags exclude from rack policies and rack-aware ingress pools | unit + real-card |
| CT-TOP-05 | Two pools on one server, two DPUs in one server: counted as one domain for replicas, fragments and voters | unit + golden-fixture |
| CT-TOP-06 | Combined card counted as one storage node and one ingress domain in shape and surviving-capacity reports | unit + real-card |
| CT-TOP-07 | Distinct power labels without evidence never satisfy a power-independence constraint | unit |
| CT-TOP-08 | EC feasibility exhaustive over generated placements: `ec4p2-rack1`, `ec4p2-rack2`, `ec4p2-server2`; MVP §11 L799-L802 examples as fixtures | unit + golden-fixture |
| CT-TOP-09 | Replica feasibility including `replica3-rack1` needing three racks | unit + golden-fixture |
| CT-TOP-10 | Report separates data and metadata verdicts; data-pass/quorum-fail case yields no availability claim | unit |
| CT-TOP-11 | Infeasible request rejected, never downgraded; node-only label present in API output | unit + multi-card |
| CT-TOP-12 | Kernel guard rejects proposals with stale generation/epoch, inactive pool, unapproved rack, foreign allocation reference | unit + real-card |
| CT-TOP-13 | Tag correction triggers re-evaluation, unsafe-allocation drain and under-protection report; old label not counted | unit + multi-card |
| CT-TOP-14 | Membership change without infrastructure quorum fails with SEAM-03 `MD_CATALOG_UNAVAILABLE` (no TOP code); partitioned minority cannot change membership | multi-card |
| CT-TOP-15 | Restart gives new instance generation; old-generation writes rejected; returning fenced node quarantined until reconciliation | real-card (local) + multi-card |
| CT-TOP-16 | Probe and evidence-collector timeouts change health only; no membership change, no data deletion | real-card + multi-card |
| CT-TOP-17 | Replacement card gets new NodeId and fresh admission; copied state does not restore authority | multi-card |
| CT-TOP-18 | 65th storage node join rejected; ingress-only and KMS nodes not counted | unit |
| CT-TOP-19 | Adding ingress role creates no voter/replica; embedded ingress enrolls no tray drives | unit + multi-card |
| CT-TOP-20 | Hardware rack role `Storage` without admitted devices confers no eligibility | unit |
| CT-TOP-21 | Role assignment to a node with execution domain other than DPU Arm rejected | unit |
| CT-TOP-22 | Surviving-capacity calculator: `D_r <= (G_r-1)C_r` fixtures; heterogeneous; rack and correlated-dependency sets; `f+1` domains | unit + golden-fixture |
| CT-TOP-23 | Drain refused when offline-safety fails; replacement-first path succeeds | unit + multi-card |
| CT-TOP-24 | Frontend view reconciled after HAProxy restart; runtime-only change lost and re-rendered from desired state | multi-card |
| CT-TOP-25 | No affinity: consecutive requests on one TLS connection may choose different workers; multipart parts through different members | multi-card |
| CT-TOP-26 | Filter precedes scoring: an idle worker outside approved racks or security class is never chosen | unit + real-card |
| CT-TOP-27 | Stale/unknown load never wins as idle; unknown-rack candidate not scored as local | unit |
| CT-TOP-28 | PUT preference matrix (§3.21 table), including compute-only rack, cuObject client path, and multipart steps on the upload's server, not the preference (q182); durable placement unchanged | unit + multi-card |
| CT-TOP-29 | Cache keyed by internal generation: null-version overwrite races; foreign-namespace lookup impossible; miss does not produce `NoSuchKey`; content scan finds no key material/descriptors | unit + real-card |
| CT-TOP-30 | Hint service down: correct serving through fallback; quorum loss is not bypassed | real-card + multi-card |
| CT-TOP-31 | Hints/load cannot advance epochs or alter membership (type-level and runtime checks) | unit |
| CT-TOP-32 | Every edit/enrollment/removal produces privileged audit with actor and old/new | real-card |
| CT-TOP-33 | One-node profile reports `HaClaim::None` via API and CLI; starting extra storage processes does not change domain counts | real-card |
| CT-TOP-34 | Development enable refused with production membership; allowed after drain/removal | real-card |
| CT-TOP-35 | Node endpoint labels its inventory `authority_scope=node` and incomplete; cluster mutation through node endpoint fails explicitly | real-card |
| CT-TOP-36 | Attempt to retag a compute-tray DPU into a storage rack without a physical move rejected by inventory validation | unit |
| CT-TOP-37 | Inventory with 2 DPUs and 8 NICs reports 2 nodes; BF4 DPU and STX processor not merged | unit + golden-fixture |
| CT-TOP-38 | KMS member placement fixtures (3 across 3 racks; 3 in 2 racks flagged) | unit |
| CT-TOP-39 | TiKV/PD voter fixtures from MVP §11 L806 | unit + golden-fixture |
| CT-TOP-40 | Rollout group exceeding rack/EC/quorum safety rejected; rack tag grants no device access | unit + multi-card |
| CT-TOP-41 | Receipt/hint validity under unrelated topology edits (stays valid) and under a move of a referenced node (invalid) | unit |
| CT-TOP-42 | Claim classes preserved end to end; agent hash never displayed as hardware-measured | real-card |
| CT-TOP-43 | Empty-core boot: no storage probes, network scans or vendor SDK init observed (syscall/process audit) | real-card |
| CT-TOP-44 | Empty node: management healthy, storage readiness false; TCP accept without dependencies reports not ready | real-card |
| CT-TOP-45 | Registered-but-unadmitted card never reaches `Active` | real-card |
| CT-TOP-46 | Evaluators deterministic over fixtures (same input, byte-identical report) | golden-fixture |
| CT-TOP-47 | Routing-mode comparison harness (round robin, locality-only, locality/load) produces the MVP §18 test 10 report fields | multi-card (M3 at 8-64 nodes) |
| CT-TOP-48 | Whole-rack, ToR/uplink and combined-role DPU loss: surviving ingress, storage, quorum and telemetry capacity verified separately | multi-card (M3) |
| CT-TOP-49 | `NodeId` reported by the node endpoint before enrollment equals the inventory `NodeId` after enrollment and after development enable/disable and console unregister; an operator-supplied `node_id` in desired state that differs is rejected | real-card |
| CT-TOP-50 | Every evidence report from a single card, VM or host-only run carries its hardware label and never sets a multi-card, quorum-survival or independent-domain verdict to `Pass` | unit + real-card |
| CT-TOP-51 | Simulated `Suspect` beyond the policy threshold fences the node (epoch advanced, excluded from allocation) but leaves TiKV/PD/KMS voter sets, data and `NodeId` unchanged until an operator removal | unit + multi-card |
| CT-TOP-52 | Role-compatibility matrix fixtures, profile IDs equal to SEAM-19 §3.3: each profile's allowed set accepted (including `Verifier` on `prod-storage`/`prod-combined` without a KMS fleet, `TelemetryBaseline` on `prod-ingress`), every other combination (e.g. voter on embedded ingress, `Ingress` on `prod-storage`, `Storage` on `prod-ingress`, any data role on `prod-frontend`, `ClusterManagement` on a profile without CP-023 such as `kms-dedicated` or `prod-embedded-ingress`) rejected with `TOP_ROLE_CONFLICT` | unit + golden-fixture |
| CT-TOP-53 | Operator inventory import rejects labels outside the SEAM-02 grammar, duplicate rack names within a site and a card listed in two servers, naming the offending rows | unit + golden-fixture |
| CT-TOP-54 | MVP §18 qualification axes for this seam: correct/incorrect/missing tags, multiple instances per server, uneven rack sizes, whole-rack loss, tag changes and rack-constrained rebuild (L1252); 1+N pools per serving rack, same/cross-rack scheduling, uplink pressure, rack-pool loss (L1254); cluster sizes 1, 3, 4, 8, 16, 32, 64 (L1249) | multi-card (M1 subset, full at M3) |
| CT-TOP-55 | Generic-host inventory report (D35, OD-TOP-26, §3.5 profile shape): PRESERVE a report built from `host-facts` raw facts of an x86_64 and an aarch64 generic host has `host_class` (an `AdministratorAuthorized` claim), no `dpu`, its device-backed NICs only, and equals the independent reference expectation (`tools/fixture-ref/top_inventory.py`); the `bluefield` report (CT-TOP-37) is unchanged. DENY: `dpu` and `host_class` both or neither present, a `host_class` whose architecture differs from the observed machine, and a host class string outside SEAM-19 §3.28.1, each `TOP_REPORT_PROFILE_MISMATCH`. Generic-host evidence only; it never satisfies CT-TOP-37 or CT-TOP-42 (INV-TOP-48, SEAM-19 INV-DEP-61) | unit + golden-fixture (generic-host) |
| CT-TOP-56 | `DeploymentRole` codes and text forms (0.5, INV-TOP-51), using the §3.8 table of this document as the oracle. PRESERVE: every row parses from its code and from its text, and gives back the same code, text and `Display`; `ALL` equals the table in order. DENY: code 0 and codes 12-255 are refused; case, leading or trailing space, `_` for `-`, the variant name, process-role aliases (`lb`) and the empty string are refused | unit |

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 WS (`SEAM-01-workspace-crates.md`) | crate placement (L2) and dependency direction of `nv-stx-topology`; trait re-export through `nv-stx-extension-api`/`nv-stx-provider-sdk`; L2 cannot link the L4 `nv-stx-runtime`, so `RoleReadiness` comes from L1 `nv-stx-config` (SEAM-01 §3.4) | OD-TOP-05 trait location; same-layer edges to `nv-stx-identity` (admission references), `nv-stx-net` (`ListenerRef`, `ReadinessState`); incoming edge `nv-stx-admission` → `nv-stx-topology` (SEAM-21 OD-ADM-12 (a)), none outgoing to admission; L1 `nv-stx-rpc` (`CandidateRole`); OD-TOP-25 |
| SEAM-02 DM (`SEAM-02-domain-model.md`) | declares every identity kind, label, `TopologyTags`, the base `ServiceRole` and every `Generation<K>` alias this seam uses; `instance_id` is the per-card `NodeLabel` (OD-DM-05, OD-TOP-24 (c)); taken up from this seam's requests (SEAM-02 §3.2, §3.7, §3.8; OD-DM-20); declares `DeploymentRole` with this seam's §3.8 codes and text forms (SEAM-02 0.21 §3.7): `TypedId` kinds `SiteId` (`st`, 0x0028), `PowerDomainId` (`pw`, 0x0029), `DependencyId` (`dp`, 0x002A), `InstanceId` (`is`, 0x002B) with `InstanceRef`, stable `ServerId` (`sv`, 0x0027, label `ServerName`) and `Generation<K>` rows `InstanceGeneration`, `NodePlacementEpoch`, `IngressRevision`, `MembershipRevision`; `ServiceRole::Frontend` (code 10) used by the §3.8 mapping; `AdmissionRef` (§3.13) types `Instance.admission_ref` | `NodeId` (`nd`), `RackId` (`rk`), `ServerId` (`sv`), `SiteId` (`st`), `PowerDomainId` (`pw`), `DependencyId` (`dp`), `InstanceId` (`is`), `InstanceRef`, `ServerName`, `NodeLabel`, `RackKey`, `TopologyTags`, `ServiceRole`, `AdmissionRef`, `ClaimClass`, `TopologyGeneration`, `PlacementGeneration`, `ClusterEpoch` and the recorded TOP aliases |
| SEAM-03 MD (`SEAM-03-metadata-store.md`) | stores cluster routing state (§3.4 infrastructure families `0x07` Node, `0x08` Pool, `0x09` PlacementGeneration, `0x0B` IngressGroup, `0x0C` AggregateHealth, `0x0E` ServiceAssignment, `0x1B`-`0x20` Site, Rack, Server, PowerDomain, Dependency, Instance; RoutingGeneration `0x06` advanced with each change) and routing hints (`0xA0`); the management authority persists inventory reports through CP-019 `InfraCatalog` (§3.2); namespace outboxes carry `routing.invalidate` (infrastructure records have no outbox); TiKV/PD placement mechanics | record families, `InfraCatalog`, outbox `Frontier` (per-partition `commit_order`, §3.12), `routing.invalidate`, `LbReadPlan.ttl_ms` (§3.16), `PageSummary` content, `MD_CATALOG_UNAVAILABLE` |
| SEAM-04 PF (`SEAM-04-persistence-format.md`) | pool identity, media class, lifecycle state, capacity; receipts carry topology/placement generation and policy ref | `PoolId`, `ProtectionPolicyRef`, OD-PF-17 |
| SEAM-05 IO (`SEAM-05-object-io-protocol.md`) | write step 1 pins placement generation; protection acknowledged only after policy-satisfying receipts | `PlacementGeneration`, feasibility verdict |
| SEAM-06 LK (`SEAM-06-locking-fencing.md`) | lock generations separate from `ClusterEpoch`; time policy | epochs |
| SEAM-08 RPC (`SEAM-08-lb-storage-rpc.md`) | carries instance refs, topology generations, load reports, hint queries and invalidations; route engine; owns worker selection records | `InstanceId`/`InstanceRef` (replacing its `WorkerInstanceId`/`WorkerInstanceRef`, which collide with SEAM-16 kind 0x004A), `CandidateRole`, `RequestScorer`, §3.11, §3.20-§3.21 |
| SEAM-09 TR (`SEAM-09-data-transport.md`) | path facts and reachability for scoring | `PathFacts` |
| SEAM-10 FFI (`SEAM-10-native-ffi.md`) | capability reports referenced by inventory | `CapabilityReport` |
| SEAM-12 NET (`SEAM-12-network-topology.md`) | listeners, readiness listener and evaluator, HAProxy rendering of the frontend view; owns ingress slow start, drain bound and weight bounds; carries inventory/readiness reports (§3.5 E-20: agent → `agent.mgmt.cluster`, 7445, cluster management endpoint §3.15) and desired state (§3.5 E-21: authority → `agent.mgmt`, 7443); enables `agent.mgmt.cluster` (0x0007) on the nodes assigned `ClusterManagement` (§3.8; SEAM-17 OD-MGT-19 (a)) | `ListenerRef` (§3.3), `ReadinessState` and evaluator (§3.11.1), ingress §3.9 values, `FrontendMembershipView` |
| SEAM-13 ID (`SEAM-13-service-identity.md`) | device admission and role authorization gate membership; claim classes; instance generations in the HELLO transcript (from `nv-stx-types`, no dependency on this crate); verifier placement (OD-ID-07) | `admission_ref` (SEAM-02 `AdmissionRef`), `ClaimClass` semantics (§3.7; type in `nv-stx-types`), CP-020 identity `plugin-worker/q/cp-020`, CP-023 identity `plugin-worker/q/cp-023` (`ClusterManagement`), `frontend` role and anchor (§3.12, §3.20; `DeploymentRole::Frontend`) |
| SEAM-14 AUZ (`SEAM-14-authn-authz.md`) | who may edit topology, membership and policies | super-admin and delegated roles |
| SEAM-15 KEY (`SEAM-15-key-provider.md`) | key-cache readiness feeds eligibility | load field `key_ready` |
| SEAM-16 EXT (`SEAM-16-plugin-extension.md`) | provider registration of CP-013/CP-016; plugin runtime availability; CP-020 hosted as a `process` provider (§3.19.3) | trait re-export; `WorkerInstanceId` (kind 0x004A) is a plugin worker process, not a service-role instance |
| SEAM-17 MGT (`SEAM-17-management-api.md`) | routes for every body in §3.25; inventory report route `POST /v1/system/nodes/{node_id}/inventory-reports` (§3.20 there); signed `NodeDesiredConfig` (§3.22) carries role assignments and tags; CLI grammar (§3.24.2, e.g. `nv-stxctl node tags get\|set`); OD-MGT-19 (a) selects cluster-authority hosts by `DeploymentRole::ClusterManagement` | report schemas, `NodeDesiredConfig`, OD-MGT-19 |
| SEAM-18 TEL (`SEAM-18-telemetry-audit.md`) | infrastructure audit, metrics, live views, CP-020 shard assignment; CP-020 publisher and baseline roles (§3.15) | `TopologyEvent`, topology generation on samples, `RackTelemetryPublisher`/`TelemetryBaseline` placement |
| SEAM-19 DEP (`SEAM-19-deployment-runtime.md`) | agent config file location, role processes (`nv-stx-provider@cp-020`, §3.2), deployment profiles (§3.3, `deployment.profile`), per-role readiness model (§3.11), resource presets, `node.toml` `instance_id` (§3.10) | profile IDs and role sets (SEAM-19 §3.3 matrix, mirrored by this document's §3.8 matrix), `RoleReadiness` (homed in `nv-stx-config`, OD-TOP-25 (a)), desired-state application; OD-DEP-15, OD-DEP-26 |
| SEAM-20 ERR (`SEAM-20-errors-retries.md`) | `TOP_*` codes in `schemas/errors/top.v1.toml` (family 0x0B, §3.4); final kind and retry class per code (§3.6); `RetryClass` names (§3.10) | §6 Kind/Retry columns, including `TOP_MEMBER_UNSAFE`; `TOP_INFRA_QUORUM_UNAVAILABLE` retired before first use in favour of SEAM-03 `MD_CATALOG_UNAVAILABLE` (CT-ERR-50) |
| SEAM-21 ADM (`SEAM-21-admission-quotas.md`) | admitted demand, guarantees, burst, repair reserve accounting; `CapacityVector` and `AdmittedDemand` are defined here (§3.16) and consumed by `nv-stx-admission` through the listed edge `nv-stx-admission` → `nv-stx-topology` (SEAM-21 OD-ADM-12 (a)); topology has no edge to admission | `AdmittedDemand`, `CapacityVector` |
| SEAM-22 KMS (`SEAM-22-kms-service.md`) | KMS member placement checks | `VoterGroupKind::KmsMembers` |
| SEAM-23 CON (`SEAM-23-console-distribution.md`) | registration vs membership; rollout groups use offline-safety; the card ⇄ console channel is not the transport between a node and the cluster management authority: inventory and readiness reports use SEAM-12 E-20 and cluster-issued desired state E-21 (console-issued node configuration stays SEAM-23/SEAM-17) | `SafetyReport` |
| SEAM-24 BAK (`SEAM-24-backup-recovery.md`) | restore/DR issues new generations; backup continuity before return to allocation | generations |
| SEAM-25 BIL (`SEAM-25-billing-metering.md`) | none on data path; opaque capacity aggregates only | — |
| SEAM-26 NVP (`SEAM-26-nvidia-platform.md`) | fleet/lifecycle adapters supply inventory advice and planned maintenance through offline-safety; resource ownership registry | `PlatformLifecycleAdapter`, NVI-16 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-TOP-01 | MVP §9 L611 says "namespace-private load balancer" while §1 L34, §3 L162, §12 L822/L866 and CONF L179 describe a pooled multi-namespace `nv-stx-lb` | (a) per-namespace LB instances; (b) pooled members with namespace-bound contexts, caches and buffers | Closed: operator decision, 31 October 2026 (D16): (b), nv-stx-lb is a pooled service whose members keep namespace-bound contexts, caches and buffers; identical to SEAM-08 OD-RPC-03, closed by the same decision. MVP §9 L611 is read as namespace-bound context (interpretation, architecture text unchanged); per-namespace instances contradict MVP §5 L361 | Closed (operator decision, 31 October 2026, D16; was M0 review with SEAM-08) |
| OD-TOP-02 | Instance identity form | (a) operator string only; (b) 16-byte random only; (c) both, bound 1:1 | Interim (M0 freeze, 6 November 2026): (c), read through OD-TOP-24 option (c): the readable MVP `instance_id` is the per-card `NodeLabel` bound 1:1 to `NodeId` (SEAM-02 OD-DM-05; SEAM-19 `node.toml`), and each per-role `InstanceId` is binary only (canonical `TypedId` text), which keeps RPC and records fixed-size | M0 with SEAM-02 |
| OD-TOP-03 | Stable `RackId`/`SiteId` under `(site, rack)` names | (a) names are identity; (b) stable IDs with names as aliases | Interim (M0 freeze, 6 November 2026): (b), per MVP §16 L1111; `(site, rack)` stays the pool key at the API | M0 |
| OD-TOP-04 | Topology generation scope | (a) one cluster counter; (b) per site; (c) per rack | Interim (M0 freeze, 6 November 2026): (a) plus per-node `domain_changed_at` (INV-TOP-41) | M0 |
| OD-TOP-05 | Where `PlacementPolicy`/`MaintenancePlanner`/`RequestScorer` traits live | (a) `nv-stx-topology`, re-exported by `nv-stx-extension-api`/`nv-stx-provider-sdk` (SEAM-01 L2); (b) `nv-stx-extension-api` | Interim (M0 freeze, 6 November 2026): (a): argument types are topology types; SEAM-08 already names `nv_stx_topology::RequestScorer` | M0 with SEAM-01/16 |
| OD-TOP-06 | Operator inventory import format and route | (a) JSON document via an `S/servers` sub-resource; (b) CSV; (c) only via NVP adapter | Interim (M0 freeze, 6 November 2026): (a) as §3.7; NVP adapter emits the same document | M0 with SEAM-17/26 |
| OD-TOP-07 | Who declares a node failed | (a) operator only; (b) policy after `Suspect` for T with quorum confirmation; (c) automatic on probe timeout | (b) with conservative T (≥ 60 s) and quorum-committed transition, limited to fencing (MVP §17 L1201); voter removal, `NodeId` retirement and data deletion stay operator-only (INV-TOP-49); (c) is forbidden by MVP §3 L278 | M1 with SEAM-17 |
| OD-TOP-08 | Relationship of node `/v1/health`, `/v1/readiness` and cluster `/v1/system/health` (ADMIN L26, L138) | (a) independent; (b) system health aggregates per-node role readiness from membership records | Interim (M0 freeze, 6 November 2026): (b): node routes report host + per-role readiness for that node only; system health aggregates, never merges a node view as complete | M0 with SEAM-17 |
| OD-TOP-09 | Membership authority before CP-023 exists (DEV-0 single node) | (a) no cluster membership until CP-023; (b) single-member membership in the local TiKV infra domain | (b) through the real CP-019 slice in DEV-0; node journal never becomes a cluster database (MVP §20 L1418) | DEV-0 |
| OD-TOP-10 | Declared limits for ingress instances and KMS members (MVP §3 L82) | measured per SKU | Interim (M0 freeze, 6 November 2026): placeholder 256 ingress instances, 5 KMS members; replace with M0/M3 measurements | M0 (placeholder), M3 (published) |
| OD-TOP-11 | Pool high/low-water marks | fixed vs per media class | 80/75% initially, per-media override; replaced by the topology capacity model (MVP §5 L369) | M1 |
| OD-TOP-12 | Anti-herding parameters (minimum improvement, EWMA) | (a) relative threshold only (e.g. 5%); (b) relative and absolute (5% and 200 µs); (c) no threshold, cursors and credits only; EWMA α 0.1-0.5 | (b) 5% and 200 µs; α = 0.3; tune from complete-path measurements (MVP §23 L1684) | M1-M3 |
| OD-TOP-13 | Placement-cache global cap on BF4 | measured | Interim (M0 freeze, 6 November 2026): 64 MiB BF3 dev; BF4 value from M0 whole-stack fit | M0 |
| OD-TOP-14 | Power-domain independence evidence form | (a) document reference; (b) structured feed audit | **Closed (9 November 2026, WP-D4-01 task 0; SEAM-11 owner ruling by lane nv-stx5, nv-stx3 co-owner copied): (a).** The evidence form is an operator-attested, audited `independence_evidence` reference, one per claimed independence domain, recording the shared dependency examined, what was observed (with the path where the observation is kept), who attested it and when, and what the record does not prove. Distinct labels are never evidence (INV-TOP-07). The first instance is fsp01's entry in `PLANS/implementation/notes/WP-D4-01-lab-growth-and-topology.md` §5 (#1742). (b) is not adopted for M1 | M1 |
| OD-TOP-15 | Mapping topology to TiKV/PD placement configuration | owned by CP-019/SEAM-03 | Interim (M0 freeze, 6 November 2026): qualify in M0 against the pinned TiKV/PD release; this seam only verifies outcomes | M0 with SEAM-03 |
| OD-TOP-16 | "Development membership/key services" (PDE L64) are undefined | (a) dev clusters use a separate cluster identity and catalog; (b) shared catalog with a dev flag | Interim (M0 freeze, 6 November 2026): (a): development identities never mix with production membership (MVP §3 L252) | M0 with SEAM-13/22 |
| OD-TOP-17 | Recording the provisional 99.99% availability target and durability-model inputs (MVP §11 L814), which no seam owns | (a) TOP `HaClaim` report fields; (b) a qualification plan outside seams | **Closed (9 November 2026, WP-D4-01 task 0; same ruling): (b).** The method is a qualification plan outside the seams, the "HA and durability qualification plan", owned by WP-D4-01 until a plan document of that name exists; TOP reports are to expose the per-dimension claims and the inputs (device failure, latent error, repair window, correlated failure data) as fields. No achieved SLA or durability nines are asserted (MVP §11 L814). A single card supplies none of the inputs, so fsp01 records each as `NOT_AVAILABLE` (WP-D4-01 note §5, #1742). (a), `HaClaim` report fields as the method of record, is not adopted | M1 |
| OD-TOP-18 | Ingress capacity-planning and benchmark method (MVP §12 L832-L836; benchmark profiles from one node to 64 storage nodes, MKT L624) | runtime contract vs qualification plan | calculator here (§3.16); benchmark protocol in a qualification plan; CT-TOP-22/48 consume it | M1 |
| OD-TOP-19 | KMS placement when fewer than three racks exist | (a) refuse rack claim; (b) allow with server-level claim | Interim (M0 freeze, 6 November 2026): (b) with explicit server-only label (MVP §10 L676 "where those racks exist") | M0 with SEAM-22 |
| OD-TOP-20 | Network-services node with an operator-accessible BlueField (MVP §19 L1388) | conditional host type | keep `ServerKind::NetworkServicesNode` but refuse admission until its bill of materials is qualified | M3 |
| OD-TOP-21 | Default node/rack/site fault policy and rebuild reserve per deployment (MVP §23 L1680: "select the required node/rack/site fault policy and reserve enough eligible domains for rebuilding"; L1682 "required failure domains") | (a) `replica3-server1` default, rack policies opt-in; (b) `replica3-rack1` default where ≥ 3 approved racks exist | (a) for M1 (3-4 node BF4 clusters rarely span 3 racks); the deployment's chosen policy and its `recommended_rebuild_domains` shortfall are shown in `S/membership` validation reports | M1 |
| OD-TOP-22 | Per-rack `1+N` counts, cross-rack surviving-capacity budget and the ingress group-membership reconciliation method (MVP §23 L1684); HAProxy version and VIP arrangement are OD-NET-03 | (a) management authority pushes `FrontendMembershipView` to a per-frontend reconciler that renders and reloads; (b) HAProxy agents pull the view by generation | (b) pull by `view_generation` with reconcile-on-restart (MVP §12 L856), `N_r = 1` minimum per production rack, budget from the §3.16 calculator; final counts from M1/M3 benchmarks | M1 (counts re-qualified M3) |
| OD-TOP-23 | Is the rack-local PUT preference active while `route.mode = round_robin`? MVP §12 L906 makes it the PUT default; MVP §18 L1364 gates "locality/load routing" as default on evidence | (a) PUT preference always active (its own time-to-durable-success band, with unknown/stale inputs never counted as local capacity); (b) PUT follows `route.mode` | (a): L906/L910 state it as the default and give its own override rules; L1364 is read as the read-path gate; MVP §18 test 16 still compares it against unrestricted cost-based selection | M1 with SEAM-08 (OD-RPC-14) |
| OD-TOP-24 | Identity and role types against SEAM-02 v0.1: SEAM-02 OD-DM-05 reads the MVP `instance_id` as a per-card `NodeLabel` and keys service instances as `(NodeId, ServiceRole)`, declares `ServerId` as a label and a base `ServiceRole` enum; this document needs a per-role instance identity, stable site/server/power-domain/dependency identities and a deployment-role enum (`DeploymentRole`, §3.8, mapped onto SEAM-02 `ServiceRole`); since the cross-seam audit of 31 Oct 2026 it declares none of these types itself (§3.3) | (a) adopt SEAM-02: per-card label, instance = `(NodeId, ServiceRole)`, `InstanceGeneration` per `(NodeId, ServiceRole)`; (b) adopt this seam's proposals as new SEAM-02 `TypedId` kinds (proposals, not code here): `InstanceId` (16 B per role instance, with `InstanceRef { id, generation }`), `SiteId`, `PowerDomainId`, `DependencyId`; `RackId` (`rk`, 0x0014) and the stable `ServerId` (`sv`, 0x0027, with the label renamed `ServerName`) already exist in SEAM-02; (c) both: `NodeLabel` per card plus a per-role `InstanceId` per `(NodeId, ServiceRole)` assignment, first proposed as derived `H(NodeId, ServiceRole)` | **Closed (1 November 2026, WP-M0-07 Gate A): (c)**, together with SEAM-02 OD-DM-05 (c) (SEAM-02 0.5); the SEAM-02 kinds `SiteId` 0x0028, `PowerDomainId` 0x0029, `DependencyId` 0x002A, `InstanceId` 0x002B and `InstanceRef` exist in `nv-stx-types`. The recorded default: (c), with the (b) kinds for sites, servers, power domains and dependencies: MVP §11 L776 says every storage and LB *instance* has an immutable ID while L758/L776 also equate "cards/instances"; a per-role ID keeps fixed-size RPC fields (SEAM-08) without a second registry. Because SEAM-02 §3.2 mints every `TypedId` from the CSPRNG and never derives it from names or content, and INV-TOP-01 forbids reuse after removal, the per-role `InstanceId` is minted once when the role is assigned and never derived; SEAM-19 `node.toml` carries `instance_id` as the per-card label. Either way SEAM-02 declares the types and this seam owns their semantics; both documents change together. Status (cross-seam reconciliation, 31 Oct 2026): SEAM-02 has recorded the requested kinds `SiteId` 0x0028 `st`, `PowerDomainId` 0x0029 `pw`, `DependencyId` 0x002A `dp` and `InstanceId` 0x002B `is` with `InstanceRef` (SEAM-02 §3.2, §3.7; OD-DM-20) and the four `Generation<K>` rows (SEAM-02 §3.8), and its paired OD-DM-05 carries the same (c) default; the decision stays open until both are confirmed at the M0 freeze | M0 with SEAM-02, SEAM-08, SEAM-13, SEAM-19 |
| OD-TOP-25 | Layering of the per-role readiness record: `NodeInventoryReport.roles_present` and `selection_eligible` (§3.5, §3.9) use SEAM-19 §3.11 `RoleReadiness`, declared in `nv-stx-runtime` (L4), while `nv-stx-topology` is L2 and SEAM-01 forbids an L2 → L4 edge | (a) SEAM-19 moves the readiness record types (`RoleReadiness`, `RoleDesired`, `ProcessState`, `DataReady`, `AdmissionView`) into its L1 `nv-stx-config` crate (or `nv-stx-types`) and `nv-stx-runtime` re-exports them; (b) `nv-stx-topology` keeps the report generic over the readiness payload and the agent instantiates it; (c) the report moves into `services/nv-stx-agent` and topology takes a projection | Interim (M0 freeze, 6 November 2026): (a): one owner (SEAM-19), one type, no duplicate in this seam and no layering exception; SEAM-01 §3.4 already maps the types to `nv-stx-config` under this default, so the type path in §3.5 is `nv_stx_config::readiness::RoleReadiness` (re-exported by `nv-stx-runtime`) and the schema `node-inventory-report.v1` embeds SEAM-19's readiness record | M0 with SEAM-01, SEAM-19 |
| OD-TOP-26 | Generic node classes and execution domain (D35): `DpuClass` (`Bf3Dpu`, `Bf4Dpu`, `VeraBf4StxProcessor`, `Unknown`) and `execution_domain` (`DpuArm` only) cannot describe a `generic-host` node of SEAM-19 §3.28.1's host classes `generic-x86_64-nvme` and `generic-aarch64-nvme` (§3.30) | (a) append `DpuClass` values `GenericX86_64Nvme` and `GenericAarch64Nvme` and an `execution_domain` value `HostCpu`, each valid only in `generic-host`; (b) a separate `NodeClass` enum beside `DpuClass`; (c) report `Unknown` plus free-form host facts | **Closed (2 November 2026, D35 item 2; owner ruling by lane nv-stx): (a), refined: the class on a separate optional field.** `DpuClass` stays DPU-only (no generic members: a generic host is not a DPU class, and appending would let every DPU consumer match on non-DPUs). The node and the report carry `host_class: Option<HostClass>` (SEAM-02 §3.7, 0.12), present exactly on `generic-host`; the report's `dpu` becomes optional and is absent on generic (no fabricated DPU facts); `execution_domain` appends `HostCpu`, valid only in `generic-host`. Validation runs both ways (`TOP_REPORT_PROFILE_MISMATCH`). The recorded default: (a) with both enums `#[non_exhaustive]` and append-only, so no `bluefield` value changes meaning; inventory refuses a generic shape on a `bluefield` node and a BlueField shape on a generic node. Implemented in `crates/nv-stx-topology/src/report.rs` with the independent reference `tools/fixture-ref/top_inventory.py` (CT-TOP-55) | D35 item 2 |

## 13 Change protocol

A change to this seam updates, in the same change set (see router skill `nv-stx-seams` and the guarding
skill `.claude/skills/nv-stx-seam-cluster-topology/SKILL.md`):

1. This document: bump `Version`, add a Changelog line; never renumber INV/OD/CT IDs (retire instead).
2. `crates/nv-stx-topology`: `SEAM_VERSION`, types, evaluators and every `// SEAM-11 INV-TOP-NN` enforcement
   point affected (kernel guard in `crates/nv-stx-kernel`, route filter in `services/nv-stx-lb/src/route/`,
   receipt checks in `crates/nv-stx-object-io`, tag applier in `services/nv-stx-agent`).
3. `schemas/records/top/*.v1.schema.json`, `schemas/config/topology.v1.schema.json`, `schemas/errors/top.v1.toml`, and new fixtures in
   `schemas/records/top/fixtures/` (existing fixtures stay).
4. `providers/cp-013-placement`, `providers/cp-016-repair`, `providers/cp-020-rack-telemetry` and
   `providers/cp-019-tikv-metadata` when trait, record or event shapes change.
5. Neighbour documents when a shared type moves: SEAM-08 (`InstanceId`/`InstanceRef`, `CandidateRole`,
   load/hint fields, route keys), SEAM-04 (`ProtectionPolicyRef`, pool view), SEAM-03 (record families and tags,
   `InfraCatalog`, outbox `Frontier`, `routing.invalidate`, `LbReadPlan.ttl_ms`), SEAM-17 (routes, including the inventory-report route,
   `NodeDesiredConfig`, CLI grammar, OD-MGT-19 and the `ClusterManagement` hosts),
   SEAM-18 (events, metrics, CP-020 publisher and baseline roles), SEAM-20 (`TOP_*` codes, kinds and retry classes in
   `schemas/errors/top.v1.toml`), SEAM-26 (adapter inputs), SEAM-02 (`NodeId`, `NodeLabel`, `ServerId`/`ServerName`,
   kinds `SiteId`/`PowerDomainId`/`DependencyId`/`InstanceId` (0x0028-0x002B) and `InstanceRef`, `ClaimClass`, `RackKey`, `TopologyTags`, label grammar,
   base `ServiceRole` (including `Frontend`), `AdmissionRef`, `Generation<K>` aliases including those recorded for this seam; OD-TOP-24), SEAM-12
   (`ListenerRef`, `ReadinessState`, ingress §3.9 values, egress E-20/E-21, listener 0x0007 enable condition), SEAM-13 (`ClaimClass`, `frontend` and CP-023 identities), SEAM-21 (`CapacityVector`/`AdmittedDemand`, edge admission → topology), SEAM-19
   (profile IDs and role sets of §3.3, `RoleReadiness`, `nv-stx-provider@cp-020`, `node.toml`; OD-TOP-25) and
   SEAM-01 (`layers.toml` same-layer edges of `nv-stx-topology`).
6. `tools/nv-stxctl` command output and `tools/nv-stx-plugin` / `tools/pdk-mcp` scenarios that print topology.
7. Conformance tests CT-TOP-NN and `tests/scenarios/` real-card scenarios that cover the changed rule.

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Production BF4, dev BF3/BF4, 64 storage nodes | MVP header L6 |
| KMS shared fleet on separate cards; storage nodes run assigned metadata members; ingress-only nodes need no replicas | MVP §1 L10 |
| VM/single-card cannot qualify multi-card or failure domains | MVP §1 L22 |
| `1+N` per rack, shared pools, same inventory tags, surviving capacity, no sticky sessions | MVP §1 L34 |
| Ingress may reuse BF4 in compute/infrastructure trays | MVP §1 L36 |
| Rack-local PUT preference is load-aware; durable placement independent | MVP §1 L38 |
| Console loss does not stop authorized work; HAProxy may run on BlueFields | MVP §3 L80 |
| Embedded ingress on DPU Arm only; no storage enrollment or voters; 64-node limit separate; record dependencies | MVP §3 L82 |
| LB reaches TiKV only via private adapter and hints | MVP §3 L128-L129 |
| EC/quorum may need more racks | MVP §3 L155 |
| LB, PD, agent, CP-020 responsibilities | MVP §3 L162, L168, L170, L172 |
| Functional profile = release manifest + enrollment workflow + cluster configuration | MVP §3 L175 |
| Empty core does not probe storage or start collectors | MVP §3 L189 |
| Planned updates drain/fence; emergency containment = node failure | MVP §3 L212 |
| One workflow selects roles; role moves preserve behaviour; remove storage drains first | MVP §3 L218 |
| Developer cluster and production profiles; mixed placement no affinity | MVP §3 L223-L227 |
| Single-node exception, no fabricated domains, status shows limits | MVP §3 L232 |
| Co-hosting counts as one node and one ingress domain | MVP §3 L234 |
| Per-role readiness; combined DPU loss removes all roles | MVP §3 L236 |
| Development mode excludes production membership | MVP §3 L252 |
| Three claim types | MVP §3 L262 |
| Verifier validates against enrolled inventory | MVP §3 L274 |
| Drain/fence on expiry; probe timeout never rewrites membership; re-admit replacements | MVP §3 L278 |
| Logical placement with namespace authority; opaque physical handles | MVP §4 L335 |
| CP-013 pool enrollment, allocation, placement and tiering; no cross-namespace pool authority | MVP §5 L353 |
| DPU-owned storage topology qualification | MVP §5 L355 |
| Register mounts by UUID and device identity; pool descriptor | MVP §5 L357 |
| No per-namespace dedicated resources; correlated pool failures | MVP §5 L361 |
| Allocation inputs, order, two mounts not independent, no taking live allocations | MVP §5 L363 |
| NVMe/HDD roles | MVP §5 L365 |
| Pool lifecycle states | MVP §5 L367 |
| 20% planning reserve; high-water behaviour | MVP §5 L369 |
| Small replica groups; scope from verified authority | MVP §6 L385, L387 |
| Catalog contents and privileges | MVP §6 L424 |
| Catalog quorum placement; unavailability rules; membership needs infra quorum; cached route no access | MVP §6 L426 |
| Namespace-keyed caches | MVP §6 L440 |
| Placement independent of identity; relocation guards; operator policy scope | MVP §6 L442 |
| Restore issues new generations | MVP §6 L466 |
| Routing hints and cluster routing state record families | MVP §6 L487-L488 |
| Hot regions; no LIST fan-out to 64 nodes | MVP §6 L492 |
| Bind hints to exact identity and internal generation | MVP §6 L494 |
| Database authoritative for placement generations | MVP §6 L500 |
| Clock uncertainty blocks expiry deletion | MVP §7 L552 |
| Lock authority spans the 64-node cluster | MVP §7 L572 |
| 64 nodes for this product version | MVP §8 L576 |
| Pin placement generation; select ingestion worker via CP-013; CP-013 proposes destinations | MVP §9 L592-L594 |
| Reads use the scheduler with provider/hook profile | MVP §9 L605 |
| "namespace-private load balancer" wording, read as namespace-bound contexts inside pooled `nv-stx-lb` members (OD-TOP-01 (b); operator decision, 31 October 2026 (D16)) | MVP §9 L611 |
| KMS on dedicated BF3/BF4; site/rack/server/power registered; members and voters | MVP §10 L663, L667, L676 |
| KMS renewals staggered across 64 storage nodes and LB instances | MVP §10 L740 |
| Kernel enforces protection counts, topology generations, receipts | MVP §11 L756 |
| Counts per namespace and DB domains; DPUs in one server = one domain; rack rules needed | MVP §11 L758 |
| Redundancy profiles | MVP §11 L760-L766 |
| Data redundancy vs metadata quorum | MVP §11 L768 |
| DOCA computes parity only; insufficient domains fail admission | MVP §11 L770 |
| No full re-encode on join | MVP §11 L772 |
| Instance IDs and topology tags; inheritance; record in inventory, catalog, API | MVP §11 L776 |
| Hardware rack roles, SKU, tray; roles descriptive | MVP §11 L778 |
| Example configuration | MVP §11 L783-L788 |
| Rack identity `(site, rack)`; server unique; power label not evidence | MVP §11 L791 |
| Valid tags required; uncertain excluded; operator inventory validation | MVP §11 L793 |
| Policy declares scheme, domains, failures; EC `m` rule; replica + quorum | MVP §11 L795 |
| Policy examples | MVP §11 L799-L802 |
| Rebuild headroom recommendations | MVP §11 L804 |
| Voter placement counted by physical member | MVP §11 L806 |
| Verify before commit; no silent fallback; node-only labelled | MVP §11 L808 |
| Generations with receipts; re-evaluation on moves; expose per-rack measures | MVP §11 L810 |
| Provisional 99.99% target; durability modelling | MVP §11 L814 |
| CP-013 in-process scorer; kernel restricts and validates | MVP §12 L818 |
| Rack pools `G_r = 1 + N_r`; shared; unapproved racks; ingress adds no voters | MVP §12 L822 |
| LB node hosts rack telemetry publisher; collector work in budget | MVP §12 L824 |
| Reuse profile; no switch CPUs; compute-only racks | MVP §12 L826 |
| HAProxy mode tcp round robin; limited knowledge | MVP §12 L828 |
| No sticky affinity; per-request recalculation | MVP §12 L830 |
| Equal weights default | MVP §12 L832 |
| Surviving-capacity rule | MVP §12 L834 |
| HAProxy tier redundancy | MVP §12 L836 |
| `(site, rack)` pool key; inventory sole source; tags required; generations; moves invalidate | MVP §12 L840 |
| Scheduler knows racks; paths scored separately; unknown topology not free | MVP §12 L842 |
| Soft rack preference; sample in/out of rack | MVP §12 L844 |
| Whole-rack and correlated failures; two LBs in one rack insufficient | MVP §12 L846 |
| Routing never changes durability placement | MVP §12 L848 |
| Stateless members; no leader; no cache replication | MVP §12 L852 |
| Versioned ingress desired state; provisioning; slow start; reconcile frontends; autoscale limits | MVP §12 L856 |
| Readiness content and hysteresis | MVP §12 L858 |
| Drain procedure | MVP §12 L860 |
| ≥ 2 instances; `f+1` domains; remove on policy failure | MVP §12 L864 |
| Pooled multi-namespace LB with bounded caches | MVP §12 L866 |
| No affinity; disposable caches; no authoritative scheduler | MVP §12 L870 |
| Approved domain/security class outrank locality; namespace-accounted caches | MVP §12 L872 |
| Placement hints via CP-019 adapter; no separate store | MVP §12 L880 |
| Cache key and value; exclusions; hit/miss semantics | MVP §12 L882 |
| Reuse GET lookup; small summaries; dedup has no owner | MVP §12 L884 |
| Outbox invalidations; fallback | MVP §12 L886 |
| Read algorithm steps | MVP §12 L890-L896 |
| Load cadence, tracked inputs, privacy, local scheduling | MVP §12 L898 |
| Nonowner admission; same admission check | MVP §12 L900 |
| Byte scoring; degraded reads; no relaxing Section 11 | MVP §12 L902 |
| Rack-local PUT rules | MVP §12 L906-L916 |
| Local placement not affinity | MVP §12 L934 |
| RDMA descriptors not hints | MVP §12 L952 |
| Operation routing table | MVP §12 L964-L967 |
| Hint failure is optimization loss; drain removed workers | MVP §12 L969 |
| Quorum-controlled membership; one allocation epoch; fencing; partitions | MVP §12 L973 |
| Registration grants no membership | MVP §15 L1023 |
| Desired state includes site/rack/server/power tags | MVP §15 L1027 |
| Partial rollout never false readiness | MVP §15 L1035 |
| Break-glass cannot invent cluster epoch | MVP §15 L1071 |
| CLI groups; node tag operations; ingress management | MVP §15 L1077 |
| Rolling updates one node at a time with quorum checks | MVP §15 L1081 |
| Routing logs opaque; infrastructure audit for topology edits | MVP §16 L1089, L1091 |
| LB metrics; per-rack pool metrics; PUT reasons | MVP §16 L1099-L1103 |
| Live traffic and placement views; stable IDs | MVP §16 L1111-L1116 |
| Placement aggregates from events | MVP §16 L1123 |
| Topology generations on measurements; R×R | MVP §16 L1135-L1137 |
| Rack-local publishers and assignments | MVP §16 L1141-L1147 |
| Fast publisher is a resource-bounded companion to the TLS/S3 role | MVP §16 L1141 |
| Namespace-wide reliable 1 Hz baseline/discovery service with qualified failover; may colocate with an LB node under its own budget; no sole dependency on one fast publisher | MVP §16 L1151 |
| Load cadence separate from telemetry; topology event-driven | MVP §16 L1163, L1165 |
| Rebuild steps and runbooks | MVP §17 L1199-L1208 |
| Scheduling includes TLS and relay costs | MVP §18 L1234 |
| Qualification axes and sizes | MVP §18 L1243-L1254 |
| Rack/placement, routing, ingress, PUT, telemetry, embedded, combined, KMS, admission tests | MVP §18 L1304-L1323 |
| Locality default gated; publish namespace count per SKU | MVP §18 L1364 |
| Co-hosting storage on compute-tray DPU needs full gate | MVP §19 L1370 |
| Pin OEM BOM; compute-tray DPUs; STX topology; no conflation | MVP §19 L1374-L1386 |
| Network-services node conditional | MVP §19 L1388 |
| Embedded profile admission and testing | MVP §19 L1392-L1398 |
| Physical rack truth; 64-node bound separate | MVP §19 L1400 |
| BF4 vs STX; initial pools BF4 | MVP §19 L1404-L1408 |
| Empty node healthy for management; local maintenance cannot change membership | MVP §20 L1420 |
| CP-013 provider ownership | MVP §20 L1473 |
| `PlacementPolicy` / `MaintenancePlanner` contract | MVP §20 L1497 |
| Multi-card required for independence claims | MVP §20 L1536 |
| Stage table and M0-M3 deliverables | MVP §21 L1560-L1580 |
| Requirement coverage for tags, routing, ingress, PUT | MVP §22 L1600, L1604-L1605, L1628-L1639 |
| Decisions to close (SKUs, BOM, inventory, fault policy, KMS placement, HAProxy, thresholds) | MVP §23 L1678-L1684 |
| Node endpoint authority scope | ADMIN L34 |
| Cluster endpoint exists when CP-023 and its authorities are available (basis of the `ClusterManagement` role) | ADMIN L34 |
| M1 stage of rack tags, node/rack inventory and membership administration | COV L50; MVP §21 L1571 |
| Registration is not membership | ADMIN L58 |
| Super administrator manages nodes, racks, pools, ingress | ADMIN L80 |
| System routes | ADMIN L138 |
| Quotas cannot create bytes | ADMIN L216 |
| Route expansions; platform/storage/topology/policy/maintenance/ingress routes | ADMIN L269, L295-L301 |
| Replacement recovery; unpowered cards | ADMIN L319, L322 |
| Lifecycle adapter ownership | ADMIN L366 |
| Placement/epochs not management operations | COV L25 |
| API-B01, B03, B06, B17-B19, B22; CP-013 coverage; HAProxy agents scoped | COV L33, L35, L38, L49-L51, L54, L69, L113 |
| CP-013, CP-016, CP-020 responsibilities | CPD L153, L156, L160 |
| Single card limits; multi-card evidence | PDE L41-L42 |
| Development mode entry rules; dev membership services | PDE L58, L64 |
| DEV-0..DEV-4 | PDE L145-L149 |
| Dev transition refused with production membership | DIST L51 |
| Separate admission paths | DIST L88 |
| Rack tags guide rollouts only; deploy to admitted roles; rolling groups | DIST L113, L136-L138 |
| BF4 vs STX distinct | NVI L11 |
| Fleet adapters supply advice | NVI L119 |
| Adapter contracts; bounded discovery; ownership; maintenance order | NVI L131-L146 |
| Baseline never confidential worker; capability set first | CONF L50, L56 |
| Rack tags are provider assertions | CONF L212, L445 |
| Security membership mandatory, locality preferential | CONF L450 |
| Shared infrastructure, no per-namespace deployment | MKT L84 |
| No sticky assumptions across callbacks | MKT L222 |
| Worker selection includes plugin runtime | MKT L243 |
| Planners propose, kernel validates | MKT L426 |
| Stateless 1+n group | MKT L618 |
| Dataset preparation allowed site/rack set; rack locality preferential | FUTURE-AI-DATA-CENTER-PLAN L84, L93 |
| Switch CPU not a runtime; BF4 vs STX | CHECK L217-L218 |
| Distinct node classes preserved; consistency of routing and fault domains | CHECK L98-L99 |
| Shared-only backend supersedes per-namespace deployment | CHECK L9, L227 |
| Card creates its immutable identity and management key on first enabled startup | MVP §15 L1017; DIST L85, L115 |
| Unregister does not leave the cluster | DIST L96 |
| Debug stalls do not stop leases; remote/quorum claims need other actual cards | DIST L63, L73 |
| Tenant install via authorized placement service | DIST L132 |
| SSH target verified against management inventory; dead console no licence to retarget; physical faults need ownership | PDE L76, L88 |
| Multi-card failure evidence per claim; production trust and non-debug builds | PDE L169 |
| Production LB/storage BF4, BF3/BF4 development | CPD L59 |
| Storage-class transitions need an implemented destination profile | CPD L115 |
| CP-020 rack streams; CP-012 EC is M2, M1 replicated | CPD L129, L152 |
| Lifecycle adapter single owner; vendor best-effort never acknowledges reliable rack state | CPD L179, L180 |
| Real storage foundation slices; multi-card claims need actual topology | CPD L187, L194, L198 |
| Advanced CP-013/CP-016 in M2; 8-64-node qualification in M3 | CPD L250, L251 |
| Placement/repair planners behind plugin interfaces; signed product-service modules | MKT L35, L79 |
| `get.prepare` hints advisory | MKT L204 |
| No authoritative reservations in LB memory | MKT L467 |
| PDK reports missing prerequisites; one card qualifies only local scenarios | MKT L513 |
| Physical BF3/BF4 integration only; no VM or synthetic substitute | MKT L767 |
| Tenant APIs see filtered service impact only | ADMIN L362 |
| Redfish discovery, no hard-coded paths; EC acceleration owns no placement; one owner per resource; cache hits never bypass namespace identity | NVI L85, L101, L142, L156 |
| Storage attachment ownership and failure dependencies | NVI L73 |
| Ciphertext-only ordinary workers; direct node addresses relay for confidential namespaces | CONF L181, L183 |
| Confidential resources sized separately from 64 bulk nodes; 4+2 EC ≈ 1.5x; N+1 reserve | CONF L363, L411, L513 |
| Rolling quorum-member upgrade order | CONF L625 |
| Verifier/collateral loss preserves quorum; provider replacement preserves topology/protection | MVP §18 L1323, L1331 |
| STX processor and drive topology not assumed | MVP §19 L1379 |
| Embedded-profile admission prerequisites | MVP §19 L1394 |
| M0 stop/go on local disk access | MVP §21 L1582 |
| Dataset preparation stays nonsticky | FUTURE-AI-DATA-CENTER-PLAN L50 |
| Multi-cluster writes need separate authority; opaque global routing aggregates | AI-DATA-FACTORY-FEATURE-GAPS L262, L282 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-11/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Verification pass (version unchanged, still draft): `NodeId` origin corrected to card-created (MVP §15 L1017; DIST L85) with lifecycle `Activated` state; label grammar aligned to SEAM-02; citation fixes (ADMIN L362, MVP §12 L874, replacement-identity tags, rebuild headroom wording, plugin-worker and correlated-dependency tags, stage-table tags); added profile/role matrix, HA prerequisites, supporting types §3.29, INV-TOP-47..50, CT-TOP-49..53, OD-TOP-21..24 and coverage rows for previously untraced architecture statements |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (version unchanged, still draft): identity and generation types are SEAM-02's (`NodeId` text form `nd_` + 26 Crockford base32; no local newtypes; `AllocationEpoch` renamed `ClusterEpoch`; `InstanceGeneration`, `NodePlacementEpoch`, `IngressRevision`, `MembershipRevision`, `InstanceRef` and the `SiteId`/`PowerDomainId`/`DependencyId`/`InstanceId` kinds requested from SEAM-02; SEAM-02 stable `ServerId` (`sv`) and `ServerName` label adopted; `TopologyTags` and `RackKey` not redeclared; `WorkerInstanceId`/`WorkerInstanceRef` aliases removed); `instance_id` read as the per-card `NodeLabel` (OD-TOP-24 (c), SEAM-19 `node.toml`); deployment-role enum renamed `DeploymentRole` with `TelemetryBaseline` added and an explicit SEAM-02 mapping; CP-020 described as the separate `nv-stx-provider@cp-020` process; profile matrix uses SEAM-19 §3.3 profile IDs (Verifier on storage cards without a KMS fleet, `mgmt-services`, `prod-frontend`), `dev-cluster`/`prod-mixed` moved to §3.14; ingress slow start, drain bound, weights and lb readiness thresholds deferred to SEAM-12 §3.9/§3.11.1 (`ReadinessState`, `ListenerRef` replaces `EndpointRef`); inventory-report and desired-state transport via SEAM-12 E-20/E-21 and SEAM-17; `ClaimClass` from `nv-stx-types` (semantics SEAM-13), `InventoryClaimSource` renamed; duplicate readiness types removed in favour of SEAM-19 `RoleReadiness` (`RoleDesired` on assignments renamed `AssignmentDesired`); `CandidateRole` from SEAM-08; error codes renamed `TOP_*` in `schemas/errors/top.v1.toml` with `TOP_MEMBER_UNSAFE` added; config schema renamed `topology.v1.schema.json`; OD-TOP-02 and OD-TOP-24 updated, OD-TOP-25 added |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: SEAM-02 kind codes cited (`SiteId` 0x0028 `st`, `PowerDomainId` 0x0029 `pw`, `DependencyId` 0x002A `dp`, `InstanceId` 0x002B `is`, `InstanceRef` and the four TOP generation rows recorded; OD-TOP-24 status updated); `Instance.admission_ref` typed as SEAM-02 `AdmissionRef`; `DeploymentRole::ClusterManagement` added (management-authority hosts, `agent.mgmt.cluster` with `nv-stx-provider@cp-023`, SEAM-17 OD-MGT-19 (a)) with SEAM-02 mapping and profile-matrix cells following SEAM-19 §3.3's CP-023 row; `Frontend` mapped to SEAM-02 `ServiceRole::Frontend` (customer HAProxy: `frontend` anchor, no role); `roles_present` uses `nv_stx_config::readiness::RoleReadiness` (OD-TOP-25 (a)); `AdmittedDemand` sketched in §3.16 and the incoming edge `nv-stx-admission` → `nv-stx-topology` recorded; §3.4 records cite SEAM-03 infrastructure family tags (`PowerDomain` 0x1E record row added); LB placement cache keeps a per-namespace SEAM-03 `Frontier` instead of `outbox_seq`, per-partition gap detection, `ttl_ms` instead of `expires_in_ms`, classes `routing.invalidate`/`limits.changed` named; §6 gains Kind and SEAM-20 `RetryClass` columns and `TOP_INFRA_QUORUM_UNAVAILABLE` is retired before first use in favour of SEAM-03 `MD_CATALOG_UNAVAILABLE`; SEAM-12 `ListenerRef`/E-20/E-21 and the SEAM-17 inventory-report route cited as existing; CLI verb `nv-stxctl node tags get\|set` (SEAM-17 §3.24.2); M1 stage of `/v1/system/nodes`, `/v1/system/racks` and `S/membership` cited (COV L50; MVP §21 L1571); §11 SEAM-19 matrix reference disambiguated |
| 0.1 | 31 October 2026 | Ingress drain diagram names the SCC answer `DrainProgress {Drained, dma_fenced=true, unresolved=[]}` (SEAM-17 §3.21.1); no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: LB placement-cache gap detection uses SEAM-03 `InvalidationDelivery::Batch` `from`/`reached` and `ResetRequired { resume_from }` (also sent for `MD_FEED_GAP`), resubscribe point named (§3.23); ingress drain answer is SEAM-17 `DrainProgress` (§3.16 diagram); `ClusterManagement` nodes serve CP-018/CP-019 cluster routes only with nv-stx-storage and `S3Adapter` routes only with nv-stx-lb until SEAM-17 OD-MGT-19 settles cross-card reach (SEAM-17 §3.2.1 card-local SCC dispatch; §3.8); no ID renumbered |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; OD-TOP-01 closed at (b) by operator decision, 31 October 2026 (D16): nv-stx-lb is a pooled service with namespace-bound contexts, caches and buffers, identical to SEAM-08 OD-RPC-03 (MVP §9 L611 read as namespace-bound context, architecture text unchanged); §14 trace row for MVP §9 L611 notes the reading. OD-TOP-25 stays open; its default (a) is the working assumption under operator decision, 31 October 2026 (D20). Version unchanged (0.1, pre-freeze draft); no ID renumbered |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): §9 fsp01 facts follow D26 (DOCA 3.5.0098, Ubuntu 24.04.4, firmware 32.50.1002); the thermal note follows D25 (`card-guard` heartbeat, throttle-signal pull-back, no run cap); version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | WP-M0-07 Gate A pass (lane nv-stx, seam-document owner): OD-TOP-24 (c) closed together with SEAM-02 OD-DM-05 (c), the identity kinds it needs already registered and generated in SEAM-02 (0x0028-0x002B, `InstanceRef`). No contract text, invariant or test changed |
| 0.3 | 2 November 2026 | D35 contract PR (a), lane nv-stx. Operator directive D35 adds the `generic-host` deployment profile beside `bluefield`. This version applies the XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026 (MVP §24). D35.2 is still pending, so `generic-host` is for development and test only. The new §3.30 lists how each BlueField-only statement of this seam reads in `generic-host`: a node is one generic host; failure domains are as before; on EC2 a rack tag may map to a placement-group partition or an availability zone, but it is never claimed as a physical rack or power domain; INV-TOP-48 holds, and generic-host results are labelled generic-host evidence. The `dpu_class` and `execution_domain` rows and INV-TOP-21 gain same-line markers scoping them to the `bluefield` profile. The "BF4 only" production pool limit is unchanged. One ID is added: OD-TOP-26, on generic node classes and the `HostCpu` execution domain. No INV or CT is added, and no ID is renumbered or retired. No `bluefield` rule is relaxed. The OD-TOP-26 code is D35 item 2 and is not implemented yet; the `SEAM_VERSION` constant and the catalogue are stamped by the lead |
| 0.4 | 2 November 2026 | OD-TOP-26 closed, (a) refined (lane nv-stx3, WP-M0-14 task 5 generic-host row; owner ruling of 2 November 2026 by lane nv-stx). `DpuClass` stays DPU-only. §3.4 `Node` gains `host_class: Option<HostClass>` (SEAM-02 §3.7 0.12) and `execution_domain` appends `HostCpu`, each `generic-host` only. §3.5 `NodeInventoryReport.dpu` becomes `Option`, present exactly on `bluefield`, and the report gains `host_class`, present exactly on `generic-host` (an `AdministratorAuthorized` claim); the new profile-shape rule refuses any other combination. §6 adds `TOP_REPORT_PROFILE_MISMATCH`. §3.30's `dpu_class`, `sku`/`execution_mode` and `execution_domain` rows record the outcome. §10 adds CT-TOP-55 (generic-host inventory, unit + golden-fixture). Code: `nv-stx-topology` `report.rs` with `tools/fixture-ref/top_inventory.py` in step; `SEAM_VERSION` 0.4. No `bluefield` rule is relaxed and CT-TOP-37's card fixture is unchanged (R-A); no ID is renumbered or retired |
| 0.5 | 3 November 2026 | `DeploymentRole` codes and text forms (drafted by lane nv-stx8 at the owner nv-stx3's request; XO order of 3 November 2026; D36 WP-D0-16 P4 prerequisite, since SEAM-12 `EnableCondition::RoleAssigned` needs the type; HELD, reviewer nv-stx3, with nv-stx for SEAM-02 0.21). §3.8 adds `#[repr(u8)]` and the code and text table (1 `ingress` … 11 `cluster-management`; append-only, 0 invalid, unknown values refused). The type's home is L0 `nv-stx-types` (SEAM-02 0.21 §3.7), re-exported by `nv-stx-topology::roles`; §3.2 records why (the existing `nv-stx-topology → nv-stx-net` edge forbids the reverse edge). INV-TOP-51 and CT-TOP-56 are new; the §11 SEAM-02 row is updated, and the §3.2 layout's stale `SEAM_VERSION` 0.1 line now says 0.5. No role, profile-matrix cell or other ID changes. `SEAM_VERSION` 0.5 |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 12 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 11 November 2026 | §12: OD-TOP-14 closed (a) and OD-TOP-17 closed (b), each the seam's recommended default (SEAM-11 owner ruling by lane nv-stx5, nv-stx3 co-owner copied, 9 November 2026, WP-D4-01 task 0). OD-TOP-14: one operator-attested, audited `independence_evidence` reference per claimed independence domain (the shared dependency, what was observed and where it is kept, who attested it and when, what it does not prove); first instance fsp01's entry in the WP-D4-01 note §5 (#1742). OD-TOP-17: a qualification plan outside the seams, owned by WP-D4-01; no achieved SLA or durability nines asserted; fsp01 records each input `NOT_AVAILABLE`. README §9 and the open-decision schedule follow. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: SEAM-11 rows whose code is on main, recorded as built; section text follows in the seam document. (1) §3.25 and §3.16, the node topology view's `rack_pool` member (S4.5 slice 4, WP-D3-05 task 4 first cut; co-owner nv-stx3's asks; code #2857): `GET /v1/system/nodes/{node_id}/topology` carries an additive 8th member `rack_pool` = `{key, state, ha_claim}` (`crates/nv-stx-mgmt-api/src/topology.rs:61`), built from the pure `nv_stx_topology::rack_pool::node_rack_pool(site, rack)`. With both the `site` and `rack` tags present, `key` is `{"site", "rack"}` with the exact tag bytes (no normalisation: no case folding, trimming or Unicode mapping; only an empty string counts as missing) and `state` is `development_only`; with either tag missing or empty, `key` is `null` and `state` is `excluded` (INV-TOP-04). `ha_claim` is always an explicit `null` (INV-TOP-33). `production` is reserved and never emitted. The agent shows any state its build does not know as `excluded`; an older agent's body has the first seven members only. `nv-stxctl node topology show` prints RACK-POOL (`<site>/<rack>`, `-` for a null key) and RACK-POOL-STATE. Membership, weights, successors and role facts are not in this cut. (2) §3.8 and §3.4, the role in the ServiceAssignment `0x0E` key (S4.21 task 5 slice 5a, owner nv-stx3; code #2909): the key is `(tenant_id, namespace_id, role:u16, member_id)`, where `role` is the §3.8 `DeploymentRole` `u8` code widened to `u16` (the key-layout row's width); 0, a code above 255 and every unlisted code are refused (INV-TOP-51) (`crates/nv-stx-metadata/src/records/service_assignment.rs:6`). The `DeploymentRole` code stays `u8` everywhere else. No new INV, CT, OD or role code; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 22 November 2026 | Operator ruling q182 (22 November 2026, 22:13 AEDT: "Accept per-upload server affinity"), standalone docs PR: the [ARCH] multipart routing line MVP §12 L916 (with §12 L830's sticky-affinity sentence) is amended to the shipped design, and this seam's rows follow. Create and every later step of a multipart upload (UploadPart, Complete, Abort, and UploadPartCopy's part write) run on the storage server holding the upload; parts are not routed one by one. As built, in a pool of several targets that server is target 0's node until an upload can name its own node (E4b-2): Create takes target 0's least-loaded session that accepts new writes (lb `pick_create`, no PUT preference); later steps use target 0's node even when it is Joining or Draining (`pick_upload_step`, `Need::Holder`); when membership routes nothing there, a retryable 503 (`DEP_NOT_READY`, `Reselect`), never another server; a single-target pool uses any session. No code change. Closes the S5.14 PR2a product-gap MINOR (SEAM-11 §3.21 L1245 and INV-TOP-28 against the lb) as "spec amended to match", no A/B owed. Rows changed: §3.21 "Each multipart part" (L1245); INV-TOP-25 (a scoped exception for the per-upload server affinity); INV-TOP-28 (no PUT preference for multipart); CT-TOP-28 (multipart steps on the upload's server). |
<!-- nv-stx:seam-changelog end -->
