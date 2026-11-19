# SEAM-12 Networks, listeners, ports and endpoints

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-12 / network-topology / NET |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-network-topology/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-lb** (binds the S3 front-end, trusted PROXY and HAProxy readiness listeners; terminates client TLS; performs graceful drain; its card hosts the CP-020 publisher process `nv-stx-provider@cp-020`, which binds the rack telemetry listeners). **nv-stx-storage** (binds the remote mTLS RPC, local IPC, compatibility relay and RDMA connection endpoints; hosts TiKV/PD members and the CP-019 adapter on its card; serves cuObject client RDMA). **nv-stx-kms** (binds the PQ key-service listener and the KMS peer listener on dedicated cards, a private local socket in colocated development; dials an optional external HSM/KMS; never touches the fabric). **nv-stx-agent** with the built-in management host (binds the node and cluster management HTTPS listeners and local control sockets on the configured management interface only; dials the console channel, the verifier and the cluster management endpoint after explicit enrollment; collects device evidence, by default including BF3 SPDM evidence from the BMC Redfish service; serves the `RouteClass::LocalOnly` routes to uid 0 on its local sockets (development enable/disable only on the root-only `agent.admin.local`, the others on `agent.mgmt.local`; SEAM-17 §3.10.4); connects to each role service's supervisor socket (OD-NET-21 (1a)); is the host end of the `nvpv/1` channel to the CP-023 and authentication provider processes; relays KMS administration on KMS cards; renders and reconciles HAProxy configuration; serves node `/network-config`; owns the bind rules at activation). **nv-stx-console** (headless console and PDK console backend: serves the console API including `/v1/system/registered-devices/{device_id}/channel` that cards dial outbound; is the only component that reaches marketplace/registry sources; a client of rack telemetry endpoints; dials a card's `agent.mgmt` only when SEAM-23 `transport.direct` is explicitly enabled, E-24). **nv-stx-verifier** (serves evidence submission from nodes and KMS members on the management plane; issues challenges and returns signed scoped admission results; serves the revocation feed and trust bundle to admitted services over `nvid/1`; dials a BMC only if SEAM-13 OD-ID-05 (OD-NET-19) selects verifier-side collection; never on a data plane). **Extension host and isolated plugin workers** (workers get no listener and default-deny egress; connectors reach external services only through brokered egress grants). **`nv-stx-provider@<cp>` provider processes** (CP-020 binds the rack telemetry, node-collector, checkpoint and baseline-view listeners in its publisher, collector and baseline roles; CP-023 serves cluster-authority handlers behind the nv-stx-agent router over `nvpv/1` and dials each node's `agent.mgmt` for E-21 and E-23 with its own `svc` leaf `plugin-worker/q/cp-023` (SEAM-13 §3.13.1); each provider's `nvpv/1` socket to its host is `ext.provider.local`; a provider hosted by nv-stx-lb or nv-stx-storage that serves `nv-stx.mgmt-handler.v1` (CP-005, CP-020) also has `ext.provider.mgmt.local`, to which only nv-stx-agent connects). **nv-stxctl** (local socket and remote management client; renders network checks and firewall expectations). **nv-stx-plugin** and **pdk-mcp** (PDK tools reach the card only through the PDK console channel; pdk-mcp uses stdio or an authenticated local connection to the PDK backend). Third parties: HAProxy (the `nv-stx-frontend` unit when it runs on a qualified BlueField, SEAM-19 §3.2), TiKV/PD, standard S3 and cuObject/NIXL clients, browsers, NVIDIA platform software that owns the eSwitch/OVS/SF/VF and BMC/RShim channels, external HSM/KMS, identity providers, telemetry/backup/notification destinations, operator DNS/PKI/firewall/VIP infrastructure |
| Owning crates | `crates/nv-stx-net/` (sole owner: network plane model, interface binding rules, listener and egress registries, namespace endpoint registry types and validation, ingress-group network projection, HAProxy render and lint, readiness evaluation, pre-authentication connection/handshake gates, listener TLS policy table, firewall-expectation generator, development-card fixtures); `crates/nv-stx-peer-seal/` (the §3.19 sealed peer credential `PeerCred` and its seal `NetSeal` only, L0, `no_std`, no dependencies, confined to `nv-stx-net`; specified here but declared `seams-owned = []`, so it carries no `SEAM_VERSION`; 0.8) |
| Consuming crates/services | `services/nv-stx-agent/` (activation binder, frontend reconciler driver, node `/network-config`), `services/nv-stx-lb/` (S3, PROXY, readiness and telemetry listeners; drain), `services/nv-stx-storage/` (RPC, payload and RDMA endpoints), `services/nv-stx-kms/`, `services/nv-stx-console/`, `services/nv-stx-verifier/`, `crates/nv-stx-rpc/` (ALPN `nvrpc/1`, listener IDs), `crates/nv-stx-transport/` (local socket and compat-relay binding, fabric plane facts), `crates/nv-stx-identity/` (certificate resolver keyed by endpoint and listener), `crates/nv-stx-s3/` and `providers/cp-021-s3/` (pre-auth gate primitive; CP-021 consumes SEAM-07's `EndpointAliasBinding` projection, §3.8.6), `crates/nv-stx-telemetry/` and `providers/cp-020-rack-telemetry/` (publisher endpoints), `crates/nv-stx-topology/` and `providers/cp-013-placement/` (member identity, rack keys), `crates/nv-stx-metadata/` and `providers/cp-019-tikv-metadata/` (endpoint and ingress-group record storage), `crates/nv-stx-kms-client/`, `crates/nv-stx-kms-proto/`, `crates/nv-stx-console-proto/`, `crates/nv-stx-extension/` (worker socket and egress broker), `crates/nv-stx-extension-api/` (`nvpv/1` provider channel over `ext.provider.local` and `ext.provider.mgmt.local`), `crates/nv-stx-mgmt-api/` (route schemas), `crates/nv-stx-config/` (config file loading), `crates/nv-stx-errors/`, `crates/nv-stx-testkit/`, `providers/cp-015-nvidia-transport/`, `providers/cp-023-admin/`, the CP-001 plugin (through the SDK egress broker) and the CP-005/CP-006/CP-022 provider crates (egress), `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/`. `nv-stx-net` and `crates/nv-stx-admission/` do not depend on each other (SEAM-01 OD-WS-19 (a)): the service binaries map SEAM-21 `PreAuthBudgets` values into NET's gate-side limit types at configuration time (§3.7) |
| Machine-readable schemas | `schemas/errors/net.v1.toml` (registered since 0.4) |
| Planned schemas (created with the code that first needs them) | `schemas/config/net-listeners.v1.toml` (listener registry, canonical), `schemas/config/net-egress.v1.toml` (egress registry), `schemas/config/net-planes.v1.schema.json` (node plane bindings and overrides), `schemas/config/net-tls-policy.v1.toml` (per-listener TLS policy, ALPN registry), `schemas/config/net-preauth.v1.schema.json` (budget classes), `schemas/config/haproxy-frontend.v1.schema.json` (render model) with golden configs in `schemas/config/fixtures/haproxy/`, `schemas/config/net-readiness.v1.schema.json` (readiness response), `schemas/config/firewall-expectations.v1.schema.json`, `schemas/records/endpoint.v1.proto` and `schemas/records/ingress-group.v1.proto` (value schemas; key bytes in SEAM-03; the latter carries only `IngressGroupNet`, stored inside SEAM-11's `schemas/records/top/ingress-desired-state.v1.schema.json` record), `schemas/config/fixtures/devcard-fsp01.v1.toml` (the others to be created), NET contributes `nvstx_net_*` rows to SEAM-18's `schemas/telemetry/metrics.v1.toml` and `net.*` rows to `schemas/telemetry/audit-kinds.v1.toml` (no NET fragment file, SEAM-18 §3.6, §3.11) |
| Architecture sources | MVP §1 (L10, L16, L34, L46, L48); §2 (L64-L68); §3 (L80-L173, L185-L204, L212-L214, L218, L223, L232-L234, L268, L278, L280); §4 (L296, L328); §6 (L397, L413, L424, L446-L450, L464); §7 (L504, L508); §9 (L611); §10 (L647, L665, L682, L714, L730); §12 (L816-L973); §15 (L1019-L1035, L1077); §16 (L1101, L1118-L1119, L1135, L1141-L1193); §17 (L1201); §18 (L1225, L1235-L1236, L1253-L1254, L1305-L1315, L1340); §19 (L1386, L1394-L1400); §20 (L1416-L1420, L1526, L1536); §21 (L1554-L1585); §22 (L1600, L1625-L1638); §23 (L1682-L1686, L1696, L1704, L1740); ADMIN §1.1 (L26, L34, L40-L46), §1.2 (L50-L54), §1.3 (L62-L74), §3 (L98), §4 (L138), §5 (L165), §5.2 (L198), §9.2 (L282, L285), §9.3 (L295-L304), §9.4 (L320-L322), §9.5 (L332-L342), §9.6 (L350), §9.7 (L366-L368); DIST L15, L53-L61, L80-L88, L113-L123, L146-L148; PDE L62, L72-L78, L117, L139-L155; PCFG L13, L56, L77, L109-L111, L197; MKT L21, L31, L84, L117, L174, L184-L186, L220, L355, L388, L432, L464, L469, L545-L547, L616-L618, L673-L675, L756-L771; CPD L19, L27, L39, L45, L55, L59-L61, L97, L121, L127, L160-L161, L173, L183, L242, L261, L287; COV L36, L51, L56, L63, L69, L81, L85, L121, L141-L144, L157, L222; CONF L19, L50, L56, L69, L152, L177-L183, L233-L237, L266, L301, L353, L497, L615; NVI L29, L49, L61, L85, L101, L119, L130, L142-L154; FPC L15, L48; CHECK L29, L64-L66, L86, L99, L222-L224, L251; FUTURE-AI-DATA-CENTER-PLAN §3 L50 |

## 1 Purpose and boundary

This seam fixes where every nv-stx service can be reached on the network, which networks it may use, and how
the network around it (HAProxy, DNS, certificates, firewalls, the card's existing network owner) must be set up
for the architecture's rules to hold. It is the contract between nv-stx processes and the physical/logical
networks they run on, between nv-stx services and each other at the socket level, between nv-stx and the
HAProxy frontend tier, and between nv-stx and clients at the level of host names and TLS termination.

**What crosses this seam**

| # | Item | Parties |
|---|---|---|
| 1 | The network plane catalogue: management/OOB, S3 front-end, inter-DPU control, storage RDMA fabric, client RDMA, KMS peer, external integrations, local, and platform-owned channels that nv-stx never binds | every service; network owner |
| 2 | Node plane bindings: which interface and address carries each plane on each card; interface-binding rules (explicit address only, no wildcard, no automatic firewall/NIC change) | nv-stx-agent (validates), every service (binds) |
| 3 | The listener registry: every listening socket of every nv-stx service, with stable ID, plane, transport, ALPN, default port or socket name, peer authentication, pre-auth budget class, enable condition and stage | every service |
| 4 | The egress registry and egress grants: every outbound connection an nv-stx component may open, default empty | every service; plugin broker |
| 5 | TLS termination placement and per-listener TLS policy (versions, groups, 0-RTT off, session-ticket scoping, ALPN registry) | every TLS listener; SEAM-13 supplies keys |
| 6 | Pre-authentication connection and TLS-handshake budgets on every reachable listener | nv-stx-lb, nv-stx-agent, nv-stx-kms, nv-stx-storage, nv-stx-verifier, nv-stx-console |
| 7 | The namespace endpoint registry: aliases, addressing styles, endpoint generations and tombstones, exposure (HAProxy VIP/SNI, direct node, development direct), DNS plan, certificate coverage, publication preconditions | nv-stx-agent/CP-023 (manages), nv-stx-lb (serves), operator DNS/PKI |
| 8 | Ingress-group network projection: members' S3/PROXY/readiness endpoints, weights, slow start, drain, frontend list | nv-stx-agent/CP-023, nv-stx-lb, HAProxy |
| 9 | The HAProxy contract: rendered TCP round-robin configuration, required and forbidden directives, delivery/reconciliation and drift detection | nv-stx-agent, HAProxy, operator |
| 10 | The readiness and drain contract between nv-stx-lb and HAProxy | nv-stx-lb, HAProxy |
| 11 | Network-level contract for rack telemetry: publisher endpoint naming, UDP/QUIC reachability, datagram size, no TCP frontend for UDP | `nv-stx-provider@cp-020` on nv-stx-lb cards, nv-stx-console, browsers |
| 12 | Fabric and client-RDMA plane expectations and the network-requirements declaration given to the admitted network owner (uplinks, SF/VF, queues, steering, MTU, RDMA capabilities) | nv-stx-storage, nv-stx-lb, network owner (SEAM-26) |
| 13 | Firewall expectations document per node role (nv-stx never applies it) | operator |
| 14 | The concrete mapping onto the fsp01 development BlueField-3 | development tooling |

**Explicit non-goals (owned elsewhere)**

| Topic | Owner |
|---|---|
| Per-request endpoint resolution from SNI, HTTP authority and path; SigV4; `421`/`403` mapping; HTTP header bounds; parser and signature-verification queues | SEAM-07 S3 (NET supplies the endpoint binding and the gate primitive) |
| Record bytes and key encoding for endpoint and ingress-group records; infrastructure catalog | SEAM-03 MD |
| `EndpointId`, `EndpointGeneration`, `NodeId`, `RackId` types; tenant/namespace label syntax | SEAM-02 DM |
| Certificates, private keys, `EndpointIdentity`, service mTLS identities, rotation, trust anchors, device admission | SEAM-13 ID |
| Membership, site/rack/server tags, topology generations, rack-pool keys, member admission to a pool, failure-domain and surviving-capacity evaluation | SEAM-11 TOP (capacity numbers with SEAM-21 ADM) |
| RPC framing and session state machine over the RPC listeners | SEAM-08 RPC |
| Payload transfer mechanics, registered memory, transport selection and the per-transfer "no silent fallback" decision | SEAM-09 TR |
| RDMA device C ABI, capability discovery | SEAM-10 FFI |
| Management route schemas (`S/ingress-groups`, `N/endpoints`, node `/network-config`), authentication, OpenAPI | SEAM-17 MGT |
| Telemetry message formats, assignment descriptor, cadence, 1 Hz/30 Hz semantics | SEAM-18 TEL |
| Socket file paths on disk, systemd units, Linux capabilities, cgroups, config file precedence | SEAM-19 DEP |
| Error taxonomy and S3/HTTP mapping | SEAM-20 ERR (NET proposes `NET_*` codes) |
| The pre-authentication budget model (`PreAuthBudgets`, `SourceKey`); post-authentication admission, quotas, `SlowDown`, CPU share for TLS | SEAM-21 ADM (NET keeps the listener-side enforcement point `PreAuthGate` and its plain gate-side limit types, §3.7; no crate edge, SEAM-01 OD-WS-19 (a)) |
| The ingress desired-state record (`IngressDesiredState`, `IngressGroup`, `RackPool`, `IngressRevision`, `IngressFailurePolicy`) | SEAM-11 TOP (NET contributes the `IngressGroupNet` sub-structure, §3.9) |
| KMS wire messages (KEY) and KMS quorum/state (KMS) | SEAM-15 KEY, SEAM-22 KMS |
| Console channel framing, registration, backoff, rollout; the channel parameters the architecture leaves open (multiplexing scheme, queue bounds, reconnect/backoff timings, credential-rotation cadence, upload chunk size, per-card staging quotas/deadlines; DIST §4 L117, §6 L148) | SEAM-23 CON |
| Supervisor/service control channel message set (agent ⇄ lb/storage/kms) | SEAM-17 MGT, SEAM-19 DEP (NET registers the socket, §3.3, OD-NET-21) |
| Ownership registry for eSwitch/OVS/PF/VF/SF/queues, NVIDIA adapter contracts | SEAM-26 NVP |
| Clock policy and time authority | SEAM-06 LK |
| Backup destination protocol | SEAM-24 BAK |

Neighbours: S3 consumes NET's endpoint binding; RPC and TR consume NET's listener IDs and planes; ID supplies
the keys that NET's listeners present; TOP supplies the membership NET renders into HAProxy; DEP places the
sockets NET names; NVP owns the network resources NET only declares requirements for.

```mermaid
flowchart LR
  C["Standard S3 clients"] -->|"Frontend: HTTPS"| H["HAProxy tier (mode tcp)"]
  G["cuObject/NIXL GPU clients"] -->|"Frontend: HTTPS control"| H
  C -.->|"Frontend: direct endpoint"| LB
  H -->|"Frontend: TCP passthrough or PROXY v2"| LB["nv-stx-lb<br/>lb.s3 443, lb.s3.proxied 8443"]
  H -->|"Management: readiness mTLS 7444"| LB
  G -.->|"ClientRdma: cuObject payload"| ST
  LB -->|"Local UDS or Control: nvrpc 7450"| ST["nv-stx-storage<br/>storage.rpc 7450"]
  LB <-->|"Fabric: RDMA relay"| ST
  ST -->|"Control: TiKV gRPC"| TK["TiKV/PD"]
  LB -->|"Control: nvkms 7460"| K["nv-stx-kms (dedicated card)"]
  ST -->|"Control: nvkms 7460"| K
  K <-->|"KmsPeer: 7461"| K2["KMS peers"]
  K -->|"External: documented PQ profile"| HSM["External HSM/KMS"]
  AG["nv-stx-agent<br/>agent.mgmt 7443"] -->|"Management: outbound mTLS channel"| CON["nv-stx-console<br/>console.api 443"]
  AG -->|"Management: evidence 7470"| V["nv-stx-verifier"]
  B["Browsers and nv-stxctl"] -->|"Management: HTTPS"| AG
  B -->|"Management: WebTransport 7446/udp"| LB
  ST -->|"External: grants only"| D["Telemetry, backup, notification destinations"]
```

## 2 Parties and responsibilities

Naming note: the names `nv-stx-console` and `nv-stx-verifier` are a [PROPOSED] decision, named by product owner 31 Oct 2026;
the architecture describes the headless console (MVP §15 L1033-L1035; DIST L113-L115; PDE L72) and the device
verifier and admission workers (MVP §3 L169, L258-L283) without naming their binaries.

Tagging convention for this table: a statement followed by a parenthesised citation is [ARCH]; a statement
without a citation, or marked [PROPOSED], is [PROPOSED].

| Party | Role on this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-lb` (`services/nv-stx-lb/`) | Front-end listener owner; TLS terminator; readiness responder; host card of the CP-020 rack fast publisher process | Bind only configured Frontend and Management addresses; terminate client TLS for every namespace it is assigned (MVP §12 L864); keep TLS keys, tickets and caches bound to endpoint/namespace (MVP §12 L866); refuse 0-RTT (MVP §12 L868); enforce pre-auth connection/handshake budgets (MVP §7 L504); serve a restricted readiness endpoint separate from S3 (MVP §12 L858); drain with HTTP/1.1 close or HTTP/2 GOAWAY (MVP §12 L860); accept PROXY metadata only on the trusted PROXY listener from approved frontends (MVP §12 L828); its card hosts individually discoverable WebTransport publisher endpoints (MVP §16 L1193), bound by the `nv-stx-provider@cp-020` companion process, not by nv-stx-lb itself [PROPOSED] (SEAM-18 §3.15; SEAM-19 OD-DEP-26) | Accept namespace authority from a raw IP, forwarded header or route hint (MVP §12 L874); terminate a confidential profile's endpoint as a baseline service (CONF L50); appear ready to HAProxy without S3 capability (ADMIN §1.1 L42); expose raw unauthenticated UDP telemetry (MVP §16 L1189) |
| `nv-stx-storage` (`services/nv-stx-storage/`) | RPC and payload endpoint owner; RDMA endpoint owner; host of TiKV/PD and CP-019 on its card | Bind `storage.rpc` (mTLS, Control) and the local sockets; expose RDMA endpoints only on admitted Fabric/ClientRdma bindings (MVP §12 L942); declare network needs to the network owner (NVI L49); keep metadata traffic bounded and off the payload path (MVP §6 L397) | Expose an S3 parser or public listener (S3 terminates in nv-stx-lb, SEAM-07); fall back silently from Fabric to a TCP path (MVP §4 L296); use BMC or switch-management ports for payloads (MVP §19 L1386) |
| `nv-stx-kms` (`services/nv-stx-kms/`) | Key-service listener owner on dedicated cards | Bind `kms.client` with TLS 1.3 hybrid `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384` (MVP §10 L714); disable 0-RTT and require a fresh hybrid exchange on resumption (MVP §10 L730); bind `kms.peer` only for admitted KMS members; keep management-network separation on the KMS card (MVP §10 L665); use a private authenticated local socket in colocated development while still testing the remote PQ endpoint (MVP §10 L682) | Bind any Fabric or ClientRdma address or expose key memory to the storage fabric (MVP §10 L682); dial an HSM over an undocumented or weaker hop (MVP §10 L730); carry object bytes (MVP §10 L663) |
| `nv-stx-agent` + built-in management host (`services/nv-stx-agent/`) | Activation binder; node and cluster management listeners (`agent.mgmt`, `agent.mgmt.cluster`); console, verifier and cluster-authority client (E-01, E-02, E-19, E-20); host end of `ext.provider.local` for CP-023; connecting end of `ext.provider.mgmt.local` (0x0063) for management handlers hosted by nv-stx-lb or nv-stx-storage (CP-005, CP-020; SEAM-17 §3.20); HAProxy reconciler (OD-NET-01); node network inventory | Bind only the configured management interface/address or local transport, never wildcard (MVP §3 L185; ADMIN §1.2 L50); apply TLS, authentication and pre-auth queues on the private management interface (MVP §3 L185); open no outbound connection until explicitly configured (ADMIN §1.2 L54, §1.3 L74); report management readiness separately from data readiness (MVP §20 L1420); render and reconcile frontend configuration from persisted desired state (MVP §12 L856); report explicit actionable failure on unsupported network configuration (ADMIN §1.2 L50); collect device evidence and submit it to the verifier (MVP §3 L142, L170), including BF3 SPDM evidence through BMC Redfish `ComponentIntegrity` where that collection path is selected (CONF L266; collector placement OD-NET-19) | Change NIC/eSwitch/forwarding/firewall/routing state (MVP §3 L189; ADMIN §1.2 L50); open a debug relay, debugger port or second listener for `/dev/v1` (ADMIN §9.5 L338-L342); poll NVIDIA, Kubernetes, registries or the console by default (ADMIN §9.7 L368; MVP §3 L189); host provider code or bind a provider's listener (MVP §20 L1416; CPD §1 L45; SEAM-01 INV-WS-33) |
| `nv-stx-console` (`services/nv-stx-console/`) | Console API server; target of each card's outbound channel; PDK console backend | Serve `/v1/system/registered-devices/{device_id}/channel` over TLS with mutual authentication (ADMIN §1.3 L65; DIST L115); be the only component that dials marketplace/registry sources (MVP §15 L1033; DIST L113); discover rack publisher endpoints only from the reliable snapshot/assignment updates (MVP §16 L1157); dial a card's `agent.mgmt` only for the optional, explicitly configured direct transport (DIST L115; SEAM-23 `transport.direct`, E-24) | Require inbound connectivity to cards (DIST L115); scan nodes or infer publisher endpoints from rack names (MVP §16 L1157); require direct console-to-plugin connectivity (PCFG L77) |
| `nv-stx-verifier` (`services/nv-stx-verifier/`) | Evidence submission and revocation-feed listener in trusted shared management services | Bind `verifier.api` on the Management plane only [PROPOSED]; accept device evidence from nodes and peer evidence/bootstrap checks from KMS members, and return signed scoped admission results (MVP §3 L142-L145); serve the revocation feed and trust bundle to admitted nv-stx-lb, nv-stx-storage, nv-stx-kms and nv-stx-agent identities (E-19) [PROPOSED] (SEAM-13 §3.16-§3.17); issue a fresh challenge and verify SPDM signatures and nonce independently of any BMC HTTP success result (CONF L266) | Listen on Frontend, Fabric or ClientRdma planes [PROPOSED]; accept a self-approval from the requesting node (MVP §3 L169; ADMIN §1.1 L46); dial a BMC unless SEAM-13 OD-ID-05 (OD-NET-19) selects verifier-side collection [PROPOSED] |
| Extension host (`crates/nv-stx-extension/`) and isolated plugin workers (`plugins/`, `providers/`) | No listeners; brokered egress only | Give each ordinary worker default-deny egress (MKT L186); route connector traffic through scoped destination grants (MKT L174; MKT L21); restrict destination and operation (MKT L673); use authenticated Unix sockets locally and the admitted authenticated transport remotely (MKT L184) | Open a listener, register a route or a socket (ADMIN §9.6 L350; MKT L464; FPC L48; PCFG L13); receive unfiltered egress (MKT L675) |
| First-party providers with network surfaces: CP-021 and CP-015 in-process in nv-stx-lb and nv-stx-storage; CP-019 in nv-stx-storage; CP-020 as the separate process `nv-stx-provider@cp-020` (publisher role on `Ingress` nodes, collector role on nodes with producers, baseline role on nodes assigned it; SEAM-18 §3.15, SEAM-19 §3.2); CP-023 as the separate process `nv-stx-provider@cp-023` behind the nv-stx-agent router over `nvpv/1` [ARCH] process boundary (CPD §1 L45; ADMIN §1.1 L44); CP-005, CP-006 and CP-022 egress only; CP-001 is a bucket plugin under `plugins/` (SEAM-01 §3.2) whose egress the SEAM-16 broker opens under its grant (E-12) | Implement listeners or egress named in the registries | Use only registry entries and grants of this seam | Create unregistered sockets [PROPOSED]; run inside nv-stx-agent [ARCH] (MVP §20 L1416; CPD §1 L45; SEAM-01 INV-WS-33; SEAM-19 INV-DEP-06) |
| `nv-stx-provider@<cp>` units (SEAM-19 §3.2, §3.5) | Provider processes | Bind only their `ext.provider.local` socket and, when hosted by nv-stx-lb or nv-stx-storage and declaring `nv-stx.mgmt-handler.v1`, their `ext.provider.mgmt.local` socket (both through systemd socket units), and their registered listeners; reach other services with their own SEAM-13 identity (SEAM-16 §3.19.5) [PROPOSED] | Open a TCP or wildcard listener for `nvpv/1` [PROPOSED] (SEAM-16 OD-EXT-27) |
| `nv-stx-frontend` (HAProxy on a qualified BlueField, SEAM-19 §3.2) | Managed frontend whose configuration the nv-stx-agent reconciler renders (§3.10.4) | Present its SEAM-13 `frontend` readiness client certificate (`frontend/q/<ingress-group-id>`, profile `frontend-client-v1`, or an operator certificate under `planes["frontend"]` for customer-managed HAProxy; SEAM-13 §3.12, §3.20, INV-ID-48) to `lb.readiness` only [PROPOSED] | Hold customer TLS keys [ARCH] (MVP §12 L870) |
| `nv-stxctl` (`tools/nv-stxctl/`) | Local and remote management client | Act as the local login console and remote CLI over the same management API (MVP §3 L173): `agent.mgmt.local` on the card (including, under `sudo`, the `RouteClass::LocalOnly` routes node claim, claim-info, development status, audit external evidence and recovery policy), `agent.mgmt` (node authority) and `agent.mgmt.cluster` (cluster authority) remotely, `agent.admin.local` only for `development enable/disable` (ADMIN §9.5 L332; SEAM-17 §3.10.4; SEAM-19 §3.9, OD-DEP-13); `core enable` is a direct root systemd action that starts the agent, not an agent route (SEAM-19 §3.16); expose ingress groups as `nv-stxctl cluster ingress-group ...` (SEAM-11 §3.25), namespace endpoints as `nv-stxctl namespace endpoints ...` and the network check as `nv-stxctl node network check` (a `node` verb requested from SEAM-17 §3.24.2) [PROPOSED] (command groups `cluster`, `node`, `namespace` are interface requirements, MVP §15 L1077) | Change interface, route or firewall state [PROPOSED] |
| `nv-stx-plugin` (`tools/nv-stx-plugin/`) and `pdk-mcp` (`tools/pdk-mcp/`) | Developer tools | Reach the card only through the PDK console and its outbound channel (PDE L74); pdk-mcp uses stdio or an authenticated local connection to the PDK backend (PDE L74) | Open a debugger port or a direct card installer (PDE L74; DIST L61) |
| HAProxy (third party) | TCP frontend tier | `mode tcp`, explicit `balance roundrobin`, every ready member an active backend (MVP §12 L828); forward the original TLS stream (MVP §12 L828); run redundant and sized for aggregate traffic (MVP §12 L836) | Terminate customer TLS, hold TLS keys, TiKV credentials or object metadata (MVP §3 L155; §12 L870); use cookies, source hashing, stick tables or `backup` servers (MVP §12 L828-L830); carry UDP/QUIC telemetry (MVP §16 L1193) |
| TiKV/PD (third party) | Shared metadata deployment on storage cards; PD quorum on three approved DPUs initially, five for a two-failure target | Exchange authenticated database control traffic between members coordinated by the shared PD quorum (MVP §3 L124-L127, L167-L168) over TiKV's authenticated TCP/gRPC on the Control plane (MVP §6 L397); bind explicit addresses rendered from plane bindings [PROPOSED] | Be reachable from nv-stx-lb with raw credentials (MVP §12 L880); bind wildcard [PROPOSED] |
| NVIDIA platform software and the admitted network owner (DPF/OVS/DMS/NVUE, BMC, RShim) (`bluefield` profile; `generic-host`: §3.20) | Owner of eSwitch/OVS/SF/VF/queue resources and recovery channels | Receive nv-stx's network requirements declaration and apply it through its supported interface (NVI L49); stay the single owner per steering domain (NVI L142) | Be bypassed by an nv-stx provider changing root forwarding (NVI L49); have its RShim channel seized (NVI L85) |
| Standard S3 clients; cuObject/NIXL clients | External callers | Use namespace-bound HTTPS endpoints, path-style or virtual-hosted (MVP §7 L508); GPU clients send HTTPS control through HAProxy and exchange authorized RDMA payload with storage (MVP §3 L86-L131) | (n/a) |
| Browsers and console users | Management and telemetry clients | Use authenticated sessions without credentials in URLs (MVP §16 L1157); open WebTransport sessions to advertised publishers (MVP §16 L1187) | (n/a) |
| External HSM/KMS, IdP, telemetry/backup/notification destinations, registries | Permitted integration endpoints (MVP §3 L80; CPD L59) | Be reached only under explicit egress grants | Be reported as NVIDIA-attested (MVP §3 L280) |
| Operator DNS, PKI, firewall and VIP infrastructure | Environment owners | Publish DNS records and issue certificates that cover each alias (MVP §6 L448); apply the firewall expectations; provide the VIP/failover arrangement (MVP §12 L864) | Let the excluded provider substitute an endpoint in the confidential profile (CONF L235) |

## 3 Contract

### 3.1 Network planes

A plane is a logical network class with its own rules. Several planes may share one interface only when the node
configuration declares the collapse explicitly (§3.2). [PROPOSED] structure; the traffic classes are [ARCH]:
RDMA for accelerated object movement, TCP/TLS for standard S3 and control traffic, and parallel UDP-based
QUIC/WebTransport live telemetry (MVP §1 L46), plus the management, KMS and external-integration flows of the MVP §3
diagram (MVP §3 L86-L152).

| Code | Plane | Carries | Source | Physical expectation |
|---|---|---|---|---|
| 0x00 | `Local` | Same-card IPC: lb⇄storage control and payload (SEAM-08/09), local nv-stxctl, local recovery, colocated KMS, local telemetry producers, plugin worker sockets; explicit loopback TCP where a vendor component needs it | MVP §12 L934; MVP §10 L682; MKT L184 | `AF_UNIX`; `127.0.0.1`/`::1` only when named explicitly |
| 0x01 | `Management` | Management HTTPS (agent), card-to-console channel, verifier evidence, HAProxy readiness probes, browser WebTransport to rack publishers, reliable 1 Hz SSE, OS SSH (not nv-stx) | MVP §3 L185; ADMIN §1.3 L65; MVP §12 L858; MVP §16 L1167, L1193 | OOB/management port (on DGX-class BF4, the RJ45 OOB port; MVP §19 L1386) (`bluefield` profile; `generic-host`: §3.20) |
| 0x02 | `Frontend` | Client HTTPS for S3 including cuObject control/completion; HAProxy to nv-stx-lb TCP forwarding; direct namespace endpoints | MVP §3 L80, L86-L131; MVP §12 L828, L836 | Data-plane uplink or a function on it assigned by the network owner |
| 0x03 | `Control` | Inter-DPU authenticated TCP: SEAM-08 mTLS RPC (exec, meta, load, peer), TiKV/PD gRPC, KMS client traffic, telemetry producer batches and checkpoints, compatibility TCP/mTLS relay | MVP §12 L950; MVP §6 L397; MVP §10 L682; MVP §16 L1193 | Data-plane uplink, isolated from client networks [PROPOSED] |
| 0x04 | `Fabric` | Inter-DPU RDMA (RoCEv2 or InfiniBand): relay windows, encoded record and fragment movement | MVP §12 L942-L949; MVP §2 L64 | Authenticated isolated fabric with qualified RDMA-compatible protection per profile (MVP §10 L647; §12 L956) (`bluefield` profile; absent on `generic-host`: §3.20) |
| 0x05 | `ClientRdma` | cuObject direct payload between storage workers and client registered memory (Dynamic Connection over RoCEv2/IB) | MVP §2 L64; MVP §12 L836, L928 | Client-reachable RDMA network; never via an HTTP proxy or NAT (MVP §12 L926) (`bluefield` profile; absent on `generic-host`: §3.20) |
| 0x06 | `KmsPeer` | KMS member replication and recovery traffic | MVP §10 L676, L680 | KMS cards only; separate from Fabric |
| 0x07 | `External` | Outbound integrations: telemetry export, backup targets, notification HTTPS, connector services, IdP, external HSM/KMS, registries (console host only) | MVP §3 L80; CPD L59, L97, L121, L127 | Per site policy; egress grants only (§3.5) |
| 0x0F | `Platform` | Not nv-stx-owned: BMC/Redfish, RShim/tmfifo, PCIe/NVMe-oF host links, OVS/DPF control | NVI L85, L142; MVP §19 L1386 | nv-stx never binds a listener here; only the device-evidence collector (OD-NET-19) and admitted NVIDIA adapters dial Platform endpoints, under grants (`bluefield` profile; empty on `generic-host`: §3.20) |

```rust
// crates/nv-stx-net/src/plane.rs
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum NetworkPlane {
    Local = 0x00,
    Management = 0x01,
    Frontend = 0x02,
    Control = 0x03,
    Fabric = 0x04,
    ClientRdma = 0x05,
    KmsPeer = 0x06,
    External = 0x07,
    Platform = 0x0F,
}

#[repr(u8)]
pub enum LinkLayer { Ethernet = 1, InfiniBand = 2 } // modelled separately (NVI L119)
```

Plane rules:

| Rule | Tag |
|---|---|
| High-rate S3/RDMA payloads use the qualified data-plane path, never a BMC or switch-management port: `Fabric` and `ClientRdma` bindings are rejected on interfaces classified `Platform` or `Management` | [ARCH] (MVP §19 L1386) |
| `nv-stx-kms` never has a `Fabric` or `ClientRdma` binding | [ARCH] (MVP §10 L682) |
| On a KMS card, the `Management` binding and the `Control`/`KmsPeer` bindings are different interfaces | [PROPOSED] reading of "management-network separation" (MVP §10 L665); OD-NET-10 |
| No nv-stx listener binds an interface classified `Platform` (for example `tmfifo_net*`, BMC-facing interfaces) | [PROPOSED] consistent with RShim never being seized (NVI L85) and one owner per recovery channel (NVI L142) |
| TiKV keeps its own authenticated TCP/gRPC transport on `Control` (the architecture calls this a proposed exception to literal RDMA-only networking); replacing its consensus transport is out of MVP scope; metadata traffic is bounded and kept off the object payload path as much as possible | [ARCH] (MVP §6 L397) |
| The TCP-mode HAProxy frontend never carries UDP/QUIC telemetry; rack publishers are reached directly on `Management` | [ARCH] (MVP §16 L1193) |
| InfiniBand and Ethernet/RoCE capabilities are recorded separately per binding | [ARCH] (NVI L119) |

### 3.2 Node plane bindings and interface rules

Each node's desired network configuration (delivered through the management authority, MVP §15 L1027) names one
binding per plane it uses. The schema is `schemas/config/net-planes.v1.schema.json` [PROPOSED].

[PROPOSED] Source of the bindings by lifecycle stage: an unenrolled node has no desired state, so before enrollment
the `Management` `PlaneBinding` is read from SEAM-19 `/etc/nv-stx/node.toml` `[management]` (`bind`, `interface`;
configuration layer L3, SEAM-19 §3.10) and no other plane is bound. After enrollment the agent receives signed,
versioned desired state covering networking [ARCH] (MVP §15 L1027), and `NodeNetworkConfig` is the `network`
section of SEAM-17 `NodeDesiredConfig` (SEAM-17 §3.22: `network: Option<NodeNetworkConfig>`, values owned here).

```rust
// crates/nv-stx-net/src/plane.rs
pub struct NodeNetworkConfig {
    pub schema: u16,                         // 1
    pub node_id: NodeId,                     // SEAM-02
    pub config_generation: ConfigGeneration, // SEAM-02, desired-state generation
    pub profile: NetProfile,                 // Production | SingleNodeDevelopment | DevelopmentCluster
    pub planes: Vec<PlaneBinding>,
    pub collapses: Vec<PlaneCollapse>,       // explicit sharing declarations
    pub listener_overrides: Vec<ListenerOverride>,
}

pub struct PlaneBinding {
    pub plane: NetworkPlane,
    pub interface: IfName,                   // e.g. "oob_net0"; never "any", "*" or empty
    pub addresses: Vec<IpAddr>,              // must be assigned to `interface` at bind time
    pub link_layer: Option<LinkLayer>,       // Fabric / ClientRdma only
    pub rdma_device: Option<RdmaDeviceName>, // e.g. "mlx5_2"; also in the SEAM-10 device allowlist
    pub expected_mtu: Option<u32>,           // bytes, link MTU; checked, never set
    pub owner_ref: Option<ResourceOwnerRef>, // SEAM-26 ownership-registry entry for the SF/VF/uplink; type from
                                             // nv-stx-types (SEAM-02 encoding, SEAM-26 semantics; SEAM-01
                                             // OD-WS-20 (b): no nv-stx-net -> nv-stx-platform edge)
}

pub struct PlaneCollapse {
    pub planes: Vec<NetworkPlane>,           // e.g. [Management, Frontend]
    pub interface: IfName,
    pub reason: String,                      // shown in profile status and CLI
}

pub struct ListenerOverride {
    pub listener: ListenerId,
    pub instance: u8,                        // 0 = default instance; dev may run lb@1, lb@2
    pub port: Option<u16>,
    pub address: Option<IpAddr>,             // must belong to the listener's plane binding
    pub disabled: bool,
}
```

| Rule | Tag |
|---|---|
| Bind only explicitly configured interfaces/addresses or local transport; no wildcard fallback (`0.0.0.0`, `::`, empty host, "any") anywhere | [ARCH] (MVP §3 L185; ADMIN §1.2 L50) |
| No automatic firewall, NIC, eSwitch, forwarding, routing, offload or host-connectivity change at install, enable or empty-core startup | [ARCH] (MVP §3 L185, L189; ADMIN §1.2 L50) |
| After activation nv-stx still never changes those settings itself: any change it needs is declared to the admitted network owner, which applies it through its own supported NVUE/OVS/DPF interface; no nv-stx provider replaces the root forwarding configuration or interferes with existing host traffic (`bluefield` profile; `generic-host`: §3.20) | [ARCH] declaration to the owner and no root-forwarding replacement (NVI L49); one owner per steering domain (MVP §3 L212; NVI L142); "never itself, at any time" [PROPOSED] |
| nv-stx integrates with an existing DPF, network or fleet owner rather than competing with its reconciliation (`bluefield` profile; `generic-host`: §3.20) | [ARCH] (MVP §3 L212) |
| An address missing from its interface, an unknown interface or an unsupported configuration is an explicit actionable failure; existing workloads stay unchanged; no substitute address is chosen | [ARCH] (ADMIN §1.2 L50) |
| MTU is checked against `expected_mtu` and reported; nv-stx never changes MTU, ECN, PFC or queue configuration; those are fabric-wide owner settings | [ARCH] (MVP §18 L1236; NVI L49) |
| Interfaces created by the network owner (SF/VF) are used only after the SEAM-26 ownership registry records nv-stx's delegated use | [ARCH] explicit, versioned delegation (MVP §3 L212; NVI L142) with registry mechanics in SEAM-26 |
| Production profiles may collapse `Management` with `Frontend` or `Control` only by an explicit `PlaneCollapse`; KMS cards never collapse `Management` with `Control` or `KmsPeer` | [PROPOSED] (OD-NET-10) |
| Single-node development may collapse any planes except `Platform`; the collapse is shown in profile/status APIs and the CLI | [ARCH] limitations displayed (MVP §3 L232); collapse rule [PROPOSED] |

### 3.3 Listener registry

[PROPOSED] Every listening socket of every nv-stx service is a row in `schemas/config/net-listeners.v1.toml`;
`cargo xtask codegen` generates `nv_stx_net::registry::LISTENERS` from it into the committed
`src/generated/registry.rs`, and `cargo xtask codegen --check` fails on drift (SEAM-01 §3.17; no `build.rs`).
A socket not in the registry is a defect (INV-NET-05). IDs are `u16`, append-only; retired IDs stay reserved. Listener names, IDs, default ports, socket
names and ALPN tokens are [PROPOSED] and ports are configurable per node (OD-NET-06); the activation binder checks
them against sockets already open on the card (§3.4). The plane, transport-security and peer-authentication
facts in each row are [ARCH] where the notes and §3.6 cite the architecture, otherwise [PROPOSED].

| ID | Name | Service | Plane | Transport, ALPN | Default port or socket | Peer authentication | Enabled when | Pre-auth class | First stage |
|---|---|---|---|---|---|---|---|---|---|
| 0x0001 | `agent.mgmt` | nv-stx-agent | Management | TCP, TLS 1.3 (OD-NET-18), `h2`, `http/1.1` | 7443 | Management sessions (`/v1/auth/sessions`) with audience `nv-stx-mgmt:node:<node_id>` (SEAM-17 §3.1); mTLS with the console's client certificate for the optional console direct transport (DIST L115; E-24); mTLS with the `svc` leaf `plugin-worker/q/cp-023` of `nv-stx-provider@cp-023` (the cluster management authority; SEAM-13 §3.13.1), accepted only for signed `NodeDesiredConfig` apply with `issuer = Cluster` (E-21; SEAM-17 §3.22) and, on KMS cards, `POST /v1/system/kms/admin-requests` as `ProductDispatch(KmsAdmin)` (E-23; SEAM-17 §3.21.3; SEAM-22 §3.19, OD-KMS-01); any other `svc` role or qualifier, including the node's own `agent` leaf, is refused with `ID_ROLE_MISMATCH` (SEAM-13 §3.13.1 rule 2). Server certificate: the node's `MTK` certificate signed by `MK`, which service clients verify against the administrator-approved `node.mk_fingerprint` pin (SEAM-13 §3.13.1) | Host enabled (not dormant) | `mgmt` | DEV-0 |
| 0x0002 | `agent.mgmt.local` | nv-stx-agent | Local | `AF_UNIX` stream | `agent/mgmt.sock` under the DEP runtime directory | `SO_PEERCRED` plus local login for node routes (MVP §3 L173, §15 L1071); a uid-0 peer is mapped to `node-root` and only it reaches the `RouteClass::LocalOnly` routes served here: `POST /local/v1/node/claim`, `POST /local/v1/node/claim-info` (was `GET`; 0.7: it renews the claim secret, SEAM-17 0.16 §3.10.5), `GET /local/v1/development`, `POST /local/v1/audit/external-evidence`, `POST /local/v1/recovery/policy` (SEAM-17 §3.1, §3.10.4, OD-MGT-13) | Host enabled | `local` | DEV-0 |
| 0x0003 | `agent.recovery.local` | nv-stx-agent | Local | `AF_UNIX` stream | `agent/recovery.sock` (SEAM-19 §3.9 layout; OD-NET-21 (2)) | Independently provisioned recovery identity (ADMIN §9.4 L320) | Host enabled | `local` | M1 (DEV-0 skeleton) |
| 0x0004 | `cp020.telemetry.checkpoint` (named `agent.telemetry.checkpoint` before 31 Oct 2026; ID unchanged) | `nv-stx-provider@cp-020` in its baseline role on nodes assigned that role; never nv-stx-agent (OD-NET-08) | Control | TCP, TLS 1.3 mTLS, `nvtel-ckpt/1` | 7448 | Producer service identities: a collector's `plugin-worker/q/cp-020` leaf, admitted through SEAM-13 §3.15 `admit_service_peer` (#1594) | CP-020 installed and node assigned SEAM-11 `DeploymentRole::TelemetryBaseline` (SEAM-11 §3.8) | `service-mtls` | DEV-3 |
| 0x0005 | `svc.supervisor` | Each role service (nv-stx-lb, nv-stx-storage, nv-stx-kms) binds; nv-stx-agent connects (OD-NET-21 (1a)) | Local | `AF_UNIX` seqpacket | `supervisor/<role>/supervisor.sock` (SEAM-19 §3.7 layout) | `SO_PEERCRED` uid check both ways plus the per-launch instance token (SEAM-17 §3.21.1, SEAM-19 §3.7) | A role service is installed on the node | `local` | DEV-0 |
| 0x0006 | `agent.admin.local` | nv-stx-agent | Local | `AF_UNIX` stream | `agent/admin.sock`, mode 0600 (SEAM-19 OD-DEP-13; owner, group and mode in §3.3.1) | `SO_PEERCRED` uid 0 only; carries only `POST /local/v1/development/enable` and `POST /local/v1/development/disable` (SEAM-17 §3.1, §3.10.4; SEAM-19 OD-DEP-13), which no remote API, console channel, `/dev/v1` or MCP can invoke (ADMIN §9.5 L332); the other `LocalOnly` routes are on 0x0002 | Host enabled | `local` | DEV-0 |
| 0x0007 | `agent.mgmt.cluster` | nv-stx-agent (router; CP-023 handlers run in `nv-stx-provider@cp-023` behind `nvpv/1`) | Management | TCP, TLS 1.3 (OD-NET-18), `h2`, `http/1.1` | 7445 | Management sessions with audience `nv-stx-mgmt:cluster:<cluster_id>` (SEAM-17 §3.1 rule 2); client `svc` leaf `agent` chained to a `svc` issuing CA of the current trust bundle, accepted only for inventory, readiness and membership reports of the caller's own `node_id` (E-20; SEAM-13 §3.13.1 rule 2; any other role or qualifier is `ID_ROLE_MISMATCH`). Server certificate per SEAM-13 OD-ID-23 (default (c)): the hosting node's `svc` leaf `agent` with SAN DNS `mgmt.{cluster_zone}` and the node's management address, or an operator-installed certificate for that name when the operator configures one; never a per-node `MK` pin (OD-NET-13) | CP-023 installed, cluster association present and node selected to host the cluster management authority per SEAM-17 OD-MGT-19 (default (a)); the SEAM-11 `DeploymentRole` that records the selection is requested (SEAM-11 `DeploymentRole::Management` is implicit on every enabled node and does not select it) | `mgmt` | DEV-0 |
| 0x0010 | `lb.s3` | nv-stx-lb (CP-021) | Frontend | TCP, TLS (S3 policy), `http/1.1`; `h2` per OD-S3-04 | 443 | Server: endpoint certificate selected by SNI; client: SigV4 (SEAM-07) | lb role assigned, CP-021 installed, ≥1 endpoint `Active` for this member | `s3` | DEV-0 |
| 0x0011 | `lb.s3.proxied` | nv-stx-lb (CP-021) | Frontend | TCP, PROXY protocol v2 header then TLS; same ALPN as `lb.s3` | 8443 | TCP source must be an approved frontend address; then as `lb.s3` | Ingress group `proxy_protocol = v2` | `s3` | DEV-1 |
| 0x0012 | `lb.readiness` | nv-stx-lb | Management | TCP, TLS 1.3 mTLS, `http/1.1` | 7444 | Client certificate of the SEAM-13 `frontend` readiness identity (`frontend/q/<ingress-group-id>`, profile `frontend-client-v1`, or an operator certificate under `planes["frontend"]`; authorizes readiness reads on `lb.readiness` only and must match `frontends[].identity_ref`; SEAM-13 §3.1, §3.12, §3.20, INV-ID-48) plus source allowlist | lb role assigned (reports not ready until ready) | `probe` | DEV-1 |
| 0x0013 | `lb.telemetry.wt` | `nv-stx-provider@cp-020` (publisher role) on an admitted nv-stx-lb card: resource-bounded companion of the TLS/S3 role [ARCH] (MVP §16 L1141); separate process [PROPOSED] (SEAM-18 §3.15; SEAM-19 §3.2, OD-DEP-26) | Management | UDP, QUIC + HTTP/3 + WebTransport, `h3` | 7446/udp | Short-lived namespace- and endpoint/shard-scoped session credential with per-publisher authorization and revocation (MVP §16 L1145); origin validation (MVP §16 L1189); presentation mechanism OD-NET-22 | CP-020 installed, node assigned SEAM-11 `DeploymentRole::RackTelemetryPublisher` and publisher assignment installed | `telemetry` | DEV-3 |
| 0x0014 | `lb.telemetry.ingest` | `nv-stx-provider@cp-020` (publisher role), as 0x0013 | Control | UDP, QUIC datagrams, mTLS, `nvtel/1` (OD-NET-07) | 7447/udp | Producer service identities in the same rack | `RackTelemetryPublisher` assigned and publisher assignment installed | `service-mtls` | DEV-4 |
| 0x0015 | `lb.telemetry.local` | `nv-stx-provider@cp-020` (publisher role), as 0x0013 | Local | `AF_UNIX` seqpacket | `cp020/telemetry.sock` (directory of the `nvstx-cp020` account; SEAM-19 §3.9 layout) | `SO_PEERCRED` of supervised producers | `RackTelemetryPublisher` assigned and publisher assignment installed | `local` | DEV-3 |
| 0x0016 | `lb.fabric` | nv-stx-lb (CP-015) | Fabric | RDMA connection establishment (NIXL/UCX or DOCA RDMA) | qualify in M0 (OD-NET-09) | Admitted storage service identities (SEAM-13) | Remote RDMA profile admitted | `service-mtls` | DEV-4 |
| 0x0020 | `storage.rpc` | nv-stx-storage | Control | TCP, TLS 1.3 mTLS, `nvrpc/1` (SEAM-08) | 7450 | Admitted lb/storage service identities only (SEAM-08 §3.6 HELLO roles `Lb`, `Storage`; §3.7) | storage role assigned, remote transport admitted | `service-mtls` | DEV-4 |
| 0x0021 | `storage.rpc.local` | nv-stx-storage | Local | `AF_UNIX` seqpacket (SEAM-08 §3.7) | `storage/rpc.sock`, owner `nvstx-storage`, group `nvstx-lb`, mode 0660 (SEAM-19 §3.9) | `SO_PEERCRED` of the supervised nv-stx-lb unit plus channel-binding proof (SEAM-08 §3.7); no other peer | storage role assigned | `local` | DEV-0 |
| 0x0022 | `storage.payload.local` | nv-stx-storage | Local | `AF_UNIX` stream (SEAM-09 §3.13) | `storage/payload.sock` | `PayloadChannelBind` token from the control session (SEAM-09) | storage role assigned | `local` | DEV-0 |
| 0x0023 | `storage.xfer.compat` | nv-stx-storage | Control | TCP, TLS 1.3 mTLS, `nvxfer/1` | 7451 | Admitted lb/storage service identities (mTLS), then a first frame `PayloadChannelBind` carrying the `PayloadChannelToken` the listening storage issued on the dialler's SEAM-08 C1 or C4 session; the TLS peer must equal that session's peer (SEAM-09 §3.15) | A compatibility transport profile is selected (SEAM-09 §3.15) | `service-mtls` | DEV-3 |
| 0x0024 | `storage.fabric` | nv-stx-storage (CP-015) | Fabric | RDMA connection establishment | qualify in M0 (OD-NET-09) | Admitted service identities | Remote RDMA profile admitted | `service-mtls` | DEV-4 |
| 0x0025 | `storage.client-rdma` | nv-stx-storage (CP-015, cuObject server library) | ClientRdma | cuObject server-side RDMA endpoint using Dynamic Connection transport over RoCEv2 or InfiniBand (MVP §2 L64); which side is the DC initiator or target, how the client endpoint is addressed and whether any listening endpoint exists on the storage side: qualify in M0 against the pinned cuObject server release (MVP §2 L66; §12 L926); no nv-stx TCP listener [PROPOSED] | qualify in M0 | cuObject token authority issued under the LB's request authority (SEAM-09) | cuObject profile admitted | n/a | M2 qualified (MVP §21 L1572); M0 package feasibility only (MVP §21 L1582) |
| 0x0026 | `storage.broker.local` | nv-stx-storage (CP-019 broker) | Local | `AF_UNIX` stream; the CP-019 broker protocol SEAM-03 owns (OD-MD-09 (a); framing fixed there, with OD-NET-23), whose client types the agent links through `nv-stx-metadata`; not `nvrpc/1` (SEAM-08 OD-RPC-18 default (b); SEAM-17 OD-MGT-02) | path, owner and group per SEAM-19 §3.9 (paired change, OD-NET-23); never under `storage/`, whose traversal is limited to the lb group (SEAM-19 §3.7, §3.9) | `SO_PEERCRED` uid of `nvstx-agent` or `nvstx-cp023` only, for `InfraCatalog`/`AdminDomain` operations and metadata health of the CP-019 broker (E-22; SEAM-03 §3.2, OD-MD-09) | storage role assigned and CP-019 installed | `local` | DEV-0 |
| 0x0030 | `kms.client` | nv-stx-kms | Control | TCP, TLS 1.3, group `X25519MLKEM768` only, `TLS_AES_256_GCM_SHA384`, mTLS, `nvkms/1` | 7460 | Admitted nv-stx-lb (configured ingress key purposes only) and nv-stx-storage identities (MVP §3 L135-L138; §10 L708; SEAM-15) | KMS role active | `kms` | DEV-3 |
| 0x0031 | `kms.peer` | nv-stx-kms | KmsPeer | TCP, TLS 1.3 hybrid as above, mTLS, `nvkms-peer/1` | 7461 | Admitted KMS members only (MVP §10 L676, L680) | KMS member of a ≥2 member group | `service-mtls` | DEV-4 |
| 0x0032 | `kms.local` | nv-stx-kms | Local | `AF_UNIX` stream | `kms/local.sock` (SEAM-19 layout) | `SO_PEERCRED` plus the same authorization contract (MVP §10 L682) | Colocated development KMS only | `local` | DEV-3 |
| 0x0040 | `verifier.api` | nv-stx-verifier | Management | TCP, TLS 1.3 mTLS, `nvid/1` (SEAM-13 §3.17 verifier RPC) | 7470 | `svc` identities of nv-stx-agent, nv-stx-lb, nv-stx-storage and nv-stx-kms (`svc-mtls-v1`); before device admission only an `MK`-self-signed client certificate whose fingerprint matches the approved association, for `OpenChallenge`/`SubmitEvidence` of its own `NodeId` (SEAM-13 INV-ID-44). Basis: enrolled nodes in restricted maintenance submit device evidence (MVP §3 L142-L143; ADMIN §1.1 L46); KMS members submit peer evidence and bootstrap checks (MVP §3 L144) | Verifier deployed | `service-mtls` | DEV-4 |
| 0x0050 | `console.api` | nv-stx-console | Management (console host) | TCP, TLS 1.3, `h2`, `http/1.1` | 443 | TLS policy `tls.console` (SEAM-13 `console-tls-v1`, §3.13.1): console administrator sessions without a client certificate; on the card channel route `/v1/system/registered-devices/{device_id}/channel` (E-01) a client certificate is required: the card's management credential (key `MK`) chained to the console's device-management CA, with SAN node equal to `{device_id}` and current binding and credential generations (SEAM-13 §3.6 rule 11; SEAM-23 §3.8). The device-management CA is the only client trust anchor, never the cluster `svc` CAs. Mutual authentication of the card channel [ARCH] (DIST L115) | Console deployed | `mgmt` | DEV-0 |
| 0x0051 | `console.pdk.local` | nv-stx-console (PDK backend) | Local (workstation) | stdio or `AF_UNIX` stream | PDK runtime directory on the PDK host | Authenticated local connection (PDE L74) | PDK backend running | `local` | DEV-1 |
| 0x0060 | `ext.worker.local` | Extension host | Local | Inherited `socketpair` per worker instance; no filesystem listener (OD-NET-21 (3a)) | n/a | Inheritance plus binding/instance generation check | Worker instance launched | `local` | DEV-2 |
| 0x0061 | `ext.worker.remote` | Extension host | Control | TCP, TLS 1.3 mTLS, `nvwk/1` (SEAM-16 §3.12.1, OD-EXT-16) | 7480 | Admitted remote worker identities (MKT L184) | `external-approved-worker` execution profile admitted (MKT L355) | `service-mtls` | Reserved (M2+) |
| 0x0062 | `ext.provider.local` | `nv-stx-provider@<cp>` through its systemd socket unit `nv-stx-provider@<cp>.socket` (SEAM-16 OD-EXT-27 (a)); the peer is the provider's host: nv-stx-agent for CP-023 and authentication providers, nv-stx-lb or nv-stx-storage for providers they host (SEAM-16 §3.19.5) | Local | `AF_UNIX` stream, `nvpv/1` (not a TLS ALPN) | `providers/<cp>/nvpv.sock`, socket group = the host's group, mode 0660 | `SO_PEERCRED` of the connecting process equals the host service account; the host accepts the provider only after the `HELLO` release digest and service-role identity reference match the admitted release (SEAM-16 §3.19.5). Which end listens follows SEAM-16 OD-EXT-27. When the host is nv-stx-lb or nv-stx-storage, nv-stx-agent is refused here and reaches the provider's `nv-stx.mgmt-handler.v1` handler only on 0x0063 `ext.provider.mgmt.local` | Provider installed | `local` | DEV-0 (CP-023 runs as a `process` provider in DEV-0, SEAM-16 §9) |
| 0x0063 | `ext.provider.mgmt.local` | `nv-stx-provider@<cp>` through its second systemd socket unit `nv-stx-provider-mgmt@<cp>.socket` (SEAM-16 §3.19.5, OD-EXT-27 (a); SEAM-19 §3.5); the peer is always nv-stx-agent, which connects to dispatch `nv-stx.mgmt-handler.v1` (SEAM-17 §3.20) | Local | `AF_UNIX` stream, `nvpv/1` (not a TLS ALPN) | `provider-mgmt/<cp>/mgmt.sock`, socket group `nvstx-agent`, mode 0660 (directory `<account>:nvstx-agent` 0750, SEAM-19 §3.9) | `SO_PEERCRED` of the connecting process equals `nvstx-agent`; the agent accepts the provider only after the `HELLO` release digest and service-role identity reference match the admitted release, and only `nv-stx.mgmt-handler.v1` is negotiated on this session (any other family ⇒ `SESSION_ERROR` `protocol_violation`, SEAM-16 §3.19.5) | Provider installed whose host is nv-stx-lb or nv-stx-storage and whose admitted manifest declares `nv-stx.mgmt-handler.v1` (today CP-005, CP-020) | `local` | DEV-3 (CP-020 management dispatch) |
| 0x0070 | `tikv.server` | TiKV (third party, storage cards) | Control | TCP gRPC with TiKV TLS (MVP §6 L397) | pinned-release default, qualify in M0 | TiKV/PD security configuration (SEAM-03); members exchange authenticated database control traffic (MVP §3 L124) | metadata member assigned | vendor | DEV-0 |
| 0x0071 | `tikv.status` | TiKV | Local by default (explicit `127.0.0.1`); Control only if M0 shows a remote health consumer needs it | Status/metrics endpoint of the pinned release; protocol, TLS support and port: qualify in M0 | pinned-release default | Never bound on Frontend, Management or a wildcard address; reached only by CP-019 in nv-stx-storage, which reports TiKV status to the agent's metadata health check through `InfraCatalog`/health over E-22; nv-stx-agent holds no `meta` credential and never dials TiKV/PD (SEAM-03 INV-MD-01; SEAM-13 §3.1) [PROPOSED] | metadata member assigned | vendor | DEV-0 |
| 0x0072 | `pd.client` | PD | Control | TCP with TLS; protocol detail of the pinned release, qualify in M0 | pinned-release default | PD security configuration | PD member assigned (shared PD quorum on approved BlueFields, MVP §3 L125, L168) | vendor | DEV-0 |
| 0x0073 | `pd.peer` | PD | Control | TCP with TLS; qualify in M0 | pinned-release default | PD members | PD member of a ≥2 member group (three initially, five for a two-failure target, MVP §3 L168; §11 L764-L766) | vendor | DEV-4 |
| 0x0080 | `haproxy.frontend` | HAProxy (third party) | Frontend (frontend host) | TCP passthrough | VIP:443 per endpoint exposure | none (TLS passes through) | Ingress group with frontends | vendor | DEV-1 |
| 0x0081 | `haproxy.admin` | HAProxy | Local (frontend host) | `AF_UNIX` runtime/stats socket | frontend host local | local only | Managed frontend mode | vendor | DEV-1 |
| 0x0090 | `os.ssh` | OS (not nv-stx) | Management | SSH | 22 | OS policy | Operator policy | OS | DEV-0 |
| 0x00A0 | `tel.collector.local` | `nv-stx-provider@cp-020` (node collector role) | Local | `AF_UNIX` seqpacket (SEAM-18 §3.17, one message per process per tick) | `cp020/collector.sock` (directory of the `nvstx-cp020` account) | `SO_PEERCRED` of supervised data-service processes (in-process samplers) | CP-020 configured | `local` | DEV-3 |
| 0x00A1 | `tel.baseline.view` | `nv-stx-provider@cp-020` (baseline role) | Control | TCP, TLS 1.3 mTLS, `nvtel-view/1` | 7449 | Management-host (nv-stx-agent) `svc` identities, which dial it to fetch the scoped one-second view and assignment descriptor (SEAM-18 §3.22) | SEAM-11 `DeploymentRole::TelemetryBaseline` assigned | `service-mtls` | DEV-3 |

Notes:

- [PROPOSED] Socket file names are relative names; SEAM-19 DEP owns the runtime directory (`/run/nv-stx/`),
  ownership and modes. Default names follow the SEAM-19 §3.9 layout, which lists `agent/recovery.sock`,
  `cp020/telemetry.sock`, `cp020/collector.sock`, `providers/<cp>/nvpv.sock` and `provider-mgmt/<cp>/mgmt.sock`
  (OD-NET-21 (2); SEAM-16 OD-EXT-27); the `storage.broker.local` path is added there with OD-NET-23.
- [PROPOSED] `storage.broker.local` (0x0026) as built (#1390, S4.2 slice c, lane nv-stx5;
  `services/nv-stx-storage/src/broker.rs`): bound only by a `bed-config-source` build with a META host, at
  `<runtime_dir>/mdbroker/broker.sock` (socket 0660, directory `mdbroker/` 0750, created only when absent, never under
  `storage/`), through `bind_unix`. The bed binds with the process's own effective gid, because the bed has no
  `nvstx-mdadmin` group (the product group is owed with the product listener). The peer role comes from the sealed
  `SO_PEERCRED` (INV-NET-39): the bed admits a peer of the process's own uid as `ServiceRole::Agent`, and closes any
  other peer before reading a byte (the product `nvstx-agent` uid rule is owed). At most 8 connections, one thread
  each (one more is closed at accept); each read and write is bounded by 2 s and each call by 1 s
  (`ERR_DEADLINE_EXCEEDED`). Framing is SEAM-03 §3.11's broker protocol v1.
- [PROPOSED] Deviation R-06 (#1319, XO ruling of 1 November 2026): the PDK console, run as a user-level program by
  `tools/pdk-console/pdk-console.sh`, listens on port 8443 (`NVSTX_CONSOLE_PORT`), not `console.api`'s 443, because
  a user-level program cannot bind below 1024.
- [PROPOSED] SEAM-17's logical listener `mgmt-local` is realised as two sockets here, with the route placement
  SEAM-17 §3.1 and §3.10.4 fix: `agent.mgmt.local` (0x0002) serves node routes to authenticated local users and the
  `RouteClass::LocalOnly` routes (node claim, claim-info, development status, audit external evidence, recovery
  policy) to a uid-0 peer mapped to `node-root`; `agent.admin.local` (0x0006) serves only development enable and
  disable, `POST /local/v1/core/update` (#1473) and `POST /local/v1/trust/reprovision` (#1249) to uid 0 (SEAM-17
  §3.1). `core enable` is not a route: `sudo nv-stxctl core enable` enables and starts the agent's
  systemd units before any agent socket exists (SEAM-19 §3.16). SEAM-17's `mgmt-node` is `agent.mgmt` (0x0001) and
  its `mgmt-cluster` is `agent.mgmt.cluster` (0x0007).
- [PROPOSED] (#1664, WP-D1-01 S2.1; on main at f65aba775) `agent.mgmt.local` (0x0002) also serves one `/v1/…` path to a
  uid-0 peer: the `LocalOnly` console unregister `DELETE /v1/system/console-bindings/{binding_id}` (SEAM-17 §3.17.2,
  audit code 14). A non-root peer gets 403 `MGT_LOCAL_ONLY_OPERATION`; the TLS listeners conceal the row like every
  `LocalOnly` row, and the console channel refuses it. The row 0x0002 route list above names the `/local/v1` routes
  only.
- [ARCH] Native product providers run outside the built-in host supervisor's failure boundary and CP-023 extends the
  router through bounded typed dispatch across that process boundary (CPD §1 L45; ADMIN §1.1 L44; MVP §20 L1416).
  [PROPOSED] So no listener of CP-020 or CP-023 is bound by nv-stx-agent: CP-020 binds 0x0004, 0x0013-0x0015,
  0x00A0 and 0x00A1 in `nv-stx-provider@cp-020`; the agent binds `agent.mgmt.cluster` and dispatches to
  `nv-stx-provider@cp-023` over `ext.provider.local` and, only as the connecting client, to management handlers
  hosted by nv-stx-lb or nv-stx-storage (CP-005, CP-020) over `ext.provider.mgmt.local`, whose socket the
  provider's socket unit binds.
- [PROPOSED] lb, storage and kms expose no management HTTP listener of their own; their management surfaces are
  the agent's router (SEAM-17 OD-MGT-14 default), `svc.supervisor`, and for nv-stx-lb the restricted HAProxy
  readiness endpoint, which the architecture requires to be separate from public S3 [ARCH] (MVP §12 L858).
- [ARCH] There is no debugger listener (ADMIN §9.5 L342; DIST L61), and nv-stx has no live debugger (operator
  ruling q78, 9 November 2026; PDE L117). `/dev/v1` is multiplexed over the
  existing registered-device channel and adds no card listener (ADMIN §9.5 L338; PDE L78; DIST L55; PCFG L197).
- [ARCH] Recovery uses authenticated local transport or explicitly configured recovery HTTPS access (ADMIN §9.4
  L320). [PROPOSED] Remote recovery HTTPS is the `/v1/recovery` route family on `agent.mgmt`, disabled unless
  configured; no extra listener (OD-NET-05).
- [ARCH] Without CP-021 the S3 listener may be absent (ADMIN §1.1 L42). [PROPOSED] `lb.s3` is not bound until
  CP-021 is installed, the lb role is assigned and at least one endpoint is `Active` for this member.
- [ARCH] Plugin-specific listeners/handlers cannot replace the host's authentication, package-management or
  recovery routes (ADMIN §1.1 L40); a plugin does not need its own HTTP server or listener (PCFG L13).
- [PROPOSED] Multiple instances of one service on one card (development: two `nv-stx-lb` processes for
  multipart-across-members tests, SEAM-07 §9) use explicit `ListenerOverride` ports; there is no automatic offset.
- [PROPOSED] `console.pdk.local` (0x0051) as built (#1276, WP-D1-01 T7, lane nv-stx4; on main through combined B
  6685fa674; `services/nv-stx-console/src/api/local.rs`):
  - **Binder.** Only a `role = pdk` console binds it, and that console refuses to start when it cannot.
  - **Socket.** `<state_dir>/run/pdk.sock` under the console's own state directory (not the card's `/run/nv-stx/`),
    an `AF_UNIX` stream at mode 0600. It is bound through `bind_unix` (§3.4 u1-u8) from a `ListenerSpec` the console
    builds itself (`ProfileSelected("pdk")`). The row is not yet in `net-listeners.v1.toml` or §3.3.1.
  - **Directory.** The console creates `run/` 0700 and refuses to start unless `run/` is a directory of its own uid
    with no group or other bits.
  - **Peer.** A connection is served only when its sealed `SO_PEERCRED` uid (INV-NET-39) is the console's own;
    another uid is closed with nothing served. The peer check is in addition to the console session, never instead
    of it: the socket serves `console.api`'s routes under the same bearer rules, so a same-uid connection without a
    valid bearer gets 401.
  - **Not built.** The stdio form of the row.

```rust
// crates/nv-stx-net/src/registry.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ListenerId(pub u16);

/// One bound listener instance of a member (listener ID, `ListenerOverride.instance`, bound address).
/// SEAM-11 imports it under this name (`Instance.endpoints`, `IngressMember.endpoint`, `FrontendMembershipView`).
pub struct ListenerRef { pub listener: ListenerId, pub instance: u8, pub addr: SocketAddr }

pub enum ServiceKind {
    Agent, Lb, Storage, Kms, Console, Verifier, ExtensionHost,
    ProviderProcess(ProviderUnit), // nv-stx-provider@<instance> (SEAM-19 §3.2)
    Frontend,                // nv-stx-frontend: HAProxy on a qualified BlueField (SEAM-19 §3.2)
    ThirdParty(&'static str), Os,
}

/// The systemd instance name of a provider process unit, `cp-NNN` (e.g. "cp-023") or `nvi-NN-<name>`
/// (e.g. "nvi-05-ovs", SEAM-26 `IntegrationId`); bounded ASCII validated by the SEAM-13 §3.12 identity-name
/// `qualifier` grammar and equal to the SEAM-19 §3.2 unit instance. A runtime type of nv-stx-net, not the
/// build-time `CpId` of `tools/xtask` package metadata (SEAM-01 §3.8).
pub struct ProviderUnit(String);           // 1..=63 bytes, validated at construction

pub enum ListenerTransport {
    TcpTls { alpn: &'static [&'static str] },
    TcpProxyV2Tls { alpn: &'static [&'static str] },
    UdpQuic { alpn: &'static [&'static str] },
    UnixStream,
    UnixSeqpacket,
    InheritedSocketpair,
    RdmaCm,          // mechanism qualified in M0
    Vendor,          // third-party process, registered for bind-checks and firewall expectations
}

pub enum EnableCondition {
    HostEnabled,
    RoleAssigned(DeploymentRole),       // SEAM-11 §3.8, e.g. TelemetryBaseline, RackTelemetryPublisher
    ProviderInstalled(&'static str),    // e.g. "cp-021"
    ProfileSelected(&'static str),      // e.g. "compat-transport", "proxy-v2"
    AssignmentInstalled,                // telemetry publisher
    Reserved,
}

pub struct ListenerSpec {
    pub id: ListenerId,
    pub name: &'static str,
    pub service: ServiceKind,
    pub plane: NetworkPlane,
    pub transport: ListenerTransport,
    pub default_port: Option<u16>,
    pub default_socket: Option<&'static str>,   // relative to the DEP runtime directory
    pub socket_mode: Option<u32>,                // §3.3.1 (0.8); None: the unix Binder refuses
    pub tls_policy: Option<TlsPolicyId>,         // §3.6
    pub preauth: PreAuthClass,                   // §3.7
    pub enabled_when: EnableCondition,
    pub first_stage: Stage,
}

pub static LISTENERS: &[ListenerSpec] = &[ /* src/generated/registry.rs, from schemas/config/net-listeners.v1.toml */ ];
```

[PROPOSED] NET declares no `EndpointRef`; SEAM-11 uses `ListenerRef` by that name. Two other seams use the name
`EndpointRef` for different things, and neither is a `ListenerRef`: SEAM-03 `LbMetadataAdapter::LookupCredential.endpoint`
names a namespace endpoint, whose NET identity is `(EndpointId, EndpointGeneration)` (§3.8, SEAM-02); SEAM-24
`DestinationProfile.endpoint` names a backup destination reached under an E-11 grant, whose NET type is
`Destination` under an `EgressGrantId` (§3.5). Those two seams should use those types rather than `EndpointRef` (§11).

#### 3.3.1 Local socket owner, group and mode (0.8)

[PROPOSED] (nv-stx's ruling M5, 5 November 2026) The registry is the one source of a local socket's mode:
`ListenerSpec::socket_mode`, read by the unix `Binder` (§3.4 u1). The values restate SEAM-19 §3.9, the owner of
`/run/nv-stx/` paths, accounts and groups; CT-NET-49 holds this table, SEAM-19 §3.9, the agent unit's `User=` and
`RuntimeDirectoryMode=` and the `sysusers.d` membership lines to one another. The owner is the binding service's
account; the agent reaches each group as a supplementary member (SEAM-19 §3.3), never by `CAP_CHOWN`. A `Local` row
not listed here has `socket_mode = None` until its binder adopts the unix `Binder`, and the `Binder` refuses it (fail
closed). The column sits in this sub-table, not in the §3.3 table, whose ten columns other seams' tests parse.

| ID | Socket (under `/run/nv-stx/`) | Owner | Group | Mode |
|---|---|---|---|---|
| 0x0002 | `agent/mgmt.sock` | `nvstx-agent` | `nvstx-admin` | 0660 |
| 0x0003 | `agent/recovery.sock` | `nvstx-agent` | `nvstx-recovery` | 0660 |
| 0x0006 | `agent/admin.sock` | `nvstx-agent` | the agent's own (no group given) | 0600 |

### 3.4 Bind procedure and listening sockets per state

`crates/nv-stx-net::bind::Binder` is the only code path that creates a listening socket in nv-stx services
[PROPOSED]; the systemd socket units of `ext.provider.local` and `ext.provider.mgmt.local` are the one exception (INV-NET-05). Algorithm:

```text
bind(spec, node_cfg, overrides) -> Result<BoundListener, NetError>
 1. If node is dormant: no call reaches here (no process runs).                         [ARCH MVP §3 L185]
 2. Look up the PlaneBinding for spec.plane. None -> NET_BIND_PLANE_UNCONFIGURED; the listener stays
    absent and the owning service reports the feature unavailable (not a crash loop).   [ARCH ADMIN §1.1 L42]
 3. Address := override.address or the binding's first address of a matching family.
    Reject 0.0.0.0, ::, multicast, broadcast, empty -> NET_BIND_WILDCARD_FORBIDDEN.     [ARCH MVP §3 L185]
 4. Reject interfaces classified Platform; reject Fabric/ClientRdma on Management or
    Platform interfaces -> NET_BIND_PLANE_FORBIDDEN.                                     [ARCH MVP §19 L1386]
 5. Netlink RTM_GETADDR: the address must be assigned to the named interface now, else
    NET_BIND_ADDRESS_ABSENT. No IP_FREEBIND, no waiting for DHCP to supply another address.
 6. Port := override.port or spec.default_port. If another process already listens on
    (address, port) or on (wildcard, port) -> NET_BIND_PORT_IN_USE naming the owner pid/unit
    when visible. Never pick another port silently.
 7. Create the socket: SO_REUSEADDR for TCP only; no SO_REUSEPORT across services; optional
    SO_BINDTODEVICE to the plane interface where the qualified kernel permits it to the service user.
 8. listen(backlog = ListenerAcceptPolicy.accept_backlog of the preauth class, §3.7).
 9. Record (listener id, instance, address, port, plane, interface, tls policy) in the effective
    listener inventory; expose it in node /network-config status and audit the bind (`net.listener.bound`, §6).
```

Unix sockets [PROPOSED]: created under the DEP runtime directory with the DEP mode/owner; a stale socket file is
removed only if it is a socket owned by the service user and a connect attempt fails.

(0.8) The unix half of the `Binder`, `bind::bind_unix(spec, plan, runtime_dir, group)`, makes steps 7-9 exact for a
`Unix` plan of a `UnixStream` listener [PROPOSED] (nv-stx's ruling, 5 November 2026; INV-NET-40, CT-NET-48). No peer
can connect before the owner, group and mode are final:

```text
u1. Mode := spec.socket_mode (§3.3.1). None, a bit outside 0o777, an "other" bit, a group bit with group = None,
    or group = Some(4294967295) (chown's "unchanged") -> NET_BIND_SOCKET_UNSAFE.
u2. Every directory from runtime_dir down to the socket's own, by lstat: refused first under an unmapped view
    (SEAM-13 INV-ID-58: euid == overflow owns nothing, a root-owned ancestor included); else a directory, not a
    symlink, owned by this process's euid (SEAM-13 proc_ids::owner_rule) or, above the socket's own directory, by
    root, and writable by
    neither its group nor others (0o022 clear); the socket's own directory is this process's; else
    NET_BIND_SOCKET_UNSAFE. The plan's path is relative and runtime_dir absolute, both in plain form (no `.` or `..`
    component, no repeated or trailing `/`: a trailing `/` makes lstat follow a final symlink), and the directories
    above runtime_dir (SEAM-19's /run, /) are trusted, not checked. Each directory's verdict, u3's verdict on an
    existing inode and u7's verify are pure functions of the lstat answer, each with a table test (CT-NET-48).
u3. An existing path, by lstat (connect would follow a symlink): anything but a socket inode owned by this process
    is refused and left untouched (NET_BIND_SOCKET_UNSAFE); a socket that accepts a nonblocking probe connect, or
    answers EAGAIN (a live listener with a full backlog), is live (NET_BIND_PORT_IN_USE, never stolen); only a probe
    answered ECONNREFUSED makes it stale, and it is unlinked.
u4. socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC), bind; EADDRINUSE (another binder won the race since u3) ->
    NET_BIND_PORT_IN_USE. The kernel answers EADDRINUSE for any inode at the path, so a non-socket appearing in
    that window reads as in use as well; nothing is unlinked, and u2 leaves only this euid or root able to write
    there. Untested: the window cannot be hit deterministically without privilege.
u5. With group = Some(gid): chownat(path, uid unchanged, gid, AT_SYMLINK_NOFOLLOW). The kernel is the membership
    oracle: EPERM (this process is not in the group; there is no CAP_CHOWN) -> NET_BIND_SOCKET_UNSAFE.
u6. chmod(path, mode).
u7. lstat verify: a socket, owner euid, group gid (or unchanged), permission bits == mode; else
    NET_BIND_SOCKET_UNSAFE. A failure in u5-u7 unlinks the socket u4 created.
u8. listen. Any other OS failure in u1-u8 -> NET_BIND_SOCKET_FAILED.
```

The swap race between u4 and u5-u7 is closed by u2: u6's chmod follows a symlink, so nobody but this process or
root may be able to replace the path or a directory above it, which needs group writes closed as well as other
writes (a member of a 0o775 directory's group could swap the socket for a symlink and have chmod change its target).
This is a TOCTOU rule, and it must never be relaxed to 0o002 (nv-stx's ruling, 5 November 2026); a root-owned
ancestor passes only when it is closed to group and other writes too, with no exception for sticky directories.
One binder per path: two binders of one listener at once can unlink each other's socket between u4 and u8, so the
role's single instance or its lock is the caller's duty. u7 reads permission bits only; an ACL on the directory is
its owner's (this process's or root's) to set, and none is shipped. The group comes from SEAM-19 §3.9 through `bind::read_group_gid(name)`, a pure `/etc/group` reader that
fails closed on a missing, duplicate or malformed entry and refuses gid 0 and 4294967295 (chown's "unchanged"); there
is no NSS lookup. The unix half is Linux only (`#[cfg(target_os = "linux")]`, SEAM-01 §3.15): `SO_PEERCRED` and the
`socket(2)` flags are Linux interfaces. Each accepted
connection carries the kernel's `SO_PEERCRED` answer as the sealed `nv_stx_peer_seal::PeerCred` (§3.19,
INV-NET-39), which SEAM-14 §3.19 S4-1 consumes. Seqpacket rows (0x0005, 0x0021) keep their binders until they adopt
this one.

Listening sockets per deployment state (the conformance inventory, CT-NET-32):

| State | Listening sockets | Outbound connections | Source |
|---|---|---|---|
| Absent / dormant preinstallation | none | none | [ARCH] (MVP §3 L185; MKT L31; COV L56) |
| Enabled empty host, unenrolled | `agent.mgmt`, `agent.mgmt.local`, `agent.recovery.local`, `agent.admin.local` | none | [ARCH] zero unsolicited external traffic (MVP §3 L200; ADMIN §1.2 L54; CPD L39); socket set [PROPOSED] |
| Any role service installed | + `svc.supervisor` per role, bound by the role (OD-NET-21 (1a)) | none beyond the roles' own | [PROPOSED] |
| Any provider process installed | + `ext.provider.local` per `nv-stx-provider@<cp>`; + `ext.provider.mgmt.local` per provider hosted by nv-stx-lb or nv-stx-storage whose admitted manifest declares `nv-stx.mgmt-handler.v1` | none beyond the provider's own grants | [PROPOSED] (SEAM-16 OD-EXT-27, §3.19.5) |
| Enrolled empty host | as above | console channel (E-01); verifier (E-02, E-19) when admission is configured; cluster management endpoint (E-20) when a cluster association exists | [ARCH] (ADMIN §1.3 L74; DIST L88; MVP §15 L1027) |
| CP-023 installed, cluster association, node selected to host the cluster management authority (SEAM-17 OD-MGT-19 (a)) | + `agent.mgmt.cluster`; + `ext.provider.local` for `nv-stx-provider@cp-023` | `nv-stx-provider@cp-023` → nodes' `agent.mgmt` (E-21) and, when KMS administration is configured, → KMS cards' `agent.mgmt` (E-23), both with its `svc` leaf `plugin-worker/q/cp-023` (SEAM-13 §3.13.1); agent/CP-023 → CP-019 broker (E-22) | [PROPOSED] (SEAM-17 §3.1, OD-MGT-19) |
| lb role, CP-021 installed | + `lb.s3`, `lb.readiness`, optionally `lb.s3.proxied` | lb → storage (local or `storage.rpc`), lb → KMS only for configured ingress key purposes, lb → verifier feed (E-19) | [ARCH] (MVP §3 L137 diagram "only configured ingress key purposes") |
| + CP-020 publisher (`nv-stx-provider@cp-020` on the lb card) | + `lb.telemetry.wt`, `lb.telemetry.local`, `lb.telemetry.ingest` (multi-node) | | [ARCH] (MVP §16 L1187, L1193); process [PROPOSED] (OD-NET-08) |
| CP-020 configured on a node with producers | + `tel.collector.local` (collector role) | collector → publisher and baseline (E-09) | [PROPOSED] (SEAM-18 §3.15) |
| CP-020 baseline role assigned | + `cp020.telemetry.checkpoint`, `tel.baseline.view` | | [PROPOSED] (OD-NET-08) |
| storage role | + `storage.rpc.local`, `storage.payload.local`, `storage.broker.local` (with CP-019, OD-NET-23), `storage.rpc` (remote), fabric endpoints, TiKV/PD as assigned | storage → TiKV/PD, storage → KMS when a selected feature needs keys, storage → verifier feed (E-19) | [ARCH] (MVP §12 L934, L942; §10 L663) |
| KMS card | `agent.*` + `kms.client`, `kms.peer` | KMS → HSM when selected; KMS → verifier peer evidence, bootstrap checks and feed (E-19) | [ARCH] (MVP §10 L676, L682, L730; §3 L144) |
| Development mode enabled | no additional listener | no additional outbound beyond the existing channel | [ARCH] (ADMIN §9.5 L338-L342; PDE L74) |

### 3.5 Outbound connections: egress registry and grants

[ARCH] Optional artifact downloads, heartbeat/control connections, subscriptions and updates happen only when
explicitly configured; the default unenrolled empty core produces no unsolicited external traffic (ADMIN §1.2
L54; MVP §3 L189). [PROPOSED] Every outbound connection is opened through `nv_stx_net::egress::connect`, which
requires a current `EgressGrant`. The default grant set is empty.

Tagging for this table: the Source column tags the existence, initiator and direction of each connection. TLS
versions and ALPN tokens in the Protocol column are [PROPOSED] (§3.6) unless the cited line states them, as for
E-03 and E-04 (MVP §10 L714) and E-01's mutual authentication (DIST L115).

| ID | Initiator | Destination | Plane | Protocol | Enabled by | Source |
|---|---|---|---|---|---|---|
| E-01 | nv-stx-agent | `console.api` `/v1/system/registered-devices/{device_id}/channel` | Management | TLS 1.3 mTLS under policy `tls.console` (SEAM-13 `console-tls-v1`): client certificate = the card's management credential (key `MK`) under the console device-management CA; the console server certificate is verified against the console identity pinned in the binding (SEAM-13 §3.6; SEAM-23 §3.8); `h2`; `http/1.1` when SEAM-23 `transport.pull` is enabled (OD-CON-02); card initiates | Explicit enrollment (`nv-stxctl console register`) | [ARCH] (MVP §15 L1020-L1023; ADMIN §1.3 L65; DIST L115) |
| E-02 | nv-stx-agent (the node's evidence collector) | `verifier.api`: `OpenChallenge`, `SubmitEvidence` (`MK`-authenticated before admission), `RequestServiceAdmission`, `Renew` (SEAM-13 §3.17) | Management | TLS 1.3 mTLS, `nvid/1` | Admission configured | [ARCH] node → verifier device evidence and service identity (MVP §3 L142-L143); the agent does evidence collection (MVP §3 L170) |
| E-03 | nv-stx-lb, nv-stx-storage | `kms.client` | Control | TLS 1.3 hybrid, mTLS, `nvkms/1` | A selected feature needs keys; lb only for configured ingress key purposes; an LB-only instance never acquires storage DEKs | [ARCH] (MVP §3 L135-L138 diagram; §10 L682, L708) |
| E-04 | nv-stx-kms | `kms.peer` of other members | KmsPeer | TLS 1.3 hybrid, mTLS | KMS group membership | [ARCH] (MVP §10 L680) |
| E-05 | nv-stx-kms (CP-022 adapter) | External HSM/KMS | External | Documented protection meeting the namespace profile; vendor API, KMIP or PKCS#11 network client | HSM provider selected | [ARCH] (MVP §10 L730-L732) |
| E-06 | nv-stx-storage (CP-019 broker) only; nv-stx-agent never dials TiKV/PD, its metadata health check uses E-22 | TiKV/PD | Control | TiKV TLS gRPC | metadata assignment | [ARCH] TiKV's own authenticated TCP/gRPC transport (MVP §6 L397); only the CP-019 broker holds TiKV/PD credentials (MVP §6 L385, L387; SEAM-03 INV-MD-01) |
| E-07 | nv-stx-lb | `storage.rpc`, `storage.xfer.compat`, fabric endpoints | Control / Fabric | per SEAM-08/09 | role assignment | [ARCH] (MVP §12 L874, L942) |
| E-08 | nv-stx-storage | peer `storage.rpc`, fabric endpoints; peer `storage.xfer.compat` for TL-03/TL-04 only under an explicit compatibility profile (SEAM-09 §3.1, §3.15) | Control / Fabric | per SEAM-08/09 | protection placement | [ARCH] (MVP §12 L942-L949); `storage.xfer.compat` [PROPOSED] (SEAM-09 §3.1, §3.15; explicit profile only, MVP §12 L958) |
| E-09 | In-process samplers of supervised data services → `tel.collector.local`; CP-020 node collectors (`nv-stx-provider@cp-020`) → `lb.telemetry.ingest` / `lb.telemetry.local` and `cp020.telemetry.checkpoint`; management hosts (nv-stx-agent) → `tel.baseline.view` | as named | Local / Control | seqpacket frames, `nvtel/1`, `nvtel-ckpt/1`, `nvtel-view/1` | CP-020 assignment | [ARCH] (MVP §16 L1143-L1151, L1193); process split and view fetch [PROPOSED] (SEAM-18 §3.15, §3.22) |
| E-10 | CP-006 export | OTLP/Prometheus-compatible destinations | External | Initial qualified OTLP export profile and published Prometheus metric mapping; destination authentication, batching, retries and formatting run outside request handlers | `S/observability/config` destination grant | [ARCH] (MVP §3 L152; CPD L127) |
| E-11 | CP-005 backup | Another nv-stx cluster (initial reference target); generic third-party S3 targets only after separate qualification | External | Transfer, authentication, retention and repository profile pinned in M0 (not fixed by this seam) | Backup destination grant (SEAM-24) | [ARCH] (MVP §3 L152; CPD L121) |
| E-12 | CP-001 notifications (bucket plugin; the SEAM-16 broker opens the connection) | One authenticated HTTPS destination | External | HTTPS; profile chosen in M0 | Delivery-policy grant | [ARCH] (CPD L97) |
| E-13 | Plugin connectors (path per OD-NET-20) | Separately operated external AI/scanning/vendor services | External | per grant | Scoped destination grant and credential reference | [ARCH] (MKT L21, L174; DIST L15) |
| E-14 | AuthenticationProvider adapters | Identity providers | External | per provider | Identity configuration | [ARCH] IdP is a permitted endpoint (MVP §3 L80) |
| E-15 | Device-evidence collector: nv-stx-agent by default, nv-stx-verifier only if SEAM-13 OD-ID-05 selects it (OD-NET-19) | BMC Redfish `ComponentIntegrity` | Platform | Authenticated HTTPS with a fresh verifier challenge (32-byte for BF3) | Device admission policy selecting the BMC collection path | [ARCH] Redfish path, authenticated HTTPS and challenge (CONF L266); collector placement [PROPOSED] (MVP §3 L170 assigns evidence collection to the agent) |
| E-16 | Admitted NVIDIA adapters | DPF/DMS/NetQ/UFM/Redfish public versioned endpoints | Platform / External | per adapter | Adapter installed and configured | [ARCH] (ADMIN §9.7 L368; NVI L119) |
| E-17 | nv-stx-console | Marketplace, private registry | External (console host) | HTTPS | Console configuration | [ARCH] cards never need it (MVP §15 L1033; DIST L117) |
| E-18 | nv-stx-console (package import) | Configured source | External (console host) | HTTPS | Import request with write-only credential reference | [ARCH] (ADMIN §5.2 L198) |
| E-19 | nv-stx-lb, nv-stx-storage, nv-stx-kms, nv-stx-agent | `verifier.api`: `WatchRevocations`, `GetRevocationSnapshot`, `GetTrustBundle` (all); `GetStatus` and `ReportPeerEvidence` (nv-stx-kms) | Management | TLS 1.3 mTLS, `nvid/1` | Admission configuration | [ARCH] KMS peer evidence and bootstrap checks to the verifier (MVP §3 L144-L145); known revocation takes effect promptly with authenticated references cached locally (MVP §3 L278); method set [PROPOSED] (SEAM-13 §3.16-§3.17) |
| E-20 | nv-stx-agent | Cluster management endpoint: `agent.mgmt.cluster` of management-authority nodes (OD-NET-13) | Management | TLS 1.3 mTLS, client `svc` leaf `agent` (SEAM-13 §3.13.1; reports for its own `node_id` only); server certificate per SEAM-13 OD-ID-23; `h2` | Enrollment and cluster association | [ARCH] after enrollment the agent keeps mutually authenticated management connectivity (MVP §15 L1027) and reports hardware inventory (MVP §3 L170); inventory, readiness and membership reports [PROPOSED] (SEAM-11 §3.5, §3.16) |
| E-21 | `nv-stx-provider@cp-023` (the cluster management authority) on a management-authority node (SEAM-11 `DeploymentRole::ClusterManagement`); nv-stx-agent never dials E-21 and never lends its credentials (SEAM-16 §3.19.5) | Each node's `agent.mgmt` | Management | TLS 1.3 mTLS, client `svc` leaf `plugin-worker/q/cp-023` (SEAM-13 §3.13.1); server verified against the target node's `node.mk_fingerprint` pin; `h2` | Cluster association of the target node | [ARCH] the agent receives signed, versioned desired state (MVP §15 L1027); signed `NodeDesiredConfig` with `issuer = Cluster` [PROPOSED] (SEAM-17 §3.22); dialling process and client identity [PROPOSED] (SEAM-13 §3.13.1; SEAM-16 §3.19.5) |
| E-22 | nv-stx-agent and `nv-stx-provider@cp-023` | CP-019 broker in nv-stx-storage: `storage.broker.local` (0x0026) on the same card; the remote listener on another card per OD-NET-23; never `storage.rpc` or `storage.rpc.local` | Local / Control | Transport per OD-NET-23 (a) with the SEAM-03 broker protocol (OD-MD-09 (a)); not `nvrpc/1` for the agent or CP-023 (SEAM-08 OD-RPC-18 default (b)); the agent does not link `nv-stx-rpc` (SEAM-17 OD-MGT-02; SEAM-01 §3.6) | CP-019 installed and CP-023 or a metadata health check configured | [PROPOSED] `InfraCatalog`/`AdminDomain` and metadata health through the broker (SEAM-03 §3.2, OD-MD-09); provider processes reach other services with their own identity (SEAM-16 §3.19.5) |
| E-23 | `nv-stx-provider@cp-023` (the cluster management authority) on the cluster-authority card, sending `ProductDispatch(KmsAdmin)`; same dialling process and client identity as E-21 | A KMS card's `agent.mgmt`, which relays over its local SCC to nv-stx-kms | Management | TLS 1.3 mTLS, client `svc` leaf `plugin-worker/q/cp-023` (SEAM-13 §3.13.1); server verified against the KMS card's `node.mk_fingerprint` pin; `h2`; accepted only on `POST /v1/system/kms/admin-requests` (SEAM-17 §3.21.3) | KMS administration configured and the KMS card's cluster association | [ARCH] remote console and CLI clients perform scoped KMS administration (MVP §3 L140); hop [PROPOSED] (SEAM-22 §3.19, OD-KMS-01; SEAM-17 §3.21.3) |
| E-24 | nv-stx-console | A card's `agent.mgmt`, presenting a client certificate that matches the binding's `console-pin` | Management (console host) | TLS 1.3 mTLS, `h2` | SEAM-23 `transport.direct` explicitly enabled for that binding (off by default, OD-CON-02) | [ARCH] optional explicitly configured direct HTTPS transport of the same channel contract (DIST L115); dial direction [PROPOSED] (SEAM-23 §3.8) |

```rust
// crates/nv-stx-net/src/egress.rs
pub struct EgressGrant {
    pub grant_id: EgressGrantId,              // SEAM-02 kind 0x0049 `xg` (EXT range, shared with NET; OD-NET-16)
    pub owner: EgressOwner,                   // Service(ServiceKind) | Provider(&str) | Binding(BindingId) | Console
    pub purpose: EgressPurpose,               // E-01..E-24 class
    pub plane: NetworkPlane,
    pub destination: Destination,             // Host { name, port } | Addr(SocketAddr) | Cidr { net, ports }
    pub server_identity: ServerIdentity,      // expected DNS name/SAN and trust-anchor reference (SEAM-13)
    pub client_identity: Option<CredentialRef>,
    pub redirects: RedirectPolicy,            // Deny (default) | SameOrigin | AllowList(Vec<Destination>)
    pub budget: EgressBudget,                 // max connections, bytes/s ceiling, reconnect backoff bounds
    pub enabled_by: ConfigGeneration,         // the explicit configuration that created it
    pub expires_at: Option<UnixMillis>,
}

pub trait EgressPolicy: Send + Sync {
    /// Called after DNS resolution and again on every redirect hop.
    fn authorize(&self, owner: &EgressOwner, dest: &ResolvedDestination) -> Result<EgressPermit, NetError>;
}
```

| Rule | Tag |
|---|---|
| Destination configuration (`N/destinations`, `N/delivery-policies`) and their bounded connection tests validate destination grants, egress policy and secret references, and can never become unrestricted network access or cross-tenant credential access | [ARCH] (ADMIN §9.2 L285) |
| Actual destinations, including redirects, are restricted; destination credentials stay private to the binding | [ARCH] (CPD L97) |
| Network policy restricts both destination and operation (an allowed SaaS host does not allow another account on it) | [ARCH] (MKT L673); operation check is the broker's (SEAM-16) |
| Resolved addresses are checked against the grant after DNS resolution and on each redirect; redirects default to `Deny` | [PROPOSED] |
| Cards need console connectivity only, never marketplace or registry access | [ARCH] (MVP §15 L1033; DIST L117) |
| A grant owned by a tenant installation or binding never exceeds the egress ceiling and allowed namespace coverage set by the tenant administrator for that installation, nor the installation's `allowed_destination_profiles` | [ARCH] tenant administrator sets capability/resource/egress ceilings and namespace coverage (ADMIN §5 L165); destination profiles constrain outputs (MKT L355); grant check [PROPOSED] |
| Import source credentials are write-only scoped references; source/destination/redirect policy and transfer budgets keep the console's import API from becoming an unrestricted URL fetcher | [ARCH] (ADMIN §5.2 L198) |
| The empty core polls nothing (no NVIDIA, Kubernetes, fleet, registry or console polling) | [ARCH] (ADMIN §9.7 L368; CPD L39) |

[PROPOSED] (#1122, lane nv-stx3) **E-01 widening: the card's pre-auth create on `console.api`. [PROPOSED]** The card dials the console before it has a management credential (no client certificate), under these conditions:

- **Exact allowlist:** `POST /v1/system/device-authorizations` (create), plus `POST /v1/system/device-authorizations/{dz}/redeem` (live since slice 3b, #1153: `console_contact.rs` `redeem`, SEAM-23 §3.4.4; chunk 8 review MED). Any other method or path is refused before a socket is opened.
- **TLS:** TLS 1.3 only, no 0-RTT, no resumption. SNI and the SAN check use the pinned console identity.
- **Trust:** the pinned anchor must be in the presented chain, and the SPKI pin is checked when present. System roots are never used.
- **HTTP:** no redirects (a 3xx is refused). The proxy environment variables are ignored. Transfer-Encoding and a bad or duplicate Content-Length are refused. The response body is capped at 16 KiB, in a zeroizing buffer.
- **Deadlines:** connect 5 s, whole exchange 15 s.
- **Failures:** SEAM-20 codes (`ERR_DEPENDENCY_UNAVAILABLE` for transport failures), and no retry.
- **Logging:** response material is never logged.
- **Tests:** `deny_a_third_path_opens_no_connection` (zero connections), `deny_a_wrong_anchor_spki_name_or_expired_leaf`, `allow_create_sends_the_section_3_4_2_body`.

[PROPOSED] (#1122, lane nv-stx3) **Note.** The path of `console_url` is ignored: only the origin (https, host, port 443 by default, no userinfo) is used.

[PROPOSED] (#1171, lane nv-stx3) **SEAM-12:** an egress row for the card's channel dial.

### 3.6 TLS termination placement and listener TLS policy

| Traffic | TLS server (terminator) | Never terminates it | Source |
|---|---|---|---|
| Client S3 HTTPS (standard and cuObject control) | nv-stx-lb | HAProxy, any BF relay, nv-stx-storage | [ARCH] (MVP §12 L828, L864; CONF L177) |
| Confidential-profile S3 HTTPS (next phase) | nv-stx-lb inside confidential execution | Baseline nv-stx-lb, HAProxy | [ARCH] (CONF L50, L56, L177, L301) |
| Optional Tower/inspection gateway profile | The admitted inspection gateway, then re-encrypted to nv-stx-lb under the admitted endpoint policy | (separate profile) | [ARCH] (MVP §12 L876; NVI L29, L152) |
| Management API | nv-stx-agent | | [ARCH] (MVP §20 L1416) |
| Card ⇄ console channel | nv-stx-console (server), card authenticates mutually | | [ARCH] (DIST L115) |
| lb ⇄ storage and storage ⇄ storage control | nv-stx-storage (server), mutual | | [ARCH] (MVP §12 L874, L950; §18 L1305) |
| KMS key/control exchanges | nv-stx-kms, mutual | | [ARCH] authenticated PQ TLS (MVP §10 L682); mutual TLS preferred where supported (MVP §10 L726); mutual required for nv-stx's own KMS [PROPOSED] (service-identity peer authentication, MVP §3 L268) |
| WebTransport fast telemetry | `nv-stx-provider@cp-020` (publisher role) on the nv-stx-lb card | HAProxy | [ARCH] (MVP §16 L1187, L1193); process [PROPOSED] (OD-NET-08) |
| HAProxy readiness probes | nv-stx-lb, mutual | | [PROPOSED] (TLS on private interfaces, MVP §3 L185) |
| Evidence submission | nv-stx-verifier, mutual | | [PROPOSED] |

TLS policy table (`schemas/config/net-tls-policy.v1.toml`) [PROPOSED unless tagged]:

| Policy ID | SEAM-13 identity profile | Listeners | Versions | Key exchange groups | Early data (0-RTT) | Resumption | Client authentication |
|---|---|---|---|---|---|---|---|
| `tls.s3` | `endpoint-tls-v1` | `lb.s3`, `lb.s3.proxied` | TLS 1.3; TLS 1.2 AEAD per endpoint floor (OD-S3-05). Since 0.5 the code builds TLS 1.3 only: the workspace compiles rustls without `tls12`, and the per-endpoint floor waits for OD-S3-05 (still open, default (b)) [PROPOSED] | Server preference order `X25519MLKEM768` (only if the M0-pinned TLS provider supports it), `X25519`, `secp256r1`; hybrid is a preference, never required of S3 clients, because the KMS PQ profile does not upgrade ordinary S3 clients (MVP §10 L730) | Rejected [ARCH] (MVP §12 L868) | Allowed within the same endpoint/namespace only [ARCH] (MVP §12 L866, L868) | None at TLS; SigV4 in HTTP |
| `tls.mgmt` | `mgmt-tls-v1` with the SEAM-13 §3.13.1 service-client sub-profile; server certificate: the node's `MTK` under its `MK` pin on `agent.mgmt`, the SEAM-13 OD-ID-23 certificate on `agent.mgmt.cluster` | `agent.mgmt`, `agent.mgmt.cluster` | TLS 1.3 (OD-NET-18) | Same preference order as `tls.s3` | Rejected [ARCH] (MVP §12 L868; §15 L1023) | None since 0.5: no tickets and no session cache (SEAM-12 owner ruling, 3 November 2026: management traffic gains nothing from resumption, and a ticket would outlive a revocation; INV-NET-38) [PROPOSED] | Human callers: sessions, no client certificate. Service callers (SEAM-13 §3.13.1): `svc` leaf `plugin-worker/q/cp-023` on `agent.mgmt` for the E-21/E-23 routes only; `svc` leaf `agent` on `agent.mgmt.cluster` for its own `node_id` only (E-20); the bound console's certificate on `agent.mgmt` for E-24 only. Any other role or qualifier is `ID_ROLE_MISMATCH`; a client certificate never replaces a session on a human route |
| `tls.console` | `console-tls-v1` (SEAM-13 §3.13.1): the logical console TLS server identity, one across HA replicas [ARCH] (ADMIN §1.3 L68) | `console.api` | TLS 1.3 (OD-NET-18) | Same preference order as `tls.s3` | Rejected [ARCH] (MVP §12 L868; §15 L1023) | Allowed; a card channel never resumes across credential generations (SEAM-23 §3.8) | Console administrators: sessions (SEAM-14, SEAM-23), no client certificate. Card channel route `/v1/system/registered-devices/{device_id}/channel` (E-01): client certificate required, equal to the card's management credential (key `MK`) chained to the console's device-management CA, with SAN node = `{device_id}` and current binding and credential generations (SEAM-13 §3.6 rule 11; SEAM-23 §3.8). Client trust anchors: the device-management CA only, never the cluster `svc` CAs. Mutual authentication of the channel [ARCH] (DIST L115); conformance SEAM-13 CT-ID-51 |
| `tls.service` | `svc-mtls-v1` | `storage.rpc`, `storage.xfer.compat`, `lb.readiness`, `lb.telemetry.ingest`, `cp020.telemetry.checkpoint`, `tel.baseline.view`, `verifier.api`, `ext.worker.remote` | TLS 1.3 only | `X25519MLKEM768` then `X25519` (both ends are nv-stx builds with the M0-pinned provider) | Rejected [ARCH] (MVP §12 L868; MKT L432) | Allowed, same peer identity | Mutual, SEAM-13 identities |
| `tls.kms` | `kms-mtls-v1` | `kms.client`, `kms.peer` | TLS 1.3 only | `X25519MLKEM768` only; verify the negotiated group [ARCH] (MVP §10 L714, L722) | Rejected [ARCH] (MVP §10 L730) | Only with a fresh hybrid exchange (TLS 1.3 `psk_dhe_ke`); tickets invalidated on policy/identity change [ARCH] (MVP §10 L730) | Mutual, SEAM-13 identities [PROPOSED]; the architecture prefers mutual TLS where supported and reports PQ key establishment separately from classical authentication (MVP §10 L726) |
| `tls.quic` | none yet: CP-020 publisher certificates matching each advertised name (SEAM-13 §3.20) | `lb.telemetry.wt` | TLS 1.3 (QUIC) | Same preference order as `tls.s3`, limited to what the M0-pinned QUIC stack and supported browsers negotiate (MVP §23 L1686) | Rejected (no QUIC 0-RTT) [ARCH] (MVP §12 L868) | Allowed | Session credential per OD-NET-22, never in the URL |

Cipher suite for `tls.kms`: `TLS_AES_256_GCM_SHA384` initially [ARCH] (MVP §10 L714).

[PROPOSED] `verifier.api` additionally accepts, before device admission, an `MK`-self-signed client certificate for
`OpenChallenge`/`SubmitEvidence` of the caller's own `NodeId` only (SEAM-13 §3.17, INV-ID-44). The TiKV/PD
listeners (0x0070-0x0073) use SEAM-13 `meta-mtls-v1` and have no NET policy row (vendor transport, SEAM-03).

ALPN registry [PROPOSED]: `http/1.1`, `h2` (S3 per OD-S3-04, management), `h3` (WebTransport), `nvrpc/1`
(SEAM-08), `nvxfer/1` (SEAM-09 compat relay), `nvkms/1` (SEAM-15), `nvkms-peer/1` (SEAM-22), `nvtel/1`,
`nvtel-ckpt/1` and `nvtel-view/1` (SEAM-18), `nvwk/1` (SEAM-16 worker RPC over the remote mTLS channel, §3.12.1,
OD-EXT-16), `nvid/1` (SEAM-13 verifier RPC).
`nvpv/1` (SEAM-16 provider channel) runs only over `AF_UNIX` and is not a TLS ALPN token. A listener rejects a ClientHello without a
supported ALPN with `no_application_protocol`, except `tls.s3`, which tolerates a missing ALPN as `http/1.1` for
SDK compatibility.

[PROPOSED] Since 0.5 the `nv-stx-net` builders (§3.19) implement `tls.mgmt` and `tls.s3`; every other policy is refused
at build time, never weakened:
- **`tls.s3` ALPN** is `http/1.1` only (SEAM-07 OD-S3-04 default (a)). A ClientHello with no ALPN extension is served
  as `http/1.1`; one that offers ALPN without `http/1.1` (for example `h2` alone) is refused by rustls with
  `no_application_protocol`.
- **`tls.mgmt` ALPN** (`h2`, `http/1.1`) is required, as the owner ruled (3 November 2026). The pinned rustls 0.23.46
  cannot refuse a ClientHello without ALPN by configuration, so the server withholds its certificate and the handshake
  fails (INV-NET-38).
- **The alert for a withheld certificate** (no or unknown SNI on `tls.s3`, §3.6 SNI rule below; no ALPN on `tls.mgmt`)
  is `access_denied` with the pinned rustls 0.23.46, whose certificate-resolver interface cannot choose the alert. The
  target stays `unrecognized_name` (SNI) and `no_application_protocol` (ALPN); what binds is that the handshake fails
  with no certificate and no namespace. Recorded as the M0 qualification of the pinned release and asserted by the
  CT-NET-30 and CT-NET-47 unit tests; a later release or an `Acceptor`-based pre-check that can pick the target alert
  replaces it.
- **Server identity** has two shapes. `ServerIdentity::Endpoints(CertResolver)` serves an endpoint-bearing listener
  (`tls.s3`): the certificate is chosen by SNI, and the SNI rule below applies (INV-NET-25). `ServerIdentity::Node`
  serves a listener with exactly one node identity (`tls.mgmt` on `agent.mgmt`): it serves that identity with or without
  SNI, because pinned clients connect by IP address, and it fails the handshake when the source has no certificate
  (INV-NET-38). Each policy takes only its own shape.
- **`tls.s3` tickets.** Each `tls.s3` `rustls::ServerConfig` serves one endpoint certificate generation and owns its
  own ticket rotator (SEAM-13 §3.18 rule 1): keys rotate every 1 h, a ticket is accepted for at most two rotation
  periods (2 h, inside SEAM-13 §3.25's 4 h `ticket_lifetime_s`), and the advertised lifetime is 7200 s. The rustls
  rotator rolls only on use and keeps the replaced key until the next roll, so on a configuration idle for hours it
  alone would accept older tickets; each key therefore refuses to decrypt once it is older than 2 h on the monotonic
  clock, and the client gets a full handshake. There is no stateful session cache. A ticket of one configuration
  never resumes under another, and rustls refuses to resume a ticket under a different SNI (RFC 6066), so a ticket
  presented under another alias forces a full handshake (INV-NET-17). A listener with several endpoints builds one configuration per endpoint certificate generation and
  selects it after reading the ClientHello (`rustls::server::Acceptor`, SEAM-13 §3.18 rule 1); that selector is
  nv-stx-lb's.
- **The bed-file resolver** (INV-NET-37). For the bed and development profile only, the `nv-stx-net` feature
  `bed-file-identity` adds `tls::bed_file::BedFileResolver`, a `CertResolver` that serves one endpoint chain and key,
  loaded once from PEM files (nv-stx-lb's `identity.files.s3_cert_chain` and `s3_key`), for a fixed set of lowercase
  SNI names looked up whole (no wildcard). The key file must be a regular file of the loading uid (0.6: the effective
  uid from SEAM-13's one reader `proc_ids` under its `owner_rule`, §3.19, nv-stx-lb's view; never the owner of a
  `/proc` path; an unreadable source or an unmapped uid is `KeyOwnerUnknown`, fail closed), mode 0600 or
  tighter, and the same file when opened; the key must provably be the leaf's. The key lives only in the provider's
  signing key and the PEM buffer is zeroized; `Debug` shows the names only, and no error carries file contents. The
  feature is in no `default` or `generic` feature set; nv-stx-lb's own `bed-file-identity` forwards it, so a
  production lb has neither the `identity.files` table nor the resolver. The production resolver is SEAM-13's
  `EndpointIdentity` (SEAM-13 §3.18).

Session tickets and resumption on shared listeners:

| Rule | Tag |
|---|---|
| Certificates/private keys, session tickets, request authority, cache entries and active buffers are bound to their endpoint/namespace policy | [ARCH] (MVP §12 L866) |
| Cross-namespace TLS resumption and connection coalescing are not enabled in the baseline | [ARCH] (MVP §12 L866) |
| TLS tickets may be instance-local; a client may need a fresh handshake on another member; any coordinated resumption-key optimization stays within one namespace and never implies migration or affinity | [ARCH] (MVP §12 L854) |
| Ticket keys are instance-local and per endpoint certificate generation; rotation and lifetime follow SEAM-13 §3.18 rule 2 and §3.25 (`ticket_key_rotation` 1 h, `ticket_lifetime` 4 h); a ticket presented with an SNI that resolves to another endpoint forces a full handshake | [ARCH] instance-local tickets (MVP §12 L854); values and scoping [PROPOSED] (SEAM-13) |
| On an endpoint-bearing listener (`ServerIdentity::Endpoints`, `tls.s3`), a ClientHello without SNI, or with an SNI that matches no endpoint alias loaded on this listener, fails the handshake (target alert `unrecognized_name`; `access_denied` with the pinned rustls 0.23.46, qualified at M0, see above); there is no default certificate and no default namespace. A node-identity listener (`tls.mgmt`) selects no namespace and serves its one identity with or without SNI (INV-NET-38). Every `Active` and `Suspended` endpoint assigned to the member is loaded; the HTTP answer for a loaded endpoint that is not `Active` (`403` or `421`) is SEAM-07's | [PROPOSED] consistent with MVP §12 L866 and SEAM-07 §3.5, OD-S3-17 |
| A certificate may cover several approved aliases; coverage is never authorization to another namespace; HTTP-level `:authority` mismatch is answered with `421` by SEAM-07 | [ARCH] (MVP §12 L866) |
| kTLS/NIC encryption offload is qualified on the chosen kernel/firmware and any software fallback is recorded | [ARCH] (MVP §18 L1235) |
| R-C, kTLS on the lb's client connections (`tls.s3`): after the handshake nv-stx-lb hands the session's traffic keys to the kernel (kTLS); the certificate's private key stays in the lb, so SEAM-12 and SEAM-13 key custody is unchanged; where the kernel offers no kTLS for the negotiated suite, the connection stays on userspace TLS, and that fallback is recorded as the row above requires. **Not on main yet:** main's `lb.s3` runs userspace rustls only; the kTLS path is #1184 (open) | Operator decision, 7 November 2026 20:07 (q44 R-C); mechanism [PROPOSED] when it lands |
| Application work is accepted only after the authenticated handshake completes, including for GET, HEAD and LIST, because hooks and audit have side effects and TLS 1.3 0-RTT can be replayed across distributed ingress members; ordinary resumption stays supported within the namespace | [ARCH] (MVP §12 L868; CHECK L86, L251) |
| Any future early-data profile needs its own replay/side-effect qualification across every ingress member and is never enabled as an incidental performance setting; enabling one is a seam version change that adds a new TLS policy ID, never a flag on an existing policy | [ARCH] separate qualification (MVP §12 L868); policy-ID rule [PROPOSED] |

[PROPOSED] (#1170, lane nv-stx3) **SEAM-12:** `console_server_config` with an optional client verifier, and ALPN `["h2","http/1.1"]` on 0x0050.

### 3.7 Pre-authentication connection and handshake budgets

[ARCH] Before authentication, nv-stx-lb enforces bounded connection, TLS-handshake, signature-verification and
request-parser queues with aggregate and per-source budgets, because incomplete TLS/HTTP requests, malformed
envelopes, signature failures and enrollment attempts can exhaust DPU CPU and queues before any trusted namespace
identity exists (MVP §7 L504; CHECK L64, L66). [ARCH] TLS/authentication
and bounded pre-authentication queues apply on a private management interface too (MVP §3 L185). SEAM-21 owns the
pre-authentication budget model (`PreAuthBudgets`, `SourceKey`; SEAM-21 §3.16) and post-authentication admission.
This seam owns the listener-side enforcement point, `PreAuthGate`, for the connection and handshake stages of every
listener, plus the listener-only accept settings that `PreAuthBudgets` does not carry; SEAM-07 owns the parser and
signature stages for S3 using the same gate primitive.

[PROPOSED] (SEAM-01 OD-WS-19 (a)) `nv-stx-net` imports nothing from `nv-stx-admission`; that edge would close the
cycles net → admission → topology → net and net → admission → topology → identity → net (SEAM-01 §3.3). The gate
takes NET's own plain limit types, and each service binary that binds a gated listener (nv-stx-lb, nv-stx-storage,
nv-stx-kms, nv-stx-agent, nv-stx-verifier, nv-stx-console, `nv-stx-provider@cp-020`) maps SEAM-21 `PreAuthBudgets`
values into them at configuration time. NET's `SourceKey` has the same variants and encoding as SEAM-21
`SourceKey` (SEAM-21 §3.16, OD-ADM-16), checked by one shared golden fixture (CT-NET-18). If M0 decides that NET must
import SEAM-21's types directly, the fallback is SEAM-01 OD-WS-19 (b) with SEAM-21 OD-ADM-12 (b).

```rust
// crates/nv-stx-net/src/preauth.rs   (no nv-stx-admission import: SEAM-01 OD-WS-19 (a))

/// Gate-side source key: same variants and encoding as SEAM-21 `SourceKey` (§3.16, OD-ADM-16), checked by the
/// shared golden fixture of CT-NET-18. The inner key of `ProxyDeclared` is `V4` or `V6Prefix64` only.
pub enum SourceKey { V4([u8; 4]), V6Prefix64([u8; 8]), UnixUid(u32), ProxyDeclared(Box<SourceKey>) }

pub struct Limit<T> { pub aggregate: T, pub per_source: T }
pub struct Rate { pub per_s: u32, pub burst: u32 }

/// The connection and handshake fields of SEAM-21 `PreAuthBudgets` that the gate enforces, as plain values
/// (field names follow `PreAuthBudgets`; the service binary copies them in at configuration time).
pub struct PreAuthLimits {
    pub connections: Limit<u32>,
    pub handshakes_in_progress: Limit<u32>,
    pub handshake_rate: Limit<Option<Rate>>,  // None = no rate limit at that level
    pub handshake_deadline_ms: u32,
    pub idle_keepalive_ms: Option<u32>,       // None = no idle limit at the socket layer
    pub source_table_entries: u32,            // bounded per-source table
}

/// Listener-only accept settings that are not part of SEAM-21 `PreAuthBudgets`.
pub struct ListenerAcceptPolicy {
    pub accept_backlog: u32,
    pub first_byte_timeout_ms: u32,       // accept -> first ClientHello byte (or PROXY header)
    pub reserved_connections: u32,        // held back for recovery/administrator identities
    pub handshake_queue: u32,             // handshakes queued beyond `handshakes_in_progress` before refusal; 0 = none
}

pub struct PreAuthGate { /* PreAuthLimits + ListenerAcceptPolicy; lock-free counters keyed by SourceKey in a bounded table */ }
impl PreAuthGate {
    pub fn new(limits: PreAuthLimits, accept: ListenerAcceptPolicy) -> Self;
    pub fn on_accept(&self, src: SourceKey) -> Result<ConnPermit, NetError>;          // ADM_PREAUTH_BUDGET (SEAM-21 §6.1)
    pub fn begin_handshake(&self, c: &ConnPermit) -> Result<HandshakePermit, NetError>;   // ADM_PREAUTH_BUDGET (SEAM-21 §6.1)
    pub fn reserve_class(&self, c: &ConnPermit) -> ReserveClass;                       // for mgmt recovery
}
```

Column mapping of the table below [PROPOSED]: Backlog, First byte, the reserved connections and the handshake
queue go to `ListenerAcceptPolicy`; Max conns and Per source to `PreAuthLimits.connections`; Handshakes in flight
and Per source to `handshakes_in_progress`, or to `handshake_rate` where the value is a rate; Handshake and Idle to
the deadline fields. SEAM-21 §3.16 names the seam that owns each listener's budget values (S3: SEAM-07 §3.3;
management: SEAM-17; KMS client listener: SEAM-22; verifier: SEAM-13; console: SEAM-23; WebTransport session setup:
SEAM-18); the rows below restate those values for the gate configuration, and on any difference the owner's value
wins. NET owns the `ListenerAcceptPolicy` columns and the values of the classes no other seam owns (`probe`,
`service-mtls`, `local`).

Initial values for the fsp01 BF3 (16 × A78AE, 32 GB) [PROPOSED; M0 measures and freezes the qualified preset]:

| Class | Listeners | Backlog | Max conns | Per source | Handshakes in flight | Per source | First byte | Handshake | Idle |
|---|---|---|---|---|---|---|---|---|---|
| `s3` | `lb.s3`, `lb.s3.proxied` (values: SEAM-07 §3.3) | 1,024 | 8,192 | 4,096 (default; `net.listeners.lb_s3.max_connections_per_source`) | 2 × CPU cores reserved for TLS, then a queue of up to 1,024 | 100/s, burst 200 (`handshake_rate.per_source`) | 10 s | 10 s | 60 s (idle keep-alive between requests) |
| `mgmt` | `agent.mgmt`, `agent.mgmt.cluster`, `console.api` | 128 | 256 (8 reserved) | 32 | 32 | 8 | 10 s | 10 s | 300 s |
| `probe` | `lb.readiness` | 64 | 64 | 8 | 16 | 4 | 5 s | 5 s | 30 s |
| `telemetry` | `lb.telemetry.wt` (sessions) | n/a | 256 sessions | 16 per console identity | 32 | 8 | 5 s | 10 s | session expiry |
| `kms` | `kms.client` (values: SEAM-22 §3.24, OD-KMS-22) | 512 | 32,768 (SEAM-22 §3.24 sessions per member) | set by SEAM-22; never below the sessions the source's admitted processes need, one per (client process, member, scope) (SEAM-15 §3.12.1, OD-KEY-06) | 128 | 16 | 5 s | 10 s | 600 s (SEAM-15 §3.12.1 idle close) |
| `service-mtls` | `storage.rpc`, `storage.xfer.compat`, `kms.peer`, `verifier.api`, telemetry ingest/checkpoint, `tel.baseline.view` | 512 | 4,096 | 256 | 128 | 16 | 5 s | 10 s | 600 s |
| `local` | `AF_UNIX` listeners | 64 | 256 | 64 per uid | n/a | n/a | 5 s | n/a | none at the socket layer: `storage.rpc.local` uses the SEAM-08 heartbeat; `svc.supervisor` has no socket-layer heartbeat (SCC session with event-driven readiness, SEAM-17 §3.21.1; process liveness from systemd supervision of the role unit, SEAM-19 §3.2, §3.7); management sockets use the SEAM-17 session expiry |

| Rule | Tag |
|---|---|
| Per-source key: NET `SourceKey` (encoding of SEAM-21 `SourceKey`, SEAM-21 §3.16) from the TCP peer address, IPv4 /32 and IPv6 /64 (SEAM-21 OD-ADM-16); `AF_UNIX` listeners key per peer uid (`SourceKey::UnixUid`, SEAM-21 §3.16) | [PROPOSED] |
| On `lb.s3.proxied` the per-source key is the PROXY-declared source; PROXY metadata is used for budgets and audit only, never namespace or authentication authority | [ARCH] never authority (MVP §12 L828); use for budgets [PROPOSED] (OD-NET-12) |
| Without PROXY protocol, all connections forwarded by one HAProxy instance share that frontend's source key; per-frontend aggregate limits then apply | [PROPOSED] |
| Pre-authentication work never consumes reserved quorum, audit, KMS or admitted workload resources | [ARCH] (MVP §7 L504) |
| Diagnosis/recovery capacity is reserved; work is rejected or deferred before exhaustion | [ARCH] (MVP §3 L204) |
| Enrollment attempts have shared per-source/device/code budgets, preserved by enrollment | [ARCH] (MVP §15 L1023; CHECK L66) |
| Exhaustion of a connection or handshake budget raises SEAM-21 `ADM_PREAUTH_BUDGET` (SEAM-21 §3.16, §6.1; SEAM-20 §3.6 kind `overloaded`, retry `backoff`), never a `NET_*` code; the gate closes the TCP connection or fails the handshake, renders nothing to the peer, never queues without bound and never produces an S3 success. The constant comes from `nv-stx-errors`, so no `nv-stx-net` → `nv-stx-admission` edge is needed (SEAM-01 OD-WS-19 (a)) | [PROPOSED] |

### 3.8 Namespace endpoints

#### 3.8.1 Model

[ARCH] Namespace-specific endpoints, e.g. path-style `https://prod.acme.s3.example.com/models/checkpoint.bin`
and virtual-hosted `https://models.prod.acme.s3.example.com/checkpoint.bin`; the endpoint registry binds the
aliases to immutable tenant/namespace IDs (MVP §6 L446). [ARCH] The shared catalog holds endpoint routing records
among only the minimum protected records (MVP §6 L424). This seam owns the registry's logical content and
lifecycle; SEAM-03 owns the bytes; SEAM-07 resolves requests against the projection.

```rust
// crates/nv-stx-net/src/endpoint.rs
pub struct EndpointRecord {
    pub schema_version: u16,                    // 1
    pub endpoint_id: EndpointId,                // SEAM-02 kind 0x0015 "ep"; immutable
    pub generation: EndpointGeneration,         // u64, starts at 1; bump rules below
    pub tenant_id: TenantId,                    // immutable
    pub namespace_id: NamespaceId,              // immutable
    pub state: EndpointState,
    pub aliases: Vec<AliasEntry>,               // 1..=16
    pub signing_region: AsciiString,            // carried for SEAM-07 (OD-S3-06); <= 32 bytes
    pub tls_identity: EndpointIdentityRef,      // SEAM-13 handle; never key material
    pub security_profile: (NamespaceProfileId, ProfileVersion), // SEAM-02 §3.9 profile instance + version
                                                // (as SEAM-03 NamespaceDescriptor.security_profile); never the
                                                // registry `ProfileRef { id, version: u16 }` (SEAM-02 §3.12)
    pub exposure: Exposure,
    pub exposure_revision: u64,                 // VIP/member changes; does not bump `generation`
    pub port: u16,                              // client-facing port, default 443
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub struct AliasEntry {
    pub name: AliasName,                        // validated, lowercase A-labels
    pub styles: AddressingStyles,               // bit 0 PATH, bit 1 VIRTUAL
    pub kind: AliasKind,                        // Namespace | DirectNode(NodeId) | Opaque
}

#[repr(u8)]
pub enum EndpointState { Pending = 1, Active = 2, Suspended = 3, Retired = 4 }

pub enum Exposure {
    Frontend { group: IngressGroupId, vips: Vec<SocketAddr>, sni_routed: bool },
    Direct { members: Vec<InstanceId> },          // SEAM-11 instance IDs; direct namespace endpoints (MVP §3 L80)
    DevDirect { node: NodeId, addr: SocketAddr }, // single-node development (MVP §3 L232)
}
```

Field table (sizes for the canonical encoding in `schemas/records/endpoint.v1.proto`):

| Field | Type | Size | Owner | Notes / tag |
|---|---|---|---|---|
| `schema_version` | u16 | 2 B | NET | Unknown required field ⇒ reject (SEAM-03 compatibility protocol) [PROPOSED] |
| `endpoint_id` | `EndpointId` | 16 B | NET (DM type) | Never reused [ARCH] (MVP §6 L413, L464) |
| `generation` | `EndpointGeneration` u64 | 8 B | NET | Retired generations tombstoned [ARCH] (MVP §6 L464) |
| `tenant_id`, `namespace_id` | DM IDs | 16 B + 16 B | DM | Immutable binding target [ARCH] (MVP §6 L446) |
| `state` | u8 enum `EndpointState` | 1 B | NET | Carried unchanged as SEAM-07 `EndpointAliasBinding.state` (§3.8.6) |
| `aliases[]` | ≤ 16 entries, each ≤ 253 B + 1 B styles + kind | ≤ 4.3 KiB | NET | [PROPOSED] limit |
| `signing_region` | ASCII ≤ 32 B | | S3 | SEAM-07 OD-S3-06 |
| `tls_identity` | `EndpointIdentityRef` | 24 B | ID | Handle to the baseline `EndpointIdentity` (namespace TLS identity, key use, service-peer authentication) [ARCH] (MVP §4 L328; CONF L69); discovery never returns private keys [ARCH] (COV L222) |
| `security_profile` | `(NamespaceProfileId, ProfileVersion)` | 16 + 8 = 24 B | DM | Baseline lb must not terminate a confidential endpoint [ARCH] (CONF L50); a named SEAM-02 pair type replaces the tuple if DM adds one (SEAM-02 `NamespaceProfileRef` also carries `TrustClass`) [PROPOSED] |
| `exposure` | tagged union | ≤ 1 KiB | NET | |
| `exposure_revision` | u64 | 8 B | NET | |
| `port` | u16 | 2 B | NET | 443 default [PROPOSED] |

#### 3.8.2 Alias names

| Rule | Tag |
|---|---|
| Lowercase ASCII A-labels; total ≤ 253 bytes; each label 1..=63 bytes of `[a-z0-9-]`, not starting or ending with `-`; no trailing dot; not an IP literal; IDNs are stored only in A-label form | [PROPOSED] (aligns with SEAM-07 §3.5) |
| Default template `{namespace}.{tenant}.{s3_zone}` matching the architecture example `prod.acme.s3.example.com`; tenant/namespace label syntax from SEAM-02 §3.3 | [ARCH] example (MVP §6 L446); template [PROPOSED] |
| Opaque template `{opaque}.{s3_zone}` (`opaque` = 16 random base32 characters) for namespaces whose names are confidential; path-style addressing keeps the bucket inside the encrypted request | [ARCH] (CONF L237); template [PROPOSED] |
| Lookup is by the full alias string; labels are never parsed into tenant/namespace names | [ARCH] authority from immutable IDs (ADMIN §3 L98 via SEAM-02); [PROPOSED] mechanism |
| An alias string is bound to at most one non-retired endpoint cluster-wide | [PROPOSED] |
| Virtual-hosted access requires the alias's `VIRTUAL` style and a certificate covering `*.{alias}`; a virtual-host bucket label is one DNS label; dotted bucket names use path style | [ARCH] certificates cover the actual endpoint and dotted bucket names use path style where wildcard coverage is insufficient (MVP §6 L448); `VIRTUAL` flag and single-label wildcard mechanics [PROPOSED] |
| A direct-node alias (`AliasKind::DirectNode`) still names the namespace; direct-node access retains an approved namespace host/SNI identity | [ARCH] (MVP §12 L874) |
| In the confidential profile a direct node address remains an entry point only if it relays to an approved endpoint or hosts an admitted confidential service; "any node can decrypt" does not apply | [ARCH] (CONF L183) |
| A retired alias string is not rebound to a different namespace unless a super administrator releases it explicitly (audited) | [PROPOSED] (OD-NET-11) |

#### 3.8.3 Generation bump rules

| Change | `generation` | `exposure_revision` | Tag |
|---|---|---|---|
| Alias added, removed or renamed | +1, old generation tombstoned | | [ARCH] alias changes never recycle old identity generations (ADMIN §9.2 L282) |
| Addressing styles changed | +1 | | [PROPOSED] (SEAM-07 lists style change) |
| Certificate replaced (rotation) | +1 | | [PROPOSED] (SEAM-07 lists certificate change) |
| VIP, member or frontend set changed | no change | +1 | [PROPOSED]: signed requests are unaffected |
| State change Active⇄Suspended | no change | | [PROPOSED]; suspension denies access and fences capabilities [ARCH] (MVP §6 L464) |
| Retire | final generation tombstoned | | [ARCH] (MVP §6 L464) |

A generation bump never invalidates SigV4-signed or presigned requests addressed to an alias that stays bound to
the same namespace: alias changes preserve signed-request behaviour and presigned URLs stay reusable [ARCH]
(ADMIN §9.2 L282; MVP §18 L1305). The generation fences internal tokens and capabilities only, so old tokens
cannot acquire newly named resources [ARCH] (MVP §6 L464).

#### 3.8.4 Lifecycle and publication

```mermaid
stateDiagram-v2
    [*] --> Pending: N/endpoints create (namespace Provisioning or Unavailable)
    Pending --> Active: publish (preconditions below)
    Active --> Suspended: namespace suspended or endpoint suspended
    Suspended --> Active: reactivate (preconditions re-checked)
    Pending --> Retired: delete
    Active --> Retired: delete or namespace deleting
    Suspended --> Retired: delete or namespace deleting
    Retired --> [*]: generations tombstoned forever
```

Publication preconditions (all must hold; checked by the management host when CP-023 drives the namespace
`Unavailable → Active` transition in SEAM-02 §3.15):

| # | Precondition | Tag |
|---|---|---|
| 1 | Logical namespace, policy, credentials and scoped service assignments exist | [ARCH] (MVP §6 L464) |
| 2 | Every alias, and `*.{alias}` for `VIRTUAL` aliases, is covered by the endpoint certificate's SAN set (RFC 6125 single-left-label wildcard matching) | [ARCH] TLS certificates must cover the actual endpoint (MVP §6 L448); matching rule [PROPOSED] |
| 3 | The security profile is implemented by every member that will serve the endpoint; no confidential endpoint is routed to a baseline TLS terminator | [ARCH] (CONF L56) |
| 4 | Ingress: production requires ≥ 2 independent ready members and the group's failure policy; single-node development accepts one member with the limitation displayed | [ARCH] (MVP §12 L864; §3 L232) |
| 5 | A confidential namespace stays unavailable until its dependencies pass | [ARCH] (CONF L615) |
| 6 | The endpoint is never published from an unapproved rack | [ARCH] (MVP §12 L822) |

[PROPOSED] Members learn of `Active` endpoints when the signed routing generation advances (SEAM-03 §3.4.5 family
`0x06` RoutingGeneration, read through `InfraCatalog::routing_generation`), delivered to them as a configuration
generation by the management authority (SEAM-17 §3.22), never through the mutation outbox, which is
namespace-private [ARCH] (MVP §14 L1005; SEAM-03 §3.12). They load their certificates (SEAM-13) before readiness can
report the pool ready (§3.11). The exact watch mechanism is SEAM-03's and SEAM-17's.

#### 3.8.5 Logical keys (bytes owned by SEAM-03)

The records live in the SEAM-03 infrastructure domain (§3.4.5, key prefix `01 10 family`); SEAM-03 owns the family
tags and tuple encodings, NET owns the logical content and value schemas. Families SEAM-03 has not yet registered are
requested from it (tag assigned there, not here).

| SEAM-03 family (tag) | Tuple | Value | Purpose |
|---|---|---|---|
| EndpointRecord (tag requested from SEAM-03 §3.4.5) | `endpoint_id` | `EndpointRecord` | Primary record [PROPOSED] |
| EndpointAlias (`0x04`) | `alias:esc`, with the alias stored in reversed label order (`com.example.s3.acme.prod`; requested from SEAM-03) | `(endpoint_id, generation, state)` | Exact and longest-suffix lookup for virtual-host resolution; reversed label order keeps suffixes contiguous [PROPOSED]; endpoint registry [ARCH] (MVP §6 L446) |
| EndpointTombstone (`0x05`) | as SEAM-03 §3.4.5 defines it (today `alias:esc`, `generation:inv_u64`) | `(endpoint_id, retired_at_ms, aliases)` | Tombstones, never deleted [ARCH] (MVP §6 L464) |
| EndpointByNamespace (tag requested from SEAM-03 §3.4.5) | `namespace_id`, `endpoint_id` | empty | Per-namespace listing for `N/endpoints` [PROPOSED] |
| RoutingGeneration (`0x06`) | (none) | signed routing/configuration generation | Advanced on every endpoint publication, suspension or retirement; members follow it (§3.8.4) [ARCH] signed routing generation (MVP §6 L426); trigger [PROPOSED] |

#### 3.8.6 Projection to SEAM-07 and DNS plan

The per-alias projection consumed by CP-021 is SEAM-07's `EndpointAliasBinding` (SEAM-07 §3.5 owns its name, field
list and semantics: `endpoint_id`, `generation` (`EndpointGeneration`), `tenant_id`, `namespace_id`, `alias`,
`styles`, `signing_region`, `tls_identity`, `state` (`EndpointState`), `security_profile`
(`(NamespaceProfileId, ProfileVersion)`, as in §3.8.1), `direct_node`). [PROPOSED] The struct is declared in
`crates/nv-stx-net/src/endpoint.rs`, and `nv_stx_net::endpoint::project(&EndpointRecord) -> Vec<EndpointAliasBinding>`
is the only producer of that projection; CP-021 and nv-stx-lb consume it from `nv-stx-net`, because `nv-stx-s3` has
no same-layer edge to `nv-stx-net` (SEAM-01 §3.3). It is not SEAM-02's `EndpointBinding`, the
`(EndpointId, EndpointGeneration)` pair carried in `RequestContext.endpoint`; a resolved alias supplies that pair as
`(endpoint_id, generation)`.

**Bed interim (0.10, WP-D0-16 P5-3d-2; SEAM-03 OD-MD-29)** [PROPOSED]. Until the endpoint subscription and
`project()` exist, nv-stx-lb's endpoint view on the bed comes from the `identity.files.endpoints` fixture
(`nv-stx.lb-endpoints.v1`, `services/nv-stx-lb/src/pipeline/endpoint.rs`).
- **Where it loads:** only in a `bed-file-identity` build, and the load is refused unless the admission-signers trust
  domain is `dev-<id>`.
- **What it holds:** an lb-local stand-in, not an `EndpointAliasBinding`, so `project()` stays the only producer of
  that projection. It carries a subset of §3.8.1's fields: alias, endpoint id and generation, tenant, namespace,
  signing region, state and the non-zero advisory envelope generations. It has no `styles`, `security_profile`,
  `exposure`, `tls_identity` or port.
- **Lookup:** an SNI equal to an alias, or one label under it, selects the binding. No match is a post-handshake
  `421` (`NET_MISDIRECTED`) and never a default namespace (INV-NET-25). The handshake still completes for an SNI the
  `lb.s3` leaf covers, because the certificate resolver and the fixture do not yet share one source (SEAM-07 0.7
  §3.2 interim).
- **The launcher:** it must write the same endpoint id, generation and scope as storage's CP-019 bed file (lane
  nv-stx2, P5-3d-5).
- **Production:** it waits for the subscription.

[PROPOSED] nv-stx does not operate DNS. The management host publishes the expected records in `N/endpoints/{id}`
status so the operator can publish them:

```rust
pub struct EndpointDnsPlan {
    pub endpoint_id: EndpointId,
    pub generation: EndpointGeneration,
    pub records: Vec<DnsExpectation>,  // { name, wildcard: bool, kind: A | AAAA, targets: Vec<IpAddr> }
    pub ttl_hint_s: u32,               // 60 [PROPOSED]
}
```

| Rule | Tag |
|---|---|
| DNS round robin alone is insufficient for prompt health-based removal; HAProxy/VIP or a qualified failover arrangement is used for production S3 endpoints | [ARCH] (MVP §12 L864) |
| In the confidential profile, DNS and certificate issuance authority must not let the excluded provider substitute another accepted endpoint | [ARCH] (CONF L235) |
| Endpoint discovery returns only authorized endpoints and profile coverage, never private TLS keys; the standard S3 wire is unchanged after TLS setup | [ARCH] for confidential endpoint discovery API-C04 (COV L222); applied to every endpoint discovery route (`N/endpoints`, COV L36) [PROPOSED] |
| Public S3 operations use the bound S3 namespace endpoint; there is no second management endpoint for the same object operation | [ARCH] (COV L157) |
| CP-021 publishes the supported endpoint/credential/TLS configuration with its operation-by-operation S3 and cuObject matrix; this seam's endpoint record and TLS policy table are the source of that publication | [ARCH] publication (COV L121); source [PROPOSED] |
| No direct owner-to-client HTTPS and no unqualified HTTP redirects: changing the signed endpoint needs client re-signing and presigned URLs cannot be rewritten, so standard clients keep the nv-stx-lb response path; the renderer and the S3 adapter emit no redirect to a member or worker address | [ARCH] (MVP §12 L930); emission rule [PROPOSED] |
| Extension point, not baseline: an optional future locality-aware HTTPS client obtains a short-lived opaque eligible endpoint hint from an authenticated namespace route resolver and signs a fresh request for that approved endpoint; it needs explicit SDK integration and endpoint/certificate qualification and is never assumed for standard clients. Any such hint names an `AliasEntry` of the same endpoint record, never a raw member address | [ARCH] (MVP §12 L924); alias constraint [PROPOSED] |

### 3.9 Ingress groups: network projection

[ARCH] Groups are managed through versioned desired state containing opaque group/namespace identity, rack-pool
keys, validated site/rack/server topology and generation, admitted member IDs/endpoints, instance generations,
failure policy, per-rack minimum/desired/maximum members, pool/group capacity targets, weights and drain status
(MVP §12 L856). [PROPOSED] The ingress group is one logical record owned by SEAM-11 §3.16
(`IngressDesiredState`/`IngressGroup`/`RackPool`, revision `IngressRevision`, schema
`schemas/records/top/ingress-desired-state.v1.schema.json`); NET contributes the sub-structure `IngressGroupNet`
stored inside it (`schemas/records/ingress-group.v1.proto` carries only `IngressGroupNet`). SEAM-11 owns
membership, rack keys, topology generations, failure policy and per-rack member counts; SEAM-21 owns capacity
numbers; this seam owns the network fields and the frontend list. Records are stored through SEAM-03; routes are
`S/ingress-groups` (ADMIN §9.3 L301; SEAM-17).

| Field | Type | Owner | Tag |
|---|---|---|---|
| `group_id` | `IngressGroupId` (16 B opaque; SEAM-11 `IngressGroup.group_id`; SEAM-02 kind 0x00F0 `ig`, OD-NET-16) | TOP record; DM kind in the NET range | [ARCH] opaque identity (MVP §12 L856) |
| `revision` | SEAM-11 `IngressRevision` (u64) | TOP | [ARCH] versioned desired state (MVP §12 L856) |
| `endpoints` | `Vec<EndpointId>` served by this group | NET | [ARCH] namespace logical group references pool members (MVP §12 L822) |
| `rack_pools[]` | `{ rack_key: RackKey (SEAM-02), rack_id: RackId }`; `min_members`, `desired_members`, `max_members: u8` in SEAM-11 `RackPool` | TOP | [ARCH] (MVP §12 L856, L840) |
| `topology_generation` | u64 | TOP | [ARCH] (MVP §12 L840) |
| `failure_policy` | SEAM-11 `IngressFailurePolicy { member_losses, rack_losses, site_losses, include_correlated }` | TOP | [ARCH] `f+1` domains (MVP §12 L864) |
| `capacity_targets` | per pool/group (SEAM-11 `CapacityVector`) | ADM | [ARCH] (MVP §12 L834) |
| `members[]` | `MemberNet` (below), keyed by SEAM-11 `instance: InstanceRef` | NET (network fields of SEAM-11 `IngressMember`) | [ARCH] admitted member IDs/endpoints (MVP §12 L856) |
| `weights` | `Equal` (default) or bounded capacity weights | NET | [ARCH] (MVP §12 L832) |
| `slow_start_s` | u16, default 60 | NET | [ARCH] bounded slow start (MVP §12 L856); value [PROPOSED] |
| `proxy_protocol` | `Off` or `V2` | NET | [ARCH] optional trusted PROXY listener (MVP §12 L828) |
| `frontends[]` | `{ frontend_id, mode: Managed \| CustomerManaged, identity_ref, approved_source_addrs }` | NET | [PROPOSED] (OD-NET-01) |
| `drain_bound_s` | u32, default 120, max 900 | NET | [ARCH] bound the drain interval (MVP §12 L860); values [PROPOSED] |

```rust
// crates/nv-stx-net/src/ingress.rs
/// NET's part of one SEAM-11 `IngressGroup`, stored inside SEAM-11 `IngressDesiredState`.
pub struct IngressGroupNet {
    pub schema_version: u16,               // 1
    pub group_id: IngressGroupId,          // = SEAM-11 IngressGroup.group_id
    pub endpoints: Vec<EndpointId>,
    pub members: Vec<MemberNet>,
    pub weights: WeightMode,               // Equal | Capacity
    pub slow_start_s: u16,                 // 60
    pub proxy_protocol: ProxyProtocol,     // Off | V2
    pub frontends: Vec<FrontendSpec>,
    pub drain_bound_s: u32,                // 120, max 900
}

pub struct MemberNet {
    pub instance: InstanceRef,             // SEAM-11 key: instance ID + instance generation
    pub node_id: NodeId,
    pub rack_key: RackKey,                 // SEAM-02 / SEAM-11
    pub s3: ListenerRef,                   // lb.s3; SEAM-11 IngressMember.endpoint
    pub s3_proxied: Option<ListenerRef>,   // lb.s3.proxied when proxy_protocol = V2
    pub readiness: ListenerRef,            // lb.readiness
    pub weight: u16,                       // 100 default; bounds below
    pub desired: MemberDesired,            // Serve | Drain | Remove; projection of SEAM-11 IngressMember.drain
}
```

| Rule | Tag |
|---|---|
| Rack pool `r` has `G_r = 1 + N_r` active members, `N_r ≥ 1` in production, all serving normal traffic; spare aggregate capacity is the failure reserve; different racks may use different counts according to measured capacity | [ARCH] (MVP §1 L34; §12 L822) |
| Pools are shared across admitted namespace endpoints: a namespace's ingress group references eligible pool members; there is no separate nv-stx-lb process, listener or pool per namespace | [ARCH] (MVP §1 L34; §12 L822; MKT L84; CPD L61) |
| Ingress scales independently of storage and metadata; adding an ingress member creates no database voter, storage replica or EC fragment | [ARCH] (MVP §12 L822) |
| The selected ingress member delegates directly to the chosen execution worker; there is no mandatory second load-balancer hop in the destination rack, so no member's address appears as a relay target in another member's routing data | [ARCH] (MVP §12 L844); routing-data rule [PROPOSED] |
| Group management runs through `S/ingress-groups` (CRUD/config, member join/drain/remove, `/routing-policy`, `/capacity`, `/health`, `/frontend-config`, `/routing-diagnostics`) and `/v1/system/ingress-groups`; namespace operations carry permitted load-balancer policy overrides | [ARCH] (ADMIN §4 L138, §9.3 L301; MVP §15 L1077) |
| One-failure production profile: at least two independent instances; `f` failures need `f+1` independent domains | [ARCH] (MVP §12 L864) |
| Two balancers in one rack do not satisfy a one-rack-loss claim | [ARCH] (MVP §12 L846) |
| Weights default equal; capacity weights in [25, 256] with max/min ≤ 4; weights never encode affinity and are not used for drain | [ARCH] equal default and no affinity (MVP §12 L832); bounds [PROPOSED] |
| Automatic expansion uses only pre-enrolled eligible capacity, rack reserves, namespace admission limits and cooldowns | [ARCH] (MVP §12 L856) |
| Replicas on the same physical server do not create server-failure tolerance; co-hosted roles count as at most one ingress failure domain | [ARCH] (MVP §12 L822; §3 L234) |
| An ingress-only node is not an execution candidate unless an admitted same-namespace execution role is present | [ARCH] (MVP §12 L908) |

### 3.10 HAProxy integration

#### 3.10.1 Responsibilities

| Concern | HAProxy | nv-stx | Tag |
|---|---|---|---|
| Connection distribution | `mode tcp`, explicit `balance roundrobin`, all ready members active | Per-request worker selection after TLS | [ARCH] (MVP §12 L828, L870) |
| TLS | Forwards the original TLS stream unchanged | Terminates in nv-stx-lb | [ARCH] (MVP §12 L828) |
| Namespace steering | Approved namespace VIPs/SNI aliases to that namespace's backend pool | Authority from endpoint/credential contract only | [ARCH] (MVP §12 L828, L874) |
| Knowledge | Approved endpoint membership, minimal health/capacity | Everything else | [ARCH] (MVP §12 L828) |
| Health/drain | Consumes nv-stx readiness | Computes readiness; graceful protocol drain | [ARCH] (MVP §12 L858, L860) |
| Redundancy and sizing | Redundant frontends sized for aggregate traffic; active/standby has one frontend's ceiling | Measures and reports frontend separately | [ARCH] (MVP §12 L836; §16 L1101) |
| Cross-rack | Namespace backend pool spans ready members in all approved racks; rack-specific frontends keep a route to other racks | Scheduler handles locality | [ARCH] (MVP §12 L842) |
| Configuration durability | Runtime changes are transient | Persisted desired state reconciled into every frontend after restart | [ARCH] (MVP §12 L856) |
| UDP/QUIC | Not carried | Direct publisher endpoints | [ARCH] (MVP §16 L1193) |
| Availability boundary | A customer-managed frontend is part of the end-to-end availability boundary; its failure is benchmarked separately from member failure | nv-stx can also serve direct endpoints | [ARCH] (MVP §12 L836) |
| Relay hop | Not involved after forwarding | Owner locality never removes the ordinary HTTPS relay through nv-stx-lb; TLS termination, connection balancing, per-request worker selection, RDMA buffer ownership, rack-local PUT preference and EC/quorum fault domains stay mutually consistent | [ARCH] (CHECK L99; MVP §12 L930) |

#### 3.10.2 Render model

`nv_stx_net::haproxy::render(&FrontendModel) -> RenderedConfig` is pure and deterministic; identical input
produces identical bytes (golden fixtures). The model is derived from the ingress group, its endpoints and the
current readiness-independent membership [PROPOSED].

```rust
// crates/nv-stx-net/src/haproxy.rs
pub struct FrontendModel {
    pub render_schema: u16,                  // 1
    pub group_id: IngressGroupId,
    pub revision: IngressRevision,           // SEAM-11 ingress desired-state revision rendered
    pub frontend_id: FrontendId,             // which frontend this rendering is for
    pub listeners: Vec<FrontendListener>,    // one per VIP:port
    pub backends: Vec<BackendModel>,         // one per endpoint served
    pub check: CheckModel,                   // OD-NET-02
    pub haproxy_version: VersionPin,         // OD-NET-03
}
pub struct FrontendListener { pub bind: SocketAddr, pub routes: Vec<SniRoute> }
pub struct SniRoute { pub exact: AliasName, pub suffix: Option<AliasName>, pub backend: OpaqueBackendName }
pub struct BackendModel {
    pub name: OpaqueBackendName,             // "be_" + 16 hex of HMAC(cluster key, endpoint_id): no tenant/namespace IDs
    pub servers: Vec<ServerModel>,           // every non-removed member; none marked backup
}
pub struct ServerModel { pub name: OpaqueServerName, pub addr: SocketAddr, pub weight: u16, pub proxy_v2: bool, pub check_addr: SocketAddr }
pub struct RenderedConfig { pub text: String, pub revision: IngressRevision, pub digest: [u8; 32] }

pub fn render(m: &FrontendModel) -> Result<RenderedConfig, NetError>;
pub fn lint(text: &str, pin: &VersionPin) -> Result<(), Vec<LintViolation>>;
```

Illustrative rendering. The directive names, sample-fetch names and check options below are this document's
expectation of HAProxy syntax, not a vendor fact the architecture states: each one, and in particular the
404-based drain behaviour of the readiness check and client-certificate use by `check-ssl`, is qualified in M0
against the pinned HAProxy release before the golden fixtures are frozen (OD-NET-02, OD-NET-03). The architecture
fixes only `mode tcp`, explicit `balance roundrobin`, active non-`backup` servers, VIP/SNI routing and the absence of
TLS termination and affinity (MVP §12 L828-L830).

```text
# nv-stx rendered frontend configuration
# group ig_..., frontend fe-01, ingress revision 17, render schema 1. Do not edit: reconciled from desired state.
frontend fe_vip_203_0_113_10_443
    mode tcp
    bind 203.0.113.10:443
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.ssl_hello_type 1 }
    use_backend be_9f1c2a7d44e0b311 if { req.ssl_sni -i prod.acme.s3.example.com }
    use_backend be_9f1c2a7d44e0b311 if { req.ssl_sni -m end -i .prod.acme.s3.example.com }
    default_backend be_reject            # unknown or missing SNI: no default namespace

backend be_9f1c2a7d44e0b311
    mode tcp
    balance roundrobin
    option httpchk
    http-check send meth GET uri /readiness/v1/pools/p_5be0c1 ver HTTP/1.1 hdr Host readiness hdr X-NvStx-Frontend fe-01;gen=17
    http-check expect status 200
    http-check disable-on-404
    default-server check check-ssl port 7444 inter 2s fall 3 rise 2 slowstart 60s
    server m_a1 10.20.1.11:8443 weight 100 send-proxy-v2
    server m_a2 10.20.1.12:8443 weight 100 send-proxy-v2
    server m_b1 10.20.2.11:8443 weight 100 send-proxy-v2

backend be_reject
    mode tcp
```

#### 3.10.3 Lint rules (enforced by `lint`; any violation blocks delivery)

The [ARCH] tag covers the rule's intent; the keyword spellings are checked against the pinned HAProxy release's
documentation in M0 and any keyword that release adds for persistence or hashing is added to the forbidden list.

| Kind | Rule | Tag |
|---|---|---|
| Required | Every nv-stx frontend and backend has `mode tcp` | [ARCH] (MVP §12 L828) |
| Required | Every backend states `balance roundrobin` explicitly | [ARCH] (MVP §12 L828) |
| Required | Every member that is not `Remove` appears as a non-`backup` server | [ARCH] (MVP §12 L828) |
| Required | Unknown/missing SNI routes to a backend with no servers when SNI routing is used | [PROPOSED] |
| Required | The readiness check targets the member's `lb.readiness` address, never the S3 port | [ARCH] separate from public S3 (MVP §12 L858) |
| Forbidden | `cookie`, `stick-table`, `stick on`, `stick match`, `stick store-request`, `stick store-response`, `persist`, `balance source`, `balance uri`, `balance url_param`, `balance hdr`, `balance rdp-cookie`, `hash-type` | [ARCH] no persistence cookies, source-IP hashing, stick tables (MVP §12 L830; §15 L1077) |
| Forbidden | `backup` on any server; `option allbackups` | [ARCH] (MVP §12 L828) |
| Forbidden | `mode http`, `ssl`/`crt` on a `bind` line, `ssl` on a `server` line (would originate TLS to the member), `http-request`/`http-response` rules, `option forwardfor` | [ARCH] no TLS termination or request change (MVP §12 L828) |
| Forbidden | Any UDP/QUIC frontend | [ARCH] (MVP §16 L1193) |
| Allowed | `check-ssl` and a check client certificate for readiness probes; `send-proxy-v2` when the group enables PROXY | [PROPOSED] |

#### 3.10.4 Delivery, reconciliation and drift

Who writes and reconciles HAProxy configuration is not decided by the architecture (OD-NET-01). [PROPOSED]
default:

| Mode | Delivery | Reconciliation after HAProxy restart | Effective-generation evidence |
|---|---|---|---|
| `Managed` (HAProxy on qualified BlueFields, unit `nv-stx-frontend`) | The nv-stx-agent on the frontend card renders, lints, writes the file atomically, validates with the pinned HAProxy check mode and triggers a graceful reload | The agent re-renders from persisted desired state at HAProxy start and on every `IngressRevision` change | Readiness probes carry `X-NvStx-Frontend: <frontend_id>;gen=<n>`, where `n` is the SEAM-11 `IngressRevision` the rendering was made from; members record the newest revision seen per frontend |
| `CustomerManaged` | The customer pulls `S/ingress-groups/{id}/frontend-config` (rendered text, digest, `IngressRevision`) and applies it with their own tooling | Customer responsibility; nv-stx detects drift | Same probe header; `NET_FRONTEND_DRIFT` alert when a frontend probes with a revision older than the current `IngressRevision` for longer than 2 × the check interval × fall count |

| Rule | Tag |
|---|---|
| Membership/configuration changes are persisted and reconciled into every HAProxy frontend after restart; runtime-only changes are not desired state | [ARCH] (MVP §12 L856) |
| The management plane renders and reconciles HAProxy configuration and provides scoped routing explanations | [ARCH] (COV L51; ADMIN §9.3 L301) |
| Readiness/HAProxy agents get narrowly scoped endpoints and configuration generations without S3 object data | [ARCH] (COV L69) |
| Rendered frontend settings preserve the no-affinity policy; there is no affinity toggle | [ARCH] (MVP §15 L1077; ADMIN §9.3 L301) |
| Remote management covers private TLS certificates and rotation, per-rack 1+N pools and cross-rack group membership, desired capacity/failure reserve, validated rack/fabric dependencies, HAProxy backend configuration and readiness, and safe join/drain/replace, all as audited versioned configuration | [ARCH] (MVP §15 L1077; ADMIN §9.3 L301) |
| HAProxy process/VIP failure is tested separately from member failure | [ARCH] (MVP §18 L1310) |
| The VIP/failover arrangement (for example VRRP pairs or several active frontends with independent failover paths) is qualified per deployment; nv-stx does not run a VIP daemon on cards by default | [ARCH] qualify arrangement (MVP §12 L836, L864; §23 L1684); default [PROPOSED] (OD-NET-03) |

### 3.11 Readiness and drain

#### 3.11.1 Readiness endpoint

[ARCH] nv-stx-lb exposes a restricted management readiness/agent endpoint for HAProxy, separate from public S3,
with minimal per-pool status (MVP §12 L858). [PROPOSED] Request and response:

```text
GET /readiness/v1/pools/{pool_ref} HTTP/1.1          on lb.readiness (mTLS, Management plane)
X-NvStx-Frontend: fe-01;gen=17                         optional; gen = the IngressRevision of the frontend's rendering
```

| HTTP status | `state` | Required frontend effect (the HAProxy mechanism that produces it is qualified in M0, OD-NET-02) |
|---|---|---|
| 200 | `ready` | Selectable for new connections |
| 404 | `draining` | No new connections; existing connections continue until the member closes them (§3.11.3) |
| 503 | `not_ready` or `maintenance` | Not selectable after the configured failure threshold (`fall`, default 3 checks) |

Body (`schemas/config/net-readiness.v1.schema.json`), ≤ 512 bytes, opaque references only. Both generations are
SEAM-02 generation newtypes and are therefore JSON decimal strings with the `x-nv-stx-exact-number` descriptor
(SEAM-02 §3.8) [PROPOSED]:

```json
{"v":1,"member":"m_a1","pool":"p_5be0c1","state":"ready","weight_pct":100,
 "service_generation":"42","config_generation":"17","reason":"ok","evaluated_at_ms":1793404800000}
```

```rust
// crates/nv-stx-net/src/readiness.rs
pub enum ReadinessState { Ready, Draining, NotReady, Maintenance }

#[repr(u16)]
pub enum ReasonCode {
    Ok = 0, Draining = 1, Starting = 2, NotAssigned = 3, S3ProviderAbsent = 4,
    TlsConfigMissing = 5, CertificateInvalid = 6, ServiceGenerationStale = 7,
    AuthorityInvalid = 8, MetadataUnreachable = 9, AdmissionExpired = 10, ClockUntrusted = 11,
    TransportCapacityUnavailable = 12, RdmaUnreachable = 13, TopologyInvalid = 14,
    ProfileUnsupported = 15, DevelopmentMode = 16, Maintenance = 17,
}

pub struct ReadinessReport {
    pub v: u16,
    pub member: OpaqueMemberRef,
    pub pool: OpaquePoolRef,
    pub state: ReadinessState,
    pub weight_pct: u8,                    // 1..=100; slow-start and bounded capacity scaling
    pub service_generation: InstanceGeneration, // SEAM-02 (semantics SEAM-11): this nv-stx-lb instance's generation
    pub config_generation: ConfigGeneration,    // SEAM-02: desired-configuration generation applied
    pub reason: ReasonCode,
    pub evaluated_at_ms: u64,
}

pub trait ReadinessInputs {                // implemented in services/nv-stx-lb from neighbour seams
    fn endpoints_loaded(&self, pool: &OpaquePoolRef) -> Result<(), ReasonCode>;     // NET + ID certificates
    fn service_generation_current(&self) -> Result<InstanceGeneration, ReasonCode>; // DEP/TOP
    fn authority_valid(&self) -> Result<(), ReasonCode>;                           // ID admission, AUZ, LK epoch
    fn metadata_reachable(&self) -> Result<(), ReasonCode>;                        // CP-019 adapter (SEAM-08 META)
    fn clock_trusted(&self) -> Result<(), ReasonCode>;                             // LK
    fn transport_capacity(&self) -> Result<(), ReasonCode>;                        // TR, ADM
    fn drain_requested(&self) -> bool;                                            // desired state
}
```

Evaluation [PROPOSED within ARCH bounds]:

| Rule | Tag |
|---|---|
| Readiness covers correct namespace/TLS configuration, valid service generation, required authority/dependencies and admitted transport capacity; a TCP accept alone is insufficient | [ARCH] (MVP §12 L858) |
| Readiness fails closed when authority is invalid: `AuthorityInvalid`, `AdmissionExpired`, `CertificateInvalid`, `ClockUntrusted`, `TopologyInvalid`, `ProfileUnsupported`, `DevelopmentMode` (for production pools) switch to `not_ready` immediately, without hysteresis | [ARCH] fail closed (MVP §12 L858); classification [PROPOSED] |
| Transient conditions (`MetadataUnreachable`, `RdmaUnreachable`, `TransportCapacityUnavailable`) need 2 consecutive failed evaluations to fall and 3 good ones to rise; evaluation runs every 1 s and probes are answered from the cached result | [ARCH] thresholds and hysteresis (MVP §12 L858); values [PROPOSED] |
| Momentary saturation never flips readiness; it is handled by bounded admission (`SlowDown`, SEAM-21) and, in the agent-check variant, by bounded weight between 25 % and 100 % | [ARCH] distinguish failed/draining from saturation using bounded weights/admission (MVP §12 L858); 25-100 % bound [PROPOSED] |
| A member is removed when its required namespace services cannot meet policy, not only when its TCP port closes; existing connections on it can still fail and need client recovery | [ARCH] (MVP §12 L864) |
| An empty node: management readiness true, S3 readiness false (`S3ProviderAbsent` or `NotAssigned`); missing optional capabilities never make it look ready to HAProxy | [ARCH] (MVP §20 L1420; ADMIN §1.1 L42) |
| Missing/stale device evidence keeps maintenance reachable and customer-role readiness closed | [ARCH] (ADMIN §1.1 L46) |
| A node's general `/v1/health` and `/v1/readiness` (management API, SEAM-17) are distinct from this pool readiness | [ARCH] (ADMIN §1.1 L26) |
| Readiness and restart state are kept per role; on a combined card, local storage failure leaves ingress ready only while namespace authority and required metadata stay healthy and eligible remote workers exist | [ARCH] (MVP §3 L236) |

#### 3.11.2 Member lifecycle

```mermaid
stateDiagram-v2
    [*] --> Provisioned: member added to group desired state (TOP admits, NET records endpoints)
    Provisioned --> Validating: lb started, listeners bound, assignments/TLS/key refs provisioned
    Validating --> SlowStart: metadata/control and required RDMA reachability validated, readiness 200
    Validating --> Failed: validation failed (reason recorded)
    Failed --> Validating: operator retry or cause cleared
    SlowStart --> Active: slow_start_s elapsed
    SlowStart --> Draining: drain requested
    Active --> NotReady: fail-closed reason or transient fall
    NotReady --> Validating: cause cleared (rise)
    Active --> Draining: reserve proven, drain marked in desired state
    NotReady --> Draining: drain requested
    Draining --> Drained: connections closed or drain bound reached, work reconciled, DMA fenced
    Drained --> Removed: registrations and service identity released, removed from rendered config
    Removed --> [*]
```

| Transition rule | Tag |
|---|---|
| Provision authorized namespace assignments, TLS/key references, scoped metadata access, quotas and bounded relay/device grants before serving each endpoint | [ARCH] (MVP §12 L856) |
| Validate metadata/control and required RDMA reachability, then add to HAProxy rotation with bounded slow-start weighting | [ARCH] (MVP §12 L856) |
| Missing/conflicting topology tags reject admission; physical moves or tag corrections invalidate assumptions and trigger revalidation before re-admission | [ARCH] (MVP §12 L840) |
| On detecting a failed node, remove it from endpoint health and fence its identity and placement epoch before admitting a replacement | [ARCH] (MVP §17 L1201) |

#### 3.11.3 Drain sequence

```mermaid
sequenceDiagram
    autonumber
    participant O as Operator / nv-stxctl
    participant M as Management host (CP-023, MGT)
    participant T as TOP / ADM checks
    participant R as Frontend reconciler (agent)
    participant H as HAProxy frontends
    participant L as nv-stx-lb member
    participant S as Storage workers (RPC)
    O->>M: POST S/ingress-groups/{id}/members/{m}/drain
    M->>T: prove rack pool and cross-rack group still meet member, failure and capacity policies
    T-->>M: ok (or NET_INGRESS_RESERVE_VIOLATION, replacement must become ready first)
    M->>M: persist IngressRevision+1 (SEAM-11 record), member drain = Draining
    M->>L: configuration generation delivered
    L->>L: readiness -> 404 draining
    H->>L: next probe sees 404: no new connections to L
    M->>R: render revision+1 (member still listed, weight unchanged)
    L->>L: HTTP/1.1: Connection: close after each completed response, idle keep-alive closed now
    L->>L: HTTP/2 (if enabled): GOAWAY, then final GOAWAY after in-flight streams
    L->>S: finish admitted work, reconcile or cancel the rest under SEAM-08 rules
    L->>L: drain_bound_s reached: close remaining connections, uncertain outcomes reconciled by commit ID
    L->>L: revoke capabilities, drain/fence DMA, release TLS/NIC buffer references
    L-->>M: member Drained
    M->>R: render without the member (revision+2)
```

| Rule | Tag |
|---|---|
| Prove both the rack pool and the cross-rack group meet their remaining policies; mark draining in desired state; stop HAProxy selecting it for new connections | [ARCH] (MVP §12 L860) |
| Never assume a frontend drain setting alone empties persistent connections; the member performs protocol graceful shutdown itself: HTTP/1.1 `Connection: close` on each completed response and immediate close of idle keep-alive connections; HTTP/2 (if enabled) GOAWAY | [ARCH] (MVP §12 L860); idle-connection close [PROPOSED] |
| Revoke capabilities, drain/fence DMA and release TLS/NIC buffer references before destroying registrations or service identity | [ARCH] (MVP §12 L860) |
| Replacement capacity becomes ready before removal when needed to preserve the reserve | [ARCH] (MVP §12 L860) |
| Disabling ingress drains its connections independently of storage-role removal | [ARCH] (MVP §3 L218) |
| An embedded DPU restart affects both its compute client's connectivity and nv-stx ingress; drain and fence accordingly | [ARCH] (MVP §19 L1398) |
| A live TCP/TLS connection stays with its member; graceful connection renewal during drain is supported; TLS/DMA state never moves midstream | [ARCH] (MVP §12 L832) |

### 3.12 Rack telemetry networking

Message formats, cadence and assignment semantics are SEAM-18. This seam fixes reachability.

| Rule | Tag |
|---|---|
| Each rack-local lb's browser-facing 30 Hz stream uses WebTransport over HTTP/3 with QUIC DATAGRAM, concurrently with the reliable HTTPS/SSE channel | [ARCH] (MVP §16 L1187) |
| No unauthenticated raw-UDP telemetry feed: authenticated namespace authorization, origin validation, bounded sessions, prompt revocation | [ARCH] (MVP §16 L1189) |
| The TCP-mode HAProxy frontend cannot carry UDP/QUIC; publishers are direct, individually discoverable management endpoints with approved routing/firewall access and certificates matching each advertised name | [ARCH] (MVP §16 L1193) |
| If a UDP/QUIC-aware frontend is used, it routes a session to the assigned publisher with connection-ID continuity; per-packet or cross-rack round robin is unsuitable; this does not create S3 sticky sessions | [ARCH] (MVP §16 L1193) |
| Snapshot and reliable assignment updates are the only discovery of publisher endpoints; the console never scans nodes | [ARCH] (MVP §16 L1157) |
| No credentials in URLs | [ARCH] (MVP §16 L1157) |
| How a browser presents the short-lived session credential to a publisher (for example as the first message on a reliable stream of the WebTransport session before any datagram is accepted) depends on what the pinned WebTransport stack and supported browsers allow, so it is decided in M0 | [PROPOSED] (OD-NET-22; MVP §23 L1686) |
| Each admitted lb BlueField (`bluefield` profile; `generic-host`: an lb node, §3.20) hosts a scoped shared fast publisher for producers in its own `(site, rack)`; producer shards are distributed across the active members, one logical shard per active member, with complete and disjoint producer assignments; the console subscribes directly to every advertised publisher it needs, and the 30 Hz path is producer → rack-local publisher → console with no cluster-wide 30 Hz relay or aggregation hop | [ARCH] (MVP §12 L824; §16 L1141, L1143, L1145; §18 L1315) |
| Publisher endpoints are learned only from the reliable versioned assignment descriptor (namespace scope, site/rack IDs and topology generation, shard IDs, expected producer membership, current publisher identity/endpoint, assignment generation, permitted successor endpoints, schema revision); discovery alone never grants access | [ARCH] (MVP §16 L1145); descriptor format owned by SEAM-18 |
| Browser/server WebTransport versions, certificate handling, UDP reachability and API support are qualified before the fast channel is advertised | [ARCH] (MVP §16 L1189; §23 L1686) |
| QUIC DATAGRAM gives encrypted, congestion-controlled but unreliable datagrams; only disposable current samples use them, while snapshots, dictionaries, gap/reset notices and subscription control stay on the reliable channel | [ARCH] (MVP §16 L1187, L1189; CHECK L224) |
| NET supplies the plane, interface and link-layer facts that let SEAM-18 attribute traffic by class and transport for the between-rack and client/external-edge live views; HTTPS ingress/egress, direct client RDMA, HAProxy forwarding and backup/export traffic are marked external or unknown-topology unless trusted inventory identifies the remote rack; a rack-pair matrix describes endpoint traffic, physical link utilization is a separate mapped-link view, and redundant paths are never inferred from rack names | [ARCH] (MVP §16 L1118, L1119, L1135); NET's supplier role [PROPOSED] |
| Datagrams respect negotiated size/path limits; no IP fragmentation | [ARCH] (MVP §16 L1191) |
| Publisher name template `pub-{member_ref}.{rack_zone}` with a certificate for exactly that name; URL `https://pub-{member_ref}.{rack_zone}:7446/wt/v1` | [PROPOSED] |
| Application payload per datagram ≤ 1,100 bytes, so the whole QUIC packet fits the 1,200-byte UDP payload that every QUIC path must support (RFC 9000), until path MTU discovery validates more; IPv4 Don't-Fragment set; the peer's negotiated `max_datagram_frame_size` (RFC 9221) respected | [PROPOSED]; no IP fragmentation and negotiated limits [ARCH] (MVP §16 L1191) |
| Blocked UDP: the console keeps the 1 Hz HTTPS view and shows the fast channel unavailable; a reliable-only WebTransport session is never advertised as the fast channel | [ARCH] (MVP §16 L1189) |
| The 1 Hz reliable stream is the management API's SSE route (`GET N/observability/racks/snapshot` and `/stream`; `S/observability/racks` for permitted physical inventory/health) served through any healthy management endpoint without sticky sessions; each update is flushed promptly and HTTP/proxy buffering, timeouts and reconnect behaviour are qualified | [ARCH] (MVP §16 L1157, L1175, L1177; ADMIN §9.3 L304) |
| Fast-sample latency target on the qualified management network: p95 ≤ 100 ms, p99 ≤ 200 ms at declared scale, reported with loss and coverage | [ARCH] proposed engineering target (MVP §16 L1167) |

### 3.13 Storage fabric and client RDMA planes

[ARCH] nv-stx declares its required uplinks, VF/SF attachments, queues, steering capacity, MTU and RDMA
capabilities to the admitted network owner and uses that owner's supported NVUE/OVS/DPF interface; a single
authority owns each steering domain (NVI L49). [PROPOSED] The declaration:

```rust
// crates/nv-stx-net/src/requirements.rs
pub struct NetworkRequirementsDeclaration {
    pub node_id: NodeId,
    pub generation: u64,
    pub owner: ResourceOwnerRef,                    // SEAM-26 admitted network owner
    pub uplinks: Vec<UplinkRequirement>,            // { port: PortName, planes: Vec<NetworkPlane>, min_gbps: u32, link_layer }
    pub attachments: Vec<FunctionAttachment>,       // { kind: Sf | Vf, plane, count: u8, addressing: Static | OwnerAssigned }
    pub queues: Vec<QueueRequirement>,              // { attachment, rx: u16, tx: u16 }
    pub steering: SteeringRequirement,              // estimated flow rules; "no root forwarding change" asserted
    pub mtu: Vec<(NetworkPlane, u32)>,              // link MTU required per plane
    pub rdma: Vec<RdmaRequirement>,                 // { plane, link_layer: Ethernet(RoCEv2) | InfiniBand, path_mtu: u32,
                                                    //   dynamic_connection: bool }  DC transport needed for cuObject
                                                    //   (MVP §2 L64); DC roles and any further vendor fields: qualify in M0
    pub reserved_slots: Vec<&'static str>,          // "xplane", "dpl", "virtio-net": reserved, not selected (NVI L49)
}
```

| Rule | Tag |
|---|---|
| Disallow silent TCP fallback for inter-DPU bulk transfers in the production accelerated profile; local IPC is an explicit local transport, not an RDMA fallback | [ARCH] (MVP §4 L296) |
| Mutual TLS protects control, not RDMA payloads; the authenticated isolated fabric and qualified RDMA-compatible encryption required by the profile are kept | [ARCH] (MVP §12 L956; §10 L647; §20 L1526) |
| cuObject uses `x-amz-rdma-token`/`x-amz-rdma-reply` with Dynamic Connection over RoCEv2 or InfiniBand; payloads bypass HAProxy and nv-stx-lb, their HTTP control/completion does not | [ARCH] (MVP §2 L64; §12 L836) |
| An HTTP proxy or NAT does not proxy RDMA; HAProxy/VIP reachability and client RDMA routes must survive independently | [ARCH] (MVP §12 L926, L846) |
| ECN/congestion control, queue depths, MTU and switch buffers are tuned fabric-wide; no indiscriminate PFC; PCC belongs to an admitted system/fabric profile | [ARCH] (MVP §18 L1236; NVI L101) |
| Flow mirroring/capture resources are allocated by the network owner; default capture is metadata/counters; payload capture needs the configured data-access policy and a protected destination; traffic visibility neither identifies an authorized tenant, nor decrypts TLS, nor proves RDMA object-transfer coverage | [ARCH] (NVI L61) |
| A containment action reaches the network only as an `EnforcementProposal` (allowlisted action, trusted target/scope, reason/evidence, current generation, expiry) that the kernel revalidates and the selected device/network owner executes; nv-stx never applies it to the eSwitch itself | [ARCH] (NVI L130, L142) |
| Before co-locating on an embedded or OEM-managed DPU, the owner of flow rules, port configuration and device lifecycle is identified and recorded in the SEAM-26 registry; existing host-facing networking and storage connectivity is preserved | [ARCH] (MVP §19 L1394) |
| An NVIDIA integration profile is enabled only with explicit resource ownership and truthful TLS/RDMA/telemetry coverage reporting; installing an adapter neither enables its external service nor authorizes network changes | [ARCH] (MVP §23 L1740; CPD L173) |
| Target RoCE active path MTU 4096 bytes on qualified production fabric; a smaller negotiated path MTU is reported and admitted only if the profile's measured budget allows it | [PROPOSED] (qualify in M0) |
| 400 Gb/s = 50 GB/s and 800 Gb/s = 100 GB/s are raw link ceilings, never disk-to-S3 claims | [ARCH] (MVP §18 L1225) |
| Reachability of the actual worker-to-lb or worker-to-client RDMA path is checked before dispatch (SEAM-09); NET supplies plane and device facts only | [ARCH] (MVP §12 L958) |

### 3.14 KMS networking

| Rule | Tag |
|---|---|
| Dedicated BF3/BF4 KMS cards when selected features need keys; three independent members for a one-member-loss target, across three racks for a one-rack-loss quorum target where those racks exist; five members for two member losses; one card supplies one voter (`bluefield` profile; `generic-host`: §3.20) | [ARCH] (MVP §10 L663, L676) |
| Scoped KMS administration from remote console and CLI clients (MVP §3 L140) reaches nv-stx-kms only through the KMS card's management API (`agent.mgmt`, or the card's own E-01 channel) and the local `svc.supervisor` relay; cluster KMS operations dispatched by CP-023 on the cluster-authority card arrive at the KMS card's `agent.mgmt` over E-23 as `ProductDispatch(KmsAdmin)`; nv-stx-kms binds no administration listener | [ARCH] administration path exists (MVP §3 L140); route [PROPOSED] consistent with SEAM-22 §3.19 (OD-KMS-01) and SEAM-17 §3.21 |
| Every key-bearing network hop and the named PQ conformance/authentication profile is verified in qualification; native HSM PQ is a provider-specific gate only when that provider is selected | [ARCH] (MVP §23 L1682) |
| Before admitting a KMS card: exact restricted/host-isolation mode, IOMMU/DMA restrictions, management-network separation, signed boot/update policy, controlled debug/RShim/BMC access (`bluefield` profile; `generic-host` runs only the development KMS until D35.2: §3.20) | [ARCH] (MVP §10 L665) |
| `kms.client` accepts only TLS 1.3 with `X25519MLKEM768` and the admitted cipher; the negotiated group is verified before credentials or key material are sent | [ARCH] (MVP §10 L714, L722) |
| No 0-RTT for key operations; resumption requires a fresh hybrid exchange; tickets invalidated on policy/identity change | [ARCH] (MVP §10 L730) |
| No automatic retry, failover, proxy or resumption weakens the profile; every key-bearing hop, including KMS-to-HSM, has documented protection; a PQ frontend with an unqualified classical backend fails | [ARCH] (MVP §10 L730) |
| RDMA is never used for the key service; key memory is never exposed to the storage fabric | [ARCH] (MVP §10 L682) |
| Colocated development uses `kms.local` and also binds `kms.client` on an explicit loopback address for PQ interoperability tests | [ARCH] real remote PQ endpoint exercised (MVP §10 L682); loopback binding [PROPOSED] |
| lb connects to KMS only for configured ingress key purposes and an LB-only instance never acquires storage DEKs; raw storage makes no unused data-key call | [ARCH] (MVP §3 L137 diagram; §10 L708; ADMIN §9.4 L316) |

### 3.15 Management, console channel, verifier and recovery endpoints

| Rule | Tag |
|---|---|
| `agent.mgmt` serves the direct node endpoint (`authority_scope=node`); when CP-023 is available the cluster endpoint extends the same API with explicit cluster authority | [ARCH] (ADMIN §1.1 L34) |
| `agent.mgmt` serves only `authority_scope=node`; `agent.mgmt.cluster` serves only `authority_scope=cluster`; the listener that accepted the request fixes the authority, never a header or path; the cluster DNS name `mgmt.{cluster_zone}` and the optional management VIP list `agent.mgmt.cluster` addresses | [PROPOSED] (SEAM-17 §3.1 rule 1, OD-MGT-01 (a)); [ARCH] basis: administrative scope never follows an unverified route or header (MVP §15 L1045; ADMIN §2 L85) |
| [PROPOSED] Cluster management endpoint: a DNS name (`mgmt.{cluster_zone}`) listing the `agent.mgmt.cluster` addresses of nodes hosting the management authority, plus an optional management VIP; clients retry another address; no sticky sessions | OD-NET-13; resumable streams through any healthy management endpoint [ARCH] (MVP §16 L1175) |
| The card initiates the console channel; deployment behind NAT needs no inbound exposure; the default unconfigured host opens no outbound console connection | [ARCH] (ADMIN §1.3 L65, L74; DIST L115) |
| A direct HTTPS connection is an optional explicitly configured transport of the same channel contract | [ARCH] (DIST L115); carried by `agent.mgmt` with the console's mTLS identity rather than a new listener [PROPOSED] |
| System package/install routes and static release descriptors are built-in host operations on the direct node endpoint (`agent.mgmt`), available before product services are installed and after CP-023 removal | [ARCH] (PCFG L56) |
| The canonical namespace API root `N = /v1/namespaces/{namespace_id}`, including the reserved FP families (`N/vector-indexes`, `N/vector-queries`, `N/rag-queries`, `N/context-caches`, `N/datasets`, `N/dataset-preparations`, `N/resource-reservations`), is served by the existing management listeners and shared authenticated gateway; a reserved family never adds a listener | [ARCH] root and families (MKT L469); listener mapping [PROPOSED] consistent with FPC L48 |
| Enrollment uses single-use approved pairing, key-bound credential renew/revoke/remove and the authenticated outbound pull/control channel | [ARCH] (COV L144; MVP §15 L1023) |
| Enrollment authenticates the expected console TLS identity; a private enterprise CA uses provisioned trust or an explicit CA file; no insecure TLS bypass | [ARCH] (MVP §15 L1023; DIST L83) |
| Cards need console connectivity only | [ARCH] (MVP §15 L1033; DIST L117) |
| `/dev/v1` and all PDK operations ride the registered-device channel; no separate card listener | [ARCH] (ADMIN §9.5 L338; PDE L78; DIST L55) |
| TLS, console authentication, target identity, request scope, credential generation and replay protection are never disabled in any mode | [ARCH] (PDE L62; DIST L55) |
| Recovery: independently provisioned recovery identity over authenticated local transport, or explicitly configured recovery HTTPS access; never unauthenticated takeover | [ARCH] (ADMIN §9.4 L320) |
| Previously authorized SSH/OS inspection and restart remain available without depending on the dead API | [ARCH] (COV L81; ADMIN §9.5 L340) |
| BF3 SPDM evidence may be collected through BMC Redfish `ComponentIntegrity` over authenticated HTTPS with a fresh verifier challenge (32 bytes in the documented BMC flow), task/target correlation and independent signature/reference verification; the BMC transports evidence and cannot authorize itself; BF4 collection follows its own supported schema | [ARCH] (CONF L266); collector placement (agent by default) [PROPOSED] (OD-NET-19) |
| Bootstrap networking/firmware installation still requires a prepared image or supported out-of-band provisioning path; NET's activation binder only validates the resulting interfaces and never provisions them | [ARCH] (MVP §15 L1029; ADMIN §9.4 L322); binder scope [PROPOSED] |
| [PROPOSED] Outbound HTTP `CONNECT` proxies for the console channel are supported only when explicitly configured and never intercept TLS | OD-NET-15 |
| Development mode keeps artifact hashes, TLS, endpoint identity and authenticated management authority; only signature/provenance admission is bypassed, and no listener is added | [ARCH] (DIST L53; PDE L62; ADMIN §9.5 L338-L340) |

### 3.16 Extension host and plugin workers

| Rule | Tag |
|---|---|
| Tenant installation never registers routes, opens listeners or expands authority; privileged provider admission is a system action | [ARCH] (ADMIN §9.6 L350; MKT L464; FPC L48; CPD L287) |
| Ordinary workers: process/user isolation, least privilege, restricted filesystem, syscall filtering, default-deny egress | [ARCH] (MKT L186) |
| [PROPOSED] Each ordinary worker runs in its own network namespace containing only loopback; its only channel is the inherited `ext.worker.local` socketpair; connector egress is performed by the broker under an `EgressGrant` bound to the binding. The architecture also speaks of a connector's "approved egress" (MKT L174), so whether connectors instead get direct filtered egress is OD-NET-20 | mechanism for MKT L186 |
| CPU, memory, syscall, filesystem, egress and broker-operation limits apply to workers regardless of Rust's language safety | [ARCH] (MKT L117) |
| No per-plugin HTTP server and no per-namespace deployment; interactive cache/retrieval services use typed non-S3 operations through the shared authenticated gateway, never independent privileged web servers or artificial PUT/GET callbacks | [ARCH] (COV L141; FPC L15, L48) |
| A remote or external worker may be bound to a synchronous hook only if its network path meets the hook's deadline, availability and security contract; the remote transport is the admitted authenticated one (`ext.worker.remote`) | [ARCH] (MKT L220, L184); listener mapping [PROPOSED] |
| Local workers use authenticated Unix sockets or another qualified IPC; remote workers use the admitted authenticated transport | [ARCH] (MKT L184) |
| gRPC is only an optional bounded control adapter and carries no RDMA payloads | [ARCH] (MKT L388) |
| Ordinary bucket plugins get no metadata-service access or unfiltered egress | [ARCH] (MKT L675) |
| Inbound and outbound plugin transfers satisfy the namespace's actual fabric, encryption and confidential-path policy | [ARCH] (MKT L616) |
| The stateless 1+N lb group is preserved: plugin correlation and durable jobs do not require sticky sessions | [ARCH] (MKT L618; FUTURE-AI-DATA-CENTER-PLAN §3 L50) |
| Bucket controls cannot edit network destinations unless a typed constrained capability is admitted; schema `$ref`s never fetch URLs at runtime | [ARCH] (PCFG L109, L111) |

### 3.17 Firewall expectations

[ARCH] nv-stx makes no automatic firewall changes (MVP §3 L185). [PROPOSED] The management host generates a
machine-readable expectations document per node and role (`GET` node `/network-config/firewall-expectations`,
schema `schemas/config/firewall-expectations.v1.schema.json`) from the effective listener inventory and egress
grants; `nv-stxctl node network check` (a `node` verb requested from SEAM-17 §3.24.2) compares it with observed
sockets and reports gaps. The operator applies it.

| Direction | Plane | Port/proto | From / to | Role |
|---|---|---|---|---|
| in | Frontend | `lb.s3` 443/tcp | Client networks (direct endpoints) | lb |
| in | Frontend | `lb.s3.proxied` 8443/tcp | Approved HAProxy frontend addresses only | lb |
| in | Management | `lb.readiness` 7444/tcp | Approved HAProxy frontend addresses only | lb |
| in | Management | `lb.telemetry.wt` 7446/udp | Console/browser networks | lb with CP-020 |
| in | Control | `lb.telemetry.ingest` 7447/udp | Same-rack nv-stx nodes | lb with CP-020 |
| in | Control | `storage.rpc` 7450/tcp, `storage.xfer.compat` 7451/tcp | nv-stx lb/storage nodes | storage |
| in | Control | TiKV/PD pinned ports | nv-stx storage/metadata nodes | storage |
| in | Fabric, ClientRdma | RDMA (RoCEv2 UDP 4791 on Ethernet, or IB) | Fabric peers; GPU client networks for ClientRdma | storage, lb |
| in | Control | `kms.client` 7460/tcp | nv-stx service nodes | kms |
| in | KmsPeer | `kms.peer` 7461/tcp | KMS members only | kms |
| in | Management | `agent.mgmt` 7443/tcp | Operator/admin networks; console only if direct transport is configured (E-24); management-authority nodes (E-21, and E-23 on KMS cards) | all |
| in | Management | `agent.mgmt.cluster` 7445/tcp | Operator/admin networks; enrolled nv-stx nodes (E-20) | nodes with CP-023 selected to host the cluster management authority (SEAM-17 OD-MGT-19 (a)) |
| in | Control | `cp020.telemetry.checkpoint` 7448/tcp | Nodes with CP-020 collectors | nodes with the CP-020 baseline role |
| in | Control | `tel.baseline.view` 7449/tcp | Management-authority nodes | nodes with the CP-020 baseline role |
| in | Management | `verifier.api` 7470/tcp | Enrolled nodes (agent, lb, storage) and KMS members (E-02, E-19) | verifier host |
| out | Management | 443/tcp to the console | Console address | all enrolled |
| out | External | per grant | Destinations | per grant |
| both | all IP planes | ICMP fragmentation-needed / ICMPv6 packet-too-big | path MTU discovery | all |

RoCEv2 using UDP port 4791 is a protocol constant; whether the firewall can see RDMA traffic depends on the
fabric and is qualified with the network owner in M0 [PROPOSED].

### 3.18 Development card mapping (fsp01 BlueField-3)

Facts from the read-only probe of 31 October 2026 (brief §6); bindings are [PROPOSED] for DEV-0.

| Plane | fsp01 BF3 B3220 binding | Peer | Notes |
|---|---|---|---|
| Management | (Superseded 9-10 Nov 2026, see the note below the table.) `oob_net0` 10.9.1.2/16: `agent.mgmt` 10.9.1.2:7443, `agent.mgmt.cluster` 10.9.1.2:7445 (single-node cluster authority once CP-023 is installed), `lb.readiness`, `lb.telemetry.wt` | Lab OOB network | Whether fsp01 and the workstation reach 10.9.0.0/16 is unverified; OD-NET-14 |
| Platform (never bound) | `tmfifo_net0` 192.168.100.2/30 | fsp01 RShim | OS SSH (`ssh bf3`) may use it for bootstrap and recovery; nv-stx never binds it |
| Frontend | SF `enp3s0f0s0` 192.168.98.2: `lb.s3` 192.168.98.2:443, `lb.s3.proxied` :8443 | fsp01 `enp1s0f0np0` 192.168.98.1: S3 clients, optional HAProxy for functional tests (fsp01 is a shared development host: a test HAProxy binds only 192.168.98.1 and is installed only with the operator's go) [PROPOSED] | The same link carries the NVMe-oF/RDMA export of `/mnt/kingston1tb` (`traddr=192.168.98.1`): S3 and storage traffic contend; label every measurement |
| Control | Local only: `AF_UNIX` sockets; TiKV/PD and `kms.client` on explicit `127.0.0.1` | same card | One failure domain; no remote control-plane qualification |
| Fabric | No remote peer; `p0`/`p1` 200GbE ports cabled to each other with 100G optics (no switch) | same card | May host a labelled single-card RDMA functional path; never evidence of remote RDMA or independent domains (MVP §3 L223) |
| ClientRdma | Not available (no GPU client) | — | Prior lab ran `libcuobjserver` 2.0 on the card with a GPU-less verbs client; reproducing it is a DEV-3/DEV-4 functional check only |
| KMS | `kms.local` socket plus loopback `kms.client` | same card | Colocated development profile (MVP §10 L674) |
| RDMA devices | `mlx5_0`..`mlx5_3` | | Map devices to `p0`/`p1`/SF by read-only inspection in DEV-0; do not assume |

[PROPOSED] Network move, 9-10 November 2026 (card-profile finding; point-in-time, re-read the card before relying on
it): `oob_net0` is now 192.168.20.55/24, not 10.9.1.2 (read with `ip -br -4 addr` on the card, 9 November 2026 21:5xZ;
`tests/benchmarks/m0/APPROVAL-REGISTER.md`, the failed `a1-mtcp` row). The live card management bind is
192.168.98.2:7443 on the direct host-to-card SF link `enp3s0f0s0`, which also carries the NVMe-oF data disk. This is
OD-NET-14's declared Management+Frontend collapse on the SF link (the closed rule's second branch), a
development-profile choice under §3.2's single-node rule, shown in profile status and the CLI. No contract changes.
SEAM-19 §3.10's `node.toml` example is a generic node (`bf-instance-017`) and keeps 10.9.1.2 on `oob_net0`; its
values are pinned by `ct_dep_33_node_bootstrap` and `ct_dep_33_layering`.

Platform-owned software already on the card (OVS bridges, dnsmasq, NetworkManager and systemd-networkd, kubelet
with the DOCA telemetry pod, DMS, XLIO/VMA daemons) stays untouched: nv-stx edits no OVS bridge, DNS, connection
profile or route [ARCH] (MVP §3 L189, L212), and a pre-existing OEM service such as DTS stays part of the declared
platform baseline and is never disabled to fit nv-stx [ARCH] (MVP §3 L214). The activation binder checks its default
ports against sockets those services already hold and fails explicitly on conflict [PROPOSED].

Qualification limits of this card for NET (brief §6) [ARCH unless tagged]: one card gives no independent failure
domain, no remote RDMA and no multi-member HA evidence (MVP §3 L223; §20 L1536); there is no BF4. The data disk at
`/mnt/kingston1tb` is the fsp01 host's NVMe exported over NVMe-oF/RDMA on the same SF link that carries the
development S3 front end, so it does not meet "a BlueField must actually own or access the disks without a host
storage service" (MVP §1 L48) or M1's "no host storage process" exit evidence (MVP §21 L1571). Every NET
measurement on fsp01 is labelled development-only and shared-link [PROPOSED].

Card clock: the card clock is more than a year behind after reboot. TLS certificate validity checks then fail
(`notBefore` in the future), for the card's listeners as served to clients and for the card's validation of the
console. [PROPOSED] Listeners report `ClockUntrusted` and stay not ready; the development runbook sets the time
from the host before enabling; NET never sets the clock (clock ownership is SEAM-06/SEAM-26).

Thermal: pre-authentication flood and drain tests carry a `card-guard` heartbeat timeout and pull back only on a
throttle signal, with temperatures recorded (operator decision, 1 November 2026 (D25)).

Example `schemas/config/fixtures/devcard-fsp01.v1.toml` [PROPOSED]:

```toml
schema = 1
node = "fsp01-bf3"
profile = "single-node-development"

[[plane]]
plane = "management"
interface = "enp3s0f0s0"            # since the 9-10 Nov 2026 network move (OD-NET-14's declared collapse)
addresses = ["192.168.98.2"]

[[plane]]
plane = "frontend"
interface = "enp3s0f0s0"
addresses = ["192.168.98.2"]

[[collapse]]                         # PlaneCollapse: declared development-profile choice, shown in status and CLI
planes = ["management", "frontend"]
interface = "enp3s0f0s0"
reason = "fsp01: management on the direct host-to-card SF link (shared with the NVMe-oF data disk); oob_net0 no longer reaches the host"
shared_with = ["nvme-of-rdma host export /mnt/kingston1tb"]

[[plane]]
plane = "local"
loopback = ["127.0.0.1"]

[platform_interfaces]          # never bound by nv-stx
names = ["tmfifo_net0"]

[[listener_override]]          # second lb instance for multipart-across-members tests
listener = "lb.s3"
instance = 1
port = 1443
[[listener_override]]
listener = "lb.readiness"
instance = 1
port = 7454

[endpoint.dev]
alias = "dev.test.s3.nvstx.lab"     # resolved through /etc/hosts on fsp01; card DNS untouched
styles = ["path", "virtual"]
exposure = { dev_direct = "192.168.98.2:443" }
```

### 3.19 Crate layout and public API (`crates/nv-stx-net`)

```text
crates/nv-stx-net/
  Cargo.toml        [package.metadata.nv-stx] seams-owned = ["SEAM-12"]
                    seams-consumed = ["SEAM-02", "SEAM-11", "SEAM-13", "SEAM-18", "SEAM-19", "SEAM-20", "SEAM-21", "SEAM-26"]
  src/generated/registry.rs  produced by `cargo xtask codegen` from the three TOML registries (net-listeners.v1.toml,
                    net-egress.v1.toml, net-tls-policy.v1.toml) and checked by `codegen --check` (SEAM-01 §3.17); no build.rs
  src/lib.rs        pub const SEAM_VERSION: &str = "0.1";
  src/plane.rs      NetworkPlane, NodeNetworkConfig, PlaneBinding, PlaneCollapse, validation (pure)
  src/registry.rs   ListenerId, ListenerRef, ListenerSpec, ServiceKind, ProviderUnit, EnableCondition; re-exports the generated LISTENERS (pure)
  src/bind.rs       Binder, BoundListener (netlink address check; the only listen() path)
  src/bind/unix.rs  (0.8) the unix half, cfg(target_os = "linux"): bind_unix, UnixListenerHandle (accept -> (UnixStream, PeerCred)),
                    group_gid (pure /etc/group parser) and read_group_gid; rustix `net` + `fs`, no unsafe (§3.4 u1-u8)
  src/tls.rs        TlsPolicyId, ServerIdentity, CertResolver, NodeCertSource, server_config (rustls config builders;
                    tls.mgmt and tls.s3 since 0.5), per-configuration ticket rotator, TlsConfigError
  src/tls/bed_file.rs  BedFileResolver, BedFileError (feature `bed-file-identity` only, unix; INV-NET-37)
  src/proc_ids.rs   (0.6) SEAM-13's one process-uid reader: ProcessIds, ProcIdsError, OwnerRefusal; parse (crate-private)
                    and owner_rule pure; current() reads /proc/self/status and /proc/sys/kernel/overflowuid (no feature)
  src/preauth.rs    PreAuthGate, PreAuthLimits, ListenerAcceptPolicy, SourceKey (plain gate-side types; no nv-stx-admission edge, SEAM-01 OD-WS-19 (a))
  src/egress.rs     EgressGrant, EgressPolicy, connect()
  src/endpoint.rs   EndpointRecord, AliasName, EndpointAliasBinding (field list SEAM-07 §3.5), coverage check, generation rules, project() -> Vec<EndpointAliasBinding>, DNS plan (pure)
  src/ingress.rs    IngressGroupNet, MemberNet, member state machine (pure)
  src/haproxy.rs    FrontendModel, render(), lint() (pure)
  src/readiness.rs  ReadinessReport, ReasonCode, Evaluator (pure) + HTTP handler adaptor
  src/requirements.rs NetworkRequirementsDeclaration
  src/firewall.rs   expectations generator (pure)
  src/devmap.rs     named development-card fixtures (test and tooling only)
```

[PROPOSED] Pure modules have no I/O and no async runtime dependency; `bind`, `preauth` (accept loop hooks) and
`egress::connect` use the workspace async runtime chosen in SEAM-01. There is no `nv-stx-net` → `nv-stx-admission`
edge (SEAM-01 OD-WS-19 (a); it is in SEAM-01 §3.3's "edges deliberately not listed"): `preauth.rs` declares its own
plain types (§3.7), the service binaries map SEAM-21's budget values into them, and one shared golden fixture keeps the
two `SourceKey` encodings equal; the fallback is SEAM-01 OD-WS-19 (b) with SEAM-21 OD-ADM-12 (b). `ResourceOwnerRef`
comes from `nv-stx-types` (SEAM-01 OD-WS-20 (b)), so there is no `nv-stx-net` → `nv-stx-platform` edge either.
`nv-stx-net` does not depend on `nv-stx-identity`; SEAM-13 implements a certificate resolver trait keyed by `(ListenerId, EndpointId)` that
`tls.rs` consumes. Enforcement points carry `// SEAM-12 INV-NET-NN: <reason>` comments.

[PROPOSED] (0.6) `nv-stx-net` hosts `proc_ids`, SEAM-13's one reader of this process's uids for every first-party
"owned by this process" check (SEAM-13 §3.5 item 1, INV-ID-58). It lives here only for layering: nv-stx-identity →
nv-stx-net is an allowed same-layer edge, and the reverse would close a cycle. The rule and its text are SEAM-13's,
so this seam does not restate them, and a change to the reader or `owner_rule` is a SEAM-13 change under its skill.
The module is the crate's one reader of the process's uids (`/proc/self/status` and
`/proc/sys/kernel/overflowuid`); it is not the crate's only file I/O, since `tls::bed_file` reads its chain and key
files. `ProcessIds`, `parse` and `owner_rule` are pure, and `current()` reads the two `/proc` files. The bed-file resolver's key-owner check (§3.6) uses it and maps every
refusal onto `KeyOwner` or `KeyOwnerUnknown`. SEAM-01 CT-WS-64 (`check-layers`) allows the raw `/proc` and `Uid:`
literals only in `src/proc_ids.rs`.

[PROPOSED] (0.8; nv-stx's rulings P3/Q-B and Q2, 5 November 2026) `crates/nv-stx-peer-seal` is this seam's second
crate: L0, `#![no_std]`, `#![forbid(unsafe_code)]`, no dependencies, `seams-owned = []` and `seams-consumed =
["SEAM-12"]` like `nv-stx-mint-seal` (so no second `SEAM_VERSION`). It holds one type, the sealed peer credential
SEAM-14's `ClaimProof::LocalRoot` is built from (SEAM-14 §3.19 S4-1, CT-AUZ-69), and the seal its constructor takes:

```rust
// crates/nv-stx-peer-seal/src/lib.rs (0.8); re-exported as nv_stx_net::bind::PeerCred
#[derive(Debug, PartialEq, Eq)]                  // no Default, no Clone/Copy: one credential per accepted connection
pub struct PeerCred { uid: u32, gid: u32, pid: i32 }   // private fields; pid is the kernel's pid_t
#[non_exhaustive]
pub struct NetSeal(());                          // private field, no Default; never re-exported by nv-stx-net
impl NetSeal { pub const fn new() -> NetSeal; }
impl PeerCred {
    pub const fn from_socket_peer(seal: NetSeal, uid: u32, gid: u32, pid: i32) -> PeerCred;   // nv-stx-net's accept only
    pub const fn uid(&self) -> u32; pub const fn gid(&self) -> u32; pub const fn pid(&self) -> i32;
    pub const fn is_root(&self) -> bool;
}
```

Three fences make `from_socket_peer` nv-stx-net's alone (INV-NET-39). The constructor takes a `NetSeal`, which
nv-stx-net never re-exports, returns or stores, so a package without a dependency on this crate cannot name it: rustc
refuses the path whatever the call site looks like, a macro pasting `$a::$b` included. SEAM-01's
`dependency-policy.toml` `[first-party.confined]` lets only nv-stx-net depend on the crate; a later consumer the row
adds for the `PeerCred` type (S4c-2b's nv-stx-auth, which may not depend on nv-stx-net) can name the crate but not
the seal: `check-layers` refuses the name `NetSeal` outside nv-stx-net and nv-stx-peer-seal (any call needs the
name; no identifier-pasting crate is in the graph), and refuses the constructor by every textual route (SEAM-01
`NET_ONLY_CONSTRUCTORS`, CT-WS-72). The seal has two locks, a private field and `#[non_exhaustive]`; either alone
stops a literal, so a falsifying mutant removes both. Neither stops the public `NetSeal::new()`: what seals it is
that only a package with an edge can name the crate, which rustc enforces while nv-stx-net is the only dependent and
CT-WS-72's name rule enforces after the confinement row grows. Limits: `unsafe` code could forge a seal (`transmute`,
`zeroed`), which SEAM-01's unsafe allowlist confines; and the call-site scan alone misses a macro that pastes both
the type and the function (`$a::$b(..)`), the gap the seal and its name rule close. Inside nv-stx-net the gate draws
no line: CT-WS-72 exempts the whole crate, so "only `bind/unix.rs`'s accept builds a `PeerCred`" is held by review,
not by `check-layers`. [PROPOSED] (0.8) Limit, until the hypothesis below is tested: a `bind_unix` caller shares the
host pid namespace. rustix 1.1.5's `socket_peercred` reads the kernel's `ucred` into a `Pid(NonZeroI32)`, and the
kernel reports pid 0 for a peer outside the receiver's pid namespace, so in a receiver in a child pid namespace that
read would be undefined behaviour (a hypothesis, not reproduced; the call site's `// HYPOTHESIS` note; nothing
security-relevant reads `pid`). This applies to every caller,
not only the agent. SEAM-19's deployment rule (no `PrivatePIDs=` on a binder's unit) is owed by its owner. `PeerCred` is neither `Clone` nor `Copy` (nv-stx7's #670 review MED-2): S4-1's `node-root` proof is the
`SO_PEERCRED` check of this request's peer, so a credential is never duplicated. Not duplicating it does not yet tie it
to its connection: `accept` returns a `(UnixStream, PeerCred)` pair the caller can split, and `listener()` hands out a
listener whose own accepts carry no credential. Binding each proof to the live connection it was read from (a type
that owns the stream and its credential, the proof taken only through it) is a condition on S4c-2b, which adds the
proof (`from_peer`); nothing in 0.8 builds a proof. The type is unrelated to
`nv_stx_transport::local_ipc::peer::PeerCred`, whose public fields make it unfit as proof. The test constructor `PeerCred::for_test` behind `[mint.dev-only]` arrives
with its first grantee (WP-D0-05 S4c-2b, nv-stx-auth), not here.

```rust
// crates/nv-stx-net/src/tls.rs (0.5)
pub trait CertResolver: Send + Sync + Debug {
    /// Implemented by SEAM-13 (the bed: tls::bed_file::BedFileResolver). Returns None for an unknown SNI: the
    /// handshake then fails (no default certificate). Interim key: the SNI text, which rustls has lowercased; the
    /// target key is (ListenerId, AliasName) -> (EndpointId, CertifiedKey), with registry.rs and endpoint.rs.
    fn resolve(&self, sni: &str) -> Option<Arc<rustls::sign::CertifiedKey>>;
}
pub trait NodeCertSource: Send + Sync + Debug {    // a node-identity listener's one certificate (tls.mgmt)
    fn current(&self) -> Option<Arc<rustls::sign::CertifiedKey>>;
}
pub enum ServerIdentity { Endpoints(Arc<dyn CertResolver>), Node(Arc<dyn NodeCertSource>) }
pub fn server_config(policy: TlsPolicyId, identity: ServerIdentity)
    -> Result<rustls::ServerConfig, TlsConfigError>;   // max_early_data_size = 0 always (INV-NET-06)
// TlsConfigError: PolicyNotImplemented(policy) | IdentityMismatch(policy) | Tls(rustls::Error); build-time refusals,
// no NET_* code. Tickets are scoped by configuration (one tls.s3 config per endpoint certificate generation), so the
// former `TicketScope` argument is gone.
```

### 3.20 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). SEAM-19 §3.28 defines the profiles, the host classes and when "a BlueField exists";
this subsection does not redefine them. It lists each BlueField-only statement of this seam and how it reads in each
profile. Every statement not listed applies to both profiles unchanged, and nothing here relaxes a `bluefield` rule.

- [ARCH] (MVP §24 L1773) TCP control is unchanged. On a `generic-host` node the `Control` plane, its listeners, mTLS
  and the TLS policies are exactly as in §3.1-§3.7. Remote internal bulk uses the TCP/mTLS relay, and clients use
  HTTPS.
- [ARCH] (MVP §24 L1773, L1775) A `generic-host` node has no `Fabric` and no `ClientRdma` plane. Their listeners
  (`lb.fabric` 0x0016, `storage.fabric` 0x0024, `storage.client-rdma` 0x0025) are absent, and they are never rebound on
  another plane or address (INV-NET-01; §3.4 bind step 2, the absent-plane rule). Configuring either plane on a
  generic node is refused [PROPOSED, D35 item 2].
- [ARCH] (MVP §24 L1776) Until the operator decides D35.2, `generic-host` is for development and test only, with the
  development KMS only. The dedicated KMS card rules and their admission checks (debug, RShim and BMC access) stay
  `bluefield`. A generic host runs only the colocated development KMS (SEAM-22 §3.25), so `kms.peer` and the `KmsPeer`
  plane are absent there, and `kms.local` follows INV-NET-21's colocated development rule.
- [ARCH] (MVP §24 L1780) A `generic-host` node is not deployable, and records no generic-host evidence, until the
  rules SEAM-19 §3.28 tags "D35 item 2" are implemented.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §2 network-owner row: "NVIDIA platform software and the admitted network owner (DPF/OVS/DMS/NVUE, BMC, RShim)" | Unchanged | The network owner is the host firewall, or the cloud security groups and VPC configuration, applied by the operator. There is no RShim or DPF. nv-stx still never changes them itself (INV-NET-02) [PROPOSED] |
| §3.2 rows: "declared to the admitted network owner, which applies it through its own supported NVUE/OVS/DPF interface"; "integrates with an existing DPF, network or fleet owner" | Unchanged | Any change nv-stx needs is declared to the operator, who applies it to the host firewall or security groups; nv-stx never changes them itself, at any time [PROPOSED] |
| §3.1 `Management` plane: "OOB/management port" | Unchanged | A management subnet, or a VPC management subnet on EC2. Every `Management` rule (no `Fabric`/`ClientRdma` on it, mTLS, pre-auth classes) is unchanged [PROPOSED] |
| §3.1 `Fabric` (0x04) and `ClientRdma` (0x05) planes; §3.13 storage fabric and client RDMA | Unchanged | Absent, with their listeners (above) [ARCH] (MVP §24 L1775) |
| §3.1 `Platform` plane (0x0F): BMC/Redfish, RShim/tmfifo, PCIe/NVMe-oF host links, OVS/DPF control | Unchanged | Empty: there is no RShim, tmfifo or DPF, and the node is not a DPU with host links. INV-NET-23 still holds [PROPOSED] |
| §3.1 `KmsPeer` (0x06): KMS cards only | Unchanged | Absent until D35.2 (above) |
| §2 rows: storage is "host of TiKV/PD and CP-019 on its card"; `nv-stx-frontend` is "HAProxy on a qualified BlueField"; §3.3 `pd.client`: "shared PD quorum on approved BlueFields" | Unchanged | Reads "on its node": TiKV/PD, CP-019 and a managed HAProxy run on generic-host nodes (SEAM-03 §3.26; SEAM-19 §3.28.1) |
| §3.12: "Each admitted lb BlueField hosts a scoped shared fast publisher" | Unchanged | Reads "each admitted lb node" [PROPOSED] |
| §3.13 `NetworkRequirementsDeclaration`: uplinks, VF/SF attachments, queues, steering capacity, MTU and RDMA capabilities to the NVUE/OVS/DPF owner | Unchanged | No RDMA, VF/SF or steering requirement exists. MTU is still checked and never set. The §3.17 firewall expectations document is what the operator applies to the host firewall or security groups [PROPOSED, D35 item 2] |
| §3.14 dedicated BF3/BF4 KMS cards; "Before admitting a KMS card: ... controlled debug/RShim/BMC access" (MVP §10 L663, L665) | Unchanged | Not applicable until D35.2: development KMS only (above) [ARCH] (MVP §24 L1776) |
| §3.15 BF3 SPDM evidence through BMC Redfish `ComponentIntegrity`; egress E-15 (device-evidence collector) and E-16 (NVIDIA adapters) | Unchanged | Absent: until D35.2 a generic host is admitted only for development (SEAM-19 §3.28.1), and no NVIDIA adapter exists on it (MVP §24 L1775) |
| INV-NET-24 and CT-NET-35: no hidden TCP route for fabric traffic | Unchanged | Holds: with no fabric, remote internal bulk uses only `storage.xfer.compat` under SEAM-09's `generic` transport profile, explicitly configured, never a hidden route. How degradation is reported there is SEAM-09's [PROPOSED, D35 item 2] |
| §3.17 firewall expectations: the `Fabric, ClientRdma` RDMA row | Unchanged | No such row; the other rows apply, and the operator applies them to the host firewall or security groups |
| CT-NET-04: "`ovs-vsctl show` identical before and after activation" | Unchanged | The `ip addr/route` and nftables checks apply. On EC2 the security groups are also unchanged. A host without OVS records the OVS check as not applicable [PROPOSED] |
| §3.18 fsp01 mapping | Unchanged (card fact) | Not applicable. A generic host's planes come from its own `NodeNetworkConfig` |
| §9 stage rows and the real-card and multi-card levels of §10 | Unchanged; BlueField `NOT_AVAILABLE` rows stay open (D35.5) | A generic-host run is recorded at level `generic-host` or `multi-host` and never ticks a real-card or multi-card row [ARCH] (MVP §24 L1777, L1779; SEAM-19 §3.28.5) |

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-NET-01 | No nv-stx listener binds a wildcard or unspecified address; every bind names an explicit configured interface address or a local socket | [ARCH] (MVP §3 L185; ADMIN §1.2 L50) | CT-NET-01 |
| INV-NET-02 | nv-stx never itself changes NIC/eSwitch/OVS forwarding, routing, offloads, MTU, firewall rules or host connectivity; any needed change is declared to the admitted network owner, which applies it | [ARCH] for install/enable/empty-core startup (MVP §3 L185, L189; ADMIN §1.2 L50) and for owner-applied changes (NVI L49; MVP §3 L212); all-times scope [PROPOSED] | CT-NET-04, CT-NET-34 |
| INV-NET-03 | A dormant preinstallation has no process, listener, background job or network traffic | [ARCH] (MVP §3 L185; MKT L31, L771; CPD L39; COV L56) | CT-NET-03 |
| INV-NET-04 | The default unenrolled enabled-empty host produces zero unsolicited external traffic; its egress grant set is empty | [ARCH] (MVP §3 L189, L200; ADMIN §1.2 L54, §1.3 L74) | CT-NET-04 |
| INV-NET-05 | Every listening socket opened by any nv-stx service is a row of the listener registry and is opened through `Binder`; the one exception, the systemd-created `ext.provider.local` and `ext.provider.mgmt.local` sockets, come from socket units whose path, group and mode are rendered from their registry rows | [PROPOSED] | CT-NET-05, CT-NET-32 |
| INV-NET-06 | TLS 0-RTT/early data is never accepted on any nv-stx TLS or QUIC listener, S3, management, control, worker or KMS | [ARCH] (MVP §12 L868; §10 L730; MKT L432; CPD L161) | CT-NET-13 |
| INV-NET-07 | HAProxy never terminates customer TLS or holds customer TLS keys, plaintext, TiKV credentials or object placement; rendered configuration is `mode tcp` with explicit `balance roundrobin` and every non-removed member an active non-backup server | [ARCH] (MVP §3 L155; §12 L828, L870) | CT-NET-07, CT-NET-08 |
| INV-NET-08 | No sticky-session affinity at either tier: no cookies, source hashing, stick tables or multipart-owner affinity | [ARCH] (MVP §12 L830; §15 L1077; §22 L1633) | CT-NET-07, CT-NET-23 |
| INV-NET-09 | PROXY metadata is accepted only on the explicitly configured PROXY listener from approved frontend addresses and is never namespace or authentication authority | [ARCH] (MVP §12 L828) | CT-NET-12 |
| INV-NET-10 | Readiness reported to HAProxy covers namespace/TLS configuration, service generation, authority/dependencies and transport capacity, never only TCP accept, and fails closed on invalid authority | [ARCH] (MVP §12 L858) | CT-NET-09, CT-NET-11 |
| INV-NET-11 | A node without S3 capability or assignment is never ready to HAProxy while its management readiness may be true | [ARCH] (MVP §20 L1420; ADMIN §1.1 L42) | CT-NET-09 |
| INV-NET-12 | Drain marks the member draining in desired state and readiness before closing connections, bounds the drain, fences DMA and releases TLS/NIC references before destroying identity, and never relies on a frontend setting to empty connections | [ARCH] (MVP §12 L860) | CT-NET-10 |
| INV-NET-13 | Frontend membership is persisted desired state, reconciled into every frontend after restart; runtime-only changes are never desired state | [ARCH] (MVP §12 L856) | CT-NET-24, CT-NET-31 |
| INV-NET-14 | A member enters rotation only after metadata/control and required RDMA reachability validation, with bounded slow start | [ARCH] (MVP §12 L856) | CT-NET-33 |
| INV-NET-15 | An endpoint becomes `Active` only after namespace, policy, credentials and scoped service assignments exist and the certificate covers every alias (and `*.alias` for virtual-hosted) | [ARCH] (MVP §6 L448, L464) | CT-NET-15, CT-NET-16 |
| INV-NET-16 | Retired endpoint generations are tombstoned forever and never recycled | [ARCH] (MVP §6 L464; ADMIN §9.2 L282) | CT-NET-16 |
| INV-NET-17 | On shared listeners, certificates, session tickets and caches are bound to endpoint/namespace; cross-namespace resumption and coalescing are not enabled | [ARCH] (MVP §12 L866) | CT-NET-14 |
| INV-NET-18 | Every reachable nv-stx listener, including private management interfaces, enforces bounded connection and handshake budgets with aggregate and per-source limits | [ARCH] for S3 ingress (MVP §7 L504) and private management interfaces (MVP §3 L185; §15 L1023); extension to service-mTLS, KMS and telemetry listeners [PROPOSED] | CT-NET-17, CT-NET-18 |
| INV-NET-19 | Plugin workers and tenant installations never open listeners or register routes; ordinary workers have default-deny egress | [ARCH] (ADMIN §9.6 L350; MKT L186, L464; FPC L48) | CT-NET-19, CT-NET-20 |
| INV-NET-20 | No public debugger port, nv-stx debug relay or additional listener exists for development or `/dev/v1` | [ARCH] (ADMIN §9.5 L338-L342; PDE L74, L117; DIST L55, L61) | CT-NET-21 |
| INV-NET-21 | `nv-stx-kms` has no Fabric or ClientRdma binding; its TCP listeners (`kms.client`, `kms.peer`) accept only the admitted hybrid TLS 1.3 profile; `kms.local` exists only in the colocated development profile | [ARCH] (MVP §10 L682, L714, L730) | CT-NET-28, CT-NET-29 |
| INV-NET-22 | Fast telemetry is never a raw unauthenticated UDP feed and is never carried by the TCP HAProxy frontend | [ARCH] (MVP §16 L1189, L1193) | CT-NET-26, CT-NET-27 |
| INV-NET-23 | Fabric/ClientRdma payloads never use BMC or switch-management ports; no nv-stx listener binds a Platform interface (RShim/tmfifo, BMC) | [ARCH] (MVP §19 L1386); Platform rule [PROPOSED] (NVI L85) | CT-NET-06 |
| INV-NET-24 | NET provides no hidden TCP route for fabric traffic; an unavailable fabric is rejected or uses an explicitly configured compatibility listener with visible degradation | [ARCH] (MVP §4 L296; §12 L958) | CT-NET-35 |
| INV-NET-25 | A raw IP, guessed route hint or untrusted forwarded header never selects a namespace; unknown or missing SNI gets no default certificate or namespace | [ARCH] (MVP §12 L874); SNI rule [PROPOSED] | CT-NET-30 |
| INV-NET-26 | A baseline nv-stx-lb never terminates a confidential endpoint, and endpoint exposure never routes a confidential request to a baseline TLS terminator | [ARCH] (CONF L50, L56) | CT-NET-36 |
| INV-NET-27 | Readiness responses and frontend-facing data contain only opaque pool/member references and minimal health/capacity | [ARCH] (MVP §16 L1101; COV L69) | CT-NET-07, CT-NET-09 |
| INV-NET-28 | Outbound connections happen only under an explicit egress grant; destinations and redirects are checked | [ARCH] (ADMIN §9.2 L285; CPD L97; MKT L673) | CT-NET-19 |
| INV-NET-29 | The card-to-console channel is initiated by the card; no inbound deployment port is required on the card | [ARCH] (ADMIN §1.3 L65; DIST L115) | CT-NET-22 |
| INV-NET-30 | Production S3 endpoints never rely on DNS round robin alone for health-based removal; production ingress has at least two independent instances; `f` failures need `f+1` domains | [ARCH] (MVP §12 L864) | CT-NET-23, CT-NET-25 |
| INV-NET-31 | Any rack-specific frontend keeps a qualified route to eligible members in other racks | [ARCH] (MVP §12 L842) | CT-NET-25 |
| INV-NET-32 | TLS validity is never evaluated against an untrusted clock; listeners report `ClockUntrusted` and stay not ready | [PROPOSED] (dev-card clock fact; LK owns time) | CT-NET-37 |
| INV-NET-33 | TLS, authentication and namespace authority on every listener are enforced identically whatever encryption, compression or deduplication a namespace or bucket selects, including `none` | [ARCH] (MVP §23 L1704; MKT L760; CPD L55; CONF L19) | CT-NET-39 |
| INV-NET-34 | The ingress member that terminated TLS delegates directly to the chosen execution worker; no mandatory second load-balancer hop exists, and no member issues a redirect to a member or worker address | [ARCH] (MVP §12 L844, L930) | CT-NET-38 |
| INV-NET-35 | The 30 Hz path is producer → rack-local publisher → console over complete, disjoint producer assignments, with no cluster-wide fast relay; fast-channel loss leaves the reliable 1 Hz channel and S3 available | [ARCH] (MVP §16 L1141, L1143, L1193; §18 L1314-L1315) | CT-NET-26, CT-NET-41 |
| INV-NET-36 | Only uid 0 on the card reaches the `RouteClass::LocalOnly` routes, and only over the two local sockets as SEAM-17 §3.10.4 places them: `POST /local/v1/development/enable` and `/disable` only on `agent.admin.local`; node claim, claim-info, development status, audit external evidence and recovery policy only on `agent.mgmt.local` for a uid-0 peer mapped to `node-root`; no TCP listener, console channel, `/dev/v1` call or MCP tool reaches them; nv-stx-lb, nv-stx-storage and nv-stx-kms bind no management or administration listener of their own | [ARCH] local-only development mode change (ADMIN §9.5 L332); route placement (SEAM-17 §3.1, §3.10.4, OD-MGT-13; SEAM-19 OD-DEP-13) and listener rule [PROPOSED] (SEAM-17 OD-MGT-14, SEAM-22) | CT-NET-32, CT-NET-45 |
| INV-NET-37 | A file-backed endpoint certificate resolver (`tls::bed_file`) exists only in a build with the `bed-file-identity` feature, which no package's `default` or `generic` feature set reaches and no normal or build dependency enables; it loads only a private regular key file of its own uid whose key is provably the leaf's, keeps the key only in memory, and never prints it (`Debug` shows the names only) | [PROPOSED] (XO ruling of 3 November 2026: a file-backed `CertResolver` for the bed and development profile only; SEAM-19 §3.10, no development posture as a configuration key) | CT-NET-46 |
| INV-NET-38 | The `tls.mgmt` server serves its node identity with or without SNI, requires ALPN `h2` or `http/1.1` (a ClientHello without either gets no certificate), fails the handshake when the identity source has no certificate, and never resumes (no tickets, no session cache) | [PROPOSED] (SEAM-12 owner rulings, 3 November 2026) | CT-NET-47 |
| INV-NET-39 | (0.8) A local connection's peer credential reaches a consumer only as the sealed `nv_stx_peer_seal::PeerCred`, built by nv-stx-net's unix accept from the kernel's `SO_PEERCRED` answer for that connection; no other package can call `PeerCred::from_socket_peer` (it takes a `NetSeal` only nv-stx-net can name) or depends on the crate (SEAM-01 `[first-party.confined]`, CT-WS-72), so a `PeerCred` is never a number someone chose | [PROPOSED] (nv-stx's rulings P3/Q-B, 5 November 2026; SEAM-14 §3.19 S4-1) | CT-NET-48, SEAM-01 CT-WS-72 |
| INV-NET-40 | (0.8) A local socket becomes reachable (`listen`) only after its owner, group and mode are final and verified: the mode is the §3.3.1 registry value (none, an "other" bit, or a group bit without a group is refused), the socket's directory is ours, and it and every directory above it up to the runtime directory are not symlinks and are writable by neither group nor others, the group is set by the kernel's own membership check (no `CAP_CHOWN`), a non-socket or foreign path is left untouched, and a live socket is never stolen (§3.4 u1-u8) | [PROPOSED] (nv-stx's ruling, 5 November 2026; SEAM-19 §3.3, §3.9) | CT-NET-48, CT-NET-49 |

## 5 Versioning and compatibility

| Item | Version carrier | Rule |
|---|---|---|
| Seam document and crate | `SEAM_VERSION` = "0.1" in `crates/nv-stx-net` | Bumped with this document [PROPOSED] |
| Listener registry | `ListenerId` (u16) | Append-only; a retired ID is marked "Retired" and never reused; a listener name may be corrected before the M0 freeze while its ID stays, with the old name recorded in the row (0x0004); changing a default port is a minor change that never alters an already configured node (configured values win) [PROPOSED] |
| ALPN tokens | `nvrpc/1`, `nvkms/1`, ... | A breaking wire change mints `/2`; during rolling upgrade servers offer both and clients prefer the highest; no ALPN match fails the handshake (`no_application_protocol`) [PROPOSED] |
| Node network config | `schema` field | Unknown required field ⇒ configuration rejected with an explicit error; unknown optional fields ignored and reported [PROPOSED] |
| Endpoint record and `IngressGroupNet` | `schema_version` (inside the SEAM-11 ingress desired-state record for `IngressGroupNet`) | SEAM-03 compatibility protocol: unknown required ⇒ reject; additions are optional fields [PROPOSED] |
| Rendered HAProxy config | `render_schema` + SEAM-11 `IngressRevision` + digest; pinned HAProxy version | A renderer change that alters bytes for the same model updates golden fixtures under review; a HAProxy version change re-runs the lint and fixtures and requires re-qualification [PROPOSED] |
| Readiness response | `v` field; HTTP status is the contract HAProxy reads | New JSON fields are additive; status-code semantics never change within `v1` [PROPOSED] |
| Egress grants | grant schema version | Unknown purpose ⇒ deny [PROPOSED] |
| Port changes on a live node | config generation | Change = drain the member, rebind, re-validate, re-render frontends (§3.11.3) [PROPOSED] |
| Contract freeze | M0 | Versioned contracts and capability negotiation with rejection of unknown requirements are frozen at M0 and maintained through M1-M3 and C1 [ARCH] (COV L63) |

## 6 Failure semantics

`NET_*` codes for SEAM-20 (domain `0x0C`, fragment `schemas/errors/net.v1.toml`, SEAM-20 §3.4) [PROPOSED]. Since
0.4 every live row gives a SEAM-20 §3.3 `Kind` and a §3.10 `RetryClass` name (`Retry`), so the fragment registers
the 25 live codes of 0.4 (SEAM-20 0.15 accepts them as written, §3.6), 27 since 0.8. Ordinals are this table's order, 1-26 (0.8 appends
27 and 28, the unix `Binder`'s codes, at the next free ordinals SEAM-20 §3.6 names; a refusal after `bind` unlinks the
socket it created, so effect stays `none`); ordinal 7 is
the retired row and is a `[[reserved]]` ordinal in the fragment, never a code. A raising site may choose only the
listed retry class (`retry_allowed` is that class alone). Effect is `none` for every code: each refusal happens
before a socket is bound, a handshake completes, a request is dispatched, a connection is dialled or a desired
state changes. Messages are client-safe: they name no address, interface, port holder, host, endpoint, alias or
tenant (SEAM-20 INV-ERR-05); the operator-visible details named under "Surface" go only to operator audiences
(SEAM-20 §3.9).

| Code | Raised when | Kind | Retry | Surface |
|---|---|---|---|---|
| `NET_BIND_PLANE_UNCONFIGURED` | No binding for the listener's plane | `dependency_unavailable` | `after_change` | Listener absent; feature reported unavailable; no restart loop (ADMIN §1.1 L42); the operator configures the plane |
| `NET_BIND_WILDCARD_FORBIDDEN` | Wildcard/unspecified address configured | `validation_failed` | `no` | Configuration rejected; the operator corrects it |
| `NET_BIND_ADDRESS_ABSENT` | Address not assigned to the interface | `dependency_unavailable` | `after_change` | Explicit actionable failure (ADMIN §1.2 L50); retried after a network change |
| `NET_BIND_PORT_IN_USE` | Address/port held by another process | `state_conflict` | `after_change` | Explicit failure naming the holder where visible (operator audience only); retried after the operator frees the port |
| `NET_BIND_PLANE_FORBIDDEN` | Plane not allowed on the interface class | `validation_failed` | `no` | Configuration rejected; the operator corrects it |
| `NET_BIND_INTERFACE_UNOWNED` | SF/VF not delegated in the SEAM-26 registry | `permission_denied` | `no` | Configuration rejected; the operator records the delegation first (the same kind and retry as SEAM-26 `NVP_NOT_DELEGATED`) |
| `NET_PREAUTH_EXHAUSTED` | **Retired before first use** (31 Oct 2026; row kept in place, name and ordinal never reused; ordinal 7 is a `[[reserved]]` ordinal in `schemas/errors/net.v1.toml`, never a registered code): budget exhaustion at `PreAuthGate` (§3.7) is SEAM-21 `ADM_PREAUTH_BUDGET` (SEAM-21 §6.1; SEAM-20 §3.6 kind `overloaded`, retry `backoff`) | - | - | The connection is closed or the TLS handshake failed, with no rendering; never queued without bound |
| `NET_TLS_HANDSHAKE_TIMEOUT` | First byte or handshake deadline | `deadline_exceeded` | `client_restart` | Close; the connecting client may reconnect, the server never replays |
| `NET_TLS_SNI_UNKNOWN` | Missing or unknown SNI | `misdirected` | `no` | `unrecognized_name` alert (with the pinned rustls 0.23.46 the alert is `access_denied`, qualified at M0, §3.6); never a default certificate or namespace (INV-NET-25); not retryable with the same name |
| `NET_TLS_ALPN_UNSUPPORTED` | No supported ALPN | `unsupported_feature` | `no` | `no_application_protocol`; not retryable |
| `NET_TLS_PROFILE_UNSUPPORTED` | KMS group/cipher not admitted | `unsupported_feature` | `no` | Handshake failure; never a downgrade (MVP §10 L730); not retryable |
| `NET_TLS_CLOCK_UNTRUSTED` | Clock outside trusted bounds | `freshness_unavailable` | `backoff` | Readiness `ClockUntrusted` until trusted time returns; never a skipped validity check (INV-NET-32). Same class as SEAM-13's `ID_TIME_UNTRUSTED`: trusted time usually returns without an operator change, when the time source synchronises, so a bounded backoff retry is right. NET never sets the clock (XO direction, 3 November 2026) |
| `NET_PROXY_UNTRUSTED_SOURCE` | PROXY header from a non-approved source, or none where required | `permission_denied` | `no` | Close, audited; not retryable |
| `NET_PROXY_MALFORMED` | Invalid PROXY v2 header | `protocol_violation` | `no` | Close; not retryable |
| `NET_ENDPOINT_NOT_ACTIVE` | Endpoint `Pending`/`Retired` on this member | `misdirected` | `client_restart` | SEAM-07 `421`; never retried by the server, the client starts again on a new connection |
| `NET_MISDIRECTED` | HTTP authority or SNI resolves to another endpoint than the one the connection is bound to | `misdirected` | `client_restart` | S3 `421` by SEAM-07 §3.5; the client restarts on a new connection |
| `NET_ENDPOINT_CERT_COVERAGE` | Publication blocked by SAN coverage | `state_conflict` | `after_change` | Management problem document; retried after a covering certificate is installed |
| `NET_ENDPOINT_ALIAS_CONFLICT` | Alias bound or quarantined elsewhere | `already_exists` | `no` | Management `409`; the operator picks another alias |
| `NET_INGRESS_RESERVE_VIOLATION` | Drain/scale-in would break pool/group policy | `state_conflict` | `no` | Management `409`; member not drained; the operator changes the request |
| `NET_INGRESS_REACHABILITY_FAILED` | Join validation of control/RDMA reachability failed | `dependency_unavailable` | `backoff` | Member stays `Validating`/`Failed`; the ingress controller retries the validation |
| `NET_FRONTEND_RENDER_INVALID` | Lint failure | `validation_failed` | `no` | Delivery blocked; the operator corrects the input |
| `NET_FRONTEND_DRIFT` | Frontend probes with an old `IngressRevision` | `stale_generation` | `refresh` | Health event (an alert), `S/ingress-groups/{id}/health`; the frontend reconciler re-renders from desired state |
| `NET_EGRESS_DENIED` | No matching grant | `permission_denied` | `no` | Connection refused locally, audited; not retryable |
| `NET_EGRESS_REDIRECT_DENIED` | Redirect outside the grant | `permission_denied` | `no` | Request fails, audited; not retryable |
| `NET_FABRIC_MTU_MISMATCH` | Observed MTU below declared requirement | `dependency_unavailable` | `after_change` | Plane not admitted; profile reports it; NET never sets the MTU (INV-NET-02), the network owner does |
| `NET_TELEMETRY_UDP_UNAVAILABLE` | WebTransport datagrams unavailable | `dependency_unavailable` | `backoff` | Degraded: console shows fast channel unavailable; 1 Hz continues (MVP §16 L1189) |
| `NET_BIND_SOCKET_UNSAFE` | (0.8) A local socket's mode, directory, path, group or post-`chmod` state is refused (§3.4 u1-u3, u5, u7), or its SEAM-19 group name does not resolve | `permission_denied` | `after_change` | Listener absent, nothing left at the path; the operator fixes the directory, the group membership or the registry row (operator audience names which) |
| `NET_BIND_SOCKET_FAILED` | (0.8) An OS call creating, binding, listening on or accepting a local socket failed | `dependency_unavailable` | `backoff` | Listener absent (or the one connection dropped); the service retries with backoff, never a tight restart loop |

Audit kinds and metrics [PROPOSED]: NET contributes rows to SEAM-18's single registries, never a NET fragment file
(SEAM-18 §3.6, §3.11). Audit kinds are `net.*` rows of `schemas/telemetry/audit-kinds.v1.yaml` in the
infrastructure block `0x0006xxxx`, class A1: `net.endpoint.changed` (already registered by SEAM-18) and, requested
here, `net.listener.bound` (§3.4 step 9), `net.egress.denied` (`NET_EGRESS_DENIED`, `NET_EGRESS_REDIRECT_DENIED`),
`net.proxy.rejected` (`NET_PROXY_UNTRUSTED_SOURCE`) and `net.alias.released` (§3.8.2, OD-NET-11). Metric names follow
`nvstx_net_<name>[_<unit>][_total]` and are rows of `schemas/telemetry/metrics.v1.toml`.

Failure behaviour:

| Situation | Behaviour | Tag |
|---|---|---|
| Member TLS/authentication service or instance fails | HAProxy checks remove it; existing TLS connections do not migrate; clients reconnect to another member | [ARCH] (MVP §12 L969) |
| Member's required namespace services cannot meet policy while its TCP port still accepts | Readiness reports `not_ready` and the member is removed from rotation; it is not kept because TCP accepts | [ARCH] (MVP §12 L864) |
| In-flight request when a member disappears | May fail; another member resolves committed identities and processes a safe client retry; no inheritance of the dead member's TLS, permit or registered memory | [ARCH] (MVP §12 L854) |
| Placement-hint/load-estimator failure | Loss of an optimization; readiness stays true | [ARCH] (MVP §12 L969) |
| Metadata quorum loss, expired key leases, loss of namespace authority | Security/consistency failure: readiness `not_ready` (fail closed), no fallback | [ARCH] (MVP §12 L969) |
| Isolated member losing required authority | Fails closed | [ARCH] (MVP §12 L846) |
| HAProxy process/VIP failure | Handled by the frontend failover arrangement; on restart, membership is reconciled from desired state | [ARCH] (MVP §12 L856; §18 L1310) |
| Console channel loss | Already-authorized work continues subject to key leases and security policy; distribution pauses; reconnect resumes idempotently by digest and operation ID | [ARCH] (MVP §3 L80; DIST L123; ADMIN §1.3 L74) |
| KMS unreachable | Only operations needing unavailable keys fail; leases are not extended by timeouts | [ARCH] (MVP §10 L663; §3 L278) |
| Fast telemetry loss | Reliable 1 Hz and S3 remain available | [ARCH] (MVP §16 L1193) |
| Listener process crash | Supervisor restart (SEAM-19); rebinding repeats §3.4 including the address check; readiness starts at `Starting` | [PROPOSED] |
| Optional adapter or network-owner controller loss | Does not transfer ownership to nv-stx; local management continues | [ARCH] (ADMIN §9.7 L368; NVI L119) |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Namespace isolation is not optional; pool listener infrastructure while active grants stay scoped; LB listeners are part of the qualified pooled infrastructure, never a per-namespace deployment option | [ARCH] (MVP §6 L413; MKT L84; CPD L61) |
| Any shared gateway keeps the verified namespace scope and the selected transport/security profile; failed required processing cannot be bypassed | [ARCH] (MVP §9 L611) |
| TLS, authentication, integrity and namespace isolation stay required in baseline and confidential profiles, independently of payload transformations | [ARCH] (CONF L19; MVP §23 L1704) |
| Shared listeners, connection machinery and caches carry explicit namespace/policy identity; customer TLS keys, cache entries and buffer capabilities are never interchangeable | [ARCH] (MVP §3 L155) |
| Immutable namespace context per request from the authenticated endpoint/credential contract; validate SNI and HTTP authority, including multiplexed requests; never authorize from a connection-local default namespace | [ARCH] (MVP §12 L866) |
| Unsigned scope headers, URL rewrites, guessed IDs or forwarded-host fields never change the namespace; presigned URLs have the same binding | [ARCH] (MVP §6 L448) |
| HAProxy/VIP/SNI steering only selects an eligible member; it holds no customer TLS keys, plaintext or TiKV credentials | [ARCH] (MVP §12 L870) |
| Frontend reports are limited to opaque pool/instance health and capacity; HAProxy backend names carry no tenant/namespace IDs | [ARCH] (MVP §16 L1101); naming [PROPOSED] |
| Only trusted services and isolated workers authorized for the namespace inspect its requests; an idle worker outside the approved domain is never a candidate | [ARCH] (MVP §12 L872) |
| A namespace is never served from an unapproved rack | [ARCH] (MVP §12 L822) |
| Inspection gateways: SigV4 semantics preserved; HTTP inspection does not cover RDMA payloads; a required-inspection policy selects a covered path or rejects; forwarded control traffic is re-encrypted under the admitted endpoint policy | [ARCH] (MVP §12 L876; NVI L152-L154) |
| A TLS inspection proxy adds a privileged observer; the confidential profile requires explicit permitted-recipient rules or rejects it | [ARCH] (CPD L183; CONF L353) |
| In the confidential profile the live TLS service key is bound to the attested recipient and the key-release channel, so a relayed quote cannot terminate the customer's session elsewhere; HAProxy and any BF relay only forward encrypted connections | [ARCH] (CONF L177, L233) |
| Client GPU workloads never receive infrastructure credentials, TLS keys or another namespace's data in the embedded-BF4 profile | [ARCH] (MVP §19 L1394) |
| S3 clients, external HSM/KMS, non-NVIDIA HAProxy hosts and console browsers are never reported as NVIDIA-attested | [ARCH] (MVP §3 L280) |
| Development transport stays authenticated and isolated from production; there is no insecure-TLS or anonymous-debug option | [ARCH] (MVP §20 L1536; DIST L55) |
| RShim is an explicitly selected recovery path, never seized; one owner per steering domain and recovery channel | [ARCH] (NVI L85, L142) |
| Installing an NVIDIA adapter does not enable its external service or authorize network changes | [ARCH] (CPD L173) |
| Tenants get filtered scoped status only; a single fleet/network/storage owner per resource; no vendor-command proxy | [ARCH] (COV L143; ADMIN §9.7 L362-L366) |
| Readiness and drain endpoints are mTLS-authenticated and source-restricted; they reveal nothing beyond §3.11.1 | [PROPOSED] |

## 8 Performance and resource budgets

All numbers are proposed engineering acceptance criteria, not achieved benchmarks (MVP §1).

| Budget | Value | Tag |
|---|---|---|
| Idle network, default unenrolled profile | Zero unsolicited external traffic | [ARCH] (MVP §3 L200) |
| Enrolled control/security maintenance | Separately measured envelope; channel and credential-refresh costs included in the enrolled footprint | [ARCH] (MVP §3 L200; ADMIN §1.3 L74) |
| Listening sockets in the enabled empty host | 1 TCP + 3 `AF_UNIX` (`agent.mgmt`; `agent.mgmt.local`, `agent.recovery.local`, `agent.admin.local`) | [PROPOSED] |
| Footprint network counters | Network bytes reported by the existing inventory/status/readiness resources, collected on demand or through a qualified low-cost mechanism that needs no CP-006/CP-020, no 30 Hz telemetry and no unsolicited traffic; unavailable counters are explicit, not zero | [ARCH] (COV L85) |
| Readiness probe load | Each frontend probes each member every 2 s: probes/s per member = frontends ÷ 2; responses served from a cache refreshed every 1 s; a probe never triggers a dependency call | [PROPOSED] |
| Readiness evaluation cost | ≤ 50 µs CPU per evaluation on BF3 A78AE (cached inputs) | [PROPOSED] (measure in M0) |
| Drain bound | Default 120 s, configurable up to 900 s | [PROPOSED] |
| Slow start | 60 s ramp | [PROPOSED] |
| HAProxy tier | Throughput, connections, queueing and failover measured separately from nv-stx TLS/relay; both tiers' NIC/CPU/memory/connection capacity count for HTTPS | [ARCH] (MVP §16 L1101; §12 L836) |
| Connection distribution | No claim of uniform byte distribution from round robin; aggregate scaling with many connections and the single-connection ceiling measured explicitly | [ARCH] (MVP §12 L832; §18 L1310) |
| Surviving capacity | `D_r ≤ (G_r − 1) × C_r` for a local one-member-failure promise; separately for throughput, handshake rate, connections and buffers | [ARCH] (MVP §12 L834) |
| Pre-auth budgets | §3.7 table | [PROPOSED] |
| Fast telemetry latency | p95 ≤ 100 ms, p99 ≤ 200 ms on the qualified management network | [ARCH] proposed (MVP §16 L1167) |
| Fast telemetry egress | ≈ `C × (30 × ΣF_i + B)` bytes/s plus overhead; ≈ `P` WebTransport sessions plus one reliable connection per namespace/console | [ARCH] (MVP §16 L1171) |
| Raw link ceilings | 400 Gb/s = 50 GB/s, 800 Gb/s = 100 GB/s before overhead | [ARCH] (MVP §18 L1225) |
| kTLS offload | Qualified on the chosen kernel/firmware; software fallback recorded | [ARCH] (MVP §18 L1235) |
| Resource admission | Includes NIC bandwidth and telemetry subscribers for all colocated roles | [ARCH] (MVP §3 L234) |
| fsp01 link | `p0`/`p1` at 100G optics on a 200GbE card; the SF link shares bandwidth with NVMe-oF/RDMA storage traffic; measurements there are development-only | [PROPOSED] labelling (brief §6) |
| Core network-regression budget | BF3/BF4 network latency and throughput compared with the core absent, factory-dormant and enabled-empty, with measurement confidence and power impact published; fsp01 results are development-only | [ARCH] (CPD L261; MKT L771) |

## 9 Stage applicability

Stage contents come from MVP §21 (L1556-L1584), PDE §7 (L139-L155) and the ingress routing stages of COV L51 (M1
replicated/rack routing, M2 EC-aware, M3 scale); the NET-specific selection in each row is [PROPOSED]. The fsp01
column states what the single development BF3 can show and is development evidence only (§3.18): one card, no BF4,
no independent failure domain, no remote RDMA peer, and a data disk exported by the host over NVMe-oF on the same SF
link as the development S3 front end.

| Stage | Frozen / built / qualified for NET | Provable on the single fsp01 BF3 | Needs more hardware |
|---|---|---|---|
| **M0** Hardware and SDK feasibility | Freeze: plane catalogue, listener registry IDs and default ports, ALPN registry, TLS policy table, bind rules, egress registry, endpoint record and alias rules, readiness response v1, HAProxy render model and lint list, firewall-expectation schema (MVP §21 L1566, L1570: initial versioned record/RPC/profile schemas, reviewed interface/schema ownership). Pin the HAProxy version/configuration and membership reconciliation method, VIP/failover arrangement, WebTransport/QUIC stack and supported browsers, rack-LB endpoint/certificate scheme, UDP routing and the RDMA connection-establishment mechanism; qualify namespace-bound TLS/request context on shared listeners (MVP §23 L1684-L1686). Exit evidence touching NET: local transport ownership, telemetry/session budgets and idle/footprint network measurements for absent, dormant and enabled-empty states (MVP §21 L1570; §3 L200; CPD L261) | Interface inventory and RDMA device mapping (read-only); bind-rule tests on real interfaces; idle-network captures (30 min) of absent/dormant/enabled-empty; port-conflict scan against kubelet/DMS/OVS/dnsmasq sockets; pre-auth gate micro-benchmarks with a `card-guard` heartbeat timeout and throttle-signal pull-back (D25). Not provable: the "local IPC and remote RDMA" deliverable's remote half, BF4, and DPU-owned disks (MVP §21 L1570, L1582; §1 L48) | BF4 SKU interface and port mapping; HAProxy-on-BlueField qualification; a second card and fabric for remote RDMA connection establishment; a card-owned data disk |
| **DEV-0** Real foundation | `agent.mgmt`, local sockets (`agent.*`, `svc.supervisor`), `agent.mgmt.cluster` and `ext.provider.local` once CP-023 runs as `nv-stx-provider@cp-023` (single-node cluster authority), console channel to the PDK console (PDE L145 "dormant/enabled-empty TLS management and register with the PDK console over the actual channel"; MVP §21 L1560); `lb.s3` direct development endpoint; `storage.rpc.local`/`payload.local`; `storage.broker.local` for CP-023 and the agent's metadata health (OD-NET-23); TiKV/PD on explicit addresses; empty-node readiness semantics | All of it on fsp01, labelled development-only: management on `oob_net0` (or the declared collapse, OD-NET-14), S3 from fsp01 over the SF link that also carries the NVMe-oF data disk, dormant/enabled-empty socket inventory | A card-owned data disk before any DEV-0 result is cited as qualification evidence (MVP §1 L48) |
| **DEV-1** Developer environment | Production console channel/API/CLI/MCP; real S3 scenarios through PDK; `lb.s3.proxied` and `lb.readiness`; HAProxy functional forwarding, readiness and drain; two lb instances on one card; `pdk-mcp` local transport; SSH/OS recovery with no debugger port; on-demand native core debugging qualified when offered; pre-auth floods at reduced intensity (MVP §21 L1561; PDE L146) | HAProxy on the fsp01 host (customer-managed mode, operator's go, bound to 192.168.98.1 only) forwarding to two lb instances; drain/readiness/drift tests; 0-RTT rejection; SNI/ticket scoping; socket inventory before/after `development enable` | Independent failure domains for any HA claim |
| **DEV-2** Reference plugin proof | Workers: no listeners, default-deny egress, broker-only connectors (CP-007/CP-008) (MVP §21 L1562; PDE L147) | Network-namespace isolation of workers; bind attempts from a worker fail; egress denied without grant | — |
| **DEV-3** Parallel plugin work | CP-020 in `nv-stx-provider@cp-020`: single publisher (`lb.telemetry.wt`, local ingest), node collector (`tel.collector.local`), baseline (`cp020.telemetry.checkpoint`, `tel.baseline.view`), 1 Hz SSE; `ext.provider.mgmt.local` for management dispatch to CP-020 and CP-005; CP-006/CP-005/CP-001 egress grants; colocated KMS (`kms.local`, loopback `kms.client` PQ interop); compatibility relay listener (MVP §21 L1563; PDE L148) | One publisher, no successor (MVP §3 L232); WebTransport from a browser on the lab network if UDP reaches `oob_net0`; KMS hybrid negotiation on loopback | Multi-publisher, takeover, cross-rack telemetry |
| **DEV-4** Continuing qualification | Remote `storage.rpc`, fabric endpoints, `lb.telemetry.ingest`, `kms.peer`, `verifier.api` with the revocation feed (E-19), cluster management traffic between cards (E-20, E-21), `pd.peer`; 1+1 ingress across cards; network requirements declared to the network owner (MVP §21 L1564; PDE L149) | Only single-card labelled RDMA over the `p0`/`p1` cable (functional, not remote; MVP §3 L223) | Second and further cards, a switch fabric, separate KMS cards, BF4 |
| **M1** Minimal functional MVP | Production-profile rack-tagged 1+N TLS ingress behind HAProxy without sticky sessions; local IPC and remote RDMA; 1+1 ingress on multiple independent nodes; replicated/rack-aware ingress routing (COV L51); dual-channel rack telemetry (reliable 1 Hz plus best-effort UDP 30 Hz); dedicated KMS topology with `hybrid-kms` where used; real headless console registry/distribution and card channel; independent minimal recovery API (MVP §21 L1566, L1571, L1580) | Development evidence only: the combined single-node profile with direct endpoint and the HAProxy functional path; TLS/SigV4 and local-capability/buffer checks for the local path. fsp01 cannot pass M1 exit evidence: the multi-node BF4 1+N/remote-RDMA proof needs independent nodes, the combined single-DPU profile is mandatory on BF4 as well as BF3, and the host NVMe-oF disk fails "no host storage process" (MVP §21 L1571, L1580) | BF4 for the combined profile; 3-4-node BF4 cluster; ≥2 independent ingress instances; real VIP/failover; three KMS cards; a card-owned data disk |
| **M2** Complete storage and security | `ClientRdma` plane for qualified direct cuObject/NIXL payloads; EC-aware routing (COV L51) needs no NET change; `pqc-authenticated-kms` listener authentication profile; multi-descriptor and cross-namespace RDMA tests (MVP §21 L1572) | cuObject server functional check with a GPU-less verbs client (development only; prior lab evidence, brief §6) | GPU clients on supported compute systems (MVP §2 L68), BF4, RDMA fabric, HSM if advertised |
| **M3** Production and scale | 8-64 nodes; rack ingress scale-out (COV L51 "M3 scale"); whole-rack/ToR/uplink ingress loss and surviving capacity; multiple active HAProxy frontends; 64-node telemetry session budgets; rolling upgrades; optional embedded-BF4 ingress profile; BF3 development results reported separately (MVP §21 L1573) | Nothing beyond regression of the single-node profile | Multiple racks, ToR switches, Rubin trays for the embedded profile |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-NET-01 | `Binder` rejects `0.0.0.0`, `::`, empty and "any" with `NET_BIND_WILDCARD_FORBIDDEN`; no listener opens | unit |
| CT-NET-02 | Address absent from interface fails explicitly; no other address is chosen; service reports the feature unavailable without a restart loop | unit, real-card |
| CT-NET-03 | Dormant package: no process, no listening socket, zero packets over 30 minutes | real-card |
| CT-NET-04 | Enabled-empty unenrolled host: socket set equals §3.4; zero outbound packets over 30 minutes; `ip addr/route`, nftables ruleset and `ovs-vsctl show` identical before and after activation | real-card |
| CT-NET-05 | Listener and egress registry TOML match the generated tables (`cargo xtask codegen --check`); IDs append-only against the previous release | golden-fixture |
| CT-NET-06 | Plane policy: no listener on `tmfifo_net0` or a BMC-facing interface; Fabric/ClientRdma rejected on Management/Platform interfaces | unit, real-card |
| CT-NET-07 | Renderer output equals golden fixtures; lint rejects each forbidden directive and each missing required directive; backend names contain no tenant/namespace IDs | golden-fixture |
| CT-NET-08 | HAProxy forwards TLS unchanged: nv-stx-lb sees the original ClientHello SNI; SigV4 verifies; HAProxy host holds no endpoint key | real-card (fsp01 host HAProxy) |
| CT-NET-09 | Empty node: `/v1/readiness` management true; pool readiness 503 `S3ProviderAbsent`; response body contains only opaque refs | real-card |
| CT-NET-10 | Drain: readiness 404, HAProxy stops new connections, HTTP/1.1 keep-alive closed after the completed response, drain bound honoured, DMA fenced before identity release | real-card (functional), multi-card (qualification) |
| CT-NET-11 | Authority invalid ⇒ immediate 503; transient failures need 2 evaluations; saturation (`SlowDown` load) leaves readiness 200; no pool flap | unit, real-card |
| CT-NET-12 | PROXY listener: header from an approved frontend accepted; from any other source closed; forged PROXY source never changes namespace; PROXY header on `lb.s3` rejected | real-card |
| CT-NET-13 | 0-RTT offered and replayed through different members on `lb.s3`, `agent.mgmt`, `lb.readiness`, `storage.rpc`, `kms.client` for read, write and management requests: no early data accepted, no side effect; full and resumed handshakes and reusable presigned URLs still succeed (MVP §18 L1305) | unit (in-process `tls.s3` handshake: no early-data allowance on a resumed ticket, resumption works; 0.5), real-card, multi-card |
| CT-NET-14 | Session ticket from endpoint A presented with endpoint B's SNI forces a full handshake; HTTP/2 coalescing across namespaces gets `421` | unit (in-process `tls.s3`: a ticket under another alias, and a ticket of another configuration, each force a full handshake that completes; same name and configuration resumes; 0.5), real-card |
| CT-NET-15 | Alias validation and certificate coverage, including `*.alias` for virtual-hosted and dotted bucket names forced to path style | unit |
| CT-NET-16 | Endpoint lifecycle: publication preconditions; generation bump table; tombstones never deleted; retired alias not rebound without release | unit, golden-fixture |
| CT-NET-17 | Pre-auth floods (connection storm, slow handshake, slow first byte, repeated enrollment claim attempts) per listener class and across ingress members: bounded memory/CPU/queues; concurrent valid workload, quorum/audit/key operations and the management recovery reserve succeed; supported large-object streams are not cut by idle/progress limits (MVP §18 L1340) | real-card (`card-guard` heartbeat, throttle-signal pull-back, D25), multi-card |
| CT-NET-18 | Per-source key derivation: IPv4 /32, IPv6 /64, `AF_UNIX` peer uid, PROXY source only on the trusted listener; NET `SourceKey` encodes every variant byte-for-byte as SEAM-21 `SourceKey` on the shared golden fixture (SEAM-21 OD-ADM-16; SEAM-01 OD-WS-19 (a)) | unit, golden-fixture |
| CT-NET-19 | Egress: default grant set empty; connection without grant gets `NET_EGRESS_DENIED`; redirect outside grant denied; worker without grant cannot open any socket | unit, real-card |
| CT-NET-20 | Tenant installation cannot open a listener or register a route; a worker's `bind()` fails | real-card |
| CT-NET-21 | Socket inventory before, during and after `development enable` and a debug session: no new listener, no debugger port | real-card |
| CT-NET-22 | Console channel is outbound only; works with the card behind NAT; the unconfigured host opens no console connection | real-card |
| CT-NET-23 | 1+1 and 1+2 groups through HAProxy: traffic on all members; multipart parts and completion via different members; no cookies/source persistence (MVP §18 L1309) | multi-card |
| CT-NET-24 | Member loss and HAProxy process/VIP failure tested separately; frontend membership reconciled after HAProxy restart (MVP §18 L1310) | multi-card |
| CT-NET-25 | Rack-pool loss, ToR/uplink loss, whole-rack loss: cross-rack HAProxy reachability and surviving capacity (MVP §18 L1311) | multi-card (multi-rack) |
| CT-NET-26 | WebTransport: authenticated session, origin validation, no credentials in URL, datagrams within negotiated size with DF set; blocked UDP ⇒ 1 Hz with explicit indicator; S3 unaffected (MVP §18 L1314) | real-card (single publisher), multi-card |
| CT-NET-27 | Renderer never emits a UDP/QUIC frontend | unit |
| CT-NET-28 | `kms.client` negotiates only `X25519MLKEM768` with `TLS_AES_256_GCM_SHA384`; classical-only client rejected; resumption without (EC)DHE rejected | real-card (loopback), multi-card |
| CT-NET-29 | KMS card has no Fabric/ClientRdma binding; KMS listeners unreachable from the fabric plane | multi-card |
| CT-NET-30 | No SNI or unknown SNI ⇒ handshake failure; raw IP access cannot select a namespace | unit (in-process `tls.s3` with the bed-file resolver: the right SNI and ALPN complete TLS 1.3 and show the endpoint leaf; no SNI, an IP-only client, an unknown or sub-name SNI get `access_denied`; ALPN `h2` alone gets `no_application_protocol`, no ALPN is served; 0.5), real-card |
| CT-NET-31 | Frontend with a stale rendered `IngressRevision` produces `NET_FRONTEND_DRIFT` within 2 × interval × fall | real-card |
| CT-NET-32 | For each deployment state, the observed listening sockets equal the registry-derived set (no undeclared listener in any nv-stx service), each owned by the process the registry names; in particular no CP-020 or CP-023 listener is owned by the nv-stx-agent process | real-card |
| CT-NET-33 | Joining member enters rotation only after control and RDMA reachability validation; slow-start weight ramp observed | multi-card |
| CT-NET-34 | Generated firewall expectations match the observed listener inventory; nv-stx made no firewall change | real-card |
| CT-NET-35 | With the fabric unavailable and no compatibility profile, remote internal transfers are rejected; with the profile, only `storage.xfer.compat` is used and degradation is visible | multi-card |
| CT-NET-36 | Confidential endpoint never exposed through a baseline member; rogue certificates, quote relay, key substitution and weaker negotiated crypto on the endpoint fail without releasing secrets (CONF L56, L233, L497; confidential layer stages) | multi-card (C-stages) |
| CT-NET-37 | Card clock behind certificate `notBefore` ⇒ listeners not ready with `ClockUntrusted`; no silent acceptance | real-card |
| CT-NET-38 | Scale-out, slow start, scale-in/drain and rolling upgrade with persistent/multiplexed connections and slow clients; aggregate scaling with many connections and the single-connection ceiling measured; no duplicate publication, unsafe DMA reuse, silent reserve violation or namespace crossover; requests reach the execution worker without a second LB hop and no redirect to a member/worker address is emitted (MVP §18 L1310; §12 L844, L930) | multi-card |
| CT-NET-39 | Same-name namespace/binding records through shared nv-stx-lb listeners: a foreign alias, SNI, ticket or certificate fails without leaking names or content (MKT L756; CPD L242); TLS, SigV4 and namespace checks behave identically with transforms `none` and selected (MVP §23 L1704; MKT L760) | real-card |
| CT-NET-40 | Remote certificate rotation, SNI/authority mismatch and TLS authority changes on reused/multiplexed connections, plus cross-scope cache collisions; presigned URLs and resumed sessions keep working across an endpoint generation bump that keeps the alias (MVP §18 L1295, L1305; ADMIN §9.2 L282) | real-card |
| CT-NET-41 | Telemetry routing: complete disjoint producer assignments, direct publisher-to-console paths with no cluster-wide 30 Hz relay, connection-consistent QUIC routing through any UDP/QUIC-aware frontend, publisher replacement, reconnect beyond replay retention, negotiated datagram limits and blocked UDP (MVP §18 L1314-L1315) | real-card (one publisher, functional), multi-card |
| CT-NET-42 | Card network latency/throughput with the core absent, factory-dormant and enabled-empty; outbound traffic counted; confidence and power impact reported (CPD L261; MKT L771) | real-card (fsp01 labelled development-only) |
| CT-NET-43 | Every advertised combination of ingress node/rack/site loss: surviving nv-stx-lb capacity and endpoint reachability verified separately from data/metadata survival (MVP §18 L1307) | multi-card (multi-rack) |
| CT-NET-44 | NVIDIA adapter coexistence on a physical BF3/BF4: ownership collisions with OVS/DPF/DMS, restart/drain, stale observations, TLS/SigV4 behaviour and actual RDMA coverage reported truthfully; installing an adapter changes no network state (CPD L173, L183; MVP §23 L1740) | real-card |
| CT-NET-45 | `agent.admin.local` accepts only uid 0 and only `POST /local/v1/development/enable` and `/disable`; `agent.mgmt.local` serves node claim, claim-info, development status, audit external evidence and recovery policy only to a uid-0 peer (`node-root`) and rejects them from any other uid, and has no development enable/disable; every `LocalOnly` path on any TCP listener, a console frame, a `/dev/v1` call or an MCP tool is rejected (`MGT_LOCAL_ONLY_OPERATION`, kind `permission_denied`, SEAM-17 §3.10.4); `svc.supervisor` rejects a wrong uid or instance token; nv-stx-kms binds no administration listener (ADMIN §9.5 L332) | real-card |
| CT-NET-46 | Bed-file resolver (INV-NET-37): loads an issued chain and key and serves only its configured names (case-folded, whole); refuses an empty or wildcard or invalid name set, a missing, oversized or certificate-less chain, a key file that is a symlink or grants group/other access, a file without a PEM private key, an unusable key and a key that is not the leaf's; `Debug` equals the names only; every Cargo manifest of the repository shows the feature in no `default`/`generic` closure and no normal or build dependency, forwarded only by nv-stx-lb's `bed-file-identity`. (0.6) The key owner through SEAM-13's `proc_ids` (CT-ID-68): the effective uid (second `Uid:` field) owns its key and another uid is `KeyOwner`; an unmapped view (euid = overflow uid) is `KeyOwnerUnknown` even for a key that reads as owned by that uid; a missing or malformed `Uid:` line and an empty overflow uid are `KeyOwnerUnknown` | unit (0.5; the key-owner part 0.6) |
| CT-NET-47 | `tls.mgmt` server (INV-NET-38): the configuration has no tickets, no session cache, early data 0, ALPN `h2`/`http/1.1` and the row's groups; with SEAM-13's pinned client and no SNI the production `server_config` completes TLS 1.3 with `h2`, a second connection is a full handshake that succeeds under the pin, and no ALPN or an empty identity source gets `access_denied` | unit (0.5; the handshake half in `nv-stx-identity`'s `ct_id_63_mgmt_tls.rs`) |
| CT-NET-48 | Unix `Binder` and sealed peer credential (INV-NET-39, INV-NET-40), on a real kernel, unprivileged. PRESERVE: 0660 with a member group (the process's primary gid) and 0600 without a group bind with exactly that owner, group and mode (read back with `std::fs`), and an accepted connection's `PeerCred` equals the process's uid (`proc_ids`), gid (a file it created) and pid. DENY, each with a binding sibling in the same directory: no mode, an "other" bit, a group bit without a group, a non-`Unix` plan or a seqpacket spec; a group the process is not in (`EPERM`; the socket is removed); gid 4294967295 (`chown`'s "unchanged", refused before anything is created); a live socket (still reachable after) and a live socket with a full backlog (refused at once, no hang); a regular file, a directory, a symlink to a live or a stale socket (all left untouched); a symlinked, other-writable (0777, 0757 above), group-writable (0775, 0770), root-owned or missing directory, a symlinked runtime directory, a `..` or absolute path. Under an unmapped view
(`euid == overflow`, SEAM-13 INV-ID-58) the three verdict tables (directory, existing inode, verify) each refuse an
inode owned by the overflow uid, and the directory table refuses a root-owned ancestor too (unmapped is refused
first). A stale socket is replaced. `group_gid` refuses a missing, duplicate, gid-0 or gid-4294967295 name and any malformed line | unit (0.8; `nv-stx-net` `bind::unix_tests`) |
| CT-NET-49 | §3.3.1 against its independent sources (INV-NET-40): for every row, SEAM-19 §3.9's line for the same socket names the same owner, group and mode; the owner is the binding service's `User=` in its packaged unit, whose `RuntimeDirectoryMode=` has neither a group nor an "other" write bit; and the `sysusers.d` file makes that user a member (`m`) of every group the table names (documents and packaging only, never the code). Then both halves against the real `Binder`: PRESERVE, every row binds in a socket directory at the shipped `RuntimeDirectoryMode=` under a 0755 runtime directory; DENY, a 0775 socket directory and a 0757 runtime directory above it are refused and leave nothing | unit (0.8; `nv-stx-net` `tests/ct_net_49_local_socket_modes.rs`) |

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Places `crates/nv-stx-net` in the layering DAG; async runtime choice; generated registry tables through `cargo xtask codegen` (§3.17), no `build.rs`; no net → admission edge (SEAM-01 OD-WS-19 (a)); fallback OD-WS-19 (b) / SEAM-21 OD-ADM-12 (b); `ResourceOwnerRef` from `nv-stx-types`, no net → platform edge (OD-WS-20 (b)); provider code never in nv-stx-agent (INV-WS-33) | Crate metadata tags, `src/generated/registry.rs` |
| SEAM-02 domain-model (DM) | Supplies `EndpointId` (kind 0x0015), `EndpointGeneration`, `NodeId`, `RackId`, `RackKey`, `NamespaceProfileId`, `ProfileVersion`, `InstanceGeneration`, `ConfigGeneration` (JSON decimal strings, §3.8), name rules; the NET ID-kind range `0x00F0-0x00FF` (`ig` 0x00F0 `IngressGroupId`, `fr` 0x00F2 `FrontendId`); `xg` `EgressGrantId` is EXT 0x0049, shared with SEAM-16; NET uses no 0x00F1 `mb` kind and asks SEAM-02 to retire it (OD-NET-16) | Endpoint identity, generations, ID kinds |
| SEAM-03 metadata-store (MD) | Stores endpoint, alias and tombstone records in its infrastructure families (§3.8.5: `0x04` EndpointAlias, `0x05` EndpointTombstone, `0x06` RoutingGeneration; EndpointRecord and EndpointByNamespace tags requested) and the SEAM-11 ingress desired-state record that carries `IngressGroupNet`; routing-generation changes reach members as configuration generations, not through the namespace-private outbox (§3.8.4); the CP-019 broker serves `InfraCatalog`/`AdminDomain` and metadata health to nv-stx-agent and `nv-stx-provider@cp-023` over `storage.broker.local` (E-22; transport OD-NET-23 with OD-MD-09). `LbMetadataAdapter::LookupCredential.endpoint` names a namespace endpoint `(EndpointId, EndpointGeneration)`, not a `ListenerRef` (§3.3) | §3.8.5 families, E-22, OD-NET-23 |
| SEAM-04 persistence-format (PF) | None directly; replication traffic uses Fabric | — |
| SEAM-05 object-io-protocol (IO) | Relay and replica traffic run on planes defined here | Plane choice |
| SEAM-06 locking-fencing (LK) | Clock trust feeds readiness; epochs fence removed members | `ClockUntrusted` |
| SEAM-07 s3-api (S3) | Owns the name, field list and semantics of the `EndpointAliasBinding` projection (SEAM-07 §3.5) and consumes it from `project()` (§3.8.6); owns resolution, `421`, parser/signature budgets; uses NET's pre-auth gate | `EndpointAliasBinding`, SNI rules, OD-S3-04/05/17 |
| SEAM-08 lb-storage-rpc (RPC) | Runs on `storage.rpc` (`nvrpc/1`) and `storage.rpc.local` for its HELLO roles `Lb` and `Storage` only; carries no agent or CP-023 traffic; no CP-019 broker service or HELLO role joins `nvrpc/1` (SEAM-08 OD-RPC-18 default (b): service 5 `BROKER` stays reserved and unused), so the broker hop for the agent and CP-023 is 0x0026 (OD-NET-23 (a)) | Listener IDs 0x0020/0x0021 |
| SEAM-09 data-transport (TR) | Uses `storage.payload.local`, `storage.xfer.compat`, fabric and client-RDMA endpoints; enforces no silent fallback per transfer | Planes, MTU, listener IDs 0x0016, 0x0022-0x0025 |
| SEAM-10 native-ffi (FFI) | RDMA device allowlist uses plane bindings' device names and link layers | `rdma_device`, `LinkLayer` |
| SEAM-11 cluster-topology (TOP) | Owns membership, rack keys, topology generations, member admission and the ingress desired-state record (`IngressDesiredState`, `IngressGroup`, `RackPool`, `IngressRevision`, `IngressFailurePolicy`, §3.16) in which NET's `IngressGroupNet` is stored; NET renders it; uses NET's `ListenerRef`; receives node inventory, readiness and membership reports over E-20. Its `DeploymentRole` (§3.8) gates NET listeners through `EnableCondition::RoleAssigned`: `TelemetryBaseline` (0x0004, 0x00A1; OD-NET-08) and `RackTelemetryPublisher` (0x0013-0x0015); a role recording the cluster-management-authority selection of SEAM-17 OD-MGT-19 (a) (for example `ClusterManagement`) is requested for 0x0007, because `Management` is implicit on every enabled node | `RackKey`, `InstanceRef`, `IngressRevision`, `DeploymentRole`, member state, `ListenerRef` |
| SEAM-13 service-identity (ID) | Supplies certificates via `CertResolver` and service mTLS; the TLS identity profiles each NET TLS policy maps to (§3.6); the verifier RPC `nvid/1` on `verifier.api` with pre-admission `MK` sessions (INV-ID-44) and the revocation feed (E-19); ticket rotation and lifetime (§3.18 rule 2, §3.25); the `frontend` readiness client identity on `lb.readiness` (`frontend/q/<ingress-group-id>`, profile `frontend-client-v1`, or an operator certificate under `planes["frontend"]`; SEAM-13 §3.1, §3.12, §3.20, INV-ID-48), pinned by `frontends[].identity_ref`; the management-plane identities of SEAM-13 §3.13.1 that NET's rows mirror: the client `svc` leaf `agent` on E-20 (own `node_id` only), the client `svc` leaf `plugin-worker/q/cp-023` of `nv-stx-provider@cp-023` on E-21 and E-23, the bound console's certificate on E-24, the `agent.mgmt.cluster` server certificate (OD-ID-23) and the `console-tls-v1` profile behind `tls.console` on `console.api`. Its evidence flow has the agent fetch SPDM evidence from the BMC and submit it to the verifier, which NET's E-02/E-15 follow; SEAM-13 OD-ID-05 owns the collection-path decision (OD-NET-19) | TLS policy table (`tls.mgmt`, `tls.console`), `verifier.api`, E-01, E-02, E-15, E-19, E-20, E-21, E-23, E-24 |
| SEAM-14 authn-authz (AUZ) | Credential/endpoint/namespace agreement after TLS | Endpoint namespace binding |
| SEAM-15 key-provider (KEY) | Client side of `kms.client` (`nvkms/1`) | `tls.kms` policy |
| SEAM-16 plugin-extension (EXT) | Worker sockets, network-namespace isolation, broker egress; provider processes and their `nvpv/1` channels (`ext.provider.local` to the host; `ext.provider.mgmt.local` for nv-stx-agent's session to a data-service-hosted management handler, SEAM-16 §3.19.5; which end listens is OD-EXT-27); no provider in nv-stx-agent (INV-EXT-02) | `ext.worker.*`, `ext.provider.local`, `ext.provider.mgmt.local`, `EgressGrant` |
| SEAM-17 management-api (MGT) | Routes `S/ingress-groups/*`, `N/endpoints`, node `/network-config`, `/readiness`; CLI verbs under its existing groups: `nv-stxctl cluster ingress-group ...`, `nv-stxctl namespace endpoints ...` and `nv-stxctl node network check` (requested in §3.24.2); service control channel (SCC) over `svc.supervisor` (no `nvrpc/1`, §3.21.1); no lb/storage/kms management listeners (OD-MGT-14); logical listeners `mgmt-node` = `agent.mgmt`, `mgmt-cluster` = `agent.mgmt.cluster`, `mgmt-local` = `agent.mgmt.local` + `agent.admin.local` (OD-MGT-01 (a)); owns the route-to-socket placement: `RouteClass::LocalOnly` routes for `node-root` on `agent.mgmt.local`, development enable/disable only on `agent.admin.local` (§3.1, §3.10.4); OD-MGT-19 selects the nodes serving `agent.mgmt.cluster` and, under its default (i), adds a relay on a data card's `agent.mgmt` for cross-card product dispatch to CP-018/CP-019/CP-021. The relay's route, client identity and E-row are to be settled here with SEAM-13. Card-local SCC dispatch applies until then; management dispatch to handlers hosted by a data service over `ext.provider.mgmt.local` (§3.20 there); `KmsAdmin` relay (§3.21.3, E-23); `NodeDesiredConfig.network: Option<NodeNetworkConfig>` (§3.22) | Readiness separation, render endpoint, listeners 0x0001, 0x0002, 0x0005-0x0007, 0x0063 |
| SEAM-18 telemetry-audit (TEL) | Telemetry formats over `lb.telemetry.*`, `cp020.telemetry.checkpoint` (formerly `agent.telemetry.checkpoint`), `tel.collector.local` and `tel.baseline.view`, all bound by `nv-stx-provider@cp-020` (SEAM-18 §3.15, §3.22); OD-NET-08 decided jointly; `nvstx_net_*` metric rows in `schemas/telemetry/metrics.v1.toml` (§3.11); `net.*` audit-kind rows in `audit-kinds.v1.yaml` (§3.6, block 0x0006xxxx, A1): `net.endpoint.changed` registered, `net.listener.bound`, `net.egress.denied`, `net.proxy.rejected`, `net.alias.released` requested (§6) | Publisher endpoints, listeners 0x0004, 0x0013-0x0015, 0x00A0, 0x00A1; metric and audit-kind rows |
| SEAM-19 deployment-runtime (DEP) | Socket paths and the `/run/nv-stx/` layout (supervisor sockets, `agent/admin.sock` carrying only development enable/disable, `agent/recovery.sock`, `storage/rpc.sock` for the lb group only, `kms/local.sock`, `cp020/*.sock`, `providers/<cp>/nvpv.sock`, `provider-mgmt/<cp>/mgmt.sock`; the `storage.broker.local` path and group for the agent and CP-023 are added with OD-NET-23), `core enable` as a root systemd action that starts the agent (§3.16), runtime directory, `CAP_NET_BIND_SERVICE` for 443, systemd units (`nv-stx-provider@<cp>` and its `.socket`, `nv-stx-provider-mgmt@<cp>.socket`, `nv-stx-frontend`), the pre-enrollment management binding in `/etc/nv-stx/node.toml` `[management]` (L3), config file location; no provider code in the agent (INV-DEP-06; OD-DEP-26) | Socket names in §3.3; OD-NET-21 decisions |
| SEAM-20 errors-retries (ERR) | Receives the `NET_*` codes (domain `0x0C`) in `schemas/errors/net.v1.toml`, including `NET_MISDIRECTED`, each with the §6 kind and retry class (registered since 0.4, SEAM-20 0.15); pre-authentication budget exhaustion at `PreAuthGate` uses SEAM-21's `ADM_PREAUTH_BUDGET` (SEAM-20 §3.6 ADM table), not a `NET_*` code | §6 |
| SEAM-21 admission-quotas (ADM) | Owns the pre-authentication budget model (`PreAuthBudgets`, `SourceKey` including `UnixUid` and `ProxyDeclared`, §3.16) and names each listener's value owner; `PreAuthGate` enforces it through NET's plain `PreAuthLimits` and a NET `SourceKey` with the same encoding (shared golden fixture, OD-ADM-16); no net → admission edge (SEAM-01 OD-WS-19 (a)); fallback OD-WS-19 (b) / OD-ADM-12 (b); `PreAuthGate` exhaustion raises SEAM-21 `ADM_PREAUTH_BUDGET` (SEAM-21 §6.1), whose constant comes from `nv-stx-errors`, so the code adds no crate edge; post-handshake admission, `SlowDown`, capacity targets for groups | `PreAuthBudgets` → `PreAuthLimits` mapping, `SourceKey` encoding, saturation vs readiness |
| SEAM-22 kms-service (KMS) | Server side of `kms.client`/`kms.peer`; owns the `kms.client` budget values (sessions per member 32,768, §3.24; OD-KMS-22) that the `kms` pre-auth class restates; KMS card management separation; `KmsAdmin` relayed by the agent over the local supervisor channel, with cluster ops arriving over E-23 (§3.19, OD-KMS-01); no KMS administration listener | `tls.kms`, `kms` class, E-23, §3.14 |
| SEAM-23 console-distribution (CON) | Channel framing and backoff over E-01, including the `transport.pull` HTTP/1.1 fallback, and the `transport.direct` console-to-card dial E-24 (§3.8, OD-CON-02); console URL validation | `console.api`, E-01, E-24 |
| SEAM-24 backup-recovery (BAK) | Backup destinations through E-11 grants; `DestinationProfile.endpoint` is an egress `Destination` under an E-11 grant (`EgressGrantId`), not a `ListenerRef` (§3.3); prefixes `im` and `fe` are SEAM-24's (OD-NET-16) | `EgressGrant`, `Destination` |
| SEAM-25 billing-metering (BIL) | None directly (metering via outbox, never network listeners) | — |
| SEAM-26 nvidia-platform (NVP) | Owns eSwitch/OVS/SF/VF ownership registry; receives `NetworkRequirementsDeclaration`; RShim/BMC owners; its `nv-stx-provider@nvi-NN-<name>` adapter processes are `ServiceKind::ProviderProcess(ProviderUnit)` on `ext.provider.local` | `ResourceOwnerRef` from `nv-stx-types` (SEAM-02 encoding, SEAM-26 semantics; SEAM-01 OD-WS-20 (b): no `nv-stx-net` → `nv-stx-platform` edge) |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-NET-01 | Who writes and reconciles HAProxy backends: nv-stx-agent, the console, or customer-managed (MVP §12 L856, L860 do not say) | (a) agent reconciler on the frontend host; (b) console pushes; (c) customer-managed only | Interim (M0 freeze, 6 November 2026): Rendering always in the management authority (`S/ingress-groups/{id}/frontend-config`); delivery (a) for HAProxy on qualified BlueFields and customer pull for customer infrastructure, with drift detection via the probe header; the console never writes HAProxy directly | M0 (with SEAM-17, SEAM-23) |
| OD-NET-02 | HAProxy check mechanism | (a) HTTPS `httpchk` with mTLS and `disable-on-404`; (b) `agent-check` text protocol for dynamic weight; (c) both | Interim (M0 freeze, 6 November 2026): (a); (b) only if bounded dynamic weights prove necessary in M1 measurements, on a source-restricted port carrying no sensitive data | M0 (pinned HAProxy) |
| OD-NET-03 | HAProxy version pin and VIP/failover arrangement (MVP §23 L1684) | VRRP pair; several active frontends with independent failover; customer L4 | Interim (M0 freeze, 6 November 2026): Pin one HAProxy LTS release in M0; nv-stx runs no VIP daemon on cards by default; deployment declares the arrangement and it is benchmarked separately (MVP §12 L836) | M0 pin, M1 arrangement |
| OD-NET-04 | MVP §9 L611 "namespace-private load balancer" versus pooled nv-stx-lb (MVP §12 L866; §19 L1392) | (a) namespace-scoped contexts inside pooled instances; (b) per-namespace instances | **Closed: operator decision, 31 October 2026 (D16)**, the ruling on M0 Q-14 ("nv-stx-lb is a pooled service"): (a) namespace-scoped contexts inside pooled instances; MVP §9 L611 "namespace-private load balancer" is read as the namespace-scoped context inside the pooled nv-stx-lb (interpretation, MVP text unchanged). Option (b), per-namespace instances, is not selected. Basis of the default: consistent with "no separate LB process or pool per namespace" (MVP §1 L34) and pooled listeners (MVP §6 L413). Same decision as SEAM-08 OD-RPC-03 and SEAM-11 OD-TOP-01 | Closed (operator decision, 31 October 2026, D16; was M0) |
| OD-NET-05 | `/v1/recovery` "explicitly configured recovery HTTPS access" (ADMIN §9.4 L320): same listener or separate | (a) route family on `agent.mgmt`; (b) separate listener | **Closed (1 November 2026, WP-M0-07 Gate A): (a)**, the same answer as SEAM-17 OD-MGT-07 (SEAM-17 0.4); the SEAM-19 pointer OD-DEP-25 follows it. The recorded default: (a), disabled unless configured; the local recovery socket is always present | M0 |
| OD-NET-06 | Default port numbers | Block 7443-7480 plus 443/8443; or another block | Interim (M0 freeze, 6 November 2026): As §3.3; M0 checks the BF3 and BF4 platform baselines (DTS, DMS, kubelet, OVS) for conflicts | M0 |
| OD-NET-07 | Producer-to-publisher fast batch transport | QUIC datagrams with mTLS; TCP mTLS stream; local `AF_UNIX` only | Interim (M0 freeze, 6 November 2026): QUIC datagrams remotely, `AF_UNIX` locally; reliable checkpoints over TCP mTLS (with SEAM-18) | M0 |
| OD-NET-08 | Which process hosts the CP-020 baseline service and `cp020.telemetry.checkpoint` (formerly `agent.telemetry.checkpoint`) | (a) nv-stx-agent management host: excluded, it would put provider code in the agent [ARCH] (MVP §20 L1416; CPD §1 L45; ADMIN §1.1 L44); (b) in-process in nv-stx-lb; (c) the separate `nv-stx-provider@cp-020` process | **Decided** jointly with SEAM-18 (cross-seam audit, 31 Oct 2026): (c), the `nv-stx-provider@cp-020` process in its baseline role on nodes assigned that role, never inside nv-stx-agent (SEAM-01 INV-WS-33; SEAM-16 INV-EXT-02; SEAM-19 INV-DEP-06, OD-DEP-26); it may colocate with an lb node under its own resource budget, and its failover placement and checkpoint route avoid a sole dependency on any one fast publisher [ARCH] (MVP §16 L1151). The nodes that run it are those assigned SEAM-11 `DeploymentRole::TelemetryBaseline` (SEAM-11 §3.8), and the listeners use `EnableCondition::RoleAssigned(TelemetryBaseline)` | Decided 31 Oct 2026 (with SEAM-18) |
| OD-NET-09 | RDMA connection establishment and metadata exchange for NIXL/UCX and DOCA RDMA | Exchange over the SEAM-08 control session; a vendor listener on Control | Interim (M0 freeze, 6 November 2026): Exchange endpoint data over the authenticated SEAM-08 session if the pinned NIXL/UCX supports it; otherwise register the vendor listener (0x0016/0x0024) with an explicit port; qualify against DOCA 3.5.0098 (the D26 pin) and the pinned NIXL | M0 |
| OD-NET-10 | Plane collapse in production; KMS card separation reading | Allow Management with Frontend/Control by declaration; forbid | Interim (M0 freeze, 6 November 2026): Allow by explicit declaration with firewall expectations on lb/storage cards; never on KMS cards | M0 |
| OD-NET-11 | Rebinding a retired alias string to another namespace | Never; after audited release; after a quarantine period | Only after an explicit audited super-administrator release | M1 |
| OD-NET-12 | PROXY protocol v2 by default in production | Off; on for managed frontends; always | On for managed frontends (budgets and audit source need it); optional for customer-managed | M1 |
| OD-NET-13 | Cluster management endpoint form | DNS name over management hosts; management VIP; both | DNS name listing the `agent.mgmt.cluster` addresses of management-authority hosts with client retry; optional VIP over the same listener | M1 |
| OD-NET-14 | Development card management plane and PDK console address | `oob_net0` if fsp01/workstation reach 10.9.0.0/16; explicit collapse onto the SF link; tmfifo | **Closed (1 November 2026, WP-M0-07 Gate A): the rule as recommended**; the DEV-0 probe selects `oob_net0` or the declared collapse and records which, never tmfifo. The recorded default: Probe in DEV-0; use `oob_net0` if reachable, otherwise a declared Management+Frontend collapse on the SF link; never tmfifo | DEV-0 |
| OD-NET-15 | Outbound HTTP `CONNECT` proxy for the console channel | Unsupported; supported when configured | Supported when explicitly configured, TLS end to end, never a TLS-intercepting proxy | M1 |
| OD-NET-16 | New DM ID kinds for `IngressGroupId` (also SEAM-11 `IngressGroup.group_id`), `FrontendId`, `EgressGrantId`; ingress members are keyed by SEAM-11 `InstanceRef`, so there is no `IngressMemberId` | (a) a NET range in SEAM-02; (b) the DM reserved range; (c) opaque bytes without kinds | **Closed** (cross-seam audit, 31 Oct 2026), as recorded by the registry owner in SEAM-02 §3.2 (OD-DM-20): NET range `0x00F0-0x00FF`; `ig` 0x00F0 `IngressGroupId`, `fr` 0x00F2 `FrontendId`; `EgressGrantId` is the EXT kind 0x0049 `xg`, one kind shared by NET and SEAM-16, not a NET kind; NET uses no 0x00F1 (members are keyed by SEAM-11 `InstanceRef`), so SEAM-02 is asked to retire 0x00F1 `mb` `IngressMemberId`. The earlier prefixes collided: `im` is SEAM-24 `ImportId`, `fe` is SEAM-24 `FenceEvidenceId`, `eg` is SEAM-13 `EnrollmentGrantId` | Closed 31 Oct 2026 (with SEAM-02) |
| OD-NET-17 | IPv6 | IPv4 only in M1; dual-stack | Dual-stack in code and tests from DEV-0; qualification on IPv4 first, IPv6 by M3 | M1 |
| OD-NET-18 | TLS 1.2 on management/control listeners | TLS 1.3 only; allow 1.2 AEAD | **Closed (1 November 2026, WP-M0-07 Gate A): as recommended.** The recorded default: TLS 1.3 only for all non-S3 listeners; S3 per OD-S3-05 | M0 |
| OD-NET-19 | Who dials the BMC Redfish `ComponentIntegrity` interface for BF3 SPDM evidence: the architecture says the evidence "may" be collected that way (CONF L266) without naming the caller | (a) the node's nv-stx-agent collects (MVP §3 L170 "evidence collection") and submits to `verifier.api` (MVP §3 L142); (b) nv-stx-verifier queries the BMC directly; (c) per profile | Interim (M0 freeze, 6 November 2026): The decision is SEAM-13 OD-ID-05 ("Evidence collection path"), which owns it; NET follows its default and condition: (a) agent-mediated (MVP §3 L142), (b) verifier-direct only where BMC credentials must not reach the card. NET records only the network consequence: under (a) the E-15 initiator is nv-stx-agent with a `Platform`-plane grant on the card; under (b) it is nv-stx-verifier with that grant on the verifier host. Whether the card OS can reach its own BMC's Redfish service is a platform fact to qualify on the fsp01 BF3 and is reported to OD-ID-05. The verifier always issues the challenge and verifies independently of the BMC | M0 (with SEAM-13 OD-ID-05) |
| OD-NET-20 | How connector workers reach external services: MKT L186 requires default-deny egress, MKT L174 speaks of a connector's "approved egress" and MKT L673 makes the broker the enforcement point | (a) worker network namespace with loopback only; the broker opens every external connection under the grant; (b) worker gets direct egress filtered to granted destinations inside an nv-stx-owned per-worker network namespace; (c) (a) by default, (b) per admitted execution profile | Interim (M0 freeze, 6 November 2026): (a) for DEV-2 and M1 (single enforcement point, no host firewall change, INV-NET-02); revisit (c) only if M1 measurements show broker proxying cannot carry admitted external transfers; any (b) mechanism stays inside the worker's own namespace | M0 (with SEAM-16) |
| OD-NET-21 | Alignment of local sockets with SEAM-17/SEAM-19: (1) `svc.supervisor` listening side (SEAM-17 §3.21.1: services connect to the agent's socket; SEAM-19 §3.7: a role-owned socket at `supervisor/<role>/supervisor.sock`); (2) `agent/recovery.sock` is missing from the SEAM-19 layout; (3) worker channel: inherited socketpair here versus per-worker `workers/<worker-id>/broker.sock` in SEAM-19 | (1a) role binds, agent connects; (1b) agent binds one socket, roles connect; (2) add to SEAM-19 or fold recovery into `agent.mgmt.local`; (3a) socketpair; (3b) filesystem socket registered as a new listener ID | **Decided** (cross-seam audit, 31 Oct 2026, aligned with the SEAM-17 and SEAM-19 fixes): (1a), the role binds and the agent connects, as SEAM-19's layout and path ownership assume, with SEAM-17's message set unchanged; (2) `agent/recovery.sock` is added to the SEAM-19 layout so recovery works without the normal management session; (3a) inherited socketpair, no filesystem broker socket. Registry rows 0x0003, 0x0005 and 0x0060 state the decision; 0x0062 is used by `ext.provider.local` | Decided 31 Oct 2026 (with SEAM-17, SEAM-19) |
| OD-NET-22 | How a browser presents the WebTransport session credential to a rack publisher without putting it in the URL (MVP §16 L1157, L1189) | (a) first message on a reliable bidirectional stream of the session, before any datagram is sent to that session; (b) a header on the session-establishing request, only if every supported browser's WebTransport API allows it (qualify in M0) | Interim (M0 freeze, 6 November 2026): (a), closing the session if no valid credential arrives within 5 s; (b) only if M0 qualification of the pinned stack and browsers proves it; never a URL query parameter | M0 (with SEAM-18) |
| OD-NET-23 | How nv-stx-agent (metadata-backed routes, metadata health) and `nv-stx-provider@cp-023` reach the CP-019 broker in nv-stx-storage for `InfraCatalog`/`AdminDomain` (E-22). `storage.rpc.local` is reachable only by the lb group (SEAM-19 §3.9; SEAM-08 §3.7), `nvrpc/1` defines only the HELLO roles `Lb` and `Storage` (SEAM-08 §3.6), and the agent does not link `nv-stx-rpc` (SEAM-17 OD-MGT-02; SEAM-01 §3.6) | (a) a separate local broker socket `storage.broker.local` (0x0026) whose path and group SEAM-19 lays out for the `nvstx-agent` and `nvstx-cp023` accounts, carrying a protocol the agent links (the SEAM-03 `nv-stx-metadata` `InfraCatalog`/`AdminDomain` client types over a framing SEAM-03 chooses under OD-MD-09), plus a remote mTLS listener ID appended here when cards without the storage role need it; (b) extend `nvrpc/1` with a broker service ID and HELLO roles (SEAM-08 OD-RPC-18) and reach the broker over `storage.rpc*`, which needs an agent → `nv-stx-rpc` edge that OD-MGT-02 closed and a socket group change SEAM-19 §3.7 rejects (SEAM-08 OD-RPC-18 recommends against it: default (b)); (c) only CP-023 dials the broker and the agent reaches metadata through CP-023 over `nvpv/1` | Interim (M0 freeze, 6 November 2026): (a) for the local hop, keeping data-path sockets closed to the agent (SEAM-19 §3.7); the protocol is SEAM-03's per OD-MD-09 (default (a): authenticated RPC to the broker in nv-stx-storage), not `nvrpc/1` (SEAM-08 OD-RPC-18 default (b)); the remote form (a remote mTLS listener ID appended here) is decided with OD-MD-09 | M0 (with SEAM-03, SEAM-08, SEAM-17, SEAM-19) |

## 13 Change protocol

Any change to this seam updates, in the same change set (router skill `nv-stx-seams`, guarding skill
`.claude/skills/nv-stx-seam-network-topology/SKILL.md`):

1. This document (version, changelog, invariants, source trace) and `SEAM_VERSION` in `crates/nv-stx-net/src/lib.rs`.
2. The registries and schemas: `schemas/config/net-listeners.v1.toml`, `net-egress.v1.toml`, `net-tls-policy.v1.toml`,
   `net-planes.v1.schema.json`, `net-preauth.v1.schema.json`, `net-readiness.v1.schema.json`,
   `haproxy-frontend.v1.schema.json` with `schemas/config/fixtures/haproxy/*`, `firewall-expectations.v1.schema.json`,
   `schemas/records/endpoint.v1.proto`, `schemas/records/ingress-group.v1.proto` (`IngressGroupNet` only),
   `schemas/errors/net.v1.toml`, the `nvstx_net_*` rows of SEAM-18's `schemas/telemetry/metrics.v1.toml` and the
   `net.*` rows of `audit-kinds.v1.yaml`, the shared `SourceKey` golden fixture (CT-NET-18, with SEAM-21),
   `schemas/config/fixtures/devcard-fsp01.v1.toml`, and the committed `crates/nv-stx-net/src/generated/registry.rs` regenerated with `cargo xtask codegen`
   (`codegen --check` must pass).
3. Code carrying `// SEAM-12 INV-NET-NN` markers in `crates/nv-stx-net`, `services/nv-stx-agent`, `services/nv-stx-lb`,
   `services/nv-stx-storage`, `services/nv-stx-kms`, `services/nv-stx-console`, `services/nv-stx-verifier`,
   `crates/nv-stx-extension`, `crates/nv-stx-extension-api` (`nvpv/1` socket), the providers that bind or dial (CP-015, CP-019, CP-020, CP-021, CP-022, CP-023,
   CP-005, CP-006) and the CP-001 plugin (broker egress).
4. Neighbour documents when the change touches them: SEAM-07 (`EndpointAliasBinding` fields, SNI rules), SEAM-08/09
   (listener IDs, ALPN, socket names), SEAM-13 (certificate resolver, `frontend` readiness identity), SEAM-17 (routes),
   SEAM-18 (telemetry endpoints, WebTransport credential presentation), SEAM-19 (socket paths, `/run/nv-stx/`
   layout, capabilities), SEAM-17 and SEAM-19 together for the supervisor, admin and recovery sockets (OD-NET-21),
   SEAM-20 (error codes), SEAM-23 (console channel endpoint), SEAM-15/22 (KMS listeners, KMS administration path),
   SEAM-26 (requirements declaration), SEAM-02 (ID kinds), SEAM-16 (worker egress path, OD-NET-20; provider socket,
   OD-EXT-27), SEAM-11 (ingress desired-state record and `IngressGroupNet`, `ListenerRef`, `DeploymentRole` enable
   conditions), SEAM-21 (pre-auth budget model, `SourceKey` encoding fixture), SEAM-13 (verifier RPC, identity
   profiles, `frontend` readiness identity, OD-ID-05), SEAM-01 (codegen, crate edges, OD-WS-19, OD-WS-20), SEAM-03,
   SEAM-08, SEAM-17 and SEAM-19 together for the CP-019 broker socket (OD-NET-23), SEAM-07 and SEAM-22 for the `s3` and
   `kms` pre-auth values they own.
5. Conformance tests CT-NET-* affected, with real-card reruns for any listener, bind or egress change.

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Protocol planes: RDMA for object movement, TCP/TLS for S3 and control, UDP QUIC/WebTransport telemetry | MVP §1 L46 |
| LB terminates client TLS; storage-aware, load-aware round robin within a private namespace boundary | MVP §1 L10 |
| 1+N active LBs per rack; shared pools; no separate LB per namespace; no sticky sessions | MVP §1 L34 |
| No unsolicited external traffic before enrollment | MVP §1 L16; §3 L189, L200 |
| cuObject headers and Dynamic Connection over RoCEv2/IB | MVP §2 L64 |
| HAProxy may be customer-provided or on BlueFields; direct endpoints supported; permitted external endpoints | MVP §3 L80 |
| HTTPS ciphertext through HAProxy; RDMA payload directly to storage; KMS key-lease and ingress-key-purpose links; verifier links | MVP §3 L86-L151 |
| HAProxy holds no TLS keys; shared listeners carry namespace identity | MVP §3 L155 |
| HAProxy service row: TCP round robin, health/drain, no TLS termination | MVP §3 L161 |
| Dormant vs enabled empty host; bind only configured management address; no wildcard; no firewall changes; TLS and pre-auth on private interface | MVP §3 L185 |
| Empty-core startup changes no NIC/eSwitch/routing; no call-home | MVP §3 L189 |
| Reserve capacity for diagnosis/recovery | MVP §3 L204 |
| One owner per eSwitch/OVS steering domain, PF/VF/SF | MVP §3 L212; NVI L142 |
| Disabling ingress drains connections independently | MVP §3 L218 |
| Single-node development may expose TLS/S3 directly | MVP §3 L232 |
| Resource admission includes NIC bandwidth and telemetry subscribers | MVP §3 L234 |
| Non-NVIDIA HAProxy hosts and browsers not reported as attested | MVP §3 L280 |
| No silent TCP fallback for inter-DPU bulk | MVP §4 L296 |
| `EndpointIdentity` baseline role | MVP §4 L328; CONF L69 |
| TiKV authenticated TCP/gRPC exception | MVP §6 L397 |
| Pool listener infrastructure; isolation is an invariant | MVP §6 L413 |
| Catalog holds endpoint routing records | MVP §6 L424 |
| Namespace endpoint examples; registry binds aliases to immutable IDs | MVP §6 L446 |
| Unsigned scope cannot change namespace; certificates cover endpoint; dotted buckets path-style | MVP §6 L448 |
| Endpoint published after namespace/policy/credentials/assignments; tombstoned generations | MVP §6 L464 |
| Pre-auth connection, handshake, signature, parser budgets | MVP §7 L504; CHECK L66 |
| Path-style and virtual-hosted, namespace-bound HTTPS | MVP §7 L508 |
| Any shared gateway retains namespace scope and security profile | MVP §9 L611 |
| "Namespace-private load balancer" read as namespace-scoped contexts inside pooled nv-stx-lb instances (OD-NET-04 closed (a), operator decision, 31 October 2026 (D16); interpretation, MVP text unchanged) | MVP §9 L611; §1 L34; §6 L413 |
| At-rest encryption does not protect RDMA; isolated fabric kept | MVP §10 L647 |
| KMS card management-network separation and RShim/BMC control | MVP §10 L665 |
| KMS PQ TLS; no RDMA for keys; local dev transport plus real PQ endpoint | MVP §10 L682 |
| KMS TLS 1.3 `X25519MLKEM768`, `TLS_AES_256_GCM_SHA384` | MVP §10 L714 |
| Every key-bearing hop documented; no 0-RTT for keys; fresh hybrid on resumption | MVP §10 L730 |
| Rack pool `G_r = 1 + N_r`; no unapproved rack | MVP §12 L822 |
| Publisher shards on each LB node | MVP §12 L824 |
| HAProxy `mode tcp`, `balance roundrobin`, no backup; SNI/VIP routing; PROXY listener rules | MVP §12 L828 |
| No sticky sessions at either tier | MVP §12 L830 |
| Live connection stays with member; equal weights default | MVP §12 L832 |
| Surviving-capacity rule | MVP §12 L834 |
| HAProxy redundancy and sizing; cuObject control through both tiers | MVP §12 L836 |
| Topology tags required for admission | MVP §12 L840 |
| Backend pool spans all approved racks; rack-specific frontend keeps cross-rack route | MVP §12 L842 |
| No mandatory second LB hop | MVP §12 L844 |
| Two balancers in one rack do not meet one-rack loss; independent HAProxy and RDMA routes; fail closed | MVP §12 L846 |
| Instance-local TLS tickets; namespace-confined resumption | MVP §12 L854 |
| Versioned desired state for groups; validate reachability; slow start; persist and reconcile | MVP §12 L856 |
| Restricted readiness endpoint; readiness content; hysteresis; fail closed | MVP §12 L858 |
| Drain procedure | MVP §12 L860 |
| ≥2 instances; `f+1` domains; DNS RR insufficient; remove on policy failure | MVP §12 L864 |
| Pooled listeners; bound keys/tickets; SNI and authority validation; no cross-namespace resumption | MVP §12 L866 |
| 0-RTT disabled on S3 and management/control | MVP §12 L868; CHECK L29, L86 |
| HAProxy steering only; two-level selection | MVP §12 L870 |
| Direct-node access keeps namespace identity; raw IP cannot select namespace | MVP §12 L874 |
| Inspection gateway is a separate profile | MVP §12 L876; NVI L29, L152-L154 |
| CP-019 adapter over local IPC or mTLS RPC; no raw TiKV credentials in LB | MVP §12 L880 |
| HTTP proxy/NAT does not proxy RDMA | MVP §12 L926 |
| No owner-to-client HTTPS; no unqualified redirects | MVP §12 L930 |
| Same-DPU Unix-domain IPC | MVP §12 L934 |
| RDMA inside the LB; control over mTLS | MVP §12 L942-L950 |
| mTLS protects control, not RDMA payloads | MVP §12 L956 |
| Compatibility profile and no silent fallback | MVP §12 L958 |
| Failure of LB TLS service requires another instance; connections do not migrate | MVP §12 L969 |
| Console registration command and enrollment rules; pre-auth and no-0-RTT preserved | MVP §15 L1020-L1023 |
| Desired state covers networking and endpoints | MVP §15 L1027 |
| Bootstrap networking needs prepared image or OOB path | MVP §15 L1029 |
| Outbound mutually authenticated card channel; console connectivity only | MVP §15 L1033 |
| Remote management of TLS certificates, 1+N pools, HAProxy config/readiness; no-affinity in rendered settings | MVP §15 L1077 |
| Frontend reports opaque; HAProxy measured separately | MVP §16 L1101 |
| Rack-pair and client-edge live views | MVP §16 L1118-L1119, L1135 |
| 30 Hz producer → rack publisher → console | MVP §16 L1141 |
| Assignment descriptor with publisher endpoints | MVP §16 L1145 |
| SSE management endpoints; no credentials in URLs; no node scanning | MVP §16 L1157 |
| Fast-sample latency target on management network | MVP §16 L1167 |
| Egress formula and session counts | MVP §16 L1171 |
| Resumed stream through any healthy management endpoint | MVP §16 L1175 |
| WebTransport over HTTP/3 with QUIC DATAGRAM | MVP §16 L1187 |
| No unauthenticated raw UDP; qualify browsers/certificates/UDP reachability | MVP §16 L1189 |
| Datagram size limits; no IP fragmentation | MVP §16 L1191 |
| HAProxy TCP cannot carry UDP/QUIC; direct publisher endpoints; connection-ID continuity | MVP §16 L1193 |
| Fence failed node's identity before replacement | MVP §17 L1201 |
| Raw link ceilings | MVP §18 L1225 |
| kTLS offload qualification; fabric-wide tuning | MVP §18 L1235-L1236 |
| Load-balancing and rack-ingress qualification axes | MVP §18 L1253-L1254 |
| TLS termination, mutual backend auth, 0-RTT replay tests | MVP §18 L1305 |
| Ingress loss, HAProxy groups, scale/drain, rack loss tests | MVP §18 L1307-L1311 |
| Telemetry channel tests | MVP §18 L1313-L1315 |
| Pre-auth flood tests | MVP §18 L1340 |
| Payloads never over BMC/switch-management ports | MVP §19 L1386 |
| Embedded-BF4 profile: flow-rule ownership, no TLS keys to GPU workloads, drain on DPU restart | MVP §19 L1394-L1400 |
| Empty node management-ready, S3 not ready | MVP §20 L1420; ADMIN §1.1 L42 |
| TLS control does not encrypt RDMA; reject unsupported mandatory profiles | MVP §20 L1526 |
| Development transport authenticated and isolated | MVP §20 L1536 |
| Stage deliverables M0-M3, DEV-0..DEV-4 | MVP §21 L1554-L1585; PDE L139-L155 |
| Coverage rows for ingress, TLS, telemetry | MVP §22 L1600, L1625-L1638 |
| Open qualification items: HAProxy, WebTransport, shared listeners | MVP §23 L1684-L1686 |
| Management readiness/health routes | ADMIN §1.1 L26 |
| Direct node endpoint vs cluster endpoint | ADMIN §1.1 L34 |
| Plugin listeners cannot replace host routes | ADMIN §1.1 L40 |
| Missing evidence keeps maintenance reachable | ADMIN §1.1 L46 |
| Install/enable binds configured management addresses only | ADMIN §1.2 L50 |
| Optional connections explicit; zero unsolicited traffic | ADMIN §1.2 L54 |
| Device channel route; card initiates; no outbound when unconfigured | ADMIN §1.3 L65, L74; DIST L148 |
| System routes including ingress groups | ADMIN §4 L138 |
| Import API not an unrestricted fetcher | ADMIN §5.2 L198 |
| Endpoint and alias management; destinations not unrestricted network | ADMIN §9.2 L282, L285 |
| Node `/network-config`; ingress-group routes; rack telemetry routes | ADMIN §9.3 L295-L304 |
| `/v1/recovery` transport | ADMIN §9.4 L320 |
| Development mode local-only; `/dev/v1` on the channel; no relay, second listener or debugger port | ADMIN §9.5 L332-L342 |
| Tenant installation never registers routes or listeners | ADMIN §9.6 L350; MKT L464; FPC L48 |
| Single owner per resource; empty core polls nothing | ADMIN §9.7 L366-L368 |
| Outbound mTLS channel; NAT; optional direct HTTPS; console endpoint only | DIST L115-L117 |
| One logical console TLS identity across HA replicas (`tls.console`) | ADMIN §1.3 L68 |
| No insecure TLS for enrollment | DIST L83 |
| No insecure-TLS or anonymous debug; no public debugger port | DIST L55, L61; PDE L117 |
| PDK uses normal outbound channel; MCP stdio/local; `/dev/v1` on PDK console API | PDE L74, L78 |
| TLS and replay protection never disabled | PDE L62 |
| Plugins need no listener; no console-to-plugin connectivity; no runtime URL fetch | PCFG L13, L77, L111 |
| Workers: Unix sockets/admitted transport; default-deny egress; destination/operation restriction | MKT L184, L186, L673, L675 |
| gRPC optional control only | MKT L388 |
| Worker endpoints inherit no-0-RTT | MKT L432 |
| CP-001 HTTPS destination; CP-005 nv-stx target; CP-006 OTLP | CPD L97, L121, L127 |
| Shared listeners resolve namespace per request; reject early data | CPD L161 |
| Readiness/HAProxy agents narrowly scoped | COV L69 |
| HAProxy rendering and routing explanations | COV L51 |
| Discovery never returns private TLS keys | COV L222 |
| Baseline LB never terminates confidential TLS; routing rule | CONF L50, L56 |
| Opaque hostnames and path-style for confidential names | CONF L237 |
| Redfish SPDM evidence collection | CONF L266 |
| Confidential namespace unavailable until dependencies pass | CONF L615 |
| Network requirements declared to the admitted owner; one authority per steering domain | NVI L49 |
| RShim never seized | NVI L85 |
| IB vs RoCE capabilities separate; public versioned endpoints | NVI L119 |
| BlueField owns or accesses disks without a host storage service (fsp01 limitation) | MVP §1 L48; §21 L1571 |
| TiKV members' authenticated control traffic; shared PD quorum sizes | MVP §3 L124-L127, L167-L168; §11 L764-L766 |
| Only the CP-019 broker holds TiKV/PD credentials (E-06, 0x0071) | MVP §6 L385, L387 |
| Namespace-scoped mutations use the namespace's private outbox (not the endpoint change path) | MVP §14 L1005 |
| Signed routing/configuration generation | MVP §6 L426 |
| Remote console/CLI perform scoped KMS administration | MVP §3 L140 |
| Agent does evidence collection; nv-stxctl local console and remote CLI | MVP §3 L170, L173; §15 L1071 |
| Integrate with existing DPF/network/fleet owner; DTS stays in the platform baseline | MVP §3 L212, L214 |
| One card is one failure domain | MVP §3 L223 |
| LB-only instance never acquires storage DEKs | MVP §10 L708 |
| Optional future locality-aware HTTPS client | MVP §12 L924 |
| One producer shard per active rack-local LB; disjoint assignments | MVP §16 L1143; §18 L1315 |
| Stage deliverables and exit evidence used by §9 | MVP §21 L1560-L1573, L1582; COV L51 |
| Every key-bearing hop verified; PQ profile named | MVP §23 L1682 |
| Plan-review updates incorporated (0-RTT disabled, pre-auth budgets) | MVP §23 L1696 |
| TLS/authentication/namespace authority independent of transforms | MVP §23 L1704; MKT L760; CPD L55; CONF L19 |
| NVIDIA profiles need explicit ownership and truthful TLS/RDMA/telemetry coverage | MVP §23 L1740; CPD L173 |
| Names are aliases, not authority | ADMIN §3 L98 |
| Tenant installation egress ceilings | ADMIN §5 L165; MKT L355 |
| Recovery surface is part of the always-running host; physical prerequisites stay environmental | ADMIN §9.4 L322 |
| Worker limits independent of Rust safety; synchronous remote hooks meet their contract | MKT L117, L220 |
| Shared-listener same-name namespace tests | MKT L756; CPD L242 |
| Core absent/dormant/enabled-empty network comparison | CPD L261; MKT L771 |
| Physical BF3/BF4 adapter coexistence tests | CPD L183 |
| `N/endpoints`; CP-021 endpoint/credential/TLS configuration publication | COV L36, L121 |
| Contract versioning frozen at M0 | COV L63 |
| Footprint counters without unsolicited traffic | COV L85 |
| No per-plugin HTTP server; console registration and channel | COV L141, L144 |
| System package/install routes on the direct node endpoint | PCFG L56 |
| Containment through `EnforcementProposal` executed by the owner | NVI L130 |
| Confidential direct node addresses relay or host an admitted service | CONF L183 |
| Pre-auth exhaustion before namespace identity; relay hop and mutual consistency; QUIC DATAGRAM; 0-RTT replay | CHECK L64, L99, L224, L251 |
| External services through admitted Rust connectors; development mode keeps TLS and endpoint identity; console holds registry credentials | DIST L15, L53, L113 |
| Native product providers outside the host supervisor's failure boundary; CP-023 extends the router by bounded typed dispatch across that boundary; management host separate from provider processes | CPD §1 L45; ADMIN §1.1 L44; MVP §20 L1416 |
| Fast publisher is a resource-bounded companion of the TLS/S3 role | MVP §16 L1141 |
| Baseline service may colocate with an lb node under its own budget; checkpoint route avoids sole dependency on one fast publisher | MVP §16 L1151 |
| KMS sends peer evidence and bootstrap checks to the verifier; signed scoped admission result back | MVP §3 L144-L145 |
| After enrollment the agent keeps mutually authenticated management connectivity and receives signed desired state covering networking | MVP §15 L1027 |
| Administrative scope never follows an unverified route or header | MVP §15 L1045; ADMIN §2 L85 |
| 0-RTT disabled on every endpoint configuration; tickets per endpoint certificate generation (0.5 `tls.s3` builder) | MVP §12 L854, L866, L868; SEAM-13 §3.18 rules 1-3 |
| Hybrid key exchange is a preference for ordinary S3 clients, never required (0.5 `tls.s3` groups) | MVP §10 L730 |
| `tls.s3` TLS 1.3 only in 0.5, ALPN `http/1.1` | SEAM-07 OD-S3-05 (open), OD-S3-04 (a); [PROPOSED] |
| `tls.mgmt`: node identity with or without SNI, ALPN required, no resumption (INV-NET-38) | SEAM-12 owner rulings, 3 November 2026 (recorded in PR #479); [PROPOSED] |
| Bed-file resolver only in a `bed-file-identity` build (INV-NET-37) | XO ruling, 3 November 2026; SEAM-19 §3.10; [PROPOSED] |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-12/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze |
| 0.1 | 31 October 2026 | Verification pass (no ID renumbered): corrected citations (verifier self-approval to MVP §3 L169, platform baseline to L212/L214, M0 exit evidence to L1570, COV L63) and over-tagged [ARCH] statements (KMS mutual TLS, direct-HTTPS listener, endpoint discovery, never-change scope, pre-auth scope, saturation bounds, WebTransport credential headers); removed invented vendor detail (cuObject DC target and token addressing, TiKV status port, HAProxy check semantics now qualified in M0, backup transfer protocol); removed nv-stx-agent as a KMS data client and moved BMC evidence collection to the agent by default; added listeners 0x0005 `svc.supervisor` and 0x0006 `agent.admin.local`; aligned `kms/local.sock`; added coverage for missing architecture facts; rewrote §9 for fsp01 limits; added INV-NET-33..36, CT-NET-38..45, OD-NET-19..22 |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (no ID renumbered): CP-020 listeners moved to `nv-stx-provider@cp-020` and CP-023 to `nv-stx-provider@cp-023` (never nv-stx-agent); 0x0004 renamed `cp020.telemetry.checkpoint`; OD-NET-08 and OD-NET-21 decided; added listeners 0x0007 `agent.mgmt.cluster` (7445), 0x0062 `ext.provider.local`, 0x00A0 `tel.collector.local`, 0x00A1 `tel.baseline.view` (7449); `verifier.api` on `nvid/1` under `tls.service` with pre-admission `MK` sessions; egress E-19..E-22; SEAM-13 profile column, ticket rule per SEAM-13; ingress group as SEAM-11 record with NET `IngressGroupNet`, `ListenerRef`; `PreAuthBudgets`/`SourceKey` from SEAM-21 with NET `ListenerAcceptPolicy`; `NET_*` error names in `net.v1.toml` plus `NET_MISDIRECTED`; codegen through `cargo xtask codegen`; OD-NET-16 prefixes `ig`/`fr`/`xg`; `agent.admin.local` carries the LocalOnly routes; SEAM-09 §3.13 citation |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: OD-NET-16 closed on SEAM-02's allocation (NET 0x00F0-0x00FF, `ig` 0x00F0, `fr` 0x00F2, `EgressGrantId` = EXT 0x0049 `xg`, 0x00F1 unused); `security_profile` is `(NamespaceProfileId, ProfileVersion)`, not `ProfileRef`; readiness generations are JSON decimal strings (`InstanceGeneration`, `ConfigGeneration`); §3.8.5 keys mapped to SEAM-03 infrastructure families and endpoint change via `RoutingGeneration` `0x06`, not the outbox; no `nv-stx-net` → `nv-stx-admission` edge (SEAM-01 OD-WS-19 (a): NET `PreAuthLimits` and `SourceKey` with a shared fixture, CT-NET-18); CP-001 is a plugin and `ResourceOwnerRef` comes from `nv-stx-types` (OD-WS-20 (b)); agent and CP-023 removed from `storage.rpc*` and E-06, new listener 0x0026 `storage.broker.local` and OD-NET-23 for the CP-019 broker path (E-22); `nvwrk/1` corrected to `nvwk/1`; `nvstx_net_*` metric and `net.*` audit-kind rows in SEAM-18's registries; `LocalOnly` routes placed as SEAM-17 §3.10.4 (0x0002 for `node-root`, 0x0006 only development enable/disable; "local core enable" removed) in 0x0002, 0x0006, §2, INV-NET-36, CT-NET-45; CLI verbs under `cluster`/`namespace`/`node` groups; `svc.supervisor` has no SEAM-08 heartbeat; 0x0007 gated on the SEAM-17 OD-MGT-19 (a) selection, `RoleAssigned(DeploymentRole)` with `TelemetryBaseline`/`RackTelemetryPublisher`; stale requests replaced by citations (SEAM-13 `frontend` identity, SEAM-21 `UnixUid`, SEAM-17 `NodeNetworkConfig`, SEAM-19 layout); `EndpointRef` alias deleted; `ProviderProcess(ProviderUnit)` replaces `CpId`; egress E-23 (cluster `KmsAdmin` hop) and E-24 (console `transport.direct`); `s3` pre-auth values from SEAM-07 §3.3 and new `kms` class from SEAM-22 §3.24; OD-NET-19 defers to SEAM-13 OD-ID-05; PD quorum citation MVP L168; service names marked as product-owner decision |
| 0.1 | 31 October 2026 | Cross-seam adjudication (compat-relay binding, SEAM-09 §3.15, SEAM-08 §3.9/§3.23): listener 0x0023 peer authentication adds the `PayloadChannelBind` token check; E-08 adds `storage.xfer.compat` for TL-03/TL-04 under an explicit compatibility profile; no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): `project()` returns SEAM-07's `EndpointAliasBinding`, declared in `crates/nv-stx-net/src/endpoint.rs` with SEAM-07 §3.5 owning its name and field list (§3.8.6, §3.19, §11, header, §13); `EndpointBinding` names only SEAM-02's `(EndpointId, EndpointGeneration)` pair; the §3.8.1 `state` row points to `EndpointAliasBinding.state` |
| 0.1 | 31 October 2026 | Cross-seam reconciliation (no ID renumbered): `console.api` moved from `tls.mgmt` to the new TLS policy `tls.console` (SEAM-13 `console-tls-v1`); `tls.mgmt` keeps `agent.mgmt` and `agent.mgmt.cluster`. Management-plane identities now mirror SEAM-13 §3.13.1: E-21 and E-23 are dialled by `nv-stx-provider@cp-023` with the `svc` leaf `plugin-worker/q/cp-023`; E-20 uses the `svc` leaf `agent` for its own `node_id`; the `agent.mgmt.cluster` server certificate follows SEAM-13 OD-ID-23. Rows 0x0001, 0x0007, 0x0050, E-01, E-20, E-21, E-23, §3.4 and §11 SEAM-13 updated |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): `NET_PREAUTH_EXHAUSTED` retired before first use, row kept in §6 so NET ordinals do not shift; `PreAuthGate::on_accept` and `begin_handshake` exhaustion raises SEAM-21 `ADM_PREAUTH_BUDGET` (SEAM-21 §6.1; SEAM-20 §3.6), with no new crate edge (§3.7 rule, §11) |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: compat-relay `PayloadChannelToken` binding on 0x0023 and E-08 compat legs (SEAM-09 §3.15); CP-019 broker protocol is SEAM-03's (OD-MD-09 (a)), not `nvrpc/1` (SEAM-08 OD-RPC-18 default (b)) in 0x0026, E-22, §11 SEAM-08 and OD-NET-23 (still open, default unchanged); new listener 0x0063 `ext.provider.mgmt.local` (agent-only `nv-stx.mgmt-handler.v1` session to providers hosted by nv-stx-lb or nv-stx-storage; header, §2, §3.3, §3.4, INV-NET-05, §9 DEV-3, §11; group 0x0060-0x0063, next free 0x0064); `EndpointAliasBinding` naming; `tls.console` and SEAM-13 §3.13.1 management-plane identities; `NET_PREAUTH_EXHAUSTED` retired in favour of SEAM-21 `ADM_PREAUTH_BUDGET`; §11 SEAM-17 records the OD-MGT-19 cross-card dispatch relay as to be settled with SEAM-13; no ID renumbered or reused |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; §12 OD-NET-04 closed at (a) by operator decision, 31 October 2026 (D16): namespace-scoped contexts inside pooled nv-stx-lb instances, with MVP §9 L611 "namespace-private load balancer" read as that context (interpretation, MVP text unchanged; same decision as SEAM-08 OD-RPC-03 and SEAM-11 OD-TOP-01); §14 trace row added for the reading. D16 is the only decision routed to this seam and no M0 §11 recommendation applies here; version unchanged (0.1, pre-freeze draft); no ID added, renumbered or removed |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): flood, drain and pre-auth micro-benchmark run control (§8 thermal note, §9 M0 row, CT-NET-17 level cell) follows D25 (`card-guard` heartbeat, throttle-signal pull-back); the OD-NET-09 qualification target names the D26 pin (DOCA 3.5.0098; default otherwise unchanged); the 30-minute idle captures are measurement windows and stay; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | WP-M0-07 Gate A pass (lane nv-stx; M0 stage plan Gate A table, D20): OD-NET-05 (a) (same answer as SEAM-17 OD-MGT-07, SEAM-17 0.4), OD-NET-14 (the rule; the DEV-0 probe selects `oob_net0` or the declared collapse) and OD-NET-18 (TLS 1.3 only for non-S3 listeners) closed, each row keeping its default text. OD-NET-06 stays open: its input, WP-M0-04 task 5's port and listener conflict table, is NO_DATA until the post-upgrade fsp01 listener inventory is committed (`WP-M0-04-baseline-ownership-design.md` Task 5). No listener, port, invariant or test changed |
| 0.3 | 2 November 2026 | D35 contract PR (a), by lane nv-stx. Operator directive D35 and the XO decisions D35.1, D35.3, D35.4 and D35.5 (MVP §24) add the `generic-host` deployment profile beside `bluefield`, defined once in SEAM-19 §3.28; D35.2 is pending, so `generic-host` is for development and test only, with the development KMS only. New §3.20 lists this seam's BlueField-only statements and how each reads in `generic-host`: TCP control is unchanged; there are no `Fabric` or `ClientRdma` planes, and their listeners are absent and never rebound elsewhere (INV-NET-01, the absent-plane rule); the OOB `Management` plane becomes a management subnet or VPC subnet; the network owner becomes the host firewall or the cloud security groups, which nv-stx still never changes itself; the `Platform` plane is empty; an "lb BlueField" reads "an lb node"; and the dedicated KMS card rules and their debug, RShim and BMC admission checks stay `bluefield`. The §2 network-owner row, the `Management`, `Fabric`, `ClientRdma` and `Platform` plane rows, the two §3.2 network-owner rows, the §3.12 lb publisher row and the two §3.14 KMS card rows carry a profile marker. No listener, port, ID, invariant or test is added or renumbered. No BlueField rule is relaxed. The rules tagged "D35 item 2" (refusing a fabric plane on a generic node, the generic transport profile on `storage.xfer.compat`, the firewall expectations for a generic host) are not implemented yet |
| 0.4 | 3 November 2026 | The NET error fragment, by lane nv-stx2 on the XO's order, with SEAM-20 0.15 (0.13 went to SEAM-17's `mgt.v1.toml`, #469, and 0.14 to the `ErrorStatus` wire form, #462): the WP-D0-03 DEV-0 runner (#455) refuses a negative whose expected guard is not an Active SEAM-20 code, and no `NET_*` code was registrable because §6 gave free-text retry and no kind (SEAM-20 §3.6; Milestone A). §6 gains a `Kind` column (a SEAM-20 §3.3 public code) and a `Retry` column (a §3.10 `RetryClass` name) for every live row; the owner's free-text retry notes move into "Surface". `schemas/errors/net.v1.toml` (domain `0x0C`) registers the 25 live codes, ordinals 1-26 in table order with ordinal 7 a `[[reserved]]` ordinal for the retired `NET_PREAUTH_EXHAUSTED` (the retired row now says so, replacing "listed with `status = "retired"`": the name is never registered, as for SEAM-07's ordinal 31), effect `none`, messages naming no address, interface, host, endpoint or tenant. Four picks of the reviewed plan were changed after checking them against SEAM-20 §3.3: `NET_BIND_PLANE_UNCONFIGURED` is `dependency_unavailable`, not `feature_not_installed`, because ADMIN §1.1 L42 reserves `feature_not_installed` for known functions whose provider package is not installed and gives `dependency_unavailable` to configured functions with a missing dependency (here the plane binding); `NET_BIND_PORT_IN_USE` is `state_conflict`, not `resource_exhausted`, because §3.3 `resource_exhausted` is an exhausted nv-stx reserve (state, audit, journal, spool), while a port held by another process is host state that forbids the bind; `NET_TLS_SNI_UNKNOWN` is `misdirected` (retry `no`), not `protocol_violation`, because a well-formed ClientHello naming an endpoint this member does not serve is §3.3's "reached a member or endpoint that does not serve it", not a malformed message; `NET_ENDPOINT_CERT_COVERAGE` is `state_conflict`, `after_change`, not `precondition_required`, `no`, because §3.3 `precondition_required` is a missing `If-Match`, revision or lock token (management 428), while SAN coverage is endpoint state that forbids the `Pending` → `Active` transition until a covering certificate is installed. `NET_TLS_CLOCK_UNTRUSTED` is `freshness_unavailable`, `backoff`, the class of SEAM-13's `ID_TIME_UNTRUSTED` (#460): trusted time usually returns without an operator change, when the time source synchronises (XO direction, 3 November 2026: match ID unless there is a reason to differ; none was found). `NET_MISDIRECTED` keeps SEAM-20's classification (`misdirected`, `client_restart`). Five rows' free-text retry did not name a class, and the class chosen changes what a caller may do: `NET_ENDPOINT_NOT_ACTIVE` was "not retryable" and is now `misdirected`, `client_restart`, because its surface is SEAM-07's `421`, which tells the client to start again on a new connection, the same as `NET_MISDIRECTED`; the server still never retries it. `NET_TLS_HANDSHAKE_TIMEOUT` was "retryable" and is now `client_restart`: the client may reconnect, and the server never replays. `NET_FRONTEND_DRIFT` was "alert" and is now `stale_generation`, `refresh`: the reconciler re-renders from desired state. `NET_TELEMETRY_UDP_UNAVAILABLE` was "degraded" and is now `dependency_unavailable`, `backoff`: 1 Hz telemetry continues while the fast channel is retried. `NET_TLS_CLOCK_UNTRUSTED` (above). "Operator" became `after_change` where an operator change to host or endpoint state clears the condition (plane, address, port, MTU, certificate coverage), and `no` where the request itself must change. No listener, port, ID, invariant, test or open decision changed; `crates/nv-stx-net` `SEAM_VERSION` 0.4 |
| 0.5 | 3 November 2026 | Listener TLS builders for `tls.mgmt` and `tls.s3`, by lane nv-stx8 taking over #479 on the XO's order ("add the tls.s3 row with the bed-file cert resolver, finish the SEAM-12 doc items"), under the SEAM-12 owner's rulings of 3 November 2026. §3.6: `ServerIdentity::{Endpoints, Node}`; `tls.mgmt` Resumption "None" and ALPN required (new INV-NET-38, CT-NET-47); `tls.s3` built TLS 1.3 only (rustls without `tls12`; OD-S3-05 stays open), ALPN `http/1.1` (OD-S3-04 (a)), hybrid-first groups, early data 0, one ticket rotator per configuration (1 h keys, 2 h acceptance, 7200 s advertised, inside SEAM-13 §3.25's 4 h); the SNI rule scoped to endpoint listeners; the withheld-certificate alert is `access_denied` with the pinned rustls 0.23.46 (M0 qualification; target alerts unchanged; §6 `NET_TLS_SNI_UNKNOWN` note); the bed-file `CertResolver` behind the `nv-stx-net` feature `bed-file-identity`, forwarded only by nv-stx-lb's feature of the same name (new INV-NET-37, CT-NET-46). §3.19: the real `tls.rs` API (`CertResolver::resolve(&str)` interim key, `NodeCertSource`, `server_config(policy, identity)`, `TlsConfigError`), `TicketScope` removed, `src/tls/bed_file.rs`. §10: CT-NET-13, -14 and -30 gain unit levels. Review fixes: each `tls.s3` ticket key refuses to decrypt once older than 2 h on the monotonic clock (the rustls rotator rolls only on use, so an idle configuration's `previous` key alone would open older tickets), and the bed resolver checks the key owner against the effective uid of `/proc/self/status`, as nv-stx-lb does (never the owner of `/proc/self`, root for a non-dumpable process). §14 rows. No listener, port, egress row, error code or open decision changed; `schemas/errors/net.v1.toml` changes only its version header; `crates/nv-stx-net` `SEAM_VERSION` 0.5 |
| 0.6 | 4 November 2026 | `nv-stx-net` hosts SEAM-13's one process-uid reader (lane nv-stx7, the SEAM-13 owner, with SEAM-13 0.24, #571; HELD for nv-stx, the SEAM-12 owner; the bed-file swap reviewed by nv-stx8; XO ruling of 4 November 2026). §3.19: the layout row `src/proc_ids.rs` and a paragraph. The module holds `ProcessIds`, `parse` (crate-private), `current()` and `owner_rule`, for SEAM-13 §3.5 item 1 (INV-ID-58). It sits here for layering only, the rule and its text are SEAM-13's, and it is the crate's one reader of the process's uids (`/proc/self/status`, `overflowuid`); `tls::bed_file` still reads its own chain and key files. §3.6 and CT-NET-46: the bed-file resolver's owner check moves onto it. `euid_from`/`process_euid` are removed; an unreadable source or an unmapped uid is `KeyOwnerUnknown`, and `NotOwner` is `KeyOwner`. #479's tests keep every assertion, now through `proc_ids::parse` and `check_key_meta(…, ProcessIds)`, with one added DENY (an unmapped view refuses a key that reads as its own). **Correction:** 0.5's reason "never the owner of `/proc/self`, root for a non-dumpable process" did not reproduce: re-measured on kernel 7.0, the `/proc/self` directory reads 1000 for a non-dumpable process, and only `/proc/self/status` reads root. The measured reasons are SEAM-13 §3.5's. No listener, port, egress row, error code or open decision changed. This PR writes no version stamp (0.6 pending stamp, SEAM-01 0.57's fragment rule): the Version row, the catalogue, `crates/nv-stx-net` `SEAM_VERSION` and the `schemas/errors/net.v1.toml` header (and so `nv-stx-errors`' generated `net.rs` line 1) are the stamp PR's to write |
| 0.7 | 5 November 2026 | WP-D0-05 S4c-1 (lane nv-stx3; HELD for nv-stx, the owner; version XO-assigned 5 November 2026, after #571's 0.6; with SEAM-01 0.63, SEAM-02 0.31, SEAM-18 0.11 and SEAM-20 0.26 in one contract PR, and SEAM-17 0.16 in its own). Text only; no listener, ID or code changes. (1) **§3.3 row 0x0002 `agent.mgmt.local`:** the claim-info route is `POST /local/v1/node/claim-info` (was `GET`): it renews the claim secret and returns the new one once, so it is a mutation (SEAM-17 0.16 §3.10.5; plan item P9, approved by nv-stx on 4 November 2026, who approved this route-list edit). It stays `RouteClass::LocalOnly`, reachable only by a uid-0 peer mapped to `node-root`; INV-NET-36 and CT-NET-45 name the route without a method and are unchanged. (2) **§3.4:** a planned-work note for S4c-2 (nv-stx ruling Q-B, 5 November 2026): the `Binder`'s unix half and a sealed `PeerCred` in the new L0 crate `nv-stx-peer-seal`, owned by this seam. The crate's contract text lands with the crate; nothing here describes it as present |
| 0.8 | 5 November 2026 | WP-D0-05 S4c-2a. Lane nv-stx3 drafted it for nv-stx, the SEAM-12 owner, and it is HELD for nv-stx. The XO assigned the version on 5 November 2026. It implements nv-stx's rulings of that day: P2, P3/Q-B, Q2, M5, and Q1 as revised (chown to a group the agent is a member of, not a setgid directory). It is stacked on #571 (SEAM-12 0.6 `proc_ids`) and follows #649's 0.7. It is also the sealed-credential part of SEAM-14 0.19 §3.19 S4-1; `from_peer`, the listener id and `for_test` arrive with S4c-2b. After nv-stx7's #670 review (MED-1, MED-2): `PeerCred` is neither `Clone` nor `Copy` (one credential per accepted connection), and step 2's directory verdict refuses an unmapped view (SEAM-13 INV-ID-58) first, whatever the owner.<br>**New §3.3.1:** the owner, group and mode of the agent's three local sockets: 0x0002 `agent/mgmt.sock` (nvstx-agent:nvstx-admin 0660), 0x0003 `agent/recovery.sock` (nvstx-agent:nvstx-recovery 0660) and 0x0006 `agent/admin.sock` (0600, no group). They restate SEAM-19 §3.9. The new field `ListenerSpec::socket_mode` carries the mode. A `Local` row with no mode is refused by the unix `Binder`. The table is a sub-table so that the ten-column §3.3 table, which other seams' tests parse, is unchanged.<br>**§3.4, the unix half of the `Binder`:** steps u1-u8 of `bind::bind_unix`. The mode comes from the registry. The socket's directory must be ours, and it and every directory above it up to the runtime directory must be no symlink and writable by neither group nor others (`chmod` follows a symlink, so a group member of a `0o775` directory could otherwise swap the socket and have `chmod` change the target), which closes the race between `bind` and `chmod`. The runtime directory must be absolute, the plan's path relative, and both in plain form (no `.`, `..`, repeated or trailing `/`; a trailing `/` would make `lstat` follow a symlink). Each directory's verdict, the verdict on an existing inode and the final verify are pure functions with table tests. A path is checked with `lstat` before any connect. A stale socket is unlinked only when it is ours and a nonblocking probe gets `ECONNREFUSED`. A live socket, including one with a full backlog (`EAGAIN`), is refused (`NET_BIND_PORT_IN_USE`). One binder per path is the caller's duty. The unix half is Linux only. The sequence is socket, bind, `chownat(AT_SYMLINK_NOFOLLOW)`, chmod, an `lstat` verify, then listen. The kernel's `EPERM` is the membership oracle, with no `CAP_CHOWN`. `read_group_gid` is a pure `/etc/group` reader that fails closed and refuses gid 0 and 4294967295. Each accepted connection carries the sealed `PeerCred`.<br>**§3.19:** the new module `bind/unix.rs` (rustix `net` and `fs`, no `unsafe`), and the crate `nv-stx-peer-seal` (L0, `no_std`, no dependencies, `seams-owned = []`). It holds `PeerCred { uid, gid, pid: i32 }` with private fields and one constructor, `from_socket_peer(NetSeal, …)`. That constructor is nv-stx-net's alone: nv-stx-net never re-exports the seal, so rustc refuses it in a package without an edge to the crate; SEAM-01 0.68's confinement row limits those edges; and check-layers CT-WS-72 refuses the name `NetSeal` and the constructor's textual routes in every other package. The seal has two locks (a private field and `#[non_exhaustive]`); `unsafe` forgery is the stated limit, confined by SEAM-01's unsafe allowlist. `for_test` arrives with its first grantee, S4c-2b.<br>**§6:** `NET_BIND_SOCKET_UNSAFE` (27; `permission_denied`, `after_change`) and `NET_BIND_SOCKET_FAILED` (28; `dependency_unavailable`, `backoff`) take the next free ordinals SEAM-20 §3.6 names. They are registered in `net.v1.toml` with fixture lines. SEAM-20 needs no change: its §3.6 sentence on "25 live codes (ordinals 1-26)" records its 0.15 registration, and §3.6 accepts SEAM-12's later codes as written.<br>**New INV-NET-39** (the sealed peer credential) **and INV-NET-40** (a local socket is reachable only once its owner, group and mode are final). **New CT-NET-48** (the unix `Binder` on a real kernel, both halves) **and CT-NET-49** (§3.3.1 checked against SEAM-19 §3.9, the agent unit and `sysusers.d`, then the shipped `RuntimeDirectoryMode=` binding and looser directories refused).<br>**Owning crates** (nv-stx's #670 review, item 1): the header row adds `crates/nv-stx-peer-seal/`, specified here but declared `seams-owned = []`, so it carries no `SEAM_VERSION` (SEAM-02's wording for `nv-stx-mint-seal`).<br>**Stated limits in §3.19** (#670 review): inside nv-stx-net, "only `bind/unix.rs` builds a `PeerCred`" is held by review, because CT-WS-72 exempts the whole crate. Until the rustix pid-0 hypothesis is tested, a `bind_unix` caller shares the host pid namespace. That applies to every caller, not only the agent; SEAM-19's deployment rule is owed by its owner. |
| 0.10 | 5 November 2026 | WP-D0-16 P5-3d-2 (lane nv-stx8, co-owner; HELD for nv-stx, the other owner, who confirms at review, per the XO's ruling Q3 of 5 November 2026; the version is fixed at the rebase that ends the draft). Text only. **§3.8.6:** a bed-interim note. Until the endpoint subscription and `project()` exist, nv-stx-lb's endpoint view on the bed is the `identity.files.endpoints` fixture (`nv-stx.lb-endpoints.v1`; SEAM-03 OD-MD-29). It is loaded only in a `bed-file-identity` build on a `dev-<id>` trust domain. It is an lb-local stand-in, not an `EndpointAliasBinding`, so `project()` stays its only producer. It carries a subset of §3.8.1's fields (no `styles`, `security_profile`, `exposure`, `tls_identity` or port). No match is a post-handshake 421, never a default namespace (INV-NET-25), because the resolver and the fixture do not share one source yet (SEAM-07 0.7 §3.2). The launcher must match storage's bed endpoint identity. No listener, ID, code or schema change |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 11 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 8 November 2026 | §3.6 records the operator's q44 ruling R-C of 7 November 2026 20:07: kTLS for nv-stx-lb's client connections (`tls.s3`), the session keys to the kernel, the private key staying in the lb (key custody unchanged), and a recorded userspace-TLS fallback where kTLS is unavailable; not on main yet (main's `lb.s3` is userspace rustls; the kTLS path is #1184, open); clarified in place at 1.0 |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1122, #1170 and #1171: §3.5 (the card's pre-auth create on console.api, the console_url origin note, an egress row for the card's channel dial) and §3.6 (console_server_config with an optional client verifier, ALPN on 0x0050). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1594 (S4.17, lane nv-stx7): §3.3 row 0x0004 `cp020.telemetry.checkpoint` names its accepted peer, a collector's `plugin-worker/q/cp-020` leaf, admitted through SEAM-13 §3.15 `admit_service_peer`. No new listener, INV, CT or OD. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | §3.3 notes: `storage.broker.local` (0x0026) as built by merged #1390 (S4.2 slice c, lane nv-stx5): bed-only (`bed-config-source` with a META host), `<runtime>/mdbroker/broker.sock` 0660 in `mdbroker/` 0750, bed group the process's effective gid (`nvstx-mdadmin` owed), sealed `SO_PEERCRED` same uid = `ServiceRole::Agent`, others closed unread, ≤ 8 connections, 2 s I/O, 1 s per call; the deviation R-06 of merged #1319 (the user-level PDK console listens on 8443, not 443); and the `agent.admin.local` (0x0006) note lists the core update (#1473) and trust reprovision (#1249) routes beside development enable and disable. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | `.yaml` registry mentions follow #1396 (f323dfcb3): metrics.v1.toml. The header's schemas row, §6's metrics paragraph, §11's SEAM-18 row and §13 name SEAM-18's `schemas/telemetry/metrics.v1.toml`; history rows keep their wording. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | §3.3 Notes: `console.pdk.local` (0x0051) as built (#1276 WP-D1-01 T7, lane nv-stx4, on main through combined B 6685fa674). Only a pdk-role console binds it, at `<state_dir>/run/pdk.sock`, mode 0600, through `bind_unix`, with an own-uid 0700 `run/`. The peer uid must equal the console's, in addition to the session bearer. The spec is built by the console and is not yet in the registry TOML or §3.3.1. The stdio form is not built. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | §3.5 E-01's exact allowlist: the device-authorization redeem route is live since slice 3b (#1153, `services/nv-stx-agent/src/mgmt/console_contact.rs` `redeem`, called from `console_poll.rs`; SEAM-23 §3.4.4), not "declared only" (docs PR B chunk 8 review MED; folded in from #1293, docs b10, which stayed on its base branch). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Operator ruling q78 (9 November 2026: remove debugger support completely; XO order, adversary panel M0, 10 November 2026). PDE L117 no longer describes on-demand GDB/LLDB over SSH; it now records that nv-stx has no live debugger. §3.3's "no debugger listener" bullet drops the live-core-stepping clause and the CPD L27/MKT L547 restart citations it carried, and cites PDE L117 for "no live debugger"; the §7 row "Native debugger transport never exposes a public port (GDB server has no built-in authentication)" is deleted, because its subject is gone. INV-NET-20 (no public debugger port, debug relay or additional listener) and its citations are unchanged. No ID, listener or test changes. Clarified in place at 1.0 |
| 1.0 | 10 November 2026 | Daily docs 20261110. §3.3: `agent.mgmt.local` (0x0002) also serves one `/v1` path to a uid-0 peer, the `LocalOnly` console unregister `DELETE /v1/system/console-bindings/{binding_id}` (#1664, f65aba775); a non-root peer gets 403 `MGT_LOCAL_ONLY_OPERATION`. §3.18 fsp01: the network move of 9-10 November 2026 (point-in-time): `oob_net0` is 192.168.20.55/24 and the live management bind is 192.168.98.2:7443 on the SF `enp3s0f0s0`, recorded as OD-NET-14's declared Management+Frontend collapse (a development-profile choice); the fsp01 example gains the `[[collapse]]` entry. No contract change; clarified in place at 1.0 [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: SEAM-12 rows whose code is on main, recorded as built; section text follows in the seam document (S4.21, the 30 Hz WebTransport racks feed on in the shipped build; SEAM-12 owner nv-stx8; XO decision (b) of 15 November 2026; code #2576). (1) §3.3: listener row 0x0013 `lb.telemetry.wt` is in `schemas/config/net-listeners.v1.toml` (`:71`): service `provider:cp-020`, plane management, transport `udp-quic`, ALPN `h3`, default port 7446, TLS policy `tls.quic`, pre-auth class `telemetry`, condition CP-020 installed (the `RackTelemetryPublisher` role and publisher assignment the §3.3 row names are not checked yet: no assignment authority, SEAM-18 OD-TEL-20). The registry's service column gains the form `provider:<unit>`, a provider process `nv-stx-provider@<unit>`, checked with the `ProviderUnit` naming rule (`tools/xtask/src/net_registry.rs`); `telemetry` joins the pre-auth class list (`s3 \| mgmt \| service-mtls \| kms \| local \| telemetry`). CP-020 takes its default port from the row and still refuses a wildcard address or port 0; CT-NET-05 holds the row to §3.3's cells. (2) §3.7, the `telemetry` class as built in CP-020 (`providers/cp-020-rack-telemetry/src/fast.rs`): at most `MAX_PREAUTH` = 128 connections in pre-auth at once (2 × the session-slot cap `MAX_SESSIONS` = 64; over the cap a connection is refused before its handshake); `PREAUTH_DEADLINE` = 2 s covers the whole pre-auth phase (handshake, CONNECT/accept, first bidi stream, hello; compile-time checked inside SEAM-18's 5 s hello bound), after which the connection is closed and no slot is taken; a session slot is taken only after the hello's ticket verifies (a full table closes `0x0108`); an Initial from an unvalidated address gets a stateless QUIC Retry and takes no pre-auth slot. There is no per-source pre-auth limit yet (the #2576 review MINOR: one real host past Retry can fill 128). These replace, for this listener, the §3.7 table's `telemetry` row values (256 sessions, 16 per console identity, 32 handshakes, 8 per source, 5 s first byte, 10 s handshake) until the row is reconciled. No new INV, CT, OD or listener ID; clarified in place at 1.0. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
