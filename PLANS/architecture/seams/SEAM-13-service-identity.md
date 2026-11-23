# SEAM-13 Service identity, mTLS, device attestation and admission

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-13 / service-identity / ID |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-service-identity/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-verifier** (owner: device-evidence verification, `AdmissionPolicy` evaluation, signed scoped admission decisions, service-identity certificate issuance, revocation feed; never approves its own requester; holds no key-custody credentials). **nv-stx-agent** with its built-in management host (card activation identity: `NodeId` and the card management key; evidence collection and relay; service CSR relay; identity floors in the host journal; per-role readiness gating; the local side of console enrollment; cannot approve its own attestation). **nv-stx-lb** (service identity `lb`; holds namespace endpoint TLS identities through `EndpointIdentity`; mTLS client to nv-stx-storage, the CP-019 adapter and nv-stx-kms; checks admission of every routing candidate and RDMA peer). **nv-stx-storage** (service identity `storage`; mTLS server for LB and peer storage; holds the CP-019 metadata-plane client identity; hosts the TiKV/PD processes whose identities this seam issues). **nv-stx-kms** (member identity `kms`, plus an `svc` leaf with role `kms` used only as a `verifier.api` client and (0.8) the K1 `audit-seal` signer; admitted by already trusted peers plus an independent security-administrator bootstrap; verifies recipient identity and admission at every lease acquisition and renewal; supplies peer evidence to the verifier). **nv-stx-console** (one logical console TLS identity shared by HA replicas; issues card management credentials bound to the card key; never issues service identities, production admission or data keys). **Extension host** (`crates/nv-stx-extension`, inside nv-stx-storage and, with feature `gate`, nv-stx-lb per SEAM-16 OD-EXT-04; never inside nv-stx-agent, SEAM-01 INV-WS-33) and **plugin workers** (local bucket workers never receive service keys; remote workers use admitted service identities). **Provider processes** `nv-stx-provider@<cp>` (CP-005, CP-006, CP-020, CP-023, the reference `AuthenticationProvider` and the SEAM-26 `nv-stx-provider@nvi-*` adapters; each runs with its own explicit `svc` identity `plugin-worker/q/<package>`; CP-023's identity is the peer identity from which CP-019 derives administrative scope). **nv-stx-frontend** (the optional BlueField-hosted HAProxy unit, SEAM-19: holds only a readiness-probe client certificate accepted on `lb.readiness`). **nv-stxctl** (`attestation` and `identity` command groups, `console register`, local `development enable/disable`; shows fingerprints, never private keys). **nv-stx-plugin** and **pdk-mcp** (development trust domain only; `/nv-dev-core` approves exactly one matching enrollment request; never export the card private key). Third parties: TiKV/PD (metadata-plane mTLS identities, not independently attested), HAProxy (readiness-probe client certificate only, no customer TLS keys, not attested), NVIDIA BMC and device firmware (evidence transport and source, never self-authorizing), NVIDIA attestation collateral (certificate chains and reference values), external HSM/KMS, S3 clients and console browsers (declared non-NVIDIA trust policies) |
| Owning crates | `crates/nv-stx-identity` (identity names and codecs, trust bundle, claims model, `AttestationProvider`, `EvidenceSource`, `AdmissionPolicy`, `EndpointIdentity`, `ServiceKeyStore`, decision codec and verification, certificate profiles and CSR handling, rustls configuration builders and peer verifiers, local peer proof, revocation-feed client, identity floors); `services/nv-stx-verifier` (implementing service with `seams-owned = []`, since services own no seam, SEAM-01 §3.2: verifier worker, admission signer, issuing CAs, revocation feed, replicated verifier journal, bootstrap ceremony). (0.25) The hardware evidence formats are implemented by the attestation providers `providers/attest-tpm` (`nv-stx-attest-tpm`, format 4) and `providers/attest-bf3` (`nv-stx-attest-bf3`, format 1), which own no seam (SEAM-16 §3.19.6) |
| Consuming crates/services | `services/nv-stx-agent` (activation, enrollment identity, evidence collection, CSR relay, readiness gating), `services/nv-stx-lb`, `services/nv-stx-storage`, `services/nv-stx-kms`, `services/nv-stx-console`, `crates/nv-stx-kernel` (admission references in capabilities and RequestContext), `crates/nv-stx-rpc` (HELLO identity and channel-binding fields), `crates/nv-stx-transport` (mTLS and Unix-domain sessions, RDMA peer admission), `crates/nv-stx-kms-client` and `crates/nv-stx-kms-proto` (recipient identity), `crates/nv-stx-kms-core` (peer admission before replication/unseal), `crates/nv-stx-console-proto` (enrollment identity fields), `crates/nv-stx-mgmt-api` (admission, trust, certificate and endpoint routes), `crates/nv-stx-auth` (service principals, node-maintenance audience), `crates/nv-stx-extension` (product-service identities, worker identity rule), `crates/nv-stx-telemetry` (audit events, admission metrics), `crates/nv-stx-topology` (inventory association of node and device), `crates/nv-stx-net` (listener bindings), `crates/nv-stx-config` (identity tunables), `providers/cp-019-tikv-metadata` (metadata-plane client identity), `providers/cp-020-rack-telemetry` (publisher identity), `providers/cp-021-s3` (endpoint binding consumer), `providers/cp-023-admin` and `providers/authn-reference` (provider-process `svc` identities), `tools/nv-stxctl`, `tools/nv-stx-plugin`, `tools/pdk-mcp`, `crates/nv-stx-testkit` |
| Machine-readable schemas | `schemas/records/id/claim-keys.v1.toml`, `schemas/records/id/challenge.v1.cddl` (historic since 0.25), `schemas/records/id/challenge.v2.cddl` (0.25), `schemas/rpc/id/attest-collect.v1.cddl` (0.25, SEAM-16 §3.19.6 `Collect`), `schemas/records/id/evidence-bundle.v1.cddl`, `schemas/records/id/admission-decision.v1.cddl`, `schemas/records/id/admission-signers.v1.cddl` (0.22, §3.15a), `schemas/errors/id.v1.toml` (shared with ERR) |
| Planned schemas (created with the code that first needs them) | `schemas/records/id/revocation-feed.v1.cddl`, `schemas/records/id/trust-bundle.v1.cddl`, `schemas/records/id/enrollment-grant.v1.cddl`, `schemas/records/id/admission-policy.v1.schema.json`, `schemas/records/id/reference-set.v1.schema.json`, `schemas/records/id/identity-floors.v1.cddl` (0.26; record `0x8013`, replacing the never-created `identity-floors.v1.schema.json`), `schemas/records/id/cert-profiles.v1.toml`, `schemas/records/id/local-peer-proof.v1.md` (byte layout), `schemas/rpc/id/v1/verifier.proto`, `schemas/rpc/id/v1/verifier-peer.proto`, `schemas/config/identity.v1.schema.json` (shared with DEP), `schemas/records/id/fixtures/` (golden decisions, feeds, bundles; sanitized BF3 evidence fixtures) (all to be created) |
| Architecture sources | MVP §1 (L12, L26, L30, L40); §3 (L124-L146, L155-L190, L206, L212, L218, L234, L242, L248-L256, L258-L283); §4 (L290, L310, L327-L328, L333, L345, L349); §6 (L385, L397, L428, L448); §9 (L611, L613); §10 (L631, L647, L663-L667, L680, L692-L698, L708, L726-L730); §11 (L778); §12 (L828, L846, L854-L880, L900, L934, L950, L956); §14 (L1011); §15 (L1017-L1033, L1073-L1077); §16 (L1095, L1145, L1189, L1193); §17 (L1201-L1208); §18 (L1260, L1295, L1299, L1305, L1323, L1339-L1342, L1350, L1362, L1364); §19 (L1378, L1394); §20 (L1420, L1434, L1445, L1522-L1540); §21 (L1554-L1585); §22 (L1609, L1630, L1645, L1646, L1672); §23 (L1682-L1690, L1744-L1756); ADMIN §1.1 (L21-L46), §1.2 (L54), §1.3 (L58-L74), §2 (L80, L87), §3 (L97), §3.1 (L114-L128), §4 (L140), §5 (L172), §5.2 (L198-L202), §8 (L259), §9.2 (L282), §9.3 (L295, L301), §9.4 (L314-L320), §9.5 (L328-L344), §9.7 (L366); DIST §2 (L27-L37), §2.1 (L51-L65), §2.2 (L69-L71), §3 (L83-L96), §4 (L115-L121), §6 (L148-L155); PDE §1 (L17), §2 (L27-L43), §3 (L56-L68), §4 (L74-L99), §5 (L105), §6 (L135), §7 (L139-L155), §8 (L160-L168); PCFG (L13, L56-L58, L81, L93-L95, L195-L201); MKT (L17, L23-L29, L66, L86, L125-L129, L152, L182-L184, L247, L263, L336, L390, L432-L436, L456, L517-L553, L616, L628, L661-L685, L712, L735-L774); CPD (L17-L29, L37, L49, L55, L159, L178, L183, L198, L250-L265); COV (L23, L35-L36, L48, L54, L60, L79-L87, L136-L148, L163, L215-L241); CONF §1 (L15-L23), §1.1 (L34, L42), §1.2 (L48), §1.3 (L68-L69), §1.4 (L80), §3 (L110-L120), §4 (L142), §5 (L163, L223-L282), §7 (L314-L322), §9.1 (L351-L353), §10 (L357), §12 (L421-L465), §13.2 (L497), §14 (L529-L579), §15 (L613-L625); NVI §2 (L23, L29, L35, L85, L91), §3 (L128), §4 (L146-L148), §5 (L152, L160), §6 (L166, L179); CHECK (L29, L66, L86, L100, L149-L151, L244-L251); FUTURE-FEATURES FF-001 (L60); FUTURE-AI-DATA-CENTER-PLAN §8 (L117); added in review: MVP §3 (L164, L204, L236, L254), §10 (L730), §12 (L956), §18 (L1315-L1316), §21 (L1573, L1576, L1580), §23 (L1686); ADMIN §1.1 (L32), §1.3 (L64); CONF §3.1 (L112-L114), §4 (L142); NVI §2 (L21) |

## 1 Purpose and boundary

This seam defines who every nv-stx process is, how a peer proves it, and what admits a BlueField card and each
service role on it to production work. It covers four identity layers that the architecture keeps separate:

1. **Card identity**: the immutable logical `NodeId` and the locally generated card management key, created at
   activation, used for console enrollment and management TLS (MVP §15 L1017; DIST §3 L85).
2. **Device admission**: NVIDIA hardware evidence verified by `nv-stx-verifier` against approved references and
   policy, producing a signed, scoped, short-lived decision (MVP §3 L258-L283).
3. **Service identity**: one admitted key and certificate per `(node, role)`, associated with the admitted
   device and the role's authorized namespace scope, proved by possession on every peer session (MVP §3 L268).
4. **Endpoint identity**: the namespace-bound customer-facing TLS identities that `nv-stx-lb` terminates
   (`EndpointIdentity`, MVP §4 L328; §12 L866).

[ARCH] The shared kernel owns namespace/service identity binding, scoped capabilities and admission of the configured
trusted providers (MVP §20 L1434; §1 L12); `crates/nv-stx-kernel` therefore consumes the decisions defined here.
[ARCH] These device-admission and identity controls are baseline M0/M1 requirements and need no TEE, owner-controlled
confidential workload policy, protected GPU execution or provider-independent freshness witness (MVP §3 L282; CONF
§1.1 L42); confidential services are additional requirements only for namespaces that select that layer, and their
absence must not block a qualified baseline deployment (CONF §1 L15). `AttestationProvider`, `AdmissionPolicy` and
`EndpointIdentity` are proposed greenfield contracts, not existing implementations (CHECK L149-L151).

```mermaid
flowchart TB
  subgraph Card["One BlueField card (NodeId)"]
    AG["nv-stx-agent<br/>card management key MK<br/>evidence collector, CSR relay"]
    LB["nv-stx-lb<br/>svc identity: lb<br/>endpoint identities (per namespace)"]
    ST["nv-stx-storage<br/>svc identity: storage<br/>CP-019 metadata-plane client"]
    KV["TiKV / PD<br/>metadata-plane identities"]
    PW["plugin workers<br/>(no service keys, EXT worker identity)"]
  end
  BMC["Card BMC<br/>(evidence transport only)"]
  V["nv-stx-verifier<br/>verifier worker | admission signer | issuing CAs | revocation feed"]
  K["nv-stx-kms (dedicated cards)<br/>member identity: kms"]
  C["nv-stx-console<br/>logical console identity + device-management CA"]
  SA["Security administrator<br/>cluster identity root (offline)"]
  AG -- "1 enrollment CSR (MK proof of possession)" --> C
  C -- "management credential bound to MK" --> AG
  V -- "challenge (32-byte nonce for BF3)" --> AG
  AG -- "fetch SPDM evidence (Redfish ComponentIntegrity)" --> BMC
  AG -- "evidence bundle + inventory association" --> V
  V -- "device admission decision" --> AG
  LB & ST & KV -- "per-role CSR via agent" --> AG
  AG -- "service admission request" --> V
  V -- "service decision + certificate" --> AG
  K -- "peer evidence, bootstrap checks" --> V
  V -- "signed scoped admission result" --> K
  SA -- "root signatures: verifier members, issuing CAs, trust bundle, bootstrap admission" --> V
  LB <-->|"mTLS (svc plane)"| ST
  ST <-->|"mTLS (metadata plane)"| KV
  LB & ST <-->|"mTLS + hybrid PQ (kms plane)"| K
```

**What crosses this seam**

| # | Item | Direction |
|---|---|---|
| 1 | Card activation identity record: `NodeId`, management public key, fingerprint, key epoch | agent → console, verifier, inventory (TOP), operator |
| 2 | Identity fields of console enrollment: proof-of-possession CSR, console trust pin, management credential profile, binding and credential generations, rebinding identity checks | agent ⇄ console (flow owned by CON) |
| 3 | Trust bundle: cluster identity root, per-plane issuing CAs, verifier member signing certificates, revocation-feed signer, development-domain separation | verifier → every service |
| 4 | Challenges and device evidence bundles, with claim classes | verifier ⇄ agent (⇄ BMC) |
| 5 | Admission policies and reference sets (security-administrator authorized) | management → verifier |
| 6 | Device and service admission decisions (signed, audience-bound, short-lived) | verifier → agent, peers, nv-stx-kms |
| 7 | Service certificates (svc, metadata and kms planes) and their CSRs | verifier → each service via agent |
| 8 | mTLS profiles, peer verification procedure, `AuthenticatedPeer` result and negotiated-security report | every service pair |
| 9 | Same-DPU local peer proof and the HELLO channel-binding proof used by SEAM-08 and SEAM-09 | lb ⇄ storage (and other local pairs) |
| 10 | Revocation feed and identity floors (anti-rollback) | verifier → consumers; agent host journal |
| 11 | `EndpointIdentity`: namespace endpoint certificates, key references, SNI selection, per-namespace session tickets, rotation | management → nv-stx-lb |
| 12 | Service secret rings (token-sealing keys referenced by SEAM-02 OD-DM-08) | issuer → admitted lb/storage |
| 13 | Development-mode identity floors, fencing on mode entry and production re-entry requirements | agent, verifier, console |
| 14 | Replacement-card, returning-node and recovery identity rules | verifier, agent, TOP |
| 15 | Identity/admission audit events and reliable admission telemetry content | all → TEL |
| 16 | Signing use `authz-assertion`: the minter's `svc` leaf signs SEAM-14 `KmsAdminAssertion`s, and nv-stx-kms runs the signer check (§3.19.1) | agent (KMS card) and storage (CP-018) → nv-stx-kms |
| 17 | Signing use `audit-seal`: the audit sealer's `svc` leaf signs SEAM-18 `AuditBatch` `seal_input`, and any audit reader runs the signer check after the leaf has expired (§3.19.2) [PROPOSED, 0.6] | storage, the admitted agent and (0.8) nv-stx-kms for K1 (sealers) → audit readers, CP-006, R2 sinks |

**Explicit non-goals (owned elsewhere)**

| Topic | Owner |
|---|---|
| Base identity types (`NodeId`, `ClusterId`, `ServiceRole`, `ServiceInstanceRef`, `AdmissionRef`, `AdmissionId`, generation newtypes) and their encodings | SEAM-02 DM |
| User, tenant and service-account authentication, SigV4, sessions, node-maintenance sessions, `LocalAccountAuthenticator`, authorization evaluation, scoped capability token format | SEAM-14 AUZ |
| Console enrollment message flow, device-authorization ceremony states, registry, outbound channel framing, rollout records | SEAM-23 CON |
| Card-side management routes (`/v1/system/...`), OpenAPI, CLI command wiring | SEAM-17 MGT |
| KMS client wire protocol, leases, envelopes, hybrid-kms transport details | SEAM-15 KEY |
| KMS server state, unseal, key hierarchy, KMS administration | SEAM-22 KMS |
| Inventory records, membership join/leave, rack tags, instance generations | SEAM-11 TOP |
| Listener addresses, ports, planes, firewalls, HAProxy configuration, DNS and SNI placement | SEAM-12 NET |
| S3 endpoint resolution from SNI/authority/path, SigV4 host binding, S3 error codes | SEAM-07 S3 |
| LB⇄storage HELLO, frames and per-stream namespace checks | SEAM-08 RPC |
| Transport sessions, RDMA leases and DMA fencing mechanics | SEAM-09 TR |
| Artifact signature, provenance and package verification (publisher/builder trust: expected signer identity/issuer, digest, build provenance and update freshness as separate required checks, MKT L66, L661; DIST §2 L37) | SEAM-19 DEP and SEAM-16 EXT (DIST) |
| Process model, file paths, systemd units, uids | SEAM-19 DEP |
| Audit record format, metric naming, telemetry transport | SEAM-18 TEL |
| Error taxonomy and S3/HTTP mapping | SEAM-20 ERR |
| Trusted time policy and clock rules | SEAM-06 LK |
| NVIDIA platform resource ownership, `PlatformLifecycleAdapter`, `SecuritySignalSource` | SEAM-26 NVP |
| Confidential (C-stage) admission, protected recipients, owner policy, `FreshnessProvider` witness | CONF (next phase); this seam only reserves the extension points |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-verifier` (`services/nv-stx-verifier/`; name: [PROPOSED] decision "named by product owner 31 Oct 2026") | Device verifier and service-admission authority in the trusted shared management pool | Validate supported NVIDIA evidence and references; associate approved service identities with devices and namespace/role policy [ARCH] (MVP §3 L169); validate freshness, device association and service-key ownership against enrolled inventory and authenticated management channels [ARCH] (MVP §3 L274); mark non-measured bindings administrator-authorized [ARCH] (MVP §3 L274); issue only signed scoped results [ARCH] (MVP §3 L145); run bounded, separate from requesters and key custody [ARCH] (MVP §3 L274); work without nv-stx-kms [ARCH] (MVP §3 L274) | Approve its own requester or its own host [ARCH] (MVP §3 L169; ADMIN §1.1 L46); hold key-custody credentials [ARCH] (MVP §3 L169); accept an acceptance verdict from an ordinary caller [ARCH] (ADMIN §9.4 L314); depend on CP-018/019/021/022/023 for its initial session [ARCH] (MVP §3 L274) |
| `nv-stx-agent` + built-in management host (`services/nv-stx-agent/`, proposed path) | Card identity holder, evidence collector, CSR relay, readiness gate | Create a unique identity key at first enabled startup; private key never leaves the card [ARCH] (MVP §15 L1017); collect evidence and inventory [ARCH] (MVP §3 L170); preserve enrolled security/admission/revocation floors [ARCH] (ADMIN §1.1 L36); keep customer-role readiness closed with missing/stale evidence while maintenance stays reachable [ARCH] (ADMIN §1.1 L46) | Approve its own attestation [ARCH] (MVP §3 L170); ship or accept shared factory credentials [ARCH] (MVP §3 L185); present an agent-reported hash as a hardware measurement [ARCH] (MVP §3 L262); reset an enrolled node to unclaimed on missing/corrupt state [ARCH] (ADMIN §1.1 L36) |
| `nv-stx-lb` (`services/nv-stx-lb/`) | Service identity `lb`; holder of namespace endpoint identities | Terminate client TLS with namespace-bound certificates, keys, tickets and buffers [ARCH] (MVP §12 L864-L866); disable 0-RTT [ARCH] (MVP §12 L868); use mTLS to remote workers and authenticated local IPC [ARCH] (MVP §12 L874, L934); pass every routing candidate and RDMA peer through the same admission check [ARCH] (MVP §12 L900) | Hold raw TiKV/PD credentials [ARCH] (MVP §12 L880); treat certificate coverage as authorization to another namespace [ARCH] (MVP §12 L866); resume or coalesce across namespaces [ARCH] (MVP §12 L866); acquire storage DEKs because it links the same library [ARCH] (MVP §10 L708) |
| `nv-stx-storage` (`services/nv-stx-storage/`) | Service identity `storage`; CP-019 client identity; host of TiKV/PD identities | Authenticate both peers on backend control [ARCH] (MVP §18 L1305); revalidate capability and current authority [ARCH] (MVP §12 L874); keep database credentials inside the trusted provider [ARCH] (MVP §6 L385) | Release metadata-plane credentials to nv-stx-lb, plugins or tenant workers [ARCH] (MVP §6 L428; §12 L880) |
| `nv-stx-kms` (`services/nv-stx-kms/`) | Member identity `kms`; consumer of decisions | Check recipient identity, device admission, namespace/purpose policy and bounded lease at every acquisition/renewal; admit KMS peers before replication/unseal [ARCH] (MVP §3 L269, L276; §10 L663); prefer mutual TLS for clients [ARCH] (MVP §10 L726) | Treat an admission result as a bearer decryption key [ARCH] (MVP §3 L276); host device admission or service/TLS identity [ARCH] (MVP §10 L663) |
| `nv-stx-console` (`services/nv-stx-console/`; name: [PROPOSED] decision "named by product owner 31 Oct 2026") | Logical console identity; issuer of card management credentials | Present one logical identity across HA replicas [ARCH] (ADMIN §1.3 L68; DIST §3 L96); issue a scoped credential bound to the card key [ARCH] (DIST §3 L87) | Mint production service credentials, tenant grants or data keys [ARCH] (ADMIN §1.3 L68); mint publisher signatures or override card checks through login or transport identity [ARCH] (ADMIN §1.3 L72); enable development mode [ARCH] (PDE §3 L56) |
| Extension host (`crates/nv-stx-extension`, in nv-stx-storage and, feature `gate`, nv-stx-lb; never in nv-stx-agent) and plugin workers (`plugins/`, `providers/`) | Product-service identities; worker identity | Run required product-service plugins with an explicit service identity [ARCH] (MVP §20 L1445; MKT L129); restrict an admitted plugin identity to its current capability [ARCH] (MKT L152) | Give a tenant worker host credentials, service keys or direct database/device access [ARCH] (PCFG L81; MVP §6 L428); let tenant code mint authority [ARCH] (FUTURE-FEATURES FF-001 L60); run inside nv-stx-agent [ARCH] (SEAM-01 INV-WS-33) |
| Provider processes `nv-stx-provider@<cp>` (CP-005, CP-006, CP-020, CP-023, reference `AuthenticationProvider` in `providers/authn-reference/`, SEAM-26 `nv-stx-provider@nvi-*` adapters; units SEAM-19) | Holder of its own `svc` identity `plugin-worker/q/<package>` | Run with an explicit, administrator-lifecycled service identity distinct from bucket-plugin identities [ARCH] (MVP §20 L1445; MKT L129); generate its own key and CSR, relayed by the agent (§3.12) [PROPOSED]; reach other services only with its own admitted service identity (SEAM-16 §3.19.5) | Run inside the nv-stx-agent process [ARCH] (SEAM-01 INV-WS-33); receive TiKV/PD credentials, root keys or the management host's credentials [ARCH] (MVP §6 L387; SEAM-16 §3.19.5); approve its own identity or key release [ARCH] (NVI §2 L91) |
| `nv-stx-frontend` (optional BlueField-hosted HAProxy unit, SEAM-19; customer-managed HAProxy is the third-party row below) | Holder of a readiness-probe client certificate only | Probe only the restricted readiness endpoint `lb.readiness` (SEAM-12 0x0012), separate from public S3 [ARCH] (MVP §12 L858); present its `frontend` leaf, issued after device admission of its card (§3.20) [PROPOSED] | Hold customer TLS keys, plaintext or TiKV credentials [ARCH] (MVP §12 L828, L870); terminate customer TLS [ARCH] (MVP §12 L828); present its certificate on any listener other than `lb.readiness` (INV-ID-48) |
| `nv-stxctl` (`tools/nv-stxctl/`) | CLI for identity, attestation and enrollment | Expose device evidence, software authorization and service identity separately [ARCH] (MVP §3 L280); provide the `attestation` command group [ARCH] (MVP §15 L1073); run `console register` [ARCH] (MVP §15 L1019-L1023) | Offer an insecure TLS bypass for enrollment [ARCH] (DIST §3 L83); forward local passwords to the console [ARCH] (DIST §3 L90) |
| `nv-stx-plugin` and `pdk-mcp` (`tools/nv-stx-plugin/`, `tools/pdk-mcp/`) | Development console and agent tooling | Match card identity, key fingerprint, nonce and intended console before approving [ARCH] (ADMIN §1.3 L70; DIST §3 L92); stop on mismatch or another owner [ARCH] (DIST §3 L92) | Approve all pending requests, export the card private key or use shared factory credentials [ARCH] (DIST §3 L92); enable development mode remotely [ARCH] (PDE §3 L56) |
| Security administrator (human role) | Holder of independent bootstrap authority and policy authorization | Authorize reference/policy changes [ARCH] (MVP §15 L1073); bootstrap KMS/verifier members with trusted peers [ARCH] (MVP §3 L274) | Bypass admission through local login or console break-glass [ARCH] (MVP §15 L1073) |
| TiKV/PD (third party) | Metadata-plane mTLS identities | Use authenticated TLS transport [ARCH] (MVP §6 L397; §18 L1339) | Be reported as independently hardware-attested [ARCH] (MVP §3 L260) |
| HAProxy (third party) | TCP frontend; readiness-probe client | Steer only to eligible members [ARCH] (MVP §12 L870); when customer-managed, probe `lb.readiness` with an operator-installed certificate chained to a `frontend` anchor of the trust bundle and pinned by SEAM-12 `frontends[].identity_ref` [PROPOSED] | Hold customer TLS keys, plaintext or TiKV credentials [ARCH] (MVP §12 L828, L870); be reported as NVIDIA-attested [ARCH] (MVP §3 L280) |
| NVIDIA BMC and device firmware (third party) | Evidence source and transport | Return signed SPDM evidence for a fresh challenge on BF3 [ARCH] (CONF §5.7 L266) | Authorize itself; an HTTP success never replaces signature and nonce validation [ARCH] (CONF §5.7 L266) |
| NVIDIA collateral (certificate chains, reference manifests) | Verification input | Be pinned and versioned [ARCH] (MVP §3 L272) | Create indefinite offline trust through caching [ARCH] (CONF §5.7 L280) |
| External HSM/KMS, S3 clients, console browsers, identity providers | Declared external peers | Use their declared authenticated protocol and trust policy [ARCH] (MVP §3 L280) | Be reported as NVIDIA-attested [ARCH] (MVP §3 L280) |

## 3 Contract

### 3.1 Identity kinds and trust domains

| Identity | Holder | Key generated where | Issued / certified by | Proves | Never authorizes | Tag |
|---|---|---|---|---|---|---|
| Logical node identity `NodeId` | nv-stx-agent | 16 random bytes at first enabled startup (SEAM-02 §3.2) | self (immutable) | which card this is, across key rotation, development and upgrades | anything by itself | [ARCH] stable node identity retained (MVP §3 L256; PDE §3 L58); generation point [PROPOSED] |
| Card management key `MK` | nv-stx-agent | on the card, at first enabled startup; private key never leaves the card | self (node fingerprint), then console credential | possession for enrollment, management TLS pin, evidence-bundle forwarding | production attestation, cluster membership, customer credentials, data keys | [ARCH] (MVP §15 L1017, L1023; DIST §3 L85); using one key for both the MVP §15 "unique identity key" and the DIST §3 "locally generated management key" is [PROPOSED] (OD-ID-19) |
| Device hardware identity | NVIDIA device (SPDM responder) | in the device, by NVIDIA | NVIDIA endorsement chain | device identity, firmware and security configuration as documented | any process identity on the card | [ARCH] (MVP §3 L260, L266; §10 L693) (`bluefield` profile; `generic-host`: none until D35.2, §3.27) |
| Service identity `(NodeId, ServiceRole[, qualifier])` | each service process | in the role's own key store, per issuance | `nv-stx-verifier` issuing CA of the role's plane, only after service admission | peer authentication, routing eligibility, metadata/control access, capability binding, key-lease recipient | device evidence; another role's authority; a namespace not in its scope | [ARCH] (MVP §3 L268; §10 L663) |
| Namespace endpoint identity | nv-stx-lb | per OD-ID-06 | customer/enterprise/public CA | the endpoint name to S3 clients | authorization to another namespace | [ARCH] (MVP §4 L328; §12 L866) |
| Logical console identity | nv-stx-console (all HA replicas) | console infrastructure | enterprise or public CA (TLS); console device-management CA (card credentials) | the console the card enrolled with | production admission, service identities, data keys | [ARCH] (ADMIN §1.3 L68; DIST §3 L87-L88) |
| Card management credential | nv-stx-agent | uses `MK` (no new key) | console device-management CA | the card to its console on the outbound channel | anything beyond delegated management actions | [ARCH] (DIST §3 L87; ADMIN §1.3 L68) |
| Verifier member signing identity | nv-stx-verifier admission signer | on the verifier card | cluster identity root (security administrator) | authenticity of admission decisions and revocation feed | key release | [ARCH] admitted by trusted peers plus independent security-admin bootstrap (MVP §3 L274); certificate form [PROPOSED] |
| Cluster identity root | security administrator | offline | self | the trust bundle and every intermediate | anything online by itself | [PROPOSED] (OD-ID-01) |
| Development identity root | the development card (OD-ID-17) | generated on the card at development-mode entry, destroyed at exit | self, marked development | development-domain service identities | anything in the production trust domain; no device admission | [ARCH] development transport authenticated and isolated from production (MVP §20 L1536); form and location [PROPOSED] (OD-ID-17) |
| Plugin worker identity | extension host | per worker process (SEAM-16) | extension host | which binding/installation a local worker serves | service-peer authority, host credentials | [ARCH] bucket plugins and protected product services use distinct identities (MVP §3 L164); no ambient host credentials (PCFG L81); admitted authenticated worker transport (MKT §5 L184); one identity per worker process [PROPOSED]; mechanism SEAM-16 |
| Frontend readiness identity | `nv-stx-frontend` on an admitted BlueField; customer-managed HAProxy | BF-hosted: by the agent's frontend reconciler under the frontend uid (§3.12); customer-managed: by the operator | BF-hosted: `svc` issuing CA, role `frontend`, after device admission; customer-managed: operator CA listed as a `frontend` anchor in the trust bundle | that the readiness probe comes from an approved frontend | S3, metadata, KMS, telemetry or management access; any listener except `lb.readiness` | [ARCH] restricted readiness endpoint for HAProxy (MVP §12 L858); HAProxy holds no customer TLS keys (MVP §12 L870); certificate form [PROPOSED] |

**Trust domains.** [PROPOSED] Every certificate and decision names exactly one trust domain: `prod` or
`dev-<id>`. Production verifiers, services and nv-stx-kms reject any `dev-*` credential, and development peers
reject `prod` credentials for development grants. This implements "Development transport remains authenticated
and isolated from production" [ARCH] (MVP §20 L1536) and "Development membership/key services never release
production credentials or customer keys" [ARCH] (PDE §3 L64).

**Planes.** [PROPOSED] One cluster identity root certifies one issuing CA per plane, so a credential valid in
one plane cannot authenticate in another even when the third-party peer can check only the chain:

| Plane | Issuing CA | Holders | Peers that verify | Why separate |
|---|---|---|---|---|
| `svc` | `svc-issuing-<verifier member>` | agent, lb, storage, verifier (client side), nv-stx-kms (leaf role `kms`, only as a `verifier.api` client and the K1 `audit-seal` signer, §3.19.2, §3.20), provider processes `nv-stx-provider@<cp>`, remote plugin workers | nv-stx services | general service mesh |
| `frontend` | `svc-issuing-<member>` (role `frontend`) for `nv-stx-frontend` on admitted BlueFields; operator CAs carried as `planes["frontend"]` anchors in the trust bundle for customer-managed HAProxy | `nv-stx-frontend`, customer-managed HAProxy | nv-stx-lb on `lb.readiness` (SEAM-12 0x0012) only | the readiness-probe identity authorizes only readiness reads; operator-installed certificates stay out of every nv-stx service plane (INV-ID-48) [PROPOSED] |
| `meta` | `meta-issuing-<member>` | TiKV, PD and the CP-019 broker inside nv-stx-storage (and inside `nv-stx-provider@cp-023` only if SEAM-03 OD-MD-09 selects an in-process CP-019 client, option (b); the default (a) gives CP-023 no `meta` identity) | TiKV/PD | the pinned TiKV/PD build's peer-verification options (chain-only or name restriction) are qualified in M0 (OD-ID-16); a separate `meta` issuing CA keeps nv-stx-lb and other `svc` holders out even if only chain verification is available [ARCH basis] (MVP §12 L880: LB has no raw DB/PD credential) |
| `kms` | `kms-issuing-<member>` | nv-stx-kms members (peer replication and server side) | nv-stx-kms members | KMS peers are admitted before replication/unseal [ARCH] (MVP §3 L269) |
| `mgmt` | node `MK` (self) for `agent.mgmt`; for `agent.mgmt.cluster` the certificate of §3.13.1 (OD-ID-23); operator-installed certificate optional | built-in management host TLS servers (`agent.mgmt`, `agent.mgmt.cluster`); service callers present `svc` leaves under §3.13.1 | nv-stxctl, console channel peers, the cluster management authority and node agents (§3.13.1) | pinned node identity [ARCH] (ADMIN §1.1 L25); mutually authenticated management connectivity after enrollment [ARCH] (MVP §15 L1027) |

KMS *clients* (nv-stx-lb, nv-stx-storage, and any other role whose `RolePolicy` lists a KMS purpose in SEAM-15)
authenticate to nv-stx-kms with their `svc` identity; nv-stx-kms checks role, purpose and decision (SEAM-15).
[PROPOSED] In a single-card development profile the development KMS may instead be reached over authenticated
development IPC [ARCH] (MVP §3 L276).

### 3.2 Crate layout

```
crates/nv-stx-identity/              # [package.metadata.nv-stx] seams-owned = ["SEAM-13"]
  Cargo.toml                         # seams-consumed = ["SEAM-02","SEAM-06","SEAM-11","SEAM-12","SEAM-18","SEAM-19","SEAM-20"]
  src/lib.rs                         # pub const SEAM_VERSION: &str = "0.1"; #![forbid(unsafe_code)]
  src/names.rs                       # ServiceIdentityName, TrustDomain, Plane, RoleQualifier, URI SAN codec
  src/node.rs                        # NodeIdentityRecord, NodeFingerprint, MK rotation statement
  src/floors.rs                      # IdentityFloors, FloorStore trait (monotonic, crash-safe)
  src/trust.rs                       # TrustBundle, anchors, plane CAs, verifier member certs
  src/claims.rs                      # ClaimKey registry, Claim, Coverage; re-exports nv_stx_types::ClaimClass
  src/evidence.rs                    # Challenge, EvidenceBundle, EvidenceSource trait; (0.16) EvidenceRequest; (0.25) the
                                     #   static FORMAT_TABLE, FormatCode, Selector, ProviderRegistry (PcrSelection moved
                                     #   to providers/attest-tpm)
  src/attest.rs                      # AttestationProvider trait, VerifiedClaims; (0.25) FormatProvider, LinkedProviders
                                     #   (feature "verifier")
  src/policy.rs                      # AdmissionPolicy trait, PolicyDocument, ReferenceSet
  src/decision.rs                    # Device/ServiceAdmissionDecision, COSE codec, DecisionVerifier; (0.17) the codec is
                                     #   src/decision/codec.rs (verify_decision feature-free; the raw, unguarded
                                     #   sign_decision only under "bed-files", for bed and test fixtures); (0.22)
                                     #   src/decision/signers.rs: the bed admission-signers file (feature "bed-files", §3.15a);
                                     #   src/decision/signer.rs: AdmissionSigner, the signer prototype (feature "verifier",
                                     #   WP-M0-17 task 5) and a product build's only signing entry: §3.17's
                                     #   SelfApprovalGuard on the decision's own node_id, then the crate-private signer;
                                     #   device decisions only, key 16 must name this member
  src/revocation.rs                  # RevocationFeed, FeedClient, RevocationView
  src/verifier_rpc.rs                # nvid/1 verifier RPC messages and client/server codec, generated by `cargo xtask codegen`
                                     #   from schemas/rpc/id/v1/ (never in nv-stx-rpc, which carries only SEAM-08 nvrpc/1)
  src/cert.rs                        # certificate profiles, CSR build/verify; (0.21) the `mgmt` profile, issue_mgmt_chain;
                                     #   (0.23) verify_chain_to_bundle, trust_anchors, pem_certificates (§3.15 check 1 for
                                     #   the bed's Unix-domain HELLO, §3.15a); src/cert/bed_pki.rs: the bed's scratch PKI,
                                     #   test tooling (feature "bed-test-pki", dev-dependencies only)
  src/tls.rs                         # rustls ServerConfig/ClientConfig builders, verifiers, NegotiatedSecurity
  src/tls/mgmt.rs                    # (0.21) mgmt-tls-v1: the CertifiedKey for SEAM-12's NodeCertSource (SEAM-12 0.5),
                                     #   MgmtPinVerifier, mgmt_client_config
  src/peer.rs                        # AuthenticatedPeer, PeerVerifier
  src/local.rs                       # LocalPeerProof (Unix-domain): SO_PEERCRED and expected-unit checks
  src/peer_binding.rs                # (0.22) transcript_v1, sign_proof, verify_proof, cap_key_shares_digest,
                                     #   unix_transport_binding, leaf_spki (§3.14): the HELLO channel-binding proof
  src/endpoint.rs                    # EndpointIdentity trait, NamespaceTlsServer, ticketers (feature "endpoint")
  src/keystore.rs                    # ServiceKeyStore trait, file-backed baseline; (0.22) Pkcs8KeyStore, the bed's one-key
                                     #   store over the file-backed service key (feature "bed-files", §3.15a); (0.24)
                                     #   check_owned_by_process, check_uid_is_process over nv_stx_net::proc_ids (§3.5)
  src/secrets.rs                     # ServiceSecretRing delivery and verification
  src/signing.rs                     # authz-assertion: COSE_Sign1 signing through the ServiceKeyStore and the signer check (§3.19.1)
  src/dev.rs                         # development-mode identity rules, re-entry checklist
                                     # (0.25) no src/bf3/ or src/tpm2/, and no collect-bf3, verify-bf3 or verify-tpm
                                     #   feature: hardware formats are attestation providers (SEAM-16 INV-EXT-82)
providers/attest-tpm/                # (0.25) nv-stx-attest-tpm, L5, link-mode static, no CP number; seams-owned = []
  src/lib.rs                         # FORMATS = [(4, GenericHost)]; verifier half behind library feature "verify"
  src/tpm2/                          # Tpm20QuoteV1Parser, AkPublic, requested_task (moved verbatim from identity)
  src/selection.rs                   # PcrSelection, TPM_ALG_SHA256, TPM2_QUOTE_TASK_ID: the format-4 selector
  src/provider.rs                    # PROVIDER: attest::FormatProvider (parser, chain step, selector_for)
providers/attest-bf3/                # (0.25) nv-stx-attest-bf3, L5, link-mode static, no CP number; seams-owned = []
  src/lib.rs, src/bf3/, src/provider.rs   # FORMATS = [(1, Bluefield)]; Bf3SpdmRedfishV1Parser (refuses all), PROVIDER
services/nv-stx-verifier/            # [package.metadata.nv-stx] seams-owned = [] seams-consumed = ["SEAM-13", ...]  (services own no seam, SEAM-01 §3.2)
                                     # (0.25) optional provider edges: feature provider-attest-bf3 (default) and
                                     #   provider-attest-tpm (in "generic"); registration at start (LinkedProviders)
  src/main.rs                        # supervisor of the two processes below
  src/worker/                        # evidence parsing and policy evaluation; unprivileged; no signing keys
  src/signer/                        # admission signer: decision key, issuing CA keys, feed signing
  src/journal/                       # replicated verifier state (OD-ID-03)
  src/api/                           # verifier RPC server (schemas/rpc/id/v1)
  src/bootstrap/                     # cluster bootstrap and member-admission ceremonies
```

[PROPOSED] Enforcement points carry `// SEAM-13 INV-ID-NN: <reason>`. Feature `verifier` (heavy parsing and
reference evaluation) is enabled only by `services/nv-stx-verifier` and the workstation bootstrap-verification CLI
artifact (the offline bootstrap verification of §3.17); never by the core-only (card) build of `nv-stxctl` (SEAM-01
§3.6, §3.9, CT-WS-36) and never by a data service: nv-stx-lb, nv-stx-storage and nv-stx-kms link only decision
verification, TLS, peer and `signing` (§3.19.1) code, so untrusted evidence parsing never runs inside a data service. The `nvid/1`
codec (`src/verifier_rpc.rs`, no feature gate) is linked by `services/nv-stx-verifier` (server) and by its clients
`services/nv-stx-agent`, `services/nv-stx-lb`, `services/nv-stx-storage` and `services/nv-stx-kms` (SEAM-01 §3.4
ownership row; SEAM-12 E-02, E-19). (0.25) The BF3 adapter, like the TPM one, is a separate provider package with no
CP number (SEAM-16 §3.19.6, OD-EXT-37 default (a); SEAM-01 §3.2 catalogue rows). Each provider's verifier half is its
library feature `verify`, enabled only through nv-stx-verifier's `provider-attest-*` features; the identity crate links
no vendor parser.

### 3.3 Identifiers, generations and floors

[PROPOSED] (types defined by SEAM-02 §3.2, §3.7, §3.8; the architecture names the concepts but not these Rust
types) `NodeId`, `ClusterId`, `ServiceRole`, `ServiceInstanceRef`, `AdmissionId`, `AdmissionGeneration`,
`CredentialGeneration` and `DevelopmentEpoch` are used unchanged: `ServiceRole = { Agent, Lb, Storage, Kms, Console,
Verifier, PluginWorker, MetadataTikv, MetadataPd }`, `AdmissionRef { admission, generation, service }` with
`service: ServiceInstanceRef { node, role }`. `ServiceInstanceRef` carries no qualifier, so two qualified identities
of one role on one node (for example two product-service plugins) are distinguished by their distinct `AdmissionId`
lineages (§3.10 key 3), never by `ServiceInstanceRef` alone.

[PROPOSED] New ID kinds owned by ID, requested for the SEAM-02 registry in range `0x00E0-0x00EF` (OD-ID-12;
0x00A0-0x00AF is TEL's; SEAM-02 OD-DM-20 records the range):

| Code | Prefix | Type | Entity |
|---|---|---|---|
| 0x00E0 | `ac` | `ChallengeId` | One attestation challenge |
| 0x00E1 | `ev` | `EvidenceId` | One received evidence bundle |
| 0x00E2 | `rs` | `ReferenceSetId` | Approved reference-value set |
| 0x00E3 | `ap` | `AdmissionPolicyId` | Admission policy document |
| 0x00E4 | `sc` | `IssuedCertId` | Issued certificate record (serial is separate) |
| 0x00E5 | `vm` | `VerifierMemberId` | Verifier member |
| 0x00E6 | `rx` | `RevocationId` | Revocation entry (`rv` is SEAM-16's `RepresentationId`, 0x004D) |
| 0x00E7 | `tb` | `TrustBundleId` | Trust bundle lineage |
| 0x00E8 | `eg` | `EnrollmentGrantId` | Bounded unattended enrollment grant. Issued and minted by `nv-stx-console`, not the verifier (§3.6 rule 7; SEAM-23 §3.4.5; SEAM-02 §3.2, OD-DM-17). SEAM-23 cites this kind; NET's `EgressGrantId` is EXT 0x0049 `xg` |
| 0x00E9-0x00EF | - | - | Reserved for ID |

Generations (all SEAM-02 `Generation<K>` newtypes; `NonZeroU64`, checked increment):

| Generation | Scope | Advances when | Floor holder |
|---|---|---|---|
| `KeyEpoch` (new) | one card's `MK` | MK rotation (development exit, compromise, scheduled) | agent host journal; verifier; console |
| `AdmissionGeneration` | one `(node, role)` or the device | every new decision | verifier journal; agent |
| `CredentialGeneration` | console binding credential; service certificate lineage | renewal, revocation | agent (console credential: SEAM-19 record 0x8021); console; verifier |
| `ConsoleBindingGeneration` (new, semantics CON; distinct from EXT's plugin `BindingGeneration`) | console binding | bind, transfer, unbind | agent (SEAM-19 record 0x8021); console |
| `TrustBundleGeneration` (new) | cluster | any anchor change | every service |
| `RevocationFeedGeneration` (new) | cluster | every feed append | every consumer |
| `AdmissionPolicyGeneration` (new; distinct from the namespace `PolicyGeneration` of AUZ) | admission policy | security-admin approved change | verifier |
| `CollateralGeneration` (new) | verifier collateral cache (NVIDIA chains, manifests) | collateral refresh | verifier |
| `ReferenceSetGeneration` (new) | reference set | approved change | verifier |
| `DevelopmentEpoch` | node | mode entry and exit (persisted by SEAM-19 record 0x8050) | agent; verifier; console |
| `ServiceScopeGeneration` (new) | a service's namespace/pool scope | administrator-authorized assignment change | verifier; peers |

**Identity floors.** [ARCH] Enrolled security, admission and revocation floors are preserved; provider removal or
missing/corrupt host state cannot reset an enrolled node to unclaimed (ADMIN §1.1 L36); mode entry preserves
logical node identity, consumed enrollment claims, console ownership, credential/revocation generations and
security floors (PDE §3 L58); a core upgrade preserves node/console identity and revocation floors (ADMIN §1.1
L38); package removal retains enrollment and security floors (MVP §20 L1420).

[PROPOSED] The agent persists one `IdentityFloors` record in its crash-safe host journal (path owned by SEAM-19)
as SEAM-19 host-journal record `0x8013 IdentityFloors` (critical; framing, batching and fdatasync per SEAM-19
§3.20; the record type is requested from SEAM-19 through its change protocol, §13 item 5). Every generation and
epoch field is monotonic; a decrease on load is `ID_FLOOR_ROLLBACK` and the node stays management-only until
independent recovery (§3.22). Floors for console binding, credential generation and consumed claims are read from
SEAM-19 records 0x8021 and 0x8020 (CON payloads) and checked with the same no-decrease rule; this record does not
duplicate them. (0.32) Once SEAM-23 OD-CON-29 closes on the binding-floor form, the console-binding floor counts every
`0x8021`, pending and expired reservations included. A new binding's generation is reserved by the card at floor + 1
and checked at redeem as an exact match against the card's latest reservation (§3.16 "The `ConsoleBinding`
subject"). The development-mode state machine and `DevelopmentEpoch` persistence are SEAM-19's (record
0x8050, SEAM-19 §3.21); `mode` and `development_epoch` here are the values at the last floor advance, and a load
whose `development_epoch` exceeds record 0x8050's, or whose `mode` disagrees with it, is `ID_FLOOR_ROLLBACK`.

```rust
// crates/nv-stx-identity/src/floors.rs
pub struct IdentityFloors {                           // SEAM-19 host-journal record 0x8013 (critical)
    pub schema_version: u16,                          // 1
    pub node_id: NodeId,                              // immutable after first write
    pub cluster_id: Option<ClusterId>,                // set at cluster join, immutable afterwards
    pub key_epoch: KeyEpoch,
    pub mk_fingerprint: NodeFingerprint,              // of the current MK
    pub development_epoch: DevelopmentEpoch,          // never above SEAM-19 record 0x8050's epoch
    pub mode: nv_stx_config::devmode::NodeMode,       // SEAM-19 §3.21 (Production | EnteringDevelopment | Development | Disabling | ProductionIneligible)
    pub trust_bundle_generation: Option<TrustBundleGeneration>,
    pub revocation_feed_generation: Option<RevocationFeedGeneration>,
    pub role_admission: BTreeMap<ServiceRole, AdmissionGeneration>, // last accepted per role
    pub floor_mac: [u8; 32],                          // HMAC-SHA-256 under a key derived from MK (tamper evidence only)
}
// Floors for ConsoleBindingGeneration, CredentialGeneration (console credential) and consumed enrollment claims:
// SEAM-19 records 0x8021 ConsoleBinding and 0x8020 ConsumedClaim (CON payloads), read through FloorStore::load.
pub trait FloorStore: Send + Sync {
    fn load(&self) -> Result<IdentityFloors, IdError>;
    /// Rejects any field decrease with ID_FLOOR_ROLLBACK; durable before return.
    fn advance(&self, f: impl FnOnce(&mut IdentityFloors) -> Result<(), IdError>) -> Result<IdentityFloors, IdError>;
}
```

[PROPOSED] `floor_mac` detects accidental corruption and casual edits; it is not a security boundary against a
root user on the card, which the baseline trusts [ARCH] (MVP §3 L260).
- **Remote copies.** The verifier and console keep their own copies of the floors they issue or observe: key epoch,
  admission and credential generations, and (0.26) `development_epoch` and `mode`. So a rolled-back card is detected
  remotely at the next exchange.
- **fsp01 has no remote copy.** The single development card has no production verifier, so it has none of the
  verifier's copies. That is acceptable only because the bed produces development evidence only (operator decision,
  31 October 2026 (D24)).

[PROPOSED] SEAM-19 hosts `NodeMode` in its L1 crate `nv-stx-config` (module `devmode`; SEAM-19 0.31 §3.21), because
an L2 crate cannot depend on a service crate (SEAM-01 §3.3). SEAM-19 remains the owner of its values and transitions.
The request of §13 item 5 is answered.

**`IdentityFloors` in code (0.26, WP-D0-05 S1b).** [PROPOSED]

1. **The type.** `nv_stx_identity::floors::IdentityFloors` has the fields of the sketch, with three deviations:
   - `schema_version` is the frame's `payload_version` (1). It is not repeated inside the payload, as for every host
     payload (SEAM-19 §3.20).
   - `role_admission` is keyed by `ServiceRole::code()` (u16; `ServiceRole` has no order), and read through
     `role()`/`set_role()`/`roles()`.
   - `floor_mac` is a property of the encoded bytes, computed by `encode` and checked by `decode`. It is not a field.

   The edge `nv-stx-identity` → `nv-stx-config` (L2 → L1) carries `NodeMode`. `FloorStore` is as sketched, with
   `IdError` written as `floors::FloorError`, and it is not dyn-compatible (`advance` is generic).
2. **Payload `identity-floors-v1`.** Record type `0x8013`, `payload_version` 1, `schemas/records/id/identity-floors.v1.cddl`.
   It is one `nvstx-dcbor-v1` map with uint keys (SEAM-02 §3.16b), decoded strictly: an unknown key, a missing
   required key, a non-canonical encoding or another `payload_version` is refused. `encode` refuses what `decode`
   refuses.

   | Key | Field | Rule |
   |---|---|---|
   | 1 | `node_id` | bstr 16, not all zero |
   | 2 | `cluster_id` | bstr 16, not all zero; optional (absent = not joined) |
   | 3 | `key_epoch` | uint ≥ 1 |
   | 4 | `mk_fingerprint` | bstr 32, the §3.5 `NodeFingerprint` |
   | 5 | `development_epoch` | uint ≥ 1 |
   | 6 | `mode` | uint, a SEAM-19 §3.21 `NodeMode` tag, read unnarrowed (`from_code(u64)`) |
   | 7 | `trust_bundle_generation` | uint ≥ 1; optional |
   | 8 | `revocation_feed_generation` | uint ≥ 1; optional |
   | 9 | `role_admission` | map of `ServiceRole` code ⇒ uint ≥ 1; canonical, so ascending; may be empty |
   | 10 | `floor_mac` | bstr 32 |

3. **The MAC.** `floor_mac = HMAC-SHA-256(K, "nv-stx/identity-floors/v1" || 0x00 || dcbor(the map of keys 1..9))`,
   where `K = ServiceKeyStore::derive_secret("mk", "nv-stx/identity-floors-mac/v1")` (§3.5 baseline item 3). It is
   verified in constant time. A mismatch means the floors are damaged.
4. **The no-decrease rules** (`floors::check_step(prev, next)`, run on every load and before every write):
   - `node_id` never changes (INV-ID-13);
   - `cluster_id` is set once;
   - `key_epoch`, `development_epoch` and each generation never decrease, and a set generation is never removed;
   - every role with a floor keeps one, never lower;
   - `mk_fingerprint` changes exactly when `key_epoch` increases;
   - `mode` may change: its transitions are SEAM-19's.

   A decrease or removal is `FloorError::Rollback`, a changed immutable field is `FloorError::Immutable`, and both are
   `ID_FLOOR_ROLLBACK`. `floors::check_mode(floors, mode, epoch)` applies the 0x8050 rule above: a
   `development_epoch` above the record's, or another `mode`, is `ID_FLOOR_ROLLBACK`.
   - **The same-batch rule.** Every `0x8050` batch carries the `0x8013` advance of `mode` and `development_epoch`
     (SEAM-19 0.31 §3.21). So a journal with no `0x8050` frame reads as `(Production, 1)`, and floors above that are a
     rollback.
   - **Damaged, not a rollback.** Floors that do not decode or do not verify are `FloorError::Damaged`, which has no
     ID code. The node is management-only and is never reset (ADMIN §1.1 L36).
   - `floors::encode_next(prev, f, key)` is the one rule set for every writer, including a later multi-record batch.
5. **The agent's store** (`services/nv-stx-agent/src/identity_floors.rs`). Each open is one handle over the shared
   host journal (several handles: below). At open it folds every `0x8013` record in seq order, and each record must:
   - verify its MAC under the current `MK`;
   - name the current `MK` (`NodeFingerprint(node_id, MK) == mk_fingerprint`);
   - pass `check_step` against the record before it.

   The last record then passes `check_mode`.
   - **The key-store matrix.** No `MK` and no floors is a card never activated, and only `create_initial` (§3.5 step
     3) works on it. An `MK` without floors (the step-3 crash window, for §3.22 recovery) and floors without an `MK`
     are damaged.
   - **The latch.** A rollback, damage, a journal read-only at open or a `0x8050` frame (no codec yet; SEAM-19 0.31
     interim rule) latches the handle: every call answers that error.
   - **Writes.** A write is one batch, acknowledged after `fdatasync`. A failed write or sync is
     `FloorError::OutcomeUnknown` and latches the handle (SEAM-20 INV-ERR-13).
   - **Several handles (0.29).** [PROPOSED] Clones share one state, but two opens over the one journal are
     independent handles. The rules for every `load`, `advance` and `create_initial` are:
     - **Sync first.** Under the journal lock, the call compares the seq of the journal's last `0x8013` or `0x8050`
       frame with the one the handle last folded or wrote. If it moved, the handle refolds with exactly the open-time
       checks above. Frames of other types never trigger a refold, so the step-3 window is not misread as an `MK`
       without floors.
     - **What the refold gives.** Floors another handle wrote are served, or latch exactly as they would at open. A
       handle never answers "not activated" over them.
     - **No stale write.** An advance keeps the journal locked from the sync through its append, so it never writes
       from a stale view. A stale write would drop the other handle's floors and latch the node as a rollback at the
       next open (INV-ID-12).
     - **The latch is sticky.** A latched handle never refolds; only a restart does.
     - **A moved read-only journal.** One that turned read-only after open (an I/O error of another record owner)
       and whose sync key moved answers `FloorError::Unavailable` at the sync, and the handle keeps its state. It is
       not latched, so a transient error never becomes sticky floor damage. On an unmoved read-only journal `load`
       still serves the handle's state and a write answers `Unavailable` at its append. A read-only journal at open
       still latches.
   - **Rotation.** MK rotation is not in this slice: `advance` refuses a `key_epoch` change (`Unsupported`).
   - **Mode.** `advance` refuses a `mode` or `development_epoch` change (`Unsupported`), because the same-batch rule
     puts it in the batch of its `0x8050` record, which has no codec yet. Written alone, it would fail `check_mode` at
     the next open and latch the node.
6. **The local and remote boundary.** Detected locally:
   - an older record replayed or appended;
   - an edited record, at any position (the MAC);
   - a swapped `MK`;
   - floors lost while the `MK` exists;
   - floors that disagree with the mode record.

   A restore of the whole journal to an older, self-consistent copy under the same `MK` is detected only remotely,
   by the copies above.
7. **Not yet.**
   - The `NodeId` cross-check against `0x8010 NodeIdentityRef` comes with its own slice.
   - The `0x8020`/`0x8021` floors come with the CON payload codecs.
   - The `id.*` audit record and log line at a latch, and the wiring into the service, are WP-D0-05 S4c.
   - CT-ID-70 is the unit and golden half of CT-ID-15. Its real-card half (core upgrade, package removal, development
     toggling on fsp01) stays open.
8. **The audit-reserve exemption for identity-floor advances (J1) (0.30).** [PROPOSED] SEAM-18 §3.9 lets a service
   exempt an action from the audit-reserve tiers only where the owning seam records the exemption. This item is that
   record for the agent's host journal, as SEAM-22 records K1's (nv-stx's ruling on #680, 5 November 2026; INV-ID-60).
   - **A Recovery batch commits at both floors.** An identity-floor advance whose every change is a `Recovery` row
     below is written as a Recovery-class batch (the agent's `BatchClass::Recovery`, markers `Teardown` and
     `RecoveryAction`, in its host-journal store; SEAM-19 §3.20 names the classes in text later, §13 item 5). It is
     admitted when the host-journal audit share is at `mutation-floor` or `recovery-floor`. Refusing it would leave the
     access it withdraws in force.
   - **Anything else fails closed.** Every other advance is an ordinary mutation. At either floor it is refused with
     `TEL_AUDIT_RESERVE_FULL` before any side effect (SEAM-18 §3.7 "Tier first"), and the floors stay as they were.
     Refusing it leaves the node as it was.
   - **Never unaudited.** A Recovery-class batch carries its own `0x0100` and at least one state record (nv-stx's
     ruling 4(b) on #680, confirmed 5 November 2026), so the exemption is from the tiers, never from audit (SEAM-18
     INV-TEL-02). The store checks it: since WP-D0-04 t3b (#685, merged as fb47516f, SEAM-19 0.41) the agent's
     host-journal store refuses a `BatchClass::Recovery` batch that lacks an `0x0100` record or a record other than
     `0x0100` (the batch's own `0x0040` and `0x0042` count as the latter) as invalid, before the tier gate and before
     any write (`Store::append` and `Store::append_batch`, through `append_class`; test `ct_dep_85_recovery_batches_carry_audit`). So every writer of a `Recovery`
     row puts the `0x0100` in its batch. Every batch this item covers holds its own floor record
     (`0x8013`, or `0x8021` for the binding rows: the binding and claim floors live in `0x8021`/`0x8020`, never
     duplicated in `0x8013`, §3.3 "Identity floors"; (0.31) the two Transferring exits also carry the `transfer`
     claim's `0x8023` cancellation). The store's own `tel.audit.reserve_tier_changed` event is not
     Recovery-class: its class is `TierChange` (nv-stx's ruling, 5 November 2026), owed in SEAM-19 0.42 (WP-D0-04
     t3c-0, lane nv-stx3; XO ruling X3; §13 item 5), and it carries no floor change. Under nv-stx's ruling Q-C4 (a),
     which t3c-0 implements, the store refuses a tier-changed `0x0100` in any batch but its own tier-change batch, so
     no batch here carries one.
   - **Never past the budget.** The exemption lifts the tiers, never the budget. A Recovery batch may use the one
     shared 1 MiB reserve, and never more than the store's three shares together, 11 MiB in total (journal 4 MiB,
     audit 6 MiB, that reserve; three of the 16 MiB state budget's shares, SEAM-19 §3.20 budgets row). A batch the
     reserve cannot hold is refused before its first write: with `TEL_AUDIT_RESERVE_FULL` if it has an audit part and
     the audit share's use after it would exceed 6 MiB, and otherwise with `MGT_LOCAL_PERSIST_FAILED` (SEAM-19
     §3.20). The floors stay at their last durable value, the operation reports the failure, and only reserve relief
     (export, retention-approved compaction) remains. For a revocation-feed advance, that failure delays only
     durability: the entries are already enforced in memory ("Enforcement never waits for the floors", below). Feed
     deltas that carry entries, and strict-superset snapshots, share that reserve with operator teardown. They are
     bounded by the verifier's signed issuance (§3.16: the feed is a COSE_Sign1 by a `feed_signers` key of the
     installed bundle, and each entry revokes a subject), never by the card's own traffic. Rule 1's monotonic
     generation, together with the new-entry requirement, gives at most one Recovery batch per signed message.
     (0.30 r10) A cap on the feed's part of that reserve is owed (§13 item 5, the fourth request): by default at most
     256 KiB of the 1 MiB, with a feed batch over it refused while its entries stay enforced in memory.
   - **The batch rule.** A batch is Recovery-class only if every record in it is one of these: a `Recovery` row of the
     table, a record its owning seam classifies as Recovery-class, the batch's own `0x0100`, or the batch's own
     `0x0040` `OperationRecord` and `0x0042` `IdempotencyRecord` (every management mutation's batch holds them,
     SEAM-19 §3.20, SEAM-17 §3.13.1). Any other record makes
     the whole batch ordinary: an `Ordinary` row, a change the table does not list, or another seam's record (an
     account, session or other `0x80xx` record) that its seam does not classify. The development-exit batches carry a
     `0x8050` record, which is Recovery-class only once SEAM-19 §3.21 says so; until then those batches are ordinary.
     (0.32) [PROPOSED] A batch this item covers is Recovery-class only if it also holds at least one floor record of a
     `Recovery` row, or a record its owning seam classifies as Recovery-class. Its `0x0040`, `0x0042` and `0x0100`
     alone never make one. The store's check ("Never unaudited") counts the batch's own `0x0040` as its state
     record, so without this rule an audit-only batch would pass the tiers for free. SEAM-19 has accepted a store
     check for the whole Recovery class that closes this gap (§13 item 5).

   | Change | Record | Class |
   |---|---|---|
   | Activation: the first floors record (`create_initial`, §3.5 step 3), or `cluster_id` set at join | `0x8013` | `Ordinary`: refusing it leaves the card unactivated or unjoined |
   | A role's `AdmissionGeneration` advanced by a new decision. An admission is withdrawn only as a revocation-feed entry (§3.16; the `prod`-decision revocation of §3.21), never by a key-9 advance. A new decision may narrow a scope (a higher `scope_generation`, §3.12), but peers re-check scope per stream from desired state (SEAM-08 §3.8 check 1), so refusing the advance keeps no access the narrowing withdraws | `0x8013` key 9 | `Ordinary` |
   | `revocation_feed_generation` advanced by applied deltas that carry at least one entry (§3.16 rule 1; each entry revokes its `subject`). A message with no entries (a heartbeat, §3.16 key 9) is no `Recovery` row: if it advances key 8 at all it is ordinary, so automated feed traffic never draws on the shared reserve. One key-8 advance that applies several messages is this row only if every message it applies carries at least one entry; the applier writes the messages that carry entries in a batch of their own | `0x8013` key 8 | `Recovery` |
   | `revocation_feed_generation` advanced by a snapshot whose revoked set is a strict superset of the installed one (the in-memory set, "Enforcement never waits for the floors" below): every installed entry is present unchanged (the same `id`, `subject` with its `below_*` bound, `reason`, `effective_generation`, `effective_from_ms` and `issued_by`) and at least one entry is new (an `id` the installed set lacks, or (0.31) a further `subject` under an installed `id`: the set is keyed on (`id`, `subject`)); the comparison reads only the revoked set, and `generation` is the advance itself. A snapshot with an equal set revokes nothing new and is ordinary, so a heartbeat refused at the floors cannot return through the snapshot fallback as a `Recovery` batch | `0x8013` key 8 | `Recovery` |
   | `revocation_feed_generation` advanced by any other snapshot (one with an equal revoked set, or one that drops or changes an installed entry, for example a lower `below_*` bound or a later `effective_from_ms`) | `0x8013` key 8 | `Ordinary` |
   | `trust_bundle_generation` advanced by a removal-only bundle. Against the installed bundle, every §3.4 field is compared: `version`, `trust_domain`, `cluster_id` and `extensions` are equal; `generation` is greater (the advance itself); `issued_at_ms` is not compared; `min_peer_bundle` is not lower; the `planes`, `verifier_members`, `feed_signers` and `nvidia_roots` entries are each a subset (a kept verifier member keeps its `id`, `node` and `cert` unchanged, and its `capabilities` are a subset); `retired` is a superset; and at least one of these narrows: an entry or a capability removed, an entry newly retired, or a higher `min_peer_bundle`. A bundle equal to the installed one in every compared field withdraws nothing and is ordinary | `0x8013` key 7 | `Recovery` |
   | `trust_bundle_generation` advanced by any other bundle: one equal in every compared field, anything added, replaced or un-retired, a capability added, a lower `min_peer_bundle`, or a `version` or `extensions` change | `0x8013` key 7 | `Ordinary` |
   | `key_epoch` and `mk_fingerprint` advanced by a recovery rotation (§3.5 "MK rotation": development exit, suspected compromise, corrupt key store) | `0x8013` keys 3, 4, with the `0x8010` `NodeIdentityRef` update (key generation, public key reference) in the same batch (SEAM-17 §3.13.1) | `Recovery` |
   | `key_epoch` and `mk_fingerprint` advanced by a continuity rotation (§3.5 "MK rotation": scheduled; the old `MK` signs it) | `0x8013` keys 3, 4, with the `0x8010` update in the same batch | `Ordinary`: refusing it leaves the old `MK` in force, the node as it was |
   | Development entry and production re-entry (SEAM-19 §3.21): Production or ProductionIneligible → EnteringDevelopment, EnteringDevelopment → Development (`development_epoch` + 1), an aborted entry EnteringDevelopment → Production, and ProductionIneligible → Production | `0x8013` keys 5, 6 | `Ordinary`: refusing one leaves the node in its more restrictive state |
   | Development exit (SEAM-19 §3.21): Development → Disabling (`development_epoch` + 1) and Disabling → ProductionIneligible | `0x8013` keys 5, 6 | `Recovery` |
   | A consumed enrollment claim (SEAM-23) | `0x8020` | `Ordinary` |
   | (0.32, once SEAM-23 OD-CON-29 closes on the binding-floor form) A console-binding reservation: a create's pending `0x8021` carrying the generation the card reserved, with the `ConsoleBinding` clamps it carries (§3.16 "The `ConsoleBinding` subject", rules 1 and 3). A pending record moving to `removed` (cancelled, denied or expired, SEAM-23 0.5 §3.5.2) keeps its generation and is no floor change. The clamps ride on the reservation's pending `0x8021` (OD-CON-29, agreed with nv-stx3; §3.16 rule 3, §13 item 5). A separate record for them would first need a new SEAM-19 §3.20 registry type: critical, a security record that compaction never drops, with its own class row here | `0x8021` | `Ordinary`: refusing it leaves the card as it was, and no create is sent |
   | A console binding activated, renewed or transferred in; re-authorized (Revoked → Active, SEAM-23 §3.6.3); a transfer started (Active → Transferring, SEAM-23 §3.7.1: its batch also journals the `transfer` claim, and refusing it leaves the current binding as it was, revoking nothing); or a transfer aborted or expired (Transferring → Active); or (0.31) a transfer completed (the old binding Transferring → Revoked in the §3.7.1 batch that activates the new binding: the transfer-completion operation) | `0x8021` | `Ordinary` |
   | A console unbind (local unregister: Active → Removed, Revoked → Removed or (0.31) Transferring → Removed, SEAM-23 §3.5.2, §3.7.3; the floors are kept) or a binding-credential revocation (Active → Revoked or (0.31) Transferring → Revoked: a credential revoked locally by the node administrator's revoke route, or by the console through the card's handler `con.binding.console_revoked`, SEAM-23 §3.6.2; the diagram's "card-side revoke" is that handler). (0.32) [PROPOSED] Also a revoke of a Revoked binding whose `0x8021` would raise `revoked_credential_floor` (Revoked → Revoked, a further credential revoked): by the record predicate below it is not a no-op, and like any revocation it only tightens, so the local revoke route can still map to `Teardown` (only it can write this edge: SEAM-23 0.5 §3.6.2 lets `con.binding.console_revoked` journal `→ Revoked` only from Active or Transferring). SEAM-23 0.5 §3.5.2 makes such a revoke change nothing, so this row is the defence for a held record whose floor is behind. (0.31) The two Transferring exits cancel the pending transfer in the same batch; they are [PROPOSED] in SEAM-23 0.5 (§3.5.2 "Leaving `Transferring`", lane nv-stx3), which lands after this version | `0x8021`, and for the two Transferring exits the `transfer` claim's `0x8023` moving to cancelled, which SEAM-23 0.5 classifies as Recovery-class as that record's owning seam | `Recovery` |

   - **Where the class comes from.** The writer takes the class from the operation, never from a request field,
     header or flag.
     - **Routes.** The writer derives the class from the compiled route registry row (SEAM-17), and a test checks
       the mapping (nv-stx's ruling 4(a) on #680).
     - **Writers that are not routes** (the revocation-feed applier, the trust-bundle installer, admission renewal,
       the recovery `MK` rotation, the continuity `MK` rotation, the agent's handler for a console-initiated
       credential revocation, `con.binding.console_revoked` (SEAM-23 §3.6.2; named in SEAM-23 0.5, the card's only
       non-route writer of `→ Revoked` besides the transfer completion), and (0.31) the transfer-completion operation
       of SEAM-23 §3.7.1): each is a named operation type, listed in the
       same mapping test. The two rotations are separate operation types: the §3.5 trigger in the agent's code (the
       development-exit flow, the compromise or key-store recovery command, the schedule) picks one, never a reason
       a caller supplies.
     - **The mapping rule.** An operation maps to `Teardown` or `RecoveryAction` only if every floor change it can
       write is a `Recovery` row (CT-ID-71). The local-unregister route (SEAM-23 §3.7.3) maps to `Teardown`: every
       source state it can leave (Active, Revoked and (0.31) Transferring) is a `Recovery` row, so Revoked → Removed
       stays `Recovery`. The revocation route and `con.binding.console_revoked` map to `Teardown` for the same reason
       (Active → Revoked and (0.31) Transferring → Revoked; (0.32) and, for the local revoke route only, Revoked →
       Revoked when its `0x8021` raises `revoked_credential_floor`). (0.32) Each of these three maps to `Teardown` only on
       one of those state-changing edges. With no `0x8021` change it writes no state batch (the no-op rule below).
       (0.31) The transfer-completion operation never maps to `Teardown`: its batch also activates the new binding and
       consumes the claim (`Ordinary` rows).
     - **(0.32) [PROPOSED] A no-op revoke or unregister writes no state batch.** Sometimes the binding is already in the
       target state: a revoke of a Revoked binding (the old binding after its transfer completion won included), or an
       unregister of a Removed one. SEAM-23 0.5 §3.5.2 says such a request "changes nothing and returns the binding's
       current view". The local-unregister route, the revocation route and `con.binding.console_revoked` read the
       binding's `0x8021` under the journal's single writer at commit, the same read as SEAM-23 0.5 §3.5.2's
       precondition. They never decide at request admission.
       - **The predicate is the record.** A route is a no-op only when the `0x8021` it would write equals the held
         record: the state, the generations and `revoked_credential_floor` are all unchanged. A route whose `0x8021`
         would differ in any field is not a no-op, and it follows the class table. The state field alone never
         decides: SEAM-23 §3.7.1's completion batch does not say that it sets `revoked_credential_floor`, so "already
         Revoked" alone could skip a floor change.
       - **No state batch, the current view.** A no-op writes no `0x0040`/`0x0042` batch and no `0x8021`, so no state
         batch meets the audit tiers. Its one audit event (below) is the store's `AuditOnly` one-frame batch, a lone
         `0x0100` with no state record (SEAM-19 §3.20 `0x0100` row, 0.41 interim). It answers with the binding's current view at every tier. The response is SEAM-17's
         (nv-stx's #695 Q2 (i) ruling, owed in SEAM-17) and agrees with SEAM-23 0.5 §3.5.2.
         `con.binding.console_revoked` has no HTTP response and acts only on its session's current credential
         generation (SEAM-23 §3.6.2): it writes no state record, and the binding stays Revoked.
       - **The attempt is audited** (nv-stx3's ruling as SEAM-18 owner, 5 November 2026; SEAM-18 §3.9 as written, with
         no SEAM-18 text change):
         - At `normal`, `warn` and `mutation-floor` the route writes exactly one J1 `AuditOnly` event
           (`Store::append_audit_event`, scope this node), then answers its current view. The event's kind is the
           route's existing `con.binding.*` kind, recording that nothing changed. 0.32 adds no kind; SEAM-23 0.6 names
           the detail. `mutation-floor` admits the event because a no-op changes no state, and SEAM-18 §3.9 lets
           permitted reads continue there.
         - At `recovery-floor` the route writes no event. It still answers its current view, as a read that needs no
           audit record (SEAM-18 §3.9, `recovery-floor` row). It is not refused, and nothing is fabricated or queued.
         - It never writes a `0x0040`/`0x0042` batch or a `0x8021`.
       - **A failed audit write** (agreed with nv-stx3 as SEAM-18 owner, 5 November 2026):
         - (a) Three failures are covered: a refusal before the first `write()` (`MGT_LOCAL_PERSIST_FAILED`), the
           store refusing the event itself (`AuditReserveFull`, `Store::append_audit_event`), and a failed `write()`
           or `fdatasync` (outcome unknown). In each, the route still answers its current view, and the answer and
           its code do not change.
         - (b) The store's own consequences stand. A failed `write()` or `fdatasync` turns the journal
           `ReadOnly(AfterIoError)` (SEAM-19 §3.20), with whatever readiness follows. The route never retries the
           event: after an unknown outcome it may already be durable, and a retry would duplicate the audit record.
         - (c) The route logs one `tracing::warn!` with `err.code` and the route name only (SEAM-18 §3.4 fields). It
           logs no binding generation from the console and no credential material.
       - **The defence stays.** By the batch rule above, an audit-only batch is never Recovery-class. No writer offers
         `0x0040`, `0x0042` and `0x0100` alone as `Teardown`.
     - **Sources that can write either class** (a trust bundle, a feed snapshot): the writer compares the decoded new
       value with the installed one in its own code. It takes the `Teardown` branch only when the comparison yields
       the `Recovery` row. A decode failure, a missing installed value or an unlisted difference takes the ordinary
       branch.
     - **Enforcement never waits for the floors (r9).** The tier gate governs only the durable key-8 write, never
       enforcement. "Known revocation stops new grants immediately" [ARCH] (MVP §3 L278). So the feed applier applies
       every entry of a verified feed message (delta or snapshot, §3.16 signature and order checks passed) in memory
       on receipt, whatever the class of its durable write and whether that write commits:
       - it calls `PeerVerifier::on_revocation` for the entries (rule 2);
       - it merges them into the in-memory revoked set that every new grant, lease and admission decision reads. An
         entry whose (`id`, `subject`) is already in the set keeps the stricter of the two (the higher `below_*`
         bound, the earlier `effective_from_ms`) until a committed advance. (0.31) The set is keyed on (`id`, `subject`): an
         incoming entry with an installed `id` but another `subject` is a further entry and is enforced too, never a
         replacement. For the same (`id`, `subject`) the installed `reason` and `issued_by` are kept beside the
         stricter bounds. A message whose `generation` equals the in-memory generation is merged in memory only (add,
         never drop) and is never written durably;
       - while a durable advance is refused, it never removes an installed entry from that set. An entry leaves the
         set only with a committed advance whose snapshot drops it.

       Two generations are kept apart. Rule 1's `current` is the in-memory generation: that of the last message
       applied in memory, never below the durable floor (key 8). A refused durable write leaves the durable floor
       where it was (`load` returns the old floors) but moves the in-memory generation, so the next in-order delta
       (`base_generation` equal to the in-memory generation) is applied in memory on receipt and only the durable
       floor lags. The applier closes that durable gap with a snapshot (§3.16 rule 1), fetched from the verifier under
       rule 4's backoff. The snapshot's durable write commits at the floors only if it is a strict superset of the
       in-memory set as it stood before the snapshot; its entries are applied in memory either way. After an agent
       restart, key 8 holds the durable generation but no revoked set, so the applier starts with no in-memory set and
       no in-memory generation (missing, not empty). It applies no delta until it has applied a verified snapshot whose
       `generation` is not below the durable floor and (0.30 r10) that is fresh: its `issued_at_ms` is no more than
       `identity.feed.max_staleness_s` before trusted time (SEAM-06). A verified snapshot that is not fresh is refused
       (not applied, not written) and the applier fetches again; without trusted time it applies none. Until then it
       has applied no feed: rule 3 refuses new grants that require current revocation knowledge, and any other check
       that reads the revoked set while it is missing refuses with `ID_REVOCATION_FEED_STALE` rather than reading it
       as empty. That first snapshot's entries are enforced on receipt, even though, with no installed set to compare
       against, its durable write is ordinary and refused at the floors. A refusal at the floors therefore delays only
       durability, never enforcement.

       (0.30 r10) **After a restart, freshness is the bound.** At the floors the durable floor can lag the lost
       in-memory generation, so a verified snapshot between them (durable `g`, an entry `E` applied in memory at
       `g + 2`, a snapshot at `g + 1` without `E`) is not below the durable floor. Only freshness refuses it: it is
       accepted only if issued within `identity.feed.max_staleness_s` of trusted time, so a captured or long-delayed
       snapshot is refused, and rule 3's age is measured from `issued_at_ms`, never from arrival, so a replayed
       message refreshes nothing. A verifier member signs each snapshot when it serves it (`issued_at_ms` is the
       signing time, so a reachable member can always give a fresh one), and only from the committed head of the
       verifier's replicated journal (OD-ID-03 (a)). Freshness alone does not close the gap: a member whose head stays
       at `g + 1`, or a compromised member that `E` itself revokes, can go on serving fresh snapshots at `g + 1`, and
       the card would stay "fresh" without `E` until it applied a message at or past `E`'s generation. So (0.30 r10)
       **the first snapshot after a restart is a majority read.** (r11) The voters are every `verifier_members` entry
       (counted by `id`) of the newest root-signed bundle the installer has obtained, installed or not: a bundle
       refused durably at the floors still sets the count, though the members it adds cannot answer until it commits.
       The read needs answers from a quorum of ⌊n/2⌋ + 1 of those n voters (one member in development; with two
       voters the quorum is both, so one unreachable member stalls the restart read, which costs availability only).
       An answer is a fresh verified snapshot, and it counts for voter M only if it arrived over a `verifier.api`
       session to M's own endpoint whose server leaf (`svc` role `verifier`, §3.12) names M's `node`, and it verifies
       under M's feed-signing key with that key usable in memory (§3.4: the key of M's `cert`, M holding `feed-sign`,
       its digest in `feed_signers`; a key that a refused bundle adds is not usable). Each voter counts once and each
       key counts once, so a member's second key, or one member's key over another member's session, adds no answer.
       A voter that cannot answer that way never counts, so a bundle with fewer than a quorum of usable feed-signing
       voters never completes the read and the feed stays stale (fail closed). Counting over all voters, not only
       the feed signers, keeps every quorum of answers intersecting every journal commit majority, whatever the
       signer subset. Two voters on one card count separately, as they do in the journal; a card holding a quorum of
       voters is the majority-compromised residual below. Each member is read at its own endpoint (the source of its
       address is qualify in M0); one shared address in front of several members (a VIP) can never complete the
       read. n is fixed by the bundle: a `VerifierMember { id }` entry that an answer carries makes that member's
       answers count for nothing from then on, but never lowers n or the quorum. The applier applies the quorum's
       union: every entry any answer carries (a same-(`id`, `subject`) entry keeps the stricter bound, as in the merge
       above (0.31)) at
       the highest `generation` among them, dated by the oldest of their `issued_at_ms`. (r11) Each answer's entries
       are enforced on receipt (`on_revocation` fires) before the quorum completes, but nothing else moves before it:
       not the in-memory generation `current`, not the set's presence (a check that reads the set still refuses with
       `ID_REVOCATION_FEED_STALE`), and not rule 3's age. So one answer at an arbitrarily high generation cannot make
       the honest answers "below `current`" and jam the read. Because the durable bundle can be stale (a member
       replaced while the card was at the floors, its removal held only in memory and lost at the restart), the read
       is repeated whenever it obtains a newer bundle: when an answer announces a higher `trust_bundle_generation`,
       the installer obtains that bundle by the rule below (it is root-signed, so no member can forge it), enforces
       its narrowings, and the applier repeats the read over the new bundle's voters. An earlier answer still counts in
       the repeated read if it came from a voter of the new bundle with the same `node`, under a key still usable,
       and is still fresh;
       every earlier answer's entries stay enforced either way. The feed counts as current only
       after a quorum read over the voters of the newest bundle obtained. Under OD-ID-03 (a) a revocation is
       committed by a majority of the journal's members; while the journal's commit configuration is the
       `verifier_members` of the newest published bundle, a quorum read includes a voter whose committed head is at
       or past it, so a single lagging or compromised member can add entries (fail closed) but cannot drop one that
       an up-to-date member holds. Until that read has completed, the feed is stale (rule 3). Three residuals remain
       and are stated under OD-ID-03 until it specifies the journal's commit and read rule: a majority of the voters
       lagging or compromised at once (including a follower that has not yet learned the latest commit index); the
       card's voter set differing from the journal's commit configuration (a journal that grows or shrinks before
       the card has obtained the bundle listing its members), which the argument needs OD-ID-03 to rule out by
       making the commit configuration the `verifier_members` of a published root-signed bundle, changed by joint
       consensus and published before the new configuration commits anything; and a compromised feed signer that
       signs a message at an arbitrarily high `generation`, which jams the feed in a running agent (every honest
       delta then has a gap and every honest snapshot is below `current`, so later revocations stop arriving until a
       bundle rotation removes that signer; the same signer's answer can also carry `VerifierMember` entries that
       silence honest voters, which stalls the restart read until that rotation: fail closed, availability only).
       The third already exists in a running agent, because rule 1 does not
       tie `generation` to `base_generation`; the restart read does not add it. Freshness is read on SEAM-06
       `QualifiedNow`, the agent's trusted time as for §3.12's `mgmt` issuance: a snapshot counts as fresh only if
       `issued_at_ms` ≥ `QualifiedNow.upper` − `identity.feed.max_staleness_s`, and any feed message whose
       `issued_at_ms` is later than `QualifiedNow.upper` + `identity.max_clock_skew_s` is refused (§3.16 rule 3).
       So a message stays fresh for at most `identity.feed.max_staleness_s` + `identity.max_clock_skew_s` after
       receipt (420 s at the defaults). Without qualified time no snapshot is applied after a restart, and in a
       running agent rule 3 counts the feed as stale. The trust bundle has the same gap, because its narrowings
       live in memory while its durable write is refused. Its own `issued_at_ms` cannot bound that gap: the cluster
       identity root signs bundles offline and rarely (§3.4, OD-ID-01), so the field stays informational. After a
       restart the installer loads the durable bundle (key 7) and keeps using it, with the pinned root, to verify the
       `verifier.api` session, feed signatures and any newer bundle. It counts as current for rule 3's grants only once
       the quorum read above, repeated over the voters of each newly obtained bundle, has completed and the installed
       bundle meets the highest `trust_bundle_generation` (§3.16 key 8) that a counted answer announces, unless that
       announcement has been discarded. (r11) An announced higher generation makes the installer ask every voter for
       that bundle (`GetTrustBundle { min_generation }`, each over its own session) and take it from any voter that
       serves it; its narrowings are enforced on receipt. The announcement is discarded only when a quorum of the
       voters has answered, each over its own session, that it holds no bundle of that generation, and the discard is
       logged with `tracing::warn!`; one failed fetch never discards it. A "none" counts only from a voter whose
       answer could count (its own session, its key usable, not revoked), and a "none" for `min_generation` X
       answers every announcement at or above X in that read. Each voter's announcements count once per read, at
       the highest generation it has announced, so re-announcing ever higher generations gains it nothing. Until the bundle is obtained or the
       announcement discarded, rule 3's grants refuse as stale, which costs availability only. A quorum answering
       "none" intersects any journal majority that published the bundle. So a single lagging or compromised member, a
       replaced one included, can neither bring back an anchor, signer or member that the lost narrowing removed nor
       hold restarts stale by announcing a bundle that does not exist; a quorum of the voters doing either is the
       first OD-ID-03 residual above.

       **No rollback between the two generations.** A verified feed message whose `generation` is below the in-memory
       generation is refused like one below the durable floor: it is not applied and not written. The durable class
       of a snapshot is decided against the in-memory set, never the durable floor alone. So, in a running agent, a
       signed but older snapshot (from a lagging verifier member, say) that lies between the durable floor and the
       in-memory generation can never commit, at the floors or after relief, and cannot drop an entry the card has
       already applied; after a restart, the freshness bound above applies. The same holds for trust bundles, with
       the in-memory (narrowed) bundle as the reference. Then:
       - A snapshot with the installed set (the fallback after a refused heartbeat) is refused durably and revokes
         nothing new, so heartbeat traffic never reaches the reserve through the fallback.
       - An issuer snapshot that drops one entry and adds another is refused durably: the added entry is enforced at
         once, and the dropped one stays enforced until a committed advance.
       - Rule 3 still refuses new grants once the last message applied in memory is older than
         `identity.feed.max_staleness_s`, measured from its `issued_at_ms` against trusted time (0.30 r10); a message
         held unapplied (a delta past a gap) does not refresh it.

       A refused automated advance (the feed applier, the trust-bundle installer) is logged with `tracing::warn!`.
       (0.30 r10) Its durable write is retried on a change, never on a timer: when the store leaves the floors (a tier
       change), or when a newly verified message carries an entry or a new generation (a heartbeat at the applied
       generation is no change), and at most once per 30 s (SEAM-20 §3.10's `after_change` poll bound; (r11) a
       change within 30 s of the last retry schedules one retry at that bound if none is scheduled, so it is never
       dropped, and that retry writes the state as it then stands). The refusal
       codes are `after_change` (`TEL_AUDIT_RESERVE_FULL`, SEAM-20 §3.10), so no timed loop retries them. Rule 4's
       timed backoff (1 s doubling to 60 s, full jitter) applies only to fetches from the verifier; a local refusal of
       an admission renewal's key-9 write is such a refusal, retried on a change, not a "failed renewal" under rule 4. A refused advance writes no J1 audit-only event per refusal, so automated
       refusals never push the audit share from `mutation-floor` to `recovery-floor`.

       The trust-bundle installer follows the same rule. A verified bundle's narrowings are enforced in memory on
       receipt, whatever the class of its durable write and whether that write commits: an entry or a capability
       removed, an entry newly retired, a higher `min_peer_bundle`. Its additions (an entry or capability added,
       replaced or un-retired, a lower `min_peer_bundle`) take effect only with a committed advance. So a bundle that
       retires a compromised anchor and also adds one is refused durably at the floors, yet the retirement holds at
       once. A bundle refused at the floors that rotates `feed_signers` (the old signer removed, a new one added)
       leaves no usable feed signer in memory. No feed message verifies until a committed advance, and the feed ages
       into rule 3's staleness: this fails closed and costs availability only. A refused rotation of verifier members
       does the same to admission.
     - `0x8020` and `0x8021` are SEAM-23's payloads; this table classifies only the changes it lists for them. A
       transfer completes in one batch that activates the new binding and revokes the old one (SEAM-23 §3.7.1), so by
       the batch rule that batch is ordinary, and it fails closed at the floors. (0.31) The class of a binding
       transition follows its operation, never its edge alone. Transferring → Revoked by the transfer-completion
       operation is `Ordinary`. The same edge written by the revocation route or `con.binding.console_revoked`
       (SEAM-23 0.5) is `Recovery`, and so is Transferring → Removed by the local-unregister route. Both exits carry
       the `transfer` claim's `0x8023` cancellation in their batch, and that record is Recovery-class because SEAM-23,
       its owning seam for the `transfer` kind, says so. Any other `0x8023` in such a batch (a new claim, or a
       cancellation of another claim) is unlisted, so the batch is ordinary. SEAM-23 0.5 refuses the completion once
       either exit has committed, and once the completion has committed it writes neither Transferring exit (a later
       revoke of the old binding changes nothing, so (0.32) it writes no state batch and answers its current view, by the
       no-op rule above; a later unregister
       is Revoked → Removed, already `Recovery`).

### 3.4 Trust anchors and the trust bundle

```mermaid
flowchart TB
  R["Cluster identity root (prod)<br/>ECDSA P-384, offline, security administrator"]
  R --> VM1["Verifier member V1 certificate<br/>admission-sign + feed-sign"]
  R --> VM2["Verifier member V2 certificate"]
  R --> S1["svc-issuing-V1 / V2 (P-384, 1 y)"]
  R --> M1["meta-issuing-V1 / V2"]
  R --> K1["kms-issuing-V1 / V2"]
  S1 --> L["svc leaf: lb, storage, agent, kms (verifier client and K1 audit-seal only), provider processes, frontend readiness (P-256, 24 h)"]
  M1 --> T["meta leaf: TiKV, PD, CP-019 broker in nv-stx-storage"]
  FA["frontend anchors: operator CAs for customer-managed HAProxy<br/>(lb.readiness only)"]
  K1 --> KM["kms leaf: nv-stx-kms members"]
  DR["Development root (dev-id)<br/>separate, never in prod bundles"] --> DL["dev leaves"]
  NV["NVIDIA device attestation roots<br/>(verifier bundle section only)"]
  CT["Console trust pin<br/>(agent only, per binding)"]
```

[ARCH] Trust roots are pinned through authenticated enrollment, signed records bind namespace/issuer/key
version/purpose/policy generation/validity, and replay or rollback is rejected (MVP §10 L728; stated for KMS
records and applied here to identity records [PROPOSED]). Marketplace signing roots, license authority and
customer KMS roots stay separate (MKT L669) [ARCH]; the identity roots of this seam are a fourth, independent
set [PROPOSED].

`TrustBundle` (CDDL in `schemas/records/id/trust-bundle.v1.cddl`; encoded as deterministic CBOR inside
COSE_Sign1 signed by the cluster identity root) [PROPOSED]:

| Field | CBOR key | Type | Meaning |
|---|---|---|---|
| `version` | 1 | uint | schema version, 1 |
| `trust_domain` | 2 | tstr | `prod` or `dev-<id>` |
| `cluster_id` | 3 | bstr .size 16 | `ClusterId` |
| `generation` | 4 | uint | `TrustBundleGeneration`, strictly increasing |
| `issued_at_ms` | 5 | uint | issuer clock, informational. (0.30 r10) It never decides freshness, because the cluster identity root signs bundles offline (OD-ID-01): after an agent restart a bundle's currency comes from the highest `trust_bundle_generation` (§3.16 key 8) that a counted answer of the restart quorum read announces, unless a quorum of the voters answers that no such bundle exists (§3.3 item 8) |
| `planes` | 6 | map plane → [* bstr] | DER issuing-CA certificates per plane; `frontend` holds only operator CAs for customer-managed HAProxy readiness certificates (§3.1) |
| `verifier_members` | 7 | [* member] | `{ id: VerifierMemberId, node: NodeId, cert: DER, capabilities: [admission-sign, feed-sign, issue-svc, issue-meta, issue-kms] }` |
| `feed_signers` | 8 | [* bstr] | SPKI digests allowed to sign the revocation feed. (0.30 r11) Each entry is the SHA-256 of the DER SubjectPublicKeyInfo of a `verifier_members` entry's `cert` (as `leaf_spki_sha256`) whose member holds `feed-sign`: a member's feed-signing key is its `cert` key. An entry that matches no such member verifies nothing. A feed message names no key: the consumer tries each usable feed-signing member key of its bundle (≤ 16) and exactly one must verify, as for decisions (§3.10, OD-ID-30 (a)); that member is the signer. One member key therefore signs decisions (`admission-sign`) and the feed (`feed-sign`), and the COSE content type keeps them apart: the feed's is `application/nvstx-revocation-feed+cbor;v=1` (§3.16), and a consumer refuses a feed message with any other content type |
| `retired` | 9 | [* bstr] | SPKI digests that must no longer be accepted |
| `min_peer_bundle` | 10 | uint | peers presenting an older bundle generation in HELLO are asked to refresh before new streams |
| `nvidia_roots` | 11 | [* bstr] | NVIDIA attestation root certificates (present only in the verifier's copy) |
| `extensions` | 12 | map | unknown keys with critical flag; unknown critical ⇒ reject bundle |

Distribution [PROPOSED]: a card receives its first `prod` bundle inside the signed, versioned cluster-join desired
state over its mutually authenticated management connection [ARCH basis] (MVP §15 L1027: desired state covers
identity and certificates; §10 L728: pin trust roots through authenticated enrollment); it never fetches an
unauthenticated first bundle from a verifier address. Afterwards the verifier serves the current bundle
(`GetTrustBundle`) and announces generation changes on the revocation feed (§3.16). Each service stores the highest accepted bundle in its role state and
refuses a lower generation (`ID_FLOOR_ROLLBACK`). An anchor rotation publishes the new CA in generation `n`,
issues new leaves from it from `n+1`, and lists the old CA in `retired` only after every leaf it issued has
expired (≤ leaf lifetime + clock-skew bound).

### 3.5 Card activation identity

[ARCH] On first enabled core startup each card creates a unique identity key in qualified local protected
storage; the private key never leaves the card; a dormant preload does not run this until activation (MVP §15
L1017). Unique identity/claim material is generated on activation rather than shipped (MVP §3 L185). The
empty host has a pinned identity, management TLS and no default shared password (ADMIN §1.1 L25).

[PROPOSED] Activation procedure (nv-stx-agent, first `enable`, before any listener binds):

1. Read the CSPRNG (`getrandom`), refuse to continue if the kernel reports it unseeded.
2. Generate `NodeId` (16 random bytes, non-zero, SEAM-02 §3.2) and `MK` (ECDSA P-256 with aws-lc-rs; algorithm
   recorded, OD-ID-02).
3. Write the private key to the role key store of the agent (`ServiceKeyStore`, file mode 0600, agent uid,
   path SEAM-19), then `IdentityFloors { node_id, key_epoch: 1, mode: Production, ... }` (record 0x8013, §3.3);
   both durable before step 4.
4. Generate the management TLS server key `MTK` and a certificate signed by `MK` (§3.13 profile `mgmt`; the
   certificate fields are §3.12's "Certificate profile `mgmt`", 0.21).
5. Print `nv-stxctl identity show` output: `NodeId`, fingerprint, algorithm, key epoch.

**File-backed `ServiceKeyStore` baseline (0.14; OD-ID-14 closed at "file 0600 under the role uid").** [PROPOSED]
`nv_stx_identity::keystore::FileKeyStore` is the baseline every role uses until a qualified hardware-backed store
replaces it.
1. The store directory must be owned by the process uid and carry no group or other permission bits. Each key is one
   file holding the PKCS#8 v1 document of an ECDSA P-256 key, owned by the process uid and mode exactly 0600. A key
   file that is a symlink, is not a regular file, or has other permissions is refused (`KeyStoreError::Insecure`),
   never repaired or read.
   (0.24) "The process uid" is the effective uid, the second field of the `Uid:` line of `/proc/self/status` (the
   filesystem uid that file access uses equals it unless `setfsuid` is called, which nv-stx never does). Ownership
   fails closed (INV-ID-58), through one reader and one rule:
   - **The reader** is `nv_stx_net::proc_ids`, hosted in nv-stx-net for layering: nv-stx-identity → nv-stx-net is an
     allowed `[same-layer]` edge (SEAM-01 §3.3), and the reverse would close a cycle. `current()` reads
     `/proc/self/status` and `/proc/sys/kernel/overflowuid` and fails closed when either cannot be read or parsed (no
     single `Uid:` line with four decimal fields; an empty or non-decimal overflow uid). Its pure `parse` is
     crate-private.
   - **The rule** is the pure `owner_rule(owner, ids)`: `Unmapped` when the effective uid equals the overflow uid,
     checked first whatever the owner, then `NotOwner` when `owner` is not the effective uid. `SO_PEERCRED` uses it with
     the peer's uid as `owner`.
   - **Every first-party "owned by this process" check uses it:** the store's directory and each key file;
     nv-stx-lb's bed key files and admission files; nv-stx-lb's storage session `SO_PEERCRED` check
     (`session::check_peer`, #584: `NotOwner` is `PeerUid`, `Unmapped` the unmapped `PeerCred` refusal); nv-stx-net's
     bed file identity (`tls::bed_file`, SEAM-12 0.6);
     nv-stx-storage's bed key files and its acceptor's `SO_PEERCRED` peer check (`admit_peer`); and CP-019's bed
     source key files (`bed_source::check_owner`, through an optional `nv-stx-net` edge that only its
     `bed-config-source` feature enables); and (0.32) nv-stx-net's unix `Binder` (`bind::unix::bind_unix`, SEAM-12
     0.8 §3.4, #670 in flight, lane nv-stx3), in three places. Its directory check covers each directory from
     `runtime_dir` down to the socket's own. A directory passes if it is this process's under `owner_rule`, or, for
     an ancestor above the socket's own directory, if it is root's. The unmapped view is refused first, whatever the
     owner: an unmapped effective uid can prove no ownership, and a user namespace that maps root but not the process
     reads root as 0. Its second check is the inode already at the path, and its third the new socket after `chmod`.
     The binder's root allowance is its own, for trusted ancestors, never a change to `owner_rule` (CT-ID-68 place
     (6)). SEAM-01 CT-WS-64
     (`cargo xtask check-layers`) refuses any other raw reader in product code. The keystore keeps the SEAM-13 names:
     `keystore::check_owned_by_process` (a file's metadata) and `keystore::check_uid_is_process` (a peer uid) delegate
     to it.
   - **The store's mapping:** a reader refusal and `Unmapped` are `Insecure` ("cannot establish file ownership");
     `NotOwner` is `Insecure` ("… is not owned by the process uid").
   - **Why the overflow comparison.** In a user namespace with no uid map, every owner the kernel reports, root's and
     the process's own included, reads as the overflow uid. nv-stx8's arm64 runner data showed it, and an `unshare -U`
     on kernel 7.0 measured `Uid: 65534 65534 65534 65534`, no `uid_map` line, and `/proc/self`, `/proc/self/status`
     and `/etc/passwd` all owned by 65534 (4 November 2026). So an "owned by me" comparison alone passes for anyone's
     file. That failure hits every reader alike, the old owner-of-`/proc/self` one included; the overflow comparison
     is what closes it.
   - **Why never the owner of a `/proc` path.** Measured on kernel 7.0 with `stat -L`, which follows the `/proc/self`
     link as `std::fs::metadata` does: `/proc/self` keeps the effective uid as its owner even for a non-dumpable
     process, `/proc/self/status` turns root-owned for a non-dumpable process, and in an unmapped user namespace both
     read as 65534 (4 November 2026). Neither owner is used: the effective uid comes from field 2 of the `Uid:` line.

   A role whose uid is the overflow uid (65534) is refused; SEAM-19 §3.4's role and worker uids never are. The ids are
   read once when the store opens (roles never change uid after start, SEAM-19 §3.4), and `create` judges them before
   it makes the directory, so a refused create leaves nothing behind. No public bypass: the store's
   `open_with_ids`/`create_with_ids` and each consumer's injected view (nv-stx-lb's, nv-stx-storage's and CP-019's
   `UidView`, storage's `admit_peer`, nv-stx-lb's storage session `SO_PEERCRED` check (`session::check_peer`, #584,
   with its `StartParams.uids` view), CP-019's `process_uids` and `*_with` readers) stay crate-private.
   `ProcessIds` is plain data, and CT-WS-64 also refuses a `ProcessIds` struct literal and `proc_ids::parse` in
   product code, so product code builds no `ProcessIds` of its own; CT-WS-64 is a heuristic with named evasions
   (SEAM-01 §3.21), and the sealed constructor is the follow-up.
2. A key is created once.
   - The store writes a temporary file (`O_CREAT|O_EXCL`, mode 0600), `fsync`s it, and links it to the final name
     with a no-replace `link(2)`. It then removes the temporary file and `fsync`s the directory.
   - An existing name is `KeyStoreError::Exists`, never overwritten.
   - So a crash leaves either no key or a complete, durable key.
3. The store's surface:
   - `public_key_spki` (DER SubjectPublicKeyInfo);
   - `sign` (ECDSA P-256 SHA-256, ASN.1 DER);
   - `derive_secret(name, info)`: 32 bytes of HKDF-SHA256 with the key's PKCS#8 document as input keying material and
     salt `nv-stx/keystore-derive/v1`, used for `IdentityFloors.floor_mac` with info `nv-stx/identity-floors-mac/v1`
     (§3.3).
   No call returns, logs or formats private key bytes (INV-ID-14). Every in-memory copy of the PKCS#8 document is
   zeroized on drop.
4. `nv_stx_identity::node::activate(store)` implements steps 1–2 and the key half of step 3.
   - It generates the `MK` (name `mk`) in the store.
   - It draws the 16 `NodeId` bytes from the system CSPRNG, retrying an all-zero draw.
   - It returns the `NodeId` bytes, key epoch 1, the algorithm `ecdsa-p256-sha256`, the MK SPKI and its
     `NodeFingerprint`.
   - If an `mk` key already exists, it is `ActivationError::AlreadyActivated`: a second activation never creates a new
     `NodeId` or `MK` (INV-ID-13). That includes a key left without floors by a crash between step 3's two writes,
     which recovery (§3.22) must resolve.
5. The floors half of step 3 (record 0x8013) is the agent's `JournalFloorStore::create_initial` (0.26, §3.3
   "`IdentityFloors` in code"). It writes key epoch 1 and `Production` at development epoch 1, only for the `MK` now
   in the key store, and only on a journal with no floors. Before 0.26 this was a later slice.
6. Typing the bytes as SEAM-02 `NodeId` happens in nv-stx-agent. SEAM-02 §3.2 names nv-stx-agent as the issuer of
   kind 0x0010, but SEAM-01's `[mint]` table grants `mint-ids` only to the kernel, the verifier and the console. The
   grant is requested from SEAM-01 (§13 item 5).

[ARCH] The built-in supervisor provides HTTPS management, bootstrap/node-admin authentication and TLS with zero
plugins (MKT L27; ADMIN §1.1 L21); restricted node administration is bootstrapped through the built-in
fingerprint/claim and management TLS path, while the first cluster super administrator is bootstrapped later through
admitted product authority, with no shared default password (ADMIN §3 L97). The initial device bootstrap credential
authorizes installation/host administration only, never customer-data access (COV L79; PDE §2 L29; PCFG L56).
Footprint targets never justify weakening entropy, TLS/evidence/signature validation or enrollment/revocation
floors (MVP §3 L206).

[PROPOSED] SEAM-02 OD-DM-05 describes `NodeId` as generated "at first enrollment"; this seam generates it at
activation, the earliest point MVP §15 L1017 allows and a precondition of enrollment, so the two describe the
same value. A dormant preload has neither `NodeId` nor `MK` [ARCH] (MVP §15 L1017; §3 L185).

`NodeFingerprint` byte layout [PROPOSED]:

```
fingerprint = SHA-256( "nv-stx/node-fingerprint/v1" || 0x00
                       || node_id (16 bytes)
                       || u32_be(len(spki_der)) || spki_der(MK public key) )
display     = "nvfp1:" + Crockford-base32(fingerprint)[0..52] grouped by 4 with "-"
```

The display form is what `console register` shows and what `/nv-dev-core` compares (DIST §3 L92) [ARCH for the
comparison; encoding PROPOSED]. Because `node_id` is inside the digest, a rotated `MK` yields a new fingerprint
while `NodeId` stays stable.

**MK rotation.** [ARCH] Potentially exposed card management/identity keys are rotated before readmission while
the logical node ID and revocation floors are preserved (PDE §8 L162; ADMIN §9.5 L344). [PROPOSED] Two forms:

| Form | When | Authority | Effect |
|---|---|---|---|
| Continuity rotation | scheduled, not suspected compromised | old `MK` signs `RotationStatement { node_id, old_fp, new_fp, new_key_epoch, issued_at }` | console and verifier accept it; key epoch +1 |
| Recovery rotation | development exit, suspected compromise, corrupt key store | independent recovery/admission policy: security administrator (or console owner for the management binding) approves the new fingerprint out of band; old `MK` signature is ignored | key epoch +1; all service decisions for the node revoked; fresh device admission |

### 3.6 Identity side of console enrollment

Flow, states and registry are SEAM-23 (CON); card routes are SEAM-17 (MGT). This seam fixes the identity
material those flows carry.

[ARCH] `nv-stxctl console register --url ...` authenticates the expected console TLS identity, creates a
short-lived node-bound request and displays URL, user code and card fingerprint (MVP §15 L1019-L1023). The
authorization and issued credential are bound to proof of possession of the card key, the intended console and
the fresh request (MVP §15 L1023; ADMIN §1.3 L68). For a private CA, already provisioned trust or an explicit CA
file is used; no insecure bypass (DIST §3 L83). The polling credential is never displayed or logged (DIST §3
L86). Registration grants restricted management only (MVP §15 L1023).

Identity fields of the enrollment request [PROPOSED; carried by CON messages]:

| Field | Type | Rule |
|---|---|---|
| `node_id` | `NodeId` | must equal floors |
| `key_epoch` | u64 | current |
| `csr` | PKCS#10 DER, ≤ 4 KiB | subject empty; SAN URI `nvstx://mgmt/node/<node_id>`; signed by `MK` (proof of possession); extension request carries `request_nonce` digest. (0.32) Once SEAM-23 OD-CON-29 (in flight) closes on the binding-floor form, the extension carries one digest that binds `request_nonce` and `binding_floor` together under this one `MK` proof; its byte encoding is SEAM-23's under OD-CON-29. The console recomputes it from the request body and refuses a mismatch with `ID_KEY_POSSESSION_FAILED`. Until then the extension carries the `request_nonce` digest alone (SEAM-23 0.5 §3.4.2) |
| `request_nonce` | 32 random bytes | fresh per request; binds approval to this request |
| `binding_floor` | u64 | (0.32; carried once SEAM-23 OD-CON-29 closes on the binding-floor form) the card's console-binding floor of §3.3, read through `FloorStore::load` from every `0x8021` record, pending and expired reservations included (§3.16 "The `ConsoleBinding` subject"; this replaces SEAM-23 0.5 §3.5.1's "a pending record sets no SEAM-13 floor" once OD-CON-29 closes); 0 if the card never held a binding. It is read before this request's own reservation and stored with it, and every send of the request carries the stored value. A new binding's generation is this value + 1, reserved by the card (rule 1), and the console accepts exactly that or refuses. Floors are kept across unregister, so a card registering with another console still starts above them. Covered by the `MK` proof through the `csr` extension's digest; the card checks the delivered generation against its own stored reservation at redeem (rule 1), never against this field. A re-authorization carries the field but reserves nothing |
| `console_pin` | `{ tls_trust: CaFile or Provisioned, expected_console_identity: tstr, expected_spki_sha256: Option<[u8;32]> }` | console certificate must chain to `tls_trust`, carry `expected_console_identity` as DNS or URI SAN, and match the SPKI pin when given |
| `fingerprint_display` | `nvfp1:` string | shown to the approving administrator |
| `device_hint` | `{ psid, model, serial? }` | runtime observation only; never an admission claim |

Management credential profile (issued by the console's device-management CA) [PROPOSED]:

| Field | Value |
|---|---|
| Subject public key | `MK` (no new key; credential is key-bound) |
| SAN URI | `nvstx://mgmt/console/<console_identity>/node/<node_id>/binding/<binding_generation>` |
| EKU | clientAuth |
| Lifetime | 7 days (`identity.credential.mgmt_ttl_s`, §3.25) [PROPOSED]; renewal from 50 % with jitter [PROPOSED]; renewal requires a fresh signature by `MK` over the console challenge and the current `credential_generation`: renewal proves current binding authority and key possession [ARCH] (ADMIN §1.3 L68), signature form [PROPOSED] |
| Scope | delegated management actions only; carried by CON as the binding's action scope [ARCH] (ADMIN §1.3 L68) |

Identity rules [ARCH unless marked]:

1. The card authenticates the console endpoint against configured expected trust **before** pairing (ADMIN §1.3 L68).
2. Reject expiry, replay, wrong-console approval and identity substitution (ADMIN §1.3 L68); [PROPOSED] the
   card compares `console_pin` again when the binding is returned, and the console checks that the CSR key
   equals the key that proves possession on the channel.
3. Code knowledge alone cannot claim a node; device-bound proof and polling credentials stay distinct from the
   displayed code (ADMIN §1.3 L63).
4. Renewal proves current binding authority and key possession; revocation fences queued commands and refresh
   (ADMIN §1.3 L68); unlink/revoke rejects stale binding generations without the console online (ADMIN §1.3 L74).
5. Rebinding requires local authenticated authority or a current-owner-authorized transfer, never a claim reset
   or reused code; removing an association does not reset floors (ADMIN §1.3 L68; DIST §3 L96).
6. HA console replicas share one logical console identity; a PDK and a production console never both own the
   same card (ADMIN §1.3 L68; DIST §2.2 L71).
7. Unattended enrollment uses an explicitly issued, short-lived, single-use authorization bound to the intended
   console/device scope, supplied through a protected input, not a command-line secret (DIST §3 L90). [PROPOSED]
   `EnrollmentGrant { id: EnrollmentGrantId, console_identity, allowed: OneOf(fingerprints | hardware serials),
   max_uses: 1, not_after ≤ issued_at + 24 h, issued_by: PrincipalId, delegated_actions: Vec<ActionGroup> }`,
   where `delegated_actions` uses the SEAM-23 §3.5.3 `ActionGroup` codes and the auto-approved set is
   `delegated_actions` ∩ the card's `requested_actions` (a grant never widens the card-side ceiling); signed by the
   console device-management CA as COSE_Sign1 over deterministic CBOR (RFC 8949 §4.2.1) with the integer keys below
   (`schemas/records/id/enrollment-grant.v1.cddl`); consumed atomically by the console (OD-ID-10; SEAM-23 §3.4.5,
   OD-CON-15).

   | Key | Field | Type |
   |---|---|---|
   | 1 | `version` | uint, 1 |
   | 2 | `id` | bstr 16 (`EnrollmentGrantId`, 0x00E8) |
   | 3 | `console_identity` | tstr (the logical console identity of rule 6) |
   | 4 | `allowed` | `{ 1: [+ bstr 32] }` (`NodeFingerprint` digests) or `{ 2: [+ tstr] }` (hardware serials); never empty, never a wildcard |
   | 5 | `max_uses` | uint, always 1 |
   | 6 | `issued_at_ms` | uint |
   | 7 | `not_after_ms` | uint, ≤ `issued_at_ms` + `identity.enrollment.grant_max_ttl_s` |
   | 8 | `issued_by` | bstr 16 (`PrincipalId`) |
   | 9 | `delegated_actions` | [+ uint] (SEAM-23 §3.5.3 `ActionGroup` codes) |
   | 10 | `extensions` | map; unknown critical ⇒ reject (INV-ID-37) |

   [PROPOSED] As built (#1229, WP-D1-01 task 4, SEAM-23 §3.4.5): `nv-stx-console` signs with ES256 and emits keys 1-9
   only. `allowed` uses map key 1 (fingerprints) only, so hardware serials are not issued, and key 10 `extensions` is
   omitted.
8. `/nv-dev-core` approves only the matching `/v1/system/device-authorizations` item (a console-authority route,
   SEAM-23 §3.22) after comparing card identity, fingerprint, request nonce and intended console with values read
   over trusted SSH; it reuses
   matching bindings, stops on mismatch or another owner, and never exports the private key (ADMIN §1.3 L70;
   DIST §3 L92). Its prerequisites stay existing authenticated SSH bootstrap authority plus console-administrator
   authority, or an explicitly issued bounded single-use enrollment authorization; it uses the existing
   enrollment approval or bounded unattended-grant contract, never another key service, wildcard bypass or new
   API, and never bypasses SSH host-key or console TLS verification (ADMIN §1.3 L70; §9.5 L334; PDE §4 L99). One
   explicit invocation authorizes both key steps for the named dedicated card without per-key confirmation; it adds
   or reuses the selected SSH public key for the specified account while preserving unrelated authorized keys and
   restrictions, and verifies a fresh login (ADMIN §1.3 L70; DIST §3 L92; PDE §4 L99).
9. Console registration grants no production attestation, cluster membership, service roles, tenant grants or
   data keys (DIST §3 L88; COV L35; PDE §2 L31); card claiming authenticates enrollment, not data trust (CONF §12
   L421).
10. Retry and reconnect never duplicate a registration or reset revocation floors; the authorization is consumed
    atomically under bounded retries and expiry, the card persists binding and credential generations before
    reporting success, and interrupted exchanges reconcile by request identity (MVP §15 L1023; DIST §3 L87).
    Enrollment endpoints keep per-source/device/code attempt budgets and the management no-0-RTT rule (MVP §15
    L1023; §18 L1340; CHECK L66); audit records progress without secrets, and registration progress and local
    outcomes use `/v1/operations` (ADMIN §1.3 L62).
11. Channel identity: the control channel is an outbound mutually authenticated TLS connection initiated by the card
    (MVP §15 L1033; DIST §4 L115). [PROPOSED] Client certificate = the management credential (key `MK`); server =
    the pinned logical console identity of rule 1. [ARCH] Every request carries node identity, binding generation,
    action scope, request ID, expiry and replay protection, and never an arbitrary shell command (ADMIN §1.3 L65);
    the card rejects cross-card replay, expired/revoked control credentials and cluster operations masquerading as
    local maintenance (DIST §4 L115).
12. The card applies its own current mode-bound admission policy and never inherits console registry credentials or
    fetch authority; console login or transport identity cannot mint publisher signatures, authorize code or
    override card checks (DIST §4 L121; ADMIN §1.3 L72; §5.2 L198; COV L148).
13. The PDK is the card's registered console through this same enrollment workflow and the same registration,
    credential, upload, installation, configuration and recovery contracts; it is not a second management endpoint
    or competing enrollment key and cannot silently seize a production console's card (MVP §3 L242; §20 L1532;
    ADMIN §9.5 L328, L330). One local CLI registration command starts the scoped device-authorization flow (MVP §23
    L1744).
14. Removing or revoking a binding fences it without removing independent local recovery access (ADMIN §1.3 L62);
    after unregister, required production credential leases still expire according to policy (DIST §3 L96).

[PROPOSED] (#1122, lane nv-stx3) **The nv-stx OID root. [PROPOSED]**

- `2.25.214929816631461517084417385560174063206` (a UUID OID). Code constant `NVSTX_OID_ROOT` in `nv_stx_identity::cert`.
- Registry note, to add to the seam registry README: **nv-stx OIDs = root.<seam>.<n>**. So SEAM-13's first is root.13.1. Allocations are append-only and owned by the seam named in the arc.

[PROPOSED] (#1122, lane nv-stx3) **The verifier side. [PROPOSED]**

- `verify_enrollment_csr` refuses uniformly with `ID_KEY_POSSESSION_FAILED`, whatever the breach: bad signature, wrong SAN, a missing SAN or digest extension, a critical digest extension, an unknown critical extension, non-minimal DER, trailing bytes or digest mismatch. Known gap (review MED, not in this PR): an extra non-critical extension is still accepted; the row should say it is refused once the code does.
- The digest compare is constant time.
- The issued management certificate never copies the extension.

[PROPOSED] (#1122, lane nv-stx3) **First-party DER encoder (justification, for SEAM-01 too).** rcgen cannot encode the 128-bit UUID arc of the OID root. So the CSR's TBS is built by a small first-party DER encoder in `cert::enroll`, and signed through `ServiceKeyStore`. The golden from Python `cryptography` is the independent oracle.

[PROPOSED] (#1142, lane nv-stx3) **SEAM-13 §3.6, implemented profile:**

- CA: `CN=device-mgmt-ca.<console_id>`, CA:true pathLen 0 (critical), keyCertSign, SKI SHA-256, valid from issue − 300 s to 9999-12-31, trusted on first use by the card over the pinned console TLS (OQ-12).
- Leaf: empty subject, critical SAN URI, CA:false, digitalSignature, EKU clientAuth only, AKI, 16-byte serial, valid from issue to issue + `mgmt_credential_ttl` (7 d).
- The issuer self-checks its output.

[PROPOSED] (#1142, lane nv-stx3) **SEAM-13 §3.6, card check:**

- order and codes as in the plan §4 steps 5-6;
- a CA:true leaf and a non-clientAuth EKU give `ID_CERT_CHAIN_INVALID` (nv-stx7);
- wall-clock time, with a `notBefore` ahead of the card's clock accepted (OQ-14);
- the card identifies the device CA by its SPKI only, never by DER, issuer or serial.

[PROPOSED] (#1153, lane nv-stx3) **SEAM-13 / SEAM-06:** the redeem and expiry checks use the wall clock (OQ-14).

[PROPOSED] (#1183, lane nv-stx3) **SEAM-13:** a leaf notBefore accessor; `check_mgmt_credential` reused with the stored key-9 CA as the anchor.

[PROPOSED] (#1187, lane nv-stx3) **SEAM-13** (owner nv-stx7): the accessor `mgmt_credential_validity`, which reads times and is not a decision.

### 3.7 Claims model

[ARCH] Three claim types stay separate in policy, APIs and audit: hardware-measured evidence,
administrator-authorized software/configuration, runtime observations (MVP §3 L262). The verifier produces typed
claims with provenance, not a generic trusted flag (CONF §5.7 L272). An agent-reported executable hash is never
a hardware measurement (MVP §3 L262; CONF §5.7 L261).

```rust
// crates/nv-stx-identity/src/claims.rs
pub use nv_stx_types::ClaimClass;  // declared in SEAM-02 so L1 nv-stx-telemetry can carry it; semantics owned here: HardwareMeasured = 1, AdministratorAuthorized = 2, RuntimeObserved = 3
pub struct Claim {
    pub key: ClaimKey,                 // registry: schemas/records/id/claim-keys.v1.toml
    pub value: ClaimValue,             // Bytes | Text | Uint | Bool | Digest { alg, bytes }
    pub class: ClaimClass,             // fixed per (key, source) in the registry; never upgraded
    pub source: ClaimSource,           // DeviceEvidence{format, measurement_index?} | Policy{policy_gen} | Agent{node, key_epoch} | Inventory{topology_gen}
    pub coverage: Coverage,            // Covered | NotCovered | Unknown (what the evidence actually measures)
}
```

Claim-key registry (initial rows) [PROPOSED; classes per ARCH rules above]:

| Key | Class | Source | Notes |
|---|---|---|---|
| `device.identity` | HardwareMeasured | SPDM certificate chain | device identity per NVIDIA chain (MVP §3 L266) |
| `device.firmware.measurements` | HardwareMeasured | SPDM measurements | mapping of indices qualified in M0 from the BF3 measurement documentation (MVP §3 L272) |
| `device.security_config` | HardwareMeasured where covered, else Unknown | SPDM measurements | only what the measurement set documents; uncovered settings are `Unknown`, never inferred |
| `device.security_version` | HardwareMeasured | SPDM measurements / reference set | compared against the policy floor (rollback) |
| `device.collection_path` | RuntimeObserved | collector | e.g. `bmc-redfish`; the BMC is transport only (CONF §5.7 L266) |
| `node.device_association` | AdministratorAuthorized | inventory approval | `NodeId` ↔ device identity is not hardware-measured on BF3 (CONF §3 L110) |
| `node.mk_fingerprint` | AdministratorAuthorized | inventory approval | link of the card management key to the node |
| `role.assignment` | AdministratorAuthorized | desired state / policy | which roles this node may run (MVP §3 L267) |
| `role.namespace_scope` | AdministratorAuthorized | desired state | pools/namespaces the role serves (MVP §3 L274) |
| `software.approved_release` | AdministratorAuthorized | policy (signed release manifests from DIST) | approved digests per role |
| `software.loaded_digest` | RuntimeObserved | agent | what the agent says it launched |
| `software.signature_verified` | RuntimeObserved | agent | result of the card's package verification (DIST §4 L121) |
| `node.mode`, `node.development_epoch` | RuntimeObserved | agent + floors (SEAM-19 `NodeMode`) | production admission requires `Production`, or `ProductionIneligible` with every other requalification step complete (§3.21) |
| `service.key_spki` | RuntimeObserved | CSR relayed by agent | proof of possession checked by the verifier |
| `measured_boot.*` | HardwareMeasured only if a qualified measured-boot path covers it | qualify in M0 | otherwise absent (MVP §3 L262 "qualify measured-boot coverage when available") |

[PROPOSED] `Coverage` is reported per key so the CLI and telemetry can show "not measured" rather than omitting
the key [ARCH basis] (MVP §3 L270, L280; §15 L1073).

### 3.8 Challenges, evidence and `AttestationProvider`

[ARCH] `AttestationProvider` and `AdmissionPolicy` are baseline contracts: supported device evidence plus
separately identified software/identity authorization; the next phase adds CPU/Realm/GPU/workload evidence
without treating device evidence as an enclave quote (MVP §4 L327; CHECK L149-L150). For BF3, NVIDIA's SPDM
evidence, signed reference values and the supported BMC collection path are qualified; BF4 needs its actual
schema and fixtures, and a BF3 mapping or GPU SDK is not a substitute; the adapter is versioned with pinned
references (MVP §3 L272). The BF3 BMC Redfish `ComponentIntegrity` flow uses authenticated HTTPS, a fresh
verifier challenge, task/target correlation and independent signature/reference verification, with a 32-byte
challenge (CONF §5.7 L266). Hardware evidence adapters stay separate per platform (CONF §7 L316).

Split of responsibilities [PROPOSED]:

| Trait | Runs in | Input | Output | Trust |
|---|---|---|---|---|
| `EvidenceSource` | nv-stx-agent (collector) | `Challenge` | `EvidenceBundle` (opaque vendor evidence + runtime observations) | untrusted requester; cannot decide |
| `AttestationProvider` | nv-stx-verifier worker | `EvidenceBundle`, `Challenge`, `ReferenceSet`, `CollateralSnapshot` | `VerifiedClaims` or `VerifyError` | evaluates; does not sign |
| `AdmissionPolicy` | nv-stx-verifier worker | `VerifiedClaims` + inventory + policy | `Verdict` | evaluates; does not sign |
| `DecisionSigner` | nv-stx-verifier admission signer | `Verdict` (re-checked) | signed decision | holds the keys |

```rust
// crates/nv-stx-identity/src/evidence.rs
pub struct Challenge {
    pub id: ChallengeId,
    pub nonce: [u8; 32],                 // CSPRNG; 32 bytes matches the documented BF3 BMC flow (CONF §5.7 L266)
    pub node: NodeId,
    pub purpose: ChallengePurpose,       // Enrollment | Boot | Refresh | FirmwareChange | Replacement | PostUpdate | Bootstrap
    pub format: EvidenceFormat,          // what the verifier expects from this node's admitted hardware class
    pub request: EvidenceRequest,        // (0.16) what the collector must produce beyond the nonce; fits `format`
    pub issued_at_ms: u64,               // verifier clock
    pub expires_at_ms: u64,              // issued_at + identity.challenge_ttl_s (default 120 s)
    pub verifier: VerifierMemberId,
    pub policy_generation: AdmissionPolicyGeneration,
}
#[non_exhaustive]
pub enum EvidenceFormat {                // (0.25) vendor-neutral: the format names live only in the table below
    DevelopmentNone,                     // code 3; development trust domain only; yields no HardwareMeasured claims
    Provider(FormatCode),                // a provider-owned code of the static format table (1, 2, 4 today)
}
#[non_exhaustive]
pub enum EvidenceRequest {               // (0.16) issued only if it fits the format (IssueError::RequestMismatch)
    None,                                // every format whose table row takes no selector
    Provider { provider: u64, selector: Selector }, // (0.25) provider == the format's code; Selector is 1-256
                                         //   opaque bytes; built by EvidenceRequest::for_format (checked), never parsed
}
pub struct EvidenceBundle {
    pub id: EvidenceId,
    pub challenge: ChallengeId,
    pub format: EvidenceFormat,
    pub format_version: u16,
    pub node: NodeId,
    pub key_epoch: KeyEpoch,
    pub vendor_evidence: Bytes,          // opaque, ≤ 256 KiB; parsed only inside the verifier worker
    pub vendor_cert_chain: Vec<Bytes>,   // DER, ≤ 8 certs, each ≤ 8 KiB
    pub collection: CollectionReport,    // (0.20) elapsed time, task id, source as observed (RuntimeObserved); the path is an observation
    pub observations: Vec<Claim>,        // RuntimeObserved only: loaded digests, mode, epoch, inventory hints
    pub forwarder_sig: Bytes,            // (0.20) MK ES256, fixed r || s, over the forwarder message of the bundle digest (binds the forwarding card, not a hardware claim)
}                                        // (0.20) wire form: "Evidence bundle wire form" below
pub trait EvidenceSource: Send + Sync {
    fn formats(&self) -> &[EvidenceFormat];
    /// Bounded: overall deadline from the challenge; no retries beyond `max_attempts`.
    fn collect(&self, ch: &Challenge, deadline: Deadline) -> Result<EvidenceBundle, IdError>;
}

// crates/nv-stx-identity/src/attest.rs   (feature "verifier")
pub struct AttestationProviderDescriptor {
    pub provider: &'static str,          // e.g. "bf3-spdm-redfish"
    pub provider_version: semver::Version,
    pub formats: Vec<(EvidenceFormat, u16 /*format_version*/)>,
    pub hardware_classes: Vec<HardwareClass>, // SEAM-02 / SEAM-26 platform-matrix rows
    pub collateral: Vec<CollateralKind>,      // NvidiaCertChain | ReferenceManifest | Revocation
}
pub struct VerifiedClaims {
    pub evidence_digest: [u8; 32],       // SHA-256 over the canonical bundle: (0.20) the bundle digest, SHA-256 of the manifest
    pub device_identity: DeviceIdentity, // from the NVIDIA chain
    pub claims: Vec<Claim>,              // HardwareMeasured from evidence + carried RuntimeObserved, never merged
    pub signature_algorithms: Vec<SigAlgReport>, // actual hardware-signature algorithms (MVP §3 L280)
    pub trust_root: Option<TrustRoot>,   // (0.15) tpm-vendor | aws where the table row sets needs_trust_root (§3.27.1 item 8)
    pub collateral_generation: CollateralGeneration,
    pub reference_set: (ReferenceSetId, ReferenceSetGeneration),
}
pub trait AttestationProvider: Send + Sync {
    fn descriptor(&self) -> &AttestationProviderDescriptor;
    fn challenge_spec(&self, format: EvidenceFormat) -> ChallengeSpec; // nonce length, max age, task model
    /// Must check: nonce equality, challenge not expired, chain to a pinned NVIDIA root, signature,
    /// reference values, security-version floor, collateral age. Never returns success on partial parse.
    fn verify(&self, ch: &Challenge, ev: &EvidenceBundle, refs: &ReferenceSet,
              col: &CollateralSnapshot) -> Result<VerifiedClaims, VerifyError>;
}
```

(0.25) [PROPOSED] **Evidence formats** (`evidence::FORMAT_TABLE`, feature-free; INV-ID-59). One static table maps each
evidence-format code to its owning attestation provider package (SEAM-16 §3.19.6), its deployment profile and three
check columns. Core names only the codes and these columns; the format names below are this text's (SEAM-16
INV-EXT-82). A change to a row is a change of this document. Codes are append-only and 0 is never valid.

| Code | Format (this text's name) | Owner | Profile | Takes selector | Names signer | Needs trust root |
|---|---|---|---|---|---|---|
| 1 | `Bf3SpdmRedfishV1` (BF3 SPDM via BMC Redfish `ComponentIntegrity`; vendor details qualify in M0) | `nv-stx-attest-bf3` | `bluefield` | no | no | no |
| 2 | `Bf4Pending` (no schema yet: always `ID_UNSUPPORTED_EVIDENCE_FORMAT`, MVP §3 L272, INV-ID-43) | none (unowned) | `bluefield` | no | no | no |
| 3 | `DevelopmentNone` (development trust domain only; no `HardwareMeasured` claim, INV-ID-45) | core | both | no | no | no |
| 4 | `Tpm20QuoteV1` (TPM 2.0 / NitroTPM quote, container v1, §3.27.1 item 1) | `nv-stx-attest-tpm` | `generic-host` | yes | yes | yes |

- **Profile** (INV-ID-52): `DeploymentProfile::admits` reads the profile column, and `FormatAdmission::admit` refuses a
  `HardwareClass` row whose format is not one of its class's profile. A provider never decides it.
- **Takes selector:** the challenge's key 7 is present exactly when this is yes (wire v2 below; `EvidenceRequest::fits`).
- **Names signer / needs trust root** (INV-ID-53): row 5 refuses evidence of a "names signer" format whose parser
  reported no signer name, and row 4 refuses a chain of a "needs trust root" format that names no root. Both checks read
  the columns in the core pipeline, never a vendor type, and never move into a provider.
- **Unowned and core codes:** code 2 has no provider, so no provider can register it and no row resolves to it
  (`ID_UNSUPPORTED_EVIDENCE_FORMAT`). Code 3 is core's and needs no provider.

(0.25) [PROPOSED] **Attestation providers in the verifier** (`attest::FormatProvider`, `attest::LinkedProviders`,
`evidence::ProviderRegistry`; SEAM-16 §3.19.6 owns the packaging). nv-stx-verifier links each provider's verifier half
statically behind its feature and dispatches through `FormatProvider` (code, profile, parser, chain step,
`selector_for`). Rules:
1. **Registration** (SEAM-16 INV-EXT-83 owns the fail-closed rule; this seam supplies the table it checks against). At
   start each linked provider registers `(code, profile)`. It is refused when the code is absent from the table, is not
   provider-owned (2, 3), is registered under a profile other than the table's, or is already held. A refusal stops the
   verifier before it serves.
2. **No provider, no format.** `ChallengeStore::issue` refuses a provider format that no linked provider registered
   (`IssueError::NoProvider`, `ID_UNSUPPORTED_EVIDENCE_FORMAT`; nothing is stored), and row 1 refuses its evidence with
   `ID_UNSUPPORTED_EVIDENCE_FORMAT` before the challenge is consumed (`VerifyInputs.providers`). The zero-provider
   verifier serves only `DevelopmentNone`, in the development trust domain.
3. **The selector.** For a "takes selector" format the verifier builds the challenge's request through the format's
   provider (`LinkedProviders::request_for` → `selector_for(&ReferenceSet)` → `EvidenceRequest::for_format`, the
   checked constructor: `provider` = the format's code, selector 1-256 bytes). The core carries the selector opaquely.
4. **Row 6 stays in core.** The provider's parser decodes the stored challenge's selector (`EvidenceParser::
   selector_task`, decode only; the default refuses) into the task/target the evidence must match, and the pipeline
   compares it with the parsed evidence's task exactly as before (0.16). A provider never decides row 6 ("Providers
   parse", SEAM-16 §3.19.6 item 5). `VerifyInputs.requested` keeps its selector-less, exactly-one-source rule.

(0.18; **v2 since 0.25**) [PROPOSED] **Challenge wire form** (`evidence::wire`, feature-free;
`schemas/records/id/challenge.v2.cddl`; CT-ID-62). The bytes `OpenChallenge` returns (§3.17) are a SEAM-02 §3.16b
`nvstx-dcbor-v1` map, at most 512 bytes (a challenge with a 256-byte selector is 380 bytes; a vector sits at the maximum
selector):
- **Keys:** 1 `version` = **2**; 2 `challenge_id` bstr 16; 3 `nonce` bstr 32; 4 `node_id` bstr 16; 5 `purpose`;
  6 `format`; 7 `provider-request` = `[provider, selector]` (absent for `EvidenceRequest::None`): `provider` is the
  evidence-format code, which is the provider id (the table maps it to the owning attestation provider, and SEAM-16
  `Collect` carries it as `format_code`), and `selector` is a `bstr .size (1..256)` the core never parses;
  8 `issued_at_ms`; 9 `expires_at_ms`; 10 `verifier` (member ID) bstr 16; 11 `policy_generation`; 21 `extensions` (a
  negative key is critical and refused, §5 item 2; omitted when empty).
- **Codes** (append-only, 0 never valid, an unknown code refused): `ChallengePurpose` 1 `Enrollment`, 2 `Boot`,
  3 `Refresh`, 4 `FirmwareChange`, 5 `Replacement`, 6 `PostUpdate`, 7 `Bootstrap`; `EvidenceFormat` the codes of the
  format table above.
- **Decode, fail closed:** every key known, required keys 1-6 and 8-11 present, `version` 2 (a v1 map is refused
  `UnsupportedVersion`), known codes, key 7 present exactly when the format's row takes a selector
  (`RequestMismatch`), its `provider` equal to key 6 (`ProviderMismatch`), its selector 1-256 bytes (`SelectorLength`),
  `issued_at_ms < expires_at_ms`, no critical extension, and no all-zero `challenge_id`, `node_id` or `verifier`
  (SEAM-02 INV-DM-24). The encoder holds the same rules, so the verifier never sends a challenge the agent refuses.
- **v1 is historic.** `schemas/records/id/challenge.v1.cddl` (0.18: key 1 = 1, key 7 = `[1, TPMS_PCR_SELECTION]`) stays
  in the tree. Nothing deployed produces it (the verifier is a skeleton), so a v1 map is refused, and its vectors are
  CT-ID-62 negative cases. `WireError::BadSelection` is retired: a v2 challenge never parses a selector.
- **To the collector** (SEAM-16 §3.19.6 item 3, `schemas/rpc/id/attest-collect.v1.cddl`): the agent copies key 6 as
  `format_code`, key 3 as `nonce`, and key 7's selector as `selector`, or an **empty** selector when key 7 is absent.
- **Unsigned:** the challenge travels on the `MK`-authenticated or `svc` mTLS session `OpenChallenge` requires
  (INV-ID-44). A changed `request` cannot weaken anything, because row 6 reads the verifier's stored challenge (0.16).
- **The collector's duties:** compare `node_id` with its own `NodeId` before collecting, and never compare the times
  with its own wall clock (a card's clock can be far behind after a reboot; the times are the verifier's).

(0.20) [PROPOSED] **Evidence bundle wire form** (`evidence::bundle`, feature-free;
`schemas/records/id/evidence-bundle.v1.cddl`; CT-ID-64). A bundle carries up to 256 KiB of vendor evidence and eight
8 KiB certificates, more than any `nvstx-dcbor-v1` item may hold (SEAM-02 §3.16b D1, 64 KiB). It therefore travels as
four parts: a **manifest**, the **forwarder signature**, the **vendor evidence** and the **certificate chain**.
`verifier.proto` `SubmitEvidence` carries them as four fields.
- **Manifest:** a `nvstx-dcbor-v1` map of at most 8192 bytes. The keys are:
  - 1 `version` = 1;
  - 2 `evidence_id` bstr 16; 3 `challenge_id` bstr 16; 4 `node_id` bstr 16; none of the three is all zero
    (SEAM-02 INV-DM-24);
  - 5 `format` (the codes above); 6 `format_version` 1-65535; 7 `key_epoch`;
  - 8 `vendor_evidence` and 9 `vendor_cert_chain` (at most 8 entries) as descriptors `[length, SHA-256]`;
  - 10 `collection`: 1 `elapsed_ms` (required; the collector's monotonic clock, never its wall clock), 2 `task_id`
    and 3 `source` (optional, printable ASCII, 1-128 and 1-256 bytes). It is RuntimeObserved and informational, and
    never decides anything; the collection path itself is the observation `device.collection_path`;
  - 11 `observations`: at most 32 claims, in the decision's claim form (§3.10 key 12). Every key's registry class must
    be `RuntimeObserved`, so an agent can never report a measured or authorized claim (INV-ID-04). A key may repeat,
    for example several loaded digests;
  - 21 `extensions` (a negative key is critical and refused, §5 item 2).
- **Bundle digest:** SHA-256 of the manifest bytes. This is "the canonical evidence bundle": `VerifiedClaims.
  evidence_digest`, the decision's key 10 and `VerifyInputs.bundle_digest`. The manifest commits to each blob, so the
  digest identifies the blobs too.
- **Forwarder signature (row 9):** `MK`'s ES256 signature, fixed 64-byte `r || s` (RFC 9053 §2.1), over the forwarder
  message `"nv-stx/evidence-bundle/v1" || 0x00 || bundle digest`. The context string separates it from every other
  `MK` signature. A signature over the bare digest, or a DER signature, is refused.
- **Opening (the verifier worker, before any vendor parser; INV-ID-32), first failure wins:**
  1. the size limits, before any parsing: manifest ≤ 8192 bytes, signature exactly 64 bytes, evidence ≤ 262 144
     bytes, at most 8 certificates of 1-8192 bytes;
  2. a strict manifest decode, with every rule above;
  3. each blob bound to its descriptor: the same length and SHA-256, and the same certificate count.

  A bundle that does not open is `ID_EVIDENCE_MALFORMED` (row 3's malformed clause) and consumes no challenge, because
  row 2 runs later. An empty `vendor_evidence` opens: `DevelopmentNone` has none, and row 3 refuses empty evidence for
  every other format.
- **The encoder (the agent, `seal_bundle`) holds the same rules,** so the agent never forwards a bundle the verifier
  refuses. A signer that fails is a refusal, never an unsigned bundle.
- **The verifier service's duty:** it fills `VerifyInputs.bundle` and `VerifyInputs.bundle_digest` from the same
  opened bundle, so row 9 is checked over the digest of the manifest whose fields rows 1-8 read.

Verification checklist for `Bf3SpdmRedfishV1` [ARCH items cited; vendor details qualify in M0 on the dev
card's firmware 32.50.1002 (since 1 November 2026, operator decision D26) and BMC]:

| # | Check | Failure | Tag |
|---|---|---|---|
| 1 | `format` is the one admitted for the node's hardware class | `ID_UNSUPPORTED_EVIDENCE_FORMAT` | [ARCH] (MVP §3 L272) |
| 2 | challenge exists, unexpired, unused, issued for this `node` | `ID_EVIDENCE_STALE` / `ID_EVIDENCE_REPLAY` | [ARCH] fresh challenge-bound evidence (MVP §3 L266; §18 L1323) |
| 3 | vendor evidence is within the size limits above and parses as the admitted format; then the nonce inside the signed SPDM response equals `challenge.nonce` | `ID_EVIDENCE_MALFORMED` (empty, oversized or unparseable evidence, or a nonce location outside the signed bytes) / `ID_EVIDENCE_NONCE_MISMATCH` (a well-formed response with another nonce) | [ARCH] nonce check (CONF §5.7 L266); malformed clause [PROPOSED] (XO ruling, 1 November 2026) |
| 4 | device certificate chain validates to a pinned NVIDIA root; revocation status within collateral age | `ID_CERT_CHAIN_INVALID` / `ID_COLLATERAL_STALE` | [ARCH] (MVP §3 L266; §18 L1323) |
| 5 | SPDM signature verifies with the device key | `ID_EVIDENCE_SIGNATURE_INVALID` | [ARCH] (CONF §5.7 L266) |
| 6 | Redfish task/target correlation matches the requested component | `ID_EVIDENCE_TASK_MISMATCH` | [ARCH] "mismatched device/task results" (MVP §18 L1323) |
| 7 | measurements equal the approved reference set; security version ≥ floor | `ID_REFERENCE_MISMATCH` / `ID_SECURITY_VERSION_BELOW_FLOOR` | [ARCH] (MVP §3 L266; §10 L698) |
| 8 | `device_identity` equals the inventory association for `node` | `ID_DEVICE_ASSOCIATION_MISMATCH` | [ARCH] (MVP §3 L274) |
| 9 | `forwarder_sig` verifies with the node's current `MK` and `key_epoch`: (0.20) ES256, fixed `r || s`, over the forwarder message of the bundle digest ("Evidence bundle wire form" above) | `ID_KEY_POSSESSION_FAILED` | [PROPOSED] |
| 10 | an HTTP 2xx from the BMC is never treated as evidence | `ID_EVIDENCE_MALFORMED` (a 2xx without a signed response fails the row 3 parse; code [PROPOSED]) | [ARCH] (CONF §5.7 L266) |

[ARCH] BF3 SPDM measurements cover firmware and security configuration only and do not identify an nv-stx
execution instance (CONF §3 L110); device attestation alone does not attest the Rust process (MVP §10 L693).
Therefore the `node.device_association` link (checks 8 and 9) is always `AdministratorAuthorized` in the
decision, never `HardwareMeasured` [ARCH] (MVP §3 L274).

[PROPOSED] (0.13) **Admission rows stay within their deployment profile (INV-ID-52).** Every `HardwareClass` belongs
to exactly one SEAM-19 §3.28 profile, which the class itself decides (`IdentityTypes::class_profile`). The admission
table refuses a row whose format is not one of that profile's at the moment it is added (`ProfileMismatch`), so check 1
can never resolve across profiles. `bluefield` admits `Bf3SpdmRedfishV1`, `Bf4Pending` and `DevelopmentNone`;
`generic-host` admits `Tpm20QuoteV1` and `DevelopmentNone`. For `Tpm20QuoteV1`, rows 3-7 read through §3.27.1 item 1.
(0.25) The profile comes from the static format table's profile column above, never from a provider's declaration, so
no provider (or bug in one) can widen it.

[PROPOSED] Collection path default is agent-mediated (the diagram has storage nodes sending evidence, MVP §3
L142-L143); verifier-direct BMC collection is an alternative (OD-ID-05). Either way integrity rests on checks
3-5, not on the transport.

Vendor-library and platform limits [ARCH as cited; consequences PROPOSED]:

| Fact from the plans | Consequence for the BF3 provider |
|---|---|
| Official NVIDIA Rust attestation bindings document GPU and NVSwitch as their normal device types, and their CoRIM verifier is experimental (CONF §3.1 L114) | the `bf3-spdm-redfish` provider does not assume those bindings parse or verify BF3 SPDM evidence; which library (if any) is reused is qualified in M0 against firmware 32.50.1002 (D26) and the BMC on fsp01 |
| Public OP-TEE documentation gives no supported route for the Rust/Linux/TiKV stack; fTPM is the documented trusted application (CONF §3.1 L112) | no custom trusted application is proposed; an fTPM-backed key store is only an option under OD-ID-14 after NVIDIA confirms it |
| BF3 SPDM measurements cover firmware and security configuration, not an nv-stx execution instance (CONF §3.1 L110; CHECK L245) | claims about processes are never `HardwareMeasured` (INV-ID-04) |
| Development admission never manufactures successful production device evidence; mocks never satisfy attestation integration acceptance (MKT L553) | `DevelopmentNone` yields no `HardwareMeasured` claim and no `prod` decision; fixtures are captured from real cards |
| Record actual algorithms for package signatures, certificates and evidence; PQC KMS does not make attestation PQ (MKT L685; CONF §5.7 L280; §7 L322) | `VerifiedClaims.signature_algorithms` reports the evidence-chain algorithms separately from `NegotiatedSecurity` |

### 3.9 `AdmissionPolicy`, reference sets and policy documents

[ARCH] Reference/policy changes require authenticated security-administrator authorization; neither local login
nor console break-glass can silently bypass admission (MVP §15 L1073). Only trusted verifier decisions issue
authority; ordinary callers cannot submit an acceptance verdict (ADMIN §9.4 L314). Signed approved bootstrap
providers may collect/verify evidence, but installing them confers no admission (MVP §3 L274).

```rust
// crates/nv-stx-identity/src/policy.rs
pub struct PolicyDocument {
    pub id: AdmissionPolicyId,
    pub generation: AdmissionPolicyGeneration,
    pub trust_domain: TrustDomain,
    pub hardware_classes: BTreeMap<HardwareClass, HardwarePolicy>,
    pub roles: BTreeMap<ServiceRole, RolePolicy>,
    pub lifetimes: Lifetimes,                    // §3.25; values fixed at M0 qualification (MVP §3 L278)
    pub approved_by: Vec<ApprovalRecord>,        // security-administrator principal(s), time, change reason
}
pub struct HardwarePolicy {
    pub evidence_format: EvidenceFormat,
    pub reference_set: ReferenceSetId,
    pub min_security_versions: BTreeMap<ComponentName, u64>,
    pub required_claims: Vec<(ClaimKey, Requirement)>, // Equals(v) | Present | AtLeast(u64)
    pub refresh_triggers: Vec<RefreshTrigger>,         // Boot | FirmwareChange | SecurityConfigChange | Replacement | PostUpdate | Scheduled
}
pub struct RolePolicy {
    pub allowed_hardware: Vec<HardwareClass>,
    pub approved_releases: Vec<ArtifactDigest>,        // SEAM-19 artifact_digest of each approved role release, from signed release manifests (DIST); type in nv-stx-types (SEAM-02 §3.7b)
    pub plane: Plane,
    pub audiences: Vec<Audience>,                      // which verifiers of the decision may accept it
    pub requires_production_mode: bool,                // true for every production role
    pub qualifier_rules: Option<QualifierRule>,        // e.g. product-service package ids
}
pub enum Verdict {
    Admit { claims: Vec<Claim>, not_after_ms: u64, scope: ServiceScope },
    Deny { reasons: Vec<DenyReason> },                 // every failing rule, bounded to 32
}
pub trait AdmissionPolicy: Send + Sync {
    fn evaluate_device(&self, p: &PolicyDocument, v: &VerifiedClaims, inv: &InventoryView) -> Verdict;
    fn evaluate_service(&self, p: &PolicyDocument, req: &ServiceAdmissionRequest,
                        device: &DeviceAdmissionDecision, inv: &InventoryView) -> Verdict;
}
```

`ReferenceSet` [PROPOSED]: `{ id, generation, hardware_class, source: NvidiaManifest { uri, digest, signer } |
OperatorPinned, measurements: [{ index, alg, digest }], security_versions, valid_from, valid_until,
approved_by }`. Reference manifests are verified against NVIDIA signers before a security administrator can
approve them; the verifier caches them locally with a declared maximum age [ARCH] (MVP §3 L278; CONF §5.7 L280).

**Hardware classes.** [PROPOSED] A `HardwareClass` row (platform matrix, SEAM-26) is keyed by exact SKU/part number
and PSID, enabled Arm execution mode, firmware and BSP/OS versions; it is never inferred from a product family name.
[ARCH] Ordinary Grace-based BF4 and BF3 must not inherit Vera capabilities by product name, and the STX CPU
specification conflict must be resolved in writing before that hardware is selected (CONF §1 L23; §3.2 L120).
Installed compute-tray (for example Vera Rubin NVL72) DPUs are possible ingress/telemetry hosts only after admission;
that embedded profile is admitted only after documenting the exact SKU and Arm execution mode, the
operator/OEM-supported install/upgrade path, approved OS/BSP/firmware/DOCA/certificates and reserved resources for
mandatory functions (MVP §19 L1378, L1394). Roles in inventory describe hardware only; serving eligibility comes from
admission (MVP §11 L778).

**Platform-policy claims.** [ARCH] Enforce signed boot/update and service-release policies, namespace/role
authorization and controlled BMC/debug access (MVP §3 L262). [PROPOSED] `HardwarePolicy.required_claims` therefore
names `device.secure_boot`, `device.debug_access` and, for KMS cards, `device.host_isolation_mode` and
`device.iommu_dma_policy` (§3.20); each is `HardwareMeasured` only where the qualified evidence covers it, otherwise
`AdministratorAuthorized` from the approved platform configuration, never `RuntimeObserved` alone (coverage
qualified in M0).

### 3.10 Admission decisions

[ARCH] The verifier returns a signed scoped admission result (MVP §3 L145). A valid device result is reused for
eligible services on that device; there is no hardware quote per process, object or chunk (MVP §3 L276).
Service launch/configuration changes require software and role checks; device/firmware changes require fresh
hardware evidence (MVP §3 L276). An admission result is never a transferable bearer decryption key (MVP §3
L276). Decisions are audience-bound and short-lived and include evidence digest, instance identity, claim
coverage, policy generation and expiry (CONF §5.7 L273, stated for the confidential decision; the baseline
decision uses the same shape [PROPOSED]).

Encoding [PROPOSED]: COSE_Sign1 (RFC 9052) over a deterministic-CBOR payload (RFC 8949 §4.2.1), protected
header `{ alg, content-type = "application/nvstx-admission+cbor;v=1" }`.
M1 algorithm ES256; ML-DSA after qualification (OD-ID-02). Maximum encoded size 4 KiB, so a service decision fits
the SEAM-15 KMS HELLO `admission_result` field (≤ 4096 B); claims beyond that budget are summarised by digest.

(0.17) [PROPOSED] **Codec** (`nv-stx-identity::decision::codec`, feature-free; CT-ID-03, CT-ID-39):
- **Profile.** The object is a SEAM-02 §3.16b `nvstx-dcbor-v1` COSE_Sign1 (`nv-stx-dcbor`): untagged, an empty
  unprotected header, an embedded payload, ES256 with the 64-byte `r || s` signature, `external_aad` empty. The
  content type separates decisions from every other object an nv-stx key signs.
- **No `kid` (OD-ID-30 (a)).** The `nvstx-dcbor-v1` protected header carries only `alg`, `content type` and
  `x5chain`, so the decision names no key. The consumer tries every current admission-signer member key of its
  trust bundle, at most 16 (more is refused before any signature work). **Exactly one must verify:** no match is a
  refusal, and so is a second match (the same key under two member IDs, or two members sharing a key), with no
  early exit. Key 16 `verifier[0]` must then be the member whose key verified.
- **Claims** (key 12, key 35) are maps with the text keys `key`, `class`, `coverage` and `value`. `coverage` is
  1 covered, 2 not covered, 3 unknown. A `Digest` value is `[alg, bstr]`. On decode the key must be in the §3.6
  registry and `class` must be that key's registry class (INV-ID-04), so no decision byte can relabel a claim.
- **Strictness** (INV-ID-37, CT-ID-39). Every top-level key must be one this table defines for the decision's kind
  (a key 30-38 on a device decision is unknown); every required key is present; `version` is 1; `kind` is 1 or 2,
  so `kind = 3` is refused; an `extensions` (21) entry with a negative-integer key is critical and, v1 knowing none,
  refused, while unsigned or text keys are kept opaque. Key 21 is omitted when empty. `issued_at_ms ≤ not_after_ms`;
  a `dev-*` domain never carries `mode = 1`; `trust_root` (23) never appears with `separation` (22) `dpu`. The
  encoder holds the same rules, so nv-stx never signs a decision its own verifier refuses.
- **Verification order** (rule 2 below), first failure wins: size ≤ 4096; the COSE object; content type and ES256;
  the key trial; the payload rules; the kind the consumer expects (a device decision binds no key, so it never
  stands in for a service decision; every HELLO `admission_result` consumer expects kind 2); the verifier field;
  `trust_domain` and `cluster_id`; audience; `now < not_after`;
  production mode where the consumer requires it; revocation at the consumer's feed generation; for a service
  decision, the presented key's SPKI SHA-256 equals key 33 (a service decision presented without it is refused).
- **Codes** (§6.1). Every structural, signature and key-trial failure is `ID_ADMISSION_MISSING`, because an invalid
  decision is not a current one. Domain or cluster gives `ID_TRUST_DOMAIN_MISMATCH`; audience
  `ID_AUDIENCE_MISMATCH`; expiry `ID_ADMISSION_EXPIRED`; revocation `ID_ADMISSION_REVOKED`; the presented key
  `ID_KEY_POSSESSION_FAILED`; a development decision where production is required `ID_DEVELOPMENT_MODE_FORBIDDEN`.
- **Not here:** the trust bundle type (member keys are a caller input), the revocation feed (`is_revoked` is a caller
  input), INV-ID-09's service-versus-device validity (the consumer holding both decisions checks it, §3.15 check 6),
  and the signer's key custody.

`DeviceAdmissionDecision` payload:

| Key | Field | Type | Notes |
|---|---|---|---|
| 1 | `version` | uint | 1 |
| 2 | `kind` | uint | 1 = device, 2 = service |
| 3 | `admission_id` | bstr 16 | `AdmissionId` of the lineage: one per device (device decisions) or per `(node, role, qualifier)` (service decisions); stable across renewals and scope changes; a new lineage starts after revocation, MK rotation or development exit |
| 4 | `generation` | uint | `AdmissionGeneration`, strictly increasing within the lineage; HELLO `admission_result` (SEAM-08 §3.6, SEAM-15) carries the current decision, and SEAM-08 `admission_ref` names its lineage and generation |
| 5 | `trust_domain` | tstr | `prod` / `dev-<id>` |
| 6 | `cluster_id` | bstr 16 | |
| 7 | `node_id` | bstr 16 | |
| 8 | `key_epoch` | uint | MK epoch at admission |
| 9 | `hardware_class` | tstr | platform-matrix row (SEAM-26) |
| 10 | `evidence_digest` | bstr 32 | SHA-256 of the canonical evidence bundle: (0.20) the bundle digest, SHA-256 of the manifest (§3.8 "Evidence bundle wire form") |
| 11 | `challenge_id` | bstr 16 | |
| 12 | `claims` | [* claim] | `{ key: tstr, class: uint, coverage: uint, value }`; raw device identifiers replaced by a keyed digest unless the audience holds raw-evidence access (MVP §16 L1095) |
| 13 | `policy` | [bstr 16, uint] | policy ID, generation |
| 14 | `reference_set` | [bstr 16, uint] | |
| 15 | `collateral_generation` | uint | |
| 16 | `verifier` | [bstr 16, tstr] | member ID, verifier software version |
| 17 | `issued_at_ms` | uint | |
| 18 | `not_after_ms` | uint | `issued_at + identity.device_decision_ttl_s` (default 24 h) for device decisions, `identity.service_decision_ttl_s` for service decisions |
| 19 | `audience` | [* tstr] | e.g. `svc-issuer`, `kms`, `peers` |
| 20 | `mode` | uint | 1 = production, 2 = development (always 2 in a `dev-*` domain) |
| 21 | `extensions` | map | unknown critical ⇒ reject (0.17: a negative-integer key is critical; omitted when empty) |
| 22 | `separation` | uint | (0.17) 1 = `dpu`, 2 = `host` (§3.27.1 item 6); required on every decision |
| 23 | `trust_root` | uint | (0.17) 1 = `tpm-vendor`, 2 = `aws` (§3.27.1 item 8, `evidence::TrustRoot`; 0.25 Rust names `HardwareVendor`, `CloudProvider`, bytes unchanged); present only for generic-host TPM evidence, never with `separation = dpu` |

`ServiceAdmissionDecision` adds:

| Key | Field | Type | Notes |
|---|---|---|---|
| 30 | `device_decision` | [bstr 16, uint] | `AdmissionId` + generation of the device decision it relies on |
| 31 | `role` | uint | `ServiceRole` code (SEAM-02) |
| 32 | `qualifier` | tstr / null | product-service package or remote worker identity |
| 33 | `service_key_spki_sha256` | bstr 32 | binds the decision to one key; makes it non-transferable |
| 34 | `cert_serial` | bstr ≤ 20 | the certificate issued with it |
| 35 | `software` | [* claim] | approved release (AdministratorAuthorized) + loaded digest (RuntimeObserved) |
| 36 | `scope` | `ServiceScope` | `{ pools: [* bstr 16], namespaces: "pool" / [* bstr 16], scope_generation: uint }` |
| 37 | `config_generation` | uint | desired configuration generation the role was admitted under |
| 38 | `development_epoch` | uint | must equal the node floor; production decisions require `mode = 1` |

Rules [PROPOSED unless cited]:

1. `service.not_after_ms ≤ device.not_after_ms` and ≤ certificate `notAfter`; a decision never outlives its
   evidence or policy validity. [ARCH] for the baseline a timeout never extends existing leases and authorization
   expiry drains the role (MVP §3 L278); the companion plan states the never-outlive rule for confidential grants
   (CONF §5.7 L275); applying it to baseline decisions is [PROPOSED].
2. A consumer accepts a decision only if: signature verifies with a member key in the current trust bundle;
   `trust_domain` and `cluster_id` match; its own audience is listed; `now < not_after` under trusted time
   (SEAM-06); the subject is not revoked at the consumer's current feed generation; and, for service decisions,
   the presented TLS/local key hashes to `service_key_spki_sha256` [ARCH] wrong namespace/role/audience,
   substituted service keys rejected (MVP §18 L1323).
3. Holding the bytes of a decision proves nothing; every use pairs it with proof of possession of the bound key.
4. A deny is also signed and audited, with reasons, so the CLI can show "why not admitted" [ARCH] (MVP §15 L1073).

### 3.11 Device admission state machine

[ARCH] Device evidence is required at enrollment, boot, relevant firmware/security changes, replacement and
policy-controlled refresh (MVP §3 L266). Known revocation stops new grants immediately and a timeout never extends
existing leases; affected roles are drained/fenced including outstanding RDMA while stored replicas and quorum
are preserved; a timed-out probe does not delete data or rewrite membership; updated/replacement devices are
re-admitted before service resumes (MVP §3 L278). A returning old node is quarantined until membership and storage
generations are reconciled (MVP §17 L1208).

```mermaid
stateDiagram-v2
  [*] --> Activated: agent activation (NodeId, MK)
  Activated --> Associated: administrator approves inventory association (node, MK fingerprint, device identity)
  Associated --> Challenged: verifier issues challenge (purpose Enrollment)
  Challenged --> Verifying: evidence bundle received before expiry
  Challenged --> Associated: challenge expired (retry with backoff)
  Verifying --> Admitted: Admit verdict signed
  Verifying --> Rejected: Deny verdict signed (reasons)
  Admitted --> Refreshing: refresh window (50 % of TTL ± jitter) or Boot / FirmwareChange trigger
  Refreshing --> Admitted: new decision (generation + 1)
  Refreshing --> Stale: not_after reached without new decision
  Admitted --> Stale: not_after reached (verifier unreachable)
  Admitted --> Revoked: revocation entry applied
  Refreshing --> Revoked: revocation entry applied
  Stale --> Challenged: verifier reachable again
  Rejected --> Challenged: after authorized change (firmware, reference set, association)
  Revoked --> Quarantined: drain/fence complete
  Quarantined --> Challenged: security administrator authorizes re-admission
  Admitted --> Unsupported: hardware class has no admitted evidence format (e.g. BF4 before fixtures)
  Unsupported --> Challenged: policy gains an admitted format
```

Effects on roles (enforced by the agent and by every consumer) [ARCH basis cited above; mechanism PROPOSED]:

| Device state | New service decisions | Existing service sessions | Data readiness of roles | Data |
|---|---|---|---|---|
| Admitted, Refreshing | allowed | continue | per role | untouched |
| Stale | refused | none remain valid, because no service decision outlives its device decision (INV-ID-09); renewal must succeed before device `not_after`, otherwise the roles drain and fence at that instant | false once fenced | untouched; replicas and quorum kept |
| Revoked | refused immediately | revoked service decisions ⇒ peers close sessions on feed receipt; drain/fence including RDMA | false | untouched |
| Rejected, Unsupported, Quarantined | refused | none | false | untouched; no membership rewrite |

### 3.12 Service admission and certificate issuance

```mermaid
sequenceDiagram
  autonumber
  participant S as service process (lb / storage / tikv / pd / kms / product-service)
  participant A as nv-stx-agent
  participant W as verifier worker
  participant G as admission signer (holds CA + decision keys)
  S->>S: generate fresh key pair in its ServiceKeyStore (P-256)
  S->>A: CSR over local UDS (SO_PEERCRED checked against the supervised unit)
  A->>A: attach RuntimeObserved claims: loaded digest, unit, uid, config generation, mode, epoch
  A->>W: ServiceAdmissionRequest{csr, role, qualifier, observations, device_decision_ref} (svc mTLS, agent identity)
  W->>W: verify CSR signature (PoP), device decision current, role allowed on hardware, release approved,<br/>mode eligible for production admission (§3.21), scope from desired state, not self-approval
  W->>G: Verdict + request digest
  G->>G: re-check device decision, revocation, floors, sign decision, issue certificate (TTL ≤ decision)
  G-->>A: ServiceAdmissionDecision + certificate chain
  A-->>S: decision + chain (S keeps private key, agent never sees it)
  S->>S: load into rustls; send the decision bytes as HELLO admission_result plus its AdmissionRef (SEAM-08, SEAM-15)
```

[PROPOSED] Every HELLO that authenticates a service peer, `nvrpc/1` (SEAM-08 §3.6), `nvkms/1` (SEAM-15 §3.12.4),
`nvkms-peer/1` (SEAM-22 `PEER_HELLO`) and remote `nvwk/1` once SEAM-16 specifies remote workers (M2+, requested),
carries `admission_result`: the sender's current COSE_Sign1 `ServiceAdmissionDecision` (≤ 4096 B, §3.10), so the
receiver runs §3.15 check 5 on the signed bytes without a verifier round trip. Where the protocol also carries an
`AdmissionRef` (SEAM-08 `admission_ref`), it must name that decision's lineage and generation. No device-decision
bytes are sent: §3.15 check 6 uses the referenced device lineage at the receiver's feed generation. [ARCH] basis:
signed scoped admission result (MVP §3 L145); proof of possession and current authorization at peer authentication
(MVP §3 L268).

[ARCH] The service key is associated with its enrolled device and authorized namespace/role; proof of possession
and current authorization are required (MVP §3 L268). Processes inherit device admission but keep independent
software/role checks (MVP §3 L280; §18 L1323). Operational identity and key leases are issued only after role
admission (MVP §17 L1202). No new credentials, keys or capabilities before admission (MVP §18 L1323).

[PROPOSED] Key custody rules:

| Rule | Value |
|---|---|
| Key generation | by the service process itself (agent relays only the CSR); TiKV/PD keys by whichever process supervises TiKV/PD (process model owned by SEAM-19), delivered in the form the pinned TiKV/PD build accepts (key loading and reload behaviour qualified in M0, OD-ID-16) and readable only by the TiKV/PD uid; the `nv-stx-frontend` readiness key by the agent's frontend reconciler, readable only by the `nvstx-frontend` uid, delivered in the form the pinned HAProxy build accepts for health-check client certificates (qualified in M0; rendering SEAM-12) |
| Key per issuance | a fresh key pair for every certificate (renewal = new key + new CSR) |
| Ring-recipient key (OD-ID-24 (a)+(i)) | only a process whose role policy lists a §3.19 ring purpose generates, with each `svc` key, a second fresh P-256 key pair used solely to open HPKE ring envelopes (INV-ID-50). Its uncompressed SEC1 public key travels as a CSR attribute, bound by the CSR's proof-of-possession signature. It is never placed in the certificate, never signs and is never used for TLS. The signer refuses the CSR (`ID_KEY_POSSESSION_FAILED`) if the attribute is not a valid uncompressed P-256 point or equals the CSR's own public key, and records it with the issued leaf. Same store, persistence and destruction as the `svc` key it was issued with |
| Persistence | role key store under the role's uid, mode 0600, path from SEAM-19; reused across a process restart only while the certificate is unexpired, the decision is unrevoked, and loaded digest and config generation are unchanged; otherwise a new admission is requested |
| Destruction | old key zeroized and its file unlinked after the new certificate is active and sessions using the old one have drained or the old certificate expired; on role shutdown, capabilities are revoked, DMA drained/fenced and TLS/NIC buffer references released **before** registrations or the service identity are destroyed [ARCH] (MVP §12 L860) |
| Development exit | all role keys destroyed; fresh admission required (§3.21) |

**Certificate profile (svc, meta, kms leaves)** [PROPOSED; written to `schemas/records/id/cert-profiles.v1.toml`]:

| Field | Value |
|---|---|
| Version / serial | X.509 v3; serial = 16 random bytes with the top bit cleared |
| Signature | ECDSA P-256 with SHA-256 by the plane's issuing CA (ECDSA P-384) |
| Subject | `CN=<role>.<node_id text>` (informational only; never used for authorization) |
| SAN URI 1 (identity) | `nvstx://<trust_domain>/<cluster_id text>/node/<node_id text>/role/<role>[/q/<qualifier>]` |
| SAN URI 2 (admission lineage) | `nvstx://<trust_domain>/<cluster_id text>/admission/<admission_id text>`; the current generation is presented in HELLO and must name a decision whose `service_key_spki_sha256` equals this certificate's key |
| SAN DNS / IP | listener names/addresses for that role from the NET registry (needed by TiKV/PD and by name-checking clients) |
| Key usage / EKU | digitalSignature; serverAuth + clientAuth |
| Basic constraints | CA = false (critical) |
| Validity | notBefore = issue − 300 s (skew); notAfter = min(service decision `not_after`, issue + 24 h) |
| Revocation | no CRL/OCSP URL; revocation by the signed feed (§3.16) |
| Unknown critical extensions | reject |

Variant `frontend-client-v1` (role `frontend`) [PROPOSED]: as above except EKU clientAuth only (no serverAuth), no
SAN DNS/IP, SAN URI 1 `.../role/frontend/q/<ingress_group_id text>`; it carries no customer TLS key and is accepted
only on `lb.readiness` (INV-ID-48). Customer-managed HAProxy certificates are operator-issued under a `frontend`
anchor and pinned by SEAM-12 `frontends[].identity_ref`; this seam requires only EKU clientAuth and a chain to that
anchor.

**Certificate profile `mgmt` (MK-issued; 0.21)** [PROPOSED; implemented by `nv_stx_identity::cert::issue_mgmt_chain`,
CT-ID-63]. The `agent.mgmt` server (§3.5 step 4, §3.13) presents exactly two certificates, `[MTK leaf, MK
certificate]`. Clients authenticate it by the `(NodeId, MK fingerprint)` pin of §3.13 (INV-ID-54), never by a CA
store, so the profile has no issuing CA and no trust-bundle entry:

| Field | MK certificate | MTK leaf |
|---|---|---|
| Version / serial | X.509 v3; serial = 16 random bytes with the top bit cleared and a non-zero first byte (so the DER INTEGER is exactly 16 bytes) | same |
| Signature | ECDSA P-256 with SHA-256, self-signed by `MK` | ECDSA P-256 with SHA-256 by `MK` |
| Subject / issuer | `CN=mk.<node_id text>` / the same (informational only) | `CN=mgmt.<node_id text>` / the MK certificate's subject |
| Subject public key | `MK` | `MTK`: a fresh P-256 key per issuance in the agent's role key store; the private key never leaves the store (INV-ID-14) |
| SAN | none | DNS names and IP addresses of the node's `agent.mgmt` binding (SEAM-12), supplied by the caller; informational, because the pin authenticates |
| Basic constraints | CA = true, pathLen 0 (critical) | CA = false (critical) |
| Key usage / EKU | keyCertSign (critical); no EKU | digitalSignature (critical); EKU serverAuth only |
| Key identifiers | SKI | SKI; AKI = the MK certificate's SKI |
| Validity | notBefore = issue − 300 s; notAfter = 9999-12-31T23:59:59Z (RFC 5280 §4.1.2.5 "no well-defined expiration"): `MK` is authenticated by the pin, never by validity, and rotates by `key_epoch` | notBefore = issue − 300 s; notAfter = issue + 30 d |
| Revocation | none: a rotated `MK` changes the fingerprint (§3.5) | none: a new issuance replaces the leaf |

The issue time is the caller's trusted time (SEAM-06 `TrustedClock`); the library reads no clock, and the agent
refuses to issue on an untrusted clock (a card that boots a year behind would otherwise issue a leaf every client
rejects as expired). Re-issuing before `notAfter` is the agent's (WP-D0-05 S4), with a new `MTK` each time.

URI grammar (ABNF) [PROPOSED]:

```
svc-uri      = "nvstx://" domain "/" cluster "/node/" node "/role/" role [ "/q/" qualifier ]
adm-uri      = "nvstx://" domain "/" cluster "/admission/" admission
domain       = "prod" / ( "dev-" 1*16( %x61-7A / DIGIT ) )
cluster      = "cl_" 26base32          ; SEAM-02 canonical text form
node         = "nd_" 26base32
admission    = "ad_" 26base32
role         = "agent" / "lb" / "storage" / "kms" / "console" / "verifier" / "plugin-worker"
               / "metadata-tikv" / "metadata-pd" / "frontend"   ; "frontend" requested from SEAM-02 ServiceRole
qualifier    = 1*63( %x61-7A / DIGIT / "-" / "." / "_" ) ; e.g. "cp-019", "cp-020", an installation id,
                                                         ; an ingress group id ("ig_" + base32, SEAM-02 text form)
```

**Namespace scope.** [ARCH] Inventory roles are descriptive; only separately admitted namespace services confer
serving/placement eligibility (MVP §11 L778). A member is provisioned with authorized namespace assignments, TLS/key
references, scoped metadata access, quotas and resource grants before serving each endpoint (MVP §12 L856).
[PROPOSED] Certificates carry no namespace list (assignments change far more often than keys). The service
decision carries `ServiceScope { pools, namespaces: Pool | Explicit[...], scope_generation }`; the pool's
namespace list is the administrator-authorized desired state owned by SEAM-11/SEAM-12 and delivered to peers as
`authorized_namespaces_generation` in HELLO (SEAM-08 §3.6). A scope change produces a new service decision with
the same key (no re-keying) and a higher `scope_generation`; peers re-check per stream (SEAM-08 §3.8 check 1).

[PROPOSED] (#1122, lane nv-stx3) **§3.12 / §3.6, the enrollment CSR profile. [PROPOSED]**

- Empty subject.
- The extensionRequest attribute carries exactly TWO extensions:
  - subjectAltName, critical (the subject is empty), holding exactly one URI, `nvstx://mgmt/node/<node_id>`;
  - `ENROLL_REQUEST_DIGEST` = root.13.1, non-critical, whose extnValue is OCTET STRING(32) = SHA-256(`"nv-stx/con/enroll-request/v1"` ‖ 0x00 ‖ request_nonce(32) ‖ be64(binding_floor)) (`enroll_request_digest`).
- The CSR is signed by MK (ES256). The console recomputes the digest from the create body's `request_nonce_b64` and `binding_floor`.

### 3.13 mTLS profiles

[ARCH] Rust crypto uses `aws-lc-rs` as the default ML-KEM/ML-DSA provider and `rustls` hybrid TLS, pinned and
qualified on Arm64 (MVP §22 L1646; CONF §7 L320). TLS 0-RTT early data is disabled on all baseline S3 and
management/control endpoints; application work starts only after the authenticated handshake; ordinary
resumption remains (MVP §12 L868; MKT L432). Hybrid key exchange is not PQ authentication; confidentiality and
authentication properties are reported separately (MVP §10 L726; CHECK L244). `rustls` hybrid key exchange does
not supply ML-DSA certificates; that path needs separate qualification (MVP §10 L728). The hardware-signature
algorithms are recorded independently of PQ transport (MVP §3 L280).

| Setting | `svc-mtls-v1` | `meta-mtls-v1` | `kms-mtls-v1` | `mgmt-tls-v1` | `endpoint-tls-v1` | Tag |
|---|---|---|---|---|---|---|
| Used by | lb⇄storage, storage⇄storage, agent⇄verifier after device admission (before it, the `MK`-authenticated session of §3.17), services⇄verifier feed (lb, storage, agent, and kms → `verifier.api` for the SEAM-12 E-19 method set with its `svc` leaf role `kms`), agent → `tel.baseline.view` (SEAM-12 0x00A1), provider processes `nv-stx-provider@<cp>`, frontend ⇄ `lb.readiness` (client role `frontend` or a `frontend`-anchored certificate, §3.15); outside TLS the same leaf key also signs SEAM-14 `KmsAdminAssertion`s (signing use `authz-assertion`, §3.19.1: role `agent` on a KMS card, role `storage`) | TiKV⇄TiKV, PD⇄PD, CP-019⇄TiKV/PD | lb/storage ⇄ kms clients; kms ⇄ kms peers (nv-stx-agent never opens `nvkms/1`; KMS administration reaches nv-stx-kms only through the card's SCC relay, SEAM-17 §3.21.3, SEAM-15 OD-KEY-19) | built-in management host (`agent.mgmt`, `agent.mgmt.cluster`), with the service-client sub-profile of §3.13.1 | S3 clients ⇄ nv-stx-lb | [PROPOSED] |
| TLS versions | 1.3 only | 1.3 (0.10: qualified on the pinned TiKV/PD build for PD 2379/2380 and TiKV 20160; the TLS 1.2-only TiKV status server is not a `meta` listener and is disabled, below) | 1.3 only | 1.3 only | 1.3, and 1.2 with AEAD suites only; per-endpoint floor (SEAM-07 OD-S3-05) | [PROPOSED] |
| Client authentication | required | required | required | session/token auth (SEAM-14) for human callers, no client certificate; client certificate required for the service callers of §3.13.1 | none (SigV4 is the client authentication) | [ARCH] mutual TLS for control (MVP §12 L874, L950); KMS prefers mTLS (MVP §10 L726) |
| Key exchange | hybrid ML-KEM group preferred, classical permitted, negotiated group reported | as TiKV/PD support (qualify in M0) | hybrid ML-KEM group **required** under `hybrid-kms` | hybrid preferred | hybrid preferred | [ARCH] hybrid required for KMS profile (MVP §10 L726); others [PROPOSED] (OD-ID-04) |
| Certificate signatures | ECDSA P-256 / P-384 | same | same at M1 (classical authentication, reported as such); from M2 `pqc-authenticated-kms` requires PQ authentication in both directions through a qualified, reviewed protocol | ECDSA P-256 | customer choice | [ARCH] PQ authentication both directions, qualify protocol/certificate/trust-chain support first, no `rustls`-supplies-ML-DSA assumption (MVP §10 L728; §21 L1572); ECDSA choices and ML-DSA certificates as the M2 mechanism [PROPOSED] (OD-ID-02) |
| Early data | disabled (`max_early_data_size = 0`, client never sends) | disabled | disabled | disabled | disabled | [ARCH] (MVP §12 L868; §10 L730 for key operations) |
| Resumption | tickets bound to the peer identity; resumed session re-checks admission and revocation before the first stream | per TiKV/PD | only with an admitted fresh hybrid key exchange on resumption (no PSK-only resumption); tickets invalidated on relevant policy/identity changes (trust bundle, revocation, admission generation); resumed session re-runs recipient and admission checks | allowed | per namespace only (§3.18) | [ARCH] per-namespace (MVP §12 L866); KMS fresh hybrid exchange and ticket invalidation (MVP §10 L730); others [PROPOSED]; the pinned rustls resumption modes are qualified in M0 |
| ALPN | per protocol (`nvrpc/1` for SEAM-08; `nvid/1` for verifier RPC) | gRPC as TiKV/PD use | per SEAM-15 | `h2`, `http/1.1` | `http/1.1` (`h2` per SEAM-07) | [PROPOSED] |
| Trust anchors | `svc` issuing CAs of the current bundle (plus `planes["frontend"]` anchors on `lb.readiness` only) | `meta` issuing CAs only | `kms` issuing CAs (peers) and `svc` CAs (clients) | server: node `MK` pin (`agent.mgmt`) or the §3.13.1 certificate (`agent.mgmt.cluster`, OD-ID-23); clients: `svc` issuing CAs for the §3.13.1 service callers, the binding's `console_pin` for SEAM-12 E-24 | public/enterprise CAs | [PROPOSED] |

**`kms-mtls-v1` trust anchors, client side** [PROPOSED] (#1484, lane nv-stx7, XO ruling):
`tls::kms_client_config_pinned_uri(pinned_root, expected_uri, chain, key)`. The server chain verifies to exactly the
one pinned root (EKU serverAuth required, `KMS_SIG_ALGS`, valid now), and the leaf carries exactly one URI SAN, equal
byte for byte to the caller's `nvstx://<td>/<cluster>/node/<node>/role/kms`. The dialled name (`kms.local`) and any
DNS SAN carry no identity, so a development-root `kms` leaf authenticates the colocated KMS (INV-ID-30, INV-ID-37,
INV-ID-17). A constructor whose pin is unusable, or whose URI is not a §3.12 svc URI or names another role, is refused
(`ID_CERT_CHAIN_INVALID` / `ID_TRUST_DOMAIN_MISMATCH` / `ID_ROLE_MISMATCH`).

**TiKV/PD listener rule (`meta-mtls-v1`)** [PROPOSED] (0.10; OD-ID-16, closed in draft from the WP-M0-11
qualification runs of #320, pinned TiKV/PD v8.5.8, development evidence off card). The metadata plane is
authenticated TLS transport [ARCH] (MVP §6 L397; §18 L1339). On the pinned build:
1. **The `meta` listeners are PD client 2379, PD peer 2380 and TiKV 20160.** Each accepts only a valid `meta` leaf,
   over TLS 1.3, and reloads a replaced leaf in place (measured under 0.02 s), so no rolling restart is needed on
   renewal.
2. **The TiKV status server is disabled** (`status-addr = ""`) on every TiKV, in every mode. Measured with it open,
   it speaks TLS 1.2 only, authenticates no client, and serves `/config`, `/metrics`, `/status` and a CPU profile
   (`/debug/pprof/profile`) to a caller with no certificate. It is not a `meta` listener, and nothing may depend on
   it. A future need for TiKV metrics is its own open decision (an authenticated collector), never this port
   reopened.
3. **`security.cert-allowed-cn`** on PD and TiKV lists the `meta` leaf CNs allowed to connect: the TiKV/PD peer leaves
   and the CP-019 broker's client leaf (`storage/q/cp-019`). This is defence in depth on top of (1); it caused no
   regression on 2379, 2380 or 20160.
4. **PD's internal `proxy.go` loopback listeners** (`remotes=[]`) are in the endpoint inventory as "loopback-only,
   serves nothing". CT-ID-24 asserts exactly that: bound to `127.0.0.1`, and every probe, plaintext included,
   refused or reset with nothing served. A pinned build where they serve anything fails CT-ID-24.

(#1135) **Loopback plaintext (INV-ID-61):** a single-host bed may run PD and TiKV without `[security]` on loopback and set storage's `metadata.tikv_link = "loopback-plaintext"`. The bed tools then take `--meta-link loopback-plaintext` (`bed-meta.py` reads it from the bed's `tikv_link` state). Every rule above still holds for any `meta` listener reachable off-host.

The rule binds whoever renders TiKV/PD configuration (SEAM-19 presets and the SEAM-03 CP-019 deployment).

`NegotiatedSecurity` (reported in `AuthenticatedPeer`, management status and telemetry) [ARCH basis] (MVP §10
L726; CONF §7 L322):

```rust
pub struct NegotiatedSecurity {
    pub profile: TlsProfileId,             // e.g. "svc-mtls-v1"
    pub tls_version: TlsVersion,
    pub cipher_suite: CipherSuiteName,
    pub kx_group: KxGroupName,             // e.g. the hybrid ML-KEM group pinned in M0
    pub pq_key_establishment: bool,        // true only when the negotiated group is hybrid/PQ
    pub peer_auth_alg: SigAlgName,         // e.g. "ecdsa-p256-sha256"
    pub pq_peer_authentication: bool,      // false for every classical certificate chain
    pub resumed: bool,
}
```

**`mgmt-tls-v1` on `agent.mgmt` (0.21)** [PROPOSED; `nv_stx_identity::tls::mgmt`, CT-ID-63; INV-ID-54]:

1. **Server.** The listener's `rustls::ServerConfig` is SEAM-12's `nv-stx-net::tls::server_config(tls.mgmt, ...)`
   (SEAM-12 §3.19): TLS 1.3, the `tls.mgmt` group order, `max_early_data_size = 0`. This seam supplies the
   certificate to SEAM-12's `NodeCertSource` (since SEAM-12 0.5; 0.24 corrects the earlier `CertResolver`) as
   `mgmt_certified_key(chain, store, mtk_name)`.
   - (0.24) The §3.13 table's "allowed" resumption for `mgmt-tls-v1` is a client capability: a server may decline
     it, and the `tls.mgmt` server does (SEAM-12 INV-NET-38).
   - The `CertifiedKey` holds the chain `[MTK leaf, MK certificate]` of §3.12 and a signing key that calls
     `ServiceKeyStore::sign` on every handshake (ECDSA_NISTP256_SHA256 only), so `MTK` never leaves the key store
     (INV-ID-14).
   - The leaf's public key must equal the store's `MTK` key, or it is an error at load time.
   - This seam builds no second server configuration for the listener.
   - The §3.13.1 service-client sub-profile (an optional client certificate under the `svc` trust-bundle anchors)
     arrives with the listener (WP-D0-05 S4), once a trust bundle exists.
2. **Client** (`nv-stxctl`, the console's direct transport, tests): `mgmt_client_config(pin)`.
   - TLS 1.3 only; early data never sent; no key log; ALPN `h2`, `http/1.1`.
   - Key-exchange groups exactly `X25519MLKEM768`, `X25519`, `secp256r1`, in that order (SEAM-12 `tls.mgmt`).
   - The server certificate is checked by `MgmtPinVerifier` against the administrator-approved pin
     `MgmtPin { node_id, fingerprint }`, in this order, first failure wins:
     - (a) the chain is exactly two certificates, otherwise `UnknownIssuer`;
     - (b) `NodeFingerprint::compute(pin.node_id, SPKI of certificate 2)` equals `pin.fingerprint` (constant time),
       otherwise `ApplicationVerificationFailure`;
     - (c) webpki verifies the leaf with that SPKI as the only trust anchor: ECDSA P-256 SHA-256 only, EKU
       serverAuth, validity at the handshake time.
   - The TLS 1.3 `CertificateVerify` signature is then checked against the leaf key, ECDSA_NISTP256_SHA256 only.
   - The server name is not compared. The identity is the `(NodeId, MK)` pin, not an address, so a renumbered
     management address never breaks a pinned node, and the pin binds more than a hostname can.
3. The pin is the `NodeId` with the `nvfp1:` fingerprint the administrator approved (§3.5). A fingerprint alone
   cannot be checked: the `NodeId` is inside the digest.

#### 3.13.1 Management-plane mutual authentication and `console-tls-v1`

[ARCH] After enrollment the agent keeps mutually authenticated management connectivity and receives signed,
versioned desired state (MVP §15 L1027); the console control channel is an outbound mutually authenticated TLS
connection initiated by the card (MVP §15 L1033; DIST §4 L115). [PROPOSED] `mgmt-tls-v1` therefore has a
service-client sub-profile: human callers authenticate with sessions (SEAM-14) and present no client certificate;
the service callers below present one, and a route reserved for a service caller accepts only that caller, never a
user session.

| Listener (SEAM-12) | Server certificate | Client certificate accepted | Accepted caller and scope |
|---|---|---|---|
| `agent.mgmt` (0x0001) | `MTK` certificate signed by `MK` (§3.5); a service client pins the node's administrator-approved `node.mk_fingerprint` | `svc` leaf `plugin-worker/q/cp-023` chained to a `svc` issuing CA of the current trust bundle | the cluster management authority (CP-023's provider-process identity, §3.20): signed `NodeDesiredConfig` apply with `issuer = Cluster` (SEAM-12 E-21; SEAM-17 §3.22) and, on KMS cards only, `POST /v1/system/kms/admin-requests` as `ProductDispatch(KmsAdmin)` (SEAM-12 E-23; SEAM-17 §3.21.3; SEAM-22 OD-KMS-01) |
| `agent.mgmt` (0x0001) | as above | the bound console's certificate matching the binding's `console_pin` (§3.6) | the console's direct transport of the channel contract, only where SEAM-23 `transport.direct` is enabled for that binding (SEAM-12 E-24) |
| `agent.mgmt.cluster` (0x0007) | per OD-ID-23: by default the hosting node's `svc` leaf `agent` with SAN DNS `mgmt.{cluster_zone}` and the node's management address (SEAM-12 OD-NET-13); optionally an operator-installed certificate for the same name; never a per-node `MK` pin, because several hosts serve one name | `svc` leaf `agent` chained to a `svc` issuing CA of the current trust bundle | node agents (SEAM-12 E-20): inventory, readiness and membership reports for the caller's own `node_id` only (SEAM-17 §3.20; SEAM-11 §3.5) |

Rules [PROPOSED]:

1. These callers send no HELLO, so the server runs §3.15 checks 1-4 and 9. The certificate counts as admitted only
   while its serial and admission lineage (SAN URI 2) are unrevoked at the server's feed generation; its `notAfter`
   never exceeds its service decision (§3.12), so expiry needs no decision bytes. Only the `prod` trust domain is
   accepted (INV-ID-17).
2. An `agent` leaf is accepted on `agent.mgmt.cluster` for its own `node_id` only; a `plugin-worker/q/cp-023` leaf is
   accepted on `agent.mgmt` only for the E-21 and E-23 routes; any other role or qualifier is `ID_ROLE_MISMATCH`.
3. A client certificate never replaces a session on a human route; node-maintenance and recovery sessions keep
   their own audiences (SEAM-14).

`console-tls-v1` (`console.api`, SEAM-12 0x0050, SEAM-12 TLS policy `tls.console`) [PROPOSED]: as `mgmt-tls-v1` except:

| Setting | Value |
|---|---|
| Server certificate | the logical console TLS identity (enterprise or public CA), one across HA replicas [ARCH] (ADMIN §1.3 L68; DIST §3 L96) |
| Client authentication | console administrators: sessions (SEAM-14, SEAM-23), no client certificate; card channel route `/v1/system/registered-devices/{device_id}/channel` (SEAM-12 E-01): client certificate **required**, equal to the card's management credential (key `MK`, §3.6 profile) chained to the console device-management CA, with SAN node equal to `{device_id}` and current binding and credential generations (§3.6 rule 11; SEAM-23 §3.8) |
| Client trust anchors | the console's own device-management CA only; never the cluster `svc` CAs |
| ALPN | `h2`, `http/1.1` |

[PROPOSED] (#1170, lane nv-stx3) **SEAM-13:** `ID_ROLE_MISMATCH` reused for "not this device's registered credential".

[PROPOSED] (#1171, lane nv-stx3) **SEAM-13 §3.13.1:** `console_channel_client_config` and `CONSOLE_CHANNEL_ALPN`.

[PROPOSED] (#1325, lane nv-stx4; nv-stx3's SEAM-23 ruling and nv-stx7's conditions, 8 November 2026) **The console
TLS anchor.** Until an enterprise or public CA identity is configured, the console's TLS identity is a two-certificate
chain under a console-held anchor, so a leaf renewal never changes what a card pins:

| Item | Rule |
|---|---|
| Anchor | `cert::issue_console_tls_anchor`: self-signed CA, `pathLen` 0, key usage `keyCertSign` only, 10 years; its key `console-tls-anchor` is created once in the console's key store; `console-tls.der` holds the anchor, and the card pins it (SEAM-23 `console_pin`; `pin` prints the anchor's SHA-256) |
| Leaf | `cert::issue_console_tls_leaf`: the `console-tls-v1` server leaf, signed by the anchor, the `mgmt` leaf lifetime (30 days), stored as `console-tls-leaf.der`; the anchor key as the leaf key is refused (`CertError::SameKey`) |
| Served chain | `[leaf, anchor]` through a renewing `NodeCertSource`: the stored leaf is reused at start while it stays valid for `REUSE_MARGIN_S` (1 day) more, and renewed at start and on an hourly check once less than a third of its lifetime (10 days) is left; the next handshake serves the new leaf, with no restart |
| Reuse check | `tls::console::console_chain_reusable(leaf, anchor, ...)` checks the leaf against the separate anchor; `console_leaf_reusable` is the self-signed case (anchor = the leaf) |
| Anchor expiry | (#1326, lands with it) webpki never checks a trust anchor's validity, so the anchor's `notAfter` comes from the issuer (`ConsoleTlsCert::not_after`), never from parsing DER: `console_chain_reusable` takes `anchor_not_after_s` and is false when the anchor ends before now + margin (`console_leaf_reusable` passes `u64::MAX`). The console keeps it in `console-tls-anchor.meta` (one line, `<not_after_s> <SHA-256 of the anchor DER>`, written after the certificate); an anchor with no record naming its hash, or with less than one leaf lifetime left, is re-issued at start (a pin change; `pin` warns first), and in-process renewal refuses with a logged error rather than issue a leaf under an anchor that ends within the renewal margin |
| Migration | a console that served the old self-signed leaf issues its anchor once and warns; each card re-registers once. The card's verifier and the rest of this seam are unchanged |

### 3.14 Local peer proof and HELLO channel binding

[ARCH] Same-DPU control uses an authenticated local transport that authenticates the endpoint and peer service
identity, validates scoped capabilities and protocol versions and binds operations to namespace, execution
generation and object identity (MVP §12 L934). Both local IPC and remote RDMA reject forged local peers (MVP §18
L1317). SEAM-08 HELLO carries `nonce` and `channel_binding_proof`, whose construction this seam owns (SEAM-08
§3.6); SEAM-09 OD-TR-05 defers the local identity proof here.

[PROPOSED] One proof construction for both transports, so the HELLO code path is identical:

```
transcript_v1 =
    "nv-stx/peer-binding/v1" || 0x00
 || u8  transport               ; 1 = mTLS, 2 = unix-seqpacket
 || u8  signer_side             ; 1 = initiator, 2 = acceptor
 || 16  initiator_node_id || u16 initiator_role
 || 16  acceptor_node_id  || u16 acceptor_role
 || 32  initiator_nonce   || 32 acceptor_nonce
 || 32  transport_binding
 || 8   initiator_instance_generation (u64 BE, SEAM-11)
 || 8   acceptor_instance_generation  (u64 BE, SEAM-11)
 || 8   signer_trust_bundle_generation ; u64 BE, also sent in HELLO; receiver below min_peer_bundle asks for refresh
 || 32  cap_key_shares_digest          ; Unix-domain: SHA-256( u16 BE len || initiator cap_key_share
                                       ;   || u16 BE len || acceptor cap_key_share ) (SEAM-08 §3.6; SEAM-14 §3.15.1);
                                       ; mTLS: 32 zero bytes (the capability key comes from the TLS exporter)
channel_binding_proof = ECDSA-P256-SHA256(service private key, transcript_v1)  ; DER, ≤ 72 bytes
```

[PROPOSED] `cap_key_shares_digest` binds the ephemeral shares from which SEAM-14 §3.15.1 derives the Unix-domain
session capability MAC key, so a substituted share fails the proof [ARCH] basis: proof of possession (MVP §3 L268);
forged local peers rejected (MVP §18 L1317). The field was added before the M0 freeze and before any fixture
existed, so the label stays `transcript_v1`; after M0 any layout change takes a new label.

| `transport_binding` for | Value |
|---|---|
| mTLS | TLS 1.3 exporter (RFC 8446 §7.5), label `EXPORTER-nv-stx-peer-binding-v1`, empty context, 32 bytes |
| Unix-domain | SHA-256( socket path bytes `‖` u32 peer_uid `‖` u32 peer_gid `‖` u32 peer_pid ) where the uid/gid/pid are the **signer's own** values, each u32 big-endian (0.22: the byte order was unstated, and no implementation existed before it); the verifier recomputes it from `SO_PEERCRED` of the connected socket and requires equality |

[PROPOSED] nv-stx defines exactly two TLS exporter labels (RFC 8446 §7.5), each used for one purpose only:
`EXPORTER-nv-stx-peer-binding-v1` (empty context, 32 bytes; `transport_binding` above) and
`EXPORTER-nv-stx-capability-v1` (context `initiator_nonce ‖ acceptor_nonce`, 32 bytes; the SEAM-14 §3.15.1 session
capability key on mTLS sessions). A new label is added here first.

Verification by the receiver: signature verifies with the public key of the peer's admitted service certificate
(presented in HELLO for Unix-domain sessions, from the TLS handshake for mTLS); the peer's service decision binds
that key; identities and instance generations equal HELLO fields; nonces equal the session's; `SO_PEERCRED`
uid/gid match the expected supervised unit for that role (uids from SEAM-19). For mTLS the proof is redundant with
the TLS handshake but binds HELLO fields to the channel; for Unix-domain sessions it is the proof of possession.
Each side verifies the other; failure closes the session with `ID_KEY_POSSESSION_FAILED`.

[PROPOSED] SEAM-08 §3.6 HELLO carries `trust_bundle_generation` and, on Unix-domain sessions, `service_cert_chain`
(DER, ≤ 8 KiB) and `cap_key_share` for this proof.

**Proof order and domain separation (0.22; SEAM-08 0.9 §3.6 rule 15, #550).** [PROPOSED] The initiator sends HELLO first,
before it knows the acceptor's nonce, node, instance generation or `cap_key_share`, so it cannot sign `transcript_v1` there:

1. The initiator's HELLO carries no proof (SEAM-08 `UnexpectedProof`).
2. The acceptor's proof travels in HELLO_ACK, over `transcript_v1` with `signer_side` 2 and its own
   `signer_trust_bundle_generation`.
3. The initiator verifies HELLO_ACK, the acceptor's proof included, and only then sends HELLO_FINISH (SEAM-08 frame `0x03`)
   with its proof over `transcript_v1` with `signer_side` 1 and its own `signer_trust_bundle_generation`.

The two transcripts carry the same fields, but `signer_side` and `signer_trust_bundle_generation` are the signer's, so their
bytes differ: `signer_side` is the domain separator. Each verifier rebuilds the transcript itself with the side and bundle
generation the **signer has** in this session (never a side read from the message), so a proof made over one side's bytes
never verifies as the other side's (no reflection; INV-ID-55). Readiness: the acceptor verifies HELLO_FINISH before it reads
the next frame, accepts no capability and processes no REQUEST before it verifies, and closes the session with
`ID_KEY_POSSESSION_FAILED` on a missing, empty, oversized or invalid proof; the initiator is ready once it has sent
HELLO_FINISH, so its first REQUESTs and capability may follow it in the same flight, as a TLS 1.3 client's data follows
Finished. No capability is accepted before both proofs have verified on the accepting side (SEAM-14 §3.15.1); a fourth
message adds no property. The construction is `nv_stx_identity::peer_binding` (`transcript_v1`, `sign_proof` through
`ServiceKeyStore::sign`, `verify_proof`, `cap_key_shares_digest`, `unix_transport_binding`, and `leaf_spki` /
`leaf_spki_sha256` for the SPKI a decision binds); CT-ID-65.

### 3.15 Peer verification procedure

[ARCH] Every routing candidate and RDMA peer passes the same admission check and locality/load cannot override it
(MVP §12 L900). A nonowner worker needs current device admission, authenticated namespace/role authorization, any
required key leases and scratch memory before selection (MVP §12 L900). Remote processing requires exact
endpoint, namespace, range, transport and protected-path admission; RDMA confers no implicit trust (MVP §20
L1522). Registry lookup and hardware attestation never run per transfer window on a completion thread (MVP §20
L1524).

```rust
// crates/nv-stx-identity/src/peer.rs
pub struct AuthenticatedPeer {
    pub name: ServiceIdentityName,         // trust domain, cluster, node, role, qualifier
    pub cert_spki_sha256: [u8; 32],
    pub service_admission: AdmissionRef,   // SEAM-02 type
    pub service_not_after_ms: u64,
    pub device_admission: AdmissionRef,
    pub scope: ServiceScope,
    pub security: NegotiatedSecurity,
    pub verified_at_feed: RevocationFeedGeneration,
}
pub trait PeerVerifier: Send + Sync {
    /// Called once per session after the handshake and HELLO; cached for the session.
    fn verify_session(&self, s: &SessionEvidence<'_>, expect: &PeerExpectation) -> Result<AuthenticatedPeer, IdError>;
    /// O(1), no I/O: used by routing and transfer admission on the hot path.
    fn still_valid(&self, p: &AuthenticatedPeer, now: TrustedInstant) -> PeerValidity; // Valid | Expired | Revoked | ScopeStale
    /// Revocation feed subscription; invoked by the feed client when entries affect live sessions.
    fn on_revocation(&self, entries: &[RevocationEntry]) -> Vec<SessionToClose>;
}
```

Session verification order (first failure wins; no partial session) [PROPOSED; each step's requirement cited]:

| # | Check | Error | Basis |
|---|---|---|---|
| 1 | Chain to an issuing CA of the expected plane in the current trust bundle; not in `retired` | `ID_CERT_CHAIN_INVALID` | wrong certificate chains rejected [ARCH] (MVP §18 L1323) |
| 2 | Time trusted (SEAM-06) and within validity ± skew | `ID_TIME_UNTRUSTED` / `ID_CERT_EXPIRED` | [PROPOSED] |
| 3 | SAN URI parses; trust domain and cluster equal ours | `ID_TRUST_DOMAIN_MISMATCH` | [ARCH] dev isolated from prod (MVP §20 L1536) |
| 4 | Role (and qualifier) is one this endpoint accepts | `ID_ROLE_MISMATCH` | [ARCH] wrong role/audience rejected (MVP §18 L1323) |
| 5 | Service decision carried in HELLO `admission_result` (§3.12) verifies (§3.10 rule 2), audience includes us, key hash equals the certificate key, decision unrevoked at our feed generation; a HELLO `AdmissionRef`, where the protocol has one, names that decision | `ID_ADMISSION_MISSING` / `_EXPIRED` / `_REVOKED` / `ID_AUDIENCE_MISMATCH` | [ARCH] (MVP §3 L145, L268; §18 L1323) |
| 6 | Device decision referenced by the service decision (key 30) is current: its lineage is unrevoked at our feed generation (`DeviceDecision` and `Node` subjects, §3.16) and `service.not_after ≤ device.not_after` holds (§3.10 rule 1, re-checked by the admission signer at issuance, §3.12); no device-decision bytes are exchanged | `ID_ADMISSION_EXPIRED` / `_REVOKED` | [ARCH] processes inherit device admission (MVP §3 L280) |
| 7 | Both decisions are `mode = production` in the `prod` domain | `ID_DEVELOPMENT_MODE_FORBIDDEN` | [ARCH] (PDE §3 L58; ADMIN §9.5 L336) |
| 8 | HELLO `channel_binding_proof` verifies (§3.14) | `ID_KEY_POSSESSION_FAILED` | [ARCH] proof of possession (MVP §3 L268) |
| 9 | Negotiated security meets the profile (e.g. hybrid group required for KMS) | `ID_PROFILE_DOWNGRADE` | [ARCH] reject rather than downgrade (MVP §20 L1526; §10 L730) |

**Readiness-probe peers** [PROPOSED]. HAProxy sends no HELLO, decision or channel-binding proof, so on
`lb.readiness` (SEAM-12 0x0012) nv-stx-lb runs checks 1, 2 and 9, plus checks 3 and 4 for `svc`-issued leaves:
the client certificate chains either to a `svc` issuing CA with SAN URI role `frontend` (BF-hosted
`nv-stx-frontend`; its serial is unrevoked at the lb's feed generation and its `notAfter` never exceeds its service
decision, §3.12) or to a `planes["frontend"]` anchor (customer-managed HAProxy); it matches the
`frontends[].identity_ref` of an approved frontend (SEAM-12); its EKU is clientAuth. The resulting peer authorizes only `GET` readiness reads. Every other listener rejects a `frontend`
certificate at check 4 (`ID_ROLE_MISMATCH`) or check 1 (`ID_CERT_CHAIN_INVALID`) (INV-ID-48).

**Consumer API `nv_stx_identity::service_peer` (S4.17, #1594)** [PROPOSED]. `ServicePeerVerifier` (the rustls
client-certificate verifier of a `tls.service` acceptor) covers checks 1-4; passing it yields a TLS session and no
admission. `admit_service_peer(conn, decision_bytes, now_ms, &RevocationView, policy) -> Result<AdmittedService,
IdCode>` runs after the handshake on the chain taken from the completed connection, re-runs checks 1-4 at the
caller's trusted time, then the feed and decision checks; only it returns an `AdmittedService`. The policy's
`feed_cluster_id` is separate from the peer's `cluster_id`. A missing, mismatched or stale feed is
`ID_REVOCATION_FEED_STALE` (§3.16 rule 3, fail closed). The one-call check from `(chain, decision)` bytes stays
crate-private (INV-ID-08). Its first consumer is SEAM-12 0x0004 `cp020.telemetry.checkpoint`, which accepts
`plugin-worker/q/cp-020`.

**Storage-to-storage C4 peers** [PROPOSED] (nv-stx7's Q3b ruling, 21 November 2026; as built by #3885 3d6fc730ee,
#3893 e46784153e and #3900 a25f0b79e1). Routing-only membership is not enough for C4: a node whose SEAM-11 `0x22`
member entry is Fenced or Removed must lose C4 in both directions. In `services/nv-stx-storage`:
- **The admitted set** (`src/acceptor/peer_admitted.rs:1-19`, `:36-55`) holds the peer `NodeId`s whose `0x22` entry is
  in any state but Fenced, Removed or unspecified, this node excluded; a node the record does not name is not admitted,
  and an empty set admits no one. One set is shared by the C4 acceptor and the dialler, and it never writes
  membership, fences a node or deletes a replica (INV-ID-11).
- **HELLO, both directions.** The acceptor refuses a Storage-role HELLO from a node outside the set with
  `ID_ADMISSION_MISSING`, before HELLO_ACK, with one warn naming the role and the node (`storage_peer.rs:13-15`,
  `:160-176`); the dialler refuses such a node before any connect (`peer_dial.rs:27-30`, `:309-316`, `:746-754`).
- **Close on leave, revocation and expiry.** A set update marks every live session of a departed node; the acceptor
  sees the mark within one receive slice and closes with GOAWAY `REVOKED`, then SESSION_ERROR `ID_ADMISSION_MISSING`,
  never answering a stage in flight; a dialler's request in flight ends with `CallError::NotAdmitted`. A Ready C4
  session is also held, on every receive turn and before each answer, to both sides' decisions as on an lb session:
  the dialler checks the same before each request and again after its response arrives. A revoked, expired or
  untrusted-time side closes it with `ID_ADMISSION_REVOKED`, `ID_ADMISSION_EXPIRED` or
  `ID_TIME_UNTRUSTED` (GOAWAY `ADMISSION_REFRESH_FAILED` for an expiry) (`storage_peer.rs:18-22`, `:204-236`,
  `:268-300`; `peer_dial.rs:536-559`).
- **Tests:** `src/acceptor/product_tests/storage_peer_tests.rs` (`s432_c4_hello_from_fenced_peer_is_refused_on_accept`,
  the Removed twin, `s432_c4_dial_to_fenced_or_removed_peer_is_refused`,
  `s432_c4_live_session_closes_when_peer_leaves_admitted_set`, `s432_c4_active_peer_connects_both_directions`,
  `s432_c4_revoked_peer_mid_session_is_refused`, `s432_c4_expired_admission_closes_session`; PRESERVE
  `s432_lb_hello_unaffected_by_peer_admitted_set`).

**Where main differs from the ruling.** At 3bda878b50 no product start wires the C4 peers or feeds the set: only
tests call `ProcessCtx::with_storage_peers`, `refresh_from_record` has no product caller, and both modules are
`dead_code` outside tests (`peer_admitted.rs:20-26`; `storage_peer.rs:5-6`, `:27-33`). So a product storage refuses
every Storage-role HELLO with `ID_ROLE_MISMATCH`, as before, and the set is not yet fed from `0x22` (owed to S4.32
S5).

Per-stream checks of namespace scope remain in the consuming seam (SEAM-08 §3.8, SEAM-15, SEAM-09). Identity
rules those checks rely on [ARCH]:

- Only the corresponding namespace worker and device context may use an internal capability; holding a chunk
  location or RDMA token is not authorization (MVP §9 L613). `AuthenticatedPeer.name` is the worker identity a
  capability names.
- A shared gateway keeps verified namespace scope and the selected transport/security profile, and failed required
  processing cannot be bypassed (MVP §9 L611).
- Readiness guards apply before usable transfer authority is issued; knowing a chunk address, holding an old cuObject
  token or reaching a storage node directly cannot bypass them (MKT L247).
- Trusted services may share DPU hardware and processes, but no content, decision or active buffer authority is
  reused across namespaces (MVP §3 L234); an `AuthenticatedPeer` therefore authorizes no namespace by itself (§7).

### 3.15a Bed admission files (0.22)

[PROPOSED] (XO ruling of 3 November 2026 on nv-stx-lb READY, D36 P5-3c; 0.23: nv-stx-storage, D36 D9-1b, agreed with
nv-stx7 and nv-stx8.) Until the verifier, enrollment and the signed §3.4 `TrustBundle` exist, a bed supplies each
service's admission decision and the admission-signer keys that verify it as files. Both sides of the bed's nvrpc/1
session, nv-stx-lb (initiator) and nv-stx-storage (acceptor), hold them in their `identity.files` table, which exists only
in a build with that service's `bed-file-identity` feature: a production build refuses the table as an unknown key
(SEAM-19 §3.10, exit 78; INV-DEP-41). On both services the table holds the same five SEAM-13 keys,
`admission_result`, `admission_signers`, `service_cert_chain` (PEM, leaf first), `service_key` (PKCS#8 PEM) and
`trust_bundle` (PEM, the anchors each side verifies its peer's chain to). The lb's other keys (`s3_cert_chain`, `s3_key`)
are the P5-3 gateway plan's (`PLANS/implementation/notes/WP-D0-16-P5-3-lb-gateway.md`). Storage's three meta-plane keys,
`metadata_cert_chain`, `metadata_key` and (0.27) `metadata_trust_bundle` (PEM, the anchors for PD/TiKV server chains),
belong to CP-019's meta-plane client, owned by SEAM-03; the trust rule is SEAM-03's (0.26, §3.1). The two bundles
never cross: `metadata_trust_bundle` anchors only PD/TiKV server chains, never a service-plane peer, and the
service-plane `trust_bundle` is never used for the meta plane (how CP-019 keeps them apart is SEAM-03 §3.1). On the
bed the two files may hold the same PEM. Like the rest of this table, the meta-plane keys are reached only from
storage's `bed-file-identity` feature, never from a default or generic build. The bed metadata source is not an
identity file: it is `[metadata] bed_source` in SEAM-19 §3.10. This section owns the two keys below and the rules that
make all five safe. They are paths, not §3.25 tunables.

| Key | Content | Rules |
|---|---|---|
| `identity.files.admission_result` | The raw COSE_Sign1 bytes of one kind-2 `ServiceAdmissionDecision` (§3.10), at most 4,096 bytes, exactly as `decision::codec::sign_decision` writes it | Sent verbatim as HELLO `admission_result`. `admission_ref` (`AdmissionId`, generation, `ServiceInstanceRef`) is derived from the decoded payload, never configured separately |
| `identity.files.admission_signers` | The admission-signers file: one `nvstx-dcbor-v1` map (SEAM-02 §3.16b), at most 4,096 bytes, `{1: 1, 2: trust_domain, 3: cluster_id, 4: [1*16 {1: member_id, 2: public_key}]}` (`schemas/records/id/admission-signers.v1.cddl`) | Strict decode (duplicate or unsorted keys, non-canonical heads and trailing bytes refused); exactly those keys; version 1; 1 to 16 signers; `cluster_id` and every `member_id` 16 bytes and not all zero; members and keys distinct (an ambiguous key would defeat §3.10's exactly-one rule); every key a valid uncompressed P-256 point; `trust_domain` `dev-<id>` exactly as the §3.12 URI ABNF writes a development domain (`"dev-" 1*16( %x61-7A / DIGIT )`: 1 to 16 lowercase letters or digits, no `-`) and never `prod` (INV-ID-56) |

Load-time check (each side, before it serves or sends any HELLO; nv-stx-lb before it binds, nv-stx-storage before
READY): decode the signers file (`decision::signers::decode_admission_signers`), then verify the side's own decision with
§3.10 rule 2 (`verify_decision`) in a `VerifyContext` whose `member_keys`, `trust_domain` and `cluster_id` come from that
file, `audience` "peers", `expected_kind` Service, `require_production` false (the file is development-only),
`is_revoked` false, and `presented_spki_sha256` the SHA-256 of the SPKI of the side's own service certificate
(`peer_binding::leaf_spki_sha256`), so a decision for another key is refused. The decision's role (key 31) must be the
side's own (`Lb` 2, `Storage` 3). Any refusal stops the service (a configuration refusal, exit 78): it starts nothing,
sends no HELLO and never reports READY. The check is a refusal-only precheck, never an authority: it reads the system
clock for expiry and no revocation feed, and nothing is cached as valid. The peer's checks at HELLO (below) stay the
gate.

Each side's own proof (the lb's HELLO_FINISH, storage's HELLO_ACK) is made with its file-backed service key through
`keystore::Pkcs8KeyStore` (a one-key `ServiceKeyStore` over the PKCS#8 document, `Pkcs8KeyStore::from_pem` for the PEM
file; it answers only for its own name, never generates, zeroizes on drop). At load each side also refuses unless that
key's `public_key_spki()` equals `peer_binding::leaf_spki` of its own leaf certificate (A4), so its proofs and its
decision bind the same key.

**Symmetric bed checks (0.23).** Each side checks its peer the same way: the lb checks storage at HELLO_ACK, storage
checks the lb at HELLO and HELLO_FINISH. First failure wins; every failure ends the session with no `Ready` and no
capability key (SEAM-08 `SESSION_ERROR`, then close):

1. the peer's HELLO `service_cert_chain` (DER, leaf first) verifies to the side's own `identity.files.trust_bundle`
   (`cert::verify_chain_to_bundle`: ECDSA P-256/P-384 only; the acceptor's leaf with serverAuth, the initiator's with
   clientAuth): `ID_CERT_CHAIN_INVALID` (§3.15 checks 1-2, with the bed clock below);
2. the peer's `admission_result` passes `verify_decision` with the side's signers file's `member_keys()`, trust domain
   and cluster, audience "peers", `expected_kind` Service, `require_production` false, `is_revoked` always false (a bed
   has no revocation feed), and `presented_spki_sha256` = `leaf_spki_sha256(peer leaf)`, so a decision bound to
   another key is refused (§3.15 check 5): the `DecisionError::code()`;
3. the decision's role (key 31) equals the HELLO `role`, and is the role this side accepts (storage accepts only `Lb`;
   the lb only `Storage`): `ID_ROLE_MISMATCH` (§3.15 check 4), so a valid decision for one role never admits a peer
   claiming another;
4. the HELLO `admission_ref` names that decision: `admission_id`, `generation` and `service.node_id` equal the payload's
   `admission_id`, `generation` and `node_id`: `ID_ADMISSION_MISSING` (§3.15 check 5);
5. the peer's proof passes `peer_binding::verify_proof` over `leaf_spki(peer leaf)` with the **peer's** side (`Acceptor`
   for storage's HELLO_ACK proof, `Initiator` for the lb's HELLO_FINISH proof), the peer's HELLO
   `trust_bundle_generation`, and `transcript_v1` fields whose peer endpoint (`node_id`, `role`) comes from the verified
   decision, never from the unverified HELLO (only the instance generation is the HELLO's), and whose
   `transport_binding` is computed from the peer's `SO_PEERCRED` and the exact socket path: `ID_KEY_POSSESSION_FAILED`
   (§3.15 check 8).

Each side's own A4 load check (above) is the sixth symmetric rule. Until a `TrustBundle` exists, both sides of a bed
session send `trust_bundle_generation` 1 and sign `transcript_v1` with `signer_trust_bundle_generation` 1. Checks 6
(device lineage) and 7 (production mode) are not run in a bed: there is no device decision or feed, and every bed
decision is `development` (INV-ID-56).

**Bed-only exception, the system clock (0.23: both directions).** When the lb verifies storage's decision and chain at
HELLO_ACK, when storage verifies the lb's decision and chain at HELLO, and in each side's own load-time precheck
(refusal-only), a `bed-file-identity` build may read the system clock in place of SEAM-06 `TrustedTime`, which the bed
does not yet provide. At HELLO this is not refusal-only (a fast clock can accept an expired decision or certificate),
so it is confined to that build, each side logs the clock source with the verdict, and a production build uses
`TrustedTime` (§3.15 check 2) with no fallback.

A bed writes both files with the test tool `nv-stx-identity` example `bed-admission-fixtures` (feature `bed-files`; an
`example` artifact, never packaged). It plays one fixture verifier member, takes the issue time as an argument
(`--now-ms`; it reads no clock), writes files 0600 without overwriting, and verifies every decision it writes with
`verify_decision` against the signers file it writes. `--node <lb|storage>=<nd_…>` sets that role's decision `node_id`
to the bed's seeded node, which storage matches against the bed's `assignments[]` and `holders[]`. A role without it
gets a random node, and a value that is not a SEAM-02 `NodeId` is a usage error, never a random node.

`decision::signers` and `keystore::Pkcs8KeyStore` exist only with nv-stx-identity's feature `bed-files`, whose only
enablers are nv-stx-lb's and nv-stx-storage's `bed-file-identity` builds (and tests); a production build contains no
unsigned-trust-root decoder (INV-ID-56). A production trust root comes only through authenticated enrollment as a signed
`TrustBundle` (§3.4, which pins identity trust roots through authenticated enrollment). CT-ID-66. The chain check is
`cert::verify_chain_to_bundle` (default features; CT-ID-67, INV-ID-57). The tests' scratch PKI, `cert::bed_pki`, is
behind the separate feature `bed-test-pki` (implies `bed-files`), enabled only from `[dev-dependencies]`: no bed or
product binary issues certificates.

### 3.16 Revocation feed, expiry and refresh

[ARCH] Revocation is distinct from disable: it fences the compromised identity promptly and prevents new grants
(ADMIN §5 L172). Known revocation stops new grants immediately and takes effect independently of the next
hardware poll (MVP §3 L278; CONF §5.7 L275). Refresh is staggered and authenticated references are cached
locally; no Internet request or hardware attestation per S3 operation (MVP §3 L278). Refresh intervals, maximum
evidence/collateral age and lease/failure deadlines are defined during M0 qualification (MVP §3 L278).

`RevocationFeed` (COSE_Sign1 by a `feed_signers` key; (0.30 r11) content type `application/nvstx-revocation-feed+cbor;v=1`, distinct from the decision content type because one member key signs both, §3.4 key 8; `schemas/records/id/revocation-feed.v1.cddl`) [PROPOSED]:

| Key | Field | Type | Notes |
|---|---|---|---|
| 1 | `version` | uint | 1 |
| 2 | `cluster_id`, 3 `trust_domain` | | |
| 4 | `generation` | uint | `RevocationFeedGeneration` after applying this message |
| 5 | `base_generation` | uint | the generation this delta extends; snapshots use 0 |
| 6 | `issued_at_ms` | uint | |
| 7 | `entries` | [* entry] | `{ id: RevocationId, subject, reason: uint, effective_generation: uint, effective_from_ms: uint, issued_by }`; `effective_from_ms` (0.8) is rule 7 below |
| 8 | `trust_bundle_generation` | uint | announces the current bundle so consumers fetch it |
| 9 | `heartbeat` | bool | true when `entries` is empty |

`subject` is one of: `Node { node_id, below_key_epoch? }`, `DeviceDecision { admission_id, below_generation }`,
`Service { node_id, role, qualifier?, below_generation }`, `Certificate { serial }`, `ReferenceSet { id,
below_generation }`, `Release { digest }`, `VerifierMember { id }`, `ConsoleBinding { node_id,
below_binding_generation }` (mirrored from CON for verifier consumers).

(0.32) [PROPOSED] **The `ConsoleBinding` subject** (SEAM-13's half of SEAM-23 OD-CON-29, co-decided with
nv-stx3, 5 November 2026; it answers the question the OD-CON-29 row leaves to this seam). The subject carries no
`console_id`. An entry's `below_binding_generation` covers every binding of `node_id` below it, whichever console
issued it. That is correct only as far as no two consoles hold one generation for one card and the generations the
card holds strictly increase. Three card-side rules make that so once SEAM-23 OD-CON-29 (in flight, lane nv-stx3)
closes on the binding-floor form.
- In that form the card reserves every new binding's generation itself: its `MK`-signed create request carries its
  console-binding floor (`binding_floor`, §3.6), the generation is that floor + 1, and the console accepts exactly
  that generation or refuses.
- That extends OD-CON-29's recorded default (a), under which the card checks only that a transfer increases the
  generation, to `console_pairing`, the case the OD-CON-29 row leaves to SEAM-13.

Until then the subject's cross-console coverage is OD-CON-29's open question, not a property in force.

The console-binding floor these rules read is the highest `binding_generation` over every `0x8021` record the card
holds (`FloorStore::load`; floors are kept across unregister).
- Pending reservations count, and so do expired, removed and abandoned ones. Once OD-CON-29 closes, this replaces
  SEAM-23 0.5 §3.5.1's "a pending record sets no SEAM-13 floor".
- Only a reservation (rule 1) raises the floor. Activation, renewal and re-authorization keep the generation.
- The card keeps a pending record that expired or was removed, with its generation, and never deletes it.
- SEAM-19 keeps every `0x8021` today. Under §3.20 a binding is a security record that compaction never drops, and no
  compaction runs before t3c-2. The t3c-2 plan for SEAM-19 0.44 keeps `0x8021` outside its fold list (§8.10.2 step
  (1); E2 never-drop).
- (0.32) [PROPOSED] A later SEAM-19 version may fold such records only as an owner rule of SEAM-23, with SEAM-13's
  consent, and never to absence (§13 item 5). SEAM-13 consents only to a fold that meets both of these conditions:
  - its check proves, on the full journal and on the folded one, equal values of: the maximum `binding_generation`;
    each (`id`, `subject`)'s signed bound and clamp (rule 3); and each binding's latest state and
    `revoked_credential_floor`;
  - it never drops the frame that carries the clamp map. Rule 3's "never lowered" and "what enforcement reads"
    depend on that frame.

1. **The card reserves a new binding's generation.** Rule 1 applies to a create whose claim makes a new binding
   (`console_pairing` or `transfer`: a `0x8021` that will go pending → active). A re-authorization makes no
   reservation; it falls under rule 2.
   - **The reservation.** At create, the card fixes g = `binding_floor` + 1, where `binding_floor` is the floor read
     before this request's own reservation, and stores both values with the pending record.
     - The reservation is in the pending `0x8021` batch that SEAM-23 0.5 §3.4.1 journals before the create request
       leaves the card. It is therefore durable before any console sees g.
     - Every send of that request carries the stored values, never a re-read floor. That covers a retry with the same
       `request_id` and a resume after a restart. Once the reservation is journalled the floor is g, so a re-read
       would propose g + 1.
   - **At `binding_floor` = `u64::MAX`** the card makes no reservation and sends no create, before any journal write.
     The local route's answer is SEAM-23's and SEAM-17's under OD-CON-29 (agreed with nv-stx3: SEAM-02's
     `DM_GENERATION_OVERFLOW`).
   - **After a restart**, while the in-memory revoked set is missing (before the first verified snapshot, §3.3 item
     8), the card makes no reservation: the create is refused with `ID_REVOCATION_FEED_STALE`. The exception is a card
     with no feed at all (rule 2's fourth state). The reason is rule 3: clamps that were not yet durable are lost on
     a restart, and a reservation made before the snapshot re-applies them would raise the floor under them.
   - **At redeem** the card accepts only exactly g, and only while g is still its floor (no later reservation
     exists). These are refused alone, with SEAM-23's `CON_OWNER_CONFLICT` (the code is OD-CON-29's):
     - a create response or redeem that carries another generation;
     - a redeem of a pending record that a later create superseded (a second registration while one is pending).

     Refused alone means nothing is journalled, the received credential is dropped, and a superseded record keeps
     counting in the floor. Without the superseded-record check, an older pending g1 activated after a newer
     reservation g2 would sit below g2, and a revocation of g2 would cover it.
   - **Crash window.** The reservation is durable before the create is sent, so no console holds a g that the card's
     floor does not count. After a crash the card either resumes the same request with the stored g or ends it
     (the pending record is set to `removed`, SEAM-23 0.5 §3.5.2, and under this rule keeps g; a 0.5 pending record
     carries no `binding_generation`, so the key that holds g is OD-CON-29's). Its next create proposes g + 1. The
     console-side supersede of an unredeemed reservation for the same node and `MK` is OD-CON-29's (SEAM-23); these
     rules do not depend on it.
2. **A covered binding is not re-authorized.** A re-authorization (SEAM-23 0.5 §3.6.3: the same console, the same
   `binding_generation`, `credential_generation` + 1; also the recovery `MK` rotation's path, §3.6.4) keeps its
   `binding_generation`, so rule 1 does not apply to it. Instead, the card refuses it at redeem with
   `ID_FLOOR_ROLLBACK`, refused alone, when a `ConsoleBinding` entry for this node whose bound, as clamped by rule 3,
   is above that generation is in the in-memory revoked set (§3.3 item 8), an entry refused durably at the floors
   included. Only this rule and rule 3 read the entry's bound on the card (verifier consumers read it too, unclamped);
   it is never part of the console-binding floor. The check runs in nv-stx-agent, the process whose feed applier
   holds the set, on the redeem's success body before the journal batch. The feed's state at that read:
   - the set is present: it is checked;
   - the set is missing (after a restart, before the first verified snapshot, §3.3 item 8): refused with
     `ID_REVOCATION_FEED_STALE`, never read as empty;
   - the set is present but older than `identity.feed.max_staleness_s`: refused with `ID_REVOCATION_FEED_STALE`
     (rule 3: a re-authorization is a grant that needs current revocation knowledge);
   - the card has no feed at all (no installed trust bundle and no `revocation_feed_generation` floor: a card never
     admitted, as on DEV-0 where console enrollment precedes admission): no entry can have reached it, so there is
     nothing to cover and the re-authorization proceeds.

   Only a new binding, reserved by the card under rule 1, restores management of a covered node (rule 3 keeps the
   entry from covering it). A revocation outside the feed (the local revoke route, or `con.binding.console_revoked`)
   stays re-authorizable, as SEAM-23 0.5's §3.4.3 table and §3.5.2 diagram (both pointing to §3.6.3) say.
3. **A `ConsoleBinding` entry's bound is clamped at each apply that sets it.** When the card first applies an entry (in memory, on receipt,
   §3.3 item 8), it fixes the bound it enforces at min(`below_binding_generation`, floor + 1), using the floor at that
   apply. The floor is read through the journal's single writer, after any reservation already being written commits,
   so a clamp never misses a reservation in flight.
   - A legitimate entry names a generation reserved on this card, which is at most the floor, so the clamp leaves it
     unchanged. A hostile or erroneous higher bound covers no generation the card has not yet reserved.
   - **When the clamp becomes durable.** The clamped value is fixed at first apply and is durable no later than the
     next reservation's batch:
     - no reservation commits while an applied entry's clamp is not durable;
     - the pending clamps go in the reservation's own batch;
     - a reservation refused at the floors leaves the floor unmoved.

     Only a reservation raises the floor, so the floor cannot move between the apply and the durable write. The
     clamps never go in the feed advance's batch, which can take the `Teardown` branch (§3.3 item 8).
   - **What is stored.** For each entry, keyed by (`id`, `subject`) as the revoked set is (§3.3 item 8), the card
     stores two values: the bound as signed at the apply that set the clamp, and the clamp.
   - **Never re-clamped.** A re-delivered or snapshot copy whose signed bound is at or below the stored signed bound
     uses the stored clamp, at whatever floor it arrives. So a restart that re-delivers an entry does not re-clamp it
     at the higher floor.
   - **A raised bound is a new apply.** A copy under the same (`id`, `subject`) with a strictly higher signed bound
     (the feed revoking a newer generation under an existing entry) is applied like a first apply:
     - the clamp becomes max(stored clamp, min(new bound, floor + 1)) at that apply's floor;
     - it is stored with the new signed bound;
     - it becomes durable the same way.

     Ignoring the raise would leave a feed-revoked binding re-authorizable, which fails open. A hostile raise covers
     only generations at or below the current floor, which is no more than a hostile new `id` can do (the first
     residual below). This depends on the feed: a later console revocation must reach the card as a new `id` or as a
     strictly higher signed bound. If it were folded into an existing `id` whose signed bound is already higher, the
     signed state would not change and the card would keep the old clamp. §13 item 5 asks OD-CON-29's mirror for that
     rule.
   - **Never lowered.** A stored clamp never decreases, and the stricter-of-two merge (§3.3 item 8) is one of these
     applies. A snapshot that omits an entry leaves its stored clamp in place, which fails closed.
   - **What enforcement reads.** The durable feed state keeps the entry as signed. Enforcement and rule 2 read
     min(entry bound, stored clamp), both after a committed advance and after a restart. For a stored clamp whose
     entry the current set no longer holds, they read the stored clamp alone.
   - **Where it is recorded.** OD-CON-29's choice, agreed with nv-stx3, is that each reservation's pending `0x8021`
     carries the cumulative map from (`id`, `subject`) to (signed bound, clamp). SEAM-23 names the encoding and the
     map's cap, with a refusal when the map would overflow it. SEAM-13 states the rule, not the encoding.

What the three rules give:
- no two consoles hold one generation for this card;
- a binding the card accepts under rule 1 is above every binding it holds or held;
- a binding that a held `ConsoleBinding` entry covers is not re-authorized at redeem;
- an entry covers no binding the card reserves after the entry's latest apply (its first apply, or a raise of its
  signed bound).

What they do not give:
- That an entry never covers a generation that is pending or active when the entry is first applied. Such an entry,
  with a bound above that generation, still covers it, even when a console other than its own issued the entry. This
  fails closed: the generation is not re-authorized and verifier consumers deny it. A new reservation, which the
  entry's clamp leaves uncovered, recovers the card.
- That verifier consumers see the clamp. The verifier mirror keeps the entry as signed, so they can deny a binding the
  card accepts under a hostile bound. This fails closed (availability only).
- A bounded journal. The card keeps one `0x8021` per create until a SEAM-19 version folds expired reservations into
  the maximum. The stored clamps also grow, by one per `ConsoleBinding` entry this node has applied, up to SEAM-23's
  cap. At the cap, reservations are refused, so enough mirrored entries for one node block it from re-pairing until
  SEAM-23's relief. This fails closed (availability only).
- That the card refuses to activate a reservation a later raised clamp covers. Rule 1 checks only the exact
  generation at redeem. Such a binding is still refused re-authorization, and verifier consumers deny it, so this
  fails closed.
- That a covered binding gets no new credential at all. Channel renewal (`con.credential.renew`, SEAM-23 0.5 §3.6.1)
  and continuity rotation (`con.key.rotate`, §3.6.4) issue a new credential under the same `binding_generation`
  without a redeem, and neither reads the feed today.

One OD-CON-29 point stays with its co-decider (§13 item 5): whether the card's renewal and rotation paths read the
feed. The tests are OD-CON-29's (CT-CON-56, in SEAM-23, lane nv-stx3). SEAM-13
adds no CT and no error code.

Consumer rules [PROPOSED]:

1. Apply deltas only in order (`base_generation == current`); a gap triggers a snapshot fetch. Never accept a
   generation lower than the stored floor. (0.30) `current` is the generation the consumer last applied in memory;
   the agent's durable key-8 floor may lag it, and after a restart the agent has none until its first snapshot, a
   quorum read over the voters of the newest bundle obtained (§3.3 item 8); an answer before the quorum sets no
   `current`.
   A snapshot below `current` is refused like one below the stored floor.
2. On applying an entry, call `PeerVerifier::on_revocation`; live sessions with that subject receive `GOAWAY`
   (SEAM-08) and are closed after the drain budget; RDMA leases follow SEAM-09 drain/fence.
3. A consumer whose feed is older than `identity.feed.max_staleness_s` (default 120 s; (0.30 r10) the age is trusted time
   minus the `issued_at_ms` of the last message applied, never the time it arrived, read on SEAM-06 `QualifiedNow.upper`;
   a message whose `issued_at_ms` is later than `QualifiedNow.upper` + `identity.max_clock_skew_s` is refused and not
   applied, so a future-dated message cannot keep the feed fresh) refuses **new** grants that require
   current revocation knowledge (new KMS leases, new service admissions, new peer sessions to roles marked
   `fresh_revocation_required`); existing sessions and leases continue only to their own expiry, never extended
   [ARCH] (MVP §3 L278).
4. Service decisions and certificates are renewed from 50 % of their lifetime with ±10 % jitter; device decisions
   likewise; a failed renewal retries with exponential backoff (1 s doubling to 60 s, full jitter) until expiry.
5. At service-decision expiry the agent marks the role not ready (HAProxy readiness fails closed [ARCH] (MVP §12
   L858)), peers drain and fence, outstanding RDMA is drained/fenced [ARCH] (MVP §3 L278), and the role
   requests fresh admission when the verifier returns. No replica, membership or quorum change is made because
   admission lapsed [ARCH] (MVP §3 L278; CONF §5.7 L276). An isolated member that loses required authority fails
   closed while HAProxy/VIP reachability of other members continues [ARCH] (MVP §12 L846). Required security expiry
   is enforced even when refresh cannot reach its dependency [ARCH] (MVP §3 L189).
6. Revocation is not disable: the revoked identity's desired state and revocation reason are kept for diagnosis,
   and replaying an old enable/admission request cannot restart it; only an explicit new generation by a higher
   authority re-admits [ARCH] (ADMIN §5 L172). While a configuration rollout has differing effective and desired
   generations, security revocation still fences immediately [ARCH] (PCFG L95).
7. (0.8) Each entry's `effective_from_ms` is the instant from which the subject is no longer trusted. The issuer sets
   it to the message's `issued_at_ms`, except for a revocation for a suspected key compromise. That one carries the
   suspected compromise time, or, when the time is unknown, the `notBefore` of the earliest credential the subject
   covers (0 when the issuer cannot bound it). `effective_from_ms` is never later than `issued_at_ms`. A consumer
   that receives an entry saying otherwise still applies the revocation (it fails closed and never drops the
   entry), treats its `effective_from_ms` as `issued_at_ms` (the earlier, more conservative time) and reports the
   feed as malformed. Live consumers still apply every entry on receipt (rule 2). The field only
   dates the loss of trust for judging signatures made before the entry was published (§3.19.2 check (iv)), so a
   backdated compromise revocation makes the earlier signatures of that key fail. That is the intended conservative
   outcome, and a reader reports it as a revocation, never as tampering [PROPOSED].

### 3.17 `nv-stx-verifier` service

[ARCH] Verifier/policy workers run in a bounded trusted shared management pool, separate from requesters and
key-custody credentials; they may colocate with KMS; device admission, TLS/service identity and signed control
policy work without the data KMS; identities bootstrap through the restricted host-maintenance path and platform
trust stores without CP-018/019/021/022/023 for that initial session; already trusted peers plus an independently
authorized security-administrator bootstrap admit KMS/verifier members; a requester cannot approve itself (MVP §3
L274). Installing a verifier on a host cannot authorize that host to approve itself (ADMIN §1.1 L46). A
maintenance session may stage and start signed approved bootstrap/verifier/metadata providers (ADMIN §1.1 L46).
Verifier bootstrap/HA and offline collateral limits are to be pinned (MVP §23 L1682).

**Internal structure** [PROPOSED]:

| Component | Process / uid | Holds | Does |
|---|---|---|---|
| `verifier-worker` | separate process, unprivileged uid, seccomp/no network except to signer and collateral mirror | collateral cache, reference sets (read-only) | parse untrusted evidence and CSRs; run `AttestationProvider` and `AdmissionPolicy`; produce `Verdict` |
| `admission-signer` | separate process, signer uid; keys in its `ServiceKeyStore` | decision-signing key, `svc`/`meta`/`kms` issuing CA keys, feed-signing key ((0.30 r11) the decision-signing and feed-signing key are one key, the member's `cert` key in the trust bundle, with capabilities `admission-sign` and `feed-sign`; the content types keep the objects apart, §3.4 key 8) | re-check verdict against journal (revocation, floors, self-approval), sign decisions, issue certificates, append feed |
| `journal` | inside signer | replicated verifier state | policies, reference sets, decisions issued, revocations, floors, member set |
| `api` | inside signer, `svc-mtls-v1` listener (NET) | none | verifier RPC for agents and consumers |

The worker never holds a signing key, so a parser compromise cannot mint decisions. [PROPOSED]

**Self-approval rule** [ARCH] (MVP §3 L169, L274; ADMIN §1.1 L46; NVI §2 L91). The signer refuses any decision
whose subject node is the node hosting the signing member (`ID_SELF_APPROVAL_FORBIDDEN`), any decision requested by
the subject's own verifier role, and any acceptance verdict arriving from outside its own worker. A production
deployment therefore needs at least two verifier members on different cards, so each member's card is admitted
and refreshed by another member [PROPOSED] (OD-ID-03).

[PROPOSED] The same rule covers the verifier's own identities: the device decision for a member's card and the `svc`
leaf `verifier` for its RPC listener are issued by a **different** member. The first member has neither until the
security administrator's bootstrap artefacts (step 8 below, TTL `identity.bootstrap_admission_ttl_s`, default 24 h): a
root-signed device decision and a listener leaf from an offline `svc-issuing-bootstrap` CA that the security
administrator holds and that the trust bundle lists in the `svc` plane only until the second member is admitted,
then under `retired`. It serves only with those and must obtain a member-issued decision and leaf from the second
member before they expire. A member's
own signer never issues its own listener leaf (INV-ID-41). A single-card `dev-*` domain may run one verifier
process for functional tests only (for example self-approval refusal, CT-ID-06); it issues no device decision for
its own card and nothing in `prod`. Its development root issues `mode = development` leaves directly (OD-ID-17).
[PROPOSED] (#1606, operator ruling q74 (c), 9 November 2026: the development root's private key stays on its card)
The host development verifier, `nv-stx-verifier serve`, which loads a development root from `--dir` and issues
leaves from it, compiles only with the cargo feature `dev-host-verifier`. That feature is in neither `default` nor
`generic`, no other feature or dependency edge enables it, and it is in `nv-stx-build`'s `forbidden_feature` list, so
`xtask dist` refuses it in every artifact (SEAM-01 INV-WS-15). Without it, `serve` exits 78 with
`ID_DEVELOPMENT_MODE_FORBIDDEN` and one stderr line before reading any argument. The keyless `worker` is in every
build, and the agent's own on-card development root is unaffected.

**Authentication of verifier callers.** [PROPOSED] Before device admission a card has no `svc` leaf, so
`OpenChallenge` and `SubmitEvidence` are accepted only over TLS with a client certificate self-signed by the card's
`MK` whose fingerprint equals the administrator-approved `node.mk_fingerprint` association, and with the card's
management credential where one exists [ARCH basis] (MVP §3 L274: validate against enrolled inventory and
authenticated management channels). That MK-authenticated session can open challenges and submit evidence for its
own `NodeId` only; every other method requires a `svc` identity (INV-ID-44). The agent learns the verifier members
from the trust bundle (§3.4). In a `dev-*` domain (#1385) the development verifier's `verifier.api` accepts two callers:
an associated `MK` certificate alone, or an `agent` leaf without qualifier from the development root of its domain for
a node in the `MK` associations. An `MK` session may make only `OpenChallenge` and `SubmitEvidence`, an `agent` session
only `RequestServiceAdmission` (frames 0x05/0x06), and any other pairing is refused with `ID_ROLE_MISMATCH`. The
development root issues the card's `agent` leaf at mode entry (`DevRoot::issue_agent_identity`: a fresh P-256 key and
its proof of possession). The agent holds it in memory only, beside the root, and drops it with the root at disable or
a root fault.

**Verifier RPC** (`schemas/rpc/id/v1/verifier.proto`, ALPN `nvid/1`; codec `nv-stx-identity::verifier_rpc`, §3.2)
[PROPOSED]:

| Method | Caller | Request | Response | Notes |
|---|---|---|---|---|
| `OpenChallenge` | agent (`MK`-authenticated before admission, INV-ID-44) | `{ node_id, purpose, formats_supported }` | `Challenge` | rate-limited per node (default 6/min) |
| `SubmitEvidence` | agent (`MK`-authenticated before admission, INV-ID-44) | `EvidenceBundle` | `DeviceAdmissionDecision` (admit or deny) | idempotent per `challenge_id` |
| `RequestServiceAdmission` | agent | `{ csr, role, qualifier, observations, device_decision_ref, config_generation }` | `ServiceAdmissionDecision` + chain | idempotent per CSR digest. Development domain as built (#1385, frames 0x05/0x06): the request is `{ service_key, pop, role, qualifier, device_decision, config_generation }`, with no CSR parsed. The caller is an `agent` leaf session only, and the node is the session's. The verifier needs a current device decision this member signed for that node and an empty qualifier, and the role must be one of `DEV_SERVICE_ROLES` (`lb`, `storage`, `metadata-tikv`, `metadata-pd`, `kms`; never `agent` or `verifier`), else `ID_ROLE_MISMATCH`. The keyless worker checks the role and the key's ECDSA proof over `svc_pop_message` (`"nv-stx/svc-admission-pop/v1"`, domain, node, device `AdmissionId`, `config_generation`, role), and the signer re-checks the role. The development root re-checks the proof in `DevRoot::issue_admitted` and issues the leaf (INV-ID-41; `ID_KEY_POSSESSION_FAILED` on a bad proof). The decision is signed only through `AdmissionSigner::sign_service`, under the self-approval guard (the own node is `ID_SELF_APPROVAL_FORBIDDEN`) |
| `Renew` | agent | same as above with `previous: AdmissionRef` | as above | new key required |
| `WatchRevocations` | every consumer | `{ from_generation }` | stream of `RevocationFeed` deltas and heartbeats (default every 15 s) | server push |
| `GetRevocationSnapshot` | every consumer | `{}` | full feed snapshot | |
| `GetTrustBundle` | every consumer | `{ min_generation }` | `TrustBundle` | |
| `GetStatus` | nv-stx-kms, management host | `{ AdmissionRef }` | current state | optional online confirmation; never required per operation |
| `ReportPeerEvidence` | nv-stx-kms | KMS member evidence and bootstrap checks | decision | diagram edge K → V (MVP §3 L144) |

Admission policy and reference-set routes for administrators are management routes (SEAM-17), forwarded to the
verifier signer with the authenticated security-administrator principal; the signer records `approved_by`.

**Verifier state and HA** [PROPOSED; OD-ID-03]: verifier members keep their own replicated journal (three members
for HA, one allowed in development) independent of TiKV/PD and nv-stx-kms. Rationale: TiKV/PD members need
`meta` certificates renewed by the verifier, so a verifier that stored its state in TiKV would deadlock when the
metadata quorum is down; the KMS boundary must stay separate from admission [ARCH] (MVP §3 L169; §10 L663). The
consensus implementation is shared with the one SEAM-22 selects for the KMS state store only if it runs without
TiKV/PD and without nv-stx-kms being available, supports a three-member quorum with crash-safe append, and keeps
verifier and KMS state in separate stores with separate keys; otherwise the verifier uses its own implementation
(OD-ID-03).

**Cluster bootstrap ceremony** [PROPOSED, implementing the ARCH rules above]:

```mermaid
sequenceDiagram
  autonumber
  participant SA as Security administrator (offline workstation, bootstrap-verification nv-stxctl artifact, never its card build)
  participant V1 as First verifier card (core enabled, restricted maintenance session)
  participant BMC as V1 BMC
  SA->>SA: create cluster identity root (P-384) and ClusterId, write bootstrap policy and reference set
  SA->>V1: stage signed nv-stx-verifier package through the maintenance session (ADMIN §1.1 L46)
  V1->>V1: generate member keys (the member key that signs decisions and the feed, svc/meta/kms issuing) and CSRs
  SA->>V1: bootstrap challenge (32-byte nonce)
  V1->>BMC: collect SPDM evidence for the nonce
  V1-->>SA: evidence bundle + member CSRs (over the authenticated maintenance channel)
  SA->>SA: verify evidence off-card with the same AttestationProvider code (feature "verifier", workstation artifact only, §3.2)
  SA->>SA: sign member certificates, trust bundle gen 1, V1's bootstrap device admission (root-signed, short TTL)<br/>and V1's listener leaf from the offline svc-issuing-bootstrap CA
  SA-->>V1: signed artefacts, V1 starts issuing for other nodes, never for itself
  Note over SA,V1: V2 is admitted by V1 plus security-administrator approval, afterwards V1 and V2 refresh each other's devices
```

[ARCH] Already trusted peers plus an independently authorized security-administrator bootstrap admit KMS/verifier
members, and a requester cannot approve itself (MVP §3 L274); the root signature in step 8 is that independent
authorization. The companion plan states the same principle for the confidential phase: cross-checking two new
services does not establish their initial trust (CONF §5.7 L278); applying it unchanged to the baseline is
[PROPOSED]. Bootstrap trust in this baseline terminates in the security administrator, whom the baseline trusts
[ARCH] (MVP §3 L260). Customer-controlled bootstrap belongs to the confidential phase [ARCH] (CONF §5.4 L227).

### 3.18 `EndpointIdentity`: namespace endpoint TLS identities

[ARCH] `EndpointIdentity` baseline: namespace TLS identity, key use and service-peer authentication under baseline
administration; next phase: owner-approved protected endpoint identities with shared S3 parsing (MVP §4 L328;
CONF §1.3 L69). nv-stx-lb binds certificates/private keys, session tickets, request authority, cache entries and
active buffers to the endpoint/namespace policy; a certificate may cover several approved aliases without being
authorization to another namespace; SNI and HTTP authority are validated including multiplexed requests; no
connection-local mutable default namespace; no cross-namespace resumption/coalescing; remote certificate rotation
and measured hardware offload without per-namespace daemons (MVP §12 L866). TLS certificates cover the actual
endpoint; dotted bucket names use path style where wildcards are insufficient (MVP §6 L448). Tickets may be
instance-local; any coordinated resumption key stays within one namespace (MVP §12 L854). Shared listeners carry
explicit namespace identity and customer TLS keys are never interchangeable (MVP §3 L155).

```rust
// crates/nv-stx-identity/src/endpoint.rs   (feature "endpoint"; linked only by nv-stx-lb and tests)
pub struct EndpointIdentityRef { pub endpoint: EndpointId, pub cert_generation: u64 } // used by SEAM-07 records
pub struct EndpointCertificate {
    pub endpoint: EndpointId,                 // SEAM-02
    pub endpoint_generation: EndpointGeneration,
    pub tenant: TenantId, pub namespace: NamespaceId,
    pub cert_generation: u64,                 // strictly increasing per endpoint
    pub names: Vec<DnsName>,                  // SANs actually covered; validated against the NET alias registry
    pub chain: Vec<CertificateDer<'static>>,
    pub key: EndpointKeyRef,                  // handle into the lb key store; never the key bytes in records
    pub not_before_ms: u64, pub not_after_ms: u64,
    pub state: CertState,                     // Staged | Active | Retiring{until_ms} | Retired
}
pub enum EndpointKeyRef {
    MemberGenerated { member: ServiceInstanceRef, key_id: KeyId }, // CSR flow; key never leaves the member (default, OD-ID-06)
    ImportedSecret { secret_ref: SecretRef },  // namespace-protected secret reference delivered to admitted lb members
}
pub struct NamespaceTlsBinding {              // per accepted connection; immutable
    pub endpoint: EndpointId, pub endpoint_generation: EndpointGeneration,
    pub namespace: NamespaceId, pub sni: DnsName, pub cert_generation: u64,
    pub resumed: bool,
}
pub trait EndpointIdentity: Send + Sync {
    /// Called from rustls::server::Acceptor with the ClientHello; selects one namespace's ServerConfig.
    /// Missing SNI, unknown alias or a name not covered by an active certificate ⇒ SEAM-12 NET_TLS_SNI_UNKNOWN;
    /// endpoint Pending/Retired on this member ⇒ SEAM-12 NET_ENDPOINT_NOT_ACTIVE (rule 4).
    fn select(&self, hello: &ClientHelloView<'_>, listener: ListenerId) -> Result<Arc<NamespaceTlsServer>, IdError>;
    /// Per HTTP request (each HTTP/2 stream too): authority must resolve to the same endpoint/namespace.
    fn check_authority(&self, conn: &NamespaceTlsBinding, authority: &str) -> Result<(), IdError>;
    // Service-peer side of EndpointIdentity (MVP §4 L328): built from §3.13 profiles.
    fn peer_server_config(&self, profile: TlsProfileId) -> Result<Arc<rustls::ServerConfig>, IdError>;
    fn peer_client_config(&self, profile: TlsProfileId, expect: &PeerExpectation) -> Result<Arc<rustls::ClientConfig>, IdError>;
}
pub struct NamespaceTlsServer {
    pub namespace: NamespaceId,
    pub config: Arc<rustls::ServerConfig>,    // one per (namespace, cert_generation); its own ticketer
    pub binding_template: NamespaceTlsBinding,
}
```

Rules [PROPOSED unless cited]:

1. One `rustls::ServerConfig` per namespace endpoint certificate generation, chosen after reading the ClientHello
   with `rustls::server::Acceptor`; each config owns a namespace-private ticketer, so a ticket issued for one
   namespace cannot resume in another (cross-namespace resumption disabled [ARCH] (MVP §12 L866)).
2. Ticket keys are instance-local [ARCH] (MVP §12 L854); they rotate every 1 h and tickets are accepted for at most
   4 h (`identity.endpoint.ticket_key_rotation_s`, `identity.endpoint.ticket_lifetime_s`, §3.25) [PROPOSED]; the
   decrypted ticket state must name the same `endpoint` and `namespace` as the newly selected config, otherwise a
   full handshake is forced.
3. `max_early_data_size = 0` on every endpoint config [ARCH] (MVP §12 L868).
4. SNI is required (SEAM-07 OD-S3-17). This seam registers no endpoint error codes of its own [PROPOSED]: HTTP
   authority or SNI resolving to another endpoint than the connection's binding is SEAM-12 `NET_MISDIRECTED`
   (SEAM-07 S3 `421`); missing or unknown SNI, or a name no active certificate covers, is SEAM-12
   `NET_TLS_SNI_UNKNOWN` (TLS alert `unrecognized_name`); an endpoint `Pending`/`Retired` on this member is
   `NET_ENDPOINT_NOT_ACTIVE` (SEAM-07 `421`). The former `ID_ENDPOINT_AUTHORITY_MISMATCH` and `ID_ENDPOINT_UNKNOWN`
   are retired before first use (§6.1).
5. Rotation: `Staged → Active` (new handshakes) while the previous generation moves to `Retiring` until its
   connections close or `identity.endpoint.retiring_max_s` (default 15 min) elapses; no restart and no per-namespace
   daemon [ARCH] (MVP §12 L866). Management route `N/endpoints` certificate resources (ADMIN §9.2 L282) drive it.
6. Private keys of endpoint certificates are held only by admitted nv-stx-lb members serving that endpoint, bound to
   the endpoint/namespace policy [ARCH] (MVP §12 L866); never by HAProxy [ARCH] (MVP §12 L870) or client GPU workloads
   [ARCH] (MVP §19 L1394); never by plugin workers, telemetry or backup [PROPOSED] (supporting context for plugin
   workers: no broad tenant secrets passed to plugin code, MKT §14 L673).
7. [PROPOSED] Hardware TLS offload (kTLS or NIC) receives only the session keys of one connection. [ARCH] Offload
   is measured and supported without per-namespace daemons (MVP §12 L866), and kTLS/NIC offload compatibility with
   registered buffers is qualified (MVP §12 L956); qualification in M0/M1.
8. Endpoint certificates are customer/enterprise PKI, not the cluster identity root; S3 clients are never told
   that nv-stx is NVIDIA-attested [ARCH] (MVP §3 L280).
9. [ARCH] SigV4 is validated against the original host/path, and the credential, the endpoint binding
   (`NamespaceTlsBinding`) and the namespace service identity must agree; an unsigned scope header, URL rewrite or
   forwarded-host field cannot change the namespace (MVP §6 L448; §12 L874). `EndpointIdentity` supplies the
   binding; SEAM-07 performs the comparison.
10. [ARCH] Private TLS certificates and their rotation, and the TLS identities of rack-local `1+N` ingress groups,
    are managed remotely through versioned audited configuration (MVP §15 L1077; ADMIN §9.3 L301). [PROPOSED]
    Endpoint discovery never returns private TLS keys, applying to the baseline the rule COV L222 states for the
    confidential discovery route.

### 3.19 Service secret rings (token-sealing keys)

SEAM-02 OD-DM-08 assigns the custody of scoped-token sealing keys (LIST continuation tokens, object references,
lock tokens, cursors; SEAM-02 §3.14) to this seam. [ARCH] TLS and identity remain available without the optional
data-KMS service (ADMIN §3 L97; MVP §10 L663), and secrets use namespace-protected references and delivery channels
(MVP §15 L1027). [PROPOSED] Token-sealing keys are therefore treated as service secrets, not data keys, so the raw
no-KMS profile can issue and verify tokens (MVP §18 L1342 requires that profile to work without the data KMS).
The rings below serve cluster and namespace authority. Console-scoped tokens (`authority_scope` 3) and node-scoped
tokens on a node with no cluster ring yet are outside them; their custody is OD-ID-25 (split from OD-DM-08).

Alignment with neighbours [PROPOSED]: SEAM-07 OD-S3-09 and SEAM-03 OD-MD-18 recommend that LIST continuation tokens
are sealed and opened only inside the CP-019 adapter from a deployment token root, so nv-stx-lb never holds that key.
This seam delivers that root as ring purpose `cp019-token-root` only to the `storage/q/cp-019` identity; the other SEAM-02 OD-DM-08 purposes (object
references, lock tokens) use the rings below. Whether the verifier signer may hold these secrets at all, given
"separate credentials/state from key custody" (MVP §3 L169), is OD-ID-21.

[PROPOSED] `ServiceSecretRing { purpose, scope: Cluster | Namespace(NamespaceId), keys: [{ key_id: u32,
alg: Aes256Gcm, state: Active | VerifyOnly | Retired, not_after_ms }], generation }`. The admission signer
generates ring keys, records them in the verifier journal sealed under a signer-held key, and delivers each ring
only to admitted service identities whose role policy lists the purpose, encrypted end to end to the recipient's
ring-recipient key (§3.12), because delivery is relayed by nv-stx-agent (§3.12 diagram), which is not a recipient.
Envelope rules [PROPOSED] (OD-ID-24, recommended (a)+(i)):

1. Suite: HPKE base mode (RFC 9180) with KEM 0x0010 DHKEM(P-256, HKDF-SHA256), KDF 0x0001 HKDF-SHA256 and AEAD 0x0002
   AES-256-GCM. The implementation is the HPKE module of the pinned rustls (`rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256`
   through the `rustls::crypto::hpke::Hpke` trait, rustls 0.23.46). aws-lc-rs 1.18.2 has no HPKE API of its own;
   the rustls module composes aws-lc-rs ECDH, HKDF and AES-GCM and stays available under the `fips` feature.
   Only `nv-stx-identity::secrets` calls it. The ring-recipient private key enters rustls only as an
   `HpkePrivateKey`, which zeroizes on drop. [PROPOSED] (0.12, D35.2 addendum C1) On `generic-host` production the
   ring-recipient key is generated in the TPM and never leaves it, as the `MK` is (OD-ID-27). rustls's HPKE trait
   takes the private key as bytes, so that profile needs a second decap path: the TPM performs the one P-256 ECDH of
   DHKEM decapsulation (`TPM2_ECDH_ZGen`, **qualify in M0** on the platform TPM and on NitroTPM for a non-exportable
   key), and HKDF and AES-256-GCM run in software on aws-lc-rs. That path is OD-ID-28 and is qualified against the
   rustls path on the CFRG vector (CT-ID-53). It runs once per ring delivery, so the TPM's latency is irrelevant.
   The delivered ring members themselves live in memory only (SEAM-14 §3.8, 0.10).
2. Recipient key: the ring-recipient key recorded with the recipient's active leaf, never the `svc` leaf key
   (key usage digitalSignature only, and one key per purpose, INV-ID-50). The signer delivers nothing to an identity
   whose leaf has no ring-recipient key.
3. Binding: `info` and the AEAD AAD both carry the purpose, the scope, the ring `generation` and the recipient
   leaf serial, so an envelope opens only for that recipient and that generation. The exact deterministic-CBOR
   encoding is frozen with the `schemas/records/id/` ring schema.
4. Sender authentication: base mode does not authenticate the sender. The envelope (`enc`, ciphertext and the
   step 3 fields) is therefore a COSE_Sign1 by the admission signer's decision-signing key, with its own content
   type `application/nvstx-secret-ring+cbor;v=1`, distinct from the decision content type. The recipient verifies
   it the way it verifies a decision, with a member key in its current trust bundle (§3.10 rule 2), before it opens
   anything.
5. Anti-rollback: the installed generation of each ring is persisted with the ring-recipient key in the role key
   store, so a process restart that reuses the key (§3.12 Persistence) does not reset it. A new leaf has a new
   key, which older envelopes cannot open. An envelope equal to the installed generation is an idempotent
   re-delivery and changes nothing. A lower one is refused (`ID_FLOOR_ROLLBACK`), and a signature or open failure
   is `ID_KEY_POSSESSION_FAILED`. Both refusals are audited and leave the installed generation unchanged; they
   refuse only that envelope and do not fence the role or make the node management-only.
6. Qualification: CT-ID-53, against the CFRG HPKE test vector for this exact suite (RFC 9180 Appendix A has none).

Rotation: a new `Active` key every 7 days,
previous key `VerifyOnly` for the longest token lifetime of that purpose, then `Retired`. Revoking a service
identity stops delivery of new ring generations to it. Namespace-scoped rings are used where a token must be
unusable after namespace deletion. Rings are never delivered to plugin workers, nv-stx-console or TiKV/PD. `authz-assertion` (requested by SEAM-14
OD-AUZ-27) is not a ring: it is a signing use of the `svc` leaf key (§3.19.1).

Ring purposes [PROPOSED]:

| Purpose | Scope | Algorithm | Delivered only to | Rotation and retirement | Requested by |
|---|---|---|---|---|---|
| `cp019-token-root` | Cluster | AES-256-GCM | `storage/q/cp-019` (the CP-019 broker in nv-stx-storage) | as above; `VerifyOnly` for the longest continuation-token lifetime | SEAM-07 OD-S3-09, SEAM-03 OD-MD-18 |
| `s3-credential-seal` | Cluster; a `Namespace` ring where a namespace policy requires its sealed S3 secrets to become unopenable after namespace deletion | AES-256-GCM (the SEAM-14 `sealed_secret` AEAD, `key_id` selects the ring member) | `storage/q/cp-019`, where the SEAM-14 `CredentialAuthority` runs beside the CP-019 broker; never nv-stx-lb, nv-stx-agent, plugin workers, nv-stx-console or TiKV/PD | a new `Active` key every 7 days; the previous key stays `VerifyOnly` (open, never seal) until the SEAM-14 re-seal job has re-sealed every record under a newer key, then `Retired` | SEAM-14 §3.8, OD-AUZ-01 (d), OD-AUZ-02 (a) |

[ARCH] basis for `s3-credential-seal`: identity and authentication work without the data KMS (ADMIN §3 L97); no raw
client secret key is distributed to LB members (MVP §12 L874).

#### 3.19.1 Signing use `authz-assertion` (the `svc` leaf key, not a ring)

[ARCH] A service key associated with its enrolled device and authorized role, with proof of possession and current authorization, authenticates metadata/control requests (MVP §3 L268). Key release checks recipient identity and device admission (MVP §3 L269). A requester cannot approve itself (MVP §3 L274), and no integration may approve its own identity or key release (NVI §2 L91). Device admission and service identity stay in the independent control plane, separate from key custody (MVP §10 L663; MVP §3 L169). [PROPOSED] (SEAM-14 OD-AUZ-27 (a)) `authz-assertion` means signing a SEAM-14 §3.20.1 `KmsAdminAssertion` with the minter's current `svc` leaf key. It adds no ring, key pair, certificate, CA or `TrustBundle` field. The admission signer issues nothing for it, and the §3.12 profile (key usage digitalSignature) is unchanged. nv-stx-kms verifies with public material only, so it cannot mint an assertion.

| Item | Rule |
|---|---|
| Signers | Exactly two. (1) The `svc` leaf `agent` of the KMS card's own nv-stx-agent, for payload `authority` = node (SEAM-14 `NodeAdminEvaluator`, member-local ops). (2) The `svc` leaf `storage` of the nv-stx-storage process hosting CP-018, for `authority` = cluster. CP-018 signs through `nv-stx-identity::signing` and never holds the private key, which stays in the process's `ServiceKeyStore` (§3.12). No other role or qualifier signs: not `lb` (CP-018 is also linked there), `kms`, `verifier`, `frontend` or `plugin-worker/q/cp-023`, which only carries the assertion (SEAM-17 §3.21.3) |
| Encoding | COSE_Sign1 ES256 over the SEAM-14 payload. The protected header carries the SEAM-14 content type `application/nvstx-kms-admin-assertion+cbor;v=1` and `x5chain` (RFC 9360) = [signer leaf DER, its `svc` issuing CA DER]. The COSE `Signature1` input cannot collide with TLS `CertificateVerify` or with `transcript_v1` (§3.14) |
| Lifetime | `issued_at_ms + ttl_ms` never exceeds the signer leaf's `notAfter`. A role that is not ready (§3.16 rule 5), or whose leaf is revoked, does not mint. Leaf renewal (§3.16 rule 4) leaves issued assertions verifiable, because each assertion carries its own chain |
| Signer check by nv-stx-kms | Runs before SEAM-14's payload checks, with no HELLO or decision bytes, as for a §3.13.1 caller. Without trusted time the KMS rejects with SEAM-14 `AUZ_TIME_UNTRUSTED`. Then it runs §3.15 check 1 (chain to a `svc` issuing CA of its current bundle, not `retired`: `ID_CERT_CHAIN_INVALID`), check 2 (validity ± skew: `ID_CERT_EXPIRED`), check 3 (SAN trust domain and cluster equal its own; a production KMS accepts only `prod`, INV-ID-17: `ID_TRUST_DOMAIN_MISMATCH`) and check 4 (role `agent` with SAN node equal to this card's `node_id` when `authority` = node, role `storage` when `authority` = cluster, anything else `ID_ROLE_MISMATCH`). Next, the leaf's serial, admission lineage (SAN URI 2) and node must be unrevoked at its feed generation (`ID_ADMISSION_REVOKED`); a feed older than `identity.feed.max_staleness_s` refuses the request (`ID_REVOCATION_FEED_STALE`, §3.16 rule 3). Last, the COSE signature must verify with the leaf key (`ID_KEY_POSSESSION_FAILED`). nv-stx-kms presents no `svc` leaf of its own for this check |
| Availability | Member-local KMS administration, including unseal and officer shares, needs the card's agent to hold a current `svc` leaf, just as the KMS itself needs current admission before unseal [ARCH] (MVP §3 L269). TiKV and CP-023 are not on that path |

#### 3.19.2 Signing use `audit-seal` (the `svc` leaf key, not a ring) [PROPOSED, 0.6]

[ARCH] Audit uses integrity-protected batches, independent retained copies and monotonic sequence information (MVP §16
L1091). SEAM-18 §3.8 owns the batch and its in-stream certificate archive; this subsection owns the key use and the
signer check. It closes SEAM-18 OD-TEL-14 for the sealers below.

| Item | Rule |
|---|---|
| Signers | Exactly three roles. (1) The `svc` leaf `storage` of nv-stx-storage, sealing MD-backed streams. (2) The `svc` leaf `agent` of nv-stx-agent once device-admitted, sealing the host journal. (1) and (2) are the two that sign under §3.19.1. (3) (0.8) The `svc` leaf `kms` of nv-stx-kms, sealing its K1 audit store; this widens that leaf from a `verifier.api` client only (§3.20; SEAM-22 §2) to that client use plus `audit-seal`, and nv-stx-kms still never presents it on `kms.client` or `kms.peer`. No other key signs batches here. The pre-admission agent (`MK` is the device-activation key, §3.17), nv-stx-console (no `svc` leaf) and nv-stx-verifier (its leaf is for its listener, §3.20) are SEAM-18 OD-TEL-22, and widening any of those keys is a change to this seam (and SEAM-23 for the console) |
| Encoding | ECDSA P-256 with SHA-256, DER signature, over SEAM-18's `seal_input` = `"nv-stx audit-seal v1"` ‖ `batch_digest` ‖ `sealer_cert_sha256` ‖ i64be(`sealed_unix_ns`) ‖ the `clock` stamp encoding. The prefix separates this use from `authz-assertion`, TLS and every other use of the leaf key. `sealer_cert_sha256` is SHA-256 of the leaf DER; the chain [leaf DER, its `svc`-issuing CA DER] travels in the stream (SEAM-18 §3.8), never in a ring or a side store |
| Lifetime | The sealer signs only with a leaf valid at its own clock, and never with a revoked leaf or as a role that is not ready (§3.16 rule 5). Unlike an assertion, a sealed batch must stay verifiable for the audit retention period, long after its ≤ 24 h leaf (§3.12) expires; the check below is therefore judged at `sealed_unix_ns`, not at read time |
| Signer check by an audit reader | (i) The chain verifies to a current or retained `svc`-issuing CA of the reader's bundle (`ID_CERT_CHAIN_INVALID`). (ii) The leaf's validity window contains `sealed_unix_ns`, judged with the `clock` interval: with a qualified clock the interval's lower bound must be ≥ `notBefore` and its upper bound < `notAfter` (`ID_CERT_EXPIRED` otherwise); with an unqualified clock the batch is reported `time_unqualified`, never a pass. (iii) SAN trust domain and cluster as §3.15 check 3, and the role is the sealer role SEAM-18 §3.8 registers for the batch's stream (`storage` for the MD-backed streams T1 and T2, `agent` for the host journal J1, (0.8) `kms` for the KMS store K1), with SAN node equal to the sealing node named in `sealed_by` (`ID_ROLE_MISMATCH`); a valid leaf of another role on the same node fails. (iv) A revocation of the leaf, its admission lineage or its node whose feed entry's `effective_from_ms` (§3.16 rule 7, 0.8) is at or before `sealed_unix_ns` fails the batch. The comparison is in nanoseconds (`effective_from_ms` × 1 000 000) against the upper bound of the `clock` interval, as `notAfter` is in (ii), so a sealing time that may lie after the revocation counts as after it (`ID_ADMISSION_REVOKED`); one effective after it is reported and never re-judged. (v) The signature verifies with the leaf key over `seal_input` (`ID_KEY_POSSESSION_FAILED`). Expiry of the leaf after `sealed_unix_ns` is never a failure |
| Availability | Sealing needs the role's current leaf. When the leaf is not valid or the role is not ready, the sealer does not sign with any other key: it seals the batch unsigned (SEAM-18 §3.8, reported `unsigned_until_anchored`), and SEAM-18's mandatory-audit and reserve rules decide what happens to the mutation |

### 3.20 Role-specific identity rules

| Role / party | Identity | Rules | Tag |
|---|---|---|---|
| nv-stx-lb | `svc` leaf role `lb` | KMS leases only for configured ingress purposes; no storage DEKs [ARCH] (MVP §3 L137-L138; §10 L708); no `meta` credential [ARCH] (MVP §12 L880); calls the CP-019 adapter over authenticated local IPC or mutual TLS [ARCH] (MVP §12 L880) | as cited |
| nv-stx-storage | `svc` leaf `storage`; `meta` client leaf `storage/q/cp-019` held in-process by CP-019 | database credentials stay inside the trusted provider [ARCH] (MVP §6 L385); revalidates capability and authority at execution [ARCH] (MVP §12 L874); its `storage` leaf also signs the cluster-authority `KmsAdminAssertion`s that CP-018 mints (signing use `authz-assertion`, §3.19.1; SEAM-14 §3.20.1) [PROPOSED] and the SEAM-18 audit batches of the streams it seals (signing use `audit-seal`, §3.19.2) [PROPOSED, 0.6] | as cited |
| TiKV, PD | `meta` leaves `metadata-tikv`, `metadata-pd` with DNS/IP SANs for their listeners | authenticated TLS transport [ARCH] (MVP §6 L397; §18 L1339); the exact Rust client/TiKV/PD/Arm combination, including TLS, is pinned and qualified through M0-M3 [ARCH] (CPD §4 L159); not independently attested [ARCH] (MVP §3 L260); certificate renewal reloads in place on the pinned build, the TiKV status server is disabled, and `cert-allowed-cn` lists the allowed `meta` CNs (§3.13 listener rule, 0.10, OD-ID-16) [PROPOSED] | |
| nv-stx-kms | `kms` leaf `kms` for `kms.peer` and its `kms.client` server side; `svc` CAs trusted for `kms.client` callers; an `svc` leaf with role `kms` used only as a client of `verifier.api` for the SEAM-12 E-19 method set (`WatchRevocations`, `GetRevocationSnapshot`, `GetTrustBundle`, `GetStatus`, `ReportPeerEvidence`) and, from 0.8, to sign the K1 audit batches under §3.19.2 `audit-seal`, and never presented on `kms.client` or `kms.peer`, since one credential authenticates in one plane (§3.1); signing is not authentication on a plane [PROPOSED] (SEAM-12 0x0040, E-19; SEAM-22 §3.5, §3.23); it runs the §3.19.1 signer check on every `KmsAdminAssertion` against the `svc` issuing CAs of its trust bundle, accepting only an `agent` leaf of its own card or a `storage` leaf, and never presents its own `svc` leaf for that check [PROPOSED] | peers admitted before replication/unseal, and software-profile keys replicate only to admitted members over the required PQ channel [ARCH] (MVP §3 L269; §10 L680); before a KMS card is admitted, the exact restricted/host-isolation mode, IOMMU/DMA restrictions, management-network separation, signed boot/update policy and controlled debug/RShim/BMC access are configured [ARCH] (MVP §10 L665), carried as the platform-policy claims of §3.9 with their actual claim class [PROPOSED]; a card whose host can still read its memory or replace its firmware does not establish the boundary, and host power/reset denial of service remains a modeled availability risk [ARCH] (MVP §10 L665); operational modes give a restricted external-host boundary, not exclusion of DPU administrators [ARCH] (CHECK L246); site/rack/server/power identities registered through enrollment [ARCH] (MVP §10 L667); hybrid group required [ARCH] (MVP §10 L726); a single-card development KMS may use authenticated development IPC instead of the PQ channel and never qualifies as a production key boundary [ARCH] (MVP §3 L236, L276) | |
| nv-stx-agent | `MK` (mgmt) and `svc` leaf `agent` after device admission | relays CSRs and evidence; its `svc` identity authorizes only verifier RPC and feed subscription (SEAM-12 E-02, E-19), inventory, readiness and membership reports for its own `node_id` to `agent.mgmt.cluster` (E-20, §3.13.1), reads of `tel.baseline.view` (SEAM-12 0x00A1), calls to a remote CP-019 broker listener (E-22, SEAM-12 OD-NET-23) and, on a KMS card only, signing node-authority `KmsAdminAssertion`s for that card's own nv-stx-kms (signing use `authz-assertion`, §3.19.1; SEAM-14 §3.20.1) and signing the host-journal audit batches it seals (signing use `audit-seal`, §3.19.2, 0.6); nothing on the S3 data path, and it is never a `kms.client` (`nvkms/1`) caller (SEAM-15 OD-KEY-19) [PROPOSED]; hosts no extension host or provider code [ARCH] (SEAM-01 INV-WS-33); cannot approve own attestation [ARCH] (MVP §3 L170) | |
| nv-stx-verifier | member certificate from the root; `svc` leaf `verifier` for its listener | §3.17 | |
| nv-stx-console | its own TLS server certificate; device-management CA for card credentials | not a service-identity issuer; console registration and publisher signatures establish management association and artifact identity only [ARCH] (CONF §15.1 L619); the console deployment credential is neither a signing key nor a tenant read grant [ARCH] (DIST §4 L121) | |
| Provider processes `nv-stx-provider@<cp>` (CP-005, CP-006, CP-020, CP-023, reference AuthenticationProvider, SEAM-26 `nv-stx-provider@nvi-*` adapters) | `svc` leaf `plugin-worker/q/<package>` | explicit service identity, administrator lifecycle, distinct from bucket-plugin identities [ARCH] (MVP §20 L1445; §3 L164; MKT L129); bucket toggles cannot disable their required obligations [ARCH] (MKT L129); keeping their identities when every bucket plugin is disabled is stated for the confidential phase (CONF §14 L577) and applied to the baseline [PROPOSED]; each process reaches other services only with its own admitted identity (SEAM-16 §3.19.5); CP-023's identity is the peer identity from which CP-019 derives administrative scope (SEAM-03 §3.3, OD-MD-09) and the caller identity for cluster KMS-administration routes (SEAM-22 OD-KMS-01) [PROPOSED]; it never receives TiKV credentials, since the broker alone constructs database requests [ARCH] (MVP §6 L387; SEAM-16 §3.19.5), and if SEAM-03 OD-MD-09 ever selects option (b) this rule and the `meta` row of §3.1 are revisited together | |
| Local bucket/tenant plugin workers | none from this seam (EXT worker identity over authenticated Unix sockets) | no ambient host credentials, no service keys [ARCH] (PCFG L81; MKT L184; MVP §6 L428); an admitted plugin identity executes only the operation and resources in its current capability [ARCH] (MKT L152) | |
| Remote plugin workers | `svc` leaf `plugin-worker/q/<installation>` | admitted authenticated transport [ARCH] (MKT L184); claim/heartbeat/checkpoint/complete/cancel RPC is service-authenticated, and the runtime capability surface is callable only by admitted workers/services [ARCH] (MKT L336, L390) | |
| CP-020 publishers to console/CLI clients | WebTransport server certificates matching each advertised name; client sessions authenticated with short-lived, namespace- and endpoint/shard-scoped credentials, independently authorized and revocable at every publisher; discovery grants no access; no unauthenticated raw-UDP feed | [ARCH] (MVP §16 L1145, L1189, L1193); WebTransport/QUIC stack and rack-LB endpoint certificates pinned in M0 [ARCH] (MVP §23 L1686); credential format SEAM-18/SEAM-14 | |
| Embedded/compute-tray DPUs (for example Vera Rubin NVL72) used as ingress/telemetry hosts | the same `svc` identities as any admitted lb card | admitted only under the embedded profile rules of §3.9; no client GPU workload receives infrastructure credentials, TLS keys or another namespace's data [ARCH] (MVP §19 L1378, L1394) | |
| HAProxy / `nv-stx-frontend` | readiness-probe client identity only: a certificate with EKU clientAuth (no serverAuth, no customer TLS key). For `nv-stx-frontend` on an admitted BlueField: `svc` leaf `frontend/q/<ingress-group-id>` (profile `frontend-client-v1`, §3.12) issued by the `svc` issuing CA after device admission. For customer-managed HAProxy: an operator-installed certificate chained to a `frontend` trust anchor carried in the trust bundle and pinned by SEAM-12 `frontends[].identity_ref` | authorizes only `GET` on SEAM-12 `lb.readiness` (0x0012) and is accepted on no other listener (INV-ID-48); grants no S3, metadata, KMS, telemetry or management access; the readiness endpoint is restricted and separate from public S3 [ARCH] (MVP §12 L858); non-NVIDIA hosts are never reported as NVIDIA-attested [ARCH] (MVP §3 L280); certificate profile [PROPOSED]; forwards the original TLS stream without terminating customer TLS or changing the signed S3 request, and knows only approved endpoint membership and minimal health/capacity [ARCH] (MVP §12 L828); holds no customer TLS keys, plaintext or TiKV credentials [ARCH] (MVP §12 L870); PROXY metadata accepted only from approved frontends and never as authority [ARCH] (MVP §12 L828) | |
| External HSM/KMS, identity providers, telemetry/backup destinations | `ExternalPeerTrust { name, protocol, anchors, auth_method }` in the trust store of the owning service | declared authenticated protocol; never NVIDIA-attested [ARCH] (MVP §3 L280) | [PROPOSED] record |
| Security signal sources (NVIDIA integrations) | per `SecuritySignalSource` (SEAM-26) | no integration approves its own identity or key release; a Sentry event or GPU attestation does not substitute for DPU evidence; device measurements, host process observations, approved software identity and confidential-workload proof stay distinct [ARCH] (NVI §2 L91); signals do not issue identities, roles, namespace grants or key releases and may only add denial or containment [ARCH] (CPD §4 L178; MVP §20 L1540); observations bind to enrolled host/device/workload identity and unresolved mappings stay system-only [ARCH] (NVI §2 L35); a security event is never a login, and the OpenShell 0.1.6 Rust SDK does not support mTLS client certificates, so its actual authentication transport is qualified rather than assumed [ARCH] (NVI §2 L21, L23); Tower/TLS inspection is a separately qualified profile and the default stays HAProxy TCP to nv-stx-lb TLS termination; forwarded control traffic is re-encrypted under the admitted endpoint policy [ARCH] (NVI §2 L29; §5 L152; MVP §12 L876) | |

### 3.21 Development-mode identity floors and production re-entry

[ARCH] Only the privileged card-local `sudo nv-stxctl development enable/disable` changes the mode; the console,
tenants, plugins, MCP tools and remote APIs cannot (PDE §3 L56; PCFG L197; COV L81). Entry requires a drained
non-production card; production credentials, service-role grants and key leases are fenced first; node identity,
consumed claims, console ownership, credential/revocation generations and floors are preserved (PDE §3 L58). TLS,
console authentication, target identity, request scope, credential generation and replay protection are never
disabled (PDE §3 L62; DIST §2.1 L55). Full debugging cannot promise secrecy of software-held card identity or
management keys (PDE §3 L66). Exit rotates potentially exposed management/identity credentials, restores verified
production state and obtains fresh device/service evidence and independent production admission; a flag toggle
cannot report production-ready (PDE §3 L68; §8 L168; MVP §3 L256; ADMIN §9.5 L344).

The mode state machine, its states and `DevelopmentEpoch` persistence are owned by SEAM-19 §3.21 (`NodeMode`,
host-journal record 0x8050); this seam defines only the identity effects of each SEAM-19 transition [PROPOSED]:

```mermaid
stateDiagram-v2
  [*] --> Production
  Production --> EnteringDevelopment: local root CLI "development enable" + SEAM-19 preconditions
  EnteringDevelopment --> Development: prod decisions revoked, leases withdrawn, role keys destroyed,<br/>epoch+1 persisted, dev root and dev trust bundle installed
  EnteringDevelopment --> Production: precondition re-check failed (nothing erased, no identity change)
  Development --> Disabling: local root CLI "development disable" (epoch+1 persisted first)
  Disabling --> ProductionIneligible: dev identities, dev root and dev grants revoked and destroyed
  ProductionIneligible --> Production: Requalification complete incl. credentials_rotated and fresh_admission
  ProductionIneligible --> EnteringDevelopment: local root CLI "development enable"
```

An enable request while production roles, customer credentials or key leases are active fails the SEAM-19
preconditions and leaves the node in `Production` with no identity change. An interrupted restoration stays in
`ProductionIneligible`, fail-closed [ARCH] (PDE §8 L168).

Identity effects per SEAM-19 transition [PROPOSED, implementing the ARCH rules above]:

| SEAM-19 transition | Agent | Verifier | Console | Peers / KMS |
|---|---|---|---|---|
| Production → EnteringDevelopment (also ProductionIneligible → EnteringDevelopment) | revokes `prod` decisions: requests revocation of every `prod` service and device decision for the node; withdraws leases (SEAM-15); destroys every role key (§3.12) before the transition to `Development` | appends `Service` and `DeviceDecision` revocations; issues no `prod` decision while SEAM-19 reports any mode other than `Production` or eligible `ProductionIneligible` | binding unchanged; development grants are separate capabilities [ARCH] (PDE §3 L60) | sessions closed on feed receipt; leases withdrawn |
| EnteringDevelopment → Development | installs the development root and `dev-<id>` bundle (OD-ID-17); uses only `dev-<id>` identities; the card's `NodeId` and floors are unchanged | production verifier refuses any request carrying a development mode or an epoch not equal to its record (`ID_DEVELOPMENT_MODE_FORBIDDEN`) | development uploads bind node identity, binding and epoch [ARCH] (ADMIN §5.2 L200) | `prod` peers reject `dev` certificates (§3.15 check 3) |
| EnteringDevelopment → Production (re-check failed) | none: no decision was revoked yet, nothing erased | none | none | none |
| Development → Disabling (completed while `Disabling`, before → ProductionIneligible) | revokes dev identities: every `dev-<id>` leaf, the development root and development grants are revoked and their keys destroyed; `DevelopmentEpoch`+1 is already persisted by SEAM-19 | none (no `prod` decision exists for the node) | development session and channel credentials revoked (SEAM-23) | development peers reject the old epoch |
| Disabling → ProductionIneligible | data readiness false, management/recovery only; requests the `MK` recovery rotation (§3.5) and collects fresh device evidence | records the rotation request; no decision yet | none | none |
| ProductionIneligible → Production | requires SEAM-19 `Requalification.credentials_rotated` (MK recovery rotation approved, `KeyEpoch`+1, management credential renewed against the new fingerprint) and `fresh_admission` (fresh device admission and every role re-admitted); a flag toggle cannot report ready | issues the fresh device and role decisions (`mode = 1`) only when the node reports `ProductionIneligible` with every other `Requalification` field complete, the new key epoch and fresh evidence (not a cached decision), with approved release digests; data readiness stays false until SEAM-19 records `Production` | renews the management credential against the new `MK` fingerprint under the existing binding (no rebind) | accept only the new decisions |

Further development-mode identity rules [ARCH as cited]:

1. Production keeps signed artifacts, admitted provenance, device/service admission and restricted diagnostics; a
   development result never claims production confidentiality, trust or durability because it ran on genuine
   hardware, and development or debug-enabled results cannot waive production security gates (PDE §1 L17; §2 L43).
   Production-role and confidential-admission tests run only against separately qualified signed state (CPD L23).
2. The initial core bootstrap (SSH/SFTP or authorized fleet path) installs and verifies the qualified signed
   core-only package under the normal trust policy; bootstrap credentials authorize host installation only (PDE §2
   L27, L29; DIST §2.2 L69; MKT L517). Registration with the PDK console does not enable development mode, admit
   production workloads or grant data keys (PDE §2 L31).
3. Mode and development epoch are read-only host control metadata, never plugin settings; a mode change invalidates
   prior execution grants, and no field alias, form or remote API can enable unsigned policy or debugging (PCFG L58;
   COV L23, L81). A preview accepted in development cannot authorize a production apply (PCFG L201).
4. Required firmware/device settings stay explicitly qualified and are not disabled together with signing (DIST
   §2.1 L51). A development workspace reset preserves card identity, console association and revocation floors and
   production recovery state (PDE §2 L37).
5. SSH recovery verifies the SSH host and the intended card from the existing inventory and local identity/mode
   state; a dead console is not permission to select another target, no second nv-stx credential service is
   created, and recovery never guesses a unit name or becomes an alternate installer (PDE §4 L76; DIST §2.1 L59).
6. Workstation cloud profiles, SSH agents, production credentials and customer datasets are not inherited by build
   scripts or deployed plugins; build scripts and dependency commands receive no PDK/channel credentials, signing
   keys, SSH agents or host home (PDE §4 L76; §5 L105). Bundle restore goes only into an owned disposable
   physical-card workspace with fresh/fenced identities and never resurrects live grants (PDE §4 L89; §6 L135).
7. A local status bit or an unsigned core's self-report cannot establish a return to production; disable retains
   the required identity/revocation records (DIST §2.1 L65). Until restoration and admission succeed, production
   data readiness is false (PDE §3 L68).
8. Production signing and explicit unsigned development are admission policies on one package/delivery contract;
   no development key or automatic signing exists, and neither a public marketplace account nor a hardware
   certificate is needed for the isolated local authoring loop (MVP §23 L1690, L1748; MKT L527; PCFG L195).
9. Development transport remains authenticated and isolated from production, and unsigned development admission is
   explicit and local-only (MVP §20 L1536).
10. Every development session, command, artifact acceptance, queued operation and debug grant binds node identity,
    console binding, authenticated principal, mode epoch, target process/build and expiry; disabling advances the
    epoch and revokes them (ADMIN §9.5 L336; DIST §2.1 L55). After reconnect, node identity, console binding,
    mode/epoch and session authority are revalidated before an uncertain request is retried (ADMIN §9.5 L342;
    PCFG L199).

### 3.22 Replacement, returning nodes and recovery

[ARCH] Before admitting a replacement, fence the failed node's identity and placement epoch; enroll the
replacement, validate fresh NVIDIA evidence, recover desired configuration, then issue operational identity and
key leases only after role admission; copied state does not inherit trust; the old card's private key is not
needed to restore data keys (MVP §17 L1201-L1202; ADMIN §9.4 L319). A returning old node is quarantined until
membership and storage generations reconcile (MVP §17 L1208). Restore into a fenced staging domain recovers
identity/configuration and keys (MVP §14 L1011). An artifact installed during node recovery still requires current
cluster admission (MKT L712; CPD L49).

[PROPOSED] Identity procedure:

1. Revoke the failed node: feed entry `Node { node_id }` (all its decisions and certificates); TOP fences its
   placement epoch.
2. The replacement card activates with a **new** `NodeId` and `MK`; an operator who restores a host-journal backup
   onto it does not restore `MK` (the key never leaves the original card) and the verifier rejects the old
   fingerprint for the new device identity (`ID_DEVICE_ASSOCIATION_MISMATCH`).
3. Administrator approves the new inventory association (replacing the old node's role assignment in TOP).
4. Fresh device admission, then role admission, then key leases (SEAM-15).
5. If the old card returns, its `Node` revocation keeps it `Quarantined`; re-admission needs an explicit
   security-administrator action after TOP reconciles generations.

[ARCH] Recovery plans include replacement enrollment and member jobs (COV L54); evidence and key configuration are
restored before the node rejoins membership, and recovery status names unresolved quorum, storage and key
dependencies (ADMIN §9.4 L319). Restore must work without the original BlueField card (MVP §14 L1011).

**Recovery identity.** [ARCH] Bootstrap and quorum-loss recovery use the bounded, documented `/v1/recovery` interface
of the built-in management host, with an independently provisioned recovery identity and policy and authenticated
local transport or explicitly configured recovery HTTPS (ADMIN §1.1 L32; §9.4 L320). It never requires an
undocumented shell-only procedure, never accepts an unauthenticated takeover and never bypasses retention or fencing
(ADMIN §9.4 L320). Node recovery credentials may restore provider artifacts within node scope but cannot grant
global roles, override revocations or approve a new global issuer; restored providers and artifacts need current
cluster admission before product service resumes (CPD L49, L253; MKT L436, L712). Restoration applies current trust
floors and never activates a disabled binding (CPD L265). [PROPOSED] The recovery identity is one or more
operator-held keys whose public halves (algorithm profile from §3.13) are stored in the SEAM-19 host-journal record
`0x8012` `RecoveryPolicy` (SEAM-19 §3.20; payload SEAM-17 §3.19); `/v1/recovery`
authenticates by challenge/response (SEAM-17 §3.19, SEAM-14 §3.19). The card holds no recovery private key or
certificate; the recovery identity can neither request service admission nor appear in a `svc` decision.

**Planned maintenance and platform lifecycle.** [ARCH] Planned updates use drain, durability/quorum checks, physical
fencing and post-update admission; emergency external containment is a node failure (MVP §3 L212; NVI §4 L146).
Maintenance is delegated to the configured controller, and nv-stx distinguishes staging, activation, reboot and
post-update admission and tracks the owner's task ID across retries (NVI §2 L85; §4 L146). Firmware/device evidence,
identity and resource ownership are re-verified before readiness, and data service resumes only after ordinary
admission, durability and readiness checks (NVI §4 L146; ADMIN §9.7 L366). A core upgrade checks target identity,
CPU/BSP/ABI, expected core/configuration/mode generations, signature policy, resources and drain, and preserves
node/console identity, revocation floors and development mode (ADMIN §1.1 L38; COV L60). A profile that requires
fresh security approval stops affected operations at expiry and never downgrades silently (NVI §4 L148).
[PROPOSED] A firmware or BSP change sets refresh trigger `FirmwareChange` (fresh device evidence); completion of any
other platform lifecycle operation sets `PostUpdate` (fresh device evidence before readiness); a core or role
software change requires only a new service admission (MVP §3 L276).

### 3.23 Management and CLI surfaces (semantics; routes owned by SEAM-17)

| Surface | Contract from this seam | Tag |
|---|---|---|
| `S/admission/policies`, `/reference-sets`, `/evidence-challenges`, `/verifications`, `/decisions`, `/revocations`; device/service status; re-admission | resources are §3.9-§3.16 records; only the verifier signer issues decisions; an acceptance verdict cannot be submitted by a caller; writes require the security-administrator role | [ARCH] (ADMIN §9.4 L314; COV L48) |
| `/v1/system/admission` | platform device admission (cluster scope served by the verifier through the management host; node scope read-only status) | [ARCH] route exists (COV L221); serving split [PROPOSED] (OD-ID-08) |
| `/v1/system/trust`, `/v1/system/certificates` | trust bundle view (no private keys); certificate inventory, rotation actions; managed by the super administrator or security delegates | [ARCH] routes and actors (ADMIN §4 L140; §2 L80); no secret/root-key export [ARCH] |
| `S/ingress-groups` TLS identities | the endpoint certificates of §3.18 per rack-local `1+N` group; no affinity toggle or raw placement credential | [ARCH] (ADMIN §9.3 L301; MVP §15 L1077) |
| Enrollment claims and node `/roles`, `/services` | enrollment and device evidence are bound before operational access; claims are the one node-authority resource `/v1/system/enrollment-claims` with a `kind` (SEAM-17 §3.17.1, OD-MGT-03 (a); OD-ID-11): `cluster_join` claims are created on the node and consumed by the cluster authority through `/{claim_id}/consume`; there is no separate cluster `S/enrollment-claims` collection | [ARCH] (ADMIN §9.3 L295; §1.3 L62); one resource [PROPOSED] (SEAM-17 OD-MGT-03) |
| Maintenance/upgrade/operation APIs | expose drain/fencing, activation uncertainty, re-attestation and readiness (§3.22) | [ARCH] (COV L143; ADMIN §9.7 L366) |
| `N/endpoints` certificate and alias resources | §3.18 | [ARCH] (ADMIN §9.2 L282) |
| Node `/v1/system/enrollment-claims`, `/v1/system/console-bindings` (SEAM-17 §3.17) | identity fields of §3.6 | [ARCH] (ADMIN §1.3 L62) |
| Console `/v1/system/device-authorizations` (console authority on `console.api`, SEAM-23 §3.22; cards return `not_found`, SEAM-17 OD-MGT-31) | identity fields of §3.6 (fingerprint, request nonce, card key) | [ARCH] (ADMIN §1.3 L63) |
| `nv-stxctl attestation` (alongside `keys`) | inventory and coverage, admitted roles, evidence/reference/policy generations, last verification, expiry, revocation/quarantine reasons, safe recovery | [ARCH] (MVP §15 L1073) |
| `nv-stxctl identity show / rotate / trust` | NodeId, fingerprint, key epoch, mode/epoch, floors (read-only remotely); rotation requests | [PROPOSED] (`identity` group named in MVP §15 L1077) |
| Raw evidence and device identifiers | separate grant, SEAM-14 `ActionId` `mgmt:system.admission.evidence.read` (requested from SEAM-14 and the SEAM-17 route registry; the name SEAM-18 CT-TEL-15 uses); no management role implies it | [ARCH] separately authorized (MVP §16 L1095); action name [PROPOSED] |
| Profile identity and claim coverage in enrollment, configuration, CLI, telemetry, backup/restore | exposed from M1 | [ARCH] (MVP §4 L345) |

### 3.24 Audit and telemetry obligations

[ARCH] Audit attestation challenges, evidence digests, verifier identity/version, claim coverage,
collateral/policy generations, results, key-release decisions, renewals, revocations and quarantine/recovery
events in namespace-private records; record security-policy changes independently of the requesting worker; store
no keys or plaintext; stream admission status, expiry/refresh lag, verifier latency/queue pressure,
failed/stale/unknown counts and affected capacity through reliable telemetry; attestation is not a 30 Hz source
(MVP §16 L1095). Audit distinguishes hardware measurements, approved software and runtime observations (MVP §18
L1323).

[PROPOSED] Event and metric names. SEAM-18 owns the envelope, the audit-kind registry
(`schemas/telemetry/audit-kinds.v1.yaml`, domain `id`, codes 0x0005xxxx, SEAM-18 §3.6), the metric naming rule
`nvstx_<subsystem>_<name>[_<unit>][_total]` (SEAM-18 §3.11) and the metric catalogue (SEAM-18 §3.12); this seam fills
the `details` of its kinds. Kinds already in the SEAM-18 registry:

| Audit event (SEAM-18 §3.6) | Emitted by | Key fields (`details`) |
|---|---|---|
| `id.attestation.challenge_issued` | verifier | challenge id, node, purpose, policy generation |
| `id.evidence.evaluated` | verifier | evidence digest, format, verifier member/version, claims by class with coverage, collateral and reference generations, verdict (`verified` / `rejected`) and reasons |
| `id.admission.granted` / `id.admission.denied` / `id.admission.renewed` | verifier | admission id/generation, kind (device/service), node, role, audience, not_after; `denied` adds the signed deny reasons (§3.10 rule 4) |
| `id.admission.revoked` | verifier, once per `RevocationFeed` entry (§3.16) | revocation id, subject (any §3.16 subject kind), reason, issued_by, feed generation |
| `id.quarantine.entered` / `id.quarantine.cleared` | verifier | node, reason (revoked, returning node, floor rollback), approving security-administrator principal for `cleared` (§3.11, §3.22) |
| `id.recovery.started` / `id.recovery.completed` | verifier, agent | node, procedure (`mk_recovery_rotation`, `replacement`, `returning_node`, `floor_rollback`), old/new key epoch, approving principal, outcome (§3.5, §3.21, §3.22) |
| `id.trust_policy.changed` | verifier | admission-policy old/new generation, approving principal |

Kinds this seam adds as new `id.*` rows of `audit-kinds.v1.yaml` (requested from SEAM-18 through its change protocol):

| Audit event (requested) | Emitted by | Key fields (`details`) |
|---|---|---|
| `id.cert.issued` / `id.cert.renewed` | verifier | serial, plane, subject URI, key SPKI digest |
| `id.reference_set.changed` / `id.trust_bundle.changed` | verifier | old/new generation, approving principal |
| `id.peer.rejected` | every service | peer name, check number (§3.15), error code |
| `id.role.fenced` / `id.role.readmitted` | agent | role, reason (expired, revoked, development mode) |

Enrollment and mode events reuse other owners' kinds rather than duplicating them: console enrollment is SEAM-23
`con.enrollment.*`, `con.card.registered` and `con.binding.*` (card-side mirror included), whose details carry the
§3.6 identity fields (`node_id`, fingerprint, key epoch, console identity) and never the polling credential; mode
changes are SEAM-19 `dev.mode.enable` / `dev.mode.disable` (SEAM-18 0x000A0002/3, as #1027 registered them), whose identity effects appear as
`id.role.fenced`, `id.admission.revoked` and `id.recovery.*`.

| Metric (reliable 1 Hz path) | Type | Labels | Meaning | SEAM-18 §3.12 |
|---|---|---|---|---|
| `nvstx_id_admission_state` | gauge | node, role, state | per §3.11 states | listed |
| `nvstx_id_refresh_lag_seconds` | gauge | node, role | time past the refresh point without renewal | listed |
| `nvstx_id_verifier_duration_seconds` | histogram | stage (collect, verify, sign) | verifier latency | listed |
| `nvstx_id_verifier_queue_depth` | gauge | member | queue pressure | listed |
| `nvstx_id_results_total` | counter | result (`failed`, `stale`, `unknown`) | failed/stale/unknown counts (reasons go to audit) | listed |
| `nvstx_id_affected_capacity_bytes` | gauge | role, rack | capacity not admitted | listed |
| `nvstx_id_admission_remaining_validity_seconds` | gauge | node, role | minimum remaining validity (expiry, MVP §16 L1095) | requested |
| `nvstx_id_feed_generation_lag_seconds` | gauge | service | age of the consumer's newest applied feed generation (§3.16 rule 3) | requested |
| `nvstx_id_negotiated_pq` | gauge | profile, kx_group | sessions with PQ key establishment (§3.13) | requested |

### 3.25 Tunables and proposed defaults

[ARCH] These values are defined during M0 qualification (MVP §3 L278; §23 L1682); the numbers below are proposed
starting points, not achieved measurements (MVP §1). Schema: `schemas/config/identity.v1.schema.json`. [PROPOSED] Keys
follow SEAM-19 §3.10: `snake_case` dotted paths under the `identity.` prefix (so they never collide with another
seam's keys, for example SEAM-23's `enrollment.*`), quantities carry their unit in the name, integers only. Other
seams cite these keys by their exact names.

| Key | Default | Bounds | Notes |
|---|---|---|---|
| `identity.challenge_ttl_s` | 120 (2 min) | 30 - 300 | covers BMC Redfish task latency (to measure on fsp01) |
| `identity.device_decision_ttl_s` | 86 400 (24 h) | 3 600 - 259 200 | |
| `identity.service_decision_ttl_s` (= leaf certificate lifetime) | 86 400 (24 h) | 3 600 - device TTL | |
| `identity.refresh_start_milli` / `identity.refresh_jitter_milli` | 500 / 100 (50 % of TTL ± 10 %) | start 300 - 800 | staggering [ARCH] (MVP §3 L278) |
| `identity.renew_backoff_initial_ms` / `identity.renew_backoff_max_ms` | 1 000 / 60 000 (doubling, full jitter) | | |
| `identity.collateral_max_age_s` | 604 800 (7 d) | 86 400 - 2 592 000 | cached collateral cannot create indefinite trust [ARCH] (CONF §5.7 L280) |
| `identity.feed.heartbeat_s` | 15 | 5 - 60 | |
| `identity.feed.max_staleness_s` | 120 | 30 - 600 | §3.16 rule 3 |
| `identity.max_clock_skew_s` | 300 | | requires trusted time (SEAM-06) |
| `identity.endpoint.ticket_key_rotation_s` / `identity.endpoint.ticket_lifetime_s` | 3 600 / 14 400 (1 h / 4 h) | | endpoint TLS (§3.18 rule 2) |
| `identity.endpoint.retiring_max_s` | 900 (15 min) | | §3.18 rule 5 |
| `identity.credential.mgmt_ttl_s` | 604 800 (7 d) | 86 400 - 2 592 000 | console management credential (§3.6) |
| `identity.enrollment.request_ttl_s` | 900 (15 min) | 300 - 3 600 | short-lived [ARCH] (MVP §15 L1023) |
| `identity.enrollment.grant_max_ttl_s` | 86 400 (24 h) | | §3.6 rule 7 |
| `identity.secret_ring.rotation_s` | 604 800 (7 d) | | §3.19 |
| `identity.verifier.challenge_burst_count` / `identity.verifier.challenge_window_s` | 6 / 60 (6 per minute per node) | | pre-authentication budgets [ARCH] (MVP §18 L1340) |
| `identity.verifier.queue_max_count` | 512 requests per member | | bounded queues [ARCH] (MVP §3 L204) |
| `identity.bootstrap_admission_ttl_s` | 86 400 (24 h) | 3 600 - 259 200 | root-signed first-member artefacts (§3.17) |

Path keys (0.22) are not tunables and have no defaults: the bed-only `identity.files.admission_result` and
`identity.files.admission_signers` are defined in §3.15a, in the `identity.files` table that exists only in an
nv-stx-lb or nv-stx-storage `bed-file-identity` build.

### 3.26 Reserved confidential-phase constraints (not implemented in the baseline)

This seam only reserves the extension points; the C-stage plan owns the implementation. The baseline must not
contradict these rules, and no baseline implementation may accept an unsupported stronger profile [ARCH] (MVP §23
L1688; §4 L333). All rows are [ARCH] as cited.

| Constraint on the reserved extension | Source |
|---|---|
| Confidential admission extends baseline device admission for every plaintext-bearing service (nv-stx-lb, transforms, TiKV/PD, provider-hosted nv-stx-kms/nv-stx-verifier, sensitive telemetry aggregation, export workers); ciphertext-only BF workers keep baseline identity and device admission and are untrusted for plaintext | CONF §5.7 L255 |
| Failure of confidential services never falls back to the baseline trust model; an unavailable confidential runtime fails admission; failed admission never causes raw fallback | CONF §1 L15; §7 L314; COV L221 |
| Ordinary namespaces are never required to manufacture confidential evidence for profile/control-context fields | CONF §1.2 L48 |
| Early confidential prototypes use the real M1 object, identity and KMS contracts | CONF §1.4 L80 |
| `AttestationProvider`/`AdmissionPolicy` distinguish measured, authorized and observed claims, accept no client-supplied verdict or self-admission; `EndpointIdentity` binds the live TLS service to namespace/profile/policy and prevents provider certificate substitution | CONF §1.3 L68-L69 |
| Verify-before-decrypt: evidence binds runtime, policy and an ephemeral recipient key before release; token expiry does not retract a released key | CONF §4 L142; §5.6 L249 |
| The customer trust authority (verifier, nv-stx-kms, freshness witness) is separate from the provider; verification, customer policy and key custody are separate privileges; the provider cannot approve images, create readers, relax measurements or export recovery roots; bootstrap terminates in customer-controlled trust and provider-only break-glass is prohibited | CONF §5 L163; §5.4 L223, L227; §5.7 L278 |
| Evidence bundle fields, recipient key generated in protected execution, recipient key bound to the live TLS/key-release channel, quote-relay and key-substitution tests, independent verification CLI/API (a console badge is insufficient), customer-controlled certificate policy | CONF §5.5 L231-L235 |
| Customer approves changed measurements; signed provider software or console registration is not customer authorization | CONF §5.6 L247; §15.1 L619 |
| Replacement confidential workers are re-enrolled and old identities fenced before key release; rolling upgrades pre-admit, drain, then require fresh evidence | CONF §5.6 L251; §15.2 L625 |
| Claim table rows: NVIDIA device/firmware (no BF3 analogy for BF4), CPU runtime (reject ordinary VM/process evidence), guest/workload (no process hash as hardware evidence), protected I/O (only when that offload is enabled), namespace/key recipient (proof of possession, no transferable token) | CONF §5.7 L259-L264 |
| Enrollment steps 1-7: owner trust anchors, protected launch without secrets, verifier outside the provider, audience-bound short-lived decision, role-scoped credentials over the PQ channel, re-evaluation and revocation independent of hardware polls, deadline fencing without replica deletion | CONF §5.7 L270-L276 |
| Vector/AI export reuses the broker with `AdmissionPolicy`, `EndpointIdentity` and `KeyProvider`; export grants name namespace, versions, ACL scope, destination, purpose, derived-data policy and lifetime; tenant installation cannot bypass them | CONF §5.8 L286; COV L226 |
| Platform device admission (`/v1/system/admission`) and owner confidential admission (`N/confidential/admissions`) stay distinct; the confidential evidence result binds evidence digest, protected endpoint key, claim coverage, namespace/profile/policy and expiry | COV L220-L221, L241 |
| A provider-controlled gateway may relay authenticated requests but cannot authorize owner policy or key release | COV L215 |
| Every plaintext observer (TLS inspection, memory introspection, content-rich telemetry) is admitted by the confidential layer or declared incompatible; HTTPS inspection does not cover direct RDMA; vendor attestation does not prove the provider cannot read plaintext | MVP §12 L876; MKT L456; CPD L183; NVI §5 L160; CONF §9.1 L351-L353 |
| Owner-approved admission covers environment, plugin/dependency/model digests, configuration, endpoint and protected I/O path; external processors are qualified or owner-authorized disclosure destinations; generic BF/GPU attestation is not end-to-end protection | MKT L681, L683; CONF §14 L547 |
| Hardware evidence adapters stay separate per platform; BF3/BF4 development proves functional semantics only, not provider exclusion | CONF §7 L316, L318 |
| No operational confidential capability is advertised from research artefacts; C0 exit pins every advertised capability; C2 exit rejects replayed evidence, quote relay, substituted keys, wrong audience, revoked policy, debug state, stale collateral and weakened crypto before release | COV L239; CONF §14 L529, L549; §13.2 L497 |
| Key/evidence/collateral expiry may intentionally deny service; redundant authority, staggered refresh and measured grace bounds are required | CONF §12 L428 |
| The baseline keeps device/firmware admission, signed software, service identity and KMS checks only where keys are needed, with no hidden TEE or unused payload-KMS dependency | CONF §12 L465; §1.1 L34 |
| Deployment order: the qualified baseline cluster and its identity services first, then confidential capacity, owner authority and witness, without changing existing namespaces' trust class; existing deployments keep their trust profile until an explicit qualified migration | CONF §15.1 L613; MVP §21 L1578 |
| A confidential package with an unapproved model/runtime/config/recipient/path receives no plaintext or key grant | MKT L754 |
| Failed admission cannot delete retained replicas or create a false independent failure domain | CONF §14 L579 |

### 3.27 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). The profiles, the host classes `generic-x86_64-nvme` and `generic-aarch64-nvme`,
the "BlueField exists" definition and the install-time match are defined once in SEAM-19 §3.28; this subsection only
says how this seam's statements read in each profile. Nothing here relaxes a `bluefield` rule.

[ARCH] **D35.2 is decided: `generic-host` is a production profile** (operator, 2 November 2026, 11:05: "generic
(non-BlueField) PRODUCTION is IN SCOPE"; MVP §24 item 2). The table below gives each statement's development reading
on a generic host. Its rows that say "until D35.2" now read through §3.27.1: a generic host reaches production only
by the `Tpm20QuoteV1` path there, and every other generic host stays `DevelopmentNone`, development only.

#### 3.27.1 Generic-host production identity (0.11)

[PROPOSED] (0.11; OD-ID-26 closed in draft; design note `PLANS/implementation/notes/D35.2-generic-production-identity-design.md`).
Every TPM and NitroTPM fact below is **qualify in M0**: nothing is admitted until its qualification row exists.

1. **Evidence format `Tpm20QuoteV1`.**
   - A TPM 2.0 `TPM2_Quote` over a verifier-chosen PCR selection, with the verifier's fresh 32-byte nonce in
     `qualifyingData` (§3.8 row 3).
   - It is signed by an attestation key (AK) that the verifier binds to the endorsement key (EK) by the TPM's
     credential-activation exchange.
   - AWS NitroTPM (EC2) is the same format with its own trust root and `HardwareClass` rows.
   - Qualify in M0, per platform: the EK certificate chain provided, the AK binding procedure, and which PCRs a
     qualified boot chain covers.
   - (0.25) **Implemented by `nv-stx-attest-tpm`** (SEAM-16 §3.19.6). The rules of this item stay this seam's text;
     the code that implements them (the container v1 parser, the AK public area v1 and the selector below) lives in
     the provider, `providers/attest-tpm`, behind its library feature `verify`, and the core names only format code 4.
   - (0.13) **Container v1 and its verifier-side parser** (since 0.25 `providers/attest-tpm/src/tpm2/`, feature
     `verify`; until 0.25 `crates/nv-stx-identity/src/tpm2/`, feature `verify-tpm`; CT-ID-58). `vendor_evidence` is, big-endian as the TPM marshals it (TPM 2.0 Library Specification Part 2):
     `u16` length ‖ `TPMS_ATTEST` ‖ `u16` length ‖ `TPMT_SIGNATURE` ‖ `u8` count ‖ count × (`u8` PCR index ‖
     32-byte SHA-256 PCR value), with nothing after. Anything else is `ID_EVIDENCE_MALFORMED` (row 3):
     - `TPMS_ATTEST`: `magic` = `TPM_GENERATED_VALUE` (`0xFF544347`); `type` = `TPM_ST_ATTEST_QUOTE` (`0x8018`);
       `qualifiedSigner` at most 68 bytes (reported to the pipeline, which binds it to the AK's name, 0.15);
       `extraData` exactly the 32-byte nonce; `clockInfo.safe` 0 or 1; `pcrSelect` exactly one SHA-256
       bank (`0x000B`) with `sizeofSelect` = 3 (PCRs 0-23) and a non-empty selection; a 32-byte `pcrDigest`; nothing
       after.
     - `TPMT_SIGNATURE`: `TPM_ALG_ECDSA` (`0x0018`) with `TPM_ALG_SHA256`, `r` and `s` each 1-32 bytes, converted to
       a DER `ECDSA-Sig-Value` for ECDSA P-256 with SHA-256. RSA, SHA-1, SHA-384 and every other algorithm are
       refused in v1.
     - The PCR list equals the selection in ascending order, and SHA-256 over the listed values in that order equals
       `pcrDigest`, so every value outside `TPMS_ATTEST` is bound to the signature.
   - (0.13) **Check mapping** (§3.8 rows):
     - row 3 reads the nonce from `extraData` inside the signed `TPMS_ATTEST`, at the offset the parser reports (it
       moves with the length of `qualifiedSigner`);
     - row 4 is the AK binding: the `ChainVerifier` yields the AK's point, its public area (`DeviceKey.signer_public`)
       and the root it reached (`DeviceKey.trust_root`); (0.15) a chain that names no root is
       `ID_CERT_CHAIN_INVALID` (the EK/AK procedure itself is qualify in M0);
     - row 5 verifies the AK signature over `TPMS_ATTEST`, then (0.15, INV-ID-53) binds the signer: the parser derives
       the AK's TPM name and point from the public area (AK public area v1, below); the point must equal the
       verifying key and the name must equal `qualifiedSigner`, else `ID_EVIDENCE_SIGNATURE_INVALID`. A signer name
       or a public area on one side only also fails. Both come from the same bytes, so a chain step cannot pair one
       AK's name with another key;
     - row 6 compares task `tpm2-quote` and target `sha256:<ascending PCR indices>` of the quoted selection with the
       selection the verifier requested, which (0.16) is the selection the single-use challenge carries; (0.25) the
       provider's `selector_task` decodes the challenge's selector into that task and target, and the core pipeline
       compares;
     - row 7 compares the PCR values (index = PCR index, algorithm `0x000B`) with the reference set, and
       `firmwareVersion` with the security-version floor.
   - The parser never answers "not qualified": no `HardwareClass` row admits the format until its qualification row
     exists (item 3), so check 1 refuses it first.
   - (0.16; **the provider's selector definition since 0.25**) **Challenge-side PCR selection** (since 0.25
     `nv_stx_attest_tpm::selection::PcrSelection`, carried as the challenge's opaque selector; until 0.25
     `evidence::PcrSelection` and `EvidenceRequest::Tpm2Quote`; CT-ID-61) [PROPOSED]. Format 4's selector is the
     `TPMS_PCR_SELECTION` below; the core never parses it (§3.8 wire v2):
     - **The choice.** The verifier asks for exactly the PCRs of the class's approved reference set
       (`PcrSelection::from_reference_set`), since row 7 compares the quoted values with that set exactly. Every
       approved measurement must be a SHA-256 bank PCR (algorithm `0x000B`, index 0-23, a 32-byte digest), or the
       set is not a TPM reference set and no challenge is built from it. Which PCRs a qualified boot chain covers is
       qualify in M0, per platform (item 2); this rule only says the challenge follows the approved set.
     - **The carrier.** The challenge carries the selection as its provider selector (0.25: `Challenge.request =
       Provider { provider: 4, selector }`, built by the provider's `selector_for`), so the request travels inside the
       single-use, node-bound challenge (INV-ID-06) and reaches the agent's collector with the nonce. The selector is
       `PcrSelection::marshal`, the `TPMS_PCR_SELECTION` (Part 2: `hash` `0x000B`, `sizeofSelect` 3, bit j of byte i =
       PCR 8i+j) the collector sends as the single entry of the quote's `TPML_PCR_SELECTION`. The provider decodes it
       again with `PcrSelection::from_tpms`, which refuses another bank, `sizeofSelect` ≠ 3, an empty bitmap or a
       length other than 6 (the 0.18 wire negatives `x-selection-sha1-bank`, `x-selection-size-4` and
       `x-selection-empty` are provider decode cases since 0.25).
     - **Issue.** A challenge is issued only with a request that fits its format: a format whose table row takes a
       selector needs one, every other format none (`IssueError::RequestMismatch`, a caller defect with no wire code,
       like `DuplicateId`; nothing is stored), and only for a format a linked provider registered (0.25,
       `IssueError::NoProvider`).
     - **Row 6.** For a challenge that carries a request, row 6 reads it from the challenge taken at row 2 and never
       from the caller. `VerifyInputs.requested` is only for a challenge without one (format 1). Exactly one of the
       two must be present, else `ID_EVIDENCE_TASK_MISMATCH`, so the two sources can never disagree silently. A quote
       over any other selection, smaller, larger or different, fails row 6. (0.25) The comparison is core's (§3.8
       "Attestation providers in the verifier" rule 4); the provider only decodes the selector.
   - (0.15) **AK public area v1** (since 0.25 `nv_stx_attest_tpm::tpm2::AkPublic`; until 0.25 `tpm2::AkPublic` in
     identity; CT-ID-60) [PROPOSED]. A marshalled `TPMT_PUBLIC` (TPM 2.0 Part
     2) with `type` `TPM_ALG_ECC` (`0x0023`); `nameAlg` `TPM_ALG_SHA256`; `objectAttributes` with `fixedTPM` (bit 1),
     `fixedParent` (4), `sensitiveDataOrigin` (5), `restricted` (16) and `sign` (18) set and `decrypt` (17) clear;
     `authPolicy` empty or 32 bytes; `symmetric` `TPM_ALG_NULL` (`0x0010`); `scheme` `TPM_ALG_ECDSA` with
     `TPM_ALG_SHA256`; `curveID` `TPM_ECC_NIST_P256` (`0x0003`); `kdf` `TPM_ALG_NULL`; `unique` x and y each 1-32
     bytes (left-padded to the 65-byte SEC 1 point); nothing after. Anything else is malformed. Its name is
     `0x000B ‖ SHA-256(TPMT_PUBLIC bytes)` (34 bytes). **Why restricted:** a restricted signing key signs only digests
     the TPM itself produced, so no caller can have the AK sign bytes that merely begin with `TPM_GENERATED_VALUE`.
     Whether the AK really sits in the TPM holding the endorsement key is row 4's to prove (EK chain and credential
     activation, qualify in M0). **The first `Tpm20QuoteV1` qualification row needs this binding** (nv-stx's #421
     review).
2. **Claims** (§3.6 registry):
   - `device.identity` is HardwareMeasured only when the EK chain reaches a pinned root of an admitted
     `HardwareClass`.
   - `device.firmware.measurements` and `measured_boot.*` are HardwareMeasured only for PCRs a qualified boot chain
     covers; any other PCR has `Coverage::Unknown` and is never a measurement.
   - Two keys are proposed: `device.platform_attestation` (RuntimeObserved, Collector: `tpm2-local` or `nitrotpm`)
     and `host.instance_identity` (RuntimeObserved, Collector: the EC2 instance identity document's digest). They
     join §3.6, the registry and the code in one change, because CT-ID-02's document oracle parses §3.6.
   - The EC2 instance identity document is provenance, never device identity or a measurement.
3. **`HardwareClass` rows** are keyed by SEAM-19 host class and platform:
   - a bare-metal TPM model with its firmware floor;
   - an EC2 instance family with its NitroTPM version.
   - INV-ID-43 exactness binds: an unlisted TPM or instance family gets `ID_UNSUPPORTED_EVIDENCE_FORMAT`.
4. **`MK` on a generic production host** is TPM-resident and non-exportable (OD-ID-27, recommended default).
   - Its fingerprint is bound to the EK in the enrollment record (AdministratorAuthorized).
   - The file-backed `MK` (OD-ID-14) stays the `bluefield` and generic-development rule.
5. **Unchanged rules:**
   - Production needs current `Tpm20QuoteV1` device and service decisions (INV-ID-01).
   - `prod` and `dev-*` stay apart (INV-ID-17).
   - The signer never admits its own node (INV-ID-02, INV-ID-41).
   - No NVIDIA evidence is claimed (INV-ID-36, INV-ID-52).
6. **Separation is reported, not implied.** A generic host has no DPU boundary: the host OS and its root user are
   inside the trusted computing base of every role on it. Decisions, `nv-stxctl` and telemetry report
   `separation = host` (`dpu` on a card), and never present a generic host as a BlueField-equivalent boundary.
   `separation` is never a metric label. (0.12) The KMS custody report's bytes for it are SEAM-15
   `KeyTransportReport v2` field 16. (0.17) A decision's bytes for it are §3.10 key 22 (1 `dpu`, 2 `host`).
8. [PROPOSED] (0.12, D35.2 addendum) **The trust root is recorded.** A generic-host device decision records the root
   its evidence chained to: `trust_root` = `tpm-vendor` (a bare-metal TPM's EK chain to its vendor root) or `aws`
   (NitroTPM). The admitting `HardwareClass` row already separates them; recording it in the decision makes it
   visible to every consumer, including custody reports (SEAM-22 §3.25.1, 0.12). On EC2, AWS is inside the trusted
   computing base. NitroTPM evidence says "AWS says this instance booted this image", and nothing reports it as
   independence from AWS. (0.17) The field's bytes are §3.10 key 23 (1 `tpm-vendor`, 2 `aws`), never present with
   `separation = dpu`. The
   threat model behind items 6 and 8 is `PLANS/implementation/notes/D35.2-addendum-threat-model-credential-custody.md`
   §1 (T1-T8; T3 cloud operator, T4 host root). (0.15) The value exists from verification on:
   `evidence::TrustRoot` (not feature-gated so the KMS can name it; (0.25) neutral Rust names `HardwareVendor` for
   code 1 / `tpm-vendor` and `CloudProvider` for code 2 / `aws`, codes and text forms unchanged), reported by the chain
   step and returned in `VerifiedEvidence.trust_root`; a format whose table row sets `needs_trust_root` (code 4)
   without one fails row 4. SEAM-22's member custody decision reads it (SEAM-22 §3.25.1, 0.13).
7. **Evidence class.** Generic-host production evidence (CT-ID-54..57) is its own class (SEAM-01 §3.22). It never
   satisfies a card row, and a card result never satisfies it.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| §1: the seam "admits a BlueField card and each service role on it to production work" | As written | Admits a generic-host node and its roles only into the development trust domain, until D35.2 [ARCH] (MVP §24 L1776) |
| §3.1 card management key `MK`, file-backed under OD-ID-14 (closed) | As written | Unchanged: the file-backed key works on a generic host (0600 under the role uid on the host's root filesystem). No hardware key protection is claimed, as on the card [PROPOSED] |
| §3.1 device hardware identity, "NVIDIA device (SPDM responder)" | As written | None. A generic host has no NVIDIA device identity, and nothing reports it as NVIDIA-attested (INV-ID-36). A generic production device identity is OD-ID-26 [ARCH] (MVP §24 L1775, L1776) |
| §3.8 `EvidenceFormat` `Bf3SpdmRedfishV1` and `Bf4Pending`; the pinned NVIDIA attestation roots (§3.4, verifier bundle section) | As written | `DevelopmentNone`, and (0.13) `Tpm20QuoteV1` (§3.27.1 item 1) once a qualified `HardwareClass` row admits it. The NVIDIA formats and roots are never used for a generic host, and the admission table refuses such a row (INV-ID-52, §3.8) [ARCH] (MVP §24 L1776) |
| INV-ID-07 and INV-ID-43: no production admission without an admitted evidence format and an exact `HardwareClass` row | As written | Binds unchanged. No `HardwareClass` row exists for either generic host class, so a generic host is never production-admitted [ARCH] (MVP §24 L1776) |
| INV-ID-45 and INV-ID-17: development admission never yields `HardwareMeasured` or `prod`; production rejects `dev-*` and `mode = development` | As written | Binds unchanged. Every generic-host decision is a development decision, and a generic node never joins a production trust domain [ARCH] (MVP §24 L1776) |
| INV-ID-01: no production credential, grant, capability or key lease before current device and service decisions | As written | Binds unchanged. With no production device decision, a generic host gets no production key lease; the KMS side is SEAM-22 §3.25 [ARCH] (MVP §24 L1776) |
| INV-ID-02 and INV-ID-41: the signer never admits its own card or requester | As written | Unchanged, reading "card" as "node". `nv-stx-verifier` runs on a generic host only as a development process for `DevelopmentNone` admission (SEAM-19 §3.28.1) |
| `nv-stx-frontend` "on an admitted BlueField" (§2, §3.1, §3.20) | As written | Reads "on a node admitted under `DevelopmentNone`", development only, until D35.2 [PROPOSED] |
| §3.22 restore "without the original BlueField card" | As written | Reads "without the original node" |
| Dedicated KMS card admission (restricted host-isolation mode, IOMMU/DMA, BMC/RShim controls; §9) | As written | Not applicable. A generic host runs only the colocated development KMS (SEAM-22 §3.25) [ARCH] (MVP §24 L1776) |
| §3.26 reserved confidential-phase constraints | As written | Unchanged. D35 adds no confidential profile on generic hosts |
| §9 stage rows and the fsp01 "can and cannot prove" table; real-card CT-ID rows (CT-ID-04 BF3 SPDM evidence included) | As written | Card rows are unchanged, and BlueField `NOT_AVAILABLE` rows stay open (D35.5). Generic-host results form their own evidence class and never satisfy a card, multi-card or NVIDIA-evidence row [ARCH] (MVP §24 L1777, L1779; SEAM-01 §3.22) |

## 4 Invariants

| ID | Invariant | Tag |
|---|---|---|
| INV-ID-01 | No production service credential, namespace grant, scoped capability or key lease is issued to a role before its device and service admission decisions are current | [ARCH] (MVP §18 L1323; §17 L1202; ADMIN §1.1 L46; §9.3 L295) |
| INV-ID-02 | No verifier decision ever admits the node that hosts the signing member, and no acceptance verdict is accepted from outside the verifier's own worker | [ARCH] (MVP §3 L169, L274; ADMIN §1.1 L46; ADMIN §9.4 L314) |
| INV-ID-03 | nv-stx-agent never signs, issues or forwards an admission decision of its own making; it only relays evidence and CSRs | [ARCH] (MVP §3 L170) |
| INV-ID-04 | Every claim carries exactly one class (HardwareMeasured, AdministratorAuthorized, RuntimeObserved) fixed by the registry; no code path upgrades a class; agent-reported digests are RuntimeObserved | [ARCH] (MVP §3 L262; CONF §5.7 L261) |
| INV-ID-05 | Node↔device association and service/role/namespace bindings appear as AdministratorAuthorized unless a qualified hardware measurement covers them | [ARCH] (MVP §3 L274) |
| INV-ID-06 | Evidence is accepted only if its signed nonce equals an unexpired, unused challenge issued for that node; an HTTP success from the BMC is never evidence | [ARCH] (MVP §3 L266; CONF §5.7 L266; MVP §18 L1323) |
| INV-ID-07 | A hardware class without an admitted evidence format (BF4 until its schema and fixtures exist) cannot be production-admitted; BF3 mappings are never applied by analogy | [ARCH] (MVP §3 L272; CONF §5.7 L259) (`bluefield` profile as written; it binds `generic-host` too, whose host classes have no admitted format, §3.27) |
| INV-ID-08 | A service decision binds one service key (SPKI digest); every use requires proof of possession of that key; a decision alone is never accepted as a bearer token | [ARCH] (MVP §3 L268, L276; CONF §5.7 L264) |
| INV-ID-09 | A service decision's validity never exceeds its device decision's validity or its certificate's validity; nothing extends validity on timeout | [ARCH] (MVP §3 L278; CONF §5.7 L275) |
| INV-ID-10 | A known revocation stops new grants as soon as the consumer applies the feed entry; feed staleness beyond `identity.feed.max_staleness_s` stops new key leases and new admissions | [ARCH] stop immediately (MVP §3 L278); staleness bound [PROPOSED] |
| INV-ID-11 | Admission expiry or revocation drains and fences the affected role, including outstanding RDMA, and never deletes replicas or rewrites membership or quorum | [ARCH] (MVP §3 L278; CONF §5.7 L276; MVP §18 L1323) |
| INV-ID-12 | Identity floors (key epoch, binding/credential/admission generations, consumed claims, development epoch, trust-bundle and feed generations) never decrease; a decrease keeps the node management-only | [ARCH] floors preserved (ADMIN §1.1 L36, L38; PDE §3 L58; MVP §20 L1420); field list and management-only reaction [PROPOSED] |
| INV-ID-13 | `NodeId` is immutable for the life of a card, across key rotation, development mode, core upgrade, package removal and console unbinding; replacement cards get a new `NodeId` | [ARCH] stable logical node identity (MVP §3 L256; PDE §3 L58; ADMIN §9.5 L344); a new `NodeId` for a replacement card is [PROPOSED], consistent with MVP §17 L1202-L1203 (no inherited trust; new identities for replacement media) |
| INV-ID-14 | The card management private key and every service private key never leave their card; no API, log, diagnostic, bundle or support export contains them | [ARCH] (MVP §15 L1017; DIST §3 L85, L92; ADMIN §1.3 L70) |
| INV-ID-15 | Console registration confers only delegated management actions: no production attestation, cluster membership, service role, tenant grant or data key | [ARCH] (MVP §15 L1023; DIST §3 L88; ADMIN §1.3 L68) |
| INV-ID-16 | Enrollment authorizations are single-use, expire, are bound to the card key, intended console and fresh request, and code knowledge alone cannot claim a node | [ARCH] (MVP §15 L1023; ADMIN §1.3 L63, L68; MVP §18 L1340) |
| INV-ID-17 | Production verifiers, services and nv-stx-kms reject every credential or decision of a `dev-*` trust domain and every decision with `mode = development` | [ARCH] isolation of development from production (MVP §20 L1536; PDE §3 L64; ADMIN §9.5 L336); trust-domain mechanism [PROPOSED] |
| INV-ID-18 | Development mode is entered only by the privileged card-local command, after production service decisions and key leases are fenced; no remote path changes the mode | [ARCH] (PDE §3 L56, L58; PCFG L197; MKT L525) |
| INV-ID-19 | Leaving development mode returns production readiness only after MK recovery rotation, restoration of verified artifacts and fresh device and service admission | [ARCH] (MVP §3 L256; PDE §3 L68; §8 L168; ADMIN §9.5 L344) |
| INV-ID-20 | TLS, peer authentication, target identity, credential generation and replay protection are enforced in every mode; there is no insecure-TLS or anonymous option | [ARCH] (PDE §3 L62; DIST §2.1 L55; MKT L29) |
| INV-ID-21 | TLS 0-RTT early data is refused on every endpoint profile of this seam | [ARCH] (MVP §12 L868; §10 L730; MKT L432) |
| INV-ID-22 | Endpoint TLS keys, session tickets and connection bindings belong to exactly one namespace; resumption and coalescing never cross namespaces; certificate coverage is never authorization | [ARCH] (MVP §12 L854, L866; §3 L155) |
| INV-ID-23 | HTTP authority on every request (and every HTTP/2 stream) resolves to the same endpoint and namespace as the TLS binding | [ARCH] (MVP §12 L866; §18 L1305) |
| INV-ID-24 | Endpoint private keys are held only by admitted nv-stx-lb members serving that endpoint; never by HAProxy, plugin workers, telemetry, backup or client GPU workloads | [ARCH] HAProxy (MVP §12 L870) and client GPU workloads (MVP §19 L1394); keys bound to endpoint/namespace policy (MVP §12 L866); exclusion of plugin workers, telemetry and backup [PROPOSED] (plugin-worker context: MKT §14 L673) |
| INV-ID-25 | nv-stx-lb holds no `meta`-plane credential; only the CP-019 broker inside admitted nv-stx-storage processes and TiKV/PD hold `meta` identities (the SEAM-03 OD-MD-09 default; option (b) would add `nv-stx-provider@cp-023`, §3.1) | [ARCH] (MVP §12 L880; §6 L385); placement [PROPOSED] (SEAM-01 INV-WS-13) |
| INV-ID-26 | Local plugin workers never receive a service key, service certificate, secret ring or host credential | [ARCH] (PCFG L81; MVP §6 L428) |
| INV-ID-27 | Device admission, service identity issuance and signed control policy work with nv-stx-kms absent; the verifier holds no key-custody credential and the KMS issues no identity | [ARCH] (MVP §3 L218, L274; §10 L663; §18 L1342) |
| INV-ID-28 | KMS members are admitted before replication or unseal, software-profile keys replicate only to admitted members over the required PQ channel, and every lease acquisition/renewal re-checks recipient identity, device admission and revocation | [ARCH] (MVP §3 L269, L276; §10 L663, L680) |
| INV-ID-29 | Hybrid key establishment and classical certificate authentication are reported as separate properties; no report claims PQ authentication for a classical chain | [ARCH] (MVP §10 L726; §3 L280; CONF §7 L322) |
| INV-ID-30 | A negotiated security profile weaker than the required one is rejected, never silently downgraded | [ARCH] (MVP §20 L1526; §10 L730) |
| INV-ID-31 | Admission and peer verification run at session establishment and renewal, never per S3 operation, per chunk or per transfer window on a completion thread | [ARCH] (MVP §3 L276, L278; §20 L1524; CONF §10 L357) |
| INV-ID-32 | Untrusted evidence and CSR parsing runs only in the verifier worker process, which holds no signing key | [PROPOSED] |
| INV-ID-33 | Reference-set, policy and trust-bundle changes carry an authenticated security-administrator approval; local login or console break-glass cannot bypass admission | [ARCH] (MVP §15 L1073) |
| INV-ID-34 | A replacement card never inherits a failed card's trust from copied state; a returning old node stays quarantined until generations reconcile | [ARCH] (MVP §17 L1202, L1208; ADMIN §9.4 L319) |
| INV-ID-35 | Audit records of admission store digests and claim summaries, never keys or plaintext; raw evidence and device identifiers need a separate grant | [ARCH] (MVP §16 L1095) |
| INV-ID-36 | No process or external client is labelled an independently hardware-attested enclave; S3 clients, HSMs, HAProxy and browsers are never reported as NVIDIA-attested | [ARCH] (MVP §3 L260, L280; §18 L1323) |
| INV-ID-37 | Unknown critical fields in decisions, bundles, feeds or certificates cause rejection; a baseline implementation never accepts an unsupported stronger (confidential) profile | [ARCH] (MVP §4 L333; §23 L1688) |
| INV-ID-38 | Console HA replicas present one logical console identity; a card has at most one active console owner; rebinding needs current-owner transfer or authorized local recovery | [ARCH] (MVP §3 L242; §15 L1025; ADMIN §1.3 L68; DIST §3 L96); ADMIN and DIST call single ownership the default; for M0-M3 it is absolute (OD-ID-22 closed, operator decision, 31 October 2026 (D16)) |
| INV-ID-39 | Bootstrap and claim credentials authorize only enrollment and node-management actions; node-maintenance sessions cannot become cluster or tenant sessions | [ARCH] (ADMIN §1.1 L34; §3.1 L116; PCFG L56) |
| INV-ID-40 | Verifier members are admitted only by already trusted peers plus an independently authorized security-administrator bootstrap; two new members cannot admit each other | [ARCH] (MVP §3 L274; CONF §5.7 L278) |
| INV-ID-41 | No verifier member's signer issues the device decision for its own card or the `svc` leaf of its own listener; the first member serves only with root-signed bootstrap artefacts until another member issues them | [ARCH] no self-approval (MVP §3 L169, L274; ADMIN §1.1 L46); mechanism [PROPOSED] |
| INV-ID-42 | TLS, peer authorization, authentication and signed control records are enforced independently of data-at-rest transforms; removing CP-011 or the data KMS never disables them | [ARCH] (MVP §10 L631, L647; MKT L760; CPD L55; ADMIN §3 L97) |
| INV-ID-43 | A hardware class is admitted only by exact SKU/PSID, execution mode and firmware/BSP row; no capability is granted by product-family name | [ARCH] (CONF §1 L23; MVP §19 L1394); row key [PROPOSED] |
| INV-ID-44 | Before device admission the verifier accepts only `OpenChallenge`/`SubmitEvidence` for the caller's own `NodeId`, authenticated by the administrator-associated `MK` fingerprint; every other verifier method needs a `svc` identity | [ARCH] basis (MVP §3 L274); mechanism [PROPOSED] |
| INV-ID-45 | Development admission never produces a `HardwareMeasured` claim or a `prod` decision; mocks and fixtures never satisfy attestation integration acceptance | [ARCH] (MKT L553; PDE §1 L17) (`bluefield` profile as written; it binds `generic-host` too, which is admitted only as `DevelopmentNone`, §3.27) |
| INV-ID-46 | KMS-profile TLS resumption requires an admitted fresh hybrid key exchange, and KMS session tickets are invalidated on relevant policy/identity changes | [ARCH] (MVP §10 L730) |
| INV-ID-47 | After a planned update, platform lifecycle operation, node recovery or provider restore, data readiness returns only after current device/service admission succeeds | [ARCH] (MVP §3 L212, L278; ADMIN §9.7 L366; MKT L712; CPD L49, L253) |
| INV-ID-48 | A `frontend` certificate (a `svc` leaf with role `frontend`, or an operator certificate under a `planes["frontend"]` anchor) is accepted only on `lb.readiness` (SEAM-12 0x0012), authorizes only readiness reads and never carries a customer TLS key | [ARCH] restricted readiness endpoint separate from public S3; HAProxy holds no customer TLS keys (MVP §12 L858, L870); mechanism [PROPOSED] |
| INV-ID-49 | A `KmsAdminAssertion` (`authz-assertion`, §3.19.1) is signed only with the current `svc` leaf `agent` of the KMS card itself (`authority` = node) or a `svc` leaf `storage` (`authority` = cluster). nv-stx-kms rejects any other role, another node's `agent`, a chain outside its current `svc` issuing CAs, a revoked or expired leaf, another trust domain, and an assertion that outlives its leaf. This use adds no ring, key or certificate | [ARCH] service identity for control requests with proof of possession; recipient identity and admission checked before key release; no self-approval (MVP §3 L268, L269, L274; NVI §2 L91); signer set and mechanism [PROPOSED] (SEAM-14 OD-AUZ-27) |
| INV-ID-50 | A secret ring travels only inside a signer-signed HPKE envelope addressed to the recipient's ring-recipient key (§3.12, §3.19). That key opens ring envelopes and does nothing else. The `svc` leaf key never performs ECDH or opens an envelope, and the recipient installs a generation only after the signer's signature verifies, the envelope opens, and the generation exceeds the installed one, which is persisted across a process restart | [ARCH] secrets use protected references and delivery channels (MVP §15 L1027); key release checks recipient identity and device admission (MVP §3 L269); suite, implementation and key separation [PROPOSED] (OD-ID-24) |
| INV-ID-51 | An audit batch (`audit-seal`, §3.19.2) is signed only by the `svc` leaf of the stream's registered sealer role on the sealing node (`storage` for MD-backed streams, an admitted `agent` for the host journal, (0.8) `kms` for the KMS store K1; another role's leaf fails check (iii)), only over SEAM-18's domain-separated `seal_input`, and only while that leaf is valid at the sealer's clock; a reader judges the leaf at `sealed_unix_ns` with the batch's clock interval, so the batch stays verifiable after the leaf expires, an unqualified time is never a pass, and a revocation effective after sealing is reported, never re-judged | [ARCH] integrity-protected audit batches (MVP §16 L1091); signer set, encoding and after-expiry rule [PROPOSED] (SEAM-18 OD-TEL-14; CT-TEL-10) |
| INV-ID-52 | A generic-host device decision never claims NVIDIA evidence, a `bluefield` `HardwareClass` never admits a TPM quote, and a generic `HardwareClass` never admits NVIDIA evidence; a generic node reaches production only through `Tpm20QuoteV1` (§3.27.1). (0.13) Enforced when an admission row is added: a row whose format is not one of its class's profile is refused (§3.8). (0.25) The profile is read from the static format table (§3.8 "Evidence formats"), never from a provider's declaration | [ARCH] D35.2 (MVP §24 item 2; INV-ID-36) + [PROPOSED] format (0.11) and enforcement point (0.13) |
| INV-ID-53 | (0.15) A `Tpm20QuoteV1` is accepted only when its `qualifiedSigner` equals the TPM name of the attestation key that verified it, with name and point derived from one AK public area v1 (a restricted, fixedTPM, fixedParent, sensitiveDataOrigin, non-decrypting P-256 ECDSA signing key), and only when its chain names the root it reached (§3.27.1 items 1 and 8) | [ARCH] fresh, device-bound evidence (MVP §3 L266; §18 L1323; MVP §24 item 2) + [PROPOSED] binding (0.15) |
| INV-ID-54 | (0.21) A management client authenticates `agent.mgmt` only by the administrator-approved `(NodeId, MK fingerprint)` pin. The server presents exactly `[MTK leaf, MK certificate]`. The fingerprint is recomputed from the pinned `NodeId` and the presented MK key, and the leaf is verified under that key alone (serverAuth, ECDSA P-256 SHA-256, valid at the handshake time). No CA store, operating-system trust store or host name replaces or widens the pin, and `MTK` never leaves the agent's key store (§3.12 profile `mgmt`, §3.13) | [ARCH] pinned node identity (ADMIN §1.1 L25) + [PROPOSED] chain, pin and checks (0.21) |
| INV-ID-55 | (0.22) A channel-binding proof verifies only as the proof of the side that made it. Each verifier rebuilds `transcript_v1` itself with the signer's side and trust-bundle generation in this session, never a side or transcript taken from the message, so the acceptor's HELLO_ACK proof is never accepted as the initiator's HELLO_FINISH proof, nor the reverse; and the acceptor accepts no capability or REQUEST before the initiator's proof verifies (§3.14 "Proof order and domain separation") | [ARCH] proof of possession (MVP §3 L268) + [PROPOSED] order and separation (0.22) |
| INV-ID-56 | (0.22) The unsigned admission-signers file is a development trust root only: it is decoded only in a build with feature `bed-files` (enabled by nv-stx-lb's or nv-stx-storage's `bed-file-identity`, 0.23), and a file whose `trust_domain` is not `dev-<id>` is refused. It never carries or stands in for a `prod` root, and the decision it verifies is never `production` (§3.15a) | [ARCH] dev isolated from prod (MVP §20 L1536) + [PROPOSED] the file and its rules (0.22) |
| INV-ID-57 | (0.23) In a bed nvrpc/1 session each side admits its peer only after the five symmetric checks of §3.15a, first failure wins: the peer's `service_cert_chain` verifies to the side's own `trust_bundle` with the peer's usage (acceptor serverAuth, initiator clientAuth); its decision verifies bound to that leaf's key; the decision's role equals the HELLO role and one the side accepts; the HELLO `admission_ref` names that decision; and the peer's proof verifies with the peer's side over a transcript whose peer endpoint comes from the verified decision and whose transport binding comes from `SO_PEERCRED`. A refusal sends `SESSION_ERROR` and closes with no `Ready` and no capability key; the system clock is used only in a `bed-file-identity` build | [ARCH] wrong chains, roles and audiences rejected (MVP §18 L1323), proof of possession (MVP §3 L268) + [PROPOSED] the bed form (0.23) |
| INV-ID-58 | (0.24) An "owned by this process" check fails closed, through one reader. Every first-party check (the key store's directory and key files, other private-key files, `SO_PEERCRED` peers, (0.32) the unix binder's directories and socket inodes) takes the effective uid from `nv_stx_net::proc_ids` (the second `Uid:` field of `/proc/self/status`) and never reads its own. It refuses when that uid equals `/proc/sys/kernel/overflowuid`, whatever the owner, or when either file cannot be read or parsed, so a process in an unmapped user namespace never accepts a file or peer it cannot prove is its own (§3.5 item 1). SEAM-01 CT-WS-64 refuses another raw reader in product code; that check is a heuristic on literals, names and field writes (with the files product code pulls in through `include!` or `#[path]`), not a security boundary, and its named evasions are listed in SEAM-01 §3.21 | [ARCH] private keys never leave the role's store (INV-ID-14) + [PROPOSED] the reader and the fail-closed rule (0.24) |
| INV-ID-59 | (0.25) Which deployment profile admits an evidence format, whether its challenge carries a selector, whether its signed bytes must name their signer and whether its chain must name a trust root are read only from this seam's static format table (§3.8 "Evidence formats"), never from a provider. A provider's registration that disagrees with the table's owner or profile is refused (the fail-closed rule itself is SEAM-16 INV-EXT-83, not restated here). A challenge request names its own format as provider, carries a 1-256-byte selector exactly when the row says so, and is built through the checked constructor; a v1 challenge is refused. Row 6 and the INV-ID-53 checks stay in the core pipeline | [ARCH] hardware evidence adapters stay separate per platform (CONF §7 L316); required provider failure makes operations unavailable (MVP §20 L1448) + [PROPOSED] the table, its columns and challenge v2 (0.25; operator directive of 3 November 2026 "Make sure any TPM integration is via a plugin", XO rulings of 3-4 November 2026) |
| INV-ID-60 | (0.30) An identity-floor advance in a batch whose every record is Recovery-class (§3.3 item 8) is admitted at the host-journal audit share's `mutation-floor` and `recovery-floor`, with its own audit record in the batch (the batch's own `0x0040` and `0x0042` records do not change its class). (0.32) A revoke or unregister that changes nothing writes no state batch (its attempt's one J1 `AuditOnly` event, §3.3 item 8, carries no state record), and no writer offers `0x0040`, `0x0042` and `0x0100` alone as `Teardown`; a batch that carries no floor change of a `Recovery` row is never Recovery-class, whatever operation writes it. Every other advance is refused there with `TEL_AUDIT_RESERVE_FULL` before any side effect, and the floors are unchanged. No request field selects the class, and the exemption never lifts the store's budget. The tiers govern only the durable write: every entry of a verified revocation-feed message is enforced in memory on receipt, and while a durable advance is refused no installed entry leaves the in-memory set; a verified trust bundle's narrowings are likewise enforced on receipt, and its additions only with a committed advance. Feed order (§3.16 rule 1) is checked against the in-memory generation, never the lagging durable floor, and no message or bundle below the in-memory generation is accepted; after a restart no delta is applied before a verified snapshot, and until then rule 3 treats the feed as stale and no check reads the missing set as empty. (r10, r11) That first snapshot is a fresh quorum read: the union, at their highest generation, of fresh snapshots from ⌊n/2⌋ + 1 of the n `verifier_members` of the newest root-signed bundle obtained, each answer counted once per member and only over that member's own session under its own usable feed-signing key, repeated over the voters of each newer bundle announced (an announcement is discarded only when a quorum answers that no such bundle exists); each answer's entries are enforced on receipt, and nothing else moves before the quorum. So one lagging or compromised member, a replaced one included, cannot drop an applied revocation across a restart; a majority of the voters doing so, a voter set that differs from the journal's commit configuration, and a compromised signer jamming the generation are OD-ID-03's residuals | [ARCH] explicit reserve-full behaviour, "rejecting audited mutations while preserving permitted reads and administrator recovery access" (MVP §16 L1195); "Known revocation stops new grants immediately" (MVP §3 L278) + [PROPOSED] the owning seam recording each exemption (SEAM-18 §3.9, OD-TEL-03) and the classification table (nv-stx's ruling on #680, 5 November 2026) |
| INV-ID-61 | (#1135) The storage-to-PD/TiKV link is mutual TLS with a `meta` leaf, except where every PD endpoint is a loopback IP and PD and every TiKV run on the same host. Only then may nv-stx-storage's CP-019 reach them without TLS (`metadata.tikv_link = "loopback-plaintext"`, SEAM-19). A plaintext dial to any non-loopback address, including a TiKV store address PD returns, is refused before a channel is built (vendor patch 0002). A configuration that asks for plaintext with a non-loopback PD endpoint is refused at parse. A loopback-plaintext deployment carries no meta-plane authentication on that link. It is a single-host bed profile, never a multi-node or production profile. | [PROPOSED] (operator ruling q40, 7 November 2026; #1135) |

## 5 Versioning and compatibility

1. [PROPOSED] `SEAM_VERSION` exists only in `crates/nv-stx-identity` and equals this document's version
   (`services/nv-stx-verifier` owns no seam, SEAM-01 §3.2). Every signed record has a `version` field; every certificate profile has an ID (`svc-v1`, ...).
2. [ARCH] Older nodes reject unknown required profiles or capabilities rather than strip fields or pick a weaker
   implementation (MVP §4 L333). [PROPOSED] CBOR maps carry `extensions` with per-key `critical`; unknown
   critical ⇒ reject; unknown non-critical ⇒ preserve and ignore. Unknown X.509 critical extensions ⇒ reject.
3. [ARCH] Evidence adapters are versioned with pinned references (MVP §3 L272). [PROPOSED] A new NVIDIA firmware
   or evidence format is a new `(EvidenceFormat, format_version)` row plus a reference set; existing decisions stay
   valid to their expiry; refresh after the policy change uses the new row.
4. [ARCH] M0 freezes the console enrollment trust contract (MVP §21 L1566; DIST §6 L153). [PROPOSED] Enrollment
   identity fields (§3.6) and the fingerprint format are frozen at M0; additions are optional fields only.
5. [PROPOSED] Algorithm migration (for example ECDSA → ML-DSA for `pqc-authenticated-kms`, M2) runs as dual
   issuance: the trust bundle carries both CA algorithms; leaves are issued with the new algorithm for roles whose
   peers advertise support; a profile requiring the new algorithm rejects old leaves only after every peer has
   been re-issued. [ARCH] Existing deployments retain their declared trust profile until a qualified explicit
   migration (MVP §21 L1578).
6. [ARCH] Later changes to the Section 4 contract decisions update the architecture plan and companion contracts
   in the same change (MVP §4 L349); [PROPOSED] such a change also bumps this document and its schemas.
7. [PROPOSED] Next-phase extension (C1 freeze of `AttestationProvider`, `AdmissionPolicy`, `EndpointIdentity`
   [ARCH] (COV L240)): confidential admission is a separate decision kind (`kind = 3`) with its own audience;
   baseline consumers that see `kind = 3` without support reject it; baseline decisions are never reinterpreted
   as confidential [ARCH] (COV L241; CONF §1 L17).

## 6 Failure semantics

### 6.1 Error codes (registered in `schemas/errors/id.v1.toml` with SEAM-20)

Kind is a SEAM-20 §3.3 `ErrorKind` public code and Retry a SEAM-20 §3.10 `RetryClass` (registry default); rows
that SEAM-20 §3.6 seeds (`ID_ADMISSION_EXPIRED`, `ID_ADMISSION_REVOKED`, `ID_EVIDENCE_STALE`,
`ID_SELF_APPROVAL_FORBIDDEN`, `ID_VERIFIER_UNAVAILABLE`) use the seed's kind and retry. This seam raises `ID_*` codes
only for identity failures (certificates, admission, evidence, floors, peer and endpoint-identity validation);
endpoint misdirection and SNI selection use SEAM-12's codes (§3.18 rule 4).

| Code | Meaning | Kind | Retry | Typical surface | Tag |
|---|---|---|---|---|---|
| `ID_CERT_CHAIN_INVALID` | chain does not reach an allowed CA of the plane, or CA retired | `unauthenticated` | `no` | TLS alert, session closed | [PROPOSED] |
| `ID_CERT_EXPIRED` | outside validity ± skew | `unauthenticated` | `after_change` (after renewal) | TLS alert | [PROPOSED] |
| `ID_TIME_UNTRUSTED` | local trusted time unavailable (SEAM-06) | `freshness_unavailable` | `backoff` (after time recovers) | readiness false | [PROPOSED] |
| `ID_TRUST_DOMAIN_MISMATCH` | `dev` vs `prod` or wrong cluster | `unauthenticated` | `no` | session closed | [PROPOSED] |
| `ID_ROLE_MISMATCH` / `ID_AUDIENCE_MISMATCH` | wrong role, qualifier or audience | `permission_denied` | `no` | session closed / KMS deny | [PROPOSED] |
| `ID_ADMISSION_MISSING` | no current decision presented | `permission_denied` | `after_change` (after admission) | session closed; role not ready | [PROPOSED] |
| `ID_ADMISSION_EXPIRED` / `ID_ADMISSION_REVOKED` | decision past `not_after`, or revoked | `fenced` | `no` (an expired role renews through §3.16, not by retrying the request) | session closed; role not ready | [PROPOSED] (SEAM-20 §3.6 seed) |
| `ID_DEVELOPMENT_MODE_FORBIDDEN` | development identity or mode where production is required | `permission_denied` | `no` | deny | [PROPOSED] |
| `ID_KEY_POSSESSION_FAILED` | CSR, forwarder or channel-binding proof, or `authz-assertion` signature (§3.19.1), invalid; (0.32, once SEAM-23 OD-CON-29 closes on the binding-floor form) a CSR whose extension digest differs from the one the console recomputes from the request (§3.6); a CSR ring-recipient attribute that is not a valid uncompressed P-256 point or equals the CSR key (§3.12); a secret-ring envelope whose signer signature fails or that the recipient key cannot open (§3.19) | `unauthenticated` | `no` | deny | [PROPOSED] |
| `ID_PROFILE_DOWNGRADE` | negotiated security weaker than profile | `unsupported_feature` | `no` | session closed | [PROPOSED] |
| `ID_EVIDENCE_STALE` | challenge expired | `freshness_unavailable` | `backoff` (new challenge) | deny | [PROPOSED] (SEAM-20 §3.6 seed) |
| `ID_EVIDENCE_REPLAY` | challenge already used | `payload_invalid` | `refresh` (new challenge, once) | deny + audit | [PROPOSED] |
| `ID_EVIDENCE_NONCE_MISMATCH` / `ID_EVIDENCE_SIGNATURE_INVALID` / `ID_EVIDENCE_TASK_MISMATCH` | evidence integrity failures | `payload_invalid` | `no` | deny + audit | [PROPOSED] |
| `ID_EVIDENCE_MALFORMED` | vendor evidence empty, over the §3.8 size limits, or not parseable as the admitted format (includes an HTTP 2xx without a signed response; §3.8 rows 3 and 10) | `payload_invalid` | `no` | deny + audit | [PROPOSED] (XO ruling, 1 November 2026) |
| `ID_REFERENCE_MISMATCH` / `ID_SECURITY_VERSION_BELOW_FLOOR` | measurements not approved | `permission_denied` | `after_change` (after approved change) | deny | [PROPOSED] |
| `ID_UNSUPPORTED_EVIDENCE_FORMAT` | hardware class has no admitted format | `unsupported_feature` | `no` | `Unsupported` state | [PROPOSED] |
| `ID_DEVICE_ASSOCIATION_MISMATCH` | device identity or MK not the inventory association | `permission_denied` | `no` | deny + alert | [PROPOSED] |
| `ID_COLLATERAL_STALE` | NVIDIA chain status or reference manifest older than allowed | `freshness_unavailable` | `backoff` (after collateral refresh) | deny new decisions | [PROPOSED] |
| `ID_REVOCATION_FEED_STALE` | consumer feed older than `identity.feed.max_staleness_s` | `freshness_unavailable` | `backoff` (after feed catch-up) | deny new grants | [PROPOSED] |
| `ID_SELF_APPROVAL_FORBIDDEN` | subject is the signer's own node or requester | `permission_denied` | `no` | deny + audit | [PROPOSED] (SEAM-20 §3.6 seed) |
| `ID_FLOOR_ROLLBACK` | a stored or presented generation is below the floor; (0.32, once SEAM-23 OD-CON-29 closes on the binding-floor form) for a re-authorization, a binding that a held `ConsoleBinding` revocation entry covers, at its clamped bound (§3.16 "The `ConsoleBinding` subject", rules 2 and 3); a new binding's generation that is not the card's reservation is SEAM-23's `CON_OWNER_CONFLICT` (rule 1), not this code | `fenced` | `no` | management-only; recovery. Exception: a §3.19 secret-ring envelope below the installed ring generation is refused alone (audited) and the role keeps its installed generation and readiness. (0.32, once SEAM-23 OD-CON-29 closes on the binding-floor form) Exception: a redeem whose re-authorized binding a `ConsoleBinding` entry covers is refused alone: the claim fails, no state record is journalled (the refusal is an audit-only event), the received credential is dropped, and the node keeps its state and readiness (the generation comes from the console, outside the card's trust boundary). (0.32) [PROPOSED] This check (§3.16 rule 2), and rule 1's `CON_OWNER_CONFLICT` refusals, run before the batch and refuse at every tier, effect `none`. The audit event follows `AuditOnly` admission, so `recovery-floor` refuses it. A refused or failed audit write changes neither the refusal nor its code | [PROPOSED] |
| `ID_POLICY_UNAUTHORIZED` | policy/reference/bundle change without security-admin approval | `permission_denied` | `no` | 403 problem document | [PROPOSED] |
| `ID_ENDPOINT_AUTHORITY_MISMATCH` | **Retired** before first use: authority/SNI mismatch is SEAM-12 `NET_MISDIRECTED` (S3 `421`) | - | - | - | Retired |
| `ID_ENDPOINT_UNKNOWN` | **Retired** before first use: unknown or missing SNI is SEAM-12 `NET_TLS_SNI_UNKNOWN` | - | - | - | Retired |
| `ID_VERIFIER_UNAVAILABLE` | no verifier member reachable within deadline | `dependency_unavailable` | `backoff` | renewal retry; role continues to expiry | [PROPOSED] (SEAM-20 §3.6 seed) |
| `ID_VERIFIER_OVERLOADED` | member queue full | `overloaded` | `backoff` (with jitter) | renewal retry | [PROPOSED] |

[PROPOSED] Pre-handshake and handshake failures expose no detail to the remote peer beyond the TLS alert; the
local audit carries the code. Management problem documents (SEAM-17) carry the code and redacted details.

### 6.2 Failure behaviour

| Failure | Behaviour | Tag |
|---|---|---|
| Verifier unreachable | existing decisions continue to `not_after`; renewals retry with backoff; at expiry roles drain/fence; data, replicas and quorum untouched | [ARCH] (MVP §3 L278; §18 L1323) |
| Collateral (NVIDIA manifests, chain status) unreachable | cached collateral used until `identity.collateral_max_age_s`; then new device decisions are denied | [ARCH] bounded offline collateral (MVP §18 L1260; CONF §5.7 L280) |
| BMC evidence collection times out | challenge expires; retry with backoff; no membership or replica change | [ARCH] (MVP §3 L278; CONF §5.7 L276) |
| Revocation feed gap | snapshot fetch; until caught up, `ID_REVOCATION_FEED_STALE` for new grants after the staleness bound | [PROPOSED] |
| Agent crash during CSR relay | service retries; idempotent per CSR digest; no duplicate certificate lineage | [PROPOSED] |
| Signer crash after signing, before reply | journal records the issuance before reply; retry returns the same decision | [PROPOSED] |
| Verifier member loss | other members continue; quorum loss of the journal stops new decisions (fail closed) while existing decisions run to expiry | [PROPOSED] |
| Host journal (floors) corrupt or missing | node stays management-only (maintenance reachable, customer readiness closed); recovery follows independently held policy and identity; never "unclaimed" | [ARCH] (ADMIN §1.1 L36, L46) |
| Clock untrusted on a card (fsp01 boots >1 year behind) | certificate validity cannot be checked: peer sessions refused, role not ready; evidence freshness is nonce-based and unaffected | [PROPOSED] (SEAM-06 time policy) |
| Core restart | floors and NodeId preserved; role keys reused only under §3.12 rules; HELLO advertises a new instance generation | [ARCH] (ADMIN §1.1 L38; MKT L547) |
| Expired renewal mid-RDMA | role drains; outstanding RDMA fenced before buffers reused (SEAM-09) | [ARCH] (MVP §3 L278) |

## 7 Security and isolation

1. [ARCH] The baseline trusts the approved DPU OS, firmware and security administrators and admitted infrastructure
   software (MVP §3 L260; MKT L86). This seam's controls bound what a compromised tenant worker or a stolen
   credential can do; they do not protect against a compromised trusted multi-namespace service, which is a
   baseline TCB failure (MVP §18 L1299). Boot integrity alone does not prevent compromise of a running trusted OS,
   and device attestation does not attest the Rust processes or their runtime key isolation (MVP §10 L692-L693).
   Tenant-installed native code cannot join a trusted process or obtain its credentials (MVP §6 L428).
2. Namespace isolation for identities: [PROPOSED] a service identity names a role, not a namespace; [ARCH]
   per-stream namespace authority comes from the scoped capability and the peer's authorized namespace set (MVP
   §12 L874, L934). A namespace is an independent security domain even within one tenant (MVP §1 L40); trusted
   services may share hardware and processes, but no decision or active buffer authority is reused across
   namespaces (MVP §3 L234), and shared listeners carry explicit namespace identity (MVP §3 L155). Endpoint
   identities are namespace-private (INV-ID-22).
3. What never crosses the seam: private keys (INV-ID-14); root or issuing CA keys outside the signer; secret rings
   to plugin workers, console or TiKV/PD (§3.19); raw device identifiers to telemetry without a grant (INV-ID-35);
   local passwords to the console [ARCH] (DIST §3 L90); host local-password/recovery secrets to external
   providers [ARCH] (ADMIN §3.1 L114); the device polling credential to logs [ARCH] (DIST §3 L86).
4. [ARCH] Workload credentials stay separate from device admission and KMS leases (FUTURE-AI-DATA-CENTER-PLAN §8
   L117; FUTURE-FEATURES FF-001 L60); tenant code cannot mint authority.
5. [ARCH] TLS on control does not encrypt RDMA payloads; fabric confidentiality is a separate selected policy
   applied in both directions, and unsupported mandatory profiles are rejected rather than downgraded (MVP §12
   L956; §20 L1526; MKT L616). Service mTLS here protects control only. Conversely TLS, authentication and signed
   control records stay enforced whatever data-at-rest transforms are selected (INV-ID-42).
6. [ARCH] Development: full core debugging can expose software-held card identity and management keys (PDE §3
   L66); hence recovery rotation at exit (INV-ID-19) and separate development trust domains (INV-ID-17).
7. [ARCH] Card-local development enablement, production signing and confidential admission are distinct: a
   development card cannot satisfy the confidential profile and production admission rejects development state
   (CONF §15.1 L621). Only artifact-signature admission is relaxed in development (CPD L23).
8. [PROPOSED] Pre-authentication budgets: verifier RPC and enrollment endpoints apply per-source and per-node rate
   limits and bounded queues; malformed evidence is rejected at size limits before parsing [ARCH basis] (MVP §18
   L1340; CHECK L66).
9. [ARCH] Confidential extension: the next phase admits every plaintext observer separately and binds recipient
   keys to the live channel; baseline device admission stays distinct from owner confidential admission (MVP
   §12 L876; COV L241; CONF §5.5 L233); see §3.26.
10. [ARCH] Service TLS and device admission keep their own trust contract, separate from user authentication
    (ADMIN §3.1 L128); provider authentication evidence grants no roles, external outage never falls back by
    username, and built-in local accounts and device admission remain independent (COV L163). Node-maintenance
    sessions have a distinct issuer/audience (ADMIN §3.1 L116).

## 8 Performance and resource budgets

[ARCH] No Internet request or hardware attestation per S3 operation (MVP §3 L278); device results are reused for
services on a device (MVP §3 L276); attestation is amortized at launch and bounded renewal, never per chunk,
object read or 30 Hz sample (CONF §10 L357). Admission qualification uses measured refresh/restart load at 64
storage nodes plus KMS/LB roles (MVP §18 L1323). Footprint targets never justify weakening validation or
enrollment/revocation floors (MVP §3 L206); refresh costs appear in the enrolled profile's resource cost (ADMIN
§1.2 L54).

Proposed budgets (to be measured in M0/M3; not achieved numbers):

| Item | Proposed budget | Notes |
|---|---|---|
| Per-session verification (§3.15) on BF3 A78AE | ≤ 2 ms CPU including two ECDSA verifies and one sign | measured on fsp01 in M0. The §3.15 path itself has no card run yet; its primitives were measured on one A78AE core (`evidence/runs/m0-crypto-bench-1/`, 6 November 2026, Pass, medians): ECDSA P-256 verify 85.6 µs and sign 26.2 µs, P-384 verify 405.9 µs, and a full in-memory `kms-mtls-v1` handshake, both sides, 1.85 ms |
| Hot-path `still_valid` | O(1), no allocation, no I/O | INV-ID-31 |
| Agent identity state on disk | ≤ 64 KiB (floors, MK, MTK, certificates) | within the 16 MiB core-state budget (MVP §3 L197) |
| Agent idle cost when enrolled | feed heartbeat every 15 s, two renewals per role per day | below 1 wakeup/s average (MVP §3 L199) |
| Unenrolled agent | zero outbound identity traffic | [ARCH] (MVP §3 L200) |
| Verifier throughput per member | ≥ 10 device verifications/s and ≥ 50 service admissions/s, queue ≤ 512 | restart storm of 64 storage + LB + KMS cards admitted within 10 min (target, M3) |
| Steady refresh load at 64 storage nodes | about 85 devices × 2/day + about 400 role decisions × 2/day ≈ 0.01/s | trivial; dominated by restart storms |
| BMC evidence collection latency | unknown; measure on fsp01 (Redfish task model) | sets `identity.challenge_ttl_s`. Still unmeasured: the 10 November 2026 attempt (`evidence/runs/s0-19-card-cell-20261110/`, `bmc-probe.txt`, `bmc-verdict.txt`) is **NOT_AVAILABLE**, "pre-move address; BMC IP not re-established after the 9 Nov move" (CT-ID-04, OD-ID-13 input) |
| Revocation propagation | feed append to session closure ≤ 5 s at 64 nodes | target |

## 9 Stage applicability

| Stage | Frozen | Built | Qualified / evidence | Tag |
|---|---|---|---|---|
| M0 | Enrollment identity fields and fingerprint format (with CON), trust domains and planes, claim-key registry, decision/feed/bundle CDDL, certificate profiles and URI grammar, peer-binding transcript, `AttestationProvider`/`AdmissionPolicy`/`EndpointIdentity`/`EvidenceSource` signatures, error codes, lifetimes (§3.25); every OD-ID whose "Decide by" is M0 decided (OD-ID-15, OD-ID-17 and OD-ID-23 have other deadlines) | verifier worker/signer prototype; BF3 `EvidenceSource` and `AttestationProvider`; rustls profile builders on the pinned aws-lc-rs | "device-evidence/verifier feasibility", "actual BF3/BF4 device-evidence and enrolled-service association fixtures, hybrid-key negotiation evidence", "exact Arm64 crypto/provider compatibility" (MVP §21 L1570); "freezes ... console enrollment contracts" (MVP §21 L1566; DIST §6 L153); refresh intervals, evidence/collateral age and lease deadlines defined (MVP §3 L278); also "KMS host-isolation and independent recovery evidence" (MVP §21 L1570). M0 exit needs BF4 device-evidence fixtures as well as BF3: the lab has no BF4, so M0 cannot exit on fsp01 evidence alone (OD-ID-15) | [ARCH] |
| DEV-0 | | activation identity in the zero-plugin core; pinned management TLS; identity side of PDK registration over the actual channel; development enable that preserves identity/revocation floors; development-domain identities for lb, storage, TiKV/PD on one card; Unix-domain peer proof | "register with the PDK console over the actual channel. Locally enable development mode only after production drain/separation; preserve identity/revocation floors" (PDE §7 L145); restart recovery keeps `NodeId` and floors | [ARCH] (MVP §21 L1560; PDE §7) |
| DEV-1 | | management credential renewal/revocation on the real channel; identity status in CLI/MCP; reconnect revalidation of node identity, binding and epoch; `/nv-dev-core` matching rules | SSH/OS recovery preserves identity and mode (PDE §8 L165; ADMIN §9.5 L342) | [ARCH] (MVP §21 L1561) |
| DEV-2 | | worker-identity rule for CP-007/CP-008 (no service keys in bucket workers); receipt authorship checked against service identity (MKT L263) | agent-driven loop runs without manual key handling | [ARCH] (MVP §21 L1562) |
| DEV-3 | | CP-019 `meta` client identity, CP-020 publisher identity, CP-005/CP-006/CP-023 and reference `AuthenticationProvider` provider-process identities; development KMS process with `kms` identity | contract changes rerun real consumers | [ARCH] (MVP §21 L1563) |
| DEV-4 | | production trust domain across cards: verifier on other cards, real cross-card admission, KMS member admission, replacement/returning node, revocation with RDMA fencing | "restore verified production state, disable debug access, re-admit identities/roles and run signed admission ... qualification" (PDE §7 L149) | [ARCH] (MVP §21 L1564) |
| M1 | minor additions only | qualified device admission with explicit claim coverage (MVP §21 L1580), authenticated roles, scoped key leases with `hybrid-kms` mTLS; device admission on the 3-4-node BF4 replicated profile, which needs the BF4 evidence format admitted first (OD-ID-15); endpoint identities for 1+1 TLS ingress; `attestation` CLI/API; headless console registration (MVP §21 L1566); profile identity and claim coverage exposed (MVP §4 L345) | "fresh/stale/revoked device-admission and service-authorization tests" (MVP §21 L1571); admission before storing customer data (MVP §18 L1364); enforced hybrid negotiation (MVP §21 L1571) | [ARCH] |
| M2 | ML-DSA certificate profile and dual issuance [PROPOSED] (OD-ID-02; §5 item 5) | `pqc-authenticated-kms`: PQ authentication both directions, ML-DSA key/recovery records | "both-direction PQ-authentication interoperability with no downgrade" (MVP §21 L1572; §10 L728) | [ARCH] |
| M3 | | admission at 8-64 nodes; rolling-upgrade re-admission; verifier HA at scale; BF4 separate, combined and mixed-placement production profiles at measured scale (MVP §21 L1573); optional embedded-BF4 admission when selected | "measured refresh/restart load at 64 storage nodes plus KMS/LB roles" (MVP §18 L1323); M3 scale (COV L48) | [ARCH] |
| C0-C8 | C1: `kind = 3` confidential decisions and contract freeze | next phase (§3.26); C0 exploration may run alongside M0 and adds no confidential-runtime requirement to baseline deployments (MKT L735; MVP §21 L1576) | "C1 handoff freezes ... `AttestationProvider`, `AdmissionPolicy`, `EndpointIdentity`" (COV L240) | [ARCH] |

**What the single fsp01 BF3 (B3220, firmware 32.50.1002, DOCA 3.5.0098, Ubuntu 24.04.4 since 1 November 2026 (D26), Secure Boot enabled, DPU mode) can and cannot prove**

| Provable on fsp01 (label as single-card development evidence) | Needs more hardware |
|---|---|
| Activation: `NodeId`/MK generation, fingerprint display, floors durable across core restart, core upgrade, package removal and development enable/disable (CT-ID-15) | Verifier HA and the bootstrap ceremony with a second member on another card; journal quorum (three cards) (CT-ID-30, CT-ID-31) |
| Identity side of enrollment with the PDK console backend running off card: console pin, CSR proof of possession, code replay and expiry, wrong console, unbind keeps floors, `/nv-dev-core` matching (CT-ID-16..18) | Production verifier admitting a card it does not run on, inside one cluster: needs a second card. On fsp01 the BF3 verification code runs either as an off-card M0 feasibility harness (feature `verifier`) or in the single functional-test verifier process of §3.17; results are development-labelled, nothing is issued for fsp01's own card and nothing in `prod` (OD-ID-17) |
| BF3 SPDM evidence through the card's integrated BMC **if** its firmware exposes the Redfish `ComponentIntegrity` flow (qualify in M0; no firmware update without the operator's go); capture sanitized golden fixtures; measure collection latency to set `identity.challenge_ttl_s` (CT-ID-04, CT-ID-05). **CT-ID-04 / OD-ID-13 latency set, 10 November 2026: NOT_AVAILABLE** ("pre-move address; BMC IP not re-established after the 9 Nov move"; `evidence/runs/s0-19-card-cell-20261110/`, `bmc-probe.txt`, `bmc-verdict.txt`). From fsp01, the route to the recorded BMC address 10.9.2.2 went via `wg0` with no neighbour entry, and no TCP connect to port 443 completed within 3 s; no GET was sent, no credential was read and no other address was probed. No BMC latency exists yet for `identity.challenge_ttl_s` | BF4 evidence of any kind: no BF4 exists in the lab; BF4 production admission stays blocked (CT-ID-36, OD-ID-15) |
| Self-approval refusal: a verifier instance on fsp01 refuses to admit fsp01 (CT-ID-06) | Dedicated KMS card admission: restricted host-isolation mode, IOMMU/DMA, BMC/RShim controls (MVP §10 L665); fsp01 is a shared lab card in a host and does not establish that boundary |
| Service identities and mTLS/Unix-domain sessions between lb, storage, TiKV/PD and a development KMS process on one card; plane separation; revocation closing sessions; expiry draining roles; feed staleness blocking leases (CT-ID-10..14, CT-ID-24..28). **Measured, card ↔ x86_64 halves only (not between product services; `crypto-probe` on the `kms-mtls-v1` builders, card loopback through an SSH forward):** CT-ID-28, an X25519-only client is refused by the KMS-profile card server before any ServerHello (`NoKxGroupsInCommon`, alert 40), in `evidence/runs/m0-key-hybrid-tls-card-workstation-2/` (6 November 2026, Pass) and on the wire in `evidence/runs/ct-key-35-card-wire-capture-20261110/` (10 November 2026, Pass); CT-ID-27, hybrid half, the `NegotiatedSecurity` both sides report on every hybrid session in those runs and in `evidence/runs/m0-key-hybrid-tls-card-workstation-4/` (7 November 2026, Pass) has `pq_key_establishment` true, `peer_auth_alg` `EcdsaP256` and `pq_peer_authentication` false. CT-ID-27, classical half: **Pass** (8/8 assertions) in `evidence/runs/s0-19-card-cell-20261110-ct-id-27/` (10 November 2026; one aarch64 `crypto-probe negotiated-report` process on the card's 127.0.0.1:7499 holding a server on the `mgmt-tls-v1` group set and its clients; build `defb8f5e7`; window record `evidence/runs/s0-19-card-cell-20261110/`). Every session is TLS 1.3 (`0x0304`) with `0x1302`; the hybrid client's report has group `0x11ec` and `pq_key_establishment` true, the X25519-only client's `0x001d` and the P-256-only client's `0x0017` each have `pq_key_establishment` false; server and client reports agree; the `KmsMtlsV1` check passes the hybrid session and refuses both classical sessions with `ID_PROFILE_DOWNGRADE`. An independent ServerHello decode (`pcap_tls.py`, no rustls) of each client's first server record names the same version, suite and group (3/3; key shares 1120/32/65 B, no HelloRetryRequest). This is the card ↔ card-loopback `crypto-probe` half, not a session between product services | KMS peer admission before replication/unseal among three members (CT-ID-26 full) |
| Endpoint identities with two namespaces on one LB: SNI/authority checks, per-namespace tickets, rotation without restart, 0-RTT refusal (CT-ID-21..23) | 0-RTT replay across different ingress members and HAProxy frontends (MVP §18 L1305): two or more LB cards |
| Time-untrusted fail-closed behaviour: the card boots more than a year behind; show peers refused and roles not ready, then set the clock from the host before other tests (CT-ID-37) | Revocation and expiry with outstanding remote RDMA fenced (two cards and a fabric; the `p0`/`p1` loopback cable is not remote RDMA) |
| Development-mode entry/exit identity effects, MK recovery rotation and the re-entry checklist (CT-ID-19, CT-ID-20) | Replacement card and returning-node quarantine (CT-ID-29) |
| Per-session verification CPU cost on Cortex-A78AE; agent identity state size; idle wakeups from feed heartbeats with resident OVS/kubelet/DMS present | Restart storm and refresh load at 64 storage nodes plus KMS/LB roles (CT-ID-32, M3); TiKV/PD three-member `meta` plane across failure domains |
| TiKV/PD `meta` identities and plane separation using the card's development data volume, labelled development-only: `/mnt/kingston1tb` is the fsp01 host's NVMe exported to the card over NVMe-oF/RDMA, which does not meet MVP §1 constraint 3 (a BlueField owns or accesses its disks without a host storage service) | Any production storage, admission or durability claim that depends on DPU-owned disks; M0 exit evidence that needs BF4 device-evidence fixtures (MVP §21 L1570) |
| Whether the card's BMC Redfish credentials can be reached from the Arm OS (decides OD-ID-05); BMC credentials come from SSM, never from the conversation | Restricted/host-isolation mode: the probe shows DPU mode (`INTERNAL_CPU_MODEL=EMBEDDED_CPU`) and Secure Boot enabled, but host-restricted mode was not verified, so no KMS-boundary or host-exclusion claim is possible on fsp01 |

[ARCH] Multiple-card/rack and production-admission claims require their actual topology and state; a single
development card or host unit pass cannot qualify them (CPD §5 L198; MVP §3 L254). Every fsp01 result above is
single-card development evidence.

Thermal note: the card idles at 84-91 °C and its SSD dropped off the bus on 29 October 2026; keep BMC evidence
loops and TLS soak tests short and thermally guarded. BMC Redfish calls must not trigger resets or firmware
actions.

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-ID-01 | Golden encodings: fingerprint, URI SANs, decision/feed/bundle CBOR, certificate profiles, peer-binding transcript | golden-fixture |
| CT-ID-02 | Claim-class registry: classes fixed per key; agent digests RuntimeObserved; association AdministratorAuthorized; no upgrade path compiles | unit |
| CT-ID-03 | Decision verification negatives: wrong signer, retired key, wrong cluster/domain/audience, expired, revoked, key-hash mismatch, unknown critical extension. (0.17) `tests/ct_id_03_decision.rs`. **Oracle:** `tests/vectors/admission-decision-v1.txt`, written by the independent `tools/fixture-ref/admission_decision_ref.py` (its own deterministic-CBOR encoder and Sig_structure, ES256 with a published test-only member key; `--check` reproduces it). **PRESERVE:** the reference device (BF3, `dpu`), generic-host (`host`, `aws`), service (`host`, `tpm-vendor`) and non-critical-extension decisions verify and decode to the reference fields, and our encoder reproduces each payload byte for byte; exactly one match among three member keys verifies, as does `now = not_after - 1` and a development decision where production is not required. **DENY**, each with its §6.1 code: no matching key (wrong signer; the signer's key retired from the set; an empty set), an ambiguous match (the signing key listed under two members; OD-ID-30), the verifier field naming another member, 17 keys offered, a device decision where a service decision is expected and the reverse (each accepted where expected), wrong cluster and domain, audience missing, `now = not_after`, revoked, a presented key hash that differs or is absent, a development decision where production is required, a flipped signature bit, a 4097-byte object, another content type, ES384; the encoder refuses `trust_root` with `dpu`, `mode = 1` in a `dev-*` domain, a failing signer and a DER signature. **Falsification:** accepting the first of several matches, dropping the critical-extension check, dropping the verifier-field binding, and dropping the expected-kind check each fail a named test | unit / golden-fixture |
| CT-ID-04 | BF3 evidence happy path through the BMC with a fresh 32-byte nonce, verified by the verifier library; reports `NOT_AVAILABLE` if the firmware lacks the flow | real-card |
| CT-ID-05 | Evidence negatives from captured fixtures: replayed/stale challenge, nonce mismatch, forged signature, wrong chain, task mismatch, reference mismatch, security version below floor, HTTP-200-without-evidence and unparseable or oversized evidence (`ID_EVIDENCE_MALFORMED`, distinct from a well-formed nonce mismatch, `ID_EVIDENCE_NONCE_MISMATCH`) (MVP §18 L1323) | golden-fixture / real-card |
| CT-ID-06 | Self-approval: a verifier member refuses its own node and its own requester (MVP §18 L1323) | unit / real-card |
| CT-ID-07 | Caller-submitted acceptance verdicts are rejected (ADMIN §9.4 L314) | unit / real-card |
| CT-ID-08 | Service admission negatives: bad CSR proof of possession, role not allowed, unapproved release, development mode, stale device decision | unit / real-card |
| CT-ID-09 | No credential, capability or key lease before admission; bounded existing leases after failure (MVP §18 L1323) | real-card |
| CT-ID-10 | Peer verification order matrix (§3.15) over mTLS between two processes | unit / real-card |
| CT-ID-11 | Local peer proof: wrong uid/pid, foreign socket, replayed transcript, substituted key and substituted `cap_key_share` (transcript `cap_key_shares_digest`) rejected (MVP §18 L1317) | real-card |
| CT-ID-12 | Revocation entry closes live lb⇄storage sessions within budget; RDMA fenced before reuse | real-card (UDS/TCP) / multi-card (RDMA) |
| CT-ID-13 | Verifier down: roles run to `not_after`, then drain/fence; data, replicas and quorum untouched (MVP §3 L278) | real-card / multi-card (quorum) |
| CT-ID-14 | Feed older than `identity.feed.max_staleness_s` blocks new KMS leases and admissions; existing leases not extended | real-card |
| CT-ID-15 | Floors: rollback of the host journal detected; `NodeId` and floors preserved across core upgrade, package removal and development toggling (ADMIN §1.1 L36-L38). Its unit and golden half is CT-ID-70 (0.26); the real-card half stays open until the agent wires the store in (S4c) | real-card |
| CT-ID-16 | Enrollment identity negatives: console pin mismatch, code replay, expired request, identity substitution, wrong-console approval; polling credential absent from logs (ADMIN §8 L259; MVP §18 L1340) | real-card |
| CT-ID-17 | `/nv-dev-core` approves only the matching request; stops on fingerprint mismatch or another owner; never exports MK | real-card |
| CT-ID-18 | Rebinding: claim reset or reused code never rebinds; owner transfer works; unbind keeps floors and local recovery | real-card |
| CT-ID-19 | Development entry refused with active production roles; fencing order; production peers reject `dev` certificates (MVP §18 L1350; MKT L774) | real-card |
| CT-ID-20 | Development exit: MK recovery rotation, fresh admission required, flag toggle cannot report ready, interrupted restoration fail-closed (PDE §8 L162, L168) | real-card |
| CT-ID-21 | 0-RTT offered and replayed against every profile; no application effect before handshake completion (MVP §18 L1305) | real-card / multi-card (across ingress members) |
| CT-ID-22 | Endpoint identity: missing SNI and unknown alias (`NET_TLS_SNI_UNKNOWN`), Host ≠ SNI (`NET_MISDIRECTED`, S3 `421`), cross-namespace ticket, coalescing attempt, certificate rotation without restart | real-card |
| CT-ID-23 | TLS authority changes on reused and multiplexed connections (MVP §18 L1295) | real-card |
| CT-ID-24 | Plane separation: `svc` leaf rejected by TiKV/PD; lb has no `meta` credential (MVP §12 L880). From 0.10 (§3.13 listener rule) the run checks the full `meta` rule on PD 2379, PD 2380 and TiKV 20160 (no certificate, `svc` leaf and expired `meta` leaf refused; a valid `meta` leaf accepted over TLS 1.3; a replaced leaf reloaded), requires the TiKV status port 20180 to be **absent**, and checks PD's `proxy.go` loopback listeners as bound to `127.0.0.1` and serving nothing, plaintext included. Any of these failing fails the run | real-card |
| CT-ID-25 | nv-stx-kms removed: enrollment, device admission, TLS, metadata, audit and raw I/O still work (MVP §18 L1342) | real-card |
| CT-ID-26 | KMS peer admission before replication/unseal; recipient identity and admission checked at each lease | real-card (single development KMS) / multi-card (three members) |
| CT-ID-27 | `NegotiatedSecurity` reports hybrid vs classical key exchange and never claims PQ authentication for ECDSA | unit / real-card |
| CT-ID-28 | KMS profile rejects a client without the hybrid group (no downgrade) | real-card |
| CT-ID-29 | Replacement card: new `NodeId`; copied journal inherits no trust; old fingerprint rejected; returning node quarantined (MVP §17 L1202, L1208) | multi-card |
| CT-ID-30 | Bootstrap ceremony: first member root-signed; two new members cannot admit each other; second member admitted by first plus admin | multi-card |
| CT-ID-31 | Verifier member loss and journal quorum loss: fail closed for new decisions, existing ones run to expiry | multi-card |
| CT-ID-32 | Restart storm and steady refresh at 64 storage nodes plus KMS/LB roles within budget (MVP §18 L1323) | multi-card (M3) |
| CT-ID-33 | Pre-authentication floods on verifier and enrollment endpoints stay bounded while valid admissions progress (MVP §18 L1340) | real-card |
| CT-ID-34 | Audit: claim classes distinguished, no keys or plaintext, raw evidence needs its grant (MVP §16 L1095) | unit / real-card |
| CT-ID-35 | Reliable telemetry carries admission state, expiry, refresh lag, verifier latency/queue and affected capacity; nothing at 30 Hz | real-card |
| CT-ID-36 | BF4 hardware class without an admitted format ends `Unsupported`; no BF3 mapping applied | unit (real BF4 when available) |
| CT-ID-37 | Untrusted clock: peer sessions refused and roles not ready; nonce-based evidence freshness unaffected | real-card (fsp01) |
| CT-ID-38 | Secret rings reach only admitted roles listed for the purpose; plugin workers cannot obtain rings or service keys | real-card |
| CT-ID-39 | Unknown critical fields rejected; baseline consumers reject `kind = 3` decisions and unsupported stronger profiles (MVP §23 L1688). (0.17) Decision part in `tests/ct_id_03_decision.rs` (`ct_id_39_reference_negatives_are_refused`), on reference-signed negatives that each reach the payload rules: `kind = 3`, `version = 2`, unknown key 24, a critical extension, a service key on a device decision, `trust_root = 3`, `separation` missing, `trust_root` with `dpu`, a relabelled claim class, an unknown claim key, each `ID_ADMISSION_MISSING`; the non-critical extension is the PRESERVE beside them. The stronger-profile part waits for the confidential phase (§3.26) | golden-fixture |
| CT-ID-40 | Console registration on an empty-plugin card grants no production admission, roles or keys (ADMIN §8 L259; DIST §3 L88) | real-card |
| CT-ID-41 | Verifier self-identity: a member's signer refuses its own card's device decision and its own listener leaf; the first member's root-signed bootstrap artefacts expire unless the second member issues replacements (INV-ID-41) | unit / multi-card |
| CT-ID-42 | Pre-admission verifier access: an `MK`-authenticated session may open challenges and submit evidence only for its own `NodeId`; an unassociated fingerprint, another node's `NodeId` or any other method is refused (INV-ID-44) | unit / real-card |
| CT-ID-43 | KMS profile resumption: resumption without a fresh admitted hybrid exchange is refused; tickets stop resuming after a trust-bundle, revocation or admission-generation change (MVP §10 L730) | real-card |
| CT-ID-44 | Post-change re-admission: a `FirmwareChange`/`PostUpdate` trigger forces fresh device evidence; a restored provider or recovery-installed artifact stays data-not-ready until current admission; the owner's task ID survives retries; stale security signals never admit (MVP §3 L212; §18 L1360; NVI §4 L146; MKT L712). On fsp01 a firmware change happens only as a recorded upgrade the operator authorised (operator decision, 1 November 2026 (D26)), which then provides a real `FirmwareChange` trigger; otherwise the trigger is policy-driven | real-card / multi-card |
| CT-ID-45 | CP-020 publisher identities: certificate, origin and revocation failures and reconnect storms leave no unauthenticated feed and revoke promptly (MVP §16 L1189; §18 L1315) | real-card / multi-card |
| CT-ID-46 | Embedded/compute-tray profile (when selected): admission needs the exact SKU/execution-mode row; DPU/tray/host resets and takeover on a different tray re-admit before serving; GPU workloads obtain no infrastructure credentials (MVP §18 L1316; §19 L1394) | multi-card (embedded hardware) |
| CT-ID-47 | Hardware-class matching: a product-family name, BF3 mapping or GPU SDK result never admits a BF4 or Vera row (CONF §1 L23; MVP §3 L272) | unit |
| CT-ID-48 | Revocation is not disable: replaying an old enable or admission request cannot restart a revoked identity; only a new generation re-admits (ADMIN §5 L172) | unit / real-card |
| CT-ID-49 | Recovery identity: `/v1/recovery` refuses unauthenticated takeover, cannot request service admission, and restored artifacts need current cluster admission (ADMIN §9.4 L320; CPD L49) | real-card |
| CT-ID-50 | Frontend certificate scope: a `frontend-client-v1` leaf and an operator certificate under a `planes["frontend"]` anchor are accepted on `lb.readiness` (when they match `frontends[].identity_ref`) and rejected on every other listener (S3 endpoints, `storage.rpc`, `kms.client`, verifier, management, telemetry); a revoked frontend serial and an unpinned operator certificate are refused on `lb.readiness` (INV-ID-48) | unit / real-card |
| CT-ID-51 | Management-plane mutual authentication (§3.13.1): `agent.mgmt` accepts a `plugin-worker/q/cp-023` leaf only on the E-21/E-23 routes and refuses it elsewhere; `agent.mgmt.cluster` accepts an `agent` leaf only for reports of its own `node_id`; a revoked lineage, a `dev-*` leaf or another role is refused; `console.api` refuses the channel route without a management credential chained to the device-management CA, and accepts administrator sessions without a client certificate | unit / real-card |
| CT-ID-52 | `authz-assertion` signer (§3.19.1, INV-ID-49): nv-stx-kms accepts a `KmsAdminAssertion` signed by its own card's `agent` leaf with `authority` = node, and by a `storage` leaf with `authority` = cluster. It rejects: an `agent` leaf of another node; an `agent` leaf with `authority` = cluster; `lb`, `kms`, `verifier`, `frontend` and `plugin-worker/q/cp-023` leaves; a chain to a `meta`, `kms` or retired CA; a revoked serial, lineage or node; a `dev-*` leaf at a `prod` authority; a stale feed; a bad signature; and an assertion whose expiry exceeds its leaf's `notAfter` | unit / real-card (development KMS) |
| CT-ID-53 | Secret-ring envelope (§3.19, INV-ID-50, OD-ID-24). (1) Qualification of the pinned HPKE: the rustls opener decrypts the CFRG HPKE vector for mode 0, KEM 0x0010, KDF 0x0001, AEAD 0x0002 (`test-vectors.json` of `cfrg/draft-irtf-cfrg-hpke`, pinned by file SHA-256 `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`; exactly one such entry, 257 encryptions). An independent reference (`tools/fixture-ref`, Python `cryptography` primitives) opens envelopes sealed by rustls. rustls's sealer cannot be seeded from outside the crate, so its seal is checked by the reference open, not by byte equality. (2) DENY: the signer refuses a CSR whose ring-recipient attribute is not a valid point or equals the CSR key. The recipient refuses an envelope with a bad signer signature, a flipped bit in `enc` or ciphertext, another recipient's leaf serial, purpose or scope in `info`/AAD, or a generation below the installed one, including after a process restart that reused the key. Each refusal leaves the installed generation unchanged and the role ready. (3) PRESERVE: the listed recipient opens a valid envelope and installs its generation and keys, and a token sealed under the new `Active` key verifies. A re-delivery of the installed generation is accepted as a no-op | unit / golden-fixture / real-card (WP-M0-10 timing) |
| CT-ID-54 | `Tpm20QuoteV1` pipeline (§3.27.1). **PRESERVE:** a qualified fixture quote with a fresh nonce, a bound AK and a pinned EK root is admitted for its `HardwareClass`. **DENY:** wrong or reused nonce, an AK not bound to the EK, an unpinned EK root, an unlisted host class or TPM model, and an uncovered PCR presented as a measurement are each refused with their §6.1 code | unit / golden-fixture (after qualification fixtures exist) |
| CT-ID-55 | NVIDIA and TPM never cross (INV-ID-52): a TPM quote against a `bluefield` class and BF3 SPDM evidence against a generic class are refused; each is admitted against its own class. (0.13) The admission-table part runs: `FormatAdmission::admit` refuses the cross-profile rows (`ProfileMismatch`) and adds the matching ones and `DevelopmentNone` in either profile (`attest.rs` unit test and, since 0.25, `providers/attest-tpm/tests/ct_id_58_tpm2_quote.rs`), and the CT-ID-58 pipeline refuses a TPM quote for a `bluefield` class at row 1 | unit |
| CT-ID-56 | Generic production `MK` (OD-ID-27): production admission of a generic node is refused with a file-backed `MK` and admitted with a TPM-resident `MK` whose fingerprint is bound to the EK in the enrollment record | unit + generic-host |
| CT-ID-57 | NitroTPM on EC2: a real `Tpm20QuoteV1` collection and verification on a qualified instance family; generic-host evidence class only; EC2 spend needs the operator's approval; an unhealthy bed (SEAM-19 §3.28 preflight) is NO DATA | generic-host |
| CT-ID-58 | (0.13) `Tpm20QuoteV1` container v1 parser and its §3.8 mapping (§3.27.1 item 1), on specification vectors, not captured evidence (CT-ID-54 stays open). (0.25) **Moved to the provider:** `providers/attest-tpm/tests/ct_id_58_tpm2_quote.rs` (feature `verify`), vectors byte-identical at `providers/attest-tpm/tests/vectors/`; the pipeline links the provider through `LinkedProviders` and carries the challenge as wire v2. Oracle: `tests/vectors/tpm2-quote-v1.txt`, written by the independent reference `tools/fixture-ref/tpm2_quote_ref.py` from the TPM 2.0 Part 2 layouts with a published test-only AK (`--check` reproduces it and re-verifies every signature). **Parser PRESERVE:** one, eight and sparse PCR selections, a 68-byte and an empty `qualifiedSigner`, `r` with its high bit set, padded with a leading zero, and sent short each parse to the reference nonce offset, firmware version, selection and PCR values, and the DER signature verifies with the AK. **Parser DENY**, each `Malformed`: wrong magic or type; `extraData` of 31 or 33 bytes; a 69-byte signer; `safe` = 2; two banks; a SHA-1 bank; `sizeofSelect` 4; an empty selection; a 31-byte `pcrDigest`; trailing bytes in the attest, the signature or the container; RSA or SHA-384 signatures; `r` of 0 or 33 bytes; a PCR list missing, adding, reordering, duplicating or changing a value; overrunning lengths; and every truncation of a valid quote. **Pipeline** (through `verify_evidence`; the test-time quote builder is pinned to the reference attest): PRESERVE admits the honest quote with its measurements; DENY a wrong nonce (row 3), one attest bit flipped after signing (row 5), another requested selection (row 6), a signed PCR value outside the reference set and a firmware version below the floor (row 7), a bluefield class (row 1) and a truncated container (row 3) | unit / golden-vector |
| CT-ID-59 | (0.14) File-backed `ServiceKeyStore` and activation key material (§3.5 baseline items 1–4; INV-ID-13, INV-ID-14; OD-ID-14). **DENY:** a store directory with group or other permission bits; a key file with mode other than 0600; a symlinked key file; a second `generate` of an existing name, which leaves the first key unchanged; a second `activate` over an existing `mk`, which leaves `mk` unchanged and creates no new `NodeId`; `Debug` of the store and of the activation result shows no private key bytes. **PRESERVE:** a generated key survives a new store handle over the same directory; its `sign` output verifies under `public_key_spki` with aws-lc-rs's verifier; `derive_secret` is deterministic per key and info and differs between keys and between infos; two activations in fresh stores give different non-zero `NodeId`s; the activation fingerprint equals `NodeFingerprint::compute(node_id, spki)`. **Falsification:** removing the mode check fails the 0600 DENY test, and replacing the no-replace link with a rename fails the second-`generate` test | unit (the real-card store qualification stays with OD-ID-14's WP-D0-05 card run, DCR) |
| CT-ID-60 | (0.15) AK public area v1 and the signer binding (INV-ID-53). (0.25) **Moved to the provider:** `providers/attest-tpm/tests/ct_id_60_tpm2_ak.rs` and the `ct_id_60_*` pipeline tests in its CT-ID-58 file, vectors byte-identical; the INV-ID-53 core DENY on a synthetic row is CT-ID-69. Oracle: `tests/vectors/tpm2-ak-public-v1.txt`, written by `tools/fixture-ref/tpm2_quote_ref.py --print-ak` from the Part 2 `TPMT_PUBLIC` layout (`--check` reproduces it). **Parser PRESERVE:** the test AK, with and without an `authPolicy`, without `userWithAuth`, and with a 31-byte x parse to the reference TPM name and SEC 1 point. **Parser DENY**, each `Malformed`: RSA type; SHA-1 `nameAlg`; each of `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `restricted`, `sign` cleared; `decrypt` set; a 31-byte policy; AES symmetric; ECDAA scheme; SHA-384 scheme hash; P-384 curve; a KDF set; an empty x; a 33-byte y; a trailing byte; truncation (every prefix); empty. **Pipeline** (CT-ID-58's world; the test AK public area builder is pinned to the reference's `v-ak`): PRESERVE a quote naming its own AK with the root `tpm-vendor` and `aws` returned as reached; DENY a quote naming another AK (row 5), a chain pairing another AK's public area with the signing key (row 5), a chain with no public area for a signer-named quote (row 5), and a chain naming no root (row 4) | unit / golden-vector |
| CT-ID-61 | (0.16) Challenge-side PCR selection (§3.27.1 item 1; INV-ID-06). (0.25) **The TPM half moved to the provider** (`providers/attest-tpm/tests/ct_id_61_pcr_selector.rs` and the `ct_id_61_*` pipeline tests in its CT-ID-58 file): selection, marshal, reference set, `selector_for`, the retired 0.18 wire negatives (SHA-1 bank, `sizeofSelect` 4, empty) as `from_tpms`/`selector_task` DENY cases, the provider's selector equal to the core challenge-v2 vector's opaque bytes, and a provider-built request round-tripping through wire v2. The **issue** part stays in core with neutral names (`ct_id_61_issue_needs_a_fitting_request`, plus `NoProvider`). **Selection:** DENY empty, index 24 and a duplicate; PRESERVE PCRs 0-23 and ascending `indices()` from any order. **Marshal:** `marshal` equals the `TPMS_PCR_SELECTION` inside the `v-eight-pcrs` and `v-one-pcr` quotes of `tests/vectors/tpm2-quote-v1.txt` (the independent reference `tools/fixture-ref/tpm2_quote_ref.py`; the offset is walked in the test from the Part 2 `TPMS_ATTEST` layout, not by the parser), and {0, 7, 8, 23} gives the hand-derived `00 0B 03 81 01 80`. **From the reference set:** DENY a measurement outside the SHA-256 bank, index 24 or 300, and a 31-byte digest; PRESERVE exactly the set's indices. **Issue:** DENY `Tpm20QuoteV1` without a selection, and a selection on a BF3 or `DevelopmentNone` challenge (`RequestMismatch`, the ID stays free); PRESERVE each fitting pair, carried by the challenge; the request is part of the challenge's equality. **Pipeline** (CT-ID-58's world, the challenge built from the approved set): PRESERVE the honest quote; DENY at row 6 a challenge asking for {0, 4} against a quote over the approved {0, 4, 7}, a caller `requested` beside the challenge's request (equal to the quote's own selection, so a row 6 that read the caller would pass), and a BF3 challenge with no caller task (`ct_id_05_pipeline_negatives`). **Falsification:** row 6 falling back to the caller's value fails the pipeline DENY; reversed bit order in `marshal` fails both marshal tests | unit / golden-vector |
| CT-ID-62 | (0.18) Challenge wire form (§3.8 "Challenge wire form"; INV-ID-06). (0.25) **On wire v2:** oracle `tests/vectors/challenge-v2.txt` from the updated `challenge_ref.py` (selectors opaque to it; `--check` reproduces both files). PRESERVE a format-4 challenge, format 1, development, selectors of 1 and 256 bytes (380 bytes, within 512) and a non-critical extension, each re-encoded byte for byte; an issued challenge round-trips. DENY version 1 and 3, unknown key 12, purpose 0 and 8, format 0 and 5, format 4 without key 7, key 7 on formats 1 and 3, a provider other than the format, selectors of 0 and 257 bytes, a key 7 that is not a two-item array, a 31-byte nonce, the three all-zero identifiers, `expires <= issued`, a critical extension, 585 bytes, every truncation; the encoder refuses an unfit request, another provider, `expires <= issued` and each all-zero identifier. Every case of the historic `challenge-v1.txt` is refused, its four valid challenges as `UnsupportedVersion`. The 0.18 text below describes v1. Oracle: `tests/vectors/challenge-v1.txt`, written by the independent `tools/fixture-ref/challenge_ref.py` (its own deterministic-CBOR encoder, the Part 2 `TPMS_PCR_SELECTION` layout; `--check` reproduces it). **PRESERVE:** a TPM challenge over {0, 7, 8, 23}, a BF3 challenge, a development challenge and one with a non-critical extension decode to the reference fields, and our encoder reproduces each byte for byte; a challenge `MemChallengeStore` issues for a TPM node, its request built from the approved reference set, round-trips unchanged; codes round-trip and `from_tpms` inverts `marshal`. **DENY:** version 2, unknown key 12, purpose 0 and 8, format 5 (and code 0), a TPM challenge without a selection, a selection on a BF3 challenge, a SHA-1 bank, `sizeofSelect` 4, an empty selection, a 31-byte nonce, an all-zero `challenge_id`, `node_id` or `verifier` (SEAM-02 INV-DM-24), `expires <= issued`, a critical extension, 513 bytes, every truncation of a valid challenge; the encoder refuses an unfit request, `expires <= issued` and each all-zero identifier (a one-byte identifier still encodes). **Falsification:** dropping the request-fits-format check accepts the TPM challenge without a selection; accepting any hash bank accepts the SHA-1 selection | unit / golden-vector |
| CT-ID-63 | (0.21) The `mgmt` certificate profile and `mgmt-tls-v1` client pin (§3.12, §3.13; INV-ID-54, INV-ID-21, INV-ID-30, INV-ID-14; `tests/ct_id_63_mgmt_tls.rs`). **Profile** (the independent parser `x509-parser`): the MK certificate is self-signed with CA true, pathLen 0 (critical) and keyCertSign; the leaf has issuer = MK subject, CA false (critical), digitalSignature, EKU serverAuth only, the given SAN DNS and IP, AKI = MK SKI, and exact validity of issue − 300 s to issue + 30 d; both serials are 16 bytes with the top bit clear; the MTK file is 0600. **Chain** (webpki, independent of the issuer): PRESERVE `verify_for_usage(server_auth)` at issue time with MK as the only anchor; DENY 301 s before issue, one second after `notAfter`, `client_auth` usage, and another node's MK as anchor. **Handshake** (in memory; the server is a fixture of SEAM-12's `tls.mgmt` values): PRESERVE TLS 1.3 with ALPN `h2`, application data both ways, X25519MLKEM768 by default and X25519 for a classical-only client, and a resumed second handshake; DENY a pin with another node's fingerprint, the right fingerprint with another `NodeId`, a one- or three-certificate chain, a leaf signed by another MK under this MK's certificate, and a secp384r1-only client; the client never sends early data, even to a resuming server that would accept it (TLS 1.2 is not compiled into the workspace's rustls, which has no `tls12` feature, so no TLS 1.2 case exists to refuse). **Custody:** the `CertifiedKey` refuses a chain whose leaf is not the store's `MTK`; a second issuance under one key name is `Exists`. **Falsification:** skipping the fingerprint comparison, accepting any chain length, adding clientAuth to the leaf EKU, and adding secp384r1 to the groups each fail a named test | unit |
| CT-ID-64 | (0.20) Evidence bundle wire form (§3.8 "Evidence bundle wire form"; INV-ID-04, INV-ID-06, INV-ID-32, INV-ID-35). Oracle: `tests/vectors/evidence-bundle-v1.txt`, written by the independent `tools/fixture-ref/evidence_bundle_ref.py` (its own deterministic-CBOR encoder, `hashlib` SHA-256, the forwarder message from this text; `--check` reproduces it). **PRESERVE:** a BF3-shaped, a TPM-shaped, a development (empty evidence, no certificates) and an extension bundle open with the reference digest and forwarder message, and our encoder reproduces each manifest byte for byte; a bundle sealed with a real `MK` opens unchanged and its signature verifies over the forwarder message; row 9 accepts that signature. **DENY:** version 2, unknown keys 12 and collection 4, an all-zero `evidence_id`, `challenge_id` or `node_id` (SEAM-02 INV-DM-24), a missing collection or `elapsed_ms`, format 0 and 5, `format_version` 0 and 65536, an evidence length or digest mismatch, a certificate count or digest mismatch, an empty certificate, 9 certificates, a `HardwareMeasured` or `AdministratorAuthorized` observation, a stated class unlike the registry's, an unknown claim key, 33 observations, a `task_id` that is empty, 129 bytes or has a control character, a non-ASCII `source`, a critical extension, a manifest that is not a map, every part over its limit, a 63- or 65-byte signature, a blob changed after sealing, every manifest truncation; the encoder refuses the same; row 9 refuses another `MK`, a signature over the bare digest and a DER signature. Each refusal is `ID_EVIDENCE_MALFORMED` (row 9's are `ID_KEY_POSSESSION_FAILED`). **Falsification:** skipping the evidence digest comparison accepts the digest mismatch; accepting any claim class accepts the `HardwareMeasured` observation; dropping the context from row 9 accepts the bare-digest signature | unit / golden-vector |
| CT-ID-65 | (0.22) The HELLO channel-binding transcript and proofs (§3.14 "Proof order and domain separation"; INV-ID-55; SEAM-08 0.9 rule 15). Oracle: `tests/vectors/peer-binding-v1.txt`, written by the independent `tools/fixture-ref/id_peer_binding_ref.py` from the §3.14 text (`--check` reproduces it). `tests/ct_id_65_peer_binding.rs`. **PRESERVE:** `transcript_v1` equals the reference bytes for the initiator and the acceptor on mTLS and Unix-domain sessions, and `cap_key_shares_digest` and `unix_transport_binding` equal its digests; each side's proof verifies for that side on both transports; `leaf_spki` / `leaf_spki_sha256` equal the certificate key's SPKI and its SHA-256. **DENY:** the acceptor's proof verified as the initiator's and the reverse (same key and fields), each of the eleven fields changed by one bit, the signer's bundle generation changed, another key, a 0- and a 73-byte proof, a truncated, a P-384 and an empty SPKI, all `ID_KEY_POSSESSION_FAILED`; a non-certificate has no SPKI. **Falsification:** building the transcript with a fixed side accepts the reflected proof; writing a role little-endian breaks the reference bytes | unit / golden-vector |
| CT-ID-66 | (0.22) The bed admission-signers file (§3.15a; INV-ID-56). Oracle: `tests/vectors/admission-signers-v1.txt`, written by the independent `tools/fixture-ref/id_admission_signers_ref.py` (its own deterministic-CBOR encoder, P-256 points computed in pure Python; `--check` reproduces it). `tests/ct_id_66_admission_signers.rs` (feature `bed-files`). **PRESERVE:** the two- and one-signer files decode and re-encode byte for byte; sixteen signers fit under the cap; a decision signed by a listed member verifies through `verify_decision` with the file's `member_keys()`, trust domain and cluster; the one-key `Pkcs8KeyStore` signs a proof that verifies. **DENY:** a `prod` trust domain (`ProductionTrustDomain`), `dev`, `dev-`, an upper-case, spaced, hyphenated or 17-character `<id>` (PRESERVE: 1- and 16-character ids), version 2, an extra key, no signers and seventeen, a duplicate member and a duplicate key, an all-zero cluster, an invalid and a 64-byte key, a trailing byte, unsorted keys, a duplicate map key, a non-canonical head, an over-cap input; the same decision against a file without its member; `Pkcs8KeyStore` for another key name, `generate`, and a non-key document. **Falsification:** dropping the `dev-` check accepts the `prod` case; dropping the duplicate check accepts both duplicate cases | unit / golden-vector |
| CT-ID-67 | (0.23) The bed chain check (§3.15a "Symmetric bed checks" item 1; INV-ID-57). `tests/ct_id_67_chain_to_bundle.rs`: certificates issued by rcgen directly in the test (not the crate's `bed_pki` tooling) and PEM written by the test's own base64. **PRESERVE:** a clientAuth leaf and a serverAuth leaf under the bundle CA verify with their usage and the leaf is returned; `[leaf, intermediate]` reaches the root; a two-certificate bundle gives two anchors and a chain PEM keeps its order. **DENY:** each leaf under the other usage, a leaf alone without its intermediate, a leaf from another CA, `now` after `notAfter` and before `notBefore`, one flipped signature bit, a non-certificate leaf, an empty chain, no anchors, an empty bundle, a bundle with only a key section, a broken base64 body and a non-certificate body: all `ID_CERT_CHAIN_INVALID`. The binary-level half (storage refuses an lb chain from another CA; an lb that skips the check is caught) is nv-stx-storage's `tests/storage_acceptor.rs` | unit; binary (bed) |
| CT-ID-68 | (0.24) Ownership fails closed through one reader (§3.5 item 1; INV-ID-58). Five places, and (0.32) a sixth. **(1) The reader**, `#[cfg(test)] mod ct_id_68` in nv-stx-net `src/proc_ids.rs`: **PRESERVE:** `parse` reads the second (effective) `Uid:` field (real ≠ effective); `owner_rule` accepts the effective uid in a mapped view; `current()` agrees with the `/proc/self/uid_map` oracle, and where a map exists accepts the owner the kernel reports for a file the test created. **DENY:** a missing, short, non-numeric (the effective uid or another field, such as field 3 beside its numeric PRESERVE twin), signed or repeated `Uid:` line (`StatusMalformed`) and an empty, negative or non-numeric overflow file (`OverflowMalformed`); `owner_rule` is `Unmapped` for owners 65534, 0 and 1000 under euid = overflow = 65534, and `NotOwner` for owners 0 and 65534 under euid 1000; where `uid_map` is empty, `current()` reads euid = overflow and every owner is `Unmapped`. **(2) The key store**, `#[cfg(test)] mod ct_id_68` in `src/keystore.rs`, through the crate-private `open_with_ids`/`create_with_ids` seam (no public bypass): **PRESERVE:** a directory and key file owned by the effective uid open, load and sign; the real constructor succeeds wherever `uid_map` is non-empty; `check_owned_by_process` accepts a file the process created there, and `check_uid_is_process` the process's own uid. **DENY:** with euid equal to the overflow uid, `open` and `create` refuse the directory (a refused create leaves no directory) and `load` refuses each key file; each reader refusal maps onto "cannot establish file ownership"; the real constructor refuses wherever `uid_map` is empty, and agrees with `owner_rule(own, current())`; `check_owned_by_process` refuses root's `/` for a non-root process, `check_uid_is_process` another uid, and both refuse everything where `uid_map` is empty. **(3) nv-stx-lb's bed key files**, `src/config/tests.rs` under `bed-file-identity` (`key_file_rules_hold_in_every_environment`, `the_process_view_of_ownership_is_fail_closed`): the same rule through `owner_rule`, with lb's own texts; and lb's storage session `SO_PEERCRED` check (#584), `src/session/tests.rs` under `bed-file-identity`: **PRESERVE:** `preserve_a_conformant_storage_gives_a_ready_session_that_answers_ping` (the mapped view, the same peer) and the peer at the mapped uid in `the_peer_uid_rule_fails_closed_on_an_unmapped_own_uid`; **DENY:** `deny_a_storage_peer_running_as_another_uid` (`NotOwner` is `PeerUid`, no byte sent before the check) and, in the same pure test, another uid (`PeerUid`), an unmapped own uid (euid = overflow, the peer at that uid: `PeerCred`) and an unreadable view (`PeerCred`). **(4) nv-stx-net's bed file identity**, `src/tls/bed_file.rs` under `bed-file-identity` (SEAM-12 CT-NET-46: `ct_net_46_owner_check_uses_the_effective_uid`, `ct_net_46_key_meta_decisions_both_halves`): `NotOwner` is `KeyOwner`, and an unmapped view or a reader refusal is `KeyOwnerUnknown`. **(5) nv-stx-storage's bed key files and `SO_PEERCRED`**, under `bed-file-identity`: `src/config/tests.rs` (`the_owner_rule_fails_closed_when_ownership_cannot_be_established`, `the_bed_build_takes_paths_and_checks_the_key_files`: `NotOwner` is "must be owned by storage's uid", `Unmapped` is "cannot establish file ownership (this process's uid is unmapped)", and the real view's euid equals rustix's `geteuid`) and `src/acceptor.rs` (`the_peer_must_run_as_storages_own_uid`, `an_unmapped_storage_admits_no_peer`: `admit_peer` maps `NotOwner` onto `OtherUid` and `Unmapped` onto `Unmapped`, so an unmapped storage admits no peer even when the peer's uid equals its own); nv-stx-lb's bed admission files (`src/admission/tests.rs`, `the_private_file_rule_holds_on_the_opened_file`) use the lb's rule of (3); CP-019's bed source key files (`src/bed_source_tests.rs` under `bed-config-source`: `b1_the_owner_rule_holds_in_every_environment`, `b1_a_root_owned_private_file_is_refused_by_owner`, `b1_the_process_view_of_ownership_is_fail_closed`, `b1_the_product_view_refuses_in_an_unmapped_namespace`) use the same rule through `bed_source::check_owner`, `NotOwner` being "must be owned by this process's uid". **Falsification:** `parse` reading the first `Uid:` field; `owner_rule` without the overflow comparison; the keystore bypassing `owner_rule` (an owner == euid check only); lb's `check_peer` restored to a private copy with no unmapped check (`cred.uid != euid` only); and, before the move (0.24 drafts), the old `/proc/self` owner at both sites or at the key-file site only, and `check_owned_by_process` trusting the file's own owner. Each fails a test. **(0.32) (6) nv-stx-net's unix `Binder`**, with #670 (lane nv-stx3, in flight; at its pushed head 387543c9): SEAM-12 CT-NET-48's three verdict tables in `crates/nv-stx-net/src/bind/unix_tests.rs`, `ct_net_48_directory_verdicts`, `ct_net_48_existing_inode_verdicts` and `ct_net_48_verify_verdicts`, each with the simulated unmapped view `UNMAPPED` (euid = overflow = 65534) beside the process's mapped one. **DENY:** an unmapped view in each table: an owner equal to the overflow uid in the directory, existing-inode and verify tables, and, in the directory table, a root-owned ancestor under an unmapped view. **PRESERVE:** a directory and a socket owned by the effective uid, and a root-owned `0o755` ancestor in a mapped view. **Falsification:** replacing `owner_rule` in the directory check with a bare `owner == euid \|\| owner == 0` turns the unmapped DENY rows red; the shape `ours \|\| (!socket_dir && owner == 0)` with no unmapped-first check, which admits a root-owned ancestor under an unmapped view, turns only the unmapped root-ancestor DENY red, so that row is the one that separates the two | unit |
| CT-ID-69 | (0.25) The static format table and the provider boundary (§3.8 "Evidence formats", "Attestation providers in the verifier"; INV-ID-59, INV-ID-52, INV-ID-53; with SEAM-16 CT-EXT-90, verifier half; tests tagged with both IDs). Core (`crates/nv-stx-identity`, unit): **table** `ct_id_69_format_table_columns`: the four rows' owner, profile and three columns, codes 0 and 5 absent, code 3 never a `FormatCode`, each profile admits its own rows only. **Registration** `ct_id_69_registration_follows_the_table`, `ct_id_69_linked_providers_dispatch_by_code`: DENY an unknown code, code 4 under `bluefield`, code 1 under `generic-host`, codes 2 and 3, a duplicate (refusals register nothing); PRESERVE 4 under `generic-host` and 1 under `bluefield`, the request built through the provider. **Request** `ct_id_69_request_bounds_and_provider`: DENY a selector of 0 and 257 bytes, a selector where the row takes none and none where it takes one, a provider other than the format; PRESERVE 1 and 256 bytes. **Zero providers** `ct_ext_90_zero_providers_refuse_every_hardware_format`: no challenge for codes 1 and 4 (`NoProvider`), their evidence refused at row 1 (`ID_UNSUPPORTED_EVIDENCE_FORMAT`) without consuming a challenge; PRESERVE `DevelopmentNone` in the development domain. **INV-ID-53 in core** `ct_id_69_inv_id_53_checks_read_the_table`, on a synthetic test-only row that sets every column: DENY a chain naming no root (row 4) and evidence with neither signer name nor public area (row 5); PRESERVE the honest synthetic flow and code 1 without them. **Row 6 in core** `ct_id_69_row_6_compares_the_decoded_selector_in_core`: DENY a selector decoding to another target and a caller value beside the selector. Provider (`providers/attest-tpm`, feature `verify`): PRESERVE the CT-ID-58 quote verifies end to end through core `verify_evidence` with the provider linked and the challenge carried as wire v2. Verifier (`services/nv-stx-verifier`): start registers exactly the selected providers; `--no-default-features` serves only `DevelopmentNone`. **Falsification:** `fits` ignoring the table, registration accepting a profile mismatch, row 6 skipping `selector_task`, v1 accepted, and the two columns ignored each turn a named DENY red | unit |
| CT-ID-70 | (0.26) `IdentityFloors` payload v1 and the no-decrease rules (§3.3 "`IdentityFloors` in code"; INV-ID-12, INV-ID-13): `crates/nv-stx-identity/tests/ct_id_70_identity_floors.rs` on `tests/vectors/identity-floors-v1.txt`, written by the independent reference `tools/fixture-ref/identity_floors_ref.py` (`--print` / `--check`). **PRESERVE:** six valid records decode to their listed fields and re-encode byte for byte, MAC included. **DENY:** 39 invalid ones (roles out of order among them) are each refused in their class: version, CBOR, key, field or MAC. **Rules, both halves:** each decrease (key epoch, development epoch, both generations, a role) and each removal or immutable change is refused, paired with the legitimate increase or first set; a mode or epoch disagreement with the mode record is refused. The agent's journal-backed store is tested in `identity_floors` (unit): a replayed older record is a rollback; an edited middle record, a swapped `MK`, `MK` without floors, floors without `MK`, a `0x8050` frame and a damaged journal latch damaged; a decrease writes nothing; a failed write is outcome-unknown, and a failed first write latches; floors that appear after open are never written twice (`Immutable`); (0.29, §3.3 item 5 "Several handles") a handle refolds, under the journal lock, when another handle's floors land: they are served if they pass the open-time checks, and otherwise (another `MK`, a wrong MAC, a replayed older record, a `0x8050` frame) the handle latches; an advance never writes from a stale view (two handles, with and without a load between); an unrelated record in the step-3 window does not refold; a latched handle stays latched after another handle's write; a moved read-only journal answers `Unavailable` and keeps the state; an `MK` swapped under an open handle latches `advance` damaged. It is the unit half of CT-ID-15 | unit + golden |
| CT-ID-71 | (0.30) The J1 audit-reserve exemption for identity-floor advances (§3.3 item 8; INV-ID-60). Unit, in `services/nv-stx-agent`, owed with WP-D0-05 S4c-2 (lane nv-stx3), on one store fixture filled to each floor. **At `mutation-floor` and again at `recovery-floor`:** **DENY:** an admission-generation advance is refused with `TEL_AUDIT_RESERVE_FULL`, nothing is written and `load` returns the old floors; **PRESERVE:** a revocation-feed-generation advance (applied deltas) commits with its `0x0100` and `load` returns it. **Mixed batch:** a feed advance together with an admission advance, or together with an unrelated state record, is refused; the feed advance alone commits. **Route batch (PRESERVE, at `mutation-floor` and again at `recovery-floor`):** a route-driven Recovery batch, a console unbind (local unregister, Active → Removed) with its `0x0040`, `0x0042` and `0x0100`, commits and `load` shows the binding Removed with the floors kept, and so does Revoked → Removed; a binding-credential revocation (Active → Revoked), local and through the named console-revocation handler, commits at both floors and `load` shows the binding Revoked. **Transfer start:** Active → Transferring, with its `transfer` claim, is refused at the floor and the binding stays Active. **(0.31) Leaving Transferring (PRESERVE at `mutation-floor` and again at `recovery-floor`):** from a Transferring binding with a pending `transfer` claim, a local unregister (its `0x8021` → Removed, the claim's `0x8023` → cancelled, `0x0040`, `0x0042`, `0x0100`) commits, and `load` shows the binding Removed, the floors kept and the claim cancelled. A revocation through the local revoke route, and one through `con.binding.console_revoked`, each commits, and `load` shows the binding Revoked, the `revoked_credential_floor` set and the claim cancelled. **(0.31) DENY at `mutation-floor`:** Transferring → Revoked by the transfer-completion operation (the new binding activated in the same batch) is refused, and the binding stays Transferring with the claim pending. A transfer aborted (Transferring → Active) is refused. A Transferring → Removed batch, and a Transferring → Revoked batch from the revoke route and from `con.binding.console_revoked`, whose `0x8023` is not the `transfer` claim's cancellation (a new claim, or another claim's cancellation) is refused. Each DENY is paired with the matching PRESERVE above, on the same fixture. **Heartbeat:** a feed message with no entries that advances key 8 is refused at the floor. **Enforcement before durability (r9; PRESERVE at `mutation-floor` and again at `recovery-floor`, then again after a reopen of the store at the floor):** a verified snapshot that drops one installed entry and adds one new entry is refused durably (`TEL_AUDIT_RESERVE_FULL`, `load` returns the old floors), while `on_revocation` fires for the added subject, a new grant to the added subject is refused, and a new grant to the dropped subject is still refused. After the reopen (no installed set in memory), the first verified snapshot's entries are enforced on receipt in the same way while its durable write is refused. **In-memory order:** at the floor, after a refused heartbeat, the next in-order delta carrying one entry is enforced on receipt (`on_revocation` fires, a new grant to its subject is refused) with no snapshot fetch, while `load` still returns the old floors. **After the reopen (DENY then PRESERVE):** a delta whose `base_generation` equals the durable floor is not applied before a snapshot, and a new grant that requires current revocation knowledge is refused as stale (`ID_REVOCATION_FEED_STALE`, rule 3) until the first verified snapshot is applied, after which the same grant to an unrevoked subject is allowed. Paired control: the same snapshot at `normal` commits durably, after which a new grant to the dropped subject is allowed, so the test proves the dropped entry stayed enforced only because the advance was refused. **No rollback (DENY, at the floor and again at `normal` after relief):** with the durable floor at g and the in-memory generation at g + 2 (a refused delta), a verified snapshot at g + 1 that drops an entry applied at g + 2 is refused, applied to nothing and written nowhere, and that entry stays enforced. The same holds for a bundle between the durable and in-memory bundle generations that would bring back an anchor the newer refused bundle removed. **Stricter entry kept (PRESERVE at the floor):** a refused snapshot that carries an installed `id` with a lower `below_*` bound leaves the stricter bound enforced. (0.31) An entry with an installed `id` but another `subject` is enforced as well, and the installed one stays; the restart quorum read's union keeps both the same way. A message at the in-memory generation adds its new entries in memory, drops none, and writes nothing durably (`load` unchanged). **Missing set (DENY after a reopen):** a peer-session check that reads the revoked set before the first snapshot is refused with `ID_REVOCATION_FEED_STALE`. **(0.30 r10) Restart freshness (DENY then PRESERVE, after a reopen at the floors):** with the durable floor at g and an entry E applied in memory at g + 2 before the restart, a verified snapshot at g + 1 without E whose `issued_at_ms` is more than `identity.feed.max_staleness_s` before trusted time is refused, applied to nothing and written nowhere, and the feed stays stale (a new grant is refused with `ID_REVOCATION_FEED_STALE`); a snapshot offered while trusted time is unavailable is refused the same way; a replayed old message does not reset rule 3's age, which is read from `issued_at_ms`. PRESERVE: a fresh verified snapshot that carries E is applied, a grant to E's subject is refused with `ID_ADMISSION_REVOKED`, a grant to an unrevoked subject is allowed, and its durable write is still refused at the floors. The restart cases above use a one-member fixture, where a majority is that member. The majority read (three members): DENY a first snapshot from one member alone (the feed stays stale until a second answers); DENY the stale member set: the durable bundle lists {A, B, C}, a bundle replacing C with D was refused durably at the floors before the restart, E is committed by {B, D} with A lagging; after the reopen {A, C} answer without E and announce the newer bundle, the installer fetches it, the read is repeated over {A, B, D}, E is applied and its subject refused, and C's signatures are no longer accepted; DENY dropping E when one member (lagging, or the member E revokes) serves a fresh snapshot at g + 1 without E and another serves g + 2 with E: the union carries E at g + 2 and E's subject is refused; PRESERVE two up-to-date members that agree, applied at their generation; a snapshot whose `issued_at_ms` is later than `QualifiedNow.upper` + `identity.max_clock_skew_s` is refused. (0.30 r11) **Voters (DENY each, then PRESERVE):** five voters of which three are feed signers: two lagging signers answering without E do not complete the read and the feed stays stale, and the third signer's answer carrying E completes it with E applied; a rotation refused at the floors (durable {A..E}, the newest obtained bundle {A, B, C', D', E'} refused durably): A and B alone never complete the read (a quorum is 3 of 5, and C', D' and E' cannot answer) and the feed stays stale, then at `normal` the bundle commits and A, B and C' complete it; keys: a message signed by a key whose digest is in `feed_signers` but is no member's `cert` does not verify and is not applied, and A's key over B's session verifies and its entries are enforced but it counts for no member, so with A's own answer it does not complete a read over {A, B, C}, while A's key over A's own session does count (PRESERVE); a feed message under a member key with the decision content type is refused; a `VerifierMember` entry revoking two of five voters leaves n = 5, so the three others are all needed (DENY three answers that include a revoked member's); a repeated read over a newer bundle reuses B's earlier fresh answer when B is kept with the same `node` and `cert` (PRESERVE), and does not reuse C's when the newer bundle drops C or replaces its `cert` (DENY); before the quorum, the first answer's entry fires `on_revocation` and its subject is refused at once while the feed stays stale, and a check that reads the revoked set then still refuses with `ID_REVOCATION_FEED_STALE`; an answer at a very high generation followed by honest answers below it still completes the read at the quorum's union. **Announcements:** the announcer unreachable at the fetch while another voter serves the bundle: it is fetched from that voter and the read repeats over its voters (DENY the read completing over the older bundle); no voter reachable: the feed stays stale; fewer than a quorum answering "none", or a "none" from a voter whose answer cannot count: the feed stays stale; one member re-announcing ever higher generations after a "none": still discarded at the quorum; one member announcing a generation that no voter holds: discarded after a quorum answers that it holds none, logged with `tracing::warn!`, and the feed becomes current over the installed bundle (PRESERVE). The bundle case: after the reopen, the durable bundle still verifies the `verifier.api` session and the feed signature (PRESERVE: the first fresh snapshot verifies and is applied); a new peer session to a `fresh_revocation_required` role is refused as stale until the quorum read has completed and the installed bundle meets the highest `trust_bundle_generation` announced, then allowed (DENY: one member announcing an older generation than another does not make the installed older bundle current); when it announces a higher generation (a narrowing bundle refused durably before the restart), the installer fetches that bundle and its removal is enforced on receipt; and a bundle whose own `issued_at_ms` is days old is still accepted (the field is informational). Retry (DENY): a refused durable write is not retried by a timer; with no change, no further write is attempted; a heartbeat at the applied generation triggers none; the store leaving the floors, or a verified message carrying an entry or a new generation, triggers exactly one retry, and two such changes within 30 s trigger one, at the 30 s bound, which writes the state after both ((r11) neither is dropped: a change 10 s after a retry schedules the next at the bound). **Content-dependent sources, both halves at `mutation-floor`:** a removal-only trust bundle commits; a bundle equal to the installed one but for `generation` and `issued_at_ms`, a bundle that removes one anchor and adds a `feed_signers` entry, one that drops a `retired` entry, and one that removes an anchor and lowers `min_peer_bundle` are each refused durably. For the first of these, at the floor, the removed anchor no longer verifies a peer and the added `feed_signers` entry verifies no feed message; for the third, the removal holds and the lower `min_peer_bundle` does not apply. The paired control is the same bundle at `normal`, which commits, after which the added signer verifies; a strict-superset feed snapshot (one new entry, every installed entry unchanged) commits, and one with an equal revoked set (the fallback after a refused heartbeat), one that drops an installed entry, and one that keeps every entry but lowers one entry's `below_*` bound, are each refused; a recovery `MK` rotation (its `0x8013` and `0x8010` in one batch) commits and a continuity rotation is refused. **Mapping:** every route and every named non-route writer mapped to `Teardown` or `RecoveryAction` writes only `Recovery` rows (nv-stx's ruling 4(a) on #680). Independent oracle: the test reads the §3.3 item 8 class table from this document (`include_str!`, as CT-ID-02 reads §3.6), never a copy in the code, and checks each mapped operation's floor changes against its rows. (0.31) The oracle keys each binding row on (operation, edge), never on the edge alone: Transferring → Revoked appears in the `Ordinary` row (the transfer-completion operation) and in the `Recovery` row (the revocation route, `con.binding.console_revoked`). The local-unregister route, the revocation route and `con.binding.console_revoked` map to `Teardown` (0.32) only on a state-changing edge of the `Recovery` row; with no `0x8021` change they write no state batch, and since a no-op has no edge it has no `Recovery` row, so "writes only `Recovery` rows" never passes vacuously for a batch that writes none. The transfer-completion operation does not map to `Teardown`. **(0.32) No-op (PRESERVE at `normal`, at `warn`, at `mutation-floor` and again at `recovery-floor`):** a revoke of an already Revoked binding, through the local revoke route and through `con.binding.console_revoked`, an unregister of a Removed binding, and a revoke of the old binding after its transfer completion committed: no `0x0040`/`0x0042` batch and no `0x8021` is written, and `load` is unchanged. At `normal`, `warn` and `mutation-floor` the store holds exactly one new `AuditOnly` frame (no state record, no `0x0040`/`0x0042`, no `0x8021`); at `recovery-floor` nothing is written (the store's sequence is unchanged). The local routes answer the binding's current view at every tier; `con.binding.console_revoked`, which has no HTTP response, writes no state record and the binding stays Revoked. A failed audit write (refused before `write()`, or a failed `write()` or `fdatasync`) leaves the answer and its code unchanged, and the event is not retried. Each is paired with the route-batch PRESERVE above on the same fixture (the same routes on an Active binding write their `0x8021` change and commit at both floors; and a revoke of a Revoked binding whose `0x8021` would raise `revoked_credential_floor` is no no-op: it writes that `0x8021` as a `Recovery` row (Revoked → Revoked, §3.3 item 8), committed at `normal`, `mutation-floor` and `recovery-floor`): a real revoke is never answered as a no-op. **No-op DENY (store shape, cross-reference):** a writer that offers `[0x0040, 0x0042, 0x0100]` as `Teardown` is `Invalid` at every tier once SEAM-19 lands its §13 item 5 answer 1; that is SEAM-19's `ct_dep_85_*` test, which CT-ID-71 cites and does not own. Until it lands, CT-ID-71 asserts that no such batch reaches the store. Falsification: a mutant writer that writes a state batch for a no-op (ordinary, which the floors refuse, or `Teardown`, which today's store admits) turns the No-op PRESERVE red (refused, or more than the one `AuditOnly` frame written); a mutant that decides the no-op from the state field alone turns the pair red: on a Revoked held record whose `revoked_credential_floor` the route would raise, it writes no `0x8021`, and `load` lacks the raised floor. Falsification: mapping one widening writer (the continuity `MK` rotation, the admission-generation writer, or (0.31) the transfer-completion operation) to `Teardown` turns the test red, recorded in the S4c-2 manifest. **Never unaudited (DENY, cross-reference):** a Recovery-class batch with no `0x0100`, or with no state record, is refused; that is the store test `ct_dep_85_recovery_batches_carry_audit` (WP-D0-04 t3b, #685, merged as fb47516f) under nv-stx's ruling 4(b), and CT-ID-71 cites it rather than repeating it | unit |

[PROPOSED] (#1122, lane nv-stx3) **Golden.** `tools/fixture-ref/id_enroll_csr_ref.py` (Python `cryptography`) → `crates/nv-stx-identity/tests/vectors/enroll-csr-v1.txt`. A CT-ID row for it is owed, numbered by the SEAM-13 owner (the row's "next free CT-ID-67" was written before
CT-ID-67..71 were taken; the next free is CT-ID-72).

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 WS (`SEAM-01-workspace-crates.md`) | crate placement, features (`verifier`, `endpoint`, `collect-bf3`, `verify-bf3`, and (0.13) `verify-tpm`, which implies `verifier` like `verify-bf3`), `forbid(unsafe_code)`; feature `verifier` only in `services/nv-stx-verifier` and the workstation bootstrap-verification artifact, never in the core-only (card) build of `nv-stxctl` (SEAM-01 §3.6, §3.9, CT-WS-36); (0.25) the attestation providers' `verify` feature forwards `nv-stx-identity/verifier` too, which keeps this rule because only nv-stx-verifier links a provider (SEAM-01 INV-WS-60 R1, INV-WS-09); the `nvid/1` codec in `nv-stx-identity::verifier_rpc`, linked by the verifier and its clients agent, lb, storage and kms, never in `nv-stx-rpc` (SEAM-01 §3.4); services own no seam (`services/nv-stx-verifier` has `seams-owned = []`, §3.2); no extension host or provider code in nv-stx-agent (INV-WS-33); `tikv-client` only in CP-019 (INV-WS-09, INV-WS-13); L1 `nv-stx-telemetry` cannot depend on L2 `nv-stx-identity` (§3.3), hence `ClaimClass` in `nv-stx-types`; (0.25) the features `collect-bf3`, `verify-bf3` and `verify-tpm` are removed, the L5 attestation providers `nv-stx-attest-tpm` and `nv-stx-attest-bf3` (SEAM-01 0.50 §3.2) are reached only by nv-stx-verifier's optional `provider-attest-*` edges (§3.6, `[artifacts]`) | crate metadata tags |
| SEAM-02 DM (`SEAM-02-domain-model.md`) | base identity types; ID kinds in range `0x00E0-0x00EF` (OD-ID-12; SEAM-02 OD-DM-20; `RevocationId` is `rx`, `eg` stays `EnrollmentGrantId`); token-sealing custody (OD-DM-08 answered by §3.19); `ClaimClass` declared in `nv-stx-types` with semantics owned here (§3.7); new `ServiceRole::Frontend` value requested (§3.12) | `NodeId`, `ServiceRole`, `ServiceInstanceRef`, `AdmissionRef`, `AdmissionId`, generations, `ClaimClass` |
| SEAM-03 MD | metadata-plane identities for TiKV/PD and the CP-019 broker in nv-stx-storage; CP-019 derives scope from the admitted peer identity, including CP-023's provider-process identity (§3.3 there, OD-MD-09); inventory records live in the infrastructure catalog after bootstrap; continuation-token root for CP-019 (OD-MD-18) delivered as ring purpose `cp019-token-root` | `meta` plane, §3.19 |
| SEAM-06 LK | trusted time for validity checks; epochs fenced on revocation | `TrustedInstant`, `identity.max_clock_skew_s` |
| SEAM-07 S3 | endpoint binding consumer; `421` mapping of SEAM-12 `NET_MISDIRECTED` (this seam registers no endpoint codes, §3.18 rule 4); SNI required; SigV4/endpoint/service-identity agreement (§3.18 rule 9); LIST-token key custody (OD-S3-09) | `EndpointIdentityRef`, `NamespaceTlsBinding` |
| SEAM-08 RPC | HELLO `admission_result` (§3.15 checks 5-6), `admission_ref`, `nonce`, `channel_binding_proof`, `trust_bundle_generation`, Unix-domain `service_cert_chain` and `cap_key_share` (bound by `transcript_v1`, §3.14); (0.22) the acceptor's proof in HELLO_ACK and the initiator's in HELLO_FINISH (SEAM-08 0.9 rule 15, #550); GOAWAY on revocation | §3.14 transcript and proof order, `nv_stx_identity::peer_binding`, `AuthenticatedPeer` |
| SEAM-09 TR | peer admission for RDMA leases; Unix-domain peer proof (OD-TR-05); drain/fence on expiry | SEAM-09 `AdmittedPeer` admission fields (`admission`, `admission_expiry`) |
| SEAM-10 FFI | device evidence is not collected through the native shim (OD-FFI-13) | BMC path owned here and by NVP |
| SEAM-11 TOP | inventory association of node, MK fingerprint and device identity; instance generations; replacement and quarantine | `node.device_association` claim |
| SEAM-12 NET | listeners for verifier, enrollment, management and endpoints; SAN DNS/IP values; approved frontends and `frontends[].identity_ref` pinning readiness-probe certificates on `lb.readiness` (0x0012); `kms.client` callers (E-03: lb and storage only); `verifier.api` callers including nv-stx-kms's `svc` leaf (0x0040, E-19); management-plane client authentication for E-20, E-21, E-23 and E-24 and the `agent.mgmt.cluster` server certificate (§3.13.1, OD-ID-23, OD-NET-13); `console.api` maps to `console-tls-v1` through SEAM-12 TLS policy `tls.console`; E-21 and E-23 are dialled by `nv-stx-provider@cp-023` with its `svc` leaf `plugin-worker/q/cp-023`, never by nv-stx-agent with its `agent` leaf; endpoint codes `NET_MISDIRECTED`, `NET_TLS_SNI_UNKNOWN`, `NET_ENDPOINT_NOT_ACTIVE` used by §3.18; `EgressGrantId` is EXT 0x0049 `xg`, not `eg` | listener registry, `frontend` plane (INV-ID-48), `mgmt-tls-v1`, `console-tls-v1`, SEAM-12 `tls.mgmt`/`tls.console` |
| SEAM-14 AUZ | principals, node-maintenance sessions, security-administrator role, capability tokens that carry `AdmissionRef`; recovery-identity challenge/response login (§3.19 there); session capability key (§3.15.1 there) whose Unix-domain `cap_key_share`s `transcript_v1` binds and whose mTLS exporter label `EXPORTER-nv-stx-capability-v1` is listed in §3.14; ring purpose `s3-credential-seal` for the `CredentialAuthority` (§3.19; OD-AUZ-01, OD-AUZ-02); raw-evidence action `mgmt:system.admission.evidence.read` (§3.23, requested); signing use `authz-assertion` of the `agent` (KMS card, node authority) or `storage` (CP-018, cluster authority) `svc` leaf for `KmsAdminAssertion`, and the signer check nv-stx-kms runs (§3.19.1; OD-AUZ-27) | session audiences, `ID_POLICY_UNAUTHORIZED`, `s3-credential-seal`, `authz-assertion` |
| SEAM-15 KEY | KMS client recipient identity and admission checks at lease; decision size bound (HELLO `admission_result` ≤ 4096 B); `kms-mtls-v1` clients are lb and storage only, nv-stx-agent never opens `nvkms/1` (OD-KEY-19) | `svc` client identity, `kms-mtls-v1`, INV-ID-46 |
| SEAM-16 EXT | worker identity; extension host only in nv-stx-storage and (feature `gate`) nv-stx-lb (OD-EXT-04); provider processes `nv-stx-provider@<cp>` reach services with their own admitted identity (§3.19.5 there); package verification results reported as claims; (0.25) the attestation providers (§3.19.6 there): this seam owns the formats, the static format table, `FormatProvider`, the challenge v2 selector and `attest-collect.v1.cddl`; SEAM-16 owns the packaging, the families `nv-stx.attest.v1`/`nv-stx.attest-verify.v1` and the fail-closed rule INV-EXT-83 (CT-EXT-90 verifier half written here) | `software.*` claims, `plugin-worker/q/<package>`, `attest::FormatProvider` |
| SEAM-17 MGT | routes for admission, trust, certificates, endpoints, enrollment, `attestation`/`identity` CLI; enrollment claims are one node-authority resource with a `kind` (§3.17.1 there, OD-MGT-03 (a), owning decision of OD-ID-11); `device-authorizations` served only by the console (OD-MGT-31); `/v1/recovery` challenge/response and the `RecoveryPolicy` payload (§3.19 there); KMS administration through the SCC relay (§3.21.3 there), reached from CP-023 over `agent.mgmt` with the §3.13.1 client identity | §3.13.1, §3.22, §3.23 |
| SEAM-18 TEL | audit envelope, `id.*` kind registry (0x0005xxxx) and metric catalogue that §3.24 follows; requested additions: kinds `id.cert.issued`/`renewed`, `id.reference_set.changed`, `id.trust_bundle.changed`, `id.peer.rejected`, `id.role.fenced`/`readmitted`, metrics `nvstx_id_admission_remaining_validity_seconds`, `nvstx_id_feed_generation_lag_seconds`, `nvstx_id_negotiated_pq`; audit records carry `nv_stx_types::ClaimClass` | §3.24, `ClaimClass` |
| SEAM-19 DEP | key store paths, uids, systemd units (`nv-stx-provider@<cp>`, `nv-stx-frontend`), verifier and agent process model; configuration key rule (§3.10 there) that the `identity.*` keys of §3.25 follow; owner of the development-mode state machine `NodeMode` and `DevelopmentEpoch` (§3.21 there, record 0x8050; enum requested in `nv-stx-config`, §3.3); host-journal records 0x8012 `RecoveryPolicy` (recovery public keys), 0x8013 `IdentityFloors` (requested), 0x8020/0x8021 (floors read by this seam); `Requalification` fields `credentials_rotated` and `fresh_admission` | `ServiceKeyStore` paths, `NodeMode`, journal records, `schemas/config/identity.v1.schema.json` |
| SEAM-20 ERR | `ID_*` codes with their `ErrorKind` and `RetryClass` (§6.1, matching the SEAM-20 §3.6 seeds); `ID_ENDPOINT_AUTHORITY_MISMATCH` and `ID_ENDPOINT_UNKNOWN` retired before first use | `schemas/errors/id.v1.toml` |
| SEAM-21 ADM | pre-authentication budgets and verifier queue limits | rate limits |
| SEAM-22 KMS | KMS member admission, recovery and consensus choice reused by the verifier journal; each member's `svc` leaf (role `kms`) used only as a `verifier.api` client and (0.8) the K1 `audit-seal` signer (§3.19.2, §3.20); `nvkms-peer/1` `PEER_HELLO` carries `admission_result` (§3.12); CP-023's provider-process identity is the caller identity of cluster KMS-administration routes (OD-KMS-01); cites `identity.feed.max_staleness_s`; nv-stx-kms runs the §3.19.1 signer check on every `KmsAdminAssertion` (INV-ID-49); (0.25) member custody names the evidence-format codes its profile admits (SEAM-22 0.14 `CustodyProfile::evidence_codes`), and `TrustRoot`'s Rust names are neutral with unchanged bytes | `kms` plane, `svc` leaf role `kms`, `evidence::TrustRoot` |
| SEAM-23 CON | enrollment flow, channel, registry; this seam supplies identity fields, the `EnrollmentGrant` content and encoding (§3.6 rule 7: `delegated_actions` as SEAM-23 §3.5.3 `ActionGroup` codes, COSE_Sign1 by the device-management CA), the `console-tls-v1` profile (§3.13.1) and the keys `identity.enrollment.request_ttl_s` and `identity.credential.mgmt_ttl_s` that SEAM-23 cites by exact name; payload owner of records 0x8020 `ConsumedClaim` and 0x8021 `ConsoleBinding` whose generations are identity floors; enrollment audit uses its `con.*` kinds (§3.24) | §3.6, §3.3, §3.13.1, §3.25 |
| SEAM-24 BAK | admission of the restore target identity; identity/configuration recovery into staging | replacement rules §3.22 |
| SEAM-25 BIL | none directly; billing exports authenticate with ordinary service identities | `svc` plane |
| SEAM-26 NVP | `nv-stx-provider@nvi-*` adapter processes hold their own `svc` identities (§3.20) and never approve their own identity; `PlatformLifecycleAdapter` post-change admission; `SecuritySignalSource` never substitutes for evidence; platform-matrix rows name evidence formats | `HardwareClass`, refresh triggers |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-ID-01 | Custody of the cluster identity root | (a) offline key held by the security administrator; (b) online in the verifier signer; (c) M-of-N administrator shares | Interim (M0 freeze, 6 November 2026): (a) for M1, signing only member certificates, issuing CAs, trust bundles and bootstrap admissions; (c) later | M0 |
| OD-ID-02 | Signature algorithms for MK, service leaves, CAs and decisions | ECDSA P-256/P-384; Ed25519; ML-DSA-65 | Closed (7 November 2026), closed at M0 by WP-M0-10 evidence: ECDSA P-256 for `MK` and service leaves, ECDSA P-384 for CAs and ES256 for decisions at M1, the recorded default; ML-DSA for the `kms` plane comes after M2 qualification (MVP §10 L728; §9 M2 row). Every algorithm is in the pinned `aws-lc-rs` 1.18.2 (WP-M0-10 fact A13) and passes its known answer on the fsp01 BF3; on its A78AE, P-256 sign takes 26.2 µs and verify 85.6 µs, and P-384 verify 405.9 µs (medians). rustls/webpki compatibility on the pinned builds: a mutual-TLS handshake on the hybrid KMS profile with a P-384 CA and P-256 leaves completed between the aarch64 card and an x86_64 workstation (TLS 1.3, `0x1302`, `0x11EC`, peer authentication reported as `EcdsaP256`, classical), and a full in-memory handshake costs 1.85 ms for both sides on one A78AE core. TiKV/PD compatibility: the pinned PD and TiKV v8.5.8 accept the §3.12 profile (P-384 issuing CAs, P-256 leaves) on every client and peer listener under the §3.13 listener rule, in the off-card shakedowns of WP-M0-11 task 2a (linux/amd64 binaries); the card half of CT-ID-24 stays open. Ed25519 is not adopted. Single-card development evidence (D24); BF4 NOT_AVAILABLE (D8). | M0 |
| OD-ID-03 | Verifier state store and HA | (a) own replicated journal; (b) CP-019 infrastructure domain; (c) single signer | Interim (M0 freeze, 6 November 2026): (a), three members for HA, at least two on distinct cards in production, one in development; avoids the TiKV certificate-renewal deadlock | M0 with SEAM-22 |
| OD-ID-04 | Hybrid key exchange on `svc`/`meta` planes. The baseline requires the hybrid group only for `hybrid-kms` (MVP §10 L726); the companion plan requires the admitted hybrid group rather than a preference for the confidential layer (CONF §7 L320) | preferred; required | Interim (M0 freeze, 6 November 2026): preferred with reporting at M1 (required already on `kms`); required for any confidential-profile session (§3.26); revisit at M2 once TiKV/PD hybrid support on the pinned build is known | M0 |
| OD-ID-05 | Evidence collection path | agent-mediated; verifier-direct to the BMC | Interim (M0 freeze, 6 November 2026): agent-mediated (MVP §3 L142); verifier-direct only where BMC credentials must not reach the card | M0 (after fsp01 BMC probe) |
| OD-ID-06 | Endpoint private-key custody across a 1+N pool | per-member CSR keys; one imported key distributed by secret reference; both | Interim (M0 freeze, 6 November 2026): both, default per-member CSR keys (key never leaves the member); imported keys for operators whose CA cannot issue per member | M0 with SEAM-07/SEAM-12 |
| OD-ID-07 | Verifier placement and naming (the architecture places verifier/admission workers in "trusted shared management services" but names neither the service nor the hosting cards when no KMS fleet exists; `nv-stx-verifier` is the product owner's name of 31 Oct 2026) | dedicated management BF cards; co-located on KMS cards; co-located on storage/PD cards of the management pool; approved non-BF management hosts | Interim (M0 freeze, 6 November 2026): BF cards in the shared management pool: with a KMS fleet, co-located on KMS cards (separate uid and keys) (MVP §3 L274); without one, at least two members on different storage/PD cards, each in its own process and uid, never admitting its own card (INV-ID-41) | M0 |
| OD-ID-08 | Who serves `/v1/system/admission` (COV L221 vs API-B16 COV L48) | node built-in host; verifier | Interim (M0 freeze, 6 November 2026): cluster scope served by the verifier through management-host forwarding; node scope read-only status from the agent | M0 with SEAM-17 |
| OD-ID-09 | Enrollment protocol and message shapes (DIST §3 L86) | RFC 8628 device authorization plus nv-stx CSR extension; custom | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**, aligned with SEAM-23 OD-CON-04 (a) as proposed in #211; the exact message shapes are frozen with SEAM-23 (WP-M0-08 task 6). The recorded default: RFC 8628 pattern with §3.6 fields; exact shapes frozen with CON | M0 with SEAM-23 |
| OD-ID-10 | Bounded unattended enrollment grant (DIST §3 L90) | §3.6 rule 7 shape; reuse of claims | **Closed (1 November 2026, WP-M0-08 Gate A): §3.6 rule 7**, aligned with SEAM-23 OD-CON-15 as proposed in #211; never a wildcard. The recorded default: §3.6 rule 7 | M0 with SEAM-23 |
| OD-ID-11 | Enrollment-claim verbs differ: node create/inspect/cancel (ADMIN §1.3 L62) vs `S/enrollment-claims` inspect/consume/renew (ADMIN §9.3 L295) | one route set; node vs cluster split | **Closed (1 November 2026, WP-M0-08 Gate A): (a)**, the same answer as SEAM-17 OD-MGT-03 (a) (#196, c35694b), and aligned with SEAM-23 OD-CON-18 as proposed in #211. The recorded default: owned by SEAM-17 OD-MGT-03 (route owner), recommended (a) there and here: one node-authority `/v1/system/enrollment-claims` resource with a `kind` and the union of verbs (SEAM-17 §3.17.1); `cluster_join` claims are created on the node and consumed by the cluster authority through `/{claim_id}/consume`; there is no separate cluster `S/enrollment-claims` collection; SEAM-23 OD-CON-18 adopts the same model. This seam supplies only the identity fields of each kind (§3.6) | M0 with SEAM-17/SEAM-23 |
| OD-ID-12 | ID kinds (challenges, evidence, reference sets, policies, issued certificates, members, revocations, bundles, grants) and new generation newtypes (`KeyEpoch`, `ConsoleBindingGeneration`, `AdmissionPolicyGeneration`, `ReferenceSetGeneration`, `CollateralGeneration`, `TrustBundleGeneration`, `RevocationFeedGeneration`, `ServiceScopeGeneration`) | SEAM-02 range `0x00E0-0x00EF` (requested; 0x00A0-0x00AF is TEL's) plus rows in the SEAM-02 generation table; reuse DM range; reuse `CredentialGeneration` for console bindings | **Closed (2 November 2026, WP-M0-19 S1): the default.** SEAM-02 records it: kinds `0x00E0`-`0x00E7` in §3.2 and `schemas/records/dm/id-kinds.v1.json` (`0x00E8` `EnrollmentGrantId` is the console's), and all eight generation newtypes in SEAM-02 §3.8. Owner consent nv-stx7; WP-M0-17 mints `0x00E0`-`0x00E7` under this range. The recorded default: SEAM-02 range `0x00E0-0x00EF` (recorded under SEAM-02 OD-DM-20; `RevocationId` prefix `rx`, since `rv` is SEAM-16's `RepresentationId`) and new generation rows (§3.3); console binding gets its own generation because ADMIN and DIST track binding and credential generations separately (ADMIN §1.3 L64, L65, L74; DIST §3 L87) | M0 with SEAM-02 |
| OD-ID-13 | Lifetimes and refresh defaults | §3.25 values; others | Interim (M0 freeze, 6 November 2026): §3.25, then tuned from fsp01 BMC latency and M3 load | M0 (MVP §3 L278) |
| OD-ID-14 | MK and service-key storage (MVP §15 L1017 requires "qualified local protected storage" for the card identity key) | file 0600 under the role uid on the card's root filesystem; an fTPM-backed store if NVIDIA confirms support on the pinned BSP (CONF §3.1 L112); another qualified hardware-backed store | **Closed (1 November 2026, WP-M0-08 Gate A): the recorded default, and nothing beyond it.** The closure records the choice (a file-backed baseline). The M0 qualification of that baseline as the "local protected storage" (permissions, uid separation, no export path, backup exclusion) remains a verification obligation, and no hardware key protection is claimed until it is qualified; MVP §15 L1017 [ARCH] is unchanged. The recorded default: file-backed baseline, qualified in M0 as the "local protected storage" (permissions, uid separation, no export path, backup exclusion); never claim hardware key protection without qualification | M0 |
| OD-ID-15 | BF4 evidence schema and fixtures (MVP §3 L272; CONF §3 L110) | obtain from NVIDIA; block BF4 production admission | Interim (M0 freeze, 6 November 2026): obtain BF4 fixtures for the M0 exit evidence (MVP §21 L1570 requires "actual BF3/BF4 device-evidence ... fixtures"); block BF4 production admission until its format is admitted; BF4 development cards use the development domain | M0 exit (fixtures); M1 (BF4 production admission) |
| OD-ID-16 | TiKV/PD TLS capabilities on the pinned build (name restriction, certificate reload) | plane-only restriction; name restriction; restart on renewal | **Closed in draft (2 November 2026, WP-M0-19 from the WP-M0-11 qualification runs of #320; owner nv-stx7): the §3.13 TiKV/PD listener rule.** Plane-only restriction holds on the three `meta` listeners (2379, 2380, 20160), and in-place reload is qualified (under 0.02 s), so no rolling restart is needed. The measurement **refuted the pre-measurement default for the TiKV status server**: port 20180 authenticated no client and served `/config` and a CPU profile, over TLS 1.2 only. So the rule adds the status server disabled (`status-addr = ""`) and name restriction (`cert-allowed-cn`) as defence in depth. CT-ID-24 asserts the listener set, 20180 absent and PD's loopback proxies serving nothing. Development evidence off card; the real-card half is CT-ID-24's. The pre-measurement default was: plane-only restriction is sufficient; qualify reload, else rolling restart within renewal window | M0 |
| OD-ID-17 | Identity issuance in a single-card development domain. Tension: no requester self-approval and a host-installed verifier cannot approve its host (MVP §3 L169, L274; ADMIN §1.1 L46) versus "every plugin executable and nv-stx service remains native ARM64 Linux on the card" in the PDK profile (MVP §3 L240) | (a) a development verifier inside the off-card PDK console backend; (b) an on-card verifier with a self-approval exception; (c) no verifier: a development root generated on the card at mode entry issues `dev-*` leaves with `mode = development` and no device decision, and BF3 evidence verification runs only as an off-card M0 feasibility harness | **Open** (8 November 2026, Gate A status token: the operator's confirmation of DEV-0 OQ-D0-16 is pending, asked as q71; until it is recorded the gate reads this row as open, and the closure at (c) as built below stands as the SEAM-13 owner's ruling and the working contract). (c): violates neither rule, matches SEAM-15 OD-KEY-13 (development trust anchors generated at mode entry), and development admission never manufactures production evidence (MKT L553); one verifier process may still run on the card for functional tests only (§3.17; SEAM-19 `dev-combined`), issuing nothing for its own card and nothing in `prod`. **Closed at (c) as built** (#1060, #1070; lane nv-stx7's rulings Q1-Q5, 7 November 2026):<br>- **Root:** a P-256 self-signed CA (pathLen 0), created after the enable batch is durable and reloaded at start in Development.<br>- **Domain:** `dev-<16 hex>`, random per entry (Q2).<br>- **Q3 (d), no CSR (INV-ID-32 intact):** the key is a raw 65-byte P-256 point. The PoP is ECDSA-P256-SHA256 over `"nv-stx/dev-root-pop/v1" ‖ domain ‖ node(16) ‖ role ‖ nonce(32)`. The root issues the nonce and spends it once before the check, with at most 64 outstanding. The roles are `lb`, `storage`, `metadata-tikv` and `metadata-pd`, and on main `DEV_ROOT_ROLES` adds `verifier`, `agent` and `kms` (#1385). The `agent` leaf is issued only at mode entry, never through `RequestServiceAdmission` (§3.17).<br>- **Q4 (a), the leaf:** SAN `nvstx://dev-<id>/cl_<NodeId digits>/node/<node>/role/<role>` (the ClusterId from `TypedId::from_bytes`); EKU serverAuth+clientAuth; validity from issue−300 s to min(root, issue+24 h).<br>- `VerifiedLeaf::require_domain` is §3.15 check 3's comparison half.<br>- A missing or damaged root in Development is `RootFault` (`Missing`, `Corrupt` or `Unavailable`): issuance is refused and the node stays in Development.<br>- **Q1, the store:** `/var/lib/nv-stx/agent/dev-identity/` (SEAM-19 §3.9). Removal unlinks `root.meta` first, then the other files, fsyncs the store, rmdirs it, then fsyncs the parent. A symlinked store is refused, and create validates an existing path before destroying it. SEAM-19's `revoke_development_capabilities` destroys the root.<br>- **Production exit:** CSRs are parsed in the verifier worker once the roles run under the agent. | DEV-0 |
| OD-ID-18 | Service-key persistence across process restart | ephemeral per process; persisted under §3.12 conditions | Interim (M0 freeze, 6 November 2026): persisted under §3.12 conditions, so TiKV/PD restarts survive short verifier outages | M0 |
| OD-ID-19 | One card key or two: MVP §15 L1017 speaks of a "unique identity key", DIST §3 L85 of an "immutable local identity and locally generated management key", and PDE §8 L162 of "card management/identity keys" | (a) one key `MK` serving both; (b) a long-lived identity key that certifies a rotatable management key | **Closed (1 November 2026, WP-M0-08 Gate A): (a), the recorded default and nothing beyond it**: one card key (`MK`), with `NodeId` as the immutable identity. The recorded default: (a): `NodeId` is the immutable identity (MVP §3 L256), so a separate long-lived identity key adds a second secret that full debugging also exposes (PDE §3 L66) and that must be rotated anyway (ADMIN §9.5 L344) | M0 with SEAM-23 |
| OD-ID-20 | Is the built-in management host one process with the node agent? MVP §3 L170 names `nv-stx-agent`, MVP §3 L181/L187 a "small resident management agent" and "one supervised resident host process when enabled and idle"; the architecture does not say they are one binary | (a) one process `services/nv-stx-agent` (brief §4); (b) separate host and agent processes | Closed: operator decision, 31 October 2026 (D16): (a) one process `services/nv-stx-agent` for the node agent and its built-in management host; this is an interpretation and the MVP text is unchanged. `MK`, `MTK` and the host journal floors stay in one process and uid. Option (b), under which `MK` would have stayed with the management host and the agent would have had its own `svc` leaf, is not selected | M0 with SEAM-19 |
| OD-ID-21 | Custody of service secret rings (§3.19) given that verifier credentials/state are separate from key custody (MVP §3 L169) | (a) verifier signer generates and seals rings; (b) a separate secret-ring service in the management pool; (c) nv-stx-kms when deployed (excluded for the raw profile, MVP §18 L1342) | Interim (M0 freeze, 6 November 2026): (a) for M1, with ring keys in a store separate from decision/CA keys and audited as service secrets, not data keys; revisit if M0 review reads MVP §3 L169 as excluding any secret custody from the verifier | M0 with SEAM-02/SEAM-03/SEAM-07 |
| OD-ID-22 | Single console owner: absolute or default? MVP §3 L242 ("One logical console owner is active at a time") and §15 L1025 read as absolute; ADMIN §1.3 L68 and DIST §3 L96 say "by default" | (a) absolute; (b) default with a future multi-owner policy | Closed: operator decision, 31 October 2026 (D16): (a) a single console owner per card is absolute for M0-M3; this is an interpretation and the MVP text is unchanged. No multi-owner mode is specified anywhere, and INV-ID-38 enforces one owner | M0 with SEAM-23 |
| OD-ID-23 | Server certificate of `agent.mgmt.cluster` (SEAM-12 0x0007), whose shared DNS name `mgmt.{cluster_zone}` spans several management-authority hosts (SEAM-12 OD-NET-13), so a per-node `MK` pin cannot serve it (§3.13.1) | (a) the hosting node's `svc` leaf `agent` with SAN DNS `mgmt.{cluster_zone}` and the node's management address, verified by agents against the trust bundle; (b) an operator-installed enterprise certificate for `mgmt.{cluster_zone}`; (c) (a) by default and (b) when the operator configures it, with the operator CA delivered to agents in the signed cluster-join desired state | (c): agents need no operator PKI, human clients can use the enterprise CA, and neither form is a per-node pin | M1 with SEAM-12 (OD-NET-13) |
| OD-ID-24 | HPKE implementation and recipient key for secret-ring delivery (§3.19). aws-lc-rs 1.18.2 has no HPKE API, and the `svc` leaf key is a signing key (key usage digitalSignature, §3.12) that never leaves its store | Implementation: (a) the pinned rustls HPKE module (`crypto::aws_lc_rs::hpke`, base mode, aws-lc-rs primitives, FIPS-feature aware); (b) first-party RFC 9180 base mode in `nv-stx-identity` from aws-lc-rs ECDH/HKDF/AES-GCM; (c) a new third-party HPKE crate (new dependency, possibly a second crypto backend); (d) no HPKE, rings over mTLS only (fails: nv-stx-agent relays delivery). Recipient key: (i) a dedicated ring-recipient P-256 key per issuance, public key in a CSR attribute and recorded by the signer; (ii) reuse of the `svc` leaf key (ECDH with a signature-only key, and the raw scalar would have to leave the `ServiceKeyStore`); (iii) a separately certified keyAgreement certificate. Sender authentication: a COSE_Sign1 by the decision-signing key, or a dedicated delivery-signing key | Interim (M0 freeze, 6 November 2026; WP-M0-10's card measurement 7 November 2026, closure WP-M0-19's with OD-ID-21): (a)+(i), envelope signed with the decision-signing key under its own content type (§3.19 rules 1-6). No new crate; base mode is enough because the signature authenticates the sender; the recipient key separates ECDH from signing and stays in the role store; qualified by CT-ID-53 against the CFRG vector, since RFC 9180 Appendix A has no vector for this suite. On the fsp01 BF3 the pinned rustls module (`DH_KEM_P256_HKDF_SHA256_AES_256`, base mode) sealed a fresh fixture on the card (three single-shot envelopes and a two-message context) that the independent reference `tools/fixture-ref/hpke_ref.py` opens, and refuses with one ciphertext byte changed (CT-ID-53 card half, Pass); on its A78AE a 1 KiB single-shot seal takes 127.1 µs and an open 139.8 µs (medians, single-card development evidence). | M0 (WP-M0-10 measured 7 November 2026; WP-M0-19 closes with OD-ID-21) |
| OD-ID-25 | Sealing-key custody for scoped tokens that no §3.19 ring reaches (split from SEAM-02 OD-DM-08 by the XO, 1 November 2026): console-scoped tokens (SEAM-02 §3.14 `authority_scope` 3), because §3.19 delivers no ring to nv-stx-console, and node-scoped tokens (`authority_scope` 1) on a node that has no cluster ring yet | (a) issuer-local rings: nv-stx-console holds its own console ring for `authority_scope` 3 tokens, and nv-stx-agent holds a node ring in its SEAM-19 role key store for node-authority tokens; neither ring is generated or delivered by the admission signer; (b) the admission signer generates console and node rings and delivers them through §3.19; (c) another custody defined with SEAM-17 and SEAM-23 | Interim (M0 freeze, 6 November 2026): (a) [PROPOSED]: SEAM-02 §3.14 already makes a console-scoped token issued and verified only by the console named in `authority_id`, and a node-scoped token only by its node, so no distribution is needed. It works on an empty host without the verifier or the data KMS (ADMIN §3 L97; MVP §10 L663) and does not widen §3.19 delivery. Each issuer-local ring rotates as §3.19 rings do (a new `Active` key every 7 days, the previous one `VerifyOnly` for at least one token lifetime), and the node ring is replaced whenever the node's `development_epoch` changes (SEAM-19), so a token issued in development never verifies in production (the INV-ID-19 rule for `MK`) | M0 Gate B, with SEAM-17, SEAM-23 and SEAM-02 |
| OD-ID-26 | Generic-host production device identity (D35.2; MVP §24 L1776; §3.27). A `generic-host` node (SEAM-19 §3.28) has no NVIDIA device identity (§3.1) and no admitted `EvidenceFormat` (§3.8), so today it can be admitted only as `DevelopmentNone` | (a) a TPM 2.0 quote from the host's TPM; (b) an AWS NitroTPM quote on EC2; (c) the EC2 instance identity document (an identity statement, not a measurement); (d) none: `generic-host` stays development and test only. Each of (a)-(c) needs a new `EvidenceFormat` variant, a generic `AttestationProvider`, claim-key rows and a `HardwareClass` row keyed by host class (INV-ID-43), and its primitive is qualified before use (hypothesis: the right primitive differs per platform). SEAM-22 custody (U3) follows the same decision | **Closed in draft (0.11, 2 November 2026): (a)+(b), with (c) as provenance only.** The operator decided D35.2 (production in scope). The format is `Tpm20QuoteV1`; NitroTPM is the same format with its own root and rows; the EC2 instance identity document is RuntimeObserved provenance (§3.27.1). Every primitive is qualify in M0 before any `HardwareClass` row admits | D35.2 (operator; decided 2 November 2026) |
| OD-ID-27 | Generic production `MK` custody and the TPM software stack (§3.27.1 item 4) | (a) TPM-resident non-exportable `MK`, with a pure-Rust TPM command layer over `/dev/tpmrm0`; (b) TPM-resident `MK` through a native TSS (`-sys` crate: a SEAM-01 `[native]` entry, an `unsafe`/FFI inventory, a build script); (c) file-backed `MK` as on the card (OD-ID-14) | Interim (M0 freeze, 6 November 2026): (a): a generic host's filesystem is shared with the host OS, so `MK` is not kept as a file in production; no native TSS without a SEAM-01 change; qualify the command layer in M0 | M0 (with SEAM-01) |
| OD-ID-28 | (0.12, D35.2 addendum C1) Where the TPM-backed HPKE decap path for the generic-production ring-recipient key lives, and how it is qualified (§3.19 rule 1) | (a) `nv-stx-identity::secrets`, beside the rustls path, the TPM doing only the ECDH (`TPM2_ECDH_ZGen`) and aws-lc-rs the HKDF and AEAD; (b) a separate crate; (c) keep the recipient key file-backed on generic hosts and accept the weaker custody | Interim (M0 freeze, 6 November 2026): (a): one decap module; qualified by decapsulating the CFRG vector with a software key through both paths (equal results) and the TPM path against the software path; a TPM without the command falls back to (c) with a weaker `HardwareClass` row, recorded, never silently. The TPM software stack is OD-ID-27's | M0 (with OD-ID-27) |
| OD-ID-29 | (0.12, D35.2 addendum T8) Does generic production measurement extend past boot to the nv-stx binaries (IMA or an equivalent)? | (a) not in v1: PCRs cover the boot chain, and SEAM-19 artifact signature verification covers the binaries at install and start; (b) IMA appraisal or measurement of the nv-stx binaries, with a `measured_boot.*`-style claim; (c) both, IMA optional per `HardwareClass` row | (a): no IMA policy or reference values exist for the nv-stx binaries yet, and signature verification already refuses a tampered artifact at start; revisit when an IMA-capable bed exists | M1 |
| OD-ID-30 | (0.17, D35.2 slice 3b) How a decision consumer selects the signing member key, given that the SEAM-02 §3.16b `nvstx-dcbor-v1` COSE_Sign1 protected header carries only `alg`, `content type` and `x5chain` (no `kid`) | (a) no key identifier: try every current admission-signer member key of the trust bundle (at most 16), require exactly one to verify (no match and an ambiguous match both refuse), then require key 16 `verifier[0]` to be that member; (b) `x5chain` with the member's certificate (about 0.6 KiB of the 4 KiB `admission_result` budget); (c) a SEAM-02 profile v2 adding `kid` | **Closed in draft (a)** (XO ruling, 3 November 2026: fail closed on no match and on an ambiguous match). Reversible: a later decision version may adopt (c) once SEAM-02 defines a v2 profile | M0 |

## 13 Change protocol

A change to this seam updates, in the same change set:

1. This document (bump `Version`, add a Changelog line; never renumber INV/OD/CT IDs; retired IDs are marked
   "Retired").
2. Schemas under `schemas/records/id/`, `schemas/rpc/id/v1/`, `schemas/errors/id.v1.toml`,
   `schemas/config/identity.v1.schema.json`, and new golden fixtures under `schemas/records/id/fixtures/` (old
   fixtures stay; captured BF3 evidence fixtures are sanitized and access-controlled per MVP §16 L1095).
3. `crates/nv-stx-identity` (`SEAM_VERSION`, codecs, traits, state machines) and `services/nv-stx-verifier`
   (implementation; owns no seam) and every `// SEAM-13 INV-ID-NN` enforcement point affected.
4. Consumers: `services/nv-stx-agent`, `services/nv-stx-lb`, `services/nv-stx-storage`, `services/nv-stx-kms`,
   `services/nv-stx-console`, `crates/nv-stx-rpc` (HELLO), `crates/nv-stx-transport`, `crates/nv-stx-kms-client`,
   `crates/nv-stx-kms-core`, `crates/nv-stx-console-proto`, `crates/nv-stx-mgmt-api`, `crates/nv-stx-auth`,
   `crates/nv-stx-extension`, `providers/cp-019-tikv-metadata`, `providers/cp-020-rack-telemetry`,
   `providers/cp-021-s3`, `providers/cp-023-admin`, `providers/authn-reference`, `tools/nv-stxctl`,
   `tools/nv-stx-plugin`, `tools/pdk-mcp`.
5. Neighbour seam documents when a shared type or rule changes (§11), through their own change protocols; for
   example a new ID kind updates SEAM-02's registry (SEAM-02 OD-DM-20 records the ID range `0x00E0-0x00EF`), a
   new route updates SEAM-17, a new audit event updates SEAM-18. Open cross-seam requests from this document:
   SEAM-02 declares `ClaimClass` in `nv-stx-types` and adds `ServiceRole::Frontend`; SEAM-19 adds host-journal
   record `0x8013 IdentityFloors` and hosts `NodeMode` in `nv-stx-config` (both answered: the registry row, and
   SEAM-19 0.31 `devmode::NodeMode`); SEAM-01 grants nv-stx-agent `mint-ids`
   for kind 0x0010 `NodeId` only, matching SEAM-02 §3.2's issuer column (§3.5, 0.14); SEAM-12 renders the frontend readiness
   certificate and pins it by `frontends[].identity_ref`; SEAM-18 registers the `id.*` kinds and metrics marked "requested"
   in §3.24; SEAM-14 registers `mgmt:system.admission.evidence.read`; SEAM-16 carries `admission_result` in the
   remote `nvwk/1` HELLO when remote workers are specified (M2+); SEAM-22 and SEAM-23 cite the renamed §3.25 keys
   (`identity.feed.max_staleness_s`, `identity.enrollment.request_ttl_s`, `identity.credential.mgmt_ttl_s`).
   (0.30) For §3.3 item 8, four open requests in nv-stx's contract PR that follows this one, and one of lane
   nv-stx3's WP-D0-04 t3c-0:
   - SEAM-18 §3.9 names "SEAM-13 for J1 identity-floor advances" beside "SEAM-13 for V1".
   - SEAM-19 §3.21 classifies the `0x8050` records of the development-exit batches (Development → Disabling,
     Disabling → ProductionIneligible) as Recovery-class, and never the aborted entry.
   - SEAM-19 §3.20 names the batch classes `Ordinary`, `LocalOnly`, `Recovery` and `AuditOnly` and states nv-stx's
     ruling 4(b) on #680: a Recovery-class batch carries at least one `0x0100` and at least one state record.
     WP-D0-04 t3b (#685, merged as fb47516f, SEAM-19 0.41) wrote that shape into §3.20's budgets row and added the
     store check; the class names follow in nv-stx's contract PR.
   - (0.30 r10) An OD-DEP row in SEAM-19 §3.20 for a feed sub-quota of the shared 1 MiB reserve (this PR's
     security gate, LOW-2). nv-stx's default: feed batches use at most 256 KiB of it, and a feed batch over that is
     refused while its entries stay enforced in memory. Decide by: before S4c-2's host audit writer merges. Until
     then the bound is the verifier's signed issuance alone ("Never past the budget").
   - (t3c-0, SEAM-19 0.42, lane nv-stx3) SEAM-19 §3.20 names `TierChange`, the class of the store's own
     `tel.audit.reserve_tier_changed` batch, with nv-stx's ruling Q-C4 (a).
   - (0.32, to nv-stx as SEAM-19 owner) The store's Recovery-batch check (§3.3 item 8 "Never unaudited") counts any
     record other than `0x0100` as the state record, the batch's own `0x0040` and `0x0042` included, so it admits an
     audit-only `Teardown` batch at the floors. **SEAM-19's answer (nv-stx, review of #707): accepted, for the whole
     Recovery class.** SEAM-13 writes no SEAM-19 text; this records the answer.
     - It covers every Recovery batch, not only `Teardown`: the store cannot tell them apart (both are
       `BatchClass::Recovery`).
     - SEAM-19's budgets row takes the text nv-stx proposed: a recovery-class batch carries at least one `0x0100` and
       at least one state record, which is neither `0x0100` nor the batch's own `0x0040` or `0x0042`. A batch lacking
       either is refused before its first `write()` with `MGT_LOCAL_PERSIST_FAILED`, at every tier.
     - Reserve relief is not a recovery batch. Compaction has no batch class, and the tier-change door is
       `TierChange`.
     - It is owed before the first route writer of `0x0040`/`0x0042` (S4c-2c). Its tests are SEAM-19's `ct_dep_85_*`.
     - Until it lands, the no-op rule (§3.3 item 8: a no-op writes no state batch) and the batch rule keep an audit-only
       batch from reaching the store as `Teardown`.
   - (0.32) The no-op revoke or unregister (§3.3 item 8). **SEAM-18's answer (nv-stx3, ruling of 5 November 2026):**
     the attempt is audited as one J1 `AuditOnly` event at `normal`, `warn` and `mutation-floor`, and not at all at
     `recovery-floor`, where the route still answers its current view; a failed audit write changes neither the
     answer nor its code, is never retried, and logs one `tracing::warn!`. SEAM-18 §3.9 stands as written. The
     no-op's response is SEAM-17's (nv-stx's #695 Q2 (i) ruling, owed in nv-stx's next SEAM-17 PR), and SEAM-23 0.6
     names the event's detail (nv-stx3).
   - (0.32) SEAM-13 co-decides SEAM-23 OD-CON-29 (no SEAM-13 OD row); SEAM-13's half is §3.16 "The `ConsoleBinding`
     subject", §3.6's `csr` and `binding_floor` rows, and the §6.1 `ID_FLOOR_ROLLBACK` and `ID_KEY_POSSESSION_FAILED`
     rows (meaning and the refused-alone exception; `schemas/errors/id.v1.toml` is unchanged: same codes, kinds and
     retry classes, and its messages still hold).
     - The A1 half (XO ruling: 0.32 absorbs it) is decided as §3.16's rules 1 and 3 and the reservation-counting
       floor: the card reserves floor + 1; the console accepts exactly that; a `ConsoleBinding` bound is clamped
       once and the clamp persisted.
     - Agreed with nv-stx3 under OD-CON-29, for SEAM-23 to write:
       - each reservation's pending `0x8021` carries the cumulative clamp map, (`id`, `subject`) → (signed bound,
         clamp), with a cap and a refusal on overflow;
       - the create route at `binding_floor` = `u64::MAX` answers SEAM-02's `DM_GENERATION_OVERFLOW`;
       - a `transfer` reserves like a pairing: the new binding's pending `0x8021` carries floor + 1.
     - One point stays open with nv-stx3 under OD-CON-29: whether the card's channel renewal (`con.credential.renew`)
       and continuity rotation (`con.key.rotate`) read the feed for a covered binding.
     - Asked of nv-stx3 for CT-CON-56 and OD-CON-29's text:
       - DENY a redeem of a pending record superseded by a later reservation;
       - DENY a create after a restart before the first verified snapshot, and PRESERVE it on a card with no feed;
       - PRESERVE a create retry carrying the stored generation;
       - PRESERVE a re-authorization at its own generation with no reservation;
       - the reservation stays in the pending batch journalled before the create (SEAM-23 0.5 §3.4.1);
       - DENY a re-authorization after a restart whose snapshot re-delivers an entry at a higher floor: the stored
         clamp holds, and a binding reserved after the first apply stays uncovered;
       - DENY a re-authorization at a generation that a raised bound under an existing (`id`, `subject`) now covers;
       - the 0.5 §3.5.2 diagram's "(no floor set)" label, superseded like §3.5.1's sentence;
       - the mirror's rule (§3.16 rule 3): each console revocation reaches the card under a new `id` or a strictly
         higher signed bound, never folded into an existing `id` whose signed bound is already higher;
       - the relief when the clamp map reaches its cap.
   - (0.32, to nv-stx as SEAM-19 owner) Expired and removed console-binding reservations count in the console-binding
     floor (§3.16). SEAM-19 keeps every `0x8021` today: under §3.20 a binding is a security record that compaction
     never drops, and no compaction runs before t3c-2. The t3c-2 plan for 0.44 keeps it outside its fold list
     (§8.10.2 step (1); E2 never-drop). Until a fold exists, the growth of one record per create is a stated
     residual. **SEAM-19's answer (nv-stx, review of #707): a later fold is accepted, with four conditions:**
     - (a) it is an owner rule of SEAM-23, with SEAM-13's consent, and never folds to absence;
     - (b) its check proves, on the full journal and on the folded one, equal values of: the maximum
       `binding_generation` over every `0x8021` (removed and expired reservations included); each (`id`,
       `subject`)'s signed bound and clamp; and each binding's latest state and `revoked_credential_floor`;
     - (c) the fold key never drops the frame that carries the clamp map: either OD-CON-29's encoding carries the
       map forward on every later `0x8021`, or the fold keeps the newest frame that carries the map verbatim;
     - (d) SEAM-23 states the map's cap as a number, and the largest `0x8021` frame fits both `MAX_PAYLOAD`
       (65,536 B) and SEAM-23's ≤ 8 KiB binding update.

     (c) and (d) go to nv-stx3 for SEAM-23 0.6. SEAM-13 is the consenting party under (a), and it consents only to a
     fold that meets (b) in full and (c) (§3.16 "The `ConsoleBinding` subject").
6. When a change touches a Section 4 contract (`AttestationProvider`, `AdmissionPolicy`, `EndpointIdentity`), the
   architecture plan and affected companion contracts change in the same change set [ARCH] (MVP §4 L349).
7. `.claude/skills/nv-stx-seam-service-identity/SKILL.md` if rules or file lists change; the router skill
   `nv-stx-seams` routes edits here.
8. Rerun CT-ID tests at the levels the change touches, including real-card tests (CT-ID-04, -11, -15, -16, -19,
   -20, -22, -42, -43, -44, -49, -50, -51) for any change to evidence, peer proof, floors, enrollment, development
   mode, KMS resumption, post-change re-admission, recovery, endpoint identity, frontend readiness identity or
   management-plane client authentication.

## 14 Source trace

| Requirement/statement | Citation |
|---|---|
| Kernel owns namespace/service authority; qualified product plugins are trusted, tenant plugins brokered | MVP §1 L12 |
| Key custody requires device admission, signed software, authenticated service identities, authorized key release | MVP §1 L26 |
| Confidential layer is a separate phase gate | MVP §1 L30; CONF §1.1 L42 |
| Namespace is an independent security domain | MVP §1 L40 |
| Evidence and service identity flow to the verifier; signed scoped admission result to KMS | MVP §3 L142-L145 |
| Ingress KMS access limited to configured purposes | MVP §3 L137-L138; §10 L708 |
| Shared listeners carry namespace identity; TLS keys never interchangeable | MVP §3 L155 |
| Verifier responsibilities; separate from key custody; no self-approval | MVP §3 L169 |
| Agent cannot approve its own attestation | MVP §3 L170 |
| Unique identity/claim material at activation; no shared factory credentials | MVP §3 L185 |
| Enrolled refresh has explicit intervals; required security expiry enforced | MVP §3 L189 |
| Footprint budgets and their limits | MVP §3 L197-L200, L206 |
| Planned updates use post-update admission | MVP §3 L212 |
| Identity and device admission available without data KMS | MVP §3 L218, L274; §10 L663; §18 L1342 |
| Development mode: enforced controls, refusal with production state, exit requirements | MVP §3 L250-L256 |
| Production device admission; NVIDIA evidence scope; trusted administrator baseline | MVP §3 L260 |
| Three claim types; no agent hash as measurement | MVP §3 L262 |
| Baseline control table (device, software, service identity, key release, visibility) | MVP §3 L266-L270 |
| BF3 SPDM/BMC qualification; BF4 schema required | MVP §3 L272 |
| Verifier pool, bootstrap, trusted-peer admission, association checks, administrator-authorized marking | MVP §3 L274 |
| Device result reuse; software/role checks on launch; KMS checks per lease; no bearer key | MVP §3 L276 |
| Refresh/expiry policy defined in M0; revocation immediate; drain/fence; re-admission | MVP §3 L278 |
| Roles inherit device admission; external peers not NVIDIA-attested; separate CLI exposure; algorithm reporting | MVP §3 L280 |
| Baseline M0/M1 controls need no TEE | MVP §3 L282 |
| LB/storage carry no root-provider credentials | MVP §4 L290 |
| Production verifies signatures, provenance, ABI | MVP §4 L310 |
| `AttestationProvider`, `AdmissionPolicy`, `EndpointIdentity` contracts | MVP §4 L327-L328; CHECK L149-L151 |
| Reject unknown required profiles | MVP §4 L333 |
| Profile identity and claim coverage exposed from M1 | MVP §4 L345 |
| Section 4 changes update plan and companions together | MVP §4 L349 |
| Database credentials stay in the trusted provider; TiKV authenticated transport | MVP §6 L385, L397 |
| Tenant code cannot join trusted processes or obtain credentials | MVP §6 L428 |
| SigV4, endpoint binding and service identity agree; certificate covers endpoint | MVP §6 L448 |
| Shared gateway keeps namespace scope and profile; capabilities bound to worker/device | MVP §9 L611, L613 |
| TLS independent of data-at-rest transforms; CP-011 removal keeps TLS | MVP §10 L631, L647 |
| KMS boundary, admission prerequisites, enrollment of KMS identities | MVP §10 L663-L667 |
| KMS replication only to admitted members | MVP §10 L680 |
| Secure boot and SPDM/CoRIM limits; pinned references | MVP §10 L692-L698 |
| `hybrid-kms`, mTLS preference, classical vs PQ authentication | MVP §10 L726 |
| `pqc-authenticated-kms`, ML-DSA qualification, pinned trust roots | MVP §10 L728 |
| No retry/failover may weaken the required profile | MVP §10 L730 |
| Inventory roles descriptive; admission confers eligibility | MVP §11 L778 |
| HAProxy forwards TLS, holds no keys; PROXY metadata not authority | MVP §12 L828, L870 |
| Isolated members fail closed | MVP §12 L846, L858 |
| Restricted readiness endpoint for HAProxy, separate from public S3 (frontend readiness identity, INV-ID-48) | MVP §12 L858 |
| Instance-local tickets; same-namespace resumption | MVP §12 L854 |
| Member provisioning before serving; shutdown ordering | MVP §12 L856, L860 |
| LB terminates TLS; namespace-bound TLS state; rotation; offload | MVP §12 L864-L866 |
| No 0-RTT on S3 and control endpoints | MVP §12 L868; MKT L432; CHECK L29, L86 |
| Namespace RPC over mTLS; local authenticated transport | MVP §12 L874, L934, L950 |
| No raw client secret key distributed to LB members (`s3-credential-seal` custody) | MVP §12 L874 |
| Secrets use namespace-protected references and delivery channels (§3.19 ring envelopes, INV-ID-50) | MVP §15 L1027 |
| Endpoint TLS keys bound to endpoint/namespace policy; no broad tenant secrets passed to plugin code (INV-ID-24) | MVP §12 L866; MKT §14 L673 |
| Mutually authenticated management connectivity after enrollment; card-initiated mutually authenticated channel (§3.13.1) | MVP §15 L1027, L1033; DIST §4 L115 |
| Inspection profile admits plaintext observers separately | MVP §12 L876 |
| LB uses CP-019 adapter, no DB credential | MVP §12 L880 |
| Every routing candidate and RDMA peer passes admission | MVP §12 L900 |
| mTLS protects control, not RDMA payloads | MVP §12 L956; §20 L1526 |
| Restore recovers identity/configuration in a fenced staging domain | MVP §14 L1011 |
| Card identity key at first enabled startup; enrollment command and bindings | MVP §15 L1017-L1027 |
| Console delivery over outbound mTLS; card verifies independently | MVP §15 L1033 |
| `attestation` CLI group; security-admin authorization for reference/policy changes | MVP §15 L1073 |
| Remote certificate management; `identity` command group | MVP §15 L1077 |
| Attestation audit and reliable telemetry; raw evidence separately authorized | MVP §16 L1095 |
| Publisher credentials and WebTransport authentication | MVP §16 L1145, L1189, L1193 |
| Replacement: fence, enroll, fresh evidence, identity after admission; quarantine of returning node | MVP §17 L1201-L1208 |
| Device and service admission qualification axis | MVP §18 L1260 |
| TLS authority changes; compromised trusted service is TCB failure | MVP §18 L1295, L1299 |
| TLS termination, mutual backend auth, rotation, tickets, 0-RTT replay tests | MVP §18 L1305 |
| Forged local peers rejected | MVP §18 L1317 |
| Device admission test list, 64-node load, claim provenance audit | MVP §18 L1323 |
| TiKV authenticated TLS; claim budgets and single-use codes | MVP §18 L1339-L1340 |
| Core crash recovery preserves identity and mode | MVP §18 L1350 |
| Enrollment contract tests | MVP §18 L1362 |
| Admission before storing customer data | MVP §18 L1364 |
| Compute-tray DPUs subject to admission; no infrastructure credentials to GPU workloads | MVP §19 L1378, L1394 |
| Floors retained across removal/reinstallation | MVP §20 L1420 |
| Kernel function: namespace/service identity binding and provider admission | MVP §20 L1434 |
| Product-service plugins have explicit service identity | MVP §20 L1445; MKT L129 |
| Remote processing admission; no attestation per transfer window | MVP §20 L1522-L1524 |
| Security signals cannot create roles | MVP §20 L1540 |
| Development transport authenticated and isolated | MVP §20 L1536 |
| Delivery stages and exit evidence | MVP §21 L1554-L1585; PDE §7 L139-L154 |
| Requirement coverage rows 19, follow-ups 6, 21, 22, 47 | MVP §22 L1609, L1630, L1645, L1646, L1672 |
| Pin evidence versions, BF4 support, verifier bootstrap/HA, collateral limits, lease expiry | MVP §23 L1682 |
| Namespace-bound TLS on shared listeners | MVP §23 L1684 |
| No baseline acceptance of an unsupported stronger profile | MVP §23 L1688 |
| Zero-plugin host, pinned identity, recovery identity, claim credential limits, floors, maintenance session limits | ADMIN §1.1 L21-L46 |
| Enrolled refresh costs counted; security never removed for footprint | ADMIN §1.2 L54 |
| Console registration as management trust binding; ceremony; ownership; `/nv-dev-core` | ADMIN §1.3 L58-L74 |
| First super administrator via admitted authority; TLS without data KMS | ADMIN §3 L97 |
| Node-maintenance audience; local secrets never forwarded; service TLS keeps its own contract | ADMIN §3.1 L114-L128 |
| System security routes | ADMIN §4 L140 |
| Revocation fences promptly | ADMIN §5 L172 |
| Development upload binds identity, binding and epoch | ADMIN §5.2 L198-L202 |
| Empty-host registration acceptance | ADMIN §8 L259 |
| Endpoint certificate resources | ADMIN §9.2 L282 |
| Enrollment claims; ingress TLS identities | ADMIN §9.3 L295, L301 |
| Admission routes; replacement recovery; `/v1/recovery` | ADMIN §9.4 L314-L320 |
| PDK console framework, local-only mode, re-entry requirements | ADMIN §9.5 L328-L344 |
| Post-platform-operation admission | ADMIN §9.7 L366 |
| Signing and provenance separate from build; signer/issuer checks | DIST §2 L27-L37 |
| Development mode retains identity, TLS and authority | DIST §2.1 L51-L65 |
| PDK bootstrap and single ownership | DIST §2.2 L69-L71 |
| Registration flow, CSR binding, polling credential, unattended grant, `/nv-dev-core`, ownership | DIST §3 L83-L96 |
| Outbound mTLS channel; card checks mode-bound policy; console credential scope | DIST §4 L115-L121 |
| Channel route; M0 freeze; acceptance | DIST §6 L148-L155 |
| Development mode semantics and floors | PDE §1 L17; §2 L27-L43; §3 L56-L68 |
| PDK channel, SSH host identity, `/nv-dev-core` | PDE §4 L74-L99 |
| Build tooling receives no credentials; bundle restore uses fresh identities | PDE §5 L105; §6 L135 |
| Acceptance 2, 3, 8 | PDE §8 L162-L168 |
| Node-scope binding; read-only mode; scoped worker context; local-only mode change | PCFG L13, L56-L58, L81, L93-L95, L195-L201 |
| Development exception never waives TLS or authorization | MKT L17, L23, L29 |
| Signer, provenance and freshness checks | MKT L66 |
| Reused Section 4 contracts | MKT L125 |
| Plugin identity limited to its capability; card verifies before staging; worker transport | MKT L152, L182-L184 |
| Receipt authorship validated | MKT L263 |
| Runtime capability surface only for admitted callers | MKT L390 |
| Recovery cannot approve a new global issuer | MKT L436 |
| Development card rules, re-entry, no development evidence manufactured | MKT L517-L553 |
| Separate signing roots; PQC algorithm reporting | MKT L669, L685 |
| Recovery-installed artifact needs current admission | MKT L712 |
| Acceptance 32 and 34 | MKT L772-L774 |
| Development and production separation; TLS mandatory in both modes | CPD L17-L29, L37 |
| Restored providers need current admission | CPD L49, L253 |
| Production verification rejects unsigned/tampered artifacts | CPD L255 |
| Inspection coverage and privileged observers | CPD L178, L183 |
| Multi-card claims need real topology | CPD L198 |
| API-B03, API-B16, API-B22, API-B28, API-C02..C04 coverage rows | COV L35, L48, L54, L60, L220-L222 |
| Bootstrap credential scope; local-only mode; footprint | COV L79-L87 |
| Console channel and ownership rules | COV L136-L148 |
| Provider evidence grants no roles | COV L163 |
| Platform vs confidential admission distinct; C1 freeze | COV L240-L241 |
| Baseline controls vs confidential extension | CONF §1 L15-L23; §1.1 L34; §1.3 L68-L69 |
| BF3 measurement scope; BF4 gap | CONF §3 L110 |
| Verifier/policy/custody separation; bootstrap terminates in independent authorization | CONF §5.7 L278 |
| BMC Redfish collection, 32-byte challenge | CONF §5.7 L266 |
| Typed claims; decision fields; re-evaluation; quarantine | CONF §5.7 L272-L276 |
| Collateral mirrors and maximum age; PQ vs classical evidence signatures | CONF §5.7 L280 |
| Audit receipts; admission is not freshness | CONF §5.7 L282 |
| aws-lc-rs/rustls; separate reporting of PQ properties | CONF §7 L320-L322 |
| Attestation amortized, never per chunk | CONF §10 L357 |
| Card claiming authenticates enrollment, not data trust | CONF §12 L421 |
| Product-service identities persist | CONF §14 L577 |
| Development card cannot satisfy confidential profile | CONF §15.1 L621 |
| Security events are not logins; mTLS of vendor SDK must be qualified | NVI §2 L23 |
| No integration approves its own identity | NVI §2 L91 |
| Signal record fields | NVI §3 L128 |
| Post-maintenance re-verification | NVI §4 L146-L148 |
| Re-encrypt forwarded control | NVI §5 L152 |
| Pre-auth admission amendment; trusted administration distinct | CHECK L66, L100 |
| rustls hybrid is not PQ authentication; BF3 scope; operational modes | CHECK L244-L246 |
| Device attestation and KMS leases distinct from workload credentials | FUTURE-FEATURES FF-001 L60; FUTURE-AI-DATA-CENTER-PLAN §8 L117 |
| Development KMS colocation never a production key boundary; distinct bucket/product identities | MVP §3 L164, L236 |
| Bounded queues for active work | MVP §3 L204 |
| Single-card testing cannot prove multi-node claims | MVP §3 L254; CPD L198 |
| KMS: no 0-RTT, fresh hybrid exchange on resumption, ticket invalidation, no downgrade | MVP §10 L730 |
| kTLS/NIC offload qualified with registered buffers | MVP §12 L956 |
| Telemetry publisher identity failures and embedded-profile tests | MVP §18 L1315-L1316 |
| Development, confidential and C0 scheduling | MVP §21 L1576, L1580; MKT L735 |
| Pin WebTransport/QUIC stack and rack-LB certificates | MVP §23 L1686 |
| Recovery identity and `/v1/recovery` | ADMIN §1.1 L32; §9.4 L320 |
| Console inventory records binding generation | ADMIN §1.3 L64 |
| Super administrator manages trust | ADMIN §2 L80 |
| Ingress-group TLS identities | ADMIN §9.3 L301 |
| PDK console framework; no seizure of production cards; `/nv-dev-core` limits | ADMIN §9.5 L328-L334 |
| Plugin identity bound to capability; remote worker RPC; runtime surface admitted-only | MKT L152, L336, L390 |
| Readiness guards before transfer authority | MKT L247 |
| Unsigned development never claims production trust | MKT L527; PCFG L195 |
| Signals cannot issue identities or grants | CPD §4 L178 |
| Restoration applies current trust floors | CPD L265 |
| Re-attestation exposed through maintenance APIs | COV L143 |
| Confidential evidence, admission, endpoint and export routes | COV L215-L226, L239 |
| NVIDIA Rust attestation bindings scope; OP-TEE route | CONF §3.1 L112-L114 |
| No Vera capabilities by product name; STX CPU conflict | CONF §1 L23; §3.2 L120 |
| Reserved confidential-phase constraints | CONF §1.2 L48; §1.4 L80; §4 L142; §5 L163; §5.4-§5.8 L223-L286; §7 L314-L318; §9.1 L351-L353; §12 L428; §13.2 L497; §14 L529-L579; §15 L613-L625 |
| OpenShell Rust SDK lacks mTLS client certificates | NVI §2 L21 |
| Host observations bound to enrolled identity; Tower profile separate | NVI §2 L29, L35 |
| Maintenance delegated; post-update admission states; task-ID tracking | NVI §2 L85; §4 L146 |
| Plaintext recipients approved by the confidential layer | NVI §5 L160 |
| (0.25) Hardware evidence adapters separate per platform, implemented by providers; the core keeps a vendor-neutral format table | CONF §7 L316; operator directive of 3 November 2026 (SEAM-16 §3.19.6, INV-EXT-82) |
| (0.30) An explicit reserve-full behaviour: audited mutations rejected, administrator recovery access preserved; identity-floor advances that withdraw access commit at both audit floors, recorded by this seam as SEAM-18 §3.9 requires (§3.3 item 8, INV-ID-60) | MVP §16 L1195; SEAM-18 §3.9; nv-stx's ruling on #680, 5 November 2026 (issuecomment-6647849278, ruling 2) |
| (0.32, once SEAM-23 OD-CON-29 closes on the binding-floor form) The card reserves every new console binding's generation (floor + 1, the floor counting reservations), a feed-covered binding is not re-authorized, and a `ConsoleBinding` bound is clamped to floor + 1 at each apply that sets it, so no two consoles hold one generation for a card and the `ConsoleBinding` feed subject needs no `console_id` (OD-CON-29's A1 half, absorbed by the XO's ruling), with one OD-CON-29 point still open (§13 item 5); a no-op revoke or unregister writes no state batch and answers its current view; the unix binder is an INV-ID-58 site (§3.3, §3.3 item 8, §3.5 item 1, §3.6, §3.16, §6.1, CT-ID-68, CT-ID-71) | MVP §15 L1023 (the credential bound to the card key, console and request); MVP §3 L278 (known revocation stops new grants); MVP §16 L1195 (reserve-full rejects audited mutations); SEAM-23 OD-CON-29 (co-decided with nv-stx3, 5 November 2026); the XO's 0.32 scope and stack rulings, 5 November 2026; nv-stx's #707 review and nv-stx3's SEAM-18 ruling on the no-op audit, 5 November 2026 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-13/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Adversarial review (same draft version): corrected mis-tagged [ARCH] items (SEAM-02 types, token-sealing keys as service secrets, ML-DSA certificate mechanism, KMS-phase CONF rules applied to the baseline, replacement `NodeId`), fixed citations (OD-ID-12, `verifier_queue_max`), aligned the KMS resumption profile with MVP §10 L730, resolved the verifier self-identity gap and pre-admission caller authentication, fixed the Stale-state effects, set the decision size bound to the SEAM-15 limit, made the stage table honest about BF4 fixtures for M0 exit and the fsp01 NVMe-oF data disk, added §3.26 reserved confidential constraints, INV-ID-41..47, CT-ID-41..49 and OD-ID-19..22 |
| 0.1 | 31 October 2026 | Cross-seam audit fixes (same draft version): extension host placed in nv-stx-storage and (feature `gate`) nv-stx-lb, never nv-stx-agent (SEAM-01 INV-WS-33, SEAM-16 OD-EXT-04); `meta` holders limited to TiKV, PD and the CP-019 broker in nv-stx-storage (SEAM-03 OD-MD-09), INV-ID-25 and §3.19 aligned; `kms-mtls-v1` clients are lb and storage only (SEAM-15 OD-KEY-19, SEAM-12 E-03); ID kinds moved to `0x00E0-0x00EF` with `RevocationId` prefix `rx` (SEAM-02 OD-DM-20), OD-ID-12 updated; `IdentityFloors` stored as SEAM-19 record `0x8013`, uses SEAM-19 `NodeMode` and reads console binding, credential and consumed-claim floors from records 0x8020/0x8021; §3.21 rewritten as identity effects of the SEAM-19 mode transitions; recovery identity aligned with SEAM-14/SEAM-17 (public keys in record 0x8012, challenge/response); readiness-probe identity for HAProxy and `nv-stx-frontend` (`frontend` plane, profile `frontend-client-v1`, INV-ID-48, CT-ID-50); provider processes `nv-stx-provider@<cp>` (CP-023, reference AuthenticationProvider, `nvi-*` adapters) named in the header, §2 and §3.20; `services/nv-stx-verifier` owns no seam and carries no `SEAM_VERSION`; `ClaimClass` re-exported from `nv-stx-types`; error and config schemas renamed to `id.v1.toml` and `identity.v1.schema.json`; single-card dev domain may run one functional-test verifier; URI qualifier grammar admits `_` for SEAM-02 text IDs |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `ID_ENDPOINT_AUTHORITY_MISMATCH` and `ID_ENDPOINT_UNKNOWN` retired before first use in favour of SEAM-12 `NET_MISDIRECTED`/`NET_TLS_SNI_UNKNOWN`/`NET_ENDPOINT_NOT_ACTIVE`, and §6.1 gains SEAM-20 Kind and Retry columns matching the SEAM-20 seeds; `nvid/1` codec homed in `nv-stx-identity::verifier_rpc` (SEAM-01 §3.4) and feature `verifier` limited to the verifier and the workstation bootstrap-verification artifact, never the card build of `nv-stxctl` (SEAM-01 CT-WS-36); §3.14 HELLO note brought up to date with SEAM-08 §3.6, `transcript_v1` binds the Unix-domain `cap_key_share`s and both TLS exporter labels are listed (SEAM-14 §3.15.1); every service-peer HELLO carries the signed `admission_result`, §3.15 check 6 needs no device-decision bytes; §3.24 audit kinds and metrics renamed to the SEAM-18 registry (`id.attestation.challenge_issued`, `id.evidence.evaluated`, `id.admission.granted/denied/renewed/revoked`, `id.trust_policy.changed`, new `id.quarantine.*`/`id.recovery.*` details, extra kinds and metrics requested; enrollment and mode events reuse `con.*`/`dev.mode.*`); OD-ID-11 now follows SEAM-17 OD-MGT-03 (a) and `/v1/system/device-authorizations` is a console route; raw-evidence grant spelled `mgmt:system.admission.evidence.read`; §3.25 keys renamed to SEAM-19 dotted, unit-suffixed `identity.*` keys; record 0x8012 named `RecoveryPolicy`; nv-stx-kms gets an `svc` leaf (role `kms`) for `verifier.api` only; new §3.13.1 management-plane client authentication (E-20, E-21, E-23, E-24), `agent.mgmt.cluster` server certificate (new OD-ID-23) and `console-tls-v1`, agent `svc` uses listed; ring purpose `s3-credential-seal` added for `storage/q/cp-019`; `EnrollmentGrant.scope` typed as `delegated_actions` with a CBOR key table and `enrollment-grant.v1.cddl`; [ARCH]/[PROPOSED] tags corrected for credential and ticket lifetimes, INV-ID-24 and §3.18 rule 6, and the plugin-worker identity citation; new CT-ID-51 |
| 0.1 | 31 October 2026 | `RolePolicy.approved_releases` is typed `Vec<ArtifactDigest>` (SEAM-02 §3.7b; SEAM-19 §3.14 semantics), replacing an undeclared reference type |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): §11 SEAM-09 row names SEAM-09's `AdmittedPeer` admission fields |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: SEAM-12 maps `console.api` to `console-tls-v1` through its new policy `tls.console` and names the §3.13.1 identities on E-20, E-21 and E-23 (E-21/E-23 dialled by `nv-stx-provider@cp-023`); the matching §13 item 5 request and the §11 SEAM-12 'requested' note are closed; no profile, ID or error code changed |
| 0.1 | 31 October 2026 | Cross-seam adjudication (no ID renumbered): §3.3 records that 0x00E8 `EnrollmentGrantId` is issued and minted by `nv-stx-console`. The verifier's `mint-ids` kinds are 0x0019 and 0x00E0-0x00E7 (SEAM-02 OD-DM-17, SEAM-01 INV-WS-40) |
| 0.1 | 31 October 2026 | Cross-seam adjudication (version unchanged, pre-freeze): new §3.19.1 defines `authz-assertion` (requested by SEAM-14 OD-AUZ-27) as signing SEAM-14 `KmsAdminAssertion`s with the minter's existing `svc` leaf (`agent` on the KMS card for node authority, `storage` hosting CP-018 for cluster authority; chain in COSE `x5chain`), plus the signer check nv-stx-kms runs. No ring, key or certificate added. Updated to match: §1 row 16, §3.2 `src/signing.rs`, the §3.13 `svc-mtls-v1` Used-by cell, a §3.19 pointer, the §3.20 agent, storage and nv-stx-kms rows, `ID_KEY_POSSESSION_FAILED`, INV-ID-49, CT-ID-52 and the §11 SEAM-14/SEAM-22 rows |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: `RolePolicy.approved_releases` as `Vec<ArtifactDigest>`; §11 SEAM-09 interface is `AdmittedPeer`; `console.api` → `console-tls-v1` via SEAM-12 `tls.console`, E-21/E-23 dialled by `nv-stx-provider@cp-023`, §13 item 5 request closed; 0x00E8 `EnrollmentGrantId` minted by `nv-stx-console`; `authz-assertion` signing use (§3.19.1, INV-ID-49, CT-ID-52); no ID renumbered, no OD changed |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded (version unchanged, pre-freeze); §12 OD-ID-20 closed at (a), one process `services/nv-stx-agent` for the agent and its built-in management host, and OD-ID-22 closed at (a), a single console owner per card is absolute for M0-M3, both by operator decision, 31 October 2026 (D16), as interpretations with the MVP text unchanged; the INV-ID-38 note now says single ownership is absolute for M0-M3 (OD-ID-22 closed, D16) instead of "see OD-ID-22". D16 is the only decision routed to this seam; no M0 §11 recommendation applies here; no ID renumbered |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): SPDM/Redfish qualification and the §9 fsp01 heading name the D26 pin (firmware 32.50.1002, DOCA 3.5.0098, Ubuntu 24.04.4); CT-ID-44 notes that a D26 recorded upgrade gives a real firmware-change trigger on fsp01; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | `ID_EVIDENCE_MALFORMED` added (XO ruling on the WP-M0-17 question, lane nv-stx7). §3.8 row 3 now distinguishes empty, oversized or unparseable vendor evidence (new code) from a well-formed response with another nonce (`ID_EVIDENCE_NONCE_MISMATCH`). Row 10 (an HTTP 2xx is never evidence) names the new code. §6.1 gains the row (`payload_invalid`, `no`, deny + audit). CT-ID-05 lists the case. No ID renumbered; `nv-stx-identity` `SEAM_VERSION` = 0.2 |
| 0.3 | 1 November 2026 | Secret-ring delivery proposal (orchestrator request, lane nv-stx7; held for the XO's GO). The old §3.19 text encrypted rings "to the recipient's current service key" with an unnamed HPKE implementation. But aws-lc-rs 1.18.2 has no HPKE API, and the `svc` key is signature-only (§3.12 key usage digitalSignature) and never leaves its store. New OD-ID-24 recommends (a)+(i): the pinned rustls HPKE module (`DH_KEM_P256_HKDF_SHA256_AES_256`, base mode) and a dedicated ring-recipient key per issuance, carried in the CSR. §3.12 gains the ring-recipient key row. §3.19 gains envelope rules 1-6: suite, recipient key, `info`/AAD binding, a signer COSE_Sign1 under its own content type, anti-rollback, and qualification. §6.1 `ID_KEY_POSSESSION_FAILED` names the ring cases, and `ID_FLOOR_ROLLBACK` gains the ring-envelope exception: the envelope is refused alone and the role is not fenced. A re-delivery of the installed generation is a no-op, and the installed generation is persisted across a restart. New INV-ID-50 and CT-ID-53 (the CFRG vector, pinned by digest, since RFC 9180 Appendix A has no vector for this suite). §14 gains a trace row. §12 has one new open decision by M0. No ID renumbered; `nv-stx-identity` `SEAM_VERSION` = 0.3 |
| 0.4 | 1 November 2026 | XO ruling on SEAM-02 OD-DM-08 (lane nv-stx, seam-document owner; WP-M0-07 Gate A): the custody that OD-DM-08 left unsettled moves here as OD-ID-25, owned with SEAM-17, SEAM-23 and SEAM-02 and decided by M0 Gate B. It covers console-scoped tokens (`authority_scope` 3) and node-scoped tokens on a node with no cluster ring yet; the recommended default (a) is issuer-local rings, with §3.19 rotation and a node ring replaced on every `development_epoch` change [PROPOSED]. §3.19 says its rings serve cluster and namespace authority and points to OD-ID-25. OD-DM-08 closes at (d) in SEAM-02 0.6. No INV or CT added; no ID renumbered; `nv-stx-identity` `SEAM_VERSION` = 0.4 |
| 0.5 | 1 November 2026 | WP-M0-08 Gate A pass, the SEAM-13 enrollment ODs (drafted by lane nv-stx3 for the owner, lane nv-stx7, who reviews and approves on the PR; aligned with SEAM-23 0.2 as proposed in #211; this change lands after #211). Five ODs closed at their recommended defaults, each row keeping its default text: OD-ID-09 (the RFC 8628 pattern with the §3.6 fields; exact shapes frozen with SEAM-23, aligned with OD-CON-04 as proposed in #211); OD-ID-10 (§3.6 rule 7, aligned with OD-CON-15 as proposed in #211); OD-ID-11 (a), the same answer as SEAM-17 OD-MGT-03 (a) (#196) and aligned with SEAM-23 OD-CON-18 as proposed in #211; OD-ID-14 (the file-backed baseline, recorded as the choice only: its M0 qualification as "local protected storage" remains a verification obligation and no hardware key protection is claimed; MVP §15 L1017 unchanged); OD-ID-19 (a), one card key `MK` with `NodeId` as the immutable identity. OD-ID-14 and OD-ID-19 are key-custody decisions closed strictly at their defaults, at the owner's direction. None departs from its default. OD-ID-17 stays open at its recommended default (c): the Operator co-owns it through DEV-0 OQ-D0-16, a "Confirm" item with no recorded answer in `OPERATOR-DECISIONS.md`; it closes when that confirmation is recorded (owner's review, #216). No INV, CT or OD added, renumbered or retired; no ID kind or journal record touched. `nv-stx-identity` `SEAM_VERSION` = 0.5 and the catalogue follow; SEAM-13 has no schema files with a version header yet |
| 0.6 | 1 November 2026 | §3.19.2 signing use `audit-seal` and §1 row 17 [PROPOSED], closing SEAM-18 OD-TEL-14 with SEAM-18 0.5 (drafted by lane nv-stx6 at the request of this seam's owner lane nv-stx7, who reviews it). The `svc` leaf of `storage` or of an admitted `agent` signs SEAM-18's domain-separated `seal_input` (ECDSA P-256/SHA-256), which binds the batch, the leaf certificate digest and the sealing time. An audit reader's signer check judges the leaf at `sealed_unix_ns` with the clock interval (unqualified time reported, never a pass), checks the chain to a current or retained `svc`-issuing CA, the role and node, and revocation by effective time (after sealing: reported, never re-judged), so a batch verifies after its ≤ 24 h leaf expires. The kms and verifier leaves keep their existing uses: their sealers, the pre-admission agent (`MK`) and nv-stx-console are SEAM-18 OD-TEL-22, and K1 follows as a SEAM-22 + SEAM-13 change. Added INV-ID-51 (tested through SEAM-18 CT-TEL-10). `nv-stx-identity` `SEAM_VERSION` = 0.6 and the catalogue follow; SEAM-13 has no schema files with a version header. Owner review (nv-stx7): check (iii) and INV-ID-51 bind the signer role to the stream's registered sealer role (SEAM-18 §3.8: `storage` for T1/T2, `agent` for J1), so a valid leaf of another role on the same node cannot sign that node's batches |
| 0.7 | 2 November 2026 | D35 contract PR (a), the `generic-host` deployment profile (operator directive D35; XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026; D35.2 pending with the operator). New §3.27 "Deployment profiles (D35)" cites MVP §24 and SEAM-19 §3.28 and lists how each BlueField-only statement of this seam reads on a generic host. Until the operator decides D35.2, a generic host is admitted only as `DevelopmentNone`, for development and test, and there is no generic production admission. The file-backed `MK` of OD-ID-14 works on generic hosts unchanged. The §3.1 device-identity row, INV-ID-07 and INV-ID-45 carry same-line `bluefield` markers; INV-ID-07 and INV-ID-45 also state that they bind `generic-host` unchanged. Added OD-ID-26 (generic-host production device identity: TPM 2.0, NitroTPM or the EC2 instance identity document; default development and test only until D35.2). No `EvidenceFormat` variant, `AttestationProvider` or production identity text is added: that is PR (b), after D35.2. No BlueField rule is relaxed. No code rule is added, so nothing tagged D35 item 2 or 3 is pending here; the generic host itself is not deployable until SEAM-19 §3.28's item-2 rules land. No INV or CT added |
| 0.8 | 1 November 2026 | Lane nv-stx7 (owner; the K1 follow-up of SEAM-18 OD-TEL-22, with SEAM-22 0.8 and SEAM-18 0.8; written as 0.7 and renumbered 0.8 at the rebase after #260's D35 0.7 landed). §3.19.2: a third signer, the `svc` leaf `kms` of nv-stx-kms sealing its K1 audit store, using the sentence lane nv-stx6 proposed. That leaf is widened from a `verifier.api` client only to that use plus `audit-seal`, and is still never presented on `kms.client` or `kms.peer`. Check (iii) maps K1 → `kms`. Check (iv) now reads the feed entry's new `effective_from_ms`: before this, the check had no defined input, because entries carried only `effective_generation`. §3.16: entries gain `effective_from_ms` and consumer rule 7. It is the instant trust ended: `issued_at_ms`, or, for a suspected key compromise, the suspected compromise time, defaulting to the earliest covered `notBefore` (or 0) when unknown; it is never later than `issued_at_ms`, and an entry that breaks that rule is still applied, clamped to `issued_at_ms` and reported, never dropped, so the rule fails closed. Live consumers still act on receipt. Check (iv) compares the value in nanoseconds against the upper bound of the `clock` interval. This was agreed with lane nv-stx6 in the #247 review, so a stolen key cannot backdate signatures past its revocation. §1 rows 17 and the `svc` plane, the trust-chain diagram, the §3.20 kms row, INV-ID-51 and the §11 SEAM-22 row follow. No INV, CT or OD added or renumbered; the feed CDDL is not created yet and takes the field when it is |
| 0.9 | 2 November 2026 | WP-M0-19 S1 (lane nv-stx for the freeze WP; owner consent nv-stx7). **OD-ID-12 closed** at its default: SEAM-02 already records the `0x00E0`-`0x00EF` range (§3.2, `id-kinds.v1.json`, OD-DM-20, `rx`) and all eight generation newtypes (§3.8), so nothing is left to register. No other row, INV, CT, wire field, encoding or code changes; `SEAM_VERSION` is 0.9 |
| 0.10 | 2 November 2026 | OD-ID-16, the early Gate B1 record (lane nv-stx drafting for WP-M0-19 at owner nv-stx7's request, who reviews). The evidence is nv-stx5's WP-M0-11 task 2a qualification runs, #320: pinned TiKV/PD v8.5.8, off card, development evidence. **§3.13:** the `meta-mtls-v1` TLS cell is now 1.3, qualified, and a new TiKV/PD listener rule says: the `meta` listeners are 2379, 2380 and 20160, with in-place reload; the TiKV status server is disabled (it authenticated no client, was TLS 1.2-only and served `/config` and a CPU profile); `cert-allowed-cn` is defence in depth; PD's loopback proxies are "loopback-only, serves nothing". **§3.20:** the TiKV/PD row points at the rule. **§10:** CT-ID-24 asserts the listener set, 20180 absent and the loopback census. **§12:** OD-ID-16 is closed in draft. The measurement refuted the pre-measurement default ("plane-only is sufficient") for the status server, and the row says so. **Not yet compliant** (follow-up owned by nv-stx5, WP-M0-11): the `tikv-pd-fit` harness still renders `status-addr = "127.0.0.1:20180"` (`config.rs` L39/L108) and expects 20180 (`TLS_EXPECTED_PORTS`, the `probe.rs` tests, `tikv-pd-METHOD.md` §7 item 7, L224, L527). The follow-up makes four changes: (1) `status-addr = ""`; (2) `cert-allowed-cn`; (3) 20180 required absent; (4) the loopback-proxy census. Until it lands, no run of the old harness counts as CT-ID-24 evidence. **TiKV `/metrics` on 20180:** for WP-M0-11 it is confirmed by nv-stx5 that nothing reads it (the fit's health probe uses PD 2379 only, RSS and CPU come from `/proc`, and write amplification will not use `/metrics`); for WP-M0-20, `git grep` by nv-stx found no reader, and its owner's confirmation is not yet received. No ID, wire field, encoding or code changes; `SEAM_VERSION` is 0.10 |
| 0.11 | 2 November 2026 | D35.2 generic-host production identity (lane nv-stx7, owner; reviewer nv-stx; operator ruling D35.2 of 2 November 2026, 11:05, recorded in MVP §24 item 2 in the same change). Numbered 0.11 because #323 holds 0.10. **§3.27:** "D35.2 is pending" replaced by the decision; new §3.27.1 [PROPOSED]: evidence format `Tpm20QuoteV1` (TPM 2.0 quote with the verifier nonce, AK bound to EK; NitroTPM as the same format with its own root and rows); claim rules and two proposed keys; `HardwareClass` rows per host class and platform; TPM-resident `MK` on generic production; `separation = host` reported, never implied; its own evidence class. Every TPM and NitroTPM fact is qualify in M0. **Added:** INV-ID-52, CT-ID-54..57, OD-ID-27; **OD-ID-26 closed in draft** at (a)+(b), (c) provenance only. Design and its plan check: `PLANS/implementation/notes/D35.2-generic-production-identity-design.md`. No code beyond `SEAM_VERSION` |
| 0.12 | 2 November 2026 | D35.2 slice 1 (lane nv-stx7, owner; text only; with SEAM-15 0.13, SEAM-22 0.12, SEAM-14 0.10 and SEAM-02 0.17), from the reviewed addendum `PLANS/implementation/notes/D35.2-addendum-threat-model-credential-custody.md` (#385). §3.19 rule 1: on generic production the ring-recipient key is TPM-resident, with a TPM decap path (`TPM2_ECDH_ZGen` plus software HKDF/AEAD) beside rustls's (C1). §3.27.1: item 6 points to SEAM-15's v2 `separation` bytes; new item 8 records the evidence's `trust_root` (`tpm-vendor` or `aws`) in the device decision, with the threat-model pointer (T3, T4). New OD-ID-28 (decap path, default `nv-stx-identity::secrets`) and OD-ID-29 (IMA, default not in v1). No code beyond `SEAM_VERSION` 0.12; the TPM-backed identity code is slice 2 (TPM stack per OD-ID-27, a qualification TPM) |
| 0.13 | 2 November 2026 | D35.2 slice 2a (lane nv-stx7, owner; reviewer nv-stx), the verifier side of `Tpm20QuoteV1`, with no TPM needed. §3.8: `EvidenceFormat::Tpm20QuoteV1`, and the INV-ID-52 rule that an admission row stays within its class's deployment profile, refused when the row is added (`AdmissionRowError::ProfileMismatch`; `IdentityTypes::class_profile`, `DeploymentProfile`). §3.27.1 item 1: container v1, the parser rules and the §3.8 check mapping (task `tpm2-quote`, target `sha256:<indices>`, PCR measurements with algorithm `0x000B`, `firmwareVersion` as the security version). §3.2: `src/tpm2/` under feature `verify-tpm` (implies `verifier`), also in the §11 SEAM-01 row. §3.27 table: the generic-host `EvidenceFormat` cell. INV-ID-52 row: the enforcement point. CT-ID-55: the admission-table part now runs. **Added:** CT-ID-58 (parser and pipeline on specification vectors from the independent reference `tools/fixture-ref/tpm2_quote_ref.py`). No `HardwareClass` row admits the format: AK/EK binding, the TPM `ChainVerifier`, the challenge-side PCR selection and `qualifiedSigner` matching are slice 2b, and agent collection and the TPM-resident `MK` are slice 2c (OD-ID-27). CT-ID-54 stays open until qualification fixtures exist |
| 0.14 | 3 November 2026 | WP-D0-05 slice S1a (lane nv-stx3; HELD for the SEAM-13 owner's review). §3.5 gains the file-backed `ServiceKeyStore` baseline, the store OD-ID-14 closed at "file 0600 under the role uid". **Store rules:** an owner-only directory; one 0600 PKCS#8 file per key, a symlink or other mode refused; created once through `O_EXCL`, `fsync`, a no-replace `link(2)` and a directory `fsync`. **Surface:** `public_key_spki`, `sign` and `derive_secret` (HKDF-SHA256 over the PKCS#8 document, used for `floor_mac`); no private bytes leave it, and buffers are zeroized. **`node::activate`:** generates `MK` and the 16 `NodeId` bytes; a second activation over an existing `mk` is `AlreadyActivated` (INV-ID-13). The floors record (0x8013) is the next slice, waiting for SEAM-19 `NodeMode`. New CT-ID-59 (unit). §13 item 5 asks SEAM-01 for an nv-stx-agent `mint-ids` grant for kind 0x0010 `NodeId`, because SEAM-02 §3.2 names the agent as its issuer but SEAM-01's `[mint]` table does not grant it. `nv-stx-identity` `SEAM_VERSION` = 0.14. No INV, OD or [ARCH] statement changed |
| 0.15 | 3 November 2026 | D35.2 slice 2b (lane nv-stx7, owner; reviewer nv-stx, whose #421 review asked for the AK binding as a precondition of the first qualification row; with SEAM-22 0.13; numbered after #433's 0.14 and CT-ID-59). §3.27.1 item 1: **AK public area v1** (`TPMT_PUBLIC` of a restricted, fixedTPM, fixedParent, sensitiveDataOrigin, non-decrypting P-256 ECDSA/SHA-256 key; name `0x000B ‖ SHA-256`), and the row 4/5 mapping now binds `qualifiedSigner` to the verifying AK (name and point both derived from the chain step's public area by the parser, `EvidenceParser::signer_key`) and needs the chain's trust root. §3.8 `VerifiedClaims` gains `trust_root`. §3.27.1 item 8: the value exists from verification on (`evidence::TrustRoot`, not feature-gated). **Added:** INV-ID-53, CT-ID-60 (independent AK vectors `tests/vectors/tpm2-ak-public-v1.txt`; pipeline half in CT-ID-58's world). Still not done here: the EK chain and credential activation (the real TPM `ChainVerifier`, qualify in M0), the challenge-side PCR selection, the decision codec; no `HardwareClass` row admits the format |
| 0.16 | 3 November 2026 | D35.2 slice 3a (lane nv-stx7, owner; reviewer nv-stx; XO order of 3 November 2026). §3.27.1 item 1: **challenge-side PCR selection.** The verifier asks for exactly the PCRs of the class's approved reference set (`evidence::PcrSelection`, SHA-256 bank, PCRs 0-23, non-empty; its `marshal` is the Part 2 `TPMS_PCR_SELECTION`). The single-use challenge carries it (§3.8 `Challenge.request`, `EvidenceRequest`), a challenge is issued only with a request that fits its format (`IssueError::RequestMismatch`), and row 6 reads the request from the challenge taken at row 2, never from the caller. `VerifyInputs.requested` is now optional and only for a challenge without a request (BF3); exactly one source must be present. **Added:** CT-ID-61 (marshal against the independent reference's vector quotes). No INV, OD, error code, ID kind or [ARCH] statement changed; INV-ID-06 gains this enforcement point. Still not done: the EK chain and credential activation (qualify in M0), the agent's TPM collector, the decision codec (slice 3b); no `HardwareClass` row admits the format |
| 0.17 | 3 November 2026 | D35.2 slice 3b (lane nv-stx7, owner; reviewer per XO routing; XO order and OD-ID-30 ruling of 3 November 2026; stacked on 0.16). §3.10: **the admission-decision codec** (`decision::codec`, feature-free): a SEAM-02 `nvstx-dcbor-v1` COSE_Sign1, ES256, empty `external_aad`, ≤ 4096 B. The protected header loses `kid`, which the profile cannot carry; a consumer tries its current member keys (at most 16), exactly one must verify (no match and an ambiguous match both refuse) and key 16 must name that member (**OD-ID-30**, closed in draft (a)). Keys 22 `separation` and 23 `trust_root` fix the bytes §3.27.1 items 6 and 8 left open. Claim encoding with coverage codes; the decode rules (unknown keys, `kind = 3`, critical extensions, registry claim keys and classes); the verification order and the §6.1 code of each refusal. `evidence::IdCode` gains `TrustDomainMismatch`, `AudienceMismatch`, `AdmissionMissing`, `AdmissionExpired` and `AdmissionRevoked`, existing §6.1 rows. **Added:** OD-ID-30; CT-ID-03 and CT-ID-39 (decision part) now run (`tests/ct_id_03_decision.rs`, oracle `tools/fixture-ref/admission_decision_ref.py`); `schemas/records/id/admission-decision.v1.cddl`. `nv-stx-identity` gains the L2 → L1 edge to `nv-stx-dcbor` (no coset or ciborium named). No INV, error code or [ARCH] statement changed. Not here: `schemas/errors/id.v1.toml`, which §6.1 names, does not exist yet (a SEAM-20 coordination item); the trust bundle and revocation feed types (caller inputs); the signer's key custody |
| 0.18 | 3 November 2026 | D35.2 slice 3c (lane nv-stx7, owner; XO order of 3 November 2026; nv-stx4's #451 note that the challenge wire must carry `request`). §3.8: **the challenge wire form** (`evidence::wire`, feature-free): the `nvstx-dcbor-v1` map `OpenChallenge` returns, ≤ 512 bytes, keys 1-11 and 21, with `request` as `[1, TPMS_PCR_SELECTION]` for a TPM quote; wire codes for `ChallengePurpose` (1-7) and `EvidenceFormat` (1-4), append-only with 0 never valid; `PcrSelection::from_tpms`, the inverse of `marshal`; the decode rules (fail closed, including no all-zero identifier, SEAM-02 INV-DM-24, from nv-stx4's review) and the collector's duties (its own `NodeId`, never its own clock). Unsigned, on the session `OpenChallenge` requires; row 6 reads the stored challenge, so a changed request cannot weaken anything. **Added:** CT-ID-62 (oracle `tools/fixture-ref/challenge_ref.py`), `schemas/records/id/challenge.v1.cddl`. No INV, OD, error code, ID kind or [ARCH] statement changed. Not here: `verifier.proto` / the `nvid/1` frame that carries these bytes, the `EvidenceBundle` wire form, the agent's collector |
| 0.20 | 3 November 2026 | D35.2 slice 3d (lane nv-stx7, owner; XO order of 3 November 2026: "the next off-card D35.2 item"; numbered after nv-stx3's #474, which holds 0.19, INV-ID-54 and CT-ID-63). §3.8: **the evidence bundle wire form** (`evidence::bundle`, feature-free): four parts, because the bundle exceeds SEAM-02's 64 KiB dcbor cap. A manifest (`nvstx-dcbor-v1`, ≤ 8192 bytes, keys 1-11 and 21) commits to the vendor evidence and the certificates by `[length, SHA-256]`; the bundle digest is SHA-256 of the manifest (now the definition of the decision's `evidence_digest`, key 10, and of `VerifiedClaims.evidence_digest`); the forwarder signature is `MK`'s ES256, fixed `r \|\| s`, over `"nv-stx/evidence-bundle/v1" \|\| 0x00 \|\| digest`. Row 9 (`attest::check_forwarder`) now verifies exactly that, where it had verified an ASN.1 signature over the bare digest. Observations are RuntimeObserved claims only, in the decision's claim form; the collection report keeps elapsed time on the monotonic clock and printable-ASCII text. Opening checks the limits before any parsing, then the manifest, then binds each blob; it consumes no challenge. **Added:** CT-ID-64 (oracle `tools/fixture-ref/evidence_bundle_ref.py`), `schemas/records/id/evidence-bundle.v1.cddl` (named in the header since 0.1). No INV, OD, error code, ID kind or [ARCH] statement changed; no other seam reads the bundle bytes or the forwarder signature. Not here: `verifier.proto` / the `nvid/1` frame, the agent's collector |
| 0.21 | 3 November 2026 | WP-D0-05 slice S2 (lane nv-stx3; HELD for the SEAM-13 owner, nv-stx7). Drafted while main was at 0.17 and numbered 0.19 after nv-stx7's #467 merged 0.18 (CT-ID-62). #476 merged 0.20 (CT-ID-64) first, so this lands as 0.21 (XO order of 3 November 2026: the next free version). **0.19 is unused**: no published text carries it; the 0.20 row above names this change as 0.19. INV-ID-54 and CT-ID-63, which 0.20 left to this change, keep their numbers. **The management TLS certificate.** §3.12 gains "Certificate profile `mgmt`": the server presents exactly `[MTK leaf, MK certificate]`; the MK certificate is self-signed (CA, pathLen 0, keyCertSign, `notAfter` 9999-12-31 because the pin, not validity, authenticates `MK`); the leaf is MK-signed with serverAuth only, the `agent.mgmt` SAN, and issue − 300 s to issue + 30 d; issue time is the caller's trusted time. §3.13 gains "`mgmt-tls-v1` on `agent.mgmt`". The listener's `ServerConfig` is SEAM-12's `server_config(tls.mgmt)`, to which this seam supplies a `CertifiedKey` whose signer is `ServiceKeyStore::sign`. The client config uses SEAM-12's `tls.mgmt` group order exactly, and `MgmtPinVerifier` checks the chain shape, the `(NodeId, fingerprint)` pin and the leaf under the pinned key, with no host-name comparison. §3.5 step 4 and the §3.2 layout point to them. **New:** INV-ID-54, CT-ID-63 (unit); `cert::issue_mgmt_chain`, `tls::mgmt::{mgmt_certified_key, MgmtPin, MgmtPinVerifier, mgmt_client_config, MGMT_KX_GROUPS}`. `rcgen` (aws_lc_rs) becomes a normal dependency of `nv-stx-identity`, as SEAM-01 0.29 allows, through a `SigningKey` adapter over the key store; `x509-parser` is a test-only dev-dependency (the profile oracle). Not here: the §3.13.1 service-client sub-profile and the listener (WP-D0-05 S4, with SEAM-12's `nv-stx-net`), renewal scheduling, and `nv-stxctl` pin storage (S5). No [ARCH] statement changed |
| 0.22 | 3 November 2026 | nv-stx-lb READY support (lane nv-stx7, owner; XO orders of 3 November 2026 after the operator's 22:1x directive making the storage binary and lb READY top priority; HELD, reviewer nv-stx8 as the lb consumer). **§3.14 "Proof order and domain separation":** with SEAM-08 0.9 (#550) HELLO_FINISH, the acceptor's proof travels in HELLO_ACK with `signer_side` 2 and the initiator's in HELLO_FINISH with `signer_side` 1; the transcripts share fields but not bytes (`signer_side` and `signer_trust_bundle_generation` are the signer's); each verifier rebuilds the transcript with the signer's side, so no reflected proof verifies (INV-ID-55); the readiness rule (the acceptor verifies before the next frame; the initiator is ready once HELLO_FINISH is sent; no capability before both proofs verify); the Unix-domain `transport_binding` u32s are big-endian (unstated before; no implementation existed). **§3.15a (new):** the bed admission files `identity.files.admission_result` (raw COSE kind-2 decision, ≤ 4 KiB, `admission_ref` derived from it) and `identity.files.admission_signers` (a `nvstx-dcbor-v1` map, `schemas/records/id/admission-signers.v1.cddl`; `dev-<id>` only, INV-ID-56), the lb's load-time refusal-only precheck, the bed-only system-clock exception at HELLO_ACK, and the one-key `Pkcs8KeyStore`; §3.25 points to them. **Code:** `nv_stx_identity::peer_binding` (new, default features) and, behind the new feature `bed-files`, `decision::signers` and `keystore::Pkcs8KeyStore`. **Tests:** CT-ID-65 and CT-ID-66 on independent Python references (`id_peer_binding_ref.py`, `id_admission_signers_ref.py`). §3.2 layout and §11 SEAM-08 row updated. The key-store ownership fail-closed fix (nv-stx8's unmapped-namespace finding) is a separate change. No [ARCH] statement changed |
| 0.23 | 4 November 2026 | nv-stx-storage READY support, D36 D9-1b (lane nv-stx, delegated by nv-stx7, the owner, who reviews; agreed with nv-stx8 as the lb consumer; plan `PLANS/implementation/notes/D36-D9-1b-storage-acceptor-plan.md` §7). **§3.15a extended to nv-stx-storage:** both services' `identity.files` hold the same five SEAM-13 keys (`admission_result`, `admission_signers`, `service_cert_chain`, `service_key`, `trust_bundle`); the only enablers of `bed-files` are nv-stx-lb's and nv-stx-storage's `bed-file-identity` builds (and tests; INV-ID-56 reworded); the load-time precheck is each side's own (decision bound to its own leaf, role key 31 its own, A4), exit 78 on refusal. **The bed system clock** covers both directions (the lb verifying storage at HELLO_ACK, storage verifying the lb at HELLO) and each side's own load precheck; production keeps `TrustedTime` with no fallback. **"Symmetric bed checks" (new):** each side checks its peer in order: chain to its own `trust_bundle` (check 1, with the peer's usage: acceptor serverAuth, initiator clientAuth), `verify_decision` bound to the peer leaf (check 5), decision role = HELLO role and an accepted role (check 4), `admission_ref` names the decision (check 5), `verify_proof` with the peer's side over a transcript whose peer endpoint comes from the verified decision and whose transport binding comes from `SO_PEERCRED` (check 8); checks 6-7 are not run in a bed. New INV-ID-57, CT-ID-67. **Code:** `cert::{verify_chain_to_bundle, trust_anchors, pem_certificates}` (default features; rustls-webpki with aws-lc-rs ECDSA P-256/P-384 only, no first-party ASN.1) with `CertificateDer`, `TrustAnchor`, `UnixTime` and `KeyUsage` re-exported; `keystore::Pkcs8KeyStore::from_pem` (`bed-files`); `cert::bed_pki` (the tests' scratch CA, feature `bed-test-pki`, enabled only from `[dev-dependencies]`). §3.2 layout and §3.25 path-key note updated. The storage acceptor itself is nv-stx-storage's (no seam owned). No [ARCH] statement changed |
| 0.24 | 4 November 2026 | Ownership fails closed through one reader (lane nv-stx7, owner; XO orders of 3 November 2026 and the XO ruling of 4 November 2026 on the single reader; HELD). 0.23 is lane nv-stx's storage widening of §3.15a (#576, D36 D9-1b, merged); this row follows it. **§3.5 item 1:** "the process uid" is the effective uid, the second `Uid:` field of `/proc/self/status`. It is read by one reader, `nv_stx_net::proc_ids`, which lives in nv-stx-net because identity → net is an allowed edge and net → identity would close a cycle. `current()` fails closed on an unreadable or malformed source, and the pure `owner_rule` refuses first when the effective uid equals `/proc/sys/kernel/overflowuid` (`Unmapped`), then when the owner is another uid (`NotOwner`). Every first-party "owned by this process" check on main uses it: the key store, nv-stx-lb's bed key files and admission files (#579), nv-stx-net's bed file identity (with SEAM-12 0.6), nv-stx-storage's bed key files and its acceptor's `SO_PEERCRED` check (#576's local `owner_rule` and raw reader deleted; `admit_peer` judges the peer's uid with `owner_rule`), and CP-019's bed source key files (#577's local reader replaced; `check_owner` is `owner_rule` mapped onto its existing texts; an optional `nv-stx-net` edge enabled only by `bed-config-source`), and nv-stx-lb's storage session `SO_PEERCRED` check (#584's `session::check_peer`, whose private copy of the rule is replaced by `owner_rule` with the peer's uid as the owner: `NotOwner` is `PeerUid`, `Unmapped` the unmapped `PeerCred` refusal, texts unchanged). SEAM-01 CT-WS-64 (SEAM-01 0.55) refuses another raw reader, and the real tree has no finding. The keystore keeps the SEAM-13 names `check_owned_by_process` and the new `check_uid_is_process`. **Rationale, as measured:** in an unmapped user namespace every owner, the process's own included, reads as the overflow uid, so the old check accepted any file (nv-stx8's finding; re-measured under `unshare -U` on kernel 7.0); and `/proc/self/status`'s own owner is not the euid for a non-dumpable process, so the owner of a `/proc` path is never used. The earlier draft's claim that `/proc/self` reads root for a non-dumpable process did not reproduce (nv-stx5; re-measured: the directory reads 1000) and is dropped. A role at uid 65534 is refused (SEAM-19 §3.4 uids never are); the ids are read once at open. **IDs:** INV-ID-58 and CT-ID-68 (new), drafted as INV-ID-57 and CT-ID-67 and renumbered because #576 holds those. **§3.13** (owed to the SEAM-12 owner): `mgmt-tls-v1`'s "allowed" resumption is a client capability, and a server may decline it, as the `tls.mgmt` server does (SEAM-12 INV-NET-38). The `mgmt` certificate goes to SEAM-12's `NodeCertSource` (SEAM-12 0.5), not `CertResolver` (§3.2 layout and `mgmt-tls-v1` item 1). **Revision 7** (nv-stx's review, SEAM-01 owner): CT-WS-64 now also reads `include!`/`#[path]` targets under the includer's kind and refuses renames, Pattern_White_Space, `concat!` joins and field writes (SEAM-01 §3.21). §3.5 item 1 and INV-ID-58 no longer say that every product view comes from `current()`: the check is a heuristic with named evasions, and the sealed constructor is the follow-up. No wire or record change; no [ARCH] statement changed. **Lands after 0.25** (#590 merged first; out-of-order rule, as SEAM-01 0.55 under 0.56): the Version row, `SEAM_VERSION` (nv-stx-identity), the catalogue, `schemas/errors/id.v1.toml` and every SEAM-13 schema header stay at the highest version (0.57's fragment rule); INV-ID-58 and CT-ID-68 were reserved for this row by 0.25 |
| 0.25 | 4 November 2026 | The attestation move, PR C (lane nv-stx7, owner; operator directive of 3 November 2026 "Make sure any TPM integration is via a plugin", XO rulings of 3 November and the 23:3x ruling; HELD; reviewer nv-stx6 for the SEAM-16 packaging, nv-stx for the SEAM-01 rows). **Numbered 0.25 because 0.23 is #576's (merged first) and 0.24 is #571's (open); INV-ID-57 and CT-ID-67 are #576's and INV-ID-58 and CT-ID-68 are #571's, so this takes INV-ID-59 and CT-ID-69.** §3.8: the **static format table** (code → owning provider package → deployment profile → takes selector → names signer → needs trust root; 1 `nv-stx-attest-bf3`/`bluefield`, 2 unowned, 3 core `DevelopmentNone`, 4 `nv-stx-attest-tpm`/`generic-host`); core `EvidenceFormat` is `{DevelopmentNone, Provider(FormatCode)}` and names no vendor format (SEAM-16 INV-EXT-82). **Attestation providers in the verifier:** `attest::FormatProvider` (code, profile, parser, chain step, `selector_for`), `LinkedProviders` and `evidence::ProviderRegistry`; registration checked against the table (fail-closed rule cited from SEAM-16 INV-EXT-83); no challenge and no admission for an unregistered provider format (`IssueError::NoProvider`, row 1); **row 6 and the two INV-ID-53 checks stay in core**, row 6 through the decode-only `EvidenceParser::selector_task`, INV-ID-53 through the `names_signer`/`needs_trust_root` columns. **Challenge wire v2** (breaking, `challenge.v2.cddl`): key 1 = 2, key 7 = `[provider, selector]` (provider = key 6, selector 1-256 opaque bytes, present exactly when the row takes one), checked `EvidenceRequest::for_format`; v1 refused (`UnsupportedVersion`), `challenge.v1.cddl` historic, `WireError::BadSelection` retired. New `schemas/rpc/id/attest-collect.v1.cddl` (SEAM-16 §3.19.6 item 3; schema only; an absent key 7 is copied as an empty selector). `TrustRoot` Rust names neutral (`HardwareVendor`, `CloudProvider`; key 23 codes and text unchanged). §3.27.1 item 1 marked "implemented by `nv-stx-attest-tpm`"; the `PcrSelection` text is the provider's selector definition. §3.2 layout and owning-crates row: `src/tpm2/`, `src/bf3/` and the features `collect-bf3`, `verify-bf3`, `verify-tpm` removed; `providers/attest-tpm` and `providers/attest-bf3` (L5, static, no CP number, lib only; the TPM collector binary follows on the NitroTPM GO). **Added:** INV-ID-59, CT-ID-69. **Moved:** CT-ID-58, CT-ID-60 and the TPM half of CT-ID-61 to `providers/attest-tpm` (vectors byte-identical); CT-ID-62 on wire v2 with v1 as negatives. INV-ID-52 row: the profile comes from the table. §11 SEAM-01, SEAM-16 and SEAM-22 rows. With SEAM-01 0.50 (§3.2 rows, §3.6 verifier edges, `[artifacts]`; numbered after #568's 0.48 and nv-stx's 0.49) and SEAM-22 0.14 (`CustodyProfile::HardwareSealedBootstrap`, `SealedBundleContext`, wire bytes unchanged). No [ARCH] statement changed |
| 0.26 | 4 November 2026 | WP-D0-05 slice S1b, identity floors. Lane nv-stx7, owner; XO order and rulings of 4 November 2026; HELD; nv-stx reviews the SEAM-19 half and the edge. The XO assigned the number (0.26) and CT-ID-70; the derived stamps (Version row, `SEAM_VERSION`, catalogue, schema headers) come from the post-merge stamp PR (SEAM-01 0.57). **§3.3 "`IdentityFloors` in code" (new):** the type with its three deviations from the sketch (`schema_version` is the frame's `payload_version`; `role_admission` keyed by the `ServiceRole` code; `floor_mac` a property of the bytes); payload `identity-floors-v1` for record `0x8013` with the key table and strict decode; the `floor_mac` construction under the §3.5 `derive_secret` key; the no-decrease rules (`check_step`, `check_mode`, `encode_next`) and `FloorError` (`Rollback`/`Immutable` → `ID_FLOOR_ROLLBACK` through the new `IdCode::FloorRollback`, `Damaged` with no ID code); the agent's journal-backed store and its key-store matrix and latch; the local/remote detection boundary. **§3.3, per nv-stx's ruling:** the remote copies now list `development_epoch` and `mode`; fsp01 has no remote copy (development evidence only); the same-batch rule with SEAM-19 0.31's `0x8050` reading. The `NodeMode` request is answered (SEAM-19 0.31). **§3.5 item 5:** the floors half of step 3 is `create_initial`. **Header:** `schemas/records/id/identity-floors.v1.cddl` replaces the never-created `identity-floors.v1.schema.json`. **New ID:** CT-ID-70 (unit + golden, the unit half of CT-ID-15; oracle `tools/fixture-ref/identity_floors_ref.py`). No INV, OD or error code is added. **§13 item 5:** the SEAM-19 requests are answered. **With it:** SEAM-19 0.31 (`devmode::NodeMode`, the `0x8050` floor reading, the interim fail-closed rule, CT-DEP-82). No [ARCH] statement changed |
| 0.27 | 5 November 2026 | Q8, storage's C2 META host on the bed (lane nv-stx5; HELD; [PROPOSED]; the number is the XO's; text agreed with lane nv-stx7, owner, 5 November 2026, criteria 1-4 and option (b)). **§3.15a** now names all three of storage's meta-plane `identity.files` keys, `metadata_cert_chain`, `metadata_key` and the new `metadata_trust_bundle` (PEM, the anchors for PD/TiKV server chains). They belong to CP-019's meta-plane client, owned by SEAM-03, and the trust rule is SEAM-03 0.26 §3.1. The two bundles never cross: `metadata_trust_bundle` anchors only PD/TiKV server chains, never a service-plane peer, and the service-plane `trust_bundle` is never used for the meta plane. How CP-019 keeps them apart is SEAM-03 §3.1's code half, and §3.15a carries a one-line pointer to it. The keys are bed-only, like the rest of the table: they are reached only from storage's `bed-file-identity` feature, never from a default or generic build. A new clause says the bed metadata source is not an identity file and lives in SEAM-19 0.34's `[metadata] bed_source`. This makes §3.15a the complete list of storage's `identity.files`, which SEAM-19 0.34 §3.10 cites as authoritative. In `nv-stx-identity` the only change is test tooling: the bed scratch PKI (`cert::bed_pki`, feature `bed-test-pki`, dev-dependencies only) gains `issue_leaf_with_uri`, which issues a leaf with one SAN URI so `names::VerifiedLeaf` reads its trust domain in storage's C2 tests. No INV, CT, OD, schema, error code or product code is added or changed, and no [ARCH] statement changed |
| 0.29 | 5 November 2026 | S4c advisory: the floor store with several handles (lane nv-stx7, owner; HELD for the non-author approval of nv-stx3, who raised the advisory on #655; [PROPOSED]; the number is the XO's: 0.28 is reserved for nv-stx's D4, and whichever merges first takes the lower number). **§3.3 item 5, "Several handles" (new).** Every `load`, `advance` and `create_initial` first compares, under the journal lock, the seq of the journal's last `0x8013`/`0x8050` frame with the one the handle last folded or wrote. On a difference the handle refolds with the open-time checks. So floors another handle wrote are served or latch exactly as at open, a handle never answers "not activated" over them (nv-stx3's advisory), and an advance never writes from a stale view that would drop the other handle's role and latch the node as a rollback at the next open (/check-your-plan H1, INV-ID-12). Frames of other types never refold. The latch is sticky until a restart. A journal that turned read-only after open and whose sync key moved answers `Unavailable` and keeps the state, while a read-only journal at open still latches (the latch rule is unchanged for open). **CT-ID-70** names the new unit cases. Code: `services/nv-stx-agent/src/identity_floors.rs` (`sync`), tests in `identity_floors/tests.rs`; no wire, record or codec change. |
| 0.30 | 5 November 2026 | The J1 audit-reserve exemption for identity-floor advances (lane nv-stx7, owner; text only; number from the XO's register of 5 November 2026; HELD for nv-stx3, the non-author SEAM-13 reviewer and SEAM-23 owner, and nv-stx, SEAM-18/-19/-20 owner). It records the exemption that nv-stx's ruling on #680 (issuecomment-6647849278, ruling 2) and SEAM-18 §3.9 require of the owning seam, before WP-D0-05 S4c-2's host audit writer merges. **§3.3 item 8 (new) [PROPOSED]:** an identity-floor advance in a batch whose every record is Recovery-class (a `Recovery` row, a record its owning seam classifies so, or the batch's own `0x0100`, `0x0040` and `0x0042`) is a Recovery-class batch (the agent's `BatchClass::Recovery`, `Teardown`/`RecoveryAction`) and commits at `mutation-floor` and `recovery-floor`. Every other advance is ordinary, refused with `TEL_AUDIT_RESERVE_FULL` before any side effect, with the floors unchanged. The exemption never skips the batch's audit record (a Recovery-class batch carries a `0x0100` and at least one state record, nv-stx's ruling 4(b), confirmed 5 November 2026; the store checks it since WP-D0-04 t3b, #685, merged as fb47516f; every batch here holds its own floor record, `0x8013` or `0x8021`; the store's tier-change event is not Recovery-class: its class is `TierChange`, owed in SEAM-19 0.42, lane nv-stx3's t3c-0, and nv-stx's ruling Q-C4 (a), which t3c-0 implements, keeps a tier-changed `0x0100` out of every other batch) and never lifts the store's three shares, 11 MiB in total (a batch the reserve cannot hold gets `TEL_AUDIT_RESERVE_FULL` if it has an audit part and the audit share would exceed 6 MiB, else `MGT_LOCAL_PERSIST_FAILED`). The class table: applied feed deltas carrying entries, a strict-superset feed snapshot (at least one new entry, every installed entry unchanged; an equal set is ordinary, so a refused heartbeat cannot return through the snapshot fallback), a removal-only trust bundle (compared over every §3.4 field, `min_peer_bundle` not lower, at least one narrowing; an equal bundle is ordinary), a recovery `MK` rotation (with its `0x8010` update in the same batch), the development exit (Development → Disabling, Disabling → ProductionIneligible), a console unbind (Active or Revoked → Removed) and a credential revocation (Active → Revoked) are `Recovery`. Activation, a cluster join, admission-generation advances (withdrawal travels only as a feed entry; scope is re-checked per stream), a feed heartbeat, any other snapshot or bundle, a continuity rotation, development entry, the aborted entry, production re-entry, claim consumption, binding activation, renewal, re-authorization or transfer in, a transfer start (its batch also journals the `transfer` claim; refusing it revokes nothing), an aborted or expired transfer and a transfer's completion batch are `Ordinary`, as is any unlisted change. The class comes from the operation (the compiled route registry row, or a named non-route writer, the two `MK` rotations separate, in one mapping test), never a request field; a source that can write either class takes `Teardown` only when its own comparison yields the `Recovery` row; the local-unregister route maps to `Teardown` because each source state it leaves is a `Recovery` row, so Revoked → Removed stays `Recovery`. Feed deltas that carry entries, and strict-superset snapshots, share the reserve with operator teardown and are bounded by the verifier's signed issuance (at most one Recovery batch per signed message). The tiers govern only the durable key-8 write, never enforcement ([ARCH] MVP §3 L278, "Known revocation stops new grants immediately"). The trust-bundle installer does the same: a verified bundle's narrowings (removals, retirements, a higher `min_peer_bundle`) hold on receipt, and its additions take effect only with a committed advance. No snapshot or bundle below the in-memory generation is accepted, and classes are decided against the in-memory set or bundle, so in a running agent an older signed message cannot roll back an applied revocation (after a restart, the majority read below). A same-`id` entry keeps the stricter bound until a commit, and after a restart a check that reads the missing set refuses with `ID_REVOCATION_FEED_STALE`. Every entry of a verified feed message is applied in memory on receipt (`on_revocation`, merged into the revoked set that new grants read). While a durable advance is refused, no installed entry leaves that set. §3.16 rule 1's `current` is the in-memory generation, so a delta after a refused advance is applied in order in memory and only the durable floor lags (a snapshot closes that gap). After a restart the applier has no in-memory set or generation: it applies no delta before a verified snapshot, rule 3 treats the feed as stale until then, and that first snapshot is enforced on receipt. So a refusal at the floors delays only durability. After a restart the first snapshot is a fresh majority read: the union of fresh verified snapshots from a quorum (⌊n/2⌋ + 1) of the n `verifier_members` of the newest root-signed bundle obtained (r11: installed or not, so a bundle refused at the floors still sets the count; each member counted once, and only over its own `verifier.api` session under its own usable feed-signing key, the key of its `cert`, which §3.4's `feed_signers` row now binds; each answer's entries are enforced on receipt while nothing else moves before the quorum), at their highest generation, dated by the oldest (`issued_at_ms` ≥ `QualifiedNow.upper` − `identity.feed.max_staleness_s`; any feed message dated later than `QualifiedNow.upper` + `identity.max_clock_skew_s` is refused; none without qualified time), repeated over the voters of each newer bundle a counted answer announces (a member replaced while the card was at the floors still sits in the durable bundle), so one lagging, compromised or replaced member cannot drop an applied revocation; rule 3's age is read from `issued_at_ms`; and the durable bundle, which still verifies the `verifier.api` session, feed signatures and a newer bundle, counts as stale for rule 3's grants until it meets the highest `trust_bundle_generation` a counted answer announces (r11: the installer asks every voter for that bundle, and the announcement is discarded only when a quorum answers that it holds none, so one failed fetch never discards it and a fake announcement cannot hold restarts stale; a bundle's own `issued_at_ms` stays informational, because the offline root signs it; members sign each snapshot when they serve it). A majority of the voters lagging or compromised at once, (r11) a voter set that differs from the journal's commit configuration (OD-ID-03 must make that configuration a published bundle's `verifier_members`, changed by joint consensus), and a compromised feed signer jamming the generation (already possible in a running agent) are stated residuals of OD-ID-03. Freshness lasts at most `identity.feed.max_staleness_s` + `identity.max_clock_skew_s` after receipt (420 s at the defaults), and with two voters one unreachable member stalls a restart (availability only). (r11) One member key signs decisions and the feed, so the feed gets its own COSE content type, `application/nvstx-revocation-feed+cbor;v=1` (§3.16; §3.17's admission-signer row and the bootstrap sequence say one key). n is fixed by the bundle (a `VerifierMember` entry silences that member but never lowers the quorum); an earlier answer counts in a repeated read only from a voter of the new bundle, under a usable key, while still fresh; a "none" counts only from a voter whose answer could count, covers every generation at or above the one asked, and each voter's announcements count once per read. A refused automated advance is logged and its durable write retried on a change (the store leaving the floors, or a verified message carrying an entry or a new generation, at most once per 30 s, a change inside that bound scheduling one retry at it so none is dropped; an admission renewal's local refusal is not a rule-4 failed renewal), never on a timer (the refusal codes are `after_change`, SEAM-20 §3.10); rule 4's timed backoff covers only fetches from the verifier. It writes no per-refusal J1 audit-only event. **§4** INV-ID-60 ([ARCH] MVP §16 L1195; the SEAM-18 §3.9 per-seam exemption rule is [PROPOSED], OD-TEL-03). **§10** CT-ID-71 (unit, owed with S4c-2, lane nv-stx3; the route PRESERVE at both floors, an equal-set snapshot DENY, the enforcement-before-durability PRESERVE at both floors and after a reopen with its paired control at `normal`, the in-memory-order PRESERVE after a refused heartbeat, the post-reopen no-delta-before-snapshot and staleness DENY, and the mapping test reading the §3.3 item 8 table from this document as its oracle, with a falsification step). **§13 item 5** four open requests for nv-stx's following contract PR: SEAM-18 §3.9 names "SEAM-13 for J1 identity-floor advances", SEAM-19 §3.21 classifies the development-exit `0x8050` records (until then those batches are ordinary), SEAM-19 §3.20 names the batch classes `Ordinary`, `LocalOnly`, `Recovery` and `AuditOnly` and ruling 4(b), and (r10) an OD-DEP row in SEAM-19 §3.20 for a feed sub-quota of the 1 MiB reserve (default at most 256 KiB; decide by before S4c-2's host audit writer merges); and one of lane nv-stx3's t3c-0: SEAM-19 0.42 names `TierChange` with ruling Q-C4 (a). **§14** one row. Review: nv-stx's CHANGES REQUESTED at 7dd26e5f (issuecomment-6649708089: HIGH-1 strict superset, MED-1 `TierChange`, four LOWs) and lane nv-stx3's notes (1), (2) and (5) are folded in; nv-stx's CHANGES REQUESTED at a67a3478 (issuecomment-6650196745: HIGH-1, enforcement must not wait for the floors; LOW-1, the bound on strict-superset snapshots) is folded into r9; nv-stx's CHANGES REQUESTED at 96c7039f (issuecomment-6650937716: MED-1, an older snapshot after a restart at the floors; LOW-1, timed retry of an `after_change` refusal; LOW-2, a manifest pointer; the feed sub-quota request) is folded into r10; nv-stx's CHANGES REQUESTED at f8c99f57 (issuecomment-6651806482: MED-1, the restart read counted the installed bundle's feed signers, not a quorum of the newest bundle's voters, and keys were not bound to members; LOW-1, enforcement before the quorum; LOW-2, a fake bundle announcement) is folded into r11. No code changes: `FloorStore::advance` has no product caller yet, and `create_initial` (activation) is already ordinary. |
| 0.31 | 5 November 2026 | The J1 class of SEAM-23 0.5's exits from `Transferring` (lane nv-stx7, owner; text only; number from the XO's register of 5 November 2026; stacked on 0.30, #687; HELD for nv-stx3, the non-author SEAM-13 reviewer and SEAM-23 owner, and nv-stx, SEAM-18/-19/-20 owner). SEAM-23 0.5 (lane nv-stx3, [PROPOSED]) adds Transferring → Revoked (a credential revoked locally by the node administrator, or by the console through the card's handler `con.binding.console_revoked`) and Transferring → Removed (local unregister). Each cancels the pending `transfer` claim's `0x8023` in the same batch, and SEAM-23, as that record's owning seam, classifies the cancellation as Recovery-class. Until §3.3 item 8 lists those exits, its mapping rule would make the revoke route, the unregister route and the handler ordinary, the `Active` revocation included, so this version lands before SEAM-23 0.5 (XO order). No writer implements the exits before both are on main. **§3.3 item 8 [PROPOSED]:** the `Recovery` binding row adds both exits, with the `0x8023` cancellation in its record column, and names "card-side revoke" as `con.binding.console_revoked`. The `Ordinary` binding row adds the transfer completion (the old binding Transferring → Revoked in the batch that activates the new one). The class follows the operation, never the edge: the completion operation never maps to `Teardown`, and any other `0x8023` in an exit batch makes it ordinary. The non-route writers name `con.binding.console_revoked` and the transfer-completion operation. The mapping rule's source-state lists gain Transferring. The floor-record sentence names the `0x8023` cancellation. Two LOWs from lane nv-stx3's review of 0.30 r9 are folded in: the in-memory revoked set is keyed on (`id`, `subject`), so another subject under an installed `id` is a further entry, never a replacement; and a message at the in-memory generation is merged in memory only (add, never drop) and is never written durably. **§10 CT-ID-71** gains the Transferring exits (PRESERVE at both floors: unregister, the local revoke and the handler, each with the claim cancelled), DENY pairs (the completion, an abort, an exit batch with another `0x8023`), the (operation, edge) key for its `include_str!` oracle, and the two merge cases. Stacked on 0.30 r11 (#687 at 891653a4), so the (`id`, `subject`) key also reaches 0.30's strict-superset row (a further `subject` under an installed `id` is a new entry), the stricter-entry merge and the restart quorum read's union. The completion sentence says what SEAM-23 0.5 does once the completion has committed: it writes neither Transferring exit. CT-ID-71's foreign-`0x8023` DENY also covers Transferring → Revoked (both writers), and its falsification also maps the transfer-completion operation to `Teardown`. No new INV, CT or OD; INV-ID-60's text is unchanged. No code changes: the binding code does not exist yet (DEV-0 WP-D0-10), and CT-ID-71 is owed with WP-D0-05 S4c-2. |
| 0.32 | 5 November 2026 | Console-binding floors and reservations, the unix binder and the no-op revoke, text only (lane nv-stx7, owner; number and scope from the XO, 5 November 2026, who also ruled that 0.32 absorbs OD-CON-29's A1 half; stacked on SEAM-23 0.5, #695, which follows 0.31; HELD for nv-stx3's non-author approval and nv-stx for the SEAM-18/19/20 rows cited). **SEAM-23 OD-CON-29, SEAM-13's half** (co-decided with nv-stx3; cited by ID only, never as SEAM-23 0.6 text; every rule applies once OD-CON-29 closes on the binding-floor form): §3.16 "The `ConsoleBinding` subject" says the subject carries no `console_id`, which is correct only as far as no two consoles hold one generation for a card. The console-binding floor counts every `0x8021`, pending and expired reservations included (replacing SEAM-23 0.5 §3.5.1's "a pending record sets no SEAM-13 floor"), and only a reservation raises it. (1) The card reserves a new binding (`console_pairing`, `transfer`) at floor + 1 in the pending batch journalled before the create, stores the generation and the floor for every send, makes no reservation at `u64::MAX` or while the revoked set is missing after a restart (`ID_REVOCATION_FEED_STALE`; no feed at all proceeds), and at redeem accepts only exactly its reservation while it is still the floor; anything else, including a superseded pending record, is refused alone with SEAM-23's `CON_OWNER_CONFLICT`. (2) A re-authorization of a binding a `ConsoleBinding` entry covers, at its clamped bound, is refused alone with `ID_FLOOR_ROLLBACK`; a missing or stale feed is `ID_REVOCATION_FEED_STALE`; a card with no feed proceeds. (3) An entry's bound is clamped to min(bound, floor + 1) at first apply (the floor read through the journal's single writer), durable no later than the next reservation's batch (no reservation commits before it); the card stores the signed bound and the clamp per (`id`, `subject`); a copy at or below the stored signed bound keeps the stored clamp (a restart's re-delivery is never re-clamped at a higher floor), a strictly higher signed bound is a new apply (max(stored, min(new, floor + 1))), and a clamp is never lowered. Residuals stated: an entry still covers a generation pending or active at its latest apply (fails closed); verifier consumers see the unclamped bound (fails closed); one `0x8021` per create until a SEAM-19 version folds expired reservations into the maximum, and stored clamps grow per applied entry up to SEAM-23's cap; a reservation that a later raised clamp covers can still be activated (fails closed); at the clamp map's cap reservations are refused (fails closed); the "no more than a new `id`" bound on a hostile raise assumes the mirror never folds a console revocation into an existing `id` with a higher signed bound (asked of nv-stx3); renewal and rotation do not read the feed. Agreed with nv-stx3 under OD-CON-29, for SEAM-23 to write: the cumulative clamp map on each reservation's pending `0x8021`, `DM_GENERATION_OVERFLOW` at `u64::MAX`, and a `transfer` reserving like a pairing; the renew/rotate feed read stays open with nv-stx3 (§13 item 5, with the CT-CON-56 requests); §13 item 5 records SEAM-19's acceptance of a later `0x8021` fold under its conditions (a)-(d), and SEAM-13 consents only to a fold whose check proves the maximum `binding_generation`, each (`id`, `subject`)'s signed bound and clamp, and each binding's latest state and `revoked_credential_floor`, and that never drops the frame carrying the clamp map; SEAM-19 keeps every `0x8021` today (a security record compaction never drops). §3.3 points to it and item 8 gains an `Ordinary` reservation row, whose clamps ride on the pending `0x8021` (a separate record would first need a SEAM-19 §3.20 registry type). §3.6: the `csr` extension digest binds `request_nonce` and `binding_floor` under the one `MK` proof (encoding SEAM-23's, a mismatch `ID_KEY_POSSESSION_FAILED`; until OD-CON-29 closes the `request_nonce` digest alone, SEAM-23 0.5 §3.4.2); the `binding_floor` row is the stored pre-reservation floor. §6.1: `ID_FLOOR_ROLLBACK` gains the covered re-authorization and its refused-alone exception (no state record journalled, an audit-only event; the refusal, like rule 1's `CON_OWNER_CONFLICT`, runs before the batch at every tier, and its audit event follows `AuditOnly` admission, so a refused audit write changes neither the refusal nor its code); `ID_KEY_POSSESSION_FAILED` gains the digest mismatch. **No-op revoke** (§3.3 item 8; nv-stx's #707 review): a batch this item covers is Recovery-class only if it holds a floor record of a `Recovery` row; a revoke or unregister whose `0x8021` would equal the held record (read under the journal's single writer at commit, never the state field alone) writes no state batch and answers the binding's current view at every tier (the response SEAM-17's, nv-stx's #695 Q2 (i) ruling); per nv-stx3's SEAM-18 ruling the attempt is one J1 `AuditOnly` event at `normal`, `warn` and `mutation-floor` and none at `recovery-floor`, and a failed audit write changes neither the answer nor its code and is never retried; a revoke of a Revoked binding whose `0x8021` would raise `revoked_credential_floor` is no no-op and is a `Recovery` row (Revoked → Revoked); the mapping rule, INV-ID-60 and CT-ID-71 (a No-op PRESERVE at every tier, paired with the real-revoke PRESERVE, with falsification; the store-shape DENY is SEAM-19's `ct_dep_85_*`) follow; §13 item 5 records SEAM-19's acceptance of the Recovery-batch check for the whole Recovery class (owed before S4c-2c) and SEAM-18's answer. **INV-ID-58's sixth place**: nv-stx-net's unix `Binder` (#670, in flight) in §3.5 item 1, INV-ID-58 and CT-ID-68 place (6), citing #670's `ct_net_48_directory_verdicts`, `ct_net_48_existing_inode_verdicts` and `ct_net_48_verify_verdicts` at its pushed head 387543c9 (unmapped view refused first; the root allowance for ancestors is the binder's, never `owner_rule`'s). No new INV, CT, OD or error code; `schemas/errors/id.v1.toml` and every derived region unchanged. |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 16 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | WP-M0-10 card evidence (lane nv-stx7; #982, #989, #994): OD-ID-02 closed at M0 at its default (ECDSA P-256 leaves, P-384 CAs, ES256 decisions; rustls/webpki card-to-workstation and TiKV/PD off card, the CT-ID-24 card half open), and OD-ID-24's interim records the CT-ID-53 card half and the HPKE timings, its closure redirected to WP-M0-19 with OD-ID-21; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | The development-mode audit kinds are named as #1027 registered them, `dev.mode.enable` / `dev.mode.disable` (SEAM-18 0x000A0002/3), not `dev.mode.enabled` / `dev.mode.disabled` (lane nv-stx3); clarified in place at 1.0 |
| 1.0 | 7 November 2026 | OD-ID-17 closed at (c) as built: dev root, raw-key nonce-bound PoP, `dev-*` leaf SAN, `require_domain`, `RootFault` (#1060); Q1 store path, removal sequence and start-time sweep (lane nv-stx7's conditions, #1070); clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1135 (lane nv-stx5): INV-ID-61, the loopback-plaintext exception to the `meta` plane's mutual TLS (operator ruling q40): only with every PD endpoint on loopback and PD/TiKV on this host, refused at config parse, by CP-019's `link_config` and by the pinned client's dial gate (vendor patch 0002); single-host bed profile only; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1122, #1142, #1153, #1170, #1171, #1183 and #1187: §3.6 (OID root, verifier side, DER encoder, implemented profile, card check, wall-clock checks, leaf validity accessors), §3.12 (enrollment CSR profile), §3.13.1 (ID_ROLE_MISMATCH reuse, console channel client config) and §10 (CSR golden). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1325 (lane nv-stx4) and #1326: §3.13.1 states the console TLS anchor (a self-signed 10-year CA the card pins, a 30-day `console-tls-v1` leaf renewed in process under it, `SameKey` refused), the anchor's `notAfter` taken from the issuer and kept in `console-tls-anchor.meta` (#1326), and the one-time migration. No new INV, CT, OD or error code; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | WP-M0-07 task 8 Gate A status token (XO order: one canonical token per §12 row): OD-ID-17's status cell now starts with **Open**, because the operator's confirmation of DEV-0 OQ-D0-16 is pending (q71). The closure at (c) as built (#1060, #1070, fragment 1.0-04) stays the working contract, and the token becomes Closed once the answer is recorded. Clarified in place at 1.0. No section, ID, code or default changed |
| 1.0 | 9 November 2026 | Merged #1594 (S4.17 / WP-D3-17, lane nv-stx7): §3.15 records the consumer API `nv_stx_identity::service_peer`: `ServicePeerVerifier` covers checks 1-4; `admit_service_peer(conn, decision_bytes, now_ms, &RevocationView, policy) -> Result<AdmittedService, IdCode>`; the policy's `feed_cluster_id` is separate from the peer's `cluster_id`; a missing, mismatched or stale feed is `ID_REVOCATION_FEED_STALE` (§3.16 rule 3); the one-call check stays crate-private (INV-ID-08); first consumer SEAM-12 0x0004 with `plugin-worker/q/cp-020`. No new INV, CT, OD or error code. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1229 (WP-D1-01 task 4, lane nv-stx4): §3.6 rule 7 records the grant as the console builds it: ES256, keys 1-9 only, `allowed` with map key 1 (fingerprints) only, no key 10 `extensions`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1484 (lane nv-stx7, XO ruling): §3.13 `kms-mtls-v1` client side, `tls::kms_client_config_pinned_uri`: the server chain verifies to exactly the one pinned root (serverAuth, `KMS_SIG_ALGS`, valid now) and the leaf's single URI SAN equals the expected role `kms` identity URI byte for byte; the dialled name and any DNS SAN carry no identity; a bad pin, URI or role is refused at construction (`ID_CERT_CHAIN_INVALID`, `ID_TRUST_DOMAIN_MISMATCH`, `ID_ROLE_MISMATCH`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1606 (operator ruling q74 (c), lane nv-stx7): §3.17 records that `nv-stx-verifier serve`, the host development verifier, compiles only with feature `dev-host-verifier` (not in `default` or `generic`, enabled by nothing else, a `nv-stx-build` `forbidden_feature`); without it `serve` exits 78 `ID_DEVELOPMENT_MODE_FORBIDDEN` before reading any argument. OD-ID-17's row is unchanged here. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1385 (S4.17 slice 2, lane nv-stx7): §3.17 states the development `verifier.api` callers (`MK` session only for `OpenChallenge`/`SubmitEvidence`, an associated node's `agent` leaf only for `RequestServiceAdmission`, any other pairing `ID_ROLE_MISMATCH`) and the card's `agent` leaf issued at mode entry by `DevRoot::issue_agent_identity` and held in memory only. The `RequestServiceAdmission` row describes the development path as built: frames 0x05/0x06, `DEV_SERVICE_ROLES`, the worker's proof check over `svc_pop_message` with no CSR, the re-check in `DevRoot::issue_admitted` (INV-ID-41) and `AdmissionSigner::sign_service` under the self-approval guard. OD-ID-17's role list gains `verifier`, `agent` and `kms` (`DEV_ROOT_ROLES`). `ID_ROLE_MISMATCH` already has its §6.1 row. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 14 November 2026 | XO ruling of 14 November 2026 (SEAM-13 owner nv-stx7; #2397, CT-CON-42): §6.1 and §3.15 check 2 split certificate validity by side. `ID_CERT_EXPIRED` is a certificate past its notAfter (± skew). A certificate before its notBefore is `ID_TIME_UNTRUSTED`: this clock is behind, so the retry is `backoff` after time recovers, not renewal. Anchor and chain failures stay `ID_CERT_CHAIN_INVALID`. As built: the agent's console dial (`console_contact.rs` `handshake_refusal`, #2397); `nv-stx-identity`'s `names.rs` `chain_error`, the svc issuing-CA window in `signing.rs` and `service_peer`'s rustls mapping (`CertificateError::NotValidYet`) follow in the owner's identity PR. The console credential's tolerance of a card clock behind the console's (`credential.rs`) is unchanged. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 14 November 2026 | #2402 (S1.18 root login, lane nv-stx2; SEAM-13 owner read OK, 14 November 2026): the tenant-bootstrap statement v1 (`schemas/records/id/tenant-bootstrap.v1.cddl`, `nv-stx-identity::bootstrap`) is keys 1-12, every key required under strict keys. Key 11 is `root_login` (a name, 1..255 bytes) and key 12 is `root_password_phc` (text, 1..=128 bytes, an Argon2id PHC verifier, never a password). The version stays 1: a statement without keys 11 and 12, or with any other key, is refused whole (fail closed), so a bed latched before #2402 is re-provisioned. `TenantBootstrap`'s `Debug` prints neither field, and the provisioning tool writes the statement 0600. Storage checks the verifier against SEAM-14 §3.4 before its latch (SEAM-14, SEAM-03). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 23 November 2026 | Daily docs 20261123b. (1) §3.15 "Storage-to-storage C4 peers" (nv-stx7's Q3b ruling, 21 November 2026; R13), recorded as built by #3885 (3d6fc730ee), #3893 (e46784153e) and #3900 (a25f0b79e1): the C4 admitted set holds the peers whose SEAM-11 `0x22` entry is neither Fenced, Removed nor unspecified (own node excluded, empty admits no one); a HELLO from a node outside it is refused `ID_ADMISSION_MISSING` before HELLO_ACK and the dialler refuses it before any connect; a live session closes within one receive slice when its peer leaves the set (GOAWAY `REVOKED`, SESSION_ERROR `ID_ADMISSION_MISSING`), and on a revoked, expired or untrusted-time decision of either side. Where main differs from the ruling: no product start wires the C4 peers or feeds the set from `0x22` yet (tests only), so a product storage still refuses every Storage-role HELLO with `ID_ROLE_MISMATCH`. |
<!-- nv-stx:seam-changelog end -->
